//! In-process SSH/SFTP server for tests, on loopback. `USER` signs in with `PASS` or the client key
//! given to `start`; the SFTP side answers `realpath` and `stat` for the folders `HOME` and
//! `HOME/Books` and the file `HOME/a.pdf`. The host key can be swapped (`host`) and every sign-in
//! attempt is counted (`auths`). Keys come from `ssh-keygen` at run time, so none is checked in.
//! Test-only module.
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::keys::{decode_secret_key, PrivateKey};
use russh::server::{self, Auth, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{Attrs, File, FileAttributes, Name, StatusCode};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const USER: &str = "alice";
pub const PASS: &str = "s3cret-pass";
pub const HOME: &str = "/home/alice";

/// A fresh OpenSSH key of type `t`, protected by `pass` (with `rounds` bcrypt rounds) unless empty.
pub fn keygen(t: &str, pass: &str, rounds: &str) -> String {
    let d = std::env::temp_dir().join(format!("rmshelf-key-{}", crate::util::uuid()));
    std::fs::create_dir_all(&d).unwrap();
    let f = format!("{}/k", d.display());
    let a = ["-q", "-t", t, "-a", rounds, "-N", pass, "-C", "", "-f", &f];
    let st = std::process::Command::new("ssh-keygen").args(a).status();
    assert!(st.unwrap().success());
    let k = std::fs::read_to_string(&f).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
    k
}

/// A fresh key without a passphrase, opened.
pub fn key(t: &str) -> PrivateKey {
    decode_secret_key(&keygen(t, "", "16"), None).unwrap()
}

/// `SHA256:...`, as the provider pins it.
pub fn fp(k: &PrivateKey) -> String {
    k.public_key().fingerprint(HashAlg::Sha256).to_string()
}

pub struct Fake {
    pub port: u16,
    /// Read on each new connection, so swapping it changes the key the next client sees.
    pub host: Arc<Mutex<PrivateKey>>,
    /// Sign-in attempts of any method.
    pub auths: Arc<AtomicUsize>,
}

impl Fake {
    pub async fn start(client: PublicKey) -> Fake {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Arc::new(Mutex::new(key("ed25519")));
        let f = Fake {
            port: l.local_addr().unwrap().port(),
            host: host.clone(),
            auths: Arc::default(),
        };
        let auths = f.auths.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                let cfg = server::Config {
                    keys: vec![host.lock().unwrap().clone()],
                    auth_rejection_time: Duration::ZERO,
                    auth_rejection_time_initial: Some(Duration::ZERO),
                    ..Default::default()
                };
                let h = Ssh {
                    client: client.clone(),
                    auths: auths.clone(),
                    ch: None,
                };
                tokio::spawn(async move {
                    if let Ok(s) = server::run_stream(Arc::new(cfg), tcp, h).await {
                        let _ = s.await;
                    }
                });
            }
        });
        f
    }

    /// The fingerprint of the host key new connections get.
    pub fn fp(&self) -> String {
        fp(&self.host.lock().unwrap())
    }

    pub fn auths(&self) -> usize {
        self.auths.load(SeqCst)
    }
}

struct Ssh {
    client: PublicKey,
    auths: Arc<AtomicUsize>,
    ch: Option<Channel<Msg>>,
}

impl server::Handler for Ssh {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, pw: &str) -> Result<Auth, Self::Error> {
        self.auths.fetch_add(1, SeqCst);
        Ok(match (user, pw) {
            (USER, PASS) => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        k: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.auths.fetch_add(1, SeqCst);
        let ok = user == USER && k.public_key.key_data() == self.client.key_data();
        Ok(if ok { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        ch: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.ch = Some(ch);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.ch.take() {
            Some(ch) if name == "sftp" => {
                s.channel_success(id)?;
                russh_sftp::server::run(ch.into_stream(), Fs).await;
            }
            _ => s.channel_failure(id)?,
        }
        Ok(())
    }
}

struct Fs;

impl russh_sftp::server::Handler for Fs {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, p: String) -> Result<Name, StatusCode> {
        let p = p.trim_end_matches('/');
        let real = match p {
            "." | "" => HOME.to_string(),
            p if p.starts_with('/') => p.to_string(),
            p => format!("{HOME}/{p}"),
        };
        let files = vec![File::dummy(real)];
        Ok(Name { id, files })
    }

    async fn stat(&mut self, id: u32, p: String) -> Result<Attrs, StatusCode> {
        let mut attrs = FileAttributes::default();
        match p.strip_prefix(HOME) {
            Some("" | "/Books") => attrs.set_dir(true),
            Some("/a.pdf") => attrs.set_regular(true),
            _ => return Err(StatusCode::NoSuchFile),
        }
        Ok(Attrs { id, attrs })
    }
}
