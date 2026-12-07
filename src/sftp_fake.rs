//! In-process SSH/SFTP server for tests, on loopback. `USER` signs in with `PASS` or the client key
//! given to `start`; the SFTP side serves a temp folder (`dir`) as `/`, with the folder `HOME/Books`
//! and the file `HOME/a.pdf` in it at the start, read-only. The host key can be swapped (`host`)
//! and every sign-in attempt is counted (`auths`). Keys come from `ssh-keygen` at run time, so none
//! is checked in. Test-only module.
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::keys::{decode_secret_key, PrivateKey};
use russh::server::{self, Auth, Msg, PublicKeyOffer, Response, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{Attrs, Data, File, FileAttributes, Handle, Name};
use russh_sftp::protocol::{SftpHandle, Status, StatusCode};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const USER: &str = "alice";
pub const PASS: &str = "s3cret-pass";
pub const HOME: &str = "/home/alice";

/// A fresh OpenSSH key of type `t`, protected by `pass` (with `rounds` bcrypt rounds) unless empty.
pub fn keygen(t: &str, pass: &str, rounds: &str) -> String {
    /// Removes the folder on every path, a failed assert included.
    struct Dir(std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let d = Dir(std::env::temp_dir().join(format!("rmshelf-key-{}", crate::util::uuid())));
    std::fs::create_dir_all(&d.0).unwrap();
    let f = format!("{}/k", d.0.display());
    let a = ["-q", "-t", t, "-a", rounds, "-N", pass, "-C", "", "-f", &f];
    let st = std::process::Command::new("ssh-keygen").args(a).status();
    let st = st.expect("ssh-keygen (openssh-client) is required for the SFTP tests");
    assert!(st.success(), "ssh-keygen -t {t} failed");
    std::fs::read_to_string(&f).unwrap()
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
    /// Sign-in requests of any method, key offers and `none` probes included: each names the user.
    pub auths: Arc<AtomicUsize>,
    /// The algorithm of the last verified public-key signature, e.g. `rsa-sha2-512`.
    pub sig: Arc<Mutex<String>>,
    /// The server's `/`; removed with the fake.
    pub dir: PathBuf,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fake {
    pub async fn start(client: PublicKey) -> Fake {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Arc::new(Mutex::new(key("ed25519")));
        let dir = std::env::temp_dir().join(format!("rmshelf-sftp-{}", crate::util::uuid()));
        std::fs::create_dir_all(dir.join("home/alice/Books")).unwrap();
        std::fs::write(dir.join("home/alice/a.pdf"), "%PDF a").unwrap();
        let f = Fake {
            port: l.local_addr().unwrap().port(),
            host: host.clone(),
            auths: Arc::default(),
            sig: Arc::default(),
            dir: dir.clone(),
        };
        let (auths, sig) = (f.auths.clone(), f.sig.clone());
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
                    sig: sig.clone(),
                    ch: None,
                    root: dir.clone(),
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
    sig: Arc<Mutex<String>>,
    ch: Option<Channel<Msg>>,
    root: PathBuf,
}

impl server::Handler for Ssh {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        self.auths.fetch_add(1, SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        _: &str,
        _: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.auths.fetch_add(1, SeqCst);
        Ok(Auth::Accept)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        _: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.auths.fetch_add(1, SeqCst);
        Ok(Auth::reject())
    }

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
        *self.sig.lock().unwrap() = k.algorithm.to_string();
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
                let fs = Fs(self.root.clone(), vec![]);
                russh_sftp::server::run(ch.into_stream(), fs).await;
            }
            _ => s.channel_failure(id)?,
        }
        Ok(())
    }
}

enum Open {
    File(std::fs::File),
    /// The entries, until `readdir` hands them out.
    Dir(Option<Vec<File>>),
}

/// The server's file system, one per session: paths are absolute (`/home/alice/x`) or relative to
/// `HOME`, and map into `.0`. No confinement of its own: what the client asks for, it gets. `.1`
/// holds what is open; the handle is the index.
struct Fs(PathBuf, Vec<Open>);

fn code(e: std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

impl Fs {
    fn map(&self, p: &str) -> PathBuf {
        match p.strip_prefix('/') {
            Some(p) => self.0.join(p),
            None => self.0.join(&HOME[1..]).join(p),
        }
    }

    fn add(&mut self, id: u32, o: Open) -> Handle {
        self.1.push(o);
        let handle = SftpHandle::from((self.1.len() - 1).to_string());
        Handle { id, handle }
    }

    fn get(&mut self, h: &SftpHandle) -> Option<&mut Open> {
        let i: usize = String::from_utf8_lossy(h.as_bytes()).parse().ok()?;
        self.1.get_mut(i)
    }
}

impl russh_sftp::server::Handler for Fs {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, p: String) -> Result<Name, StatusCode> {
        let real = std::fs::canonicalize(self.map(&p)).map_err(code)?;
        let root = std::fs::canonicalize(&self.0).map_err(code)?;
        let real = real
            .strip_prefix(root)
            .map_err(|_| StatusCode::NoSuchFile)?;
        let files = vec![File::dummy(format!("/{}", real.display()))];
        Ok(Name { id, files })
    }

    async fn stat(&mut self, id: u32, p: String) -> Result<Attrs, StatusCode> {
        let m = std::fs::metadata(self.map(&p)).map_err(code)?;
        let attrs = FileAttributes::from(&m);
        Ok(Attrs { id, attrs })
    }

    async fn opendir(&mut self, id: u32, p: String) -> Result<Handle, StatusCode> {
        let mut v = vec![];
        for e in std::fs::read_dir(self.map(&p)).map_err(code)? {
            let e = e.map_err(code)?;
            let mut f = File::dummy(e.file_name().to_string_lossy());
            f.attrs = FileAttributes::from(&e.metadata().map_err(code)?);
            v.push(f);
        }
        Ok(self.add(id, Open::Dir(Some(v))))
    }

    async fn readdir(&mut self, id: u32, h: SftpHandle) -> Result<Name, StatusCode> {
        match self.get(&h) {
            Some(Open::Dir(v)) => v.take().map(|files| Name { id, files }),
            _ => None,
        }
        .ok_or(StatusCode::Eof)
    }

    async fn open(
        &mut self,
        id: u32,
        p: String,
        _: russh_sftp::protocol::OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        let f = std::fs::File::open(self.map(&p)).map_err(code)?;
        Ok(self.add(id, Open::File(f)))
    }

    async fn read(
        &mut self,
        id: u32,
        h: SftpHandle,
        at: u64,
        len: u32,
    ) -> Result<Data, StatusCode> {
        let mut data = vec![0; len as usize];
        let Some(Open::File(f)) = self.get(&h) else {
            return Err(StatusCode::Failure);
        };
        let n = f.read_at(&mut data, at).map_err(code)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        data.truncate(n);
        Ok(Data { id, data })
    }

    async fn close(&mut self, id: u32, h: SftpHandle) -> Result<Status, StatusCode> {
        // the slot stays, so later handles keep their index
        let o = self.get(&h).ok_or(StatusCode::Failure)?;
        *o = Open::Dir(None);
        let (error_message, language_tag) = (String::new(), "en".into());
        let status_code = StatusCode::Ok;
        Ok(Status {
            id,
            status_code,
            error_message,
            language_tag,
        })
    }
}
