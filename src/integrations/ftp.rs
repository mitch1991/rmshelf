//! Provider `ftp`: one folder (`path`, under the login folder) on an FTP server. FTPS (explicit
//! `AUTH TLS`, or implicit) by default; plain FTP sends the password in clear text, so it needs
//! `allowInsecureFtp`. Config, save check and connection test; no tablet file access yet.
use super::dav_remote::{bad, base, budget_text, remote_path, run_test};
use super::dav_remote::{TestCtx, TEST_BUDGET};
use super::{keep_secret, R};
use crate::util::*;
use crate::webdav::{DavError, Res};
use futures::Future;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream as Conn};
use suppaftp::types::FileType;
use suppaftp::FtpError;
use tokio::net::TcpStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

/// Every connect, command and data read or write gets this long.
const IO: Duration = Duration::from_secs(10);
const HOST: &str = "Enter the FTP server's host name, and the port in its own field.";
const CTL: &str = "The user name and password must not contain control characters.";

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    FtpsExplicit,
    FtpsImplicit,
    Ftp,
}

/// Stored in `integrations.config`. `password` never leaves the server (see `ui`).
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Cfg {
    pub host: String,
    /// 0 in the form = the mode's default.
    pub port: u16,
    pub mode: Mode,
    pub user: String,
    pub password: String,
    /// `a/b` under the login folder; `""` = the login folder. `Path` as `Input` takes it.
    #[serde(alias = "Path")]
    pub path: String,
    pub allow_insecure_ftp: bool,
}

pub fn ui(c: &Cfg) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_default();
    v["secretSet"] = json!(!c.password.is_empty());
    v.as_object_mut().map(|o| o.remove("password"));
    v
}

/// The rules every stored config meets. Run by `parse`; a row read back must pass it again
/// before use, so a hand-edited one cannot widen the folder or send the password in clear text.
/// CR/LF would inject FTP commands. `:` only in an IPv6 address: the port has its own field.
fn check(c: &Cfg) -> R<()> {
    let v6 = c.host.parse::<std::net::Ipv6Addr>().is_ok();
    let host_ok = |ch: char| ch.is_ascii_alphanumeric() || ".-_".contains(ch) || (v6 && ch == ':');
    if c.host.is_empty() || !c.host.chars().all(host_ok) || c.port == 0 {
        return Err(bad(HOST));
    }
    if c.mode == Mode::Ftp && !c.allow_insecure_ftp {
        return Err(bad("Use FTPS or allow plain FTP explicitly."));
    }
    if c.user.is_empty() {
        return Err(bad("Enter the FTP user name."));
    }
    if (c.user.chars().chain(c.password.chars())).any(char::is_control) {
        return Err(bad(CTL));
    }
    if !c.path.is_empty() {
        remote_path(&c.path, "FTP")?;
    }
    Ok(())
}

/// Form input → config, without any connection. A blank `password` keeps `old`'s only for the
/// same host, port and user, and never when the new config would send it without TLS.
pub fn parse(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let mut c: Cfg = serde_json::from_value(v.clone()).map_err(bad)?;
    c.host = c.host.trim().trim_matches(['[', ']']).into();
    let implicit = c.mode == Mode::FtpsImplicit;
    if c.port == 0 {
        c.port = if implicit { 990 } else { 21 };
    }
    c.user = c.user.trim().into();
    c.path = c.path.trim().trim_matches('/').into();
    let new = std::mem::take(&mut c.password);
    let ident = |c: &Cfg| (c.host.clone(), c.port, c.user.clone(), c.mode == Mode::Ftp);
    let saved = old.map(|o| (ident(o), o.password.as_str()));
    c.password = keep_secret(new, ident(&c), saved, "Enter the password.")?;
    check(&c)?;
    Ok(c)
}

/// `parse`, then sign in and open the folder once, so a wrong password or folder fails at save.
pub async fn validate(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let c = parse(v, old)?;
    let open = async {
        let mut s = Session::open(&c).await?;
        io(s.f.cwd(s.abs(""))).await?;
        quit(s).await;
        Ok(())
    };
    let r = tokio::time::timeout(TEST_BUDGET, open).await;
    let r = r.unwrap_or(Err(DavError::Timeout));
    let failed = |e| bad(format!("FTP sign-in failed: {}", hint(&e, "")));
    r.map(|()| c).map_err(failed)
}

/// Connection test for the admin form, shaped like the WebDAV one: sign in (and whether TLS is
/// on), then the folder opens and takes a write (a probe file is stored and deleted).
pub async fn test(c: &Cfg) -> Value {
    let who = TestCtx {
        who: "FTP",
        secret: &c.password,
        hint,
    };
    run_test(who, c, |c, out| Box::pin(checks(c, out))).await
}

async fn checks(c: &Cfg, out: &mut Vec<Value>) {
    let ck = |name: &str, r: Res<String>| super::dav_remote::check(&c.password, hint, name, r);
    let mut s = match Session::open(c).await {
        Ok(s) => s,
        Err(e) => return out.push(ck("Sign in", Err(e))),
    };
    let tls = if c.mode == Mode::Ftp {
        " without TLS (plain FTP)"
    } else {
        " over TLS"
    };
    out.push(ck("Sign in", Ok(format!("Signed in as {}{tls}.", c.user))));
    let r = async {
        // the folder opens, and a transfer (data connection) works in it
        io(s.f.cwd(s.abs(""))).await?;
        let p = s.abs(&format!(".rmshelf-probe-{}", uuid()));
        // 550 on STOR in a folder that just listed means no write permission
        let denied = |e| match e {
            DavError::NotFound => DavError::Forbidden,
            e => e,
        };
        let t = io(s.f.put_with_stream(&p)).await.map_err(denied)?;
        io(t.finish()).await.map_err(denied)?;
        match io(s.f.rm(&p)).await {
            Ok(()) => Ok("Exists and is writable.".to_string()),
            Err(e) => {
                tracing::warn!("ftp connection test: removing {p}: {e:?}");
                Ok(format!("Writable, but could not remove {}.", base(&p)))
            }
        }
    };
    out.push(ck(&format!("Folder /{}", c.path), r.await));
    quit(s).await;
}

/// Ends the session politely (some servers count an abrupt disconnect against the user's
/// connection limit); the check is done, so a failed QUIT only goes to the log.
async fn quit(mut s: Session) {
    let r = io(s.f.quit()).await;
    r.unwrap_or_else(|e| tracing::debug!("ftp: QUIT: {e:?}"));
}

/// Fixed texts; transport details (hosts, IPs, ports) only go to the log.
fn hint(e: &DavError, _: &str) -> String {
    match e {
        DavError::Auth => "Wrong user name or password.",
        DavError::NotFound => "Folder not found on the FTP server.",
        DavError::Forbidden => "The FTP server denied access; the folder needs write permission.",
        DavError::Tls => {
            "TLS failed: the server does not offer this FTPS mode, or its certificate is not trusted (self-signed, expired, other name)."
        }
        DavError::Timeout => return budget_text("The FTP server"),
        DavError::Unsupported => "The FTP server does not support a needed command.",
        DavError::Status(s) => return format!("The FTP server refused the request ({s})."),
        e => {
            tracing::warn!("ftp: {e:?}");
            "Could not reach an FTP server at this host and port."
        }
    }
    .into()
}

/// Server replies by class; the reply text is dropped, it may echo anything.
impl From<FtpError> for DavError {
    fn from(e: FtpError) -> Self {
        match e {
            FtpError::ConnectionError(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                DavError::Timeout
            }
            FtpError::SecureError(_) => DavError::Tls,
            FtpError::UnexpectedResponse(r) => match r.status.code() {
                530 | 331 | 332 => DavError::Auth,
                450 | 550 => DavError::NotFound,
                532 | 553 => DavError::Forbidden,
                500..=504 => DavError::Unsupported,
                c => DavError::Status(c as u16),
            },
            e => DavError::Other(e.to_string()),
        }
    }
}

async fn io<T>(f: impl Future<Output = Result<T, FtpError>>) -> Res<T> {
    let r = tokio::time::timeout(IO, f).await;
    r.map_err(|_| DavError::Timeout)?.map_err(DavError::from)
}

/// rustls on ring with the system's roots, as reqwest uses; built once, so TLS sessions resume
/// (servers that require session reuse on the data connection need that).
fn tls() -> AsyncRustlsConnector {
    static C: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let c = C.get_or_init(|| {
        let found = rustls_native_certs::load_native_certs();
        for e in &found.errors {
            tracing::warn!("ftp: loading system certificates: {e}");
        }
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(found.certs);
        let p = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let c = ClientConfig::builder_with_provider(p)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(c)
    });
    AsyncRustlsConnector::from(tokio_rustls::TlsConnector::from(c.clone()))
}

/// One signed-in connection; `root` is the configured folder, absolute, without trailing `/`.
struct Session {
    f: Conn,
    root: String,
}

impl Session {
    async fn open(c: &Cfg) -> Res<Session> {
        let tcp = TcpStream::connect((c.host.as_str(), c.port));
        let tcp = io(async { tcp.await.map_err(FtpError::ConnectionError) }).await?;
        let mut f = match c.mode {
            Mode::Ftp => io(Conn::connect_with_stream(tcp)).await?,
            Mode::FtpsExplicit => {
                let f = io(Conn::connect_with_stream(tcp)).await?;
                // a server without TLS refuses AUTH with any code (vsftpd: 530)
                let refused = |e| match e {
                    DavError::Timeout | DavError::Other(_) => e,
                    _ => DavError::Tls,
                };
                io(f.into_secure(tls(), &c.host)).await.map_err(refused)?
            }
            Mode::FtpsImplicit => {
                let f = Conn::connect_secure_implicit_with_stream(tcp, tls(), &c.host);
                io(f).await?
            }
        };
        // the data connection goes to the control connection's peer, whatever address PASV
        // names: a hostile server could otherwise aim it at a host on our network
        f.set_passive_nat_workaround(true);
        let mut f = f.passive_stream_builder(|a| {
            Box::pin(async move {
                let c = tokio::time::timeout(IO, TcpStream::connect(a)).await;
                let c = c.map_err(|_| std::io::ErrorKind::TimedOut.into());
                c.and_then(|c| c).map_err(FtpError::ConnectionError)
            })
        });
        io(f.login(c.user.as_str(), c.password.as_str())).await?;
        io(f.transfer_type(FileType::Binary)).await?;
        let home = io(f.pwd()).await?;
        let home = home.trim_end_matches('/');
        let root = match c.path.as_str() {
            "" => home.into(),
            p => format!("{home}/{p}"),
        };
        Ok(Session { f, root })
    }

    /// `rel` (clean, from `dec`) → absolute path on the server.
    fn abs(&self, rel: &str) -> String {
        match (self.root.as_str(), rel) {
            ("", "") => "/".into(),
            (r, "") => r.into(),
            (r, rel) => format!("{r}/{rel}"),
        }
    }
}

/// A blank password is kept across FTPS modes on the same server, never into or out of plain FTP.
#[test]
fn saved_password_follows_the_tls_state() {
    let old = parse(&json!({"host": "h", "user": "u", "password": "p"}), None).unwrap();
    let keep = |m: &str| {
        let v = json!({"host": "h", "port": 21, "user": "u", "mode": m, "allowInsecureFtp": true});
        parse(&v, Some(&old)).map(|c| c.password)
    };
    assert_eq!(keep("ftps-implicit").ok().as_deref(), Some("p"));
    assert!(keep("ftp").is_err());
}
