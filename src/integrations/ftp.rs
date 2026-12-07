//! Provider `ftp`: tablet file access to one folder (`path`, under the login folder) on an FTP
//! server. FTPS (explicit `AUTH TLS`, or implicit) by default; plain FTP sends the password in
//! clear text, so it needs `allowInsecureFtp`. Each tablet request opens its own connection.
use super::dav_remote::{bad, base, budget_text, join, remote_path, run_test, upstream};
use super::dav_remote::{TestCtx, TEST_BUDGET};
use super::{candidates, keep_secret, mime, spool, too_many_names, ByteStream, FileMeta, Folder};
use super::{Provider, TmpFile, UploadStream, R};
use crate::util::*;
use crate::webdav::{DavError, Res};
use crate::St;
use async_trait::async_trait;
use axum::body::Bytes;
use futures::future::BoxFuture;
use futures::{Future, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use suppaftp::list::{File, ListParser};
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream as Conn};
use suppaftp::tokio::{AsyncRustlsStream, TransferStream};
use suppaftp::types::FileType;
use suppaftp::FtpError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

/// Every connect, command and data read or write gets this long.
const IO: Duration = Duration::from_secs(10);
const HOST: &str = "Enter the FTP server's host name, and the port in its own field.";
const CTL: &str = "The user name and password must not contain control characters.";
/// A whole browse, or the start of a download (a deep browse is many listings).
const BUDGET: Duration = Duration::from_secs(30);
const WHO: &str = "FTP server";
/// The slowest transfer rate allowed on top of `BUDGET` (see `limit`), in bytes per second.
const MIN_RATE: u64 = 16 << 10;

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
    if !host_ok(&c.host) || c.port == 0 {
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

/// A host name or IP address, without a port.
pub(super) fn host_ok(h: &str) -> bool {
    let v6 = h.parse::<std::net::Ipv6Addr>().is_ok();
    let ok = |ch: char| ch.is_ascii_alphanumeric() || ".-_".contains(ch) || (v6 && ch == ':');
    !h.is_empty() && h.chars().all(ok)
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
        let t = io(s.f.put_with_stream(&p)).await.map_err(write_denied)?;
        io(t.finish()).await.map_err(write_denied)?;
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

/// The server answered, but no: worth trying another command.
fn refused(e: &DavError) -> bool {
    matches!(
        e,
        DavError::NotFound | DavError::Forbidden | DavError::Unsupported | DavError::Status(_)
    )
}

/// After the folder opened, a 550 on a write (STOR, RNTO) means no write permission there.
fn write_denied(e: DavError) -> DavError {
    match e {
        DavError::NotFound => DavError::Forbidden,
        e => e,
    }
}

/// Longest a transfer of `size` bytes may take in all: a server that trickles data cannot hold
/// the request and both connections open for as long as it likes.
fn limit(size: u64) -> Duration {
    BUDGET + Duration::from_secs(size / MIN_RATE)
}

fn other(e: impl std::fmt::Display) -> DavError {
    DavError::Other(e.to_string())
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

struct Stat {
    dir: bool,
    size: u64,
    modified: i64,
}

fn stat(x: &File) -> Stat {
    let m = x.modified().duration_since(UNIX_EPOCH);
    Stat {
        dir: x.is_directory(),
        size: x.size() as u64,
        modified: m.map_or(0, |d| d.as_secs() as i64),
    }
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

    /// Entries of folder `rel`; NotFound unless it is a folder. MLSD, else LIST (no MLSD on the
    /// server); both on the working folder, so no path can be taken for `ls` flags.
    async fn list(&mut self, rel: &str) -> Res<Vec<File>> {
        io(self.f.cwd(self.abs(rel))).await?;
        let lines = match io(self.f.mlsd(None)).await {
            Ok(v) => {
                let v = v.iter().filter_map(|l| ListParser::parse_mlsd(l).ok());
                return Ok(v.collect());
            }
            Err(e) if refused(&e) => io(self.f.list(None)).await?,
            Err(e) => return Err(e),
        };
        let parse = |l: &String| ListParser::parse_posix(l).or_else(|_| ListParser::parse_dos(l));
        Ok(lines.iter().filter_map(|l| parse(l).ok()).collect())
    }

    /// `rel` and `depth` levels below it; only PDF/EPUB files, no dot files, no links. A subfolder
    /// that cannot be opened (deleted meanwhile) is left out.
    fn node(&mut self, rel: String, depth: u32) -> BoxFuture<'_, Res<Folder>> {
        Box::pin(async move {
            let mut v = self.list(&rel).await?;
            let mut out = Folder::new(&format!("/{rel}"), base(&rel));
            v.retain(|x| !x.name().starts_with('.') && !x.name().contains('/'));
            v.sort_by(|a, b| a.name().cmp(b.name()));
            for x in v {
                let p = join(&rel, x.name());
                if x.is_file() && mime(x.name()).is_some() {
                    let Stat { size, modified, .. } = stat(&x);
                    let (rel, name) = (format!("/{p}"), x.name().into());
                    out.files.push(FileMeta {
                        rel,
                        name,
                        size,
                        modified,
                    });
                } else if x.is_directory() && depth > 1 {
                    match self.node(p, depth - 1).await {
                        Ok(f) => out.folders.push(f),
                        Err(DavError::NotFound) => {}
                        Err(e) => return Err(e),
                    }
                } else if x.is_directory() {
                    out.folders.push(Folder::new(&format!("/{p}"), x.name()));
                }
            }
            Ok(out)
        })
    }

    /// Entry `rel`, or `None` only when the server says it does not exist: MLST, or on a server
    /// without it, the parent folder's listing (which also has the date, unlike SIZE). Any other
    /// refusal is an error, never "absent": an upload would take that as a free name.
    async fn stat(&mut self, rel: &str) -> Res<Option<Stat>> {
        let p = self.abs(rel);
        match io(self.f.mlst(Some(&p))).await {
            Ok(l) => {
                return ListParser::parse_mlst(&l)
                    .map(|x| Some(stat(&x)))
                    .map_err(other)
            }
            Err(DavError::NotFound) => return Ok(None),
            Err(e) if refused(&e) => {}
            Err(e) => return Err(e),
        }
        let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        match self.list(dir).await {
            Ok(v) => Ok(v.iter().find(|x| x.name() == name).map(stat)),
            Err(DavError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn file(&mut self, rel: &str) -> Res<Stat> {
        match self.stat(rel).await? {
            Some(s) if !s.dir => Ok(s),
            _ => Err(DavError::NotFound),
        }
    }

    /// Stores `tmp` as the hidden `part`, then renames it to the first free candidate name.
    /// `None` when every name is taken.
    async fn place(
        &mut self,
        tmp: &std::path::Path,
        part: &str,
        (dir, stem, ext): (&str, &str, &str),
    ) -> Res<Option<String>> {
        let t = io(self.f.put_with_stream(self.abs(part))).await;
        let mut t = t.map_err(write_denied)?;
        let mut f = tokio::fs::File::open(tmp).await.map_err(other)?;
        let mut buf = vec![0; 64 << 10];
        loop {
            let n = f.read(&mut buf).await.map_err(other)?;
            if n == 0 {
                break;
            }
            let w = tokio::time::timeout(IO, t.write_all(&buf[..n])).await;
            w.map_err(|_| DavError::Timeout)?.map_err(other)?;
        }
        io(t.finish()).await?;
        // RNTO replaces an existing file on many servers and FTP has no "only if absent": the name
        // comes from one listing and is checked again just before the rename. A file created
        // between that check and the rename can still be replaced (a short race window,
        // documented for admins).
        let v = self.list(dir).await?;
        let taken: HashSet<&str> = v.iter().map(File::name).collect();
        for name in candidates(stem, ext).filter(|n| !taken.contains(n.as_str())) {
            let to = join(dir, &name);
            if self.stat(&to).await?.is_none() {
                let r = self.f.rename(self.abs(part), self.abs(&to));
                io(r).await.map_err(write_denied)?;
                return Ok(Some(name));
            }
        }
        Ok(None)
    }
}

/// The download body; it owns the session. At EOF `finish` reads the server's transfer reply, so
/// the transfer closes properly rather than as an aborted one, and the session ends with QUIT
/// (also after an error). `size` sets the overall deadline (`limit`).
fn body(s: Session, t: TransferStream<AsyncRustlsStream>, size: u64) -> ByteStream {
    let end = tokio::time::Instant::now() + limit(size);
    let st = futures::stream::try_unfold(Some((s, t)), move |state| async move {
        let Some((s, mut t)) = state else {
            return Ok(None);
        };
        let mut buf = vec![0; 64 << 10];
        let wait = end.min(tokio::time::Instant::now() + IO);
        let n = match tokio::time::timeout_at(wait, t.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            r => {
                drop(t);
                quit(s).await;
                return Err(r.map_or(std::io::ErrorKind::TimedOut.into(), |r| r.unwrap_err()));
            }
        };
        if n == 0 {
            let done = io(t.finish()).await;
            quit(s).await;
            done.map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some((Bytes::from(buf), Some((s, t)))))
    });
    st.boxed()
}

/// `f` within `BUDGET`, its error as the tablet's response.
async fn timed<T>(f: impl Future<Output = Res<T>>) -> R<T> {
    match tokio::time::timeout(BUDGET, f).await {
        Ok(r) => r.map_err(|e| upstream(WHO, e)),
        Err(_) => Err(err_json(504, format!("{WHO} did not answer in time"))),
    }
}

/// The server side of an upload: the folder must exist (else 404), the spooled body goes to a
/// hidden part file that is renamed into place, and the part file is removed on any failure.
async fn store(c: &Cfg, tmp: &TmpFile, size: u64, names: (&str, &str, &str)) -> R<String> {
    let up = |e| upstream(WHO, e);
    let mut s = Session::open(c).await.map_err(up)?;
    let dir = names.0;
    if let Err(e) = io(s.f.cwd(s.abs(dir))).await {
        quit(s).await;
        return Err(up(e));
    }
    let part = join(dir, &format!(".rmshelf-upload-{}", uuid()));
    let r = tokio::time::timeout(limit(size), s.place(&tmp.0, &part, names)).await;
    let r = r.unwrap_or(Err(DavError::Timeout));
    if !matches!(r, Ok(Some(_))) {
        if let Err(e) = io(s.f.rm(s.abs(&part))).await {
            tracing::warn!("{WHO}: removing {part}: {e:?}");
        }
    }
    quit(s).await;
    r.map_err(up)?.ok_or_else(too_many_names)
}

pub struct Ftp {
    c: Cfg,
    tmp: std::path::PathBuf,
}

impl Ftp {
    pub fn new(st: &St, cfg: &Value) -> R<Self> {
        let c: Cfg = serde_json::from_value(cfg.clone()).map_err(e500)?;
        check(&c)?;
        let tmp = st.cfg.datadir.join("tmp");
        Ok(Ftp { c, tmp })
    }
}

#[async_trait]
impl Provider for Ftp {
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder> {
        timed(async {
            let mut s = Session::open(&self.c).await?;
            let r = s.node(rel.into(), depth.max(1)).await;
            quit(s).await;
            r
        })
        .await
    }

    async fn meta(&self, rel: &str) -> R<FileMeta> {
        let s = timed(async {
            let mut s = Session::open(&self.c).await?;
            let r = s.file(rel).await;
            quit(s).await;
            r
        });
        let Stat { size, modified, .. } = s.await?;
        let (rel, name) = (format!("/{rel}"), base(rel).into());
        Ok(FileMeta {
            rel,
            name,
            size,
            modified,
        })
    }

    /// The length is left unknown (chunked): the file may change between MLST and RETR.
    async fn open(&self, rel: &str) -> R<(Option<u64>, ByteStream)> {
        let (s, t, size) = timed(async {
            let mut s = Session::open(&self.c).await?;
            let r = async {
                let size = s.file(rel).await?.size;
                Ok((io(s.f.retr_as_stream(s.abs(rel))).await?, size))
            };
            match r.await {
                Ok((t, size)) => Ok((s, t, size)),
                Err(e) => {
                    quit(s).await;
                    Err(e)
                }
            }
        })
        .await?;
        Ok((None, body(s, t, size)))
    }

    async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)> {
        // spooled before connecting: the control connection could idle out while the tablet sends
        std::fs::create_dir_all(&self.tmp).map_err(e500)?;
        let tmp = TmpFile(self.tmp.join(format!("ftp-upload-{}.tmp", uuid())));
        let size = spool(&tmp.0, body, false).await?;
        // its own task, which owns the spool file: a tablet that disconnects drops this future,
        // and the hidden part file on the server must still be removed
        let c = self.c.clone();
        let (d, n, e) = (dir.to_string(), stem.to_string(), ext.to_string());
        let task = tokio::spawn(async move { store(&c, &tmp, size, (&d, &n, &e)).await });
        let name = task.await.map_err(e500)??;
        Ok((format!("/{}", join(dir, &name)), size))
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
