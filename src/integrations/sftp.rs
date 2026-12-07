//! Provider `sftp`: one folder (`path`, under the login folder) on an SFTP server, signing in with
//! a password or a private key. The host key is pinned (`hostKey`, `SHA256:...`): until the admin
//! sends the one the server shows, and whenever it differs, the connection ends after the key
//! exchange, before anything about the account is sent. Each tablet request opens its own
//! connection, and every path it names is resolved by the server and must stay in the folder.
use super::dav_remote::{bad, base, check, host_ok, join, remote_path, run_test, upstream};
use super::dav_remote::{TestCtx, TEST_BUDGET};
use super::ftp::{limit, other};
use super::{candidates, keep_secret, mime, spool, too_many_names, ByteStream, FileMeta, Folder};
use super::{Provider, TmpFile, UploadStream, R};
use crate::util::{e500, err_json, sha256_hex, uuid};
use crate::webdav::DavError::{Precondition as Unconfirmed, Tls as KeyMismatch};
use crate::webdav::{DavError, Res};
use crate::St;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::{http::StatusCode, response::IntoResponse, Json};
use futures::{future::BoxFuture, StreamExt};
use russh::client::{self, Handle};
use russh::keys::ssh_key::{Fingerprint, HashAlg, Kdf};
use russh::keys::PublicKeyOrCertificate as K;
use russh::keys::{decode_secret_key, Error as KeyError, PrivateKey, PrivateKeyWithHashAlg};
use russh_sftp::client::fs::{File, Metadata};
use russh_sftp::client::{error::Error as SftpError, SftpSession};
use russh_sftp::protocol::{OpenFlags, StatusCode as Fx};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::{future::Future, mem::take, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Every connect and request; below `TEST_BUDGET`, so a stalled step is reported as itself.
const IO: Duration = Duration::from_secs(5);
/// bcrypt rounds of a passphrase-protected key: OpenSSH makes 16 (`ssh-keygen -a`).
const MAX_ROUNDS: u32 = 256;
const ROUNDS: &str = "The private key's passphrase uses over 256 bcrypt rounds; re-protect it with fewer (ssh-keygen -p -a 100).";
const HOST: &str = "Enter the SFTP server's host name, and the port in its own field.";
const PIN: &str = "Enter the host key fingerprint as ssh-keygen -l shows it: SHA256:...";
const WRONG: &str = "The passphrase does not open the private key.";
const LOCKED: &str = "The private key is protected by a passphrase; enter it.";
const KEY: &str = "Paste the private key as the key file reads (OpenSSH format).";
/// A whole browse, or the start of a download (a deep browse is many listings).
const BUDGET: Duration = Duration::from_secs(30);
const WHO: &str = "SFTP server";

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    #[default]
    Password,
    Key,
}

/// Stored in `integrations.config`; the secrets never leave the server (see `ui`).
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Cfg {
    pub host: String,
    /// 0 in the form = 22.
    pub port: u16,
    pub user: String,
    pub auth: Auth,
    pub password: String,
    pub private_key: String,
    pub passphrase: String,
    /// `a/b` under the login folder; `""` = the login folder. `Path` as `Input` takes it.
    #[serde(alias = "Path")]
    pub path: String,
    /// Blank in the form keeps the pinned one for the same host and port (see `validate`).
    pub host_key: String,
    /// The private key needs `passphrase` (so a blank one was lost, see `secret_lost`).
    pub key_encrypted: bool,
    /// `private_key` opened by `parse`.
    #[serde(skip)]
    pub key: Option<Arc<PrivateKey>>,
}

pub fn ui(c: &Cfg) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_default();
    for f in ["password", "privateKey", "passphrase"] {
        v[format!("{f}Set")] = json!(v[f] != "");
        v.as_object_mut().map(|o| o.remove(f));
    }
    v["secretSet"] = v[["passwordSet", "privateKeySet"][c.auth as usize]].clone();
    v
}

/// `SHA256:...` in the form OpenSSH prints, or `None`.
fn pin(s: &str) -> Option<String> {
    let f: Fingerprint = s.trim().parse().ok()?;
    (f.algorithm() == HashAlg::Sha256).then(|| f.to_string())
}

/// The rules every stored config meets; a row read back must pass them again before use.
fn check_cfg(c: &Cfg) -> R<()> {
    if !host_ok(&c.host) || c.port == 0 {
        return Err(bad(HOST));
    }
    if c.user.is_empty() {
        return Err(bad("Enter the SFTP user name."));
    }
    if !c.path.is_empty() {
        remote_path(&c.path, "SFTP")?;
    }
    if !c.host_key.is_empty() && pin(&c.host_key).as_deref() != Some(&c.host_key) {
        return Err(bad(PIN));
    }
    Ok(())
}

/// The key and whether it needed the passphrase. Off the async threads, rounds capped: the key
/// file sets them. Fixed texts only.
async fn open_key(pem: String, pp: String) -> R<(PrivateKey, bool)> {
    let r = tokio::task::spawn_blocking(move || match decode_secret_key(&pem, None) {
        Ok(k) => Ok((k, false)),
        Err(KeyError::KeyIsEncrypted) if pp.is_empty() => Err(LOCKED),
        Err(KeyError::KeyIsEncrypted) => {
            let k = PrivateKey::from_openssh(pem.trim());
            let kdf = k.as_ref().map(PrivateKey::kdf);
            if matches!(kdf, Ok(Kdf::Bcrypt { rounds, .. }) if *rounds > MAX_ROUNDS) {
                return Err(ROUNDS);
            }
            let k = decode_secret_key(&pem, Some(&pp)).map_err(|_| WRONG)?;
            Ok((k, true))
        }
        Err(_) => Err(KEY),
    });
    r.await.map_err(e500)?.map_err(bad)
}

/// Form input → config, without any connection. A blank secret keeps `old`'s only for the same
/// host, port and user; a blank passphrase only along with the saved key, never a pasted one.
pub async fn parse(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let mut c: Cfg = serde_json::from_value(v.clone()).map_err(bad)?;
    c.host = c.host.trim().trim_matches(['[', ']']).into();
    c.port = if c.port == 0 { 22 } else { c.port };
    c.user = c.user.trim().into();
    c.path = c.path.trim().trim_matches('/').into();
    let k = c.host_key.trim();
    c.host_key = pin(k).unwrap_or_else(|| k.into());
    // the pin belongs to the server, not the account
    let same_server = old.filter(|o| (&o.host, o.port) == (&c.host, c.port));
    if let (true, Some(o)) = (c.host_key.is_empty(), same_server) {
        c.host_key = o.host_key.clone();
    }
    let ident = |c: &Cfg| (c.host.clone(), c.port, c.user.clone());
    let saved = |s: fn(&Cfg) -> &str| old.map(|o| (ident(o), s(o)));
    let [pw, pk, pp] = [&mut c.password, &mut c.private_key, &mut c.passphrase].map(take);
    match c.auth {
        Auth::Password => {
            let s = saved(|o| &o.password);
            c.password = keep_secret(pw, ident(&c), s, "Enter the password.")?;
        }
        Auth::Key => {
            let kept = pk.is_empty();
            let s = saved(|o| &o.private_key);
            c.private_key = keep_secret(pk, ident(&c), s, "Paste the private key.")?;
            // `keep_secret` kept the key, so `old` is the same server and user
            c.passphrase = match old {
                Some(o) if kept && pp.is_empty() => o.passphrase.clone(),
                _ => pp,
            };
        }
    }
    check_cfg(&c)?;
    if c.auth == Auth::Key {
        let (k, locked) = open_key(c.private_key.clone(), c.passphrase.clone()).await?;
        // a passphrase is stored only for a key that needs it, so a blank one there was lost
        if !locked {
            c.passphrase.clear();
        }
        (c.key, c.key_encrypted) = (Some(Arc::new(k)), locked);
    }
    Ok(c)
}

/// `parse`, then connect, sign in and open the folder. Nothing pinned: stops after the key
/// exchange. A failure answers 400 with the `hostKey` the server showed, for the admin to check.
pub async fn validate(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let c = parse(v, old).await?;
    let seen = Seen::default();
    let run = async {
        let mut h = connect(&c, &seen).await?;
        if c.host_key.is_empty() {
            close(h).await;
            return Err(Unconfirmed);
        }
        let s = sign_in(&mut h, &c).await;
        let r = async { folder(s.as_ref().map_err(Clone::clone)?, &c.path).await }.await;
        close(h).await;
        r.map(drop)
    };
    let r = tokio::time::timeout(TEST_BUDGET, run).await;
    let fp = get(&seen);
    let msg = match (r.unwrap_or(Err(DavError::Timeout)), &fp) {
        (Ok(()), _) => return Ok(c),
        (Err(KeyMismatch), Some(f)) => mismatch(&c.host_key, f),
        (Err(Unconfirmed), Some(f)) => mismatch("", f),
        (Err(e), _) => hint(&e, ""),
    };
    let v = json!({ "error": format!("SFTP sign-in failed: {msg}"), "hostKey": fp });
    Err((StatusCode::BAD_REQUEST, Json(v)).into_response())
}

/// Connection test for the admin form: host key, sign in, folder; with nothing pinned only the
/// host key, as for `validate`. `hostKey` in the result is the key the server showed.
pub async fn test(c: &Cfg) -> Value {
    let seen = Seen::default();
    let s = seen.clone();
    let ctx = TestCtx {
        who: "SFTP",
        secret: secret(c),
        hint,
    };
    let mut v = run_test(ctx, c, move |c, out| Box::pin(checks(c, s, out))).await;
    if let Some(f) = get(&seen) {
        v["hostKey"] = json!(f);
    }
    v
}

/// What the chosen `auth` types in, to scrub from messages.
fn secret(c: &Cfg) -> &str {
    [&c.password, &c.passphrase][c.auth as usize]
}

async fn checks(c: &Cfg, seen: Seen, out: &mut Vec<Value>) {
    let ck = |name: &str, r: Res<String>| check(secret(c), hint, name, r);
    let h = connect(c, &seen).await;
    let f = get(&seen).unwrap_or_default();
    let fail = |m: String| json!({"name": "Host key", "ok": false, "message": m});
    out.push(match &h {
        Err(KeyMismatch) => fail(mismatch(&c.host_key, &f)),
        Err(e) => ck("Host key", Err(e.clone())),
        Ok(_) if c.host_key.is_empty() => fail(mismatch("", &f)),
        Ok(_) => ck("Host key", Ok(format!("{f} (pinned)."))),
    });
    let Ok(mut h) = h else { return };
    if c.host_key.is_empty() {
        return close(h).await;
    }
    let s = sign_in(&mut h, c).await;
    let how = format!("Signed in as {} ({:?}).", c.user, c.auth);
    out.push(ck("Sign in", s.as_ref().map(|_| how).map_err(Clone::clone)));
    if let Ok(s) = &s {
        let r = folder(s, &c.path).await.map(|p| format!("Exists ({p})."));
        out.push(ck(&format!("Folder /{}", c.path), r));
    }
    close(h).await;
}

/// The host-key text: `pinned` is blank when none is pinned yet.
fn mismatch(pinned: &str, seen: &str) -> String {
    match pinned {
        "" => format!("The server's host key is {seen}. Check it against the server (ssh-keygen -lf on its host key) and enter it to continue; nothing was sent yet."),
        _ => format!("The server's host key is {seen}, not the pinned {pinned}; nothing was sent. If the server's key changed on purpose, enter the new fingerprint."),
    }
}

/// Fixed texts; transport details only go to the log.
fn hint(e: &DavError, _: &str) -> String {
    match e {
        DavError::Auth => "Wrong user name, password or key.",
        DavError::NotFound => "Folder not found on the SFTP server.",
        DavError::Forbidden => "The SFTP server denied access to the folder.",
        DavError::Timeout => "The SFTP server did not answer in time.",
        DavError::Unsupported => "No SSH algorithm in common, or no SFTP for this user.",
        e => {
            tracing::warn!("sftp: {e:?}");
            "Could not reach an SFTP server at this host and port, or it closed the connection."
        }
    }
    .into()
}

impl From<russh::Error> for DavError {
    fn from(e: russh::Error) -> Self {
        match e {
            russh::Error::UnknownKey => KeyMismatch,
            russh::Error::NoCommonAlgo { .. } => DavError::Unsupported,
            e => DavError::Other(e.to_string()),
        }
    }
}

impl From<SftpError> for DavError {
    fn from(e: SftpError) -> Self {
        match e {
            SftpError::Status(s) if matches!(s.status_code, Fx::NoSuchFile) => DavError::NotFound,
            SftpError::Status(s) if matches!(s.status_code, Fx::PermissionDenied) => {
                DavError::Forbidden
            }
            SftpError::Timeout => DavError::Timeout,
            e => DavError::Other(e.to_string()),
        }
    }
}

async fn io<T, E: Into<DavError>>(f: impl Future<Output = Result<T, E>>) -> Res<T> {
    let r = tokio::time::timeout(IO, f).await;
    r.map_err(|_| DavError::Timeout)?.map_err(Into::into)
}

/// The fingerprint of the host key the server showed, once it did.
type Seen = Arc<Mutex<Option<String>>>;

fn get(s: &Seen) -> Option<String> {
    s.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Accepts only the pinned host key (`.0`; any while none is pinned), noting the one shown.
struct Pin(String, Seen);

impl client::Handler for Pin {
    type Error = russh::Error;

    async fn check_server_key(&mut self, k: &K) -> Result<bool, Self::Error> {
        let data = match k {
            K::PublicKey { key, .. } => key.key_data(),
            K::Certificate(c) => c.public_key(),
        };
        let fp = data.fingerprint(HashAlg::Sha256).to_string();
        let ok = self.0.is_empty() || self.0 == fp;
        *self.1.lock().unwrap_or_else(|e| e.into_inner()) = Some(fp);
        Ok(ok)
    }
}

/// TCP and the SSH key exchange, the host key checked; nothing about the account is sent yet.
async fn connect(c: &Cfg, seen: &Seen) -> Res<Handle<Pin>> {
    let tcp = tokio::time::timeout(IO, TcpStream::connect((c.host.as_str(), c.port))).await;
    let tcp = tcp.map_err(|_| DavError::Timeout)?;
    let tcp = tcp.map_err(|e| DavError::Other(e.to_string()))?;
    let pin = Pin(c.host_key.clone(), seen.clone());
    io(client::connect_stream(Arc::default(), tcp, pin)).await
}

/// Signs in on `h` and starts SFTP.
async fn sign_in(h: &mut Handle<Pin>, c: &Cfg) -> Res<SftpSession> {
    let r = match &c.key {
        None => io(h.authenticate_password(&c.user, &c.password)).await?,
        Some(k) => {
            // RSA: SHA-512 unless the server names SHA-256; never SHA-1 (`None`, `ssh-rsa`), even
            // when that is all it lists. `new` drops the hash for other key types
            let hash = io(h.best_supported_rsa_hash()).await?.flatten();
            let hash = hash.unwrap_or(HashAlg::Sha512);
            let k = PrivateKeyWithHashAlg::new(k.clone(), Some(hash));
            io(h.authenticate_publickey(&c.user, k)).await?
        }
    };
    if !r.success() {
        return Err(DavError::Auth);
    }
    // the account signed in, so a refusal here means no SFTP for it
    let no_sftp = |e: DavError| match e {
        DavError::Timeout => e,
        _ => DavError::Unsupported,
    };
    let ch = io(h.channel_open_session()).await.map_err(no_sftp)?;
    io(ch.request_subsystem(true, "sftp"))
        .await
        .map_err(no_sftp)?;
    let s = io(SftpSession::new(ch.into_stream()))
        .await
        .map_err(no_sftp)?;
    s.set_timeout(IO.as_secs());
    Ok(s)
}

/// The folder as the server resolves it (symlinks too); it must be a folder.
async fn folder(s: &SftpSession, path: &str) -> Res<String> {
    let real: String = io(s.canonicalize(if path.is_empty() { "." } else { path })).await?;
    let m: russh_sftp::client::fs::Metadata = io(s.metadata(real.as_str())).await?;
    if !m.is_dir() {
        return Err(DavError::NotFound);
    }
    Ok(real)
}

/// Ends the session on every path: some servers count an abrupt disconnect against the user.
async fn close(h: Handle<Pin>) {
    let r = h
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    r.unwrap_or_else(|e| tracing::debug!("sftp: disconnect: {e:?}"));
}

/// Like `upstream`, but a changed host key is named as such.
fn up(e: DavError) -> axum::response::Response {
    match e {
        KeyMismatch => err_json(502, "SFTP server host key changed; confirm the new one"),
        e => upstream(WHO, e),
    }
}

/// `f` within `BUDGET`, its error as the tablet's response.
async fn timed<T>(f: impl Future<Output = Res<T>>) -> R<T> {
    match tokio::time::timeout(BUDGET, f).await {
        Ok(r) => r.map_err(up),
        Err(_) => Err(err_json(504, format!("{WHO} did not answer in time"))),
    }
}

/// One signed-in connection; `root` is the configured folder as the server resolves it. Dropped on
/// any path (done, error, timeout, tablet gone), it still ends the session politely (see `close`).
struct Session {
    h: Option<Handle<Pin>>,
    s: SftpSession,
    root: String,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let (Some(h), Ok(rt)) = (self.h.take(), tokio::runtime::Handle::try_current()) {
            rt.spawn(close(h));
        }
    }
}

impl Session {
    /// `c` has a pinned host key (`Sftp::new`) and its private key opened (`Sftp::cfg`).
    async fn open(c: &Cfg) -> Res<Session> {
        let mut h = connect(c, &Seen::default()).await?;
        let s = match sign_in(&mut h, c).await {
            Ok(s) => s,
            Err(e) => {
                close(h).await;
                return Err(e);
            }
        };
        let (h, root) = (Some(h), String::new());
        let mut s = Session { h, s, root };
        s.root = folder(&s.s, &c.path).await?;
        Ok(s)
    }

    /// `rel` as the server resolves it (symlinks too) and what is there. NotFound unless that is
    /// inside the folder and, like the listing, names no dot file or folder on either side: a link
    /// cannot lead out of the folder or to a hidden file.
    async fn real(&self, rel: &str) -> Res<(String, Metadata)> {
        let root = self.root.trim_end_matches('/');
        let dot = |p: &str| p.split('/').any(|x| x.starts_with('.'));
        if dot(rel) {
            return Err(DavError::NotFound);
        }
        let real: String = io(self.s.canonicalize(format!("{root}/{rel}"))).await?;
        let inside = real.strip_prefix(root);
        if !matches!(inside, Some(r) if (r.is_empty() || r.starts_with('/')) && !dot(r)) {
            return Err(DavError::NotFound);
        }
        let m = io(self.s.metadata(real.as_str())).await?;
        Ok((real, m))
    }

    /// A PDF/EPUB file, by its own name and the one it resolves to (the listing shows no other).
    async fn file(&self, rel: &str) -> Res<(String, Metadata)> {
        match self.real(rel).await? {
            (p, m) if m.is_regular() && mime(base(rel)).and(mime(base(&p))).is_some() => Ok((p, m)),
            _ => Err(DavError::NotFound),
        }
    }

    /// Folder `rel` (resolved: `dir`) and `depth` levels below it; only PDF/EPUB files, no dot
    /// files. Only links cost extra requests: one counts as what it leads to, if that is inside.
    fn node(&self, rel: String, dir: String, depth: u32) -> BoxFuture<'_, Res<Folder>> {
        Box::pin(async move {
            let mut v: Vec<_> = io(self.s.read_dir(dir.as_str())).await?.collect();
            v.retain(|x| !x.file_name().starts_with('.') && !x.file_name().contains('/'));
            v.sort_by_key(|x| x.file_name());
            let mut out = Folder::new(&format!("/{rel}"), base(&rel));
            for x in v {
                let (name, p) = (x.file_name(), join(&rel, &x.file_name()));
                let (real, m) = match x.file_type().is_symlink() {
                    false => (
                        format!("{}/{name}", dir.trim_end_matches('/')),
                        x.metadata(),
                    ),
                    true => match self.real(&p).await {
                        Ok(r) => r,
                        Err(DavError::NotFound) => continue,
                        Err(e) => return Err(e),
                    },
                };
                if m.is_regular() && mime(&name).is_some() {
                    out.files.push(meta(&p, &m));
                } else if m.is_dir() && depth > 1 {
                    match self.node(p, real, depth - 1).await {
                        Ok(f) => out.folders.push(f),
                        Err(DavError::NotFound) => {}
                        Err(e) => return Err(e),
                    }
                } else if m.is_dir() {
                    out.folders.push(Folder::new(&format!("/{p}"), &name));
                }
            }
            Ok(out)
        })
    }

    /// Creates the first free candidate name in `dir` and writes `tmp` to it; `None` when every
    /// name is taken. `made` names the path before the open is sent (`.1`: the open answered), so
    /// the caller can clean up after any failure, a timeout included (see `unmake`).
    async fn place(
        &self,
        tmp: &std::path::Path,
        (dir, stem, ext): (&str, &str, &str),
        made: &mut Option<(String, bool)>,
    ) -> Res<Option<String>> {
        // the caller sends `safe_name` stems; checked here too, so no caller can leave the folder
        let odd = |x: &str| x.is_empty() || x.starts_with('.') || x.contains(['/', '\0']);
        if odd(stem) || odd(ext) {
            return Err(DavError::NotFound);
        }
        let (dir, m) = self.real(dir).await?;
        if !m.is_dir() {
            return Err(DavError::NotFound);
        }
        // CREATE|EXCL: the server creates the file only where nothing is, a link included, in
        // one step, so nothing is ever overwritten and no other writer can slip in between
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        for name in candidates(stem, ext) {
            let p = format!("{}/{name}", dir.trim_end_matches('/'));
            // SFTP v3 has no "exists" status: a name counts as taken only if something is there
            let taken = || io(self.s.symlink_metadata(p.as_str()));
            match taken().await {
                Ok(_) => continue,
                Err(DavError::NotFound) => {}
                Err(e) => return Err(e),
            }
            *made = Some((p.clone(), false));
            let mut f = match io(self.s.open_with_flags(p.as_str(), flags)).await {
                Ok(f) => f,
                // the server may have created it: the caller checks
                Err(DavError::Timeout) => return Err(DavError::Timeout),
                Err(e) => {
                    *made = None;
                    match taken().await {
                        Ok(_) => continue,
                        Err(l) => {
                            tracing::debug!("{WHO}: lstat {p}: {l:?}");
                            return Err(e);
                        }
                    }
                }
            };
            *made = Some((p, true));
            if let Err(e) = copy(tmp, &mut f).await {
                // closed before the caller removes it: some servers cannot delete an open file
                let r = io(async { f.shutdown().await.map_err(wrote) }).await;
                r.unwrap_or_else(|c| tracing::debug!("{WHO}: close: {c:?}"));
                return Err(e);
            }
            return Ok(Some(name));
        }
        Ok(None)
    }
}

/// `tmp` into `f`, which is closed at the end. russh_sftp sends writes without waiting for each
/// answer, so a slow link is not held to one chunk per round trip.
async fn copy(tmp: &std::path::Path, f: &mut File) -> Res<()> {
    let mut src = tokio::fs::File::open(tmp).await.map_err(other)?;
    let mut buf = vec![0; 64 << 10];
    loop {
        let n = src.read(&mut buf).await.map_err(other)?;
        if n == 0 {
            break;
        }
        io(async { f.write_all(&buf[..n]).await.map_err(wrote) }).await?;
    }
    io(async { f.shutdown().await.map_err(wrote) }).await
}

/// A failed write: russh_sftp keeps only the message of the server's error status, so that counts
/// as refused (permissions, quota, disk full); a lost connection or timeout stays what it is.
fn wrote(e: std::io::Error) -> DavError {
    match e.into_inner().map(|x| x.downcast::<SftpError>()) {
        Some(Ok(e)) => (*e).into(),
        _ => DavError::Forbidden,
    }
}

/// Removes what a failed upload left at `p`: the file it created, or (`ours` false: the open got
/// no answer) an empty file there, where nothing was just before the open.
async fn unmake(s: &Session, p: &str, ours: bool) {
    if !ours
        && !matches!(io(s.s.symlink_metadata(p)).await, Ok(m) if m.is_regular() && m.is_empty())
    {
        return;
    }
    // a write handle dropped by a timeout is closed in the background: a second try for servers
    // that cannot delete an open file
    for wait in [0, 500] {
        tokio::time::sleep(Duration::from_millis(wait)).await;
        match io(s.s.remove_file(p)).await {
            Ok(()) => return,
            Err(e) => tracing::warn!("{WHO}: removing {p}: {e:?}"),
        }
    }
}

fn meta(p: &str, m: &Metadata) -> FileMeta {
    FileMeta {
        rel: format!("/{p}"),
        name: base(p).into(),
        size: m.len(),
        modified: m.mtime.map_or(0, i64::from),
    }
}

/// The download body; it owns the session (ended when the stream is dropped). Each read gets
/// `IO`, the whole transfer `limit(size)`.
fn body(s: Session, f: File, size: u64) -> ByteStream {
    let end = tokio::time::Instant::now() + limit(size);
    let st = futures::stream::try_unfold(Some((s, f)), move |state| async move {
        let Some((s, mut f)) = state else {
            return Ok(None);
        };
        let mut buf = vec![0; 64 << 10];
        let wait = end.min(tokio::time::Instant::now() + IO);
        let r = tokio::time::timeout_at(wait, f.read(&mut buf)).await;
        let n = match r.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))? {
            0 => return Ok(None),
            n => n,
        };
        buf.truncate(n);
        Ok(Some((Bytes::from(buf), Some((s, f)))))
    });
    st.boxed()
}

/// Opened private keys by a hash of key and passphrase: the bcrypt rounds run once per key, not
/// on every tablet request. Cleared whole when it fills up (keys replaced many times).
fn keys() -> MutexGuard<'static, HashMap<String, Arc<PrivateKey>>> {
    static K: OnceLock<Mutex<HashMap<String, Arc<PrivateKey>>>> = OnceLock::new();
    let m = K.get_or_init(Mutex::default);
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The server side of an upload: the folder must be inside the configured one (else 404). A file
/// this upload created is removed again after any failure, a timeout included.
async fn store(c: &Cfg, tmp: &TmpFile, size: u64, names: (&str, &str, &str)) -> R<String> {
    let s = Session::open(c).await.map_err(up)?;
    let mut made = None;
    let r = tokio::time::timeout(limit(size), s.place(&tmp.0, names, &mut made)).await;
    let r = r.unwrap_or(Err(DavError::Timeout));
    if let (Err(_), Some((p, ours))) = (&r, &made) {
        unmake(&s, p, *ours).await;
    }
    r.map_err(up)?.ok_or_else(too_many_names)
}

pub struct Sftp {
    c: Cfg,
    tmp: std::path::PathBuf,
}

impl Sftp {
    /// The stored row passes `check_cfg` again and must have a pinned host key: without one, any
    /// server would be accepted.
    pub fn new(st: &St, cfg: &Value) -> R<Self> {
        let c: Cfg = serde_json::from_value(cfg.clone()).map_err(e500)?;
        check_cfg(&c)?;
        if c.host_key.is_empty() {
            return Err(bad(PIN));
        }
        let tmp = st.cfg.datadir.join("tmp");
        Ok(Sftp { c, tmp })
    }

    /// The config with its private key opened (stored as text only).
    async fn cfg(&self) -> R<Cfg> {
        let mut c = self.c.clone();
        if c.auth == Auth::Key {
            let id = sha256_hex(format!("{}\0{}", c.private_key, c.passphrase).as_bytes());
            let hit = keys().get(&id).cloned();
            let (pk, pp) = (take(&mut c.private_key), take(&mut c.passphrase));
            let k = match hit {
                Some(k) => k,
                None => open_key(pk, pp).await?.0.into(),
            };
            let mut m = keys();
            if m.len() >= 64 {
                m.clear();
            }
            m.insert(id, Arc::clone(&k));
            c.key = Some(k);
        }
        Ok(c)
    }
}

#[async_trait]
impl Provider for Sftp {
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder> {
        let c = self.cfg().await?;
        timed(async {
            let s = Session::open(&c).await?;
            match s.real(rel).await? {
                (dir, m) if m.is_dir() => s.node(rel.into(), dir, depth.max(1)).await,
                _ => Err(DavError::NotFound),
            }
        })
        .await
    }

    async fn meta(&self, rel: &str) -> R<FileMeta> {
        let c = self.cfg().await?;
        let m = timed(async { Session::open(&c).await?.file(rel).await });
        Ok(meta(rel, &m.await?.1))
    }

    /// The length is left unknown (chunked): the file may change between stat and read.
    async fn open(&self, rel: &str) -> R<(Option<u64>, ByteStream)> {
        let c = self.cfg().await?;
        let (s, f, size) = timed(async {
            let s = Session::open(&c).await?;
            let (p, m) = s.file(rel).await?;
            // checked, then opened by name: only someone changing the server's folder at this
            // very moment could swap in a link between the two (SFTP v3 cannot open by handle)
            let f = io(s.s.open(p)).await?;
            Ok((s, f, m.len()))
        })
        .await?;
        Ok((None, body(s, f, size)))
    }

    async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)> {
        let c = self.cfg().await?;
        // spooled before connecting: the session could idle out while the tablet sends
        std::fs::create_dir_all(&self.tmp).map_err(e500)?;
        let tmp = TmpFile(self.tmp.join(format!("sftp-upload-{}.tmp", uuid())));
        let size = spool(&tmp.0, body, false).await?;
        // its own task, which owns the spool file: a tablet that disconnects drops this future,
        // and a half-written file on the server must still be removed
        let (d, n, e) = (dir.to_string(), stem.to_string(), ext.to_string());
        let task = tokio::spawn(async move { store(&c, &tmp, size, (&d, &n, &e)).await });
        let name = task.await.map_err(e500)??;
        Ok((format!("/{}", join(dir, &name)), size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sftp_fake::keygen;

    async fn err(r: R<Cfg>) -> String {
        let b = axum::body::to_bytes(r.err().unwrap().into_body(), 1 << 16).await;
        let v: Value = serde_json::from_slice(&b.unwrap()).unwrap();
        v["error"].as_str().unwrap().into()
    }

    #[tokio::test]
    async fn keys() {
        let open = |k: String, pp: &str| {
            let v =
                json!({"host": "h", "user": "u", "auth": "key", "privateKey": k, "passphrase": pp});
            async move { parse(&v, None).await }
        };
        let ec = keygen("ecdsa", "pp", "16");
        assert_eq!(err(open(ec.clone(), "").await).await, LOCKED);
        assert_eq!(err(open(ec, "no").await).await, WRONG);
        let slow = keygen("ed25519", "pp", "300");
        assert_eq!(err(open(slow, "pp").await).await, ROUNDS);
        assert_eq!(err(open("x".into(), "").await).await, KEY);
        for t in ["ed25519", "rsa", "ecdsa"] {
            let c = open(keygen(t, "", "16"), "unused").await.unwrap();
            let ok = c.key.is_some() && !c.key_encrypted && c.passphrase.is_empty();
            assert!(ok, "{t}");
        }
        let c = open(keygen("ed25519", "pp", "16"), "pp").await.unwrap();
        assert!(c.key.is_some() && c.key_encrypted);
        let v = ui(&c);
        assert!(v["secretSet"] == true && v["passwordSet"] == false && v["passphraseSet"] == true);
        assert!(v.get("privateKey").is_none() && v.get("passphrase").is_none());
        // key auth's test scrubs the passphrase, not the blank password: texts stay intact
        let (host, port) = ("127.0.0.1".into(), 1);
        let r = test(&Cfg { host, port, ..c }).await;
        let m = r["checks"][0]["message"].as_str().unwrap();
        assert!(
            m.starts_with("Could not reach an SFTP server at this host"),
            "{r}"
        );
    }
}
