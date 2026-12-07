//! Provider `sftp`: one folder (`path`, under the login folder) on an SFTP server, signing in with
//! a password or a private key. The server's host key is pinned (`hostKey`, `SHA256:...` as
//! OpenSSH prints it): save and test show the one the server presents and go no further until the
//! admin sends it back; after that any other key ends the connection at the key exchange, before
//! the user name or a secret is sent. Changing the pin takes the admin sending the new one.
//! Tablet file access answers 501 for now.
use super::dav_remote::host_ok;
use super::dav_remote::{bad, check, remote_path, run_test, TestCtx, TEST_BUDGET};
use super::{keep_secret, R};
use crate::util::e500;
use crate::webdav::DavError::{Precondition as Unconfirmed, Tls as KeyMismatch};
use crate::webdav::{DavError, Res};
use axum::{http::StatusCode, response::IntoResponse, Json};
use russh::client::{self, Handle};
use russh::keys::ssh_key::{Fingerprint, HashAlg, Kdf};
use russh::keys::PublicKeyOrCertificate as K;
use russh::keys::{decode_secret_key, Error as KeyError, PrivateKey, PrivateKeyWithHashAlg};
use russh_sftp::client::{error::Error as SftpError, SftpSession};
use russh_sftp::protocol::StatusCode as Fx;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{future::Future, mem::take, sync::Arc, sync::Mutex, time::Duration};
use tokio::net::TcpStream;

/// Every connect and request gets this long, less than `TEST_BUDGET` for the whole, so a
/// stalled step is reported as that step.
const IO: Duration = Duration::from_secs(5);
/// bcrypt rounds of a passphrase-protected key: OpenSSH makes 16 (`ssh-keygen -a`).
const MAX_ROUNDS: u32 = 256;
const ROUNDS: &str = "The private key's passphrase uses over 256 bcrypt rounds; re-protect it with fewer (ssh-keygen -p -a 100).";
const HOST: &str = "Enter the SFTP server's host name, and the port in its own field.";
const PIN: &str = "Enter the host key fingerprint as ssh-keygen -l shows it: SHA256:...";
const WRONG: &str = "The passphrase does not open the private key.";
const LOCKED: &str = "The private key is protected by a passphrase; enter it.";
const KEY: &str =
    "Paste the private key as the key file reads, e.g. ~/.ssh/id_ed25519 (OpenSSH format).";

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    #[default]
    Password,
    Key,
}

/// Stored in `integrations.config`. `password`, `privateKey` and `passphrase` never leave the
/// server (see `ui`); only the secrets `auth` uses are stored.
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Cfg {
    pub host: String,
    /// 0 in the form = 22.
    pub port: u16,
    pub user: String,
    pub auth: Auth,
    pub password: String,
    /// Pasted, as the key file reads (OpenSSH, or PEM/PKCS#8).
    pub private_key: String,
    pub passphrase: String,
    /// `a/b` under the login folder; `""` = the login folder. `Path` as `Input` takes it.
    #[serde(alias = "Path")]
    pub path: String,
    /// Blank in the form keeps the pinned one for the same host and port; else the admin must
    /// send the one the server shows (see `validate`).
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
    // the secret `auth` signs in with, like the other providers' `secretSet`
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

/// The private key, opened with the passphrase, and whether it needed one. Off the async
/// threads: the key file sets the bcrypt rounds, so those are capped too. Fixed texts only.
async fn open_key(pem: String, pp: String) -> R<(PrivateKey, bool)> {
    let r = tokio::task::spawn_blocking(move || match decode_secret_key(&pem, None) {
        Ok(k) => Ok((k, false)),
        Err(KeyError::KeyIsEncrypted) if pp.is_empty() => Err(LOCKED),
        Err(KeyError::KeyIsEncrypted) => {
            let k = PrivateKey::from_openssh(pem.trim());
            if let Ok(Kdf::Bcrypt { rounds, .. }) = k.as_ref().map(PrivateKey::kdf) {
                if *rounds > MAX_ROUNDS {
                    return Err(ROUNDS);
                }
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
    if c.port == 0 {
        c.port = 22;
    }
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
    let pw = take(&mut c.password);
    let pk = take(&mut c.private_key);
    let pp = take(&mut c.passphrase);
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

/// `parse`, then connect, sign in and open the folder, so a wrong secret or folder fails at save.
/// Nothing pinned yet: stops after the key exchange, before anything about the account is sent,
/// and answers 400 with `hostKey` for the admin to check and send back. Every failure carries the
/// `hostKey` the server showed (if it got that far).
pub async fn validate(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let c = parse(v, old).await?;
    let seen = Seen::default();
    let run = async {
        let mut h = connect(&c, &seen).await?;
        if c.host_key.is_empty() {
            close(h, None).await;
            return Err(Unconfirmed);
        }
        let s = sign_in(&mut h, &c).await;
        let r = match &s {
            Ok(s) => folder(s, &c.path).await.map(drop),
            Err(e) => Err(e.clone()),
        };
        close(h, s.ok()).await;
        r
    };
    let r = tokio::time::timeout(TEST_BUDGET, run).await;
    let fp = get(&seen);
    let msg = match (r.unwrap_or(Err(DavError::Timeout)), &fp) {
        (Ok(()), _) => return Ok(c),
        (Err(KeyMismatch), Some(f)) => mismatch(&c.host_key, f),
        (Err(Unconfirmed), Some(f)) => unconfirmed(f),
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

/// The secret the chosen `auth` types in, to scrub from messages (a key is never echoed).
fn secret(c: &Cfg) -> &str {
    match c.auth {
        Auth::Password => &c.password,
        Auth::Key => &c.passphrase,
    }
}

async fn checks(c: &Cfg, seen: Seen, out: &mut Vec<Value>) {
    let ck = |name: &str, r: Res<String>| check(secret(c), hint, name, r);
    let h = connect(c, &seen).await;
    let f = get(&seen).unwrap_or_default();
    let fail = |m: String| json!({"name": "Host key", "ok": false, "message": m});
    out.push(match &h {
        Err(KeyMismatch) => fail(mismatch(&c.host_key, &f)),
        Err(e) => ck("Host key", Err(e.clone())),
        Ok(_) if c.host_key.is_empty() => fail(unconfirmed(&f)),
        Ok(_) => ck("Host key", Ok(format!("{f} (pinned)."))),
    });
    let Ok(mut h) = h else { return };
    if c.host_key.is_empty() {
        return close(h, None).await;
    }
    let s = sign_in(&mut h, c).await;
    let how = format!("Signed in as {} ({:?}).", c.user, c.auth);
    out.push(ck("Sign in", s.as_ref().map(|_| how).map_err(Clone::clone)));
    if let Ok(s) = &s {
        let r = folder(s, &c.path).await.map(|p| format!("Exists ({p})."));
        out.push(ck(&format!("Folder /{}", c.path), r));
    }
    close(h, s.ok()).await;
}

fn mismatch(pinned: &str, seen: &str) -> String {
    format!("The server's host key is {seen}, not the pinned {pinned}; nothing was sent. If the server's key changed on purpose, enter the new fingerprint.")
}

fn unconfirmed(seen: &str) -> String {
    format!("The server's host key is {seen}. Check it against the server (ssh-keygen -lf on its host key) and enter it to continue; nothing was sent yet.")
}

/// Fixed texts; transport details only go to the log.
fn hint(e: &DavError, _: &str) -> String {
    match e {
        DavError::Auth => "Wrong user name, password or key.",
        DavError::NotFound => "Folder not found on the SFTP server.",
        DavError::Forbidden => "The SFTP server denied access to the folder.",
        KeyMismatch => "The server's host key is not the pinned one; nothing was sent.",
        DavError::Timeout => "The SFTP server did not answer in time.",
        DavError::Unsupported => {
            "The SFTP server shares no SSH algorithm with rmshelf, or offers no SFTP to this user."
        }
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
            // `Pin::check_server_key` said no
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

/// Ends the session on every path (some servers count an abrupt disconnect against the user's
/// connection limit); the outcome is decided, so a failure here only goes to the log.
async fn close(h: Handle<Pin>, s: Option<SftpSession>) {
    if let Some(s) = s {
        let r = s.close().await;
        r.unwrap_or_else(|e| tracing::debug!("sftp: close: {e:?}"));
    }
    let bye = russh::Disconnect::ByApplication;
    let r = h.disconnect(bye, "", "en").await;
    r.unwrap_or_else(|e| tracing::debug!("sftp: disconnect: {e:?}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client::Handler;

    /// A fresh OpenSSH key of type `t`, protected by `pass` unless empty: none is checked in.
    fn keygen(t: &str, pass: &str) -> String {
        keygen_rounds(t, pass, "16")
    }

    fn keygen_rounds(t: &str, pass: &str, rounds: &str) -> String {
        let d = std::env::temp_dir().join(format!("rmshelf-key-{}", crate::util::uuid()));
        std::fs::create_dir_all(&d).unwrap();
        let f = format!("{}/k", d.display());
        let a = ["-q", "-t", t, "-a", rounds, "-N", pass, "-C", "", "-f", &f];
        assert!(std::process::Command::new("ssh-keygen")
            .args(a)
            .status()
            .unwrap()
            .success());
        let k = std::fs::read_to_string(&f).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        k
    }

    async fn err(r: R<Cfg>) -> String {
        let b = axum::body::to_bytes(r.err().unwrap().into_body(), 1 << 16).await;
        let v: Value = serde_json::from_slice(&b.unwrap()).unwrap();
        v["error"].as_str().unwrap().into()
    }

    fn form(auth: &str, pw: &str, key: &str, pp: &str) -> Value {
        json!({"host": "h", "user": "u", "auth": auth, "password": pw, "privateKey": key,
               "passphrase": pp})
    }

    #[tokio::test]
    async fn keys_and_kept_secrets() {
        let locked = |pp| async move {
            let k = keygen("ecdsa", "pp");
            err(parse(&form("key", "", &k, pp), None).await).await
        };
        assert_eq!(locked("").await, LOCKED);
        assert_eq!(locked("no").await, WRONG);
        assert_eq!(err(parse(&form("key", "", "x", ""), None).await).await, KEY);
        for t in ["ed25519", "rsa", "ecdsa"] {
            let c = parse(&form("key", "", &keygen(t, ""), "unused"), None).await;
            let c = c.unwrap();
            // a key without a passphrase stores none, so a blank one is never "lost"
            assert_eq!(
                (c.key.is_some(), c.key_encrypted, &*c.passphrase),
                (true, false, "")
            );
        }
        let slow = keygen_rounds("ed25519", "pp", "300");
        let r = parse(&form("key", "", &slow, "pp"), None).await;
        assert_eq!(err(r).await, ROUNDS);
        let old = parse(&form("key", "", &keygen("ed25519", "pp"), "pp"), None).await;
        let old = old.unwrap();
        assert!(old.key_encrypted);
        // blank key and passphrase: both kept, for the same host, port and user only
        let c = parse(&form("key", "", "", ""), Some(&old)).await.unwrap();
        assert_eq!((&c.private_key, &*c.passphrase), (&old.private_key, "pp"));
        let mut other = form("key", "", "", "");
        other["user"] = json!("x");
        let r = parse(&other, Some(&old)).await;
        assert_eq!(err(r).await, "Paste the private key.");
        // a newly pasted key never gets the saved passphrase; password auth stores no key
        let new = form("key", "", &keygen("ed25519", "pp"), "");
        assert_eq!(err(parse(&new, Some(&old)).await).await, LOCKED);
        let c = parse(&form("password", "pw", "", ""), Some(&old)).await;
        let c = c.unwrap();
        assert_eq!((&*c.private_key, &*c.passphrase), ("", ""));
        let v = ui(&old);
        assert!(v["secretSet"] == true && v["passwordSet"] == false);
        assert!(v.get("privateKey").is_none() && v.get("passphrase").is_none());
    }

    #[tokio::test]
    async fn host_key_pin() {
        let k = decode_secret_key(&keygen("ed25519", ""), None).unwrap();
        let fp = k.public_key().fingerprint(HashAlg::Sha256).to_string();
        let shown = K::from(&PrivateKeyWithHashAlg::new(Arc::new(k), None));
        // any key while none is pinned, else only the pinned one; the shown one is noted
        for (want, ok) in [("", true), (fp.as_str(), true), ("SHA256:other", false)] {
            let mut p = Pin(want.into(), Seen::default());
            assert_eq!(p.check_server_key(&shown).await.unwrap(), ok, "{want}");
            assert_eq!(get(&p.1).as_ref(), Some(&fp));
        }
        // a blank pin keeps the saved one for the same host and port only; typed ones are SHA256
        let mut old = parse(&form("password", "pw", "", ""), None).await.unwrap();
        old.host_key = fp.clone();
        let c = parse(&form("password", "", "", ""), Some(&old)).await;
        assert_eq!(c.unwrap().host_key, fp);
        let mut moved = form("password", "pw", "", "");
        moved["port"] = json!(2222);
        assert_eq!(parse(&moved, Some(&old)).await.unwrap().host_key, "");
        moved["hostKey"] = json!(format!(" {fp} "));
        assert_eq!(parse(&moved, Some(&old)).await.unwrap().host_key, fp);
        moved["hostKey"] = json!("MD5:00:11");
        assert!(err(parse(&moved, None).await).await.contains("SHA256:..."));
    }

    /// Key auth's test scrubs the passphrase, not the empty password, and keeps texts intact.
    #[tokio::test]
    async fn key_auth_test_messages() {
        let mut v = form("key", "", &keygen("ed25519", "pp"), "pp");
        (v["host"], v["port"]) = (json!("127.0.0.1"), json!(1));
        let r = test(&parse(&v, None).await.unwrap()).await;
        let want =
            "Could not reach an SFTP server at this host and port, or it closed the connection.";
        assert_eq!(r["checks"][0]["message"], want, "{r}");
        assert_eq!((&r["ok"], r.get("hostKey")), (&json!(false), None));
    }
}
