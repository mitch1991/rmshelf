//! EXPERIMENTAL scaffold: blob encryption at rest with XChaCha20-Poly1305.
//! Not wired into blob reads/writes yet; a later step wraps the BlobBackend with it.
//! `BLOB_ENCRYPTION=none|xchacha20` (default none). Key: DATADIR/.blob_key (32 random bytes, hex, mode 0600).
//! Format: 24-byte random nonce || ciphertext+tag.
//! Also seals integration secrets (`seal`/`open`), always on, with its own key
//! DATADIR/.secrets_key: losing that file makes every saved integration secret unreadable.
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::path::Path;

pub type Key = [u8; 32];

/// The key when `BLOB_ENCRYPTION=xchacha20`, created on first use. `None` = encryption off.
pub fn key_from_env(datadir: &Path) -> std::io::Result<Option<Key>> {
    match std::env::var("BLOB_ENCRYPTION")
        .unwrap_or_default()
        .as_str()
    {
        "" | "none" => Ok(None),
        "xchacha20" => load_or_create(&datadir.join(".blob_key")).map(Some),
        v => Err(std::io::Error::other(format!(
            "BLOB_ENCRYPTION={v}: use none or xchacha20"
        ))),
    }
}

/// The key integration secrets are sealed with, created on first start.
pub fn secrets_key(datadir: &Path) -> std::io::Result<Key> {
    load_or_create(&datadir.join(".secrets_key"))
}

/// Marks a sealed value; the version leaves room for another cipher or key later.
const SEALED: &str = "enc:v1:";

pub fn is_sealed(v: &str) -> bool {
    v.starts_with(SEALED)
}

/// `secret` → `enc:v1:` + base64(nonce || ciphertext+tag). `aad` (e.g. `"<integration>:<field>"`)
/// binds it to its place: copied into another row or field, it no longer opens.
pub fn seal(key: &Key, aad: &str, secret: &str) -> String {
    let nonce: [u8; 24] = rand::random();
    let mut b = nonce.to_vec();
    let msg = Payload {
        msg: secret.as_bytes(),
        aad: aad.as_bytes(),
    };
    let c = XChaCha20Poly1305::new(key.into()).encrypt(XNonce::from_slice(&nonce), msg);
    b.extend(c.expect("encrypt"));
    format!(
        "{SEALED}{}",
        base64::engine::general_purpose::STANDARD.encode(b)
    )
}

/// A `seal`ed value back; `None` when it is not one, tampered, sealed with another key or `aad`.
pub fn open(key: &Key, aad: &str, v: &str) -> Option<String> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(v.strip_prefix(SEALED)?)
        .ok()?;
    if b.len() < 24 {
        return None;
    }
    let (n, ct) = b.split_at(24);
    let msg = Payload {
        msg: ct,
        aad: aad.as_bytes(),
    };
    let p = XChaCha20Poly1305::new(key.into()).decrypt(XNonce::from_slice(n), msg);
    String::from_utf8(p.ok()?).ok()
}

/// The key in `p`, or a new one. A new key is written to a temp file, synced, then linked into
/// place, so a crash never leaves a short key file (which would fail every later start), and of
/// two concurrent starts the second reads the first one's key.
fn load_or_create(p: &Path) -> std::io::Result<Key> {
    let bad = || std::io::Error::other(format!("{} must be 32 bytes of hex", p.display()));
    if let Ok(s) = std::fs::read_to_string(p) {
        let b = hex::decode(s.trim()).map_err(|_| bad())?;
        return b.try_into().map_err(|_| bad());
    }
    let k: Key = rand::random();
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(format!(".tmp-{:x}", rand::random::<u64>()));
    let tmp = std::path::PathBuf::from(tmp);
    let made = (|| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        std::io::Write::write_all(&mut f, hex::encode(k).as_bytes())?;
        f.sync_all()?;
        std::fs::hard_link(&tmp, p)
    })();
    if let Err(e) = std::fs::remove_file(&tmp) {
        tracing::warn!("cannot remove {}: {e}", tmp.display());
    }
    match made {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_or_create(p),
        Err(e) => Err(e),
        Ok(()) => {
            #[cfg(unix)]
            if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::File::open(d)?.sync_all()?;
            }
            Ok(k)
        }
    }
}

pub fn encrypt(key: &Key, plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; 24] = rand::random();
    let mut out = nonce.to_vec();
    out.extend(
        XChaCha20Poly1305::new(key.into())
            .encrypt(XNonce::from_slice(&nonce), plain)
            .expect("encrypt"),
    );
    out
}

/// `None` when the data is short, tampered or made with another key.
pub fn decrypt(key: &Key, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 24 {
        return None;
    }
    let (n, ct) = data.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(n), ct)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let k: Key = rand::random();
        let c = encrypt(&k, b"hello blob");
        assert_eq!(decrypt(&k, &c).unwrap(), b"hello blob");
        assert_ne!(encrypt(&k, b"hello blob"), c, "fresh nonce each time");
        let mut bad = c.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(decrypt(&k, &bad).is_none(), "tag check");
        assert!(decrypt(&rand::random(), &c).is_none(), "wrong key");
        assert!(decrypt(&k, &c[..10]).is_none(), "short");
    }

    #[test]
    fn sealed_secret_round_trip() {
        let k: Key = rand::random();
        let s = seal(&k, "i1:password", "app-pass wörd");
        assert!(is_sealed(&s) && !s.contains("app-pass"));
        assert_eq!(
            open(&k, "i1:password", &s).as_deref(),
            Some("app-pass wörd")
        );
        assert_ne!(seal(&k, "i1:password", "app-pass wörd"), s, "fresh nonce");
        assert!(
            open(&rand::random(), "i1:password", &s).is_none(),
            "wrong key"
        );
        assert!(open(&k, "i2:password", &s).is_none(), "bound to its row");
        assert!(
            open(&k, "i1:x", "app-pass").is_none(),
            "plain text is not sealed"
        );
        assert!(open(&k, "i1:x", "enc:v1:!!").is_none(), "bad base64");
    }

    #[test]
    fn key_file_is_stable_and_private() {
        let d = std::env::temp_dir().join(format!("rmshelf-key-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(".blob_key");
        let k = load_or_create(&p).unwrap();
        assert_eq!(load_or_create(&p).unwrap(), k);
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            1,
            "no temp file left"
        );
        std::fs::write(d.join("short"), "").unwrap();
        let e = load_or_create(&d.join("short")).unwrap_err().to_string();
        assert!(e.contains("short must be 32 bytes"), "{e}");
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&p).unwrap().permissions())
                & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
