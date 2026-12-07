//! Content-addressed blob store behind `BlobBackend`: local dir (default) or S3-compatible.
//! Object keys mirror the local layout: users/<uid>/blobs/<name>, under S3_PREFIX on S3.
//! The SQLite `blobs` table is the index of record for existence checks and storage stats.
use crate::util::{empty, err_json, sha256_hex, uuid};
use crate::St;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::response::Response;
use object_store::ObjectStoreExt;
use rusqlite::{params, OptionalExtension};
use std::hash::{Hash, Hasher};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

#[async_trait]
pub trait BlobBackend: Send + Sync {
    async fn put(&self, uid: &str, name: &str, bytes: Bytes) -> io::Result<()>;
    /// `ErrorKind::NotFound` when the object is absent.
    async fn get(&self, uid: &str, name: &str) -> io::Result<Bytes>;
    /// Absent objects are not an error.
    async fn delete(&self, uid: &str, name: &str) -> io::Result<()>;
    async fn exists(&self, uid: &str, name: &str) -> io::Result<bool>;
    /// Object size, `None` when absent. The default reads the whole object.
    async fn size(&self, uid: &str, name: &str) -> io::Result<Option<u64>> {
        match self.get(uid, name).await {
            Ok(b) => Ok(Some(b.len() as u64)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// Moves a finished local temp file into the store.
    // shortcut: remote backends read the whole file into memory; use multipart upload if files outgrow RAM.
    async fn put_file(&self, uid: &str, name: &str, tmp: &Path) -> io::Result<()> {
        let b = tokio::fs::read(tmp).await?;
        let _ = tokio::fs::remove_file(tmp).await;
        self.put(uid, name, b.into()).await
    }
}

pub fn key(uid: &str, name: &str) -> String {
    format!("users/{uid}/blobs/{name}")
}

// ---------- the running backend, hot-swappable for a live storage move ----------

/// One consistent view: reads use `active`; while a move runs, writes and deletes also go to
/// `mirror` (the new storage) first. `cfg` is the config `active` was built from.
pub struct Snap {
    pub active: Arc<dyn BlobBackend>,
    pub mirror: Option<Arc<dyn BlobBackend>>,
    pub cfg: crate::storage::Cfg,
}

pub struct Blobs {
    snap: RwLock<Arc<Snap>>,
    /// Every write/delete holds it shared, so turning the mirror on can wait for writes that
    /// still hold a snapshot without it.
    gate: tokio::sync::RwLock<()>,
    /// Per-name locks (sharded): a move's copy of a blob never interleaves with a write of it.
    names: Vec<tokio::sync::Mutex<()>>,
    /// A move task is alive (one at a time, also while a cancelled one winds down).
    pub moving: std::sync::atomic::AtomicBool,
}

impl Blobs {
    pub fn new(active: Box<dyn BlobBackend>, cfg: crate::storage::Cfg) -> Self {
        Blobs {
            snap: RwLock::new(Arc::new(Snap {
                active: active.into(),
                mirror: None,
                cfg,
            })),
            gate: Default::default(),
            names: (0..64).map(|_| Default::default()).collect(),
            moving: Default::default(),
        }
    }
    /// Capture once per operation.
    pub fn snap(&self) -> Arc<Snap> {
        self.snap.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn swap(&self, f: impl FnOnce(&Snap) -> Snap) {
        let mut g = self.snap.write().unwrap_or_else(|e| e.into_inner());
        *g = Arc::new(f(&g));
    }
    /// Returns once no write holds a snapshot without the mirror.
    pub async fn mirror_on(&self, new: Arc<dyn BlobBackend>) {
        let _g = self.gate.write().await;
        self.swap(|s| Snap {
            active: s.active.clone(),
            mirror: Some(new),
            cfg: s.cfg.clone(),
        });
    }
    pub fn mirror_off(&self) {
        self.swap(|s| Snap {
            active: s.active.clone(),
            mirror: None,
            cfg: s.cfg.clone(),
        });
    }
    /// The mirror becomes the active backend.
    pub fn flip(&self, cfg: crate::storage::Cfg) {
        self.swap(|s| Snap {
            active: s.mirror.clone().unwrap_or_else(|| s.active.clone()),
            mirror: None,
            cfg,
        });
    }
    pub async fn lock(&self, uid: &str, name: &str) -> tokio::sync::MutexGuard<'_, ()> {
        let mut h = std::hash::DefaultHasher::new();
        (uid, name).hash(&mut h);
        self.names[h.finish() as usize % self.names.len()]
            .lock()
            .await
    }
}

// ---------- local filesystem ----------

pub struct LocalBackend(pub PathBuf);

impl LocalBackend {
    fn path(&self, uid: &str, name: &str) -> io::Result<PathBuf> {
        if name.is_empty() {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(self.0.join(key(uid, name)))
    }
}

#[async_trait]
impl BlobBackend for LocalBackend {
    /// tmp + rename. `.tmp-` names cannot clash with cleaned names.
    async fn put(&self, uid: &str, name: &str, bytes: Bytes) -> io::Result<()> {
        let dst = self.path(uid, name)?;
        let dir = dst.parent().unwrap_or(&self.0);
        tokio::fs::create_dir_all(dir).await?;
        let t = dir.join(format!(".tmp-{}", uuid()));
        let r = match tokio::fs::write(&t, &bytes).await {
            Ok(()) => tokio::fs::rename(&t, dst).await,
            e => e,
        };
        if r.is_err() {
            let _ = tokio::fs::remove_file(&t).await; // a failed write leaves no temp file behind
        }
        r
    }
    async fn get(&self, uid: &str, name: &str) -> io::Result<Bytes> {
        Ok(tokio::fs::read(self.path(uid, name)?).await?.into())
    }
    async fn delete(&self, uid: &str, name: &str) -> io::Result<()> {
        match tokio::fs::remove_file(self.path(uid, name)?).await {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
    async fn exists(&self, uid: &str, name: &str) -> io::Result<bool> {
        Ok(tokio::fs::metadata(self.path(uid, name)?)
            .await
            .is_ok_and(|m| m.is_file()))
    }
    async fn size(&self, uid: &str, name: &str) -> io::Result<Option<u64>> {
        match tokio::fs::metadata(self.path(uid, name)?).await {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    async fn put_file(&self, uid: &str, name: &str, tmp: &Path) -> io::Result<()> {
        let dst = self.path(uid, name)?;
        tokio::fs::create_dir_all(dst.parent().unwrap_or(&self.0)).await?;
        if tokio::fs::rename(tmp, &dst).await.is_err() {
            // different filesystem: copy, then drop the temp file
            tokio::fs::copy(tmp, &dst).await?;
            let _ = tokio::fs::remove_file(tmp).await;
        }
        Ok(())
    }
}

// ---------- S3-compatible (R2, MinIO, AWS) ----------

/// The store and the normalized S3_PREFIX ("" or "a/b/"), put in front of every key.
pub struct S3Backend(pub object_store::aws::AmazonS3, pub String);

impl S3Backend {
    fn k(&self, uid: &str, name: &str) -> object_store::path::Path {
        format!("{}{}", self.1, key(uid, name)).into()
    }
}

fn s3_err(e: object_store::Error) -> io::Error {
    match e {
        object_store::Error::NotFound { .. } => ErrorKind::NotFound.into(),
        e => io::Error::other(e),
    }
}

#[async_trait]
impl BlobBackend for S3Backend {
    async fn put(&self, uid: &str, name: &str, bytes: Bytes) -> io::Result<()> {
        self.0
            .put(&self.k(uid, name), bytes.into())
            .await
            .map(|_| ())
            .map_err(s3_err)
    }
    async fn get(&self, uid: &str, name: &str) -> io::Result<Bytes> {
        self.0
            .get(&self.k(uid, name))
            .await
            .map_err(s3_err)?
            .bytes()
            .await
            .map_err(s3_err)
    }
    async fn delete(&self, uid: &str, name: &str) -> io::Result<()> {
        match self.0.delete(&self.k(uid, name)).await.map_err(s3_err) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
    async fn exists(&self, uid: &str, name: &str) -> io::Result<bool> {
        Ok(self.size(uid, name).await?.is_some())
    }
    async fn size(&self, uid: &str, name: &str) -> io::Result<Option<u64>> {
        match self.0.head(&self.k(uid, name)).await.map_err(s3_err) {
            Ok(m) => Ok(Some(m.size)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// STORAGE_BACKEND=local|s3 (+ S3_* vars), read through `env`. The error names every missing variable.
pub fn backend(
    datadir: &Path,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Box<dyn BlobBackend>, String> {
    let var = |k: &str| env(k).filter(|v| !v.trim().is_empty());
    match var("STORAGE_BACKEND").as_deref().unwrap_or("local") {
        "local" => Ok(Box::new(LocalBackend(datadir.to_path_buf()))),
        "s3" => Ok(Box::new(s3(env)?)),
        v => Err(format!("STORAGE_BACKEND must be local or s3, got {v:?}")),
    }
}

/// The S3 half of `backend`, ignoring STORAGE_BACKEND.
pub fn s3(env: impl Fn(&str) -> Option<String>) -> Result<S3Backend, String> {
    s3_from(s3_builder(&env)?, &env)
}

/// Builds `b` with the S3_PREFIX from `env`.
pub fn s3_from(
    b: object_store::aws::AmazonS3Builder,
    env: impl Fn(&str) -> Option<String>,
) -> Result<S3Backend, String> {
    let prefix = s3_prefix(env)?;
    b.build()
        .map(|s| S3Backend(s, prefix))
        .map_err(|e| format!("S3 config: {e}"))
}

/// S3_PREFIX normalized: "" or "a/b/" (trimmed, no leading slash, one trailing slash).
pub fn s3_prefix(env: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    norm_prefix(&env("S3_PREFIX").unwrap_or_default())
}

pub fn norm_prefix(p: &str) -> Result<String, String> {
    let p = p.trim().trim_start_matches('/').trim_end_matches('/');
    if p.is_empty() {
        return Ok(String::new());
    }
    if p.chars().any(char::is_control) || p.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(format!(
            "S3_PREFIX {p:?} is not a valid folder: no empty, . or .. parts, no control characters"
        ));
    }
    Ok(format!("{p}/"))
}

pub fn s3_builder(
    env: impl Fn(&str) -> Option<String>,
) -> Result<object_store::aws::AmazonS3Builder, String> {
    let var = |k: &str| env(k).filter(|v| !v.trim().is_empty());
    s3_prefix(&env)?;
    let missing: Vec<&str> = ["S3_ENDPOINT", "S3_BUCKET", "S3_KEY", "S3_SECRET"]
        .into_iter()
        .filter(|k| var(k).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(format!("STORAGE_BACKEND=s3 needs {}", missing.join(", ")));
    }
    let path_style = match var("S3_PATH_STYLE").as_deref().unwrap_or("true") {
        "true" => true,
        "false" => false,
        v => return Err(format!("S3_PATH_STYLE must be true or false, got {v:?}")),
    };
    Ok(object_store::aws::AmazonS3Builder::new()
        .with_endpoint(var("S3_ENDPOINT").unwrap_or_default())
        .with_bucket_name(var("S3_BUCKET").unwrap_or_default())
        .with_access_key_id(var("S3_KEY").unwrap_or_default())
        .with_secret_access_key(var("S3_SECRET").unwrap_or_default())
        .with_region(var("S3_REGION").unwrap_or_else(|| "auto".into()))
        .with_virtual_hosted_style_request(!path_style)
        .with_allow_http(true))
}

// ---------- index + helpers used by the handlers ----------

/// Creates the `blobs` index. On first creation it indexes blobs already on local disk (pre-index data dirs).
pub fn init_index(db: &crate::db::Db, datadir: &Path) -> rusqlite::Result<()> {
    let mut c = db.c();
    let tx = c.transaction()?;
    let had: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='blobs'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if had.is_none() {
        tx.execute_batch("CREATE TABLE blobs(user_id TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, PRIMARY KEY(user_id, name))")?;
        for u in std::fs::read_dir(datadir.join("users"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let uid = u.file_name().to_string_lossy().to_string();
            for f in std::fs::read_dir(u.path().join("blobs"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let name = f.file_name().to_string_lossy().to_string();
                if let (false, Ok(m)) = (name.starts_with('.'), f.metadata()) {
                    tx.execute(
                        "INSERT OR IGNORE INTO blobs(user_id, name, size) VALUES (?1, ?2, ?3)",
                        params![uid, name, m.len() as i64],
                    )?;
                }
            }
        }
    }
    let had: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_stats'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if had.is_none() {
        tx.execute_batch(SYNC_STATS)?;
    }
    tx.commit()
}

/// Per-user counters for GET /ui/api/sync/progress. Triggers keep them exact in the same
/// transaction as every `blobs` row change (once per write, also while a storage move mirrors),
/// and stamp `last_activity` on blob and root writes. Created once, backfilled from `blobs`.
const SYNC_STATS: &str = "
CREATE TABLE sync_stats(user_id TEXT PRIMARY KEY, blobs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  docs INTEGER NOT NULL DEFAULT 0, docs_root TEXT, last_activity TEXT);
INSERT INTO sync_stats(user_id, blobs, bytes) SELECT user_id, COUNT(*), SUM(size) FROM blobs GROUP BY user_id;
CREATE TRIGGER sync_stats_blob_ins AFTER INSERT ON blobs BEGIN
  INSERT INTO sync_stats(user_id, blobs, bytes, last_activity) VALUES (new.user_id, 1, new.size, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  ON CONFLICT(user_id) DO UPDATE SET blobs = blobs + 1, bytes = bytes + new.size, last_activity = excluded.last_activity;
END;
CREATE TRIGGER sync_stats_blob_upd AFTER UPDATE ON blobs BEGIN
  UPDATE sync_stats SET bytes = bytes - old.size + new.size, last_activity = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  WHERE user_id = new.user_id;
END;
CREATE TRIGGER sync_stats_blob_del AFTER DELETE ON blobs BEGIN
  UPDATE sync_stats SET blobs = blobs - 1, bytes = bytes - old.size, last_activity = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  WHERE user_id = old.user_id;
END;
CREATE TRIGGER sync_stats_root_ins AFTER INSERT ON roots BEGIN
  INSERT INTO sync_stats(user_id, last_activity) VALUES (new.user_id, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  ON CONFLICT(user_id) DO UPDATE SET last_activity = excluded.last_activity;
END;
CREATE TRIGGER sync_stats_root_upd AFTER UPDATE ON roots BEGIN
  INSERT INTO sync_stats(user_id, last_activity) VALUES (new.user_id, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  ON CONFLICT(user_id) DO UPDATE SET last_activity = excluded.last_activity;
END;
";

pub fn indexed_size(st: &St, uid: &str, name: &str) -> rusqlite::Result<Option<u64>> {
    let sql = "SELECT size FROM blobs WHERE user_id = ?1 AND name = ?2";
    st.db
        .c()
        .query_row(sql, [uid, name], |r| r.get::<_, i64>(0))
        .optional()
        .map(|v| v.map(|n| n as u64))
}

fn index(st: &St, uid: &str, name: &str, size: u64) -> io::Result<()> {
    // an upsert, not INSERT OR REPLACE: REPLACE skips the delete trigger and would drift sync_stats
    let sql = "INSERT INTO blobs(user_id, name, size) VALUES (?1, ?2, ?3)
               ON CONFLICT(user_id, name) DO UPDATE SET size = excluded.size";
    st.db
        .c()
        .execute(sql, params![uid, name, size as i64])
        .map(|_| ())
        .map_err(io::Error::other)
}

/// Device-given names: drop `.`, `/`, `\` so they can never leave the blob dir.
pub fn clean(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '.' | '/' | '\\'))
        .collect()
}

/// An index row means the blob exists (SQLite wins over the backend).
pub fn exists(st: &St, uid: &str, name: &str) -> bool {
    let sql = "SELECT 1 FROM blobs WHERE user_id = ?1 AND name = ?2";
    st.db
        .c()
        .query_row(sql, [uid, name], |_| Ok(()))
        .optional()
        .is_ok_and(|r| r.is_some())
}

/// `(count, bytes)` from the index.
pub fn stats(st: &St, uid: &str) -> rusqlite::Result<(u64, u64)> {
    let sql = "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE user_id = ?1";
    st.db.c().query_row(sql, [uid], |r| {
        Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
    })
}

/// 404 for an unknown blob. An indexed blob the backend cannot deliver is a logged 500 that names the key.
pub async fn read(st: &St, uid: &str, name: &str) -> Result<Bytes, Response> {
    if name.is_empty() {
        return Err(empty(404));
    }
    let msg = match st.blobs.snap().active.get(uid, name).await {
        Ok(b) => return Ok(b),
        Err(e) if e.kind() == ErrorKind::NotFound && !exists(st, uid, name) => {
            return Err(empty(404))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => format!(
            "blob {} is in the index but missing from storage",
            key(uid, name)
        ),
        Err(e) => format!("blob {} could not be read: {e}", key(uid, name)),
    };
    tracing::error!("{msg}");
    Err(err_json(500, msg))
}

pub async fn write(st: &St, uid: &str, name: &str, bytes: impl Into<Bytes>) -> io::Result<()> {
    let b: Bytes = bytes.into();
    let n = b.len() as u64;
    let _g = st.blobs.gate.read().await;
    let s = st.blobs.snap();
    if let Some(new) = &s.mirror {
        // NEW, then OLD, then the index: a write can never miss the storage that wins the flip.
        let _l = st.blobs.lock(uid, name).await;
        if let Err(e) = new.put(uid, name, b.clone()).await {
            mirror_failed(st, &format!("writing {}", key(uid, name)), e)?;
        }
        s.active.put(uid, name, b).await?;
        return index(st, uid, name, n);
    }
    s.active.put(uid, name, b).await?;
    index(st, uid, name, n)
}

/// A failed write to the new storage ends the move (old storage stays active) so the user's
/// write still lands. Only when the move already finished is it the user's error.
fn mirror_failed(st: &St, what: &str, e: io::Error) -> io::Result<()> {
    if crate::storage::migration::target_failed(st, what, &e) {
        Ok(())
    } else {
        Err(e)
    }
}

/// Store by sha256. Returns `(hash, size)`.
pub async fn put(st: &St, uid: &str, bytes: impl Into<Bytes>) -> io::Result<(String, u64)> {
    let b: Bytes = bytes.into();
    let (h, n) = (sha256_hex(&b), b.len() as u64);
    write(st, uid, &h, b).await?;
    Ok((h, n))
}

#[allow(dead_code)] // no handler deletes blobs yet (no GC); kept for the trait contract and tests
pub async fn delete(st: &St, uid: &str, name: &str) -> io::Result<()> {
    let _g = st.blobs.gate.read().await;
    let s = st.blobs.snap();
    let _l = match &s.mirror {
        Some(new) => {
            let l = st.blobs.lock(uid, name).await;
            if let Err(e) = new.delete(uid, name).await {
                mirror_failed(st, &format!("deleting {}", key(uid, name)), e)?;
            }
            Some(l)
        }
        None => None,
    };
    s.active.delete(uid, name).await?;
    st.db
        .c()
        .execute(
            "DELETE FROM blobs WHERE user_id = ?1 AND name = ?2",
            [uid, name],
        )
        .map(|_| ())
        .map_err(io::Error::other)
}

/// A fresh local temp path (DATADIR/tmp) for streamed uploads.
pub fn tmp(st: &St) -> io::Result<PathBuf> {
    let d = st.cfg.datadir.join("tmp");
    std::fs::create_dir_all(&d)?;
    Ok(d.join(format!(".tmp-{}", uuid())))
}

/// Moves a finished temp file into the store under `name`.
pub async fn put_file(st: &St, uid: &str, name: &str, tmp: &Path, size: u64) -> io::Result<()> {
    {
        let _g = st.blobs.gate.read().await;
        let s = st.blobs.snap();
        if s.mirror.is_none() {
            s.active.put_file(uid, name, tmp).await?;
            return index(st, uid, name, size);
        }
    }
    // a move is running: read once, write both (S3 put_file would drop the temp file after one put)
    let b = tokio::fs::read(tmp).await?;
    let _ = tokio::fs::remove_file(tmp).await;
    write(st, uid, name, b).await
}
