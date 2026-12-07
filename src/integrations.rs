//! Integrations: web CRUD (docs/UI_API.md "Integrations") and the tablet browse/download/upload
//! endpoints (docs/PROTOCOL.md 10.1). Table `integrations` lives in db.rs SCHEMA. File access goes
//! through `Provider`; the tablet JSON shapes are built here so every provider answers alike.
//! Provider `localfs` confines every path to one root (`INTEGRATIONS_DIR_ROOT`, default `DATADIR/files`);
//! provider `nextcloud` (integrations/nextcloud.rs) reaches the mapped folders of a Nextcloud account;
//! provider `webdav` (integrations/webdav.rs) one folder on any WebDAV server; provider `ftp`
//! (integrations/ftp.rs) one folder on an FTPS (or, opted in, plain FTP) server; provider `sftp`
//! (integrations/sftp.rs) one folder on an SFTP server, its host key pinned.
use crate::auth::{DevUser, WebUser};
use crate::util::*;
use crate::{audit, encryption, St};
use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path as P, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use futures::stream::BoxStream;
use futures::StreamExt;
use rusqlite::{params, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::ErrorKind::{AlreadyExists, NotFound};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

mod dav_remote;
mod ftp;
mod localfs;
mod ncsync_api;
pub mod nextcloud;
mod sftp;
mod webdav;
use ftp::Ftp;
use localfs::LocalFs;
use nextcloud::Nextcloud;
use webdav::WebDav;

type R<T = Response> = Result<T, Response>;

const LOCALFS: &str = "localfs";
pub const NEXTCLOUD: &str = "nextcloud";
const WEBDAV: &str = "webdav";
const FTP: &str = "ftp";
const SFTP: &str = "sftp";
const ROOT_ID: &str = "root";
const MAX_DEPTH: u32 = 5;
const BAD_PATH: &str = "Pick a folder inside the root. Do not use .. or start with /.";

pub fn routes() -> Router<St> {
    let mut r = Router::new()
        .route("/ui/api/integrations", get(list).post(create))
        .route("/ui/api/integrations/root", get(root_info))
        .route("/ui/api/integrations/{id}", put(update).delete(remove))
        .route("/ui/api/integrations/test", post(test_new))
        .route("/ui/api/integrations/{id}/test", post(test_saved))
        .route("/integrations/v1/", get(dev_list))
        .route("/integrations/v2/instances", get(dev_list));
    for p in ["/integrations/v1", "/integrations/v2/storage"] {
        r = r
            .route(&format!("{p}/{{int}}/folders/{{id}}"), get(browse))
            .route(
                &format!("{p}/{{int}}/files/{{id}}"),
                get(download).post(upload),
            )
            .route(&format!("{p}/{{int}}/files/{{id}}/metadata"), get(metadata));
    }
    r.merge(ncsync_api::routes())
}

// ---------- paths ----------

/// The one allowed root, canonical, created on first use.
pub fn root(st: &St) -> std::io::Result<PathBuf> {
    let r = std::env::var("INTEGRATIONS_DIR_ROOT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| st.cfg.datadir.join("files"));
    std::fs::create_dir_all(&r)?;
    r.canonicalize()
}

/// `rel` under the canonical `base`, or `None` when it leaves `base`: absolute, `..`, or a symlink
/// (also a dangling one) that points out. The path may not exist yet; its existing part is checked.
pub fn resolve(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = base.to_path_buf();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(n) => p.push(n),
            Component::CurDir => {}
            _ => return None,
        }
    }
    let mut a = p.as_path();
    loop {
        match a.canonicalize() {
            Ok(c) if !c.starts_with(base) => return None,
            Ok(c) if a == p => return Some(c),
            Ok(c) => return Some(c.join(p.strip_prefix(a).ok()?)),
            // a dangling symlink also reports NotFound: refuse it, a write would follow it
            Err(e) if e.kind() == NotFound && a.symlink_metadata().is_err() => a = a.parent()?,
            Err(_) => return None,
        }
    }
}

/// `"a/./b/"` → `"a/b"`: what is stored and shown. Assumes `resolve` accepted it.
fn clean(rel: &str) -> String {
    Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => n.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn enc(rel: &str) -> String {
    URL_SAFE.encode(rel)
}

/// Tablet id → clean `a/b` path relative to the integration folder (`root` = `""`). `..`, a second
/// root, `\` and control characters (CR/LF would inject FTP commands) are refused here, so no
/// provider ever sees a path that could leave its folder.
fn dec(id: &str) -> Option<String> {
    if id == ROOT_ID {
        return Some(String::new());
    }
    let s = String::from_utf8(URL_SAFE.decode(id).ok()?).ok()?;
    let s = s.strip_prefix('/').unwrap_or(&s);
    let bad = |c: Component| !matches!(c, Component::Normal(_) | Component::CurDir);
    if s.contains('\\') || s.contains(char::is_control) || Path::new(s).components().any(bad) {
        return None;
    }
    Some(clean(s))
}

fn mime(name: &str) -> Option<(&str, &str, &'static str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    let m = match ext.to_ascii_lowercase().as_str() {
        "pdf" => "application/pdf",
        "epub" => "application/epub+zip",
        _ => return None,
    };
    Some((stem, ext, m))
}

/// Upload title → safe file stem: no separators or control chars, no leading dots, ≤ 200 bytes.
pub fn safe_name(n: &str) -> String {
    let mut s: String = n
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':'))
        .collect();
    s = s.trim().trim_start_matches(['.', ' ']).to_string();
    while s.len() > 200 {
        s.pop();
    }
    if s.is_empty() {
        "Untitled".into()
    } else {
        s
    }
}

pub fn max_upload_mb() -> u64 {
    std::env::var("INTEGRATIONS_MAX_UPLOAD_MB")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(200)
}

// ---------- providers ----------

/// A file as a provider lists it. `rel` is `/`-rooted under the integration folder.
#[derive(Debug)]
pub struct FileMeta {
    pub rel: String,
    pub name: String,
    pub size: u64,
    /// Unix seconds.
    pub modified: i64,
}

#[derive(Debug)]
pub struct Folder {
    pub rel: String,
    pub name: String,
    pub files: Vec<FileMeta>,
    pub folders: Vec<Folder>,
}

impl Folder {
    fn new(rel: &str, name: &str) -> Self {
        Folder {
            rel: rel.into(),
            name: name.into(),
            files: vec![],
            folders: vec![],
        }
    }
}

pub type ByteStream = BoxStream<'static, std::io::Result<Bytes>>;
/// Upload body; an `Err` (bad body, size cap) aborts the upload with that response.
pub type UploadStream = BoxStream<'static, Result<Bytes, Response>>;

/// File access of one integration. `rel` is a clean path from `dec` (`""` = the folder); a provider
/// still refuses anything outside it with 404. Errors are ready-to-send responses.
#[async_trait]
pub trait Provider: Send + Sync {
    /// `rel` and `depth` levels below it; only PDF/EPUB files, no dot files.
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder>;
    async fn meta(&self, rel: &str) -> R<FileMeta>;
    /// Length (when known) and content stream of a file.
    async fn open(&self, rel: &str) -> R<(Option<u64>, ByteStream)>;
    /// Stores `body` as `stem.ext` in folder `dir`, never overwriting (`stem (2).ext`, ...).
    /// Returns the new file's `rel` and its size.
    async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)>;
}

/// The user's integration and its provider.
fn provider(st: &St, uid: &str, int: &str) -> R<(Integ, Box<dyn Provider>)> {
    let i = one(st, uid, int)?;
    let k = kind(&i.provider)?;
    // never sign in with a blank password: it only earns failed logins on the remote side
    if secret_lost(&i.provider, &i.cfg) {
        return Err(err_json(409, LOST));
    }
    let p = k.open(st, &i)?;
    Ok((i, p))
}

// ---------- provider kinds ----------

/// Every provider this build knows, and the one place that dispatches on it: a new provider is a
/// module plus one arm in each method here (the matches are exhaustive, so none can be missed).
/// Any other name answers 501. Not here on purpose: the tablet sees every provider as `localfs`
/// (`dev_list`), and sync exists for Nextcloud only (`ncsync_api`).
#[derive(Clone, Copy)]
enum Kind {
    LocalFs,
    Nextcloud,
    WebDav,
    Ftp,
    Sftp,
}

fn kind(name: &str) -> R<Kind> {
    Kind::of(name).ok_or_else(|| err_json(501, "provider not supported"))
}

impl Kind {
    fn of(name: &str) -> Option<Kind> {
        match name {
            LOCALFS => Some(Kind::LocalFs),
            NEXTCLOUD => Some(Kind::Nextcloud),
            WEBDAV => Some(Kind::WebDav),
            FTP => Some(Kind::Ftp),
            SFTP => Some(Kind::Sftp),
            _ => None,
        }
    }

    /// File access for the tablet.
    fn open(self, st: &St, i: &Integ) -> R<Box<dyn Provider>> {
        Ok(match self {
            Kind::LocalFs => Box::new(LocalFs::new(st, &i.path)?),
            Kind::Nextcloud => Box::new(Nextcloud::new(st, &i.cfg)?),
            Kind::WebDav => Box::new(WebDav::new(st, &i.cfg)?),
            Kind::Ftp => Box::new(Ftp::new(st, &i.cfg)?),
            Kind::Sftp => return Err(err_json(501, "provider not supported")),
        })
    }

    /// Form input `v` → stored config. `old` is the saved integration only when it has this
    /// provider, so a blank secret can keep the saved one (see `keep_secret`).
    async fn config(
        self,
        st: &St,
        v: &Value,
        path: Option<String>,
        old: Option<&Integ>,
    ) -> R<Value> {
        match self {
            Kind::LocalFs => dir_config(st, &path.unwrap_or_default()),
            Kind::Nextcloud => {
                let c = nextcloud::validate(v, saved_cfg(old).as_ref()).await?;
                serde_json::to_value(c).map_err(e500)
            }
            Kind::WebDav => {
                let c = webdav::validate(v, saved_cfg(old).as_ref()).await?;
                serde_json::to_value(c).map_err(e500)
            }
            Kind::Ftp => {
                let c = ftp::validate(v, saved_cfg(old).as_ref()).await?;
                serde_json::to_value(c).map_err(e500)
            }
            Kind::Sftp => {
                let c = sftp::validate(v, saved_cfg(old).as_ref()).await?;
                serde_json::to_value(c).map_err(e500)
            }
        }
    }

    /// Adds the provider's settings to the UI object; secrets never, only whether one is set.
    fn ui(self, i: &Integ, v: &mut Value) {
        match self {
            Kind::LocalFs => {}
            Kind::Nextcloud => v["Nextcloud"] = nextcloud::ui(&typed(i)),
            Kind::WebDav => v["WebDAV"] = webdav::ui(&typed(i)),
            Kind::Ftp => v["FTP"] = ftp::ui(&typed(i)),
            Kind::Sftp => v["SFTP"] = sftp::ui(&typed(i)),
        }
    }

    /// Audit detail: secret-free.
    fn label(self, i: &Integ) -> Option<String> {
        match self {
            Kind::LocalFs => None,
            Kind::Nextcloud => {
                let u = i.cfg["url"].as_str()?;
                Some(format!("{:?} nextcloud {u:?}", i.name))
            }
            Kind::WebDav => {
                let u = i.cfg["url"].as_str()?;
                Some(format!("{:?} webdav {u:?} path {:?}", i.name, i.path))
            }
            Kind::Ftp => {
                let c = &i.cfg;
                let (h, m) = (c["host"].as_str()?, c["mode"].as_str()?);
                Some(format!(
                    "{:?} ftp {h:?} port {} {m} path {:?}",
                    i.name, c["port"], i.path
                ))
            }
            Kind::Sftp => {
                let (c, n, p) = (&i.cfg, &i.name, &i.path);
                Some(format!(
                    "{n:?} sftp {} port {} {} path {p:?}",
                    c["host"], c["port"], c["auth"]
                ))
            }
        }
    }

    /// Connection test of form input `v`; `old` as for `config`.
    async fn test(self, v: &Value, old: Option<&Integ>) -> R<Value> {
        match self {
            Kind::LocalFs => Err(err_json(
                400,
                "Connection test is not available for local folders.",
            )),
            Kind::Nextcloud => {
                let c = nextcloud::parse(v, saved_cfg(old).as_ref())?;
                Ok(nextcloud::test(&c).await)
            }
            Kind::WebDav => {
                let c = webdav::parse(v, saved_cfg(old).as_ref())?;
                Ok(webdav::test(&c).await)
            }
            Kind::Ftp => {
                let c = ftp::parse(v, saved_cfg(old).as_ref())?;
                Ok(ftp::test(&c).await)
            }
            Kind::Sftp => {
                let c = sftp::parse(v, saved_cfg(old).as_ref()).await?;
                Ok(sftp::test(&c).await)
            }
        }
    }

    /// Ids of the sync state that survives an edit of `old` (this provider) to `cfg`.
    fn kept_state(self, old: &Integ, cfg: &Value) -> Vec<String> {
        match self {
            Kind::LocalFs | Kind::WebDav | Kind::Ftp | Kind::Sftp => vec![],
            Kind::Nextcloud => {
                let o: Option<nextcloud::Cfg> = saved_cfg(Some(old));
                match (o, serde_json::from_value(cfg.clone()).ok()) {
                    (Some(o), Some(n)) => nextcloud::kept_mappings(&o, &n),
                    _ => vec![],
                }
            }
        }
    }

    /// Config fields holding a secret: sealed in the DB (`stored`), opened on read
    /// (`open_secrets`), never sent to the UI (`ui` gives `secretSet`) nor put in a label.
    fn secrets(self) -> &'static [&'static str] {
        match self {
            Kind::LocalFs => &[],
            Kind::Nextcloud => &["appPassword"],
            Kind::WebDav | Kind::Ftp => &["password"],
            Kind::Sftp => &["password", "privateKey", "passphrase"],
        }
    }

    /// The secrets a saved `cfg` cannot work without: blank there means it was lost.
    fn required_secrets(self, cfg: &Value) -> &'static [&'static str] {
        match self {
            Kind::LocalFs | Kind::Nextcloud | Kind::WebDav | Kind::Ftp => self.secrets(),
            Kind::Sftp if cfg["auth"] != "key" => &["password"],
            Kind::Sftp if cfg["keyEncrypted"] == true => &["privateKey", "passphrase"],
            Kind::Sftp => &["privateKey"],
        }
    }

    /// What the tablet shows as the name of the integration's top folder.
    fn root_name(self) -> &'static str {
        match self {
            Kind::LocalFs => "LocalFS root",
            Kind::Nextcloud => "Nextcloud",
            Kind::WebDav => "WebDAV",
            Kind::Ftp => "FTP",
            Kind::Sftp => "SFTP",
        }
    }
}

/// The provider a create, edit or test is about: the body's, else the saved one's (an edit that
/// leaves it out keeps it, never resets to localfs), else localfs. The saved integration comes
/// back only when it has that provider, so its config and secret never reach another provider.
fn effective(body: Option<String>, old: Option<&Integ>) -> (String, Option<&Integ>) {
    let p = body.or(old.map(|o| o.provider.clone()));
    let p = p.unwrap_or_else(|| LOCALFS.into());
    let old = old.filter(|o| o.provider == p);
    (p, old)
}

/// The saved integration's typed config; an unreadable one is logged and treated as absent.
fn saved_cfg<T: DeserializeOwned>(old: Option<&Integ>) -> Option<T> {
    let o = old?;
    let c = serde_json::from_value(o.cfg.clone());
    c.map_err(|e| tracing::warn!("integration {}: unreadable saved config: {e}", o.id))
        .ok()
}

/// The integration's typed config; an unreadable one is logged and read as the default.
fn typed<T: DeserializeOwned + Default>(i: &Integ) -> T {
    saved_cfg(Some(i)).unwrap_or_default()
}

/// A blank secret in an edit keeps the saved one, but only when `ident` (server and account) is
/// the saved one's: editing the address must never send the saved secret to another host.
fn keep_secret<K: PartialEq>(
    new: String,
    ident: K,
    saved: Option<(K, &str)>,
    missing: &str,
) -> R<String> {
    if !new.is_empty() {
        return Ok(new);
    }
    // an empty saved one is a secret that could not be decrypted (`open_secrets`)
    let saved = saved.filter(|(k, s)| *k == ident && !s.is_empty());
    saved
        .map(|(_, s)| s.to_string())
        .ok_or_else(|| err_json(400, missing))
}

// ---------- storage ----------

fn secret_fields(provider: &str) -> &'static [&'static str] {
    Kind::of(provider).map_or(&[], Kind::secrets)
}

/// Set in a stored config whose secrets are sealed. Marking the row, not guessing from each
/// value's `enc:v1:` prefix, keeps a legacy plain password that happens to start with it intact.
const SEALED_ROW: &str = "secretsV";

/// `cfg` as stored for integration `id`: its secrets sealed, bound to `id` and field.
fn stored(st: &St, id: &str, provider: &str, cfg: &Value) -> String {
    let mut c = cfg.clone();
    let fields = secret_fields(provider);
    for f in fields {
        if let Some(v) = c[*f].as_str().filter(|v| !v.is_empty()) {
            let v = encryption::seal(&st.cfg.secrets_key, &format!("{id}:{f}"), v);
            c[*f] = json!(v);
        }
    }
    if !fields.is_empty() {
        c[SEALED_ROW] = json!(1);
    }
    c.to_string()
}

fn sealed_row(cfg: &Value) -> bool {
    cfg[SEALED_ROW] == json!(1)
}

/// Opens the sealed secrets of a config read from the DB. A row saved before sealing is used as
/// is until `seal_stored` rewrites it. A secret that cannot be opened (another `.secrets_key`, or
/// copied from another row) becomes blank, so the UI shows it unset and asks for it again, and
/// `provider` refuses to connect; the warning comes once per integration and field per process.
pub fn open_secrets(st: &St, id: &str, provider: &str, cfg: &mut Value) {
    if !sealed_row(cfg) {
        return;
    }
    for f in secret_fields(provider) {
        let Some(v) = cfg[*f].as_str().filter(|v| !v.is_empty()) else {
            continue;
        };
        let plain = encryption::open(&st.cfg.secrets_key, &format!("{id}:{f}"), v);
        if plain.is_none() && warn_once(format!("{id}:{f}")) {
            tracing::warn!(
                "integration {id}: the saved {f} cannot be decrypted with DATADIR/.secrets_key; enter it again"
            );
        }
        cfg[*f] = json!(plain.unwrap_or_default());
    }
}

fn warn_once(k: String) -> bool {
    static SEEN: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
        std::sync::Mutex::new(None);
    let mut s = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    s.get_or_insert_with(Default::default).insert(k)
}

/// `true` when a stored secret was there but could not be decrypted (`open_secrets` blanked it).
/// A required one (`required_secrets`) is never blank in a valid saved config.
fn secret_lost(provider: &str, cfg: &Value) -> bool {
    let f = Kind::of(provider).map_or(&[][..], |k| k.required_secrets(cfg));
    f.iter().any(|f| cfg[*f].as_str().is_none_or(str::is_empty))
}

pub const LOST: &str = "A saved password or key cannot be decrypted (DATADIR/.secrets_key changed); enter it again in the integration's settings.";

/// Seals the secrets of rows a version before sealing saved as plain text. Run once at startup;
/// a row already marked, or whose config is not JSON (read as empty anyway), is left alone.
/// Returns how many were rewritten.
pub fn seal_stored(st: &St) -> rusqlite::Result<usize> {
    let c = st.db.c();
    let mut s = c.prepare("SELECT id, provider, config FROM integrations")?;
    let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    let rows: Vec<(String, String, String)> = rows.collect::<rusqlite::Result<_>>()?;
    let mut n = 0;
    for (id, provider, cfg) in rows {
        let Ok(v) = serde_json::from_str::<Value>(&cfg) else {
            continue;
        };
        if secret_fields(&provider).is_empty() || sealed_row(&v) {
            continue;
        }
        let q = "UPDATE integrations SET config = ?2 WHERE id = ?1 AND config = ?3";
        n += c.execute(q, [&id, &stored(st, &id, &provider, &v), &cfg])?;
    }
    Ok(n)
}

struct Integ {
    id: String,
    name: String,
    provider: String,
    path: String,
    created: String,
    cfg: Value,
}

impl Integ {
    fn ui(&self) -> Value {
        let mut v =
            json!({"ID": self.id, "Name": self.name, "Provider": self.provider, "Path": self.path});
        if let Some(k) = Kind::of(&self.provider) {
            k.ui(self, &mut v);
        }
        v
    }
    /// Audit detail: secret-free. Also for a row of an unknown provider, so it can be deleted.
    fn label(&self) -> String {
        let l = Kind::of(&self.provider).and_then(|k| k.label(self));
        l.unwrap_or_else(|| format!("{:?} path {:?}", self.name, self.path))
    }
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Integ> {
    let cfg: Value = serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default();
    let path = cfg["path"].as_str().unwrap_or("").to_string();
    Ok(Integ {
        id: r.get(0)?,
        name: r.get(1)?,
        provider: r.get(4)?,
        path,
        created: r.get(3)?,
        cfg,
    })
}

/// A row with its secrets opened.
fn opened(st: &St, mut i: Integ) -> Integ {
    open_secrets(st, &i.id, &i.provider, &mut i.cfg);
    i
}

fn all(st: &St, uid: &str) -> Result<Vec<Integ>, Response> {
    let c = st.db.c();
    let mut s = c
        .prepare("SELECT id, name, config, created_at, provider FROM integrations WHERE user_id = ?1 ORDER BY created_at, rowid")
        .map_err(e500)?;
    let v: rusqlite::Result<Vec<Integ>> = s.query_map([uid], row).map_err(e500)?.collect();
    Ok(v.map_err(e500)?
        .into_iter()
        .map(|i| opened(st, i))
        .collect())
}

fn one(st: &St, uid: &str, id: &str) -> Result<Integ, Response> {
    st.db
        .c()
        .query_row(
            "SELECT id, name, config, created_at, provider FROM integrations WHERE user_id = ?1 AND id = ?2",
            [uid, id],
            row,
        )
        .optional()
        .map_err(e500)?
        .map(|i| opened(st, i))
        .ok_or_else(|| err_json(404, "not found"))
}

// ---------- web CRUD ----------

#[derive(Deserialize)]
struct Input {
    #[serde(default, alias = "Name")]
    name: Option<String>,
    #[serde(default, alias = "Provider")]
    provider: Option<String>,
    #[serde(default, alias = "Path")]
    path: Option<String>,
}

/// Checks shared by create and update: provider, admin, name, then the provider's config (localfs:
/// path, created when missing). On update `old` is `Some(stored)`, `Some(None)` when the id is unknown.
async fn validate(
    st: &St,
    w: &WebUser,
    b: &[u8],
    old: Option<Option<&Integ>>,
) -> Result<(String, String, Value), Response> {
    let v: Value = serde_json::from_slice(b).map_err(|e| err_json(400, e))?;
    let i = Input::deserialize(&v).map_err(|e| err_json(400, e))?;
    // a row of a provider this build does not know (written by a newer version) is never
    // rewritten here, not even as another provider: that would drop its config and secrets
    if let Some(o) = old.flatten() {
        kind(&o.provider)?;
    }
    let (provider, prev) = effective(i.provider, old.flatten());
    let k = kind(&provider)?;
    if !w.is_admin {
        return Err(err_json(
            403,
            "Only an admin can add or change a directory integration.",
        ));
    }
    if matches!(old, Some(None)) {
        return Err(err_json(404, "not found"));
    }
    let name = i.name.unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return Err(err_json(400, "Name is required."));
    }
    let cfg = k.config(st, &v, i.path, prev).await?;
    Ok((name, provider, cfg))
}

/// `localfs` config: the folder under the root, created when missing.
fn dir_config(st: &St, rel: &str) -> R<Value> {
    let root = root(st).map_err(e500)?;
    let bad = || err_json(400, BAD_PATH);
    let full = resolve(&root, rel.trim()).ok_or_else(bad)?;
    std::fs::create_dir_all(&full).map_err(|_| bad())?;
    if !full.is_dir() {
        return Err(bad());
    }
    Ok(json!({ "path": clean(rel.trim()) }))
}

fn ip(peer: SocketAddr, h: &HeaderMap) -> String {
    audit::client_ip(peer, h)
}

async fn list(State(st): State<St>, w: WebUser) -> R {
    let v: Vec<Value> = all(&st, &w.uid)?.iter().map(Integ::ui).collect();
    Ok(Json(v).into_response())
}

async fn root_info(State(st): State<St>, w: WebUser) -> R {
    if !w.is_admin {
        return Err(err_json(403, "forbidden"));
    }
    let r = root(&st).map_err(e500)?;
    Ok(Json(json!({"root": r.display().to_string()})).into_response())
}

async fn create(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    b: Bytes,
) -> R {
    let (name, provider, cfg) = validate(&st, &w, &b, None).await?;
    let i = Integ {
        id: uuid(),
        name,
        provider,
        path: cfg["path"].as_str().unwrap_or("").into(),
        created: now_rfc3339(),
        cfg,
    };
    st.db
        .c()
        .execute(
            "INSERT INTO integrations(id, user_id, name, provider, config, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![i.id, w.uid, i.name, i.provider, stored(&st, &i.id, &i.provider, &i.cfg), i.created],
        )
        .map_err(e500)?;
    audit::log(
        &st.db,
        &w.uid,
        &ip(peer, &h),
        "integration.created",
        &i.label(),
    );
    Ok(Json(i.ui()).into_response())
}

async fn update(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P(id): P<String>,
    b: Bytes,
) -> R {
    // looked up first for the saved app password; `validate` answers 404 after the admin check
    let old = one(&st, &w.uid, &id);
    let (name, provider, cfg) = validate(&st, &w, &b, Some(old.as_ref().ok())).await?;
    let mut i = old?;
    // sync state survives only an edit within the same provider, and only what it says it keeps
    let keep = match Kind::of(&provider) {
        Some(k) if i.provider == provider => k.kept_state(&i, &cfg),
        _ => vec![],
    };
    let row = (
        name.as_str(),
        provider.as_str(),
        &*stored(&st, &id, &provider, &cfg),
    );
    if !st
        .db
        .update_integration(&w.uid, &id, row, &keep)
        .map_err(e500)?
    {
        return Err(err_json(404, "not found"));
    }
    i.path = cfg["path"].as_str().unwrap_or("").into();
    (i.name, i.provider, i.cfg) = (name, provider, cfg);
    audit::log(
        &st.db,
        &w.uid,
        &ip(peer, &h),
        "integration.updated",
        &i.label(),
    );
    Ok(Json(i.ui()).into_response())
}

async fn remove(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P(id): P<String>,
) -> R {
    // looked up for the audit label; a concurrent delete makes the second one a 404
    let i = one(&st, &w.uid, &id)?;
    if !st.db.del_integration(&w.uid, &id).map_err(e500)? {
        return Err(err_json(404, "not found"));
    }
    audit::log(
        &st.db,
        &w.uid,
        &ip(peer, &h),
        "integration.deleted",
        &i.label(),
    );
    Ok(empty(202))
}

/// Tests the form as it stands; for a saved one a blank app password is the stored one.
async fn test_new(w: WebUser, b: Bytes) -> R {
    test(&w, None, &b).await
}

async fn test_saved(State(st): State<St>, w: WebUser, P(id): P<String>, b: Bytes) -> R {
    let old = one(&st, &w.uid, &id);
    test(&w, Some(old.as_ref().ok()), &b).await
}

async fn test(w: &WebUser, old: Option<Option<&Integ>>, b: &[u8]) -> R {
    if !w.is_admin {
        return Err(err_json(403, "Only an admin can test an integration."));
    }
    if matches!(old, Some(None)) {
        return Err(nf());
    }
    let v: Value = serde_json::from_slice(b).map_err(|e| err_json(400, e))?;
    let i = Input::deserialize(&v).map_err(|e| err_json(400, e))?;
    let (provider, prev) = effective(i.provider, old.flatten());
    let r = kind(&provider)?.test(&v, prev).await?;
    Ok(Json(r).into_response())
}

// ---------- tablet ----------

async fn dev_list(State(st): State<St>, d: DevUser) -> R {
    let v: Vec<Value> = all(&st, &d.uid)?
        .iter()
        // SFTP has no tablet file access yet
        .filter(|i| !matches!(Kind::of(&i.provider), Some(Kind::Sftp)))
        .map(|i| {
            // tablets only know localfs; every provider answers the same endpoints and shapes
            json!({"added": i.created, "id": i.id, "issues": "", "name": i.name,
                   "provider": LOCALFS, "providerType": LOCALFS, "userID": d.uid})
        })
        .collect();
    Ok(Json(json!({ "integrations": v })).into_response())
}

fn folder(id: &str, name: &str) -> Value {
    json!({"folderID": id, "id": id, "name": name, "path": "", "files": [], "subFolders": []})
}

fn modified(md: &std::fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .unwrap_or_default()
        .as_secs() as i64
}

/// Go `visitDir`: `rel` is `/`-rooted under `base`. Skips symlinks, dot files and non-PDF/EPUB files.
fn visit(base: &Path, rel: &str, depth: u32, out: &mut Folder) -> std::io::Result<()> {
    if depth == 0 {
        return Ok(());
    }
    let mut es: Vec<_> = std::fs::read_dir(base.join(rel.trim_start_matches('/')))?
        .filter_map(Result::ok)
        .collect();
    es.sort_by_key(|e| e.file_name());
    for e in es {
        let (Ok(name), Ok(ft)) = (e.file_name().into_string(), e.file_type()) else {
            continue;
        };
        if name.starts_with('.') || ft.is_symlink() {
            continue;
        }
        let p = format!("{}/{name}", rel.trim_end_matches('/'));
        if ft.is_dir() {
            let mut f = Folder::new(&p, &name);
            visit(base, &p, depth - 1, &mut f)?;
            out.folders.push(f);
        } else if mime(&name).is_some() {
            let md = e.metadata()?;
            out.files.push(FileMeta {
                rel: p,
                name,
                size: md.len(),
                modified: modified(&md),
            });
        }
    }
    Ok(())
}

/// Go `visitDir` output: the tablet folder object for `f`, with id `id`.
fn folder_json(id: &str, name: &str, f: &Folder) -> Value {
    let mut out = folder(id, name);
    for x in &f.files {
        let Some((stem, ext, m)) = mime(&x.name) else {
            continue;
        };
        let id = enc(&x.rel);
        out["files"].as_array_mut().unwrap().push(json!({
            "dateChanged": rfc3339(x.modified, None), "fileExtension": ext,
            "fileID": id, "fileType": ext, "id": id, "name": stem,
            "providedFileType": m, "supportedFileTypes": [m], "size": x.size,
            "sourceFileType": m}));
    }
    for s in &f.folders {
        let sub = folder_json(&enc(&s.rel), &s.name, s);
        out["subFolders"].as_array_mut().unwrap().push(sub);
    }
    out
}

fn nf() -> Response {
    err_json(404, "not found")
}

async fn browse(
    State(st): State<St>,
    d: DevUser,
    P((int, id)): P<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> R {
    let (i, p) = provider(&st, &d.uid, &int)?;
    let rel = dec(&id).ok_or_else(nf)?;
    let depth = q
        .get("folderDepth")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1)
        .clamp(1, MAX_DEPTH);
    let f = p.tree(&rel, depth).await?;
    // by path, not id: `enc("/")` names the root too
    let name = if rel.is_empty() {
        kind(&i.provider)?.root_name()
    } else {
        f.name.as_str()
    };
    Ok(Json(folder_json(&id, name, &f)).into_response())
}

async fn metadata(State(st): State<St>, d: DevUser, P((int, id)): P<(String, String)>) -> R {
    let (_, p) = provider(&st, &d.uid, &int)?;
    let name = p.meta(&dec(&id).ok_or_else(nf)?).await?.name;
    let (m, ext) = mime(&name).map_or(("", ""), |(_, e, m)| (m, e));
    Ok(Json(
        json!({"id": id, "name": name, "thumbnail": "", "sourceFileType": m,
                   "providedFileType": m, "fileType": ext}),
    )
    .into_response())
}

async fn download(State(st): State<St>, d: DevUser, P((int, id)): P<(String, String)>) -> R {
    let (_, p) = provider(&st, &d.uid, &int)?;
    let (len, s) = p.open(&dec(&id).ok_or_else(nf)?).await?;
    let mut r = Body::from_stream(s).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    // unknown length: chunked, rather than a declared size the body might not match
    if let Some(n) = len {
        h.insert(header::CONTENT_LENGTH, n.into());
    }
    Ok(r)
}

#[allow(clippy::too_many_arguments)]
async fn upload(
    State(st): State<St>,
    d: DevUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P((int, folder_id)): P<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    body: Body,
) -> R {
    let (i, p) = provider(&st, &d.uid, &int)?;
    let dir = dec(&folder_id).ok_or_else(nf)?;
    let ext: String = q
        .get("fileType")
        .map(String::as_str)
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(10)
        .collect();
    if ext.is_empty() {
        return Err(err_json(400, "fileType is required"));
    }
    let stem = safe_name(q.get("name").map(String::as_str).unwrap_or(""));
    let mb = max_upload_mb();
    let cap = mb.saturating_mul(1 << 20);
    let too_big = move || err_json(413, format!("File is larger than {mb} MB."));
    let declared = h
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if declared.is_some_and(|n| n > cap) {
        return Err(too_big());
    }

    // the cap is enforced here, so every provider gets a body that stops at the limit
    let mut size = 0u64;
    let s = body
        .into_data_stream()
        .map(move |c| {
            let c = c.map_err(|e| err_json(400, e))?;
            size += c.len() as u64;
            if size > cap {
                return Err(too_big());
            }
            Ok(c)
        })
        .boxed();
    let (rel, stored) = p.put_new(&dir, &stem, &ext, s).await?;

    let detail = format!("{:?} {:?} {stored} bytes", i.name, rel);
    audit::log(&st.db, &d.uid, &ip(peer, &h), "integration.upload", &detail);
    Ok(Json(json!({ "id": enc(&rel) })).into_response())
}

/// Upload names in the order every provider tries them: `stem.ext`, `stem (2).ext`, ...
fn candidates<'a>(stem: &'a str, ext: &'a str) -> impl Iterator<Item = String> + 'a {
    (1..1000).map(move |n| match n {
        1 => format!("{stem}.{ext}"),
        _ => format!("{stem} ({n}).{ext}"),
    })
}

fn too_many_names() -> Response {
    err_json(409, "too many files with this name")
}

/// Removed on drop, so a client that disconnects mid-upload (the handler future is dropped at an
/// `.await`) leaves no temp file. NotFound after it was moved into place is expected.
pub struct TmpFile(pub PathBuf);

impl Drop for TmpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes `body` to `p` and returns its size; the caller's `TmpFile` removes it on any failure.
/// `durable` fsyncs, for a temp file that becomes the stored file.
async fn spool(p: &Path, mut body: UploadStream, durable: bool) -> R<u64> {
    use tokio::io::AsyncWriteExt;
    let mut f = tokio::fs::File::create(p).await.map_err(e500)?;
    let mut size = 0u64;
    while let Some(c) = body.next().await {
        let c = c?;
        size += c.len() as u64;
        f.write_all(&c).await.map_err(e500)?;
    }
    f.flush().await.map_err(e500)?;
    if durable {
        f.sync_all().await.map_err(e500)?;
    }
    Ok(size)
}

/// Never overwrite: `stem.ext`, then `stem (2).ext`, ... A hard link fails atomically when the name
/// is taken; filesystems without hard links fall back to check-then-rename.
fn place(tmp: &Path, folder: &Path, stem: &str, ext: &str) -> Result<PathBuf, Response> {
    for name in candidates(stem, ext) {
        let t = folder.join(name);
        match std::fs::hard_link(tmp, &t) {
            Ok(()) => return Ok(t),
            Err(e) if e.kind() == AlreadyExists => continue,
            Err(_) if t.symlink_metadata().is_err() => {
                std::fs::rename(tmp, &t).map_err(e500)?;
                return Ok(t);
            }
            Err(e) => return Err(e500(e)),
        }
    }
    Err(too_many_names())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("rmshelf-int-{}", uuid()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    #[test]
    fn resolve_rules() {
        let d = tmp();
        let root = d.join("root");
        std::fs::create_dir_all(root.join("Books")).unwrap();
        std::fs::create_dir_all(d.join("outside")).unwrap();
        assert_eq!(resolve(&root, "Books"), Some(root.join("Books")));
        assert_eq!(
            resolve(&root, "Books/"),
            Some(root.join("Books")),
            "trailing slash"
        );
        assert_eq!(
            resolve(&root, "./Books/./x"),
            Some(root.join("Books/x")),
            "missing part ok"
        );
        assert_eq!(resolve(&root, ""), Some(root.clone()), "empty = root");
        assert_eq!(
            resolve(&root, "Bücher/日本"),
            Some(root.join("Bücher/日本")),
            "unicode"
        );
        assert_eq!(resolve(&root, "../outside"), None);
        assert_eq!(resolve(&root, "Books/../../outside"), None);
        assert_eq!(resolve(&root, "Books/.."), None, "any .. is refused");
        assert_eq!(resolve(&root, "/etc"), None, "absolute");
        assert_eq!(resolve(&root, d.join("outside").to_str().unwrap()), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("outside"), root.join("esc")).unwrap();
            std::os::unix::fs::symlink(d.join("gone"), root.join("dangling")).unwrap();
            std::os::unix::fs::symlink(root.join("Books"), root.join("inside")).unwrap();
            assert_eq!(resolve(&root, "esc"), None, "symlink escape");
            assert_eq!(resolve(&root, "esc/new/deeper"), None, "through a symlink");
            assert_eq!(resolve(&root, "dangling"), None, "dangling symlink");
            assert_eq!(resolve(&root, "inside"), Some(root.join("Books")));
        }
        assert_eq!(clean("./a//b/"), "a/b");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn upload_names() {
        assert_eq!(safe_name("../../etc/passwd"), "etcpasswd");
        assert_eq!(safe_name("..hidden"), "hidden");
        assert_eq!(safe_name("a\\b:c\u{0}d\n"), "abcd");
        assert_eq!(safe_name("  "), "Untitled");
        assert_eq!(safe_name("Notizen über Bücher"), "Notizen über Bücher");
        assert!(safe_name(&"é".repeat(300)).len() <= 200);
    }

    #[test]
    fn ids_are_go_url_base64() {
        assert_eq!(enc("/Books/a.pdf"), "L0Jvb2tzL2EucGRm");
        assert_eq!(enc("/a"), "L2E=", "padded");
        assert_eq!(dec(&enc("/Books/./a.pdf")).as_deref(), Some("Books/a.pdf"));
        assert_eq!(dec(&enc("/")).as_deref(), Some(""));
        for bad in ["/../x", "/a/../../x", "//etc", "/a\\..\\b", "/a\0b"] {
            assert_eq!(dec(&enc(bad)), None, "{bad:?}");
        }
    }
}
