//! Provider `nextcloud`: config, its validation, and tablet file access over WebDAV. Folder
//! mappings pair a Nextcloud folder with an rmshelf folder. The tablet sees each mapping's
//! `remotePath` as a top-level folder; ids encode the real Nextcloud path, nothing outside the
//! mapped folders is reachable, and uploads to the top level go to the first mapping's folder.
use super::{candidates, mime, nf, spool, too_many_names, ByteStream, FileMeta, Folder};
use super::{keep_secret, Provider, TmpFile, UploadStream, R};
use crate::ncsync::Settings;
use crate::util::*;
use crate::webdav::{Dav, DavError, Entry, Put};
use crate::St;
use async_trait::async_trait;
use axum::response::Response;
use futures::future::BoxFuture;
use futures::StreamExt;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Stored in `integrations.config`. `appPassword` never leaves the server (see `ui`).
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Cfg {
    pub url: String,
    /// Login name as typed; `user_id` is what Nextcloud's URLs use.
    pub user: String,
    pub user_id: String,
    pub app_password: String,
    pub mappings: Vec<Mapping>,
    pub allow_insecure_http: bool,
    #[serde(flatten)]
    pub sync: Settings,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Mapping {
    pub id: String,
    /// `a/b` under the user's files root.
    pub remote_path: String,
    /// rmshelf folder id; `""` = the top level.
    pub rm_folder: String,
}

pub fn ui(c: &Cfg) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_default();
    v["secretSet"] = json!(!c.app_password.is_empty());
    v.as_object_mut().map(|o| o.remove("appPassword"));
    v
}

fn bad(m: impl std::fmt::Display) -> Response {
    err_json(400, m)
}

/// Plain http only to this machine or a private network (not link-local: that is where cloud
/// metadata services live), by the literal host in the URL, never a resolved address, unless the admin opts in: the
/// app password would cross the internet in clear text.
fn local_host(u: &Url) -> bool {
    let h = u.host_str().unwrap_or("").trim_matches(['[', ']']);
    let v4 = |a: Ipv4Addr| a.is_loopback() || a.is_private();
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => v4(a),
        Ok(IpAddr::V6(a)) => a
            .to_ipv4_mapped()
            .map_or(a.is_loopback() || a.is_unique_local(), v4),
        Err(_) => h == "localhost",
    }
}

/// The server URL as typed → stored form (no trailing `/`); `who` names the server in errors.
pub(super) fn server_url(raw: &str, insecure_ok: bool, who: &str) -> R<String> {
    let u = Url::parse(raw.trim()).map_err(|_| {
        bad(format!(
            "Enter the {who} URL, e.g. https://cloud.example.com."
        ))
    })?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(bad(format!(
            "The {who} URL must be http(s)://host[/path], without a user name."
        )));
    }
    if u.scheme() == "http" && !insecure_ok && !local_host(&u) {
        return Err(bad("Use https:// or allow clear-text http explicitly."));
    }
    Ok(u.as_str().trim_end_matches('/').into())
}

pub(super) fn remote_path(p: &str, who: &str) -> Result<String, Response> {
    let p = p.trim().trim_end_matches('/');
    let segs_ok = p.split('/').all(|s| !matches!(s, "" | "." | ".."));
    let segs_ok = segs_ok && !p.chars().any(char::is_control);
    if p.is_empty() || p.starts_with('/') || p.contains('\\') || !segs_ok {
        return Err(bad(format!(
            "{who} folder {p:?}: use a path like Books/Shelf, without .., control characters or a leading /."
        )));
    }
    Ok(p.into())
}

fn overlaps(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
}

/// Create/update input → stored config. Logs in once to learn the user ID, so a wrong password
/// fails here.
pub async fn validate(v: &Value, old: Option<&Cfg>) -> Result<Cfg, Response> {
    let mut c = parse(v, old)?;
    let login = Dav::new(&c.url, &c.user, &c.app_password).map_err(bad)?;
    let id = tokio::time::timeout(Duration::from_secs(10), login.user_id()).await;
    let id = id.unwrap_or(Err(DavError::Timeout));
    c.user_id = id.map_err(|e| bad(format!("Nextcloud login failed: {e}")))?;
    // the ID becomes a URL segment: refuse here what the real client would refuse later
    Dav::new(&c.url, &c.user_id, &c.app_password).map_err(bad)?;
    Ok(c)
}

/// Form input → config, without any request. A blank `appPassword` keeps `old`'s, but only for
/// the same server and login, so editing the URL cannot send the saved password to another host.
pub fn parse(v: &Value, old: Option<&Cfg>) -> Result<Cfg, Response> {
    let mut v = v.clone();
    let sync = Settings::merge(&mut v, old.map(|o| &o.sync)).map_err(bad)?;
    let mut c: Cfg = serde_json::from_value(v).map_err(bad)?;
    c.sync = sync;
    c.url = server_url(&c.url, c.allow_insecure_http, "Nextcloud")?;
    c.user = c.user.trim().into();
    if c.user.is_empty() || c.user.chars().any(char::is_control) {
        return Err(bad("Enter the Nextcloud user name."));
    }
    let new = std::mem::take(&mut c.app_password);
    let saved = old.map(|o| ((&o.url, &o.user), o.app_password.as_str()));
    let missing = "Enter an app password.";
    c.app_password = keep_secret(new, (&c.url, &c.user), saved, missing)?;
    if c.mappings.is_empty() {
        return Err(bad("Add at least one folder mapping."));
    }
    let mut ids = vec![];
    for i in 0..c.mappings.len() {
        let m = &mut c.mappings[i];
        m.remote_path = remote_path(&m.remote_path, "Nextcloud")?;
        let id_ok =
            |s: &str| s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !id_ok(&m.rm_folder) {
            return Err(bad("Pick an rmshelf folder."));
        }
        if m.id.is_empty() || !id_ok(&m.id) || ids.contains(&m.id) {
            // the id keys the mapping's sync state: a client that leaves it out keeps it
            let same = |o: &&Mapping| o.remote_path == m.remote_path && o.rm_folder == m.rm_folder;
            let mut prev = old.into_iter().flat_map(|o| &o.mappings).filter(same);
            let prev = prev.find(|o| !ids.contains(&o.id));
            m.id = prev.map_or_else(uuid, |o| o.id.clone());
        }
        ids.push(m.id.clone());
        let m = &c.mappings[i];
        for o in &c.mappings[..i] {
            if m.rm_folder.is_empty() || o.rm_folder.is_empty() {
                return Err(bad("\"All files\" can only be used with a single mapping."));
            }
            // nested rmshelf folders are caught by the sync engine, which loads the document tree
            if overlaps(&m.remote_path, &o.remote_path) || m.rm_folder == o.rm_folder {
                return Err(bad(format!(
                    "Mappings {:?} and {:?} overlap; each folder can be in one mapping only.",
                    o.remote_path, m.remote_path
                )));
            }
        }
    }
    Ok(c)
}

/// Mapping ids whose sync state still describes the same two folders after an edit from `old`
/// to `new`: same server and account, and the mapping's folders unchanged on both sides.
pub fn kept_mappings(old: &Cfg, new: &Cfg) -> Vec<String> {
    if old.url != new.url || old.user_id != new.user_id {
        return vec![];
    }
    let same = |m: &&Mapping| {
        let o = old.mappings.iter().find(|o| o.id == m.id);
        o.is_some_and(|o| o.remote_path == m.remote_path && o.rm_folder == m.rm_folder)
    };
    let kept = new.mappings.iter().filter(same);
    kept.map(|m| m.id.clone()).collect()
}

/// The whole connection test gets this long; what finished before is still reported.
const TEST_BUDGET: Duration = Duration::from_secs(10);

/// Connection test for the admin form: sign in, trash bin, and per mapping that the folder exists
/// and takes a write. `{"ok", "checks": [{"name", "ok", "message"}]}`; messages never carry the
/// app password.
pub async fn test(c: &Cfg) -> Value {
    let mut out = vec![];
    let done = tokio::time::timeout(TEST_BUDGET, checks(c, &mut out)).await;
    if done.is_err() {
        out.push(check(c, "Nextcloud", Err(DavError::Timeout)));
    }
    let ok = out.iter().all(|x| x["ok"] == true);
    json!({ "ok": ok, "checks": out })
}

async fn checks(c: &Cfg, out: &mut Vec<Value>) {
    let id = match Dav::new(&c.url, &c.user, &c.app_password) {
        Ok(login) => login.user_id().await,
        Err(e) => Err(e),
    };
    let dav = match id.and_then(|id| Dav::new(&c.url, &id, &c.app_password)) {
        Ok(d) => d,
        // nothing else can work without a login
        Err(e) => return out.push(check(c, "Sign in", Err(e))),
    };
    out.push(check(c, "Sign in", Ok(format!("Signed in as {}.", c.user))));
    let trash = match dav.trash_enabled().await {
        Ok(false) => Err(DavError::NoTrash),
        r => r,
    };
    let on = trash.is_ok();
    out.push(check(c, "Trash bin", trash.map(|_| "Enabled.".into())));
    let mut gone = vec![];
    for m in &c.mappings {
        let r = probe(&dav, &m.remote_path, &mut gone).await;
        out.push(check(c, &format!("Folder {}", m.remote_path), r));
    }
    // one trash listing for all probes (it can be large); a failure here is not the folder's
    if on && !gone.is_empty() {
        if let Err(e) = purge(&dav, &gone).await {
            tracing::warn!("nextcloud test: trash cleanup: {e}");
            let m = "The test files (.rmshelf-probe-…) are left in the Nextcloud trash bin.";
            out.push(json!({ "name": "Clean up", "ok": false, "message": m }));
        }
    }
}

/// `dir` is a folder and takes a new file: a probe is created and deleted; its path goes to `gone`
/// so its trash bin entry (matched by original path, the name is unique) can be purged.
pub(super) async fn probe(
    dav: &Dav,
    dir: &str,
    gone: &mut Vec<String>,
) -> crate::webdav::Res<String> {
    let v = dav.list(dir, 0).await?;
    if !v.iter().any(|e| e.path == dir && e.dir) {
        return Err(DavError::NotFound);
    }
    let p = join(dir, &format!(".rmshelf-probe-{}", uuid()));
    let w = dav.put(&p, Put::New, 0, Vec::new().into()).await?;
    // a proxy may rewrite the etag; the name is a fresh UUID, so no one else's file can match
    let mut r = dav.remove(&p, w.etag.as_deref()).await;
    if r == Err(DavError::Precondition) {
        r = dav.remove(&p, None).await;
    }
    if let Err(e) = r {
        tracing::warn!("connection test: removing {p}: {e}");
        return Ok(format!("Writable, but could not remove {}.", base(&p)));
    }
    gone.push(p);
    Ok("Exists and is writable.".into())
}

async fn purge(dav: &Dav, gone: &[String]) -> crate::webdav::Res<()> {
    let ours = |e: &&Entry| {
        let o = e.orig.as_deref().map(|o| o.trim_start_matches('/'));
        gone.iter().any(|p| o == Some(p.as_str()))
    };
    for e in dav.trash().await?.iter().filter(ours) {
        dav.trash_purge(&e.path).await?;
    }
    Ok(())
}

fn check(c: &Cfg, name: &str, r: crate::webdav::Res<String>) -> Value {
    let (ok, msg) = match r {
        Ok(m) => (true, m),
        Err(e) => (false, hint(&e, name)),
    };
    let msg = crate::storage::scrub(&msg, &[&c.app_password]);
    json!({ "name": name, "ok": ok, "message": msg })
}

/// Fixed texts, worded for the check `name`. Transport details (hosts, IPs, ports) only go to the
/// log: the URL is the admin's, but the answer must not map an internal network.
fn hint(e: &DavError, name: &str) -> String {
    let folder = name.starts_with("Folder ");
    match e {
        DavError::Auth => "Wrong user name or app password. Create one under Settings → Security.",
        DavError::NotFound if folder => "Folder not found on Nextcloud.",
        DavError::NotFound => "No Nextcloud WebDAV endpoint at this URL.",
        DavError::Forbidden if folder => {
            "Nextcloud denied access; the folder needs write permission."
        }
        DavError::Forbidden => "Nextcloud denied access.",
        DavError::Tls => "The TLS certificate is not trusted (self-signed, expired, other name).",
        DavError::Timeout => "Nextcloud did not answer within 10 seconds.",
        DavError::NoTrash => "The trash bin app is disabled; rmshelf deletes nothing there.",
        DavError::Redirect(_) => return e.to_string(),
        e => {
            tracing::warn!("nextcloud test: {name}: {e}");
            "Could not reach Nextcloud at this URL."
        }
    }
    .into()
}

/// One constant text per error, so nothing the server sent (hosts, paths, status lines) can reach
/// the tablet, also if a variant carries text later. The full error goes to the log.
fn up(e: DavError) -> Response {
    upstream("Nextcloud", e)
}

/// `up` for the server named `who`.
pub(super) fn upstream(who: &str, e: DavError) -> Response {
    let (code, msg) = match e {
        DavError::NotFound => return nf(),
        DavError::Auth | DavError::Forbidden => (502, format!("{who} refused access")),
        DavError::Conflict | DavError::Precondition => {
            (409, format!("the folder changed on {who}"))
        }
        DavError::Timeout => (504, format!("{who} did not answer in time")),
        DavError::Tls => (502, format!("{who} TLS certificate is not trusted")),
        DavError::Unsupported => (501, format!("not supported by {who}")),
        DavError::Redirect(_) | DavError::Status(_) | DavError::NoTrash | DavError::Other(_) => {
            (502, format!("{who} is unreachable"))
        }
    };
    // the variant, not `Display`: those texts are worded for Nextcloud
    tracing::warn!("{who}: {e:?}");
    err_json(code, msg)
}

/// A whole tablet request (a deep browse is many PROPFINDs) gets this long.
const BUDGET: Duration = Duration::from_secs(30);

/// Temp files a crash left behind (`TmpFile` never dropped) are older than any live upload.
const STALE: Duration = Duration::from_secs(24 * 3600);

/// The folders that exist: a 404 (deleted meanwhile) is dropped, other errors fail the browse.
fn found(v: Vec<R<Folder>>) -> R<Vec<Folder>> {
    let gone = |r: &R<Folder>| matches!(r, Err(e) if e.status() == 404);
    v.into_iter().filter(|r| !gone(r)).collect()
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn file(e: &Entry) -> FileMeta {
    FileMeta {
        rel: format!("/{}", e.path),
        name: base(&e.path).into(),
        size: e.size,
        modified: e.modified.unwrap_or_default(),
    }
}

pub struct Nextcloud {
    r: Remote,
    roots: Vec<String>,
}

impl Nextcloud {
    pub fn new(st: &St, cfg: &Value) -> Result<Self, Response> {
        let c: Cfg = serde_json::from_value(cfg.clone()).map_err(e500)?;
        let dav = Dav::new(&c.url, &c.user_id, &c.app_password).map_err(up)?;
        let roots = c.mappings.into_iter().map(|m| m.remote_path).collect();
        Ok(Nextcloud {
            r: Remote::new(st, dav, "Nextcloud"),
            roots,
        })
    }

    fn check(&self, rel: &str) -> Result<(), Response> {
        let inside = |r: &String| rel == r || rel.starts_with(&format!("{r}/"));
        self.roots.iter().any(inside).then_some(()).ok_or_else(nf)
    }
}

/// Tablet file access over WebDAV, shared with provider `webdav`. Paths are relative to the
/// `Dav`'s files root and not checked here; `who` names the server in error texts.
pub(super) struct Remote {
    dav: Dav,
    who: &'static str,
    tmp: std::path::PathBuf,
}

impl Remote {
    pub(super) fn new(st: &St, dav: Dav, who: &'static str) -> Self {
        let tmp = st.cfg.datadir.join("tmp");
        Remote { dav, who, tmp }
    }

    fn up(&self, e: DavError) -> Response {
        upstream(self.who, e)
    }

    pub(super) async fn timed<T>(&self, f: impl std::future::Future<Output = R<T>>) -> R<T> {
        let late = |_| {
            Err(err_json(
                504,
                format!("{} did not answer in time", self.who),
            ))
        };
        tokio::time::timeout(BUDGET, f).await.unwrap_or_else(late)
    }

    /// `rel` (its own entry, which must be a folder) and its children. `Dav::list` already
    /// guarantees the requested entry comes first; it is still looked up, never indexed.
    async fn dir(&self, rel: &str, depth: u8) -> R<(Entry, Vec<Entry>)> {
        let mut v = self.dav.list(rel, depth).await.map_err(|e| self.up(e))?;
        let me = v.iter().position(|e| e.path == rel).ok_or_else(nf)?;
        let me = v.swap_remove(me);
        me.dir.then_some((me, v)).ok_or_else(nf)
    }

    /// `rel` and `depth` levels below it, like localfs `visit`; depth 0 only checks it is a folder.
    /// Subfolders are listed a few at a time; one deleted meanwhile is left out, not an error.
    pub(super) fn node(&self, rel: String, depth: u32) -> BoxFuture<'_, R<Folder>> {
        Box::pin(async move {
            let (_, mut kids) = self.dir(&rel, if depth == 0 { 0 } else { 1 }).await?;
            let mut out = Folder::new(&format!("/{rel}"), base(&rel));
            kids.retain(|e| !base(&e.path).starts_with('.'));
            kids.sort_by(|a, b| a.path.cmp(&b.path));
            let (dirs, files): (Vec<_>, Vec<_>) = kids.into_iter().partition(|e| e.dir);
            let files = files.iter().filter(|e| mime(base(&e.path)).is_some());
            out.files = files.map(file).collect();
            let sub = |e: Entry| match depth {
                1 => {
                    Box::pin(async move { Ok(Folder::new(&format!("/{}", e.path), base(&e.path))) })
                }
                _ => self.node(e.path, depth - 1),
            };
            let subs = futures::stream::iter(dirs).map(sub).buffered(4);
            out.folders = found(subs.collect().await)?;
            Ok(out)
        })
    }

    /// Names already in folder `dir`; 404 unless it is a folder.
    async fn names(&self, dir: &str) -> R<Vec<String>> {
        let (_, kids) = self.dir(dir, 1).await?;
        Ok(kids.iter().map(|e| base(&e.path).to_string()).collect())
    }

    fn sweep(&self) {
        for e in std::fs::read_dir(&self.tmp).into_iter().flatten().flatten() {
            let age = e.metadata().and_then(|m| m.modified()).map(|t| t.elapsed());
            // the name predates the webdav provider; kept so older leftovers are still swept
            if e.file_name().to_string_lossy().starts_with("nc-upload-")
                && age.is_ok_and(|a| a.is_ok_and(|a| a > STALE))
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    pub(super) async fn meta(&self, rel: &str) -> R<FileMeta> {
        let v = self.timed(async { self.dav.list(rel, 0).await.map_err(|e| self.up(e)) });
        let v = v.await?;
        let f = v.iter().find(|e| e.path == rel && !e.dir);
        f.map(file).ok_or_else(nf)
    }

    /// The PROPFIND (cheap, Depth 0) refuses folders; the length is the GET's own, and unknown
    /// (chunked) when it sent none, so a file changed in between cannot get a wrong length.
    pub(super) async fn open(&self, rel: &str) -> R<(Option<u64>, ByteStream)> {
        self.meta(rel).await?;
        let get = async { self.dav.get(rel).await.map_err(|e| self.up(e)) };
        let (len, s) = self.timed(get).await?;
        Ok((len, s.boxed()))
    }

    /// `stem.ext` (or `stem (2).ext`, ...) in folder `dir` (`""` = the files root), never
    /// overwriting.
    pub(super) async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)> {
        // before spooling: a file id or a missing folder fails without writing the body to disk
        let mut taken = self.timed(self.names(dir)).await?;
        // WebDAV needs the length up front (see `Dav::put`), so the body is spooled first
        std::fs::create_dir_all(&self.tmp).map_err(e500)?;
        self.sweep();
        let tmp = TmpFile(self.tmp.join(format!("nc-upload-{}.tmp", uuid())));
        let size = spool(&tmp.0, body, false).await?;
        if !self.dav.is_nextcloud() {
            return self.put_moved(&tmp.0, size, (dir, stem, ext), &taken).await;
        }
        // the free name comes from the listing, so the body is sent once; If-None-Match only
        // guards against a file created in between, and then the folder is listed again
        for _ in 0..3 {
            let name = candidates(stem, ext).find(|n| !taken.contains(n));
            let path = join(dir, &name.ok_or_else(too_many_names)?);
            let f = tokio::fs::File::open(&tmp.0).await.map_err(e500)?;
            match self.dav.put(&path, Put::New, size, f.into()).await {
                Ok(_) => return Ok((format!("/{path}"), size)),
                Err(DavError::Precondition) => taken = self.timed(self.names(dir)).await?,
                Err(e) => return Err(self.up(e)),
            }
        }
        Err(err_json(409, "the folder keeps changing; try again"))
    }

    /// Upload to a generic server, which may ignore `If-None-Match` on PUT: the body goes to a
    /// fresh hidden name first and is then renamed with `MOVE` + `Overwrite: F` (RFC 4918), which
    /// refuses a taken name on the server side, so a file created meanwhile is never replaced.
    async fn put_moved(
        &self,
        tmp: &std::path::Path,
        size: u64,
        (dir, stem, ext): (&str, &str, &str),
        taken: &[String],
    ) -> R<(String, u64)> {
        let part = join(dir, &format!(".rmshelf-upload-{}", uuid()));
        let f = tokio::fs::File::open(tmp).await.map_err(e500)?;
        let put = self.dav.put(&part, Put::New, size, f.into()).await;
        put.map_err(|e| self.up(e))?;
        let mut r = Err(too_many_names());
        for name in candidates(stem, ext).filter(|n| !taken.contains(n)) {
            let path = join(dir, &name);
            match self.dav.mv(&part, &path, None).await {
                Ok(_) => return Ok((format!("/{path}"), size)),
                Err(DavError::Precondition) => continue,
                Err(e) => {
                    r = Err(self.up(e));
                    break;
                }
            }
        }
        // the part file is ours (fresh UUID): no trash bin needed to remove it
        if let Err(e) = self.dav.remove(&part, None).await {
            tracing::warn!("{}: removing {part}: {e}", self.who);
        }
        r
    }
}

#[async_trait]
impl Provider for Nextcloud {
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder> {
        if !rel.is_empty() {
            self.check(rel)?;
            return self.r.timed(self.r.node(rel.into(), depth.max(1))).await;
        }
        // the mapped folders; one deleted on Nextcloud is left out, at any depth
        let one = |r: &String| self.r.node(r.clone(), depth.saturating_sub(1));
        let all = futures::stream::iter(&self.roots).map(one).buffered(4);
        let mut out = Folder::new("/", "");
        out.folders = found(self.r.timed(async { Ok(all.collect().await) }).await?)?;
        Ok(out)
    }

    async fn meta(&self, rel: &str) -> R<FileMeta> {
        self.check(rel)?;
        self.r.meta(rel).await
    }

    async fn open(&self, rel: &str) -> R<(Option<u64>, ByteStream)> {
        self.check(rel)?;
        self.r.open(rel).await
    }

    async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)> {
        let first = self.roots.first().ok_or_else(nf)?;
        let dir = if dir.is_empty() { first } else { dir };
        self.check(dir)?;
        self.r.put_new(dir, stem, ext, body).await
    }
}

/// `n` in folder `dir` (`""` = the files root).
fn join(dir: &str, n: &str) -> String {
    match dir {
        "" => n.to_string(),
        _ => format!("{dir}/{n}"),
    }
}

/// Uploads to a generic server (If-None-Match ignored) go through a hidden part file and
/// `MOVE` + `Overwrite: F`: a file created after the listing is skipped, never replaced.
#[tokio::test]
async fn generic_upload_never_overwrites() {
    use crate::webdav_fake::{Fake, PASS, PLAIN, USER};
    let f = Fake::start().await;
    f.fs.lock().unwrap().put("Books", None);
    f.fs.lock().unwrap().put("Books/a.pdf", Some(b"old"));
    let url = format!("{}{PLAIN}", f.url);
    let dav = Dav::plain(&url, USER, PASS).unwrap();
    let tmp = std::env::temp_dir().join(format!("rmshelf-dav-{}", uuid()));
    let r = Remote {
        dav,
        who: "WebDAV server",
        tmp: tmp.clone(),
    };
    // someone else's file appears between the listing and the rename
    f.fs.lock().unwrap().before = Some(("MOVE", |fs| fs.put("Books/a (2).pdf", Some(b"them"))));
    let body = futures::stream::iter([Ok(bytes::Bytes::from_static(b"new"))]).boxed();
    let got = r.put_new("Books", "a", "pdf", body).await.unwrap();
    assert_eq!(got, ("/Books/a (3).pdf".to_string(), 3));
    for (p, want) in [
        ("a.pdf", "old"),
        ("a (2).pdf", "them"),
        ("a (3).pdf", "new"),
    ] {
        let n = f.get(&format!("Books/{p}")).unwrap();
        assert_eq!(n.data.unwrap(), want.as_bytes(), "{p}");
    }
    let fs = f.fs.lock().unwrap();
    assert!(!fs.nodes.keys().any(|k| k.contains(".rmshelf-upload-")));
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn clear_text_only_to_local_hosts() {
    let local = |u: &str| local_host(&Url::parse(&format!("http://{u}/")).unwrap());
    let yes = "localhost 127.0.0.1 10.0.0.2 [::1] [fd00::1] [::ffff:192.168.1.2]";
    assert!(yes.split(' ').all(local), "{yes}");
    let no = "cloud.example.com 169.254.169.254 [fe80::1] 8.8.8.8 [2001:db8::1] [::ffff:8.8.8.8]";
    assert!(!no.split(' ').any(local), "{no}");
}

#[tokio::test]
async fn upstream_errors_are_fixed_texts() {
    let body = |e| async move {
        let r = up(e);
        let b = axum::body::to_bytes(r.into_body(), 1 << 10).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    };
    let leak = DavError::Other("connect to 10.1.2.3:8443: refused".into());
    assert_eq!(body(leak).await, r#"{"error":"Nextcloud is unreachable"}"#);
    assert_eq!(up(DavError::NotFound).status(), 404);
    assert_eq!(up(DavError::Auth).status(), 502);
}
