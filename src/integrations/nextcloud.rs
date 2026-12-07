//! Provider `nextcloud`: config, its validation, and tablet file access over WebDAV. Folder
//! mappings pair a Nextcloud folder with an rmshelf folder. The tablet sees each mapping's
//! `remotePath` as a top-level folder; ids encode the real Nextcloud path, nothing outside the
//! mapped folders is reachable, and uploads to the top level go to the first mapping's folder.
use super::dav_remote::{self, bad, probe, remote_path, run_test, server_url};
use super::dav_remote::{budget_text, found, upstream, Remote, TestCtx, TEST_BUDGET};
use super::{keep_secret, Provider, UploadStream, R};
use super::{nf, ByteStream, FileMeta, Folder};
use crate::ncsync::Settings;
use crate::util::*;
use crate::webdav::{Dav, DavError, Entry};
use crate::St;
use async_trait::async_trait;
use axum::response::Response;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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

fn overlaps(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
}

/// Create/update input → stored config. Logs in once to learn the user ID, so a wrong password
/// fails here.
pub async fn validate(v: &Value, old: Option<&Cfg>) -> Result<Cfg, Response> {
    let mut c = parse(v, old)?;
    let login = Dav::new(&c.url, &c.user, &c.app_password).map_err(bad)?;
    let id = tokio::time::timeout(TEST_BUDGET, login.user_id()).await;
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

/// Connection test for the admin form: sign in, trash bin, and per mapping that the folder exists
/// and takes a write. `{"ok", "checks": [{"name", "ok", "message"}]}`; messages never carry the
/// app password.
pub async fn test(c: &Cfg) -> Value {
    let who = TestCtx {
        who: "Nextcloud",
        secret: &c.app_password,
        hint,
    };
    run_test(who, c, |c, out| Box::pin(checks(c, out))).await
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
    dav_remote::check(&c.app_password, hint, name, r)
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
        DavError::Timeout => return budget_text("Nextcloud"),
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
