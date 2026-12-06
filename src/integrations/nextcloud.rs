//! Provider `nextcloud`: config, its validation, and tablet file access over WebDAV. Folder
//! mappings pair a Nextcloud folder with an rmshelf folder. The tablet sees each mapping's
//! `remotePath` as a top-level folder; ids encode the real Nextcloud path, nothing outside the
//! mapped folders is reachable, and uploads to the top level go to the first mapping's folder.
use super::localfs::{spool, TmpFile};
use super::{mime, nf, ByteStream, FileMeta, Folder, Provider, UploadStream, R};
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

/// Plain http only to this machine or a private network, unless the admin opts in: the app
/// password would cross the internet in clear text.
fn local_host(u: &Url) -> bool {
    let h = u.host_str().unwrap_or("").trim_matches(['[', ']']);
    let v4 = |a: Ipv4Addr| a.is_loopback() || a.is_private() || a.is_link_local();
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => v4(a),
        Ok(IpAddr::V6(a)) => a.to_ipv4_mapped().map_or(
            a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
            v4,
        ),
        Err(_) => h == "localhost",
    }
}

fn remote_path(p: &str) -> Result<String, Response> {
    let p = p.trim().trim_end_matches('/');
    let segs_ok = p.split('/').all(|s| !matches!(s, "" | "." | ".."));
    let segs_ok = segs_ok && !p.chars().any(char::is_control);
    if p.is_empty() || p.starts_with('/') || p.contains('\\') || !segs_ok {
        return Err(bad(format!(
            "Nextcloud folder {p:?}: use a path like Books/Shelf, without .., control characters or a leading /."
        )));
    }
    Ok(p.into())
}

fn overlaps(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
}

/// Create/update input → stored config. A blank `appPassword` keeps `old`'s, but only for the same
/// server and login, so editing the URL cannot send the saved password to another host. Logs in
/// once to learn the user ID, so a wrong password fails here.
pub async fn validate(v: &Value, old: Option<&Cfg>) -> Result<Cfg, Response> {
    let mut c: Cfg = serde_json::from_value(v.clone()).map_err(bad)?;
    let u = Url::parse(c.url.trim())
        .map_err(|_| bad("Enter the Nextcloud URL, e.g. https://cloud.example.com."))?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(bad(
            "The Nextcloud URL must be http(s)://host[/path], without a user name.",
        ));
    }
    if u.scheme() == "http" && !c.allow_insecure_http && !local_host(&u) {
        return Err(bad("Use https:// or allow clear-text http explicitly."));
    }
    c.url = u.as_str().trim_end_matches('/').into();
    c.user = c.user.trim().into();
    if c.user.is_empty() || c.user.chars().any(char::is_control) {
        return Err(bad("Enter the Nextcloud user name."));
    }
    if c.app_password.is_empty() {
        c.app_password = old
            .filter(|o| o.url == c.url && o.user == c.user)
            .map(|o| o.app_password.clone())
            .ok_or_else(|| bad("Enter an app password."))?;
    }
    if c.mappings.is_empty() {
        return Err(bad("Add at least one folder mapping."));
    }
    let mut ids = vec![];
    for i in 0..c.mappings.len() {
        let m = &mut c.mappings[i];
        m.remote_path = remote_path(&m.remote_path)?;
        let id_ok =
            |s: &str| s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !id_ok(&m.rm_folder) {
            return Err(bad("Pick an rmshelf folder."));
        }
        if m.id.is_empty() || !id_ok(&m.id) || ids.contains(&m.id) {
            m.id = uuid();
        }
        ids.push(m.id.clone());
        let m = &c.mappings[i];
        for o in &c.mappings[..i] {
            // nested rmshelf folders are caught by the sync engine, which loads the document tree
            let rm = m.rm_folder == o.rm_folder || m.rm_folder.is_empty() || o.rm_folder.is_empty();
            if overlaps(&m.remote_path, &o.remote_path) || rm {
                return Err(bad(format!(
                    "Mappings {:?} and {:?} overlap; each folder can be in one mapping only.",
                    o.remote_path, m.remote_path
                )));
            }
        }
    }
    let login = Dav::new(&c.url, &c.user, &c.app_password).map_err(bad)?;
    let id = tokio::time::timeout(Duration::from_secs(10), login.user_id()).await;
    let id = id.unwrap_or(Err(DavError::Timeout));
    c.user_id = id.map_err(|e| bad(format!("Nextcloud login failed: {e}")))?;
    // the ID becomes a URL segment: refuse here what the real client would refuse later
    Dav::new(&c.url, &c.user_id, &c.app_password).map_err(bad)?;
    Ok(c)
}

/// Fixed texts only: nothing the server sent reaches the tablet.
fn up(e: DavError) -> Response {
    match e {
        DavError::NotFound => nf(),
        DavError::Other(_) => err_json(502, "Nextcloud is unreachable"),
        e => err_json(502, e),
    }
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
    dav: Dav,
    roots: Vec<String>,
    tmp: std::path::PathBuf,
}

impl Nextcloud {
    pub fn new(st: &St, cfg: &Value) -> Result<Self, Response> {
        let c: Cfg = serde_json::from_value(cfg.clone()).map_err(e500)?;
        let dav = Dav::new(&c.url, &c.user_id, &c.app_password).map_err(up)?;
        let roots = c.mappings.into_iter().map(|m| m.remote_path).collect();
        let tmp = st.cfg.datadir.join("tmp");
        Ok(Nextcloud { dav, roots, tmp })
    }

    fn check(&self, rel: &str) -> Result<(), Response> {
        let inside = |r: &String| rel == r || rel.starts_with(&format!("{r}/"));
        self.roots.iter().any(inside).then_some(()).ok_or_else(nf)
    }

    /// `rel` and `depth` (≥ 1) levels below it, like localfs `visit`.
    fn walk<'a>(&'a self, rel: &'a str, depth: u32) -> BoxFuture<'a, R<Folder>> {
        Box::pin(async move {
            let v = self.dav.list(rel, 1).await.map_err(up)?;
            if !v[0].dir {
                return Err(nf());
            }
            let mut out = Folder::new(&format!("/{rel}"), base(rel));
            for e in &v[1..] {
                if base(&e.path).starts_with('.') {
                    continue;
                } else if !e.dir && mime(base(&e.path)).is_some() {
                    out.files.push(file(e));
                } else if e.dir && depth > 1 {
                    out.folders.push(self.walk(&e.path, depth - 1).await?);
                } else if e.dir {
                    out.folders
                        .push(Folder::new(&format!("/{}", e.path), base(&e.path)));
                }
            }
            Ok(out)
        })
    }
}

#[async_trait]
impl Provider for Nextcloud {
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder> {
        if !rel.is_empty() {
            self.check(rel)?;
            return self.walk(rel, depth.max(1)).await;
        }
        let mut out = Folder::new("/", "");
        for r in &self.roots {
            // a mapped folder deleted on Nextcloud must not hide the others
            match depth {
                0 | 1 => out.folders.push(Folder::new(&format!("/{r}"), base(r))),
                _ => match self.walk(r, depth - 1).await {
                    Ok(f) => out.folders.push(f),
                    Err(e) if e.status() == 404 => {}
                    Err(e) => return Err(e),
                },
            }
        }
        Ok(out)
    }

    async fn meta(&self, rel: &str) -> R<FileMeta> {
        self.check(rel)?;
        let v = self.dav.list(rel, 0).await.map_err(up)?;
        (!v[0].dir).then(|| file(&v[0])).ok_or_else(nf)
    }

    async fn open(&self, rel: &str) -> R<(u64, ByteStream)> {
        let size = self.meta(rel).await?.size;
        let (len, s) = self.dav.get(rel).await.map_err(up)?;
        Ok((len.unwrap_or(size), s.boxed()))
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
        // WebDAV needs the length up front (see `Dav::put`), so the body is spooled first
        std::fs::create_dir_all(&self.tmp).map_err(e500)?;
        let tmp = TmpFile(self.tmp.join(format!("nc-upload-{}.tmp", uuid())));
        let size = spool(&tmp.0, body).await?;
        for n in 1..1000 {
            let name = if n == 1 {
                format!("{stem}.{ext}")
            } else {
                format!("{stem} ({n}).{ext}")
            };
            let path = format!("{dir}/{name}");
            let f = tokio::fs::File::open(&tmp.0).await.map_err(e500)?;
            match self.dav.put(&path, Put::New, size, f.into()).await {
                Ok(_) => return Ok((format!("/{path}"), size)),
                Err(DavError::Precondition) => continue,
                Err(e) => return Err(up(e)),
            }
        }
        Err(err_json(409, "too many files with this name"))
    }
}

#[test]
fn clear_text_only_to_local_hosts() {
    let local = |u: &str| local_host(&Url::parse(&format!("http://{u}/")).unwrap());
    let yes =
        "localhost 127.0.0.1 10.0.0.2 169.254.1.1 [::1] [fd00::1] [fe80::1] [::ffff:192.168.1.2]";
    assert!(yes.split(' ').all(local), "{yes}");
    let no = "cloud.example.com 8.8.8.8 [2001:db8::1] [::ffff:8.8.8.8]";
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
