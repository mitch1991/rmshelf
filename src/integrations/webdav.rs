//! Provider `webdav`: tablet file access to one folder (`path`) on a generic WebDAV server. The
//! `Dav` is rooted at that folder, so every path the tablet sends stays inside it; the listing and
//! upload logic is the one Nextcloud uses (`nextcloud::Remote`).
use super::nextcloud::{probe, remote_path, server_url, upstream, Remote};
use super::{keep_secret, ByteStream, FileMeta, Folder, Provider, UploadStream, R};
use crate::util::*;
use crate::webdav::{Dav, DavError};
use crate::St;
use async_trait::async_trait;
use axum::response::Response;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

/// Stored in `integrations.config`. `password` never leaves the server (see `ui`).
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Cfg {
    pub url: String,
    pub user: String,
    pub password: String,
    /// `a/b` under `url`; `""` = `url` itself. `Path` as `Input` takes it, so it is never dropped.
    #[serde(alias = "Path")]
    pub path: String,
    pub allow_insecure_http: bool,
}

pub fn ui(c: &Cfg) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_default();
    v["secretSet"] = json!(!c.password.is_empty());
    v.as_object_mut().map(|o| o.remove("password"));
    v
}

fn bad(m: impl std::fmt::Display) -> Response {
    err_json(400, m)
}

/// Form input → config, without any request. A blank `password` keeps `old`'s only for the same
/// URL and user, so editing the URL cannot send the saved password to another host.
pub fn parse(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let mut c: Cfg = serde_json::from_value(v.clone()).map_err(bad)?;
    c.url = server_url(&c.url, c.allow_insecure_http, "WebDAV")?;
    c.user = c.user.trim().into();
    // Basic auth: a `:` would split the user name
    if c.user.is_empty() || c.user.contains(':') || c.user.chars().any(char::is_control) {
        return Err(bad("Enter the WebDAV user name."));
    }
    let p = c.path.trim().trim_matches('/');
    c.path = if p.is_empty() {
        String::new()
    } else {
        remote_path(p, "WebDAV")?
    };
    let new = std::mem::take(&mut c.password);
    let saved = old.map(|o| ((&o.url, &o.user), o.password.as_str()));
    c.password = keep_secret(new, (&c.url, &c.user), saved, "Enter the password.")?;
    Ok(c)
}

/// `parse`, then the folder is listed once, so a wrong password or folder fails at save time.
pub async fn validate(v: &Value, old: Option<&Cfg>) -> R<Cfg> {
    let c = parse(v, old)?;
    let list = async { folder(&c)?.list("", 0).await };
    let r = tokio::time::timeout(TEST_BUDGET, list).await;
    match r.unwrap_or(Err(DavError::Timeout)) {
        Ok(v) if v.iter().any(|e| e.path.is_empty() && e.dir) => Ok(c),
        Ok(_) => Err(bad("WebDAV sign-in failed: the folder is a file.")),
        Err(e) => Err(bad(format!("WebDAV sign-in failed: {}", hint(&e, false)))),
    }
}

/// The `Dav` rooted at the configured folder (checked by `parse`).
fn folder(c: &Cfg) -> crate::webdav::Res<Dav> {
    let mut u = Url::parse(&c.url).map_err(|e| DavError::Other(e.to_string()))?;
    if let Ok(mut s) = u.path_segments_mut() {
        s.pop_if_empty()
            .extend(c.path.split('/').filter(|s| !s.is_empty()));
    }
    Dav::plain(u.as_str(), &c.user, &c.password)
}

const TEST_BUDGET: Duration = Duration::from_secs(10);

/// Connection test for the admin form, shaped like Nextcloud's: sign in (the URL answers WebDAV
/// for this user), then the folder exists and takes a write (a probe is created and deleted).
pub async fn test(c: &Cfg) -> Value {
    let mut out = vec![];
    let done = tokio::time::timeout(TEST_BUDGET, checks(c, &mut out)).await;
    if done.is_err() {
        out.push(check(c, "WebDAV", Err(DavError::Timeout)));
    }
    let ok = out.iter().all(|x| x["ok"] == true);
    json!({ "ok": ok, "checks": out })
}

async fn checks(c: &Cfg, out: &mut Vec<Value>) {
    // the folder, as save and the tablet use it: an account may see only that, not the URL root
    let dav = match folder(c) {
        Ok(d) => d,
        Err(e) => return out.push(check(c, "Sign in", Err(e))),
    };
    match dav.list("", 0).await {
        // signed in; the folder check says what is wrong with it
        Ok(_) | Err(DavError::NotFound | DavError::Forbidden) => {
            out.push(check(c, "Sign in", Ok(format!("Signed in as {}.", c.user))))
        }
        Err(e) => return out.push(check(c, "Sign in", Err(e))),
    }
    let r = probe(&dav, "", &mut vec![]).await;
    out.push(check(c, &format!("Folder /{}", c.path), r));
}

fn check(c: &Cfg, name: &str, r: crate::webdav::Res<String>) -> Value {
    let (ok, msg) = match r {
        Ok(m) => (true, m),
        Err(e) => (false, hint(&e, name.starts_with("Folder "))),
    };
    let msg = crate::storage::scrub(&msg, &[&c.password]);
    json!({ "name": name, "ok": ok, "message": msg })
}

/// Fixed texts; transport details (hosts, IPs, ports) only go to the log.
fn hint(e: &DavError, folder: bool) -> String {
    match e {
        DavError::Auth => "Wrong user name or password.",
        DavError::NotFound if folder => "Folder not found on the WebDAV server.",
        DavError::NotFound => "No WebDAV folder at this URL.",
        DavError::Forbidden if folder => {
            "The WebDAV server denied access; the folder needs write permission."
        }
        DavError::Forbidden => "The WebDAV server denied access.",
        DavError::Tls => "The TLS certificate is not trusted (self-signed, expired, other name).",
        DavError::Timeout => "The WebDAV server did not answer within 10 seconds.",
        DavError::Redirect(s) => {
            return format!("The WebDAV server redirects ({s}); use the final URL.")
        }
        DavError::Unsupported => "The WebDAV server does not support this request.",
        e => {
            tracing::warn!("webdav: {e}");
            "Could not reach a WebDAV server at this URL."
        }
    }
    .into()
}

pub struct WebDav(Remote);

impl WebDav {
    pub fn new(st: &St, cfg: &Value) -> R<Self> {
        let c: Cfg = serde_json::from_value(cfg.clone()).map_err(e500)?;
        // a stored config went through `parse`; a hand-edited row must not widen the folder or
        // send the password in clear text
        server_url(&c.url, c.allow_insecure_http, "WebDAV")?;
        if !c.path.is_empty() {
            remote_path(&c.path, "WebDAV")?;
        }
        let who = "WebDAV server";
        let dav = folder(&c).map_err(|e| upstream(who, e))?;
        Ok(WebDav(Remote::new(st, dav, who)))
    }
}

#[async_trait]
impl Provider for WebDav {
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder> {
        self.0.timed(self.0.node(rel.into(), depth.max(1))).await
    }

    async fn meta(&self, rel: &str) -> R<FileMeta> {
        self.0.meta(rel).await
    }

    async fn open(&self, rel: &str) -> R<(Option<u64>, ByteStream)> {
        self.0.open(rel).await
    }

    async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)> {
        self.0.put_new(dir, stem, ext, body).await
    }
}
