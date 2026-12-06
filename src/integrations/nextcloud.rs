//! Provider `nextcloud`: config and its validation. Folder mappings pair a Nextcloud folder with
//! an rmshelf folder; the tablet will see each mapping's `remotePath` as a top-level folder.
use crate::util::*;
use crate::webdav::{Dav, DavError};
use axum::response::Response;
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

#[test]
fn clear_text_only_to_local_hosts() {
    let local = |u: &str| local_host(&Url::parse(&format!("http://{u}/")).unwrap());
    let yes =
        "localhost 127.0.0.1 10.0.0.2 169.254.1.1 [::1] [fd00::1] [fe80::1] [::ffff:192.168.1.2]";
    assert!(yes.split(' ').all(local), "{yes}");
    let no = "cloud.example.com 8.8.8.8 [2001:db8::1] [::ffff:8.8.8.8]";
    assert!(!no.split(' ').any(local), "{no}");
}
