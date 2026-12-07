//! In-process fake of Nextcloud's WebDAV (files + trash bin) for tests: fileids, etags, the
//! conditional headers, `Overwrite: F`, a trash bin that can be switched off, a redirecting path.
//! Under `PLAIN` the same files act as a generic WebDAV server at its weakest: no `oc:` props or
//! headers, and `If-None-Match` ignored (`Overwrite: F` on MOVE is still honoured).
//! Shared by the client tests and, later, the provider and sync engine tests.
use crate::webdav::Dav;
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::STANDARD, Engine};
use quick_xml::escape::escape as esc;
use reqwest::Url;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const USER: &str = "alice";
pub const PASS: &str = "app-pass-Secr3t";
const FILES: &str = "/remote.php/dav/files/alice";
const TRASH: &str = "/remote.php/dav/trashbin/alice/trash";
/// The same files as a generic WebDAV server serves them (for `Dav::plain`).
pub const PLAIN: &str = "/dav";

#[derive(Clone)]
pub struct Node {
    /// `None` = folder
    pub data: Option<Vec<u8>>,
    pub etag: String,
    pub fileid: u64,
}

pub type Hook = (&'static str, fn(&mut Fs));

#[derive(Default)]
pub struct Fs {
    pub nodes: BTreeMap<String, Node>,
    /// `None` = trash bin app disabled; entries are (trash name, original path, node)
    pub trash: Option<Vec<(String, String, Node)>>,
    /// Runs once, before the next request with this method: another client's edit in between.
    pub before: Option<Hook>,
    next: u64,
}

impl Fs {
    fn node(&mut self, data: Option<Vec<u8>>, fileid: Option<u64>) -> Node {
        self.next += 1;
        let fileid = fileid.unwrap_or(self.next);
        Node {
            data,
            etag: format!("\"e{}\"", self.next),
            fileid,
        }
    }
    pub fn put(&mut self, path: &str, data: Option<&[u8]>) {
        // an overwrite keeps the fileid, like a PUT
        let id = self.nodes.get(path).map(|n| n.fileid);
        let n = self.node(data.map(<[u8]>::to_vec), id);
        self.nodes.insert(path.into(), n);
        self.touch(path);
    }
    /// Like Nextcloud, a change gives every folder above it a new etag.
    fn touch(&mut self, mut p: &str) {
        while !p.is_empty() {
            p = parent(p);
            self.next += 1;
            let e = format!("\"e{}\"", self.next);
            if let Some(n) = self.nodes.get_mut(p) {
                n.etag = e;
            }
        }
    }
}

pub struct Fake {
    pub url: String,
    pub fs: Arc<Mutex<Fs>>,
}

impl Fake {
    /// Starts with an empty files root and the trash bin enabled.
    pub async fn start() -> Fake {
        let mut fs = Fs {
            trash: Some(vec![]),
            ..Fs::default()
        };
        fs.put("", None);
        let fs = Arc::new(Mutex::new(fs));
        let f2 = fs.clone();
        let app = axum::Router::new().fallback(move |r: Request<Body>| handle(f2.clone(), r));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Fake { url, fs }
    }
    pub fn dav(&self) -> Dav {
        Dav::new(&self.url, USER, PASS).unwrap()
    }
    pub fn get(&self, path: &str) -> Option<Node> {
        self.fs.lock().unwrap().nodes.get(path).cloned()
    }
}

fn parent(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(a, _)| a)
}

fn rel(url_path: &str, prefix: &str) -> Option<String> {
    let p = percent_encoding::percent_decode_str(url_path)
        .decode_utf8()
        .ok()?;
    // segment aligned, like the client's `below`: `/files/alicebob` is not alice's `bob`
    let r = p
        .strip_prefix(prefix)
        .filter(|r| r.is_empty() || r.starts_with('/'))?;
    Some(r.trim_matches('/').to_string())
}

fn href(prefix: &str, path: &str) -> String {
    let mut u = Url::parse(&format!("http://x{prefix}/")).unwrap();
    u.path_segments_mut()
        .unwrap()
        .pop_if_empty()
        .extend(path.split('/').filter(|s| !s.is_empty()));
    u.path().to_string()
}

fn entry(href: &str, n: &Node, extra: &str) -> String {
    entry_as(href, n, extra, true)
}

/// `nc`: with Nextcloud's `oc:` props.
fn entry_as(href: &str, n: &Node, extra: &str, nc: bool) -> String {
    let (rt, len) = match &n.data {
        None => ("<d:collection/>".to_string(), String::new()),
        Some(d) => (
            String::new(),
            format!("<d:getcontentlength>{}</d:getcontentlength>", d.len()),
        ),
    };
    let oc = match nc {
        true => format!(
            "<oc:fileid>{}</oc:fileid><oc:permissions>RGDNVW</oc:permissions>",
            n.fileid
        ),
        false => String::new(),
    };
    format!(
        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype>{rt}</d:resourcetype>\
         <d:getetag>{}</d:getetag>{len}<d:getlastmodified>Sat, 05 Dec 2026 10:00:00 GMT</d:getlastmodified>\
         {oc}{extra}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
        esc(href),
        esc(&n.etag),
    )
}

fn multistatus(body: String) -> Response {
    let x = format!(
        r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns">{body}</d:multistatus>"#
    );
    (StatusCode::MULTI_STATUS, x).into_response()
}

fn written(n: &Node, s: StatusCode) -> Response {
    let id = format!("{:08}ocfake", n.fileid);
    (s, [("ETag", n.etag.as_str()), ("OC-FileId", id.as_str())]).into_response()
}

async fn handle(fs: Arc<Mutex<Fs>>, r: Request<Body>) -> Response {
    let (parts, body) = r.into_parts();
    let h = &parts.headers;
    let path = parts.uri.path().to_string();
    if path.starts_with("/redirect") {
        let to = [("Location", "http://elsewhere.invalid/")];
        return (StatusCode::FOUND, to).into_response();
    }
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASS}")));
    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(auth.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if path.trim_end_matches('/') == "/remote.php/dav" {
        let p = "<d:current-user-principal><d:href>/remote.php/dav/principals/users/alice/</d:href></d:current-user-principal>";
        let r = format!("<d:response><d:href>/remote.php/dav/</d:href><d:propstat><d:prop>{p}</d:prop></d:propstat></d:response>");
        return multistatus(r);
    }
    let data = to_bytes(body, usize::MAX).await.unwrap().to_vec();
    let mut fs = fs.lock().unwrap();
    if let Some((_, f)) = fs.before.filter(|b| b.0 == parts.method.as_str()) {
        fs.before = None;
        f(&mut fs);
    }
    match rel(&path, TRASH) {
        Some(p) => trash(&mut fs, &parts.method, h, &p),
        None => match (rel(&path, FILES), rel(&path, PLAIN)) {
            (Some(p), _) => files(&mut fs, &parts.method, h, FILES, &p, data),
            (_, Some(p)) => files(&mut fs, &parts.method, h, PLAIN, &p, data),
            _ => StatusCode::NOT_FOUND.into_response(),
        },
    }
}

fn trash(fs: &mut Fs, m: &Method, h: &HeaderMap, p: &str) -> Response {
    // any folder node serves as the trash root
    let root = fs.nodes[""].clone();
    let Some(t) = fs.trash.as_mut() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match m.as_str() {
        "PROPFIND" => {
            let item = |(name, orig, n): &(String, String, Node)| {
                let base = orig.rsplit('/').next().unwrap_or(orig);
                let (base, orig) = (esc(base), esc(orig));
                let x = format!("<nc:trashbin-filename>{base}</nc:trashbin-filename><nc:trashbin-original-location>{orig}</nc:trashbin-original-location>");
                entry(&href(TRASH, name), n, &x)
            };
            if !p.is_empty() {
                return match t.iter().find(|(n, ..)| n == p) {
                    Some(e) => multistatus(item(e)),
                    None => StatusCode::NOT_FOUND.into_response(),
                };
            }
            let mut out = entry(&href(TRASH, ""), &root, "");
            if h.get("depth").is_some_and(|d| d == "1") {
                out.extend(t.iter().map(item));
            }
            multistatus(out)
        }
        "DELETE" => match t.iter().position(|(n, ..)| n == p) {
            Some(i) => {
                t.remove(i);
                StatusCode::NO_CONTENT.into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn files(fs: &mut Fs, m: &Method, h: &HeaderMap, pre: &str, p: &str, data: Vec<u8>) -> Response {
    let hdr = |k: &str| h.get(k).and_then(|v| v.to_str().ok());
    let cur = fs.nodes.get(p).cloned();
    let nc = pre != PLAIN;
    if hdr("if-match").is_some_and(|e| cur.as_ref().is_none_or(|c| c.etag != e))
        || (nc && hdr("if-none-match") == Some("*") && cur.is_some())
    {
        return StatusCode::PRECONDITION_FAILED.into_response();
    }
    let parent_ok = |fs: &Fs, p: &str| fs.nodes.get(parent(p)).is_some_and(|n| n.data.is_none());
    match m.as_str() {
        "PROPFIND" => {
            let Some(n) = cur else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let mut out = entry_as(&href(pre, p), &n, "", nc);
            if hdr("depth") == Some("1") && n.data.is_none() {
                let kids = fs
                    .nodes
                    .iter()
                    .filter(|(k, _)| !k.is_empty() && parent(k) == p);
                out.extend(kids.map(|(k, c)| entry_as(&href(pre, k), c, "", nc)));
            }
            multistatus(out)
        }
        "GET" => match cur.and_then(|n| n.data) {
            Some(d) => d.into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        "PUT" if !parent_ok(fs, p) => StatusCode::CONFLICT.into_response(),
        // the client must announce the length, and the body must match it
        "PUT" if hdr("content-length") != Some(data.len().to_string().as_str()) => {
            StatusCode::BAD_REQUEST.into_response()
        }
        "PUT" => {
            let n = fs.node(Some(data), cur.as_ref().map(|c| c.fileid));
            fs.nodes.insert(p.into(), n.clone());
            fs.touch(p);
            let s = cur.map_or(StatusCode::CREATED, |_| StatusCode::NO_CONTENT);
            if nc {
                written(&n, s)
            } else {
                s.into_response()
            }
        }
        "MKCOL" if cur.is_some() => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        "MKCOL" if !parent_ok(fs, p) => StatusCode::CONFLICT.into_response(),
        "MKCOL" => {
            fs.put(p, None);
            StatusCode::CREATED.into_response()
        }
        "MOVE" | "DELETE" if cur.is_none() || p.is_empty() => StatusCode::NOT_FOUND.into_response(),
        "MOVE" => {
            let dest = hdr("destination").and_then(|d| Url::parse(d).ok());
            let Some(to) = dest.and_then(|d| rel(d.path(), pre)) else {
                return StatusCode::BAD_GATEWAY.into_response();
            };
            if to == p || to.starts_with(&format!("{p}/")) {
                return StatusCode::FORBIDDEN.into_response();
            }
            if fs.nodes.contains_key(&to) && hdr("overwrite") == Some("F") {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
            if !parent_ok(fs, &to) {
                return StatusCode::CONFLICT.into_response();
            }
            take(fs, &to);
            let moved = take(fs, p);
            for (k, n) in moved {
                fs.nodes.insert(format!("{to}{}", &k[p.len()..]), n);
            }
            fs.touch(p);
            fs.touch(&to);
            match nc {
                true => written(&fs.nodes[&to], StatusCode::CREATED),
                false => StatusCode::CREATED.into_response(),
            }
        }
        "DELETE" => {
            let moved = take(fs, p);
            fs.touch(p);
            fs.next += 1;
            // unique like Nextcloud's `.d{timestamp}`, also after a purge
            let name = format!("{}.d{}", p.rsplit('/').next().unwrap(), fs.next);
            if let Some(t) = fs.trash.as_mut() {
                let n = moved[p].clone();
                t.push((name, p.into(), n));
            }
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// Removes `p` and everything below it.
fn take(fs: &mut Fs, p: &str) -> BTreeMap<String, Node> {
    let under = |k: &String| k == p || k.starts_with(&format!("{p}/"));
    let all = std::mem::take(&mut fs.nodes).into_iter();
    let (gone, keep) = all.partition(|(k, _)| under(k));
    fs.nodes = keep;
    gone
}
