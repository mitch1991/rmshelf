//! Minimal WebDAV client for Nextcloud (and, via `Dav::plain`, any WebDAV server): just the calls the integration needs, with the conditional
//! headers that keep it from ever overwriting a file (`If-None-Match: *`, `If-Match`, `Overwrite: F`).
//! `object_store`'s HttpStore cannot send those, nor read `oc:fileid`, so this is hand-rolled on the
//! reqwest/quick-xml that object_store already brings in.
//! Paths are `a/b/c.pdf`, relative to the user's files root. Errors never contain the app password.
// first callers outside the tests: the nextcloud provider (PR3)
#![allow(dead_code)]

use crate::storage::scrub;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use reqwest::{header, Method, Url};
use std::time::{Duration, UNIX_EPOCH};

pub struct Dav {
    http: reqwest::Client,
    /// `{server}/remote.php/dav/files/{user}/`; for `plain`, the URL itself
    files: Url,
    /// `None` for `plain`: a generic server has neither, so no call can reach them by mistake.
    nc: Option<NcUrls>,
    user: String,
    pass: String,
}

struct NcUrls {
    /// `{server}/remote.php/dav/`
    dav: Url,
    /// `{server}/remote.php/dav/trashbin/{user}/trash/`
    trash: Url,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DavError {
    /// 401: wrong user or app password
    Auth,
    Forbidden,
    NotFound,
    /// 409: the parent folder is missing
    Conflict,
    /// 412: exists already (`If-None-Match`) or changed since read (`If-Match`)
    Precondition,
    /// 3xx: never followed, so credentials cannot be forwarded to another host
    Redirect(u16),
    Tls,
    Timeout,
    /// Refused to DELETE: the trash bin app is off, so the file would be gone for good.
    NoTrash,
    Status(u16),
    /// A Nextcloud-only call (user ID, trash bin) on a generic WebDAV server.
    Unsupported,
    /// Transport or parse failure, already scrubbed.
    Other(String),
}

impl std::fmt::Display for DavError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            DavError::Auth => "Nextcloud refused the user name or app password",
            DavError::Forbidden => "Nextcloud denied access",
            DavError::NotFound => "not found on Nextcloud",
            DavError::Conflict => "the parent folder is missing on Nextcloud",
            DavError::Precondition => "the file already exists or changed on Nextcloud",
            DavError::Redirect(s) => {
                return write!(f, "Nextcloud redirects ({s}); use the final URL")
            }
            DavError::Tls => "TLS certificate of the Nextcloud server is not trusted",
            DavError::Timeout => "Nextcloud did not answer in time",
            DavError::NoTrash => "the Nextcloud trash bin is disabled; nothing was deleted",
            DavError::Status(s) => return write!(f, "Nextcloud answered {s}"),
            DavError::Unsupported => "not supported by this WebDAV server",
            DavError::Other(m) => m,
        })
    }
}

pub type Res<T> = Result<T, DavError>;
type IoBytes = std::io::Result<Bytes>;

/// One PROPFIND entry. `path` is relative to the files root (`""` = root).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Entry {
    pub path: String,
    pub dir: bool,
    pub fileid: Option<String>,
    pub etag: Option<String>,
    pub size: u64,
    /// `None` when the server sent none or an unreadable date
    pub modified: Option<i64>,
    /// Trash bin entries only: where it was deleted from, and its name there.
    pub orig: Option<String>,
    pub orig_name: Option<String>,
}

/// What a write left behind, from the response headers.
#[derive(Debug, Default, PartialEq)]
pub struct Written {
    pub etag: Option<String>,
    pub fileid: Option<String>,
}

pub enum Put<'a> {
    /// Fails with `Precondition` when the name is taken.
    New,
    /// Fails with `Precondition` unless the file still has this etag.
    Match(&'a str),
}

const PROPS: &str = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns"><d:prop><d:resourcetype/><d:getetag/><d:getcontentlength/><d:getlastmodified/><oc:fileid/><oc:size/></d:prop></d:propfind>"#;
/// Only trash listings ask for these: elsewhere they would add a 404 propstat to every entry.
const TRASH_PROPS: &str = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns"><d:prop><d:resourcetype/><d:getetag/><d:getcontentlength/><oc:fileid/><nc:trashbin-filename/><nc:trashbin-original-location/></d:prop></d:propfind>"#;

impl Dav {
    pub fn new(server: &str, user: &str, pass: &str) -> Res<Dav> {
        let base = server_url(server, "Nextcloud")?;
        // the path segment is the Nextcloud user ID; `/`, `.` and `..` would point elsewhere
        let ctl = user.chars().any(char::is_control);
        if user.is_empty() || user.contains('/') || matches!(user, "." | "..") || ctl {
            return Err(DavError::Other(format!("invalid user {user:?}")));
        }
        let root = |tail: &[&str]| {
            let mut u = base.clone();
            u.path_segments_mut()
                .map_err(|_| bad_url("Nextcloud"))?
                .pop_if_empty()
                .extend(["remote.php", "dav"])
                .extend(tail)
                .push("");
            Ok::<_, DavError>(u)
        };
        let nc = NcUrls {
            dav: root(&[])?,
            trash: root(&["trashbin", user, "trash"])?,
        };
        Ok(Dav {
            files: root(&["files", user])?,
            nc: Some(nc),
            http: client(pass)?,
            user: user.into(),
            pass: pass.into(),
        })
    }

    /// A generic WebDAV server: `url` itself is the files root. Only file calls work; the
    /// Nextcloud-only ones (`user_id`, trash bin) fail.
    pub fn plain(url: &str, user: &str, pass: &str) -> Res<Dav> {
        // Basic auth (RFC 7617) splits user and password at the first `:`
        if user.is_empty() || user.contains(':') || user.chars().any(char::is_control) {
            return Err(DavError::Other(format!("invalid user {user:?}")));
        }
        let mut files = server_url(url, "WebDAV")?;
        files
            .path_segments_mut()
            .map_err(|_| bad_url("WebDAV"))?
            .pop_if_empty()
            .push("");
        Ok(Dav {
            files,
            nc: None,
            http: client(pass)?,
            user: user.into(),
            pass: pass.into(),
        })
    }

    /// `false` for a `plain` Dav.
    pub fn is_nextcloud(&self) -> bool {
        self.nc.is_some()
    }

    fn nc(&self) -> Res<&NcUrls> {
        self.nc.as_ref().ok_or(DavError::Unsupported)
    }

    /// `url` would silently drop `.`/`..` (`a/../x` → `a/x`, another file), so they are refused.
    fn url(base: &Url, path: &str) -> Res<Url> {
        let segs: Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segs.iter().any(|s| matches!(*s, "." | "..")) {
            return Err(DavError::Other(format!("invalid path {path:?}")));
        }
        let mut u = base.clone();
        u.path_segments_mut()
            .expect("http url")
            .pop_if_empty()
            .extend(segs);
        Ok(u)
    }

    /// Like `url`, but never the root itself: a DELETE there would empty the whole files root or
    /// trash bin.
    fn item(base: &Url, path: &str) -> Res<Url> {
        if path.split('/').all(str::is_empty) {
            return Err(DavError::Other("refusing to change the root folder".into()));
        }
        Self::url(base, path)
    }

    async fn send(
        &self,
        m: &str,
        url: Url,
        hs: &[(&str, &str)],
        body: Option<reqwest::Body>,
    ) -> Res<reqwest::Response> {
        let mut r = self
            .http
            .request(Method::from_bytes(m.as_bytes()).expect("method"), url)
            .basic_auth(&self.user, Some(&self.pass));
        for (k, v) in hs {
            r = r.header(*k, *v);
        }
        if let Some(b) = body {
            r = r.body(b);
        }
        let resp = r.send().await.map_err(|e| self.transport(e))?;
        let s = resp.status();
        match s.as_u16() {
            // on MOVE/DELETE a 207 lists members that failed: never a full success
            207 if m != "PROPFIND" => Err(DavError::Status(207)),
            _ if s.is_success() => Ok(resp),
            300..=399 => Err(DavError::Redirect(s.as_u16())),
            401 => Err(DavError::Auth),
            403 => Err(DavError::Forbidden),
            404 => Err(DavError::NotFound),
            409 => Err(DavError::Conflict),
            412 => Err(DavError::Precondition),
            n => Err(DavError::Status(n)),
        }
    }

    fn transport(&self, e: reqwest::Error) -> DavError {
        if e.is_timeout() {
            return DavError::Timeout;
        }
        let mut chain = String::new();
        let mut src: Option<&dyn std::error::Error> = Some(&e);
        while let Some(s) = src {
            chain = format!("{chain}: {s}");
            src = s.source();
        }
        if chain.contains("certificate") || chain.contains("InvalidCertificate") {
            return DavError::Tls;
        }
        other(chain.trim_start_matches(": "), &self.pass)
    }

    async fn propfind(&self, root: &Url, path: &str, depth: u8, props: &str) -> Res<Vec<Entry>> {
        let d = depth.to_string();
        let hs = [("Depth", d.as_str()), ("Content-Type", "application/xml")];
        let resp = self
            .send(
                "PROPFIND",
                Self::url(root, path)?,
                &hs,
                Some(props.to_string().into()),
            )
            .await?;
        let xml = self.multistatus(resp).await?;
        let v = parse_multistatus(&xml, root.path())?;
        // RFC 4918: the requested resource comes first
        let want: Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
        match v.first() {
            Some(e) if e.path == want.join("/") => Ok(v),
            _ => Err(bad_answer(&"wrong resource")),
        }
    }

    /// The user ID behind the login name (they differ for e-mail or LDAP logins); the files and
    /// trash URLs need the ID, so a `Dav` for real work is built with what this returns.
    /// A 207 body, read up to `MAX_LISTING`.
    async fn multistatus(&self, resp: reqwest::Response) -> Res<String> {
        // a 200 page from a proxy or captive portal must not read as an empty folder
        if resp.status().as_u16() != 207 {
            return Err(bad_answer(&"not a multistatus"));
        }
        let mut xml = Vec::new();
        let mut body = resp.bytes_stream();
        while let Some(c) = body.next().await {
            xml.extend_from_slice(&c.map_err(|e| self.transport(e))?);
            if xml.len() > MAX_LISTING {
                return Err(bad_answer(&"too large"));
            }
        }
        String::from_utf8(xml).map_err(|e| bad_answer(&e))
    }

    pub async fn user_id(&self) -> Res<String> {
        const Q: &str = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>"#;
        let hs = [("Depth", "0"), ("Content-Type", "application/xml")];
        let r = self.send("PROPFIND", self.nc()?.dav.clone(), &hs, Some(Q.into()));
        let xml = self.multistatus(r.await?).await?;
        principal(&xml).ok_or_else(|| bad_answer(&"no current-user-principal"))
    }

    /// `path` itself (first) and, with `depth` 1, its children.
    pub async fn list(&self, path: &str, depth: u8) -> Res<Vec<Entry>> {
        self.propfind(&self.files, path, depth, PROPS).await
    }

    /// Length (when known) and body stream.
    pub async fn get(&self, path: &str) -> Res<(Option<u64>, impl Stream<Item = IoBytes>)> {
        let r = self
            .send("GET", Self::url(&self.files, path)?, &[], None)
            .await?;
        let s = r.content_length();
        Ok((
            s,
            r.bytes_stream().map(|c| c.map_err(std::io::Error::other)),
        ))
    }

    /// `len` is sent as Content-Length (and Nextcloud's OC-Total-Length): a chunked PUT can be
    /// stored as 0 bytes behind some nginx/PHP-FPM setups while still answering 201.
    pub async fn put(
        &self,
        path: &str,
        cond: Put<'_>,
        len: u64,
        body: reqwest::Body,
    ) -> Res<Written> {
        let h = match cond {
            Put::New => ("If-None-Match", "*"),
            Put::Match(e) => ("If-Match", e),
        };
        let n = len.to_string();
        let hs = [h, ("Content-Length", &n), ("OC-Total-Length", &n)];
        let resp = self
            .send("PUT", Self::url(&self.files, path)?, &hs, Some(body))
            .await?;
        Ok(written(&resp))
    }

    pub async fn mkcol(&self, path: &str) -> Res<()> {
        self.send("MKCOL", Self::url(&self.files, path)?, &[], None)
            .await
            .map(drop)
    }

    /// Rename/move; never replaces an existing target (`Overwrite: F` → `Precondition`).
    pub async fn mv(&self, from: &str, to: &str, if_match: Option<&str>) -> Res<Written> {
        let dest = Self::item(&self.files, to)?;
        let mut hs = vec![("Destination", dest.as_str()), ("Overwrite", "F")];
        hs.extend(if_match.map(|e| ("If-Match", e)));
        let resp = self
            .send("MOVE", Self::item(&self.files, from)?, &hs, None)
            .await?;
        Ok(written(&resp))
    }

    /// Into the trash bin; `NoTrash` when the app is off, so a delete stays recoverable (an admin
    /// disabling it between the check and the DELETE is a race WebDAV cannot close).
    pub async fn delete(&self, path: &str, if_match: Option<&str>) -> Res<()> {
        if !self.trash_enabled().await? {
            return Err(DavError::NoTrash);
        }
        self.remove(path, if_match).await
    }

    /// DELETE without the trash bin check: only for a file this client just created itself (the
    /// connection test's probe), which may go for good when the trash bin is off.
    pub async fn remove(&self, path: &str, if_match: Option<&str>) -> Res<()> {
        let hs: Vec<_> = if_match.map(|e| ("If-Match", e)).into_iter().collect();
        self.send("DELETE", Self::item(&self.files, path)?, &hs, None)
            .await
            .map(drop)
    }

    /// Trash bin entries; `path` is the name inside the trash. `NotFound` when the app is disabled.
    pub async fn trash(&self) -> Res<Vec<Entry>> {
        let mut v = self.propfind(&self.nc()?.trash, "", 1, TRASH_PROPS).await?;
        v.retain(|e| !e.path.is_empty());
        Ok(v)
    }

    pub async fn trash_enabled(&self) -> Res<bool> {
        match self.propfind(&self.nc()?.trash, "", 0, TRASH_PROPS).await {
            Err(DavError::NotFound) => Ok(false),
            r => r.map(|_| true),
        }
    }

    /// Removes one trash bin entry (by its trash name) for good.
    pub async fn trash_purge(&self, name: &str) -> Res<()> {
        self.send("DELETE", Self::item(&self.nc()?.trash, name)?, &[], None)
            .await
            .map(drop)
    }
}

fn bad_url(who: &str) -> DavError {
    DavError::Other(format!("The {who} URL must start with http:// or https://"))
}

fn server_url(s: &str, who: &str) -> Res<Url> {
    let mut u = Url::parse(s.trim()).map_err(|_| bad_url(who))?;
    u.set_query(None);
    u.set_fragment(None);
    if !matches!(u.scheme(), "http" | "https") || u.host().is_none() {
        return Err(bad_url(who));
    }
    Ok(u)
}

/// One client for every Dav: a tablet request builds a Dav, and must reuse pooled connections
/// instead of a new TLS setup each time.
fn client(pass: &str) -> Res<reqwest::Client> {
    static HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(c) = HTTP.get() {
        return Ok(c.clone());
    }
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| other(&e.to_string(), pass))?;
    Ok(HTTP.get_or_init(|| c).clone())
}

fn written(r: &reqwest::Response) -> Written {
    let h = |n: &str| Some(r.headers().get(n)?.to_str().ok()?.to_string());
    Written {
        etag: h("OC-ETag").or_else(|| h(header::ETAG.as_str())),
        fileid: h("OC-FileId").and_then(|v| norm_fileid(&v)),
    }
}

/// `OC-FileId` is `{zero-padded id}{instance id}` (`00000183ocabc`); `oc:fileid` is the bare `183`.
fn norm_fileid(v: &str) -> Option<String> {
    let digits: String = v.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok().map(|n| n.to_string())
}

/// A PROPFIND answer is read into memory; Nextcloud's are ~1 KB per entry.
const MAX_LISTING: usize = 64 << 20;

fn other(msg: &str, pass: &str) -> DavError {
    DavError::Other(scrub(msg, &[pass]))
}

fn bad_answer(e: &dyn std::fmt::Display) -> DavError {
    DavError::Other(format!("bad PROPFIND answer: {e}"))
}

/// `.../principals/users/{id}/` inside `d:current-user-principal` → `id`.
fn principal(xml: &str) -> Option<String> {
    let mut rd = quick_xml::Reader::from_str(xml);
    let (mut inside, mut href) = (false, String::new());
    loop {
        match rd.read_event().ok()? {
            Event::Start(e) if e.local_name().as_ref() == b"current-user-principal" => {
                inside = true
            }
            Event::Text(t) if inside => href.push_str(&t.decode().ok()?),
            // an entity would be dropped from the text: refuse rather than return another ID
            Event::GeneralRef(_) if inside => return None,
            Event::End(e) if e.local_name().as_ref() == b"current-user-principal" => break,
            Event::Eof => return None,
            _ => {}
        }
    }
    let (_, id) = href.trim().split_once("principals/users/")?;
    let id = decode(id.trim_end_matches('/')).ok()?;
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

/// Strict: two names must never decode to the same path.
fn decode(s: &str) -> Res<String> {
    let d = percent_encoding::percent_decode_str(s).decode_utf8();
    Ok(d.map_err(|e| bad_answer(&e))?.into_owned())
}

/// href (absolute or path) → path below `base`; anything outside it is an error, so a rewritten
/// prefix cannot turn every known file into a "deleted" one.
fn below(href: &str, base: &str) -> Res<String> {
    let p = match Url::parse(href) {
        Ok(u) => decode(u.path())?,
        Err(_) => decode(href)?,
    };
    match p.strip_prefix(base) {
        Some(r) if r.is_empty() || r.starts_with('/') => Ok(r.trim_matches('/').into()),
        _ => Err(bad_answer(&format!("{href:?} is outside {base:?}"))),
    }
}

/// Namespace prefixes vary between servers, so elements are matched by local name. Props a server
/// does not have come back empty (in a 404 propstat) and leave the field unset.
pub fn parse_multistatus(xml: &str, base_path: &str) -> Res<Vec<Entry>> {
    let base = decode(base_path)?;
    let base = base.trim_end_matches('/');
    let mut rd = quick_xml::Reader::from_str(xml);
    let (mut out, mut cur, mut text) = (vec![], Entry::default(), String::new());
    // a cut-off answer must fail, not read as a shorter listing (the sync would see deletions)
    let mut open = 0usize;
    let bad = bad_answer;
    loop {
        match rd.read_event().map_err(|e| bad(&e))? {
            Event::Start(e) if open == 0 && e.local_name().as_ref() != b"multistatus" => {
                return Err(bad(&"not a multistatus"));
            }
            Event::Start(_) => {
                open += 1;
                text.clear()
            }
            Event::Empty(e) if e.local_name().as_ref() == b"collection" => cur.dir = true,
            Event::Text(t) => text.push_str(&t.decode().map_err(|e| bad(&e))?),
            Event::CData(t) => text.push_str(&t.decode().map_err(|e| bad(&e))?),
            // `&quot;` around etags arrives as its own event
            Event::GeneralRef(r) => {
                let name = r.decode().map_err(|e| bad(&e))?;
                match r.resolve_char_ref().map_err(|e| bad(&e))? {
                    Some(c) => text.push(c),
                    None => match resolve_predefined_entity(&name) {
                        Some(v) => text.push_str(v),
                        None => return Err(bad(&format!("unknown entity &{name};"))),
                    },
                }
            }
            Event::End(e) => {
                open -= 1;
                let v = std::mem::take(&mut text).trim().to_string();
                match e.local_name().as_ref() {
                    b"response" => out.push(std::mem::take(&mut cur)),
                    b"href" => cur.path = below(&v, base)?,
                    b"collection" => cur.dir = true,
                    _ if v.is_empty() => {}
                    b"getetag" => cur.etag = Some(v),
                    b"fileid" => cur.fileid = Some(v),
                    b"trashbin-filename" => cur.orig_name = Some(v),
                    b"trashbin-original-location" => cur.orig = Some(v),
                    b"getcontentlength" | b"size" => cur.size = v.parse().map_err(|e| bad(&e))?,
                    b"getlastmodified" => {
                        let t = httpdate::parse_http_date(&v).ok();
                        let t = t.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
                        cur.modified = t.map(|d| d.as_secs() as i64);
                    }
                    _ => {}
                }
            }
            Event::Eof if open > 0 || out.is_empty() => return Err(bad(&"cut off or empty")),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "webdav_tests.rs"]
mod tests;
