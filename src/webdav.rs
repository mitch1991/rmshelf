//! Minimal WebDAV client for Nextcloud: just the calls the integration needs, with the conditional
//! headers that keep it from ever overwriting a file (`If-None-Match: *`, `If-Match`, `Overwrite: F`).
//! `object_store`'s HttpStore cannot send those, nor read `oc:fileid`, so this is hand-rolled on the
//! reqwest/quick-xml that object_store already brings in.
//! Paths are `a/b/c.pdf`, relative to the user's files root. Errors never contain the app password.
// first callers: the fake-server tests and the nextcloud provider (next PRs)
#![allow(dead_code)]

use crate::storage::scrub;
use axum::body::Bytes;
use futures::{Stream, StreamExt};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use reqwest::{header, Method, Url};
use std::time::{Duration, UNIX_EPOCH};

pub struct Dav {
    http: reqwest::Client,
    /// `{server}/remote.php/dav/files/{user}/`
    files: Url,
    /// `{server}/remote.php/dav/trashbin/{user}/trash/`
    trash: Url,
    user: String,
    pass: String,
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
    Status(u16),
    /// Transport or parse failure, already scrubbed.
    Other(String),
}

impl std::fmt::Display for DavError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            DavError::Auth => f.write_str("Nextcloud refused the user name or app password"),
            DavError::Forbidden => f.write_str("Nextcloud denied access"),
            DavError::NotFound => f.write_str("not found on Nextcloud"),
            DavError::Conflict => f.write_str("the parent folder is missing on Nextcloud"),
            DavError::Precondition => f.write_str("the file changed on Nextcloud"),
            DavError::Redirect(s) => write!(
                f,
                "Nextcloud answered with a redirect ({s}); use the final URL"
            ),
            DavError::Tls => f.write_str("TLS certificate of the Nextcloud server is not trusted"),
            DavError::Timeout => f.write_str("Nextcloud did not answer in time"),
            DavError::Status(s) => write!(f, "Nextcloud answered {s}"),
            DavError::Other(m) => f.write_str(m),
        }
    }
}

pub type Res<T> = Result<T, DavError>;

/// One PROPFIND entry. `path` is relative to the files root (`""` = root); for trash entries it is
/// the trash item's name.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Entry {
    pub path: String,
    pub dir: bool,
    pub fileid: Option<String>,
    pub etag: Option<String>,
    pub size: u64,
    pub modified: i64,
    pub permissions: Option<String>,
    /// trash only: original location and file name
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

const PROPS: &str = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns"><d:prop><d:resourcetype/><d:getetag/><d:getcontentlength/><d:getlastmodified/><oc:fileid/><oc:permissions/><oc:size/><nc:trashbin-filename/><nc:trashbin-original-location/></d:prop></d:propfind>"#;

impl Dav {
    pub fn new(server: &str, user: &str, pass: &str) -> Res<Dav> {
        let bad =
            || DavError::Other("The Nextcloud URL must start with http:// or https://".into());
        let mut base = Url::parse(server.trim()).map_err(|_| bad())?;
        base.set_query(None);
        base.set_fragment(None);
        if !matches!(base.scheme(), "http" | "https") || base.host().is_none() {
            return Err(bad());
        }
        let root = |kind: &str, tail: &[&str]| {
            let mut u = base.clone();
            u.path_segments_mut()
                .map_err(|_| bad())?
                .pop_if_empty()
                .extend(["remote.php", "dav", kind, user])
                .extend(tail)
                .push("");
            Ok::<_, DavError>(u)
        };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| DavError::Other(scrub(&e.to_string(), &[pass])))?;
        Ok(Dav {
            files: root("files", &[])?,
            trash: root("trashbin", &["trash"])?,
            http,
            user: user.into(),
            pass: pass.into(),
        })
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
        DavError::Other(scrub(chain.trim_start_matches(": "), &[&self.pass]))
    }

    async fn propfind(&self, root: &Url, path: &str, depth: u8) -> Res<Vec<Entry>> {
        let d = depth.to_string();
        let hs = [("Depth", d.as_str()), ("Content-Type", "application/xml")];
        let resp = self
            .send("PROPFIND", Self::url(root, path)?, &hs, Some(PROPS.into()))
            .await?;
        let xml = resp.text().await.map_err(|e| self.transport(e))?;
        parse_multistatus(&xml, root.path())
    }

    /// `path` itself (first) and, with `depth` 1, its children.
    pub async fn list(&self, path: &str, depth: u8) -> Res<Vec<Entry>> {
        self.propfind(&self.files, path, depth).await
    }

    /// Length (when known) and body stream.
    pub async fn get(
        &self,
        path: &str,
    ) -> Res<(Option<u64>, impl Stream<Item = std::io::Result<Bytes>>)> {
        let resp = self
            .send("GET", Self::url(&self.files, path)?, &[], None)
            .await?;
        let len = resp.content_length();
        Ok((
            len,
            resp.bytes_stream()
                .map(|r| r.map_err(std::io::Error::other)),
        ))
    }

    pub async fn put(&self, path: &str, cond: Put<'_>, body: reqwest::Body) -> Res<Written> {
        let h = match cond {
            Put::New => ("If-None-Match", "*"),
            Put::Match(e) => ("If-Match", e),
        };
        let resp = self
            .send("PUT", Self::url(&self.files, path)?, &[h], Some(body))
            .await?;
        Ok(written(&resp))
    }

    pub async fn mkcol(&self, path: &str) -> Res<()> {
        self.send("MKCOL", Self::url(&self.files, path)?, &[], None)
            .await
            .map(drop)
    }

    /// Rename/move; never replaces an existing target.
    pub async fn mv(&self, from: &str, to: &str, if_match: Option<&str>) -> Res<Written> {
        let dest = Self::url(&self.files, to)?;
        let mut hs = vec![("Destination", dest.as_str()), ("Overwrite", "F")];
        hs.extend(if_match.map(|e| ("If-Match", e)));
        let resp = self
            .send("MOVE", Self::url(&self.files, from)?, &hs, None)
            .await?;
        Ok(written(&resp))
    }

    /// Into the Nextcloud trash bin, when it is enabled.
    pub async fn delete(&self, path: &str, if_match: Option<&str>) -> Res<()> {
        let hs: Vec<_> = if_match.map(|e| ("If-Match", e)).into_iter().collect();
        self.send("DELETE", Self::url(&self.files, path)?, &hs, None)
            .await
            .map(drop)
    }

    /// Trash bin entries; `NotFound` when the trash bin app is disabled.
    pub async fn trash(&self) -> Res<Vec<Entry>> {
        let mut v = self.propfind(&self.trash, "", 1).await?;
        v.retain(|e| !e.path.is_empty());
        Ok(v)
    }

    pub async fn trash_enabled(&self) -> Res<bool> {
        match self.propfind(&self.trash, "", 0).await {
            Ok(_) => Ok(true),
            Err(DavError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes one item (by its trash name) from the trash bin for good.
    pub async fn trash_purge(&self, name: &str) -> Res<()> {
        self.send("DELETE", Self::url(&self.trash, name)?, &[], None)
            .await
            .map(drop)
    }
}

fn written(r: &reqwest::Response) -> Written {
    let h = |n: &str| {
        r.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    Written {
        etag: h("OC-ETag").or_else(|| h(header::ETAG.as_str())),
        fileid: h("OC-FileId"),
    }
}

fn decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

/// Namespace prefixes vary between servers, so elements are matched by local name. Props a server
/// does not have come back empty (in a 404 propstat) and leave the field unset.
pub fn parse_multistatus(xml: &str, base_path: &str) -> Res<Vec<Entry>> {
    let base = decode(base_path);
    let base = base.trim_end_matches('/');
    let mut rd = quick_xml::Reader::from_str(xml);
    let (mut out, mut cur, mut text) = (vec![], Entry::default(), String::new());
    // a cut-off answer must fail, not read as a shorter listing (the sync would see deletions)
    let mut open = 0usize;
    let bad = |e: &dyn std::fmt::Display| DavError::Other(format!("bad PROPFIND answer: {e}"));
    loop {
        match rd.read_event().map_err(|e| bad(&e))? {
            Event::Start(_) => {
                open += 1;
                text.clear()
            }
            Event::Empty(e) if e.local_name().as_ref() == b"collection" => cur.dir = true,
            Event::Text(t) => text.push_str(&t.decode().map_err(|e| bad(&e))?),
            // `&quot;` around etags arrives as its own event
            Event::GeneralRef(r) => {
                let name = r.decode().map_err(|e| bad(&e))?;
                match r.resolve_char_ref().map_err(|e| bad(&e))? {
                    Some(c) => text.push(c),
                    None => text.push_str(resolve_predefined_entity(&name).unwrap_or_default()),
                }
            }
            Event::End(e) => {
                open -= 1;
                let v = std::mem::take(&mut text).trim().to_string();
                match e.local_name().as_ref() {
                    b"response" => out.push(std::mem::take(&mut cur)),
                    b"href" => {
                        let p = decode(&v);
                        cur.path = p.strip_prefix(base).unwrap_or(&p).trim_matches('/').into();
                    }
                    b"collection" => cur.dir = true,
                    _ if v.is_empty() => {}
                    b"getetag" => cur.etag = Some(v),
                    b"fileid" => cur.fileid = Some(v),
                    b"permissions" => cur.permissions = Some(v),
                    b"getcontentlength" | b"size" => cur.size = v.parse().unwrap_or(cur.size),
                    b"getlastmodified" => {
                        let t = httpdate::parse_http_date(&v).ok();
                        let t = t.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
                        cur.modified = t.map_or(0, |d| d.as_secs() as i64);
                    }
                    b"trashbin-original-location" => cur.orig = Some(v),
                    b"trashbin-filename" => cur.orig_name = Some(v),
                    _ => {}
                }
            }
            Event::Eof if open > 0 => return Err(bad(&"cut off")),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "webdav_tests.rs"]
mod tests;
