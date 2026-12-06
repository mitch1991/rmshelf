//! Sync 1.5: index format, root CAS, server-authored tree changes, device endpoints.
use crate::auth::{sanitize_uid, DevUser};
use crate::util::*;
use crate::{blobs, notifications, St};
use axum::body::Bytes;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const EMPTY_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const DOC: &str = "80000000";

// ---------- index format (PROTOCOL 7.2-7.4) ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub hash: String,
    pub typ: String,
    pub name: String,
    pub subfiles: u64,
    pub size: u64,
}

fn fields(l: &str) -> Vec<&str> {
    l.split(':').filter(|f| !f.is_empty()).collect()
}

pub fn parse(b: &[u8]) -> Result<Vec<Entry>, String> {
    let s = std::str::from_utf8(b).map_err(|e| e.to_string())?;
    let mut lines = s.split('\n').filter(|l| !l.is_empty());
    let count = match lines.next() {
        Some("3") => None,
        Some("4") => {
            let f = fields(lines.next().ok_or("missing summary line")?);
            if f.len() != 4 {
                return Err("bad summary line".into());
            }
            Some(f[2].parse::<usize>().map_err(|e| e.to_string())?)
        }
        other => return Err(format!("unknown index schema {other:?}")),
    };
    let mut out = vec![];
    for l in lines {
        let f = fields(l);
        let n = |i: usize| f[i].parse::<u64>().map_err(|e| format!("{l}: {e}"));
        if f.len() != 5 {
            return Err(format!("bad index line {l:?}"));
        }
        out.push(Entry {
            hash: f[0].into(),
            typ: f[1].into(),
            name: f[2].into(),
            subfiles: n(3)?,
            size: n(4)?,
        });
    }
    if count.is_some_and(|c| c != out.len()) {
        return Err("entry count does not match summary".into());
    }
    Ok(out)
}

/// Schema 3 text. Callers sort first.
pub fn serialize(es: &[Entry]) -> String {
    let mut s = String::from("3\n");
    for e in es {
        s += &format!(
            "{}:{}:{}:{}:{}\n",
            e.hash, e.typ, e.name, e.subfiles, e.size
        );
    }
    s
}

pub fn index_hash(es: &[Entry]) -> String {
    let mut v: Vec<&Entry> = es.iter().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    let mut h = Sha256::new();
    for e in v {
        h.update(hex::decode(&e.hash).unwrap_or_default());
    }
    hex::encode(h.finalize())
}

// ---------- server-authored docs (PROTOCOL 12) ----------

pub async fn file_entry(
    st: &St,
    uid: &str,
    name: &str,
    bytes: impl Into<Bytes>,
) -> std::io::Result<Entry> {
    let (hash, size) = blobs::put(st, uid, bytes).await?;
    Ok(Entry {
        hash,
        typ: "0".into(),
        name: name.into(),
        subfiles: 0,
        size,
    })
}

/// Writes the doc index blob and returns the root line for the doc.
pub async fn write_doc(
    st: &St,
    uid: &str,
    id: &str,
    mut files: Vec<Entry>,
) -> std::io::Result<Entry> {
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let hash = index_hash(&files);
    blobs::write(st, uid, &hash, serialize(&files)).await?;
    Ok(Entry {
        hash,
        typ: DOC.into(),
        name: id.into(),
        subfiles: files.len() as u64,
        size: files.iter().map(|f| f.size).sum(),
    })
}

pub fn metadata(name: &str, typ: &str, parent: &str) -> Vec<u8> {
    let t = now().as_millis().to_string();
    serde_json::to_vec(&json!({
        "visibleName": name, "type": typ, "parent": parent, "createdTime": t, "lastModified": t,
        "lastOpened": "", "lastOpenedPage": 0, "version": 1, "pinned": false, "synced": true,
        "modified": false, "deleted": false, "metadatamodified": true
    }))
    .unwrap_or_default()
}

pub fn content(ft: &str) -> String {
    format!("\n{{\n\t\"dummyDocument\": false,\n\t\"extraMetadata\": {{\n\t\t\"LastPen\": \"Finelinerv2\",\n\t\t\"LastTool\": \"Finelinerv2\",\n\t\t\"ThicknessScale\": \"\",\n\t\t\"LastFinelinerv2Size\": \"1\"\n\t}},\n\t\"fileType\": \"{ft}\",\n\t\"fontName\": \"\",\n\t\"lastOpenedPage\": 0,\n\t\"lineHeight\": -1,\n\t\"margins\": 180,\n\t\"orientation\": \"portrait\",\n\t\"pageCount\": 0,\n\t\"pages\": [],\n\t\"textScale\": 1,\n\t\"transform\": {{\n\t\t\"m11\": 1,\n\t\t\"m12\": 0,\n\t\t\"m13\": 0,\n\t\t\"m21\": 0,\n\t\t\"m22\": 1,\n\t\t\"m23\": 0,\n\t\t\"m31\": 0,\n\t\t\"m32\": 0,\n\t\t\"m33\": 1\n\t}}\n}}\n")
}

/// PDF/EPUB doc: `.metadata` + `.content` + the already stored payload entry.
pub async fn new_doc(
    st: &St,
    uid: &str,
    id: &str,
    name: &str,
    ext: &str,
    payload: Entry,
    parent: &str,
) -> std::io::Result<Entry> {
    let files = vec![
        file_entry(
            st,
            uid,
            &format!("{id}.metadata"),
            metadata(name, "DocumentType", parent),
        )
        .await?,
        file_entry(st, uid, &format!("{id}.content"), content(ext)).await?,
        payload,
    ];
    write_doc(st, uid, id, files).await
}

/// Doc `e` with a new parent (and name, when given) in its metadata; writes the new doc index.
pub async fn retarget(
    st: &St,
    uid: &str,
    e: &Entry,
    name: Option<&str>,
    parent: &str,
) -> Result<Entry, Response> {
    let mut files = parse(&blobs::read(st, uid, &e.hash).await?).map_err(e500)?;
    let m = files
        .iter_mut()
        .find(|f| f.name.ends_with(".metadata"))
        .ok_or_else(|| e500("document has no metadata"))?;
    let mut meta: Value =
        serde_json::from_slice(&blobs::read(st, uid, &m.hash).await?).map_err(e500)?;
    if !meta.is_object() {
        return Err(e500("metadata is not an object"));
    }
    if let Some(n) = name {
        meta["visibleName"] = n.into();
    }
    meta["parent"] = parent.into();
    meta["version"] = (meta["version"].as_i64().unwrap_or(0) + 1).into();
    let bytes = serde_json::to_vec(&meta).map_err(e500)?;
    *m = file_entry(st, uid, &m.name.clone(), bytes)
        .await
        .map_err(e500)?;
    write_doc(st, uid, &e.name, files).await.map_err(e500)
}

pub async fn root_entries(st: &St, uid: &str) -> Result<(Vec<Entry>, i64), Response> {
    match st.db.root(uid).map_err(e500)? {
        Some((h, g)) => Ok((parse(&blobs::read(st, uid, &h).await?).map_err(e500)?, g)),
        None => Ok((vec![], 0)),
    }
}

/// Load root, apply `f`, write the new root index, CAS. Retries 3x on 412. Notifies on success.
/// `f` owns the entries (not `&mut`) so its future has no higher-ranked lifetime and stays `Send`.
pub async fn commit<Fut>(
    st: &St,
    uid: &str,
    src: &str,
    mut f: impl FnMut(Vec<Entry>) -> Fut,
) -> Result<(), Response>
where
    Fut: std::future::Future<Output = Result<Vec<Entry>, Response>>,
{
    for _ in 0..3 {
        let (es, g) = root_entries(st, uid).await?;
        let mut es = f(es).await?;
        es.sort_by(|a, b| a.name.cmp(&b.name));
        let h = index_hash(&es);
        blobs::write(st, uid, &h, serialize(&es))
            .await
            .map_err(e500)?;
        if st.db.cas_root(uid, g, &h).map_err(e500)?.is_some() {
            notifications::sync_complete(st, uid, src);
            return Ok(());
        }
    }
    Err(err_json(409, "the library changed while saving, try again"))
}

/// One document as the UI sees it.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct DocInfo {
    pub id: String,
    pub name: String,
    pub folder: bool,
    pub parent: String,
    pub typ: String,
    pub modified_ms: i64,
    pub size: u64,
    pub deleted: bool,
}

fn num(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.parse().ok())
}

pub async fn doc_info(st: &St, uid: &str, e: &Entry) -> Option<DocInfo> {
    let files = parse(&blobs::read(st, uid, &e.hash).await.ok()?).ok()?;
    let json_of = async |ext: &str| -> Option<Value> {
        let f = files.iter().find(|f| f.name.ends_with(ext))?;
        serde_json::from_slice(&blobs::read(st, uid, &f.hash).await.ok()?).ok()
    };
    let m = json_of(".metadata").await?;
    let c = json_of(".content").await;
    let s = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_string();
    let folder = s(&m, "type") == "CollectionType";
    let typ = c
        .as_ref()
        .map(|c| s(c, "fileType"))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "notebook".into());
    Some(DocInfo {
        id: e.name.clone(),
        name: s(&m, "visibleName"),
        folder,
        parent: s(&m, "parent"),
        typ,
        modified_ms: num(&m["lastModified"]).unwrap_or(0),
        size: c
            .as_ref()
            .and_then(|c| num(&c["sizeInBytes"]))
            .map_or(e.size, |n| n as u64),
        deleted: m["deleted"].as_bool().unwrap_or(false),
    })
}

/// All docs in the current root. Docs with unreadable blobs are skipped (partial device sync).
/// A doc entry's hash names its content, so its info never goes stale: it is cached in SQLite by
/// (name, hash) and only new or edited docs are read from storage (16 in flight, one round trip per blob).
/// A complete result is also kept in memory per user, keyed by root hash (content-addressed, so a
/// hit is never stale): repeat loads skip the root-index read and the SQLite scan.
pub async fn docs(st: &St, uid: &str) -> Result<Vec<DocInfo>, Response> {
    use futures::stream::{self, StreamExt};
    let Some((root, _)) = st.db.root(uid).map_err(e500)? else {
        return Ok(vec![]);
    };
    if let Some(v) = docs_memo(uid, &root) {
        return Ok(v);
    }
    let es = parse(&blobs::read(st, uid, &root).await?).map_err(e500)?;
    let n = es.len();
    let mut cached = st.db.doc_cache(uid).map_err(e500)?;
    let (hit, miss): (Vec<_>, Vec<_>) = es
        .into_iter()
        .partition(|e| cached.contains_key(&(e.name.clone(), e.hash.clone())));
    let mut out: Vec<DocInfo> = hit
        .iter()
        .filter_map(|e| cached.remove(&(e.name.clone(), e.hash.clone())))
        .collect();
    let fresh: Vec<(String, Option<DocInfo>)> = stream::iter(miss)
        .map(|e| async move {
            let d = doc_info(st, uid, &e).await;
            (e.hash, d)
        })
        .buffered(16)
        .collect()
        .await;
    for (hash, d) in fresh {
        if let Some(d) = d {
            let _ = st.db.doc_cache_put(uid, &hash, &d);
            out.push(d);
        }
    }
    // a doc with unreadable blobs is skipped: do not pin that partial list
    if out.len() == n {
        DOCS.lock().unwrap().insert(uid.into(), (root, out.clone()));
    }
    Ok(out)
}

type Memo = std::sync::Mutex<HashMap<String, (String, Vec<DocInfo>)>>;
static DOCS: std::sync::LazyLock<Memo> = std::sync::LazyLock::new(Default::default);

/// The memoized doc list when it was built from root `hash`.
pub fn docs_memo(uid: &str, hash: &str) -> Option<Vec<DocInfo>> {
    DOCS.lock()
        .unwrap()
        .get(uid)
        .filter(|m| m.0 == hash)
        .map(|m| m.1.clone())
}

// ---------- device endpoints (PROTOCOL 8, 9) ----------

pub fn routes() -> Router<St> {
    Router::new()
        .route("/sync/v4/root", get(root_v4))
        .route("/sync/v3/root", get(root_v3).put(put_root))
        .route("/sync/v3/files/{hash}", get(get_file).put(put_file))
        .route("/sync/v3/check-files", post(check_files))
        .route(
            "/sync/v3/missing",
            get(|| async { Json(json!({"hashes": null})) }),
        )
        .route("/sync/v2/sync-complete", post(sync_complete_v2))
        .route("/api/v1/sync-complete", post(sync_complete_v1))
        .route("/api/v1/signed-urls/downloads", post(sign_dl))
        .route("/sync/v2/signed-urls/downloads", post(sign_dl))
        .route("/api/v1/signed-urls/uploads", post(sign_ul))
        .route("/sync/v2/signed-urls/uploads", post(sign_ul))
        .route("/blobstorage", get(bs_get).put(bs_put))
        .route("/doc/v1/files", post(doc_v1))
        .route(
            "/doc/v2/files",
            post(doc_v2).options(|| async { StatusCode::OK }),
        )
}

fn json_bytes(v: Value) -> Response {
    ([(CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

async fn root_v4(State(st): State<St>, u: DevUser) -> Response {
    let r = async {
        if let Some(r) = st.db.root(&u.uid).map_err(|e| e.to_string())? {
            return Ok(r);
        }
        // New account (PR #512): empty schema-3 root, generation 1. A concurrent winner is kept.
        blobs::write(&st, &u.uid, EMPTY_HASH, &b"3\n"[..])
            .await
            .map_err(|e| e.to_string())?;
        st.db
            .cas_root(&u.uid, 0, EMPTY_HASH)
            .map_err(|e| e.to_string())?;
        st.db
            .root(&u.uid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "root vanished".to_string())
    }
    .await;
    match r {
        Ok((hash, generation)) => {
            let body =
                json!({"generation": generation, "hash": hash, "schemaVersion": 3}).to_string();
            (
                [
                    ("content-type", "application/json".to_string()),
                    goog(body.as_bytes()),
                ],
                body,
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!("root v4: {e}");
            empty(500)
        }
    }
}

async fn root_v3(State(st): State<St>, u: DevUser) -> Response {
    match st.db.root(&u.uid) {
        Ok(Some((hash, generation))) => json_bytes(json!({"generation": generation, "hash": hash})),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"message": "root not found"})),
        )
            .into_response(),
        Err(e) => e500(e),
    }
}

async fn put_root(State(st): State<St>, u: DevUser, body: Bytes) -> Response {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        generation: i64,
        #[serde(default)]
        hash: String,
        #[serde(default)]
        broadcast: bool,
    }
    let Ok(r) = serde_json::from_slice::<Req>(&body) else {
        return empty(400);
    };
    match st.db.cas_root(&u.uid, r.generation, &r.hash) {
        Ok(None) => empty(412),
        Ok(Some(generation)) => {
            if r.broadcast {
                notifications::sync_complete(&st, &u.uid, &u.device_id);
            }
            let mut v = json!({"generation": generation});
            if !r.hash.is_empty() {
                v["hash"] = r.hash.into();
            }
            json_bytes(v)
        }
        Err(e) => {
            tracing::error!("put root: {e}");
            empty(500)
        }
    }
}

async fn get_file(State(st): State<St>, u: DevUser, Path(h): Path<String>) -> Response {
    match blobs::read(&st, &u.uid, &blobs::clean(&h)).await {
        Ok(b) => (
            [
                ("content-type", "application/octet-stream".to_string()),
                goog(&b),
            ],
            b,
        )
            .into_response(),
        Err(r) => r,
    }
}

async fn put_file(
    State(st): State<St>,
    u: DevUser,
    Path(h): Path<String>,
    body: Bytes,
) -> Response {
    let h = blobs::clean(&h);
    if h.is_empty() || h == "root" {
        return empty(400);
    }
    match blobs::write(&st, &u.uid, &h, body).await {
        Ok(()) => empty(200),
        Err(e) => {
            tracing::error!("put file {h}: {e}");
            empty(500)
        }
    }
}

async fn check_files(State(st): State<St>, u: DevUser, body: Bytes) -> Response {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        files: Vec<String>,
    }
    let r: Req = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_json(400, e),
    };
    let missing: Vec<String> = r
        .files
        .into_iter()
        .filter(|f| !blobs::exists(&st, &u.uid, &blobs::clean(f)))
        .collect();
    json_bytes(json!({"missingFiles": missing}))
}

async fn sync_complete_v2(State(st): State<St>, u: DevUser, body: Bytes) -> Response {
    if let Err(e) = serde_json::from_slice::<Value>(&body) {
        return err_json(400, e);
    }
    json_bytes(
        json!({"id": notifications::sync_complete(&st, &u.uid, &u.device_id), "generation": 0}),
    )
}

async fn sync_complete_v1(State(st): State<St>, u: DevUser) -> Response {
    json_bytes(
        json!({"id": notifications::sync_complete(&st, &u.uid, &u.device_id), "generation": 0}),
    )
}

// ---------- signed URLs (PROTOCOL 8.10) ----------

fn mac(secret: &[u8], uid: &str, blob: &str, exp: &str, scope: &str) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    m.update(format!("{uid}{blob}{exp}{scope}").as_bytes());
    m
}

/// Go `url.QueryEscape`.
fn qesc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b' ' => "+".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn sign_dl(State(st): State<St>, u: DevUser, body: Bytes) -> Response {
    signed(&st, &u, &body, false)
}
async fn sign_ul(State(st): State<St>, u: DevUser, body: Bytes) -> Response {
    signed(&st, &u, &body, true)
}

fn signed(st: &St, u: &DevUser, body: &[u8], upload: bool) -> Response {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        relative_path: String,
    }
    let r: Req = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return err_json(400, e),
    };
    if r.relative_path.is_empty() {
        return err_json(400, "no rel");
    }
    let n = now();
    let exp = (n.as_secs() + 300).to_string();
    let scope = if upload { "write" } else { "read" };
    let sig = hex::encode(
        mac(&st.cfg.secret, &u.uid, &r.relative_path, &exp, scope)
            .finalize()
            .into_bytes(),
    );
    let url = format!(
        "{}/blobstorage?blobid={}&exp={exp}&scope={scope}&signature={sig}&uid={}",
        st.cfg.storage_url,
        qesc(&r.relative_path),
        qesc(&u.uid)
    );
    let mut v = json!({
        "expires": rfc3339(n.as_secs() as i64 + 300, Some(n.subsec_nanos())),
        "method": if upload { "PUT" } else { "GET" },
        "relative_path": r.relative_path, "url": url
    });
    if upload {
        v["maxuploadsize_bytes"] = 7_000_000_000u64.into();
    }
    json_bytes(v)
}

/// Verifies a signed URL. Returns `(uid, blobid)`.
fn check_signed(
    st: &St,
    q: &HashMap<String, String>,
    want: &str,
) -> Result<(String, String), Response> {
    let g = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let (blob, exp, scope, uid) = (g("blobid"), g("exp"), g("scope"), g("uid"));
    let fresh = exp.parse::<u64>().is_ok_and(|e| e >= now().as_secs());
    let sig_ok = hex::decode(g("signature")).is_ok_and(|s| {
        mac(&st.cfg.secret, uid, blob, exp, scope)
            .verify_slice(&s)
            .is_ok()
    });
    if !fresh || !sig_ok {
        return Err(empty(403));
    }
    if blob.is_empty() {
        return Err(empty(400));
    }
    let uid = sanitize_uid(uid);
    if scope != want || uid.is_empty() {
        return Err(empty(403));
    }
    Ok((uid, blob.to_string()))
}

async fn bs_get(State(st): State<St>, Query(q): Query<HashMap<String, String>>) -> Response {
    let (uid, blob) = match check_signed(&st, &q, "read") {
        Ok(v) => v,
        Err(r) => return r,
    };
    if blob == "root" {
        return match st.db.root(&uid) {
            Ok(Some((h, g))) => (
                [
                    ("content-type", "application/octet-stream".to_string()),
                    goog(h.as_bytes()),
                    ("x-goog-generation", g.to_string()),
                ],
                h,
            )
                .into_response(),
            Ok(None) => empty(404),
            Err(e) => e500(e),
        };
    }
    match blobs::read(&st, &uid, &blobs::clean(&blob)).await {
        Ok(b) => (
            [
                ("content-type", "application/octet-stream".to_string()),
                goog(&b),
            ],
            b,
        )
            .into_response(),
        Err(r) => r,
    }
}

async fn bs_put(
    State(st): State<St>,
    Query(q): Query<HashMap<String, String>>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, blob) = match check_signed(&st, &q, "write") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ok = |g: i64| {
        (
            [
                ("content-type", "application/json".to_string()),
                ("x-goog-generation", g.to_string()),
            ],
            "{}",
        )
            .into_response()
    };
    if blob == "root" {
        let g = h
            .get("x-goog-if-generation-match")
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(0);
        let hash = String::from_utf8_lossy(&body).trim().to_string();
        return match st.db.cas_root(&uid, g, &hash) {
            Ok(Some(new)) => ok(new),
            Ok(None) => empty(412),
            Err(e) => e500(e),
        };
    }
    match blobs::write(&st, &uid, &blobs::clean(&blob), body).await {
        Ok(()) => ok(1),
        Err(e) => e500(e),
    }
}

// ---------- "Read on reMarkable" (PROTOCOL 9) ----------

#[derive(Deserialize)]
struct Meta {
    file_name: String,
}

async fn doc_v1(State(st): State<St>, u: DevUser, mut mp: Multipart) -> Response {
    let (mut name, mut file) = (None, None);
    while let Ok(Some(f)) = mp.next_field().await {
        match f.name() {
            Some("meta") => {
                name = f
                    .bytes()
                    .await
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Meta>(&b).ok())
                    .map(|m| m.file_name)
            }
            Some("file") => {
                let ct = f.content_type().unwrap_or("").to_string();
                file = Some((ct, f.bytes().await));
            }
            _ => {}
        }
    }
    let Some(name) = name else {
        return err_json(400, "bad meta");
    };
    let Some((ct, Ok(bytes))) = file else {
        return err_json(400, "missing file");
    };
    read_on_remarkable(&st, &u, &name, &ct, bytes).await
}

async fn doc_v2(State(st): State<St>, u: DevUser, h: HeaderMap, body: Bytes) -> Response {
    let meta = h
        .get("rm-meta")
        .and_then(|v| B64.decode(v.as_bytes()).ok())
        .and_then(|b| serde_json::from_slice::<Meta>(&b).ok());
    let Some(meta) = meta else {
        return err_json(400, "bad rm-meta");
    };
    let ct = h
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    read_on_remarkable(&st, &u, &meta.file_name, &ct, body).await
}

async fn read_on_remarkable(st: &St, u: &DevUser, name: &str, ct: &str, bytes: Bytes) -> Response {
    let ext = match ct {
        "application/pdf" => "pdf",
        "application/epub+zip" => "epub",
        _ => return err_json(400, "unsupported content type"),
    };
    let id = uuid();
    let made = async {
        new_doc(
            st,
            &u.uid,
            &id,
            name,
            ext,
            file_entry(st, &u.uid, &format!("{id}.{ext}"), bytes).await?,
            "",
        )
        .await
    };
    let res = match made.await.map_err(e500) {
        Ok(e) => {
            let e = &e;
            commit(st, &u.uid, &u.device_id, |mut es| async move {
                es.push(e.clone());
                Ok(es)
            })
            .await
        }
        Err(r) => Err(r),
    };
    match res {
        Ok(()) => empty(200),
        Err(_) => err_json(400, "can't upload"),
    }
}

use base64::Engine;

#[cfg(test)]
#[path = "sync_backend_tests.rs"]
mod backend_tests;

#[cfg(test)]
#[path = "sync_router_tests.rs"]
mod router_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_roundtrip() {
        let h = |c: char| c.to_string().repeat(64);
        let es = vec![
            Entry {
                hash: h('a'),
                typ: "0".into(),
                name: "d.content".into(),
                subfiles: 0,
                size: 612,
            },
            Entry {
                hash: h('b'),
                typ: "0".into(),
                name: "d.metadata".into(),
                subfiles: 0,
                size: 263,
            },
        ];
        let s = serialize(&es);
        assert_eq!(
            s,
            format!(
                "3\n{}:0:d.content:0:612\n{}:0:d.metadata:0:263\n",
                h('a'),
                h('b')
            )
        );
        assert_eq!(parse(s.as_bytes()).unwrap(), es);
        let v4 = format!(
            "4\n0:.:2:875\n{}:0:d.content:0:612\n\n{}:0:d.metadata:0:263\n",
            h('a'),
            h('b')
        );
        assert_eq!(parse(v4.as_bytes()).unwrap(), es);
        assert!(
            parse(format!("4\n0:.:3:875\n{}:0:d.content:0:612\n", h('a')).as_bytes()).is_err(),
            "count mismatch"
        );
        assert!(parse(b"5\n").is_err());
        assert!(parse(b"3\nabc:0:x\n").is_err());
        assert_eq!(index_hash(&[]), EMPTY_HASH);
        assert_eq!(parse(b"3\n").unwrap(), vec![]);
        assert_eq!(parse(b"4\n0:.:0:0\n").unwrap(), vec![]);
        let mut rev = es.clone();
        rev.reverse();
        assert_eq!(index_hash(&rev), index_hash(&es), "hash sorts by name");
    }

    #[test]
    fn query_escape() {
        assert_eq!(qesc("a@b.c d/e"), "a%40b.c+d%2Fe");
    }
}
