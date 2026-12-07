//! /ui/api/* for the embedded React app. Contract: docs/UI_API.md.
use crate::annotate::WorkerError;
use crate::auth::{check_password, hash_password, web_token, WebUser, COOKIE};
use crate::sync::{self, commit, docs, file_entry, new_doc, parse, write_doc, DocInfo, Entry};
use crate::util::*;
use crate::{audit, blobs, codes, notebook, St};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures::StreamExt;
use rusqlite::OptionalExtension;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::SocketAddr;

type R = Result<Response, Response>;

pub fn routes() -> Router<St> {
    Router::new()
        .route("/ui/api/login", post(login))
        .route("/ui/api/logout", get(logout))
        .route("/ui/api/register", post(register))
        .route("/ui/api/", get(|_u: WebUser| async { empty(200) }))
        .route("/ui/api/documents", get(list).put(update))
        .route("/ui/api/documents/upload", post(upload))
        .route("/ui/api/documents/{id}", get(download).delete(remove))
        .route("/ui/api/folders", post(new_folder))
        .route("/ui/api/newcode", get(newcode))
        .route("/ui/api/stats", get(stats))
        .route("/ui/api/sync/progress", get(progress))
        .route("/ui/api/audit", get(audit_list))
        .route("/ui/api/profile", post(profile))
        .route("/ui/api/users", get(users).post(admin_501).put(admin_501))
        .route("/ui/api/users/{id}", get(admin_501).delete(admin_501))
        // stubs
        .route(
            "/ui/api/passcode/resets",
            get(|_u: WebUser| async { Json(json!([])) }),
        )
        .route(
            "/ui/api/passcode/resets/{id}/approve",
            post(|_u: WebUser| async { err_json(404, "not found") }),
        )
        .route(
            "/ui/api/passcode/resets/{id}",
            delete(|_u: WebUser| async { err_json(404, "not found") }),
        )
        .merge(crate::screenshare::ui_routes())
        .layer(crate::headers::compression())
}

fn body<T: DeserializeOwned>(b: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(b).map_err(|e| err_json(400, e))
}

#[derive(Deserialize)]
struct Creds {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

async fn login(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    b: Bytes,
) -> R {
    let c: Creds = body(&b)?;
    let email = c.email.trim().to_lowercase();
    let ip = audit::client_ip(peer, &h);
    let u = st.db.user(&email).map_err(e500)?;
    let why = if u.is_some() {
        "wrong password"
    } else {
        "unknown user"
    };
    let Some(u) = u.filter(|u| check_password(&c.password, &u.password)) else {
        audit::log(&st.db, &email, &ip, "login.failure", why);
        return Err(err_json(401, "Invalid email or password"));
    };
    crate::totp::login_gate(&st, &u.id, &c.code, &ip)?;
    audit::log(&st.db, &u.id, &ip, "login.success", "");
    let t = web_token(&st.cfg.secret, &u.id, u.is_admin);
    let https = h.get("x-forwarded-proto").is_some_and(|v| v == "https");
    let cookie = format!(
        "{COOKIE}={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}",
        if https { "; Secure" } else { "" }
    );
    Ok((
        [
            (header::SET_COOKIE, cookie),
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".into()),
        ],
        t,
    )
        .into_response())
}

async fn logout() -> Response {
    (
        [(
            header::SET_COOKIE,
            format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=-1"),
        )],
        empty(200),
    )
        .into_response()
}

/// Installer only: loopback peer, and no proxy headers (a local reverse proxy would make every peer loopback).
async fn register(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    b: Bytes,
) -> R {
    let proxied = ["x-forwarded-for", "forwarded", "x-real-ip"]
        .iter()
        .any(|k| h.contains_key(*k));
    if !peer.ip().to_canonical().is_loopback() || proxied {
        return Err(err_json(403, "Registrations are closed"));
    }
    let c: Creds = body(&b)?;
    let email = c.email.trim().to_lowercase();
    if email.is_empty() || c.password.is_empty() || email.contains(['/', '\\']) {
        return Err(err_json(400, "email and password are required"));
    }
    match st
        .db
        .create_user(&email, &hash_password(&c.password))
        .map_err(e500)?
    {
        Some(admin) => {
            audit::log(
                &st.db,
                &email,
                &audit::client_ip(peer, &h),
                "user.created",
                if admin {
                    "admin, via register"
                } else {
                    "via register"
                },
            );
            Ok(Json(json!({"userid": email, "email": email, "isAdmin": admin})).into_response())
        }
        None => Err(err_json(400, "already taken")),
    }
}

fn user_json(u: &crate::db::User) -> Value {
    json!({"userid": u.id, "email": u.email, "name": u.name, "isAdmin": u.is_admin, "CreatedAt": u.created})
}

fn user_json_2fa(u: &crate::db::User, on: &HashSet<String>) -> Value {
    let mut v = user_json(u);
    v["totpEnabled"] = on.contains(&u.id).into();
    v
}

async fn profile(State(st): State<St>, w: WebUser, b: Bytes) -> R {
    #[derive(Deserialize)]
    #[allow(non_snake_case)]
    struct Req {
        #[serde(default)]
        userid: String,
        #[serde(default)]
        currentPassword: String,
        #[serde(default)]
        newPassword: String,
    }
    let r: Req = body(&b)?;
    if r.userid != w.uid {
        return Err(err_json(400, "you can only change your own password"));
    }
    let u = st
        .db
        .user(&w.uid)
        .map_err(e500)?
        .ok_or_else(|| err_json(401, "unauthorized"))?;
    if !check_password(&r.currentPassword, &u.password) {
        return Err(err_json(400, "Invalid email or password"));
    }
    if r.newPassword.is_empty() {
        return Err(err_json(400, "new password is empty"));
    }
    st.db
        .set_password(&u.id, &hash_password(&r.newPassword))
        .map_err(e500)?;
    Ok(Json(user_json(&u)).into_response())
}

async fn users(State(st): State<St>, w: WebUser) -> R {
    if !w.is_admin {
        return Err(err_json(403, "forbidden"));
    }
    let on = st.db.totp_enabled_users().map_err(e500)?;
    Ok(Json(
        st.db
            .users()
            .map_err(e500)?
            .iter()
            .map(|u| user_json_2fa(u, &on))
            .collect::<Vec<_>>(),
    )
    .into_response())
}

async fn audit_list(
    State(st): State<St>,
    w: WebUser,
    Query(q): Query<HashMap<String, String>>,
) -> R {
    if !w.is_admin {
        return Err(err_json(403, "forbidden"));
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    Ok(Json(audit::recent(&st.db, limit).map_err(e500)?).into_response())
}

async fn admin_501(w: WebUser) -> Response {
    if w.is_admin {
        err_json(501, "not supported")
    } else {
        err_json(403, "forbidden")
    }
}

async fn newcode(State(st): State<St>, w: WebUser) -> R {
    Ok(Json(codes::new_code(&st.db, &w.uid).map_err(e500)?).into_response())
}

async fn stats(State(st): State<St>, w: WebUser) -> R {
    let (count, bytes) = blobs::stats(&st, &w.uid).map_err(e500)?;
    let all = docs(&st, &w.uid).await?;
    let live = all.iter().filter(|d| !d.deleted && d.parent != "trash");
    let folders = live.clone().filter(|d| d.folder).count();
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptimeSeconds": st.started.elapsed().as_secs(),
        "devices": st.db.device_count(&w.uid).map_err(e500)?,
        "lastSync": st.db.last_sync(&w.uid).map_err(e500)?,
        "storageBytes": bytes,
        "blobCount": count,
        "documents": live.count() - folders,
        "folders": folders,
    });
    if w.is_admin {
        let c = st.db.c();
        let mut q = c
            .prepare("SELECT description, created FROM devices WHERE user_id = ?1 ORDER BY created")
            .map_err(e500)?;
        let tablets = q
            .query_map([&w.uid], |r| {
                Ok(json!({"description": r.get::<_, String>(0)?, "created": r.get::<_, String>(1)?}))
            })
            .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
            .map_err(e500)?;
        let last: Option<String> = c
            .query_row(
                "SELECT last_activity FROM sync_stats WHERE user_id = ?1",
                [&w.uid],
                |r| r.get(0),
            )
            .optional()
            .map_err(e500)?
            .flatten();
        v["tablets"] = json!(tablets);
        v["lastTabletActivity"] = json!(last);
        v["foldersBytes"] = json!(folder_bytes(&all));
    }
    Ok(Json(v).into_response())
}

/// Live document bytes per top-level folder, largest first. `name: null` = files at the root.
fn folder_bytes(all: &[DocInfo]) -> Vec<Value> {
    let by_id: HashMap<&str, &DocInfo> = all.iter().map(|d| (d.id.as_str(), d)).collect();
    let mut sums: HashMap<&str, (Option<&str>, u64)> = HashMap::new();
    for d in all.iter().filter(|d| !d.folder && !d.deleted) {
        let mut top = d;
        // capped walk: a parent cycle in tablet metadata must not hang the request
        for _ in 0..64 {
            match by_id.get(top.parent.as_str()) {
                Some(p) => top = p,
                None => break,
            }
        }
        if top.parent == "trash" || top.deleted {
            continue;
        }
        let (id, name) = match top.folder {
            true => (top.id.as_str(), Some(top.name.as_str())),
            false => ("", None),
        };
        sums.entry(id).or_insert((name, 0)).1 += d.size;
    }
    let mut out: Vec<_> = sums.into_values().collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.1));
    out.into_iter()
        .map(|(name, bytes)| json!({"name": name, "bytes": bytes}))
        .collect()
}

/// Live import progress from the `sync_stats` counters (blobs::SYNC_STATS). The doc count is
/// rescanned only when the root changed since the last count, never on a plain poll.
async fn progress(State(st): State<St>, w: WebUser) -> R {
    let sql = "SELECT blobs, bytes, docs, docs_root, last_activity,
               last_activity >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-60 seconds')
               FROM sync_stats WHERE user_id = ?1";
    let row = st
        .db
        .c()
        .query_row(sql, [&w.uid], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<bool>>(5)?.unwrap_or(false),
            ))
        })
        .optional()
        .map_err(e500)?;
    let (blobs, bytes, mut n, counted, last, active) = row.unwrap_or((0, 0, 0, None, None, false));
    let root = st.db.root(&w.uid).map_err(e500)?.map(|r| r.0);
    // an unreadable root keeps the last count (the poll must not fail mid-sync)
    let changed = root.is_some() && root != counted;
    if let Some(Ok(all)) = match changed {
        true => Some(docs(&st, &w.uid).await),
        false => None,
    } {
        n = all
            .iter()
            .filter(|d| !d.folder && !d.deleted && d.parent != "trash")
            .count() as i64;
        st.db
            .c()
            .execute(
                "INSERT INTO sync_stats(user_id, docs, docs_root) VALUES (?1, ?2, ?3)
                 ON CONFLICT(user_id) DO UPDATE SET docs = excluded.docs, docs_root = excluded.docs_root",
                rusqlite::params![w.uid, n, root],
            )
            .map_err(e500)?;
    }
    Ok(Json(json!({
        "documents_in_tree": n,
        "blobs_stored": blobs,
        "bytes_received": bytes,
        "last_activity": last,
        "active": active,
    }))
    .into_response())
}

// ---------- documents ----------

fn node(d: &DocInfo, kids: &HashMap<&str, Vec<&DocInfo>>, depth: u32) -> Value {
    let modified = rfc3339(d.modified_ms / 1000, None);
    if !d.folder {
        return json!({"id": d.id, "name": d.name, "type": d.typ, "lastModified": modified, "size": d.size});
    }
    // depth cap guards against parent cycles written by a device
    let children: Vec<Value> = if depth < 64 {
        kids.get(d.id.as_str())
            .map(|v| v.iter().map(|c| node(c, kids, depth + 1)).collect())
            .unwrap_or_default()
    } else {
        vec![]
    };
    json!({"id": d.id, "name": d.name, "isFolder": true, "lastModified": modified, "children": children})
}

fn tree(all: &[DocInfo]) -> Value {
    let mut v: Vec<&DocInfo> = all.iter().filter(|d| !d.deleted).collect();
    v.sort_by_key(|d| (!d.folder, d.name.to_lowercase()));
    let folders: HashSet<&str> = v
        .iter()
        .filter(|d| d.folder)
        .map(|d| d.id.as_str())
        .collect();
    let (mut kids, mut entries, mut trash) =
        (HashMap::<&str, Vec<&DocInfo>>::new(), vec![], vec![]);
    for d in &v {
        match d.parent.as_str() {
            "trash" => trash.push(*d),
            p if folders.contains(p) && p != d.id => kids.entry(p).or_default().push(*d),
            _ => entries.push(*d),
        }
    }
    let out = |xs: Vec<&DocInfo>| xs.iter().map(|d| node(d, &kids, 0)).collect::<Vec<_>>();
    json!({"Entries": out(entries), "Trash": out(trash)})
}

/// Conditional GET: the ETag names the root (every commit, trash moves included, writes a new one),
/// so a repeat load is one SQLite read and a 304. Only a complete list gets a tag.
async fn list(State(st): State<St>, w: WebUser, h: HeaderMap) -> R {
    let root = st.db.root(&w.uid).map_err(e500)?;
    let tag = root.as_ref().map(|(r, g)| format!("W/\"{g}-{r}\""));
    let hs = |t: &str| {
        [
            (header::ETAG, t.to_string()),
            (header::CACHE_CONTROL, "private, no-cache".into()),
        ]
    };
    if let Some(t) = tag.as_deref().filter(|t| fresh(&h, t)) {
        return Ok((StatusCode::NOT_MODIFIED, hs(t)).into_response());
    }
    let body = Json(tree(&docs(&st, &w.uid).await?));
    match (&root, &tag) {
        (Some((r, _)), Some(t)) if sync::docs_memo(&w.uid, r).is_some() => {
            Ok((hs(t), body).into_response())
        }
        _ => Ok(([(header::CACHE_CONTROL, "private, no-cache")], body).into_response()),
    }
}

async fn download(
    State(st): State<St>,
    w: WebUser,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> R {
    let (root, _) = sync::root_entries(&st, &w.uid).await?;
    let e = root
        .iter()
        .find(|e| e.name == id)
        .ok_or_else(|| err_json(404, "document not found"))?;
    let files = parse(&blobs::read(&st, &w.uid, &e.hash).await?).map_err(e500)?;
    let read = async |f: &Entry| blobs::read(&st, &w.uid, &f.hash).await;
    if q.get("type").map(String::as_str) == Some("rmdoc") {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for f in &files {
            z.start_file(f.name.as_str(), opts).map_err(e500)?;
            z.write_all(&read(f).await?).map_err(e500)?;
        }
        let bytes = z.finish().map_err(e500)?.into_inner();
        let cd = format!("attachment; filename=\"{id}.rmdoc\"");
        return Ok((
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (header::CONTENT_DISPOSITION, cd),
            ],
            bytes,
        )
            .into_response());
    }
    // An EPUB's sibling .pdf is blank pages from the tablet, so `type=epub` asks for the real book.
    let exts: &[&str] = if q.get("type").map(String::as_str) == Some("epub") {
        &[".epub"]
    } else {
        &[".pdf", ".epub"]
    };
    let ok = |b| Ok(([(header::CONTENT_TYPE, "application/octet-stream")], b).into_response());
    if let Some(f) = exts
        .iter()
        .find_map(|x| files.iter().find(|f| f.name.ends_with(x)))
    {
        if f.name.ends_with(".pdf") {
            // a PDF the renderer cannot annotate (logged) is still worth showing as it is
            if let Ok(Some(b)) = annotated_pdf(&st, &w.uid, &id, &e.hash, &files, f, true).await {
                return ok(Bytes::from(b));
            }
        }
        return ok(read(f).await?);
    }
    // `?pages=N`: only the first N pages, never cached, so the viewer paints before the full PDF is ready.
    let first: Option<usize> = q.get("pages").and_then(|v| v.parse().ok());
    let pdf = notebook_pdf(&st, &w.uid, &id, &e.hash, &files, first, true).await?;
    ok(pdf
        .ok_or_else(|| err_json(500, "export failed: no pages in this document"))?
        .into())
}

/// Notebook `id` (index blob `hash`) rendered page by page, also for the Nextcloud export. The PDF
/// is cached by the index hash (it changes on every edit) and the renderer version, because a
/// 100-page notebook is 100+ blob reads from S3. `first`: only the first N pages, never cached.
/// `store`: cache it (the sync's exports only read the cache, so it grows with downloads only).
/// `None`: the notebook has no pages.
pub async fn notebook_pdf(
    st: &St,
    uid: &str,
    id: &str,
    hash: &str,
    files: &[Entry],
    first: Option<usize>,
    store: bool,
) -> Result<Option<Vec<u8>>, Response> {
    let read = async |f: &Entry| blobs::read(st, uid, &f.hash).await;
    if first.is_none() {
        if let Ok(b) = tokio::fs::read(cache_file(st, hash, "pdf")).await {
            return Ok(Some(b));
        }
    }
    let content = files.iter().find(|f| f.name.ends_with(".content"));
    let mut ids = match content {
        Some(f) => notebook::page_ids(&read(f).await?),
        None => vec![],
    };
    if ids.is_empty() {
        return Ok(None);
    }
    if let Some(n) = first {
        ids.truncate(n.max(1));
    }
    let (rms, tpls): (Vec<_>, Vec<_>) = ids
        .into_iter()
        .map(|(p, tpl)| (page_file(files, id, &p), tpl))
        .unzip();
    let raw = read_pages(st, uid, rms).await?;
    let pages: Vec<_> = (raw.iter().map(|b| b.as_deref().and_then(notebook::page)))
        .zip(tpls)
        .collect();
    let pdf = notebook::pdf(&pages);
    if first.is_none() && store {
        cache_put(st, hash, "pdf", &pdf).await;
    }
    Ok(Some(pdf))
}

/// The blob hash of page `p`'s `.rm` file in document `id`, if the page has one.
fn page_file(files: &[Entry], id: &str, p: &str) -> Option<String> {
    let rm = format!("{id}/{p}.rm");
    files.iter().find(|f| f.name == rm).map(|f| f.hash.clone())
}

/// Read `uid`'s blobs `hashes` (`None`: no such page file), 16 at a time.
async fn read_pages(
    st: &St,
    uid: &str,
    hashes: Vec<Option<String>>,
) -> Result<Vec<Option<Bytes>>, Response> {
    futures::stream::iter(hashes)
        .map(|h| async move {
            match h {
                Some(h) => blobs::read(st, uid, &h).await.map(Some),
                None => Ok(None),
            }
        })
        .buffered(16)
        .collect::<Vec<Result<_, Response>>>()
        .await
        .into_iter()
        .collect()
}

/// Why the tablet's ink could not be drawn. `retry`: it may work next time (no free worker, a
/// failed read); otherwise it fails the same way until the document changes.
#[derive(Debug)]
pub struct InkError {
    pub retry: bool,
    pub why: String,
}

impl From<Response> for InkError {
    fn from(r: Response) -> Self {
        let why = format!("a file of the document could not be read ({})", r.status());
        InkError { retry: true, why }
    }
}

/// PDF document `id` (index blob `hash`, original `pdf`) with the tablet's ink drawn on, cached
/// like `notebook_pdf`. `None`: no page carries ink, so the original is the version as it is.
/// A PDF over the size cap or one the renderer cannot read is an error (logged), never the
/// original passed off as annotated. lopdf runs in a child process (`annotate::isolated`).
/// `store`: cache the PDF; the empty no-ink/failed markers are always written, so each edit (a
/// new index hash) is read and annotated at most once, by downloads and the sync alike.
pub async fn annotated_pdf(
    st: &St,
    uid: &str,
    id: &str,
    hash: &str,
    files: &[Entry],
    pdf: &Entry,
    store: bool,
) -> Result<Option<Vec<u8>>, InkError> {
    let Some(content) = files.iter().find(|f| f.name.ends_with(".content")) else {
        return Ok(None);
    };
    let (ids, landscape) = notebook::pdf_page_ids(&blobs::read(st, uid, &content.hash).await?);
    let rms: Vec<_> = ids.iter().map(|(p, _)| page_file(files, id, p)).collect();
    if rms.iter().all(Option::is_none) {
        return Ok(None); // never written on: no PDF read at all
    }
    let failed = |retry, why: String| {
        tracing::warn!(doc = id, "annotating the PDF failed: {why}");
        InkError { retry, why }
    };
    let exists = async |ext| tokio::fs::try_exists(cache_file(st, hash, ext)).await;
    if let Ok(b) = tokio::fs::read(cache_file(st, hash, "pdf")).await {
        return Ok(Some(b));
    } else if exists(NO_INK).await.unwrap_or(false) {
        return Ok(None);
    } else if exists(FAILED).await.unwrap_or(false) {
        let why = "the PDF could not be annotated (an earlier try failed)";
        return Err(InkError {
            retry: false,
            why: why.into(),
        });
    }
    let raw = read_pages(st, uid, rms).await?;
    let page = |b: &Option<Bytes>| b.as_deref().and_then(notebook::page);
    if !raw.iter().any(|b| page(b).is_some_and(|p| p.has_ink())) {
        cache_put(st, hash, NO_INK, b"").await;
        return Ok(None);
    }
    // the index entry's size is the tablet's word for it, so the blob is measured as well
    let cap = crate::integrations::max_upload_mb().saturating_mul(1 << 20);
    let over = |n: u64| {
        failed(
            false,
            format!("the PDF is {n} bytes, over the {cap} byte cap"),
        )
    };
    if pdf.size > cap {
        return Err(over(pdf.size));
    }
    let original = blobs::read(st, uid, &pdf.hash).await?;
    if original.len() as u64 > cap {
        return Err(over(original.len() as u64));
    }
    let pages: Vec<_> = ids.into_iter().map(|p| p.1).zip(raw).collect();
    let tmp = blobs::tmp(st).map_err(|e| failed(true, format!("no temp file: {e}")))?;
    let out = crate::integrations::TmpFile(tmp);
    let pdf = crate::annotate::isolated(&original, &pages, landscape, &out.0).await;
    let pdf = match pdf {
        Ok(pdf) => pdf,
        Err(WorkerError::Busy) => return Err(failed(true, "no free annotation worker".into())),
        Err(WorkerError::Failed(e)) => {
            cache_put(st, hash, FAILED, b"").await;
            return Err(failed(
                false,
                format!("the PDF could not be annotated: {e}"),
            ));
        }
    };
    if let (Some(b), true) = (&pdf, store) {
        cache_put(st, hash, "pdf", b).await;
    }
    Ok(pdf)
}

/// EPUB document `id`'s inked pages on blank paper, each labelled with its page number on the
/// tablet, for the Nextcloud export. rmshelf has no EPUB layout engine, so it cannot reproduce
/// the tablet's reflowed pages: the book's text under the ink is missing. `None`: no ink.
pub async fn epub_ink_pdf(
    st: &St,
    uid: &str,
    id: &str,
    files: &[Entry],
) -> Result<Option<Vec<u8>>, InkError> {
    let Some(content) = files.iter().find(|f| f.name.ends_with(".content")) else {
        return Ok(None);
    };
    let ids = notebook::page_ids(&blobs::read(st, uid, &content.hash).await?);
    let rms = ids.iter().map(|(p, _)| page_file(files, id, p)).collect();
    let raw = read_pages(st, uid, rms).await?;
    let (pages, labels): (Vec<_>, Vec<_>) = (raw.iter().enumerate())
        .filter_map(|(i, b)| {
            let p = b.as_deref().and_then(notebook::page)?;
            p.has_ink()
                .then(|| ((Some(p), String::new()), format!("Page {}", i + 1)))
        })
        .unzip();
    Ok((!pages.is_empty()).then(|| notebook::labelled_pdf(&pages, &labels)))
}

/// Empty export-cache markers: the tablet's pages have no ink / the worker failed on the PDF.
const NO_INK: &str = "noink";
const FAILED: &str = "failed";

/// Index blob `hash`'s rendered PDF (`ext` "pdf") or marker in the export cache, named by the
/// renderer version.
fn cache_file(st: &St, hash: &str, ext: &str) -> std::path::PathBuf {
    let v = notebook::RENDER_VERSION;
    st.cfg
        .datadir
        .join(format!("export-cache/{hash}.v{v}.{ext}"))
}

/// Best effort: what is not cached is rendered again next time. Written to a temp file and
/// renamed, so a reader never sees half a PDF, not even after a crash or a full disk.
async fn cache_put(st: &St, hash: &str, ext: &str, b: &[u8]) {
    let version = format!(".v{}.", notebook::RENDER_VERSION);
    let dir = st.cfg.datadir.join("export-cache");
    if tokio::fs::create_dir_all(&dir).await.is_ok() {
        // First write since start: drop PDFs from other renderer versions.
        static PRUNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !PRUNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            if let Ok(mut d) = tokio::fs::read_dir(&dir).await {
                while let Ok(Some(f)) = d.next_entry().await {
                    if !f.file_name().to_string_lossy().contains(&version) {
                        let _ = tokio::fs::remove_file(f.path()).await;
                    }
                }
            }
        }
        let to = cache_file(st, hash, ext);
        let tmp = to.with_extension(format!("{ext}.tmp-{}", uuid()));
        if tokio::fs::write(&tmp, b).await.is_ok() && tokio::fs::rename(&tmp, &to).await.is_ok() {
            return;
        }
        let _ = tokio::fs::remove_file(&tmp).await;
    }
}

async fn remove(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> R {
    let mut name = id.clone();
    let (root, _) = sync::root_entries(&st, &w.uid).await?;
    if let Some(e) = root.iter().find(|e| e.name == id) {
        if let Some(d) = sync::doc_info(&st, &w.uid, e).await {
            name = format!("{} ({id})", d.name);
        }
    }
    let id = &id;
    commit(&st, &w.uid, &uuid(), |mut es| async move {
        let n = es.len();
        es.retain(|e| e.name != *id);
        if es.len() == n {
            Err(err_json(404, "document not found"))
        } else {
            Ok(es)
        }
    })
    .await?;
    audit::log(
        &st.db,
        &w.uid,
        &audit::client_ip(peer, &h),
        "document.deleted",
        &name,
    );
    Ok(empty(200))
}

fn check_parent(es: &[Entry], parent: &str, id: &str) -> Result<(), Response> {
    if parent == id
        || !(parent.is_empty() || parent == "trash" || es.iter().any(|e| e.name == parent))
    {
        return Err(err_json(400, "parent folder not found"));
    }
    Ok(())
}

async fn update(State(st): State<St>, w: WebUser, b: Bytes) -> R {
    #[derive(Deserialize)]
    struct Req {
        #[serde(rename = "documentId")]
        id: String,
        #[serde(default)]
        name: String,
        #[serde(rename = "parentId", default)]
        parent: String,
    }
    let r: Req = body(&b)?;
    let (uid, st, r) = (w.uid.as_str(), &st, &r);
    commit(st, uid, &uuid(), |mut es| async move {
        check_parent(&es, &r.parent, &r.id)?;
        let i = es
            .iter()
            .position(|e| e.name == r.id)
            .ok_or_else(|| err_json(404, "document not found"))?;
        let name = (!r.name.is_empty()).then_some(r.name.as_str());
        es[i] = sync::retarget(st, uid, &es[i], name, &r.parent).await?;
        Ok(es)
    })
    .await?;
    Ok(empty(200))
}

async fn new_folder(State(st): State<St>, w: WebUser, b: Bytes) -> R {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        name: String,
        #[serde(rename = "parentId", default)]
        parent: String,
    }
    let r: Req = body(&b)?;
    let name = r.name.trim();
    if name.is_empty() {
        return Err(err_json(400, "folder name is empty"));
    }
    let id = uuid();
    let meta = file_entry(
        &st,
        &w.uid,
        &format!("{id}.metadata"),
        sync::metadata(name, "CollectionType", &r.parent),
    )
    .await
    .map_err(e500)?;
    let doc = write_doc(&st, &w.uid, &id, vec![meta])
        .await
        .map_err(e500)?;
    let (r, id_, doc) = (&r, &id, &doc);
    commit(&st, &w.uid, &uuid(), |mut es| async move {
        check_parent(&es, &r.parent, id_)?;
        es.push(doc.clone());
        Ok(es)
    })
    .await?;
    Ok(Json(json!({"id": id, "name": name})).into_response())
}

/// Streams one multipart file into a local temp file, hashing as it goes.
async fn stream(
    st: &St,
    f: &mut axum::extract::multipart::Field<'_>,
) -> Result<(std::path::PathBuf, String, u64), Response> {
    let tmp = blobs::tmp(st).map_err(e500)?;
    let mut out = std::fs::File::create(&tmp).map_err(e500)?;
    let (mut h, mut n) = (Sha256::new(), 0u64);
    loop {
        match f.chunk().await {
            Ok(Some(c)) => {
                h.update(&c);
                n += c.len() as u64;
                if let Err(e) = out.write_all(&c) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e500(e));
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(err_json(400, e));
            }
        }
    }
    Ok((tmp, hex::encode(h.finalize()), n))
}

async fn upload(State(st): State<St>, w: WebUser, mut mp: Multipart) -> R {
    let uid = w.uid.as_str();
    let mut parent = String::new();
    let mut made = vec![];
    while let Some(mut f) = mp.next_field().await.map_err(|e| err_json(400, e))? {
        match f.name() {
            Some("parent") => {
                let p = f.text().await.map_err(|e| err_json(400, e))?;
                parent = if p == "root" { String::new() } else { p };
            }
            Some("file") => {
                let fname = f.file_name().unwrap_or("").to_string();
                let (stem, ext) = fname.rsplit_once('.').unwrap_or((&fname, ""));
                let (stem, ext) = (stem.to_string(), ext.to_string());
                if !matches!(ext.as_str(), "pdf" | "epub" | "rmdoc" | "zip") {
                    return Err(err_json(
                        400,
                        format!("unsupported file type: {fname} (use .pdf, .epub or .rmdoc)"),
                    ));
                }
                let (tmp, hash, size) = stream(&st, &mut f).await?;
                let (id, name, doc) = if ext == "pdf" || ext == "epub" {
                    let stored = blobs::put_file(&st, uid, &hash, &tmp, size).await;
                    let _ = std::fs::remove_file(&tmp);
                    stored.map_err(e500)?;
                    let id = uuid();
                    let payload = Entry {
                        hash,
                        typ: "0".into(),
                        name: format!("{id}.{ext}"),
                        subfiles: 0,
                        size,
                    };
                    let doc = new_doc(&st, uid, &id, &stem, &ext, payload, &parent)
                        .await
                        .map_err(e500)?;
                    (id, stem, doc)
                } else {
                    let r = import_rmdoc(&st, uid, &tmp, &parent).await;
                    let _ = std::fs::remove_file(&tmp);
                    r?
                };
                let (parent, id, name, doc) = (&parent, &id, &name, &doc);
                commit(&st, uid, &uuid(), |mut es| async move {
                    check_parent(&es, parent, id)?;
                    if es.iter().any(|e| e.name == *id) {
                        let msg = format!("document \"{name}\" already exists (id: {id})");
                        return Err((
                            StatusCode::CONFLICT,
                            Json(json!({"error": msg, "docId": id})),
                        )
                            .into_response());
                    }
                    es.push(doc.clone());
                    Ok(es)
                })
                .await?;
                made.push(json!({"id": id, "name": name}));
            }
            _ => {}
        }
    }
    Ok(Json(made).into_response())
}

/// `.rmdoc` zip -> doc. The `.metadata` is rewritten with the target parent (the legacy server kept the old one).
async fn import_rmdoc(
    st: &St,
    uid: &str,
    path: &std::path::Path,
    parent: &str,
) -> Result<(String, String, Entry), Response> {
    let bad = |e: &dyn std::fmt::Display| err_json(400, format!("not a valid .rmdoc: {e}"));
    let mut z =
        zip::ZipArchive::new(std::fs::File::open(path).map_err(e500)?).map_err(|e| bad(&e))?;
    let names = z
        .file_names()
        .map(|n| n.map(|n| n.to_string()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad(&e))?;
    let meta_name = names
        .into_iter()
        .find(|n| n.ends_with(".metadata"))
        .ok_or_else(|| bad(&"no .metadata file"))?;
    let id = meta_name.trim_end_matches(".metadata").to_string();
    let (mut files, mut name) = (vec![], id.clone());
    for i in 0..z.len() {
        let (n, mut buf) = {
            let mut f = z.by_index(i).map_err(|e| bad(&e))?;
            let n = f.name().map_err(|e| bad(&e))?.to_string();
            if n.ends_with('/') {
                continue;
            }
            if n.contains([':', '\n']) {
                return Err(bad(&format!("bad entry name {n:?}")));
            }
            let mut buf = vec![];
            f.read_to_end(&mut buf).map_err(|e| bad(&e))?;
            (n, buf)
        };
        if n == meta_name {
            let mut m: Value = serde_json::from_slice(&buf).map_err(|e| bad(&e))?;
            if !m.is_object() {
                return Err(bad(&"metadata is not an object"));
            }
            m["parent"] = parent.into();
            m["synced"] = true.into();
            m["metadatamodified"] = true.into();
            name = m["visibleName"].as_str().unwrap_or(&id).to_string();
            buf = serde_json::to_vec(&m).map_err(e500)?;
        }
        files.push(file_entry(st, uid, &n, buf).await.map_err(e500)?);
    }
    let doc = write_doc(st, uid, &id, files).await.map_err(e500)?;
    Ok((id, name, doc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(id: &str, folder: bool, parent: &str) -> DocInfo {
        DocInfo {
            id: id.into(),
            name: id.into(),
            folder,
            parent: parent.into(),
            typ: "pdf".into(),
            modified_ms: 1_764_759_600_000,
            size: 5,
            deleted: false,
        }
    }

    #[test]
    fn tree_shape() {
        let v = tree(&[
            d("b", false, ""),
            d("F", true, ""),
            d("c", false, "F"),
            d("t", false, "trash"),
            d("o", false, "gone"),
        ]);
        assert_eq!(v["Entries"][0]["isFolder"], true);
        assert_eq!(v["Entries"][0]["children"][0]["id"], "c");
        assert_eq!(v["Entries"][0]["lastModified"], "2025-12-03T11:00:00Z");
        assert_eq!(
            v["Entries"].as_array().unwrap().len(),
            3,
            "folder, b, orphan o"
        );
        assert_eq!(v["Trash"][0]["id"], "t");
        assert!(v["Entries"][1].get("isFolder").is_none());
        assert_eq!(tree(&[]), json!({"Entries": [], "Trash": []}));
    }
}
