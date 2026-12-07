//! Code shared by the remote providers: for `nextcloud` and `webdav` the tablet file access
//! (`Remote`), server URL and folder checks, the connection-test probe; for all of them (`ftp`
//! and `sftp` too) error texts for the tablet, the test runner, the transfer limits and the
//! upload spooling helpers.
use super::{candidates, mime, nf, spool, too_many_names, ByteStream, FileMeta, Folder};
use super::{TmpFile, UploadStream, R};
use crate::util::*;
use crate::webdav::{Dav, DavError, Entry, Put, Res};
use crate::St;
use axum::response::Response;
use futures::future::BoxFuture;
use futures::StreamExt;
use reqwest::Url;
use serde_json::{json, Value};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The "did not answer" text of the connection test, from `TEST_BUDGET`.
pub(super) fn budget_text(who: &str) -> String {
    format!(
        "{who} did not answer within {} seconds.",
        TEST_BUDGET.as_secs()
    )
}

/// The whole connection test gets this long; what finished before is still reported.
pub(super) const TEST_BUDGET: Duration = Duration::from_secs(10);

/// Fixed texts for a failed check, worded for the check `name`.
pub(super) type Hint = fn(&DavError, &str) -> String;

/// What `run_test` needs besides the checks: the server's name, its secret to scrub, its texts.
pub(super) struct TestCtx<'a> {
    pub who: &'a str,
    pub secret: &'a str,
    pub hint: Hint,
}

/// One entry of the connection test's `checks`; the message never carries `secret`.
pub(super) fn check(secret: &str, hint: Hint, name: &str, r: crate::webdav::Res<String>) -> Value {
    let (ok, msg) = match r {
        Ok(m) => (true, m),
        Err(e) => (false, hint(&e, name)),
    };
    let msg = crate::storage::scrub(&msg, &[secret]);
    json!({ "name": name, "ok": ok, "message": msg })
}

/// Runs `checks` for `TEST_BUDGET`; what finished before is still reported, plus a timeout entry
/// named `who`. Result: `{"ok", "checks": [{"name", "ok", "message"}]}`.
pub(super) async fn run_test<C>(
    ctx: TestCtx<'_>,
    cfg: &C,
    checks: impl for<'a> FnOnce(&'a C, &'a mut Vec<Value>) -> BoxFuture<'a, ()>,
) -> Value {
    run_within(TEST_BUDGET, ctx, cfg, checks).await
}

async fn run_within<C>(
    budget: Duration,
    TestCtx { who, secret, hint }: TestCtx<'_>,
    cfg: &C,
    checks: impl for<'a> FnOnce(&'a C, &'a mut Vec<Value>) -> BoxFuture<'a, ()>,
) -> Value {
    let mut out = vec![];
    let done = tokio::time::timeout(budget, checks(cfg, &mut out)).await;
    if done.is_err() {
        out.push(check(secret, hint, who, Err(DavError::Timeout)));
    }
    let ok = out.iter().all(|x| x["ok"] == true);
    json!({ "ok": ok, "checks": out })
}

pub(super) fn bad(m: impl std::fmt::Display) -> Response {
    err_json(400, m)
}

/// Plain http only to this machine or a private network (not link-local: that is where cloud
/// metadata services live), by the literal host in the URL, never a resolved address, unless the admin opts in: the
/// app password would cross the internet in clear text.
pub(super) fn local_host(u: &Url) -> bool {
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

/// A host name or IP address, without a port.
pub(super) fn host_ok(h: &str) -> bool {
    let v6 = h.parse::<std::net::Ipv6Addr>().is_ok();
    let ok = |ch: char| ch.is_ascii_alphanumeric() || ".-_".contains(ch) || (v6 && ch == ':');
    !h.is_empty() && h.chars().all(ok)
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

/// The slowest transfer rate allowed on top of `BUDGET` (see `limit`), in bytes per second.
const MIN_RATE: u64 = 16 << 10;

/// Longest a transfer of `size` bytes may take in all: a server that trickles data cannot hold
/// the request and its connections open for as long as it likes.
pub(super) fn limit(size: u64) -> Duration {
    BUDGET + Duration::from_secs(size / MIN_RATE)
}

pub(super) fn other(e: impl std::fmt::Display) -> DavError {
    DavError::Other(e.to_string())
}

/// `f` within `BUDGET`, its error as the tablet's response (`map_err`); a timeout goes through
/// `map_err` too, so the server's name comes from one place.
pub(super) async fn timed<T>(
    map_err: impl Fn(DavError) -> Response,
    f: impl Future<Output = Res<T>>,
) -> R<T> {
    match tokio::time::timeout(BUDGET, f).await {
        Ok(r) => r.map_err(map_err),
        Err(_) => Err(map_err(DavError::Timeout)),
    }
}

/// Spools `body` to a new file `{prefix}-upload-<uuid>.tmp` in `tmp_dir` and returns it with its
/// size. Files a crash left behind (`TmpFile` never dropped) are swept first, whoever made them.
pub(super) async fn spool_tmp(
    tmp_dir: &std::path::Path,
    prefix: &str,
    body: UploadStream,
) -> R<(TmpFile, u64)> {
    tokio::fs::create_dir_all(tmp_dir).await.map_err(e500)?;
    sweep(tmp_dir).await;
    let tmp = TmpFile(tmp_dir.join(format!("{prefix}-upload-{}.tmp", uuid())));
    let size = spool(&tmp.0, body, false).await?;
    Ok((tmp, size))
}

/// Removes spool files older than any live upload.
async fn sweep(dir: &std::path::Path) {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else {
        return;
    };
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if !(name.contains("-upload-") && name.ends_with(".tmp")) {
            continue;
        }
        let age = e
            .metadata()
            .await
            .and_then(|m| m.modified())
            .map(|t| t.elapsed());
        if age.is_ok_and(|a| a.is_ok_and(|a| a > STALE)) {
            if let Err(x) = tokio::fs::remove_file(e.path()).await {
                tracing::warn!("removing stale spool file {name}: {x}");
            }
        }
    }
}

/// The spooled upload body of a remote provider: spooled before connecting (a session could idle
/// out while the tablet sends), then stored by `store` in its own task that owns the spool file.
/// A tablet that disconnects drops this future, and what `store` left half-written on the server
/// must still be removed. Returns the stored path and the size.
pub(super) async fn spool_store<F, Fut>(
    tmp_dir: &std::path::Path,
    prefix: &str,
    body: UploadStream,
    (dir, stem, ext): (&str, &str, &str),
    store: F,
) -> R<(String, u64)>
where
    F: FnOnce(TmpFile, u64, (String, String, String)) -> Fut + Send + 'static,
    Fut: Future<Output = R<String>> + Send,
{
    let (tmp, size) = spool_tmp(tmp_dir, prefix, body).await?;
    let names = (dir.to_string(), stem.to_string(), ext.to_string());
    let task = tokio::spawn(async move { store(tmp, size, names).await });
    let name = task.await.map_err(e500)??;
    Ok((format!("/{}", join(dir, &name)), size))
}

/// The spool file `tmp` into `w`, each write given `wait`; a failed write is `map_err`. `w` is not
/// closed: how a transfer ends differs per protocol.
pub(super) async fn copy_spooled(
    tmp: &std::path::Path,
    w: &mut (impl AsyncWrite + Unpin),
    wait: Duration,
    map_err: fn(std::io::Error) -> DavError,
) -> Res<()> {
    let mut src = tokio::fs::File::open(tmp).await.map_err(other)?;
    let mut buf = vec![0; 64 << 10];
    loop {
        let n = src.read(&mut buf).await.map_err(other)?;
        if n == 0 {
            return Ok(());
        }
        let r = tokio::time::timeout(wait, w.write_all(&buf[..n])).await;
        r.map_err(|_| DavError::Timeout)?.map_err(map_err)?;
    }
}

/// A WebDAV error → a fixed-text response for the tablet, naming the server `who`; the details
/// only go to the log.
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

pub(super) fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `n` in folder `dir` (`""` = the files root).
pub(super) fn join(dir: &str, n: &str) -> String {
    match dir {
        "" => n.to_string(),
        _ => format!("{dir}/{n}"),
    }
}

/// A whole tablet request (a deep browse is many listings, a download's start) gets this long.
const BUDGET: Duration = Duration::from_secs(30);

/// Temp files a crash left behind (`TmpFile` never dropped) are older than any live upload.
const STALE: Duration = Duration::from_secs(24 * 3600);

/// The folders that exist: a 404 (deleted meanwhile) is dropped, other errors fail the browse.
pub(super) fn found(v: Vec<R<Folder>>) -> R<Vec<Folder>> {
    let gone = |r: &R<Folder>| matches!(r, Err(e) if e.status() == 404);
    v.into_iter().filter(|r| !gone(r)).collect()
}

fn file(e: &Entry) -> FileMeta {
    FileMeta {
        rel: format!("/{}", e.path),
        name: base(&e.path).into(),
        size: e.size,
        modified: e.modified.unwrap_or_default(),
    }
}

/// Tablet file access over WebDAV, used by the `nextcloud` and `webdav` providers.
/// Paths are relative to the `Dav`'s files root and not checked here; `who` names the server in
/// error texts.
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
        tokio::time::timeout(BUDGET, f)
            .await
            .unwrap_or_else(|_| Err(self.up(DavError::Timeout)))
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
        let (tmp, size) = spool_tmp(&self.tmp, "nc", body).await?;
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

#[test]
fn clear_text_only_to_local_hosts() {
    let local = |u: &str| local_host(&Url::parse(&format!("http://{u}/")).unwrap());
    let yes = "localhost 127.0.0.1 10.0.0.2 [::1] [fd00::1] [::ffff:192.168.1.2]";
    assert!(yes.split(' ').all(local), "{yes}");
    let no = "cloud.example.com 169.254.169.254 [fe80::1] 8.8.8.8 [2001:db8::1] [::ffff:8.8.8.8]";
    assert!(!no.split(' ').any(local), "{no}");
}

#[tokio::test]
async fn test_run_keeps_finished_checks_on_timeout() {
    let hint: Hint = |_, _| "slow".into();
    let ctx = TestCtx {
        who: "Srv",
        secret: "s3cret",
        hint,
    };
    fn checks<'a>(_: &'a (), out: &'a mut Vec<Value>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            out.push(json!({ "name": "A", "ok": true, "message": "" }));
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
    }
    let r = run_within(Duration::from_millis(50), ctx, &(), checks).await;
    assert_eq!(r["ok"], false);
    let names: Vec<_> = r["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["name"])
        .collect();
    assert_eq!(names, ["A", "Srv"]);
}

#[test]
fn check_scrubs_the_secret() {
    let hint: Hint = |_, _| "failed with s3cret inside".into();
    let c = check("s3cret", hint, "Sign in", Err(DavError::Auth));
    assert_eq!(c["ok"], false);
    assert!(!c["message"].as_str().unwrap().contains("s3cret"));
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
