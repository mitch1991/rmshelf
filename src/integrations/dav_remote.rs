//! Helpers shared by the `nextcloud` and `webdav` providers: server URL and folder checks, error
//! texts for the tablet, the connection-test probe and runner.
use super::{nf, R};
use crate::util::*;
use crate::webdav::{Dav, DavError, Put};
use axum::response::Response;
use futures::future::BoxFuture;
use reqwest::Url;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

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
