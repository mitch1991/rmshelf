//! The Nextcloud sync scheduler and its web API, through the real router against the fake server.
use crate::ncsync_sched::{backoff, running, tick, try_lock};
use crate::test_util_ui::*;
use crate::util::now;
use crate::webdav_fake::{Fake, PASS};
use serde_json::{json, Value};

#[test]
fn backoff_doubles_per_failure_up_to_six_hours() {
    let b = backoff;
    assert_eq!([b(15, 0), b(15, 1), b(15, 3)], [900, 1800, 7200]);
    assert_eq!([b(15, 10), b(15, 99)], [21600, 21600]);
    assert_eq!(b(1440, 2), 86400, "a long interval is kept, not cut to 6 h");
}

#[test]
fn one_run_per_integration() {
    let g = try_lock("lock-test").unwrap();
    assert!(running("lock-test") && try_lock("lock-test").is_none());
    assert!(try_lock("lock-test-other").is_some());
    drop(g);
    assert!(!running("lock-test") && try_lock("lock-test").is_some());
}

/// A Nextcloud integration with `Books/a.pdf` to import.
async fn setup() -> (Ui, Fake, String) {
    let (u, f) = (ui(), Fake::start().await);
    u.register("admin@x", "pw").await;
    let admin = u.session("admin@x", "pw").await;
    f.fs.lock().unwrap().put("Books", None);
    f.fs.lock().unwrap().put("Books/a.pdf", Some(b"%PDF a"));
    let m = json!([{"remotePath": "Books", "rmFolder": ""}]);
    let b = json!({"name": "Cloud", "provider": "nextcloud", "url": f.url, "user": "alice",
                   "appPassword": PASS, "mappings": m});
    let r = u
        .req("POST", "/ui/api/integrations", &admin, &b.to_string())
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    (u, f, r.json()["ID"].as_str().unwrap().into())
}

async fn ticked(u: &Ui) -> usize {
    let hs = tick(&u.st);
    let n = hs.len();
    for h in hs {
        h.await.unwrap();
    }
    n
}

fn runs(u: &Ui, col: &str) -> i64 {
    let q = format!("SELECT {col} FROM nc_sync_runs");
    u.st.db.c().query_row(&q, [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn the_tick_runs_what_is_due_and_backs_off_after_a_failure() {
    let (u, _f, _) = setup().await;
    let q = "SELECT config FROM integrations";
    let c: String = u.st.db.c().query_row(q, [], |r| r.get(0)).unwrap();
    assert!(!c.contains(PASS), "sealed at rest, opened by the tick: {c}");
    assert_eq!(ticked(&u).await, 1);
    let imported =
        u.st.db
            .c()
            .query_row("SELECT counts FROM nc_sync_runs", [], |r| {
                r.get::<_, String>(0)
            });
    assert!(imported.unwrap().contains("\"imported\":1"));
    let wait = |u: &Ui| runs(u, "next_due") - now().as_secs() as i64;
    assert!((wait(&u) - 900).abs() < 30, "interval 15 min");
    assert_eq!(ticked(&u).await, 0, "not due again yet");

    let sql = |q: &str| u.st.db.c().execute(q, []).unwrap();
    sql("UPDATE integrations SET config = json_set(config, '$.appPassword', 'wrong')");
    sql("UPDATE nc_sync_runs SET next_due = 0");
    assert_eq!(ticked(&u).await, 1);
    assert_eq!(runs(&u, "failures"), 1);
    assert!((wait(&u) - 1800).abs() < 30, "twice the interval");

    sql("UPDATE nc_sync_runs SET next_due = 0");
    sql("UPDATE integrations SET config = json_set(config, '$.paused', json('true'))");
    assert_eq!(ticked(&u).await, 0, "paused: left alone");
    sql("UPDATE integrations SET config = json_set(config, '$.paused', json('false'), '$.direction', 'off')");
    assert_eq!(ticked(&u).await, 0, "off: left alone");
}

#[tokio::test]
async fn a_run_that_trashes_is_audited_with_counts_only() {
    let (u, f, _) = setup().await;
    assert_eq!(ticked(&u).await, 1);
    let events = || crate::audit::recent(&u.st.db, 50).unwrap();
    assert!(events().iter().all(|e| e.event != "integration.sync"));
    f.fs.lock().unwrap().nodes.retain(|k, _| k != "Books/a.pdf");
    u.st.db
        .c()
        .execute("UPDATE nc_sync_runs SET next_due = 0", [])
        .unwrap();
    assert_eq!(ticked(&u).await, 1);
    let e: Vec<_> = events()
        .into_iter()
        .filter(|e| e.event == "integration.sync")
        .collect();
    assert_eq!(e.len(), 1);
    let d = &e[0].detail;
    assert!(
        d.contains("trashed 1") && !d.contains(PASS) && !d.contains(&f.url),
        "{d}"
    );
}

async fn api(u: &Ui, who: &str, m: &str, id: &str, p: &str) -> Res {
    u.req(m, &format!("/ui/api/integrations/{id}/sync{p}"), who, "")
        .await
}

/// The status once no run is in progress.
async fn idle(u: &Ui, who: &str, id: &str) -> Value {
    for _ in 0..200 {
        let v = api(u, who, "GET", id, "").await.json();
        if v["running"] == false {
            return v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the run did not finish")
}

#[tokio::test]
async fn status_now_and_history_are_the_owners() {
    let (u, f, id) = setup().await;
    let admin = u.session("admin@x", "pw").await;
    u.register("bob@x", "pw").await;
    let bob = u.session("bob@x", "pw").await;
    let v = api(&u, &admin, "GET", &id, "").await.json();
    assert_eq!(v["settings"]["direction"], "both");
    assert_eq!(
        (&v["running"], &v["mappings"][0]["lastRun"]),
        (&json!(false), &Value::Null)
    );
    assert_eq!(
        api(&u, &bob, "GET", &id, "").await.status,
        404,
        "not the owner"
    );
    assert_eq!(api(&u, "", "GET", &id, "").await.status, 401);
    assert_eq!(api(&u, &bob, "POST", &id, "/now").await.status, 404);

    assert_eq!(api(&u, &admin, "POST", &id, "/now").await.status, 202);
    let v = idle(&u, &admin, &id).await;
    let m = &v["mappings"][0];
    assert_eq!(m["counts"]["imported"], 1, "{v}");
    assert!(m["lastRun"].is_string() && m["lastError"].is_null());

    let g = try_lock(&id).unwrap();
    assert_eq!(api(&u, &admin, "POST", &id, "/now").await.status, 409);
    drop(g);

    f.fs.lock().unwrap().nodes.retain(|k, _| k != "Books/a.pdf");
    assert_eq!(api(&u, &admin, "POST", &id, "/now").await.status, 202);
    let v = idle(&u, &admin, &id).await;
    assert_eq!(v["mappings"][0]["counts"]["trashed"], 1);
    let trashed = crate::audit::recent(&u.st.db, 50).unwrap();
    assert_eq!(
        trashed
            .iter()
            .filter(|e| e.event == "integration.sync")
            .count(),
        1
    );

    let h = api(&u, &admin, "GET", &id, "/history?limit=1").await.json();
    let (items, next) = (h["items"].as_array().unwrap(), h["next"].as_i64().unwrap());
    assert_eq!(items.len(), 1);
    let p = format!("/history?limit=500&before={next}");
    let h = api(&u, &admin, "GET", &id, &p).await.json();
    assert!(
        !h["items"].as_array().unwrap().is_empty() && h["items"][0]["id"].as_i64() < Some(next)
    );
    assert!(h["next"].is_null(), "the last page");
    assert_eq!(api(&u, &bob, "GET", &id, "/history").await.status, 404);
}

#[tokio::test]
async fn conflicts_dismiss_and_pause_resume_are_owner_and_admin_only() {
    let (u, _f, id) = setup().await;
    let admin = u.session("admin@x", "pw").await;
    u.register("bob@x", "pw").await;
    let bob = u.session("bob@x", "pw").await;
    let q = "INSERT INTO nc_sync(integration_id, mapping_id, kind, lineage, origin, status, last_synced)
             VALUES (?1, 'm', 'file', 'x', 'nextcloud', 'conflict', 'now')";
    u.st.db.c().execute(q, [&id]).unwrap();
    let c = api(&u, &admin, "GET", &id, "/conflicts").await.json();
    assert_eq!(c.as_array().unwrap().len(), 1);
    let url = format!("/conflicts/{}/dismiss", c[0]["rowid"].as_i64().unwrap());
    assert_eq!(api(&u, &bob, "POST", &id, &url).await.status, 404);
    assert_eq!(api(&u, &admin, "POST", &id, &url).await.status, 204);
    assert_eq!(api(&u, &admin, "POST", &id, &url).await.status, 404);
    let events = crate::audit::recent(&u.st.db, 50).unwrap();
    let d: Vec<_> = events
        .iter()
        .filter(|e| e.event == "integration.sync.conflict_dismissed")
        .collect();
    assert_eq!(d.len(), 1);
    assert!(d[0].detail.contains("mapping m item") && !d[0].detail.contains(PASS));
    let c = api(&u, &admin, "GET", &id, "/conflicts").await.json();
    assert!(c.as_array().unwrap().is_empty());

    assert_eq!(api(&u, &bob, "POST", &id, "/pause").await.status, 403);
    assert_eq!(api(&u, &admin, "POST", &id, "/pause").await.status, 200);
    let v = api(&u, &admin, "GET", &id, "").await.json();
    assert_eq!(v["settings"]["paused"], true);
    assert_eq!(ticked(&u).await, 0, "paused: left alone");
    assert_eq!(
        api(&u, &admin, "POST", &id, "/now").await.status,
        409,
        "paused: no manual run"
    );
    let events = crate::audit::recent(&u.st.db, 50).unwrap();
    assert!(events
        .iter()
        .any(|e| e.event == "integration.sync.paused" && !e.detail.contains(PASS)));
    assert_eq!(api(&u, &bob, "POST", &id, "/resume").await.status, 403);
    assert_eq!(api(&u, &admin, "POST", &id, "/resume").await.status, 200);
    let v = api(&u, &admin, "GET", &id, "").await.json();
    assert_eq!(v["settings"]["paused"], false);
    assert_eq!(
        v["mappings"].as_array().unwrap().len(),
        1,
        "the rest of the config is kept"
    );

    let off = "UPDATE integrations SET config = json_set(config, '$.direction', 'off')";
    u.st.db.c().execute(off, []).unwrap();
    assert_eq!(api(&u, &admin, "POST", &id, "/now").await.status, 400);
}

#[tokio::test]
async fn an_undecryptable_app_password_fails_the_run_without_signing_in() {
    let (u, _f, int) = setup().await;
    let other = crate::encryption::seal(&rand::random(), &format!("{int}:appPassword"), PASS);
    let q = "UPDATE integrations SET config = json_set(config, '$.appPassword', ?1)";
    u.st.db.c().execute(q, [other]).unwrap();
    assert_eq!(ticked(&u).await, 1);
    assert_eq!(runs(&u, "failures"), 1);
    let q = "SELECT last_error FROM nc_sync_runs";
    let e: String = u.st.db.c().query_row(q, [], |r| r.get(0)).unwrap();
    assert!(e.contains("cannot be decrypted"), "{e}");
}
