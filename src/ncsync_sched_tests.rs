//! The Nextcloud sync scheduler, against the fake server.
use crate::ncsync_sched::{backoff, tick, try_lock};
use crate::test_util_ui::*;
use crate::util::now;
use crate::webdav_fake::{Fake, PASS};
use serde_json::json;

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
    assert!(try_lock("lock-test").is_none());
    assert!(try_lock("lock-test-other").is_some());
    drop(g);
    assert!(try_lock("lock-test").is_some());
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
