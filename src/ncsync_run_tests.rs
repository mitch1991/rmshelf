//! Change detection of a Nextcloud sync run (ncsync_run.rs) against the fake WebDAV server.
use crate::integrations::nextcloud::Cfg;
use crate::ncsync_run::run_once;
use crate::sync::{self, Entry};
use crate::test_util_ui::{ui, Ui};
use crate::webdav_fake::{Fake, PASS, USER};
use serde_json::json;

const UID: &str = "user-1";

fn cfg(f: &Fake) -> Cfg {
    let m = json!([{"id": "m1", "remotePath": "Books", "rmFolder": ""}]);
    let c = json!({"url": f.url, "userId": USER, "appPassword": PASS, "mappings": m,
                   "direction": "both", "debounceMin": 0});
    serde_json::from_value(c).unwrap()
}

/// `[paired, skipped, waiting, to_rmshelf, to_nextcloud, failed]`; the text file is always skipped.
async fn run(u: &Ui, f: &Fake) -> [u32; 6] {
    let c = cfg(f);
    let r = run_once(&u.st, UID, "i1", &c, &c.mappings[0])
        .await
        .unwrap();
    [
        r.paired,
        r.skipped,
        r.waiting,
        r.to_rmshelf,
        r.to_nextcloud,
        r.failed,
    ]
}

const QUIET: [u32; 6] = [0, 1, 0, 0, 0, 0];

/// Puts doc `id` (a folder when `data` is `None`) into the library, replacing one with that id.
async fn doc(u: &Ui, id: &str, name: &str, data: Option<&[u8]>, parent: &str) {
    let st = &u.st;
    let e = match data {
        Some(b) => {
            let p = sync::file_entry(st, UID, &format!("{id}.pdf"), b.to_vec()).await;
            sync::new_doc(st, UID, id, name, "pdf", p.unwrap(), parent).await
        }
        None => {
            let m = sync::metadata(name, "CollectionType", parent);
            let m = sync::file_entry(st, UID, &format!("{id}.metadata"), m).await;
            sync::write_doc(st, UID, id, vec![m.unwrap()]).await
        }
    };
    let e = &e.unwrap();
    let r = sync::commit(st, UID, "t", |mut es: Vec<Entry>| async move {
        es.retain(|x| x.name != e.name);
        es.push(e.clone());
        Ok(es)
    });
    r.await.unwrap();
}

fn one<T: rusqlite::types::FromSql>(u: &Ui, q: &str) -> T {
    u.st.db.c().query_row(q, [], |r| r.get(0)).unwrap()
}

/// Both sides hold `a.pdf` and `Sub/b.pdf`; Nextcloud also a text file.
async fn setup() -> (Ui, Fake) {
    let (u, f) = (ui(), Fake::start().await);
    for (p, d) in [
        ("Books", None),
        ("Books/a.pdf", Some(&b"%PDF a"[..])),
        ("Books/Sub", None),
        ("Books/Sub/b.pdf", Some(b"%PDF b")),
        ("Books/notes.txt", Some(b"skip me")),
        ("Other.pdf", Some(b"outside the mapping")),
    ] {
        f.fs.lock().unwrap().put(p, d);
    }
    doc(&u, "a", "a", Some(b"%PDF a"), "").await;
    doc(&u, "sub", "Sub", None, "").await;
    doc(&u, "b", "b", Some(b"%PDF b"), "sub").await;
    (u, f)
}

#[tokio::test]
async fn first_run_pairs_by_path_and_counts_the_rest() {
    let (u, f) = setup().await;
    f.fs.lock().unwrap().put("Books/new.pdf", Some(b"%PDF new"));
    doc(&u, "mine", "mine", Some(b"%PDF mine"), "").await;
    // a, Sub and Sub/b pair; new.pdf is for rmshelf, mine for Nextcloud
    assert_eq!(run(&u, &f).await, [3, 1, 0, 1, 1, 0]);
    assert_eq!(one::<i64>(&u, "SELECT count(*) FROM nc_sync"), 3);
    assert_eq!(run(&u, &f).await, [0, 1, 0, 1, 1, 0], "pairs once");
}

#[tokio::test]
async fn changes_on_both_sides_are_detected() {
    let (u, f) = setup().await;
    run(&u, &f).await;
    assert_eq!(run(&u, &f).await, QUIET, "nothing changed");

    f.fs.lock()
        .unwrap()
        .put("Books/Sub/b.pdf", Some(b"%PDF b2"));
    assert_eq!(run(&u, &f).await, [0, 1, 0, 1, 0, 0], "new version of b");
    f.dav()
        .mv("Books/a.pdf", "Books/a2.pdf", None)
        .await
        .unwrap();
    assert_eq!(run(&u, &f).await, [0, 1, 0, 2, 0, 0], "and a renamed");

    // nothing above was applied (no executor yet): a is now annotated here and renamed there (a
    // version for Nextcloud, a rename here); b changed there and is in the trash here (re-import)
    let seen = "SELECT seen_hash FROM nc_sync WHERE doc_id = 'a'";
    let before: String = one(&u, seen);
    doc(&u, "a", "a", Some(b"%PDF a, annotated"), "").await;
    doc(&u, "b", "b", Some(b"%PDF b"), "trash").await;
    assert_eq!(run(&u, &f).await, [0, 1, 0, 2, 1, 0]);
    assert_ne!(
        one::<String>(&u, seen),
        before,
        "the debounce clock restarted"
    );

    // gone on both sides: the row is dropped
    f.dav().delete("Books/Sub/b.pdf", None).await.unwrap();
    assert_eq!(run(&u, &f).await, [0, 1, 0, 1, 1, 0]);
    assert_eq!(one::<i64>(&u, "SELECT count(*) FROM nc_sync"), 2);
}

#[tokio::test]
async fn a_failed_listing_changes_nothing() {
    let (u, f) = setup().await;
    run(&u, &f).await;
    f.fs.lock()
        .unwrap()
        .nodes
        .retain(|k, _| !k.starts_with("Books"));
    let c = cfg(&f);
    assert!(run_once(&u.st, UID, "i1", &c, &c.mappings[0])
        .await
        .is_err());
    let n: i64 = one(&u, "SELECT count(*) FROM nc_sync");
    assert_eq!(n, 3, "a missing folder never reads as deletes");
}
