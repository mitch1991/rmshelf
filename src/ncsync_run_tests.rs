//! A Nextcloud sync run (ncsync_run.rs) against the fake WebDAV server.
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

/// `[paired, imported, moved, trashed, skipped, waiting, to_nextcloud, failed]`; the text file
/// is always skipped.
async fn run(u: &Ui, f: &Fake) -> [u32; 8] {
    let c = cfg(f);
    let r = run_once(&u.st, UID, "i1", &c, &c.mappings[0])
        .await
        .unwrap();
    [
        r.paired,
        r.imported,
        r.moved,
        r.trashed,
        r.skipped,
        r.waiting,
        r.to_nextcloud,
        r.failed,
    ]
}

const QUIET: [u32; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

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
    f.fs.lock().unwrap().put("Books/Sub/n.pdf", Some(b"%PDF n"));
    doc(&u, "mine", "mine", Some(b"%PDF mine"), "").await;
    // a, Sub and Sub/b pair; Sub/n.pdf goes into the folder paired just now
    assert_eq!(run(&u, &f).await, [3, 1, 0, 0, 1, 0, 1, 0]);
    let q = "SELECT doc_parent FROM nc_sync WHERE remote_path = 'Sub/n.pdf'";
    assert_eq!(one::<String>(&u, q), "sub");
    assert_eq!(one::<i64>(&u, "SELECT count(*) FROM nc_sync"), 4);
    assert_eq!(run(&u, &f).await, [0, 0, 0, 0, 1, 0, 1, 0], "pairs once");
}

#[tokio::test]
async fn changes_on_both_sides_are_detected() {
    let (u, f) = setup().await;
    run(&u, &f).await;
    assert_eq!(run(&u, &f).await, QUIET, "nothing changed");

    f.fs.lock()
        .unwrap()
        .put("Books/Sub/b.pdf", Some(b"%PDF b2"));
    assert_eq!(
        run(&u, &f).await,
        [0, 1, 0, 0, 1, 0, 0, 0],
        "new version of b"
    );
    f.dav()
        .mv("Books/a.pdf", "Books/a2.pdf", None)
        .await
        .unwrap();
    assert_eq!(
        run(&u, &f).await,
        [0, 0, 1, 0, 1, 0, 0, 0],
        "and a renamed here"
    );
    assert_eq!(docs(&u).await["a2"].0, "a");

    // a is now annotated here (a version for Nextcloud, not applied yet); b's old version,
    // which tracks rmshelf only, went to the trash here
    let seen = "SELECT seen_hash FROM nc_sync WHERE doc_id = 'a'";
    let before: String = one(&u, seen);
    doc(&u, "a", "a2", Some(b"%PDF a, annotated"), "").await;
    doc(&u, "b", "b", Some(b"%PDF b"), "trash").await;
    assert_eq!(run(&u, &f).await, [0, 0, 0, 0, 1, 0, 1, 0]);
    assert_ne!(
        one::<String>(&u, seen),
        before,
        "the debounce clock restarted"
    );

    // b's old version's row was dropped; deleted there, its new version goes to the trash here
    f.dav().delete("Books/Sub/b.pdf", None).await.unwrap();
    assert_eq!(run(&u, &f).await, [0, 0, 0, 1, 1, 0, 1, 0]);
    assert_eq!(one::<i64>(&u, "SELECT count(*) FROM nc_sync"), 3);
    let v = docs(&u).await.into_values().find(|d| d.1 == "trash");
    assert!(v.is_some(), "b's new version is in the trash");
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

/// Library docs by name: `(id, parent, type, folder)`.
async fn docs(u: &Ui) -> std::collections::BTreeMap<String, (String, String, String, bool)> {
    let d = sync::docs(&u.st, UID).await.unwrap().into_iter();
    d.map(|d| (d.name, (d.id, d.parent, d.typ, d.folder)))
        .collect()
}

fn generation(u: &Ui) -> i64 {
    u.st.db.root(UID).unwrap().map_or(0, |r| r.1)
}

/// Nextcloud only: `a.pdf`, `Sub/b.epub` and a text file; one run imports them.
async fn imported() -> (Ui, Fake) {
    let (u, f) = (ui(), Fake::start().await);
    for (p, d) in [
        ("Books", None),
        ("Books/a.pdf", Some(&b"%PDF a"[..])),
        ("Books/Sub", None),
        ("Books/Sub/b.epub", Some(b"epub b")),
        ("Books/notes.txt", Some(b"skip me")),
    ] {
        f.fs.lock().unwrap().put(p, d);
    }
    assert_eq!(run(&u, &f).await, [0, 3, 0, 0, 1, 0, 0, 0]);
    (u, f)
}

#[tokio::test]
async fn imports_in_one_commit_then_new_versions_beside_untouched_docs() {
    let (u, f) = imported().await;
    assert_eq!(generation(&u), 1, "one commit, one SyncComplete");
    let d = docs(&u).await;
    assert_eq!(d.keys().collect::<Vec<_>>(), ["Sub", "a", "b"]);
    let (sub, b) = (&d["Sub"], &d["b"]);
    assert!(sub.3 && sub.1.is_empty());
    assert_eq!((&b.1, b.2.as_str()), (&sub.0, "epub"));
    let blob = crate::blobs::read(&u.st, UID, &crate::util::sha256_hex(b"%PDF a")).await;
    assert_eq!(&blob.unwrap()[..], b"%PDF a");
    let logged = "SELECT count(*) FROM nc_sync_log WHERE action = 'import' AND result = 'ok'";
    assert_eq!(one::<i64>(&u, logged), 3);
    assert_eq!(run(&u, &f).await, QUIET);
    assert_eq!(generation(&u), 1, "echo suppressed: nothing written");

    let a = d["a"].0.clone();
    let entry = |es: Vec<Entry>| es.into_iter().find(|e| e.name == a);
    let before = entry(sync::root_entries(&u.st, UID).await.unwrap().0);
    f.fs.lock().unwrap().put("Books/a.pdf", Some(b"%PDF a v2"));
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 1, 0, 0, 0]);
    let after = entry(sync::root_entries(&u.st, UID).await.unwrap().0);
    assert_eq!(after, before, "the old doc is byte-identical");
    let v = docs(&u)
        .await
        .into_iter()
        .find(|d| d.0.starts_with("a (Nextcloud "));
    assert_eq!(v.map(|v| v.1 .1), Some(String::new()));
    let old = format!("SELECT status FROM nc_sync WHERE doc_id = '{a}' AND remote_fileid IS NULL");
    assert_eq!(one::<String>(&u, &old), "superseded");
    assert_eq!(run(&u, &f).await, QUIET);
}

/// Takes doc `id` out of the library, as if its commit never happened.
async fn forget(u: &Ui, id: &str) {
    let r = sync::commit(&u.st, UID, "t", |mut es: Vec<Entry>| async move {
        es.retain(|e| e.name != id);
        Ok(es)
    });
    r.await.unwrap();
}

#[tokio::test]
async fn a_crash_between_intent_and_finalize_leaves_no_duplicate() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    let pending = |w: &str| {
        let q = format!("UPDATE nc_sync SET status = 'pending', doc_hash = NULL{w}");
        u.st.db.c().execute(&q, []).unwrap();
    };
    let only_a = format!(" WHERE doc_id = '{a}'");

    // committed, never finalized: the docs are adopted
    pending("");
    assert_eq!(run(&u, &f).await, [0, 3, 0, 0, 1, 0, 0, 0]);
    assert_eq!((docs(&u).await.len(), generation(&u)), (3, 1));
    assert_eq!(run(&u, &f).await, QUIET, "adopted rows are final");

    // intent written, library never committed: redone under the same id
    forget(&u, &a).await;
    pending(&only_a);
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 1, 0, 0, 0]);
    assert_eq!((docs(&u).await.len(), &docs(&u).await["a"].0), (3, &a));
    assert_eq!(run(&u, &f).await, QUIET);

    // and gone from Nextcloud meanwhile: the intent is dropped
    forget(&u, &a).await;
    pending(&only_a);
    f.dav().delete("Books/a.pdf", None).await.unwrap();
    run(&u, &f).await;
    let q = format!("SELECT count(*) FROM nc_sync{only_a}");
    assert_eq!(one::<i64>(&u, &q), 0);
}

#[tokio::test]
async fn renames_moves_and_deletes_follow_into_the_library() {
    let (u, f) = imported().await;
    let d = docs(&u).await;
    let (a, sub) = (d["a"].0.clone(), d["Sub"].0.clone());
    let dav = f.dav();
    dav.mkcol("Books/New").await.unwrap();
    dav.mv("Books/a.pdf", "Books/New/a2.pdf", None)
        .await
        .unwrap();
    dav.mv("Books/Sub", "Books/Sub2", None).await.unwrap();
    // New is imported, a and Sub move; b's row follows its folder, the doc stays put
    assert_eq!(run(&u, &f).await, [0, 1, 3, 0, 1, 0, 0, 0]);
    let d = docs(&u).await;
    assert_eq!((&d["a2"].0, &d["a2"].1), (&a, &d["New"].0));
    assert_eq!((&d["Sub2"].0, &d["b"].1), (&sub, &sub));
    assert_eq!(run(&u, &f).await, QUIET, "the second run is a no-op");

    // a redone move whose commit went through edits nothing; that run recorded no folder etags
    let q =
        format!("UPDATE nc_sync SET doc_name = 'a', remote_path = 'a.pdf' WHERE doc_id = '{a}'");
    u.st.db.c().execute(&q, []).unwrap();
    let q = "UPDATE nc_sync SET remote_etag = NULL WHERE kind = 'folder'";
    u.st.db.c().execute(q, []).unwrap();
    let g = generation(&u);
    assert_eq!(run(&u, &f).await, [0, 0, 1, 0, 1, 0, 0, 0]);
    assert_eq!(generation(&u), g);

    // a folder deleted there goes to the trash here, its content along with it
    dav.delete("Books/Sub2", None).await.unwrap();
    assert_eq!(run(&u, &f).await, [0, 0, 0, 2, 1, 0, 0, 0]);
    let d = docs(&u).await;
    assert_eq!((d["Sub2"].1.as_str(), &d["b"].1), ("trash", &sub));
    let q = "SELECT count(*) FROM nc_sync WHERE status = 'trashed'";
    assert_eq!(one::<i64>(&u, q), 2);
    assert_eq!(run(&u, &f).await, QUIET);
}

#[tokio::test]
async fn a_new_version_follows_a_rename_and_the_old_doc_moves_too() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    f.fs.lock().unwrap().put("Books/a.pdf", Some(b"%PDF a v2"));
    f.dav()
        .mv("Books/a.pdf", "Books/Sub/a2.pdf", None)
        .await
        .unwrap();
    assert_eq!(run(&u, &f).await, [0, 1, 1, 0, 1, 0, 0, 0]);
    let d = docs(&u).await;
    let sub = &d["Sub"].0;
    assert_eq!((&d["a2"].0, &d["a2"].1), (&a, sub), "the old doc moved");
    let v = d.iter().find(|d| d.0.starts_with("a2 (Nextcloud "));
    assert_eq!(v.map(|v| &v.1 .1), Some(sub), "the version is beside it");
    let q =
        format!("SELECT doc_parent FROM nc_sync WHERE doc_id = '{a}' AND status = 'superseded'");
    assert_eq!(&one::<String>(&u, &q), sub);
    assert_eq!(run(&u, &f).await, QUIET);
}

#[tokio::test]
async fn an_unchanged_folder_is_not_listed_again() {
    let (u, f) = imported().await;
    assert_eq!(run(&u, &f).await, QUIET, "records the folder etags");
    // an edit that leaves the folder's etag alone is not seen: the folder was not listed
    let etag = f.get("Books/Sub").unwrap().etag;
    f.fs.lock()
        .unwrap()
        .put("Books/Sub/b.epub", Some(b"epub b2"));
    f.fs.lock()
        .unwrap()
        .nodes
        .get_mut("Books/Sub")
        .unwrap()
        .etag = etag;
    assert_eq!(run(&u, &f).await, QUIET);
    // a real edit changes it
    f.fs.lock()
        .unwrap()
        .put("Books/Sub/b.epub", Some(b"epub b3"));
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 1, 0, 0, 0]);
    assert_eq!(run(&u, &f).await, QUIET);
}
