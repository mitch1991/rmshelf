//! A Nextcloud sync run (ncsync_run.rs) against the fake WebDAV server.
use crate::integrations::nextcloud::Cfg;
use crate::ncsync_run::{run_once, Report};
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

/// `[paired, imported, moved, trashed, skipped, waiting, exported, failed]`; the text file is
/// always skipped.
async fn run(u: &Ui, f: &Fake) -> [u32; 8] {
    let c = cfg(f);
    let r = run_once(&u.st, UID, "i1", &c, &c.mappings[0])
        .await
        .unwrap();
    [
        r.paired, r.imported, r.moved, r.trashed, r.skipped, r.waiting, r.exported, r.failed,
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
    add(u, e.unwrap()).await;
}

/// A doc of `files` (name suffix, bytes) and its metadata, in the library's top folder.
async fn raw(u: &Ui, id: &str, name: &str, files: &[(&str, &[u8])]) {
    let m = sync::metadata(name, "DocumentType", "");
    let mut es = vec![sync::file_entry(&u.st, UID, &format!("{id}.metadata"), m).await];
    for (x, b) in files {
        es.push(sync::file_entry(&u.st, UID, &format!("{id}{x}"), b.to_vec()).await);
    }
    let es = es.into_iter().collect::<Result<_, _>>().unwrap();
    add(u, sync::write_doc(&u.st, UID, id, es).await.unwrap()).await;
}

async fn add(u: &Ui, e: Entry) {
    let e = &e;
    let r = sync::commit(&u.st, UID, "t", |mut es: Vec<Entry>| async move {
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
    assert_eq!(one::<i64>(&u, "SELECT count(*) FROM nc_sync"), 5);
    assert!(f.get("Books/mine.pdf").is_some());
    assert_eq!(run(&u, &f).await, QUIET, "pairs and exports once");
}

#[tokio::test]
async fn changes_on_both_sides_are_detected() {
    let (u, f) = setup().await;
    run(&u, &f).await;
    assert_eq!(run(&u, &f).await, QUIET, "nothing changed");

    f.fs.lock()
        .unwrap()
        .put("Books/Sub/b.pdf", Some(b"%PDF b2"));
    // a new version of b
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 1, 0, 0, 0]);
    f.dav()
        .mv("Books/a.pdf", "Books/a2.pdf", None)
        .await
        .unwrap();
    // and a renamed here
    assert_eq!(run(&u, &f).await, [0, 0, 1, 0, 1, 0, 0, 0]);
    assert_eq!(docs(&u).await["a2"].0, "a");

    // a is now edited here (a version for Nextcloud); b's old version, which tracks rmshelf
    // only, went to the trash here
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
    assert_eq!(run(&u, &f).await, [0, 0, 0, 1, 1, 0, 0, 0]);
    // a's old Nextcloud file now tracks Nextcloud only, a its version
    assert_eq!(one::<i64>(&u, "SELECT count(*) FROM nc_sync"), 4);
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
    // New is imported, a and Sub move; b's row only follows its folder: not counted
    assert_eq!(run(&u, &f).await, [0, 1, 2, 0, 1, 0, 0, 0]);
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
    {
        let mut fs = f.fs.lock().unwrap();
        fs.put("Books/Sub/b.epub", Some(b"epub b2"));
        fs.nodes.get_mut("Books/Sub").unwrap().etag = etag;
    }
    assert_eq!(run(&u, &f).await, QUIET);
    // a real edit changes it
    f.fs.lock()
        .unwrap()
        .put("Books/Sub/b.epub", Some(b"epub b3"));
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 1, 0, 0, 0]);
    assert_eq!(run(&u, &f).await, QUIET);
}

/// One run with `extra` laid over the test config.
async fn run_with(u: &Ui, f: &Fake, extra: serde_json::Value) -> Report {
    let mut c = serde_json::to_value(cfg(f)).unwrap();
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    let c: Cfg = serde_json::from_value(c).unwrap();
    run_once(&u.st, UID, "i1", &c, &c.mappings[0])
        .await
        .unwrap()
}

/// Nextcloud file names below the mapped folder.
fn names(f: &Fake) -> Vec<String> {
    let fs = f.fs.lock().unwrap();
    let ks = fs.nodes.keys().filter_map(|k| k.strip_prefix("Books/"));
    ks.map(String::from).collect()
}

fn data(f: &Fake, p: &str) -> Vec<u8> {
    f.get(&format!("Books/{p}")).unwrap().data.unwrap()
}

const NOTEBOOK: &[u8] = br#"{"fileType":"notebook","pages":["p1"]}"#;
const EMPTY: &[u8] = br#"{"fileType":"notebook"}"#;

#[tokio::test]
async fn new_docs_are_exported_never_over_a_nextcloud_file() {
    let (u, f) = (ui(), Fake::start().await);
    f.fs.lock().unwrap().put("Books", None);
    f.fs.lock().unwrap().put("Books/x.pdf", Some(b"%PDF x"));
    doc(&u, "notes", "Notes", None, "").await;
    doc(&u, "p", "p", Some(b"%PDF p"), "notes").await;
    doc(&u, "x1", "x", Some(b"%PDF x"), "").await;
    doc(&u, "x2", "x", Some(b"%PDF y"), "").await;
    doc(&u, "s", " a/b\\c ", Some(b"%PDF s"), "").await;
    raw(&u, "empty", "empty", &[(".content", EMPTY)]).await;
    let epub = sync::content("epub");
    let e = [(".content", epub.as_bytes()), (".epub", b"epub")];
    raw(&u, "e", "e", &e).await;
    raw(&u, "nb", "nb", &[(".content", NOTEBOOK)]).await;
    let pdf = sync::content("pdf");
    let ann = [
        (".content", pdf.as_bytes()),
        (".pdf", b"%PDF"),
        ("/p1.rm", b"x"),
    ];
    raw(&u, "ann", "ann", &ann).await;

    // one x pairs with x.pdf (same size), the other finds the name taken; no pages: skipped
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.paired, r.exported, r.skipped, r.failed), (1, 7, 1, 0));
    let want = [
        "Notes",
        "Notes/p.pdf",
        "a_b_c.pdf",
        "ann.pdf",
        "e.epub",
        "nb.pdf",
        "x (2).pdf",
        "x.pdf",
    ];
    assert_eq!(names(&f), want);
    assert_eq!(data(&f, "x.pdf"), b"%PDF x", "never written over");
    assert_eq!(data(&f, "Notes/p.pdf"), b"%PDF p");
    assert_eq!(data(&f, "e.epub"), b"epub");
    assert_eq!(
        data(&f, "ann.pdf"),
        b"%PDF",
        "a page file without ink: the original"
    );
    assert!(data(&f, "nb.pdf").starts_with(b"%PDF-"), "rendered");
    let q = "SELECT count(*) FROM nc_sync WHERE origin = 'rmshelf' AND remote_fileid IS NOT NULL";
    assert_eq!(one::<i64>(&u, q), 7);
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.exported, r.skipped, r.failed), (0, 1, 0), "no echo");
}

#[tokio::test]
async fn edits_on_both_sides_give_two_versions_on_both_sides() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    doc(&u, &a, "a", Some(b"%PDF a, mine"), "").await;
    f.fs.lock()
        .unwrap()
        .put("Books/a.pdf", Some(b"%PDF a, theirs"));
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.imported, r.exported, r.failed), (1, 1, 0));
    let v = names(&f).into_iter().find(|n| n.starts_with("a (rmshelf "));
    let v = v.expect("a version beside a.pdf");
    assert!(v.ends_with(" UTC).pdf") && v.len() == "a (rmshelf 2026-12-06 10.00 UTC).pdf".len());
    assert_eq!(data(&f, &v), b"%PDF a, mine");
    assert_eq!(data(&f, "a.pdf"), b"%PDF a, theirs");
    let d = docs(&u).await;
    assert_eq!(d["a"].0, a, "the edited doc stays");
    assert!(d.keys().any(|n| n.starts_with("a (Nextcloud ")));
    let q = "SELECT count(*) FROM nc_sync WHERE status = 'conflict'";
    assert_eq!(one::<i64>(&u, q), 2);
    assert_eq!(run(&u, &f).await, QUIET);
}

#[tokio::test]
async fn an_edit_is_exported_once_it_settled() {
    let (u, f) = imported().await;
    raw(&u, "nb", "nb", &[(".content", NOTEBOOK)]).await;
    let wait = json!({"debounceMin": 10});
    let r = run_with(&u, &f, wait.clone()).await;
    assert_eq!(r.waiting, 1, "a new doc waits too");
    assert_eq!(run(&u, &f).await, [0, 0, 0, 0, 1, 0, 1, 0]);
    let nb = [(".content", NOTEBOOK), ("/p1.rm", b"a stroke")];
    raw(&u, "nb", "nb", &nb).await;
    let r = run_with(&u, &f, wait.clone()).await;
    assert_eq!((r.waiting, r.exported), (1, 0));
    let q = "UPDATE nc_sync SET seen_at = seen_at - 600";
    u.st.db.c().execute(q, []).unwrap();
    let r = run_with(&u, &f, wait.clone()).await;
    assert_eq!((r.waiting, r.exported, r.failed), (0, 1, 0));
    assert!(names(&f).iter().any(|n| n.starts_with("nb (rmshelf ")));
    assert!(
        data(&f, "nb.pdf").starts_with(b"%PDF-"),
        "the old one stays"
    );
    assert_eq!(run_with(&u, &f, wait).await.exported, 0);
}

/// A `.content` of `typ` with visible pages `ids`, page i showing original page i.
fn pages(typ: &str, ids: &[&str]) -> Vec<u8> {
    let ps: Vec<_> = (ids.iter().enumerate())
        .map(|(i, p)| json!({"id": p, "idx": {"value": format!("a{i}")}, "redir": {"value": i}}))
        .collect();
    json!({"fileType": typ, "cPages": {"pages": ps}})
        .to_string()
        .into_bytes()
}

/// The new `{lineage} (rmshelf … UTC).pdf` below the mapped folder, parsed.
fn version(f: &Fake, lineage: &str) -> lopdf::Document {
    let v = names(f)
        .into_iter()
        .find(|n| n.starts_with(&format!("{lineage} (rmshelf ")));
    let v = v.expect("a version");
    assert!(v.ends_with(" UTC).pdf"), "{v}");
    lopdf::Document::load_mem(&data(f, &v)).unwrap()
}

#[tokio::test]
async fn ink_on_a_pdf_goes_as_a_new_version_the_original_untouched() {
    let (u, f) = (ui(), Fake::start().await);
    let pdf = crate::annotate::tests::pdf(&[(None, None, 0), (None, None, 0)]);
    f.fs.lock().unwrap().put("Books", None);
    f.fs.lock().unwrap().put("Books/a.pdf", Some(&pdf));
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 0, 0, 0, 0]);
    let a = docs(&u).await["a"].0.clone();
    // written on page 2 on the tablet
    let (content, ink) = (pages("pdf", &["p", "q"]), crate::notebook::tests::v6());
    let files = [(".content", &content[..]), (".pdf", &pdf), ("/q.rm", &ink)];
    raw(&u, &a, "a", &files).await;
    let wait = json!({"debounceMin": 10});
    assert_eq!(
        run_with(&u, &f, wait.clone()).await.waiting,
        1,
        "a page edit settles first"
    );
    u.st.db
        .c()
        .execute("UPDATE nc_sync SET seen_at = seen_at - 600", [])
        .unwrap();
    let r = run_with(&u, &f, wait).await;
    assert_eq!((r.exported, r.failed), (1, 0));
    assert_eq!(names(&f).len(), 2, "{:?}", names(&f));
    assert_eq!(data(&f, "a.pdf"), pdf, "the original stays as it is");
    let v = version(&f, "a");
    assert_eq!(v.get_pages().len(), 2);
    let orig = lopdf::Document::load_mem(&pdf).unwrap();
    let p2 = |d: &lopdf::Document| d.get_page_content(d.get_pages()[&2]);
    assert_ne!(p2(&v), p2(&orig), "the ink is drawn");
    assert_eq!(run(&u, &f).await, [0; 8], "no echo");
}

#[tokio::test]
async fn ink_on_an_epub_goes_as_a_pdf_of_its_inked_pages() {
    let (u, f) = (ui(), Fake::start().await);
    f.fs.lock().unwrap().put("Books", None);
    let content = pages("epub", &["p", "q", "r"]);
    let ink = crate::notebook::tests::v6();
    let blank = &ink[..crate::notebook::HEADER_LEN];
    let files = [
        (".content", &content[..]),
        (".epub", b"epub"),
        ("/p.rm", blank),
        ("/q.rm", &ink),
    ];
    raw(&u, "e", "Book", &files).await;
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.exported, r.failed), (2, 0));
    assert_eq!(names(&f).len(), 2, "{:?}", names(&f));
    assert_eq!(data(&f, "Book.epub"), b"epub", "the book itself goes too");
    let v = version(&f, "Book");
    let ps = v.get_pages();
    assert_eq!(ps.len(), 1, "only the page with ink");
    let c = String::from_utf8_lossy(&v.get_page_content(ps[&1])).to_string();
    assert!(
        c.contains("(Page 2) Tj"),
        "its page number on the tablet: {c}"
    );
    assert_eq!(run_with(&u, &f, json!({})).await.exported, 0, "no echo");
}

#[tokio::test]
async fn a_pdf_the_ink_cannot_be_drawn_on_is_skipped_once_per_edit() {
    let (u, f) = (ui(), Fake::start().await);
    let bad = b"%PDF-1.7 not really";
    f.fs.lock().unwrap().put("Books", None);
    f.fs.lock().unwrap().put("Books/a.pdf", Some(bad));
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 0, 0, 0, 0]);
    let a = docs(&u).await["a"].0.clone();
    let (content, ink) = (pages("pdf", &["p"]), crate::notebook::tests::v6());
    let files = [(".content", &content[..]), (".pdf", bad), ("/p.rm", &ink)];
    raw(&u, &a, "a", &files).await;
    // never on Nextcloud yet: the original still goes
    raw(&u, "b", "b", &files).await;
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.exported, r.skipped, r.failed), (1, 1, 0));
    assert_eq!(data(&f, "b.pdf"), bad);
    assert_eq!(names(&f).len(), 2, "no version: {:?}", names(&f));
    let cache = u.st.cfg.datadir.join("export-cache");
    let marked = || std::fs::read_dir(&cache).unwrap().count();
    assert_eq!(marked(), 2, "a failed marker per edit");
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!(
        (r.exported, r.skipped, r.failed),
        (0, 1, 0),
        "not tried again"
    );
    let q = "SELECT count(*) FROM nc_sync_log WHERE detail LIKE '%could not be annotated%'";
    assert_eq!(one::<i64>(&u, q), 3, "the cause is logged");
}

#[tokio::test]
async fn one_way_a_version_lands_beside_the_renamed_nextcloud_file() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    f.dav()
        .mv("Books/a.pdf", "Books/Sub/a2.pdf", None)
        .await
        .unwrap();
    doc(&u, &a, "a", Some(b"%PDF a, mine"), "").await;
    let r = run_with(&u, &f, json!({"direction": "rm_to_nc"})).await;
    assert_eq!((r.moved, r.exported, r.failed), (0, 1, 0));
    let v = names(&f)
        .into_iter()
        .find(|n| n.starts_with("Sub/a (rmshelf "));
    assert_eq!(data(&f, &v.expect("beside Sub/a2.pdf")), b"%PDF a, mine");
    assert_eq!(data(&f, "Sub/a2.pdf"), b"%PDF a");
}

#[tokio::test]
async fn renames_and_moves_here_are_moved_on_nextcloud() {
    let (u, f) = imported().await;
    let d = docs(&u).await;
    let (a, sub) = (d["a"].0.clone(), d["Sub"].0.clone());
    doc(&u, &a, "a2", Some(b"%PDF a"), &sub).await;
    assert_eq!(run(&u, &f).await, [0, 0, 1, 0, 1, 0, 0, 0]);
    assert_eq!(names(&f), ["Sub", "Sub/a2.pdf", "Sub/b.epub", "notes.txt"]);
    assert_eq!(data(&f, "Sub/a2.pdf"), b"%PDF a", "the same file, moved");
    assert_eq!(run(&u, &f).await, QUIET, "the move was recorded");

    // a folder renamed here: what is in it follows on both sides
    doc(&u, &sub, "Sub2", None, "").await;
    assert_eq!(run(&u, &f).await, [0, 0, 1, 0, 1, 0, 0, 0]);
    let n = ["Sub2", "Sub2/a2.pdf", "Sub2/b.epub", "notes.txt"];
    assert_eq!(names(&f), n);
    assert_eq!(run(&u, &f).await, QUIET);

    // one-way: a rename there is masked, the move here starts from where the file is now
    let dav = f.dav();
    dav.mv("Books/Sub2/a2.pdf", "Books/x.pdf", None)
        .await
        .unwrap();
    doc(&u, &a, "a3", Some(b"%PDF a"), &sub).await;
    let r = run_with(&u, &f, json!({"direction": "rm_to_nc"})).await;
    assert_eq!((r.moved, r.failed), (1, 0));
    assert!(names(&f).contains(&"Sub2/a3.pdf".to_string()));
}

#[tokio::test]
async fn trashed_here_is_deleted_there_only_into_the_trash_bin() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    let status = format!("SELECT status FROM nc_sync WHERE doc_id = '{a}'");
    f.fs.lock().unwrap().trash = None;
    doc(&u, &a, "a", Some(b"%PDF a"), "trash").await;
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.held, r.trashed, r.failed), (1, 0, 0));
    assert!(f.get("Books/a.pdf").is_some(), "never deleted for good");
    assert_eq!(one::<String>(&u, &status), "held");
    assert_eq!(one::<i64>(&u, "SELECT trash_ok FROM nc_sync_runs"), 0);

    // restored here: no longer held
    doc(&u, &a, "a", Some(b"%PDF a"), "").await;
    assert_eq!(run_with(&u, &f, json!({})).await.held, 0);
    assert_eq!(one::<String>(&u, &status), "ok");
}

#[tokio::test]
async fn an_edit_there_during_a_move_is_a_conflict_not_lost() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    doc(&u, &a, "a2", Some(b"%PDF a"), "").await;
    f.fs.lock().unwrap().before = Some(("MOVE", |fs| fs.put("Books/a.pdf", Some(b"%PDF theirs"))));
    assert_eq!(run(&u, &f).await, [0, 0, 0, 0, 1, 0, 0, 1]);
    assert_eq!(data(&f, "a.pdf"), b"%PDF theirs", "not moved");
    let q = format!("SELECT status FROM nc_sync WHERE doc_id = '{a}'");
    assert_eq!(one::<String>(&u, &q), "conflict");
    // the edit comes in as a version; the moved doc stays where it is here
    assert_eq!(run(&u, &f).await, [0, 1, 0, 0, 1, 0, 0, 0]);
    assert_eq!(data(&f, "a.pdf"), b"%PDF theirs");
    let d = docs(&u).await;
    assert_eq!(d["a2"].0, a);
    assert!(d.keys().any(|n| n.starts_with("a (Nextcloud ")));
    assert_eq!(run(&u, &f).await, QUIET);
}

#[tokio::test]
async fn an_export_cut_short_is_adopted_or_done_again() {
    let (u, f) = (ui(), Fake::start().await);
    f.fs.lock().unwrap().put("Books", None);
    raw(&u, "nb", "nb", &[(".content", NOTEBOOK)]).await;
    let once = [0, 0, 0, 0, 0, 0, 1, 0];
    assert_eq!(run(&u, &f).await, once);
    // uploaded, the row never finalized: the rendered PDF is found by its path and size
    let cut = "UPDATE nc_sync SET status = 'pending', remote_fileid = NULL, remote_etag = NULL";
    u.st.db.c().execute(cut, []).unwrap();
    assert_eq!(run(&u, &f).await, once);
    assert_eq!(names(&f), ["nb.pdf"], "no duplicate, nothing imported");
    assert_eq!(run(&u, &f).await, [0; 8]);
    // never uploaded: the intent goes, the doc is exported again
    u.st.db.c().execute(cut, []).unwrap();
    f.fs.lock().unwrap().nodes.remove("Books/nb.pdf");
    assert_eq!(run(&u, &f).await, [0; 8]);
    assert_eq!(run(&u, &f).await, once);
    assert_eq!(names(&f), ["nb.pdf"]);
}

#[tokio::test]
async fn a_folder_goes_only_once_empty_and_a_file_moved_away_stays() {
    let (u, f) = imported().await;
    let d = docs(&u).await;
    doc(&u, &d["Sub"].0, "Sub", None, "trash").await;
    doc(&u, &d["a"].0, "a", Some(b"%PDF a"), "trash").await;
    // after the scan: a file is added to Sub and a.pdf is renamed there
    f.fs.lock().unwrap().before = Some(("DELETE", |fs| {
        fs.put("Books/Sub/new.pdf", Some(b"%PDF new"));
        let a = fs.nodes.remove("Books/a.pdf").unwrap();
        fs.nodes.insert("Books/z.pdf".into(), a);
    }));
    let r = run_with(&u, &f, json!({})).await;
    assert_eq!((r.trashed, r.failed), (1, 2), "b.epub only");
    let t = f.fs.lock().unwrap().trash.clone().unwrap();
    assert_eq!((t.len(), t[0].1.as_str()), (1, "Books/Sub/b.epub"));
    assert_eq!(one::<i64>(&u, "SELECT trash_ok FROM nc_sync_runs"), 1);
    assert_eq!(names(&f), ["Sub", "Sub/new.pdf", "notes.txt", "z.pdf"]);
    let q = "SELECT status FROM nc_sync WHERE remote_path = 'Sub'";
    assert_eq!(one::<String>(&u, q), "conflict");
    let q = "SELECT status FROM nc_sync WHERE remote_path = 'a.pdf'";
    assert_eq!(one::<String>(&u, q), "ok", "not taken for deleted");
    // the next scan finds a.pdf renamed: it goes now
    let r = run_with(&u, &f, json!({})).await;
    assert!(r.trashed >= 1 && f.get("Books/z.pdf").is_none());
}

#[tokio::test]
async fn keep_versions_trashes_the_older_ones_on_both_sides() {
    let (u, f) = imported().await;
    let a = docs(&u).await["a"].0.clone();
    doc(&u, &a, "a", Some(b"%PDF a edited"), "").await;
    let keep = json!({"keepVersions": 1});
    let r = run_with(&u, &f, keep.clone()).await;
    assert_eq!((r.exported, r.trashed, r.failed), (1, 1, 0));
    let n = names(&f);
    assert!(
        !n.contains(&"a.pdf".to_string()),
        "the older file is gone: {n:?}"
    );
    assert!(n.iter().any(|n| n.starts_with("a (rmshelf ")), "{n:?}");
    let in_trash = f.fs.lock().unwrap().trash.as_ref().map(Vec::len);
    assert_eq!(in_trash, Some(1), "to the trash bin, not for good");
    let q = "SELECT count(*) FROM nc_sync WHERE status = 'trashed'";
    assert_eq!(one::<i64>(&u, q), 1);
    assert_ne!(docs(&u).await["a"].1, "trash", "the edited doc stays live");

    assert_eq!(run_with(&u, &f, keep).await.trashed, 0, "then quiet");
}

#[tokio::test]
async fn keep_versions_trashes_older_docs_in_the_library() {
    let (u, f) = imported().await;
    for v in ["%PDF a v2", "%PDF a v3"] {
        f.fs.lock().unwrap().put("Books/a.pdf", Some(v.as_bytes()));
        assert_eq!(run(&u, &f).await[1], 1);
    }
    let count = || async {
        let d = sync::docs(&u.st, UID).await.unwrap();
        d.iter().filter(|d| d.parent != "trash").count()
    };
    assert_eq!(count().await, 5, "a and two versions, Sub and b");
    let r = run_with(&u, &f, json!({"keepVersions": 2})).await;
    assert_eq!((r.failed, r.trashed), (0, 1), "the oldest doc only");
    assert_eq!(count().await, 4);
    let r = run_with(&u, &f, json!({"keepVersions": 2})).await;
    assert_eq!((r.failed, r.trashed), (0, 0), "then quiet");
    assert!(
        names(&f).contains(&"a.pdf".to_string()),
        "the file stays: it is the newest"
    );
}

#[tokio::test]
async fn keep_versions_never_mixes_same_named_files_of_different_folders() {
    let (u, f) = (ui(), Fake::start().await);
    for (p, d) in [
        ("Books", None),
        ("Books/Work", None),
        ("Books/Home", None),
        ("Books/Work/notes.pdf", Some(&b"%PDF w"[..])),
        ("Books/Home/notes.pdf", Some(b"%PDF h")),
    ] {
        f.fs.lock().unwrap().put(p, d);
    }
    assert_eq!(run(&u, &f).await[1], 4);
    let r = run_with(&u, &f, json!({"keepVersions": 1})).await;
    assert_eq!(
        (r.failed, r.trashed),
        (0, 0),
        "two documents, not two versions"
    );
    assert!(names(&f).contains(&"Work/notes.pdf".to_string()));
    assert!(names(&f).contains(&"Home/notes.pdf".to_string()));
}
