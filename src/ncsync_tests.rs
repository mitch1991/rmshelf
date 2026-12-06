//! Sync settings and version naming in ncsync.rs.
use crate::ncsync::*;
use serde_json::Value;

#[test]
fn version_names_are_built_from_the_lineage() {
    let at = 1_796_567_400; // 2026-12-06 14:30 UTC
    let nc = version_name("Report", Side::Nextcloud, at);
    assert_eq!(nc, "Report (Nextcloud 2026-12-06 14.30 UTC)");
    let v = version_name(&lineage("Report.PDF"), Side::Rmshelf, at);
    assert_eq!(v, "Report (rmshelf 2026-12-06 14.30 UTC).pdf");
    assert_eq!(
        version_name(&lineage(&v), Side::Rmshelf, at + 60),
        "Report (rmshelf 2026-12-06 14.31 UTC).pdf",
        "no stacking"
    );
    assert_eq!(lineage(&nc), "Report");
    assert_eq!(lineage("Book.epub"), "Book");
    assert_eq!(lineage("Notes.txt"), "Notes.txt");
    let ours_inside = "A (rmshelf 2026-12-06 14.30 UTC) B";
    assert_eq!(lineage(ours_inside), ours_inside, "only a trailing suffix");
    assert_eq!(lineage("a.b (rmshelf draft)"), "a.b (rmshelf draft)");
    let odd = "Ü (rmshelf 2026-12-06 14.é UTC)";
    assert_eq!(lineage(odd), odd, "no panic on multi-byte text");
}

#[test]
fn version_names_survive_clashes_and_odd_input() {
    let clash = "Report (rmshelf 2026-12-06 14.30 UTC) (2).pdf";
    assert_eq!(lineage(clash), "Report", "put_new's same-minute counter");
    let own = "Report (2)";
    assert_eq!(
        lineage(&format!("{own}.pdf")),
        own,
        "a user's own counter stays"
    );
    for empty in [".pdf", " (rmshelf 2026-12-06 14.30 UTC).pdf", "  "] {
        assert_eq!(lineage(empty), "Untitled", "{empty:?}");
    }
    for bad in [i64::MIN, -1, i64::MAX] {
        let n = version_name("X", Side::Nextcloud, bad);
        assert_eq!(lineage(&n), "X", "{n}");
    }
    assert_eq!(
        version_name("X", Side::Nextcloud, -5),
        "X (Nextcloud 1970-01-01 00.00 UTC)"
    );
}

#[test]
fn settings_merge_validates_keeps_old_and_defaults_new_to_both() {
    use serde_json::json;
    let merge = |v: Value, old| Settings::merge(&mut v.clone(), old);
    let mut v = json!({"url": "u", "paused": true});
    let s = Settings::merge(&mut v, None).unwrap();
    let got = (
        s.direction,
        s.interval_min,
        s.debounce_min,
        s.paused,
        s.keep_versions,
    );
    assert_eq!(got, (Direction::Both, 15, 10, true, 0));
    assert_eq!(v, json!({"url": "u"}), "sync keys are taken out");
    // a config stored before sync existed loads as Off and stays Off on edit
    let stored: Settings = serde_json::from_str("{}").unwrap();
    assert_eq!(stored, Settings::default());
    let s = merge(json!({"intervalMin": 30}), Some(&stored)).unwrap();
    assert_eq!((s.direction, s.interval_min), (Direction::Off, 30));
    for (d, want) in [
        ("off", Direction::Off),
        ("nc_to_rm", Direction::NcToRm),
        ("rm_to_nc", Direction::RmToNc),
    ] {
        assert_eq!(
            merge(json!({ "direction": d }), None).map(|s| s.direction),
            Ok(want)
        );
    }
    let dir = "Sync direction must be off, nc_to_rm, rm_to_nc or both.";
    assert_eq!(merge(json!({"direction": "sideways"}), None), Err(dir));
    let num = merge(json!({"intervalMin": "x"}), None).unwrap_err();
    assert!(num.starts_with("Sync interval, edit delay"));
    for bad in [
        json!({"intervalMin": 0}),
        json!({"intervalMin": 1441}),
        json!({"debounceMin": 1441}),
        json!({"keepVersions": 1001}),
    ] {
        assert!(merge(bad.clone(), None).is_err(), "{bad}");
    }
}

// The three-way decision table: one test per row of the design note's table.
use Direction::*;
use Op::*;

const NOW: i64 = 1_000_000;
const EDITED: fn(&mut Local) = |l| l.hash = "h2".into();
const CHANGED: fn(&mut Remote) = |r| r.etag = "e2".into();
const MOVED_R: fn(&mut Remote) = |r| r.path = "b/X.pdf".into();
const MOVED_L: fn(&mut Local) = |l| l.parent = "q".into();
/// `h2` has been stable for the 10 min debounce.
const SETTLED: fn(&mut Row) = |r| (r.seen_hash, r.seen_at) = (Some("h2".into()), NOW - 600);
fn same<T>(_: &mut T) {}

/// The state after syncing `a/X.pdf` with doc `d1` "X" in `p`, changed by `f`.
fn row(f: impl FnOnce(&mut Row)) -> Option<Row> {
    let s = |v: &str| Some(v.to_string());
    let mut r = Row::default();
    (r.remote_path, r.remote_etag, r.doc_id) = (s("a/X.pdf"), s("e1"), s("d1"));
    (r.doc_hash, r.doc_parent, r.doc_name) = (s("h1"), s("p"), s("X"));
    f(&mut r);
    Some(r)
}

/// `a/X.pdf` as it was synced, changed by `f`.
fn rem(f: impl FnOnce(&mut Remote)) -> Option<Remote> {
    let mut r = Remote::default();
    (r.path, r.etag, r.size) = ("a/X.pdf".into(), "e1".into(), 100);
    f(&mut r);
    Some(r)
}

/// Doc `d1` as it was synced (long ago), changed by `f`.
fn loc(f: impl FnOnce(&mut Local)) -> Option<Local> {
    let mut l = Local::default();
    (l.hash, l.parent, l.name, l.size) = ("h1".into(), "p".into(), "X".into(), 100);
    f(&mut l);
    Some(l)
}

fn run(cfg: Settings, ok: bool, row: Option<Row>, r: Option<Remote>, l: Option<Local>) -> Action {
    let cx = Ctx {
        cfg: &cfg,
        now: NOW,
        trash_ok: ok,
    };
    decide(row.as_ref(), r.as_ref(), l.as_ref(), &cx)
}

/// `t!(row, remote, local => want)` decides with direction `Both` and the trash bin enabled;
/// `t!(direction, trash_ok; row, …)` with others.
macro_rules! t {
    ($d:expr, $ok:expr; $row:expr, $r:expr, $l:expr => $want:expr $(, $msg:expr)?) => {
        let cfg = Settings { direction: $d, ..Default::default() };
        assert_eq!(run(cfg, $ok, $row, $r, $l), $want $(, $msg)?)
    };
    ($row:expr, $r:expr, $l:expr => $($w:tt)+) => { t!(Both, true; $row, $r, $l => $($w)+) };
}

#[test]
fn echo_suppression_engine_written_state_is_unchanged() {
    for d in [Off, NcToRm, RmToNc, Both] {
        t!(d, true; row(same), rem(same), loc(same) => Action::None, "{d:?}");
    }
    // a folder's etag moves with its content; only its path counts
    let folder = rem(|r| (r.kind, r.etag) = (Kind::Folder, "e9".into()));
    t!(row(|r| r.doc_hash = None), folder, loc(|l| l.kind = Kind::Folder) => Action::None);
}

#[test]
fn new_in_nextcloud_is_imported() {
    t!(None, rem(same), None => apply(&[Import], false));
}

#[test]
fn new_in_rmshelf_is_exported_once_settled() {
    t!(None, None, loc(same) => apply(&[Export], false));
    t!(None, None, loc(|l| l.modified = NOW - 60) => Action::Wait);
    let folder = loc(|l| (l.kind, l.modified) = (Kind::Folder, NOW));
    t!(None, None, folder => apply(&[Export], false), "folders never wait");
}

#[test]
fn first_run_pairs_same_path_and_size() {
    t!(None, rem(same), loc(|l| l.modified = NOW) => Action::Pair);
    let both = apply(&[ImportVersion, ExportVersion], true);
    t!(None, rem(same), loc(|l| l.size = 101) => both, "different content: both kept");
    let folder = loc(|l| (l.kind, l.size) = (Kind::Folder, 7));
    t!(None, rem(|r| r.kind = Kind::Folder), folder => Action::Pair);
    t!(None, rem(same), loc(|l| l.kind = Kind::Folder) => Action::Skip, "file vs folder");
}

#[test]
fn changed_in_nextcloud_is_a_new_rmshelf_version() {
    t!(row(same), rem(CHANGED), loc(same) => apply(&[ImportVersion], false));
}

#[test]
fn changed_in_rmshelf_is_a_new_nextcloud_version() {
    t!(row(SETTLED), rem(same), loc(EDITED) => apply(&[ExportVersion], false));
}

#[test]
fn debounce_waits_for_a_stable_hash() {
    t!(row(same), rem(same), loc(EDITED) => Action::Wait, "first sighting");
    let recent = row(|r| (r.seen_hash, r.seen_at) = (Some("h2".into()), NOW - 599));
    t!(recent, rem(same), loc(EDITED) => Action::Wait, "too recent");
    let other = row(|r| (r.seen_hash, r.seen_at) = (Some("h3".into()), 0));
    t!(other, rem(same), loc(EDITED) => Action::Wait, "hash moved on");
    let now = row(|r| (r.seen_hash, r.seen_at) = (Some("h2".into()), NOW));
    let mut cfg = Settings::default();
    (cfg.direction, cfg.debounce_min) = (Both, 0);
    let a = run(cfg, true, now, rem(same), loc(EDITED));
    assert_eq!(a, apply(&[ExportVersion], false), "no debounce");
}

#[test]
fn changed_on_both_sides_keeps_two_versions() {
    t!(row(SETTLED), rem(CHANGED), loc(EDITED) => apply(&[ImportVersion, ExportVersion], true));
    t!(row(same), rem(CHANGED), loc(EDITED) => Action::Wait, "local half settles first");
    let r = rem(|r| (MOVED_R(r), CHANGED(r)).1);
    t!(row(same), r, loc(EDITED) => Action::Wait, "a move does not take the import with it");
}

#[test]
fn moved_in_nextcloud_moves_the_doc() {
    t!(row(same), rem(MOVED_R), loc(same) => apply(&[MoveLocal], false));
    let renamed = rem(|r| r.path = "a/Y.pdf".into());
    t!(row(same), renamed, loc(same) => apply(&[MoveLocal], false), "rename");
}

#[test]
fn moved_in_rmshelf_moves_the_file() {
    t!(row(same), rem(same), loc(MOVED_L) => apply(&[MoveRemote], false));
    let renamed = loc(|l| l.name = "Y".into());
    t!(row(same), rem(same), renamed => apply(&[MoveRemote], false), "rename");
}

#[test]
fn moved_and_changed_does_both_and_moves_never_wait() {
    let r = rem(|r| (MOVED_R(r), CHANGED(r)).1);
    t!(row(same), r, loc(same) => apply(&[ImportVersion, MoveLocal], false));
    let l = loc(|l| (MOVED_L(l), EDITED(l)).1);
    t!(row(same), rem(same), l => apply(&[MoveRemote], false), "edit still settling");
}

#[test]
fn moved_on_both_sides_nextcloud_wins() {
    t!(row(same), rem(MOVED_R), loc(MOVED_L) => apply(&[MoveLocal], true));
}

#[test]
fn deleted_in_nextcloud_trashes_the_doc() {
    t!(row(same), None, loc(same) => apply(&[TrashLocal], false));
    t!(row(same), None, loc(MOVED_L) => apply(&[TrashLocal], false), "a move loses no content");
}

#[test]
fn deleted_in_rmshelf_deletes_into_the_trash_bin_or_holds_until_restored() {
    t!(row(same), rem(same), None => apply(&[DeleteRemote], false));
    t!(Both, false; row(same), rem(same), None => apply(&[Hold], false), "no trash bin");
    let held = row(|r| r.status = Status::Held);
    t!(held, rem(same), None => apply(&[DeleteRemote], false), "bin enabled later");
    t!(row(|r| r.status = Status::Held), rem(same), loc(same) => Action::Unhold, "doc restored");
    let held = row(|r| (SETTLED(r), r.status = Status::Held).1);
    t!(held, rem(same), loc(EDITED) => apply(&[ExportVersion], false), "restored, edited");
}

#[test]
fn deleted_in_nextcloud_changed_in_rmshelf_reexports() {
    t!(row(SETTLED), None, loc(EDITED) => apply(&[Export], true));
    t!(row(same), None, loc(EDITED) => Action::Wait);
}

#[test]
fn changed_in_nextcloud_deleted_in_rmshelf_reimports() {
    t!(row(same), rem(CHANGED), None => apply(&[Import], true));
}

#[test]
fn deleted_on_both_sides_drops_the_row() {
    t!(row(same), None, None => Action::Drop);
}

#[test]
fn trashed_rows_come_back_when_restored() {
    let t = || row(|r| r.status = Status::Trashed);
    t!(t(), None, None => Action::Drop);
    t!(t(), None, loc(same) => apply(&[Export], false), "restored in rmshelf");
    t!(t(), rem(same), None => apply(&[Import], false), "restored in Nextcloud");
}

#[test]
fn superseded_version_edited_starts_a_new_version() {
    let old_doc = || {
        row(|r| {
            (
                SETTLED(r),
                r.status = Status::Superseded,
                r.remote_path = None,
            )
                .1
        })
    };
    t!(old_doc(), None, loc(EDITED) => apply(&[ExportVersion], false));
    t!(old_doc(), None, loc(same) => Action::None);
    t!(old_doc(), None, loc(MOVED_L) => Action::None, "old versions are not mirrored");
    t!(old_doc(), None, None => Action::Drop);
    let old_file = || row(|r| (r.status, r.doc_id, r.doc_hash) = (Status::Superseded, None, None));
    t!(old_file(), rem(CHANGED), None => apply(&[ImportVersion], false));
    t!(old_file(), None, None => Action::Drop);
}

#[test]
fn unsupported_types_are_skipped() {
    let docx = || rem(|r| r.path = "a/notes.docx".into());
    t!(None, docx(), None => Action::Skip);
    t!(row(same), docx(), loc(same) => apply(&[TrashLocal], false), "renamed out of the set");
    t!(None, rem(|r| r.path = "a/BOOK.EPUB".into()), None => apply(&[Import], false));
}

#[test]
fn pending_rows_are_reconciled_first() {
    let pending = || row(|r| r.status = Status::Pending);
    t!(pending(), rem(CHANGED), None => Action::Reconcile);
    t!(pending(), rem(|r| r.path = "a/X.pdf.bak".into()), loc(same) => Action::Reconcile);
}

#[test]
fn direction_ignores_the_other_sides_edits() {
    t!(RmToNc, true; row(same), rem(CHANGED), loc(same) => Action::None);
    t!(NcToRm, true; row(same), rem(CHANGED), loc(same) => apply(&[ImportVersion], false));
    t!(NcToRm, true; row(SETTLED), rem(same), loc(EDITED) => Action::None);
    t!(NcToRm, true; row(same), rem(same), loc(EDITED) => Action::None, "no wait either");
    t!(RmToNc, true; row(SETTLED), rem(same), loc(EDITED) => apply(&[ExportVersion], false));
    t!(NcToRm, true; row(SETTLED), rem(CHANGED), loc(EDITED) => apply(&[ImportVersion], false));
    t!(RmToNc, true; row(same), rem(MOVED_R), loc(MOVED_L) => apply(&[MoveRemote], false));
    t!(NcToRm, true; row(same), rem(MOVED_R), loc(MOVED_L) => apply(&[MoveLocal], false));
    t!(RmToNc, true; row(same), None, loc(same) => Action::None);
    t!(NcToRm, true; row(same), rem(same), None => Action::None);
    // the ignored side's edit does not stop the source's delete
    t!(NcToRm, true; row(SETTLED), None, loc(EDITED) => apply(&[TrashLocal], false));
    t!(RmToNc, true; row(same), rem(CHANGED), None => apply(&[DeleteRemote], false));
    t!(NcToRm, true; None, None, loc(same) => Action::None);
    t!(RmToNc, true; None, rem(same), None => Action::None);
    t!(Off, true; row(same), None, None => Action::None);
    t!(Off, true; None, rem(same), None => Action::None);
}
