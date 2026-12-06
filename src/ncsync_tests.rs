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
