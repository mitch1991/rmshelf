//! Sync settings and version naming in ncsync.rs.
use crate::ncsync::*;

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
fn settings_default_and_validate() {
    let s: Settings = serde_json::from_str("{}").unwrap();
    assert_eq!(s, Settings::default());
    let want = (Direction::Both, 15, 10, false, 0);
    let got = (
        s.direction,
        s.interval_min,
        s.debounce_min,
        s.paused,
        s.keep_versions,
    );
    assert_eq!(got, want);
    let s: Settings = serde_json::from_str(r#"{"direction":"nc_to_rm","intervalMin":5}"#).unwrap();
    assert_eq!(
        (s.direction, s.interval_min, s.check()),
        (Direction::NcToRm, 5, Ok(()))
    );
    for d in ["off", "rm_to_nc", "both"] {
        let v = serde_json::json!({ "direction": d });
        assert!(serde_json::from_value::<Settings>(v).is_ok(), "{d}");
    }
    assert!(serde_json::from_str::<Settings>(r#"{"direction":"sideways"}"#).is_err());
    for bad in [
        r#"{"intervalMin":0}"#,
        r#"{"intervalMin":1441}"#,
        r#"{"debounceMin":1441}"#,
        r#"{"keepVersions":1001}"#,
    ] {
        let s: Settings = serde_json::from_str(bad).unwrap();
        assert!(s.check().is_err(), "{bad}");
    }
}
