//! Nextcloud ⇄ rmshelf folder sync: per-integration settings and version naming. State lives
//! in the `nc_sync*` tables (db.rs); the three-way decision and the executor build on these.
use crate::util::rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A stored config without one is `Off`: integrations saved before sync existed were set up
/// for browsing only and must not start syncing on upgrade. New ones get `Both` (`merge`).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    #[default]
    Off,
    NcToRm,
    RmToNc,
    Both,
}

/// Flattened into the Nextcloud config. `paused` and the interval are the scheduler's.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub direction: Direction,
    pub interval_min: u32,
    /// A local edit is exported once its content stayed the same this long.
    pub debounce_min: u32,
    pub paused: bool,
    /// Versions of one lineage to keep; `0` keeps all.
    pub keep_versions: u32,
}

impl Default for Settings {
    fn default() -> Self {
        let (interval_min, debounce_min) = (15, 10);
        let (direction, paused, keep_versions) = (Direction::Off, false, 0);
        Settings {
            direction,
            interval_min,
            debounce_min,
            paused,
            keep_versions,
        }
    }
}

const KEYS: [&str; 5] = [
    "direction",
    "intervalMin",
    "debounceMin",
    "paused",
    "keepVersions",
];

impl Settings {
    /// Takes the sync keys out of form input `v` and lays them over `old` (an edit keeps what
    /// the form leaves out) or, for a new integration, the defaults with direction `Both`.
    pub fn merge(v: &mut Value, old: Option<&Settings>) -> Result<Settings, &'static str> {
        let new = Settings {
            direction: Direction::Both,
            ..Default::default()
        };
        let mut s =
            serde_json::to_value(old.unwrap_or(&new)).map_err(|_| "Invalid sync settings.")?;
        for k in KEYS {
            if let Some(x) = v.as_object_mut().and_then(|o| o.remove(k)) {
                s[k] = x;
            }
        }
        if serde_json::from_value::<Direction>(s["direction"].clone()).is_err() {
            return Err("Sync direction must be off, nc_to_rm, rm_to_nc or both.");
        }
        let s: Settings = serde_json::from_value(s).map_err(|_| {
            "Sync interval, edit delay and versions to keep must be whole numbers; paused is true or false."
        })?;
        s.check()?;
        Ok(s)
    }

    pub fn check(&self) -> Result<(), &'static str> {
        match self {
            s if !(1..=1440).contains(&s.interval_min) => {
                Err("The sync interval must be 1 to 1440 minutes.")
            }
            s if s.debounce_min > 1440 => Err("The edit delay must be 0 to 1440 minutes."),
            s if s.keep_versions > 1000 => Err("Keep at most 1000 versions, or 0 for all."),
            _ => Ok(()),
        }
    }
}

/// Where a new version came from.
#[allow(dead_code)] // used by the decision table (PR4b)
#[derive(Clone, Copy)]
pub enum Side {
    Nextcloud,
    Rmshelf,
}

/// Latest instant `rfc3339` prints with a 4-digit year (9999-12-31 23:59:59 UTC).
const MAX_SECS: i64 = 253_402_300_799;

/// Always built from the lineage, so suffixes never stack. rmshelf names carry no extension
/// (like web uploads); exports are PDFs. `HH.MM`: `:` is not allowed in Windows file names.
/// `at` is clamped so a bogus server mtime still gives the `YYYY-MM-DD HH.MM` layout.
#[allow(dead_code)] // used by the executor (PR5/PR6)
pub fn version_name(lineage: &str, from: Side, at: i64) -> String {
    let t = rfc3339(at.clamp(0, MAX_SECS), None);
    let stamp = format!("{} {} UTC", &t[..10], t[11..16].replace(':', "."));
    match from {
        Side::Nextcloud => format!("{lineage} (Nextcloud {stamp})"),
        Side::Rmshelf => format!("{lineage} (rmshelf {stamp}).pdf"),
    }
}

/// A name without `.pdf`/`.epub` and without a version suffix of ours (also when a same-minute
/// clash added ` (2)` after it), so versions of versions never stack. Never empty.
#[allow(dead_code)] // used by the decision table (PR4b)
pub fn lineage(name: &str) -> String {
    let stem = match name.to_ascii_lowercase().rsplit_once('.') {
        Some((s, "pdf" | "epub")) => &name[..s.len()],
        _ => name,
    };
    let ours = |tail: &[u8]| {
        let pat = b"dddd-dd-dd dd.dd UTC)";
        let ok = |(c, p): (&u8, &u8)| {
            if *p == b'd' {
                c.is_ascii_digit()
            } else {
                c == p
            }
        };
        tail.len() == pat.len() && tail.iter().zip(pat).all(ok)
    };
    // `X (rmshelf … UTC) (2)` → `X (rmshelf … UTC)`
    let counted = stem.rsplit_once(" (").and_then(|(head, n)| {
        let n = n.strip_suffix(')')?;
        (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(head)
    });
    for s in [Some(stem), counted].into_iter().flatten() {
        for side in [" (Nextcloud ", " (rmshelf "] {
            let at = s.rfind(side);
            if let Some(i) = at.filter(|i| ours(&s.as_bytes()[i + side.len()..])) {
                return untitled(&s[..i]);
            }
        }
    }
    untitled(stem)
}

fn untitled(s: &str) -> String {
    match s.trim() {
        "" => "Untitled".into(),
        _ => s.into(),
    }
}
