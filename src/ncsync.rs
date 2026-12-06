//! Nextcloud ⇄ rmshelf folder sync: per-integration settings and version naming. State lives
//! in the `nc_sync*` tables (db.rs); the three-way decision and the executor build on these.
use crate::util::rfc3339;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Off,
    NcToRm,
    RmToNc,
    #[default]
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
        let (direction, paused, keep_versions) = (Direction::Both, false, 0);
        Settings {
            direction,
            interval_min,
            debounce_min,
            paused,
            keep_versions,
        }
    }
}

impl Settings {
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
#[derive(Clone, Copy)]
pub enum Side {
    Nextcloud,
    Rmshelf,
}

/// Always built from the lineage, so suffixes never stack. rmshelf names carry no extension
/// (like web uploads); exports are PDFs. `HH.MM`: `:` is not allowed in Windows file names.
pub fn version_name(lineage: &str, from: Side, at: i64) -> String {
    let t = rfc3339(at, None);
    let stamp = format!("{} {} UTC", &t[..10], t[11..16].replace(':', "."));
    match from {
        Side::Nextcloud => format!("{lineage} (Nextcloud {stamp})"),
        Side::Rmshelf => format!("{lineage} (rmshelf {stamp}).pdf"),
    }
}

/// A name without `.pdf`/`.epub` and without a version suffix of ours, so pairing an existing
/// version on a first run does not start a lineage of versions.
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
    for side in [" (Nextcloud ", " (rmshelf "] {
        let at = stem.rfind(side);
        if let Some(i) = at.filter(|i| ours(&stem.as_bytes()[i + side.len()..])) {
            return stem[..i].into();
        }
    }
    stem.into()
}
