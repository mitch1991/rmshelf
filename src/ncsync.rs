//! Nextcloud ⇄ rmshelf folder sync: per-integration settings, version naming and the pure
//! three-way decision. State lives in the `nc_sync*` tables (db.rs); the executor builds on these.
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

// The three-way decision: the `nc_sync` row is the common ancestor. The executor records what
// it wrote (etag, path, content hash), so its own writes decide `None` (echo suppression).

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Kind {
    #[default]
    File,
    Folder,
}

/// `Pending`: intent written, effect unconfirmed. `Superseded`: an older version of a lineage,
/// tracking one side only. `Held`: a delete waits for the Nextcloud trash bin.
#[allow(dead_code)] // used by the executor (PR5/PR6)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Status {
    #[default]
    Ok,
    Pending,
    Superseded,
    Trashed,
    Conflict,
    Held,
}

/// The parts of an `nc_sync` row the decision reads; `seen_at` is when `seen_hash` was first
/// seen (unix seconds).
#[allow(dead_code)] // used by the executor (PR5/PR6)
#[derive(Clone, Debug, Default)]
pub struct Row {
    pub remote_path: Option<String>,
    pub remote_etag: Option<String>,
    pub doc_id: Option<String>,
    pub doc_hash: Option<String>,
    pub doc_parent: Option<String>,
    pub doc_name: Option<String>,
    pub status: Status,
    pub seen_hash: Option<String>,
    pub seen_at: i64,
}

/// A Nextcloud entry now; `path` is relative to the mapped folder.
#[allow(dead_code)] // used by the executor (PR5/PR6)
#[derive(Clone, Debug, Default)]
pub struct Remote {
    pub kind: Kind,
    pub path: String,
    pub etag: String,
    pub size: u64,
}

/// An rmshelf doc now (trashed = `None`). `hash` skips `.metadata`/`.content`/`.pagedata`/`.local`;
/// `size` is the original PDF/EPUB's; `modified` debounces a doc with no row yet.
#[allow(dead_code)] // used by the executor (PR5/PR6)
#[derive(Clone, Debug, Default)]
pub struct Local {
    pub kind: Kind,
    pub hash: String,
    pub parent: String,
    pub name: String,
    pub size: u64,
    pub modified: i64,
}

/// `trash_ok`: the Nextcloud trash bin was verified enabled this run.
#[allow(dead_code)] // used by the executor (PR5/PR6)
pub struct Ctx<'a> {
    pub cfg: &'a Settings,
    pub now: i64,
    pub trash_ok: bool,
}

/// One effect on one side. `*Version` creates a `{lineage} (… UTC)` copy; `Hold` keeps a delete
/// pending (row `held`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Import,
    ImportVersion,
    Export,
    ExportVersion,
    MoveLocal,
    MoveRemote,
    TrashLocal,
    DeleteRemote,
    Hold,
}

/// `Wait`: a local edit is not settled. `Skip`: unsupported type, counted, never synced. `Pair`:
/// a first run found the item on both sides; record it, copy nothing. `Unhold`: a held delete is
/// moot, the doc is back (any `Apply` without `Hold` on a `held` row clears it too).
/// `Reconcile`: a `pending` row is the intent-log reconciliation's.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    None,
    Wait,
    Skip,
    Pair,
    Drop,
    Unhold,
    Reconcile,
    Apply { ops: Vec<Op>, conflict: bool },
}

pub fn apply(ops: &[Op], conflict: bool) -> Action {
    let ops = ops.to_vec();
    Action::Apply { ops, conflict }
}

/// Only PDF and EPUB cross over; folders are mirrored.
pub fn supported(r: &Remote) -> bool {
    let ext = r.path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    r.kind == Kind::Folder || matches!(ext.as_deref(), Some("pdf" | "epub"))
}

/// One side against the row: `None` = gone, else `(changed, moved)`.
type Seen = Option<(bool, bool)>;

/// The decision for one item. `row` is `None` for an item never synced; both sides are then
/// given only when matched by path on a first run, and pair on equal size (no content hash).
#[allow(dead_code)] // used by the executor (PR5/PR6)
pub fn decide(row: Option<&Row>, r: Option<&Remote>, l: Option<&Local>, cx: &Ctx) -> Action {
    filter(decide_both(row, r, l, cx), cx.cfg.direction)
}

fn decide_both(row: Option<&Row>, r: Option<&Remote>, l: Option<&Local>, cx: &Ctx) -> Action {
    // a local edit is exported once its hash stayed the same for the debounce
    let wait = i64::from(cx.cfg.debounce_min) * 60;
    let ready = l.is_some_and(|l| match row {
        Some(row) => row.seen_hash.as_deref() == Some(&l.hash) && cx.now - row.seen_at >= wait,
        None => l.kind == Kind::Folder || cx.now - l.modified >= wait,
    });
    let Some(row) = row else {
        return match (r, l) {
            (None, None) => Action::None,
            (Some(r), _) if !supported(r) => Action::Skip,
            (Some(_), None) => apply(&[Op::Import], false),
            // a file and a folder at one path cannot be paired or versioned
            (Some(r), Some(l)) if r.kind != l.kind => Action::Skip,
            (Some(r), Some(l)) if r.kind == Kind::Folder || r.size == l.size => Action::Pair,
            (_, Some(_)) if !ready => Action::Wait,
            (None, Some(_)) => apply(&[Op::Export], false),
            // same path, different content: neither is older, keep both
            (Some(_), Some(_)) => apply(&[Op::ImportVersion, Op::ExportVersion], true),
        };
    };
    // a synced file renamed to an unsupported type has left the synced set: it counts as gone
    let r = r.filter(|r| supported(r));
    // a folder's etag changes with everything below it, so only its path counts
    let rs = r.map(|r| {
        let changed = r.kind == Kind::File && row.remote_etag.as_deref() != Some(&r.etag);
        (changed, row.remote_path.as_deref() != Some(&r.path))
    });
    let ls = l.map(|l| {
        let changed = l.kind == Kind::File && row.doc_hash.as_deref() != Some(&l.hash);
        let at = (row.doc_parent.as_deref(), row.doc_name.as_deref());
        (changed, at != (Some(&l.parent), Some(&l.name)))
    });
    // a one-way sync ignores the other side's edits: they neither conflict nor block the source
    let keep = |d| cx.cfg.direction != d;
    let mask = |s: Seen, d| s.map(|(c, m)| (c && keep(d), m && keep(d)));
    let (rs, ls) = (mask(rs, Direction::RmToNc), mask(ls, Direction::NcToRm));
    let a = match (row.status, rs, ls) {
        (Status::Pending, ..) => Action::Reconcile,
        (Status::Superseded, ..) => superseded(row, rs, ls, ready),
        // a delete was propagated; a side that is back was restored from its trash
        (Status::Trashed, Some(_), None) => apply(&[Op::Import], false),
        (Status::Trashed, None, Some(_)) => apply(&[Op::Export], false),
        (_, None, None) => Action::Drop,
        // deleted on one side, changed on the other: keep the change
        (_, None, Some((true, _))) if !ready => Action::Wait,
        (_, None, Some((true, _))) => apply(&[Op::Export], true),
        (_, Some((true, _)), None) => apply(&[Op::Import], true),
        (_, None, _) => apply(&[Op::TrashLocal], false),
        (_, _, None) if cx.trash_ok => apply(&[Op::DeleteRemote], false),
        (_, _, None) => apply(&[Op::Hold], false),
        (_, Some(r), Some(l)) => both_present(r, l, ready),
    };
    match a {
        Action::None if row.status == Status::Held => Action::Unhold,
        a => a,
    }
}

/// Content ops first, then moves; a move never waits for the debounce.
fn both_present(r: (bool, bool), l: (bool, bool), ready: bool) -> Action {
    let ((r_changed, r_moved), (l_changed, l_moved)) = (r, l);
    let mut ops = match (r_changed, l_changed) {
        // the local half of a conflict settles first, so both versions are final
        (true, true) if ready => vec![Op::ImportVersion, Op::ExportVersion],
        (true, false) => vec![Op::ImportVersion],
        (false, true) if ready => vec![Op::ExportVersion],
        // no half may go ahead alone: the executor would record the remote etag as synced
        (true, true) => return Action::Wait,
        _ => vec![],
    };
    // moved on both sides: Nextcloud wins
    let conflict = ops.len() == 2 || r_moved && l_moved;
    match (r_moved, l_moved) {
        (true, _) => ops.push(Op::MoveLocal),
        (false, true) => ops.push(Op::MoveRemote),
        (false, false) => {}
    }
    match ops.is_empty() {
        true if l_changed && !ready => Action::Wait,
        true => Action::None,
        false => apply(&ops, conflict),
    }
}

/// An older version tracks one side; an edit to it is a new version on the other side.
fn superseded(row: &Row, rs: Seen, ls: Seen, ready: bool) -> Action {
    let (seen, op) = match row.doc_id {
        Some(_) => (ls, Op::ExportVersion),
        None => (rs, Op::ImportVersion),
    };
    match seen {
        None => Action::Drop,
        Some((true, _)) if op == Op::ExportVersion && !ready => Action::Wait,
        Some((true, _)) => apply(&[op], false),
        Some(_) => Action::None,
    }
}

/// Drops writes the direction forbids; what is left of a one-way sync is no conflict.
fn filter(a: Action, dir: Direction) -> Action {
    use Op::*;
    let to_rm = |op| matches!(op, Import | ImportVersion | MoveLocal | TrashLocal);
    let ok = |op: Op| match dir {
        Direction::NcToRm => to_rm(op),
        Direction::RmToNc => !to_rm(op),
        _ => true,
    };
    match a {
        _ if dir == Direction::Off => Action::None,
        Action::Apply { ops, conflict } => {
            let ops: Vec<Op> = ops.into_iter().filter(|&o| ok(o)).collect();
            match ops.is_empty() {
                true => Action::None,
                false => apply(&ops, conflict && dir == Direction::Both),
            }
        }
        // waiting only matters for an export
        Action::Wait if !ok(Op::Export) => Action::None,
        a => a,
    }
}
