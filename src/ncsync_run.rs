//! One sync run of one Nextcloud mapping: scan both sides, pair items with their `nc_sync` rows
//! (Nextcloud by fileid, rmshelf by doc id), `decide`, and apply Nextcloud's changes to rmshelf
//! (new files and versions, moves, trash) in batched `sync::commit`s (one SyncComplete each),
//! and rmshelf's new docs, versions, moves and deletes to Nextcloud (MOVE and DELETE only if the
//! item is as scanned: an edit there in between wins and is kept).
//!
//! The tablet's ink goes to Nextcloud as a new `… (rmshelf … UTC).pdf`, never into the original:
//! a PDF with the ink drawn on; an EPUB as its inked pages on blank paper, labelled with their
//! page numbers on the tablet (the book's text is missing: rmshelf cannot lay out an EPUB).
//!
//! Restart safety: an import's row is `pending` with the new doc's id until after the commit; a
//! leftover one adopts that doc, or redoes the import under the same id: never a duplicate. An
//! export's row is `pending` from before its upload, and adopts the file it wrote (`adopt`).
use crate::integrations::nextcloud::{Cfg, Mapping};
use crate::integrations::{max_upload_mb, TmpFile};
use crate::ncsync::*;
use crate::sync::{self, DocInfo, Entry};
use crate::util::*;
use crate::webdav::{Dav, DavError, Put};
use crate::{blobs, ui_api, St};
use axum::body::Bytes;
use futures::StreamExt;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use tokio::io::AsyncWriteExt;

const MAX_DEPTH: usize = 16;
const BATCH: usize = 200;
const BIG: &str = "the file is larger than INTEGRATIONS_MAX_UPLOAD_MB";
const NO_PAGES: &str = "the notebook has no pages";
const EDITED: &str = "it changed on Nextcloud meanwhile; kept";
const KEPT: &str = "something below it is still on Nextcloud; kept";
const DROP: &str = "DELETE FROM nc_sync WHERE id = ?1";

#[derive(Default, Debug, PartialEq, serde::Serialize)]
pub struct Report {
    pub paired: u32,
    pub imported: u32,
    pub moved: u32,
    pub trashed: u32,
    pub skipped: u32,
    pub waiting: u32,
    pub exported: u32,
    /// deletes waiting for the Nextcloud trash bin
    pub held: u32,
    pub failed: u32,
}

/// An `nc_sync` row: the decision's view plus what only the run needs.
#[derive(Clone, Default)]
struct DbRow {
    id: Option<i64>,
    kind: Kind,
    fileid: Option<String>,
    size: u64,
    lineage: String,
    /// `origin` is rmshelf: an export created it (written on insert only)
    ours: bool,
    row: Row,
}

/// A Nextcloud item; `path` in `r` is relative to the mapped folder.
#[derive(Clone)]
struct Rem {
    r: Remote,
    fileid: String,
    modified: i64,
}

/// A library edit for the next commit.
enum Edit {
    Add(Entry),
    /// doc id, new parent and name (`None` keeps the name)
    Move(String, String, Option<String>),
    /// into the trash with this folder, in the same commit
    Along(String),
    /// already done: a redone move
    Keep,
}

/// An edit and its row, written once the commit went through.
type Step = (Edit, DbRow, What);

/// Why an export has no body. `Skip` and `Undrawn` (the ink cannot be drawn on this edit) would
/// fail the same way every run: counted and logged, no failure.
enum Why {
    Skip(String),
    Undrawn(String),
    Fail(String),
}

#[derive(Clone, Copy, PartialEq)]
enum What {
    Import,
    Move,
    Trash,
    /// only the Nextcloud path changed (with its folder): neither counted nor logged
    Path,
}

impl What {
    fn as_str(self) -> &'static str {
        ["import", "move", "trash", "move"][self as usize]
    }
}

/// What an export reads: the doc's index blob, its files and its payload's extension (`None`:
/// a notebook, rendered).
struct Src {
    index: String,
    files: Vec<Entry>,
    ext: Option<String>,
}

/// A live doc, its path below the mapped folder and what an export reads.
type Lo = (Local, String, Src);

type Docs = HashMap<String, DocInfo>;
/// Nextcloud folder path → its doc.
type Dirs = HashMap<String, String>;

/// A row (if any), the Nextcloud item and the doc id it is decided on.
type Item<'a> = (Option<DbRow>, Option<&'a Rem>, Option<String>);

struct Run<'a> {
    st: &'a St,
    uid: &'a str,
    int: &'a str,
    map: &'a Mapping,
    run: String,
    rep: Report,
    /// Edits waiting for the next commit, with their rows to write after it.
    steps: Vec<Step>,
    /// Folders going to the trash in this run.
    trashing: HashSet<String>,
    /// Doc → parent in the library, as the run found it.
    parents: HashMap<String, String>,
    /// Synced folder doc → its Nextcloud path now: where an export goes.
    rdirs: HashMap<String, String>,
    /// The Nextcloud trash bin is on; checked once per run, only where deletes reach Nextcloud.
    trash_ok: Option<bool>,
    /// Nextcloud folders moved in this run, old path → new: what is below them follows.
    renamed: Vec<(String, String)>,
}

const STATUS: [(Status, &str); 6] = [
    (Status::Ok, "ok"),
    (Status::Pending, "pending"),
    (Status::Superseded, "superseded"),
    (Status::Trashed, "trashed"),
    (Status::Conflict, "conflict"),
    (Status::Held, "held"),
];

/// `nc_sync` columns `put` writes; the last two (and `origin`) on insert only.
const COLS: &str = "kind, remote_fileid, remote_path, remote_etag, remote_size, doc_id, doc_hash,
    doc_parent, doc_name, lineage, status, seen_hash, seen_at, last_synced, integration_id, mapping_id";

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// What the library calls a Nextcloud item: files lose `.pdf`/`.epub`.
fn stem(r: &Remote) -> String {
    let b = base(&r.path);
    match r.kind {
        Kind::Folder => b.into(),
        Kind::File => b.rsplit_once('.').map_or(b, |(s, _)| s).into(),
    }
}

/// A doc name as a Nextcloud name: no `/` or control characters, and no dot file (a scan skips
/// those, so it would be exported again on every run).
fn safe(name: &str) -> String {
    let bad = |c: char| matches!(c, '/' | '\\') || c.is_control();
    let s: String = name.chars().map(|c| if bad(c) { '_' } else { c }).collect();
    let mut s = s.trim().to_string();
    if s.starts_with('.') {
        s.insert(0, '_');
    }
    // Nextcloud allows 255 bytes: room for a version suffix, ` (n)` and the extension
    while s.len() > 200 {
        s.pop();
    }
    match s.trim_end() {
        "" => "Untitled".into(),
        t => t.into(),
    }
}

/// A one-way sync masks the other side's moves and edits; before an op writes the row, it is
/// pointed at that side as it is now (the same item: by fileid, by doc id).
fn refresh(cur: &mut DbRow, r: Option<&Rem>, l: Option<&Local>, dir: Direction) {
    match (dir, r, l) {
        (Direction::RmToNc, Some(r), _) if cur.fileid.as_ref() == Some(&r.fileid) => {
            cur.row.remote_path = Some(r.r.path.clone());
            cur.row.remote_etag = (r.r.kind == Kind::File).then(|| r.r.etag.clone());
        }
        (Direction::NcToRm, _, Some(l)) if cur.row.doc_id.is_some() => {
            (cur.row.doc_parent, cur.row.doc_name) = (Some(l.parent.clone()), Some(l.name.clone()));
        }
        _ => {}
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Points `x` at `r` as it is now; a folder's etag waits for the end of a clean run (PR5c).
fn remote_of(x: &mut DbRow, r: &Rem) {
    (x.kind, x.fileid, x.size) = (r.r.kind, Some(r.fileid.clone()), r.r.size);
    x.row.remote_path = Some(r.r.path.clone());
    x.row.remote_etag = (r.r.kind == Kind::File).then(|| r.r.etag.clone());
}

/// SHA-256 over a doc's file lines without the metadata and UI-state files: a move or a page
/// turn on the tablet is no content change.
fn content_hash(files: &[Entry]) -> String {
    let skip = [".metadata", ".content", ".pagedata", ".local"];
    let mut v: Vec<&Entry> = files
        .iter()
        .filter(|f| !skip.iter().any(|s| f.name.ends_with(s)))
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    let mut h = Sha256::new();
    for f in v {
        h.update(format!("{}:{}\n", f.hash, f.name));
    }
    hex::encode(h.finalize())
}

/// One run of mapping `map` of integration `int` (owned by `uid`). `Err` = nothing was synced
/// (sign-in, listing or library failure); per-item failures are logged and counted instead.
/// The outcome goes to `nc_sync_runs` either way.
pub async fn run_once(
    st: &St,
    uid: &str,
    int: &str,
    cfg: &Cfg,
    map: &Mapping,
) -> Result<Report, String> {
    let rep = Report::default();
    let mut run = Run {
        st,
        uid,
        int,
        map,
        run: uuid(),
        rep,
        steps: vec![],
        trashing: HashSet::new(),
        parents: HashMap::new(),
        rdirs: HashMap::new(),
        trash_ok: None,
        renamed: vec![],
    };
    let r = run.go(cfg).await;
    let e = r.as_ref().err();
    e.inspect(|e| run.log("run", None, Some(e)));
    let counts = serde_json::to_string(&run.rep).unwrap_or_else(|_| "{}".into());
    let q = "INSERT INTO nc_sync_runs(integration_id, mapping_id, last_run, counts, last_error, trash_ok)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(integration_id, mapping_id) DO UPDATE SET
             last_run = excluded.last_run, counts = excluded.counts, last_error = excluded.last_error,
             trash_ok = excluded.trash_ok";
    // bookkeeping only: the run's own result stands
    if let Err(e) = st.db.c().execute(
        q,
        params![int, map.id, now_rfc3339(), counts, e, run.trash_ok],
    ) {
        tracing::warn!("nextcloud sync run status: {e}");
    }
    r.map(|_| run.rep)
}

/// `p` and the folders above it in the library, up to the top or the trash.
fn ancestors<'a>(up: &'a HashMap<String, String>, p: &'a str) -> impl Iterator<Item = &'a str> {
    let next = |p: &&'a str| up.get(*p).map(String::as_str).filter(|p| !p.is_empty());
    std::iter::successors(Some(p), next).take(64)
}

impl Run<'_> {
    async fn go(&mut self, cfg: &Cfg) -> Result<(), String> {
        // a secret `open_secrets` could not decrypt: never sign in blank (brute-force throttling)
        if cfg.app_password.is_empty() {
            return Err(crate::integrations::LOST.into());
        }
        let dav = Dav::new(&cfg.url, &cfg.user_id, &cfg.app_password).map_err(err)?;
        let mut rows = self.rows().map_err(err)?;
        let (rems, listed) = self.remote(&dav, &rows).await?;
        let (locs, all) = self.local().await?;
        self.rdirs = HashMap::from([(self.map.rm_folder.clone(), String::new())]);
        self.parents = all
            .values()
            .map(|d| (d.id.clone(), d.parent.clone()))
            .collect();
        let now = now().as_secs() as i64;
        let dir = cfg.sync.direction;
        if matches!(dir, Direction::Both | Direction::RmToNc) {
            // unknown holds deletes; it must not stop the rest of the run
            let ok = dav.trash_enabled().await;
            ok.as_ref()
                .err()
                .inspect(|e| self.log("trash", None, Some(&e.to_string())));
            self.trash_ok = ok.ok();
        }
        let cx = Ctx {
            cfg: &cfg.sync,
            now,
            trash_ok: self.trash_ok == Some(true),
        };
        let mut items: Vec<Item> = vec![];
        let (mut seen_r, mut seen_l) = (HashSet::new(), HashSet::new());
        for x in rows.iter_mut() {
            // an export cut short has no fileid yet, only the path it was writing to
            let cut = x.fileid.is_none() && x.row.status == Status::Pending;
            let r = rems.iter().find(|r| match cut {
                true => x.row.remote_path.as_ref() == Some(&r.r.path),
                false => x.fileid.as_ref() == Some(&r.fileid),
            });
            let l = x.row.doc_id.clone().filter(|d| locs.contains_key(d));
            seen_r.extend(r.map(|r| r.fileid.clone()));
            seen_l.extend(x.row.doc_id.clone());
            // the debounce runs from when a doc's content was first seen as it is now
            let h = l.as_ref().map(|d| locs[d].0.hash.clone());
            if h.is_some() && h != x.row.seen_hash {
                (x.row.seen_hash, x.row.seen_at) = (h, now);
                let q = "UPDATE nc_sync SET seen_hash = ?1, seen_at = ?2 WHERE id = ?3";
                let c = self.st.db.c();
                c.execute(q, params![x.row.seen_hash, now, x.id])
                    .map_err(err)?;
            }
            items.push((Some(x.clone()), r, l));
        }
        for r in rems.iter().filter(|r| !seen_r.contains(&r.fileid)) {
            // first sight on both sides: paired by path
            let l = locs
                .iter()
                .find(|(id, l)| !seen_l.contains(*id) && l.1 == r.r.path);
            let l = l.map(|(id, _)| id.clone());
            seen_l.extend(l.clone());
            items.push((None, Some(r), l));
        }
        for id in locs.keys().filter(|id| !seen_l.contains(*id)) {
            items.push((None, None, Some(id.clone())));
        }
        // parents first, so a folder is on the other side before what goes into it
        let depth = |i: &Item| {
            let p = i.1.map(|r| r.r.path.clone());
            let p = p.or_else(|| i.0.as_ref()?.row.remote_path.clone());
            // both trees: a doc moved here into a folder new here comes after that folder
            let l = i.2.as_ref().and_then(|d| Some(locs.get(d)?.1.clone()));
            let n = |p: Option<String>| p.map_or(0, |p| p.matches('/').count());
            n(p).max(n(l))
        };
        items.sort_by_key(depth);
        let mut dirs: Dirs = HashMap::from([(String::new(), self.map.rm_folder.clone())]);
        let mut rmdirs: Vec<(DbRow, Rem)> = vec![];
        // a folder live on both sides (also one paired now) takes in what is new or moved below
        // it; one trashed or moved out here nothing
        for (_, r, l) in &items {
            if let (Some(r), Some(d)) = (r.filter(|r| r.r.kind == Kind::Folder), l) {
                dirs.insert(r.r.path.clone(), d.clone());
                self.rdirs.insert(d.clone(), r.r.path.clone());
            }
        }
        for (x, r, l) in items {
            // below a folder moved on Nextcloud this run: where it is now
            let moved = r.map(|r| {
                let mut m = r.clone();
                m.r.path = self.now_at(&m.r.path);
                m
            });
            let r = moved.as_ref();
            let lo = l.as_ref().map(|d| &locs[d].0);
            let path = r.map(|r| r.r.path.as_str());
            match decide(x.as_ref().map(|x| &x.row), r.map(|r| &r.r), lo, &cx) {
                Action::None => {}
                Action::Wait => self.rep.waiting += 1,
                Action::Skip => self.rep.skipped += 1,
                Action::Pair => self.pair(r, lo, l),
                Action::Drop => self.exec(x, path, DROP),
                Action::Unhold => {
                    self.exec(x, path, "UPDATE nc_sync SET status = 'ok' WHERE id = ?1")
                }
                Action::Reconcile => {
                    let Some(mut x) = x else { continue };
                    if x.fileid.is_none() {
                        self.adopt(x, r);
                        continue;
                    }
                    let id = x.row.doc_id.clone().unwrap_or_default();
                    match (all.get(&id), r) {
                        // the commit went through: adopt the doc as it is now
                        (Some(d), _) => {
                            let h = lo.map(|l| l.hash.clone());
                            (x.row.status, x.row.doc_hash, x.row.seen_hash) =
                                (Status::Ok, h.clone(), h);
                            (x.row.doc_parent, x.row.doc_name) =
                                (Some(d.parent.clone()), Some(d.name.clone()));
                            self.done(&x, What::Import);
                        }
                        (None, Some(r)) => self.import(&dav, x, r, false).await,
                        (None, None) => self.exec(Some(x), None, DROP),
                    }
                }
                Action::Apply { ops, conflict } => {
                    let mut cur = x.unwrap_or_default();
                    refresh(&mut cur, r, lo, dir);
                    // the move goes last: after a new version, `cur` is the old doc's row
                    let mut ops = ops;
                    ops.sort_by_key(|o| *o == Op::MoveLocal);
                    for op in ops {
                        match (op, r, lo.zip(l.as_deref())) {
                            (Op::Import | Op::ImportVersion, Some(r), _) => {
                                if let Some(new) = self.intend(&mut cur, &mut dirs, op, r) {
                                    self.import(&dav, new, r, conflict).await;
                                }
                            }
                            (Op::MoveLocal, Some(r), Some(l)) => {
                                self.move_local(&cur, &dirs, r, l, conflict)
                            }
                            (Op::TrashLocal, _, Some((l, id))) => {
                                let mut fin = cur.clone();
                                fin.row.status = Status::Trashed;
                                let edit = match self.trashing.contains(&l.parent) {
                                    true => Edit::Along(l.parent.clone()),
                                    false => Edit::Move(id.into(), "trash".into(), None),
                                };
                                if l.kind == Kind::Folder {
                                    self.trashing.insert(id.into());
                                }
                                self.steps.push((edit, fin, What::Trash));
                            }
                            (Op::Export | Op::ExportVersion, _, Some((_, id))) => {
                                let flags = [op == Op::ExportVersion, conflict];
                                self.export(&dav, &mut cur, r, (id, &locs[id]), flags).await
                            }
                            (Op::MoveRemote, Some(r), Some(l)) => {
                                self.move_remote(&dav, &mut cur, &mut dirs, r, l, conflict)
                                    .await
                            }
                            // a folder after all below it, deepest first
                            (Op::DeleteRemote, Some(r), _) if r.r.kind == Kind::Folder => {
                                rmdirs.push((cur.clone(), r.clone()))
                            }
                            (Op::DeleteRemote, Some(r), _) => {
                                self.delete_remote(&dav, &mut cur, r).await
                            }
                            (Op::Hold, ..) => self.hold(&mut cur),
                            _ => self.fail("apply", path, "the item is missing on one side"),
                        }
                    }
                }
            }
            if self.steps.len() >= BATCH {
                self.commit().await;
            }
        }
        if !self.steps.is_empty() {
            self.commit().await;
        }
        rmdirs.sort_by_key(|d| std::cmp::Reverse(d.1.r.path.matches('/').count()));
        for (mut x, r) in rmdirs {
            self.delete_remote(&dav, &mut x, &r).await;
        }
        self.prune_versions(&dav, cfg, &rems).await;
        // an unchanged folder skips its listing next time only if all below it is in sync here
        let to_rm = matches!(cfg.sync.direction, Direction::Both | Direction::NcToRm);
        if to_rm && self.rep.failed == 0 && self.rep.waiting == 0 {
            let q = "UPDATE nc_sync SET remote_etag = ?1 WHERE integration_id = ?2
                     AND mapping_id = ?3 AND remote_fileid = ?4 AND kind = 'folder'";
            let mut c = self.st.db.c();
            let res = c.transaction().and_then(|tx| {
                let mut s = tx.prepare(q)?;
                for (fileid, etag) in listed {
                    s.execute(params![etag, self.int, self.map.id, fileid])?;
                }
                drop(s);
                tx.commit()
            });
            if let Err(e) = res {
                self.fail("row", None, &e.to_string());
            }
        }
        Ok(())
    }

    /// `keepVersions`: of the versions of one lineage in one folder only the newest N stay (by
    /// file time, newest first); the older ones go to the trash on both sides (a row tracks a
    /// Nextcloud file, a doc, or both), the Nextcloud file only with its trash bin on. It runs
    /// after a clean, settled run, so what goes is what both sides agree on. A row whose age is
    /// unknown, or a file with no recorded etag (the delete could not be guarded), stays.
    async fn prune_versions(&mut self, dav: &Dav, cfg: &Cfg, rems: &[Rem]) {
        let keep = cfg.sync.keep_versions as usize;
        let settled = self.rep.failed == 0 && self.rep.waiting == 0;
        let both = cfg.sync.direction == Direction::Both;
        if keep == 0 || !both || !settled || self.trash_ok != Some(true) {
            return;
        }
        let rows = self.rows().map_err(err);
        // read again: the run's own imports and trashing are in it now
        let (rows, docs) = match (rows, self.local().await) {
            (Ok(r), Ok((l, all))) => (r, (l, all)),
            (Err(e), _) | (_, Err(e)) => return self.fail("keep", None, &e),
        };
        let (locs, all) = docs;
        let mut by: HashMap<(String, String), Vec<(i64, DbRow)>> = HashMap::new();
        for x in rows.into_iter().filter(|x| x.kind == Kind::File) {
            if !matches!(x.row.status, Status::Ok | Status::Superseded) {
                continue;
            }
            // one clock where there is a doc (its time is when it was made or last edited);
            // a Nextcloud-only file has just the file's
            let doc = x.row.doc_id.as_ref().and_then(|d| locs.get(d));
            let rem = rems.iter().find(|r| Some(&r.fileid) == x.fileid.as_ref());
            let time = doc.map(|l| l.0.modified).or(rem.map(|r| r.modified));
            let dir = match (&x.row.doc_parent, &x.row.remote_path) {
                (Some(d), _) if x.row.doc_id.is_some() => Some(d.clone()),
                (_, Some(p)) => Some(p.rsplit_once('/').map_or("", |d| d.0).into()),
                _ => None,
            };
            if let (Some(t), Some(d)) = (time, dir) {
                by.entry((d, x.lineage.clone())).or_default().push((t, x));
            }
        }
        for mut v in by.into_values().filter(|v| v.len() > keep) {
            v.sort_by_key(|(t, x)| (*t, x.id));
            v.truncate(v.len() - keep);
            for (_, mut x) in v {
                if let Some(path) = x.row.remote_path.clone() {
                    let Some(etag) = x.row.remote_etag.clone() else {
                        self.log("keep", Some(&path), Some("no etag recorded; kept"));
                        continue;
                    };
                    let full = format!("{}/{path}", self.map.remote_path);
                    match dav.remove(&full, Some(&etag)).await {
                        Ok(()) | Err(DavError::NotFound) => {}
                        // edited on Nextcloud since: that is not an old version yet
                        Err(DavError::Precondition) => {
                            self.log("keep", Some(&path), Some(EDITED));
                            continue;
                        }
                        Err(e) => {
                            self.fail("keep", Some(&path), &e.to_string());
                            continue;
                        }
                    }
                }
                x.row.status = Status::Trashed;
                let live = x.row.doc_id.clone();
                let live = live.filter(|d| all.get(d).is_some_and(|d| d.parent != "trash"));
                match live {
                    Some(id) => {
                        let edit = Edit::Move(id, "trash".into(), None);
                        self.steps.push((edit, x, What::Trash));
                    }
                    None => self.done(&x, What::Trash),
                }
            }
        }
        if !self.steps.is_empty() {
            self.commit().await;
        }
    }

    /// Moves doc `l` to where `r` is on Nextcloud; only its place and the path are recorded.
    fn move_local(&mut self, cur: &DbRow, dirs: &Dirs, r: &Rem, l: (&Local, &str), c: bool) {
        let path = Some(r.r.path.as_str());
        let dir = r.r.path.rsplit_once('/').map_or("", |d| d.0);
        let Some(parent) = dirs.get(dir).cloned() else {
            return self.fail("move", path, "its folder is not synced");
        };
        let (mut fin, name) = (cur.clone(), stem(&r.r));
        // a superseded row tracks rmshelf only
        if fin.fileid.is_some() {
            fin.row.remote_path = Some(r.r.path.clone());
            fin.row.status = [Status::Ok, Status::Conflict][c as usize];
        }
        (fin.row.doc_parent, fin.row.doc_name) = (Some(parent.clone()), Some(name.clone()));
        // a redone move finds the doc already there; one that only followed its folder changes
        // no more than the path
        let here = l.0.parent == parent && l.0.name == name;
        let at = (cur.row.doc_parent.as_ref(), cur.row.doc_name.as_ref());
        let what = [What::Move, What::Path][(here && at == (Some(&parent), Some(&name))) as usize];
        let edit = match here {
            true => Edit::Keep,
            false => Edit::Move(l.1.into(), parent, Some(name)),
        };
        self.steps.push((edit, fin, what));
    }

    /// Moves the Nextcloud item `r` to where doc `l` is now, never over anything (` (2)` and up),
    /// and records the answer in the same step: the next run sees no change.
    async fn move_remote(
        &mut self,
        dav: &Dav,
        cur: &mut DbRow,
        dirs: &mut Dirs,
        r: &Rem,
        (l, id): (&Local, &str),
        conflict: bool,
    ) {
        let at = (Some(l.parent.clone()), Some(l.name.clone()));
        // the row no longer tracks this file (a version took it over): only the place is new
        if cur.fileid.as_ref() != Some(&r.fileid) {
            (cur.row.doc_parent, cur.row.doc_name) = at;
            return self.done(cur, What::Path);
        }
        let from = r.r.path.as_str();
        let Some(dir) = self.rdirs.get(&l.parent).cloned() else {
            return self.fail("move", Some(from), "its folder is not synced");
        };
        let etag = (r.r.kind == Kind::File).then_some(r.r.etag.as_str());
        let ext = base(from).rsplit_once('.').filter(|_| etag.is_some());
        let (stem, ext) = (
            safe(&l.name),
            ext.map_or(String::new(), |x| format!(".{}", x.1)),
        );
        let root = &self.map.remote_path;
        // the source is as scanned: a 412 can only mean the name is taken (no If-Match: always)
        let mut same = etag.is_none();
        for n in 1..100 {
            let name = match n {
                1 => format!("{stem}{ext}"),
                _ => format!("{stem} ({n}){ext}"),
            };
            let to = [dir.as_str(), &name]
                .join("/")
                .trim_start_matches('/')
                .to_string();
            let res = match to == from {
                // the names differ only in what Nextcloud cannot hold
                true => Ok(Default::default()),
                false => {
                    dav.mv(&format!("{root}/{from}"), &format!("{root}/{to}"), etag)
                        .await
                }
            };
            let w = match res {
                Err(DavError::Precondition) if same => continue,
                Err(DavError::Precondition) => match self.etag_now(dav, from).await {
                    Ok(e) if e.as_deref() == etag => {
                        same = true;
                        continue;
                    }
                    Ok(_) => return self.edited(cur, "move", from, EDITED),
                    Err(e) => return self.fail("move", Some(from), &e),
                },
                r => r,
            };
            // a MOVE keeps the fileid
            let new_etag = match w {
                Ok(_) if to == from => Ok(etag.map(String::from)),
                Ok(w) if w.etag.is_some() || etag.is_none() => Ok(w.etag),
                Ok(_) => self.etag_now(dav, &to).await,
                Err(e) => Err(e.to_string()),
            };
            let new_etag = match new_etag {
                Ok(e) => e,
                Err(e) => return self.fail("move", Some(from), &e),
            };
            cur.row.remote_path = Some(to.clone());
            cur.row.remote_etag = new_etag.filter(|_| etag.is_some());
            (cur.row.doc_parent, cur.row.doc_name) = at;
            cur.row.status = [Status::Ok, Status::Conflict][conflict as usize];
            if r.r.kind == Kind::Folder {
                self.renamed.push((from.into(), to.clone()));
                self.rdirs.insert(id.into(), to.clone());
                dirs.insert(to, id.into());
            }
            return self.done(cur, What::Move);
        }
        self.fail("move", Some(from), "too many files with this name")
    }

    /// Deletes the Nextcloud item `r` into the trash bin (checked on this run) if it is as scanned.
    async fn delete_remote(&mut self, dav: &Dav, cur: &mut DbRow, r: &Rem) {
        let path = r.r.path.as_str();
        let full = format!("{}/{path}", self.map.remote_path);
        let res = match r.r.kind {
            Kind::File => dav.remove(&full, Some(&r.r.etag)).await,
            // a DELETE takes all below a folder: only an empty one goes (what is left was kept)
            Kind::Folder => match dav.list(&full, 1).await {
                Ok(v) if v.len() > 1 => return self.edited(cur, "delete", path, KEPT),
                Ok(_) => dav.remove(&full, None).await,
                Err(e) => Err(e),
            },
        };
        let res = match res {
            Err(DavError::Precondition) => match self.etag_now(dav, path).await {
                Ok(Some(_)) => return self.edited(cur, "delete", path, EDITED),
                Ok(None) => Err(DavError::NotFound),
                Err(e) => return self.fail("delete", Some(path), &e),
            },
            r => r,
        };
        match res {
            Ok(()) => {
                cur.row.status = Status::Trashed;
                self.done(cur, What::Trash);
            }
            // moved there after the scan, or deleted: the next scan tells, the row stays
            Err(DavError::NotFound) => self.fail("delete", Some(path), "it is no longer there"),
            Err(e) => self.fail("delete", Some(path), &e.to_string()),
        }
    }

    /// Keeps the row of a doc gone here: the Nextcloud trash bin is off, so a DELETE there would
    /// be for good. It goes once the trash bin is on, or comes back with the doc (`Unhold`).
    fn hold(&mut self, cur: &mut DbRow) {
        self.rep.held += 1;
        if std::mem::replace(&mut cur.row.status, Status::Held) == Status::Held {
            return;
        }
        let (path, res) = (cur.row.remote_path.clone(), self.put(&self.st.db.c(), cur));
        match res {
            Ok(_) => self.log("hold", path.as_deref(), None),
            Err(e) => self.fail("hold", path.as_deref(), &e.to_string()),
        }
    }

    /// After a 412: the item's etag now (`None`: gone). The scanned one means the target name
    /// was taken, anything else that it changed since the scan.
    async fn etag_now(&self, dav: &Dav, path: &str) -> Result<Option<String>, String> {
        let full = format!("{}/{path}", self.map.remote_path);
        match dav.list(&full, 0).await {
            Ok(v) => Ok(v.into_iter().next().and_then(|e| e.etag)),
            Err(DavError::NotFound) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Nextcloud's item changed after the scan: nothing is done to it, the row stays as it was
    /// (marked a conflict), so the next run sees the edit and keeps it.
    fn edited(&mut self, cur: &mut DbRow, action: &str, path: &str, why: &str) {
        cur.row.status = Status::Conflict;
        let res = self.put(&self.st.db.c(), cur).err().map(|e| e.to_string());
        self.fail(action, Some(path), res.as_deref().unwrap_or(why))
    }

    /// `p` after the Nextcloud folder moves of this run.
    fn now_at(&self, p: &str) -> String {
        let f = |p: String, (old, new): &(String, String)| match p.strip_prefix(old.as_str()) {
            Some(rest) if rest.starts_with('/') => format!("{new}{rest}"),
            _ => p,
        };
        self.renamed.iter().fold(p.to_string(), f)
    }

    fn rows(&self) -> rusqlite::Result<Vec<DbRow>> {
        let c = self.st.db.c();
        let mut s = c.prepare(
            "SELECT id, remote_fileid, remote_path, remote_etag, doc_id, doc_hash, doc_parent,
             doc_name, status, seen_hash, seen_at, kind, remote_size, lineage, origin
             FROM nc_sync WHERE integration_id = ?1 AND mapping_id = ?2",
        )?;
        let q = s.query_map([self.int, &self.map.id], |x| {
            let status: String = x.get(8)?;
            Ok(DbRow {
                id: x.get(0)?,
                kind: [Kind::File, Kind::Folder][(x.get::<_, String>(11)? == "folder") as usize],
                fileid: x.get(1)?,
                size: x.get::<_, Option<i64>>(12)?.unwrap_or(0) as u64,
                lineage: x.get(13)?,
                ours: x.get::<_, String>(14)? == "rmshelf",
                row: Row {
                    remote_path: x.get(2)?,
                    remote_etag: x.get(3)?,
                    doc_id: x.get(4)?,
                    doc_hash: x.get(5)?,
                    doc_parent: x.get(6)?,
                    doc_name: x.get(7)?,
                    status: STATUS
                        .iter()
                        .find(|s| s.1 == status)
                        .map_or(Status::Ok, |s| s.0),
                    seen_hash: x.get(9)?,
                    seen_at: x.get::<_, Option<i64>>(10)?.unwrap_or(0),
                },
            })
        })?;
        q.collect()
    }

    /// Upserts `x` by id (inserts it when it has none); unlike REPLACE, an update keeps `origin`.
    fn put(&self, c: &Connection, x: &DbRow) -> rusqlite::Result<i64> {
        let r = &x.row;
        let cols: Vec<&str> = COLS.split(',').map(str::trim).collect();
        let ph: Vec<String> = (2..=cols.len() + 1).map(|i| format!("?{i}")).collect();
        let set: Vec<String> = cols[..cols.len() - 2]
            .iter()
            .map(|c| format!("{c} = excluded.{c}"))
            .collect();
        let status = STATUS.iter().find(|s| s.0 == r.status);
        let status = status.map_or("ok", |s| s.1);
        let kind = ["file", "folder"][(x.kind == Kind::Folder) as usize];
        let origin = ["nextcloud", "rmshelf"][x.ours as usize];
        let n = cols.len() + 2;
        c.execute(
            &format!("INSERT INTO nc_sync(id, {COLS}, origin) VALUES (?1, {}, ?{n}) ON CONFLICT(id) DO UPDATE SET {}",
                     ph.join(", "), set.join(", ")),
            params![x.id, kind, x.fileid, r.remote_path, r.remote_etag, x.size as i64, r.doc_id,
                    r.doc_hash, r.doc_parent, r.doc_name, x.lineage, status, r.seen_hash,
                    r.seen_at, now_rfc3339(), self.int, self.map.id, origin],
        )?;
        Ok(x.id.unwrap_or_else(|| c.last_insert_rowid()))
    }

    /// Records an item found on both sides on a first run; nothing is copied.
    fn pair(&mut self, r: Option<&Rem>, l: Option<&Local>, id: Option<String>) {
        let (Some(r), Some(l)) = (r, l) else { return };
        let kind = ["file", "folder"][(r.r.kind == Kind::Folder) as usize];
        // a folder's etag is recorded at the end of a clean run, when all below it is synced
        let etag = (r.r.kind == Kind::File).then_some(&r.r.etag);
        let res = self.st.db.c().execute(
            "INSERT INTO nc_sync(integration_id, mapping_id, kind, remote_fileid, remote_path,
             remote_etag, remote_size, doc_id, doc_hash, doc_parent, doc_name, lineage, origin,
             status, seen_hash, seen_at, last_synced)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'nextcloud', 'ok', ?9, ?13, ?14)",
            params![self.int, self.map.id, kind, r.fileid, r.r.path, etag, r.r.size as i64, id,
                    l.hash, l.parent, l.name, lineage(base(&r.r.path)), now().as_secs() as i64,
                    now_rfc3339()],
        );
        match res {
            Ok(_) => self.rep.paired += 1,
            Err(e) => self.fail("pair", Some(&r.r.path), &e.to_string()),
        }
    }

    fn exec(&mut self, x: Option<DbRow>, path: Option<&str>, q: &str) {
        let res = x.map(|x| self.st.db.c().execute(q, [x.id]));
        if let Some(Err(e)) = res {
            self.fail("row", path, &e.to_string());
        }
    }

    fn log(&self, action: &str, path: Option<&str>, e: Option<&str>) {
        let res = ["ok", "error"][e.is_some() as usize];
        let r = self.st.db.c().execute(
            "INSERT INTO nc_sync_log(integration_id, mapping_id, run_id, at, action, path, result, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![self.int, self.map.id, self.run, now_rfc3339(), action, path, res, e],
        );
        if let Err(e) = r {
            tracing::warn!("nextcloud sync log: {e}");
        }
    }

    fn fail(&mut self, action: &str, path: Option<&str>, e: &str) {
        self.rep.failed += 1;
        self.log(action, path, Some(e));
    }

    /// An export cut short adopts the item at the path it was writing to if it has the size that
    /// was sent (a rendered notebook never pairs by size later); else the doc goes again.
    fn adopt(&mut self, mut x: DbRow, r: Option<&Rem>) {
        let r = r.filter(|r| r.r.kind == x.kind && (x.kind == Kind::Folder || r.r.size == x.size));
        let Some(r) = r else {
            return self.exec(Some(x), None, DROP);
        };
        remote_of(&mut x, r);
        x.row.status = Status::Ok;
        let res = self.put(&self.st.db.c(), &x);
        match res {
            Ok(_) => {
                self.rep.exported += 1;
                self.log("export", Some(&r.r.path), None)
            }
            Err(e) => self.fail("export", Some(&r.r.path), &e.to_string()),
        }
    }

    /// The intent to import `r`, before anything is stored: a `pending` row with the new doc's id,
    /// name and parent; for a new version in one transaction with `cur` superseded.
    fn intend(&mut self, cur: &mut DbRow, dirs: &mut Dirs, op: Op, r: &Rem) -> Option<DbRow> {
        let path = Some(r.r.path.as_str());
        let dir = r.r.path.rsplit_once('/').map_or("", |d| d.0);
        let Some(parent) = dirs.get(dir).cloned() else {
            self.fail("import", path, "its folder is not synced");
            return None;
        };
        let (mut new, mut name, mut sup) = (cur.clone(), stem(&r.r), cur.clone());
        let lin = lineage(base(&r.r.path));
        let old = (op == Op::ImportVersion).then(|| {
            // the old doc stays as it is and keeps tracking rmshelf only
            sup.row.status = Status::Superseded;
            (sup.fileid, sup.row.remote_path, sup.row.remote_etag) = (None, None, None);
            new = DbRow::default();
            name = version_name(&lin, Side::Nextcloud, r.modified);
            &sup
        });
        new.lineage = lin;
        new.row = Row {
            doc_id: Some(uuid()),
            doc_parent: Some(parent),
            doc_name: Some(name),
            status: Status::Pending,
            ..Default::default()
        };
        remote_of(&mut new, r);
        let mut c = self.st.db.c();
        let res = c.transaction().and_then(|tx| {
            old.map(|o| self.put(&tx, o)).transpose()?;
            new.id = Some(self.put(&tx, &new)?);
            tx.commit()
        });
        drop(c);
        if let Err(e) = res {
            self.fail("import", path, &e.to_string());
            return None;
        }
        *cur = sup;
        if let Some(d) = new.row.doc_id.clone().filter(|_| r.r.kind == Kind::Folder) {
            self.rdirs.insert(d.clone(), r.r.path.clone());
            dirs.insert(r.r.path.clone(), d);
        }
        Some(new)
    }

    /// Stores the doc of `pending` row `fin` and queues its commit; a failure leaves the row
    /// pending for the next run.
    async fn import(&mut self, dav: &Dav, mut fin: DbRow, r: &Rem, conflict: bool) {
        match self.fetch(dav, r, &fin.row).await {
            Ok((add, hash)) => {
                remote_of(&mut fin, r);
                fin.row.status = [Status::Ok, Status::Conflict][conflict as usize];
                (fin.row.doc_hash, fin.row.seen_hash) = (Some(hash.clone()), Some(hash));
                fin.row.seen_at = now().as_secs() as i64;
                self.steps.push((Edit::Add(add), fin, What::Import));
            }
            Err(e) => self.fail("import", Some(&r.r.path), &e),
        }
    }

    /// Writes doc `id` to Nextcloud as a new file (a folder: MKCOL), never over anything, and
    /// records what the server answered in the same step: the next run sees no change. A version
    /// goes beside the Nextcloud file `r` where it is now, else into the folder of the doc's
    /// parent; the row it takes over from then tracks Nextcloud only.
    async fn export(
        &mut self,
        dav: &Dav,
        cur: &mut DbRow,
        r: Option<&Rem>,
        (id, lo): (&str, &Lo),
        [version, conflict]: [bool; 2],
    ) {
        let (l, rel, src) = lo;
        let dir = match r {
            Some(r) => Some(r.r.path.rsplit_once('/').map_or("", |d| d.0).to_string()),
            None => self.rdirs.get(&l.parent).cloned(),
        };
        let Some(dir) = dir else {
            return self.fail("export", Some(rel), "its folder is not synced");
        };
        let first = cur.fileid.is_none();
        let mut body = match l.kind {
            Kind::Folder => Ok(None),
            Kind::File => self.body(id, src, true).await.map(Some),
        };
        if let (Err(Why::Undrawn(e)), true) = (&body, first) {
            // the original still goes, under its own name; the ink waits for the next edit
            self.log("export", Some(rel), Some(e));
            body = self.body(id, src, false).await.map(Some);
        }
        let body = match body {
            Ok(b) => b,
            // it would fail the same way every run: counted and logged, no failure
            Err(Why::Skip(e) | Why::Undrawn(e)) => {
                self.rep.skipped += 1;
                return self.log("export", Some(rel), Some(&e));
            }
            Err(Why::Fail(e)) => return self.fail("export", Some(rel), &e),
        };
        let ink = body.as_ref().is_some_and(|b| b.2);
        if ink && first {
            // written on before it reached Nextcloud: the original goes first, under its own name
            let orig = match self.body(id, src, false).await {
                Ok((x, b, _)) => (x, b),
                Err(Why::Skip(e) | Why::Undrawn(e)) => {
                    self.rep.skipped += 1;
                    return self.log("export", Some(rel), Some(&e));
                }
                Err(Why::Fail(e)) => return self.fail("export", Some(rel), &e),
            };
            let to = (dir.as_str(), safe(&l.name), [false, true]);
            if !self
                .send(dav, cur, r, to, Some(orig), (id, lo), conflict)
                .await
            {
                return;
            }
        }
        let stem = match version || ink {
            // the tablet's ink always goes as a version: the plain name stays the original's
            true => {
                let lin = match cur.lineage.as_str() {
                    "" => lineage(&l.name),
                    s => s.to_string(),
                };
                let v = version_name(&safe(&lin), Side::Rmshelf, now().as_secs() as i64);
                v.trim_end_matches(".pdf").into()
            }
            false => safe(&l.name),
        };
        // after the original, `r` is no longer where the doc is on Nextcloud
        let r = r.filter(|_| !(ink && first));
        let to = (dir.as_str(), stem, [version || (ink && first), false]);
        let body = body.map(|(x, b, _)| (x, b));
        self.send(dav, cur, r, to, body, (id, lo), conflict).await;
    }

    /// Writes `body` (`None`: a folder) for doc `id` into Nextcloud folder `dir` as `stem`, and
    /// makes the row of the result `cur`. `version`: `cur`'s Nextcloud file stays, its row now
    /// tracks Nextcloud only. `part`: only the original of an inked doc, so the row records no
    /// hash of this edit and the ink is still sent if the run stops before it. `false`: it failed
    /// (counted and logged).
    #[allow(clippy::too_many_arguments)]
    async fn send(
        &mut self,
        dav: &Dav,
        cur: &mut DbRow,
        r: Option<&Rem>,
        (dir, stem, [version, part]): (&str, String, [bool; 2]),
        body: Option<(&str, Bytes)>,
        (id, (l, rel, _)): (&str, &Lo),
        conflict: bool,
    ) -> bool {
        let lin = match cur.lineage.as_str() {
            "" => lineage(&l.name),
            s => s.to_string(),
        };
        let now = now().as_secs() as i64;
        let mut old = None;
        let mut new = match version && cur.fileid.is_some() {
            true => {
                // the Nextcloud file stays as it is; its etag stays too, so an edit there that
                // was not imported is still seen
                let mut sup = cur.clone();
                sup.row = Row {
                    remote_path: r.map(|r| r.r.path.clone()).or(sup.row.remote_path),
                    remote_etag: sup.row.remote_etag,
                    status: Status::Superseded,
                    ..Default::default()
                };
                old = Some(sup);
                DbRow::default()
            }
            false => cur.clone(),
        };
        let size = body.as_ref().map_or(0, |b| b.1.len() as u64);
        (new.kind, new.fileid, new.size, new.lineage) = (l.kind, None, size, lin);
        new.ours |= new.id.is_none();
        (new.row.remote_path, new.row.remote_etag) = (None, None);
        (new.row.doc_id, new.row.doc_name) = (Some(id.into()), Some(l.name.clone()));
        new.row.doc_parent = Some(l.parent.clone());
        let h = Some(l.hash.clone());
        // a part: changed (no doc hash) and settled long ago (it was exported), so it goes again
        (new.row.doc_hash, new.row.seen_hash, new.row.seen_at) = match part {
            true => (None, h, 0),
            false => (h.clone(), h, now),
        };
        // the intent, before the upload: a crash after it finds the file by this row (`adopt`)
        new.row.status = Status::Pending;
        let res = self.st.db.c().transaction().and_then(|tx| {
            old.as_ref().map(|o| self.put(&tx, o)).transpose()?;
            new.id = Some(self.put(&tx, &new)?);
            tx.commit()
        });
        if let Err(e) = res {
            self.fail("export", Some(rel), &e.to_string());
            return false;
        }
        let (path, fileid, etag, _) = match self.create(dav, dir, &stem, body, new.id).await {
            Ok(x) => x,
            Err(e) => {
                // the rows as they were: the doc is exported again next run
                let res = self.st.db.c().transaction().and_then(|tx| {
                    if new.id != cur.id {
                        tx.execute(DROP, [new.id])?;
                    }
                    cur.id.map(|_| self.put(&tx, cur)).transpose()?;
                    tx.commit()
                });
                let e = res.err().map_or(e.clone(), |re| format!("{e}; {re}"));
                self.fail("export", Some(rel), &e);
                return false;
            }
        };
        (new.fileid, new.row.remote_path, new.row.remote_etag) =
            (Some(fileid), Some(path.clone()), etag);
        new.row.status = [Status::Ok, Status::Conflict][conflict as usize];
        let res = self.put(&self.st.db.c(), &new);
        if let Err(e) = res {
            // still pending with this path: adopted next run
            self.fail("export", Some(&path), &e.to_string());
            return false;
        }
        if l.kind == Kind::Folder {
            self.rdirs.insert(id.into(), path.clone());
        }
        *cur = new;
        self.rep.exported += 1;
        self.log("export", Some(&path), None);
        true
    }

    /// What an export writes, with its extension: the PDF/EPUB as stored, a notebook rendered.
    /// `draw`: one with the tablet's ink is a PDF (`true`): a PDF with the ink drawn on; an EPUB
    /// only its inked pages on blank paper (`ui_api::epub_ink_pdf`).
    async fn body<'s>(
        &self,
        id: &str,
        src: &'s Src,
        draw: bool,
    ) -> Result<(&'s str, Bytes, bool), Why> {
        let (st, uid) = (self.st, self.uid);
        let cap = max_upload_mb().saturating_mul(1 << 20);
        // blobs::read and the renderers log the details
        let gone = |r: axum::response::Response| {
            Why::Fail(format!("the document could not be read ({})", r.status()))
        };
        let (ext, b, ink) = match src.ext.as_deref() {
            Some(x) => {
                let dot = format!(".{x}");
                let f = src.files.iter().find(|f| f.name.ends_with(&dot));
                let f = f.ok_or_else(|| Why::Fail("the document has no file".into()))?;
                if f.size > cap {
                    return Err(Why::Skip(BIG.into()));
                }
                // never written on: no page file read at all
                let rm = draw && src.files.iter().any(|f| f.name.ends_with(".rm"));
                let ink = match (x, rm) {
                    (_, false) => Ok(None),
                    ("pdf", _) => {
                        let (ix, fs) = (&src.index, &src.files);
                        ui_api::annotated_pdf(st, uid, id, ix, fs, f, false).await
                    }
                    _ => ui_api::epub_ink_pdf(st, uid, id, &src.files).await,
                };
                match ink {
                    Ok(Some(b)) => ("pdf", b.into(), true),
                    Ok(None) => (x, blobs::read(st, uid, &f.hash).await.map_err(gone)?, false),
                    Err(e) if e.retry => return Err(Why::Fail(e.why)),
                    Err(e) => return Err(Why::Undrawn(e.why)),
                }
            }
            None => {
                let b = ui_api::notebook_pdf(st, uid, id, &src.index, &src.files, None, false);
                let b = b.await.map_err(gone)?;
                ("pdf", b.ok_or(Why::Skip(NO_PAGES.into()))?.into(), false)
            }
        };
        match b.len() as u64 > cap {
            true => Err(Why::Skip(BIG.into())),
            false => Ok((ext, b, ink)),
        }
    }

    /// Creates `stem` (with a body `stem.ext`, else a folder) in Nextcloud folder `dir` under the
    /// first free name, ` (2)` and up: its path, fileid, etag (files only) and size. Each name is
    /// written to the `pending` row `intent` before it is tried.
    async fn create(
        &self,
        dav: &Dav,
        dir: &str,
        stem: &str,
        body: Option<(&str, Bytes)>,
        intent: Option<i64>,
    ) -> Result<(String, String, Option<String>, u64), String> {
        for n in 1..100 {
            let name = match n {
                1 => stem.to_string(),
                _ => format!("{stem} ({n})"),
            };
            let name = body
                .as_ref()
                .map_or(name.clone(), |b| format!("{name}.{}", b.0));
            let p = if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            };
            let full = format!("{}/{p}", self.map.remote_path);
            if let Some(id) = intent {
                let q = "UPDATE nc_sync SET remote_path = ?1 WHERE id = ?2";
                self.st.db.c().execute(q, params![p, id]).map_err(err)?;
            }
            let res = match &body {
                Some((_, b)) => {
                    dav.put(&full, Put::New, b.len() as u64, b.clone().into())
                        .await
                }
                None => dav.mkcol(&full).await.map(|_| Default::default()),
            };
            let w = match res {
                // the name is taken: never written over
                Err(DavError::Precondition) => continue,
                Err(DavError::Status(405)) if body.is_none() => continue,
                r => r.map_err(err)?,
            };
            // OC-FileId is the zero-padded id plus the instance id; listings carry the number
            let num = w.fileid.as_deref().and_then(|f| {
                let d: String = f.chars().take_while(char::is_ascii_digit).collect();
                d.parse::<u64>().ok()
            });
            let (fileid, etag) = match (num, w.etag) {
                (Some(n), e) if body.is_none() || e.is_some() => (n.to_string(), e),
                _ => {
                    let e = dav.list(&full, 0).await.map_err(err)?.into_iter().next();
                    let e = e.and_then(|e| Some((e.fileid?, e.etag)));
                    e.ok_or_else(|| "Nextcloud did not report the new file".to_string())?
                }
            };
            // a folder's etag is recorded at the end of a clean run
            let etag = etag.filter(|_| body.is_some());
            return Ok((p, fileid, etag, body.map_or(0, |b| b.1.len() as u64)));
        }
        Err("too many files with this name".into())
    }

    /// Finalizes the row of an edit that is in the library.
    fn done(&mut self, x: &DbRow, what: What) {
        let (res, path) = (self.put(&self.st.db.c(), x), x.row.remote_path.as_deref());
        if let Err(e) = res {
            return self.fail(what.as_str(), path, &e.to_string());
        }
        *match what {
            What::Import => &mut self.rep.imported,
            What::Move => &mut self.rep.moved,
            What::Trash => &mut self.rep.trashed,
            What::Path => return,
        } += 1;
        self.log(what.as_str(), path, None);
    }

    /// GET → temp file → blob store → the doc (or folder) of row `x`, and its content hash.
    async fn fetch(&self, dav: &Dav, rem: &Rem, x: &Row) -> Result<(Entry, String), String> {
        let (st, uid) = (self.st, self.uid);
        let [id, name, parent] = [&x.doc_id, &x.doc_name, &x.doc_parent].map(|v| v.as_deref());
        let [id, name, parent] = [id, name, parent].map(|v| v.unwrap_or_default());
        if rem.r.kind == Kind::Folder {
            let meta = sync::metadata(name, "CollectionType", parent);
            let e = sync::file_entry(st, uid, &format!("{id}.metadata"), meta).await;
            let doc = sync::write_doc(st, uid, id, vec![e.map_err(err)?]).await;
            return Ok((doc.map_err(err)?, String::new()));
        }
        let cap = max_upload_mb().saturating_mul(1 << 20);
        let full = format!("{}/{}", self.map.remote_path, rem.r.path);
        let (len, mut body) = dav.get(&full).await.map_err(err)?;
        if len.unwrap_or(rem.r.size) > cap {
            return Err(BIG.into());
        }
        let tmp = TmpFile(blobs::tmp(st).map_err(err)?);
        let mut f = tokio::fs::File::create(&tmp.0).await.map_err(err)?;
        let (mut h, mut n) = (Sha256::new(), 0u64);
        while let Some(c) = body.next().await {
            let c = c.map_err(err)?;
            n += c.len() as u64;
            if n > cap {
                return Err(BIG.into());
            }
            h.update(&c);
            f.write_all(&c).await.map_err(err)?;
        }
        // it becomes the stored blob
        f.sync_all().await.map_err(err)?;
        let hash = hex::encode(h.finalize());
        let put = blobs::put_file(st, uid, &hash, &tmp.0, n).await;
        put.map_err(err)?;
        let ext = base(&rem.r.path).rsplit_once('.').map_or("", |x| x.1);
        let ext = ext.to_ascii_lowercase();
        let payload = Entry {
            hash,
            typ: "0".into(),
            name: format!("{id}.{ext}"),
            subfiles: 0,
            size: n,
        };
        let ch = content_hash(std::slice::from_ref(&payload));
        let doc = sync::new_doc(st, uid, id, name, &ext, payload, parent).await;
        Ok((doc.map_err(err)?, ch))
    }

    /// Applies the waiting edits in one root commit, then finalizes their rows. Each CAS attempt
    /// checks again: a doc already there is done (redo), one whose doc or folder is gone waits.
    async fn commit(&mut self) {
        let steps = std::mem::take(&mut self.steps);
        // only redone moves: no empty commit, no SyncComplete
        if steps.iter().all(|s| matches!(s.0, Edit::Keep)) {
            return steps.iter().for_each(|s| self.done(&s.1, s.2));
        }
        let ok = std::sync::Mutex::new(vec![]);
        let (st, uid, steps_r, ok_r) = (self.st, self.uid, &steps, &ok);
        let parents = &self.parents;
        let r = sync::commit(st, uid, &self.run, |mut es| async move {
            let mut names: HashSet<String> = es.iter().map(|e| e.name.clone()).collect();
            names.extend([String::new(), "trash".into()]);
            let (mut failed, mut res, mut up) = (HashSet::new(), vec![], parents.clone());
            const GONE: &str = "it or its folder is no longer in the library";
            for (edit, x, _) in steps_r {
                let done = match edit {
                    Edit::Add(d) if names.contains(&d.name) => Ok(()),
                    Edit::Add(d) => {
                        let fits = names.contains(x.row.doc_parent.as_deref().unwrap_or(""));
                        if fits {
                            names.insert(d.name.clone());
                            es.push(d.clone());
                        }
                        fits.then_some(()).ok_or(GONE)
                    }
                    Edit::Move(id, p, name) => match es.iter().position(|e| e.name == *id) {
                        // never into itself, below itself or into a folder in the trash
                        Some(_)
                            if p != "trash"
                                && ancestors(&up, p).any(|a| a == id || a == "trash") =>
                        {
                            Err("the target folder is inside it or in the trash")
                        }
                        Some(i) if names.contains(p) => {
                            match sync::retarget(st, uid, &es[i], name.as_deref(), p).await {
                                Ok(e) => {
                                    es[i] = e;
                                    up.insert(id.clone(), p.clone());
                                    Ok(())
                                }
                                Err(_) => Err("its metadata could not be rewritten"),
                            }
                        }
                        _ => Err(GONE),
                    },
                    Edit::Along(f) => (!failed.contains(f)).then_some(()).ok_or(GONE),
                    Edit::Keep => Ok(()),
                };
                if done.is_err() {
                    failed.extend(x.row.doc_id.clone());
                }
                res.push(done);
            }
            *ok_r.lock().unwrap_or_else(|e| e.into_inner()) = res;
            Ok(es)
        })
        .await;
        let ok = ok.into_inner().unwrap_or_else(|e| e.into_inner());
        let none = std::iter::repeat(&Err("the library could not be saved"));
        for (s, ok) in steps.iter().zip(ok.iter().chain(none)) {
            let (path, what) = (s.1.row.remote_path.as_deref(), s.2);
            let ok = r
                .as_ref()
                .map_err(|_| "the library could not be saved")
                .and(*ok);
            match ok {
                Ok(()) => self.done(&s.1, what),
                Err(e) => {
                    // what is in it moves to the trash on its own, in a later batch
                    s.1.row.doc_id.as_ref().map(|d| self.trashing.remove(d));
                    self.fail(what.as_str(), path, e);
                }
            }
        }
    }

    /// The mapped folder, listed level by level, and its folders' `(fileid, etag)`. A folder whose
    /// path and etag match its row is not listed again (its etag changes with anything below it):
    /// its rows stand in. A listing error or a tree deeper than `MAX_DEPTH` fails the run: a
    /// partial scan would read as deletes.
    async fn remote(
        &self,
        dav: &Dav,
        rows: &[DbRow],
    ) -> Result<(Vec<Rem>, Vec<(String, String)>), String> {
        let root = self.map.remote_path.as_str();
        let (mut out, mut level) = (vec![], vec![root.to_string()]);
        let (mut kept, mut dirs) = (HashSet::new(), vec![]);
        let by_id: HashMap<&str, &DbRow> = rows
            .iter()
            .filter_map(|x| Some((x.fileid.as_deref()?, x)))
            .collect();
        for depth in 0..=MAX_DEPTH {
            for d in std::mem::take(&mut level) {
                if depth == MAX_DEPTH {
                    return Err(format!("folders nested deeper than {MAX_DEPTH} levels"));
                }
                for e in dav.list(&d, 1).await.map_err(err)? {
                    let rel = e.path.strip_prefix(root).unwrap_or("");
                    let rel = rel.trim_start_matches('/').to_string();
                    let (Some(fileid), Some(etag)) = (e.fileid, e.etag) else {
                        continue;
                    };
                    if e.path == d || base(&rel).starts_with('.') {
                        continue;
                    }
                    if e.dir {
                        let x = by_id.get(fileid.as_str());
                        let same = x.is_some_and(|x| {
                            x.row.remote_path.as_ref() == Some(&rel)
                                && x.row.remote_etag.as_ref() == Some(&etag)
                        });
                        if same {
                            kept.insert(rel.clone());
                        } else {
                            level.push(e.path);
                        }
                        dirs.push((fileid.clone(), etag.clone()));
                    }
                    let kind = if e.dir { Kind::Folder } else { Kind::File };
                    let r = Remote {
                        kind,
                        path: rel,
                        etag,
                        size: e.size,
                    };
                    // only names a new version; a missing date names it after the run
                    let modified = e.modified.unwrap_or_else(|| now().as_secs() as i64);
                    out.push(Rem {
                        r,
                        fileid,
                        modified,
                    });
                }
            }
        }
        let under = |p: &str| p.match_indices('/').any(|(i, _)| kept.contains(&p[..i]));
        // a trashed row's file was gone when last seen
        let live = rows
            .iter()
            .filter(|x| x.fileid.is_some() && x.row.status != Status::Trashed);
        for x in live.filter(|x| x.row.remote_path.as_deref().is_some_and(under)) {
            let (path, etag) = (x.row.remote_path.clone(), x.row.remote_etag.clone());
            let [path, etag, fileid] =
                [path, etag, x.fileid.clone()].map(Option::unwrap_or_default);
            let r = Remote {
                kind: x.kind,
                path,
                etag,
                size: x.size,
            };
            out.push(Rem {
                r,
                fileid,
                modified: 0,
            });
        }
        Ok((out, dirs))
    }

    /// Live docs below the mapped folder by id, with their path there (`.pdf`/`.epub` on files),
    /// and every doc in the library. A doc in the trash or moved out counts as gone.
    async fn local(&self) -> Result<(HashMap<String, Lo>, Docs), String> {
        let (st, uid, top) = (self.st, self.uid, self.map.rm_folder.as_str());
        let lib = |_| "could not read the library".to_string();
        let all: Docs = sync::docs(st, uid)
            .await
            .map_err(lib)?
            .into_iter()
            .map(|d| (d.id.clone(), d))
            .collect();
        let path = |d: &DocInfo, top: &str| {
            let (mut parts, mut p) = (vec![d.name.clone()], d.parent.as_str());
            for _ in 0..64 {
                if p == top {
                    parts.reverse();
                    return Some(parts.join("/"));
                }
                let f = all.get(p).filter(|f| f.folder && !f.deleted)?;
                parts.push(f.name.clone());
                p = &f.parent;
            }
            None
        };
        let live = |f: &DocInfo| f.folder && !f.deleted && path(f, "").is_some();
        if !top.is_empty() && !all.get(top).is_some_and(live) {
            return Err("the rmshelf folder is missing or in the trash".into());
        }
        let mut out = HashMap::new();
        for e in sync::root_entries(st, uid).await.map_err(lib)?.0 {
            let Some(d) = all.get(&e.name).filter(|d| !d.deleted) else {
                continue;
            };
            let Some(mut rel) = path(d, top) else {
                continue;
            };
            let b = blobs::read(st, uid, &e.hash).await;
            let files = sync::parse(&b.map_err(|_| "could not read a document")?)?;
            let ext = format!(".{}", d.typ);
            let payload = files.iter().find(|f| !d.folder && f.name.ends_with(&ext));
            if payload.is_some() {
                rel += &ext;
            }
            let l = Local {
                kind: if d.folder { Kind::Folder } else { Kind::File },
                hash: if d.folder {
                    String::new()
                } else {
                    content_hash(&files)
                },
                parent: d.parent.clone(),
                name: d.name.clone(),
                size: payload.map_or(0, |f| f.size),
                modified: d.modified_ms / 1000,
            };
            let ext = payload.map(|_| d.typ.clone());
            let index = e.hash;
            out.insert(d.id.clone(), (l, rel, Src { index, files, ext }));
        }
        Ok((out, all))
    }
}
