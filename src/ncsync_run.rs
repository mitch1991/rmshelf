//! One sync run of one Nextcloud mapping: scan both sides, pair items with their `nc_sync` rows
//! (Nextcloud by fileid, rmshelf by doc id) and `decide`. This part applies what needs no file
//! transfer: first-run pairs, dropped and unheld rows, the debounce clock. Ops on either side are
//! counted until their executors land (rmshelf side PR5b, Nextcloud side PR6).
use crate::integrations::nextcloud::{Cfg, Mapping};
use crate::ncsync::*;
use crate::sync::{self, DocInfo, Entry};
use crate::util::*;
use crate::webdav::Dav;
use crate::{blobs, St};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const MAX_DEPTH: usize = 16;

#[derive(Default, Debug, PartialEq, serde::Serialize)]
pub struct Report {
    pub paired: u32,
    pub skipped: u32,
    pub waiting: u32,
    /// Import, version, move and trash ops for rmshelf, and `pending` rows to reconcile.
    pub to_rmshelf: u32,
    pub to_nextcloud: u32,
    pub failed: u32,
}

/// An `nc_sync` row: the decision's view plus what only the run needs.
#[derive(Clone, Default)]
struct DbRow {
    id: i64,
    fileid: Option<String>,
    row: Row,
}

/// A Nextcloud item; `path` in `r` is relative to the mapped folder.
#[derive(Clone)]
struct Rem {
    r: Remote,
    fileid: String,
}

/// A row (if any), the Nextcloud item and the doc id it is decided on.
type Item<'a> = (Option<DbRow>, Option<&'a Rem>, Option<String>);

struct Run<'a> {
    st: &'a St,
    uid: &'a str,
    int: &'a str,
    map: &'a Mapping,
    rep: Report,
}

const STATUS: [(Status, &str); 6] = [
    (Status::Ok, "ok"),
    (Status::Pending, "pending"),
    (Status::Superseded, "superseded"),
    (Status::Trashed, "trashed"),
    (Status::Conflict, "conflict"),
    (Status::Held, "held"),
];

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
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
/// (sign-in, listing or library failure); per-item failures are counted instead.
#[allow(dead_code)] // the scheduler (PR9) calls it; tests do now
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
        rep,
    };
    run.go(cfg).await?;
    Ok(run.rep)
}

impl Run<'_> {
    async fn go(&mut self, cfg: &Cfg) -> Result<(), String> {
        let dav = Dav::new(&cfg.url, &cfg.user_id, &cfg.app_password).map_err(err)?;
        let mut rows = self.rows().map_err(err)?;
        let rems = self.remote(&dav).await?;
        let locs = self.local().await?;
        let now = now().as_secs() as i64;
        // the trash bin only matters for Nextcloud deletes, which the export executor checks
        let cx = Ctx {
            cfg: &cfg.sync,
            now,
            trash_ok: false,
        };
        let mut items: Vec<Item> = vec![];
        let (mut seen_r, mut seen_l) = (HashSet::new(), HashSet::new());
        for x in rows.iter_mut() {
            let r = rems.iter().find(|r| x.fileid.as_ref() == Some(&r.fileid));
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
        for (x, r, l) in items {
            let lo = l.as_ref().map(|d| &locs[d].0);
            let path = r.map(|r| r.r.path.as_str());
            match decide(x.as_ref().map(|x| &x.row), r.map(|r| &r.r), lo, &cx) {
                Action::None => {}
                Action::Wait => self.rep.waiting += 1,
                Action::Skip => self.rep.skipped += 1,
                Action::Pair => self.pair(r, lo, l),
                Action::Drop => self.exec(x, path, "DELETE FROM nc_sync WHERE id = ?1"),
                Action::Unhold => {
                    self.exec(x, path, "UPDATE nc_sync SET status = 'ok' WHERE id = ?1")
                }
                Action::Reconcile => self.rep.to_rmshelf += 1,
                Action::Apply { ops, .. } => {
                    let to_rm = |o: &&Op| {
                        matches!(
                            o,
                            Op::Import | Op::ImportVersion | Op::MoveLocal | Op::TrashLocal
                        )
                    };
                    let n = ops.iter().filter(to_rm).count() as u32;
                    self.rep.to_rmshelf += n;
                    self.rep.to_nextcloud += ops.len() as u32 - n;
                }
            }
        }
        Ok(())
    }

    fn rows(&self) -> rusqlite::Result<Vec<DbRow>> {
        let c = self.st.db.c();
        let mut s = c.prepare(
            "SELECT id, remote_fileid, remote_path, remote_etag, doc_id, doc_hash, doc_parent,
             doc_name, status, seen_hash, seen_at
             FROM nc_sync WHERE integration_id = ?1 AND mapping_id = ?2",
        )?;
        let q = s.query_map([self.int, &self.map.id], |x| {
            let status: String = x.get(8)?;
            Ok(DbRow {
                id: x.get(0)?,
                fileid: x.get(1)?,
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

    /// Per-item failures go to the run log with the executor (PR5b); here they are only counted.
    fn fail(&mut self, action: &str, path: Option<&str>, e: &str) {
        self.rep.failed += 1;
        tracing::warn!("nextcloud sync {action} {path:?}: {e}");
    }

    /// The mapped folder, listed level by level. A listing error or a tree deeper than
    /// `MAX_DEPTH` fails the run: a partial scan would read as deletes.
    async fn remote(&self, dav: &Dav) -> Result<Vec<Rem>, String> {
        let root = self.map.remote_path.as_str();
        let (mut out, mut level) = (vec![], vec![root.to_string()]);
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
                        level.push(e.path);
                    }
                    let kind = if e.dir { Kind::Folder } else { Kind::File };
                    let r = Remote {
                        kind,
                        path: rel,
                        etag,
                        size: e.size,
                    };
                    out.push(Rem { r, fileid });
                }
            }
        }
        Ok(out)
    }

    /// Live docs below the mapped folder by id, with their path there (`.pdf`/`.epub` on files).
    /// A doc in the trash or moved out counts as gone.
    async fn local(&self) -> Result<HashMap<String, (Local, String)>, String> {
        let (st, uid, top) = (self.st, self.uid, self.map.rm_folder.as_str());
        let lib = |_| "could not read the library".to_string();
        let all: HashMap<String, DocInfo> = sync::docs(st, uid)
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
            out.insert(d.id.clone(), (l, rel));
        }
        Ok(out)
    }
}
