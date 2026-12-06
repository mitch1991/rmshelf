//! Runs the Nextcloud syncs: a background tick picks the due mappings, one run per integration
//! at a time (a manual run takes the same lock). A failed run is retried later and later
//! (`backoff`); a paused or `off` integration is left alone.
use crate::integrations::nextcloud::{Cfg, Mapping};
use crate::ncsync::Direction;
use crate::ncsync_run::run_once;
use crate::util::now;
use crate::{audit, St};
use rusqlite::{params, OptionalExtension};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

const TICK: Duration = Duration::from_secs(30);
const MAX_BACKOFF: u64 = 6 * 3600;

/// Integrations with a run in progress.
static RUNNING: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// The right to run one integration; released on drop, also when the run panics.
pub struct Guard(String);

impl Drop for Guard {
    fn drop(&mut self) {
        RUNNING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

pub fn try_lock(int: &str) -> Option<Guard> {
    let mut s = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    s.insert(int.into()).then(|| Guard(int.into()))
}

/// Seconds until the next run: the interval, doubled per failure in a row, but never more than
/// 6 hours (an interval longer than that is kept).
pub fn backoff(interval_min: u32, failures: u32) -> u64 {
    let base = u64::from(interval_min) * 60;
    let doubled = base.saturating_mul(1 << failures.min(20));
    doubled.min(MAX_BACKOFF.max(base))
}

pub fn spawn(st: St) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(TICK);
        loop {
            t.tick().await;
            tick(&st);
        }
    });
}

/// Starts a run of the due mappings of each integration that is not running already.
pub fn tick(st: &St) -> Vec<JoinHandle<()>> {
    let list = match nextcloud(st) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("nextcloud sync: cannot list integrations: {e}");
            return vec![];
        }
    };
    let t = now().as_secs() as i64;
    let mut handles = vec![];
    for (int, uid, cfg) in list {
        if cfg.sync.paused || cfg.sync.direction == Direction::Off {
            continue;
        }
        let due = due(st, &int, &cfg, t);
        let Some(guard) = (!due.is_empty()).then(|| try_lock(&int)).flatten() else {
            continue;
        };
        let st = st.clone();
        handles.push(tokio::spawn(async move {
            let _guard = guard;
            run_mappings(&st, &uid, &int, &cfg, &due, "scheduler").await;
        }));
    }
    handles
}

fn nextcloud(st: &St) -> rusqlite::Result<Vec<(String, String, Cfg)>> {
    let c = st.db.c();
    let q = "SELECT id, user_id, config FROM integrations WHERE provider = 'nextcloud'";
    let mut s = c.prepare(q)?;
    let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?)))?;
    let mut v = vec![];
    for r in rows {
        let (id, uid, cfg): (String, String, String) = r?;
        match serde_json::from_str(&cfg) {
            Ok(c) => v.push((id, uid, c)),
            Err(e) => tracing::warn!("integration {id}: unreadable nextcloud config: {e}"),
        }
    }
    Ok(v)
}

/// Ids of the mappings whose next run is due at `t` (unix seconds); one never run is.
fn due(st: &St, int: &str, cfg: &Cfg, t: i64) -> Vec<String> {
    let c = st.db.c();
    let q = "SELECT next_due FROM nc_sync_runs WHERE integration_id = ?1 AND mapping_id = ?2";
    let mut v = vec![];
    for m in &cfg.mappings {
        match c
            .query_row(q, [int, &m.id], |r| r.get::<_, i64>(0))
            .optional()
        {
            Ok(d) if d.unwrap_or(0) <= t => v.push(m.id.clone()),
            Ok(_) => {}
            Err(e) => tracing::warn!("nextcloud sync: next run of {int}: {e}"),
        }
    }
    v
}

/// Runs the mappings `ids` one after the other; the caller holds the integration's lock.
async fn run_mappings(st: &St, uid: &str, int: &str, cfg: &Cfg, ids: &[String], ip: &str) {
    for m in cfg.mappings.iter().filter(|m| ids.contains(&m.id)) {
        run_mapping(st, uid, int, cfg, m, ip).await;
    }
}

async fn run_mapping(st: &St, uid: &str, int: &str, cfg: &Cfg, m: &Mapping, ip: &str) {
    let res = run_once(st, uid, int, cfg, m).await;
    let failed = res.as_ref().map_or(true, |r| r.failed > 0);
    if let Ok(r) = &res {
        if r.trashed + r.moved + r.held > 0 {
            // counts only: no paths, no names, nothing a server sent
            let d = format!(
                "integration {int} mapping {}: moved {}, trashed {}, held {}",
                m.id, r.moved, r.trashed, r.held
            );
            audit::log(&st.db, uid, ip, "integration.sync", &d);
        }
    }
    let q = "SELECT failures FROM nc_sync_runs WHERE integration_id = ?1 AND mapping_id = ?2";
    let c = st.db.c();
    let prev = c.query_row(q, [int, &m.id], |r| r.get::<_, u32>(0));
    let failures = if failed { prev.unwrap_or(0) + 1 } else { 0 };
    let next = now().as_secs() + backoff(cfg.sync.interval_min, failures);
    let q = "UPDATE nc_sync_runs SET failures = ?1, next_due = ?2
             WHERE integration_id = ?3 AND mapping_id = ?4";
    if let Err(e) = c.execute(q, params![failures, next as i64, int, m.id]) {
        tracing::warn!("nextcloud sync: next run of {int}: {e}");
    }
}
