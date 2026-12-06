//! Web API of the Nextcloud sync (docs/UI_API.md "Nextcloud sync"): status, run now, pause and
//! resume, conflicts and the run history. Owner-only like the rest of an integration; changing a
//! setting needs an admin, as the CRUD does.
use super::nextcloud::Cfg;
use super::{ip, one, NEXTCLOUD, R};
use crate::auth::WebUser;
use crate::ncsync::Direction;
use crate::ncsync_sched::{run_mappings, running, try_lock};
use crate::util::*;
use crate::{audit, St};
use axum::extract::{ConnectInfo, Path as P, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

pub fn routes() -> Router<St> {
    let p = "/ui/api/integrations/{id}/sync";
    Router::new()
        .route(p, get(status))
        .route(&format!("{p}/now"), post(now_))
        .route(&format!("{p}/pause"), post(pause))
        .route(&format!("{p}/resume"), post(resume))
        .route(&format!("{p}/conflicts"), get(conflicts))
        .route(&format!("{p}/conflicts/{{rowid}}/dismiss"), post(dismiss))
        .route(&format!("{p}/history"), get(history))
}

/// The user's Nextcloud integration (404 for anyone else's).
fn load(st: &St, uid: &str, id: &str) -> R<(super::Integ, Cfg)> {
    let i = one(st, uid, id)?;
    if i.provider != NEXTCLOUD {
        return Err(err_json(400, "Sync is only available for Nextcloud."));
    }
    let c = serde_json::from_value(i.cfg.clone()).map_err(e500)?;
    Ok((i, c))
}

async fn status(State(st): State<St>, w: WebUser, P(id): P<String>) -> R {
    let (_, cfg) = load(&st, &w.uid, &id)?;
    let c = st.db.c();
    // one row per mapping, also before its first run, so every key is always there
    let q = "SELECT r.last_run, coalesce(r.counts, '{}'), r.last_error, coalesce(r.failures, 0),
               r.next_due, r.trash_ok, (SELECT count(*) FROM nc_sync WHERE integration_id = ?1
               AND mapping_id = ?2 AND status = 'held')
             FROM (SELECT 1) LEFT JOIN nc_sync_runs r ON r.integration_id = ?1 AND r.mapping_id = ?2";
    let mut maps = vec![];
    for m in &cfg.mappings {
        let mut v = c
            .query_row(q, [&id, &m.id], |r| {
                let counts: String = r.get(1)?;
                Ok(json!({"lastRun": r.get::<_, Option<String>>(0)?,
                    "counts": serde_json::from_str::<Value>(&counts).unwrap_or_default(),
                    "lastError": r.get::<_, Option<String>>(2)?, "failures": r.get::<_, i64>(3)?,
                    "nextDue": r.get::<_, Option<i64>>(4)?, "trashOk": r.get::<_, Option<bool>>(5)?,
                    "held": r.get::<_, i64>(6)?}))
            })
            .map_err(e500)?;
        v["id"] = json!(m.id);
        v["remotePath"] = json!(m.remote_path);
        v["rmFolder"] = json!(m.rm_folder);
        maps.push(v);
    }
    let settings = serde_json::to_value(&cfg.sync).map_err(e500)?;
    let v = json!({"settings": settings, "running": running(&id), "mappings": maps});
    Ok(Json(v).into_response())
}

/// Starts a run of every mapping in the background; one already running is a 409.
async fn now_(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P(id): P<String>,
) -> R {
    let (_, cfg) = load(&st, &w.uid, &id)?;
    if cfg.sync.direction == Direction::Off {
        return Err(err_json(400, "Sync is off for this integration."));
    }
    // pause is the admin's stop: a manual run would move and trash past it
    if cfg.sync.paused {
        return Err(err_json(409, "Sync is paused for this integration."));
    }
    let Some(guard) = try_lock(&id) else {
        return Err(err_json(409, "A sync is already running."));
    };
    let (uid, ip) = (w.uid.clone(), ip(peer, &h));
    let ids: Vec<String> = cfg.mappings.iter().map(|m| m.id.clone()).collect();
    tokio::spawn(async move {
        let _guard = guard;
        run_mappings(&st, &uid, &id, &cfg, &ids, &ip, "manual").await;
    });
    Ok(empty(202))
}

async fn pause(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P(id): P<String>,
) -> R {
    set_paused(st, w, peer, h, id, true)
}

async fn resume(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P(id): P<String>,
) -> R {
    set_paused(st, w, peer, h, id, false)
}

fn set_paused(st: St, w: WebUser, peer: SocketAddr, h: HeaderMap, id: String, on: bool) -> R {
    if !w.is_admin {
        return Err(err_json(403, "Only an admin can change the sync settings."));
    }
    let (i, _) = load(&st, &w.uid, &id)?;
    // only the flag: a whole-config rewrite through Cfg would drop keys it does not know
    let q = "UPDATE integrations SET config = json_set(config, '$.paused', json(?1))
             WHERE id = ?2 AND user_id = ?3";
    let n = st
        .db
        .c()
        .execute(q, params![on.to_string(), id, w.uid])
        .map_err(e500)?;
    if n == 0 {
        return Err(err_json(404, "not found"));
    }
    let event = ["integration.sync.resumed", "integration.sync.paused"][on as usize];
    audit::log(&st.db, &w.uid, &ip(peer, &h), event, &i.label());
    Ok(Json(json!({ "paused": on })).into_response())
}

async fn conflicts(State(st): State<St>, w: WebUser, P(id): P<String>) -> R {
    load(&st, &w.uid, &id)?;
    let c = st.db.c();
    let mut s = c
        .prepare(
            "SELECT id, mapping_id, remote_path, doc_id, doc_name, last_synced FROM nc_sync
             WHERE integration_id = ?1 AND status = 'conflict' ORDER BY id",
        )
        .map_err(e500)?;
    let v: rusqlite::Result<Vec<Value>> = s
        .query_map([&id], |r| {
            Ok(
                json!({"rowid": r.get::<_, i64>(0)?, "mapping": r.get::<_, String>(1)?,
                "path": r.get::<_, Option<String>>(2)?, "docId": r.get::<_, Option<String>>(3)?,
                "docName": r.get::<_, Option<String>>(4)?, "lastSynced": r.get::<_, String>(5)?}),
            )
        })
        .map_err(e500)?
        .collect();
    Ok(Json(v.map_err(e500)?).into_response())
}

/// Clears the mark; the next run looks at the item again.
async fn dismiss(
    State(st): State<St>,
    w: WebUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    P((id, row)): P<(String, i64)>,
) -> R {
    let (i, _) = load(&st, &w.uid, &id)?;
    let q = "UPDATE nc_sync SET status = 'ok' WHERE id = ?1 AND integration_id = ?2
             AND status = 'conflict' RETURNING mapping_id";
    let m = st
        .db
        .c()
        .query_row(q, params![row, id], |r| r.get::<_, String>(0))
        .optional()
        .map_err(e500)?
        .ok_or_else(|| err_json(404, "not found"))?;
    // ids only: a path is the user's file name
    let d = format!("{} mapping {m} item {row}", i.label());
    audit::log(
        &st.db,
        &w.uid,
        &ip(peer, &h),
        "integration.sync.conflict_dismissed",
        &d,
    );
    Ok(empty(204))
}

#[derive(Deserialize)]
struct Page {
    before: Option<i64>,
    limit: Option<i64>,
}

/// Newest first; `next` is the `before` of the following page.
async fn history(State(st): State<St>, w: WebUser, P(id): P<String>, Query(p): Query<Page>) -> R {
    load(&st, &w.uid, &id)?;
    let limit = p.limit.unwrap_or(50).clamp(1, 200);
    let c = st.db.c();
    let mut s = c
        .prepare(
            "SELECT id, mapping_id, run_id, at, action, path, doc_id, result, detail FROM nc_sync_log
             WHERE integration_id = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3",
        )
        .map_err(e500)?;
    let q = params![id, p.before.unwrap_or(i64::MAX), limit];
    let items: rusqlite::Result<Vec<(i64, Value)>> = s
        .query_map(q, |r| {
            let id: i64 = r.get(0)?;
            let v = json!({"id": id, "mapping": r.get::<_, String>(1)?,
                "run": r.get::<_, String>(2)?, "at": r.get::<_, String>(3)?,
                "action": r.get::<_, String>(4)?, "path": r.get::<_, Option<String>>(5)?,
                "docId": r.get::<_, Option<String>>(6)?, "result": r.get::<_, String>(7)?,
                "detail": r.get::<_, Option<String>>(8)?});
            Ok((id, v))
        })
        .map_err(e500)?
        .collect();
    let items = items.map_err(e500)?;
    let next = items
        .last()
        .map(|i| i.0)
        .filter(|_| items.len() as i64 == limit);
    let items: Vec<Value> = items.into_iter().map(|i| i.1).collect();
    Ok(Json(json!({"items": items, "next": next})).into_response())
}
