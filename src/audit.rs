//! Audit log: who did what, from where. Table `audit` lives in db.rs SCHEMA.
use crate::db::Db;
use crate::util::{now, now_rfc3339, rfc3339};
use axum::http::HeaderMap;
use rusqlite::params;
use serde::Serialize;
use std::net::SocketAddr;

const MAX_DETAIL: usize = 500;
pub const KEEP_DAYS: i64 = 180;

#[derive(Serialize, Debug)]
pub struct Entry {
    pub id: i64,
    pub at: String,
    pub user: String,
    pub ip: String,
    pub event: String,
    pub detail: String,
}

/// Record one event. Never fails the caller: errors go to tracing. `detail` is capped.
pub fn log(db: &Db, user: &str, ip: &str, event: &str, detail: &str) {
    let detail: String = detail.chars().take(MAX_DETAIL).collect();
    let user: String = user.chars().take(MAX_DETAIL).collect();
    if let Err(e) = db.c().execute(
        "INSERT INTO audit(at, user, ip, event, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now_rfc3339(), user, ip, event, detail],
    ) {
        tracing::warn!("audit log {event} failed: {e}");
    }
}

/// Newest first.
pub fn recent(db: &Db, limit: u32) -> rusqlite::Result<Vec<Entry>> {
    let c = db.c();
    let mut s = c.prepare(
        "SELECT id, at, user, ip, event, detail FROM audit ORDER BY at DESC, id DESC LIMIT ?1",
    )?;
    let v = s
        .query_map([limit], |r| {
            Ok(Entry {
                id: r.get(0)?,
                at: r.get(1)?,
                user: r.get(2)?,
                ip: r.get(3)?,
                event: r.get(4)?,
                detail: r.get(5)?,
            })
        })?
        .collect();
    v
}

/// Delete entries older than `days`, and the Nextcloud sync log with them. `at` is fixed-width
/// RFC 3339 UTC, so text order is time order. Returns the audit entries deleted.
pub fn prune(db: &Db, days: i64) -> rusqlite::Result<usize> {
    let cutoff = rfc3339(now().as_secs() as i64 - days * 86400, Some(0));
    let mut c = db.c();
    let tx = c.transaction()?;
    tx.execute("DELETE FROM nc_sync_log WHERE at < ?1", [&cutoff])?;
    let n = tx.execute("DELETE FROM audit WHERE at < ?1", [cutoff])?;
    tx.commit()?;
    Ok(n)
}

/// Same rule as ratelimit::client_ip: peer address, or the last X-Forwarded-For hop when TRUSTED_PROXY=true.
pub fn client_ip(peer: SocketAddr, h: &HeaderMap) -> String {
    if std::env::var("TRUSTED_PROXY").is_ok_and(|v| v.trim() == "true") {
        let xff = h.get("x-forwarded-for").and_then(|v| v.to_str().ok());
        if let Some(ip) = xff
            .and_then(|v| v.rsplit(',').next())
            .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        {
            return ip.to_canonical().to_string();
        }
    }
    peer.ip().to_canonical().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_query_prune() {
        let db = Db::open(":memory:");
        log(&db, "a@x", "1.2.3.4", "login.failure", &"x".repeat(2000));
        log(&db, "a@x", "1.2.3.4", "login.success", "");
        let v = recent(&db, 10).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].event, "login.success", "newest first");
        assert_eq!(v[1].detail.len(), MAX_DETAIL, "detail capped");
        assert_eq!(recent(&db, 1).unwrap().len(), 1);
        db.c().execute("UPDATE audit SET at = '2000-01-01T00:00:00.000000000Z' WHERE event = 'login.failure'", []).unwrap();
        let old = "2000-01-01T00:00:00.000000000Z";
        let q = format!("INSERT INTO nc_sync_log(integration_id, mapping_id, run_id, at, action, result) VALUES ('i', 'm', 'r', '{old}', 'import', 'ok')");
        db.c().execute(&q, []).unwrap();
        assert_eq!(prune(&db, KEEP_DAYS).unwrap(), 1);
        let n: i64 = db
            .c()
            .query_row("SELECT count(*) FROM nc_sync_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "the sync log goes with the audit entries");
        assert_eq!(recent(&db, 10).unwrap()[0].event, "login.success");
    }

    #[test]
    fn ip_from_peer_unless_trusted() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "9.9.9.9, 10.0.0.1".parse().unwrap());
        let peer: SocketAddr = "[::ffff:127.0.0.1]:5000".parse().unwrap();
        // TRUSTED_PROXY is unset in tests.
        assert_eq!(client_ip(peer, &h), "127.0.0.1");
    }
}
