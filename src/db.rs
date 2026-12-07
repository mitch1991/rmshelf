use crate::util::now_rfc3339;
use rusqlite::{params, Connection, OptionalExtension, Result};
use std::sync::{Mutex, MutexGuard};

/// One connection behind a mutex: every call is serialized, which also makes root CAS atomic.
pub struct Db(Mutex<Connection>);

pub struct User {
    pub id: String,
    pub email: String,
    pub name: String,
    pub nickname: String,
    pub password: String,
    pub is_admin: bool,
    pub created: String,
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
  nickname TEXT NOT NULL DEFAULT '', password TEXT NOT NULL, is_admin INTEGER NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(user_id TEXT NOT NULL, device_id TEXT NOT NULL, description TEXT NOT NULL,
  created TEXT NOT NULL, PRIMARY KEY(user_id, device_id));
CREATE TABLE IF NOT EXISTS codes(code TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS roots(user_id TEXT PRIMARY KEY, hash TEXT NOT NULL, generation INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS root_history(user_id TEXT NOT NULL, generation INTEGER NOT NULL, hash TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at TEXT NOT NULL, user TEXT NOT NULL, ip TEXT NOT NULL,
  event TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS integrations(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
  provider TEXT NOT NULL, config TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS migrations(id TEXT PRIMARY KEY, state TEXT NOT NULL, started_by TEXT NOT NULL,
  route TEXT NOT NULL, from_place TEXT NOT NULL, to_place TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0,
  done INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, error TEXT, started_at TEXT NOT NULL,
  finished_at TEXT);
CREATE TABLE IF NOT EXISTS doc_cache(user_id TEXT NOT NULL, name TEXT NOT NULL, hash TEXT NOT NULL,
  info TEXT NOT NULL, PRIMARY KEY(user_id, name, hash));
-- nc_sync*: the owner is the integration's. Times shown to people (last_synced, at, last_run)
-- are RFC 3339 like audit; times the scheduler and debounce compute with (seen_at, next_due)
-- are unix seconds.
CREATE TABLE IF NOT EXISTS nc_sync(id INTEGER PRIMARY KEY, integration_id TEXT NOT NULL,
  mapping_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('file', 'folder')),
  remote_path TEXT, remote_fileid TEXT, remote_parent_fileid TEXT, remote_etag TEXT, remote_size INTEGER,
  doc_id TEXT, doc_hash TEXT, doc_parent TEXT, doc_name TEXT, lineage TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('nextcloud', 'rmshelf')),
  status TEXT NOT NULL CHECK(status IN ('ok', 'pending', 'superseded', 'trashed', 'conflict', 'held')),
  seen_hash TEXT, seen_at INTEGER, last_synced TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS nc_sync_remote ON nc_sync(integration_id, mapping_id, remote_fileid);
CREATE UNIQUE INDEX IF NOT EXISTS nc_sync_doc ON nc_sync(integration_id, mapping_id, doc_id);
CREATE TABLE IF NOT EXISTS nc_sync_log(id INTEGER PRIMARY KEY, integration_id TEXT NOT NULL,
  mapping_id TEXT NOT NULL, run_id TEXT NOT NULL, at TEXT NOT NULL, action TEXT NOT NULL, path TEXT,
  doc_id TEXT, result TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS nc_sync_log_int ON nc_sync_log(integration_id, at);
CREATE TABLE IF NOT EXISTS nc_sync_runs(integration_id TEXT NOT NULL, mapping_id TEXT NOT NULL,
  last_run TEXT, counts TEXT NOT NULL DEFAULT '{}', last_error TEXT, failures INTEGER NOT NULL DEFAULT 0,
  next_due INTEGER NOT NULL DEFAULT 0, trash_ok INTEGER, PRIMARY KEY(integration_id, mapping_id));
";

fn row_user(r: &rusqlite::Row) -> Result<User> {
    Ok(User {
        id: r.get(0)?,
        email: r.get(1)?,
        name: r.get(2)?,
        nickname: r.get(3)?,
        password: r.get(4)?,
        is_admin: r.get(5)?,
        created: r.get(6)?,
    })
}
const USER_COLS: &str = "id, email, name, nickname, password, is_admin, created";

impl Db {
    pub fn open(path: &str) -> Db {
        let c = Connection::open(path).expect("cannot open database");
        c.execute_batch(SCHEMA).expect("cannot create schema");
        crate::totp::migrate(&c);
        Db(Mutex::new(c))
    }

    pub fn c(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Cached `DocInfo` per (doc id, doc index hash) for one user. A hash never changes meaning.
    pub fn doc_cache(
        &self,
        uid: &str,
    ) -> Result<std::collections::HashMap<(String, String), crate::sync::DocInfo>> {
        let c = self.c();
        let mut q = c.prepare("SELECT name, hash, info FROM doc_cache WHERE user_id = ?1")?;
        let rows = q.query_map([uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        Ok(rows
            .filter_map(|r| r.ok())
            .filter_map(|(n, h, i)| Some(((n, h), serde_json::from_str(&i).ok()?)))
            .collect())
    }

    /// Store one doc's info; older hashes of the same doc are dropped so the table stays one row per doc.
    pub fn doc_cache_put(&self, uid: &str, hash: &str, d: &crate::sync::DocInfo) -> Result<()> {
        let c = self.c();
        c.execute(
            "DELETE FROM doc_cache WHERE user_id = ?1 AND name = ?2",
            (uid, &d.id),
        )?;
        c.execute(
            "INSERT INTO doc_cache(user_id, name, hash, info) VALUES (?1, ?2, ?3, ?4)",
            (
                uid,
                &d.id,
                hash,
                serde_json::to_string(d).unwrap_or_default(),
            ),
        )?;
        Ok(())
    }

    /// `None` when the user exists. The first user becomes admin.
    pub fn create_user(&self, email: &str, pw_hash: &str) -> Result<Option<bool>> {
        let c = self.c();
        let admin: bool = c.query_row("SELECT COUNT(*) = 0 FROM users", [], |r| r.get(0))?;
        let n = c.execute(
            "INSERT OR IGNORE INTO users(id, email, password, is_admin, created) VALUES (?1, ?1, ?2, ?3, ?4)",
            params![email, pw_hash, admin, now_rfc3339()],
        )?;
        Ok((n == 1).then_some(admin))
    }

    pub fn user(&self, id: &str) -> Result<Option<User>> {
        self.c()
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
                [id],
                row_user,
            )
            .optional()
    }

    pub fn users(&self) -> Result<Vec<User>> {
        let c = self.c();
        let mut s = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY created"))?;
        let v = s.query_map([], row_user)?.collect();
        v
    }

    pub fn set_password(&self, id: &str, pw_hash: &str) -> Result<()> {
        self.c().execute(
            "UPDATE users SET password = ?2 WHERE id = ?1",
            params![id, pw_hash],
        )?;
        Ok(())
    }

    pub fn add_device(&self, uid: &str, dev: &str, desc: &str) -> Result<()> {
        self.c().execute(
            "INSERT OR REPLACE INTO devices(user_id, device_id, description, created) VALUES (?1, ?2, ?3, ?4)",
            params![uid, dev, desc, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn del_device(&self, uid: &str, dev: &str) -> Result<()> {
        self.c().execute(
            "DELETE FROM devices WHERE user_id = ?1 AND device_id = ?2",
            params![uid, dev],
        )?;
        Ok(())
    }

    pub fn device_count(&self, uid: &str) -> Result<i64> {
        self.c().query_row(
            "SELECT COUNT(*) FROM devices WHERE user_id = ?1",
            [uid],
            |r| r.get(0),
        )
    }

    /// Time of the last root write.
    pub fn last_sync(&self, uid: &str) -> Result<Option<String>> {
        self.c().query_row(
            "SELECT MAX(at) FROM root_history WHERE user_id = ?1",
            [uid],
            |r| r.get(0),
        )
    }

    /// Current root `(hash, generation)`.
    pub fn root(&self, uid: &str) -> Result<Option<(String, i64)>> {
        self.c()
            .query_row(
                "SELECT hash, generation FROM roots WHERE user_id = ?1",
                [uid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    /// Deletes one of `uid`'s integrations with its sync state, log and run rows. `false` = not found.
    pub fn del_integration(&self, uid: &str, id: &str) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let n = tx.execute(
            "DELETE FROM integrations WHERE user_id = ?1 AND id = ?2",
            [uid, id],
        )?;
        if n == 1 {
            for t in ["nc_sync", "nc_sync_log", "nc_sync_runs"] {
                tx.execute(&format!("DELETE FROM {t} WHERE integration_id = ?1"), [id])?;
            }
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Saves an edited integration. Sync state of mappings not in `keep` is dropped in the same
    /// transaction: it describes another server, account or folder and would mislead the next
    /// run. The log stays as history. `false` = not found.
    pub fn update_integration(
        &self,
        uid: &str,
        id: &str,
        (name, provider, cfg): (&str, &str, &str),
        keep: &[String],
    ) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let n = tx.execute(
            "UPDATE integrations SET name = ?3, provider = ?4, config = ?5 WHERE user_id = ?1 AND id = ?2",
            params![uid, id, name, provider, cfg],
        )?;
        if n == 1 {
            let keep = serde_json::to_string(keep).unwrap_or_default();
            for t in ["nc_sync", "nc_sync_runs"] {
                tx.execute(
                    &format!("DELETE FROM {t} WHERE integration_id = ?1 AND mapping_id NOT IN (SELECT value FROM json_each(?2))"),
                    params![id, keep],
                )?;
            }
            // a skipped folder hides what has no row below it: list everything again under new settings
            tx.execute(
                "UPDATE nc_sync SET remote_etag = NULL WHERE integration_id = ?1 AND kind = 'folder'",
                params![id],
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Root write with expected generation `g`. `Ok(None)` = stale generation (HTTP 412).
    pub fn cas_root(&self, uid: &str, g: i64, hash: &str) -> Result<Option<i64>> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let cur: Option<i64> = tx
            .query_row(
                "SELECT generation FROM roots WHERE user_id = ?1",
                [uid],
                |r| r.get(0),
            )
            .optional()?;
        if matches!(cur, Some(cur) if cur > 0 && cur != g) {
            return Ok(None);
        }
        let new = cur.unwrap_or(0) + 1;
        tx.execute(
            "INSERT INTO roots(user_id, hash, generation) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET hash = excluded.hash, generation = excluded.generation",
            params![uid, hash, new],
        )?;
        tx.execute(
            "INSERT INTO root_history(user_id, generation, hash, at) VALUES (?1, ?2, ?3, ?4)",
            params![uid, new, hash, now_rfc3339()],
        )?;
        tx.commit()?;
        Ok(Some(new))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_cas() {
        let db = Db::open(":memory:");
        assert_eq!(db.root("u").unwrap(), None);
        assert_eq!(
            db.cas_root("u", 7, "a").unwrap(),
            Some(1),
            "no root: any generation wins"
        );
        assert_eq!(db.cas_root("u", 1, "b").unwrap(), Some(2));
        assert_eq!(
            db.cas_root("u", 1, "c").unwrap(),
            None,
            "stale generation -> 412"
        );
        assert_eq!(db.root("u").unwrap(), Some(("b".into(), 2)));
    }

    #[test]
    fn doc_cache_keeps_one_row_per_doc() {
        let db = Db::open(":memory:");
        let d = |name: &str| crate::sync::DocInfo {
            id: "d1".into(),
            name: name.into(),
            folder: false,
            parent: String::new(),
            typ: "pdf".into(),
            modified_ms: 1,
            size: 2,
            deleted: false,
        };
        db.doc_cache_put("u", "h1", &d("old")).unwrap();
        db.doc_cache_put("u", "h2", &d("new")).unwrap();
        let c = db.doc_cache("u").unwrap();
        assert_eq!(c.len(), 1, "an edit replaces the old hash");
        assert_eq!(c[&("d1".into(), "h2".into())].name, "new");
        assert!(db.doc_cache("other").unwrap().is_empty());
    }

    /// Integrations i1 and i2 of user u, each with sync, run and log rows for mappings a and b.
    fn seeded() -> Db {
        let db = Db::open(":memory:");
        let mut sql = String::new();
        for i in ["i1", "i2"] {
            sql += &format!(
                "INSERT INTO integrations VALUES ('{i}', 'u', 'n', 'nextcloud', '{{}}', 't');"
            );
            for m in ["a", "b"] {
                sql += &format!(
                    "INSERT INTO nc_sync(integration_id, mapping_id, kind, remote_fileid, lineage, origin,
                       status, last_synced) VALUES ('{i}', '{m}', 'file', 'f1', 'X', 'nextcloud', 'ok', 't');
                     INSERT INTO nc_sync_runs(integration_id, mapping_id) VALUES ('{i}', '{m}');
                     INSERT INTO nc_sync_log(integration_id, mapping_id, run_id, at, action, result)
                       VALUES ('{i}', '{m}', 'r', 't', 'import', 'ok');"
                );
            }
        }
        db.c().execute_batch(&sql).unwrap();
        db
    }

    /// `(integration_id, mapping_id)` rows left in table `t`.
    fn left(db: &Db, t: &str) -> Vec<String> {
        let c = db.c();
        let q = format!("SELECT integration_id || mapping_id FROM {t} ORDER BY 1");
        let mut q = c.prepare(&q).unwrap();
        let v = q
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        v
    }

    #[test]
    fn deleting_an_integration_deletes_its_sync_rows() {
        let db = seeded();
        let row = |m, f, st| {
            format!("INSERT INTO nc_sync(integration_id, mapping_id, kind, remote_fileid, lineage, origin,
                     status, last_synced) VALUES ('i1', '{m}', 'file', '{f}', 'Y', 'rmshelf', '{st}', 't')")
        };
        let c = db.c();
        assert!(
            c.execute(&row("a", "f1", "ok"), []).is_err(),
            "one row per remote file id"
        );
        assert!(
            c.execute(&row("a", "f9", "gone"), []).is_err(),
            "status is checked"
        );
        assert!(
            c.execute(&row("c", "f1", "ok"), []).is_ok(),
            "unique per mapping only"
        );
        drop(c);
        assert!(!db.del_integration("other", "i1").unwrap(), "owner only");
        assert!(db.del_integration("u", "i1").unwrap());
        for t in ["nc_sync", "nc_sync_log", "nc_sync_runs"] {
            assert_eq!(left(&db, t), ["i2a", "i2b"], "{t}");
        }
    }

    #[test]
    fn update_drops_sync_state_of_changed_mappings() {
        let db = seeded();
        let etags = "UPDATE nc_sync SET kind = 'folder', remote_etag = 'e'";
        db.c().execute_batch(etags).unwrap();
        let listed = |db: &Db| -> i64 {
            let q = "SELECT count(*) FROM nc_sync WHERE remote_etag IS NOT NULL";
            db.c().query_row(q, [], |r| r.get(0)).unwrap()
        };
        let new = ("n2", "nextcloud", "{}");
        assert!(
            !db.update_integration("other", "i1", new, &[]).unwrap(),
            "owner only"
        );
        assert_eq!(left(&db, "nc_sync").len(), 4, "nothing dropped");
        assert_eq!(listed(&db), 4);
        assert!(db
            .update_integration("u", "i1", new, &["a".into()])
            .unwrap());
        for t in ["nc_sync", "nc_sync_runs"] {
            assert_eq!(left(&db, t), ["i1a", "i2a", "i2b"], "{t}");
        }
        assert_eq!(listed(&db), 2, "folders of i1 are listed again");
        assert_eq!(left(&db, "nc_sync_log").len(), 4, "history stays");
        db.update_integration("u", "i1", new, &[]).unwrap();
        assert_eq!(
            left(&db, "nc_sync"),
            ["i2a", "i2b"],
            "other server: all dropped"
        );
    }

    #[test]
    fn first_user_is_admin() {
        let db = Db::open(":memory:");
        assert_eq!(db.create_user("a@x", "h").unwrap(), Some(true));
        assert_eq!(db.create_user("b@x", "h").unwrap(), Some(false));
        assert_eq!(db.create_user("a@x", "h").unwrap(), None);
    }
}
