//! Screen share signaling over REST (PROTOCOL 10.2, tablet OS 3.27+). Rooms live in memory; the
//! frames go peer to peer over WebRTC, the server only keeps the offer, answer and ICE messages.
use crate::auth::DevUser;
use crate::util::{empty, err_json, now_rfc3339};
use crate::St;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A room without keepalive or messages for this long is dropped.
pub const IDLE: Duration = Duration::from_secs(60);
const PER_USER: usize = 4;
const MAX_MSGS: usize = 256;
/// Bounds a room's memory: 4 rooms × 1 MiB per user.
const MAX_ROOM_BYTES: usize = 1024 * 1024;
/// An SDP offer is a few KiB.
const MAX_BODY: usize = 64 * 1024;

/// Orders rooms and messages; never goes back, so a message cursor survives a broadcast clearing the room.
fn seq() -> u64 {
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Msg {
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Set by `Rooms::push`; read messages with `seq > cursor`.
    pub seq: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_client_id: String,
    pub payload: Value,
}

struct Room {
    owner: String,
    created: String,
    born: u64,
    last: Instant,
    dev: String,
    msgs: Vec<Msg>,
    bytes: usize,
}

impl Room {
    fn info(&self, id: &str) -> Value {
        let c = json!([{"clientId": self.dev, "userId": self.owner, "isOwner": true}]);
        json!({"roomId": id, "createdAt": self.created, "clients": c})
    }
}

/// Every lookup takes the caller's uid: a room is only visible to the user who owns it.
#[derive(Default)]
pub struct Rooms(Mutex<HashMap<String, Room>>);

impl Rooms {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Room>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Past `PER_USER` rooms the user's oldest goes: a tablet that crashed never deletes its room.
    fn insert(&self, m: &mut HashMap<String, Room>, id: &str, uid: &str, dev: &str) -> Value {
        let mut mine: Vec<(u64, String)> = m
            .iter()
            .filter(|(_, r)| r.owner == uid)
            .map(|(k, r)| (r.born, k.clone()))
            .collect();
        mine.sort();
        for (_, old) in mine.iter().rev().skip(PER_USER - 1) {
            m.remove(old);
        }
        let r = Room {
            owner: uid.into(),
            created: now_rfc3339(),
            born: seq(),
            last: Instant::now(),
            dev: dev.into(),
            msgs: vec![],
            bytes: 0,
        };
        let info = r.info(id);
        m.insert(id.into(), r);
        info
    }

    pub fn create(&self, uid: &str, dev: &str) -> Value {
        let id = crate::util::uuid();
        tracing::info!("screenshare: room {id} created");
        self.insert(&mut self.lock(), &id, uid, dev)
    }

    /// Rooms live in memory but the tablet keeps its room id across a server restart, so an unknown
    /// UUID is re-created for the caller. False when the room belongs to someone else.
    pub fn keepalive(&self, uid: &str, dev: &str, id: &str) -> bool {
        let mut m = self.lock();
        match m.get_mut(id) {
            Some(r) if r.owner == uid => r.last = Instant::now(),
            Some(_) => return false,
            None if uuid::Uuid::parse_str(id).is_ok() => {
                tracing::info!("screenshare: room {id} restored on keepalive");
                self.insert(&mut m, id, uid, dev);
            }
            None => return false,
        }
        true
    }

    pub fn info(&self, uid: &str, id: &str) -> Option<Value> {
        self.lock()
            .get(id)
            .filter(|r| r.owner == uid)
            .map(|r| r.info(id))
    }

    /// The user's newest room.
    pub fn active(&self, uid: &str) -> Option<Value> {
        self.lock()
            .iter()
            .filter(|(_, r)| r.owner == uid)
            .max_by_key(|(_, r)| r.born)
            .map(|(id, r)| r.info(id))
    }

    pub fn delete(&self, uid: &str, id: &str) {
        let mut m = self.lock();
        if m.get(id).is_some_and(|r| r.owner == uid) {
            m.remove(id);
            tracing::info!("screenshare: room {id} deleted");
        }
    }

    /// Err is the HTTP status: 404 no such room, 429 room full. A broadcast starts a new
    /// negotiation, so it drops the older messages (a reconnecting viewer must not get a stale offer).
    pub fn push(&self, uid: &str, id: &str, mut msg: Msg) -> Result<(), u16> {
        let size = msg.payload.to_string().len();
        let mut m = self.lock();
        let r = m.get_mut(id).filter(|r| r.owner == uid).ok_or(404u16)?;
        if msg.kind == "broadcast" {
            r.msgs.clear();
            r.bytes = 0;
        }
        if r.msgs.len() >= MAX_MSGS || r.bytes + size > MAX_ROOM_BYTES {
            return Err(429);
        }
        msg.seq = seq();
        r.bytes += size;
        r.msgs.push(msg);
        r.last = Instant::now();
        Ok(())
    }

    /// The messages with `seq > after` (0 = all).
    #[cfg_attr(not(test), allow(dead_code))] // the web viewer's offer endpoint is its caller
    pub fn messages(&self, uid: &str, id: &str, after: u64) -> Option<Vec<Msg>> {
        let m = self.lock();
        let r = m.get(id).filter(|r| r.owner == uid)?;
        Some(r.msgs.iter().filter(|x| x.seq > after).cloned().collect())
    }

    pub fn expire(&self, idle: Duration) {
        self.lock().retain(|id, r| {
            let keep = r.last.elapsed() <= idle;
            if !keep {
                tracing::info!("screenshare: room {id} expired");
            }
            keep
        });
    }
}

/// The payload may come wrapped as `{"type":"webtrc","payload":{"type":"offer",…}}` (sic).
fn kind(p: &Value) -> &str {
    let p = p
        .get("payload")
        .filter(|_| p["type"] == "webtrc")
        .unwrap_or(p);
    p["type"].as_str().unwrap_or("?")
}

pub fn spawn_expiry(st: St) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(15));
        loop {
            t.tick().await;
            st.rooms.expire(IDLE);
        }
    });
}

pub fn routes() -> Router<St> {
    Router::new()
        .route("/screenshare/v1/rooms", post(create))
        .route("/screenshare/v1/rooms/join-active", post(join_active))
        .route("/screenshare/v1/rooms/{id}", get(room).delete(delete))
        .route("/screenshare/v1/rooms/{id}/keepalive", post(keepalive))
        .route("/screenshare/v1/rooms/{id}/messages/{to}", post(message))
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

/// Google STUN in the single-`url` form the tablet accepts: enough when tablet and viewer share a network.
fn ice_servers() -> Value {
    json!([{"url": "stun:stun.l.google.com:19302"}])
}

fn no_room() -> Response {
    err_json(404, "room not found")
}

async fn create(State(st): State<St>, u: DevUser) -> Response {
    let r = st.rooms.create(&u.uid, &u.device_id);
    let b =
        json!({"roomId": r["roomId"], "createdAt": r["createdAt"], "iceServers": ice_servers()});
    (StatusCode::CREATED, Json(b)).into_response()
}

async fn join_active(State(st): State<St>, u: DevUser) -> Response {
    match st.rooms.active(&u.uid) {
        Some(r) => Json(
            json!({"roomId": r["roomId"], "clients": r["clients"], "iceServers": ice_servers()}),
        )
        .into_response(),
        None => err_json(404, "no active room"),
    }
}

async fn room(State(st): State<St>, u: DevUser, Path(id): Path<String>) -> Response {
    match st.rooms.info(&u.uid, &id) {
        Some(r) => Json(r).into_response(),
        None => no_room(),
    }
}

/// 204 also for a room that is already gone: the tablet only wants it closed.
async fn delete(State(st): State<St>, u: DevUser, Path(id): Path<String>) -> Response {
    st.rooms.delete(&u.uid, &id);
    empty(204)
}

async fn keepalive(State(st): State<St>, u: DevUser, Path(id): Path<String>) -> Response {
    if st.rooms.keepalive(&u.uid, &u.device_id, &id) {
        empty(200)
    } else {
        no_room()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Direct {
    payload: Value,
    #[serde(default)]
    target_client_id: String,
}

/// `broadcast` stores the whole body as the payload, `direct` is `{payload, targetClientId}`.
async fn message(
    State(st): State<St>,
    u: DevUser,
    Path((id, to)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let parsed = match to.as_str() {
        "broadcast" => {
            serde_json::from_slice(&body).map(|payload| ("broadcast", payload, "".into()))
        }
        "direct" => serde_json::from_slice::<Direct>(&body)
            .map(|d| ("direct", d.payload, d.target_client_id)),
        _ => return err_json(404, "unknown message route"),
    };
    let Ok((kind_, payload, target_client_id)) = parsed else {
        return err_json(400, "invalid body");
    };
    // the payload carries IPs and ICE credentials, and its type is client text: log known types only
    let k = ["offer", "answer", "candidate", "request-offer"]
        .into_iter()
        .find(|t| *t == kind(&payload))
        .unwrap_or("other");
    let msg = Msg {
        kind: kind_,
        seq: 0,
        client_id: u.device_id,
        target_client_id,
        payload,
    };
    match st.rooms.push(&u.uid, &id, msg) {
        Ok(()) => {
            tracing::info!("screenshare: {kind_} {k} in room {id}");
            empty(200)
        }
        Err(429) => err_json(429, "too many messages"),
        Err(_) => no_room(),
    }
}
