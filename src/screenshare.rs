//! Screen share signaling over REST (PROTOCOL 10.2, tablet OS 3.27+). Rooms live in memory; the
//! frames go peer to peer over WebRTC, the server only keeps the offer, answer and ICE messages.
use crate::auth::{DevUser, WebUser};
use crate::ratelimit::Limiter;
use crate::util::{empty, err_json, now_rfc3339, sha256_hex};
use crate::{notifications, St};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// A room without keepalive or messages for this long is dropped.
pub const IDLE: Duration = Duration::from_secs(60);
const PER_USER: usize = 4;
const MAX_MSGS: usize = 256;
/// Bounds a room's memory: 4 rooms × 1 MiB per user.
const MAX_ROOM_BYTES: usize = 1024 * 1024;
/// A room the viewer stopped stays refused to keepalive this long; the tablet gives up long before.
pub const STOPPED: Duration = Duration::from_secs(10 * 60);
/// An SDP offer is a few KiB.
const MAX_BODY: usize = 64 * 1024;
/// After the offer, the reply goes once no message came for this long (the ICE candidates)…
const QUIET: Duration = Duration::from_millis(300);
/// …or at the latest this long after the offer.
const SETTLE_MAX: Duration = Duration::from_secs(3);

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
    wake: Arc<Notify>,
}

impl Room {
    fn info(&self, id: &str) -> Value {
        let c = json!([{"clientId": self.dev, "userId": self.owner, "isOwner": true}]);
        json!({"roomId": id, "createdAt": self.created, "clients": c})
    }
}

/// Every lookup takes the caller's uid: a room is only visible to the user who owns it. The key
/// binds room ids to their owner (`owned_id`). Lock order: `rooms`, then `stopped`.
pub struct Rooms {
    rooms: Mutex<HashMap<String, Room>>,
    /// Room ids the viewer stopped, with when: keepalive must not bring them back.
    stopped: Mutex<HashMap<String, Instant>>,
    key: Vec<u8>,
}

impl Default for Rooms {
    fn default() -> Rooms {
        Rooms::new(&[])
    }
}

/// A room leaves the store: its offer waiters see it gone now, not at their deadline.
fn gone(r: Option<Room>) {
    if let Some(r) = r {
        r.wake.notify_waiters();
    }
}

fn relock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Rooms {
    pub fn new(key: &[u8]) -> Rooms {
        Rooms {
            rooms: Default::default(),
            stopped: Default::default(),
            key: key.to_vec(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Room>> {
        relock(&self.rooms)
    }

    /// The last 7 bytes of a room id are a MAC of the first 9 (a v4 UUID's random part, version and
    /// variant) and the owner. Keepalive re-creates only rooms whose id is the caller's, which holds
    /// after a restart too, when the server has forgotten every room.
    fn mac(&self, uid: &str, head: &[u8]) -> Hmac<Sha256> {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac takes any key");
        for part in [b"screenshare-room".as_slice(), uid.as_bytes(), &[0], head] {
            m.update(part);
        }
        m
    }

    fn owned_id(&self, uid: &str) -> String {
        let mut b = *uuid::Uuid::new_v4().as_bytes();
        let tag = self.mac(uid, &b[..9]).finalize().into_bytes();
        b[9..].copy_from_slice(&tag[..7]);
        uuid::Uuid::from_bytes(b).to_string()
    }

    fn is_owned(&self, uid: &str, id: &str) -> bool {
        let Ok(u) = uuid::Uuid::parse_str(id) else {
            return false;
        };
        let b = u.as_bytes();
        self.mac(uid, &b[..9])
            .verify_truncated_left(&b[9..])
            .is_ok()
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
            gone(m.remove(old));
        }
        let r = Room {
            owner: uid.into(),
            created: now_rfc3339(),
            born: seq(),
            last: Instant::now(),
            dev: dev.into(),
            msgs: vec![],
            bytes: 0,
            wake: Arc::default(),
        };
        let info = r.info(id);
        m.insert(id.into(), r);
        info
    }

    pub fn create(&self, uid: &str, dev: &str) -> Value {
        let id = self.owned_id(uid);
        tracing::info!("screenshare: room {id} created");
        self.insert(&mut self.lock(), &id, uid, dev)
    }

    /// Rooms live in memory but the tablet keeps its room id across a server restart, so an unknown
    /// id minted for the caller is re-created: `Some(true)`. None when the room is someone else's,
    /// the id was not minted for the caller or the viewer stopped it (`stop`).
    pub fn keepalive(&self, uid: &str, dev: &str, id: &str) -> Option<bool> {
        let mut m = self.lock();
        match m.get_mut(id) {
            Some(r) if r.owner == uid => r.last = Instant::now(),
            Some(_) => return None,
            None if relock(&self.stopped).contains_key(id) => return None,
            None if self.is_owned(uid, id) => {
                tracing::info!("screenshare: room {id} restored on keepalive");
                self.insert(&mut m, id, uid, dev);
                return Some(true);
            }
            None => return None,
        }
        Some(false)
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
            gone(m.remove(id));
            tracing::info!("screenshare: room {id} deleted");
        }
    }

    /// The viewer's "stop": unlike the tablet's own delete, the tablet keeps sending keepalives,
    /// which must not re-create the room. Also an id the server has forgotten (restart, expiry)
    /// whose next keepalive would restore it. The record is in memory: a restart forgets it.
    pub fn stop(&self, uid: &str, id: &str) {
        let mut m = self.lock();
        let mine = m.get(id).map(|r| r.owner == uid);
        if mine == Some(true) || (mine.is_none() && self.is_owned(uid, id)) {
            gone(m.remove(id));
            relock(&self.stopped).insert(id.into(), Instant::now());
            tracing::info!("screenshare: room {id} stopped by the viewer");
        }
    }

    /// The message's `seq`, or Err as the HTTP status: 404 no such room, 429 room full. A broadcast
    /// starts a new negotiation, so it drops the older messages (a reconnecting viewer must not get a
    /// stale offer).
    pub fn push(&self, uid: &str, id: &str, mut msg: Msg) -> Result<u64, u16> {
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
        let n = seq();
        msg.seq = n;
        r.bytes += size;
        r.msgs.push(msg);
        r.last = Instant::now();
        r.wake.notify_waiters();
        Ok(n)
    }

    /// The messages with `seq > after` (0 = all).
    pub fn messages(&self, uid: &str, id: &str, after: u64) -> Option<Vec<Msg>> {
        let m = self.lock();
        let r = m.get(id).filter(|r| r.owner == uid)?;
        Some(r.msgs.iter().filter(|x| x.seq > after).cloned().collect())
    }

    /// `f` of the caller's room `id`; Err(404) when it is not theirs.
    fn with<T>(&self, uid: &str, id: &str, f: impl FnOnce(&Room) -> T) -> Result<T, u16> {
        self.lock()
            .get(id)
            .filter(|r| r.owner == uid)
            .map(f)
            .ok_or(404)
    }

    /// Viewer `cid`'s messages after `after` once they hold the tablet's offer and its ICE candidates
    /// stopped coming (`QUIET`, at most `SETTLE_MAX`), all within `timeout`. Err is the HTTP status:
    /// 504 timeout, 404 room gone or not the caller's. Dropping the future ends the wait.
    pub async fn wait_for_offer(
        &self,
        uid: &str,
        id: &str,
        cid: &str,
        after: u64,
        timeout: Duration,
    ) -> Result<Vec<Msg>, u16> {
        let wake = self.with(uid, id, |r| r.wake.clone())?;
        let deadline = Instant::now() + timeout;
        let (mut settle, mut last, mut quiet) = (None, after, false);
        loop {
            // registered before the check, so a push between the check and the wait still wakes it
            let n = wake.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            // the last seq and whether there is an offer, without cloning the messages
            let (offer, seq) = self.with(uid, id, |r| {
                let f = |(o, _), x: &Msg| (o || is_offer(x), x.seq);
                to_viewer(r, cid, after).fold((false, after), f)
            })?;
            let now = Instant::now();
            let end = match settle {
                Some(end) if (quiet && seq == last) || now >= end => break,
                Some(end) => end,
                None if offer => *settle.insert((now + SETTLE_MAX).min(deadline)),
                None if now >= deadline => return Err(504),
                None => deadline,
            };
            let cap = if settle.is_some() { QUIET } else { timeout };
            let wait = end.saturating_duration_since(now).min(cap);
            last = seq;
            quiet = tokio::time::timeout(wait, n).await.is_err();
        }
        self.with(uid, id, |r| to_viewer(r, cid, after).cloned().collect())
    }

    /// Drops rooms idle longer than `idle` and viewer stops older than `stopped`.
    pub fn expire(&self, idle: Duration, stopped: Duration) {
        let mut m = self.lock();
        let old: Vec<String> = m
            .iter()
            .filter(|(_, r)| r.last.elapsed() > idle)
            .map(|(id, _)| id.clone())
            .collect();
        for id in old {
            gone(m.remove(&id));
            tracing::info!("screenshare: room {id} expired");
        }
        relock(&self.stopped).retain(|_, at| at.elapsed() < stopped);
    }
}

/// Who may ask the tablet for an offer: each request starts a negotiation and holds a request
/// open up to `offer_wait`, so a user gets a few per minute, and a browser one wait at a time.
pub struct OfferGate {
    per_user: Limiter<String>,
    /// The open wait per viewer client id: its number and how to cancel it.
    waiting: Mutex<HashMap<String, (u64, Arc<Notify>)>>,
}

impl Default for OfferGate {
    fn default() -> OfferGate {
        OfferGate {
            per_user: Limiter::new(10, Instant::now()),
            waiting: Default::default(),
        }
    }
}

/// A viewer's open offer wait; `replaced` resolves once a newer request of the same browser takes
/// over (a reload, or an aborted fetch the server has not noticed yet), dropping frees the slot.
pub struct OfferWait<'a> {
    gate: &'a OfferGate,
    cid: String,
    n: u64,
    cancel: Arc<Notify>,
}

impl OfferWait<'_> {
    pub async fn replaced(&self) {
        self.cancel.notified().await
    }
}

impl Drop for OfferWait<'_> {
    fn drop(&mut self) {
        let mut w = relock(&self.gate.waiting);
        if w.get(&self.cid).is_some_and(|(n, _)| *n == self.n) {
            w.remove(&self.cid);
        }
    }
}

impl OfferGate {
    /// Err(seconds until the next one) over the user's rate. Cancels browser `cid`'s older wait.
    pub fn open(&self, uid: &str, cid: &str) -> Result<OfferWait<'_>, u64> {
        self.per_user.check(uid.into(), Instant::now())?;
        let (n, cancel) = (seq(), Arc::new(Notify::new()));
        let old = relock(&self.waiting).insert(cid.into(), (n, cancel.clone()));
        if let Some((_, older)) = old {
            // a stored permit: the older wait ends even if it is not polling right now
            older.notify_one();
        }
        Ok(OfferWait {
            gate: self,
            cid: cid.into(),
            n,
            cancel,
        })
    }
}

/// The tablet's messages after `after` to viewer `cid` or to everyone; never another viewer's.
fn to_viewer<'a>(r: &'a Room, cid: &'a str, after: u64) -> impl Iterator<Item = &'a Msg> {
    let mine = move |m: &Msg| m.target_client_id.is_empty() || m.target_client_id == cid;
    let mine = move |m: &&Msg| m.seq > after && !m.client_id.starts_with(WEB) && mine(m);
    r.msgs.iter().filter(mine)
}

fn is_offer(m: &Msg) -> bool {
    kind(&m.payload) == "offer"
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
            st.rooms.expire(IDLE, STOPPED);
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

fn no_room() -> Response {
    err_json(404, "room not found")
}

/// `DevUser` while `SCREENSHARE=true`; otherwise every route answers 404 as if it did not exist.
struct Dev(DevUser);

impl FromRequestParts<St> for Dev {
    type Rejection = Response;
    async fn from_request_parts(p: &mut Parts, st: &St) -> Result<Self, Response> {
        if !st.cfg.screenshare {
            return Err(err_json(404, "not found"));
        }
        DevUser::from_request_parts(p, st).await.map(Dev)
    }
}

async fn create(State(st): State<St>, Dev(u): Dev) -> Response {
    let r = st.rooms.create(&u.uid, &u.device_id);
    let id = r["roomId"].as_str().unwrap_or_default();
    notifications::screenshare_room_created(&st, &u.uid, &u.device_id, id);
    let b = json!({"roomId": r["roomId"], "createdAt": r["createdAt"], "iceServers": st.cfg.ice_servers});
    (StatusCode::CREATED, Json(b)).into_response()
}

/// The user's newest room for the tablet and the web viewer, or 404 `missing`.
fn active(st: &St, uid: &str, missing: &str) -> Response {
    match st.rooms.active(uid) {
        Some(r) => Json(
            json!({"roomId": r["roomId"], "clients": r["clients"], "iceServers": st.cfg.ice_servers}),
        )
        .into_response(),
        None => err_json(404, missing),
    }
}

async fn join_active(State(st): State<St>, Dev(u): Dev) -> Response {
    active(&st, &u.uid, "no active room")
}

fn info(st: &St, uid: &str, id: &str) -> Response {
    match st.rooms.info(uid, id) {
        Some(r) => Json(r).into_response(),
        None => no_room(),
    }
}

async fn room(State(st): State<St>, Dev(u): Dev, Path(id): Path<String>) -> Response {
    info(&st, &u.uid, &id)
}

/// 204 also for a room that is already gone: the tablet only wants it closed.
async fn delete(State(st): State<St>, Dev(u): Dev, Path(id): Path<String>) -> Response {
    st.rooms.delete(&u.uid, &id);
    empty(204)
}

async fn keepalive(State(st): State<St>, Dev(u): Dev, Path(id): Path<String>) -> Response {
    match st.rooms.keepalive(&u.uid, &u.device_id, &id) {
        Some(restored) => {
            if restored {
                notifications::screenshare_room_created(&st, &u.uid, &u.device_id, &id);
            }
            empty(200)
        }
        None => no_room(),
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
    Dev(u): Dev,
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
    // an empty target would match the sockets of a token without a device id
    if kind_ == "direct" && target_client_id.is_empty() {
        return err_json(400, "targetClientId required");
    }
    // devices get the signaling itself: a broadcast's `{payload: …}` envelope is unwrapped
    let relay = match payload.get("payload") {
        Some(p) if kind_ == "broadcast" => p.clone(),
        _ => payload.clone(),
    };
    let to = (kind_ == "direct").then(|| target_client_id.clone());
    // the payload carries IPs and ICE credentials, and its type is client text: log known types only
    let k = ["offer", "answer", "candidate", "request-offer"]
        .into_iter()
        .find(|t| *t == kind(&payload))
        .unwrap_or("other");
    let msg = Msg {
        kind: kind_,
        seq: 0,
        client_id: u.device_id.clone(),
        target_client_id,
        payload,
    };
    match st.rooms.push(&u.uid, &id, msg) {
        Ok(_) => {
            tracing::info!("screenshare: {kind_} {k} in room {id}");
            notifications::screenshare_message(&st, &u.uid, &u.device_id, to.as_deref(), &relay);
            empty(200)
        }
        Err(429) => err_json(429, "too many messages"),
        Err(_) => no_room(),
    }
}

/// The web viewer's side (docs/UI_API.md "Screenshare"), under the session cookie.
pub fn ui_routes() -> Router<St> {
    Router::new()
        .route("/ui/api/screenshare/room", get(ui_active))
        .route(
            "/ui/api/screenshare/room/{id}",
            get(ui_room).delete(ui_delete),
        )
        .route("/ui/api/screenshare/offer", get(ui_offer))
        .route("/ui/api/screenshare/room/{id}/answer", post(ui_answer))
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

/// `WebUser` while `SCREENSHARE=true`, like `Dev`.
struct Web(WebUser);

impl FromRequestParts<St> for Web {
    type Rejection = Response;
    async fn from_request_parts(p: &mut Parts, st: &St) -> Result<Self, Response> {
        if !st.cfg.screenshare {
            return Err(err_json(404, "not found"));
        }
        WebUser::from_request_parts(p, st).await.map(Web)
    }
}

/// The browser's client id in the room: stable for the session, and the claim it comes from stays
/// on the server (the tablet sees this id).
fn web_client_id(u: &WebUser) -> String {
    let h = sha256_hex(format!("screenshare-client\0{}", u.browser_id).as_bytes());
    format!("{WEB}{}", &h[..16])
}

/// The prefix of web viewer client ids; a tablet's device id never starts with it.
const WEB: &str = "web-";

fn no_session() -> Response {
    err_json(404, "no active session")
}

async fn ui_active(State(st): State<St>, Web(u): Web) -> Response {
    active(&st, &u.uid, "no active session")
}

async fn ui_room(State(st): State<St>, Web(u): Web, Path(id): Path<String>) -> Response {
    info(&st, &u.uid, &id)
}

/// The viewer's "stop": the named room only, for good (the tablet's keepalive then gets 404). The
/// tablet's protocol has no close message, so it learns on its next keepalive.
async fn ui_delete(State(st): State<St>, Web(u): Web, Path(id): Path<String>) -> Response {
    st.rooms.stop(&u.uid, &id);
    empty(204)
}

/// Asks the tablet for a fresh offer and waits for it and its ICE candidates.
async fn ui_offer(State(st): State<St>, Web(u): Web) -> Response {
    let cid = web_client_id(&u);
    let wait = match st.offers.open(&u.uid, &cid) {
        Ok(w) => w,
        Err(secs) => return crate::ratelimit::too_many(secs),
    };
    let Some(room) = st.rooms.active(&u.uid) else {
        return no_session();
    };
    let id = room["roomId"].as_str().unwrap_or_default().to_string();
    let ask = json!({"type": "request-offer", "clientId": cid});
    let msg = Msg {
        kind: "broadcast",
        seq: 0,
        client_id: cid.clone(),
        target_client_id: String::new(),
        payload: ask.clone(),
    };
    let after = match st.rooms.push(&u.uid, &id, msg) {
        Ok(n) => n,
        Err(429) => return err_json(429, "too many messages"),
        Err(_) => return no_session(),
    };
    tracing::info!("screenshare: broadcast request-offer in room {id}");
    notifications::screenshare_message(&st, &u.uid, &cid, None, &ask);
    let got = st
        .rooms
        .wait_for_offer(&u.uid, &id, &cid, after, st.cfg.offer_wait);
    let got = tokio::select! {
        got = got => got,
        _ = wait.replaced() => return err_json(409, "replaced by a newer offer request"),
    };
    match got {
        Ok(messages) => {
            Json(json!({"roomId": id, "messages": messages, "iceServers": st.cfg.ice_servers}))
                .into_response()
        }
        Err(504) => err_json(504, "timeout waiting for offer"),
        Err(_) => no_session(),
    }
}

async fn ui_answer(
    State(st): State<St>,
    Web(u): Web,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Ok(d) = serde_json::from_slice::<Direct>(&body) else {
        return err_json(400, "invalid body");
    };
    if !d.payload.is_object() {
        return err_json(400, "payload must be an object");
    }
    let Some(room) = st.rooms.info(&u.uid, &id) else {
        return no_room();
    };
    // only the room's tablet; an empty target would match the sockets of a token without a device id
    let mut clients = room["clients"].as_array().into_iter().flatten();
    let t = d.target_client_id.as_str();
    if t.is_empty() || !clients.any(|c| c["clientId"] == t) {
        return err_json(400, "targetClientId is not in the room");
    }
    let cid = web_client_id(&u);
    let (to, payload) = (d.target_client_id.clone(), d.payload.clone());
    let msg = Msg {
        kind: "direct",
        seq: 0,
        client_id: cid.clone(),
        target_client_id: d.target_client_id,
        payload: d.payload,
    };
    match st.rooms.push(&u.uid, &id, msg) {
        Ok(_) => {
            // the payload is the browser's text: log a known type only
            let k = if kind(&payload) == "answer" {
                "answer"
            } else {
                "other"
            };
            tracing::info!("screenshare: direct {k} in room {id}");
            notifications::screenshare_message(&st, &u.uid, &cid, Some(&to), &payload);
            empty(202)
        }
        Err(429) => err_json(429, "too many messages"),
        Err(_) => no_room(),
    }
}
