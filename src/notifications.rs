//! Websocket hub: one JSON text frame per event, fan-out to the user's other devices.
use crate::auth::DevUser;
use crate::util::{now, now_rfc3339, B64};
use crate::St;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::mpsc;

/// Per socket. A tablet's offer arrives with its ICE candidates in one burst (a few dozen frames at
/// most), which must all fit before the socket drains.
pub(crate) const QUEUE: usize = 64;

type Subs = HashMap<String, Vec<(u64, String, mpsc::Sender<String>)>>;

#[derive(Default)]
pub struct Hub {
    subs: Mutex<Subs>,
    next: AtomicU64,
}

impl Hub {
    pub(crate) fn add(&self, uid: &str, dev: &str, tx: mpsc::Sender<String>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(uid.into())
            .or_default()
            .push((id, dev.into(), tx));
        id
    }

    fn remove(&self, uid: &str, id: u64) {
        if let Some(v) = self
            .subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(uid)
        {
            v.retain(|s| s.0 != id);
        }
    }

    /// Skips sockets of the source device.
    fn publish(&self, uid: &str, src: &str, msg: &str) {
        self.send(uid, |dev| dev != src, msg)
    }

    /// Only the sockets of device `dev`.
    fn send_to(&self, uid: &str, dev: &str, msg: &str) {
        self.send(uid, |d| d == dev, msg)
    }

    /// A full queue (`QUEUE`) drops the message.
    fn send(&self, uid: &str, to: impl Fn(&str) -> bool, msg: &str) {
        if let Some(v) = self.subs.lock().unwrap_or_else(|e| e.into_inner()).get(uid) {
            for (_, dev, tx) in v.iter().filter(|s| to(&s.1)) {
                if tx.try_send(msg.to_string()).is_err() {
                    tracing::debug!("ws queue full for {uid}/{dev}, dropped");
                }
            }
        }
    }
}

/// Sends `SyncComplete` and returns its message id (Unix ns).
pub fn sync_complete(st: &St, uid: &str, src_device: &str) -> String {
    let id = now().as_nanos().to_string();
    let msg = serde_json::json!({"message": {"attributes": {
        "auth0UserID": uid, "event": "SyncComplete", "sourceDeviceDesc": "", "sourceDeviceID": src_device
    }, "messageid": id}});
    st.hub.publish(uid, src_device, &msg.to_string());
    id
}

/// The legacy server's full frame: `data` is the base64 of the JSON payload.
fn frame(uid: &str, src: &str, event: &str, payload: &Value) -> String {
    let id = crate::util::uuid();
    let t = now_rfc3339();
    json!({"message": {"attributes": {
        "auth0UserID": uid, "event": event, "sourceDeviceDesc": "", "sourceDeviceID": src
    }, "data": B64.encode(payload.to_string()), "messageId": id, "message_id": id, "messageid": id,
       "publishTime": t, "publish_time": t}})
    .to_string()
}

/// Screen share signaling to device `to`, or to all the user's other devices when `to` is None.
/// Signaling is always a JSON object (it gets `sourceDeviceID` added); anything else is not relayed,
/// only kept in the room for the web viewer.
pub fn screenshare_message(st: &St, uid: &str, src: &str, to: Option<&str>, payload: &Value) {
    let Some(mut p) = payload.as_object().cloned() else {
        tracing::debug!("screenshare: payload from {src} is not an object, not relayed");
        return;
    };
    p.insert("sourceDeviceID".into(), src.into());
    let m = frame(uid, src, "ScreenshareMessage", &Value::Object(p));
    match to {
        Some(dev) => st.hub.send_to(uid, dev, &m),
        None => st.hub.publish(uid, src, &m),
    }
}

/// Tells the user's other devices a room opened, so a viewer already running joins it.
pub fn screenshare_room_created(st: &St, uid: &str, src: &str, room_id: &str) {
    let m = frame(
        uid,
        src,
        "ScreenshareRoomCreated",
        &json!({"roomId": room_id}),
    );
    st.hub.publish(uid, src, &m);
}

pub fn routes() -> Router<St> {
    Router::new().route("/notifications/ws/json/1", get(ws))
}

async fn ws(State(st): State<St>, u: DevUser, up: WebSocketUpgrade) -> Response {
    up.on_upgrade(move |sock| run(st, u, sock))
}

async fn run(st: St, u: DevUser, mut sock: WebSocket) {
    let (tx, mut rx) = mpsc::channel::<String>(QUEUE);
    let id = st.hub.add(&u.uid, &u.device_id, tx);
    tracing::info!("ws connected: {} {}", u.uid, u.device_id);
    loop {
        tokio::select! {
            m = rx.recv() => {
                let Some(m) = m else { break };
                let sent = tokio::time::timeout(Duration::from_secs(10), sock.send(Message::Text(m.into()))).await;
                if !matches!(sent, Ok(Ok(()))) { break; }
            }
            r = sock.recv() => if matches!(r, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) { break },
        }
    }
    st.hub.remove(&u.uid, id);
    tracing::info!("ws closed: {} {}", u.uid, u.device_id);
}
