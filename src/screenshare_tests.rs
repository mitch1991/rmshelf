//! Screen share rooms (PROTOCOL 10.2): the store and the device routes.
use crate::screenshare::{Msg, Rooms};
use crate::test_util_ui::{ip, ui, Res, Ui};
use serde_json::{json, Value};
use std::time::Duration;

fn msg(kind: &'static str, payload: Value) -> Msg {
    Msg {
        kind,
        seq: 0,
        client_id: "RM-1".into(),
        target_client_id: String::new(),
        payload,
    }
}

fn id(room: &Value) -> String {
    room["roomId"].as_str().unwrap().into()
}

#[test]
fn rooms_are_per_owner_capped_and_expire() {
    let r = Rooms::default();
    let a = id(&r.create("a", "RM-1"));
    assert_eq!(r.push("b", &a, msg("direct", json!({}))), Err(404));
    // a fifth room evicts the oldest
    let ids: Vec<String> = (0..4).map(|_| id(&r.create("a", "RM-1"))).collect();
    assert!(r.info("a", &a).is_none());
    assert_eq!(id(&r.active("a").unwrap()), ids[3]);
    assert!(r.active("b").is_none());

    // keepalive re-creates a UUID room after a restart, never a made-up id
    let gone = crate::util::uuid();
    assert!(r.keepalive("b", "RM-2", &gone));
    assert!(r.info("b", &gone).unwrap()["clients"][0]["isOwner"] == true);
    assert!(!r.keepalive("b", "RM-2", "not-a-uuid"));

    std::thread::sleep(Duration::from_millis(5));
    r.expire(Duration::ZERO);
    assert!(r.active("a").is_none() && r.active("b").is_none());
}

#[test]
fn broadcast_clears_and_messages_are_capped() {
    let r = Rooms::default();
    let id = id(&r.create("a", "RM-1"));
    for (k, t) in [("direct", "old"), ("broadcast", "request-offer")] {
        r.push("a", &id, msg(k, json!({ "type": t }))).unwrap();
    }
    let m = r.messages("a", &id, 0).unwrap();
    assert_eq!((m.len(), m[0].kind), (1, "broadcast"));
    // the cursor is a sequence, not a position: a later broadcast still shows up after it
    r.push("a", &id, msg("direct", json!({}))).unwrap();
    let cur = r.messages("a", &id, 0).unwrap()[1].seq;
    r.push("a", &id, msg("broadcast", json!({"type": "offer"})))
        .unwrap();
    let after = r.messages("a", &id, cur).unwrap();
    assert_eq!(
        (after.len(), after[0].payload["type"].as_str()),
        (1, Some("offer"))
    );
    let big = json!("x".repeat(600_000));
    r.push("a", &id, msg("direct", big.clone())).unwrap();
    assert_eq!(r.push("a", &id, msg("direct", big)), Err(429));
    r.push("a", &id, msg("broadcast", json!({}))).unwrap();
    for _ in 1..256 {
        r.push("a", &id, msg("direct", json!({}))).unwrap();
    }
    assert_eq!(r.push("a", &id, msg("direct", json!({}))), Err(429));
}

async fn tablet(u: &Ui, uid: &str) -> String {
    u.register(uid, "pw").await;
    let code = crate::codes::new_code(&u.st.db, uid).unwrap();
    let b = json!({"code": code, "deviceDesc": "remarkable", "deviceID": "RM-1"}).to_string();
    let d = u.req("POST", "/token/json/2/device/new", "", &b).await;
    assert_eq!(d.status, 200, "{}", d.body);
    let r = dev(u, &d.body, "POST", "/token/json/2/user/new", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    r.body
}

async fn dev(
    u: &Ui,
    tok: &str,
    method: &str,
    path: &str,
    body: impl Into<axum::body::Body>,
) -> Res {
    let h = format!("Bearer {tok}");
    u.call(method, path, &ip(), &[("authorization", &h)], body)
        .await
}

async fn code(u: &Ui, tok: &str, method: &str, path: &str, body: &str) -> u16 {
    dev(u, tok, method, path, body.to_string()).await.status
}

#[tokio::test]
async fn device_routes() {
    let u = ui();
    let (a, b) = (tablet(&u, "a@x").await, tablet(&u, "b@x").await);
    let (base, join) = ("/screenshare/v1/rooms", "/screenshare/v1/rooms/join-active");
    assert_eq!(u.req("POST", base, "", "").await.status, 401);
    assert_eq!(code(&u, &a, "POST", join, "").await, 404);

    let r = dev(&u, &a, "POST", base, "").await;
    assert_eq!(r.status, 201, "{}", r.body);
    let id = r.json()["roomId"].as_str().unwrap().to_string();
    let stun = json!([{"url": "stun:stun.l.google.com:19302"}]);
    assert_eq!(r.json()["iceServers"], stun);
    let (room, ka) = (format!("{base}/{id}"), format!("{base}/{id}/keepalive"));
    let j = dev(&u, &a, "POST", join, "").await.json();
    let owner = json!([{"clientId": "RM-1", "userId": "a@x", "isOwner": true}]);
    assert_eq!(
        (j["roomId"].as_str(), &j["clients"]),
        (Some(id.as_str()), &owner)
    );
    assert_eq!(dev(&u, &a, "GET", &room, "").await.json()["roomId"], *id);

    // another user sees nothing and cannot touch the room
    let (bc, dc) = (
        format!("{room}/messages/broadcast"),
        format!("{room}/messages/direct"),
    );
    for (m, p) in [("GET", &room), ("POST", &ka), ("POST", &bc)] {
        assert_eq!(code(&u, &b, m, p, "{}").await, 404, "{m} {p}");
    }
    assert_eq!(code(&u, &b, "DELETE", &room, "").await, 204);
    assert_eq!(code(&u, &a, "GET", &room, "").await, 200);

    assert_eq!(code(&u, &a, "POST", &bc, r#"{"type":"x"}"#).await, 200);
    assert_eq!(code(&u, &a, "POST", &bc, "nope").await, 400);
    let d = r#"{"targetClientId":"web","payload":{"type":"webtrc","payload":{"type":"offer"}}}"#;
    assert_eq!(code(&u, &a, "POST", &dc, d).await, 200);
    assert_eq!(code(&u, &a, "POST", &dc, "{}").await, 400);
    let big = format!(r#"{{"payload":"{}"}}"#, "x".repeat(70_000));
    assert_eq!(code(&u, &a, "POST", &dc, &big).await, 413);
    let other = dev(&u, &a, "POST", &format!("{room}/messages/other"), "{}").await;
    assert_eq!(
        (other.status, other.json()["error"].as_str()),
        (404, Some("unknown message route"))
    );
    let m = u.st.rooms.messages("a@x", &id, 0).unwrap();
    assert_eq!((m.len(), m[1].target_client_id.as_str()), (2, "web"));

    assert_eq!(code(&u, &a, "POST", &ka, "").await, 200);
    assert_eq!(code(&u, &a, "DELETE", &room, "").await, 204);
    assert_eq!(code(&u, &a, "GET", &room, "").await, 404);
    // a room the server forgot (restart) comes back on keepalive
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 200);
    assert_eq!(code(&u, &a, "GET", &room, "").await, 200);
}
