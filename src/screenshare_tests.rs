//! Screen share rooms (PROTOCOL 10.2): the store and the device routes.
use crate::screenshare::{Msg, Rooms};
use crate::test_util_ui::{ip, ui, Res, Ui};
use serde_json::{json, Value};
use std::time::Duration;

fn msg(kind: &'static str, payload: Value) -> Msg {
    Msg {
        kind,
        client_id: "RM-1".into(),
        target_client_id: String::new(),
        payload,
    }
}

#[test]
fn rooms_are_per_owner_capped_and_expire() {
    let r = Rooms::default();
    let a = r.create("a", "RM-1");
    assert!(r.info("b", &a.id).is_none());
    assert!(!r.keepalive("b", "RM-2", &a.id));
    r.delete("b", &a.id);
    assert!(r.info("a", &a.id).is_some());
    assert_eq!(r.push("b", &a.id, msg("direct", json!({}))), Err(404));

    // a fifth room evicts the oldest
    let ids: Vec<String> = (0..4).map(|_| r.create("a", "RM-1").id).collect();
    assert!(r.info("a", &a.id).is_none());
    assert_eq!(r.active("a").unwrap().id, ids[3]);
    assert!(r.active("b").is_none());

    // keepalive re-creates a UUID room after a restart, never a made-up id
    let gone = crate::util::uuid();
    assert!(r.keepalive("b", "RM-2", &gone));
    assert!(r.info("b", &gone).unwrap().clients[0].is_owner);
    assert!(!r.keepalive("b", "RM-2", "not-a-uuid"));

    std::thread::sleep(Duration::from_millis(5));
    r.expire(Duration::ZERO);
    assert!(r.active("a").is_none() && r.active("b").is_none());
}

#[test]
fn broadcast_clears_and_messages_are_capped() {
    let r = Rooms::default();
    let id = r.create("a", "RM-1").id;
    for (k, t) in [("direct", "old"), ("broadcast", "request-offer")] {
        r.push("a", &id, msg(k, json!({ "type": t }))).unwrap();
    }
    let m = r.messages("a", &id, 0).unwrap();
    assert_eq!((m.len(), m[0].kind), (1, "broadcast"));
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

#[tokio::test]
async fn device_routes() {
    let u = ui();
    let (a, b) = (tablet(&u, "a@x").await, tablet(&u, "b@x").await);
    let base = "/screenshare/v1/rooms";
    assert_eq!(u.req("POST", base, "", "").await.status, 401);
    assert_eq!(
        dev(&u, &a, "POST", &format!("{base}/join-active"), "")
            .await
            .status,
        404
    );

    let r = dev(&u, &a, "POST", base, "").await;
    assert_eq!(r.status, 201, "{}", r.body);
    let j = r.json();
    let id = j["roomId"].as_str().unwrap().to_string();
    assert_eq!(
        j["iceServers"],
        json!([{"url": "stun:stun.l.google.com:19302"}])
    );
    let room = format!("{base}/{id}");

    let j = dev(&u, &a, "POST", &format!("{base}/join-active"), "")
        .await
        .json();
    assert_eq!(j["roomId"], id.as_str());
    assert_eq!(
        j["clients"],
        json!([{"clientId": "RM-1", "userId": "a@x", "isOwner": true}])
    );
    assert_eq!(
        dev(&u, &a, "GET", &room, "").await.json()["roomId"],
        id.as_str()
    );

    // another user sees nothing and cannot touch the room
    assert_eq!(dev(&u, &b, "GET", &room, "").await.status, 404);
    assert_eq!(
        dev(&u, &b, "POST", &format!("{room}/keepalive"), "")
            .await
            .status,
        404
    );
    let bc = format!("{room}/messages/broadcast");
    assert_eq!(dev(&u, &b, "POST", &bc, "{}").await.status, 404);
    assert_eq!(dev(&u, &b, "DELETE", &room, "").await.status, 204);
    assert_eq!(dev(&u, &a, "GET", &room, "").await.status, 200);

    assert_eq!(
        dev(&u, &a, "POST", &bc, r#"{"type":"x"}"#).await.status,
        200
    );
    assert_eq!(dev(&u, &a, "POST", &bc, "nope").await.status, 400);
    let dc = format!("{room}/messages/direct");
    let d = r#"{"targetClientId":"web","payload":{"type":"webtrc","payload":{"type":"offer"}}}"#;
    assert_eq!(dev(&u, &a, "POST", &dc, d).await.status, 200);
    assert_eq!(dev(&u, &a, "POST", &dc, "{}").await.status, 400);
    let big = format!(r#"{{"payload":"{}"}}"#, "x".repeat(70_000));
    assert_eq!(dev(&u, &a, "POST", &dc, big).await.status, 413);
    let other = format!("{room}/messages/other");
    assert_eq!(dev(&u, &a, "POST", &other, "{}").await.status, 404);
    let m = u.st.rooms.messages("a@x", &id, 0).unwrap();
    assert_eq!((m.len(), m[1].target_client_id.as_str()), (2, "web"));

    assert_eq!(
        dev(&u, &a, "POST", &format!("{room}/keepalive"), "")
            .await
            .status,
        200
    );
    assert_eq!(dev(&u, &a, "DELETE", &room, "").await.status, 204);
    assert_eq!(dev(&u, &a, "GET", &room, "").await.status, 404);
    // a room the server forgot (restart) comes back on keepalive
    let ka = dev(&u, &a, "POST", &format!("{room}/keepalive"), "").await;
    assert_eq!(ka.status, 200);
    assert_eq!(dev(&u, &a, "GET", &room, "").await.status, 200);
}
