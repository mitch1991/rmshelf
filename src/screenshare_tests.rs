//! Screen share rooms (PROTOCOL 10.2): the store and the device routes.
use crate::config::ice_servers;
use crate::screenshare::{Msg, Rooms, STOPPED};
use crate::test_util_ui::{ip, ui, ui_cfg, Res, Ui, SECRET};
use base64::Engine;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc::{channel, Receiver};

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
fn ice_servers_split_into_single_url_entries() {
    assert_eq!(
        ice_servers(None),
        vec![json!({"url": "stun:stun.l.google.com:19302"})]
    );
    for bad in ["not json", "[]", r#"[{"username":"u"},1]"#] {
        assert_eq!(ice_servers(Some(bad)), ice_servers(None), "{bad}");
    }
    let raw = r#"[{"urls":["turn:a:3478","turn:b:3478"],"username":"u","credential":"c"},
                  {"url":"stun:s"},{"urls":"stun:t"},{"username":"no-url"},"junk"]"#;
    assert_eq!(
        ice_servers(Some(raw)),
        vec![
            json!({"url": "turn:a:3478", "username": "u", "credential": "c"}),
            json!({"url": "turn:b:3478", "username": "u", "credential": "c"}),
            json!({"url": "stun:s"}),
            json!({"url": "stun:t"}),
        ]
    );
}

#[test]
fn rooms_are_per_owner_capped_and_expire() {
    let r = Rooms::default();
    let a = id(&r.create("a", "RM-1"));
    assert!(r.info("b", &a).is_none());
    assert!(r.keepalive("b", "RM-2", &a).is_none());
    r.delete("b", &a);
    assert!(r.info("a", &a).is_some());
    assert_eq!(r.push("b", &a, msg("direct", json!({}))), Err(404));

    // a fifth room evicts the oldest
    let ids: Vec<String> = (0..4).map(|_| id(&r.create("a", "RM-1"))).collect();
    assert!(r.info("a", &a).is_none());
    assert_eq!(id(&r.active("a").unwrap()), ids[3]);
    assert!(r.active("b").is_none());

    // keepalive re-creates a room the server forgot (restart), only from an id minted for the caller
    let gone = id(&r.create("b", "RM-2"));
    std::thread::sleep(Duration::from_millis(5));
    r.expire(Duration::ZERO, STOPPED);
    assert!(r.keepalive("a", "RM-1", &gone).is_none());
    assert!(r.keepalive("b", "RM-2", &crate::util::uuid()).is_none());
    assert_eq!(r.keepalive("b", "RM-2", &gone), Some(true));
    assert_eq!(r.keepalive("b", "RM-2", &gone), Some(false));
    assert!(r.info("b", &gone).unwrap()["clients"][0]["isOwner"] == true);
    assert!(r.keepalive("b", "RM-2", "not-a-uuid").is_none());
    // a deleted or evicted room's id stays its owner's
    r.delete("b", &gone);
    assert!(r.keepalive("a", "RM-1", &gone).is_none());
    assert_eq!(r.keepalive("b", "RM-2", &gone), Some(true));
    assert!(r.keepalive("b", "RM-2", &a).is_none()); // evicted, still a's

    std::thread::sleep(Duration::from_millis(5));
    r.expire(Duration::ZERO, STOPPED);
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

#[tokio::test]
async fn wait_for_offer_returns_offer_with_trailing_candidates() {
    let r = std::sync::Arc::new(Rooms::default());
    let room = id(&r.create("a", "RM-1"));
    let ask = msg("broadcast", json!({"type": "request-offer"}));
    let after = r.push("a", &room, ask).unwrap();
    let (r2, id2) = (r.clone(), room.clone());
    let tablet = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let offer = json!({"type": "webtrc", "payload": {"type": "offer", "description": "sdp"}});
        // another viewer's offer and request are not this viewer's
        for (from, to, p) in [
            ("RM-1", "web-b", offer.clone()),
            ("web-b", "", json!({"type": "request-offer"})),
            ("RM-1", "web-a", offer),
        ] {
            let mut m = msg("direct", p);
            (m.client_id, m.target_client_id) = (from.into(), to.into());
            r2.push("a", &id2, m).unwrap();
        }
        for c in ["c1", "c2"] {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let p = json!({"type": "webtrc", "payload": {"type": "candidate", "candidate": c}});
            r2.push("a", &id2, msg("direct", p)).unwrap();
        }
    });
    let w = r.wait_for_offer("a", &room, "web-a", after, Duration::from_secs(5));
    let got = w.await.unwrap();
    tablet.await.unwrap();
    let kinds: Vec<&str> = got
        .iter()
        .map(|m| m.payload["payload"]["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["offer", "candidate", "candidate"]);

    let ms = Duration::from_millis;
    let w = r.wait_for_offer("b", &room, "web-a", 0, ms(10)).await;
    assert_eq!(w.unwrap_err(), 404);
    let quiet = id(&r.create("a", "RM-1"));
    let w = r.wait_for_offer("a", &quiet, "web-a", 0, ms(100)).await;
    assert_eq!(w.unwrap_err(), 504);
    // a room that goes during the wait is a 404 at once, not a timeout
    let (r2, q2) = (r.clone(), quiet.clone());
    tokio::spawn(async move {
        tokio::time::sleep(ms(50)).await;
        r2.stop("a", &q2)
    });
    let t = std::time::Instant::now();
    let w = r.wait_for_offer("a", &quiet, "web-a", 0, ms(2000)).await;
    assert_eq!(w.unwrap_err(), 404);
    assert!(t.elapsed() < ms(1000), "{:?}", t.elapsed());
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
    // a room the server forgot (restart) comes back on keepalive, for its owner only
    assert_eq!(code(&u, &b, "POST", &ka, "").await, 404);
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 200);
    assert_eq!(code(&u, &a, "GET", &room, "").await, 200);
}

/// A fake notifications socket of `uid`'s device `dev`.
fn sock(u: &Ui, uid: &str, dev: &str) -> Receiver<String> {
    let (tx, rx) = channel(crate::notifications::QUEUE);
    u.st.hub.add(uid, dev, tx);
    rx
}

/// The next frame's event and decoded `data`, or None when nothing is queued.
fn next(rx: &mut Receiver<String>) -> Option<(String, Value)> {
    let f: Value = serde_json::from_str(&rx.try_recv().ok()?).unwrap();
    let data = crate::util::B64
        .decode(f["message"]["data"].as_str()?)
        .unwrap();
    let ev = f["message"]["attributes"]["event"].as_str()?.to_string();
    Some((ev, serde_json::from_slice(&data).unwrap()))
}

#[tokio::test]
async fn signaling_is_relayed_to_devices() {
    let u = ui();
    let a = tablet(&u, "a@x").await;
    let (mut me, mut other, mut stranger) = (
        sock(&u, "a@x", "RM-1"),
        sock(&u, "a@x", "RM-2"),
        sock(&u, "b@x", "RM-2"),
    );
    let r = dev(&u, &a, "POST", "/screenshare/v1/rooms", "").await;
    let id = r.json()["roomId"].as_str().unwrap().to_string();
    let f: Value = serde_json::from_str(&other.try_recv().unwrap()).unwrap();
    let m = &f["message"];
    assert_eq!(
        m["attributes"],
        json!({"auth0UserID": "a@x", "event": "ScreenshareRoomCreated",
            "sourceDeviceDesc": "", "sourceDeviceID": "RM-1"})
    );
    assert_eq!(
        crate::util::B64
            .decode(m["data"].as_str().unwrap())
            .unwrap(),
        json!({"roomId": id}).to_string().as_bytes()
    );
    for k in [
        "messageId",
        "message_id",
        "messageid",
        "publishTime",
        "publish_time",
    ] {
        assert!(m[k].as_str().is_some_and(|v| !v.is_empty()), "{k}");
    }

    // a broadcast's envelope is unwrapped; the sender and other users get nothing
    let bc = format!("/screenshare/v1/rooms/{id}/messages/broadcast");
    let b = r#"{"payload":{"type":"offer","sdp":"v=0"}}"#;
    assert_eq!(code(&u, &a, "POST", &bc, b).await, 200);
    let offer = json!({"type": "offer", "sdp": "v=0", "sourceDeviceID": "RM-1"});
    assert_eq!(next(&mut other), Some(("ScreenshareMessage".into(), offer)));
    // a direct message reaches its target only
    let dc = format!("/screenshare/v1/rooms/{id}/messages/direct");
    let d = r#"{"targetClientId":"web","payload":{"type":"candidate"}}"#;
    assert_eq!(code(&u, &a, "POST", &dc, d).await, 200);
    let d = r#"{"targetClientId":"RM-2","payload":{"type":"answer"}}"#;
    assert_eq!(code(&u, &a, "POST", &dc, d).await, 200);
    let answer = json!({"type": "answer", "sourceDeviceID": "RM-1"});
    assert_eq!(
        next(&mut other),
        Some(("ScreenshareMessage".into(), answer))
    );
    for bad in ["{}", r#"{"payload":{"type":"answer"}}"#] {
        assert_eq!(code(&u, &a, "POST", &dc, bad).await, 400);
    }
    // only object payloads are signaling
    assert_eq!(code(&u, &a, "POST", &bc, r#"{"payload":"x"}"#).await, 200);
    assert_eq!(
        (next(&mut me), next(&mut other), next(&mut stranger)),
        (None, None, None)
    );

    // a restored room is announced again
    std::thread::sleep(Duration::from_millis(5));
    u.st.rooms.expire(Duration::ZERO, STOPPED);
    let ka = format!("/screenshare/v1/rooms/{id}/keepalive");
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 200);
    assert_eq!(next(&mut other).unwrap().0, "ScreenshareRoomCreated");
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 200);
    assert_eq!(next(&mut other), None);

    // an offer with a burst of candidates fits the socket queue
    assert_eq!(code(&u, &a, "POST", &bc, r#"{"type":"offer"}"#).await, 200);
    let c = r#"{"targetClientId":"RM-2","payload":{"type":"candidate"}}"#;
    for _ in 0..40 {
        assert_eq!(code(&u, &a, "POST", &dc, c).await, 200);
    }
    assert_eq!(std::iter::from_fn(|| next(&mut other)).count(), 41);
}

/// Waits for the next frame on a fake socket.
async fn recv(rx: &mut Receiver<String>) -> (String, Value) {
    for _ in 0..200 {
        if let Some(f) = next(rx) {
            return f;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no frame");
}

#[tokio::test]
async fn web_viewer_signals_with_tablet() {
    let u = ui();
    let a = tablet(&u, "web-a@x").await;
    let web = u.session("web-a@x", "pw").await;
    let ui = "/ui/api/screenshare";
    let r = u.req("GET", &format!("{ui}/room"), &web, "").await;
    assert_eq!(r.json()["error"], "no active session");
    let mut ws = sock(&u, "web-a@x", "RM-1");
    let r = dev(&u, &a, "POST", "/screenshare/v1/rooms", "").await;
    let id = r.json()["roomId"].as_str().unwrap().to_string();
    let j = u.req("GET", &format!("{ui}/room"), &web, "").await.json();
    assert_eq!(j["roomId"], *id);
    assert_eq!(j["clients"][0]["clientId"], "RM-1");
    assert_eq!(j["iceServers"][0]["url"], "stun:stun.l.google.com:19302");
    let r = u.req("GET", &format!("{ui}/room/{id}"), &web, "").await;
    assert_eq!((r.status, r.json()["roomId"].as_str()), (200, Some(&*id)));

    // the tablet answers the viewer's request-offer with an offer and its candidates
    let dc = format!("/screenshare/v1/rooms/{id}/messages/direct");
    let fake_tablet = async {
        let (ev, ask) = recv(&mut ws).await;
        assert_eq!(
            (ev, &ask["type"]),
            ("ScreenshareMessage".into(), &json!("request-offer"))
        );
        let cid = ask["clientId"].as_str().unwrap().to_string();
        assert!(cid.starts_with("web-") && ask["sourceDeviceID"] == *cid);
        let offer = json!({"type": "webtrc", "payload": {"type": "offer", "description": "v=0"}});
        let c = json!({"type": "webtrc", "payload": {"type": "candidate", "candidate": "c1", "mid": "0"}});
        for p in [offer, c] {
            let b = json!({"targetClientId": cid, "payload": p}).to_string();
            assert_eq!(code(&u, &a, "POST", &dc, &b).await, 200);
        }
        cid
    };
    let offer = format!("{ui}/offer");
    let (r, cid) = tokio::join!(u.req("GET", &offer, &web, ""), fake_tablet);
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["roomId"], *id);
    let m = j["messages"].as_array().unwrap();
    let kinds: Vec<_> = m.iter().map(|m| &m["payload"]["payload"]["type"]).collect();
    assert_eq!(kinds, [&json!("offer"), &json!("candidate")]);
    assert_eq!(m[0]["clientId"], "RM-1");
    assert_eq!(m[0]["targetClientId"], *cid);
    assert!(m[1]["seq"].as_u64() > m[0]["seq"].as_u64());

    // the answer reaches the tablet's socket only
    let ans = format!("{ui}/room/{id}/answer");
    let p = json!({"type": "webtrc", "payload": {"type": "answer", "description": "a=1"}});
    let b = json!({"targetClientId": "RM-1", "payload": p}).to_string();
    assert_eq!(u.req("POST", &ans, &web, &b).await.status, 202);
    let mut want = p.clone();
    want["sourceDeviceID"] = json!(cid);
    assert_eq!(recv(&mut ws).await, ("ScreenshareMessage".into(), want));
    for bad in [
        "nope",
        r#"{"targetClientId":"RM-1","payload":"x"}"#,
        r#"{"payload":{}}"#,
        r#"{"targetClientId":"RM-2","payload":{}}"#,
    ] {
        assert_eq!(u.req("POST", &ans, &web, bad).await.status, 400, "{bad}");
    }
    let big = json!({"targetClientId": "RM-1", "payload": {"x": "x".repeat(70_000)}}).to_string();
    assert_eq!(u.req("POST", &ans, &web, &big).await.status, 413);
    assert_eq!(next(&mut ws), None);

    // another user can't read, answer, ask for an offer or delete
    u.register("web-b@x", "pw").await;
    let other = u.session("web-b@x", "pw").await;
    let (room, answer) = (format!("room/{id}"), format!("room/{id}/answer"));
    for (m, p) in [
        ("GET", "room"),
        ("GET", &room),
        ("GET", "offer"),
        ("POST", &answer),
    ] {
        assert_eq!(st(&u, m, p, &other, &b).await, 404, "{m} {p}");
    }
    assert_eq!(st(&u, "DELETE", &room, &other, "").await, 204);
    assert_eq!(st(&u, "GET", "room", &web, "").await, 200);
    assert_eq!(st(&u, "GET", "room", "", "").await, 401);
    assert_eq!(st(&u, "DELETE", &room, &web, "").await, 204);
    assert_eq!(st(&u, "GET", "room", &web, "").await, 404);
    // the viewer's stop sticks: the tablet's keepalive does not bring the room back
    let ka = format!("/screenshare/v1/rooms/{id}/keepalive");
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 404);
    assert_eq!(st(&u, "GET", "room", &web, "").await, 404);
    u.st.rooms.expire(Duration::from_secs(60), STOPPED);
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 404);
    // once the stop is pruned, keepalive restores the room again
    u.st.rooms.expire(Duration::from_secs(60), Duration::ZERO);
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 200);
    // a stop on a room the server has forgotten (restart, expiry) sticks too
    u.st.rooms.expire(Duration::ZERO, STOPPED);
    assert_eq!(st(&u, "DELETE", &room, &web, "").await, 204);
    assert_eq!(code(&u, &a, "POST", &ka, "").await, 404);
}

/// The status of a web viewer request to /ui/api/screenshare/`p`.
async fn st(u: &Ui, m: &str, p: &str, cookie: &str, body: &str) -> u16 {
    let path = format!("/ui/api/screenshare/{p}");
    u.req(m, &path, cookie, body).await.status
}

#[tokio::test]
async fn web_offer_times_out_and_is_rate_limited() {
    let u = ui();
    let a = tablet(&u, "web-t@x").await;
    let web = u.session("web-t@x", "pw").await;
    assert_eq!(code(&u, &a, "POST", "/screenshare/v1/rooms", "").await, 201);
    let r = u.req("GET", "/ui/api/screenshare/offer", &web, "").await;
    assert_eq!(r.json()["error"], "timeout waiting for offer");
    // one open wait per browser: a newer request (a reload) ends the older one with 409
    let o = "/ui/api/screenshare/offer";
    let (r1, r2) = tokio::join!(u.req("GET", o, &web, ""), u.req("GET", o, &web, ""));
    let mut got = [r1.status, r2.status];
    got.sort();
    assert_eq!(got, [409, 504]);
    // per user: 10 a minute (a room-less user answers fast)
    u.register("web-rl@x", "pw").await;
    let rl = u.session("web-rl@x", "pw").await;
    for _ in 0..10 {
        assert_eq!(st(&u, "GET", "offer", &rl, "").await, 404);
    }
    let r = u.req("GET", "/ui/api/screenshare/offer", &rl, "").await;
    assert_eq!((r.status, r.hdr("retry-after").is_empty()), (429, false));
}

#[tokio::test]
async fn screenshare_flag_gates_scope_and_routes() {
    for on in [true, false] {
        let u = ui_cfg(|c| c.screenshare = on);
        let tok = tablet(&u, "a@x").await;
        let c: Value = crate::auth::verify(SECRET, &tok).unwrap();
        let scopes = if on {
            "intgr screenshare docedit sync:tortoise"
        } else {
            "intgr docedit sync:tortoise"
        };
        assert_eq!(c["scopes"], scopes);
        let r = dev(&u, &tok, "POST", "/screenshare/v1/rooms", "").await;
        assert_eq!(r.status, if on { 201 } else { 404 }, "{}", r.body);
        if !on {
            let id = crate::util::uuid();
            let ka = format!("/screenshare/v1/rooms/{id}/keepalive");
            assert_eq!(code(&u, &tok, "POST", &ka, "").await, 404);
            assert_eq!(
                u.req("POST", "/screenshare/v1/rooms", "", "").await.status,
                404
            );
            let web = u.session("a@x", "pw").await;
            for p in ["room", "offer", &format!("room/{id}")] {
                assert_eq!(st(&u, "GET", p, &web, "").await, 404, "{p}");
            }
            let r = u.req("GET", "/ui/api/screenshare/room", &web, "").await;
            assert_eq!(r.json()["error"], "not found"); // not "no active session"
        }
    }
}
