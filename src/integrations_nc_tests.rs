//! Nextcloud integrations through the real router, against the fake server in webdav_fake.rs.
use crate::test_util_ui::*;
use crate::webdav_fake::{Fake, PASS};
use serde_json::{json, Value};

fn cfg(url: &str, pass: &str, maps: Value) -> Value {
    json!({"name": "Cloud", "provider": "nextcloud", "url": url, "user": "alice",
           "appPassword": pass, "mappings": maps})
}

fn maps(paths: &[(&str, &str)]) -> Value {
    paths
        .iter()
        .map(|(r, f)| json!({"remotePath": r, "rmFolder": f}))
        .collect()
}

#[tokio::test]
async fn nextcloud_crud_keeps_the_app_password_secret() {
    let f = Fake::start().await;
    let u = ui();
    u.register("admin@x", "pw").await;
    u.register("bob@x", "pw").await;
    let (admin, bob) = (
        u.session("admin@x", "pw").await,
        u.session("bob@x", "pw").await,
    );
    let post = |c: &str, b: Value| {
        let c = c.to_string();
        let u = &u;
        async move {
            u.req("POST", "/ui/api/integrations", &c, &b.to_string())
                .await
        }
    };
    let ok = maps(&[("Books/", "f-1"), ("Papers", "f-2")]);

    let r = post(&admin, cfg(&f.url, PASS, ok.clone())).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let nc = &r.json()["Nextcloud"];
    assert_eq!(
        (&nc["userId"], &nc["secretSet"]),
        (&json!("alice"), &json!(true))
    );
    assert_eq!(nc["mappings"][0]["remotePath"], "Books");
    assert!(!nc["mappings"][0]["id"].as_str().unwrap().is_empty());
    let id = r.json()["ID"].as_str().unwrap().to_string();
    assert_eq!(post(&bob, cfg(&f.url, PASS, ok.clone())).await.status, 403);

    let bad = |e: &str| json!({"error": e});
    let url_err = bad("The Nextcloud URL must be http(s)://host[/path], without a user name.");
    for u in ["https://h/nc?x=1", "ftp://h", "https://a:b@h"] {
        let r = post(&admin, cfg(u, PASS, ok.clone())).await;
        assert_eq!((r.status, r.json()), (400, url_err.clone()), "{u}");
    }
    let overlap =
        "Mappings \"Books\" and \"Books/Sub\" overlap; each folder can be in one mapping only.";
    for (body, want) in [
        // clear text to a public host only with allowInsecureHttp; refused before any request
        (
            cfg("http://cloud.example.com", PASS, ok.clone()),
            bad("Use https:// or allow clear-text http explicitly."),
        ),
        (cfg(&f.url, "", ok.clone()), bad("Enter an app password.")),
        (
            cfg(&f.url, PASS, json!([])),
            bad("Add at least one folder mapping."),
        ),
        (
            cfg(
                &f.url,
                PASS,
                maps(&[("Books", "f-1"), ("Books/Sub", "f-2")]),
            ),
            bad(overlap),
        ),
        (
            cfg(&f.url, PASS, maps(&[("A", "f-1"), ("B", "f-1")])),
            bad("Mappings \"A\" and \"B\" overlap; each folder can be in one mapping only."),
        ),
        (
            cfg(&f.url, PASS, maps(&[("A", "f/1")])),
            bad("Pick an rmshelf folder."),
        ),
        (
            cfg(&f.url, "wrong", ok.clone()),
            bad("Nextcloud login failed: Nextcloud refused the user name or app password"),
        ),
    ] {
        let r = post(&admin, body).await;
        assert_eq!((r.status, r.json()), (400, want));
    }
    for p in ["/Books", "a/../b", "a//b", "a\u{7}b", ""] {
        let r = post(&admin, cfg(&f.url, PASS, maps(&[(p, "")]))).await;
        assert_eq!(r.status, 400, "{p:?}: {}", r.body);
    }

    // blank password on update keeps the saved one (the fake only accepts the right one)...
    let path = format!("/ui/api/integrations/{id}");
    let keep = cfg(&f.url, "", ok.clone()).to_string();
    let r = u.req("PUT", &path, &admin, &keep).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // an edit without `provider` stays nextcloud (an old client must not reset it to localfs)
    let mut b = cfg(&f.url, "", ok.clone());
    b.as_object_mut().unwrap().remove("provider");
    let r = u.req("PUT", &path, &admin, &b.to_string()).await;
    assert_eq!(
        (r.status, &r.json()["Provider"]),
        (200, &json!("nextcloud"))
    );
    // an unknown id is a 404 before any login attempt
    let gone = cfg("https://cloud.example.com", PASS, ok.clone()).to_string();
    let r = u
        .req("PUT", "/ui/api/integrations/nope", &admin, &gone)
        .await;
    assert_eq!(r.status, 404);
    // ...but never towards another server: it would receive the saved password
    let moved = cfg("http://127.0.0.1:1", "", ok).to_string();
    let r = u.req("PUT", &path, &admin, &moved).await;
    assert_eq!((r.status, r.json()), (400, bad("Enter an app password.")));

    let r = u.req("GET", "/ui/api/integrations", &admin, "").await;
    assert_eq!(r.json()[0]["Nextcloud"]["secretSet"], true);
    let r2 = u.req("DELETE", &path, &admin, "").await;
    assert_eq!(r2.status, 202);
    let ev = crate::audit::recent(&u.st.db, 50).unwrap();
    assert!(ev
        .iter()
        .any(|e| e.event == "integration.updated" && e.detail.contains("nextcloud")));
    for s in [
        &r.body,
        &ev.iter().map(|e| e.detail.clone()).collect::<String>(),
    ] {
        assert!(!s.contains(PASS), "secret leaked: {s}");
    }
}
