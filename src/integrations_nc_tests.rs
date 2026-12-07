//! Nextcloud integrations through the real router, against the fake server in webdav_fake.rs.
use crate::test_util_ui::*;
use crate::webdav_fake::{Fake, PASS};
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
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
    assert_eq!(
        (&nc["direction"], &nc["debounceMin"]),
        (&json!("both"), &json!(10))
    );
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
            {
                let mut c = cfg(&f.url, PASS, ok.clone());
                c["intervalMin"] = json!(0);
                c
            },
            bad("The sync interval must be 1 to 1440 minutes."),
        ),
        (
            {
                let mut c = cfg(&f.url, PASS, ok.clone());
                c["direction"] = json!("sideways");
                c
            },
            bad("Sync direction must be off, nc_to_rm, rm_to_nc or both."),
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
    // ...and mappings sent without ids keep theirs (they key the sync state), as do sync
    // settings the form leaves out
    let ids = |r: &Res| r.json()["Nextcloud"]["mappings"].clone();
    let before = ids(&r);
    let mut b = cfg(&f.url, "", ok.clone());
    b["paused"] = json!(true);
    assert_eq!(
        ids(&u.req("PUT", &path, &admin, &b.to_string()).await),
        before
    );
    let r = u.req("PUT", &path, &admin, &keep).await;
    assert_eq!(
        (ids(&r), &r.json()["Nextcloud"]["paused"]),
        (before, &json!(true))
    );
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
    assert_eq!(u.req("DELETE", &path, &admin, "").await.status, 404);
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

/// Pairs a tablet for `uid` and returns its user token (as in integrations_tests.rs).
pub async fn tablet(u: &Ui, uid: &str) -> String {
    let code = crate::codes::new_code(&u.st.db, uid).unwrap();
    let b = json!({"code": code, "deviceDesc": "remarkable", "deviceID": "RM-1"}).to_string();
    let d = u.req("POST", "/token/json/2/device/new", "", &b).await;
    let h = format!("Bearer {}", d.body);
    let hs = [("authorization", h.as_str())];
    let r = u
        .call("POST", "/token/json/2/user/new", &ip(), &hs, "")
        .await;
    r.body
}

#[tokio::test]
async fn nextcloud_tablet_browse_download_upload() {
    let f = Fake::start().await;
    {
        let mut fs = f.fs.lock().unwrap();
        for d in ["Books", "Books/Deep", "Papers", "Private"] {
            fs.put(d, None);
        }
        for (p, b) in [
            ("Books/a.pdf", "%PDF a"),
            ("Books/.h.pdf", "x"),
            ("Books/n.txt", "x"),
            ("Books/Deep/c.epub", "PK"),
            ("Private/s.pdf", "secret"),
        ] {
            fs.put(p, Some(b.as_bytes()));
        }
    }
    let u = ui();
    u.register("admin@x", "pw").await;
    let admin = u.session("admin@x", "pw").await;
    let ok = maps(&[("Books", "f-1"), ("Papers", "f-2"), ("Gone", "f-3")]);
    let body = cfg(&f.url, PASS, ok).to_string();
    let r = u.req("POST", "/ui/api/integrations", &admin, &body).await;
    let iid = r.json()["ID"].as_str().unwrap().to_string();
    let tok = tablet(&u, "admin@x").await;
    let auth = format!("Bearer {tok}");
    let dev = |m: &'static str, p: String, h: &'static str, b: &'static str| {
        let (u, auth) = (&u, auth.clone());
        async move {
            u.call(
                m,
                &p,
                &ip(),
                &[("authorization", &auth), ("content-length", h)],
                b,
            )
            .await
        }
    };
    let get = |p: String| dev("GET", p, "0", "");
    let id = |p: &str| URL_SAFE.encode(p);

    // tablets only know localfs
    let v = get("/integrations/v1/".into()).await.json();
    assert_eq!(v["integrations"][0]["providerType"], "localfs");

    // the root lists the mapped folders (a missing one is skipped), never the rest of the account
    let r = get(format!("/integrations/v1/{iid}/folders/root?folderDepth=3")).await;
    let v = r.json();
    assert_eq!(v["name"], "Nextcloud");
    let subs: Vec<_> = v["subFolders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].clone())
        .collect();
    assert_eq!(subs, [json!("Books"), json!("Papers")]);
    let books = &v["subFolders"][0];
    assert_eq!(
        books["files"].as_array().unwrap().len(),
        1,
        "pdf/epub only, no dot files"
    );
    assert_eq!(
        (&books["files"][0]["id"], &books["files"][0]["size"]),
        (&json!(id("/Books/a.pdf")), &json!(6))
    );
    assert_eq!(books["subFolders"][0]["files"][0]["name"], "c");
    for p in ["/Private", "/Private/s.pdf", "/Book", "/Gone"] {
        let r = get(format!("/integrations/v1/{iid}/folders/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
        let r = get(format!("/integrations/v1/{iid}/files/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
    }

    // also at the default depth 1, where mapped folders are only checked, not listed
    let v = get(format!("/integrations/v1/{iid}/folders/{}", id("/")))
        .await
        .json();
    assert_eq!(
        (
            v["name"].as_str(),
            v["subFolders"].as_array().unwrap().len()
        ),
        (Some("Nextcloud"), 2)
    );

    let a = id("/Books/a.pdf");
    let r = get(format!("/integrations/v1/{iid}/files/{a}/metadata")).await;
    assert_eq!(
        (&r.json()["name"], &r.json()["fileType"]),
        (&json!("a.pdf"), &json!("pdf"))
    );
    let r = get(format!("/integrations/v1/{iid}/files/{a}")).await;
    assert_eq!((r.body.as_str(), r.hdr("content-length")), ("%PDF a", "6"));

    // upload: never overwrites (412 → "x (2).pdf"), top level goes to the first mapping
    let up = |folder: &str| format!("/integrations/v1/{iid}/files/{folder}?name=a&fileType=pdf");
    let r = dev("POST", up(&id("/Books")), "3", "new").await;
    assert_eq!(r.json(), json!({"id": id("/Books/a (2).pdf")}));
    assert_eq!(f.get("Books/a.pdf").unwrap().data.unwrap(), b"%PDF a");
    let r = dev("POST", up("root"), "3", "top").await;
    assert_eq!(r.json(), json!({"id": id("/Books/a (3).pdf")}));
    assert_eq!(dev("POST", up(&id("/Private")), "1", "x").await.status, 404);
    // a file id as the folder is refused before the body is stored anywhere
    assert_eq!(
        dev("POST", up(&id("/Books/a.pdf")), "1", "x").await.status,
        404
    );
    // the size cap is the shared handler's: a declared length over it is refused before upload
    assert_eq!(
        dev("POST", up("root"), "999999999999", "x").await.status,
        413
    );
    assert!(f.get("Books/a (4).pdf").is_none());

    // a file deleted on Nextcloud is a plain 404 for the tablet
    f.fs.lock().unwrap().nodes.clear();
    let r = get(format!("/integrations/v1/{iid}/files/{a}")).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn nextcloud_test_connection() {
    const NEW: &str = "/ui/api/integrations/test";
    let f = Fake::start().await;
    f.fs.lock().unwrap().put("Books", None);
    f.fs.lock().unwrap().put("Books/old.pdf", Some(b"x"));
    // someone else's deletion: the test must purge only its own probe from the trash
    f.dav().delete("Books/old.pdf", None).await.unwrap();
    let u = ui();
    u.register("admin@x", "pw").await;
    u.register("bob@x", "pw").await;
    let admin = u.session("admin@x", "pw").await;
    let bob = u.session("bob@x", "pw").await;
    let body = cfg(&f.url, PASS, maps(&[("Books", "f-1")])).to_string();
    let r = u.req("POST", "/ui/api/integrations", &admin, &body).await;
    let saved = format!("{}/test", r.json()["ID"].as_str().unwrap());
    let saved = format!("/ui/api/integrations/{saved}");
    let test = |path: &str, c: &str, b: Value| {
        let (u, path, c) = (&u, path.to_string(), c.to_string());
        async move { u.req("POST", &path, &c, &b.to_string()).await }
    };
    let names = |v: &Value| -> Vec<(String, bool)> {
        let v = v["checks"].as_array().unwrap().iter();
        v.map(|c| (c["name"].as_str().unwrap().into(), c["ok"] == true))
            .collect()
    };
    let msg = |v: &Value, i: usize| v["checks"][i]["message"].as_str().unwrap().to_string();
    let probes = || {
        let fs = f.fs.lock().unwrap();
        fs.nodes.keys().any(|k| k.contains(".rmshelf-probe"))
    };

    // a saved integration, blank password = the stored one; the probe leaves nothing behind
    let two = maps(&[("Books", "f-1"), ("Gone", "f-2")]);
    let r = test(&saved, &admin, cfg(&f.url, "", two)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let v = r.json();
    assert_eq!(v["ok"], false);
    let want = [
        ("Sign in", true),
        ("Trash bin", true),
        ("Folder Books", true),
    ];
    let mut want: Vec<_> = want.iter().map(|(n, o)| (n.to_string(), *o)).collect();
    want.push(("Folder Gone".into(), false));
    assert_eq!(names(&v), want);
    assert_eq!(msg(&v, 3), "Folder not found on Nextcloud.");
    assert!(!probes());
    let t = f.fs.lock().unwrap().trash.clone().unwrap();
    assert_eq!(t.len(), 1, "only the probe is purged");
    assert_eq!(t[0].1, "Books/old.pdf");
    assert!(!r.body.contains(PASS));

    // an unsaved form: a blank password has nothing to stand for, a wrong one stops at sign in
    let one = maps(&[("Books", "")]);
    let r = test(NEW, &admin, cfg(&f.url, "", one.clone())).await;
    let no_pass = json!({"error": "Enter an app password."});
    assert_eq!((r.status, r.json()), (400, no_pass));
    let wrong = cfg(&f.url, "wrong", one.clone());
    let v = test(NEW, &admin, wrong).await.json();
    assert_eq!(names(&v), [("Sign in".to_string(), false)]);
    assert!(msg(&v, 0).starts_with("Wrong user name or app password"));

    // trash bin off: reported, and the probe is still removed (for good)
    f.fs.lock().unwrap().trash = None;
    let right = cfg(&f.url, PASS, one.clone());
    let v = test(NEW, &admin, right).await.json();
    assert_eq!(v["ok"], false);
    assert_eq!(v["checks"][2]["ok"], true);
    assert!(msg(&v, 1).starts_with("The trash bin app is disabled"));
    assert!(!probes());

    // Nextcloud only, admin only; another user's (or an unknown) id is a 404
    let local = json!({"name": "D", "provider": "localfs", "path": "x"});
    let r = test(NEW, &admin, local).await;
    let only = json!({"error": "Connection test is not available for local folders."});
    assert_eq!((r.status, r.json()), (400, only));
    let r = test(NEW, &bob, cfg(&f.url, PASS, one.clone())).await;
    assert_eq!(r.status, 403);
    let r = test(
        "/ui/api/integrations/nope/test",
        &admin,
        cfg(&f.url, "", one),
    )
    .await;
    assert_eq!(r.status, 404);
}
