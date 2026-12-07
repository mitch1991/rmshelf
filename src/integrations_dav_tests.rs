//! WebDAV integrations through the real router, against the fake server in webdav_fake.rs
//! (served under its generic `/dav` root).
use crate::integrations_nc_tests::tablet;
use crate::test_util_ui::*;
use crate::webdav_fake::{Fake, PASS, PLAIN, USER};
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use serde_json::{json, Value};

const NEW: &str = "/ui/api/integrations";

fn cfg(url: &str, pass: &str, path: &str) -> Value {
    json!({"name": "Dav", "provider": "webdav", "url": url, "user": USER,
           "password": pass, "Path": path})
}

/// A fake with `Books/a.pdf` (and things the tablet must not see), its plain WebDAV URL, and a
/// UI with a signed-in admin.
async fn setup() -> (Fake, String, Ui, String) {
    let f = Fake::start().await;
    {
        let mut fs = f.fs.lock().unwrap();
        for d in ["Books", "Books/Deep", "Private"] {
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
    let url = format!("{}{PLAIN}", f.url);
    let u = ui();
    u.register("admin@x", "pw").await;
    let admin = u.session("admin@x", "pw").await;
    (f, url, u, admin)
}

#[tokio::test]
async fn webdav_crud_keeps_the_password_secret() {
    let (_f, url, u, admin) = setup().await;
    u.register("bob@x", "pw").await;
    let bob = u.session("bob@x", "pw").await;
    let req = |m: &'static str, p: String, c: &str, b: Value| {
        let (u, c) = (&u, c.to_string());
        async move { u.req(m, &p, &c, &b.to_string()).await }
    };

    let r = req("POST", NEW.into(), &admin, cfg(&url, PASS, "/Books/")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let w = &r.json()["WebDAV"];
    assert_eq!(
        (&w["path"], &w["secretSet"]),
        (&json!("Books"), &json!(true))
    );
    assert!(w.get("password").is_none());
    let id = r.json()["ID"].as_str().unwrap().to_string();
    let r = req("POST", NEW.into(), &bob, cfg(&url, PASS, "Books")).await;
    assert_eq!(r.status, 403);

    let bad = |e: &str| json!({"error": e});
    let failed = |e: &str| bad(&format!("WebDAV sign-in failed: {e}"));
    for (body, want) in [
        (
            cfg("http://dav.example.com", PASS, ""),
            bad("Use https:// or allow clear-text http explicitly."),
        ),
        (cfg(&url, "", "Books"), bad("Enter the password.")),
        (
            cfg(&url, "wrong", "Books"),
            failed("Wrong user name or password."),
        ),
        (
            cfg(&url, PASS, "Books/a.pdf"),
            failed("the folder is a file."),
        ),
    ] {
        let r = req("POST", NEW.into(), &admin, body).await;
        assert_eq!((r.status, r.json()), (400, want));
    }
    for p in ["a/../b", "a//b", "..", "a\u{7}b", "a\\b"] {
        let r = req("POST", NEW.into(), &admin, cfg(&url, PASS, p)).await;
        assert_eq!(r.status, 400, "{p:?}: {}", r.body);
    }

    // a blank password keeps the saved one (the fake accepts only the right one)...
    let path = format!("{NEW}/{id}");
    let r = req("PUT", path.clone(), &admin, cfg(&url, "", "Books/Deep")).await;
    assert_eq!((r.status, &r.json()["Path"]), (200, &json!("Books/Deep")));
    // ...but never towards another server, or for another user
    let moved = cfg("http://127.0.0.1:1/dav", "", "Books");
    let r = req("PUT", path.clone(), &admin, moved).await;
    assert_eq!((r.status, r.json()), (400, bad("Enter the password.")));
    let mut other = cfg(&url, "", "Books");
    other["user"] = json!("mallory");
    let r = req("PUT", path.clone(), &admin, other).await;
    assert_eq!((r.status, r.json()), (400, bad("Enter the password.")));

    let r = req("GET", NEW.into(), &admin, json!(null)).await;
    assert_eq!(r.json()[0]["WebDAV"]["secretSet"], true);
    assert_eq!(req("DELETE", path, &admin, json!(null)).await.status, 202);
    let ev = crate::audit::recent(&u.st.db, 50).unwrap();
    let ev: String = ev.iter().map(|e| e.detail.clone()).collect();
    assert!(ev.contains("webdav"), "{ev}");
    for s in [&r.body, &ev] {
        assert!(!s.contains(PASS), "secret leaked: {s}");
    }
}

#[tokio::test]
async fn webdav_tablet_browse_download_upload() {
    let (f, url, u, admin) = setup().await;
    let body = cfg(&url, PASS, "Books").to_string();
    let r = u.req("POST", NEW, &admin, &body).await;
    let iid = r.json()["ID"].as_str().unwrap().to_string();
    let tok = tablet(&u, "admin@x").await;
    let auth = format!("Bearer {tok}");
    let dev = |m: &'static str, p: String, h: &'static str, b: &'static str| {
        let (u, auth) = (&u, auth.clone());
        async move {
            let hs = [("authorization", auth.as_str()), ("content-length", h)];
            u.call(m, &p, &ip(), &hs, b).await
        }
    };
    let get = |p: String| dev("GET", p, "0", "");
    let id = |p: &str| URL_SAFE.encode(p);

    // the configured folder is the root: pdf/epub only, no dot files, nothing outside it
    let v = get(format!("/integrations/v1/{iid}/folders/root?folderDepth=2")).await;
    let v = v.json();
    assert_eq!(v["name"], "WebDAV");
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{v}");
    assert_eq!(
        (&files[0]["id"], &files[0]["size"]),
        (&json!(id("/a.pdf")), &json!(6))
    );
    assert_eq!(v["subFolders"][0]["name"], "Deep");
    assert_eq!(v["subFolders"][0]["files"][0]["name"], "c");
    for p in ["/../Private", "/../Private/s.pdf", "/Gone"] {
        let r = get(format!("/integrations/v1/{iid}/folders/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
        let r = get(format!("/integrations/v1/{iid}/files/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
    }

    let r = get(format!("/integrations/v1/{iid}/files/{}", id("/a.pdf"))).await;
    assert_eq!((r.body.as_str(), r.hdr("content-length")), ("%PDF a", "6"));

    // uploads never overwrite: a taken name is skipped, and a file created between the listing
    // and the rename (MOVE with Overwrite: F → 412) makes it take the next name
    let up = |folder: &str| format!("/integrations/v1/{iid}/files/{folder}?name=a&fileType=pdf");
    let r = dev("POST", up("root"), "3", "new").await;
    assert_eq!(r.json(), json!({"id": id("/a (2).pdf")}));
    f.fs.lock().unwrap().before = Some(("MOVE", |fs| fs.put("Books/a (3).pdf", Some(b"them"))));
    let r = dev("POST", up("root"), "3", "two").await;
    assert_eq!(r.json(), json!({"id": id("/a (4).pdf")}));
    assert_eq!(f.get("Books/a.pdf").unwrap().data.unwrap(), b"%PDF a");
    assert_eq!(f.get("Books/a (3).pdf").unwrap().data.unwrap(), b"them");
    for bad in [id("/a.pdf"), id("/../Private"), id("/Gone")] {
        assert_eq!(dev("POST", up(&bad), "1", "x").await.status, 404, "{bad}");
    }
    assert!(f.get("Private/a.pdf").is_none());
}

#[tokio::test]
async fn webdav_test_connection() {
    let (f, url, u, admin) = setup().await;
    let body = cfg(&url, PASS, "Books").to_string();
    let r = u.req("POST", NEW, &admin, &body).await;
    let saved = format!("{NEW}/{}/test", r.json()["ID"].as_str().unwrap());
    let test = |path: &str, b: Value| {
        let (u, path, c) = (&u, path.to_string(), admin.clone());
        async move { u.req("POST", &path, &c, &b.to_string()).await }
    };
    let names = |v: &Value| -> Vec<(String, bool)> {
        let v = v["checks"].as_array().unwrap().iter();
        v.map(|c| (c["name"].as_str().unwrap().into(), c["ok"] == true))
            .collect()
    };
    let msg = |v: &Value, i: usize| v["checks"][i]["message"].as_str().unwrap().to_string();
    let check = |n: &str, ok| (n.to_string(), ok);

    // saved: a blank password is the stored one; the probe is written and removed
    let r = test(&saved, cfg(&url, "", "Books")).await;
    let v = r.json();
    assert_eq!(v["ok"], true, "{v}");
    let want = [check("Sign in", true), check("Folder /Books", true)];
    assert_eq!(names(&v), want);
    let fs = f.fs.lock().unwrap().nodes.clone();
    assert!(!fs.keys().any(|k| k.contains(".rmshelf-probe")));
    assert!(!r.body.contains(PASS));

    let v = test(&format!("{NEW}/test"), cfg(&url, "wrong", "Books")).await;
    let v = v.json();
    assert_eq!(names(&v), [check("Sign in", false)]);
    assert_eq!(msg(&v, 0), "Wrong user name or password.");
    let v = test(&format!("{NEW}/test"), cfg(&url, PASS, "Gone"))
        .await
        .json();
    let want = [check("Sign in", true), check("Folder /Gone", false)];
    assert_eq!(names(&v), want);
    assert_eq!(msg(&v, 1), "Folder not found on the WebDAV server.");
}

#[tokio::test]
async fn webdav_password_is_sealed_at_rest() {
    use crate::encryption::{is_sealed, open, seal};
    let (_f, url, u, admin) = setup().await;
    let stored = || -> Value {
        let q = "SELECT config FROM integrations";
        let c: String = u.st.db.c().query_row(q, [], |r| r.get(0)).unwrap();
        serde_json::from_str(&c).unwrap()
    };
    let sql = |q: &str, pw: &str| u.st.db.c().execute(q, [pw]).unwrap();
    // a row as a version before sealing wrote it: plain password, no marker
    let legacy = |pw: &str| {
        sql("UPDATE integrations SET config = json_remove(json_set(config, '$.password', ?1), '$.secretsV')", pw)
    };
    let key = u.st.cfg.secrets_key;
    let r = u
        .req("POST", NEW, &admin, &cfg(&url, PASS, "Books").to_string())
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let id = r.json()["ID"].as_str().unwrap().to_string();
    let (path, aad) = (format!("{NEW}/{id}"), format!("{id}:password"));
    let sealed = stored()["password"].as_str().unwrap().to_string();
    assert!(
        is_sealed(&sealed) && !stored().to_string().contains(PASS),
        "{sealed}"
    );
    assert_eq!(open(&key, &aad, &sealed).as_deref(), Some(PASS));

    // a blank password on edit keeps the saved one, opened (the fake accepts only the right one)
    let edit = cfg(&url, "", "Books").to_string();
    assert_eq!(u.req("PUT", &path, &admin, &edit).await.status, 200);
    assert_ne!(
        stored()["password"],
        json!(sealed),
        "sealed again, fresh nonce"
    );

    // a legacy row: still used, never shown, and sealed once at startup
    legacy(PASS);
    let r = u.req("GET", NEW, &admin, "").await;
    assert_eq!(r.json()[0]["WebDAV"]["secretSet"], true);
    assert!(!r.body.contains(PASS), "{}", r.body);
    assert_eq!(u.req("PUT", &path, &admin, &edit).await.status, 200);
    legacy(PASS);
    assert_eq!(crate::integrations::seal_stored(&u.st).unwrap(), 1);
    assert_eq!(
        crate::integrations::seal_stored(&u.st).unwrap(),
        0,
        "only once"
    );
    let p = stored()["password"].as_str().unwrap().to_string();
    assert_eq!(open(&key, &aad, &p).as_deref(), Some(PASS));
    // ...also one whose plain password merely looks sealed
    legacy("enc:v1:pw");
    assert_eq!(crate::integrations::seal_stored(&u.st).unwrap(), 1);
    let p = stored()["password"].as_str().unwrap().to_string();
    assert_eq!(open(&key, &aad, &p).as_deref(), Some("enc:v1:pw"));

    // sealed with another key, or copied from another row: shown unset, never sent to the
    // server (the tablet gets 409), and the admin is asked for it again
    let tok = crate::integrations_nc_tests::tablet(&u, "admin@x").await;
    let auth = format!("Bearer {tok}");
    let browse = format!("/integrations/v1/{id}/folders/root?folderDepth=1");
    let set = "UPDATE integrations SET config = json_set(config, '$.password', ?1)";
    for bad in [
        seal(&rand::random(), &aad, PASS),
        seal(&key, "other:password", PASS),
    ] {
        sql(set, &bad);
        let r = u.req("GET", NEW, &admin, "").await;
        assert_eq!(r.json()[0]["WebDAV"]["secretSet"], false);
        let hs = [("authorization", auth.as_str()), ("content-length", "0")];
        let r = u.call("GET", &browse, &ip(), &hs, "").await;
        assert_eq!(r.status, 409, "{}", r.body);
        assert!(r.body.contains("cannot be decrypted"), "{}", r.body);
        let r = u.req("PUT", &path, &admin, &edit).await;
        assert_eq!(
            (r.status, r.json()),
            (400, json!({"error": "Enter the password."}))
        );
    }
}
