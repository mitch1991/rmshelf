//! FTP integrations through the real router, against the fake server in ftp_fake.rs (plain FTP,
//! so every config here opts in to it).
use crate::ftp_fake::{Fake, PASS, USER};
use crate::integrations_nc_tests::tablet;
use crate::test_util_ui::*;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use serde_json::{json, Value};

const NEW: &str = "/ui/api/integrations";

fn cfg(port: u16, pass: &str, path: &str) -> Value {
    json!({"name": "Ftp", "provider": "ftp", "host": "127.0.0.1", "port": port, "mode": "ftp",
           "allowInsecureFtp": true, "user": USER, "password": pass, "Path": path})
}

/// A fake with folder `Books`, and a UI with a signed-in admin.
async fn setup() -> (Fake, Ui, String) {
    let f = Fake::start().await;
    f.put("Books", None);
    f.put("Books/a.pdf", Some(b"%PDF a"));
    let u = ui();
    u.register("admin@x", "pw").await;
    let admin = u.session("admin@x", "pw").await;
    (f, u, admin)
}

#[tokio::test]
async fn ftp_crud_keeps_the_password_secret() {
    let (f, u, admin) = setup().await;
    let req = |m: &'static str, p: String, b: Value| {
        let (u, c) = (&u, admin.clone());
        async move { u.req(m, &p, &c, &b.to_string()).await }
    };
    let r = req("POST", NEW.into(), cfg(f.port, PASS, "/Books/")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let c = &r.json()["FTP"];
    assert_eq!(
        (&c["path"], &c["secretSet"]),
        (&json!("Books"), &json!(true))
    );
    assert_eq!((&c["mode"], &c["port"]), (&json!("ftp"), &json!(f.port)));
    assert!(c.get("password").is_none());
    let id = r.json()["ID"].as_str().unwrap().to_string();

    let bad = |e: &str| json!({"error": e});
    let failed = |e: &str| bad(&format!("FTP sign-in failed: {e}"));
    let mut plain = cfg(f.port, PASS, "Books");
    plain["allowInsecureFtp"] = json!(false);
    let crlf = cfg(f.port, "x\r\nDELE Books/a.pdf", "Books");
    let ctl = bad("The user name and password must not contain control characters.");
    let host = bad("Enter the FTP server's host name, and the port in its own field.");
    let mut user_crlf = cfg(f.port, PASS, "Books");
    user_crlf["user"] = json!("bob\r\nDELE Books/a.pdf");
    let mut host_port = cfg(f.port, PASS, "Books");
    host_port["host"] = json!("ftp.example.com:2121");
    let nf = failed("Folder not found on the FTP server.");
    let wrong = failed("Wrong user name or password.");
    for (body, want) in [
        (plain, bad("Use FTPS or allow plain FTP explicitly.")),
        (crlf, ctl.clone()),
        (user_crlf, ctl),
        (host_port, host),
        (cfg(f.port, "", "Books"), bad("Enter the password.")),
        (cfg(f.port, "wrong", "Books"), wrong),
        (cfg(f.port, PASS, "Gone"), nf.clone()),
        (cfg(f.port, PASS, "Books/a.pdf"), nf),
    ] {
        let r = req("POST", NEW.into(), body).await;
        assert_eq!((r.status, r.json()), (400, want));
    }
    for p in ["a/../b", "a//b", "..", "a\u{7}b", "a\\b"] {
        let r = req("POST", NEW.into(), cfg(f.port, PASS, p)).await;
        assert_eq!(r.status, 400, "{p:?}: {}", r.body);
    }
    assert!(f.get("Books/a.pdf").is_some());

    // a blank password keeps the saved one (the fake accepts only the right one)...
    let path = format!("{NEW}/{id}");
    let r = req("PUT", path.clone(), cfg(f.port, "", "")).await;
    assert_eq!((r.status, &r.json()["Path"]), (200, &json!("")));
    // ...but never towards another server or account
    let mut other = cfg(f.port, "", "Books");
    other["user"] = json!("mallory");
    let r = req("PUT", path.clone(), other).await;
    assert_eq!((r.status, r.json()), (400, bad("Enter the password.")));
    let r = req("PUT", path.clone(), cfg(1, "", "Books")).await;
    assert_eq!((r.status, r.json()), (400, bad("Enter the password.")));

    // the tablet sees it as every other integration: as localfs
    let auth = format!("Bearer {}", tablet(&u, "admin@x").await);
    let h = [("authorization", auth.as_str())];
    let r = u.call("GET", "/integrations/v1/", &ip(), &h, "").await;
    let v = &r.json()["integrations"];
    assert_eq!(
        (&v[0]["id"], &v[0]["provider"]),
        (&json!(id), &json!("localfs"))
    );

    // FTPS is the default: a server without TLS fails before the password is sent
    let mut tls = cfg(f.port, PASS, "Books");
    tls.as_object_mut().unwrap().remove("mode");
    let r = req("POST", NEW.into(), tls).await;
    let want = "TLS failed: the server does not offer this FTPS mode, or its certificate is not trusted (self-signed, expired, other name).";
    assert_eq!((r.status, r.json()), (400, failed(want)));

    assert_eq!(req("DELETE", path, json!(null)).await.status, 202);
    let ev = crate::audit::recent(&u.st.db, 50).unwrap();
    let ev: String = ev.iter().map(|e| e.detail.clone()).collect();
    assert!(ev.contains("ftp \"127.0.0.1\" port"), "{ev}");
    let log = f.fs.lock().unwrap().log.join("\n");
    assert!(log.contains("AUTH TLS"), "{log}");
    for s in [&r.body, &ev, &log] {
        assert!(!s.contains(PASS), "secret leaked: {s}");
    }
}

#[tokio::test]
async fn ftp_tablet_browse_download_upload() {
    let (f, u, admin) = setup().await;
    f.put("Books/Deep", None);
    f.put("Private", None);
    for (p, b) in [
        ("Books/.h.pdf", "x"),
        ("Books/n.txt", "x"),
        ("Books/Deep/c.epub", "PK"),
        ("Private/s.pdf", "secret"),
    ] {
        f.put(p, Some(b.as_bytes()));
    }
    let body = cfg(f.port, PASS, "Books").to_string();
    let r = u.req("POST", NEW, &admin, &body).await;
    let iid = r.json()["ID"].as_str().unwrap().to_string();
    let auth = format!("Bearer {}", tablet(&u, "admin@x").await);
    let dev = |m: &'static str, p: String, h: &'static str, b: &'static str| {
        let (u, auth) = (&u, auth.clone());
        async move {
            let hs = [("authorization", auth.as_str()), ("content-length", h)];
            u.call(m, &p, &ip(), &hs, b).await
        }
    };
    let get = |p: String| dev("GET", p, "0", "");
    let id = |p: &str| URL_SAFE.encode(p);

    // the configured folder is the root: pdf/epub only, no dot files, nothing outside it; the
    // same with MLSD and, on a server without it, with LIST
    for deny in [None, Some("MLSD")] {
        f.fs.lock().unwrap().deny.extend(deny);
        let v = get(format!("/integrations/v1/{iid}/folders/root?folderDepth=2")).await;
        let v = v.json();
        assert_eq!(v["name"], "FTP");
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 1, "{deny:?}: {v}");
        assert_eq!(
            (&files[0]["id"], &files[0]["size"]),
            (&json!(id("/a.pdf")), &json!(6))
        );
        assert_eq!(v["subFolders"][0]["name"], "Deep");
        assert_eq!(v["subFolders"][0]["files"][0]["name"], "c");
    }
    assert!(f.fs.lock().unwrap().log.iter().any(|l| l == "LIST"));
    f.fs.lock().unwrap().deny.clear();
    // CR/LF in an id would inject FTP commands
    let inject = "/a.pdf\r\nDELE a.pdf";
    for p in ["/../Private", "/../Private/s.pdf", "/Gone", inject] {
        let r = get(format!("/integrations/v1/{iid}/folders/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
        let r = get(format!("/integrations/v1/{iid}/files/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
    }
    // the length is left unknown: the file may change between MLST and RETR
    let r = get(format!("/integrations/v1/{iid}/files/{}", id("/a.pdf"))).await;
    assert_eq!(
        (r.status, r.body.as_str(), r.hdr("content-length")),
        (200, "%PDF a", "")
    );

    // uploads never overwrite: a taken name is skipped
    let up = |folder: &str| format!("/integrations/v1/{iid}/files/{folder}?name=a&fileType=pdf");
    let r = dev("POST", up("root"), "3", "new").await;
    assert_eq!(r.json(), json!({"id": id("/a (2).pdf")}));
    let r = dev("POST", up(&id("/Deep")), "3", "two").await;
    assert_eq!(r.json(), json!({"id": id("/Deep/a.pdf")}));
    assert_eq!(f.get("Books/a.pdf"), Some(Some(b"%PDF a".to_vec())));
    assert_eq!(f.get("Books/a (2).pdf"), Some(Some(b"new".to_vec())));
    for bad in [id("/a.pdf"), id("/../Private"), id("/Gone")] {
        assert_eq!(dev("POST", up(&bad), "1", "x").await.status, 404, "{bad}");
    }
    assert!(f.get("Private/a.pdf").is_none());

    // a failed rename leaves no part file behind
    f.fs.lock().unwrap().deny.insert("RNTO");
    let r = dev("POST", up("root"), "1", "x").await;
    let want = json!({"error": "FTP server refused access"});
    assert_eq!((r.status, r.json()), (502, want));
    let tmp = std::fs::read_dir(u.st.cfg.datadir.join("tmp")).unwrap();
    assert_eq!(tmp.count(), 0, "spooled upload left behind");
    {
        let fs = f.fs.lock().unwrap();
        assert!(!fs.nodes.keys().any(|k| k.contains(".rmshelf-upload")));
        assert!(!fs.nodes.contains_key("Books/a (3).pdf"));
        assert!(fs.log.iter().any(|l| l == "QUIT"));
    }

    // a server without MLST and SIZE: names and downloads come from the folder listing, so
    // nothing is taken for free or missing
    f.fs.lock().unwrap().deny.clear();
    f.fs.lock().unwrap().unknown.extend(["MLST", "SIZE"]);
    let r = dev("POST", up("root"), "3", "old").await;
    assert_eq!(r.json(), json!({"id": id("/a (3).pdf")}));
    assert_eq!(f.get("Books/a.pdf"), Some(Some(b"%PDF a".to_vec())));
    let r = get(format!("/integrations/v1/{iid}/files/{}", id("/a (3).pdf"))).await;
    assert_eq!((r.status, r.body.as_str()), (200, "old"));
}

#[tokio::test]
async fn ftp_test_connection() {
    let (f, u, admin) = setup().await;
    let b = cfg(f.port, PASS, "Books").to_string();
    let r = u.req("POST", NEW, &admin, &b).await;
    let saved = format!("{NEW}/{}/test", r.json()["ID"].as_str().unwrap());
    let test = |path: &str, b: Value| {
        let (u, path, c) = (&u, path.to_string(), admin.clone());
        async move { u.req("POST", &path, &c, &b.to_string()).await.json() }
    };
    let checks = |v: &Value| -> Vec<(String, bool, String)> {
        let v = v["checks"].as_array().unwrap().iter();
        let s = |x: &Value| x.as_str().unwrap().to_string();
        v.map(|c| (s(&c["name"]), c["ok"] == true, s(&c["message"])))
            .collect()
    };
    let ck = |n: &str, ok, m: &str| (n.to_string(), ok, m.to_string());
    let signed_in = ck("Sign in", true, "Signed in as bob without TLS (plain FTP).");

    // saved: a blank password is the stored one; the probe is stored and deleted
    let v = test(&saved, cfg(f.port, "", "Books")).await;
    let ok = ck("Folder /Books", true, "Exists and is writable.");
    assert_eq!(
        (checks(&v), &v["ok"]),
        (vec![signed_in.clone(), ok], &json!(true))
    );
    let fs = f.fs.lock().unwrap().nodes.clone();
    assert!(!fs.keys().any(|k| k.contains(".rmshelf-probe")));

    let v = test(&format!("{NEW}/test"), cfg(f.port, PASS, "Gone")).await;
    let gone = ck("Folder /Gone", false, "Folder not found on the FTP server.");
    assert_eq!(checks(&v), [signed_in, gone]);
}
