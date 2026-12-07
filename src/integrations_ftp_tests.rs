//! FTP integrations through the real router, against the fake server in ftp_fake.rs (plain FTP,
//! so every config here opts in to it).
use crate::ftp_fake::{Fake, PASS, USER};
use crate::test_util_ui::*;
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

    // the tablet does not see FTP integrations until it has file access to them
    let tok = crate::integrations_nc_tests::tablet(&u, "admin@x");
    let auth = format!("Bearer {}", tok.await);
    let h = [("authorization", auth.as_str())];
    let r = u.call("GET", "/integrations/v1/", &ip(), &h, "").await;
    assert_eq!(r.json()["integrations"], json!([]));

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
