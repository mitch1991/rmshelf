//! SFTP integrations through the real router, against the in-process server in sftp_fake.rs.
use crate::integrations_nc_tests::tablet;
use crate::sftp_fake::{key, keygen, Fake, HOME, PASS, USER};
use crate::test_util_ui::*;
use russh::keys::decode_secret_key;
use serde_json::{json, Value};

const NEW: &str = "/ui/api/integrations";

fn cfg(port: u16, pass: &str, path: &str) -> Value {
    json!({"name": "Sftp", "provider": "sftp", "host": "127.0.0.1", "port": port,
           "user": USER, "password": pass, "Path": path})
}

fn key_cfg(port: u16, key: &str, pp: &str) -> Value {
    json!({"name": "Sftp", "provider": "sftp", "host": "127.0.0.1", "port": port,
           "user": USER, "auth": "key", "privateKey": key, "passphrase": pp})
}

/// The stored config, as it sits in the DB.
fn row(u: &Ui) -> String {
    let db = u.st.db.c();
    db.query_row("SELECT config FROM integrations", [], |r| r.get(0))
        .unwrap()
}

/// A UI with a signed-in admin.
async fn admin() -> (Ui, String) {
    let u = ui();
    u.register("admin@x", "pw").await;
    let s = u.session("admin@x", "pw").await;
    (u, s)
}

#[tokio::test]
async fn sftp_save_test_and_host_key_pinning() {
    let client = keygen("ed25519", "", "16");
    let f = Fake::start(
        decode_secret_key(&client, None)
            .unwrap()
            .public_key()
            .clone(),
    )
    .await;
    let (u, admin) = admin().await;
    let req = |m: &'static str, p: String, b: Value| {
        let (u, c) = (&u, admin.clone());
        async move { u.req(m, &p, &c, &b.to_string()).await }
    };
    let failed = |e: &str| json!({"error": format!("SFTP sign-in failed: {e}"), "hostKey": f.fp()});

    // nothing pinned: test and save stop after the key exchange and show the server's key
    let r = req("POST", format!("{NEW}/test"), cfg(f.port, PASS, "Books")).await;
    let v = r.json();
    let want = format!("The server's host key is {}. Check it against the server (ssh-keygen -lf on its host key) and enter it to continue; nothing was sent yet.", f.fp());
    assert_eq!(
        (&v["ok"], &v["hostKey"], &v["checks"][0]["message"]),
        (&json!(false), &json!(f.fp()), &json!(want)),
        "{v}"
    );
    let r = req("POST", NEW.into(), cfg(f.port, PASS, "Books")).await;
    assert_eq!((r.status, r.json()), (400, failed(&want)));
    assert_eq!((v["checks"].as_array().unwrap().len(), f.auths()), (1, 0));

    // with the key confirmed: test passes, and save reports each failure along with the key
    let pinned = |mut b: Value| {
        b["hostKey"] = json!(f.fp());
        b
    };
    let r = req(
        "POST",
        format!("{NEW}/test"),
        pinned(cfg(f.port, PASS, "Books")),
    )
    .await;
    let v = r.json();
    assert_eq!(v["ok"], json!(true), "{v}");
    let exists = json!(format!("Exists ({HOME}/Books)."));
    assert_eq!(v["checks"][2]["message"], exists);
    let gone = failed("Folder not found on the SFTP server.");
    for (body, want) in [
        (
            cfg(f.port, "wrong", "Books"),
            failed("Wrong user name, password or key."),
        ),
        (cfg(f.port, PASS, "Gone"), gone.clone()),
        (cfg(f.port, PASS, "a.pdf"), gone),
    ] {
        let r = req("POST", NEW.into(), pinned(body)).await;
        assert_eq!((r.status, r.json()), (400, want));
    }
    // the confirmed key is pinned; no secret comes back
    let r = req("POST", NEW.into(), pinned(cfg(f.port, PASS, "/Books/"))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let c = &r.json()["SFTP"];
    assert_eq!(
        (&c["hostKey"], &c["path"]),
        (&json!(f.fp()), &json!("Books"))
    );
    assert_eq!(
        (&c["secretSet"], &c["passwordSet"]),
        (&json!(true), &json!(true))
    );
    assert!(c.get("password").is_none() && !r.body.contains(PASS));
    assert!(!row(&u).contains(PASS), "{}", row(&u));
    let path = format!("{NEW}/{}", r.json()["ID"].as_str().unwrap());

    // a blank password keeps the saved one, but never for another account
    let r = req("PUT", path.clone(), cfg(f.port, "", "")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let mut other = cfg(f.port, "", "");
    other["user"] = json!("mallory");
    let r = req("PUT", path.clone(), other).await;
    let want = json!({"error": "Enter the password."});
    assert_eq!((r.status, r.json()), (400, want));

    // another server (here: port) never inherits the pin: its key must be confirmed anew
    let f2 = Fake::start(key("ed25519").public_key().clone()).await;
    let r = req("PUT", path.clone(), cfg(f2.port, PASS, "")).await;
    let want = format!("SFTP sign-in failed: The server's host key is {}. Check it against the server (ssh-keygen -lf on its host key) and enter it to continue; nothing was sent yet.", f2.fp());
    let want = json!({"error": want, "hostKey": f2.fp()});
    assert_eq!((r.status, r.json(), f2.auths()), (400, want, 0));

    // the server's key changes: refused before any sign-in attempt, with the new key shown
    let old = f.fp();
    *f.host.lock().unwrap() = key("ed25519");
    let n = f.auths();
    let r = req("PUT", path.clone(), cfg(f.port, "", "")).await;
    let want = format!("The server's host key is {}, not the pinned {old}; nothing was sent. If the server's key changed on purpose, enter the new fingerprint.", f.fp());
    assert_eq!((r.status, r.json()), (400, failed(&want)));
    let r = req("POST", format!("{path}/test"), cfg(f.port, "", "")).await;
    let v = r.json();
    assert_eq!(
        (&v["ok"], &v["checks"][0]["message"]),
        (&json!(false), &json!(want))
    );
    assert_eq!((v["checks"].as_array().unwrap().len(), f.auths()), (1, n));

    // only the new fingerprint, sent explicitly, moves the pin; MD5 is refused
    let mut moved = cfg(f.port, "", "");
    moved["hostKey"] = json!(format!(" {} ", f.fp()));
    let r = req("PUT", path.clone(), moved).await;
    assert_eq!(
        (r.status, &r.json()["SFTP"]["hostKey"]),
        (200, &json!(f.fp()))
    );
    let mut bad = cfg(f.port, "", "");
    bad["hostKey"] = json!("MD5:00:11");
    let r = req("PUT", path.clone(), bad).await;
    let want = "Enter the host key fingerprint as ssh-keygen -l shows it: SHA256:...";
    assert_eq!((r.status, r.json()), (400, json!({"error": want})));

    // a key signs in, and the tablet does not see SFTP integrations yet
    let r = req("PUT", path.clone(), key_cfg(f.port, &client, "")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let c = &r.json()["SFTP"];
    assert_eq!(
        (&c["privateKeySet"], &c["passwordSet"]),
        (&json!(true), &json!(false))
    );
    let h = format!("Bearer {}", tablet(&u, "admin@x").await);
    let r = u
        .call(
            "GET",
            "/integrations/v1/",
            &ip(),
            &[("authorization", &h)],
            "",
        )
        .await;
    assert_eq!(r.json(), json!({"integrations": []}));
    assert!(!row(&u).contains("PRIVATE KEY"), "{}", row(&u));
}

/// RSA: the provider signs with SHA-512 (the fake names no preference), never SHA-1.
#[tokio::test]
async fn sftp_passphrase_stays_with_its_key() {
    let locked = keygen("rsa", "pp1", "16");
    let k = decode_secret_key(&locked, Some("pp1")).unwrap();
    let f = Fake::start(k.public_key().clone()).await;
    let (u, admin) = admin().await;
    let req = |m: &'static str, p: String, b: Value| {
        let (u, c) = (&u, admin.clone());
        async move { u.req(m, &p, &c, &b.to_string()).await }
    };
    let mut b = key_cfg(f.port, &locked, "pp1");
    b["hostKey"] = json!(f.fp());
    let r = req("POST", NEW.into(), b).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["SFTP"]["passphraseSet"], json!(true));
    assert_eq!(*f.sig.lock().unwrap(), "rsa-sha2-512");
    let stored = row(&u);
    assert!(
        !stored.contains("PRIVATE KEY") && !stored.contains("pp1"),
        "{stored}"
    );
    let path = format!("{NEW}/{}", r.json()["ID"].as_str().unwrap());
    // blank key and passphrase: both kept, and the server still lets the key in
    let r = req("PUT", path.clone(), key_cfg(f.port, "", "")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // a newly pasted key never gets the saved passphrase
    let other = keygen("ed25519", "pp1", "16");
    let r = req("PUT", path.clone(), key_cfg(f.port, &other, "")).await;
    let want = "The private key is protected by a passphrase; enter it.";
    assert_eq!((r.status, r.json()), (400, json!({"error": want})));
}
