//! SFTP integrations through the real router, against the in-process server in sftp_fake.rs.
use crate::integrations_nc_tests::tablet;
use crate::sftp_fake::{key, keygen, Fake, HOME, PASS, USER};
use crate::test_util_ui::*;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use russh::keys::decode_secret_key;
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::sync::atomic::Ordering::SeqCst;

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

    // a key signs in, and the tablet sees the integration as every other one: as localfs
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
    let v = &r.json()["integrations"][0];
    assert_eq!(
        (&v["id"], &v["provider"]),
        (&json!(path.rsplit('/').next().unwrap()), &json!("localfs"))
    );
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

#[tokio::test]
async fn sftp_tablet_browse_download_upload() {
    let f = Fake::start(key("ed25519").public_key().clone()).await;
    let home = |p: &str| f.dir.join(format!("{}/{p}", &HOME[1..]));
    std::fs::create_dir_all(home("Books/Deep")).unwrap();
    std::fs::create_dir_all(home("Private")).unwrap();
    for p in "a.pdf .h.pdf n.txt Deep/c.epub ../Private/s.pdf".split(' ') {
        std::fs::write(home(&format!("Books/{p}")), "%PDF a").unwrap();
    }
    // links out of the folder (one dangling) are refused; one inside it is followed
    let links = "esc>../Private esc.pdf>../Private/s.pdf b.pdf>../Private/new.pdf in.pdf>a.pdf";
    for l in links.split(' ') {
        let (l, to) = l.split_once('>').unwrap();
        symlink(to, home(&format!("Books/{l}"))).unwrap();
    }
    let (u, admin) = admin().await;
    let mut b = cfg(f.port, PASS, "Books");
    b["hostKey"] = json!(f.fp());
    let r = u.req("POST", NEW, &admin, &b.to_string()).await;
    assert_eq!(r.status, 200, "{}", r.body);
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

    // the configured folder is the root: pdf/epub only, no dot files, nothing outside it
    let v = get(format!("/integrations/v1/{iid}/folders/root?folderDepth=2")).await;
    let v = v.json();
    assert_eq!(v["name"], "SFTP");
    let ids = (&v["files"][0]["id"], &v["files"][1]["id"], &v["files"][2]);
    assert_eq!(
        ids,
        (&json!(id("/a.pdf")), &json!(id("/in.pdf")), &json!(null))
    );
    assert_eq!(v["subFolders"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["subFolders"][0]["files"][0]["name"], "c");
    let out = "/../Private /../Private/s.pdf /esc /esc/s.pdf /esc.pdf /Gone /.h.pdf /n.txt";
    for p in out.split(' ') {
        let r = get(format!("/integrations/v1/{iid}/folders/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
        let r = get(format!("/integrations/v1/{iid}/files/{}", id(p))).await;
        assert_eq!(r.status, 404, "{p}");
    }
    for p in ["/a.pdf", "/in.pdf"] {
        let r = get(format!("/integrations/v1/{iid}/files/{}", id(p))).await;
        let got = (r.status, r.body.as_str(), r.hdr("content-length"));
        assert_eq!(got, (200, "%PDF a", ""), "{p}");
    }

    // uploads never overwrite and never write through a link: a taken name is skipped
    let up =
        |dir: &str, n: &str| format!("/integrations/v1/{iid}/files/{dir}?name={n}&fileType=pdf");
    let r = dev("POST", up("root", "a"), "3", "new").await;
    assert_eq!(r.json(), json!({"id": id("/a (2).pdf")}));
    let r = dev("POST", up(&id("/Deep"), "a"), "3", "two").await;
    assert_eq!(r.json(), json!({"id": id("/Deep/a.pdf")}));
    let r = dev("POST", up("root", "b"), "3", "bbb").await;
    assert_eq!(r.json(), json!({"id": id("/b (2).pdf")}));
    assert_eq!(
        std::fs::read_to_string(home("Books/a.pdf")).unwrap(),
        "%PDF a"
    );
    assert_eq!(
        std::fs::read_to_string(home("Books/a (2).pdf")).unwrap(),
        "new"
    );
    assert_eq!(
        std::fs::read_to_string(home("Books/Deep/a.pdf")).unwrap(),
        "two"
    );
    for p in ["/a.pdf", "/../Private", "/esc", "/Gone"] {
        let r = dev("POST", up(&id(p), "a"), "1", "x").await;
        assert_eq!(r.status, 404, "{p}");
    }
    let private = std::fs::read_dir(home("Private")).unwrap().count();
    assert_eq!(private, 1, "written outside the folder");

    // a failed write leaves no half-written file and no spooled upload behind
    f.fail_writes.store(true, SeqCst);
    let r = dev("POST", up("root", "a"), "1", "x").await;
    let want = json!({"error": "SFTP server is unreachable"});
    assert_eq!((r.status, r.json()), (502, want));
    assert!(!home("Books/a (3).pdf").exists());
    let tmp = std::fs::read_dir(u.st.cfg.datadir.join("tmp")).unwrap();
    assert_eq!(tmp.count(), 0, "spooled upload left behind");

    // a changed host key is refused before any sign-in attempt
    *f.host.lock().unwrap() = key("ed25519");
    let n = f.auths();
    let r = get(format!("/integrations/v1/{iid}/folders/root")).await;
    let want = json!({"error": "SFTP server host key changed; confirm the new one"});
    assert_eq!((r.status, r.json(), f.auths()), (502, want, n));
}
