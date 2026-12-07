//! Integrations (localfs) through the real router: web CRUD and the tablet endpoints.
use crate::test_util_ui::*;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use serde_json::{json, Value};
use std::path::PathBuf;

fn id(rel: &str) -> String {
    URL_SAFE.encode(rel)
}

/// Non-2xx always has a Content-Type; JSON errors carry `{"error"}`.
fn err(r: &Res, status: u16) {
    assert_eq!(r.status, status, "{}", r.body);
    assert!(
        !r.hdr("content-type").is_empty(),
        "{status} without Content-Type"
    );
}

struct T {
    u: Ui,
    admin: String,
    bob: String,
}

async fn setup() -> T {
    let u = ui();
    u.register("admin@x", "pw").await;
    u.register("bob@x", "pw").await;
    let admin = u.session("admin@x", "pw").await;
    let bob = u.session("bob@x", "pw").await;
    T { u, admin, bob }
}

impl T {
    fn root(&self) -> PathBuf {
        crate::integrations::root(&self.u.st).unwrap()
    }
    async fn create(&self, cookie: &str, body: Value) -> Res {
        self.u
            .req("POST", "/ui/api/integrations", cookie, &body.to_string())
            .await
    }
    /// Pairs a device for `uid` and returns its user token.
    async fn tablet(&self, uid: &str) -> String {
        let code = crate::codes::new_code(&self.u.st.db, uid).unwrap();
        let b = json!({"code": code, "deviceDesc": "remarkable", "deviceID": "RM-1"}).to_string();
        let d = self.u.req("POST", "/token/json/2/device/new", "", &b).await;
        assert_eq!(d.status, 200, "{}", d.body);
        let h = format!("Bearer {}", d.body);
        let r = self
            .u
            .call(
                "POST",
                "/token/json/2/user/new",
                &ip(),
                &[("authorization", &h)],
                "",
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        r.body
    }
    async fn dev(
        &self,
        tok: &str,
        method: &str,
        path: &str,
        body: impl Into<axum::body::Body>,
    ) -> Res {
        let h = format!("Bearer {tok}");
        self.u
            .call(method, path, &ip(), &[("authorization", &h)], body)
            .await
    }
}

#[tokio::test]
async fn crud_admin_only_and_per_user() {
    let t = setup().await;
    let r = t.u.req("GET", "/ui/api/integrations", &t.admin, "").await;
    assert_eq!((r.status, r.json()), (200, json!([])));
    err(&t.u.req("GET", "/ui/api/integrations", "", "").await, 401);

    // the UI sends lower-case keys
    let r = t
        .create(
            &t.admin,
            json!({"name": " Books ", "provider": "localfs", "path": "shelf/./books/"}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let v = r.json();
    assert_eq!(
        (&v["Name"], &v["Provider"], &v["Path"]),
        (&json!("Books"), &json!("localfs"), &json!("shelf/books"))
    );
    assert!(t.root().join("shelf/books").is_dir(), "folder created");
    let iid = v["ID"].as_str().unwrap().to_string();

    // validation
    for (body, status, msg) in [
        (
            json!({"name": "x", "provider": "gopher"}),
            501,
            "provider not supported".to_string(),
        ),
        (
            json!({"name": "", "provider": "localfs"}),
            400,
            "Name is required.".into(),
        ),
        (
            json!({"name": "x", "path": "../up"}),
            400,
            "Pick a folder inside the root. Do not use .. or start with /.".to_string(),
        ),
        (
            json!({"name": "x", "path": "/etc"}),
            400,
            "Pick a folder inside the root. Do not use .. or start with /.".to_string(),
        ),
    ] {
        let r = t.create(&t.admin, body).await;
        err(&r, status);
        assert_eq!(r.json(), json!({"error": msg}));
    }
    let r = t
        .create(
            &t.admin,
            json!({"Name": "Go keys", "Provider": "localfs", "Path": ""}),
        )
        .await;
    assert_eq!(
        (r.status, &r.json()["Path"]),
        (200, &json!("")),
        "Go keys, empty path = root"
    );

    // non-admin: 403 with a clear message, cannot see or touch the admin's integrations
    let r = t
        .create(&t.bob, json!({"name": "mine", "provider": "localfs"}))
        .await;
    err(&r, 403);
    assert_eq!(
        r.json()["error"],
        "Only an admin can add or change a directory integration."
    );
    assert_eq!(
        t.u.req("GET", "/ui/api/integrations", &t.bob, "")
            .await
            .json(),
        json!([])
    );
    err(
        &t.u.req("DELETE", &format!("/ui/api/integrations/{iid}"), &t.bob, "")
            .await,
        404,
    );
    err(
        &t.u.req("GET", "/ui/api/integrations/root", &t.bob, "")
            .await,
        403,
    );

    let r =
        t.u.req("GET", "/ui/api/integrations/root", &t.admin, "")
            .await;
    assert_eq!(r.json(), json!({"root": t.root().display().to_string()}));

    // update
    let r =
        t.u.req(
            "PUT",
            &format!("/ui/api/integrations/{iid}"),
            &t.admin,
            &json!({"name": "Shelf", "provider": "localfs", "path": "shelf"}).to_string(),
        )
        .await;
    assert_eq!(
        (r.status, &r.json()["Name"], &r.json()["Path"]),
        (200, &json!("Shelf"), &json!("shelf"))
    );
    err(
        &t.u.req(
            "PUT",
            "/ui/api/integrations/nope",
            &t.admin,
            &json!({"name": "x"}).to_string(),
        )
        .await,
        404,
    );

    // delete
    let r =
        t.u.req(
            "DELETE",
            &format!("/ui/api/integrations/{iid}"),
            &t.admin,
            "",
        )
        .await;
    assert_eq!(r.status, 202);
    err(
        &t.u.req(
            "DELETE",
            &format!("/ui/api/integrations/{iid}"),
            &t.admin,
            "",
        )
        .await,
        404,
    );
    assert!(t.root().join("shelf/books").is_dir(), "files stay on disk");

    let ev: Vec<(String, String)> = crate::audit::recent(&t.u.st.db, 50)
        .unwrap()
        .into_iter()
        .map(|e| (e.event, e.detail))
        .collect();
    for e in [
        "integration.created",
        "integration.updated",
        "integration.deleted",
    ] {
        assert!(ev.iter().any(|(x, _)| x == e), "{e} in {ev:?}");
    }
    let root = t.root().display().to_string();
    assert!(
        ev.iter().all(|(_, d)| !d.contains(&root)),
        "no absolute path in audit: {ev:?}"
    );
}

#[tokio::test]
async fn tablet_browse_download_upload() {
    let t = setup().await;
    let books = t.root().join("lib/Books");
    std::fs::create_dir_all(books.join("Deep/Deeper")).unwrap();
    std::fs::write(books.join("a.pdf"), b"%PDF-1.4 a").unwrap();
    std::fs::write(books.join("b.epub"), b"PK epub").unwrap();
    std::fs::write(books.join("skip.txt"), b"no").unwrap();
    std::fs::write(books.join(".hidden.pdf"), b"no").unwrap();
    std::fs::write(books.join("Deep/c.pdf"), b"%PDF c").unwrap();
    std::fs::write(t.root().join("secret.pdf"), b"outside the integration").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(t.root().join("secret.pdf"), books.join("link.pdf")).unwrap();

    let r = t
        .create(
            &t.admin,
            json!({"name": "Books", "provider": "localfs", "path": "lib/Books"}),
        )
        .await;
    let iid = r.json()["ID"].as_str().unwrap().to_string();
    let tok = t.tablet("admin@x").await;
    let bob = t.tablet("bob@x").await;

    // list
    for p in ["/integrations/v1/", "/integrations/v2/instances"] {
        let r = t.dev(&tok, "GET", p, "").await;
        let v = &r.json()["integrations"][0];
        assert_eq!(
            (
                &v["id"],
                &v["name"],
                &v["provider"],
                &v["providerType"],
                &v["userID"]
            ),
            (
                &json!(iid),
                &json!("Books"),
                &json!("localfs"),
                &json!("localfs"),
                &json!("admin@x")
            )
        );
        assert_eq!(
            t.dev(&bob, "GET", p, "").await.json(),
            json!({"integrations": []})
        );
        err(&t.u.req("GET", p, "", "").await, 401);
    }

    // browse root, depth 1
    let r = t
        .dev(
            &tok,
            "GET",
            &format!("/integrations/v1/{iid}/folders/root"),
            "",
        )
        .await;
    let v = r.json();
    assert_eq!(
        (&v["id"], &v["name"]),
        (&json!("root"), &json!("LocalFS root"))
    );
    let names: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["a", "b"],
        "pdf/epub only, no dot files, no symlinks"
    );
    let a = &v["files"][0];
    assert_eq!(
        (
            &a["id"],
            &a["fileID"],
            &a["fileType"],
            &a["providedFileType"],
            &a["size"]
        ),
        (
            &json!(id("/a.pdf")),
            &json!(id("/a.pdf")),
            &json!("pdf"),
            &json!("application/pdf"),
            &json!(10)
        )
    );
    assert!(a["dateChanged"].as_str().unwrap().ends_with('Z'));
    assert_eq!(v["files"][1]["sourceFileType"], "application/epub+zip");
    let deep = &v["subFolders"][0];
    assert_eq!(
        (&deep["id"], &deep["name"], &deep["files"]),
        (&json!(id("/Deep")), &json!("Deep"), &json!([]))
    );

    // browse a sub folder via v2 with depth 2
    let r = t
        .dev(
            &tok,
            "GET",
            &format!(
                "/integrations/v2/storage/{iid}/folders/{}?folderDepth=2",
                id("/Deep")
            ),
            "",
        )
        .await;
    let v = r.json();
    assert_eq!(
        (
            &v["name"],
            &v["files"][0]["id"],
            &v["subFolders"][0]["name"]
        ),
        (&json!("Deep"), &json!(id("/Deep/c.pdf")), &json!("Deeper"))
    );

    // download + metadata
    let r = t
        .dev(
            &tok,
            "GET",
            &format!("/integrations/v1/{iid}/files/{}", id("/a.pdf")),
            "",
        )
        .await;
    assert_eq!(
        (
            r.status,
            r.hdr("content-type"),
            r.hdr("content-length"),
            r.body.as_str()
        ),
        (200, "application/octet-stream", "10", "%PDF-1.4 a")
    );
    let r = t
        .dev(
            &tok,
            "GET",
            &format!(
                "/integrations/v2/storage/{iid}/files/{}/metadata",
                id("/Deep/c.pdf")
            ),
            "",
        )
        .await;
    assert_eq!(
        r.json(),
        json!({"id": id("/Deep/c.pdf"), "name": "c.pdf", "thumbnail": "", "sourceFileType": "application/pdf", "providedFileType": "application/pdf", "fileType": "pdf"})
    );

    // traversal, symlink escape, garbage, other user, unknown integration: 404 with a Content-Type
    for (who, path) in [
        (
            &tok,
            format!("/integrations/v1/{iid}/files/{}", id("/../../secret.pdf")),
        ),
        (
            &tok,
            format!("/integrations/v1/{iid}/files/{}", id("/../secret.pdf")),
        ),
        (
            &tok,
            format!("/integrations/v1/{iid}/files/{}", id("//etc/passwd")),
        ),
        (
            &tok,
            format!("/integrations/v1/{iid}/files/{}", id("/link.pdf")),
        ),
        (
            &tok,
            format!("/integrations/v1/{iid}/files/{}", id("/Deep")),
        ),
        (&tok, format!("/integrations/v1/{iid}/files/%2e%2e")),
        (&tok, format!("/integrations/v1/{iid}/files/not*base64")),
        (
            &tok,
            format!("/integrations/v1/{iid}/folders/{}", id("/..")),
        ),
        (
            &tok,
            format!("/integrations/v1/{iid}/folders/{}", id("/a.pdf")),
        ),
        (&tok, "/integrations/v1/nope/folders/root".to_string()),
        (&bob, format!("/integrations/v1/{iid}/folders/root")),
        (
            &bob,
            format!("/integrations/v1/{iid}/files/{}", id("/a.pdf")),
        ),
    ] {
        let r = t.dev(who, "GET", &path, "").await;
        err(&r, 404);
        assert!(!r.body.contains("outside"), "{path}");
    }
    err(
        &t.u.req(
            "GET",
            &format!("/integrations/v1/{iid}/folders/root"),
            "",
            "",
        )
        .await,
        401,
    );

    // upload: sanitized name, never overwrites, audit with relative path
    let up = |q: &str, folder: &str| format!("/integrations/v1/{iid}/files/{folder}?{q}");
    let r = t
        .dev(
            &tok,
            "POST",
            &up("name=..%2F..%2Fevil&fileType=pdf", "root"),
            "one",
        )
        .await;
    assert_eq!(r.json(), json!({"id": id("/evil.pdf")}));
    assert_eq!(std::fs::read(books.join("evil.pdf")).unwrap(), b"one");
    let r = t
        .dev(&tok, "POST", &up("name=evil&fileType=pdf", "root"), "two")
        .await;
    assert_eq!(r.json(), json!({"id": id("/evil (2).pdf")}));
    assert_eq!(
        std::fs::read(books.join("evil.pdf")).unwrap(),
        b"one",
        "not overwritten"
    );
    let r = t
        .dev(
            &tok,
            "POST",
            &format!(
                "/integrations/v2/storage/{iid}/files/{}?name=N%C3%B6te&fileType=p.d/f",
                id("/Deep")
            ),
            "x",
        )
        .await;
    assert_eq!(r.json(), json!({"id": id("/Deep/Nöte.pdf")}));
    err(&t.dev(&tok, "POST", &up("name=x", "root"), "x").await, 400);
    err(
        &t.dev(&tok, "POST", &up("name=x&fileType=pdf", &id("/../..")), "x")
            .await,
        404,
    );
    err(
        &t.dev(&bob, "POST", &up("name=x&fileType=pdf", "root"), "x")
            .await,
        404,
    );
    err(
        &t.u.req("POST", &up("name=x&fileType=pdf", "root"), "", "x")
            .await,
        401,
    );
    let leftovers: Vec<_> = std::fs::read_dir(&books)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temp files left");

    let ev: Vec<String> = crate::audit::recent(&t.u.st.db, 50)
        .unwrap()
        .into_iter()
        .filter(|e| e.event == "integration.upload")
        .map(|e| e.detail)
        .collect();
    assert_eq!(ev.len(), 3, "{ev:?}");
    assert!(
        ev.contains(&"\"Books\" \"/evil (2).pdf\" 3 bytes".to_string()),
        "{ev:?}"
    );
}

#[tokio::test]
async fn upload_size_cap() {
    if !in_child(
        "integrations_tests::upload_size_cap",
        &[("INTEGRATIONS_MAX_UPLOAD_MB", "1")],
    ) {
        return;
    }
    let t = setup().await;
    let r = t
        .create(
            &t.admin,
            json!({"name": "Inbox", "provider": "localfs", "path": "inbox"}),
        )
        .await;
    let iid = r.json()["ID"].as_str().unwrap().to_string();
    let tok = t.tablet("admin@x").await;
    let path = format!("/integrations/v1/{iid}/files/root?name=big&fileType=pdf");
    let r = t.dev(&tok, "POST", &path, vec![0u8; (1 << 20) + 1]).await;
    err(&r, 413);
    assert_eq!(r.json()["error"], "File is larger than 1 MB.");
    assert_eq!(
        std::fs::read_dir(t.root().join("inbox")).unwrap().count(),
        0,
        "nothing kept"
    );
    let r = t.dev(&tok, "POST", &path, vec![0u8; 1 << 20]).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn unknown_provider_is_501() {
    let t = setup().await;
    std::fs::create_dir_all(t.root().join("lib")).unwrap();
    let r = t
        .create(
            &t.admin,
            json!({"name": "L", "provider": "localfs", "path": "lib"}),
        )
        .await;
    let iid = r.json()["ID"].as_str().unwrap().to_string();
    // a provider this build does not know (e.g. a row written by a newer version)
    let sql = "UPDATE integrations SET provider = 'other' WHERE id = ?1";
    t.u.st.db.c().execute(sql, [&iid]).unwrap();
    let tok = t.tablet("admin@x").await;
    let r = t
        .dev(
            &tok,
            "GET",
            &format!("/integrations/v1/{iid}/folders/root"),
            "",
        )
        .await;
    err(&r, 501);

    // the web side still lists it, refuses to test or edit it, and can delete it
    let r = t.u.req("GET", "/ui/api/integrations", &t.admin, "").await;
    assert_eq!(r.json()[0]["Provider"], "other");
    let path = format!("/ui/api/integrations/{iid}");
    let r =
        t.u.req("POST", &format!("{path}/test"), &t.admin, "{}")
            .await;
    err(&r, 501);
    let r = t.u.req("PUT", &path, &t.admin, r#"{"name":"M"}"#).await;
    err(&r, 501);
    // naming a known provider does not rewrite it either: that would drop its config
    let b = r#"{"name":"M","provider":"localfs","path":"lib"}"#;
    let r = t.u.req("PUT", &path, &t.admin, b).await;
    err(&r, 501);
    let c: String =
        t.u.st
            .db
            .c()
            .query_row(
                "SELECT provider FROM integrations WHERE id = ?1",
                [&iid],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(c, "other");
    // the unsaved form: an unknown provider is 501, localfs keeps its 400
    let test = "/ui/api/integrations/test";
    let r =
        t.u.req("POST", test, &t.admin, r#"{"provider":"gopher"}"#)
            .await;
    err(&r, 501);
    let r =
        t.u.req("POST", test, &t.admin, r#"{"provider":"localfs"}"#)
            .await;
    err(&r, 400);
    let only = "Connection test is not available for local folders.";
    assert_eq!(r.json()["error"], only);
    let r = t.u.req("DELETE", &path, &t.admin, "").await;
    assert_eq!(r.status, 202, "{}", r.body);
}
