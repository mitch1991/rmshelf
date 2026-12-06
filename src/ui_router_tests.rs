//! Web UI API through the real router and middleware (auth, documents, rate limit, headers, audit, 2FA).
use crate::auth::{verify, WebClaims, COOKIE};
use crate::test_util_ui::*;
use crate::{blobs, db, util};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object()
        .unwrap_or_else(|| panic!("not an object: {v}"))
        .keys()
        .map(String::as_str)
        .collect()
}

fn set<'a>(k: &[&'a str]) -> BTreeSet<&'a str> {
    k.iter().copied().collect()
}

/// Error responses: a Content-Type always, and JSON `{"error": msg}` when `msg` is given.
fn is_err(r: &Res, status: u16, msg: Option<&str>) {
    assert_eq!(r.status, status, "{}", r.body);
    assert!(
        !r.hdr("content-type").is_empty(),
        "{status} without Content-Type"
    );
    if let Some(m) = msg {
        assert!(r.hdr("content-type").starts_with("application/json"));
        assert_eq!(r.json(), json!({"error": m}));
    }
}

/// A one-page .rmdoc zip whose doc id is `id`.
fn rmdoc(id: &str) -> Vec<u8> {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default();
    z.start_file(format!("{id}.metadata"), o).unwrap();
    z.write_all(br#"{"visibleName":"Notes","type":"DocumentType","parent":""}"#)
        .unwrap();
    z.start_file(format!("{id}.content"), o).unwrap();
    z.write_all(br#"{"fileType":"notebook"}"#).unwrap();
    z.finish().unwrap().into_inner()
}

#[tokio::test]
async fn login_sets_httponly_cookie_and_returns_jwt() {
    let u = ui();
    assert_eq!(u.register("A@X.io", "pw-a").await.status, 200);
    let r = u.login("a@x.io", "pw-a", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.hdr("content-type").starts_with("text/plain"));
    let c: WebClaims = verify(SECRET, &r.body).expect("body is a valid web JWT");
    assert_eq!(
        (c.UserID.as_str(), c.Roles.clone(), c.aud.clone()),
        ("a@x.io", vec!["Admin".to_string()], vec!["web".to_string()])
    );
    assert_eq!(c.exp - c.iat, 86400);
    assert_eq!(
        r.hdr("set-cookie"),
        format!(
            "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400",
            r.body
        )
    );
    let cookie = format!("{COOKIE}={}", r.body);
    assert_eq!(u.req("GET", "/ui/api/", &cookie, "").await.status, 200);
    let bearer = format!("Bearer {}", r.body);
    let h = [("authorization", bearer.as_str())];
    assert_eq!(u.call("GET", "/ui/api/", &ip(), &h, "").await.status, 200);

    // behind an HTTPS proxy the cookie is Secure
    let b = json!({"email": "a@x.io", "password": "pw-a"}).to_string();
    let h = [("x-forwarded-proto", "https")];
    let r = u.call("POST", "/ui/api/login", &ip(), &h, b).await;
    assert!(
        r.hdr("set-cookie").ends_with("; Secure"),
        "{}",
        r.hdr("set-cookie")
    );
}

#[tokio::test]
async fn bad_credentials_are_401_json() {
    let u = ui();
    u.register("a@x", "right").await;
    for (e, p) in [("a@x", "wrong"), ("nobody@x", "right"), ("", "")] {
        is_err(
            &u.login(e, p, "").await,
            401,
            Some("Invalid email or password"),
        );
    }
    is_err(
        &u.req("POST", "/ui/api/login", "", "{not json").await,
        400,
        None,
    );
}

#[tokio::test]
async fn register_is_loopback_only_and_never_proxied() {
    let u = ui();
    let b = json!({"email": "a@x", "password": "p"}).to_string();
    for peer in ["10.1.2.3", "192.168.0.9", "::ffff:8.8.8.8", "2001:db8::1"] {
        let r = u
            .call("POST", "/ui/api/register", peer, &[], b.clone())
            .await;
        is_err(&r, 403, Some("Registrations are closed"));
    }
    for h in ["x-forwarded-for", "forwarded", "x-real-ip"] {
        let r = u
            .call(
                "POST",
                "/ui/api/register",
                &ip(),
                &[(h, "127.0.0.1")],
                b.clone(),
            )
            .await;
        is_err(&r, 403, Some("Registrations are closed"));
    }
    assert!(
        u.st.db.users().unwrap().is_empty(),
        "refused registers create nobody"
    );
    let r = u.call("POST", "/ui/api/register", "::1", &[], b).await;
    assert_eq!(r.status, 200, "IPv6 loopback is allowed");
}

#[tokio::test]
async fn first_registered_user_is_admin_later_ones_are_not() {
    let u = ui();
    let r = u.register("first@x", "p1").await;
    assert_eq!(
        r.json(),
        json!({"userid": "first@x", "email": "first@x", "isAdmin": true})
    );
    let r = u.register("second@x", "p2").await;
    assert_eq!(r.json()["isAdmin"], false);
    is_err(
        &u.register("second@x", "p3").await,
        400,
        Some("already taken"),
    );
    let c: WebClaims = verify(SECRET, &u.login("second@x", "p2", "").await.body).unwrap();
    assert_eq!(c.Roles, ["User"]);
}

/// GET /documents as Documents.jsx and Home read it: exact key sets, value types, trash split.
#[tokio::test]
async fn documents_tree_has_the_exact_shape_the_ui_reads() {
    let u = ui();
    u.register("a@x", "p").await;
    let c = u.session("a@x", "p").await;
    assert_eq!(
        u.req("GET", "/ui/api/documents", &c, "").await.json(),
        json!({"Entries": [], "Trash": []})
    );

    let f = u
        .req(
            "POST",
            "/ui/api/folders",
            &c,
            r#"{"name":"Books","parentId":""}"#,
        )
        .await
        .json();
    assert_eq!(keys(&f), set(&["id", "name"]));
    let fid = f["id"].as_str().unwrap();
    let pdf = b"%PDF-1.4 dune";
    let r = u.upload(&c, fid, &[("Dune.pdf", pdf)]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.hdr("content-type").starts_with("application/json"));
    assert_eq!(r.json()[0]["name"], "Dune");
    let r = u.upload(&c, "root", &[("Old.epub", b"PK epub")]).await;
    let eid = r.json()[0]["id"].as_str().unwrap().to_string();
    let mv = json!({"documentId": eid, "name": "", "parentId": "trash"}).to_string();
    assert_eq!(u.req("PUT", "/ui/api/documents", &c, &mv).await.status, 200);

    let v = u.req("GET", "/ui/api/documents", &c, "").await.json();
    assert_eq!(keys(&v), set(&["Entries", "Trash"]));
    let folder = &v["Entries"][0];
    assert_eq!(
        keys(folder),
        set(&["id", "name", "isFolder", "lastModified", "children"])
    );
    assert_eq!(
        (folder["id"].as_str(), folder["isFolder"].as_bool()),
        (Some(fid), Some(true))
    );
    let doc = &folder["children"][0];
    assert_eq!(
        keys(doc),
        set(&["id", "name", "type", "lastModified", "size"])
    );
    assert_eq!(
        (doc["name"].as_str(), doc["type"].as_str()),
        (Some("Dune"), Some("pdf"))
    );
    // whole doc (all subfiles), as the legacy server's hashtree size
    assert!(doc["size"].as_u64().unwrap() >= pdf.len() as u64);
    for t in [&folder["lastModified"], &doc["lastModified"]] {
        let t = t.as_str().unwrap();
        assert!(
            t.len() == 20 && t.ends_with('Z') && t.as_bytes()[10] == b'T',
            "{t}"
        );
    }
    assert_eq!(v["Entries"].as_array().unwrap().len(), 1);
    let trash = &v["Trash"][0];
    assert_eq!(
        keys(trash),
        set(&["id", "name", "type", "lastModified", "size"])
    );
    assert_eq!(
        (trash["id"].as_str(), trash["type"].as_str()),
        (Some(eid.as_str()), Some("epub"))
    );
}

#[tokio::test]
async fn notebook_pages_query_renders_only_the_first_pages_and_skips_the_cache() {
    use std::io::Write;
    let u = ui();
    u.register("a@x", "p").await;
    let c = u.session("a@x", "p").await;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default();
    z.start_file("nb3.metadata", o).unwrap();
    z.write_all(br#"{"visibleName":"N","type":"DocumentType","parent":""}"#)
        .unwrap();
    z.start_file("nb3.content", o).unwrap();
    z.write_all(br#"{"fileType":"notebook","cPages":{"pages":[{"id":"a","idx":{"value":"a"}},{"id":"b","idx":{"value":"b"}},{"id":"c","idx":{"value":"c"}}]}}"#).unwrap();
    let z = z.finish().unwrap().into_inner();
    assert_eq!(u.upload(&c, "root", &[("n.rmdoc", &z)]).await.status, 200);
    let get = |q: &'static str| u.req("GET", q, &c, "");
    let part = get("/ui/api/documents/nb3?pages=1").await;
    assert_eq!(part.status, 200);
    assert!(part.body.contains("/Count 1"), "{}", part.body);
    assert!(get("/ui/api/documents/nb3").await.body.contains("/Count 3"));
    // a partial request never answers from the full cached PDF
    let part = get("/ui/api/documents/nb3?pages=2").await;
    assert!(part.body.contains("/Count 2"));
}

/// A .rmdoc of two-page PDF `pdf` with page files `pages` (empty: none).
fn pdf_rmdoc(id: &str, pdf: &[u8], pages: [&[u8]; 2]) -> Vec<u8> {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default();
    z.start_file(format!("{id}.metadata"), o).unwrap();
    z.write_all(br#"{"visibleName":"P","type":"DocumentType","parent":""}"#)
        .unwrap();
    z.start_file(format!("{id}.content"), o).unwrap();
    z.write_all(br#"{"fileType":"pdf","cPages":{"pages":[{"id":"a","idx":{"value":"a"},"redir":{"value":0}},{"id":"b","idx":{"value":"b"},"redir":{"value":1}}]}}"#).unwrap();
    z.start_file(format!("{id}.pdf"), o).unwrap();
    z.write_all(pdf).unwrap();
    for (p, page) in ["a", "b"].into_iter().zip(pages) {
        if !page.is_empty() {
            z.start_file(format!("{id}/{p}.rm"), o).unwrap();
            z.write_all(page).unwrap();
        }
    }
    z.finish().unwrap().into_inner()
}

#[tokio::test]
async fn pdf_download_has_the_ink_drawn_on_cached_and_falls_back_to_the_original() {
    let u = ui();
    u.register("a@x", "p").await;
    let c = u.session("a@x", "p").await;
    let pdf = crate::annotate::tests::pdf(&[(None, None, 0), (None, None, 90)]);
    let lossy = |b: &[u8]| String::from_utf8_lossy(b).to_string();
    let get = async |id: &str| {
        u.req("GET", &format!("/ui/api/documents/{id}"), &c, "")
            .await
    };
    let (ink, bad) = (crate::notebook::tests::v6(), b"%PDF-1.7 not really");
    let blank = &ink[..crate::notebook::HEADER_LEN]; // a page file without strokes
    let docs = [
        ("plain", pdf_rmdoc("plain", &pdf, [b"", b""])),
        ("blank", pdf_rmdoc("blank", &pdf, [blank, blank])),
        ("inked", pdf_rmdoc("inked", &pdf, [b"", &ink])),
        ("bad", pdf_rmdoc("bad", bad, [&ink, &ink])),
    ];
    for (id, z) in &docs {
        let r = u.upload(&c, "root", &[(&format!("{id}.rmdoc"), z)]).await;
        assert_eq!(r.status, 200, "{id}: {}", r.body);
    }
    let cache = u.st.cfg.datadir.join("export-cache");
    // the export cache's files by kind, with the temp files renamed away
    let files = || {
        let paths = std::fs::read_dir(&cache)
            .unwrap()
            .map(|f| f.unwrap().path());
        let mut k: Vec<_> = paths
            .map(|p| (p.extension().unwrap().to_owned(), p))
            .collect();
        k.sort();
        k
    };
    let kinds = || files().into_iter().map(|k| k.0).collect::<Vec<_>>();
    // no ink: the original, byte for byte; never written on: nothing cached
    assert_eq!(get("plain").await.body, lossy(&pdf));
    assert!(!cache.exists());
    // page files without ink: marked, so the next download reads none of them
    assert_eq!(get("blank").await.body, lossy(&pdf));
    assert_eq!(kinds(), ["noink"]);
    // ink: drawn on page 2 in a child process, and the result cached by the index hash
    let r = get("inked").await;
    assert_eq!((r.status, kinds().len()), (200, 2));
    let f = files().pop().unwrap().1;
    let out = std::fs::read(&f).unwrap();
    assert_eq!(r.body, lossy(&out));
    assert_ne!(out, pdf);
    let pages = lopdf::Document::load_mem(&out).unwrap().get_pages();
    assert_eq!(pages.len(), 2);
    std::fs::write(&f, b"%PDF cached").unwrap();
    assert_eq!(get("inked").await.body, "%PDF cached");
    // the worker fails on a PDF it cannot read: the original is served, the failure remembered
    for _ in 0..2 {
        let r = get("bad").await;
        assert_eq!((r.status, r.body.as_bytes()), (200, &bad[..]));
    }
    assert_eq!(kinds(), ["failed", "noink", "pdf"]);
}

#[tokio::test]
async fn duplicate_upload_is_409_with_doc_id_then_delete_and_retry_works() {
    let u = ui();
    u.register("a@x", "p").await;
    let c = u.session("a@x", "p").await;
    let z = rmdoc("d0c1d");
    assert_eq!(u.upload(&c, "root", &[("n.rmdoc", &z)]).await.status, 200);
    let r = u.upload(&c, "root", &[("n.rmdoc", &z)]).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.hdr("content-type").starts_with("application/json"));
    assert_eq!(keys(&r.json()), set(&["error", "docId"]));
    assert_eq!(r.json()["docId"], "d0c1d");
    // the UI's recovery: delete docId, upload again
    assert_eq!(
        u.req("DELETE", "/ui/api/documents/d0c1d", &c, "")
            .await
            .status,
        200
    );
    assert_eq!(u.upload(&c, "root", &[("n.rmdoc", &z)]).await.status, 200);
    is_err(&u.upload(&c, "root", &[("a.txt", b"x")]).await, 400, None);
}

#[tokio::test]
async fn newcode_is_a_json_string_of_8_lowercase_letters_and_pairs_once() {
    let u = ui();
    u.register("a@x", "p").await;
    let c = u.session("a@x", "p").await;
    let r = u.req("GET", "/ui/api/newcode", &c, "").await;
    assert_eq!(r.status, 200);
    assert!(r.hdr("content-type").starts_with("application/json"));
    let code = r.json().as_str().expect("a JSON string").to_string();
    assert!(
        code.len() == 8 && code.bytes().all(|b| b.is_ascii_lowercase()),
        "{code}"
    );
    let pair = json!({"code": code, "deviceDesc": "remarkable", "deviceID": "RM1"}).to_string();
    let r = u.req("POST", "/token/json/2/device/new", "", &pair).await;
    assert_eq!(r.status, 200, "valid code pairs");
    assert!(verify::<crate::auth::DeviceClaims>(SECRET, &r.body).is_some());
    is_err(
        &u.req("POST", "/token/json/2/device/new", "", &pair).await,
        400,
        None,
    );
}

#[tokio::test]
async fn logout_expires_the_cookie() {
    let r = ui().req("GET", "/ui/api/logout", "", "").await;
    assert_eq!(r.status, 200);
    let sc = r.hdr("set-cookie");
    assert!(sc.starts_with(&format!("{COOKIE}=;")), "{sc}");
    assert!(
        sc.contains("Max-Age=-1") && sc.contains("Path=/") && sc.contains("HttpOnly"),
        "{sc}"
    );
}

#[tokio::test]
async fn unauthenticated_calls_are_401_with_content_type() {
    let u = ui();
    u.register("a@x", "p").await;
    let forged = format!(
        "{COOKIE}={}",
        crate::auth::web_token(b"other-secret", "a@x", true)
    );
    let gone = format!(
        "{COOKIE}={}",
        crate::auth::web_token(SECRET, "deleted@x", true)
    );
    for cookie in ["", "rmshelf=garbage", forged.as_str(), gone.as_str()] {
        for (m, p) in [
            ("GET", "/ui/api/"),
            ("GET", "/ui/api/documents"),
            ("PUT", "/ui/api/documents"),
            ("DELETE", "/ui/api/documents/x"),
            ("POST", "/ui/api/folders"),
            ("GET", "/ui/api/newcode"),
            ("GET", "/ui/api/stats"),
            ("GET", "/ui/api/audit"),
            ("POST", "/ui/api/profile"),
            ("GET", "/ui/api/2fa"),
            ("POST", "/ui/api/2fa/setup"),
            ("DELETE", "/ui/api/users/a@x/2fa"),
        ] {
            let r = u.req(m, p, cookie, "{}").await;
            assert_eq!(r.status, 401, "{m} {p} cookie={cookie}");
            assert!(!r.hdr("content-type").is_empty(), "{m} {p}");
        }
    }
}

#[tokio::test]
async fn every_non_2xx_has_content_type() {
    let u = ui();
    u.register("admin@x", "p").await;
    u.register("user@x", "p").await;
    let a = u.session("admin@x", "p").await;
    let n = u.session("user@x", "p").await;
    for (m, p, c, b, want) in [
        ("GET", "/ui/api/login", "", "", 405),
        ("POST", "/ui/api/folders", a.as_str(), "{bad", 400),
        ("POST", "/ui/api/folders", &a, r#"{"name":""}"#, 400),
        ("DELETE", "/ui/api/documents/nope", &a, "", 404),
        ("GET", "/ui/api/documents/nope", &a, "", 404),
        ("GET", "/ui/api/audit", &n, "", 403),
        ("POST", "/ui/api/users", &a, "{}", 501),
        ("GET", "/ui/api/screenshare/room", &a, "", 404),
        ("GET", "/ui/api/nope", "", "", 404),
        ("POST", "/some/page", "", "", 404),
        (
            "POST",
            "/ui/api/2fa/enable",
            &a,
            r#"{"code":"000000"}"#,
            400,
        ),
    ] {
        let r = u.req(m, p, c, b).await;
        is_err(&r, want, None);
        assert!(r.status >= 400, "{m} {p}");
    }
}

/// Extends ratelimit::tests::sixth_login_is_429 to the full router: per-IP buckets shared by
/// all credential paths, other peers unaffected, 429 still carries the security headers.
#[tokio::test]
async fn rate_limit_through_router_is_per_ip() {
    if std::env::var("RATE_LIMIT_PER_MIN").is_ok() {
        return; // default (5/min) under test
    }
    let u = ui();
    let (x, y) = (ip(), ip());
    let login = |peer: String| {
        let u = &u;
        async move {
            let b = r#"{"email":"nobody@x","password":"p"}"#;
            u.call("POST", "/ui/api/login", &peer, &[], b).await
        }
    };
    for _ in 0..5 {
        assert_eq!(login(x.clone()).await.status, 401);
    }
    let r = login(x.clone()).await;
    is_err(&r, 429, Some("Too many attempts, try again later"));
    let wait: u64 = r.hdr("retry-after").parse().expect("Retry-After seconds");
    assert!((1..=60).contains(&wait), "{wait}");
    assert_eq!(r.hdr("x-frame-options"), "DENY");
    let reg = u.call("POST", "/ui/api/register", &x, &[], "{}").await;
    assert_eq!(reg.status, 429, "same bucket for every credential path");
    assert_eq!(
        login(y).await.status,
        401,
        "another peer has its own bucket"
    );
    let r = u.call("GET", "/ui/api/logout", &x, &[], "").await;
    assert_eq!(r.status, 200, "only credential paths are limited");
}

#[tokio::test]
async fn rate_limit_zero_disables_limiter() {
    if !in_child(
        "ui_router_tests::rate_limit_zero_disables_limiter",
        &[("RATE_LIMIT_PER_MIN", "0")],
    ) {
        return;
    }
    let u = ui();
    let x = ip();
    for _ in 0..12 {
        let r = u.call("POST", "/ui/api/login", &x, &[], "{}").await;
        assert_eq!(r.status, 401);
    }
}

fn base_headers(r: &Res) {
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        assert_eq!(r.hdr(k), v, "{k} on {} {}", r.status, r.hdr("content-type"));
    }
}

#[tokio::test]
async fn security_headers_on_every_response_csp_only_on_html() {
    if std::env::var("PUBLIC_TLS").is_ok() {
        return;
    }
    let u = ui();
    u.register("a@x", "p").await;
    let c = u.session("a@x", "p").await;
    let x = ip();
    let mut rs = vec![
        u.req("GET", "/ui/api/newcode", &c, "").await, // JSON 200
        u.req("POST", "/ui/api/login", "", "{}").await, // JSON 401
        u.req("GET", "/ui/api/documents", "", "").await, // 401
        u.req("GET", "/ui/api/login", "", "").await,   // 405
        u.req("GET", "/ui/api/nope", "", "").await,    // 404
    ];
    for _ in 0..6 {
        rs.push(u.call("POST", "/ui/api/login", &x, &[], "{}").await);
    }
    assert_eq!(rs.last().unwrap().status, 429);
    for r in &rs {
        base_headers(r);
        assert_eq!(r.hdr("content-security-policy"), "", "CSP is HTML-only");
        assert_eq!(
            r.hdr("strict-transport-security"),
            "",
            "no HSTS without PUBLIC_TLS"
        );
    }
    // HTML: the same middleware on an HTML response (ui/dist may not be built in this checkout).
    let html = axum::response::IntoResponse::into_response(axum::response::Html("<p>x</p>"));
    let h = crate::headers::layer(html).await.headers().clone();
    let r = Res {
        status: 200,
        headers: h,
        body: String::new(),
    };
    base_headers(&r);
    let csp = r.hdr("content-security-policy");
    assert!(
        csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    let page = u.req("GET", "/", "", "").await;
    if page.hdr("content-type").starts_with("text/html") {
        base_headers(&page);
        assert_eq!(page.hdr("content-security-policy"), csp);
    }
}

#[tokio::test]
async fn hsts_only_with_public_tls() {
    if !in_child(
        "ui_router_tests::hsts_only_with_public_tls",
        &[("PUBLIC_TLS", "true")],
    ) {
        return;
    }
    let u = ui();
    for r in [
        u.req("GET", "/ui/api/documents", "", "").await,
        u.req("GET", "/ui/api/logout", "", "").await,
    ] {
        assert_eq!(r.hdr("strict-transport-security"), "max-age=31536000");
        base_headers(&r);
    }
}

#[tokio::test]
async fn audit_records_logins_pairing_and_deletes_for_admins_only() {
    let u = ui();
    u.register("admin@x", "admin-pw-secret").await;
    u.register("user@x", "user-pw-secret").await;
    let (ia, ib, ic, id, ie) = (ip(), ip(), ip(), ip(), ip());
    let login = |who: &str, pw: &str| json!({"email": who, "password": pw}).to_string();
    let r = u
        .call(
            "POST",
            "/ui/api/login",
            &ia,
            &[],
            login("admin@x", "admin-pw-secret"),
        )
        .await;
    let a = format!("{COOKIE}={}", r.body);
    let wrong = login("user@x", "typo-pw-secret");
    assert_eq!(
        u.call("POST", "/ui/api/login", &ib, &[], wrong)
            .await
            .status,
        401
    );
    let n = u.session("user@x", "user-pw-secret").await;

    let code = u.req("GET", "/ui/api/newcode", &a, "").await.json();
    let pair = json!({"code": code, "deviceDesc": "remarkable", "deviceID": "RM1"}).to_string();
    let t = u
        .call("POST", "/token/json/2/device/new", &ic, &[], pair)
        .await
        .body;
    let bearer = format!("Bearer {t}");
    let r = u
        .call(
            "POST",
            "/token/json/2/device/delete",
            &id,
            &[("authorization", &bearer)],
            "",
        )
        .await;
    assert_eq!(r.status, 204);
    let doc = u
        .upload(&a, "root", &[("Paper.pdf", b"%PDF-1.4")])
        .await
        .json()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let cookie = [("cookie", a.as_str())];
    let path = format!("/ui/api/documents/{doc}");
    assert_eq!(u.call("DELETE", &path, &ie, &cookie, "").await.status, 200);

    let r = u.req("GET", "/ui/api/audit", &a, "").await;
    assert_eq!(r.status, 200);
    let rows = r.json();
    let find = |ev: &str, user: &str| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|e| e["event"] == ev && e["user"] == user)
            .unwrap_or_else(|| panic!("no {ev} for {user} in {rows}"))
            .clone()
    };
    for (ev, user, peer) in [
        ("login.success", "admin@x", &ia),
        ("login.failure", "user@x", &ib),
        ("device.paired", "admin@x", &ic),
        ("device.removed", "admin@x", &id),
        ("document.deleted", "admin@x", &ie),
    ] {
        let e = find(ev, user);
        assert_eq!(e["ip"].as_str(), Some(peer.as_str()), "{e}");
        assert_eq!(
            keys(&e),
            set(&["id", "at", "user", "ip", "event", "detail"])
        );
    }
    assert!(find("document.deleted", "admin@x")["detail"]
        .as_str()
        .unwrap()
        .contains("Paper"));
    assert!(find("device.paired", "admin@x")["detail"]
        .as_str()
        .unwrap()
        .contains("RM1"));
    assert_eq!(rows[0]["event"], "document.deleted", "newest first");
    for pw in ["admin-pw-secret", "user-pw-secret", "typo-pw-secret"] {
        assert!(!r.body.contains(pw), "password in audit rows");
    }
    let r = u.req("GET", "/ui/api/audit?limit=1", &a, "").await;
    assert_eq!(r.json().as_array().unwrap().len(), 1);
    is_err(
        &u.req("GET", "/ui/api/audit", &n, "").await,
        403,
        Some("forbidden"),
    );
}

fn totp_at(secret: &str, step: u64) -> String {
    let key = crate::totp::b32_decode(secret).unwrap();
    format!("{:06}", crate::totp::code(&key, step))
}

#[tokio::test]
async fn totp_login_gate_replay_recovery_and_admin_reset() {
    let u = ui();
    u.register("admin@x", "pa").await;
    u.register("b@x", "pb").await;
    let a = u.session("admin@x", "pa").await;
    let b = u.session("b@x", "pb").await;

    let s = u.req("POST", "/ui/api/2fa/setup", &b, "").await.json();
    assert_eq!(keys(&s), set(&["secret", "otpauthUri", "qrSvg"]));
    let secret = s["secret"].as_str().unwrap().to_string();
    let t = crate::util::now().as_secs() / 30;
    let first = totp_at(&secret, t);
    let r = u
        .req(
            "POST",
            "/ui/api/2fa/enable",
            &b,
            &json!({"code": first}).to_string(),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rec: Vec<String> = serde_json::from_value(r.json()["recoveryCodes"].clone()).unwrap();
    assert_eq!(rec.len(), 8);
    assert!(
        rec.iter().all(|c| c.len() == 11 && c.as_bytes()[5] == b'-'),
        "{rec:?}"
    );
    let stored: (String, bool) =
        u.st.db
            .c()
            .query_row(
                "SELECT totp_secret, totp_enabled FROM users WHERE id = 'b@x'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert_eq!(stored, (secret.clone(), true));
    assert_eq!(
        u.req("GET", "/ui/api/2fa", &b, "").await.json(),
        json!({"enabled": true, "recoveryCodesLeft": 8})
    );

    let required = Some("2fa_required");
    is_err(
        &u.login("b@x", "wrong", "").await,
        401,
        Some("Invalid email or password"),
    );
    is_err(
        &u.login("b@x", "wrong", &first).await,
        401,
        Some("Invalid email or password"),
    );
    is_err(&u.login("b@x", "pb", "").await, 401, required);
    is_err(&u.login("b@x", "pb", "000000").await, 401, required);
    is_err(&u.login("b@x", "pb", &first).await, 401, required); // replay of the enable code
    let next = totp_at(&secret, t + 1);
    assert_eq!(u.login("b@x", "pb", &next).await.status, 200);
    is_err(&u.login("b@x", "pb", &next).await, 401, required); // replay
    assert_eq!(u.login("b@x", "pb", &rec[2]).await.status, 200);
    is_err(&u.login("b@x", "pb", &rec[2]).await, 401, required);
    assert_eq!(
        u.req("GET", "/ui/api/2fa", &b, "").await.json()["recoveryCodesLeft"],
        7
    );

    is_err(
        &u.req("DELETE", "/ui/api/users/admin@x/2fa", &b, "").await,
        403,
        Some("forbidden"),
    );
    is_err(
        &u.req("DELETE", "/ui/api/users/ghost@x/2fa", &a, "").await,
        404,
        None,
    );
    assert_eq!(
        u.req("DELETE", "/ui/api/users/b@x/2fa", &a, "")
            .await
            .status,
        200
    );
    assert_eq!(
        u.login("b@x", "pb", "").await.status,
        200,
        "no code after admin reset"
    );
}

// ---------- Settings > Storage ----------

const FAKE_SECRET: &str = "TOPSECRET-xyz-4242";
const FAKE_KEY: &str = "AKIAFAKEKEY777";

/// A fake S3 that refuses every request with 403 and echoes the Authorization header and the
/// secret in its body, the worst case for leaking credentials into error text.
async fn fake_s3() -> String {
    let app = axum::Router::new().fallback(|h: axum::http::HeaderMap| async move {
        let auth = h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        (
            axum::http::StatusCode::FORBIDDEN,
            format!("<Error><Code>SignatureDoesNotMatch</Code><Message>{auth} {FAKE_SECRET}</Message></Error>"),
        )
    });
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lis.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(lis, app).await });
    format!("http://{addr}")
}

#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn storage_api_is_admin_only() {
    let u = ui();
    u.register("admin@x", "pw").await;
    u.register("user@x", "pw").await;
    let n = u.session("user@x", "pw").await;
    for (m, p) in [
        ("GET", "/ui/api/storage"),
        ("PUT", "/ui/api/storage"),
        ("POST", "/ui/api/storage/test"),
        ("POST", "/ui/api/restart"),
    ] {
        is_err(&u.req(m, p, &n, "{}").await, 403, Some("forbidden"));
        is_err(&u.req(m, p, "", "{}").await, 401, None);
    }
}

#[tokio::test]
async fn storage_save_never_returns_the_secret_and_needs_restart() {
    if std::env::var("STORAGE_BACKEND").is_ok() {
        return; // the env fallback is asserted below
    }
    let u = ui();
    u.register("admin@x", "pw").await;
    let a = u.session("admin@x", "pw").await;
    let r = u.req("GET", "/ui/api/storage", &a, "").await.json();
    assert_eq!(
        keys(&r),
        set(&[
            "backend",
            "source",
            "endpoint",
            "bucket",
            "region",
            "pathStyle",
            "keyId",
            "secretSet",
            "prefix",
            "active",
            "restartRequired",
            "supervised",
            "blobCount",
            "migration"
        ])
    );
    assert_eq!(
        (
            &r["backend"],
            &r["source"],
            &r["restartRequired"],
            &r["secretSet"]
        ),
        (
            &json!("local"),
            &json!("environment"),
            &json!(false),
            &json!(false)
        )
    );

    let missing = json!({"backend": "s3", "bucket": "b"}).to_string();
    is_err(
        &u.req("PUT", "/ui/api/storage", &a, &missing).await,
        400,
        Some("S3 needs: endpoint, access key, secret"),
    );
    let bad = json!({"backend": "s3", "endpoint": "minio:9000", "bucket": "b", "key": "k", "secret": "s"});
    let r = u.req("PUT", "/ui/api/storage", &a, &bad.to_string()).await;
    assert!(r.json()["error"].as_str().unwrap().contains("https://"));

    let s3 = json!({"backend": "s3", "endpoint": "http://minio:9000", "bucket": "b",
        "key": FAKE_KEY, "secret": FAKE_SECRET, "region": "", "pathStyle": true});
    let r = u.req("PUT", "/ui/api/storage", &a, &s3.to_string()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.body.contains(FAKE_SECRET), "{}", r.body);
    let v = r.json();
    assert_eq!(
        (
            &v["backend"],
            &v["source"],
            &v["secretSet"],
            &v["keyId"],
            &v["region"]
        ),
        (
            &json!("s3"),
            &json!("settings"),
            &json!(true),
            &json!(FAKE_KEY),
            &json!("auto")
        )
    );
    assert_eq!(v["active"]["backend"], "local");
    assert_eq!(v["restartRequired"], true);

    assert_eq!(v["prefix"], "");
    let bad = json!({"backend": "s3", "endpoint": "http://minio:9000", "bucket": "b", "prefix": "a/../b"});
    let r = u.req("PUT", "/ui/api/storage", &a, &bad.to_string()).await;
    assert_eq!(r.status, 400);
    assert!(r.json()["error"].as_str().unwrap().contains("S3_PREFIX"));

    // empty secret keeps the saved one; GET never shows it
    let again = json!({"backend": "s3", "endpoint": "http://minio:9000", "bucket": "b2", "prefix": " /rmshelf "});
    assert_eq!(
        u.req("PUT", "/ui/api/storage", &a, &again.to_string())
            .await
            .status,
        200
    );
    let secret: String =
        u.st.db
            .c()
            .query_row(
                "SELECT value FROM settings WHERE key = 's3_secret'",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(secret, FAKE_SECRET);
    let g = u.req("GET", "/ui/api/storage", &a, "").await;
    assert!(!g.body.contains(FAKE_SECRET));
    assert_eq!(g.json()["bucket"], "b2");
    assert_eq!(
        g.json()["prefix"],
        "rmshelf/",
        "saved normalized, returned by GET"
    );

    // back to the running config: no restart needed
    let local = json!({"backend": "local"}).to_string();
    let v = u.req("PUT", "/ui/api/storage", &a, &local).await.json();
    assert_eq!(
        (&v["backend"], &v["source"]),
        (&json!("local"), &json!("settings"))
    );

    let audit = u.req("GET", "/ui/api/audit", &a, "").await;
    assert!(!audit.body.contains(FAKE_SECRET) && !audit.body.contains(FAKE_KEY));
    let ev: Vec<(String, String)> = audit
        .json()
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"] == "storage.configured")
        .map(|e| {
            (
                e["user"].as_str().unwrap().into(),
                e["detail"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        ev,
        [
            ("admin@x".to_string(), "local".to_string()),
            ("admin@x".into(), "s3 http://minio:9000 b2/rmshelf/".into()),
            ("admin@x".into(), "s3 http://minio:9000 b".into()),
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn storage_test_failure_never_echoes_secret_or_key() {
    let logs = LogBuf::default();
    let w = logs.clone();
    let _g = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || w.clone())
            .finish(),
    );
    let u = ui();
    u.register("admin@x", "pw").await;
    let a = u.session("admin@x", "pw").await;
    let ep = fake_s3().await;
    let b = json!({"backend": "s3", "endpoint": ep, "bucket": "bkt", "key": FAKE_KEY, "secret": FAKE_SECRET});
    let r = u
        .req("POST", "/ui/api/storage/test", &a, &b.to_string())
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let v = r.json();
    assert_eq!(v["ok"], false);
    assert_eq!(
        v["error"],
        "Access denied. Check the access key and secret."
    );
    assert!(v["detail"].as_str().unwrap().contains("***"), "{v}");
    assert!(v["detail"].as_str().unwrap().chars().count() <= 301);
    assert!(v["ms"].is_u64());

    let audit = u.req("GET", "/ui/api/audit", &a, "").await;
    let log = String::from_utf8_lossy(&logs.0.lock().unwrap()).to_string();
    for (what, text) in [("response", &r.body), ("audit", &audit.body), ("log", &log)] {
        assert!(!text.contains(FAKE_SECRET), "secret in {what}: {text}");
        assert!(!text.contains(FAKE_KEY), "key in {what}: {text}");
    }
    let e = &audit.json()[0];
    assert_eq!(e["event"], "storage.tested");
    assert_eq!(e["detail"], format!("failed, {ep} bkt"));

    let local = json!({"backend": "local"}).to_string();
    is_err(
        &u.req("POST", "/ui/api/storage/test", &a, &local).await,
        400,
        Some("Only S3 storage can be tested"),
    );
}

#[tokio::test]
async fn restart_refuses_without_systemd() {
    if std::env::var_os("INVOCATION_ID").is_some() {
        return; // would exit the test process
    }
    let u = ui();
    u.register("admin@x", "pw").await;
    let a = u.session("admin@x", "pw").await;
    assert_eq!(
        u.req("GET", "/ui/api/storage", &a, "").await.json()["supervised"],
        false
    );
    let r = u.req("POST", "/ui/api/restart", &a, "").await;
    assert_eq!(r.status, 409, "{}", r.body);
}

/// Storage writes share the credential bucket (5/min per IP by default).
#[tokio::test]
async fn storage_writes_are_rate_limited() {
    if std::env::var("RATE_LIMIT_PER_MIN").is_ok() {
        return;
    }
    let u = ui();
    u.register("admin@x", "pw").await;
    let a = u.session("admin@x", "pw").await;
    let (x, h) = (ip(), [("cookie", a.as_str())]);
    let body = json!({"backend": "local"}).to_string();
    for _ in 0..3 {
        let r = u.call("PUT", "/ui/api/storage", &x, &h, body.clone()).await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    for _ in 0..2 {
        let r = u
            .call("POST", "/ui/api/storage/test", &x, &h, body.clone())
            .await;
        assert_eq!(r.status, 400);
    }
    let r = u.call("PUT", "/ui/api/storage", &x, &h, body.clone()).await;
    is_err(&r, 429, Some("Too many attempts, try again later"));
    let r = u.call("GET", "/ui/api/storage", &x, &h, "").await;
    assert_eq!(r.status, 200, "reads are not limited");
}

fn sync_stats(u: &Ui, uid: &str) -> (i64, i64, Option<String>) {
    u.st.db
        .c()
        .query_row(
            "SELECT blobs, bytes, last_activity FROM sync_stats WHERE user_id = ?1",
            [uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

#[tokio::test]
async fn sync_stats_counters_stay_exact_on_put_overwrite_delete_and_mirror() {
    let u = ui();
    let st = &u.st;
    blobs::write(st, "a", "x", &b"12345"[..]).await.unwrap();
    blobs::write(st, "a", "y", &b"12"[..]).await.unwrap();
    assert_eq!((sync_stats(&u, "a").0, sync_stats(&u, "a").1), (2, 7));
    blobs::write(st, "a", "x", &b"1"[..]).await.unwrap(); // overwrite, smaller
    assert_eq!((sync_stats(&u, "a").0, sync_stats(&u, "a").1), (2, 3));
    blobs::delete(st, "a", "y").await.unwrap();
    assert_eq!((sync_stats(&u, "a").0, sync_stats(&u, "a").1), (1, 1));
    assert!(sync_stats(&u, "a").2.is_some());
    // a live storage move writes both stores but indexes once
    let dir = std::env::temp_dir().join(format!("rmshelf-mirror-{}", util::uuid()));
    st.blobs
        .mirror_on(std::sync::Arc::new(blobs::LocalBackend(dir.clone())))
        .await;
    blobs::write(st, "a", "z", &b"abcd"[..]).await.unwrap();
    st.blobs.mirror_off();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((sync_stats(&u, "a").0, sync_stats(&u, "a").1), (2, 5));
    assert_eq!(
        blobs::stats(st, "a").unwrap(),
        (2, 5),
        "counters match the index"
    );
}

#[test]
fn sync_stats_backfills_once_from_a_previous_binarys_index() {
    let dir = std::env::temp_dir().join(format!("rmshelf-bf-{}", util::uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = db::Db::open(&dir.join("rmshelf.db").to_string_lossy());
    // the index as the previous binary left it: no sync_stats, no triggers
    db.c()
        .execute_batch(
            "CREATE TABLE blobs(user_id TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, PRIMARY KEY(user_id, name));
             INSERT INTO blobs VALUES ('a','1',10),('a','2',20),('b','1',5);",
        )
        .unwrap();
    blobs::init_index(&db, &dir).unwrap();
    blobs::init_index(&db, &dir).unwrap(); // second start: no double count
    let q = |uid: &str| -> (i64, i64, Option<String>) {
        db.c()
            .query_row(
                "SELECT blobs, bytes, last_activity FROM sync_stats WHERE user_id = ?1",
                [uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    };
    assert_eq!(q("a"), (2, 30, None), "backfill is not activity");
    assert_eq!(q("b"), (1, 5, None));
    db.c()
        .execute("INSERT INTO blobs VALUES ('b','2',7)", [])
        .unwrap();
    assert_eq!((q("b").0, q("b").1), (2, 12));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sync_progress_shape_auth_activity_window_docs_and_isolation() {
    let u = ui();
    u.register("a@x", "p").await;
    u.register("b@x", "p").await;
    let (a, b) = (u.session("a@x", "p").await, u.session("b@x", "p").await);
    let path = "/ui/api/sync/progress";
    let r = u.req("GET", path, "", "").await;
    is_err(&r, 401, None);

    let v = u.req("GET", path, &a, "").await.json();
    assert_eq!(
        v,
        json!({"documents_in_tree": 0, "blobs_stored": 0, "bytes_received": 0, "last_activity": null, "active": false})
    );

    // a folder and a PDF: the root commit is counted, the folder is not a document
    u.req(
        "POST",
        "/ui/api/folders",
        &a,
        r#"{"name":"F","parentId":""}"#,
    )
    .await;
    assert_eq!(
        u.upload(&a, "root", &[("Dune.pdf", b"%PDF-1.4 dune")])
            .await
            .status,
        200
    );
    let v = u.req("GET", path, &a, "").await.json();
    let (n, bytes) = blobs::stats(&u.st, "a@x").unwrap();
    assert_eq!(v["documents_in_tree"], 1);
    assert_eq!(
        (v["blobs_stored"].as_u64(), v["bytes_received"].as_u64()),
        (Some(n), Some(bytes))
    );
    assert_eq!(v["active"], true);
    let t = v["last_activity"].as_str().unwrap();
    assert!(t.ends_with('Z') && t.as_bytes()[10] == b'T', "{t}");

    // other users see only their own numbers
    let w = u.req("GET", path, &b, "").await.json();
    assert_eq!(
        (w["blobs_stored"].as_u64(), w["active"].as_bool()),
        (Some(0), Some(false))
    );

    // older than 60 s: idle
    u.st.db
        .c()
        .execute(
            "UPDATE sync_stats SET last_activity = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-61 seconds') WHERE user_id = 'a@x'",
            [],
        )
        .unwrap();
    assert_eq!(u.req("GET", path, &a, "").await.json()["active"], false);
    blobs::write(&u.st, "a@x", "late", &b"z"[..]).await.unwrap();
    assert_eq!(u.req("GET", path, &a, "").await.json()["active"], true);
    // a root write alone also counts as activity
    let back =
        "UPDATE sync_stats SET last_activity = '2000-01-01T00:00:00.000Z' WHERE user_id = 'b@x'";
    u.st.db.c().execute(back, []).unwrap();
    u.st.db.cas_root("b@x", 0, "h").unwrap();
    assert_eq!(u.req("GET", path, &b, "").await.json()["active"], true);
}

#[tokio::test]
async fn stats_adds_tablets_activity_and_folder_bytes_for_admins_only() {
    let u = ui();
    u.register("a@x", "p").await;
    u.register("b@x", "p").await;
    let (a, b) = (u.session("a@x", "p").await, u.session("b@x", "p").await);
    let base = set(&[
        "version",
        "uptimeSeconds",
        "devices",
        "lastSync",
        "storageBytes",
        "blobCount",
        "documents",
        "folders",
    ]);
    u.st.db.add_device("a@x", "d1", "reMarkable 2").unwrap();
    let f = u
        .req(
            "POST",
            "/ui/api/folders",
            &a,
            r#"{"name":"Books","parentId":""}"#,
        )
        .await
        .json();
    let fid = f["id"].as_str().unwrap();
    u.upload(&a, fid, &[("Dune.pdf", b"%PDF-1.4 dune")]).await;
    u.upload(&a, "root", &[("Loose.pdf", b"%PDF-1.4 x")]).await;
    let r = u.upload(&a, "root", &[("Old.epub", b"PK epub")]).await;
    let eid = r.json()[0]["id"].as_str().unwrap().to_string();
    let mv = json!({"documentId": eid, "name": "", "parentId": "trash"}).to_string();
    u.req("PUT", "/ui/api/documents", &a, &mv).await;

    let v = u.req("GET", "/ui/api/stats", &a, "").await.json();
    let mut want = base.clone();
    want.extend(["tablets", "lastTabletActivity", "foldersBytes"]);
    assert_eq!(keys(&v), want);
    assert_eq!(v["devices"], 1, "the count keeps its old meaning");
    assert_eq!(v["tablets"][0]["description"], "reMarkable 2");
    assert!(v["tablets"][0]["created"].as_str().unwrap().ends_with('Z'));
    assert!(v["lastTabletActivity"].as_str().is_some());
    // two buckets (Books, root), trash excluded
    let fb = v["foldersBytes"].as_array().unwrap();
    let names: BTreeSet<_> = fb.iter().map(|x| x["name"].as_str()).collect();
    assert_eq!(names, BTreeSet::from([Some("Books"), None]));
    assert!(fb.iter().all(|x| x["bytes"].as_u64().unwrap() > 0));

    let n = u.req("GET", "/ui/api/stats", &b, "").await.json();
    assert_eq!(keys(&n), base, "non-admins keep the old shape");
}

/// GET /documents: 304 on a matching ETag, and a new ETag after every kind of commit.
#[tokio::test]
async fn documents_etag_304_and_changes_on_every_commit() {
    let u = ui();
    u.register("etag@x", "p").await;
    let c = u.session("etag@x", "p").await;
    let get = async |tag: &str| {
        let h = [("cookie", c.as_str()), ("if-none-match", tag)];
        u.call("GET", "/ui/api/documents", &ip(), &h, "").await
    };
    let r = u
        .upload(&c, "root", &[("Dune.pdf", b"%PDF-1.4 dune")])
        .await;
    let id = r.json()[0]["id"].as_str().unwrap().to_string();
    let first = get("").await;
    assert_eq!(first.hdr("cache-control"), "private, no-cache");
    let mut tag = first.hdr("etag").to_string();
    assert!(tag.starts_with("W/\""), "{tag}");
    let r = get(&tag).await;
    assert_eq!((r.status, r.body.as_str()), (304, ""));

    let rename = json!({"documentId": id, "name": "Dune 2", "parentId": ""}).to_string();
    let trash = json!({"documentId": id, "name": "", "parentId": "trash"}).to_string();
    for (m, p, b) in [
        ("PUT", "/ui/api/documents".to_string(), rename),
        ("PUT", "/ui/api/documents".to_string(), trash),
        ("DELETE", format!("/ui/api/documents/{id}"), String::new()),
    ] {
        assert_eq!(u.req(m, &p, &c, &b).await.status, 200, "{m} {p}");
        let r = get(&tag).await;
        assert_eq!(r.status, 200, "{m} {p} must invalidate");
        assert_ne!(r.hdr("etag"), tag);
        tag = r.hdr("etag").to_string();
    }
}

/// br/gzip on the UI and its JSON API; never on downloads.
#[tokio::test]
async fn ui_and_api_compress_downloads_do_not() {
    let u = ui();
    u.register("gz@x", "p").await;
    let c = u.session("gz@x", "p").await;
    let r = u
        .upload(
            &c,
            "root",
            &[("Big.pdf", "%PDF-1.4 ".repeat(200).as_bytes())],
        )
        .await;
    let id = r.json()[0]["id"].as_str().unwrap().to_string();
    let get = async |path: &str, enc: &str| {
        let h = [("cookie", c.as_str()), ("accept-encoding", enc)];
        u.call("GET", path, &ip(), &h, "").await
    };
    assert_eq!(
        get("/ui/api/documents", "br, gzip")
            .await
            .hdr("content-encoding"),
        "br"
    );
    assert_eq!(
        get("/ui/api/stats", "gzip").await.hdr("content-encoding"),
        "gzip"
    );
    let d = get(&format!("/ui/api/documents/{id}"), "br, gzip").await;
    assert_eq!((d.status, d.hdr("content-encoding")), (200, ""));
    let page = get("/", "br").await;
    assert_eq!(page.hdr("content-encoding"), "br");
    assert_eq!(page.hdr("cache-control"), "no-cache");
    let h = [("if-none-match", page.hdr("etag"))];
    assert_eq!(u.call("GET", "/", &ip(), &h, "").await.status, 304);
}
