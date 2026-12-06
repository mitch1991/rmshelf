use super::*;

/// Trimmed from a real Nextcloud 30 answer: encoded href, `&quot;` etag, a 404 propstat with the
/// props it does not have; then an absolute href, other namespace prefixes and CDATA.
const NC: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns">
 <d:response><d:href>/nc/remote.php/dav/files/alice/My%20Books/</d:href>
  <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype><d:getetag>&quot;6750a1&quot;</d:getetag>
   <d:getlastmodified>Sat, 05 Dec 2026 10:00:00 GMT</d:getlastmodified><oc:fileid>182</oc:fileid>
   <oc:permissions>RGDNVCK</oc:permissions><oc:size>6</oc:size></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  <d:propstat><d:prop><d:getcontentlength/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
 </d:response>
 <D:response xmlns:D="DAV:" xmlns:O="http://owncloud.org/ns"><D:href>https://cloud.example/nc/remote.php/dav/files/alice/My%20Books/caf%C3%A9%20%26%20co.pdf</D:href>
  <D:propstat><D:prop><D:resourcetype/><D:getetag>"ab&amp;c"</D:getetag><D:getcontentlength>6</D:getcontentlength><O:fileid><![CDATA[183]]></O:fileid></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
</d:multistatus>"#;

#[test]
fn parses_nextcloud_propfind() {
    let v = parse_multistatus(NC, "/nc/remote.php/dav/files/alice/").unwrap();
    let dir = Entry {
        path: "My Books".into(),
        dir: true,
        fileid: Some("182".into()),
        etag: Some("\"6750a1\"".into()),
        size: 6,
        modified: Some(1796464800),
    };
    assert_eq!(v[0], dir);
    assert_eq!(v[1].path, "My Books/café & co.pdf");
    assert_eq!((v[1].dir, v[1].size), (false, 6));
    assert_eq!(v[1].etag.as_deref(), Some("\"ab&c\""));
    assert_eq!(v[1].fileid.as_deref(), Some("183"));
    assert_eq!(v[1].modified, None);
    let ms = |r: &str| format!(r#"<d:multistatus xmlns:d="DAV:">{r}</d:multistatus>"#);
    let resp = |href: &str, prop: &str| {
        ms(&format!("<d:response><d:href>{href}</d:href><d:propstat><d:prop>{prop}</d:prop></d:propstat></d:response>"))
    };
    let base = "/dav/files/alice/";
    let len = |v: &str| format!("<d:getcontentlength>{v}</d:getcontentlength>");
    for (bad, why) in [
        ("<d:multistatus><d:response>".to_string(), "cut off"),
        ("<html><body>Login</body></html>".into(), "proxy page"),
        (ms(""), "no entries"),
        (resp("/dav/files/al/x", ""), "outside base"),
        (resp("/dav/files/aliceX/x", ""), "not segment aligned"),
        (resp("https://h/other/x", ""), "absolute, outside"),
        (resp("/dav/files/alice/%FF", ""), "invalid UTF-8"),
        (resp("/dav/files/alice/&bogus;", ""), "unknown entity"),
        (resp("/dav/files/alice/x", &len("z")), "bad size"),
    ] {
        assert!(parse_multistatus(&bad, base).is_err(), "{why}");
    }
}

/// Answers every request with the status in the path's first segment.
async fn status_server() -> String {
    let app = axum::Router::new().fallback(|uri: axum::http::Uri| async move {
        let code: u16 = uri.path()[1..].split('/').next().unwrap().parse().unwrap();
        let s = axum::http::StatusCode::from_u16(code).unwrap();
        (s, [("Location", "http://elsewhere.invalid/")])
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

#[tokio::test]
async fn statuses_redirects_and_urls() {
    let srv = status_server().await;
    for (code, want) in [
        (401, DavError::Auth),
        (403, DavError::Forbidden),
        (404, DavError::NotFound),
        (409, DavError::Conflict),
        (412, DavError::Precondition),
        // reported, not followed: the password never goes to another host
        (302, DavError::Redirect(302)),
        (507, DavError::Status(507)),
    ] {
        let d = Dav::new(&format!("{srv}/{code}"), "alice", "pw-Secr3t").unwrap();
        assert_eq!(d.list("a", 0).await, Err(want.clone()), "{code}");
        assert_eq!(d.mkcol("a").await, Err(want), "{code}");
    }
    let d = |code: u16| Dav::new(&format!("{srv}/{code}"), "alice", "pw").unwrap();
    // PROPFIND needs a 207 with the requested resource; a bare 200 or empty 207 is no listing
    for code in [200, 207] {
        let e = d(code).list("a", 0).await.unwrap_err();
        assert!(
            matches!(e, DavError::Other(ref m) if m.contains("PROPFIND")),
            "{e:?}"
        );
    }
    // outside PROPFIND a 207 means some members failed (MOVE/DELETE of a folder)
    assert_eq!(d(207).mkcol("a").await, Err(DavError::Status(207)));
    for u in ["", ".", "..", "a/b"] {
        assert!(Dav::new(&srv, u, "pw").is_err(), "user {u:?}");
    }
    for u in ["ftp://x", "not a url", "file:///etc"] {
        assert!(Dav::new(u, "alice", "pw").is_err(), "{u}");
    }
    let d = Dav::new("http://127.0.0.1:1/nc/?x#y", "al ice", "pw-Secr3t").unwrap();
    assert_eq!(
        d.files.as_str(),
        "http://127.0.0.1:1/nc/remote.php/dav/files/al%20ice/"
    );
    let u = Dav::url(&d.files, "/My Books//a#1.pdf").unwrap();
    assert_eq!(
        u.path(),
        "/nc/remote.php/dav/files/al%20ice/My%20Books/a%231.pdf"
    );
    assert!(Dav::url(&d.files, "a/../x").is_err());
    assert!(Dav::url(&d.files, "./x").is_err());
    let e = d.list("", 0).await.unwrap_err();
    assert!(matches!(e, DavError::Other(_)), "{e:?}");
    // the helper every transport error goes through
    let e = other("connect to https://alice:pw-Secr3t@h failed", "pw-Secr3t");
    assert_eq!(e.to_string(), "connect to https://alice:***@h failed");
}
