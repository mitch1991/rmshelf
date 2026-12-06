use super::*;

/// Trimmed from a real Nextcloud 30 answer: encoded href, `&quot;` etag, a 404 propstat with the
/// props it does not have, and a server using other namespace prefixes.
const NC: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns">
 <d:response><d:href>/nc/remote.php/dav/files/alice/My%20Books/</d:href>
  <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype><d:getetag>&quot;6750a1&quot;</d:getetag>
   <d:getlastmodified>Sat, 05 Dec 2026 10:00:00 GMT</d:getlastmodified><oc:fileid>182</oc:fileid>
   <oc:permissions>RGDNVCK</oc:permissions><oc:size>6</oc:size></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  <d:propstat><d:prop><d:getcontentlength/><nc:trashbin-filename/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
 </d:response>
 <D:response xmlns:D="DAV:" xmlns:O="http://owncloud.org/ns"><D:href>/nc/remote.php/dav/files/alice/My%20Books/caf%C3%A9%20%26%20co.pdf</D:href>
  <D:propstat><D:prop><D:resourcetype/><D:getetag>"ab&amp;c"</D:getetag><D:getcontentlength>6</D:getcontentlength><O:fileid>183</O:fileid></D:prop>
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
        modified: 1796464800,
        permissions: Some("RGDNVCK".into()),
        ..Entry::default()
    };
    assert_eq!(v[0], dir);
    assert_eq!(v[1].path, "My Books/café & co.pdf");
    assert_eq!((v[1].dir, v[1].size), (false, 6));
    assert_eq!(v[1].etag.as_deref(), Some("\"ab&c\""));
    assert_eq!(v[1].fileid.as_deref(), Some("183"));
    assert!(parse_multistatus("<d:multistatus><d:response>", "/").is_err());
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
    for u in ["ftp://x", "not a url", "file:///etc"] {
        assert!(Dav::new(u, "alice", "pw").is_err(), "{u}");
    }
    let d = Dav::new("http://127.0.0.1:1/nc/?x#y", "al ice", "pw-Secr3t").unwrap();
    assert_eq!(
        d.files.as_str(),
        "http://127.0.0.1:1/nc/remote.php/dav/files/al%20ice/"
    );
    assert_eq!(
        d.trash.as_str(),
        "http://127.0.0.1:1/nc/remote.php/dav/trashbin/al%20ice/trash/"
    );
    let u = Dav::url(&d.files, "/My Books//a#1.pdf").unwrap();
    assert_eq!(
        u.path(),
        "/nc/remote.php/dav/files/al%20ice/My%20Books/a%231.pdf"
    );
    assert!(Dav::url(&d.files, "a/../x").is_err());
    assert!(Dav::url(&d.files, "./x").is_err());
    let e = d.list("", 0).await.unwrap_err();
    assert!(
        matches!(&e, DavError::Other(m) if !m.contains("pw-Secr3t")),
        "{e:?}"
    );
}
