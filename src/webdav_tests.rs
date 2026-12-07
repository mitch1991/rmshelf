use super::*;
use crate::webdav_fake::{Fake, PASS, PLAIN, USER};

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
        ..Entry::default()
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

#[test]
fn parses_trash_listing() {
    let x = r#"<d:multistatus xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns"><d:response>
      <d:href>/dav/trashbin/alice/trash/p.pdf.d1796464800</d:href><d:propstat><d:prop>
      <nc:trashbin-filename>p.pdf</nc:trashbin-filename>
      <nc:trashbin-original-location>Books/p.pdf</nc:trashbin-original-location>
      </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
    let v = parse_multistatus(x, "/dav/trashbin/alice/trash/").unwrap();
    assert_eq!(v[0].path, "p.pdf.d1796464800");
    assert_eq!(v[0].orig.as_deref(), Some("Books/p.pdf"));
    assert_eq!(v[0].orig_name.as_deref(), Some("p.pdf"));
}

async fn put(d: &Dav, path: &str, cond: Put<'_>, body: &'static str) -> Res<Written> {
    d.put(path, cond, body.len() as u64, body.into()).await
}

#[tokio::test]
async fn files_ops_never_overwrite() {
    let f = Fake::start().await;
    let d = f.dav();
    let no_dir = put(&d, "No/x.pdf", Put::New, "x").await;
    assert_eq!(no_dir, Err(DavError::Conflict));
    d.mkcol("Books").await.unwrap();
    assert_eq!(d.mkcol("Books").await, Err(DavError::Status(405)));
    let w = put(&d, "Books/a b.pdf", Put::New, "one").await.unwrap();
    let (etag, id) = (w.etag.unwrap(), w.fileid.unwrap());
    let taken = put(&d, "Books/a b.pdf", Put::New, "x").await;
    assert_eq!(taken, Err(DavError::Precondition));
    let stale = put(&d, "Books/a b.pdf", Put::Match("\"old\""), "x").await;
    assert_eq!(stale, Err(DavError::Precondition));
    let w = put(&d, "Books/a b.pdf", Put::Match(&etag), "two")
        .await
        .unwrap();
    assert_eq!(w.fileid.as_ref(), Some(&id), "an update keeps the fileid");
    assert_ne!(w.etag.as_ref(), Some(&etag));

    let l = d.list("Books", 1).await.unwrap();
    let paths: Vec<_> = l.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["Books", "Books/a b.pdf"]);
    assert!(l[0].dir && l[1].size == 3 && l[1].etag == w.etag);
    assert_eq!(d.list("Nope", 0).await, Err(DavError::NotFound));
    let (len, s) = d.get("Books/a b.pdf").await.unwrap();
    let body: Vec<u8> = s.map(|c| c.unwrap().to_vec()).concat().await;
    assert_eq!((len, body.as_slice()), (Some(3), &b"two"[..]));

    put(&d, "Books/b.pdf", Put::New, "b").await.unwrap();
    let mv = |to, m| d.mv("Books/a b.pdf", to, m);
    assert_eq!(mv("Books/b.pdf", None).await, Err(DavError::Precondition));
    assert_eq!(mv("Read/a.pdf", None).await, Err(DavError::Conflict));
    let stale = mv("Books/c.pdf", Some("\"old\"")).await;
    assert_eq!(stale, Err(DavError::Precondition));
    // into its own subtree: refused, the tree stays intact
    let into_self = d.mv("Books", "Books/sub", None).await;
    assert_eq!(into_self, Err(DavError::Forbidden));
    d.mv("Books", "Shelf", None).await.unwrap();
    assert_eq!(f.get("Shelf/a b.pdf").unwrap().data.unwrap(), b"two");
    assert!(f.get("Books/b.pdf").is_none());
    // the roots are never moved or deleted, whatever the caller passes
    for p in ["", "/", "//"] {
        assert!(matches!(d.mv(p, "x", None).await, Err(DavError::Other(_))));
        let to_root = d.mv("Shelf", p, None).await;
        assert!(matches!(to_root, Err(DavError::Other(_))));
        assert!(matches!(d.delete(p, None).await, Err(DavError::Other(_))));
        assert!(matches!(d.trash_purge(p).await, Err(DavError::Other(_))));
    }
    assert!(f.get("Shelf").is_some());
}

#[tokio::test]
async fn delete_goes_to_trash_bin() {
    let f = Fake::start().await;
    let d = f.dav();
    let p = "A & B/p.pdf";
    d.mkcol("A & B").await.unwrap();
    let w = put(&d, p, Put::New, "p").await.unwrap();
    let ls = d.list("A & B", 1).await.unwrap();
    assert_eq!(ls[1].fileid, w.fileid, "OC-FileId matches oc:fileid");
    let stale = d.delete(p, Some("\"old\"")).await;
    assert_eq!(stale, Err(DavError::Precondition));
    d.delete(p, w.etag.as_deref()).await.unwrap();
    assert!(f.get(p).is_none());
    let t = d.trash().await.unwrap();
    let orig = (t[0].orig.as_deref(), t[0].orig_name.as_deref());
    assert_eq!((t.len(), orig), (1, (Some(p), Some("p.pdf"))));
    assert_eq!(t[0].fileid, w.fileid);
    // names stay unique after a purge, and one entry can be looked up on its own
    for body in ["2", "3"] {
        put(&d, p, Put::New, body).await.unwrap();
        d.delete(p, None).await.unwrap();
        let t = d.trash().await.unwrap();
        assert_ne!(t[0].path, t[1].path);
        d.trash_purge(&t[0].path).await.unwrap();
    }
    let t = d.trash().await.unwrap();
    let one = d
        .propfind(&d.nc().unwrap().trash, &t[0].path, 0, TRASH_PROPS)
        .await;
    assert_eq!(one.unwrap()[0].orig.as_deref(), Some(p));
    let gone = d
        .propfind(&d.nc().unwrap().trash, "nope", 0, TRASH_PROPS)
        .await;
    assert_eq!(gone, Err(DavError::NotFound));
    d.trash_purge(&t[0].path).await.unwrap();
    assert!(d.trash().await.unwrap().is_empty());
    f.fs.lock().unwrap().trash = None;
    assert!(!d.trash_enabled().await.unwrap());
    put(&d, "q.pdf", Put::New, "q").await.unwrap();
    assert_eq!(d.delete("q.pdf", None).await, Err(DavError::NoTrash));
    assert!(f.get("q.pdf").is_some(), "never deleted for good");
    assert_eq!(d.trash().await, Err(DavError::NotFound));
}

#[tokio::test]
async fn fake_checks_auth_and_length() {
    let f = Fake::start().await;
    let bad = Dav::new(&f.url, USER, "wrong-password").unwrap();
    assert_eq!(bad.list("", 0).await, Err(DavError::Auth));
    let r = Dav::new(&format!("{}/redirect", f.url), USER, PASS).unwrap();
    assert_eq!(r.list("", 0).await, Err(DavError::Redirect(302)));
    // a body shorter than the announced length never lands as a truncated file
    let short = f.dav().put("x.pdf", Put::New, 5, "abc".into()).await;
    assert!(short.is_err(), "{short:?}");
    assert!(f.get("x.pdf").is_none());
}

#[test]
fn reads_the_user_id() {
    let x = |h: &str| {
        format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/nc/remote.php/dav/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>{h}</d:href></d:current-user-principal></d:prop></d:propstat></d:response></d:multistatus>"#
        )
    };
    let id = principal(&x("/nc/remote.php/dav/principals/users/a%20b%40x/"));
    assert_eq!(id.as_deref(), Some("a b@x"));
    for bad in [
        "/principals/users/a&amp;b/",
        "/remote.php/dav/principals/users/",
        "/x/a/",
        "/principals/users/a%2Fb/",
    ] {
        assert_eq!(principal(&x(bad)), None, "{bad}");
    }
}

#[tokio::test]
async fn plain_dav_is_rooted_at_its_url_without_nextcloud_calls() {
    let f = Fake::start().await;
    f.fs.lock().unwrap().put("Books", None);
    let d = Dav::plain(&format!("{}{PLAIN}/Books", f.url), USER, PASS).unwrap();
    assert_eq!(d.list("", 0).await.unwrap()[0].path, "");
    d.put("a.pdf", Put::New, 1, "x".into()).await.unwrap();
    assert_eq!(f.get("Books/a.pdf").unwrap().data.unwrap(), b"x");
    // a generic server: no fileid, and `Overwrite: F` (unlike If-None-Match) is what holds
    assert_eq!(d.list("a.pdf", 0).await.unwrap()[0].fileid, None);
    d.put("b.pdf", Put::New, 1, "b".into()).await.unwrap();
    let mv = d.mv("b.pdf", "a.pdf", None).await;
    assert_eq!(mv, Err(DavError::Precondition));
    assert!(matches!(d.list("../x", 0).await, Err(DavError::Other(_))));
    let unsupported = Some(DavError::Unsupported);
    assert_eq!(d.user_id().await.err(), unsupported);
    assert_eq!(d.trash().await.err(), unsupported);
    assert_eq!(d.trash_enabled().await.err(), unsupported);
    // on a plain Dav these would otherwise DELETE in the files root
    assert_eq!(d.trash_purge("a.pdf").await.err(), unsupported);
    assert_eq!(d.delete("a.pdf", None).await.err(), unsupported);
    assert_eq!(f.get("Books/a.pdf").unwrap().data.unwrap(), b"x");
    let wrong = Dav::plain(&format!("{}{PLAIN}", f.url), USER, "wrong").unwrap();
    assert_eq!(wrong.list("", 0).await.err(), Some(DavError::Auth));
    assert!(Dav::plain("ftp://h/", USER, PASS).is_err());
    for user in ["", "a:b", "a\nb"] {
        assert!(Dav::plain(&f.url, user, PASS).is_err(), "{user:?}");
    }
}
