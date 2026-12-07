//! Sync handlers only see `BlobBackend`: an in-memory backend, a failing backend, and (with
//! S3_TEST_ENDPOINT set, see scripts/s3-test.sh) a real S3 bucket all run the same walk.
use super::*;
use crate::blobs::{self, BlobBackend};
use async_trait::async_trait;
use std::io::{self, ErrorKind};
use std::sync::{Arc, Mutex};

type Map = Arc<Mutex<HashMap<String, Bytes>>>;

struct Mem(Map);

#[async_trait]
impl BlobBackend for Mem {
    async fn put(&self, uid: &str, name: &str, bytes: Bytes) -> io::Result<()> {
        self.0.lock().unwrap().insert(blobs::key(uid, name), bytes);
        Ok(())
    }
    async fn get(&self, uid: &str, name: &str) -> io::Result<Bytes> {
        self.0
            .lock()
            .unwrap()
            .get(&blobs::key(uid, name))
            .cloned()
            .ok_or(ErrorKind::NotFound.into())
    }
    async fn delete(&self, uid: &str, name: &str) -> io::Result<()> {
        self.0.lock().unwrap().remove(&blobs::key(uid, name));
        Ok(())
    }
    async fn exists(&self, uid: &str, name: &str) -> io::Result<bool> {
        Ok(self.0.lock().unwrap().contains_key(&blobs::key(uid, name)))
    }
}

/// Writes succeed, every read fails with `kind`.
struct Broken(ErrorKind);

#[async_trait]
impl BlobBackend for Broken {
    async fn put(&self, _: &str, _: &str, _: Bytes) -> io::Result<()> {
        Ok(())
    }
    async fn get(&self, _: &str, _: &str) -> io::Result<Bytes> {
        Err(io::Error::new(self.0, "storage down"))
    }
    async fn delete(&self, _: &str, _: &str) -> io::Result<()> {
        Ok(())
    }
    async fn exists(&self, _: &str, _: &str) -> io::Result<bool> {
        Ok(false)
    }
}

pub(super) fn app(b: Box<dyn BlobBackend>) -> St {
    let cfg = crate::config::Config {
        port: 0,
        datadir: std::env::temp_dir().join("rmshelf-backend-tests"),
        secret: b"test".to_vec(),
        secrets_key: rand::random(),
        storage_url: "https://cloud.test".into(),
        host: "cloud.test".into(),
        ice_servers: crate::config::ice_servers(None),
        offer_wait: std::time::Duration::from_secs(30),
        screenshare: false,
    };
    let db = crate::db::Db::open(":memory:");
    blobs::init_index(&db, &cfg.datadir).unwrap();
    Arc::new(crate::App {
        cfg,
        db,
        blobs: blobs::Blobs::new(b, Default::default()),
        hub: Default::default(),
        rooms: Default::default(),
        offers: Default::default(),
        started: std::time::Instant::now(),
    })
}

fn dev(uid: &str) -> DevUser {
    DevUser {
        uid: uid.into(),
        device_id: "dev".into(),
    }
}

pub(super) async fn body(r: Response) -> (u16, String) {
    let s = r.status().as_u16();
    (
        s,
        String::from_utf8_lossy(
            &axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .into(),
    )
}

/// The device sync walk through the handlers: root, upload, check-files, read back, root CAS, stale 412, UI listing.
async fn walk(st: St, uid: &str) {
    let (s, b) = body(root_v4(State(st.clone()), dev(uid)).await).await;
    assert_eq!(s, 200, "{b}");
    let g: i64 = serde_json::from_str::<Value>(&b).unwrap()["generation"]
        .as_i64()
        .unwrap();
    assert_eq!(g, 1, "new account: empty root at generation 1");

    let pdf = Bytes::from_static(b"%PDF-1.4 walk");
    let h = sha256_hex(&pdf);
    assert!(body(
        check_files(
            State(st.clone()),
            dev(uid),
            format!("{{\"files\":[\"{h}\"]}}").into()
        )
        .await
    )
    .await
    .1
    .contains(&h));
    assert_eq!(
        body(put_file(State(st.clone()), dev(uid), Path(h.clone()), pdf.clone()).await)
            .await
            .0,
        200
    );
    assert_eq!(
        body(
            check_files(
                State(st.clone()),
                dev(uid),
                format!("{{\"files\":[\"{h}\"]}}").into()
            )
            .await
        )
        .await
        .1,
        r#"{"missingFiles":[]}"#
    );
    let r = get_file(State(st.clone()), dev(uid), Path(h.clone())).await;
    assert_eq!(
        axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap(),
        pdf
    );
    assert_eq!(
        body(get_file(State(st.clone()), dev(uid), Path("nope".into())).await)
            .await
            .0,
        404
    );

    let put = |g: i64| format!("{{\"generation\":{g},\"hash\":\"{EMPTY_HASH}\"}}");
    assert_eq!(
        body(put_root(State(st.clone()), dev(uid), put(g).into()).await)
            .await
            .0,
        200
    );
    assert_eq!(
        body(put_root(State(st.clone()), dev(uid), put(g).into()).await)
            .await
            .0,
        412,
        "stale generation"
    );
    let (_, b) = body(root_v3(State(st.clone()), dev(uid)).await).await;
    assert_eq!(
        b,
        format!(r#"{{"generation":{},"hash":"{EMPTY_HASH}"}}"#, g + 1),
        "re-read root"
    );

    assert_eq!(
        read_on_remarkable(&st, &dev(uid), "Walk", "application/pdf", pdf)
            .await
            .status()
            .as_u16(),
        200
    );
    let d = docs(&st, uid)
        .await
        .unwrap_or_else(|_| panic!("docs failed"));
    assert_eq!(
        d.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
        ["Walk"]
    );
    let (n, bytes) = blobs::stats(&st, uid).unwrap();
    assert!(n >= 5 && bytes > 0, "stats {n} {bytes}");
}

#[tokio::test]
async fn handlers_run_on_any_backend() {
    let m: Map = Default::default();
    walk(app(Box::new(Mem(m.clone()))), "u").await;
    let h = sha256_hex(b"%PDF-1.4 walk");
    assert!(
        m.lock()
            .unwrap()
            .contains_key(&format!("users/u/blobs/{h}")),
        "blob went through the trait"
    );
}

#[tokio::test]
async fn backend_errors_surface_as_errors() {
    let st = app(Box::new(Broken(ErrorKind::Other)));
    blobs::write(&st, "u", "abc", &b"x"[..]).await.unwrap();
    let (s, b) = body(get_file(State(st.clone()), dev("u"), Path("abc".into())).await).await;
    assert_eq!(s, 500);
    assert!(
        b.contains("users/u/blobs/abc") && b.contains("storage down"),
        "{b}"
    );

    let st = app(Box::new(Broken(ErrorKind::NotFound)));
    assert_eq!(
        body(get_file(State(st.clone()), dev("u"), Path("abc".into())).await)
            .await
            .0,
        404,
        "unknown blob"
    );
    blobs::write(&st, "u", "abc", &b"x"[..]).await.unwrap();
    let (s, b) = body(get_file(State(st.clone()), dev("u"), Path("abc".into())).await).await;
    assert_eq!(
        s, 500,
        "indexed but missing in storage is never a silent 404/empty body"
    );
    assert!(
        b.contains("users/u/blobs/abc is in the index but missing from storage"),
        "{b}"
    );
}

async fn roundtrip(st: &St) {
    blobs::write(st, "rt", "k1", &b"hello"[..]).await.unwrap();
    assert!(
        st.blobs.snap().active.exists("rt", "k1").await.unwrap() && blobs::exists(st, "rt", "k1")
    );
    assert_eq!(&blobs::read(st, "rt", "k1").await.unwrap()[..], b"hello");
    blobs::delete(st, "rt", "k1").await.unwrap();
    assert!(
        !st.blobs.snap().active.exists("rt", "k1").await.unwrap() && !blobs::exists(st, "rt", "k1")
    );
    assert!(blobs::read(st, "rt", "k1").await.is_err());
    blobs::delete(st, "rt", "k1").await.unwrap();
}

#[tokio::test]
async fn mem_roundtrip() {
    roundtrip(&app(Box::new(Mem(Default::default())))).await;
}

/// S3 tests run only with S3_TEST_ENDPOINT or MINIO_TEST=1 (scripts/s3-test.sh starts MinIO and sets the S3_TEST_* vars).
pub(super) fn s3_on() -> bool {
    std::env::var("S3_TEST_ENDPOINT").is_ok() || std::env::var("MINIO_TEST").as_deref() == Ok("1")
}

/// The S3 backend from S3_TEST_*. Panics with the missing variable names.
pub(super) fn s3_blobs() -> Box<dyn BlobBackend> {
    let env = |k: &str| match k {
        "STORAGE_BACKEND" => Some("s3".into()),
        _ => std::env::var(k.replace("S3_", "S3_TEST_")).ok(),
    };
    blobs::backend(std::path::Path::new("/nonexistent"), env).unwrap()
}

/// The S3_TEST_* backend with `S3_PREFIX=prefix`.
pub(super) fn s3_prefixed(prefix: &str) -> blobs::S3Backend {
    let p = prefix.to_string();
    blobs::s3(move |k| match k {
        "S3_PREFIX" => Some(p.clone()),
        _ => std::env::var(k.replace("S3_", "S3_TEST_")).ok(),
    })
    .unwrap()
}

#[tokio::test]
async fn s3_backend() {
    if !s3_on() {
        return;
    }
    let mk = || app(s3_blobs());
    roundtrip(&mk()).await;
    walk(mk(), &format!("s3-{}", uuid())).await;
}

#[test]
fn prefix_is_normalized_and_validated() {
    let n = blobs::norm_prefix;
    for (i, o) in [
        ("", ""),
        ("  ", ""),
        ("/", ""),
        ("rmshelf", "rmshelf/"),
        ("rmshelf/", "rmshelf/"),
        (" /a/b// ", "a/b/"),
    ] {
        assert_eq!(n(i).as_deref(), Ok(o), "{i:?}");
    }
    for bad in ["..", "a/../b", "a//b", "./a", "a\nb", "a\u{7f}"] {
        assert!(n(bad).unwrap_err().contains("S3_PREFIX"), "{bad:?}");
    }
    let s3 = |p: &str| {
        let kv = [
            ("S3_ENDPOINT", "http://x:9000"),
            ("S3_BUCKET", "b"),
            ("S3_KEY", "k"),
            ("S3_SECRET", "s"),
            ("S3_PREFIX", p),
        ];
        blobs::s3(|k| kv.iter().find(|e| e.0 == k).map(|e| e.1.to_string()))
    };
    assert!(
        s3("x/..").err().unwrap().contains("S3_PREFIX"),
        "startup error"
    );
    assert_eq!(s3("tenant-a").ok().unwrap().1, "tenant-a/");
}

#[test]
fn backend_config_is_validated() {
    let p = std::path::Path::new(".");
    let err = |kv: &[(&str, &str)]| {
        let kv: HashMap<String, String> = kv
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        blobs::backend(p, |k| kv.get(k).cloned())
            .err()
            .unwrap_or_default()
    };
    assert_eq!(err(&[]), "", "local is the default");
    assert_eq!(
        err(&[("STORAGE_BACKEND", "s3"), ("S3_BUCKET", "b")]),
        "STORAGE_BACKEND=s3 needs S3_ENDPOINT, S3_KEY, S3_SECRET"
    );
    assert!(err(&[("STORAGE_BACKEND", "nfs")]).contains("must be local or s3"));
    let full = [
        ("STORAGE_BACKEND", "s3"),
        ("S3_ENDPOINT", "http://x:9000"),
        ("S3_BUCKET", "b"),
        ("S3_KEY", "k"),
        ("S3_SECRET", "s"),
    ];
    assert_eq!(err(&full), "");
    assert!(
        err(&[full.as_slice(), &[("S3_PATH_STYLE", "yes")]].concat()).contains("S3_PATH_STYLE")
    );
}
