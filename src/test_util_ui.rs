//! Router-level test harness for the web UI API: the full middleware stack from main() over a temp
//! DATADIR, driven in-process with `oneshot`. Each request gets its own loopback peer (unless the test
//! picks one) so the process-wide rate limiter never mixes tests.
use crate::*;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use tower::ServiceExt;

pub const SECRET: &[u8] = b"test";

/// Same stack as main() (keep in sync), minus the trace layer.
pub fn router(st: St) -> Router {
    Router::new()
        .merge(auth::routes())
        .merge(sync::routes())
        .merge(notifications::routes())
        .merge(reports::routes())
        .merge(ui_api::routes())
        .merge(integrations::routes())
        .merge(totp::routes())
        .merge(storage::routes())
        .merge(screenshare::routes())
        .fallback(axum::handler::Handler::layer(
            embed::fallback,
            headers::compression(),
        ))
        .layer(middleware::from_fn(ratelimit::layer))
        .layer(middleware::map_response(ensure_content_type))
        .layer(middleware::map_response(headers::layer))
        .layer(DefaultBodyLimit::disable())
        .with_state(st)
}

/// A fresh loopback address (127.1.0.0 upwards; 127.0.0.1 stays free for socket tests).
pub fn ip() -> String {
    static N: AtomicU32 = AtomicU32::new(0x01_0000);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("127.{}.{}.{}", n >> 16 & 255, n >> 8 & 255, n & 255)
}

pub struct Res {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
}

impl Res {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
    pub fn hdr(&self, k: &str) -> &str {
        self.headers
            .get(k)
            .map(|v| v.to_str().unwrap())
            .unwrap_or("")
    }
}

pub struct Ui {
    pub st: St,
    app: Router,
    dir: PathBuf,
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn ui() -> Ui {
    ui_cfg(|_| {})
}

/// `ui()` with a changed config.
pub fn ui_cfg(edit: impl FnOnce(&mut config::Config)) -> Ui {
    let dir = std::env::temp_dir().join(format!("rmshelf-ui-{}", util::uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = config::Config {
        port: 0,
        datadir: dir.clone(),
        secret: SECRET.to_vec(),
        secrets_key: rand::random(),
        storage_url: "https://cloud.test".into(),
        host: "cloud.test".into(),
        ice_servers: crate::config::ice_servers(None),
        offer_wait: std::time::Duration::from_secs(2),
        screenshare: true,
    };
    edit(&mut cfg);
    let db = db::Db::open(&dir.join("rmshelf.db").to_string_lossy());
    let blobs = blobs::backend(&dir, |_| None).unwrap();
    blobs::init_index(&db, &dir).unwrap();
    let st: St = Arc::new(App {
        cfg,
        db,
        blobs: blobs::Blobs::new(blobs, Default::default()),
        hub: Default::default(),
        rooms: screenshare::Rooms::new(SECRET),
        offers: Default::default(),
        started: std::time::Instant::now(),
    });
    Ui {
        app: router(st.clone()),
        st,
        dir,
    }
}

impl Ui {
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        peer: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Res {
        let mut b = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(body.into()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 40000)));
        let r = self.app.clone().oneshot(req).await.unwrap();
        let (p, b) = r.into_parts();
        let body = axum::body::to_bytes(b, usize::MAX).await.unwrap();
        Res {
            status: p.status.as_u16(),
            headers: p.headers,
            body: String::from_utf8_lossy(&body).into(),
        }
    }

    /// From a fresh loopback peer, with the session cookie when `cookie` is not empty.
    pub async fn req(&self, method: &str, path: &str, cookie: &str, body: &str) -> Res {
        let h: &[(&str, &str)] = if cookie.is_empty() {
            &[]
        } else {
            &[("cookie", cookie)]
        };
        self.call(method, path, &ip(), h, body.to_string()).await
    }

    pub async fn register(&self, email: &str, pw: &str) -> Res {
        let b = json!({"email": email, "password": pw}).to_string();
        self.req("POST", "/ui/api/register", "", &b).await
    }

    pub async fn login(&self, email: &str, pw: &str, code: &str) -> Res {
        let b = json!({"email": email, "password": pw, "code": code}).to_string();
        self.req("POST", "/ui/api/login", "", &b).await
    }

    /// `rmshelf=<jwt>` for a user that exists and has no 2FA.
    pub async fn session(&self, email: &str, pw: &str) -> String {
        let r = self.login(email, pw, "").await;
        assert_eq!(r.status, 200, "{}", r.body);
        format!("{}={}", auth::COOKIE, r.body)
    }

    /// POST /ui/api/documents/upload with `parent` and one `file` part per entry.
    pub async fn upload(&self, cookie: &str, parent: &str, files: &[(&str, &[u8])]) -> Res {
        let bnd = "XrmshelfX";
        let mut b = format!(
            "--{bnd}\r\nContent-Disposition: form-data; name=\"parent\"\r\n\r\n{parent}\r\n"
        )
        .into_bytes();
        for (name, data) in files {
            b.extend(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").bytes());
            b.extend(*data);
            b.extend(b"\r\n");
        }
        b.extend(format!("--{bnd}--\r\n").bytes());
        let ct = format!("multipart/form-data; boundary={bnd}");
        self.call(
            "POST",
            "/ui/api/documents/upload",
            &ip(),
            &[("cookie", cookie), ("content-type", &ct)],
            b,
        )
        .await
    }
}

/// Env-configured statics (LazyLock) are read once per process. A test that needs other values
/// reruns itself in a child process with `env` set: returns true inside the child, false in the
/// parent after asserting the child passed.
pub fn in_child(test: &str, env: &[(&str, &str)]) -> bool {
    if std::env::var_os("RMSHELF_TEST_CHILD").is_some() {
        return true;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env("RMSHELF_TEST_CHILD", "1")
        .envs(env.iter().copied())
        .output()
        .unwrap();
    let log =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && log.contains("1 passed"),
        "child {test}: {log}"
    );
    false
}
