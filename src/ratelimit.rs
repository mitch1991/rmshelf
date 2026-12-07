//! Per-IP token bucket on the credential endpoints (login, register, device pairing) and the
//! storage settings writes (their test connection reaches out to any endpoint), storage moves included.
//! RATE_LIMIT_PER_MIN (default 5, 0 = off) is both the refill rate and the burst. `Limiter` also
//! takes other keys than an IP (the screen share offer wait is limited per user).
use crate::util::err_json;
use axum::extract::{ConnectInfo, Request};
use axum::http::{header, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const PATHS: &[(&str, &str)] = &[
    ("POST", "/ui/api/login"),
    ("POST", "/ui/api/register"),
    ("POST", "/token/json/2/device/new"),
    ("POST", "/ui/api/storage/test"),
    ("PUT", "/ui/api/storage"),
    ("POST", "/ui/api/storage/migrate"),
    ("POST", "/ui/api/storage/migration/cancel"),
];

/// The Nextcloud integration endpoints sign in to an admin-chosen URL (a probe and a password
/// oracle), so they share the bucket: create, edit, and both test endpoints.
fn limited(method: &str, path: &str) -> bool {
    if PATHS.contains(&(method, path)) {
        return true;
    }
    let Some(rest) = path.strip_prefix("/ui/api/integrations") else {
        return false;
    };
    let segs: Vec<_> = rest.split('/').skip(1).collect();
    match (method, segs.as_slice()) {
        ("POST", [] | [""] | ["test"]) => true,
        ("PUT", [id]) | ("POST", [id, "test"]) => !id.is_empty() && *id != "root",
        _ => false,
    }
}

type Buckets<K> = (HashMap<K, (f64, Instant)>, Instant);

pub struct Limiter<K = IpAddr> {
    per_min: f64,
    buckets: Mutex<Buckets<K>>,
}

impl<K: Hash + Eq> Limiter<K> {
    pub fn new(per_min: u32, now: Instant) -> Self {
        Limiter {
            per_min: per_min as f64,
            buckets: Mutex::new((HashMap::new(), now)),
        }
    }

    /// Ok, or Err(seconds until the next token).
    pub fn check(&self, key: K, now: Instant) -> Result<(), u64> {
        let cap = self.per_min;
        let per_sec = cap / 60.0;
        let mut g = self.buckets.lock().unwrap();
        let (map, swept) = &mut *g;
        // A bucket idle for a full minute is back to full, same as a missing one: drop it.
        if now.duration_since(*swept) >= Duration::from_secs(60) {
            map.retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(60));
            *swept = now;
        }
        let (tokens, last) = map.entry(key).or_insert((cap, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * per_sec).min(cap);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - *tokens) * 60.0 / cap).ceil().max(1.0) as u64)
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.lock().unwrap().0.len()
    }
}

static LIMITER: LazyLock<Option<Limiter>> = LazyLock::new(|| {
    let n = std::env::var("RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(5u32);
    (n > 0).then(|| Limiter::new(n, Instant::now()))
});
static TRUSTED_PROXY: LazyLock<bool> =
    LazyLock::new(|| std::env::var("TRUSTED_PROXY").is_ok_and(|v| v.trim() == "true"));

/// Peer address, or the hop our trusted proxy appended (last X-Forwarded-For entry) when TRUSTED_PROXY=true.
fn client_ip(req: &Request) -> Option<IpAddr> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical());
    if *TRUSTED_PROXY {
        let xff = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok());
        if let Some(ip) = xff
            .and_then(|v| v.rsplit(',').next())
            .and_then(|s| s.trim().parse().ok())
        {
            return Some(ip);
        }
    }
    peer
}

pub async fn layer(req: Request, next: Next) -> Response {
    if let Some(l) = LIMITER.as_ref() {
        if limited(req.method().as_str(), req.uri().path()) {
            if let Some(Err(secs)) = client_ip(&req).map(|ip| l.check(ip, Instant::now())) {
                let mut r = err_json(429, "Too many attempts, try again later");
                r.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(secs));
                return r;
            }
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn nextcloud_endpoints_are_limited() {
        use super::limited;
        for (m, p) in [
            ("POST", "/ui/api/integrations"),
            ("POST", "/ui/api/integrations/test"),
            ("PUT", "/ui/api/integrations/abc"),
            ("POST", "/ui/api/integrations/abc/test"),
        ] {
            assert!(limited(m, p), "{m} {p}");
        }
        for (m, p) in [
            ("GET", "/ui/api/integrations"),
            ("GET", "/ui/api/integrations/root"),
            ("DELETE", "/ui/api/integrations/abc"),
            ("POST", "/ui/api/integrations/abc/sync/now"),
        ] {
            assert!(!limited(m, p), "{m} {p}");
        }
    }

    use super::*;

    #[test]
    fn bucket() {
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let l = Limiter::new(5, t0);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        // burst of 5, then refused with the wait for one token (12s at 5/min)
        assert!((0..5).all(|_| l.check(a, t0).is_ok()));
        assert_eq!(l.check(a, t0), Err(12));
        // per-IP separation
        assert!(l.check(b, t0).is_ok());
        // refill: one token after 13s, not two
        assert!(l.check(a, s(13)).is_ok());
        assert!(l.check(a, s(13)).is_err());
        // eviction: after a quiet minute, a sweep drops both entries; the new one is full
        assert_eq!(l.len(), 2);
        assert!(l.check(b, s(80)).is_ok());
        assert_eq!(l.len(), 1);
    }

    /// The real middleware over a socket: the 6th rapid login gets 429 + Retry-After (default 5/min).
    #[tokio::test]
    async fn sixth_login_is_429() {
        use std::io::{Read, Write};
        let app = axum::Router::new()
            .route(
                "/ui/api/login",
                axum::routing::post(|| async { err_json(401, "Invalid email or password") }),
            )
            .layer(axum::middleware::from_fn(layer));
        let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(lis, app.into_make_service_with_connect_info::<SocketAddr>()).await
        });
        let out = tokio::task::spawn_blocking(move || {
            (0..6)
                .map(|_| {
                    let mut s = std::net::TcpStream::connect(addr).unwrap();
                    write!(s, "POST /ui/api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    let mut r = String::new();
                    s.read_to_string(&mut r).unwrap();
                    r.to_lowercase()
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        assert!(
            out[..5].iter().all(|r| r.starts_with("http/1.1 401")),
            "{out:?}"
        );
        let r = &out[5];
        assert!(
            r.starts_with("http/1.1 429")
                && r.contains("retry-after: 12")
                && r.contains("content-type: application/json"),
            "{r}"
        );
    }
}
