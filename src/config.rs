use std::path::PathBuf;

pub struct Config {
    pub port: u16,
    pub datadir: PathBuf,
    pub secret: Vec<u8>,
    /// Seals integration secrets in the DB (`encryption::seal`); DATADIR/.secrets_key.
    pub secrets_key: crate::encryption::Key,
    /// Public base URL, no trailing slash.
    pub storage_url: String,
    /// Host part of `storage_url` (Go `url.Host`).
    pub host: String,
    /// WebRTC ICE servers handed to screen share peers, in the single-`url` form.
    pub ice_servers: Vec<serde_json::Value>,
    /// `SCREENSHARE=true`: issue the `screenshare` scope and serve `/screenshare/v1`.
    pub screenshare: bool,
    /// How long the web viewer's offer request waits for the tablet (30 s; tests shorten it).
    pub offer_wait: std::time::Duration,
}

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

/// `true` turns it on; anything but `true`/`false` warns, so a typo does not silently leave it off.
fn flag(k: &str) -> bool {
    match var(k).as_deref().map(str::trim) {
        Some("true") => true,
        None | Some("false") => false,
        Some(_) => {
            tracing::warn!("{k} must be true or false, treating it as false");
            false
        }
    }
}

impl Config {
    pub fn from_env() -> Config {
        let port = var("PORT").and_then(|p| p.parse().ok()).unwrap_or(3100);
        let datadir = PathBuf::from(var("DATADIR").unwrap_or_else(|| "data".into()));
        std::fs::create_dir_all(&datadir).expect("cannot create DATADIR");
        let secret = match var("JWT_SECRET_KEY") {
            Some(s) => s.into_bytes(),
            None => {
                // Must stay stable across restarts or every tablet pairing dies, so persist it.
                let p = datadir.join(".jwt_secret");
                if let Ok(s) = std::fs::read_to_string(&p) {
                    s.trim().as_bytes().to_vec()
                } else {
                    let s = hex::encode(rand::random::<[u8; 32]>());
                    std::fs::write(&p, &s).expect("cannot write .jwt_secret");
                    tracing::warn!("JWT_SECRET_KEY not set: generated {}", p.display());
                    s.into_bytes()
                }
            }
        };
        let secrets_key = crate::encryption::secrets_key(&datadir)
            .expect("cannot read or create DATADIR/.secrets_key");
        let storage_url = var("STORAGE_URL")
            .unwrap_or_else(|| "https://local.appspot.com".into())
            .trim_end_matches('/')
            .to_string();
        let host = storage_url
            .split("://")
            .last()
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        Config {
            port,
            datadir,
            secret,
            secrets_key,
            storage_url,
            host,
            ice_servers: ice_servers(var("ICE_SERVERS").as_deref()),
            screenshare: flag("SCREENSHARE"),
            offer_wait: std::time::Duration::from_secs(30),
        }
    }
}

/// `ICE_SERVERS` (a JSON array, default Google STUN) as one entry per URL: the tablet rejects
/// `urls` arrays. Entries without a URL are dropped. Logs never carry the value (TURN credentials).
pub fn ice_servers(raw: Option<&str>) -> Vec<serde_json::Value> {
    use serde_json::{Map, Value};
    let parsed = raw.and_then(|r| match serde_json::from_str::<Vec<Value>>(r) {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(
                "ICE_SERVERS is not a JSON array (line {} column {}), using the default STUN server",
                e.line(),
                e.column()
            );
            None
        }
    });
    let default = || vec![serde_json::json!({"url": "stun:stun.l.google.com:19302"})];
    let Some(servers) = parsed else {
        return default();
    };
    let mut out = vec![];
    for s in servers {
        let Value::Object(o) = s else {
            tracing::warn!("ICE_SERVERS: an entry that is not an object was skipped");
            continue;
        };
        let urls: Vec<Value> = ["url", "urls"]
            .iter()
            .flat_map(|k| match &o.get(*k) {
                Some(Value::Array(a)) => a.clone(),
                Some(v @ Value::String(_)) => vec![(*v).clone()],
                _ => vec![],
            })
            .filter(Value::is_string)
            .collect();
        if urls.is_empty() {
            tracing::warn!("ICE_SERVERS: an entry without url/urls was skipped");
        }
        for u in urls {
            let mut e = Map::new();
            e.insert("url".into(), u);
            e.extend(
                o.iter()
                    .filter(|(k, _)| *k != "url" && *k != "urls")
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
            out.push(Value::Object(e));
        }
    }
    if out.is_empty() {
        tracing::warn!("ICE_SERVERS has no usable entry, using the default STUN server");
        return default();
    }
    out
}
