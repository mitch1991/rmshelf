//! JWT kinds (device, user, web), password hashing, extractors and the /token routes.
#![allow(non_snake_case)]
use crate::util::*;
use crate::{codes, St};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::{header, request::Parts};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::Engine;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::SocketAddr;

pub fn mint<T: Serialize>(secret: &[u8], claims: &T) -> String {
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("1".into());
    encode(&h, claims, &EncodingKey::from_secret(secret)).expect("jwt encode")
}

/// HS256 only. `exp`/`nbf` checked when present. Token kind is told apart by claim shape.
pub fn verify<T: DeserializeOwned>(secret: &[u8], token: &str) -> Option<T> {
    let mut v = Validation::new(Algorithm::HS256);
    v.required_spec_claims.clear();
    v.validate_aud = false;
    v.validate_nbf = true;
    v.leeway = 0;
    decode::<T>(token, &DecodingKey::from_secret(secret), &v)
        .ok()
        .map(|d| d.claims)
}

#[derive(Serialize, Deserialize)]
pub struct DeviceClaims {
    #[serde(rename = "auth0-userid")]
    pub user_id: String,
    #[serde(rename = "device-desc", default)]
    pub desc: String,
    #[serde(rename = "device-id", default)]
    pub device_id: String,
    #[serde(default)]
    pub aud: String,
}

#[derive(Serialize, Deserialize)]
pub struct Profile {
    pub UserID: String,
    pub IsSocial: bool,
    pub Connection: String,
    pub Name: String,
    pub NickName: String,
    pub GivenName: String,
    pub FamilyName: String,
    pub Email: String,
    pub EmailVerified: bool,
    pub CreatedAt: String,
    pub UpdatedAt: String,
}

#[derive(Serialize, Deserialize)]
pub struct UserClaims {
    #[serde(rename = "auth0-profile")]
    pub profile: Profile,
    #[serde(rename = "device-desc", default)]
    pub desc: String,
    #[serde(rename = "device-id", default)]
    pub device_id: String,
    pub scopes: String,
    pub version: i64,
    pub level: String,
    pub tectonic: String,
    pub exp: i64,
    pub jti: String,
    pub iat: i64,
    pub iss: String,
    pub nbf: i64,
    pub sub: String,
}

#[derive(Serialize, Deserialize)]
pub struct WebClaims {
    pub UserID: String,
    pub BrowserID: String,
    pub Email: String,
    pub scopes: String,
    pub Roles: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    pub iss: String,
    pub aud: Vec<String>,
}

pub fn web_token(secret: &[u8], uid: &str, admin: bool) -> String {
    let iat = now().as_secs() as i64;
    mint(
        secret,
        &WebClaims {
            UserID: uid.into(),
            BrowserID: uuid(),
            Email: uid.into(),
            scopes: "sync15".into(),
            Roles: vec![if admin { "Admin" } else { "User" }.into()],
            exp: iat + 24 * 3600,
            iat,
            iss: "rmshelf WEB".into(),
            aud: vec!["web".into()],
        },
    )
}

pub fn hash_password(pw: &str) -> String {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    argon2::Argon2::default()
        .hash_password(pw.as_bytes(), &SaltString::generate(&mut OsRng))
        .expect("argon2")
        .to_string()
}

pub fn check_password(pw: &str, hash: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    PasswordHash::new(hash).is_ok_and(|h| {
        argon2::Argon2::default()
            .verify_password(pw.as_bytes(), &h)
            .is_ok()
    })
}

/// Storage key: strip `auth0|`, keep the last path element. Rejects `.`/`..`/empty.
pub fn sanitize_uid(id: &str) -> String {
    let s = id
        .trim_start_matches("auth0|")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    if s.is_empty() || s == "." || s == ".." {
        String::new()
    } else {
        s.to_string()
    }
}

fn bearer(p: &Parts) -> Option<&str> {
    p.headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split(' ')
        .nth(1)
}

fn unauthorized() -> Response {
    (
        axum::http::StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Unauthorized",
    )
        .into_response()
}

/// A tablet/app holding a valid user token.
pub struct DevUser {
    pub uid: String,
    pub device_id: String,
}

impl FromRequestParts<St> for DevUser {
    type Rejection = Response;
    async fn from_request_parts(p: &mut Parts, st: &St) -> Result<Self, Response> {
        let c: UserClaims = bearer(p)
            .and_then(|t| verify(&st.cfg.secret, t))
            .ok_or_else(unauthorized)?;
        let uid = sanitize_uid(&c.profile.UserID);
        if c.version != 10 || uid.is_empty() {
            return Err(unauthorized());
        }
        Ok(DevUser {
            uid,
            device_id: c.device_id,
        })
    }
}

/// A logged-in browser (cookie) or script (`Authorization: Bearer`).
pub struct WebUser {
    pub uid: String,
    pub is_admin: bool,
    /// The session's random `BrowserID` claim. Not a secret, but not public either: hash it before
    /// it leaves the server.
    pub browser_id: String,
}

pub const COOKIE: &str = "rmshelf";

impl FromRequestParts<St> for WebUser {
    type Rejection = Response;
    async fn from_request_parts(p: &mut Parts, st: &St) -> Result<Self, Response> {
        let cookie = p
            .headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .find_map(|kv| {
                let (k, v) = kv.trim().split_once('=')?;
                (k == COOKIE).then_some(v)
            });
        let c: Option<WebClaims> = cookie
            .or_else(|| bearer(p))
            .and_then(|t| verify(&st.cfg.secret, t));
        let c = c
            .filter(|c| c.aud.iter().any(|a| a == "web"))
            .ok_or_else(|| err_json(401, "unauthorized"))?;
        match st.db.user(&c.UserID) {
            Ok(Some(u)) => Ok(WebUser {
                uid: u.id,
                is_admin: u.is_admin,
                browser_id: c.BrowserID,
            }),
            Ok(None) => Err(err_json(401, "unauthorized")),
            Err(e) => Err(e500(e)),
        }
    }
}

pub fn routes() -> Router<St> {
    Router::new()
        .route("/token/json/2/device/new", post(device_new))
        .route("/token/json/2/user/new", post(user_new))
        .route("/token/json/2/device/delete", post(device_delete))
        .route("/token/json/3/device/delete", post(device_delete))
}

async fn device_new(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        code: String,
        #[serde(rename = "deviceDesc", default)]
        desc: String,
        #[serde(rename = "deviceID", default)]
        id: String,
    }
    let r: Req = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_json(400, e),
    };
    let uid = match codes::consume(&st.db, &r.code.to_lowercase()) {
        Ok(Some(u)) => u,
        Ok(None) => return empty(400),
        Err(e) => return e500(e),
    };
    if let Err(e) = st.db.add_device(&uid, &r.id, &r.desc) {
        return e500(e);
    }
    crate::audit::log(
        &st.db,
        &uid,
        &crate::audit::client_ip(peer, &h),
        "device.paired",
        &format!("{} ({})", r.desc, r.id),
    );
    let t = mint(
        &st.cfg.secret,
        &DeviceClaims {
            user_id: uid,
            desc: r.desc,
            device_id: r.id,
            aud: "api".into(),
        },
    );
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], t).into_response()
}

fn device_claims(st: &St, h: &axum::http::HeaderMap) -> Option<DeviceClaims> {
    let t = h
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split(' ')
        .nth(1)?;
    verify(&st.cfg.secret, t)
}

async fn user_new(State(st): State<St>, h: axum::http::HeaderMap) -> Response {
    let Some(d) = device_claims(&st, &h) else {
        return empty(401);
    };
    let uid = sanitize_uid(&d.user_id);
    let Ok(Some(u)) = st.db.user(&uid) else {
        return empty(401);
    };
    let iat = now().as_secs() as i64;
    let mut jti = b"rM-".to_vec();
    jti.extend(rand::random::<[u8; 3]>());
    jti.extend(b"/E");
    let c = UserClaims {
        profile: Profile {
            UserID: d.user_id.clone(),
            IsSocial: false,
            Connection: "Username-Password-Authentication".into(),
            Name: u.email.clone(),
            NickName: u.nickname,
            GivenName: u.name,
            FamilyName: String::new(),
            Email: format!("{} (via {})", u.email, st.cfg.storage_url),
            EmailVerified: true,
            CreatedAt: u.created.clone(),
            UpdatedAt: u.created,
        },
        desc: d.desc,
        device_id: d.device_id,
        // without `screenshare` the tablet hides the feature, so it is only issued while it is served
        scopes: if st.cfg.screenshare {
            "intgr screenshare docedit sync:tortoise"
        } else {
            "intgr docedit sync:tortoise"
        }
        .into(),
        version: 10,
        level: "connect".into(),
        tectonic: "eu".into(),
        exp: iat + 3 * 3600,
        jti: B64.encode(jti),
        iat,
        iss: "rM WebApp".into(),
        nbf: iat,
        sub: d.user_id,
    };
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        mint(&st.cfg.secret, &c),
    )
        .into_response()
}

async fn device_delete(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: axum::http::HeaderMap,
) -> Response {
    let Some(d) = device_claims(&st, &h) else {
        return empty(401);
    };
    let uid = sanitize_uid(&d.user_id);
    match st.db.del_device(&uid, &d.device_id) {
        Ok(()) => {
            crate::audit::log(
                &st.db,
                &uid,
                &crate::audit::client_ip(peer, &h),
                "device.removed",
                &format!("{} ({})", d.desc, d.device_id),
            );
            axum::http::StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => e500(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_kinds() {
        let k = b"secret";
        let dev = mint(
            k,
            &DeviceClaims {
                user_id: "a@b".into(),
                desc: "remarkable".into(),
                device_id: "RM1".into(),
                aud: "api".into(),
            },
        );
        let d: DeviceClaims = verify(k, &dev).unwrap();
        assert_eq!((d.user_id.as_str(), d.device_id.as_str()), ("a@b", "RM1"));
        assert!(
            verify::<DeviceClaims>(b"other", &dev).is_none(),
            "bad signature"
        );
        assert!(
            verify::<UserClaims>(k, &dev).is_none(),
            "device token is not a user token"
        );
        assert!(
            verify::<WebClaims>(k, &dev).is_none(),
            "device token is not a web token"
        );

        let web = web_token(k, "a@b", true);
        let w: WebClaims = verify(k, &web).unwrap();
        assert_eq!((w.Roles[0].as_str(), w.aud[0].as_str()), ("Admin", "web"));
        assert!(verify::<DeviceClaims>(k, &web).is_none());

        let mut h = Header::new(Algorithm::HS384);
        h.kid = Some("1".into());
        let hs384 = encode(&h, &d, &EncodingKey::from_secret(k)).unwrap();
        assert!(verify::<DeviceClaims>(k, &hs384).is_none(), "only HS256");

        let expired = WebClaims {
            exp: 1,
            ..verify(k, &web).unwrap()
        };
        assert!(
            verify::<WebClaims>(k, &mint(k, &expired)).is_none(),
            "expired"
        );
        let header = web.split('.').next().unwrap();
        assert!(String::from_utf8(B64URL.decode(header).unwrap())
            .unwrap()
            .contains(r#""kid":"1""#));
    }

    const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn passwords_and_uids() {
        let h = hash_password("pw");
        assert!(check_password("pw", &h) && !check_password("nope", &h));
        assert_eq!(sanitize_uid("auth0|a@b.c"), "a@b.c");
        assert_eq!(sanitize_uid("x/../y"), "y");
        assert_eq!(sanitize_uid(".."), "");
    }
}
