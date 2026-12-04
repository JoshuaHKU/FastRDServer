//! Router-level tests for the 1.8.0 hardening (design section 6: "server
//! integration -- routes via tower::ServiceExt::oneshot, temp database").
//!
//! The switches are process environment variables, so every test here holds
//! `ENV` for its whole run.

use crate::api::{router, ApiState};
use crate::database::{Database, OpenMode, TokenKind};
use crate::fast::{self, FastState};
use crate::listener::{PeerAddr, PlainScopeLayer};
use crate::ratelimit::Limits;
use crate::switches::PlainApi;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use hbb_common::{sealed, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
};
use tower::ServiceExt;

static ENV: Mutex<()> = Mutex::new(());

/// Holds the env lock; restores the variables it set when dropped.
struct Env {
    _g: MutexGuard<'static, ()>,
    set: Vec<String>,
}

impl Env {
    fn lock() -> Self {
        let g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        for k in [
            "FAST_LOGIN_PLAIN",
            "FAST_LEGACY_BIND",
            "FAST_RDV_ONLY",
            "FAST_LISTPEERS_TOKEN",
            "FAST_PLAIN_API",
            "FAST_RDV_RAW",
            "TRUSTED_PROXIES",
        ] {
            std::env::remove_var(k);
        }
        Self { _g: g, set: vec![] }
    }
    fn set(&mut self, k: &str, v: &str) {
        std::env::set_var(k, v);
        self.set.push(k.to_owned());
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for k in &self.set {
            std::env::remove_var(k);
        }
    }
}

struct T {
    _dir: tempfile::TempDir,
    db: Database,
    app: Router,
    fast: FastState,
    state: ApiState,
    server_pk: sign::PublicKey,
}

async fn setup() -> T {
    sodiumoxide::init().ok();
    let dir = tempfile::tempdir().unwrap();
    let url = dir.path().join("db_v2.sqlite3");
    let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
        .await
        .unwrap();
    let (server_pk, server_sk) = sign::gen_keypair();
    let limits = Arc::new(Limits::default());
    let pm = crate::peer::PeerMap::from_db(db.clone());
    let fast = FastState::new(db.clone(), pm, Some(server_sk.clone()), limits.clone()).await;
    let state = ApiState::new(db.clone(), Some(server_sk), limits);
    let app = router(state.clone(), fast.clone());
    T {
        _dir: dir,
        db,
        app,
        fast,
        state,
        server_pk,
    }
}

fn request(method: &str, uri: &str, body: Option<&[u8]>, ip: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = match body {
        Some(bytes) => b
            .header("content-type", "application/json")
            .header("content-length", bytes.len().to_string())
            .body(Body::from(bytes.to_vec()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let ip: IpAddr = ip.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(PeerAddr(SocketAddr::new(ip, 40000))));
    req
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let r = app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let body = hyper::body::to_bytes(r.into_body()).await.unwrap().to_vec();
    (status, headers, body)
}

async fn post_json(app: &Router, uri: &str, v: &Value, ip: &str, headers: &[(&str, &str)]) -> (StatusCode, Value) {
    let body = v.to_string();
    let (s, _, b) = send(app, request("POST", uri, Some(body.as_bytes()), ip, headers)).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn add_user(db: &Database, name: &str, pw: &str, admin: bool) {
    let h = crate::account::hash_password(pw).unwrap();
    db.insert_user(name, &h, admin).await.unwrap();
}

const PW: &str = "correct horse battery";

async fn login_plain(t: &T, name: &str, pw: &str, ip: &str) -> Value {
    post_json(&t.app, "/api/login", &json!({"username": name, "password": pw, "id": "dev1"}), ip, &[]).await.1
}

fn sealed_body(t: &T, v: &Value) -> (Value, (sodiumoxide::crypto::box_::PublicKey, sodiumoxide::crypto::box_::SecretKey)) {
    let (rpk, rsk) = sealed::gen_reply_keypair();
    let mut v = v.clone();
    v["ts"] = json!(sealed::now_secs());
    v["reply_pk"] = json!(sealed::encode_pk(&rpk));
    let spk = sealed::server_box_pk(&base64::encode(t.server_pk)).unwrap();
    (json!({"sealed": sealed::seal_to(v.to_string().as_bytes(), &spk)}), (rpk, rsk))
}

// ------------------------------------------------------------------ D02 / D19

#[tokio::test]
async fn plain_login_default_issues_both_tokens() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "alice", PW, false).await;
    let r = login_plain(&t, "alice", PW, "192.0.2.10").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    assert_eq!(api.len(), 64);
    assert_eq!(rdv.len(), 64);
    assert_ne!(api, rdv);

    let auth = format!("Bearer {api}");
    let (s, v) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.10", &[("authorization", &auth)]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["name"], "alice");
    // D19: the rdv token is never a Bearer.
    let auth = format!("Bearer {rdv}");
    let (s, _) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.10", &[("authorization", &auth)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Stored hashed.
    let mut c = t.db.conn().await.unwrap();
    let n: i64 = sqlx::Row::get(
        &sqlx::query("select count(*) from user_token where token=?")
            .bind(&api)
            .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
            .await
            .unwrap(),
        0,
    );
    assert_eq!(n, 0, "the raw token must not be stored");
}

#[tokio::test]
async fn login_plain_switch() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "bob", PW, false).await;

    e.set("FAST_LOGIN_PLAIN", "loopback");
    let r = login_plain(&t, "bob", PW, "192.0.2.11").await;
    assert_eq!(r["error"], "Encrypted login required");
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let r = login_plain(&t, "bob", PW, ip).await;
        assert!(r["access_token"].is_string(), "{ip}: {r}");
    }

    e.set("FAST_LOGIN_PLAIN", "N");
    let r = login_plain(&t, "bob", PW, "127.0.0.1").await;
    assert_eq!(r["error"], "Encrypted login required");

    // Sealed works in every mode, from anywhere; the answer is sealed too.
    let (body, (rpk, rsk)) = sealed_body(&t, &json!({"username": "bob", "password": PW, "id": "d"}));
    let (_, r) = post_json(&t.app, "/api/login", &body, "192.0.2.11", &[]).await;
    let sealed_reply = r["sealed"].as_str().expect("sealed reply");
    let plain = sealed::open_with(sealed_reply, &rpk, &rsk).unwrap();
    let v: Value = serde_json::from_slice(&plain).unwrap();
    assert!(v["access_token"].is_string());
    assert!(v["rdv_token"].is_string());

    // Replaying the same sealed payload is refused.
    let (_, r) = post_json(&t.app, "/api/login", &body, "192.0.2.11", &[]).await;
    assert_eq!(r["error"], "Stale request");
}

#[tokio::test]
async fn password_change_follows_plain_rule_and_min_length() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "carl", PW, false).await;
    let api = login_plain(&t, "carl", PW, "192.0.2.12").await["access_token"].as_str().unwrap().to_owned();
    let auth = format!("Bearer {api}");
    let (_, r) = post_json(&t.app, "/api/password", &json!({"old_password": PW, "new_password": "short"}), "192.0.2.12", &[("authorization", &auth)]).await;
    assert_eq!(r["error"], "New password is too short");
    e.set("FAST_LOGIN_PLAIN", "N");
    let (_, r) = post_json(&t.app, "/api/password", &json!({"old_password": PW, "new_password": "long enough pw"}), "192.0.2.12", &[("authorization", &auth)]).await;
    assert_eq!(r["error"], "Encrypted login required");
    let (body, _) = sealed_body(&t, &json!({"old_password": PW, "new_password": "long enough pw"}));
    let (_, r) = post_json(&t.app, "/api/password", &body, "192.0.2.12", &[("authorization", &auth)]).await;
    assert_eq!(r["ok"], true);
    // Every token is gone afterwards.
    let (s, _) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.12", &[("authorization", &auth)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

// ------------------------------------------------------------------ D03 / D04

#[tokio::test]
async fn disabled_account_token_stops_working() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "dora", PW, false).await;
    let api = login_plain(&t, "dora", PW, "192.0.2.13").await["access_token"].as_str().unwrap().to_owned();
    t.db.set_user_status("dora", 0).await.unwrap();
    let auth = format!("Bearer {api}");
    let (s, _) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.13", &[("authorization", &auth)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    t.db.set_user_status("dora", 1).await.unwrap();
    let (s, _) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.13", &[("authorization", &auth)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "re-enabling must not revive old tokens");
}

#[tokio::test]
async fn default_admin_password_only_from_loopback() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "admin", "admin", true).await;
    let r = login_plain(&t, "admin", "admin", "198.51.100.7").await;
    assert_eq!(r["error"], "Wrong username or password");
    let r = login_plain(&t, "admin", "admin", "127.0.0.1").await;
    assert!(r["access_token"].is_string(), "{r}");
    assert_eq!(crate::account::default_password_admins(&t.db).await.unwrap(), vec!["admin".to_owned()]);
}

// ------------------------------------------------------------------ D06

#[tokio::test]
async fn per_ip_login_limit_ignores_forged_xff() {
    let _e = Env::lock();
    let t = setup().await;
    // Empty credentials: rejected before any hashing, but still counted.
    for i in 0..crate::ratelimit::IP_MAX_LOGINS {
        let xff = format!("10.9.8.{i}");
        let (s, _) = post_json(&t.app, "/api/login", &json!({"username": "", "password": ""}), "203.0.113.50", &[("x-forwarded-for", &xff)]).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, v) = post_json(&t.app, "/api/login", &json!({"username": "", "password": ""}), "203.0.113.50", &[("x-forwarded-for", "10.0.0.1")]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"], "rate_limited");
    // Another real IP is unaffected.
    let (s, _) = post_json(&t.app, "/api/login", &json!({"username": "", "password": ""}), "203.0.113.51", &[]).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn pair_lockout_after_failures() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "erin", PW, false).await;
    for _ in 0..crate::ratelimit::PAIR_MAX_FAILS {
        let r = login_plain(&t, "erin", "wrong password", "192.0.2.20").await;
        assert_eq!(r["error"], "Wrong username or password");
    }
    let r = login_plain(&t, "erin", PW, "192.0.2.20").await;
    assert_eq!(r["error"], "Too many failed attempts, try again later");
    let r = login_plain(&t, "erin", PW, "192.0.2.21").await;
    assert!(r["access_token"].is_string());
}

#[tokio::test]
async fn body_limits() {
    let _e = Env::lock();
    let t = setup().await;
    let big = vec![b'a'; crate::api::JSON_LIMIT as usize + 1];
    let (s, _, _) = send(&t.app, request("POST", "/api/login", Some(&big), "192.0.2.30", &[])).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    // No Content-Length -> 411.
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/login")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(PeerAddr("192.0.2.30:1".parse().unwrap())));
    let (s, _, _) = send(&t.app, req).await;
    assert_eq!(s, StatusCode::LENGTH_REQUIRED);
    // Device endpoints too.
    let big = vec![b'a'; crate::api::DEVICE_LIMIT as usize + 1];
    let (s, _, _) = send(&t.app, request("POST", "/api/heartbeat", Some(&big), "192.0.2.30", &[])).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

// ------------------------------------------------------------------ D01

#[tokio::test]
async fn plain_scope_updates_mode() {
    let _e = Env::lock();
    let t = setup().await;
    let app = router(t.state.clone(), t.fast.clone()).layer(PlainScopeLayer::new(PlainApi::Updates));
    let (s, _, b) = send(&app, request("POST", "/api/login", Some(b"{}"), "192.0.2.40", &[])).await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "https_required");
    let (s, _, _) = send(&app, request("GET", "/api/ab", None, "192.0.2.40", &[])).await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    let (s, _, _) = send(&app, request("GET", "/api/nonexistent", None, "192.0.2.40", &[])).await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    let (s, _, b) = send(&app, request("GET", "/api/health", None, "192.0.2.40", &[])).await;
    assert_eq!((s, b.as_slice()), (StatusCode::OK, b"ok".as_slice()));
    let (s, _, _) = send(&app, request("GET", "/api/fast/caps", None, "192.0.2.40", &[])).await;
    assert_eq!(s, StatusCode::OK);
    // Full mode serves everything.
    let full = router(t.state.clone(), t.fast.clone()).layer(PlainScopeLayer::new(PlainApi::Full));
    let (s, _, _) = send(&full, request("POST", "/api/login", Some(b"{}"), "192.0.2.40", &[])).await;
    assert_eq!(s, StatusCode::OK);
}

// ------------------------------------------------------------------ D13

fn verify(pk: &sign::PublicKey, msg: &[u8], sig_b64: &str) -> bool {
    let sig = sign::Signature::from_bytes(&base64::decode(sig_b64).unwrap()).unwrap();
    sign::verify_detached(&sig, msg, pk)
}

fn hdr<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}

#[tokio::test]
async fn caps_are_signed_and_advertise_1_8() {
    let _e = Env::lock();
    let t = setup().await;
    let (s, h, b) = send(&t.app, request("GET", "/api/fast/caps", None, "192.0.2.50", &[])).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["api"], 4);
    let f: Vec<&str> = v["features"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
    for want in ["sig2", "bind", "rdv"] {
        assert!(f.contains(&want), "{want} missing from {f:?}");
    }
    let msg = fast::response_message("/api/fast/caps", hdr(&h, "x-fast-ts"), &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")));
    // Tampered body fails.
    let msg = fast::response_message("/api/fast/caps", hdr(&h, "x-fast-ts"), b"{}");
    assert!(!verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")));
}

struct Dev {
    id: String,
    sk: sign::SecretKey,
}

async fn add_device(db: &Database, id: &str) -> Dev {
    let (pk, sk) = sign::gen_keypair();
    db.insert_peer(id, b"uuid", pk.as_ref(), "{}").await.unwrap();
    Dev { id: id.to_owned(), sk }
}

/// A device-signed request (FRD1Q), optionally with a nonce.
fn signed_req(d: &Dev, path: &str, body: &[u8], nonce: Option<&str>, sk_override: Option<&sign::SecretKey>) -> Request<Body> {
    let ts = sealed::now_secs().to_string();
    let msg = fast::request_message("POST", path, &ts, body);
    let sig = base64::encode(sign::sign_detached(&msg, sk_override.unwrap_or(&d.sk)).to_bytes());
    let mut h: Vec<(&str, &str)> = vec![("x-fast-id", &d.id), ("x-fast-ts", &ts), ("x-fast-sig", &sig), ("host", "server.example:41120")];
    if let Some(n) = nonce {
        h.push(("x-fast-nonce", n));
    }
    request("POST", path, Some(body), "192.0.2.60", &h)
}

#[tokio::test]
async fn heartbeat_frd1r_without_nonce_frd2r_with() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000001").await;
    let (s, h, b) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdr(&h, "x-fast-sig-v"), "");
    let msg = fast::response_message("/api/heartbeat", hdr(&h, "x-fast-ts"), &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")), "1.7 clients verify FRD1R");

    let nonce = "0123456789abcdef0123456789abcdef";
    let (s, h, b) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", Some(nonce), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdr(&h, "x-fast-sig-v"), "2");
    let msg = fast::response_message_v2("/api/heartbeat", hdr(&h, "x-fast-ts"), &d.id, nonce, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")));
    // Another device id in the message does not verify.
    let msg = fast::response_message_v2("/api/heartbeat", hdr(&h, "x-fast-ts"), "999", nonce, &b);
    assert!(!verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")));
    // A malformed nonce falls back to FRD1R.
    let (_, h, _) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", Some("XYZ"), None)).await;
    assert_eq!(hdr(&h, "x-fast-sig-v"), "");
}

// ------------------------------------------------------------------ D12

async fn bound_to(db: &Database, id: &str) -> Option<Vec<u8>> {
    db.get_peer(id).await.unwrap().unwrap().user
}

#[tokio::test]
async fn heartbeat_binding_and_seq() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "fay", PW, false).await;
    let fay = t.db.get_user_by_name("fay").await.unwrap().unwrap();
    let r = login_plain(&t, "fay", PW, "192.0.2.61").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    let d = add_device(&t.db, "100000002").await;

    // Signature wrong -> nothing changes.
    let (other_pk, other_sk) = sign::gen_keypair();
    let _ = other_pk;
    let body = json!({"account_token": api, "bind_seq": 1}).to_string();
    let (s, _, _) = send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, Some(&other_sk))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // A valid api token binds.
    let (s, _, _) = send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bound_to(&t.db, &d.id).await, Some(fay.guid.clone()));

    // A late heartbeat with an older seq and a bogus token is ignored.
    let body = json!({"account_token": "bogus", "bind_seq": 1}).to_string();
    send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(bound_to(&t.db, &d.id).await, Some(fay.guid.clone()));

    // An rdv token is not an api token: newer seq, so it applies -> cleared.
    let body = json!({"account_token": rdv, "bind_seq": 2}).to_string();
    send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // /api/fast/bind: bind, then a stale unbind is 409, then a newer unbind.
    let nonce = "fedcba9876543210fedcba9876543210";
    let body = json!({"account_token": api, "action": "bind", "seq": 5}).to_string();
    let (s, h, b) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), Some(nonce), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap(),
        json!({"ok": true, "bound": true, "bind_seq_stored": 5})
    );
    let msg = fast::response_message_v2("/api/fast/bind", hdr(&h, "x-fast-ts"), &d.id, nonce, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")));
    let body = json!({"action": "unbind", "seq": 5}).to_string();
    let (s, _, b) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), None, None)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "stale_seq");
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"], 5);
    assert_eq!(bound_to(&t.db, &d.id).await, Some(fay.guid.clone()));
    // Empty token on bind keeps the binding.
    let body = json!({"account_token": "", "action": "bind", "seq": 6}).to_string();
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), None, None)).await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bound"], true);
    let body = json!({"action": "unbind", "seq": 7}).to_string();
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), None, None)).await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bound"], false);
    assert!(bound_to(&t.db, &d.id).await.is_none());
}

#[tokio::test]
async fn expired_token_keeps_binding() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "gus", PW, false).await;
    let gus = t.db.get_user_by_name("gus").await.unwrap().unwrap();
    t.db.insert_token("expired-api", TokenKind::Api, "l", &gus.guid, "x", "2000-01-01 00:00:00").await.unwrap();
    let d = add_device(&t.db, "100000003").await;
    t.db.set_peer_user(&d.id, Some(&gus.guid)).await.unwrap();
    let body = json!({"account_token": "expired-api", "bind_seq": 1}).to_string();
    send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(bound_to(&t.db, &d.id).await, Some(gus.guid.clone()));
    // Unknown token clears.
    let body = json!({"account_token": "never-issued", "bind_seq": 2}).to_string();
    send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert!(bound_to(&t.db, &d.id).await.is_none());
    // A 1.7 heartbeat (no bind_seq) never touches the binding.
    t.db.set_peer_user(&d.id, Some(&gus.guid)).await.unwrap();
    let body = json!({"account_token": "never-issued"}).to_string();
    send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(bound_to(&t.db, &d.id).await, Some(gus.guid));
}

#[tokio::test]
async fn legacy_registerpk_binding_switch() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "hal", PW, false).await;
    let hal = t.db.get_user_by_name("hal").await.unwrap().unwrap();
    let r = login_plain(&t, "hal", PW, "192.0.2.62").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    add_device(&t.db, "100000004").await;

    e.set("FAST_LEGACY_BIND", "N");
    fast::legacy_register_binding(&t.db, "100000004", &rdv).await;
    assert!(bound_to(&t.db, "100000004").await.is_none(), "forged RegisterPk must not bind in N mode");

    e.set("FAST_LEGACY_BIND", "Y");
    fast::legacy_register_binding(&t.db, "100000004", &rdv).await;
    assert_eq!(bound_to(&t.db, "100000004").await, Some(hal.guid.clone()));
    // api token accepted on signalling while FAST_RDV_ONLY=N...
    t.db.set_peer_user("100000004", None).await.unwrap();
    fast::legacy_register_binding(&t.db, "100000004", &api).await;
    assert_eq!(bound_to(&t.db, "100000004").await, Some(hal.guid.clone()));
    // ...but not with FAST_RDV_ONLY=Y: then it is an unusable token -> cleared.
    e.set("FAST_RDV_ONLY", "Y");
    fast::legacy_register_binding(&t.db, "100000004", &api).await;
    assert!(bound_to(&t.db, "100000004").await.is_none());
}

// ------------------------------------------------------------------ D10

#[tokio::test]
async fn pending_commands_survive_a_restart() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000005").await;
    fast::queue_update(&t.fast, &d.id, json!({"build": 99})).await.unwrap();
    // A new FastState (as after a restart) reloads the "has pending" set.
    let pm = crate::peer::PeerMap::from_db(t.db.clone());
    let fresh = FastState::new(t.db.clone(), pm, None, Arc::new(Limits::default())).await;
    let app = router(t.state.clone(), fresh);
    let (_, _, b) = send(&app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["update"]["build"], 99);
    // Taken once.
    let (_, _, b) = send(&app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert!(serde_json::from_slice::<Value>(&b).unwrap()["update"].is_null());
}

#[tokio::test]
async fn api_origin_is_recorded() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000006").await;
    let app = router(t.state.clone(), t.fast.with_scheme("https"));
    send(&app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    let mut c = t.db.conn().await.unwrap();
    let r = sqlx::query("select scheme, host from fast_update_status where device_id=?")
        .bind(&d.id)
        .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
        .await
        .unwrap();
    assert_eq!(sqlx::Row::get::<String, _>(&r, 0), "https");
    assert_eq!(sqlx::Row::get::<String, _>(&r, 1), "server.example:41120");
}

// ------------------------------------------------------------------ review fixes (r2)

fn now() -> u64 {
    sealed::now_secs() as u64
}

#[tokio::test]
async fn heartbeat_bind_action_and_stored_seq() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "ivy", PW, false).await;
    let ivy = t.db.get_user_by_name("ivy").await.unwrap().unwrap();
    let api = login_plain(&t, "ivy", PW, "192.0.2.70").await["access_token"].as_str().unwrap().to_owned();
    let d = add_device(&t.db, "100000007").await;

    // Answer always carries bind_seq_stored (0 before any bind).
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"], 0);

    let body = json!({"account_token": api, "bind_action": "bind", "bind_seq": 3}).to_string();
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"], 3);
    assert_eq!(bound_to(&t.db, &d.id).await, Some(ivy.guid.clone()));

    // A pending unbind (logout whose /api/fast/bind never arrived) rides the
    // heartbeat: it clears even though the client still holds a valid token.
    let body = json!({"account_token": "", "bind_action": "unbind", "bind_seq": 4}).to_string();
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"], 4);
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // Not newer -> no change.
    let body = json!({"account_token": api, "bind_action": "bind", "bind_seq": 4}).to_string();
    send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // S6: a seq far in the future is ignored on the heartbeat (nothing stored,
    // so later binds are not locked out)...
    let huge = now() + crate::fast::MAX_SEQ_AHEAD + 1000;
    let body = json!({"account_token": api, "bind_seq": huge}).to_string();
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None)).await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"], 4);
    assert!(bound_to(&t.db, &d.id).await.is_none());
    // ...and refused by /api/fast/bind, as is u64::MAX.
    for seq in [huge, u64::MAX] {
        let body = json!({"account_token": api, "action": "bind", "seq": seq}).to_string();
        let (s, _, b) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), None, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "bad_seq");
    }
    // A plausible (clock-based) seq still works afterwards.
    let body = json!({"account_token": api, "action": "bind", "seq": now()}).to_string();
    let (s, _, _) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bound_to(&t.db, &d.id).await, Some(ivy.guid));
}

#[tokio::test]
async fn stale_seq_answer_is_signed() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000008").await;
    let body = json!({"action": "unbind", "seq": 9}).to_string();
    send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), None, None)).await;
    let nonce = "00112233445566778899aabbccddeeff";
    let (s, h, b) = send(&t.app, signed_req(&d, "/api/fast/bind", body.as_bytes(), Some(nonce), None)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let msg = fast::response_message_v2("/api/fast/bind", hdr(&h, "x-fast-ts"), &d.id, nonce, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-fast-sig")));
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"], 9);
}

/// S1: Content-Length followed by Transfer-Encoding is refused outright.
#[tokio::test]
async fn transfer_encoding_is_refused() {
    let _e = Env::lock();
    let t = setup().await;
    for path in ["/api/login", "/api/heartbeat"] {
        let req = request("POST", path, Some(b"{}"), "192.0.2.71", &[("transfer-encoding", "chunked")]);
        let (s, _, b) = send(&t.app, req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "transfer_encoding_not_supported");
    }
}

/// S1: a body longer than its Content-Length is cut off, not read.
#[tokio::test]
async fn body_longer_than_declared_is_rejected() {
    let _e = Env::lock();
    let t = setup().await;
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/login")
        .header("content-type", "application/json")
        .header("content-length", "2")
        .body(Body::from(vec![b' '; 100_000]))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(PeerAddr("192.0.2.72:1".parse().unwrap())));
    let (s, _, _) = send(&t.app, req).await;
    assert!(s.is_client_error(), "{s}");
}

/// S7: an rdv token (seen in plaintext signalling) cannot log the user out.
#[tokio::test]
async fn logout_only_with_api_token() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "jay", PW, false).await;
    let r = login_plain(&t, "jay", PW, "192.0.2.73").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    let auth_rdv = format!("Bearer {rdv}");
    post_json(&t.app, "/api/logout", &json!({}), "192.0.2.73", &[("authorization", &auth_rdv)]).await;
    assert!(t.db.user_by_token(&api, &[TokenKind::Api]).await.unwrap().is_some());
    assert!(t.db.user_by_token(&rdv, &[TokenKind::Rdv]).await.unwrap().is_some());
    let auth = format!("Bearer {api}");
    post_json(&t.app, "/api/logout", &json!({}), "192.0.2.73", &[("authorization", &auth)]).await;
    assert!(t.db.user_by_token(&api, &[TokenKind::Api]).await.unwrap().is_none());
    assert!(t.db.user_by_token(&rdv, &[TokenKind::Rdv]).await.unwrap().is_none());
}

/// S9: random Bearer tokens from one IP share a budget; another IP and a valid
/// token are unaffected.
#[tokio::test]
async fn unknown_bearer_tokens_limited_per_ip() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "kim", PW, false).await;
    let api = login_plain(&t, "kim", PW, "192.0.2.75").await["access_token"].as_str().unwrap().to_owned();
    for i in 0..crate::ratelimit::BAD_TOKEN_PER_MIN {
        let auth = format!("Bearer random-{i}");
        let (s, _) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.74", &[("authorization", &auth)]).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, v) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.74", &[("authorization", "Bearer fresh")]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"], "rate_limited");
    let auth = format!("Bearer {api}");
    let (s, _) = post_json(&t.app, "/api/currentUser", &json!({}), "192.0.2.75", &[("authorization", &auth)]).await;
    assert_eq!(s, StatusCode::OK);
}

/// Handlers go in before the database opens; a SIGUSR1 that arrives before
/// the API exists is queued, not lost (and does not kill the process).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn early_sigusr1_is_queued() {
    crate::api::install_signal_handlers();
    crate::api::install_signal_handlers(); // idempotent
    // SAFETY: signalling our own process, handler installed above.
    unsafe {
        libc::kill(std::process::id() as i32, libc::SIGUSR1);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // Nobody was waiting yet: the permit is kept for the refresher.
    tokio::time::timeout(std::time::Duration::from_secs(2), crate::api::REFRESH.notified())
        .await
        .expect("queued refresh");
}

// ------------------------------------------------------------------ D14

#[tokio::test]
async fn notify_save_refuses_private_targets() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "nina", PW, false).await;
    let tok = login_plain(&t, "nina", PW, "192.0.2.30").await["access_token"].as_str().unwrap().to_owned();
    let auth = format!("Bearer {tok}");
    let h = [("authorization", auth.as_str())];
    for bad in [
        "http://192.168.1.1/admin",
        "http://127.0.0.1:41114/api/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:10.0.0.1]/",
        "http://2130706433/",
    ] {
        let body = json!({"channels": [
            {"kind": "webhook", "url": "https://8.8.8.8/hook"},
            {"kind": "webhook", "url": bad},
        ]});
        let (s, v) = post_json(&t.app, "/api/fast/notify", &body, "192.0.2.30", &h).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(v["error"], "bad_url", "{bad}");
        assert_eq!(v["index"], 1, "{bad}");
        assert!(!v.to_string().contains(bad), "the URL must not be echoed");
    }
    let body = json!({"channels": [{"kind": "webhook", "url": "https://8.8.8.8/hook"}]});
    let (s, v) = post_json(&t.app, "/api/fast/notify", &body, "192.0.2.30", &h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn notify_test_is_rate_limited() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "d14-rate", PW, false).await;
    let tok = login_plain(&t, "d14-rate", PW, "192.0.2.31").await["access_token"].as_str().unwrap().to_owned();
    let auth = format!("Bearer {tok}");
    let h = [("authorization", auth.as_str())];
    for i in 0..crate::ratelimit::NOTIFY_TEST_PER_MIN {
        let (s, _) = post_json(&t.app, "/api/fast/notify/test", &json!({}), "192.0.2.31", &h).await;
        assert_eq!(s, StatusCode::OK, "test {i}");
    }
    let (s, v) = post_json(&t.app, "/api/fast/notify/test", &json!({}), "192.0.2.31", &h).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"], "rate_limited");
}

// ------------------------------------------------------------------ D19 step 2

fn proof_now(rdv: &str, target: &str) -> String {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let nonce: String = sodiumoxide::randombytes::randombytes(16).iter().map(|b| format!("{b:02x}")).collect();
    crate::rdvproof::make(rdv, target, ts, &nonce)
}

#[tokio::test]
async fn signalling_proofs() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "petra", PW, false).await;
    let r = login_plain(&t, "petra", PW, "192.0.2.40").await;
    assert_eq!(r["rdv_proof"], "p1");
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    let api = r["access_token"].as_str().unwrap().to_owned();
    let lookup = |c: String, target: &'static str| {
        let db = t.db.clone();
        async move { crate::rdvproof::signalling_user(&db, &c, target).await.map(|u| u.name) }
    };
    // A proof for the device asked for works once.
    let p = proof_now(&rdv, "111222333");
    assert_eq!(lookup(p.clone(), "111222333").await.as_deref(), Some("petra"));
    assert_eq!(lookup(p.clone(), "111222333").await, None, "replay");
    // Bound to its target: not for another device, not for the list.
    assert_eq!(lookup(proof_now(&rdv, "111222333"), "444555666").await, None);
    assert_eq!(lookup(proof_now(&rdv, crate::rdvproof::LIST_TARGET), crate::rdvproof::LIST_TARGET).await.as_deref(), Some("petra"));
    // An api token cannot make a proof (only rdv rows are candidates).
    assert_eq!(lookup(proof_now(&api, "111222333"), "111222333").await, None);
    // Raw rdv token: accepted until FAST_RDV_RAW=N.
    assert_eq!(lookup(rdv.clone(), "111222333").await.as_deref(), Some("petra"));
    e.set("FAST_RDV_RAW", "N");
    assert_eq!(lookup(rdv.clone(), "111222333").await, None);
    assert_eq!(lookup(proof_now(&rdv, "111222333"), "111222333").await.as_deref(), Some("petra"));
    // Disabling the account revokes proofs too (D03).
    t.db.set_user_status("petra", 0).await.unwrap();
    assert_eq!(lookup(proof_now(&rdv, "111222333"), "111222333").await, None);
}
