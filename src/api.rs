//! LOCAL FORK: the HTTP API the client's login dialog and address book expect.
//!
//! The client talks to `api-server`, which it derives as
//! `<rendezvous host>:<port - 2>` = **21114** when unset. Serving that port here
//! means an existing client finds this automatically, with no extra
//! configuration -- and it is the same port whose absence used to produce a
//! failed heartbeat every 18 seconds.
//!
//! Only the endpoints the open-source client actually needs are implemented.
//! Anything else 404s, which is not a gap: `AbModel` probes
//! `/api/ab/personal` and falls back to "legacy mode" on 404, where the whole
//! address book is one JSON document behind `GET/POST /api/ab`. Upstream added
//! that fallback for older servers; we are deliberately on that path.
//!
//! `axum` was already in Cargo.toml but unreferenced, so this adds no dependency.
//!
//! # Transport
//!
//! 1.8.0 (D01): served twice -- plain HTTP on `<port-2>` (scope limited by
//! `FAST_PLAIN_API`) and HTTPS on `FAST_TLS_PORT` (default `<port+4>`), both
//! terminated here; see listener.rs. Password-bearing requests may additionally
//! be sealed to the server key (D02), and `FAST_LOGIN_PLAIN` decides whether an
//! unsealed one is accepted at all.

use crate::account;
use crate::database::{self, Database, TokenKind, User};
use crate::listener::{self, ClientIp};
use crate::ratelimit::Limits;
use crate::switches::{self, LoginPlain};
use axum::{
    extract::{ContentLengthLimit, Extension},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{log, sealed, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::{box_, hash::sha256, sign};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

/// Request body caps (D06). A request without Content-Length is answered 411.
pub const JSON_LIMIT: u64 = 64 * 1024;
pub const AB_LIMIT: u64 = 1024 * 1024;
/// Device-signed endpoints that take the raw body (heartbeat, audit, sysinfo,
/// update report, bind).
pub const DEVICE_LIMIT: u64 = 256 * 1024;

#[derive(Clone)]
pub struct ApiState {
    pub db: Database,
    pub limits: Arc<Limits>,
    /// The server's signing key, converted once into the curve25519 pair sealed
    /// boxes need. `None` when the server runs without a key, in which case the
    /// encrypted path is simply unavailable.
    box_keys: Option<Arc<(box_::PublicKey, box_::SecretKey)>>,
}

impl ApiState {
    pub fn new(db: Database, sk: Option<sign::SecretKey>, limits: Arc<Limits>) -> Self {
        let box_keys = sk.and_then(|sk| match sealed::server_box_sk(&sk) {
            Ok(pair) => Some(Arc::new(pair)),
            Err(e) => {
                log::error!("cannot derive box keys from server key: {e}");
                None
            }
        });
        Self {
            db,
            limits,
            box_keys,
        }
    }

    /// Open a sealed request, returning the plaintext.
    fn unseal(&self, sealed_b64: &str) -> Option<Vec<u8>> {
        let keys = self.box_keys.as_ref()?;
        sealed::open_with(sealed_b64, &keys.0, &keys.1).ok()
    }
}

pub(crate) fn json_err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

pub(crate) fn rate_limited() -> Response {
    json_err(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
}

pub(crate) fn db_error(e: &hbb_common::anyhow::Error) -> Response {
    if database::is_busy(e) {
        json_err(StatusCode::SERVICE_UNAVAILABLE, "server_busy")
    } else {
        log::error!("database error: {e}");
        json_err(StatusCode::INTERNAL_SERVER_ERROR, "Server error")
    }
}

/// The client sends `Authorization: Bearer <token>`.
pub(crate) fn token_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("authorization")?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let t = token.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Bearer authentication for every user endpoint: api tokens only (an rdv
/// token, which travels in plaintext signalling, is never a Bearer -- D19),
/// enabled accounts only (D03), at most `BEARER_PER_MIN` calls per token (D06).
/// A busy database is 503, not 401: a 401 makes the client sign out.
pub(crate) async fn bearer(
    db: &Database,
    limits: &Limits,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<User, Response> {
    let Some(token) = token_from_headers(headers) else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "Not authenticated"));
    };
    // S9: tokens that do not resolve are counted per client IP, and an IP out
    // of budget is refused before the database is asked -- rotating random
    // tokens buys neither fresh buckets nor unlimited lookups.
    let ip_key = ip.to_string();
    if !limits.bearer_fail.has_budget(&ip_key) {
        return Err(rate_limited());
    }
    match db.user_by_token(&token, &[TokenKind::Api]).await {
        Ok(Some(u)) => {
            if !limits.bearer.allow(&database::token_hash(&token)) {
                log::warn!("{} over {} API calls/min", u.name, crate::ratelimit::BEARER_PER_MIN);
                return Err(rate_limited());
            }
            Ok(u)
        }
        Ok(None) => {
            if !limits.bearer_fail.allow(&ip_key) {
                log::warn!("{ip}: too many requests with unknown tokens");
            }
            Err(json_err(StatusCode::UNAUTHORIZED, "Not authenticated"))
        }
        Err(e) => Err(db_error(&e)),
    }
}

/// Unseal `{"sealed": ...}` or apply the plaintext policy. `Err` is the reply.
#[allow(clippy::result_large_err)]
fn open_body(state: &ApiState, ip: IpAddr, body: Value, what: &str) -> Result<(Value, Option<box_::PublicKey>), Response> {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    let Some(sealed_b64) = body["sealed"].as_str() else {
        let allowed = match switches::login_plain() {
            LoginPlain::Yes => true,
            LoginPlain::Loopback => switches::is_loopback(ip),
            LoginPlain::No => false,
        };
        if !allowed {
            log::warn!("{what}: plaintext request from {ip} refused (FAST_LOGIN_PLAIN)");
            return Err(ok(json!({"error": "Encrypted login required"})));
        }
        return Ok((body, None));
    };
    let Some(plain) = state.unseal(sealed_b64) else {
        log::warn!("{what}: could not decrypt sealed payload from {ip}");
        return Err(ok(json!({"error": "Decryption failed"})));
    };
    let Ok(v) = serde_json::from_slice::<Value>(&plain) else {
        return Err(ok(json!({"error": "Malformed payload"})));
    };
    let ts = v["ts"].as_i64().unwrap_or(0);
    if !sealed::timestamp_acceptable(ts) {
        // A sealed box on its own is replayable; the stamp bounds it...
        log::warn!("{what}: stale timestamp {ts} from {ip}");
        return Err(ok(json!({"error": "Stale request"})));
    }
    // ...and the replay cache closes the window inside the stamp's tolerance.
    let key: String = sha256::hash(sealed_b64.as_bytes())
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !state.limits.replay.first_use(&key) {
        log::warn!("{what}: replayed sealed payload from {ip}");
        return Err(ok(json!({"error": "Stale request"})));
    }
    let reply_pk = match v["reply_pk"].as_str().map(sealed::decode_pk) {
        Some(Ok(pk)) => Some(pk),
        Some(Err(_)) => return Err(ok(json!({"error": "Bad reply key"}))),
        None => None,
    };
    Ok((v, reply_pk))
}

/// Shape the client's `UserPayload.fromJson` expects.
fn user_payload(u: &User) -> Value {
    json!({
        "name": u.name,
        "display_name": u.name,
        "email": u.email.clone().unwrap_or_default(),
        "note": "",
        "status": u.status,
        "is_admin": u.is_admin,
        "avatar": "",
    })
}

// -------------------------------------------------------------------- handlers

async fn login(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    let limits = &state.limits;
    if !limits.login.ip_allowed(ip) {
        log::warn!("login: request rate exceeded from {ip}");
        return rate_limited();
    }
    // Encrypted form: {"sealed": "<base64>"} where the plaintext carries the
    // usual fields plus `ts` (anti-replay) and `reply_pk` (where to seal the
    // answer). FastRustDesk 1.8 always sends this; 1.7 and earlier send the
    // plaintext form, which `FAST_LOGIN_PLAIN` can restrict to loopback or
    // refuse once every device runs 1.8.
    let (body, reply_pk) = match open_body(&state, ip, body, "login") {
        Ok(x) => x,
        Err(r) => return r,
    };

    let name = body["username"].as_str().unwrap_or("").trim().to_owned();
    let password = body["password"].as_str().unwrap_or("").to_owned();
    let device_id = body["id"].as_str().unwrap_or("").to_owned();

    if name.is_empty() || password.is_empty() {
        return ok(json!({"error": "Username or password is empty"}));
    }

    if limits.login.locked(&name, ip) {
        if limits.login.should_log(ip).is_some() {
            log::warn!("login locked out for {name} from {ip}");
        }
        return ok(json!({"error": "Too many failed attempts, try again later"}));
    }
    // A name under sustained attack answers slower -- before taking a hash
    // permit, so the waiting does not occupy the hash workers.
    if let Some(d) = limits.login.name_delay(&name) {
        tokio::time::sleep(d).await;
    }

    let outcome = account::authenticate(&state.db, &limits.hash, &name, &password).await;
    let user = match outcome {
        Ok(Some(user)) => {
            // D04: a pre-1.8 deployment may still carry admin/admin. It keeps
            // working from the server itself (so nobody is locked out), never
            // from anywhere else.
            if password == account::DEFAULT_ADMIN_PASSWORD && !switches::is_loopback(ip) {
                log::error!(
                    "login for {name} from {ip} refused: the account still has the default password; \
                     change it on the server with: FastRDServer-utils user passwd {name}"
                );
                None
            } else {
                Some(user)
            }
        }
        Ok(None) => None,
        Err(account::AuthError::Busy) => {
            log::warn!("login: hash workers busy, refusing {name} from {ip}");
            return rate_limited();
        }
        Err(account::AuthError::Db(e)) => return db_error(&e),
    };

    let Some(user) = user else {
        limits.login.note_failure(&name, ip);
        if let Some(folded) = limits.login.should_log(ip) {
            if folded > 0 {
                log::warn!("login failed: {name} from {ip} (+{folded} more from this IP in the last minute)");
            } else {
                log::warn!("login failed: {name} from {ip}");
            }
        }
        // One message for "no such user" and "wrong password" alike, so the
        // response cannot be used to discover which usernames exist.
        return ok(json!({"error": "Wrong username or password"}));
    };
    limits.login.clear(&name, ip);
    match account::issue_tokens(&state.db, &user, &device_id).await {
        Ok(t) => {
            log::info!("login ok: {name} from device {device_id} ({ip})");
            let payload = json!({
                "access_token": t.api,
                // D19: the signalling credential. 1.7 clients ignore it.
                "rdv_token": t.rdv,
                // D19 step 2: this server takes one-time proofs for that token.
                "rdv_proof": "p1",
                // The client treats this literal as "logged in".
                "type": "access_token",
                "user": user_payload(&user),
            });
            // Seal the answer to the caller's one-shot key, so the tokens are
            // no more readable on the wire than the password was.
            match reply_pk {
                Some(pk) => {
                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    ok(json!({"sealed": sealed::seal_to(&bytes, &pk)}))
                }
                None => ok(payload),
            }
        }
        Err(e) => {
            if database::is_busy(&e) {
                return db_error(&e);
            }
            log::error!("issue token failed: {e}");
            ok(json!({"error": "Server error"}))
        }
    }
}

async fn current_user(Extension(state): Extension<ApiState>, ClientIp(ip): ClientIp,
    headers: HeaderMap) -> Response {
    match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => (StatusCode::OK, Json(user_payload(&u))).into_response(),
        Err(r) => r,
    }
}

async fn logout(Extension(state): Extension<ApiState>, headers: HeaderMap) -> Response {
    if let Some(token) = token_from_headers(&headers) {
        // Deletes the presented token and its sibling (api + rdv of one login).
        let _ = state.db.delete_token(&token).await;
    }
    (StatusCode::OK, Json(json!({}))).into_response()
}

/// Address book, legacy shape: the whole book as one JSON document per account.
///
/// The client probes `/api/ab/personal` first and drops into this mode when that
/// 404s, which it does here. Upstream keeps the fallback for older servers; we
/// use it deliberately, because a single document is all a handful of devices
/// needs and it avoids reimplementing the Pro server's multi-book API.
///
/// Reply shape is `{"data": "<json string>"}` -- note `data` is a *string*
/// containing JSON, not nested JSON. An empty book answers `null`, which the
/// client treats as "no entries" rather than an error.
async fn get_ab(Extension(state): Extension<ApiState>, ClientIp(ip): ClientIp,
    headers: HeaderMap) -> Response {
    let user = match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match state.db.get_user_ab(&user.guid).await {
        Ok(Some(ab)) if !ab.is_empty() => (StatusCode::OK, Json(json!({ "data": ab }))).into_response(),
        Ok(_) => (StatusCode::OK, Json(Value::Null)).into_response(),
        Err(e) => {
            log::error!("get_ab failed: {e}");
            (StatusCode::OK, Json(json!({"error": "Server error"}))).into_response()
        }
    }
}

/// Replace the whole book. The client sends the complete document every time, so
/// there is nothing to merge -- and merging would be wrong, since a deletion is
/// expressed only by the entry's absence.
async fn post_ab(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, AB_LIMIT>,
) -> Response {
    let user = match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let data = body["data"].as_str().unwrap_or("");
    match state.db.set_user_ab(&user.guid, data).await {
        Ok(_) => {
            log::info!(
                "address book saved for {} ({} bytes)",
                user.name,
                data.len()
            );
            // Success is an empty body; the client checks for exactly that.
            (StatusCode::OK, Json(Value::Null)).into_response()
        }
        Err(e) => {
            log::error!("set_ab failed: {e}");
            (StatusCode::OK, Json(json!({"error": "Server error"}))).into_response()
        }
    }
}

/// Change one's own password while signed in.
///
/// Distinct from the admin CLI reset: this one requires the current password, so
/// a stolen token alone cannot lock the owner out. Every token is dropped
/// afterwards, including the caller's -- signing back in is the proof the change
/// took effect.
async fn change_password(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    let user = match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    // Same sealed / plaintext rules as login: this carries passwords.
    let (body, _) = match open_body(&state, ip, body, "password") {
        Ok(x) => x,
        Err(r) => return r,
    };

    let old = body["old_password"].as_str().unwrap_or("").to_owned();
    let new = body["new_password"].as_str().unwrap_or("").to_owned();
    if account::check_new_password(&new).is_err() {
        return ok(json!({"error": "New password is too short"}));
    }
    let enc = user.password.clone();
    let gate = &state.limits.hash;
    let verified = match gate.run(move || account::verify_password(&old, &enc)).await {
        Ok(v) => v,
        Err(_) => return rate_limited(),
    };
    if !verified {
        log::warn!(
            "password change refused for {}: wrong current password",
            user.name
        );
        return ok(json!({"error": "Current password is wrong"}));
    }
    let hash = match gate.run(move || account::hash_password(&new)).await {
        Ok(Ok(h)) => h,
        Ok(Err(_)) => return ok(json!({"error": "Server error"})),
        Err(_) => return rate_limited(),
    };
    match state.db.set_user_password(&user.guid, &hash).await {
        Ok(_) => {
            account::on_password_changed(&user.name);
            log::info!(
                "password changed for {}; all sessions signed out",
                user.name
            );
            ok(json!({"ok": true}))
        }
        Err(e) => {
            log::error!("set password failed: {e}");
            ok(json!({"error": "Server error"}))
        }
    }
}

/// No third-party sign-in here. The client expects a list and handles empty.
async fn login_options() -> Json<Value> {
    Json(json!([]))
}

async fn health() -> &'static str {
    "ok"
}

pub fn router(state: ApiState, fast: crate::fast::FastState) -> Router {
    use crate::fast;
    Router::new()
        // LOCAL FORK (1.6.0): device API, see fast.rs.
        .route("/api/fast/caps", get(fast::caps))
        .route("/api/heartbeat", post(fast::heartbeat))
        .route("/api/sysinfo", post(fast::sysinfo))
        .route("/api/sysinfo_ver", post(fast::sysinfo_ver))
        .route("/api/audit/conn", post(fast::audit_conn))
        .route("/api/audit/file", post(fast::audit_file))
        .route("/api/audit/alarm", post(fast::audit_alarm))
        .route("/api/fast/bind", post(fast::bind))
        .route("/api/fast/wake", post(fast::wake))
        .route("/api/fast/wake/:task", get(fast::wake_status))
        .route("/api/fast/audit", get(fast::audit_list))
        .route("/api/fast/disconnect", post(fast::disconnect))
        .route("/api/fast/notify", get(fast::notify_get).post(fast::notify_set))
        .route("/api/fast/notify/test", post(fast::notify_test))
        .route("/api/fast/blacklist", get(fast::blacklist_get).post(fast::blacklist_set))
        .route("/api/fast/update/check", post(crate::fast_update::check))
        .route("/api/fast/update/file/:platform/:build", get(crate::fast_update::file))
        .route("/api/fast/update/report", post(crate::fast_update::report))
        .route("/api/fast/update/device", get(crate::fast_update::device))
        .route("/api/fast/update/push", post(crate::fast_update::push))
        .layer(Extension(fast))
        .route("/api/login", post(login))
        .route("/api/currentUser", post(current_user))
        .route("/api/logout", post(logout))
        .route("/api/login-options", get(login_options))
        .route("/api/ab", get(get_ab).post(post_ab))
        .route("/api/password", post(change_password))
        .route("/api/health", get(health))
        .layer(Extension(state))
        // S1: no chunked bodies, streaming byte cap and read timeout.
        .layer(listener::BodyGuardLayer)
}

/// `API_BIND` (default all interfaces), for both API listeners.
fn api_bind_ip() -> IpAddr {
    let v = crate::common::get_arg("API_BIND");
    match crate::common::parse_bind_address(&v) {
        Ok(Some(ip)) => ip,
        Ok(None) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        Err(e) => {
            log::error!("{e}; API listens on all interfaces");
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    }
}

/// `FAST_TLS_PORT`, default rendezvous port + 4; 0 disables TLS.
pub fn tls_port(rendezvous_port: i32) -> u16 {
    let d = (rendezvous_port + 4).to_string();
    crate::common::get_arg_or("FAST_TLS_PORT", d)
        .trim()
        .parse()
        .unwrap_or((rendezvous_port + 4) as u16)
}

lazy_static::lazy_static! {
    /// SIGUSR1 arrived; the API task refreshes once its state exists (a signal
    /// that comes in during start-up is kept until then).
    pub static ref REFRESH: tokio::sync::Notify = tokio::sync::Notify::new();
}

/// SIGHUP: reload the TLS certificate (`systemctl reload`). SIGUSR1: the CLI
/// changed accounts, bindings or releases -- refresh the in-memory copies now
/// instead of within the minute (D03). Installing these also stops SIGHUP and
/// SIGUSR1 from terminating the process, their default action, so this runs
/// first thing at start-up, before the database is opened; the actions are
/// queued (`Notify` keeps a permit) until the listeners exist. Idempotent.
#[cfg(unix)]
pub fn install_signal_handlers() {
    use std::sync::Once;
    use tokio::signal::unix::{signal, SignalKind};
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        match signal(SignalKind::hangup()) {
            Ok(mut s) => {
                tokio::spawn(async move {
                    while s.recv().await.is_some() {
                        log::info!("SIGHUP: reloading TLS certificate");
                        listener::RELOAD.notify_one();
                    }
                });
            }
            Err(e) => log::error!("cannot install SIGHUP handler: {e}"),
        }
        match signal(SignalKind::user_defined1()) {
            Ok(mut s) => {
                tokio::spawn(async move {
                    while s.recv().await.is_some() {
                        log::info!("SIGUSR1: refreshing accounts, bindings and release caches");
                        REFRESH.notify_one();
                    }
                });
            }
            Err(e) => log::error!("cannot install SIGUSR1 handler: {e}"),
        }
    });
}

#[cfg(not(unix))]
pub fn install_signal_handlers() {}

fn spawn_refresher(fast: crate::fast::FastState) {
    tokio::spawn(async move {
        loop {
            REFRESH.notified().await;
            crate::fast::refresh_now(&fast).await;
        }
    });
}

/// The PID of the running service, for `FastRDServer-utils` (SIGUSR1). Written
/// in the working directory (the data directory).
fn write_pidfile() {
    let pid = std::process::id().to_string();
    if let Err(e) = std::fs::write(crate::common::PID_FILE, pid) {
        log::warn!("cannot write {}: {e}", crate::common::PID_FILE);
    }
}

/// Start the API servers. Failure is logged and swallowed: the rendezvous service
/// must keep running even if a port is taken, since remote control does not
/// depend on it.
pub(crate) async fn serve(
    db: Database,
    pm: crate::peer::PeerMap,
    rendezvous_port: i32,
    sk: Option<sign::SecretKey>,
) {
    let limits = Arc::new(Limits::default());
    let fast = crate::fast::FastState::new(db.clone(), pm, sk.clone(), limits.clone()).await;
    install_signal_handlers();
    spawn_refresher(fast.clone());
    write_pidfile();
    crate::fast::spawn_maintenance(fast.clone());
    match account::default_password_admins(&db).await {
        Ok(names) if !names.is_empty() => log::error!(
            "admin account(s) {:?} still use the default password; it is accepted from \
             loopback only. Change it: FastRDServer-utils user passwd <name>",
            names
        ),
        Ok(_) => {}
        Err(e) => log::warn!("default password check failed: {e}"),
    }
    let state = ApiState::new(db, sk, limits);
    let ip = api_bind_ip();
    let mut tasks = Vec::new();

    let plain_port = (rendezvous_port - 2) as u16;
    match switches::plain_api() {
        switches::PlainApi::Off => log::info!("plain-HTTP API disabled (FAST_PLAIN_API=off)"),
        mode => {
            let app = router(state.clone(), fast.with_scheme("http"))
                .layer(listener::PlainScopeLayer::new(mode));
            let addr = SocketAddr::new(ip, plain_port);
            log::info!("API server listening on {addr} (plain, FAST_PLAIN_API={mode:?})");
            tasks.push(tokio::spawn(async move {
                if let Err(e) = listener::serve_plain(addr, app, None).await {
                    log::error!("API server stopped: {e}");
                }
            }));
        }
    }

    let tport = tls_port(rendezvous_port);
    if tport == 0 {
        log::info!("HTTPS API disabled (FAST_TLS_PORT=0)");
    } else {
        listener::TLS_PORT.store(tport, std::sync::atomic::Ordering::Relaxed);
        let cert = std::path::PathBuf::from(crate::common::get_arg_or(
            "FAST_TLS_CERT",
            listener::DEFAULT_TLS_CERT.to_owned(),
        ));
        let key = std::path::PathBuf::from(crate::common::get_arg_or(
            "FAST_TLS_KEY",
            listener::DEFAULT_TLS_KEY.to_owned(),
        ));
        crate::fast::spawn_cert_check(fast.clone(), cert.clone());
        let app = router(state, fast.with_scheme("https"));
        let addr = SocketAddr::new(ip, tport);
        tasks.push(tokio::spawn(listener::run_tls(addr, app, cert, key)));
    }
    for t in tasks {
        let _ = t.await;
    }
}
