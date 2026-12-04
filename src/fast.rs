//! LOCAL FORK (FastRustDesk 1.6.0): the device API.
//!
//! Everything here rides the account API: plain HTTP on `<port>-2` and, from
//! 1.8.0, HTTPS on `FAST_TLS_PORT` (see listener.rs):
//!
//! * **Device endpoints** (`/api/heartbeat`, `/api/sysinfo`, `/api/audit/*`) are the
//!   ones the upstream client already calls. Requests carry an ed25519 signature
//!   made with the device's own key (the one it registered through `RegisterPk`),
//!   verified against `peer.pk`. Heartbeat answers are signed with the server key,
//!   which the client already holds as its `key` option -- that is what lets a
//!   heartbeat answer carry commands (disconnect, wake, blacklist) over plain HTTP
//!   without a man in the middle being able to forge them.
//! * **User endpoints** (`/api/fast/*`) use the same bearer token as `/api/ab` and
//!   only ever touch devices bound to the caller's account.
//!
//! Design: FastRustDesk-DESIGN-v1.6.md (internal), sections 2, 3 and 5.
//!
//! New tables are created with runtime queries rather than `sqlx::query!`, so the
//! compile-time database (repo-root `db_v2.sqlite3`) does not need them.
//!
//! 1.8.0: device binding moves onto the signed heartbeat and `/api/fast/bind`
//! (D12); signed answers bind to the request's nonce when it sends one (FRD2R,
//! D13); queued commands survive a restart (`fast_pending`, D10); caps is signed.

use crate::api::{bearer, DEVICE_LIMIT, JSON_LIMIT};
use crate::listener::ClientIp;
use crate::database::{Database, TokenKind, TokenLookup, User};
use crate::peer::PeerMap;
use crate::ratelimit::Limits;
use axum::{
    body::Bytes,
    extract::{ContentLengthLimit, Extension, Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{log, tokio};
use ipnetwork::IpNetwork;
use serde_json::{json, Value};
use sodiumoxide::crypto::{hash::sha256, sign};
use sqlx::Row;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    ops::DerefMut,
    str::FromStr,
    sync::{Arc, RwLock as StdRwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Same freshness window the rendezvous server uses for "online".
const REG_TIMEOUT_MS: i64 = 30_000;
/// Accepted clock skew for signed device requests.
const MAX_SKEW_SECS: i64 = 300;
/// Pending commands not picked up within this time are dropped.
const PENDING_TTL: Duration = Duration::from_secs(120);
/// A wake task is reported as timed out after this long.
const WAKE_TIMEOUT_SECS: i64 = 180;
/// Same device, same event kind (and, for logins, same controller): one
/// notification per window.
const NOTIFY_MERGE: Duration = Duration::from_secs(10);
/// 3: FastRDServer 1.7.0 adds release distribution (`update` feature).
/// 4: 1.8.0 -- signed caps, FRD2R (`sig2`), device-signed binding (`bind`),
/// rdv tokens (`rdv`), HTTPS listener (`tls`).
pub const API_LEVEL: i64 = 4;

// ------------------------------------------------------------------ state

pub const CMD_DISCONNECT: &str = "disconnect";
pub const CMD_WAKE: &str = "wake";
pub const CMD_UPDATE: &str = "update";

/// Queue a command for the device's next heartbeat. Persisted (`fast_pending`),
/// so a restart between queueing and pickup no longer loses it. `replace`
/// drops earlier commands of the same kind first (one outstanding update push
/// per device is enough).
pub(crate) async fn queue_cmd(
    state: &FastState,
    id: &str,
    kind: &str,
    payload: &Value,
    replace: bool,
) -> hbb_common::ResultType<()> {
    let exp = now_secs() + PENDING_TTL.as_secs() as i64;
    let (id2, kind2, body) = (id.to_owned(), kind.to_owned(), payload.to_string());
    state
        .db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                if replace {
                    sqlx::query("delete from fast_pending where device_id=? and kind=?")
                        .bind(&id2)
                        .bind(&kind2)
                        .execute(c.deref_mut())
                        .await?;
                }
                sqlx::query(
                    "insert into fast_pending(device_id, kind, payload, expires_at) values(?,?,?,?)",
                )
                .bind(&id2)
                .bind(&kind2)
                .bind(&body)
                .bind(exp)
                .execute(c.deref_mut())
                .await?;
                Ok::<_, sqlx::Error>(())
            }
            .await;
            tx_end(&mut c, r).await
        })
        .await?;
    state.has_pending.lock().await.insert(id.to_owned());
    Ok(())
}

async fn tx_end<T>(
    c: &mut crate::database::DbConn,
    r: Result<T, sqlx::Error>,
) -> hbb_common::ResultType<T> {
    match r {
        Ok(v) => {
            sqlx::query("commit").execute(c.deref_mut()).await?;
            Ok(v)
        }
        Err(e) => {
            let _ = sqlx::query("rollback").execute(c.deref_mut()).await;
            Err(e.into())
        }
    }
}

/// Take (select + delete, one transaction) the live commands for a device.
/// Only devices in the in-memory `has_pending` set touch the table, so an idle
/// heartbeat costs no query.
async fn take_cmds(state: &FastState, id: &str) -> Vec<(String, Value)> {
    if !state.has_pending.lock().await.contains(id) {
        return Vec::new();
    }
    let id2 = id.to_owned();
    let now = now_secs();
    let r = state
        .db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let rows = sqlx::query(
                    "select kind, payload from fast_pending where device_id=? and expires_at>? order by id",
                )
                .bind(&id2)
                .bind(now)
                .fetch_all(c.deref_mut())
                .await?;
                sqlx::query("delete from fast_pending where device_id=?")
                    .bind(&id2)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, sqlx::Error>(
                    rows.iter()
                        .map(|r| {
                            let k: String = r.try_get(0).unwrap_or_default();
                            let p: String = r.try_get(1).unwrap_or_default();
                            (k, serde_json::from_str(&p).unwrap_or(Value::Null))
                        })
                        .collect::<Vec<_>>(),
                )
            }
            .await;
            tx_end(&mut c, r).await
        })
        .await;
    match r {
        Ok(v) => {
            state.has_pending.lock().await.remove(id);
            v
        }
        Err(e) => {
            log::error!("fast: reading queued commands for {id} failed: {e}");
            Vec::new()
        }
    }
}

/// Queue an update command for the device's next heartbeat (1.7.0).
pub(crate) async fn queue_update(state: &FastState, id: &str, cmd: Value) -> hbb_common::ResultType<()> {
    queue_cmd(state, id, CMD_UPDATE, &cmd, true).await
}

#[derive(Clone)]
pub struct FastState {
    pub db: Database,
    pm: PeerMap,
    sk: Option<sign::SecretKey>,
    pub(crate) limits: Arc<Limits>,
    /// "http" or "https": which listener this copy serves (API inventory, D01).
    pub(crate) scheme: &'static str,
    /// Devices that may have rows in `fast_pending`.
    has_pending: Arc<tokio::sync::Mutex<HashSet<String>>>,
    notified: Arc<tokio::sync::Mutex<HashMap<String, Instant>>>,
    sysinfo_asked: Arc<tokio::sync::Mutex<HashSet<String>>>,
}

impl FastState {
    pub(crate) async fn new(
        db: Database,
        pm: PeerMap,
        sk: Option<sign::SecretKey>,
        limits: Arc<Limits>,
    ) -> Self {
        let pending: HashSet<String> = db
            .with_conn(|mut c| async move {
                Ok(sqlx::query("select distinct device_id from fast_pending where expires_at>?")
                    .bind(now_secs())
                    .fetch_all(c.deref_mut())
                    .await?
                    .iter()
                    .filter_map(|r| r.try_get::<String, _>(0).ok())
                    .collect())
            })
            .await
            .unwrap_or_default();
        Self {
            db,
            pm,
            sk,
            limits,
            scheme: "http",
            has_pending: Arc::new(tokio::sync::Mutex::new(pending)),
            notified: Default::default(),
            sysinfo_asked: Default::default(),
        }
    }

    pub(crate) fn with_scheme(&self, scheme: &'static str) -> Self {
        let mut s = self.clone();
        s.scheme = scheme;
        s
    }
}

/// Kill switch: `FAST_HEARTBEAT=N` stops advertising the command channel, and the
/// client falls back to 1.5.0 behaviour (design 14).
fn heartbeat_enabled() -> bool {
    crate::common::get_arg_or("FAST_HEARTBEAT", "Y".to_owned()).to_uppercase() != "N"
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

// ------------------------------------------------------------------ schema

/// Idempotent; runs at startup. Only adds, never changes existing objects, so an
/// older server binary keeps working on a migrated database.
pub async fn migrate(db: &Database) -> hbb_common::ResultType<()> {
    let stmts = [
        "create table if not exists audit_conn (
            id integer primary key autoincrement,
            device_id varchar(100) not null, conn_id integer, session_id text,
            action varchar(16) not null, peer_id varchar(100), peer_name text, ip varchar(64),
            conn_type integer, primary_auth integer, two_factor integer, same_account boolean,
            extra text, nonce varchar(64) not null,
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_audit_conn_nonce on audit_conn(nonce)",
        "create index if not exists idx_audit_conn_dev on audit_conn(device_id, created_at)",
        "create table if not exists audit_file (
            id integer primary key autoincrement,
            device_id varchar(100) not null, conn_id integer, peer_id varchar(100),
            typ integer, path text, is_file boolean, info text, nonce varchar(64) not null,
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_audit_file_nonce on audit_file(nonce)",
        "create index if not exists idx_audit_file_dev on audit_file(device_id, created_at)",
        "create table if not exists audit_alarm (
            id integer primary key autoincrement,
            device_id varchar(100) not null, conn_id integer, typ integer, info text,
            nonce varchar(64) not null,
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_audit_alarm_nonce on audit_alarm(nonce)",
        "create index if not exists idx_audit_alarm_dev on audit_alarm(device_id, created_at)",
        "create table if not exists wake_task (
            task varchar(36) primary key not null, user_guid blob not null,
            target_id varchar(100) not null, proxies text not null, status varchar(16) not null,
            detail text, created_at datetime not null default(current_timestamp), done_at datetime)",
    ];
    let mut conn = db.conn().await?;
    for s in stmts {
        sqlx::query(s).execute(conn.deref_mut()).await?;
    }
    // ALTER TABLE has no IF NOT EXISTS in SQLite: ignore "duplicate column".
    for s in [
        "alter table user add column notify text",
        "alter table user add column blacklist text",
    ] {
        if let Err(e) = sqlx::query(s).execute(conn.deref_mut()).await {
            if !e.to_string().contains("duplicate column") {
                return Err(e.into());
            }
        }
    }
    // Release tables (1.7.0). The pool may hold a single connection: release ours
    // first, or this waits for itself forever.
    drop(conn);
    crate::fast_update::migrate(db).await?;
    Ok(())
}

/// Hourly: purge old records (`AUDIT_RETENTION_DAYS`, default 180), expired
/// tokens (D03) and stale queued commands. Every minute: the device -> account
/// map. Every 10 minutes: rate-limit tables (D06).
pub fn spawn_maintenance(state: FastState) {
    let db2 = state.db.clone();
    let limits = state.limits.clone();
    tokio::spawn(async move {
        loop {
            let days: i64 = crate::common::get_arg_or("AUDIT_RETENTION_DAYS", "180".to_owned())
                .parse()
                .unwrap_or(180)
                .max(1);
            match purge(&state.db, days).await {
                Ok(n) if n > 0 => log::info!("fast: purged {n} audit rows older than {days} days"),
                Ok(_) => {}
                Err(e) => log::error!("fast: purge failed: {e}"),
            }
            match state.db.purge_expired_tokens().await {
                Ok(n) if n > 0 => log::info!("fast: purged {n} expired tokens"),
                Ok(_) => {}
                Err(e) => log::error!("fast: token purge failed: {e}"),
            }
            refresh_device_users(&state.db).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    // The device -> account map feeds the punch-hole IP blacklist; keep it fresher
    // than the hourly purge.
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            refresh_device_users(&db2).await;
        }
    });
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            limits.prune();
        }
    });
}

/// SIGUSR1 from the CLI: account, binding or release changes take effect now.
pub(crate) async fn refresh_now(state: &FastState) {
    refresh_device_users(&state.db).await;
    crate::fast_update::clear_caches();
}

/// Set a device's account and refresh the in-memory map the punch-hole
/// blacklist reads, so a new binding applies immediately.
pub(crate) async fn apply_binding(
    db: &Database,
    id: &str,
    owner: Option<&[u8]>,
) -> hbb_common::ResultType<()> {
    db.set_peer_user(id, owner).await?;
    refresh_device_users(db).await;
    Ok(())
}

/// The pre-1.8 binding path: `RegisterPk.account_token` (plain UDP, unsigned).
/// Off with `FAST_LEGACY_BIND=N` (D12). Three cases, and the empty one is the
/// reason this is not a one-liner:
///
///   * no token -> leave the binding alone. An earlier version wrote None here,
///     which meant every registration from a signed-out device silently wiped
///     whatever `FastRDServer-utils user bind` had assigned.
///   * valid token (rdv, or api while `FAST_RDV_ONLY=N`) -> bind to that user.
///   * expired -> leave it (1.8.0): the device was signed in and has not
///     refreshed.
///   * unknown, revoked, account disabled -> clear. The device is claiming an
///     identity it cannot prove.
pub(crate) async fn legacy_register_binding(db: &Database, id: &str, token: &str) {
    if token.is_empty() || !crate::switches::legacy_bind() {
        return;
    }
    let owner = match db
        .lookup_token(token, crate::switches::signalling_kinds())
        .await
    {
        Ok(TokenLookup::Valid(u)) => Some(u.guid),
        Ok(TokenLookup::Expired) => return,
        Ok(TokenLookup::Invalid) => {
            log::warn!("{id} registered with an unusable account token; clearing its binding");
            None
        }
        Err(e) => {
            log::warn!("binding of {id} skipped: {e}");
            return;
        }
    };
    let current = db.get_peer(id).await.ok().flatten().and_then(|p| p.user);
    if current == owner {
        return;
    }
    if let Err(e) = apply_binding(db, id, owner.as_deref()).await {
        log::error!("set_peer_user failed: {e}");
    }
}

/// Daily: alarm `tls_expiring` (typ 2001, device "") when the certificate has
/// fewer than `CERT_WARN_DAYS` left, pushed to every enabled admin's channels.
/// Let's Encrypt no longer mails expiry reminders, and nobody runs doctor daily.
pub(crate) fn spawn_cert_check(state: FastState, cert: std::path::PathBuf) {
    tokio::spawn(async move {
        // Give the listener a moment; the first check runs a minute after start.
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            if cert.exists() {
                match crate::listener::cert_days_left(&cert) {
                    Ok(days) if days < crate::listener::CERT_WARN_DAYS => {
                        log::error!("TLS certificate {} expires in {days} days", cert.display());
                        record_tls_expiring(&state, days).await;
                    }
                    Ok(days) => log::info!("TLS certificate valid for {days} more days"),
                    Err(e) => log::warn!("TLS certificate expiry check: {e}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(86400)).await;
        }
    });
}

pub const ALARM_TLS_EXPIRING: i64 = 2001;

pub(crate) async fn record_tls_expiring(state: &FastState, days_left: i64) {
    let info = json!({ "days_left": days_left }).to_string();
    // One row per day at most: the nonce is the date.
    let nonce = format!("tls_expiring:{}", chrono::Utc::now().format("%Y-%m-%d"));
    let info2 = info.clone();
    let fresh = state
        .db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "insert or ignore into audit_alarm(device_id, conn_id, typ, info, nonce) values('', NULL, ?, ?, ?)",
            )
            .bind(ALARM_TLS_EXPIRING)
            .bind(&info2)
            .bind(&nonce)
            .execute(c.deref_mut())
            .await?
            .rows_affected()
                == 1)
        })
        .await
        .unwrap_or(false);
    if !fresh {
        return;
    }
    let admins: Vec<User> = state
        .db
        .list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.is_admin && u.status == 1)
        .collect();
    for a in admins {
        let cfg = load_notify(&state.db, &a.guid).await;
        if !notify_on(&cfg, "on_alarm") {
            continue;
        }
        let text = format!("【FastRustDesk】服务器 TLS 证书将在 {days_left} 天后到期，请续签");
        deliver(
            state,
            &a.guid,
            format!("server|alarm{ALARM_TLS_EXPIRING}|{}", a.name),
            "on_alarm",
            text,
            json!({"typ": ALARM_TLS_EXPIRING, "info": {"days_left": days_left}}),
        )
        .await;
    }
}

pub async fn purge(db: &Database, days: i64) -> hbb_common::ResultType<u64> {
    let cut = format!("-{days} days");
    let now = now_secs();
    db.with_conn(|mut c| async move {
        let mut n = 0;
        for t in ["audit_conn", "audit_file", "audit_alarm"] {
            n += sqlx::query(&format!(
                "delete from {t} where created_at < datetime('now', ?)"
            ))
            .bind(&cut)
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        }
        n += sqlx::query("delete from wake_task where created_at < datetime('now', '-30 days')")
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        // Not counted: queued commands nobody picked up are not records.
        sqlx::query("delete from fast_pending where expires_at <= ?")
            .bind(now)
            .execute(c.deref_mut())
            .await?;
        Ok(n)
    })
    .await
}

// ------------------------------------------------------------------ signatures

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn request_message(method: &str, path: &str, ts: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "FRD1Q\n{}\n{}\n{}\n{}",
        method,
        path,
        ts,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

pub fn response_message(path: &str, ts: &str, body: &[u8]) -> Vec<u8> {
    format!("FRD1R\n{}\n{}\n{}", path, ts, hex(&sha256::hash(body).0)).into_bytes()
}

/// 1.8.0 (D13): the answer to a request that sent `X-Fast-Nonce` is bound to
/// that request -- device id and nonce are signed with it, so an answer cannot
/// be replayed to another device or to a later request.
pub fn response_message_v2(path: &str, ts: &str, device_id: &str, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "FRD2R\n{}\n{}\n{}\n{}\n{}",
        path,
        ts,
        device_id,
        nonce,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// `X-Fast-Nonce`: exactly 32 lowercase hex characters (16 random bytes).
pub fn valid_nonce(n: &str) -> bool {
    n.len() == 32 && n.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn header<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// A device whose request signature checked out.
pub(crate) struct Device {
    pub(crate) id: String,
    user: Option<Vec<u8>>,
    info: Value,
    /// The request's valid `X-Fast-Nonce`, if any (FRD2R answer).
    pub(crate) nonce: Option<String>,
}

fn verify_sig(pk: &[u8], sig_b64: &str, msg: &[u8]) -> bool {
    let Some(pk) = sign::PublicKey::from_slice(pk) else {
        return false;
    };
    let Ok(sig) = base64::decode(sig_b64) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, msg, &pk)
}

pub(crate) async fn verify_device(
    state: &FastState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Device, (StatusCode, &'static str)> {
    let id = header(headers, "x-fast-id");
    let ts = header(headers, "x-fast-ts");
    let sig = header(headers, "x-fast-sig");
    if id.is_empty() || ts.is_empty() || sig.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "unsigned"));
    }
    let Ok(t) = ts.parse::<i64>() else {
        return Err((StatusCode::UNAUTHORIZED, "bad ts"));
    };
    if (now_secs() - t).abs() > MAX_SKEW_SECS {
        return Err((StatusCode::UNAUTHORIZED, "stale"));
    }
    let row = match state.db.get_peer(id).await {
        Ok(Some(r)) => r,
        Ok(None) => return Err((StatusCode::UNAUTHORIZED, "unknown device")),
        Err(e) if crate::database::is_busy(&e) => {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "server_busy"))
        }
        Err(_) => return Err((StatusCode::UNAUTHORIZED, "unknown device")),
    };
    if !verify_sig(&row.pk, sig, &request_message(method, path, ts, body)) {
        log::warn!("fast: bad signature from device {id} on {path}");
        return Err((StatusCode::UNAUTHORIZED, "bad signature"));
    }
    // D06: per device, after verification -- a forged id cannot spend someone
    // else's budget.
    if !state.limits.device.allow(&row.id) {
        log::warn!("fast: device {id} over {} signed requests/min ({path})", crate::ratelimit::DEVICE_PER_MIN);
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    note_api_origin(state, &row.id, header(headers, "host")).await;
    let nonce = Some(header(headers, "x-fast-nonce"))
        .filter(|n| valid_nonce(n))
        .map(|n| n.to_owned());
    Ok(Device {
        id: row.id,
        user: row.user,
        info: serde_json::from_str(&row.info).unwrap_or(json!({})),
        nonce,
    })
}

lazy_static::lazy_static! {
    /// Last (scheme, Host) recorded per device, so only changes are written.
    static ref API_ORIGIN: std::sync::Mutex<HashMap<String, (String, String)>> = Default::default();
}

/// D01 inventory: which scheme and Host each device uses for the API, so
/// `doctor devices` can say which devices still talk plain HTTP or use an IP.
async fn note_api_origin(state: &FastState, id: &str, host: &str) {
    let host: String = host.chars().take(255).collect();
    let cur = (state.scheme.to_owned(), host.clone());
    {
        let mut m = API_ORIGIN.lock().unwrap_or_else(|e| e.into_inner());
        if m.get(id) == Some(&cur) {
            return;
        }
        m.insert(id.to_owned(), cur);
    }
    let (id2, scheme) = (id.to_owned(), state.scheme);
    let r = state
        .db
        .with_conn(|mut c| async move {
            sqlx::query(
                "insert into fast_update_status(device_id, scheme, host, api_at) values(?,?,?,current_timestamp)
                 on conflict(device_id) do update set scheme=excluded.scheme, host=excluded.host, api_at=excluded.api_at",
            )
            .bind(&id2)
            .bind(scheme)
            .bind(&host)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::warn!("fast: recording API origin of {id} failed: {e}");
        API_ORIGIN.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }
}

/// Body plus `X-Fast-Ts` / `X-Fast-Sig`. Unsigned when the server runs keyless,
/// in which case the client ignores any commands in it. With a device that sent
/// a valid nonce the signature is FRD2R and `X-Fast-Sig-V: 2` is set; without
/// one it is FRD1R, which is what 1.7 clients verify.
pub(crate) fn signed(state: &FastState, path: &str, body: String, dev: Option<&Device>) -> Response {
    let mut resp = (StatusCode::OK, body.clone()).into_response();
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    if let Some(sk) = &state.sk {
        let ts = now_secs().to_string();
        let v2 = dev.and_then(|d| d.nonce.as_deref().map(|n| (d.id.as_str(), n)));
        let msg = match v2 {
            Some((id, nonce)) => response_message_v2(path, &ts, id, nonce, body.as_bytes()),
            None => response_message(path, &ts, body.as_bytes()),
        };
        let sig = sign::sign_detached(&msg, sk);
        if let (Ok(t), Ok(s)) = (
            HeaderValue::from_str(&ts),
            HeaderValue::from_str(&base64::encode(sig.to_bytes())),
        ) {
            resp.headers_mut().insert("x-fast-ts", t);
            resp.headers_mut().insert("x-fast-sig", s);
            if v2.is_some() {
                resp.headers_mut()
                    .insert("x-fast-sig-v", HeaderValue::from_static("2"));
            }
        }
    }
    resp
}

pub(crate) fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

/// Bearer user for the `/api/fast/*` user endpoints (see `api::bearer`).
pub(crate) async fn user_from(state: &FastState, headers: &HeaderMap, ip: IpAddr) -> Result<User, Response> {
    bearer(&state.db, &state.limits, headers, ip).await
}

/// The device row, if the caller may act on it (bound to them, or they are admin).
pub(crate) async fn owned_peer(state: &FastState, user: &User, id: &str) -> Option<crate::database::Peer> {
    let p = state.db.get_peer(id).await.ok().flatten()?;
    if user.is_admin || p.user.as_deref() == Some(user.guid.as_slice()) {
        Some(p)
    } else {
        None
    }
}

fn is_online(last: Option<Instant>) -> bool {
    last.map(|t| (t.elapsed().as_millis() as i64) < REG_TIMEOUT_MS)
        .unwrap_or(false)
}

pub(crate) async fn online(state: &FastState, id: &str) -> bool {
    match state.pm.get_in_memory(id).await {
        Some(p) => is_online(Some(p.read().await.last_reg_time)),
        None => false,
    }
}

/// 1.9.3: the most readable name the device row has: the name the device set
/// for itself, else its hostname, else empty.
pub(crate) fn display_name(info: &Value) -> String {
    for k in ["name", "hostname"] {
        if let Some(s) = info[k].as_str() {
            if !s.is_empty() {
                return s.to_owned();
            }
        }
    }
    String::new()
}

/// 1.9.3: a device name as stored and shown: control characters dropped,
/// surrounding whitespace trimmed, at most [`DEVICE_NAME_MAX`] characters. The
/// value comes from a signed request, but it is still shown to other users.
pub(crate) const DEVICE_NAME_MAX: usize = 32;
pub(crate) fn clean_device_name(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    s.trim().chars().take(DEVICE_NAME_MAX).collect::<String>().trim().to_owned()
}

fn device_label(id: &str, info: &Value) -> String {
    let n = display_name(info);
    if n.is_empty() {
        id.to_owned()
    } else {
        format!("{n}（{id}）")
    }
}

// ------------------------------------------------------------------ caps

/// Signed with FRD1R (D13): a 1.8 client accepts caps only with a valid
/// signature from the configured server key, so a man in the middle cannot
/// strip features to force a downgrade.
pub async fn caps(Extension(state): Extension<FastState>, uri: Uri) -> Response {
    let mut f = vec!["audit", "wake", "notify", "blacklist", "sig2", "bind", "rdv", "p1"];
    if heartbeat_enabled() {
        f.push("heartbeat");
    }
    if crate::fast_update::enabled() {
        f.push("update");
    }
    let tls_port = crate::listener::TLS_PORT.load(std::sync::atomic::Ordering::Relaxed);
    if tls_port != 0 {
        f.push("tls");
    }
    let body = json!({
        "server": "FastRDServer",
        "version": crate::version::VERSION,
        "api": API_LEVEL,
        "features": f,
        "tls_port": tls_port,
    });
    signed(&state, uri.path(), body.to_string(), None)
}

// ------------------------------------------------------------------ sysinfo

/// Locally administered MACs (second-lowest bit of the first octet) are virtual
/// adapters, VPN taps and randomised Wi-Fi addresses -- useless for WOL (P0 ④).
pub fn usable_mac(mac: &str) -> bool {
    let hexs: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hexs.len() != 12 || hexs.chars().all(|c| c == '0') {
        return false;
    }
    u8::from_str_radix(&hexs[0..2], 16)
        .map(|b| b & 0x02 == 0)
        .unwrap_or(false)
}

pub async fn sysinfo(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nics: Vec<Value> = v["nics"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|n| usable_mac(n["mac"].as_str().unwrap_or("")))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let caps = v["fast_caps"].clone();
    let wol_hint = v["wol_hint"].clone();
    let name = v["fast_name"].as_str().map(clean_device_name);
    if let Err(e) = state
        .pm
        .set_fast_info(&dev.id, nics, now_secs(), wol_hint, caps, name)
        .await
    {
        log::error!("fast: store sysinfo for {} failed: {e}", dev.id);
    }
    state.sysinfo_asked.lock().await.remove(&dev.id);
    // The upstream client expects exactly this literal.
    (StatusCode::OK, "SYSINFO_UPDATED").into_response()
}

/// The upstream client asks this (with an empty body, so no device identity)
/// before re-uploading unchanged sysinfo. A constant keeps its skip logic working;
/// the heartbeat's `sysinfo: true` forces a re-upload when we lack the data.
pub async fn sysinfo_ver() -> &'static str {
    ""
}

// ------------------------------------------------------------------ heartbeat

pub async fn heartbeat(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    if !heartbeat_enabled() {
        return err(StatusCode::NOT_FOUND, "disabled");
    }
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));

    // Results of wake commands this device ran as a proxy.
    if let Some(rs) = v["wake_results"].as_array() {
        for r in rs {
            let task = r["task"].as_str().unwrap_or("");
            let sent = r["sent"].as_i64().unwrap_or(0);
            let e = r["error"].as_str().unwrap_or("");
            let (status, detail) = if sent > 0 {
                ("sent", json!({"by": dev.id, "sent": sent}).to_string())
            } else {
                ("failed", json!({"by": dev.id, "error": e}).to_string())
            };
            let _ = set_wake_status(&state.db, task, status, &detail, status == "sent").await;
            log::info!("fast: wake {task} via {}: {status} {detail}", dev.id);
        }
    }

    // D12: binding rides the signed heartbeat (1.8 clients send `bind_seq`;
    // contract r2: a pending intent adds `bind_action`).
    if let Some(seq) = v["bind_seq"].as_u64() {
        let action = match v["bind_action"].as_str() {
            None => Some(BindAction::Bind),
            Some("bind") => Some(BindAction::Bind),
            Some("unbind") => Some(BindAction::Unbind),
            Some(_) => None,
        };
        let token = v["account_token"].as_str().unwrap_or("");
        match action {
            Some(action) if seq_plausible(seq) => {
                match bind_with_seq(&state, &dev, seq, action, token).await {
                    Ok(_) | Err(BindError::Stale) => {}
                    Err(BindError::Db(e)) => {
                        log::warn!("fast: heartbeat binding of {} failed: {e}", dev.id)
                    }
                }
            }
            Some(_) => log::warn!("fast: {} sent an implausible bind_seq {seq}; ignored", dev.id),
            None => log::warn!("fast: {} sent an unknown bind_action; ignored", dev.id),
        }
    }

    let mut out = json!({});
    // r2: always tell the device what the server holds, so it can clear its
    // pending bind intent.
    out["bind_seq_stored"] = json!(stored_seq(&state.db, &dev.id).await);
    // Commands queued for this device.
    let mut disconnect = Vec::new();
    let mut wake = Vec::new();
    for (kind, cmd) in take_cmds(&state, &dev.id).await {
        match kind.as_str() {
            CMD_DISCONNECT => disconnect.push(cmd),
            CMD_WAKE => wake.push(cmd),
            CMD_UPDATE => out["update"] = cmd,
            _ => {}
        }
    }
    if !disconnect.is_empty() {
        out["disconnect"] = json!(disconnect);
    }
    if !wake.is_empty() {
        out["wake"] = json!(wake);
    }
    // Account blacklist, via upstream's strategy mechanism. `modified_at` is the
    // revision the client last applied.
    if let Some(guid) = &dev.user {
        let bl = load_blacklist(&state.db, guid).await;
        let rev = bl["rev"].as_i64().unwrap_or(0);
        out["modified_at"] = json!(rev);
        if v["modified_at"].as_i64().unwrap_or(-1) != rev {
            out["strategy"] = json!({"config_options": {
                "fast-blacklist-ids": join(&bl["ids"]),
                "fast-blacklist-ips": join(&bl["ips"]),
            }});
        }
    }
    // 1.7.0: the client reports its build; tell it when a newer one is published.
    if let Some(hint) = crate::fast_update::on_heartbeat(&state, &dev.id, &v["fast_update"]).await {
        out["update_hint"] = hint;
    }
    // We have never stored this device's NICs: ask once per server run.
    if dev.info["nics_at"].as_i64().unwrap_or(0) == 0 {
        let mut asked = state.sysinfo_asked.lock().await;
        if asked.insert(dev.id.clone()) {
            out["sysinfo"] = json!(true);
        }
    }
    signed(&state, uri.path(), out.to_string(), Some(&dev))
}

// ------------------------------------------------------------------ binding (D12)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindAction {
    Bind,
    Unbind,
}

pub enum BindError {
    /// `seq` not above the stored maximum: a late or replayed request.
    Stale,
    Db(hbb_common::anyhow::Error),
}

/// What a bind request does to the device's account, given the token's state.
/// `None` = leave it; `Some(None)` = clear; `Some(Some(g))` = bind to `g`.
pub fn binding_outcome(action: BindAction, token_empty: bool, lookup: Option<&TokenLookup>) -> Option<Option<Vec<u8>>> {
    match action {
        BindAction::Unbind => Some(None),
        BindAction::Bind if token_empty => None,
        BindAction::Bind => match lookup {
            Some(TokenLookup::Valid(u)) => Some(Some(u.guid.clone())),
            // Expired: the device was signed in and has not refreshed; keeping
            // the binding also keeps a CLI `user bind` intact.
            Some(TokenLookup::Expired) => None,
            Some(TokenLookup::Invalid) | None => Some(None),
        },
    }
}

/// A bind seq may not run ahead of the clock by more than a day (contract r2).
/// Without this one request carrying a huge seq would lock the device out of
/// every later bind.
pub const MAX_SEQ_AHEAD: u64 = 86400;

pub fn seq_plausible(seq: u64) -> bool {
    seq <= (now_secs().max(0) as u64).saturating_add(MAX_SEQ_AHEAD)
}

/// The stored maximum bind seq (0 when none).
pub(crate) async fn stored_seq(db: &Database, id: &str) -> i64 {
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("select bind_seq from fast_update_status where device_id=?")
            .bind(id)
            .fetch_optional(c.deref_mut())
            .await?
            .and_then(|r| r.try_get::<Option<i64>, _>(0).ok().flatten())
            .unwrap_or(0))
    })
    .await
    .unwrap_or(0)
}

/// Raise the device's stored `bind_seq` to `seq` if it is higher; false when
/// it is not (the request is stale). One statement, so two racing requests
/// cannot both win.
async fn advance_seq(db: &Database, id: &str, seq: u64) -> hbb_common::ResultType<bool> {
    // Callers check seq_plausible(); the clamp only keeps the cast lossless.
    let seq = seq.min(i64::MAX as u64) as i64;
    let id = id.to_owned();
    db.with_conn(|mut c| async move {
        sqlx::query("insert or ignore into fast_update_status(device_id) values(?)")
            .bind(&id)
            .execute(c.deref_mut())
            .await?;
        Ok(sqlx::query(
            "update fast_update_status set bind_seq=? where device_id=? and (bind_seq is null or bind_seq < ?)",
        )
        .bind(seq)
        .bind(&id)
        .bind(seq)
        .execute(c.deref_mut())
        .await?
        .rows_affected()
            == 1)
    })
    .await
}

/// Returns whether the device is bound afterwards.
async fn bind_with_seq(
    state: &FastState,
    dev: &Device,
    seq: u64,
    action: BindAction,
    token: &str,
) -> Result<bool, BindError> {
    if !advance_seq(&state.db, &dev.id, seq).await.map_err(BindError::Db)? {
        return Err(BindError::Stale);
    }
    let lookup = if action == BindAction::Bind && !token.is_empty() {
        Some(
            state
                .db
                .lookup_token(token, &[TokenKind::Api])
                .await
                .map_err(BindError::Db)?,
        )
    } else {
        None
    };
    match binding_outcome(action, token.is_empty(), lookup.as_ref()) {
        None => Ok(dev.user.is_some()),
        Some(owner) => {
            if owner != dev.user {
                apply_binding(&state.db, &dev.id, owner.as_deref())
                    .await
                    .map_err(BindError::Db)?;
                log::info!(
                    "fast: {} {} (seq {seq})",
                    dev.id,
                    if owner.is_some() { "bound to an account" } else { "unbound" }
                );
            }
            Ok(owner.is_some())
        }
    }
}

/// `POST /api/fast/bind` (device-signed): `{"account_token", "action": "bind"|"unbind", "seq"}`.
/// Sent by a 1.8 client right after sign-in / sign-out, so grouping follows
/// immediately instead of on the next heartbeat.
pub async fn bind(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let action = match v["action"].as_str() {
        Some("bind") => BindAction::Bind,
        Some("unbind") => BindAction::Unbind,
        _ => return err(StatusCode::BAD_REQUEST, "bad action"),
    };
    let Some(seq) = v["seq"].as_u64().filter(|s| seq_plausible(*s)) else {
        return err(StatusCode::BAD_REQUEST, "bad_seq");
    };
    let token = v["account_token"].as_str().unwrap_or("");
    match bind_with_seq(&state, &dev, seq, action, token).await {
        Ok(bound) => {
            let stored = stored_seq(&state.db, &dev.id).await;
            signed(
                &state,
                uri.path(),
                json!({"ok": true, "bound": bound, "bind_seq_stored": stored}).to_string(),
                Some(&dev),
            )
        }
        Err(BindError::Stale) => {
            let stored = stored_seq(&state.db, &dev.id).await;
            // The current binding, read fresh: a newer intent (e.g. an unbind
            // carried by a heartbeat) may have won the race against this call.
            let bound = matches!(state.db.get_peer(&dev.id).await, Ok(Some(p)) if p.user.is_some());
            let mut r = signed(
                &state,
                uri.path(),
                json!({"error": "stale_seq", "bind_seq_stored": stored, "bound": bound}).to_string(),
                Some(&dev),
            );
            *r.status_mut() = StatusCode::CONFLICT;
            r
        }
        Err(BindError::Db(e)) => crate::api::db_error(&e),
    }
}

fn join(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------------ audit (device)

fn s(v: &Value) -> Option<String> {
    match v {
        Value::String(x) if !x.is_empty() => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub async fn audit_conn(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nonce = s(&v["nonce"]).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    // Upstream sends three shapes: {action:new, ip}, {peer:[id,name], type, ...}
    // on successful auth, and {action:close}.
    let action = match v["action"].as_str() {
        Some(a) if !a.is_empty() => a.to_owned(),
        _ if v["peer"].is_array() => "auth".to_owned(),
        _ => "other".to_owned(),
    };
    let conn_id = v["conn_id"].as_i64();
    let session_id = s(&v["session_id"]);
    let peer_id = s(&v["peer"][0]);
    let peer_name = s(&v["peer"][1]);
    let mut ip = s(&v["ip"]);
    let same_account = v["same_account"].as_bool().unwrap_or(false);
    let mut conn = match state.db.conn().await {
        Ok(c) => c,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "db"),
    };
    if ip.is_none() {
        // The auth and close records carry no IP; take it from this connection's
        // `new` record so the list and the notification can show it.
        ip = sqlx::query(
            "select ip from audit_conn where device_id=? and conn_id=? and action='new' order by id desc limit 1",
        )
        .bind(&dev.id)
        .bind(conn_id)
        .fetch_optional(conn.deref_mut())
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<Option<String>, _>("ip").ok().flatten());
    }
    let r = sqlx::query(
        "insert or ignore into audit_conn(device_id, conn_id, session_id, action, peer_id, peer_name, ip, conn_type, primary_auth, two_factor, same_account, extra, nonce)
         values(?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&dev.id)
    .bind(conn_id)
    .bind(&session_id)
    .bind(&action)
    .bind(&peer_id)
    .bind(&peer_name)
    .bind(&ip)
    .bind(v["type"].as_i64())
    .bind(v["primary_auth"].as_i64())
    .bind(v["two_factor"].as_i64())
    .bind(same_account)
    .bind(s(&v["conn_audit_ref"]))
    .bind(&nonce)
    .execute(conn.deref_mut())
    .await;
    let fresh = matches!(&r, Ok(x) if x.rows_affected() == 1);
    if let Err(e) = r {
        log::error!("fast: audit_conn insert failed: {e}");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    }
    drop(conn);
    if fresh {
        let ev = ConnEvent {
            action,
            peer_id,
            peer_name,
            ip,
            conn_type: v["type"].as_i64().unwrap_or(0),
            primary_auth: v["primary_auth"].as_i64(),
            same_account,
            conn_id,
        };
        let st = state.clone();
        tokio::spawn(async move { notify_conn(st, dev, ev).await });
    }
    // Empty body: the client's audit poster treats anything else as a failure
    // and retries it (connection.rs::post_audit_async).
    (StatusCode::OK, "").into_response()
}

pub async fn audit_file(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nonce = s(&v["nonce"]).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let info = s(&v["info"]).unwrap_or_default();
    let r = match state.db.conn().await {
        Ok(mut c) => sqlx::query(
            "insert or ignore into audit_file(device_id, conn_id, peer_id, typ, path, is_file, info, nonce) values(?,?,?,?,?,?,?,?)",
        )
        .bind(&dev.id)
        .bind(v["conn_id"].as_i64())
        .bind(s(&v["peer_id"]))
        .bind(v["type"].as_i64())
        .bind(s(&v["path"]))
        .bind(v["is_file"].as_bool().unwrap_or(false))
        .bind(&info)
        .bind(&nonce)
        .execute(c.deref_mut())
        .await
        .map(|x| x.rows_affected() == 1),
        Err(e) => Err(sqlx::Error::Protocol(e.to_string())),
    };
    match r {
        Ok(true) => {
            let st = state.clone();
            let peer = s(&v["peer_id"]).unwrap_or_default();
            let typ = v["type"].as_i64().unwrap_or(0);
            tokio::spawn(async move { notify_file(st, dev, peer, typ, info).await });
        }
        Ok(false) => {}
        Err(e) => {
            log::error!("fast: audit_file insert failed: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
        }
    }
    // Empty body: the client's audit poster treats anything else as a failure
    // and retries it (connection.rs::post_audit_async).
    (StatusCode::OK, "").into_response()
}

pub async fn audit_alarm(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nonce = s(&v["nonce"]).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let typ = v["typ"].as_i64().unwrap_or(-1);
    let info = s(&v["info"]).unwrap_or_default();
    let r = match state.db.conn().await {
        Ok(mut c) => sqlx::query(
            "insert or ignore into audit_alarm(device_id, conn_id, typ, info, nonce) values(?,?,?,?,?)",
        )
        .bind(&dev.id)
        .bind(v["conn_id"].as_i64())
        .bind(typ)
        .bind(&info)
        .bind(&nonce)
        .execute(c.deref_mut())
        .await
        .map(|x| x.rows_affected() == 1),
        Err(e) => Err(sqlx::Error::Protocol(e.to_string())),
    };
    match r {
        Ok(true) => {
            let st = state.clone();
            tokio::spawn(async move { notify_alarm(st, dev, typ, info).await });
        }
        Ok(false) => {}
        Err(e) => {
            log::error!("fast: audit_alarm insert failed: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
        }
    }
    // Empty body: the client's audit poster treats anything else as a failure
    // and retries it (connection.rs::post_audit_async).
    (StatusCode::OK, "").into_response()
}

// ------------------------------------------------------------------ notifications

struct ConnEvent {
    action: String,
    peer_id: Option<String>,
    peer_name: Option<String>,
    ip: Option<String>,
    conn_type: i64,
    primary_auth: Option<i64>,
    same_account: bool,
    conn_id: Option<i64>,
}

fn conn_type_name(t: i64) -> &'static str {
    match t {
        1 => "文件传输",
        2 => "端口转发",
        3 => "查看摄像头",
        4 => "远程终端",
        _ => "远程桌面",
    }
}

fn auth_name(primary: Option<i64>, same_account: bool) -> &'static str {
    if same_account {
        return "同账号免密";
    }
    // ConnAuditPrimaryAuth in the client (connection.rs): 1 click (approved on the
    // controlled side), 2 temporary password, 3 permanent password, 4 switch sides.
    // 0/absent covers paths upstream does not classify (e.g. a recent session).
    match primary {
        Some(1) => "被控端确认",
        Some(2) => "临时密码",
        Some(3) => "固定密码",
        Some(4) => "切换控制方向",
        _ => "已认证",
    }
}

pub fn alarm_name(typ: i64) -> &'static str {
    match typ {
        0 => "IP 白名单拒绝",
        1 => "密码错误超过 30 次",
        2 => "1 分钟内 6 次密码错误",
        6 => "同一 IPv6 前缀尝试过多",
        7 | 8 => "终端登录尝试受限",
        9 => "会话越权操作",
        10 => "ID 白名单拒绝",
        1001 => "安全重启",
        1002 => "远程断开",
        1003 => "黑名单拒绝",
        1004 => "安全重启认证失败或已锁定",
        2001 => "服务器 TLS 证书即将到期",
        _ => "安全告警",
    }
}

async fn load_notify(db: &Database, guid: &[u8]) -> Value {
    let raw = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query("select notify from user where guid=?")
                .bind(guid)
                .fetch_optional(c.deref_mut())
                .await?
                .and_then(|r| r.try_get::<Option<String>, _>("notify").ok().flatten()))
        })
        .await;
    match raw {
        Err(_) => json!({}),
        Ok(raw) => raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(json!({})),
    }
}

/// Defaults per design 5.2 (decision 2: same-account connections stay quiet).
fn notify_on(cfg: &Value, key: &str) -> bool {
    let default = matches!(key, "on_auth" | "on_alarm" | "skip_same_account");
    cfg[key].as_bool().unwrap_or(default)
}

async fn deliver(
    state: &FastState,
    guid: &[u8],
    merge_key: String,
    event: &str,
    text: String,
    extra: Value,
) {
    let cfg = load_notify(&state.db, guid).await;
    let channels = cfg["channels"].as_array().cloned().unwrap_or_default();
    if channels.is_empty() {
        return;
    }
    {
        let mut m = state.notified.lock().await;
        m.retain(|_, t| t.elapsed() < NOTIFY_MERGE);
        if m.contains_key(&merge_key) {
            log::info!("fast: notification merged: {merge_key}");
            return;
        }
        m.insert(merge_key, Instant::now());
    }
    for ch in channels {
        send_channel(state, &ch, event, &text, &extra).await;
    }
}

/// One channel, two retries. Never logs the URL: for WeCom and Bark the key is in it.
async fn send_channel(
    _state: &FastState,
    ch: &Value,
    event: &str,
    text: &str,
    extra: &Value,
) -> bool {
    let kind = ch["kind"].as_str().unwrap_or("");
    let url = ch["url"].as_str().unwrap_or("");
    // 1.8 (D14): checked again at send time (DNS may have changed since the
    // channel was saved); the request goes only to the addresses just checked.
    let checked = match crate::netguard::check(url).await {
        Ok(c) => c,
        Err(r) => {
            crate::netguard::log_refused(kind, &r);
            return false;
        }
    };
    let client = match crate::netguard::client_for(&checked) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("fast: notify via {kind}: no client: {}", e.without_url());
            return false;
        }
    };
    let body = match kind {
        "wecom" => json!({"msgtype": "text", "text": {"content": text}}),
        "bark" => json!({"title": "FastRustDesk", "body": text, "group": "FastRustDesk"}),
        _ => json!({"source": "FastRustDesk", "event": event, "text": text, "data": extra}),
    };
    for attempt in 0..3 {
        match client.post(checked.url.clone()).json(&body).send().await {
            Ok(r) if r.status().is_success() => return true,
            Ok(r) => log::warn!(
                "fast: notify via {kind} got HTTP {} (attempt {})",
                r.status(),
                attempt + 1
            ),
            Err(e) => log::warn!(
                "fast: notify via {kind} failed (attempt {}): {}",
                attempt + 1,
                e.without_url()
            ),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    false
}

async fn notify_conn(state: FastState, dev: Device, ev: ConnEvent) {
    let Some(guid) = dev.user.clone() else { return };
    let cfg = load_notify(&state.db, &guid).await;
    let name = device_label(&dev.id, &dev.info);
    let who = match (&ev.peer_name, &ev.peer_id) {
        (Some(n), Some(i)) if !n.is_empty() => format!("{n}（{i}）"),
        (_, Some(i)) => i.clone(),
        _ => "未知设备".to_owned(),
    };
    let from = ev
        .ip
        .clone()
        .map(|i| format!("从 {i} "))
        .unwrap_or_default();
    let (key, text) = match ev.action.as_str() {
        "auth" => {
            if !notify_on(&cfg, "on_auth")
                || (ev.same_account && notify_on(&cfg, "skip_same_account"))
            {
                return;
            }
            (
                "on_auth",
                format!(
                    "【FastRustDesk】{name} 被 {who} {from}远程连接：{}，{}",
                    conn_type_name(ev.conn_type),
                    auth_name(ev.primary_auth, ev.same_account)
                ),
            )
        }
        "close" => {
            if !notify_on(&cfg, "on_close") {
                return;
            }
            let mins = session_minutes(&state.db, &dev.id, ev.conn_id).await;
            (
                "on_close",
                format!(
                    "【FastRustDesk】{name} 的远程会话已结束{}",
                    mins.map(|m| format!("，时长 {m} 分钟")).unwrap_or_default()
                ),
            )
        }
        _ => return,
    };
    let extra = json!({"device": dev.id, "peer_id": ev.peer_id, "ip": ev.ip, "type": ev.conn_type});
    // Merge per controller: a reconnect storm from one peer is one message, but a
    // second, different controller within the window must still be reported.
    let merge = format!(
        "{}|{key}|{}",
        dev.id,
        ev.peer_id.clone().unwrap_or_default()
    );
    deliver(&state, &guid, merge, key, text, extra).await;
}

async fn session_minutes(db: &Database, device: &str, conn_id: Option<i64>) -> Option<i64> {
    db.with_conn(|mut c| async move {
        let r = sqlx::query(
            "select cast((julianday('now') - julianday(min(created_at))) * 1440 as integer) as m from audit_conn where device_id=? and conn_id=?",
        )
        .bind(device)
        .bind(conn_id)
        .fetch_one(c.deref_mut())
        .await?;
        Ok(r.try_get::<Option<i64>, _>("m").ok().flatten())
    })
    .await
    .ok()
    .flatten()
}

async fn notify_alarm(state: FastState, dev: Device, typ: i64, info: String) {
    let Some(guid) = dev.user.clone() else { return };
    let cfg = load_notify(&state.db, &guid).await;
    if !notify_on(&cfg, "on_alarm") {
        return;
    }
    let iv: Value = serde_json::from_str(&info).unwrap_or(json!({}));
    let ip = iv["ip"]
        .as_str()
        .map(|i| format!("，来源 {i}"))
        .unwrap_or_default();
    let text = format!(
        "【FastRustDesk】{}：{}{}",
        device_label(&dev.id, &dev.info),
        alarm_name(typ),
        ip
    );
    deliver(
        &state,
        &guid,
        format!("{}|alarm{typ}", dev.id),
        "on_alarm",
        text,
        json!({"device": dev.id, "typ": typ, "info": iv}),
    )
    .await;
}

async fn notify_file(state: FastState, dev: Device, peer: String, typ: i64, info: String) {
    let Some(guid) = dev.user.clone() else { return };
    let cfg = load_notify(&state.db, &guid).await;
    if !notify_on(&cfg, "on_file") {
        return;
    }
    let iv: Value = serde_json::from_str(&info).unwrap_or(json!({}));
    let num = iv["num"].as_i64().unwrap_or(0);
    let dir = if typ == 0 { "向" } else { "从" };
    let verb = if typ == 0 { "发送" } else { "接收" };
    let text = format!(
        "【FastRustDesk】{} {dir} {peer} {verb} {num} 个文件",
        device_label(&dev.id, &dev.info)
    );
    deliver(
        &state,
        &guid,
        format!("{}|file", dev.id),
        "on_file",
        text,
        json!({"device": dev.id, "peer": peer, "info": iv}),
    )
    .await;
}

// ------------------------------------------------------------------ wake

#[derive(Debug, Clone, PartialEq)]
pub struct Nic {
    pub mac: String,
    pub ip: Option<std::net::Ipv4Addr>,
    pub prefix: u8,
    pub wired: bool,
}

pub fn parse_nics(v: &Value) -> Vec<Nic> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|n| {
                    let mac = n["mac"].as_str()?.to_owned();
                    Some(Nic {
                        mac,
                        ip: n["ipv4"].as_str().and_then(|s| s.parse().ok()),
                        prefix: n["prefix"].as_u64().unwrap_or(24).min(32) as u8,
                        wired: n["wired"].as_bool().unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn same_subnet(a: &Nic, b: &Nic) -> bool {
    let (Some(x), Some(y)) = (a.ip, b.ip) else {
        return false;
    };
    let p = a.prefix.min(b.prefix);
    if p == 0 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - p as u32).unwrap_or(0);
    (u32::from(x) & mask) == (u32::from(y) & mask)
}

pub struct Candidate {
    pub id: String,
    pub public_ip: String,
    pub nics: Vec<Nic>,
    pub can_proxy: bool,
}

/// Design 3.3: +3 shares a subnet with the target, +2 same public IP, +1 wired.
/// Below 2 means "not on that LAN". Best two win.
pub fn select_proxies(
    target_nics: &[Nic],
    target_ip: &str,
    cands: &[Candidate],
) -> Vec<(String, i32)> {
    let mut scored: Vec<(String, i32)> = cands
        .iter()
        .filter(|c| c.can_proxy)
        .filter_map(|c| {
            let mut s = 0;
            if c.nics
                .iter()
                .any(|n| target_nics.iter().any(|t| same_subnet(n, t)))
            {
                s += 3;
            }
            if !target_ip.is_empty() && c.public_ip == target_ip {
                s += 2;
            }
            if s < 2 {
                return None;
            }
            if c.nics.iter().any(|n| n.wired) {
                s += 1;
            }
            Some((c.id.clone(), s))
        })
        .collect();
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    scored.truncate(2);
    scored
}

/// Record a proxy's result. A success may replace an earlier failure (the other
/// proxy may still get through); a failure never overwrites a success.
async fn set_wake_status(
    db: &Database,
    task: &str,
    status: &str,
    detail: &str,
    allow_from_failed: bool,
) -> hbb_common::ResultType<()> {
    let q = if allow_from_failed {
        "update wake_task set status=?, detail=? where task=? and status in ('queued','failed')"
    } else {
        "update wake_task set status=?, detail=? where task=? and status in ('queued')"
    };
    db.with_conn(|mut c| async move {
        sqlx::query(q)
            .bind(status)
            .bind(detail)
            .bind(task)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

pub async fn wake(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = body["id"].as_str().unwrap_or("").trim().to_owned();
    let Some(target) = owned_peer(&state, &user, &id).await else {
        return err(StatusCode::OK, "not_found");
    };
    if online(&state, &id).await {
        return (StatusCode::OK, Json(json!({"error": "already_online"}))).into_response();
    }
    let tinfo: Value = serde_json::from_str(&target.info).unwrap_or(json!({}));
    let tnics = parse_nics(&tinfo["nics"]);
    if tnics.is_empty() {
        return (StatusCode::OK, Json(json!({"error": "no_mac"}))).into_response();
    }
    let tip = tinfo["ip"].as_str().unwrap_or("").to_owned();
    // Candidates: online devices in the target's account.
    let owner = target.user.clone().unwrap_or_default();
    let rows = state
        .db
        .list_peers_of_user(&owner, 1000)
        .await
        .unwrap_or_default();
    let mut cands = Vec::new();
    let mut names = HashMap::new();
    for r in rows {
        if r.id == id {
            continue;
        }
        let Some(p) = state.pm.get_in_memory(&r.id).await else {
            continue;
        };
        let (fresh, ip) = {
            let p = p.read().await;
            (is_online(Some(p.last_reg_time)), p.info.ip.clone())
        };
        if !fresh {
            continue;
        }
        let info: Value = serde_json::from_str(&r.info).unwrap_or(json!({}));
        let can_proxy = info["caps"]
            .as_array()
            .map(|a| a.iter().any(|x| x.as_str() == Some("wake_proxy")))
            .unwrap_or(false);
        names.insert(r.id.clone(), device_label(&r.id, &info));
        cands.push(Candidate {
            id: r.id,
            public_ip: ip,
            nics: parse_nics(&info["nics"]),
            can_proxy,
        });
    }
    let chosen = select_proxies(&tnics, &tip, &cands);
    if chosen.is_empty() {
        return (StatusCode::OK, Json(json!({"error": "no_proxy"}))).into_response();
    }
    let task = uuid::Uuid::new_v4().to_string();
    let macs: Vec<&str> = tnics.iter().map(|n| n.mac.as_str()).collect();
    let subnets: Vec<Value> = tnics
        .iter()
        .filter_map(|n| {
            n.ip.map(|ip| json!({"ip": ip.to_string(), "prefix": n.prefix}))
        })
        .collect();
    let cmd = json!({"task": task, "macs": macs, "subnets": subnets});
    let proxies: Vec<Value> = chosen
        .iter()
        .map(|(pid, _)| json!({"id": pid, "name": names.get(pid).cloned().unwrap_or_default()}))
        .collect();
    if let Ok(mut c) = state.db.conn().await {
        let _ = sqlx::query("insert into wake_task(task, user_guid, target_id, proxies, status) values(?,?,?,?, 'queued')")
            .bind(&task)
            .bind(&user.guid)
            .bind(&id)
            .bind(json!(proxies).to_string())
            .execute(c.deref_mut())
            .await;
    }
    for (pid, _) in &chosen {
        if let Err(e) = queue_cmd(&state, pid, CMD_WAKE, &cmd, false).await {
            return crate::api::db_error(&e);
        }
    }
    log::info!(
        "fast: wake {task} for {id} by {} via {:?}",
        user.name,
        chosen
    );
    (
        StatusCode::OK,
        Json(json!({"task": task, "proxies": proxies, "eta": 15})),
    )
        .into_response()
}

pub async fn wake_status(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(task): Path<String>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(mut c) = state.db.conn().await else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    };
    let row = sqlx::query(
        "select target_id, proxies, status, detail, user_guid, cast(strftime('%s','now') - strftime('%s', created_at) as integer) as age from wake_task where task=?",
    )
    .bind(&task)
    .fetch_optional(c.deref_mut())
    .await
    .ok()
    .flatten();
    drop(c);
    let Some(row) = row else {
        return err(StatusCode::OK, "not_found");
    };
    let owner: Vec<u8> = row.try_get("user_guid").unwrap_or_default();
    if owner != user.guid && !user.is_admin {
        return err(StatusCode::OK, "not_found");
    }
    let target: String = row.try_get("target_id").unwrap_or_default();
    let mut status: String = row.try_get("status").unwrap_or_default();
    let age: i64 = row.try_get("age").unwrap_or(0);
    if status != "online" && online(&state, &target).await {
        status = "online".to_owned();
        let _ = set_wake_status_any(&state.db, &task, "online").await;
    } else if matches!(status.as_str(), "queued" | "sent") && age > WAKE_TIMEOUT_SECS {
        status = "timeout".to_owned();
        let _ = set_wake_status_any(&state.db, &task, "timeout").await;
    }
    let detail: Option<String> = row.try_get("detail").ok().flatten();
    let proxies: String = row.try_get("proxies").unwrap_or_default();
    Json(json!({
        "task": task, "target": target, "status": status, "age": age,
        "detail": detail.and_then(|d| serde_json::from_str::<Value>(&d).ok()),
        "proxies": serde_json::from_str::<Value>(&proxies).unwrap_or(json!([])),
    }))
    .into_response()
}

async fn set_wake_status_any(
    db: &Database,
    task: &str,
    status: &str,
) -> hbb_common::ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query("update wake_task set status=?, done_at=current_timestamp where task=?")
            .bind(status)
            .bind(task)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

// ------------------------------------------------------------------ audit (user)

#[derive(Debug, PartialEq)]
pub struct ConnRow {
    pub id: i64,
    pub device_id: String,
    pub conn_id: Option<i64>,
    pub session_id: Option<String>,
    pub action: String,
    pub peer_id: Option<String>,
    pub peer_name: Option<String>,
    pub ip: Option<String>,
    pub conn_type: Option<i64>,
    pub primary_auth: Option<i64>,
    pub same_account: bool,
    pub at: String,
}

/// Fold new/auth/close events into one row per connection (design 5.3). Input is
/// newest first; output keeps that order by the connection's latest event.
pub fn fold_sessions(rows: &[ConnRow]) -> Vec<Value> {
    let mut order: Vec<(String, Option<i64>)> = Vec::new();
    let mut map: HashMap<(String, Option<i64>), Value> = HashMap::new();
    for r in rows {
        let k = (r.device_id.clone(), r.conn_id);
        let e = map.entry(k.clone()).or_insert_with(|| {
            order.push(k.clone());
            json!({"device": r.device_id, "conn_id": r.conn_id, "cursor": r.id})
        });
        match r.action.as_str() {
            "new" => {
                e["start"] = json!(r.at);
                if e["ip"].is_null() {
                    e["ip"] = json!(r.ip);
                }
            }
            "auth" => {
                e["auth_at"] = json!(r.at);
                e["peer_id"] = json!(r.peer_id);
                e["peer_name"] = json!(r.peer_name);
                e["type"] = json!(r.conn_type.unwrap_or(0));
                e["auth"] = json!(auth_name(r.primary_auth, r.same_account));
                e["session_id"] = json!(r.session_id);
                if e["ip"].is_null() {
                    e["ip"] = json!(r.ip);
                }
            }
            "close" => e["end"] = json!(r.at),
            _ => {}
        }
        if r.id < e["cursor"].as_i64().unwrap_or(i64::MAX) {
            e["cursor"] = json!(r.id);
        }
    }
    order
        .into_iter()
        .filter_map(|k| map.remove(&k))
        // A bare `new` with no auth is a refused or abandoned attempt; keep it, the
        // list marks it as such.
        .collect()
}

pub async fn audit_list(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let kind = q.get("kind").map(|s| s.as_str()).unwrap_or("conn");
    let limit: i64 = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let before: i64 = q
        .get("before")
        .and_then(|s| s.parse().ok())
        .unwrap_or(i64::MAX);
    // Devices the caller may see.
    let devices: Vec<(String, Value)> = {
        let rows = if user.is_admin {
            state.db.list_peers(5000).await.unwrap_or_default()
        } else {
            state
                .db
                .list_peers_of_user(&user.guid, 5000)
                .await
                .unwrap_or_default()
        };
        rows.into_iter()
            .map(|r| (r.id, serde_json::from_str(&r.info).unwrap_or(json!({}))))
            .collect()
    };
    let wanted: Vec<String> = match q.get("device") {
        Some(d) if !d.is_empty() => devices
            .iter()
            .filter(|x| &x.0 == d)
            .map(|x| x.0.clone())
            .collect(),
        _ => devices.iter().map(|x| x.0.clone()).collect(),
    };
    let names: HashMap<String, String> = devices
        .iter()
        .map(|(id, info)| {
            (id.clone(), display_name(info))
        })
        .collect();
    if wanted.is_empty() {
        return Json(json!({"kind": kind, "items": [], "next": null})).into_response();
    }
    let ph = vec!["?"; wanted.len()].join(",");
    let Ok(mut c) = state.db.conn().await else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    };
    let mut items: Vec<Value> = Vec::new();
    let mut next: Option<i64> = None;
    match kind {
        "conn" => {
            // Fetch enough events to fill `limit` sessions (about three each).
            let sql = format!(
                "select id, device_id, conn_id, session_id, action, peer_id, peer_name, ip, conn_type, primary_auth, same_account, created_at from audit_conn where device_id in ({ph}) and id < ? order by id desc limit ?"
            );
            let mut qq = sqlx::query(&sql);
            for w in &wanted {
                qq = qq.bind(w);
            }
            let rows = qq
                .bind(before)
                .bind(limit * 3)
                .fetch_all(c.deref_mut())
                .await
                .unwrap_or_default();
            let full = rows.len() as i64 == limit * 3;
            let cr: Vec<ConnRow> = rows
                .iter()
                .map(|r| ConnRow {
                    id: r.try_get("id").unwrap_or(0),
                    device_id: r.try_get("device_id").unwrap_or_default(),
                    conn_id: r.try_get("conn_id").ok().flatten(),
                    session_id: r.try_get("session_id").ok().flatten(),
                    action: r.try_get("action").unwrap_or_default(),
                    peer_id: r.try_get("peer_id").ok().flatten(),
                    peer_name: r.try_get("peer_name").ok().flatten(),
                    ip: r.try_get("ip").ok().flatten(),
                    conn_type: r.try_get("conn_type").ok().flatten(),
                    primary_auth: r.try_get("primary_auth").ok().flatten(),
                    same_account: r
                        .try_get::<Option<bool>, _>("same_account")
                        .ok()
                        .flatten()
                        .unwrap_or(false),
                    at: r
                        .try_get::<chrono::NaiveDateTime, _>("created_at")
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_default(),
                })
                .collect();
            let mut sess = fold_sessions(&cr);
            drop(c);
            for x in sess.iter_mut() {
                let dev = x["device"].as_str().unwrap_or("").to_owned();
                x["device_name"] = json!(names.get(&dev).cloned().unwrap_or_default());
                let live =
                    x["end"].is_null() && !x["auth_at"].is_null() && online(&state, &dev).await;
                x["live"] = json!(live);
            }
            if full {
                // The last session may be cut; resume from its oldest event.
                next = sess.last().and_then(|x| x["cursor"].as_i64());
                sess.pop();
            }
            items = sess;
        }
        "file" | "alarm" => {
            let (cols, table) = if kind == "file" {
                (
                    "id, device_id, conn_id, peer_id, typ, path, is_file, info, created_at",
                    "audit_file",
                )
            } else {
                (
                    "id, device_id, conn_id, typ, info, created_at",
                    "audit_alarm",
                )
            };
            let sql = format!("select {cols} from {table} where device_id in ({ph}) and id < ? order by id desc limit ?");
            let mut qq = sqlx::query(&sql);
            for w in &wanted {
                qq = qq.bind(w);
            }
            let rows = qq
                .bind(before)
                .bind(limit)
                .fetch_all(c.deref_mut())
                .await
                .unwrap_or_default();
            for r in &rows {
                let dev: String = r.try_get("device_id").unwrap_or_default();
                let typ: i64 = r
                    .try_get::<Option<i64>, _>("typ")
                    .ok()
                    .flatten()
                    .unwrap_or(-1);
                let info: String = r
                    .try_get::<Option<String>, _>("info")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let mut x = json!({
                    "id": r.try_get::<i64, _>("id").unwrap_or(0),
                    "device": dev,
                    "device_name": names.get(&dev).cloned().unwrap_or_default(),
                    "conn_id": r.try_get::<Option<i64>, _>("conn_id").ok().flatten(),
                    "typ": typ,
                    "info": serde_json::from_str::<Value>(&info).unwrap_or(json!(info)),
                    "at": r.try_get::<chrono::NaiveDateTime, _>("created_at").map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default(),
                });
                if kind == "file" {
                    x["peer_id"] = json!(r.try_get::<Option<String>, _>("peer_id").ok().flatten());
                    x["path"] = json!(r.try_get::<Option<String>, _>("path").ok().flatten());
                } else {
                    x["name"] = json!(alarm_name(typ));
                }
                items.push(x);
            }
            if rows.len() as i64 == limit {
                next = items.last().and_then(|x| x["id"].as_i64());
            }
        }
        _ => return err(StatusCode::BAD_REQUEST, "bad kind"),
    }
    Json(json!({"kind": kind, "items": items, "next": next})).into_response()
}

pub async fn disconnect(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = body["id"].as_str().unwrap_or("").to_owned();
    let Some(conn_id) = body["conn_id"].as_i64() else {
        return err(StatusCode::BAD_REQUEST, "conn_id");
    };
    if owned_peer(&state, &user, &id).await.is_none() {
        return err(StatusCode::OK, "not_found");
    }
    if !online(&state, &id).await {
        return err(StatusCode::OK, "offline");
    }
    if let Err(e) = queue_cmd(&state, &id, CMD_DISCONNECT, &json!(conn_id), false).await {
        return crate::api::db_error(&e);
    }
    log::info!(
        "fast: disconnect #{conn_id} on {id} queued by {}",
        user.name
    );
    Json(json!({"ok": true, "eta": 3})).into_response()
}

// ------------------------------------------------------------------ notify settings

fn sanitize_notify(v: &Value) -> Value {
    let channels: Vec<Value> = v["channels"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|c| {
                    let k = c["kind"].as_str().unwrap_or("");
                    let u = c["url"].as_str().unwrap_or("");
                    matches!(k, "wecom" | "bark" | "webhook")
                        && (u.starts_with("https://") || u.starts_with("http://"))
                })
                .take(8)
                .map(|c| json!({"kind": c["kind"], "url": c["url"]}))
                .collect()
        })
        .unwrap_or_default();
    let mut out = json!({ "channels": channels });
    for k in [
        "on_auth",
        "on_alarm",
        "on_close",
        "on_file",
        "skip_same_account",
    ] {
        out[k] = json!(notify_on(v, k));
    }
    out
}

pub async fn notify_get(Extension(state): Extension<FastState>, ClientIp(ip): ClientIp,
    headers: HeaderMap) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    Json(sanitize_notify(&load_notify(&state.db, &user.guid).await)).into_response()
}

pub async fn notify_set(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let v = sanitize_notify(&body);
    // 1.8 (D14): refuse the whole save if any channel points somewhere private.
    for (i, ch) in v["channels"].as_array().cloned().unwrap_or_default().iter().enumerate() {
        if let Err(r) = crate::netguard::check(ch["url"].as_str().unwrap_or("")).await {
            crate::netguard::log_refused(ch["kind"].as_str().unwrap_or(""), &r);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": r.code(), "detail": r.reason(), "index": i})),
            )
                .into_response();
        }
    }
    match set_user_json(&state.db, &user.guid, "notify", &v).await {
        Ok(_) => {
            log::info!(
                "fast: notify settings saved for {} ({} channels)",
                user.name,
                v["channels"].as_array().map(|a| a.len()).unwrap_or(0)
            );
            Json(v).into_response()
        }
        Err(e) => {
            log::error!("fast: save notify failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "db")
        }
    }
}

pub async fn notify_test(Extension(state): Extension<FastState>, ClientIp(ip): ClientIp,
    headers: HeaderMap) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    // 1.8 (D14): each test POSTs to every channel; keep it from being a scanner.
    if !crate::ratelimit::NOTIFY_TEST.allow(&user.name) {
        return err(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let cfg = load_notify(&state.db, &user.guid).await;
    let mut results = Vec::new();
    for ch in cfg["channels"].as_array().cloned().unwrap_or_default() {
        let ok = send_channel(
            &state,
            &ch,
            "test",
            "【FastRustDesk】这是一条测试消息，提醒渠道工作正常。",
            &json!({}),
        )
        .await;
        results.push(json!({"kind": ch["kind"], "ok": ok}));
    }
    Json(json!({ "results": results })).into_response()
}

async fn set_user_json(
    db: &Database,
    guid: &[u8],
    col: &str,
    v: &Value,
) -> hbb_common::ResultType<()> {
    // `col` is one of two literals from this file, never user input.
    debug_assert!(col == "notify" || col == "blacklist");
    db.with_conn(|mut c| async move {
        sqlx::query(&format!("update user set {col}=? where guid=?"))
            .bind(v.to_string())
            .bind(guid)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

// ------------------------------------------------------------------ blacklist

lazy_static::lazy_static! {
    /// device id -> account guid, for the punch-hole check.
    static ref DEVICE_USER: StdRwLock<HashMap<String, Vec<u8>>> = Default::default();
    /// account guid -> blocked networks.
    static ref BLOCKED_NETS: StdRwLock<HashMap<Vec<u8>, Vec<IpNetwork>>> = Default::default();
}

pub fn parse_nets(list: &Value) -> Vec<IpNetwork> {
    list.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .filter_map(|s| IpNetwork::from_str(s.trim()).ok())
                .collect()
        })
        .unwrap_or_default()
}

pub fn ip_in(nets: &[IpNetwork], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    nets.iter().any(|n| n.contains(ip))
}

async fn load_blacklist(db: &Database, guid: &[u8]) -> Value {
    let raw = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query("select blacklist from user where guid=?")
                .bind(guid)
                .fetch_optional(c.deref_mut())
                .await?
                .and_then(|r| r.try_get::<Option<String>, _>("blacklist").ok().flatten()))
        })
        .await;
    match raw {
        Err(_) => json!({}),
        Ok(raw) => raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(json!({"ids": [], "ips": [], "rev": 0})),
    }
}

pub(crate) async fn refresh_device_users(db: &Database) {
    let r = db
        .with_conn(|mut c| async move {
            let rows = sqlx::query("select id, user from peer where user is not null")
                .fetch_all(c.deref_mut())
                .await?;
            let users = sqlx::query("select guid, blacklist from user where blacklist is not null")
                .fetch_all(c.deref_mut())
                .await?;
            Ok((rows, users))
        })
        .await;
    // On error keep the previous map rather than wiping every binding.
    let Ok((rows, users)) = r else { return };
    let mut m = HashMap::new();
    for r in rows {
        if let (Ok(id), Ok(Some(u))) = (
            r.try_get::<String, _>("id"),
            r.try_get::<Option<Vec<u8>>, _>("user"),
        ) {
            m.insert(id, u);
        }
    }
    let mut b = HashMap::new();
    for r in users {
        let guid: Vec<u8> = r.try_get("guid").unwrap_or_default();
        let raw: String = r
            .try_get::<Option<String>, _>("blacklist")
            .ok()
            .flatten()
            .unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or(json!({}));
        let nets = parse_nets(&v["ips"]);
        if !nets.is_empty() {
            b.insert(guid, nets);
        }
    }
    *DEVICE_USER.write().unwrap_or_else(|e| e.into_inner()) = m;
    *BLOCKED_NETS.write().unwrap_or_else(|e| e.into_inner()) = b;
}

/// Hot path (every punch-hole / relay request): memory only.
pub fn ip_blocked_for(target_id: &str, ip: IpAddr) -> bool {
    let guid = match DEVICE_USER.read().unwrap().get(target_id) {
        Some(g) => g.clone(),
        None => return false,
    };
    BLOCKED_NETS
        .read()
        .unwrap()
        .get(&guid)
        .map(|n| ip_in(n, ip))
        .unwrap_or(false)
}

pub async fn blacklist_get(Extension(state): Extension<FastState>, ClientIp(ip): ClientIp,
    headers: HeaderMap) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    Json(load_blacklist(&state.db, &user.guid).await).into_response()
}

pub async fn blacklist_set(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ids: Vec<String> = body["ids"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_owned())
                .filter(|s| {
                    !s.is_empty()
                        && s.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                })
                .take(500)
                .collect()
        })
        .unwrap_or_default();
    let mut bad = Vec::new();
    let ips: Vec<String> = body["ips"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .filter(|s| {
                    let ok = IpNetwork::from_str(s).is_ok();
                    if !ok {
                        bad.push(s.clone());
                    }
                    ok
                })
                .take(500)
                .collect()
        })
        .unwrap_or_default();
    if !bad.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({"error": "bad_ip", "items": bad})),
        )
            .into_response();
    }
    let v = json!({"ids": ids, "ips": ips, "rev": now_ms()});
    if let Err(e) = set_user_json(&state.db, &user.guid, "blacklist", &v).await {
        log::error!("fast: save blacklist failed: {e}");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    }
    refresh_device_users(&state.db).await;
    log::info!(
        "fast: blacklist saved for {}: {} ids, {} ips",
        user.name,
        ids.len(),
        ips.len()
    );
    Json(v).into_response()
}

// ------------------------------------------------------------------ admin helpers (CLI)

/// `FastRDServer-utils peer nics <id> <mac,...>`: register MACs by hand, so a
/// device that predates 1.6.0 can still be woken (P0 ④).
pub async fn set_manual_nics(
    db: &Database,
    id: &str,
    macs: &[String],
) -> hbb_common::ResultType<bool> {
    let Some(p) = db.get_peer(id).await? else {
        return Ok(false);
    };
    let mut info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
    let nics: Vec<Value> = macs
        .iter()
        .map(|m| json!({"mac": m.to_lowercase(), "wired": true, "manual": true}))
        .collect();
    info["nics"] = json!(nics);
    info["nics_at"] = json!(now_secs());
    db.set_peer_info(id, &info.to_string()).await?;
    Ok(true)
}

pub async fn list_audit_cli(
    db: &Database,
    device: Option<&str>,
    kind: &str,
    limit: i64,
) -> hbb_common::ResultType<Vec<String>> {
    let mut c = db.conn().await?;
    let (sql, table) = match kind {
        "file" => (
            "select created_at, device_id, conn_id, peer_id, typ, path, '' as x from audit_file",
            "file",
        ),
        "alarm" => (
            "select created_at, device_id, conn_id, typ, info, '' as x, '' as y from audit_alarm",
            "alarm",
        ),
        _ => (
            "select created_at, device_id, conn_id, action, peer_id, peer_name, ip from audit_conn",
            "conn",
        ),
    };
    let sql = match device {
        Some(_) => format!("{sql} where device_id=? order by id desc limit ?"),
        None => format!("{sql} order by id desc limit ?"),
    };
    let mut q = sqlx::query(&sql);
    if let Some(d) = device {
        q = q.bind(d);
    }
    let rows = q.bind(limit).fetch_all(c.deref_mut()).await?;
    let mut out = Vec::new();
    for r in rows {
        let at = r
            .try_get::<chrono::NaiveDateTime, _>(0)
            .map(|t| t.to_string())
            .unwrap_or_default();
        let mut cols = vec![at];
        for i in 1..r.len() {
            let v = r
                .try_get::<Option<String>, _>(i)
                .ok()
                .flatten()
                .or_else(|| {
                    r.try_get::<Option<i64>, _>(i)
                        .ok()
                        .flatten()
                        .map(|n| n.to_string())
                })
                .unwrap_or_default();
            cols.push(v);
        }
        if table == "alarm" {
            let typ = cols[3].parse().unwrap_or(-1);
            cols[3] = format!("{} ({})", cols[3], alarm_name(typ));
        }
        out.push(cols.join("  "));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_are_cleaned_and_preferred_over_hostnames() {
        assert_eq!(clean_device_name("  书房 Mac\u{0007}mini\n "), "书房 Macmini");
        assert_eq!(clean_device_name(&"名".repeat(40)).chars().count(), DEVICE_NAME_MAX);
        assert_eq!(clean_device_name("   "), "");
        assert_eq!(display_name(&json!({"hostname": "host-0a1b2c", "name": "StudyMini"})), "StudyMini");
        assert_eq!(display_name(&json!({"hostname": "host-0a1b2c", "name": ""})), "host-0a1b2c");
        assert_eq!(display_name(&json!({"hostname": "host-0a1b2c"})), "host-0a1b2c");
        assert_eq!(device_label("1", &json!({})), "1");
        // A row written before 1.9.3 has no `name` and must stay readable.
        let old: crate::peer::PeerInfo = serde_json::from_str(r#"{"ip":"x","hostname":"h"}"#).unwrap();
        assert!(old.name.is_empty());
        assert!(!serde_json::to_string(&old).unwrap().contains("\"name\""));
    }

    fn nic(mac: &str, ip: &str, prefix: u8, wired: bool) -> Nic {
        Nic {
            mac: mac.into(),
            ip: ip.parse().ok(),
            prefix,
            wired,
        }
    }

    #[test]
    fn mac_filter() {
        assert!(usable_mac("d0:11:e5:bc:f2:13"));
        assert!(usable_mac("A8-A1-59-C0-A0-08"));
        assert!(!usable_mac("5a:e7:ef:d3:0a:52")); // locally administered
        assert!(!usable_mac("16:6d:0e:09:71:6e"));
        assert!(!usable_mac("ee:72:3c:1b:51:4c"));
        assert!(!usable_mac("00:00:00:00:00:00"));
        assert!(!usable_mac("garbage"));
    }

    #[test]
    fn proxy_selection() {
        let target = vec![nic("aa", "192.168.1.80", 24, true)];
        let cands = vec![
            Candidate {
                id: "lan-a".into(),
                public_ip: "1.1.1.1".into(),
                nics: vec![nic("x", "192.168.1.81", 24, true)],
                can_proxy: true,
            },
            Candidate {
                id: "far".into(),
                public_ip: "9.9.9.9".into(),
                nics: vec![nic("y", "192.168.2.240", 24, true)],
                can_proxy: true,
            },
            Candidate {
                id: "nat".into(),
                public_ip: "1.1.1.1".into(),
                nics: vec![nic("z", "10.0.0.5", 24, false)],
                can_proxy: true,
            },
            Candidate {
                id: "off".into(),
                public_ip: "1.1.1.1".into(),
                nics: vec![nic("w", "192.168.1.82", 24, true)],
                can_proxy: false,
            },
        ];
        let r = select_proxies(&target, "1.1.1.1", &cands);
        assert_eq!(r, vec![("lan-a".to_owned(), 6), ("nat".to_owned(), 2)]);
        // Different LAN and different exit: nobody qualifies.
        assert!(select_proxies(&target, "", &cands[1..2]).is_empty());
    }

    #[test]
    fn subnet_math() {
        assert!(same_subnet(
            &nic("", "10.1.2.3", 16, true),
            &nic("", "10.1.9.9", 24, true)
        ));
        assert!(!same_subnet(
            &nic("", "10.1.2.3", 24, true),
            &nic("", "10.1.9.9", 24, true)
        ));
        assert!(!same_subnet(
            &nic("", "", 24, true),
            &nic("", "10.1.9.9", 24, true)
        ));
    }

    #[test]
    fn blacklist_match() {
        let nets = parse_nets(&json!(["1.2.3.4", "5.6.7.0/24", "bogus"]));
        assert_eq!(nets.len(), 2);
        assert!(ip_in(&nets, "1.2.3.4".parse().unwrap()));
        assert!(ip_in(&nets, "5.6.7.200".parse().unwrap()));
        assert!(ip_in(&nets, "::ffff:5.6.7.9".parse().unwrap()));
        assert!(!ip_in(&nets, "1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn signatures() {
        sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        let msg = request_message("POST", "/api/heartbeat", "1700000000", b"{}");
        let sig = base64::encode(sign::sign_detached(&msg, &sk).to_bytes());
        assert!(verify_sig(pk.as_ref(), &sig, &msg));
        let tampered = request_message("POST", "/api/heartbeat", "1700000000", b"{\"x\":1}");
        assert!(!verify_sig(pk.as_ref(), &sig, &tampered));
        let (pk2, _) = sign::gen_keypair();
        assert!(!verify_sig(pk2.as_ref(), &sig, &msg));
        assert!(!verify_sig(pk.as_ref(), "not base64!", &msg));
    }

    #[test]
    fn session_folding() {
        let row = |id, conn, action: &str, at: &str| ConnRow {
            id,
            device_id: "d".into(),
            conn_id: Some(conn),
            session_id: None,
            action: action.into(),
            peer_id: if action == "auth" {
                Some("p".into())
            } else {
                None
            },
            peer_name: None,
            ip: if action == "new" {
                Some("1.2.3.4".into())
            } else {
                None
            },
            conn_type: Some(0),
            primary_auth: Some(3),
            same_account: false,
            at: at.into(),
        };
        // Newest first, as the query returns them.
        let rows = vec![
            row(6, 2, "new", "t6"),
            row(5, 1, "close", "t5"),
            row(4, 1, "auth", "t4"),
            row(3, 1, "new", "t3"),
        ];
        let s = fold_sessions(&rows);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0]["conn_id"], 2);
        assert!(s[0]["auth_at"].is_null());
        assert_eq!(s[1]["start"], "t3");
        assert_eq!(s[1]["end"], "t5");
        assert_eq!(s[1]["ip"], "1.2.3.4");
        assert_eq!(s[1]["auth"], "固定密码");
        assert_eq!(s[1]["cursor"], 3);
    }

    #[test]
    fn notify_defaults() {
        let v = json!({});
        assert!(notify_on(&v, "on_auth"));
        assert!(notify_on(&v, "on_alarm"));
        assert!(notify_on(&v, "skip_same_account"));
        assert!(!notify_on(&v, "on_close"));
        assert!(!notify_on(&v, "on_file"));
        let s = sanitize_notify(
            &json!({"channels": [{"kind": "wecom", "url": "https://x"}, {"kind": "evil", "url": "https://y"}, {"kind": "bark", "url": "file:///etc"}], "on_close": true}),
        );
        assert_eq!(s["channels"].as_array().unwrap().len(), 1);
        assert_eq!(s["on_close"], true);
    }
}
