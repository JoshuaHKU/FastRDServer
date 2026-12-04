//! LOCAL FORK (FastRDServer 1.7.0): hand out new FastRustDesk builds.
//!
//! The server is only a **store**: every release carries a manifest signed with an
//! offline *release key* that never touches this machine. Clients check that
//! signature against a public key compiled into them, so a compromised server can
//! withhold updates but cannot install anything (FastRustDesk-DESIGN-v1.7-update.md,
//! section 4). `FastRDServer-utils release add` checks the same signature before a
//! release is accepted, so a mistake shows up here rather than on every device.
//!
//! Layout: `<FAST_RELEASE_DIR or ./releases>/<platform>/<build>/{<file>,manifest.json,manifest.sig}`,
//! relative to the service's working directory (`/home/FastRDSvr/data` in the shipped unit).
//!
//! Device endpoints are signed with the device key (same scheme as the 1.6.0
//! heartbeat); the answers to them are signed with the server key on top.

use crate::api::{DEVICE_LIMIT, JSON_LIMIT};
use crate::listener::ClientIp;
use crate::database::Database;
use crate::fast::{self, FastState};
use axum::{
    body::{Body, Bytes},
    extract::{ContentLengthLimit, Extension, Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{log, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::{hash::sha256, sign};
use sqlx::Row;
use std::{collections::HashMap, ops::DerefMut, path::PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Releases kept per platform and channel; older files are deleted on `add`.
pub const KEEP: i64 = 3;
pub const CHANNELS: [&str; 2] = ["stable", "test"];

/// `FAST_UPDATE=N` turns distribution off (caps stops advertising it).
pub fn enabled() -> bool {
    crate::common::get_arg_or("FAST_UPDATE", "Y".to_owned()).to_uppercase() != "N"
}

pub fn release_dir() -> PathBuf {
    PathBuf::from(crate::common::get_arg_or(
        "FAST_RELEASE_DIR",
        "releases".to_owned(),
    ))
}

pub async fn migrate(db: &Database) -> hbb_common::ResultType<()> {
    let stmts = [
        "create table if not exists fast_release (
            id integer primary key autoincrement,
            platform varchar(32) not null, build integer not null, version varchar(32) not null,
            channel varchar(16) not null, file text not null, size integer not null,
            sha256 varchar(64) not null, manifest text not null, sig text not null,
            state varchar(16) not null default 'active',
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_fast_release_pb on fast_release(platform, build)",
        "create table if not exists fast_release_target (
            device_id varchar(100) primary key not null, channel varchar(16) not null)",
        "create table if not exists fast_update_status (
            device_id varchar(100) primary key not null, platform varchar(32), build integer,
            version varchar(32), seen_at datetime, state varchar(16), from_build integer,
            to_build integer, error text, state_at datetime)",
    ];
    let mut conn = db.conn().await?;
    for s in stmts {
        sqlx::query(s).execute(conn.deref_mut()).await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ release format

/// The release key signs `"FRD1U\n" + hex(sha256(manifest bytes))`. The prefix
/// differs from the heartbeat's FRD1Q / FRD1R so no signature can be replayed as
/// another kind.
pub fn release_message(manifest: &[u8]) -> Vec<u8> {
    format!("FRD1U\n{}", fast::hex(&sha256::hash(manifest).0)).into_bytes()
}

pub fn valid_platform(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 32
        && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Plain file names only. Rejects anything with `=` or `,`, which is how an
/// installer named `...host=...,key=...` (a NAS-only credential) would look.
pub fn valid_file_name(f: &str) -> bool {
    !f.is_empty()
        && f.len() <= 128
        && !f.starts_with('.')
        && f.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub platform: String,
    pub build: i64,
    pub version: String,
    pub channel: String,
    pub file: String,
    pub size: i64,
    pub sha256: String,
    pub min_from_build: i64,
}

pub fn parse_manifest(raw: &[u8]) -> Result<Manifest, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| format!("manifest is not JSON: {e}"))?;
    if v["product"].as_str() != Some("FastRustDesk") {
        return Err("manifest product is not FastRustDesk".into());
    }
    let s = |k: &str| v[k].as_str().unwrap_or("").to_owned();
    let m = Manifest {
        platform: s("platform"),
        build: v["build"].as_i64().unwrap_or(0),
        version: s("version"),
        channel: s("channel"),
        file: s("file"),
        size: v["size"].as_i64().unwrap_or(-1),
        sha256: s("sha256").to_lowercase(),
        min_from_build: v["min_from_build"].as_i64().unwrap_or(0),
    };
    if !valid_platform(&m.platform) {
        return Err(format!("bad platform {:?}", m.platform));
    }
    if m.build <= 0 {
        return Err("build must be a positive integer".into());
    }
    if m.version.is_empty() || m.version.len() > 32 {
        return Err("bad version".into());
    }
    if !CHANNELS.contains(&m.channel.as_str()) {
        return Err(format!("channel must be stable or test, not {:?}", m.channel));
    }
    if !valid_file_name(&m.file) {
        return Err(format!("bad file name {:?}", m.file));
    }
    if m.size <= 0 {
        return Err("bad size".into());
    }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad sha256".into());
    }
    Ok(m)
}

pub fn parse_pubkey(b64: &str) -> Result<sign::PublicKey, String> {
    let raw = base64::decode(b64.trim()).map_err(|_| "release public key is not base64".to_owned())?;
    sign::PublicKey::from_slice(&raw).ok_or_else(|| "release public key must be 32 bytes".to_owned())
}

pub fn verify_release(pk: &sign::PublicKey, manifest: &[u8], sig_b64: &str) -> bool {
    let Ok(sig) = base64::decode(sig_b64.trim()) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, &release_message(manifest), pk)
}

// ------------------------------------------------------------------ queries

type Latest = Option<(i64, String, i64)>;

lazy_static::lazy_static! {
    /// `latest_for` answers for 60 s (D10): every heartbeat asks.
    static ref LATEST: std::sync::Mutex<HashMap<(String, String), (std::time::Instant, Latest)>> = Default::default();
}
const LATEST_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Forget cached answers (SIGUSR1 after `release add/withdraw/promote/target`).
pub fn clear_caches() {
    LATEST.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// Newest active release this device may see. `test` devices see test builds too.
pub async fn latest_for(db: &Database, platform: &str, device_id: &str) -> Latest {
    let key = (platform.to_owned(), device_id.to_owned());
    {
        let m = LATEST.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, v)) = m.get(&key) {
            if at.elapsed() < LATEST_TTL {
                return v.clone();
            }
        }
    }
    let v = latest_for_uncached(db, platform, device_id).await;
    let mut m = LATEST.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() > 10_000 {
        m.clear();
    }
    m.insert(key, (std::time::Instant::now(), v.clone()));
    v
}

async fn latest_for_uncached(db: &Database, platform: &str, device_id: &str) -> Latest {
    let row = db
        .with_conn(|mut c| async move {
            let channel: String =
                sqlx::query("select channel from fast_release_target where device_id=?")
                    .bind(device_id)
                    .fetch_optional(c.deref_mut())
                    .await?
                    .map(|r| r.get::<String, _>(0))
                    .unwrap_or_else(|| "stable".to_owned());
            Ok(sqlx::query(
                "select build, version, manifest from fast_release where platform=? and state='active'
                 and (channel='stable' or ?='test') order by build desc limit 1",
            )
            .bind(platform)
            .bind(&channel)
            .fetch_optional(c.deref_mut())
            .await?)
        })
        .await
        .ok()
        .flatten()?;
    let manifest: String = row.get(2);
    let min_from = parse_manifest(manifest.as_bytes())
        .map(|m| m.min_from_build)
        .unwrap_or(0);
    Some((row.get(0), row.get(1), min_from))
}

lazy_static::lazy_static! {
    /// Last build each device reported, so the heartbeat writes only on change.
    static ref SEEN: std::sync::Mutex<HashMap<String, (String, i64)>> = Default::default();
}

/// Called from the heartbeat with the `fast_update` object the client sends.
/// Returns the hint to put in the answer, if a newer build is available.
pub async fn on_heartbeat(state: &FastState, device_id: &str, v: &Value) -> Option<Value> {
    if !enabled() {
        return None;
    }
    let platform = v["platform"].as_str().unwrap_or("");
    let build = v["build"].as_i64().unwrap_or(0);
    if !valid_platform(platform) || build <= 0 {
        return None;
    }
    let changed = {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let new = (platform.to_owned(), build);
        if seen.get(device_id) != Some(&new) {
            seen.insert(device_id.to_owned(), new);
            true
        } else {
            false
        }
    };
    if changed {
        if let Ok(mut c) = state.db.conn().await {
            let _ = sqlx::query(
                "insert into fast_update_status(device_id, platform, build, version, seen_at)
                 values(?,?,?,?,current_timestamp)
                 on conflict(device_id) do update set platform=excluded.platform,
                 build=excluded.build, version=excluded.version, seen_at=excluded.seen_at",
            )
            .bind(device_id)
            .bind(platform)
            .bind(build)
            .bind(v["version"].as_str().unwrap_or(""))
            .execute(c.deref_mut())
            .await;
        }
    }
    let (latest, version, min_from) = latest_for(&state.db, platform, device_id).await?;
    (latest > build && build >= min_from).then(|| json!({"build": latest, "version": version}))
}

// ------------------------------------------------------------------ device endpoints

/// `POST /api/fast/update/check` `{platform, build}` -> `{manifest, sig, url}` or `{}`.
/// `manifest` is the exact signed text: the client verifies those bytes, not a
/// re-serialisation.
pub async fn check(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    if !enabled() {
        return fast::err(StatusCode::NOT_FOUND, "disabled");
    }
    let dev = match fast::verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let platform = v["platform"].as_str().unwrap_or("");
    let build = v["build"].as_i64().unwrap_or(0);
    let mut out = json!({});
    if let Some((latest, _, min_from)) = latest_for(&state.db, platform, &dev.id).await {
        if latest > build && build >= min_from {
            if let Ok(mut c) = state.db.conn().await {
                if let Ok(Some(r)) = sqlx::query("select manifest, sig from fast_release where platform=? and build=?")
                    .bind(platform)
                    .bind(latest)
                    .fetch_optional(c.deref_mut())
                    .await
                {
                    out = json!({
                        "manifest": r.get::<String, _>(0),
                        "sig": r.get::<String, _>(1),
                        "url": format!("/api/fast/update/file/{platform}/{latest}"),
                    });
                }
            }
        }
    }
    fast::signed(&state, uri.path(), out.to_string(), Some(&dev))
}

/// `(start, end_inclusive)` for a single `bytes=` range; `None` means "send it all".
pub fn parse_range(h: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let h = h.trim();
    if h.is_empty() {
        return Ok(None);
    }
    let r = h.strip_prefix("bytes=").ok_or(())?;
    if r.contains(',') {
        return Err(());
    }
    let (a, b) = r.split_once('-').ok_or(())?;
    let (start, end) = if a.is_empty() {
        // suffix range: last N bytes
        let n: u64 = b.parse().map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        (size.saturating_sub(n), size - 1)
    } else {
        let s: u64 = a.parse().map_err(|_| ())?;
        let e: u64 = if b.is_empty() { size - 1 } else { b.parse().map_err(|_| ())? };
        (s, e.min(size - 1))
    };
    if start > end || start >= size {
        return Err(());
    }
    Ok(Some((start, end)))
}

/// `GET /api/fast/update/file/:platform/:build`, signed, with `Range` support so a
/// slow link can resume. The content is protected by the manifest hash.
pub async fn file(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    Path((platform, build)): Path<(String, i64)>,
) -> Response {
    if !enabled() {
        return fast::err(StatusCode::NOT_FOUND, "disabled");
    }
    if let Err((c, m)) = fast::verify_device(&state, &headers, "GET", uri.path(), b"").await {
        return (c, m).into_response();
    }
    if !valid_platform(&platform) {
        return fast::err(StatusCode::BAD_REQUEST, "bad platform");
    }
    let name: Option<String> = match state.db.conn().await {
        Ok(mut c) => sqlx::query("select file from fast_release where platform=? and build=? and state='active'")
            .bind(&platform)
            .bind(build)
            .fetch_optional(c.deref_mut())
            .await
            .ok()
            .flatten()
            .map(|r| r.get(0)),
        Err(_) => None,
    };
    let Some(name) = name.filter(|n| valid_file_name(n)) else {
        return fast::err(StatusCode::NOT_FOUND, "not found");
    };
    let path = release_dir().join(&platform).join(build.to_string()).join(&name);
    let Ok(mut f) = tokio::fs::File::open(&path).await else {
        log::error!("fast: release file missing: {}", path.display());
        return fast::err(StatusCode::NOT_FOUND, "not found");
    };
    let size = match f.metadata().await {
        Ok(m) if m.len() > 0 => m.len(),
        _ => return fast::err(StatusCode::NOT_FOUND, "not found"),
    };
    let range = headers.get("range").and_then(|v| v.to_str().ok()).unwrap_or("");
    let (start, end, status) = match parse_range(range, size) {
        Ok(None) => (0, size - 1, StatusCode::OK),
        Ok(Some((s, e))) => (s, e, StatusCode::PARTIAL_CONTENT),
        Err(_) => {
            let mut r = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}")) {
                r.headers_mut().insert("content-range", v);
            }
            return r;
        }
    };
    if f.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return fast::err(StatusCode::INTERNAL_SERVER_ERROR, "seek");
    }
    let (mut tx, body) = Body::channel();
    let len = end - start + 1;
    tokio::spawn(async move {
        let mut left = len;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let want = (left as usize).min(buf.len());
            match f.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send_data(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                    left -= n as u64;
                }
            }
        }
    });
    let mut r = Response::new(axum::body::boxed(body));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert("content-type", HeaderValue::from_static("application/octet-stream"));
    h.insert("accept-ranges", HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        h.insert("content-length", v);
    }
    if status == StatusCode::PARTIAL_CONTENT {
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")) {
            h.insert("content-range", v);
        }
    }
    r
}

/// `POST /api/fast/update/report` `{from_build, to_build, state, error}`.
pub async fn report(
    Extension(state): Extension<FastState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match fast::verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let st = v["state"].as_str().unwrap_or("");
    if !matches!(st, "downloading" | "installing" | "ok" | "failed" | "rolled_back") {
        return fast::err(StatusCode::BAD_REQUEST, "bad state");
    }
    let err: String = v["error"].as_str().unwrap_or("").chars().take(500).collect();
    let from = v["from_build"].as_i64().unwrap_or(0);
    let to = v["to_build"].as_i64().unwrap_or(0);
    if let Ok(mut c) = state.db.conn().await {
        let _ = sqlx::query(
            "insert into fast_update_status(device_id, state, from_build, to_build, error, state_at)
             values(?,?,?,?,?,current_timestamp)
             on conflict(device_id) do update set state=excluded.state, from_build=excluded.from_build,
             to_build=excluded.to_build, error=excluded.error, state_at=excluded.state_at",
        )
        .bind(&dev.id)
        .bind(st)
        .bind(from)
        .bind(to)
        .bind(&err)
        .execute(c.deref_mut())
        .await;
    }
    if st == "failed" || st == "rolled_back" {
        log::warn!("fast: update of {} {from}->{to}: {st} {err}", dev.id);
    } else {
        log::info!("fast: update of {} {from}->{to}: {st}", dev.id);
    }
    fast::signed(&state, uri.path(), "{}".to_owned(), Some(&dev))
}

// ------------------------------------------------------------------ user endpoints

async fn status_row(db: &Database, id: &str) -> Value {
    let row = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select platform, build, version, state, from_build, to_build, error,
                 strftime('%Y-%m-%dT%H:%M:%SZ', state_at) from fast_update_status where device_id=?",
            )
            .bind(id)
            .fetch_optional(c.deref_mut())
            .await?)
        })
        .await;
    match row {
        Ok(Some(r)) => json!({
            "platform": r.get::<Option<String>, _>(0),
            "build": r.get::<Option<i64>, _>(1),
            "version": r.get::<Option<String>, _>(2),
            "state": r.get::<Option<String>, _>(3),
            "from_build": r.get::<Option<i64>, _>(4),
            "to_build": r.get::<Option<i64>, _>(5),
            "error": r.get::<Option<String>, _>(6),
            "state_at": r.get::<Option<String>, _>(7),
        }),
        _ => json!({}),
    }
}

/// `GET /api/fast/update/device?id=` -- what the device runs, what it could run.
pub async fn device(
    Extension(state): Extension<FastState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let user = match fast::user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = q.get("id").map(|s| s.trim().to_owned()).unwrap_or_default();
    if fast::owned_peer(&state, &user, &id).await.is_none() {
        return fast::err(StatusCode::OK, "not_found");
    }
    let mut out = status_row(&state.db, &id).await;
    if let Some(p) = out["platform"].as_str().map(|s| s.to_owned()) {
        if let Some((b, v, _)) = latest_for(&state.db, &p, &id).await {
            out["latest"] = json!({"build": b, "version": v});
        }
    }
    out["online"] = json!(fast::online(&state, &id).await);
    out["enabled"] = json!(enabled());
    Json(out).into_response()
}

/// `POST /api/fast/update/push {id}` -- the controller's "update this device".
/// Queued as a heartbeat command; the device still verifies everything and waits
/// until it has no sessions.
pub async fn push(Extension(state): Extension<FastState>, ClientIp(ip): ClientIp,
    headers: HeaderMap, ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>) -> Response {
    if !enabled() {
        return fast::err(StatusCode::OK, "disabled");
    }
    let user = match fast::user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = body["id"].as_str().unwrap_or("").trim().to_owned();
    if fast::owned_peer(&state, &user, &id).await.is_none() {
        return fast::err(StatusCode::OK, "not_found");
    }
    let st = status_row(&state.db, &id).await;
    let (Some(platform), Some(build)) = (st["platform"].as_str(), st["build"].as_i64()) else {
        return fast::err(StatusCode::OK, "unknown_version");
    };
    let Some((latest, version, min_from)) = latest_for(&state.db, platform, &id).await else {
        return fast::err(StatusCode::OK, "up_to_date");
    };
    if latest <= build {
        return fast::err(StatusCode::OK, "up_to_date");
    }
    if build < min_from {
        return fast::err(StatusCode::OK, "too_old");
    }
    if !fast::online(&state, &id).await {
        return fast::err(StatusCode::OK, "offline");
    }
    if let Err(e) = fast::queue_update(&state, &id, json!({"build": latest})).await {
        return crate::api::db_error(&e);
    }
    log::info!("fast: update push {id} {build}->{latest} by {}", user.name);
    Json(json!({"queued": true, "build": latest, "version": version})).into_response()
}

// ------------------------------------------------------------------ CLI (FastRDServer-utils release ...)

async fn file_sha256(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut st = sha256::State::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let r = f.read(&mut buf).await?;
        if r == 0 {
            break;
        }
        st.update(&buf[..r]);
        n += r as u64;
    }
    Ok((fast::hex(&st.finalize().0), n))
}

/// `release add <manifest.json> <manifest.sig> <file>`: verify, copy in, record,
/// prune. `pubkey` is the release public key (base64).
pub async fn cli_add(db: &Database, pubkey: &str, manifest_path: &str, sig_path: &str, file_path: &str) -> Result<String, String> {
    let pk = parse_pubkey(pubkey)?;
    let raw = std::fs::read(manifest_path).map_err(|e| format!("{manifest_path}: {e}"))?;
    let sig = std::fs::read_to_string(sig_path).map_err(|e| format!("{sig_path}: {e}"))?;
    if !verify_release(&pk, &raw, &sig) {
        return Err("signature does not match the release public key".into());
    }
    let m = parse_manifest(&raw)?;
    let src = std::path::Path::new(file_path);
    if src.file_name().and_then(|n| n.to_str()) != Some(m.file.as_str()) {
        return Err(format!("file name differs from the manifest ({})", m.file));
    }
    let (hash, size) = file_sha256(src).await.map_err(|e| format!("{file_path}: {e}"))?;
    if hash != m.sha256 || size as i64 != m.size {
        return Err("file size or sha256 differs from the manifest".into());
    }
    let mut c = db.conn().await.map_err(|e| e.to_string())?;
    let max: i64 = sqlx::query("select coalesce(max(build), 0) from fast_release where platform=?")
        .bind(&m.platform)
        .fetch_one(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if m.build <= max {
        return Err(format!(
            "build {} is not newer than {} already published for {} -- builds must increase",
            m.build, max, m.platform
        ));
    }
    let dir = release_dir().join(&m.platform).join(m.build.to_string());
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let dst = dir.join(&m.file);
    let tmp = dir.join(format!(".{}.part", m.file));
    std::fs::copy(src, &tmp).map_err(|e| format!("copy: {e}"))?;
    std::fs::rename(&tmp, &dst).map_err(|e| format!("rename: {e}"))?;
    std::fs::write(dir.join("manifest.json"), &raw).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("manifest.sig"), sig.trim()).map_err(|e| e.to_string())?;
    sqlx::query(
        "insert into fast_release(platform, build, version, channel, file, size, sha256, manifest, sig)
         values(?,?,?,?,?,?,?,?,?)",
    )
    .bind(&m.platform)
    .bind(m.build)
    .bind(&m.version)
    .bind(&m.channel)
    .bind(&m.file)
    .bind(m.size)
    .bind(&m.sha256)
    .bind(String::from_utf8_lossy(&raw).to_string())
    .bind(sig.trim())
    .execute(c.deref_mut())
    .await
    .map_err(|e| e.to_string())?;
    // prune() takes its own connection; the pool may have only one.
    drop(c);
    let pruned = prune(db, &m.platform).await.unwrap_or_default();
    Ok(format!(
        "Published {} {} (build {}) to channel {}{}",
        m.platform,
        m.version,
        m.build,
        m.channel,
        if pruned.is_empty() { String::new() } else { format!("; pruned builds {pruned:?}") }
    ))
}

/// Keep the newest `KEEP` active releases per channel; delete the rest's files.
async fn prune(db: &Database, platform: &str) -> hbb_common::ResultType<Vec<i64>> {
    let mut c = db.conn().await?;
    let mut gone = Vec::new();
    for ch in CHANNELS {
        let rows = sqlx::query(
            "select build from fast_release where platform=? and channel=? and state='active'
             order by build desc limit -1 offset ?",
        )
        .bind(platform)
        .bind(ch)
        .bind(KEEP)
        .fetch_all(c.deref_mut())
        .await?;
        for r in rows {
            let b: i64 = r.get(0);
            sqlx::query("update fast_release set state='pruned' where platform=? and build=?")
                .bind(platform)
                .bind(b)
                .execute(c.deref_mut())
                .await?;
            let _ = std::fs::remove_dir_all(release_dir().join(platform).join(b.to_string()));
            gone.push(b);
        }
    }
    Ok(gone)
}

pub async fn cli_list(db: &Database) -> hbb_common::ResultType<Vec<String>> {
    let mut c = db.conn().await?;
    let rows = sqlx::query(
        "select platform, build, version, channel, state, size, substr(sha256,1,16), created_at, file
         from fast_release order by platform, build desc",
    )
    .fetch_all(c.deref_mut())
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            format!(
                "{:<14} build {:<4} {:<8} {:<6} {:<9} {:>10} {} {} {}",
                r.get::<String, _>(0),
                r.get::<i64, _>(1),
                r.get::<String, _>(2),
                r.get::<String, _>(3),
                r.get::<String, _>(4),
                r.get::<i64, _>(5),
                r.get::<String, _>(6),
                r.get::<chrono::NaiveDateTime, _>(7),
                r.get::<String, _>(8),
            )
        })
        .collect())
}

/// `withdraw` stops handing a release out (devices never downgrade on their own);
/// `promote` moves a test build to stable.
pub async fn cli_set(db: &Database, what: &str, platform: &str, build: i64) -> hbb_common::ResultType<bool> {
    let mut c = db.conn().await?;
    let q = match what {
        "withdraw" => "update fast_release set state='withdrawn' where platform=? and build=? and state='active'",
        "promote" => "update fast_release set channel='stable' where platform=? and build=? and state='active'",
        _ => return Ok(false),
    };
    Ok(sqlx::query(q)
        .bind(platform)
        .bind(build)
        .execute(c.deref_mut())
        .await?
        .rows_affected()
        > 0)
}

pub async fn cli_target(db: &Database, device: &str, channel: &str) -> hbb_common::ResultType<()> {
    let mut c = db.conn().await?;
    if channel == "stable" {
        sqlx::query("delete from fast_release_target where device_id=?")
            .bind(device)
            .execute(c.deref_mut())
            .await?;
    } else {
        sqlx::query("insert or replace into fast_release_target(device_id, channel) values(?,?)")
            .bind(device)
            .bind(channel)
            .execute(c.deref_mut())
            .await?;
    }
    Ok(())
}

pub async fn cli_status(db: &Database) -> hbb_common::ResultType<Vec<String>> {
    let mut c = db.conn().await?;
    let rows = sqlx::query(
        "select s.device_id, s.platform, s.build, s.version, s.seen_at, s.state, s.from_build, s.to_build,
         s.error, s.state_at, coalesce(t.channel, 'stable')
         from fast_update_status s left join fast_release_target t on t.device_id = s.device_id
         order by s.device_id",
    )
    .fetch_all(c.deref_mut())
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let last = match r.get::<Option<String>, _>(5) {
                Some(st) => format!(
                    "last: {st} {}->{} {} {}",
                    r.get::<Option<i64>, _>(6).unwrap_or(0),
                    r.get::<Option<i64>, _>(7).unwrap_or(0),
                    r.get::<Option<String>, _>(8).unwrap_or_default(),
                    r.get::<Option<chrono::NaiveDateTime>, _>(9).map(|t| t.to_string()).unwrap_or_default()
                ),
                None => String::new(),
            };
            format!(
                "{:<11} {:<14} build {:<4} {:<8} [{}] seen {}  {}",
                r.get::<String, _>(0),
                r.get::<Option<String>, _>(1).unwrap_or_default(),
                r.get::<Option<i64>, _>(2).unwrap_or(0),
                r.get::<Option<String>, _>(3).unwrap_or_default(),
                r.get::<String, _>(10),
                r.get::<Option<chrono::NaiveDateTime>, _>(4).map(|t| t.to_string()).unwrap_or_default(),
                last
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing() {
        assert_eq!(parse_range("", 100), Ok(None));
        assert_eq!(parse_range("bytes=0-", 100), Ok(Some((0, 99))));
        assert_eq!(parse_range("bytes=10-19", 100), Ok(Some((10, 19))));
        assert_eq!(parse_range("bytes=90-200", 100), Ok(Some((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Ok(Some((90, 99))));
        assert!(parse_range("bytes=100-", 100).is_err());
        assert!(parse_range("bytes=5-1", 100).is_err());
        assert!(parse_range("bytes=0-1,3-4", 100).is_err());
        assert!(parse_range("items=0-1", 100).is_err());
    }

    #[test]
    fn file_names() {
        assert!(valid_file_name("FastRustDesk-1.7.0-macos-arm64.zip"));
        assert!(valid_file_name("FastRustDesk-1.7.0+75-install.exe"));
        assert!(!valid_file_name("FastRustDesk-1.6.0-host=a.b+41116,key=xyz,.exe"));
        assert!(!valid_file_name("../etc/passwd"));
        assert!(!valid_file_name(".hidden"));
        assert!(valid_platform("macos-arm64") && !valid_platform("macOS") && !valid_platform("a/b"));
    }

    #[test]
    fn release_signature() {
        let (pk, sk) = sign::gen_keypair();
        let m = br#"{"product":"FastRustDesk","platform":"macos-arm64","build":75,"version":"1.7.0","channel":"stable","file":"a.zip","size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","min_from_build":74}"#;
        let sig = base64::encode(sign::sign_detached(&release_message(m), &sk).to_bytes());
        assert!(verify_release(&pk, m, &sig));
        let parsed = parse_manifest(m).unwrap();
        assert_eq!(parsed.build, 75);
        assert_eq!(parsed.min_from_build, 74);
        // One byte changed -> rejected; a heartbeat-style signature -> rejected.
        let mut bad = m.to_vec();
        bad[60] ^= 1;
        assert!(!verify_release(&pk, &bad, &sig));
        let hb = base64::encode(sign::sign_detached(&fast::response_message("/x", "1", m), &sk).to_bytes());
        assert!(!verify_release(&pk, m, &hb));
        let (other, _) = sign::gen_keypair();
        assert!(!verify_release(&other, m, &sig));
    }

    #[test]
    fn manifest_rejects() {
        let base = json!({"product":"FastRustDesk","platform":"windows-x64","build":75,"version":"1.7.0",
            "channel":"stable","file":"x.exe","size":1,"sha256":"00".repeat(32)});
        assert!(parse_manifest(base.to_string().as_bytes()).is_ok());
        for (k, v) in [("product", json!("RustDesk")), ("channel", json!("beta")), ("build", json!(0)),
                       ("file", json!("a,b.exe")), ("sha256", json!("xyz")), ("platform", json!("Win"))] {
            let mut m = base.clone();
            m[k] = v;
            assert!(parse_manifest(m.to_string().as_bytes()).is_err(), "{k}");
        }
    }
}
