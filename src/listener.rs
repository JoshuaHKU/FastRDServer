//! LOCAL FORK (FastRDServer 1.8.0, D01): how the HTTP API is served.
//!
//! * a plain listener on `API_BIND:<port-2>` (as before), limited by
//!   `FAST_PLAIN_API` through [`PlainScopeLayer`], and
//! * a TLS listener on `API_BIND:FAST_TLS_PORT` (default `<port+4>`), terminated
//!   here with rustls -- no reverse proxy, so the peer address handlers see is
//!   the real client (D02, D04, D06 depend on that).
//!
//! The rustls `ServerConfig` is assembled here rather than by axum-server, so
//! PKCS#8, RSA and SEC1 (EC) keys all load: acme.sh and `openssl ecparam` write
//! SEC1 keys, which axum-server's own PEM loader rejects. The certificate is
//! reloaded on SIGHUP and when its files change (polled every 10 minutes); a
//! failed reload -- typically a half-written file -- keeps the old certificate
//! and retries every 30 seconds, and only a *successful* reload records the new
//! file state.

use crate::switches::{self, PlainApi};
use axum::{
    extract::{connect_info::Connected, ConnectInfo, FromRequest, RequestParts},
    http::{HeaderMap, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use axum_server::{tls_rustls::RustlsConfig, AddrIncomingConfig, HttpConfig};
use hbb_common::{futures::future::BoxFuture, log, tokio};
use hyper::server::conn::AddrStream;
use serde_json::json;
use std::{
    convert::Infallible,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::AtomicU16,
        Arc,
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};
use tower::{Layer, Service};

/// Slow-loris bound: a client must finish its request headers (and its TLS
/// handshake) within this time.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Certificate file poll interval, and retry interval after a failed load.
pub const CERT_POLL: Duration = Duration::from_secs(600);
pub const CERT_RETRY: Duration = Duration::from_secs(30);
/// `tls_expiring` alarm threshold.
pub const CERT_WARN_DAYS: i64 = 20;

pub const DEFAULT_TLS_CERT: &str = "/home/FastRDSvr/tls/fullchain.pem";
pub const DEFAULT_TLS_KEY: &str = "/home/FastRDSvr/tls/key.pem";

/// The configured TLS port, for caps (diagnostic only). 0 = disabled.
pub static TLS_PORT: AtomicU16 = AtomicU16::new(0);

// ------------------------------------------------------------------ peer address

/// The TCP peer of a request, for both listeners. axum 0.5 implements
/// `Connected` only for `SocketAddr` on hyper's `AddrStream`; axum-server hands
/// the make-service the same `&AddrStream` for plain and TLS connections, so
/// one impl covers both and every handler reads the peer the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAddr(pub SocketAddr);

impl Connected<&AddrStream> for PeerAddr {
    fn connect_info(target: &AddrStream) -> Self {
        PeerAddr(target.remote_addr())
    }
}

/// The client's IP as far as this server can know it: the TCP peer, or the
/// rightmost `X-Forwarded-For` entry when the peer is in `TRUSTED_PROXIES`.
/// A client-supplied XFF from anyone else is ignored (D06). With no connection
/// info (in-process tests without it) the address is 0.0.0.0, which is never
/// treated as loopback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

pub fn real_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[ipnetwork::IpNetwork]) -> IpAddr {
    let peer = switches::canonical_ip(peer);
    if !trusted.iter().any(|n| n.contains(peer)) {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .next_back()
        .map(switches::canonical_ip)
        .unwrap_or(peer)
}

#[async_trait::async_trait]
impl<B: Send> FromRequest<B> for ClientIp {
    type Rejection = Infallible;

    async fn from_request(req: &mut RequestParts<B>) -> Result<Self, Self::Rejection> {
        let peer = req
            .extensions()
            .get::<ConnectInfo<PeerAddr>>()
            .map(|c| c.0 .0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        Ok(ClientIp(real_ip(
            peer,
            req.headers(),
            &switches::trusted_proxies(),
        )))
    }
}

// ------------------------------------------------------------------ plain scope

/// What the plain listener still serves under `FAST_PLAIN_API=updates`: the
/// device-signed endpoints a not-yet-upgraded device needs to keep receiving
/// updates, plus health. Every Bearer endpoint is HTTPS-only.
pub fn plain_allowed(method: &Method, path: &str) -> bool {
    let get = method == Method::GET;
    let post = method == Method::POST;
    match path {
        "/api/fast/caps" | "/api/health" => get,
        "/api/heartbeat"
        | "/api/sysinfo"
        | "/api/sysinfo_ver"
        | "/api/fast/update/check"
        | "/api/fast/update/report" => post,
        _ => {
            get && path
                .strip_prefix("/api/fast/update/file/")
                .map(|rest| {
                    let parts: Vec<&str> = rest.split('/').collect();
                    parts.len() == 2 && parts.iter().all(|p| !p.is_empty())
                })
                .unwrap_or(false)
        }
    }
}

pub fn https_required() -> Response {
    (
        StatusCode::UPGRADE_REQUIRED,
        Json(json!({"error": "https_required"})),
    )
        .into_response()
}

#[derive(Clone, Copy)]
pub struct PlainScopeLayer {
    mode: PlainApi,
}

impl PlainScopeLayer {
    pub fn new(mode: PlainApi) -> Self {
        Self { mode }
    }
}

impl<S> Layer<S> for PlainScopeLayer {
    type Service = PlainScope<S>;
    fn layer(&self, inner: S) -> Self::Service {
        PlainScope {
            inner,
            mode: self.mode,
        }
    }
}

#[derive(Clone)]
pub struct PlainScope<S> {
    inner: S,
    mode: PlainApi,
}

impl<S, B> Service<Request<B>> for PlainScope<S>
where
    S: Service<Request<B>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        if self.mode != PlainApi::Full && !plain_allowed(req.method(), req.uri().path()) {
            return Box::pin(async { Ok(https_required()) });
        }
        let fut = self.inner.call(req);
        Box::pin(fut)
    }
}

// ------------------------------------------------------------------ body guard

/// Hard cap on any request body, whatever its headers say (the largest
/// per-route limit, `/api/ab`).
pub const MAX_BODY: usize = 1024 * 1024;
/// The whole body must arrive within this time.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(15);

/// Both listeners, every request (S1):
///
/// * `Transfer-Encoding` of any kind is refused with 400. hyper 0.14 keeps a
///   `Content-Length` that precedes `Transfer-Encoding: chunked` yet decodes the
///   body as chunked, while axum 0.5's `ContentLengthLimit` only looks at the
///   header -- so a lying request could stream an unbounded body into a
///   handler before any signature check. FastRustDesk clients never send
///   chunked bodies.
/// * The body itself is counted while it is read: more than the declared
///   length (or `MAX_BODY`) is an error, and so is taking longer than
///   `BODY_TIMEOUT`.
#[derive(Clone, Copy, Default)]
pub struct BodyGuardLayer;

impl<S> Layer<S> for BodyGuardLayer {
    type Service = BodyGuard<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BodyGuard { inner }
    }
}

#[derive(Clone)]
pub struct BodyGuard<S> {
    inner: S,
}

fn body_error(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// `body`, cut off with an error past `cap` bytes or after `timeout`.
pub fn capped_body(body: hyper::Body, cap: usize, timeout: Duration) -> hyper::Body {
    use hyper::body::HttpBody;
    let deadline = tokio::time::Instant::now() + timeout;
    let stream = hbb_common::futures::stream::unfold(
        (body, 0usize, false),
        move |(mut body, n, done)| async move {
            if done {
                return None;
            }
            match tokio::time::timeout_at(deadline, body.data()).await {
                Err(_) => Some((Err(body_error("request body timed out")), (body, n, true))),
                Ok(None) => None,
                Ok(Some(Err(e))) => Some((
                    Err(std::io::Error::other(e)),
                    (body, n, true),
                )),
                Ok(Some(Ok(chunk))) => {
                    let n = n + chunk.len();
                    if n > cap {
                        Some((Err(body_error("request body too large")), (body, n, true)))
                    } else {
                        Some((Ok(chunk), (body, n, false)))
                    }
                }
            }
        },
    );
    hyper::Body::wrap_stream(stream)
}

impl<S> Service<Request<hyper::Body>> for BodyGuard<S>
where
    S: Service<Request<hyper::Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<hyper::Body>) -> Self::Future {
        if req.headers().contains_key(hyper::header::TRANSFER_ENCODING) {
            return Box::pin(async {
                Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "transfer_encoding_not_supported"})),
                )
                    .into_response())
            });
        }
        let declared = req
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<usize>().ok());
        let cap = declared.unwrap_or(MAX_BODY).min(MAX_BODY);
        let (parts, body) = req.into_parts();
        let req = Request::from_parts(parts, capped_body(body, cap, BODY_TIMEOUT));
        Box::pin(self.inner.call(req))
    }
}

// ------------------------------------------------------------------ TLS config

fn read_der_items(path: &Path) -> Result<Vec<rustls_pemfile::Item>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rd = BufReader::new(f);
    let mut out = Vec::new();
    loop {
        match rustls_pemfile::read_one(&mut rd) {
            Ok(Some(item)) => out.push(item),
            Ok(None) => break,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(out)
}

/// The certificate chain (DER, leaf first) from a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let certs: Vec<Vec<u8>> = read_der_items(path)?
        .into_iter()
        .filter_map(|i| match i {
            rustls_pemfile::Item::X509Certificate(c) => Some(c),
            _ => None,
        })
        .collect();
    if certs.is_empty() {
        return Err(format!("{}: no certificate found", path.display()));
    }
    Ok(certs)
}

/// The first private key in a PEM file: PKCS#8, RSA (PKCS#1) or SEC1 (EC).
pub fn load_key(path: &Path) -> Result<Vec<u8>, String> {
    read_der_items(path)?
        .into_iter()
        .find_map(|i| match i {
            rustls_pemfile::Item::PKCS8Key(k)
            | rustls_pemfile::Item::RSAKey(k)
            | rustls_pemfile::Item::ECKey(k) => Some(k),
            _ => None,
        })
        .ok_or_else(|| format!("{}: no private key found", path.display()))
}

pub fn server_config(cert: &Path, key: &Path) -> Result<rustls::ServerConfig, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(
            certs.into_iter().map(rustls::Certificate).collect(),
            rustls::PrivateKey(key),
        )
        .map_err(|e| format!("certificate/key rejected: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Modification time and size of cert and key: what "the files changed" means.
pub type FileStamp = Option<((SystemTime, u64), (SystemTime, u64))>;

fn stamp_of(p: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// Reload bookkeeping, separate from the timers so it can be tested.
pub struct CertWatcher {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// State of the files at the last *successful* load.
    loaded: FileStamp,
    /// A forced reload (SIGHUP) that has not succeeded yet.
    forced: bool,
}

impl CertWatcher {
    pub fn new(cert: PathBuf, key: PathBuf) -> Self {
        Self {
            cert,
            key,
            loaded: None,
            forced: true,
        }
    }

    pub fn stamp(&self) -> FileStamp {
        Some((stamp_of(&self.cert)?, stamp_of(&self.key)?))
    }

    pub fn force(&mut self) {
        self.forced = true;
    }

    /// `None`: nothing to do. `Some(Ok)`: new config, already recorded as
    /// loaded. `Some(Err)`: try again later; nothing recorded.
    pub fn poll(&mut self) -> Option<Result<rustls::ServerConfig, String>> {
        let now = self.stamp();
        if !self.forced && now == self.loaded {
            return None;
        }
        match server_config(&self.cert, &self.key) {
            Ok(c) => {
                // Record what was there *before* reading: if the file changed
                // again while we read it, the next poll reloads once more.
                self.loaded = now;
                self.forced = false;
                Some(Ok(c))
            }
            Err(e) => Some(Err(e)),
        }
    }
}

// ------------------------------------------------------------------ certificate expiry

pub(crate) fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    Some((tag, &b[hdr..end], &b[end..]))
}

fn der_time(tag: u8, v: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::TimeZone;
    let s = std::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    let (y, rest) = match tag {
        0x17 if s.len() >= 12 => {
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
        }
        0x18 if s.len() >= 14 => (s.get(0..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let n = |a: usize| -> Option<u32> { rest.get(a..a + 2)?.parse().ok() };
    chrono::Utc
        .with_ymd_and_hms(y, n(0)?, n(2)?, n(4)?, n(6)?, n(8)?)
        .single()
}

/// `notAfter` of a DER X.509 certificate.
pub fn cert_not_after(der: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    let (t, cert, _) = der_tlv(der)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, _) = der_tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = tbs;
    // [0] EXPLICIT version, optional.
    if rest.first() == Some(&0xa0) {
        rest = der_tlv(rest)?.2;
    }
    let (_serial, _, r) = der_tlv(rest)?;
    let (_sigalg, _, r) = der_tlv(r)?;
    let (_issuer, _, r) = der_tlv(r)?;
    let (t, validity, _) = der_tlv(r)?;
    if t != 0x30 {
        return None;
    }
    let (_, _, r) = der_tlv(validity)?; // notBefore
    let (tag, v, _) = der_tlv(r)?;
    der_time(tag, v)
}

/// Whole days until the leaf certificate in `path` expires (negative: expired).
pub fn cert_days_left(path: &Path) -> Result<i64, String> {
    let certs = load_certs(path)?;
    let leaf = certs.first().ok_or("no certificate")?;
    let na = cert_not_after(leaf).ok_or("cannot read the certificate's notAfter")?;
    Ok((na - chrono::Utc::now()).num_days())
}

/// `doctor` rollout check: the certificate (and key) load, are not expired,
/// cover `domain`, and chain to `ca` -- i.e. what a 1.8 client will verify.
/// Each line: (ok, text).
pub fn check_cert(
    cert: &Path,
    key: Option<&Path>,
    domain: Option<&str>,
    ca: Option<&Path>,
) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let certs = match load_certs(cert) {
        Ok(c) => c,
        Err(e) => {
            out.push((false, e));
            return out;
        }
    };
    out.push((true, format!("{}: {} certificate(s)", cert.display(), certs.len())));
    if let Some(key) = key {
        match server_config(cert, key) {
            Ok(_) => out.push((true, format!("{}: key loads and is accepted", key.display()))),
            Err(e) => out.push((false, e)),
        }
    }
    let leaf = &certs[0];
    match cert_not_after(leaf) {
        Some(na) => {
            let days = (na - chrono::Utc::now()).num_days();
            let ok = na > chrono::Utc::now() && days >= CERT_WARN_DAYS;
            let what = if na <= chrono::Utc::now() {
                format!("EXPIRED on {}", na.format("%Y-%m-%d"))
            } else {
                format!("valid until {} ({days} days)", na.format("%Y-%m-%d"))
            };
            out.push((ok, what));
        }
        None => out.push((false, "cannot read notAfter".to_owned())),
    }
    let ee = match webpki::EndEntityCert::try_from(leaf.as_slice()) {
        Ok(ee) => ee,
        Err(e) => {
            out.push((false, format!("leaf certificate not parseable: {e:?}")));
            return out;
        }
    };
    match domain {
        Some(d) => match webpki::DnsNameRef::try_from_ascii_str(d) {
            Ok(name) => match ee.verify_is_valid_for_dns_name(name) {
                Ok(()) => out.push((true, format!("covers {d}"))),
                Err(e) => out.push((false, format!("does NOT cover {d} ({e:?})"))),
            },
            Err(_) => out.push((false, format!("{d} is not a valid DNS name"))),
        },
        None => out.push((true, "host name not checked (no --domain)".to_owned())),
    }
    match ca {
        Some(ca) => {
            let roots = match load_certs(ca) {
                Ok(r) => r,
                Err(e) => {
                    out.push((false, e));
                    return out;
                }
            };
            // The chain is checked with rustls-webpki 0.101 (the path validation
            // rustls clients use), not webpki 0.22: 0.22 rejects any CA that
            // carries nameConstraints -- as the private API CA does -- with a
            // misleading UnknownIssuer, although real clients accept the chain.
            use rustls_webpki as rw;
            let mut anchors: Vec<rw::TrustAnchor> = Vec::new();
            for r in roots.iter() {
                match rw::TrustAnchor::try_from_cert_der(r) {
                    Ok(a) => anchors.push(a),
                    Err(e) => out.push((false, format!("{}: not usable as a trust anchor ({e:?})", ca.display()))),
                }
            }
            let inter: Vec<&[u8]> = certs[1..].iter().map(|c| c.as_slice()).collect();
            let algs: &[&rw::SignatureAlgorithm] = &[
                &rw::ECDSA_P256_SHA256,
                &rw::ECDSA_P256_SHA384,
                &rw::ECDSA_P384_SHA256,
                &rw::ECDSA_P384_SHA384,
                &rw::ED25519,
                &rw::RSA_PKCS1_2048_8192_SHA256,
                &rw::RSA_PKCS1_2048_8192_SHA384,
                &rw::RSA_PKCS1_2048_8192_SHA512,
                &rw::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                &rw::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
                &rw::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            ];
            let now = match rw::Time::try_from(SystemTime::now()) {
                Ok(t) => t,
                Err(_) => {
                    out.push((false, "system clock before 1970".to_owned()));
                    return out;
                }
            };
            let ee2 = match rw::EndEntityCert::try_from(certs[0].as_slice()) {
                Ok(e) => e,
                Err(e) => {
                    out.push((false, format!("leaf not parseable ({e:?})")));
                    return out;
                }
            };
            match ee2.verify_for_usage(algs, &anchors, &inter, now, rw::KeyUsage::server_auth(), &[]) {
                Ok(()) => out.push((true, format!("chains to {}", ca.display()))),
                Err(e) => out.push((false, format!("does NOT chain to {} ({e:?})", ca.display()))),
            }
        }
        None => out.push((true, "chain not checked (no --ca)".to_owned())),
    }
    out
}

// ------------------------------------------------------------------ serving

fn http_config() -> HttpConfig {
    HttpConfig::new()
        .http1_header_read_timeout(HEADER_TIMEOUT)
        .build()
}

fn incoming_config() -> AddrIncomingConfig {
    AddrIncomingConfig::new()
        .tcp_nodelay(true)
        .tcp_keepalive(Some(Duration::from_secs(60)))
        .build()
}

pub async fn serve_plain(
    addr: SocketAddr,
    app: Router,
    handle: Option<axum_server::Handle>,
) -> std::io::Result<()> {
    let mut server = axum_server::bind(addr)
        .http_config(http_config())
        .addr_incoming_config(incoming_config());
    if let Some(h) = handle {
        server = server.handle(h);
    }
    server
        .serve(app.into_make_service_with_connect_info::<PeerAddr>())
        .await
}

pub async fn serve_tls(
    addr: SocketAddr,
    app: Router,
    tls: RustlsConfig,
    handle: Option<axum_server::Handle>,
) -> std::io::Result<()> {
    let acceptor =
        axum_server::tls_rustls::RustlsAcceptor::new(tls).handshake_timeout(HANDSHAKE_TIMEOUT);
    let mut server = axum_server::bind(addr)
        .acceptor(acceptor)
        .http_config(http_config())
        .addr_incoming_config(incoming_config());
    if let Some(h) = handle {
        server = server.handle(h);
    }
    server
        .serve(app.into_make_service_with_connect_info::<PeerAddr>())
        .await
}

lazy_static::lazy_static! {
    /// Woken by SIGHUP (see `api::spawn_signals`).
    pub static ref RELOAD: tokio::sync::Notify = tokio::sync::Notify::new();
}

/// Run the TLS listener: wait until the certificate loads, then serve and keep
/// reloading it. Never returns while the process lives (errors are logged).
pub async fn run_tls(addr: SocketAddr, app: Router, cert: PathBuf, key: PathBuf) {
    let mut w = CertWatcher::new(cert, key);
    let mut complained = false;
    let tls = loop {
        match w.poll() {
            Some(Ok(c)) => break RustlsConfig::from_config(Arc::new(c)),
            Some(Err(e)) => {
                if !complained {
                    log::error!("TLS API not started yet: {e} (retrying; FAST_TLS_PORT=0 disables TLS)");
                    complained = true;
                }
                w.force();
            }
            None => {}
        }
        let wait = if w.stamp().is_some() { CERT_RETRY } else { CERT_POLL };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = RELOAD.notified() => {}
        }
    };
    log::info!("HTTPS API listening on {addr}");
    let reload_cfg = tls.clone();
    tokio::spawn(async move {
        let mut next = CERT_POLL;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(next) => {}
                _ = RELOAD.notified() => w.force(),
            }
            next = match w.poll() {
                None => CERT_POLL,
                Some(Ok(c)) => {
                    reload_cfg.reload_from_config(Arc::new(c));
                    log::info!("TLS certificate reloaded");
                    CERT_POLL
                }
                Some(Err(e)) => {
                    log::error!("TLS certificate reload failed, keeping the old one: {e}");
                    w.force();
                    CERT_RETRY
                }
            };
        }
    });
    if let Err(e) = serve_tls(addr, app, tls, None).await {
        log::error!("HTTPS API stopped: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_whitelist() {
        let ok = [
            (Method::GET, "/api/fast/caps"),
            (Method::POST, "/api/heartbeat"),
            (Method::POST, "/api/sysinfo"),
            (Method::POST, "/api/sysinfo_ver"),
            (Method::POST, "/api/fast/update/check"),
            (Method::GET, "/api/fast/update/file/macos-arm64/84"),
            (Method::POST, "/api/fast/update/report"),
            (Method::GET, "/api/health"),
        ];
        for (m, p) in ok {
            assert!(plain_allowed(&m, p), "{m} {p}");
        }
        let no = [
            (Method::POST, "/api/login"),
            (Method::POST, "/api/password"),
            (Method::GET, "/api/ab"),
            (Method::POST, "/api/audit/conn"),
            (Method::GET, "/api/fast/update/device"),
            (Method::POST, "/api/fast/update/push"),
            (Method::POST, "/api/fast/bind"),
            (Method::POST, "/api/fast/wake"),
            (Method::GET, "/api/fast/update/file/x"),
            (Method::GET, "/api/fast/update/file/x/1/2"),
            (Method::POST, "/api/fast/caps"),
            (Method::GET, "/api/heartbeat"),
        ];
        for (m, p) in no {
            assert!(!plain_allowed(&m, p), "{m} {p}");
        }
    }

    #[test]
    fn forged_xff_is_ignored() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        let peer: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(real_ip(peer, &h, &[]), peer);
        // From a trusted proxy, the rightmost entry wins.
        h.insert("x-forwarded-for", "198.51.100.1, 192.0.2.9".parse().unwrap());
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let trusted = switches::parse_nets("10.0.0.0/8");
        assert_eq!(real_ip(proxy, &h, &trusted), "192.0.2.9".parse::<IpAddr>().unwrap());
        // Mapped v4 peer is canonicalised.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(real_ip(mapped, &HeaderMap::new(), &[]), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    async fn drain(b: hyper::Body) -> Result<Vec<u8>, String> {
        hyper::body::to_bytes(b).await.map(|x| x.to_vec()).map_err(|e| e.to_string())
    }

    #[hbb_common::tokio::test]
    async fn capped_body_enforces_cap() {
        let ok = capped_body(hyper::Body::from(vec![1u8; 10]), 10, Duration::from_secs(5));
        assert_eq!(drain(ok).await.unwrap().len(), 10);
        let big = capped_body(hyper::Body::from(vec![1u8; 11]), 10, Duration::from_secs(5));
        assert!(drain(big).await.is_err());
    }

    #[hbb_common::tokio::test]
    async fn capped_body_times_out() {
        let (mut tx, body) = hyper::Body::channel();
        let held = tokio::spawn(async move {
            let _ = tx.send_data(hyper::body::Bytes::from_static(b"x")).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(tx);
        });
        let t0 = std::time::Instant::now();
        let r = drain(capped_body(body, 100, Duration::from_millis(200))).await;
        assert!(r.is_err());
        assert!(t0.elapsed() < Duration::from_secs(2));
        held.abort();
    }

    #[test]
    fn utc_and_generalized_time() {
        let t = der_time(0x17, b"491231235959Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2049-12-31T23:59:59+00:00");
        let t = der_time(0x17, b"500101000000Z").unwrap();
        assert_eq!(t.to_rfc3339(), "1950-01-01T00:00:00+00:00");
        let t = der_time(0x18, b"20991231235959Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2099-12-31T23:59:59+00:00");
        assert!(der_time(0x17, b"garbage").is_none());
    }
}
