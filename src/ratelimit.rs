//! LOCAL FORK (FastRDServer 1.8.0, D06): in-memory rate limits and the
//! password-hash gate.
//!
//! Everything here is per process and forgotten on restart, which is fine: the
//! point is to make online guessing and request floods expensive, not to keep a
//! permanent record. `prune` (every 10 minutes from the maintenance task) keeps
//! the maps from growing without bound when keys are attacker-chosen.
//!
//! Keys for the non-login limits are *credentials* (token, device id), not IPs:
//! devices at home reach the server's domain through the router's hairpin NAT,
//! so many of them share one source IP and an IP limit would hit them together.

use hbb_common::tokio::{
    self,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding one of these maps leaves only counters behind;
    // carrying on with them is better than taking the API down.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ------------------------------------------------------------------ token bucket

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// `cap` requests, refilled evenly over `per`.
pub struct RateLimiter {
    cap: f64,
    per: Duration,
    map: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new(cap: u32, per: Duration) -> Self {
        Self {
            cap: cap.max(1) as f64,
            per,
            map: Default::default(),
        }
    }

    fn refill(&self, b: &mut Bucket, now: Instant) {
        let dt = now.saturating_duration_since(b.last).as_secs_f64();
        let rate = self.cap / self.per.as_secs_f64().max(0.001);
        b.tokens = (b.tokens + dt * rate).min(self.cap);
        b.last = now;
    }

    /// Take one token for `key`; false when the bucket is empty.
    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    fn allow_at(&self, key: &str, now: Instant) -> bool {
        let mut m = lock(&self.map);
        let b = m.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.cap,
            last: now,
        });
        self.refill(b, now);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether `key` could take a token now, without taking it.
    pub fn has_budget(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut m = lock(&self.map);
        match m.get_mut(key) {
            None => true,
            Some(b) => {
                self.refill(b, now);
                b.tokens >= 1.0
            }
        }
    }

    /// Drop buckets that have refilled completely: they carry no state.
    pub fn prune(&self) {
        let now = Instant::now();
        let mut m = lock(&self.map);
        m.retain(|_, b| now.saturating_duration_since(b.last) < self.per);
    }

    pub fn len(&self) -> usize {
        lock(&self.map).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ------------------------------------------------------------------ logins

/// Failed logins per (name, IP) before that pair is locked out.
pub const PAIR_MAX_FAILS: u32 = 5;
pub const PAIR_WINDOW: Duration = Duration::from_secs(300);
pub const PAIR_LOCK: Duration = Duration::from_secs(300);
/// Login requests per IP (any outcome).
pub const IP_MAX_LOGINS: u32 = 20;
pub const IP_WINDOW: Duration = Duration::from_secs(300);
/// Failures per name, from anywhere, before every further attempt is slowed.
pub const NAME_MAX_FAILS: u32 = 30;
pub const NAME_WINDOW: Duration = Duration::from_secs(3600);
pub const NAME_DELAY: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
struct Window {
    count: u32,
    start: Instant,
    locked_until: Option<Instant>,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            count: 0,
            start: now,
            locked_until: None,
        }
    }
}

pub struct LoginGuard {
    per_ip: RateLimiter,
    pairs: Mutex<HashMap<String, Window>>,
    names: Mutex<HashMap<String, Window>>,
    /// Failure log throttle: last line per IP and how many were folded into it.
    logged: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self {
            per_ip: RateLimiter::new(IP_MAX_LOGINS, IP_WINDOW),
            pairs: Default::default(),
            names: Default::default(),
            logged: Default::default(),
        }
    }
}

fn pair_key(name: &str, ip: IpAddr) -> String {
    format!("{name}|{ip}")
}

impl LoginGuard {
    /// Counts this request against the IP. False -> answer 429.
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.per_ip.allow(&ip.to_string())
    }

    pub fn locked(&self, name: &str, ip: IpAddr) -> bool {
        self.locked_at(name, ip, Instant::now())
    }

    fn locked_at(&self, name: &str, ip: IpAddr, now: Instant) -> bool {
        lock(&self.pairs)
            .get(&pair_key(name, ip))
            .and_then(|w| w.locked_until)
            .map(|t| now < t)
            .unwrap_or(false)
    }

    pub fn note_failure(&self, name: &str, ip: IpAddr) {
        self.note_failure_at(name, ip, Instant::now())
    }

    fn note_failure_at(&self, name: &str, ip: IpAddr, now: Instant) {
        {
            let mut m = lock(&self.pairs);
            let w = m.entry(pair_key(name, ip)).or_insert(Window::new(now));
            if now.saturating_duration_since(w.start) > PAIR_WINDOW {
                *w = Window {
                    locked_until: w.locked_until,
                    ..Window::new(now)
                };
            }
            w.count += 1;
            if w.count >= PAIR_MAX_FAILS {
                w.locked_until = Some(now + PAIR_LOCK);
                w.count = 0;
                w.start = now;
            }
        }
        let mut m = lock(&self.names);
        let w = m.entry(name.to_owned()).or_insert(Window::new(now));
        if now.saturating_duration_since(w.start) > NAME_WINDOW {
            *w = Window::new(now);
        }
        w.count += 1;
    }

    pub fn clear(&self, name: &str, ip: IpAddr) {
        lock(&self.pairs).remove(&pair_key(name, ip));
    }

    /// Extra wait for a name under sustained attack. Applied *before* taking a
    /// hash permit, so slowed attempts do not occupy the hash workers.
    pub fn name_delay(&self, name: &str) -> Option<Duration> {
        self.name_delay_at(name, Instant::now())
    }

    fn name_delay_at(&self, name: &str, now: Instant) -> Option<Duration> {
        let m = lock(&self.names);
        let w = m.get(name)?;
        (now.saturating_duration_since(w.start) <= NAME_WINDOW && w.count >= NAME_MAX_FAILS)
            .then_some(NAME_DELAY)
    }

    /// `Some(n)`: log this failure now, mentioning `n` folded since the last
    /// line. `None`: stay quiet (at most one line per IP per minute).
    pub fn should_log(&self, ip: IpAddr) -> Option<u32> {
        let now = Instant::now();
        let mut m = lock(&self.logged);
        match m.get_mut(&ip) {
            Some((at, folded)) if now.saturating_duration_since(*at) < Duration::from_secs(60) => {
                *folded += 1;
                None
            }
            Some((at, folded)) => {
                let n = *folded;
                *at = now;
                *folded = 0;
                Some(n)
            }
            None => {
                m.insert(ip, (now, 0));
                Some(0)
            }
        }
    }

    pub fn prune(&self) {
        let now = Instant::now();
        self.per_ip.prune();
        lock(&self.pairs).retain(|_, w| {
            now.saturating_duration_since(w.start) <= PAIR_WINDOW
                || w.locked_until.map(|t| now < t).unwrap_or(false)
        });
        lock(&self.names).retain(|_, w| now.saturating_duration_since(w.start) <= NAME_WINDOW);
        lock(&self.logged)
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < Duration::from_secs(600));
    }
}

// ------------------------------------------------------------------ hash gate

/// Argon2 is deliberately slow (~64 MB, a few hundred ms). Run it off the async
/// workers, at most `HASH_WORKERS` at a time; a request that cannot get a permit
/// within `HASH_WAIT` is answered 429 rather than queued indefinitely.
pub const HASH_WORKERS: usize = 2;
pub const HASH_WAIT: Duration = Duration::from_secs(3);

#[derive(Debug, PartialEq, Eq)]
pub struct HashBusy;

#[derive(Clone)]
pub struct HashGate {
    sem: Arc<Semaphore>,
    wait: Duration,
}

impl Default for HashGate {
    fn default() -> Self {
        Self::new(HASH_WORKERS, HASH_WAIT)
    }
}

impl HashGate {
    pub fn new(workers: usize, wait: Duration) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(workers.max(1))),
            wait,
        }
    }

    pub async fn permit(&self) -> Result<OwnedSemaphorePermit, HashBusy> {
        match tokio::time::timeout(self.wait, self.sem.clone().acquire_owned()).await {
            Ok(Ok(p)) => Ok(p),
            _ => Err(HashBusy),
        }
    }

    /// Run `f` on the blocking pool while holding a permit.
    pub async fn run<T, F>(&self, f: F) -> Result<T, HashBusy>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.permit().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|_| HashBusy)
    }
}

// ------------------------------------------------------------------ replay cache

/// Sealed login payloads seen in the last `REPLAY_TTL` (D02, 240 s). The timestamp
/// check alone leaves a window in which the same box can be sent again.
/// Twice the accepted clock skew: a box is accepted for MAX_SKEW either side
/// of its stamp, so it must be remembered for the whole span.
pub const REPLAY_TTL: Duration = Duration::from_secs(2 * hbb_common::sealed::MAX_SKEW_SECS as u64);

#[derive(Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<String, Instant>>,
}

impl ReplayCache {
    /// True the first time `key` is seen within the TTL.
    pub fn first_use(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut m = lock(&self.seen);
        if let Some(t) = m.get(key) {
            if now.saturating_duration_since(*t) < REPLAY_TTL {
                return false;
            }
        }
        m.insert(key.to_owned(), now);
        true
    }

    pub fn prune(&self) {
        let now = Instant::now();
        lock(&self.seen).retain(|_, t| now.saturating_duration_since(*t) < REPLAY_TTL);
    }
}

// ------------------------------------------------------------------ all of it

/// Bearer calls per token per minute.
pub const BEARER_PER_MIN: u32 = 120;
/// Device-signed calls per device per minute.
pub const DEVICE_PER_MIN: u32 = 60;
/// ListPeers per credential per minute (rendezvous side).
pub const LISTPEERS_PER_MIN: u32 = 20;
/// 1.8 (D14): notify/test sends to every channel; per account per minute.
pub const NOTIFY_TEST_PER_MIN: u32 = 3;
/// Requests per IP per minute that present a token which does not resolve
/// (Bearer and ListPeers alike), S9.
pub const BAD_TOKEN_PER_MIN: u32 = 20;

pub struct Limits {
    pub login: LoginGuard,
    pub bearer: RateLimiter,
    /// Unknown Bearer tokens, keyed by client IP.
    pub bearer_fail: RateLimiter,
    pub device: RateLimiter,
    pub hash: HashGate,
    pub replay: ReplayCache,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            login: LoginGuard::default(),
            bearer: RateLimiter::new(BEARER_PER_MIN, Duration::from_secs(60)),
            bearer_fail: RateLimiter::new(BAD_TOKEN_PER_MIN, Duration::from_secs(60)),
            device: RateLimiter::new(DEVICE_PER_MIN, Duration::from_secs(60)),
            hash: HashGate::default(),
            replay: ReplayCache::default(),
        }
    }
}

impl Limits {
    pub fn prune(&self) {
        self.login.prune();
        self.bearer.prune();
        self.bearer_fail.prune();
        self.device.prune();
        self.replay.prune();
        LISTPEERS.prune();
        LISTPEERS_FAIL.prune();
        NOTIFY_TEST.prune();
        RDV_PROOFS.prune();
    }
}

lazy_static::lazy_static! {
    /// The rendezvous server has no handle on the API's `Limits`.
    pub static ref LISTPEERS: RateLimiter =
        RateLimiter::new(LISTPEERS_PER_MIN, Duration::from_secs(60));
    /// D19 step 2: (kid, nonce) of accepted signalling proofs, for 240 s.
    pub static ref RDV_PROOFS: ReplayCache = ReplayCache::default();
    /// 1.8 (D14): notify/test, keyed by account.
    pub static ref NOTIFY_TEST: RateLimiter =
        RateLimiter::new(NOTIFY_TEST_PER_MIN, Duration::from_secs(60));
    /// ListPeers with a token that does not resolve, keyed by source IP.
    pub static ref LISTPEERS_FAIL: RateLimiter =
        RateLimiter::new(BAD_TOKEN_PER_MIN, Duration::from_secs(60));
}

/// ListPeers, before the token lookup: without a token the request counts
/// against its IP; with one, an IP that has run out of bad-token budget is
/// refused without a lookup.
pub fn listpeers_pre(token: &str, ip: IpAddr) -> bool {
    let ip = crate::switches::canonical_ip(ip);
    if token.is_empty() {
        LISTPEERS.allow(&format!("ip:{ip}"))
    } else {
        LISTPEERS_FAIL.has_budget(&ip.to_string())
    }
}

/// ListPeers, after the lookup of a non-empty token.
pub fn listpeers_post(token: &str, resolved: bool, ip: IpAddr) -> bool {
    if resolved {
        LISTPEERS.allow(&format!("tok:{}", crate::database::token_hash(token)))
    } else {
        LISTPEERS_FAIL.allow(&crate::switches::canonical_ip(ip).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bucket_refills() {
        let r = RateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(r.allow_at("k", t0));
        assert!(r.allow_at("k", t0));
        assert!(r.allow_at("k", t0));
        assert!(!r.allow_at("k", t0));
        // Another key is independent.
        assert!(r.allow_at("other", t0));
        // One token per 20 s.
        assert!(r.allow_at("k", t0 + Duration::from_secs(21)));
        assert!(!r.allow_at("k", t0 + Duration::from_secs(22)));
    }

    #[test]
    fn per_token_counting() {
        let r = RateLimiter::new(BEARER_PER_MIN, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..BEARER_PER_MIN {
            assert!(r.allow_at("tokA", t0));
        }
        assert!(!r.allow_at("tokA", t0));
        assert!(r.allow_at("tokB", t0), "a different token has its own budget");
    }

    #[test]
    fn pair_lockout() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        for _ in 0..PAIR_MAX_FAILS - 1 {
            g.note_failure_at("u", a, t0);
        }
        assert!(!g.locked_at("u", a, t0));
        g.note_failure_at("u", a, t0);
        assert!(g.locked_at("u", a, t0));
        // Same name from elsewhere is not locked; same IP other name neither.
        assert!(!g.locked_at("u", ip("192.0.2.2"), t0));
        assert!(!g.locked_at("v", a, t0));
        assert!(!g.locked_at("u", a, t0 + PAIR_LOCK + Duration::from_secs(1)));
    }

    #[test]
    fn name_delay_after_many_failures() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        for i in 0..NAME_MAX_FAILS {
            assert!(g.name_delay_at("admin", t0).is_none());
            g.note_failure_at("admin", ip(&format!("198.51.100.{}", i % 250 + 1)), t0);
        }
        assert_eq!(g.name_delay_at("admin", t0), Some(NAME_DELAY));
        assert!(g.name_delay_at("admin", t0 + NAME_WINDOW + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn per_ip_login_cap() {
        let g = LoginGuard::default();
        let a = ip("203.0.113.9");
        for _ in 0..IP_MAX_LOGINS {
            assert!(g.ip_allowed(a));
        }
        assert!(!g.ip_allowed(a));
        assert!(g.ip_allowed(ip("203.0.113.10")));
    }

    #[test]
    fn failure_log_is_throttled() {
        let g = LoginGuard::default();
        let a = ip("192.0.2.77");
        assert_eq!(g.should_log(a), Some(0));
        assert_eq!(g.should_log(a), None);
        assert_eq!(g.should_log(a), None);
        assert_eq!(g.should_log(ip("192.0.2.78")), Some(0));
    }

    #[test]
    fn has_budget_does_not_consume() {
        let r = RateLimiter::new(1, Duration::from_secs(60));
        assert!(r.has_budget("k"));
        assert!(r.has_budget("k"));
        assert!(r.allow("k"));
        assert!(!r.has_budget("k"));
    }

    /// S9: random tokens from one IP share that IP's bucket.
    #[test]
    fn listpeers_bad_tokens_keyed_by_ip() {
        let a = ip("192.0.2.201");
        for i in 0..BAD_TOKEN_PER_MIN {
            let t = format!("random{i}");
            assert!(listpeers_pre(&t, a));
            assert!(listpeers_post(&t, false, a));
        }
        assert!(!listpeers_pre("yet-another", a), "no lookup once the IP is out of budget");
        assert!(listpeers_pre("x", ip("192.0.2.202")));
        // A resolving token from elsewhere uses its own bucket.
        assert!(listpeers_post("good", true, ip("192.0.2.203")));
    }

    #[test]
    fn replay_ttl_covers_both_skews() {
        assert_eq!(REPLAY_TTL.as_secs(), 2 * hbb_common::sealed::MAX_SKEW_SECS as u64);
    }

    #[test]
    fn replay_cache() {
        let c = ReplayCache::default();
        assert!(c.first_use("a"));
        assert!(!c.first_use("a"));
        assert!(c.first_use("b"));
    }

    #[test]
    fn prune_drops_idle() {
        let r = RateLimiter::new(2, Duration::from_millis(1));
        r.allow("x");
        std::thread::sleep(Duration::from_millis(5));
        r.prune();
        assert!(r.is_empty());
    }

    #[hbb_common::tokio::test]
    async fn hash_gate_times_out_when_full() {
        let g = HashGate::new(1, Duration::from_millis(100));
        let held = g.permit().await.unwrap();
        assert_eq!(g.permit().await.err(), Some(HashBusy));
        drop(held);
        assert_eq!(g.run(|| 7).await, Ok(7));
    }
}
