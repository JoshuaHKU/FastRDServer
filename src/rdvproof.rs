//! LOCAL FORK (FastRDServer 1.8, D19 step 2): one-time proofs instead of the
//! raw rdv token on the signalling channel.
//!
//! PunchHoleRequest / RequestRelay / ListPeersRequest travel as plaintext TCP
//! or UDP. With the raw rdv token in them, one captured connection was enough
//! to reach every device of the account without a password until the token
//! expired. A 1.8 client that knows this server supports proofs (login answer
//! `rdv_proof: "p1"`, caps feature `p1`) sends instead, in the same
//! `account_token` string field (no proto change):
//!
//! ```text
//! p1:<kid>:<ts>:<nonce>:<mac>
//!   h     = sha256(rdv_token)                  -- what user_token.token stores (hex)
//!   kid   = hex(h[0..8])                        -- finds the row
//!   k     = sha256("FRD1K" || h)                -- HMAC key; kid reveals nothing of it
//!   mac   = hex(HMAC-SHA256(k, "FRD1P\n" target "\n" ts "\n" nonce))
//!   ts    = unix seconds, nonce = 32 hex chars (16 random bytes)
//!   target = the device ID asked for, or "*list" for ListPeers
//! ```
//!
//! Accepted when |now - ts| <= 120 s, the (kid, nonce) pair has not been seen
//! in the last 240 s, the mac matches a live rdv row of an enabled account,
//! and the target is the one in the request. A captured proof is therefore
//! good for one use, for that one device, for two minutes.
//!
//! Residual risk (design D19): whoever has a copy of the database can compute k
//! and forge proofs -- the same as a leaked rdv token, but still no Bearer.
//! Backups are age-encrypted (D11).

use crate::database::{token_hash, Database, User};
use hbb_common::{
    log,
    sodiumoxide::crypto::{auth::hmacsha256, hash::sha256},
};

pub const PREFIX: &str = "p1:";
pub const LIST_TARGET: &str = "*list";
/// Accepted clock skew either side; the replay cache remembers twice this.
pub const MAX_SKEW_SECS: i64 = 120;

#[derive(Debug, PartialEq, Eq)]
pub struct Proof {
    pub kid: String,
    pub ts: i64,
    pub nonce: String,
    pub mac: String,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `Some` when `s` has the p1 shape (it may still be wrong).
pub fn parse(s: &str) -> Option<Proof> {
    let rest = s.strip_prefix(PREFIX)?;
    let mut it = rest.split(':');
    let (kid, ts, nonce, mac) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || !is_hex(kid, 16) || !is_hex(nonce, 32) || !is_hex(mac, 64) {
        return None;
    }
    if ts.is_empty() || ts.len() > 12 || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Proof {
        kid: kid.to_owned(),
        ts: ts.parse().ok()?,
        nonce: nonce.to_owned(),
        mac: mac.to_owned(),
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// HMAC key from the stored token hash (hex).
fn key_from_hash(h_hex: &str) -> Option<hmacsha256::Key> {
    let h = unhex(h_hex)?;
    let mut m = b"FRD1K".to_vec();
    m.extend_from_slice(&h);
    Some(hmacsha256::Key(sha256::hash(&m).0))
}

fn mac_input(target: &str, ts: i64, nonce: &str) -> Vec<u8> {
    format!("FRD1P\n{target}\n{ts}\n{nonce}").into_bytes()
}

/// The mac a holder of the token with stored hash `h_hex` would send.
pub fn mac_for(h_hex: &str, target: &str, ts: i64, nonce: &str) -> Option<String> {
    let k = key_from_hash(h_hex)?;
    Some(hex(&hmacsha256::authenticate(&mac_input(target, ts, nonce), &k).0))
}

/// Builds a proof from the raw token (the client side; here for tests and the
/// shared test vector).
pub fn make(rdv_token: &str, target: &str, ts: i64, nonce: &str) -> String {
    let h = token_hash(rdv_token);
    let mac = mac_for(&h, target, ts, nonce).unwrap_or_default();
    format!("{PREFIX}{}:{ts}:{nonce}:{mac}", &h[..16])
}

/// Constant-time check of `p.mac` against the row with stored hash `h_hex`.
fn mac_ok(h_hex: &str, target: &str, p: &Proof) -> bool {
    let (Some(k), Some(given)) = (key_from_hash(h_hex), unhex(&p.mac)) else {
        return false;
    };
    let Some(tag) = hmacsha256::Tag::from_slice(&given) else {
        return false;
    };
    hmacsha256::verify(&tag, &mac_input(target, p.ts, &p.nonce), &k)
}

/// Why a proof was refused (logged, never sent to the client).
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    Stale,
    Replayed,
    Unknown,
}

/// Checks the time window and the mac against the candidate rows (normally
/// one: rows whose hash starts with `kid`). The replay cache is consulted only
/// after the mac checks out, so garbage cannot fill it.
pub fn verify(
    p: &Proof,
    target: &str,
    now: i64,
    candidates: &[(String, User)],
    first_use: impl FnOnce(&str) -> bool,
) -> Result<User, Refused> {
    if (now - p.ts).abs() > MAX_SKEW_SECS {
        return Err(Refused::Stale);
    }
    let Some((_, user)) = candidates.iter().find(|(h, _)| mac_ok(h, target, p)) else {
        return Err(Refused::Unknown);
    };
    if !first_use(&format!("p1:{}:{}", p.kid, p.nonce)) {
        return Err(Refused::Replayed);
    }
    Ok(user.clone())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The account behind a signalling credential: a p1 proof for `target`, or
/// (while `FAST_RDV_RAW` allows it) a raw token of the signalling kinds.
/// `Err` only when the database could not answer, so callers can tell "no
/// account" from "could not check" (ListPeers answers empty on the latter).
pub async fn signalling_lookup(db: &Database, credential: &str, target: &str) -> Result<Option<User>, ()> {
    if credential.is_empty() {
        return Ok(None);
    }
    if credential.starts_with(PREFIX) {
        let Some(p) = parse(credential) else {
            log::warn!("signalling: malformed proof");
            return Ok(None);
        };
        let rows = db.rdv_rows_by_kid(&p.kid).await.map_err(|e| {
            log::warn!("signalling: proof lookup failed: {e}");
        })?;
        return Ok(match verify(&p, target, now_secs(), &rows, |k| {
            crate::ratelimit::RDV_PROOFS.first_use(k)
        }) {
            Ok(u) => Some(u),
            Err(r) => {
                log::warn!("signalling: proof refused ({r:?}) for target {target}");
                None
            }
        });
    }
    if !crate::switches::rdv_raw() {
        return Ok(None);
    }
    db.user_by_token(credential, crate::switches::signalling_kinds())
        .await
        .map_err(|e| {
            log::warn!("signalling: token lookup failed: {e}");
        })
}

/// `signalling_lookup` where a database error counts as "no account": a
/// password prompt, never a wrong grant.
pub async fn signalling_user(db: &Database, credential: &str, target: &str) -> Option<User> {
    signalling_lookup(db, credential, target).await.ok().flatten()
}

/// Rate-limit key for a signalling credential: proofs are unique per request,
/// so they are counted by the token they stand for.
pub fn credential_key(credential: &str) -> String {
    match parse(credential) {
        Some(p) => format!("p1:{}", p.kid),
        None => credential.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shared with the client (src/hbbs_http/fast_auth.rs): both sides must
    /// produce exactly this string.
    pub const VECTOR_TOKEN: &str = "frd-test-rdv-token-0123456789abcdef";
    pub const VECTOR_TARGET: &str = "123456789";
    pub const VECTOR_TS: i64 = 1_800_000_000;
    pub const VECTOR_NONCE: &str = "000102030405060708090a0b0c0d0e0f";
    pub const VECTOR: &str = "p1:956682efda64da51:1800000000:000102030405060708090a0b0c0d0e0f:0b67d0271db7678e3ecd215b48127bf4bbcf366857b1363587f7234f427121ab";

    fn refused(r: Result<User, Refused>) -> Refused {
        match r {
            Err(e) => e,
            Ok(u) => panic!("accepted for {}", u.name),
        }
    }

    fn user(name: &str) -> User {
        User {
            name: name.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn shape() {
        let s = make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE);
        let p = parse(&s).unwrap();
        assert_eq!(p.kid.len(), 16);
        assert_eq!(&token_hash(VECTOR_TOKEN)[..16], p.kid);
        assert!(parse("p1:zz").is_none());
        assert!(parse(&format!("{s}:extra")).is_none());
        assert!(parse(&s.replace("p1:", "p2:")).is_none());
        assert!(parse(&s.to_uppercase().replacen("P1:", "p1:", 1)).is_none(), "hex must be lower case");
        // Computed independently (Python hashlib/hmac) from the spec above; the
        // client test asserts the same string.
        assert_eq!(s, VECTOR);
        println!("vector: {s}");
    }

    #[test]
    fn verification_rules() {
        let h = token_hash(VECTOR_TOKEN);
        let rows = vec![(h.clone(), user("alice"))];
        let s = make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE);
        let p = parse(&s).unwrap();
        let fresh = |_: &str| true;
        assert_eq!(verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, fresh).unwrap().name, "alice");
        // Window edges.
        assert!(verify(&p, VECTOR_TARGET, VECTOR_TS + 120, &rows, fresh).is_ok());
        assert_eq!(refused(verify(&p, VECTOR_TARGET, VECTOR_TS + 121, &rows, fresh)), Refused::Stale);
        assert_eq!(refused(verify(&p, VECTOR_TARGET, VECTOR_TS - 121, &rows, fresh)), Refused::Stale);
        // Another target, another token, a tampered mac.
        assert_eq!(refused(verify(&p, "987654321", VECTOR_TS, &rows, fresh)), Refused::Unknown);
        assert_eq!(refused(verify(&p, LIST_TARGET, VECTOR_TS, &rows, fresh)), Refused::Unknown);
        let other = vec![(token_hash("another"), user("bob"))];
        assert_eq!(refused(verify(&p, VECTOR_TARGET, VECTOR_TS, &other, fresh)), Refused::Unknown);
        let mut bad = parse(&s).unwrap();
        bad.mac.replace_range(0..1, if bad.mac.starts_with('0') { "1" } else { "0" });
        assert_eq!(refused(verify(&bad, VECTOR_TARGET, VECTOR_TS, &rows, fresh)), Refused::Unknown);
        // Replay: the cache is asked only after the mac is right.
        let cache = crate::ratelimit::ReplayCache::default();
        assert!(verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, |k| cache.first_use(k)).is_ok());
        assert_eq!(
            refused(verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, |k| cache.first_use(k))),
            Refused::Replayed
        );
        let mut asked = false;
        let _ = verify(&bad, VECTOR_TARGET, VECTOR_TS, &rows, |_| {
            asked = true;
            true
        });
        assert!(!asked, "a wrong mac must not reach the replay cache");
    }

    #[test]
    fn rate_limit_key_is_per_token() {
        let a = make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE);
        let b = make(VECTOR_TOKEN, "999", VECTOR_TS + 1, "ffffffffffffffffffffffffffffffff");
        assert_eq!(credential_key(&a), credential_key(&b));
        assert_eq!(credential_key("raw-token"), "raw-token");
    }
}
