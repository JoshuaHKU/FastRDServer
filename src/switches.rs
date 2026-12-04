//! LOCAL FORK (FastRDServer 1.8.0): the compatibility switches of the 1.8
//! rollout (design section 1.3). Defaults are the permissive stage-A values, so
//! 1.7 clients keep working until the switches are turned on.
//!
//! Read on every use, like the 1.6/1.7 switches (`FAST_HEARTBEAT`, ...): they
//! come from the environment or `.env`, both fixed for the life of the process,
//! and reading them is cheap next to the work they guard.

use crate::common::get_arg_or;
use crate::database::TokenKind;
use ipnetwork::IpNetwork;
use std::{net::IpAddr, str::FromStr};

fn yn(name: &str, default: bool) -> bool {
    let d = if default { "Y" } else { "N" };
    match get_arg_or(name, d.to_owned()).trim().to_uppercase().as_str() {
        "Y" | "YES" | "1" | "TRUE" | "ON" => true,
        "N" | "NO" | "0" | "FALSE" | "OFF" => false,
        _ => default,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginPlain {
    Yes,
    Loopback,
    No,
}

/// `FAST_LOGIN_PLAIN=Y|loopback|N` (default Y): whether `/api/login` and
/// `/api/password` accept a plaintext body (D02).
pub fn login_plain() -> LoginPlain {
    match get_arg_or("FAST_LOGIN_PLAIN", "Y".to_owned())
        .trim()
        .to_lowercase()
        .as_str()
    {
        "loopback" | "local" => LoginPlain::Loopback,
        "n" | "no" | "0" | "off" => LoginPlain::No,
        _ => LoginPlain::Yes,
    }
}

/// `FAST_LEGACY_BIND=Y|N` (default Y): bind devices from `RegisterPk.account_token` (D12).
pub fn legacy_bind() -> bool {
    yn("FAST_LEGACY_BIND", true)
}

/// `FAST_LISTPEERS_TOKEN=Y|N` (default N): ListPeers needs a valid credential (D05).
pub fn listpeers_token() -> bool {
    yn("FAST_LISTPEERS_TOKEN", false)
}

/// `FAST_RDV_ONLY=Y|N` (default N): signalling accepts only rdv tokens (D19).
pub fn rdv_only() -> bool {
    yn("FAST_RDV_ONLY", false)
}

/// `FAST_RDV_RAW=Y|N` (default Y): signalling still accepts a raw token. `N`
/// (once every client sends D19 step-2 proofs) accepts only `p1:` proofs.
pub fn rdv_raw() -> bool {
    yn("FAST_RDV_RAW", true)
}

/// Token kinds accepted on the signalling paths (same_account, ListPeers,
/// legacy RegisterPk binding).
pub fn signalling_kinds() -> &'static [TokenKind] {
    if rdv_only() {
        &[TokenKind::Rdv]
    } else {
        &[TokenKind::Rdv, TokenKind::Api]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlainApi {
    Full,
    Updates,
    Off,
}

/// `FAST_PLAIN_API=full|updates|off` (default full): what the plain-HTTP API
/// port still serves (D01).
pub fn plain_api() -> PlainApi {
    match get_arg_or("FAST_PLAIN_API", "full".to_owned())
        .trim()
        .to_lowercase()
        .as_str()
    {
        "updates" => PlainApi::Updates,
        "off" | "n" | "no" => PlainApi::Off,
        _ => PlainApi::Full,
    }
}

/// `TRUSTED_PROXIES`: comma/space separated IPs or CIDRs whose
/// `X-Forwarded-For` is believed. Empty (default): nobody's.
pub fn trusted_proxies() -> Vec<IpNetwork> {
    parse_nets(&get_arg_or("TRUSTED_PROXIES", String::new()))
}

pub fn parse_nets(s: &str) -> Vec<IpNetwork> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .filter_map(|x| IpNetwork::from_str(x).ok())
        .collect()
}

/// `::ffff:a.b.c.d` -> `a.b.c.d`, so one rule covers both spellings.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// 127.0.0.0/8, ::1 and ::ffff:127.0.0.1.
pub fn is_loopback(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_forms() {
        for s in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback(s.parse().unwrap()), "{s}");
        }
        for s in ["192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "0.0.0.0"] {
            assert!(!is_loopback(s.parse().unwrap()), "{s}");
        }
    }

    #[test]
    fn nets() {
        let n = parse_nets("10.0.0.1, 192.0.2.0/24 ::1 bogus");
        assert_eq!(n.len(), 3);
    }
}
