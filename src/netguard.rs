//! LOCAL FORK (FastRDServer 1.8.0, D14): SSRF guard for user-configured
//! notification URLs (WeCom / Bark / webhook).
//!
//! A signed-in user chooses where the server POSTs. Without a guard that is a
//! way to make the server reach its own plain ports, the router's admin page
//! (via hairpin NAT on our own domain), cloud metadata or anything else on the
//! LAN. Rules:
//!
//! - only `http` / `https`; every address the host resolves to must be public
//!   (one private answer rejects the whole URL);
//! - our own host names (the relay host from `-r`, plus `FAST_SELF_HOSTS`) and
//!   the addresses they resolve to are refused;
//! - `NOTIFY_ALLOW_HOSTS` lists host names exempt from the address rules (for
//!   a deliberately local receiver);
//! - the request goes to exactly the checked addresses (`resolve_to_addrs`, so
//!   no DNS rebinding between check and use), with no proxy, no redirects and
//!   a 5 s timeout.

use crate::common::get_arg_or;
use hbb_common::{log, tokio};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const SELF_TTL: Duration = Duration::from_secs(3600);

/// Why a URL was refused. `code()` is what the API returns (`bad_url`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    Scheme,
    SelfHost,
    Unresolved,
    Blocked(IpAddr),
}

impl Refused {
    pub fn code(&self) -> &'static str {
        "bad_url"
    }
    /// Short reason for logs and the API `detail`; never contains the URL
    /// (WeCom and Bark keys live in it).
    pub fn reason(&self) -> String {
        match self {
            Refused::Malformed => "not a valid URL".into(),
            Refused::Scheme => "only http and https are allowed".into(),
            Refused::SelfHost => "points at this server".into(),
            Refused::Unresolved => "host does not resolve".into(),
            Refused::Blocked(_) => "resolves to a private or reserved address".into(),
        }
    }
}

/// A URL that passed the check, with the addresses the request must use.
#[derive(Debug, Clone)]
pub struct Checked {
    pub url: url::Url,
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

// ------------------------------------------------------------------ address rules

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Embedded IPv4: mapped ::ffff:a.b.c.d, compatible ::a.b.c.d, NAT64
    // 64:ff9b::/96, 6to4 2002:ab:cd::/16 -- judged by the IPv4 inside.
    let v4 = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if s[..5] == [0, 0, 0, 0, 0] && (s[5] == 0xffff || s[5] == 0) {
        return blocked_v4(v4(s[6], s[7]));
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return blocked_v4(v4(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return blocked_v4(v4(s[1], s[2]));
    }
    (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
        || (s[0] == 0x2001 && s[1] == 0) // 2001::/32 Teredo
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // 100::/64 discard
}

/// Private, loopback, link-local, CGNAT, reserved, multicast or otherwise not
/// a public unicast address.
pub fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => blocked_v6(v6),
    }
}

// ------------------------------------------------------------------ configuration

fn host_list(s: &str) -> HashSet<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect()
}

fn allow_hosts() -> HashSet<String> {
    host_list(&get_arg_or("NOTIFY_ALLOW_HOSTS", String::new()))
}

/// Our own host names: the relay host(s) of `-r` and `FAST_SELF_HOSTS`.
fn self_hosts() -> HashSet<String> {
    let mut out = host_list(&get_arg_or("FAST_SELF_HOSTS", String::new()));
    for r in crate::common::get_arg("relay-servers").split(',') {
        let r = r.trim();
        if r.is_empty() {
            continue;
        }
        // host, host:port, [v6]:port
        let h = if let Some(rest) = r.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else if r.matches(':').count() == 1 {
            r.split(':').next().unwrap_or("")
        } else {
            r
        };
        let h = h.trim_end_matches('.').to_ascii_lowercase();
        if !h.is_empty() {
            out.insert(h);
        }
    }
    out
}

lazy_static::lazy_static! {
    /// Addresses our own host names resolve to, refreshed hourly.
    static ref SELF_ADDRS: Mutex<(Option<Instant>, HashSet<IpAddr>)> = Mutex::new((None, HashSet::new()));
}

async fn lookup(host: &str, port: u16) -> Vec<SocketAddr> {
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(it)) => it.collect(),
        _ => Vec::new(),
    }
}

async fn self_addrs() -> HashSet<IpAddr> {
    {
        let g = SELF_ADDRS.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.map(|t| t.elapsed() < SELF_TTL).unwrap_or(false) {
            return g.1.clone();
        }
    }
    let mut set = HashSet::new();
    for h in self_hosts() {
        if let Ok(ip) = h.parse::<IpAddr>() {
            set.insert(ip);
            continue;
        }
        for a in lookup(&h, 0).await {
            set.insert(a.ip());
        }
    }
    let mut g = SELF_ADDRS.lock().unwrap_or_else(|e| e.into_inner());
    // Keep the old answer when a refresh comes back empty (resolver hiccup).
    if !set.is_empty() || g.0.is_none() {
        g.1 = set;
    }
    g.0 = Some(Instant::now());
    g.1.clone()
}

/// Unwraps `::ffff:a.b.c.d` so it compares equal to the plain IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

// ------------------------------------------------------------------ the check

/// Syntax-only part: scheme, host present. Used by `check` and by tests.
fn parse(raw: &str) -> Result<(url::Url, String, u16), Refused> {
    let u = url::Url::parse(raw.trim()).map_err(|_| Refused::Malformed)?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(Refused::Scheme);
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(Refused::Malformed);
    }
    let host = match u.host() {
        Some(url::Host::Domain(d)) => d.trim_end_matches('.').to_ascii_lowercase(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(Refused::Malformed),
    };
    let port = u.port_or_known_default().ok_or(Refused::Malformed)?;
    Ok((u, host, port))
}

/// Judges resolved addresses; split out so the rules are testable without DNS.
fn judge(
    host: &str,
    addrs: &[SocketAddr],
    allowed: &HashSet<String>,
    own_hosts: &HashSet<String>,
    own_addrs: &HashSet<IpAddr>,
) -> Result<(), Refused> {
    if own_hosts.contains(host) {
        return Err(Refused::SelfHost);
    }
    if addrs.is_empty() {
        return Err(Refused::Unresolved);
    }
    if allowed.contains(host) {
        return Ok(());
    }
    for a in addrs {
        let ip = canonical(a.ip());
        if blocked_ip(ip) {
            return Err(Refused::Blocked(ip));
        }
        if own_addrs.contains(&ip) {
            return Err(Refused::SelfHost);
        }
    }
    Ok(())
}

/// Parses `raw`, resolves its host and checks every answer.
pub async fn check(raw: &str) -> Result<Checked, Refused> {
    let (url, host, port) = parse(raw)?;
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => lookup(&host, port).await,
    };
    judge(&host, &addrs, &allow_hosts(), &self_hosts(), &self_addrs().await)?;
    Ok(Checked { url, host, addrs })
}

/// A client bound to the checked addresses: no proxy, no redirects, 5 s.
/// Built per send because `resolve` is a whole-client setting.
pub fn client_for(c: &Checked) -> reqwest::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(SEND_TIMEOUT);
    if c.host.parse::<IpAddr>().is_err() {
        b = b.resolve_to_addrs(&c.host, &c.addrs);
    }
    b.build()
}

/// Logs a refusal without the URL.
pub fn log_refused(kind: &str, r: &Refused) {
    log::warn!("fast: notify via {kind} refused: {}", r.reason());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn address_classes() {
        for s in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.252", "169.254.169.254",
            "100.64.0.1", "100.127.255.255", "198.18.0.1", "198.19.255.255", "240.0.0.1",
            "255.255.255.255", "224.0.0.1", "0.0.0.0", "0.1.2.3", "192.0.0.8", "192.0.2.1",
            "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:192.168.1.1", "::127.0.0.1", "64:ff9b::a00:1",
            "2002:c0a8:101::1", "2001:0:4136:e378::1", "2001:db8::1",
        ] {
            assert!(blocked_ip(ip(s)), "{s} must be blocked");
        }
        for s in [
            "8.8.8.8", "1.1.1.1", "100.128.0.1", "198.20.0.1", "223.5.5.5",
            "2606:4700:4700::1111", "2400:3200::1", "::ffff:8.8.8.8", "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!blocked_ip(ip(s)), "{s} must be allowed");
        }
    }

    #[test]
    fn syntax() {
        assert_eq!(parse("ftp://x.example/").unwrap_err(), Refused::Scheme);
        assert_eq!(parse("file:///etc/passwd").unwrap_err(), Refused::Scheme);
        assert_eq!(parse("not a url").unwrap_err(), Refused::Malformed);
        assert_eq!(parse("http://u:p@x.example/").unwrap_err(), Refused::Malformed);
        // Decimal / octal / hex IPv4 forms are normalised by the url crate.
        assert_eq!(parse("http://2130706433/").unwrap().1, "127.0.0.1");
        assert_eq!(parse("http://0177.0.0.1/").unwrap().1, "127.0.0.1");
        assert_eq!(parse("http://0x7f.1/").unwrap().1, "127.0.0.1");
        let (_, h, p) = parse("https://Hook.Example.COM./x").unwrap();
        assert_eq!((h.as_str(), p), ("hook.example.com", 443));
    }

    fn sa(s: &str) -> SocketAddr {
        SocketAddr::new(ip(s), 443)
    }

    #[test]
    fn judging() {
        let none: HashSet<String> = HashSet::new();
        let noip: HashSet<IpAddr> = HashSet::new();
        let own: HashSet<String> = ["home.example".to_owned()].into();
        let own_ip: HashSet<IpAddr> = [ip("9.9.9.9")].into();
        // One private answer among public ones rejects.
        assert!(matches!(
            judge("h.example", &[sa("8.8.8.8"), sa("10.0.0.1")], &none, &none, &noip),
            Err(Refused::Blocked(_))
        ));
        assert!(judge("h.example", &[sa("8.8.8.8")], &none, &none, &noip).is_ok());
        assert_eq!(judge("h.example", &[], &none, &none, &noip), Err(Refused::Unresolved));
        // Our own name and our own public address.
        assert_eq!(judge("home.example", &[sa("8.8.8.8")], &none, &own, &noip), Err(Refused::SelfHost));
        assert_eq!(judge("x.example", &[sa("9.9.9.9")], &none, &none, &own_ip), Err(Refused::SelfHost));
        assert_eq!(
            judge("x.example", &[sa("::ffff:9.9.9.9")], &none, &none, &own_ip),
            Err(Refused::SelfHost)
        );
        // Allow-list exempts address rules but not the self-host rule.
        let allow: HashSet<String> = ["lan-hook.local".to_owned(), "home.example".to_owned()].into();
        assert!(judge("lan-hook.local", &[sa("192.168.1.5")], &allow, &none, &noip).is_ok());
        assert_eq!(judge("home.example", &[sa("8.8.8.8")], &allow, &own, &noip), Err(Refused::SelfHost));
    }

    #[test]
    fn relay_hosts_are_self() {
        assert_eq!(host_list(" a.example, B.example. c"), ["a.example", "b.example", "c"].iter().map(|s| s.to_string()).collect());
    }

    #[hbb_common::tokio::test]
    async fn literal_private_ip_rejected_without_dns() {
        assert!(matches!(check("http://127.0.0.1:41114/api/health").await, Err(Refused::Blocked(_))));
        assert!(matches!(check("http://[::1]/").await, Err(Refused::Blocked(_))));
        assert!(matches!(check("http://2130706433/").await, Err(Refused::Blocked(_))));
        assert!(matches!(check("http://localhost/").await, Err(Refused::Blocked(_)) | Err(Refused::Unresolved)));
    }
}
