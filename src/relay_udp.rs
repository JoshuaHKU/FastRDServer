//! FastRDServer 1.9.1 (FastRustDesk 1.9 P1-c): the relay also accepts KCP
//! over UDP, on the same port number as its TCP listener.
//!
//! Each leg of a relayed session (controller <-> relay, relay <-> controlled
//! side) is a transport of its own: a KCP leg is terminated here and handed to
//! `make_pair_` as an ordinary framed stream, so pairing, the licence key
//! check, rate limits, the blacklist and the usage table are the TCP ones, and
//! a KCP leg pairs with a TCP leg just as well. Loss on a leg is repaired on
//! that leg's round trip instead of the end-to-end one, and without TCP's
//! congestion back-off.
//!
//! A session starts with a kcp-sys SYN whose connection data is the hello
//! `FRR1 || fec_k`. With `fec_k > 0` every datagram of the session, the SYN
//! included, carries the 5-byte XOR-FEC header of FastRustDesk's P1-b
//! (`kcp_stream.rs` in the client); the FEC codec below is a copy of that one
//! and `fec_wire_vector` pins the format on both sides. The client chooses FEC
//! (off by default); the relay mirrors it.
//!
//! Switches (env or .env): `FAST_RELAY_UDP=Y|N` (default Y),
//! `FAST_RELAY_UDP_FEC=Y|N` (default Y: accept sessions that ask for FEC).
//!
//! Abuse limits: UDP sources can be spoofed, so a session is only created for
//! a well-formed hello from a non-blocked IP, at most `PER_IP_NEW` new sessions
//! per IP per `PER_IP_WINDOW`, at most `MAX_SESSIONS` in all, and a session that
//! does not complete the handshake within `ACCEPT_TIMEOUT` is dropped. The
//! SYN-ACK is no larger than the SYN, so the port is no amplifier.
//!
//! 1.9.2 (FastRustDesk P1-e): leg round-trip times. Each KCP leg's pump
//! measures its own leg with kcp-sys PINGs (the far endpoint answers them
//! itself), and once two KCP legs are paired, the relay answers a client's
//! path probe (`FRP1` PING) with a PONG that also carries the *other* leg's
//! round trip (`PL || u32 BE ms`, right after the probe's sequence number). The
//! controller adds it to its own leg to get the relay path end to end. Older
//! clients ignore the extra bytes: they are inside the echoed padding.

use hbb_common::{
    bytes::BytesMut,
    log,
    tcp::{DynTcpStream, FramedStream},
    tokio::{
        self,
        net::UdpSocket,
        sync::{mpsc, oneshot},
    },
    bytes_codec::BytesCodec,
    tokio_util::codec::Framed,
};
use kcp_sys::{
    endpoint::{KcpEndpoint, KcpPacketReceiver, KcpPakcetSender},
    packet_def::KcpPacket,
};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const HELLO: &[u8; 4] = b"FRR1";
pub(crate) const KCP_HDR: usize = 14;
const SYN_FLAG: u8 = 0x01;
const MAX_SESSIONS: usize = 256;
pub(crate) const PER_IP_NEW: usize = 8;
const PER_IP_WINDOW: Duration = Duration::from_secs(30);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_QUEUE: usize = 1024;

// P1-e leg timing. kcp-sys flags: PING 0x20, PONG 0x40 (a PONG is the PING
// echoed with PONG added).
const F_PING: u8 = 0x20;
const F_PONG: u8 = 0x40;
/// Client path probes (FastRustDesk 1.9 P1-d).
const PROBE_MAGIC: &[u8; 4] = b"FRP1";
/// The relay's own leg pings.
const LEG_MAGIC: &[u8; 4] = b"FRS1";
/// Where the peer-leg time goes in a probe reply: after magic and seq.
const PEER_AT: usize = KCP_HDR + 8;
pub const RTT_UNKNOWN: u32 = u32::MAX;
const LEG_BURST: u32 = 5;
const LEG_BURST_GAP: Duration = Duration::from_millis(20);
const LEG_GAP: Duration = Duration::from_secs(2);
const LEG_SAMPLES: usize = 8;

/// One KCP leg's round-trip time and, once paired, the other leg's.
#[derive(Clone)]
pub struct LegRtt {
    pub own: Arc<AtomicU32>,
    pub peer: Arc<Mutex<Option<Arc<AtomicU32>>>>,
}

impl LegRtt {
    fn new() -> Self {
        Self {
            own: Arc::new(AtomicU32::new(RTT_UNKNOWN)),
            peer: Arc::new(Mutex::new(None)),
        }
    }

    fn peer_ms(&self) -> u32 {
        self.peer
            .lock()
            .ok()
            .and_then(|p| p.as_ref().map(|a| a.load(Ordering::Relaxed)))
            .unwrap_or(RTT_UNKNOWN)
    }
}

/// The relay's answer to a client path probe, or None if `d` is not one.
fn probe_reply(d: &[u8], peer_ms: u32) -> Option<Vec<u8>> {
    if d.len() < PEER_AT + 6 || d[12] & F_PING == 0 || d[12] & F_PONG != 0 {
        return None;
    }
    if &d[KCP_HDR..KCP_HDR + 4] != PROBE_MAGIC {
        return None;
    }
    let mut r = d.to_vec();
    r[12] |= F_PONG;
    r[PEER_AT..PEER_AT + 2].copy_from_slice(b"PL");
    r[PEER_AT + 2..PEER_AT + 6].copy_from_slice(&peer_ms.to_be_bytes());
    Some(r)
}

/// This leg's own pings and their replies.
struct LegTimer {
    seq: u32,
    sent: VecDeque<(u32, tokio::time::Instant)>,
    samples: VecDeque<u32>,
    next_at: tokio::time::Instant,
}

impl LegTimer {
    fn new() -> Self {
        Self {
            seq: 0,
            sent: VecDeque::new(),
            samples: VecDeque::new(),
            next_at: tokio::time::Instant::now() + LEG_BURST_GAP,
        }
    }

    fn ping(&mut self, hdr: &[u8; 12]) -> Vec<u8> {
        let mut p = Vec::with_capacity(32);
        p.extend_from_slice(hdr);
        p.push(F_PING);
        p.push(0);
        p.extend_from_slice(LEG_MAGIC);
        p.extend_from_slice(&self.seq.to_be_bytes());
        p.resize(32, 0);
        let now = tokio::time::Instant::now();
        self.sent.push_back((self.seq, now));
        if self.sent.len() > 16 {
            self.sent.pop_front();
        }
        self.seq += 1;
        self.next_at = now + if self.seq < LEG_BURST { LEG_BURST_GAP } else { LEG_GAP };
        p
    }

    /// Consumes a reply to our own ping; the median of recent samples goes
    /// to `own`.
    fn on_reply(&mut self, d: &[u8], hdr: &Option<[u8; 12]>, own: &AtomicU32) -> bool {
        if d.len() < KCP_HDR + 8 || d[12] & F_PONG == 0 || &d[KCP_HDR..KCP_HDR + 4] != LEG_MAGIC {
            return false;
        }
        if hdr.map(|h| d[..12] == h).unwrap_or(false) {
            let seq = u32::from_be_bytes([d[18], d[19], d[20], d[21]]);
            if let Some(i) = self.sent.iter().position(|(s, _)| *s == seq) {
                let (_, t) = self.sent.remove(i).unwrap();
                self.samples.push_back(t.elapsed().as_millis() as u32);
                if self.samples.len() > LEG_SAMPLES {
                    self.samples.pop_front();
                }
                let mut v: Vec<u32> = self.samples.iter().copied().collect();
                v.sort_unstable();
                own.store(v[v.len() / 2], Ordering::Relaxed);
            }
        }
        true
    }
}

pub fn enabled() -> bool {
    !crate::common::get_arg_or("FAST_RELAY_UDP", "Y".to_owned())
        .trim()
        .eq_ignore_ascii_case("N")
}

fn fec_allowed() -> bool {
    !crate::common::get_arg_or("FAST_RELAY_UDP_FEC", "Y".to_owned())
        .trim()
        .eq_ignore_ascii_case("N")
}

/// A KCP leg ready for `make_pair_`. `guard` keeps the KCP endpoint and its
/// UDP pump alive; drop it together with `stream`.
pub struct Accepted {
    pub stream: FramedStream,
    pub addr: SocketAddr,
    pub fec_k: u8,
    pub guard: SessionGuard,
    pub rtt: LegRtt,
}

pub struct SessionGuard {
    _endpoint: KcpEndpoint,
    stop: Option<oneshot::Sender<()>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

/// If `pkt` is the first datagram of a relay session, its FEC group size
/// (0 = no FEC). Anything else is not allowed to create state.
pub fn parse_hello(pkt: &[u8]) -> Option<u8> {
    let plain = |p: &[u8], k: u8| {
        p.len() == KCP_HDR + HELLO.len() + 1
            && p[12] & SYN_FLAG != 0
            && &p[KCP_HDR..KCP_HDR + 4] == HELLO
            && p[KCP_HDR + 4] == k
    };
    if plain(pkt, 0) {
        return Some(0);
    }
    if pkt.len() > FEC_HDR && pkt[0] == FEC_MAGIC {
        let (index, count) = (pkt[3], pkt[4]);
        if (1..=16).contains(&count) && index < count && plain(&pkt[FEC_HDR..], count) {
            return Some(count);
        }
    }
    None
}

struct Entry {
    tx: mpsc::Sender<Vec<u8>>,
    ip: IpAddr,
    created: Instant,
}

/// Receive loop of the relay's UDP socket: routes datagrams to sessions by
/// source address and starts a session for each valid hello.
pub async fn serve(
    udp: Arc<UdpSocket>,
    blocked: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    out: mpsc::Sender<Accepted>,
) {
    let mut sessions: HashMap<SocketAddr, Entry> = HashMap::new();
    let mut buf = vec![0u8; 2048];
    let mut last_sweep = Instant::now();
    loop {
        let (n, addr) = match udp.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                // ICMP port-unreachable from a vanished client surfaces here
                // on some platforms; it is not fatal for the socket.
                log::debug!("relay udp recv_from: {}", e);
                continue;
            }
        };
        let addr = hbb_common::try_into_v4(addr);
        if last_sweep.elapsed() > Duration::from_secs(5) {
            sessions.retain(|_, e| !e.tx.is_closed());
            last_sweep = Instant::now();
        }
        let pkt = &buf[..n];
        if let Some(e) = sessions.get(&addr) {
            match e.tx.try_send(pkt.to_vec()) {
                Ok(()) => continue,
                // Full: drop the datagram, as the network would.
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    sessions.remove(&addr);
                }
            }
        }
        let Some(fec_k) = parse_hello(pkt) else {
            continue;
        };
        if fec_k > 0 && !fec_allowed() {
            continue;
        }
        let ip = addr.ip();
        if blocked(ip) {
            continue;
        }
        sessions.retain(|_, e| !e.tx.is_closed());
        let recent = sessions
            .values()
            .filter(|e| e.ip == ip && e.created.elapsed() < PER_IP_WINDOW)
            .count();
        if sessions.len() >= MAX_SESSIONS || recent >= PER_IP_NEW {
            log::warn!(
                "relay udp: refusing a session from {} ({} live, {} new from it)",
                addr,
                sessions.len(),
                recent
            );
            continue;
        }
        let (tx, rx) = mpsc::channel(SESSION_QUEUE);
        sessions.insert(
            addr,
            Entry {
                tx,
                ip,
                created: Instant::now(),
            },
        );
        tokio::spawn(session(udp.clone(), addr, fec_k, pkt.to_vec(), rx, out.clone()));
    }
}

pub(crate) fn kcp_factory() -> kcp_sys::endpoint::KcpConfigFactory {
    // Same tuning as the client's FastKcpOpts default (turbo, resend 2,
    // 10 ms tick).
    Box::new(|conv| {
        let mut c = kcp_sys::ffi_safe::KcpConfig::new_turbo(conv);
        c.resend = Some(2);
        c.interval = Some(10);
        c
    })
}

async fn session(
    udp: Arc<UdpSocket>,
    peer: SocketAddr,
    fec_k: u8,
    first: Vec<u8>,
    rx: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Accepted>,
) {
    let mut endpoint = KcpEndpoint::new();
    endpoint.set_kcp_config_factory(kcp_factory());
    endpoint.run().await;
    let input = endpoint.input_sender();
    let Some(output) = endpoint.output_receiver() else {
        return;
    };
    let (stop_tx, stop_rx) = oneshot::channel();
    let mut dec = FecDecoder::new();
    for d in dec.push(&first, fec_k > 0) {
        if d.len() >= KCP_HDR {
            let _ = input.send(BytesMut::from(&d[..]).into()).await;
        }
    }
    let rtt = LegRtt::new();
    tokio::spawn(pump(udp, peer, fec_k, rx, input, output, stop_rx, dec, rtt.clone()));
    let conn_id = match tokio::time::timeout(ACCEPT_TIMEOUT, endpoint.accept()).await {
        Ok(Ok(c)) => c,
        _ => {
            log::debug!("relay udp: handshake from {} did not complete", peer);
            let _ = stop_tx.send(());
            return;
        }
    };
    let ok = endpoint
        .conn_data(&conn_id)
        .map(|d| d.len() == 5 && &d[..4] == HELLO && d[4] == fec_k)
        .unwrap_or(false);
    let Some(stream) = (if ok {
        kcp_sys::stream::KcpStream::new(&endpoint, conn_id)
    } else {
        None
    }) else {
        let _ = stop_tx.send(());
        return;
    };
    let stream = FramedStream(
        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
        peer,
        None,
        0,
    );
    let guard = SessionGuard {
        _endpoint: endpoint,
        stop: Some(stop_tx),
    };
    let _ = out
        .send(Accepted {
            stream,
            addr: peer,
            fec_k,
            guard,
            rtt,
        })
        .await;
}

/// Moves datagrams between the shared socket and one session's KCP endpoint,
/// adding / removing the FEC layer.
#[allow(clippy::too_many_arguments)]
async fn pump(
    udp: Arc<UdpSocket>,
    peer: SocketAddr,
    fec_k: u8,
    mut rx: mpsc::Receiver<Vec<u8>>,
    input: KcpPakcetSender,
    mut output: KcpPacketReceiver,
    mut stop: oneshot::Receiver<()>,
    mut dec: FecDecoder,
    rtt: LegRtt,
) {
    let fec = fec_k > 0;
    let mut enc = FecEncoder::new(fec_k);
    let flush = Duration::from_millis(FEC_FLUSH_MS);
    let mut flush_at: Option<tokio::time::Instant> = None;
    // P1-e: this leg's KCP header, learnt from our own output, and its timer.
    let mut hdr: Option<[u8; 12]> = None;
    let mut timer = LegTimer::new();
    loop {
        let sleep = async {
            match flush_at {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        // Datagrams this turn wants to send, through the FEC layer.
        let mut send: Vec<Vec<u8>> = Vec::new();
        tokio::select! {
            _ = &mut stop => break,
            Some(data) = output.recv() => {
                let data: KcpPacket = data;
                let data = data.inner();
                if data.len() >= KCP_HDR {
                    let mut h = [0u8; 12];
                    h.copy_from_slice(&data[..12]);
                    hdr = Some(h);
                }
                send.push(data.to_vec());
            }
            _ = tokio::time::sleep_until(timer.next_at), if hdr.is_some() => {
                if let Some(h) = hdr {
                    send.push(timer.ping(&h));
                }
            }
            _ = sleep => {
                flush_at = None;
                if let Some(p) = enc.finish() {
                    let _ = udp.send_to(&p, peer).await;
                }
            }
            r = rx.recv() => {
                let Some(pkt) = r else { break };
                for d in dec.push(&pkt, fec) {
                    if d.len() < KCP_HDR {
                        continue;
                    }
                    if timer.on_reply(&d, &hdr, &rtt.own) {
                        continue;
                    }
                    if let Some(r) = probe_reply(&d, rtt.peer_ms()) {
                        send.push(r);
                        continue;
                    }
                    let _ = input.send(BytesMut::from(&d[..]).into()).await;
                }
            }
        }
        let mut dead = false;
        for data in send {
            let (pkt, parity) = enc.push(&data);
            if udp.send_to(&pkt, peer).await.is_err() {
                dead = true;
                break;
            }
            if let Some(p) = parity {
                let _ = udp.send_to(&p, peer).await;
                flush_at = None;
            } else if fec && flush_at.is_none() {
                flush_at = Some(tokio::time::Instant::now() + flush);
            }
        }
        if dead {
            break;
        }
    }
    if dec.repaired > 0 {
        log::info!(
            "relay udp {}: FEC repaired {} datagrams without retransmission",
            peer,
            dec.repaired
        );
    }
}

// ---------------------------------------------------------------------------
// XOR FEC, copied from FastRustDesk `src/kcp_stream.rs` (P1-b). Keep the two in
// step: `fec_wire_vector` below and its twin in the client pin the format.
//   [0xF1][group u16 BE][index u8][count u8] payload
// index < count: data; index == count: parity = XOR of (len u16 BE || data).
// ---------------------------------------------------------------------------

const FEC_MAGIC: u8 = 0xF1;
const FEC_HDR: usize = 5;
const FEC_FLUSH_MS: u64 = 5;
const FEC_KEEP_GROUPS: usize = 64;

pub(crate) struct FecEncoder {
    k: u8,
    group: u16,
    count: u8,
    parity: Vec<u8>,
}

impl FecEncoder {
    pub(crate) fn new(k: u8) -> Self {
        Self {
            k,
            group: 0,
            count: 0,
            parity: Vec::new(),
        }
    }

    fn hdr(group: u16, index: u8, count: u8) -> [u8; FEC_HDR] {
        let g = group.to_be_bytes();
        [FEC_MAGIC, g[0], g[1], index, count]
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
        if self.k == 0 {
            return (data.to_vec(), None);
        }
        let mut out = Vec::with_capacity(FEC_HDR + data.len());
        out.extend_from_slice(&Self::hdr(self.group, self.count, self.k));
        out.extend_from_slice(data);
        xor_into(&mut self.parity, data);
        self.count += 1;
        let parity = if self.count >= self.k {
            self.finish()
        } else {
            None
        };
        (out, parity)
    }

    pub(crate) fn finish(&mut self) -> Option<Vec<u8>> {
        if self.count == 0 {
            return None;
        }
        let mut out = Vec::with_capacity(FEC_HDR + self.parity.len());
        out.extend_from_slice(&Self::hdr(self.group, self.count, self.count));
        out.extend_from_slice(&self.parity);
        self.parity.clear();
        self.count = 0;
        self.group = self.group.wrapping_add(1);
        Some(out)
    }
}

fn xor_into(acc: &mut Vec<u8>, data: &[u8]) {
    let need = 2 + data.len();
    if acc.len() < need {
        acc.resize(need, 0);
    }
    let l = (data.len() as u16).to_be_bytes();
    acc[0] ^= l[0];
    acc[1] ^= l[1];
    for (a, b) in acc[2..].iter_mut().zip(data) {
        *a ^= *b;
    }
}

#[derive(Default)]
struct FecGroup {
    data: HashMap<u8, Vec<u8>>,
    parity: Option<(u8, Vec<u8>)>,
    repaired: bool,
}

pub(crate) struct FecDecoder {
    groups: VecDeque<(u16, FecGroup)>,
    repaired: u64,
}

impl FecDecoder {
    pub(crate) fn new() -> Self {
        Self {
            groups: Default::default(),
            repaired: 0,
        }
    }

    fn group(&mut self, id: u16) -> &mut FecGroup {
        if let Some(i) = self.groups.iter().position(|g| g.0 == id) {
            return &mut self.groups[i].1;
        }
        if self.groups.len() >= FEC_KEEP_GROUPS {
            self.groups.pop_front();
        }
        self.groups.push_back((id, FecGroup::default()));
        &mut self.groups.back_mut().unwrap().1
    }

    pub(crate) fn push(&mut self, pkt: &[u8], fec: bool) -> Vec<Vec<u8>> {
        if !fec {
            return vec![pkt.to_vec()];
        }
        if pkt.len() <= FEC_HDR || pkt[0] != FEC_MAGIC {
            return vec![];
        }
        let id = u16::from_be_bytes([pkt[1], pkt[2]]);
        let (index, count) = (pkt[3], pkt[4]);
        let body = &pkt[FEC_HDR..];
        let mut out = Vec::new();
        let g = self.group(id);
        if index < count {
            if g.data.contains_key(&index) {
                return out;
            }
            g.data.insert(index, body.to_vec());
            out.push(body.to_vec());
        } else if index == count && g.parity.is_none() {
            g.parity = Some((count, body.to_vec()));
        } else {
            return out;
        }
        if !g.repaired {
            if let Some((count, parity)) = &g.parity {
                if g.data.len() + 1 == *count as usize {
                    let mut acc = parity.clone();
                    for d in g.data.values() {
                        xor_into(&mut acc, d);
                    }
                    if acc.len() >= 2 {
                        let len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
                        if len > 0 && 2 + len <= acc.len() {
                            let missing = (0..*count).find(|i| !g.data.contains_key(i));
                            if let Some(m) = missing {
                                let d = acc[2..2 + len].to_vec();
                                g.data.insert(m, d.clone());
                                g.repaired = true;
                                out.push(d);
                                self.repaired += 1;
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same vector is asserted in FastRustDesk `kcp_stream.rs`
    /// (`fec_tests::fec_wire_vector`); a change on one side fails both.
    #[test]
    fn fec_wire_vector() {
        let mut enc = FecEncoder::new(2);
        let (a, p0) = enc.push(b"abc");
        let (b, p1) = enc.push(b"de");
        assert_eq!(a, [0xF1, 0, 0, 0, 2, b'a', b'b', b'c']);
        assert_eq!(b, [0xF1, 0, 0, 1, 2, b'd', b'e']);
        assert!(p0.is_none());
        // parity = (00 03 'a' 'b' 'c') ^ (00 02 'd' 'e' 00)
        assert_eq!(
            p1.unwrap(),
            [0xF1, 0, 0, 2, 2, 0, 1, b'a' ^ b'd', b'b' ^ b'e', b'c']
        );
    }

    #[test]
    fn single_loss_is_repaired() {
        let data: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 50 + i as usize * 31]).collect();
        for lost in 0..4 {
            let mut enc = FecEncoder::new(4);
            let mut dec = FecDecoder::new();
            let mut wire = vec![];
            for d in &data {
                let (p, par) = enc.push(d);
                wire.push(p);
                wire.extend(par);
            }
            let mut got = vec![];
            for (i, p) in wire.iter().enumerate() {
                if i != lost {
                    got.extend(dec.push(p, true));
                }
            }
            got.sort();
            let mut want = data.clone();
            want.sort();
            assert_eq!(got, want);
            assert_eq!(dec.repaired, 1);
        }
    }

    fn syn(k: u8) -> Vec<u8> {
        let mut p = vec![7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, SYN_FLAG, 0];
        p.extend_from_slice(HELLO);
        p.push(k);
        p
    }

    #[test]
    fn hello_parsing() {
        assert_eq!(parse_hello(&syn(0)), Some(0));
        let mut enc = FecEncoder::new(4);
        assert_eq!(parse_hello(&enc.push(&syn(4)).0), Some(4));
        // FEC header and hello disagree on k.
        let mut enc = FecEncoder::new(4);
        assert_eq!(parse_hello(&enc.push(&syn(3)).0), None);
        // Plain hello that claims FEC.
        assert_eq!(parse_hello(&syn(4)), None);
        // Not a SYN.
        let mut p = syn(0);
        p[12] = 0x08;
        assert_eq!(parse_hello(&p), None);
        // Wrong magic, short, empty.
        let mut p = syn(0);
        p[KCP_HDR] = b'X';
        assert_eq!(parse_hello(&p), None);
        assert_eq!(parse_hello(&[0xF1, 0, 0, 0, 1]), None);
        assert_eq!(parse_hello(&[]), None);
    }
}
