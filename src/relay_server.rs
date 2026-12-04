use async_speed_limit::Limiter;
use async_trait::async_trait;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    futures_util::{sink::SinkExt, stream::StreamExt},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    sleep,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{Mutex, RwLock},
        time::{interval, Duration},
    },
    ResultType,
};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, HashSet},
    io::prelude::*,
    io::Error,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};

type Usage = (usize, usize, usize, usize);

lazy_static::lazy_static! {
    static ref PEERS: Mutex<HashMap<String, Box<dyn StreamTrait>>> = Default::default();
    static ref USAGE: RwLock<HashMap<String, Usage>> = Default::default();
    static ref BLACKLIST: RwLock<HashSet<String>> = Default::default();
    static ref BLOCKLIST: RwLock<HashSet<String>> = Default::default();
}

static DOWNGRADE_THRESHOLD_100: AtomicUsize = AtomicUsize::new(66); // 0.66
static DOWNGRADE_START_CHECK: AtomicUsize = AtomicUsize::new(1_800_000); // in ms
static LIMIT_SPEED: AtomicUsize = AtomicUsize::new(32 * 1024 * 1024); // in bit/s
static TOTAL_BANDWIDTH: AtomicUsize = AtomicUsize::new(1024 * 1024 * 1024); // in bit/s
static SINGLE_BANDWIDTH: AtomicUsize = AtomicUsize::new(128 * 1024 * 1024); // in bit/s
const BLACKLIST_FILE: &str = "blacklist.txt";
const BLOCKLIST_FILE: &str = "blocklist.txt";

#[tokio::main(flavor = "multi_thread")]
pub async fn start_with_bind(
    bind_addr: Option<IpAddr>,
    port: &str,
    key: &str,
) -> ResultType<()> {
    let key = get_server_sk(key);
    if let Ok(mut file) = std::fs::File::open(BLACKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!(
        "#blacklist({}): {}",
        BLACKLIST_FILE,
        BLACKLIST.read().await.len()
    );
    if let Ok(mut file) = std::fs::File::open(BLOCKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!(
        "#blocklist({}): {}",
        BLOCKLIST_FILE,
        BLOCKLIST.read().await.len()
    );
    let port: u16 = port.parse()?;
    log::info!("Listening on tcp :{}", port);
    let port2 = port + 2;
    log::info!("Listening on websocket :{}", port2);
    let main_task = async move {
        loop {
            log::info!("Start");
            io_loop(
                crate::common::listen_tcp(bind_addr, port).await?,
                crate::common::listen_tcp(bind_addr, port2).await?,
                crate::common::listen_console(bind_addr, port).await?,
                udp_bind_addr(bind_addr, port),
                &key,
            )
            .await;
        }
    };
    let listen_signal = crate::common::listen_signal();
    tokio::select!(
        res = main_task => res,
        res = listen_signal => res,
    )
}

fn check_params() {
    let tmp = crate::common::get_arg("DOWNGRADE_THRESHOLD")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        DOWNGRADE_THRESHOLD_100.store((tmp * 100.) as _, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_THRESHOLD: {}",
        DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
    );
    let tmp = crate::common::get_arg("DOWNGRADE_START_CHECK")
        .parse::<usize>()
        .unwrap_or(0);
    if tmp > 0 {
        DOWNGRADE_START_CHECK.store(tmp * 1000, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_START_CHECK: {}s",
        DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000
    );
    let tmp = crate::common::get_arg("LIMIT_SPEED")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        LIMIT_SPEED.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "LIMIT_SPEED: {}Mb/s",
        LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("TOTAL_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        TOTAL_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }

    log::info!(
        "TOTAL_BANDWIDTH: {}Mb/s",
        TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("SINGLE_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        SINGLE_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "SINGLE_BANDWIDTH: {}Mb/s",
        SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    )
}

async fn check_cmd(cmd: &str, limiter: Limiter) -> String {
    use std::fmt::Write;

    let mut res = "".to_owned();
    let mut fds = cmd.trim().split(' ');
    match fds.next() {
        Some("h") => {
            res = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                "blacklist-add(ba) <ip>",
                "blacklist-remove(br) <ip>",
                "blacklist(b) <ip>",
                "blocklist-add(Ba) <ip>",
                "blocklist-remove(Br) <ip>",
                "blocklist(B) <ip>",
                "downgrade-threshold(dt) [value]",
                "downgrade-start-check(t) [value(second)]",
                "limit-speed(ls) [value(Mb/s)]",
                "total-bandwidth(tb) [value(Mb/s)]",
                "single-bandwidth(sb) [value(Mb/s)]",
                "usage(u)"
            )
        }
        Some("blacklist-add" | "ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blacklist-remove" | "br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLACKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLACKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blacklist" | "b") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLACKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLACKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("blocklist-add" | "Ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blocklist-remove" | "Br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLOCKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLOCKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blocklist" | "B") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLOCKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLOCKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("downgrade-threshold" | "dt") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        DOWNGRADE_THRESHOLD_100.store((v * 100.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}\n",
                    DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
                );
            }
        }
        Some("downgrade-start-check" | "t") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<usize>() {
                    if v > 0 {
                        DOWNGRADE_START_CHECK.store(v * 1000, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!("{}s\n", DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000);
            }
        }
        Some("limit-speed" | "ls") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        LIMIT_SPEED.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("total-bandwidth" | "tb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        TOTAL_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                        limiter.set_speed_limit(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("single-bandwidth" | "sb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        SINGLE_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("usage" | "u") => {
            let mut tmp: Vec<(String, Usage)> = USAGE
                .read()
                .await
                .iter()
                .map(|x| (x.0.clone(), *x.1))
                .collect();
            tmp.sort_by(|a, b| ((b.1).1).partial_cmp(&(a.1).1).unwrap());
            for (ip, (elapsed, total, highest, speed)) in tmp {
                if elapsed == 0 {
                    continue;
                }
                let _ = writeln!(
                    res,
                    "{}: {}s {:.2}MB {}kb/s {}kb/s {}kb/s",
                    ip,
                    elapsed / 1000,
                    total as f64 / 1024. / 1024. / 8.,
                    highest,
                    total / elapsed,
                    speed
                );
            }
        }
        _ => {}
    }
    res
}

async fn io_loop(
    listener: TcpListener,
    listener2: TcpListener,
    listener_console: Option<TcpListener>,
    udp_addr: Option<SocketAddr>,
    key: &str,
) {
    check_params();
    let limiter = <Limiter>::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
    // 1.9.1 (P1-c): KCP legs over UDP on the same port number.
    let (kcp_tx, mut kcp_rx) = tokio::sync::mpsc::channel::<crate::relay_udp::Accepted>(64);
    let udp_task = match udp_addr {
        Some(a) => match tokio::net::UdpSocket::bind(a).await {
            Ok(udp) => {
                log::info!("Listening on udp :{} (KCP relay legs)", a.port());
                let blocked = |ip: IpAddr| {
                    BLOCKLIST
                        .try_read()
                        .map(|b| b.contains(&ip.to_string()))
                        .unwrap_or(false)
                };
                Some(tokio::spawn(crate::relay_udp::serve(
                    std::sync::Arc::new(udp),
                    blocked,
                    kcp_tx,
                )))
            }
            Err(e) => {
                log::error!("relay udp bind {} failed, TCP only: {}", a, e);
                None
            }
        },
        None => {
            log::info!("Relay over UDP disabled (FAST_RELAY_UDP=N)");
            None
        }
    };
    let _udp_task = AbortOnDrop(udp_task);
    loop {
        tokio::select! {
            Some(acc) = kcp_rx.recv() => {
                let ip = acc.addr.ip().to_string();
                if BLOCKLIST.read().await.get(&ip).is_some() {
                    log::info!("{} blocked", ip);
                    continue;
                }
                log::info!("Relay KCP leg from {} (fec {})", acc.addr, acc.fec_k);
                let key = key.to_owned();
                let limiter = limiter.clone();
                let addr = acc.addr;
                tokio::spawn(async move {
                    make_pair_(KcpLeg { stream: acc.stream, _guard: acc.guard, rtt: acc.rtt }, addr, &key, limiter).await;
                });
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, false).await;
                    }
                    Err(err) => {
                       log::error!("listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = listener2.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, true).await;
                    }
                    Err(err) => {
                       log::error!("listener2.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_console.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, false).await;
                    }
                    Err(err) => {
                       log::error!("console listener.accept failed: {}", err);
                       break;
                    }
                }
            }
        }
    }
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.abort();
        }
    }
}

/// Where the UDP side of the relay listens, or `None` when it is switched off.
/// IPv4 only: an IPv6 client simply keeps its TCP leg.
fn udp_bind_addr(bind_addr: Option<IpAddr>, port: u16) -> Option<SocketAddr> {
    if !crate::relay_udp::enabled() {
        return None;
    }
    let ip = match bind_addr {
        Some(IpAddr::V4(v4)) => IpAddr::V4(v4),
        Some(IpAddr::V6(v6)) if v6.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        Some(IpAddr::V6(_)) => return None,
        None => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    };
    Some(SocketAddr::new(ip, port))
}

async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    limiter: &Limiter,
    key: &str,
    ws: bool,
) {
    let ip = hbb_common::try_into_v4(addr).ip();
    if !ws && ip.is_loopback() {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            let mut stream = stream;
            let mut buffer = [0; 1024];
            if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                    let res = check_cmd(data, limiter).await;
                    stream.write(res.as_bytes()).await.ok();
                }
            }
        });
        return;
    }
    let ip = ip.to_string();
    if BLOCKLIST.read().await.get(&ip).is_some() {
        log::info!("{} blocked", ip);
        return;
    }
    let key = key.to_owned();
    let limiter = limiter.clone();
    tokio::spawn(async move {
        allow_err!(make_pair(stream, addr, &key, limiter, ws).await);
    });
}

async fn make_pair(
    stream: TcpStream,
    mut addr: SocketAddr,
    key: &str,
    limiter: Limiter,
    ws: bool,
) -> ResultType<()> {
    if ws {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let callback = |req: &Request, response: Response| {
            let headers = req.headers();
            // X-Real-IP / X-Forwarded-For are trusted as-is so that the real
            // client IP is preserved when the WebSocket port runs behind a
            // reverse proxy (WSS). They are NOT validated: anyone who can reach
            // this port directly can spoof an arbitrary IP, bypassing IP-based
            // rate limiting / blocking and corrupting logged IPs. Do not expose
            // the WebSocket port directly to untrusted networks; only the
            // reverse proxy, which overwrites these headers, should be able to
            // connect to it.
            // https://github.com/rustdesk/rustdesk-server/issues/634
            let real_ip = headers
                .get("X-Real-IP")
                .or_else(|| headers.get("X-Forwarded-For"))
                .and_then(|header_value| header_value.to_str().ok());
            if let Some(ip) = real_ip {
                if ip.contains('.') {
                    addr = format!("{ip}:0").parse().unwrap_or(addr);
                } else {
                    addr = format!("[{ip}]:0").parse().unwrap_or(addr);
                }
            }
            Ok(response)
        };
        let ws_stream = tokio_tungstenite::accept_hdr_async(stream, callback).await?;
        make_pair_(ws_stream, addr, key, limiter).await;
    } else {
        make_pair_(FramedStream::from(stream, addr), addr, key, limiter).await;
    }
    Ok(())
}

async fn make_pair_(stream: impl StreamTrait, addr: SocketAddr, key: &str, limiter: Limiter) {
    let mut stream = stream;
    if let Ok(Some(Ok(bytes))) = timeout(30_000, stream.recv()).await {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
            if let Some(rendezvous_message::Union::RequestRelay(rf)) = msg_in.union {
                if !key.is_empty() && rf.licence_key != key {
                    log::warn!("Relay authentication failed from {} - invalid key", addr);
                    return;
                }
                if !rf.uuid.is_empty() {
                    let mut peer = PEERS.lock().await.remove(&rf.uuid);
                    if let Some(peer) = peer.as_mut() {
                        log::info!(
                            "Relayrequest {} from {} got paired ({}<->{})",
                            rf.uuid,
                            addr,
                            stream.kind(),
                            peer.kind()
                        );
                        // 1.9.2 P1-e: each KCP leg can now report the other's
                        // round trip to path probes.
                        stream.set_peer_rtt(peer.leg_rtt());
                        peer.set_peer_rtt(stream.leg_rtt());
                        let id = format!("{}:{}", addr.ip(), addr.port());
                        USAGE.write().await.insert(id.clone(), Default::default());
                        if !stream.is_ws() && !peer.is_ws() {
                            peer.set_raw();
                            stream.set_raw();
                            log::info!("Both are raw");
                        }
                        if let Err(err) = relay(addr, &mut stream, peer, limiter, id.clone()).await
                        {
                            log::info!("Relay of {} closed: {}", addr, err);
                        } else {
                            log::info!("Relay of {} closed", addr);
                        }
                        USAGE.write().await.remove(&id);
                    } else {
                        log::info!("New relay request {} from {}", rf.uuid, addr);
                        PEERS.lock().await.insert(rf.uuid.clone(), Box::new(stream));
                        sleep(30.).await;
                        PEERS.lock().await.remove(&rf.uuid);
                    }
                }
            }
        }
    }
}

async fn relay(
    addr: SocketAddr,
    stream: &mut impl StreamTrait,
    peer: &mut Box<dyn StreamTrait>,
    total_limiter: Limiter,
    id: String,
) -> ResultType<()> {
    let ip = addr.ip().to_string();
    let mut tm = std::time::Instant::now();
    let mut elapsed = 0;
    let mut total = 0;
    let mut total_s = 0;
    let mut highest_s = 0;
    let mut downgrade: bool = false;
    let mut blacked: bool = false;
    let sb = SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64;
    let limiter = <Limiter>::new(sb);
    let blacklist_limiter = <Limiter>::new(LIMIT_SPEED.load(Ordering::SeqCst) as _);
    let downgrade_threshold =
        (sb * DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100. / 1000.) as usize; // in bit/ms
    let mut timer = interval(Duration::from_secs(3));
    let mut last_recv_time = std::time::Instant::now();
    loop {
        tokio::select! {
            res = peer.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        stream.send_raw(bytes.into()).await?;
                    }
                } else {
                    break;
                }
            },
            res = stream.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        peer.send_raw(bytes.into()).await?;
                    }
                } else {
                    break;
                }
            },
            _ = timer.tick() => {
                if last_recv_time.elapsed().as_secs() > 30 {
                    bail!("Timeout");
                }
            }
        }

        let n = tm.elapsed().as_millis() as usize;
        if n >= 1_000 {
            if BLOCKLIST.read().await.get(&ip).is_some() {
                log::info!("{} blocked", ip);
                break;
            }
            blacked = BLACKLIST.read().await.get(&ip).is_some();
            tm = std::time::Instant::now();
            let speed = total_s / n;
            if speed > highest_s {
                highest_s = speed;
            }
            elapsed += n;
            USAGE.write().await.insert(
                id.clone(),
                (elapsed as _, total as _, highest_s as _, speed as _),
            );
            total_s = 0;
            if elapsed > DOWNGRADE_START_CHECK.load(Ordering::SeqCst)
                && !downgrade
                && total > elapsed * downgrade_threshold
            {
                downgrade = true;
                log::info!(
                    "Downgrade {}, exceed downgrade threshold {}bit/ms in {}ms",
                    id,
                    downgrade_threshold,
                    elapsed
                );
            }
        }
    }
    Ok(())
}

fn get_server_sk(key: &str) -> String {
    let mut key = key.to_owned();
    if let Ok(sk) = base64::decode(&key) {
        if sk.len() == sign::SECRETKEYBYTES {
            log::info!("The key is a crypto private key");
            key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
        }
    }

    if key == "-" || key == "_" {
        let (pk, _) = crate::common::gen_sk(300);
        key = pk;
    }

    if !key.is_empty() {
        log::info!("Key: {}", key);
    }

    key
}

#[async_trait]
trait StreamTrait: Send + Sync + 'static {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>>;
    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()>;
    fn is_ws(&self) -> bool;
    fn set_raw(&mut self);
    /// Transport of this leg, for the pairing log.
    fn kind(&self) -> &'static str {
        if self.is_ws() {
            "ws"
        } else {
            "tcp"
        }
    }
    /// 1.9.2 P1-e: this leg's measured round trip (KCP legs only).
    fn leg_rtt(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicU32>> {
        None
    }
    /// 1.9.2 P1-e: the paired leg's round trip, for path probe replies.
    fn set_peer_rtt(&mut self, _peer: Option<std::sync::Arc<std::sync::atomic::AtomicU32>>) {}
}

/// A relay leg over KCP/UDP (1.9.1, P1-c). Behaves as a raw TCP leg; the guard
/// keeps its KCP endpoint and UDP pump alive for as long as the leg lives.
struct KcpLeg {
    stream: FramedStream,
    _guard: crate::relay_udp::SessionGuard,
    rtt: crate::relay_udp::LegRtt,
}

#[async_trait]
impl StreamTrait for KcpLeg {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        self.stream.next().await
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        self.stream.send_bytes(bytes).await
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.stream.set_raw();
    }

    fn kind(&self) -> &'static str {
        "kcp"
    }

    fn leg_rtt(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicU32>> {
        Some(self.rtt.own.clone())
    }

    fn set_peer_rtt(&mut self, peer: Option<std::sync::Arc<std::sync::atomic::AtomicU32>>) {
        if let Ok(mut p) = self.rtt.peer.lock() {
            *p = peer;
        }
    }
}

#[async_trait]
impl StreamTrait for FramedStream {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        self.next().await
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        self.send_bytes(bytes).await
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.set_raw();
    }
}

#[async_trait]
impl StreamTrait for tokio_tungstenite::WebSocketStream<TcpStream> {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        if let Some(msg) = self.next().await {
            match msg {
                Ok(msg) => {
                    match msg {
                        tungstenite::Message::Binary(bytes) => {
                            Some(Ok(bytes[..].into())) // to-do: poor performance
                        }
                        _ => Some(Ok(BytesMut::new())),
                    }
                }
                Err(err) => Some(Err(Error::new(std::io::ErrorKind::Other, err.to_string()))),
            }
        } else {
            None
        }
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        Ok(self
            .send(tungstenite::Message::Binary(bytes.to_vec()))
            .await?) // to-do: poor performance
    }

    fn is_ws(&self) -> bool {
        true
    }

    fn set_raw(&mut self) {}
}

#[cfg(test)]
mod udp_tests {
    //! 1.9.1 (P1-c): KCP relay legs end to end, through `serve` and
    //! `make_pair_`, against KCP and TCP partners.
    use super::*;
    use crate::relay_udp::{self, FecDecoder, FecEncoder, KCP_HDR};
    use hbb_common::{
        bytes_codec::BytesCodec,
        tcp::DynTcpStream,
        tokio::{net::UdpSocket, sync::oneshot},
        tokio_util::codec::Framed,
    };
    use kcp_sys::endpoint::KcpEndpoint;
    use std::sync::Arc;

    struct Client {
        stream: FramedStream,
        _endpoint: KcpEndpoint,
        _stop: oneshot::Sender<()>,
        /// P1-e: send one `FRP1` path probe (seq) / its reply, raw.
        probe: tokio::sync::mpsc::Sender<u32>,
        replies: tokio::sync::mpsc::Receiver<Vec<u8>>,
    }

    /// What FastRustDesk's `connect_relay_kcp` does, minimal.
    async fn kcp_client(relay: SocketAddr, fec_k: u8) -> ResultType<Client> {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        udp.connect(relay).await?;
        let mut endpoint = KcpEndpoint::new();
        endpoint.set_kcp_config_factory(relay_udp::kcp_factory());
        endpoint.run().await;
        let input = endpoint.input_sender();
        let mut output = endpoint.output_receiver().unwrap();
        let (stop, mut stop_rx) = oneshot::channel::<()>();
        let (probe, mut probe_rx) = tokio::sync::mpsc::channel::<u32>(4);
        let (reply_tx, replies) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let u = udp.clone();
        tokio::spawn(async move {
            let mut enc = FecEncoder::new(fec_k);
            let mut dec = FecDecoder::new();
            let mut buf = vec![0u8; 2048];
            let mut hdr: Option<Vec<u8>> = None;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    Some(d) = output.recv() => {
                        let d = d.inner();
                        hdr = Some(d[..12].to_vec());
                        let (p, par) = enc.push(&d);
                        let _ = u.send(&p).await;
                        if let Some(par) = par { let _ = u.send(&par).await; }
                        // No flush timer here: the path is lossless.
                    }
                    Some(seq) = probe_rx.recv() => {
                        let Some(h) = hdr.clone() else { continue };
                        let mut p = h;
                        p.extend_from_slice(&[0x20, 0]);
                        p.extend_from_slice(b"FRP1");
                        p.extend_from_slice(&seq.to_be_bytes());
                        p.resize(200, 0x5a);
                        let (w, par) = enc.push(&p);
                        let _ = u.send(&w).await;
                        if let Some(par) = par { let _ = u.send(&par).await; }
                    }
                    Ok(n) = u.recv(&mut buf) => {
                        for d in dec.push(&buf[..n], fec_k > 0) {
                            if d.len() >= KCP_HDR + 4 && d[12] & 0x40 != 0 && &d[KCP_HDR..KCP_HDR + 4] == b"FRP1" {
                                let _ = reply_tx.send(d.to_vec()).await;
                                continue;
                            }
                            if d.len() >= KCP_HDR {
                                let _ = input.send(BytesMut::from(&d[..]).into()).await;
                            }
                        }
                    }
                }
            }
        });
        let mut hello = relay_udp::HELLO.to_vec();
        hello.push(fec_k);
        let conn = endpoint
            .connect(Duration::from_millis(800), 0, 0, Bytes::from(hello))
            .await?;
        let s = kcp_sys::stream::KcpStream::new(&endpoint, conn)
            .ok_or_else(|| hbb_common::anyhow::anyhow!("no stream"))?;
        Ok(Client {
            stream: FramedStream(
                Framed::new(DynTcpStream(Box::new(s)), BytesCodec::new()),
                relay,
                None,
                0,
            ),
            _endpoint: endpoint,
            _stop: stop,
            probe,
            replies,
        })
    }

    /// A relay on loopback: UDP via `serve`, TCP via `make_pair`.
    async fn relay() -> (SocketAddr, SocketAddr) {
        let limiter = <Limiter>::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ua = udp.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<relay_udp::Accepted>(64);
        tokio::spawn(relay_udp::serve(Arc::new(udp), |_| false, tx));
        let l2 = limiter.clone();
        tokio::spawn(async move {
            while let Some(acc) = rx.recv().await {
                let l = l2.clone();
                tokio::spawn(async move {
                    let addr = acc.addr;
                    make_pair_(KcpLeg { stream: acc.stream, _guard: acc.guard, rtt: acc.rtt }, addr, "", l).await;
                });
            }
        });
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ta = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, a)) = tcp.accept().await {
                let l = limiter.clone();
                tokio::spawn(async move {
                    let _ = make_pair(s, a, "", l, false).await;
                });
            }
        });
        (ua, ta)
    }

    fn request(uuid: &str) -> RendezvousMessage {
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        m
    }

    async fn exchange(a: &mut FramedStream, b: &mut FramedStream) {
        // Big enough to span many KCP segments.
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        a.send_bytes(Bytes::from(big.clone())).await.unwrap();
        let got = timeout(5_000, b.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(&got[..], &big[..]);
        b.send_bytes(Bytes::from_static(b"pong")).await.unwrap();
        let got = timeout(5_000, a.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(&got[..], b"pong");
    }

    #[tokio::test]
    async fn kcp_leg_pairs_with_tcp_leg() {
        let (ua, ta) = relay().await;
        let mut k = kcp_client(ua, 0).await.unwrap();
        k.stream.send(&request("udp-test-1")).await.unwrap();
        sleep(0.2).await;
        let mut t = hbb_common::tcp::FramedStream::new(ta, None, 3_000).await.unwrap();
        t.send(&request("udp-test-1")).await.unwrap();
        sleep(0.3).await;
        exchange(&mut k.stream, &mut t).await;
    }

    #[tokio::test]
    async fn kcp_legs_pair_with_fec() {
        let (ua, _) = relay().await;
        let mut a = kcp_client(ua, 4).await.unwrap();
        let mut b = kcp_client(ua, 0).await.unwrap();
        a.stream.send(&request("udp-test-2")).await.unwrap();
        sleep(0.2).await;
        b.stream.send(&request("udp-test-2")).await.unwrap();
        sleep(0.3).await;
        exchange(&mut a.stream, &mut b.stream).await;
    }

    /// The relay's peer-leg time in a probe reply: `PL || u32 BE`.
    async fn probe_peer_ms(c: &mut Client, seq: u32) -> u32 {
        c.probe.send(seq).await.unwrap();
        let r = timeout(2_000, c.replies.recv()).await.unwrap().unwrap();
        assert_eq!(r.len(), 200, "the reply echoes the probe");
        assert_eq!(&r[KCP_HDR + 4..KCP_HDR + 8], &seq.to_be_bytes());
        assert_eq!(&r[KCP_HDR + 8..KCP_HDR + 10], b"PL");
        u32::from_be_bytes([r[KCP_HDR + 10], r[KCP_HDR + 11], r[KCP_HDR + 12], r[KCP_HDR + 13]])
    }

    /// 1.9.2 P1-e: once two KCP legs are paired, a probe on one is answered
    /// with the other leg's measured round trip; before pairing (or against a
    /// TCP partner) it is "unknown".
    #[tokio::test]
    async fn probe_reply_carries_the_other_legs_rtt() {
        let (ua, ta) = relay().await;
        let mut a = kcp_client(ua, 0).await.unwrap();
        let mut b = kcp_client(ua, 4).await.unwrap();
        a.stream.send(&request("udp-test-3")).await.unwrap();
        sleep(0.3).await;
        assert_eq!(probe_peer_ms(&mut a, 1).await, relay_udp::RTT_UNKNOWN);
        b.stream.send(&request("udp-test-3")).await.unwrap();
        sleep(0.3).await;
        let ms = probe_peer_ms(&mut a, 2).await;
        assert!(ms < 50, "loopback leg: {ms} ms");
        assert!(probe_peer_ms(&mut b, 3).await < 50);
        // The session itself is untouched by the probes and leg pings.
        exchange(&mut a.stream, &mut b.stream).await;

        let mut k = kcp_client(ua, 0).await.unwrap();
        k.stream.send(&request("udp-test-4")).await.unwrap();
        sleep(0.2).await;
        let mut t = hbb_common::tcp::FramedStream::new(ta, None, 3_000).await.unwrap();
        t.send(&request("udp-test-4")).await.unwrap();
        sleep(0.3).await;
        assert_eq!(probe_peer_ms(&mut k, 4).await, relay_udp::RTT_UNKNOWN);
        exchange(&mut k.stream, &mut t).await;
    }

    #[tokio::test]
    async fn new_sessions_per_ip_are_capped() {
        let (ua, _) = relay().await;
        let mut keep = vec![];
        for _ in 0..relay_udp::PER_IP_NEW {
            keep.push(kcp_client(ua, 0).await.expect("within the cap"));
        }
        assert!(kcp_client(ua, 0).await.is_err(), "over the cap must not get a session");
    }
}
