use dns_lookup::{lookup_addr, lookup_host};
// The tokio::main macro expands to `tokio::...` paths, so the name has to be in
// scope here even though hbb_common owns the dependency.
use hbb_common::tokio;
use hbb_common::{bail, ResultType};
use sodiumoxide::crypto::sign;
use std::{
    env,
    net::{IpAddr, TcpStream},
    process, str,
};

fn print_help() {
    println!(
        "Usage:
    FastRDServer-utils [command]\n
Available Commands:
    genkeypair                                   Generate a new keypair
    validatekeypair [public key] [secret key]    Validate an existing keypair
    doctor [rustdesk-server]                     Check for server connection problems

  Accounts (LOCAL FORK):
    user list                                    List accounts
    user add [name] [password]                   Create an account (prompts for the password
                                                 when omitted -- preferred, keeps it out of
                                                 shell history; at least 10 characters)
    user passwd [name] [password]                Reset an account's password (prompts likewise)
    user disable [name]                          Disable an account (signs it out everywhere)
    user enable [name]                           Enable an account
    user delete [name]                           Delete an account, its sign-ins and bindings
    user admin [name] on|off                     Grant / revoke admin (one enabled admin stays)
    user devices [name]                          List the devices bound to an account
    user bind [name] [device-id]                 Bind a device to an account
    user unbind [device-id]                      Remove a device's account binding

  Backups (1.8.0):
    backup [--out DIR] [--keep N] [--recipients FILE] [--tls DIR]
                                                 Encrypted backup of the database, keys, TLS
                                                 files and release manifests (age; the key
                                                 to decrypt is not on this server). Defaults:
                                                 /home/FastRDSvr/backup, 14 kept, recipients
                                                 <data>/backup-recipients.txt, TLS dir of
                                                 $FAST_TLS_CERT or <data>/../tls

  Sign-ins (1.8.0):
    token list [name]                            Sign-ins (8-char id, user, device, kind, dates)
    token revoke <id-prefix|--user name|--device id>
                                                 Sign out one login, an account or a device

  Records and devices (1.6.0):
    audit list [--device ID] [--kind conn|file|alarm] [--limit N]
                                                 Show access records (newest first)
    audit purge --days N                         Delete records older than N days
    peer nics [device-id] [mac,mac,...]          Register MACs by hand for remote wake

  Releases (1.7.0):
    release add <manifest.json> <manifest.sig> <file> [--pubkey B64]
                                                 Publish a signed FastRustDesk build (key: --pubkey,
                                                 env FAST_RELEASE_PUBKEY, or ./release.pub)
    release list                                 Published builds
    release withdraw|promote <platform> <build>  Stop handing out / move test -> stable
    release target <device-id> <stable|test>     Which channel a device follows
    release status                               Build and last update result per device
                                                 (for devices not yet on 1.6.0)

  Diagnostics (1.8.0):
    doctor [--domain D] [--ca CA.pem] [--cert P] [--key P]
                                                 Local checks: file ownership, default admin
                                                 password, outbound connections, and the TLS
                                                 certificate: loads with its key, not expired,
                                                 covers D, chains to CA.pem
    doctor devices [--port P]                    Which scheme/Host each device uses for the API
    doctor <server-address>                      Check a server's ports from here

  Devices in the same account reach each other without a password.
  A device normally binds itself after signing in from the client; `user bind`
  lets you do it here instead of signing in on every machine.

  The database is db_v2.sqlite3 in the data directory (/home/FastRDSvr/data, or
  $FASTRD_DATA), or $DB_URL. Commands that touch it switch to that directory and,
  when run as another user with sudo available, re-run themselves as `fastrd`, so
  the database's -wal/-shm files never end up owned by root. After a change, the
  running server is told (SIGUSR1) to pick it up at once.

  If the database schema is older than this tool, commands refuse to run (a
  running older server would sign everyone out). Stop the service, install the
  new binaries, start it (it migrates), then retry -- or add --migrate."
    );
    process::exit(0x0001);
}

fn error_then_help(msg: &str) {
    println!("ERROR: {msg}\n");
    print_help();
}

fn gen_keypair() {
    let (pk, sk) = sign::gen_keypair();
    let public_key = base64::encode(pk);
    let secret_key = base64::encode(sk);
    println!("Public Key:  {public_key}");
    println!("Secret Key:  {secret_key}");
}

fn validate_keypair(pk: &str, sk: &str) -> ResultType<()> {
    let sk1 = base64::decode(sk);
    if sk1.is_err() {
        bail!("Invalid secret key");
    }
    let sk1 = sk1.unwrap();

    let secret_key = sign::SecretKey::from_slice(sk1.as_slice());
    if secret_key.is_none() {
        bail!("Invalid Secret key");
    }
    let secret_key = secret_key.unwrap();

    let pk1 = base64::decode(pk);
    if pk1.is_err() {
        bail!("Invalid public key");
    }
    let pk1 = pk1.unwrap();

    let public_key = sign::PublicKey::from_slice(pk1.as_slice());
    if public_key.is_none() {
        bail!("Invalid Public key");
    }
    let public_key = public_key.unwrap();

    let random_data_to_test = b"This is meh.";
    let signed_data = sign::sign(random_data_to_test, &secret_key);
    let verified_data = sign::verify(&signed_data, &public_key);
    if verified_data.is_err() {
        bail!("Key pair is INVALID");
    }
    let verified_data = verified_data.unwrap();

    if random_data_to_test != &verified_data[..] {
        bail!("Key pair is INVALID");
    }

    Ok(())
}

fn doctor_tcp(address: std::net::IpAddr, port: &str, desc: &str) {
    let start = std::time::Instant::now();
    let conn = format!("{address}:{port}");
    if let Ok(_stream) = TcpStream::connect(conn.as_str()) {
        let elapsed = std::time::Instant::now().duration_since(start);
        println!(
            "TCP Port {} ({}): OK in {} ms",
            port,
            desc,
            elapsed.as_millis()
        );
    } else {
        println!("TCP Port {port} ({desc}): ERROR");
    }
}

fn doctor_ip(server_ip_address: std::net::IpAddr, server_address: Option<&str>) {
    println!("\nChecking IP address: {server_ip_address}");
    println!("Is IPV4: {}", server_ip_address.is_ipv4());
    println!("Is IPV6: {}", server_ip_address.is_ipv6());

    // reverse dns lookup
    // TODO: (check) doesn't seem to do reverse lookup on OSX...
    let reverse = lookup_addr(&server_ip_address).unwrap();
    if let Some(server_address) = server_address {
        if reverse == server_address {
            println!("Reverse DNS lookup: '{reverse}' MATCHES server address");
        } else {
            println!(
                "Reverse DNS lookup: '{reverse}' DOESN'T MATCH server address '{server_address}'"
            );
        }
    }

    // TODO: ICMP ping?

    // port check TCP (UDP is hard to check)
    doctor_tcp(server_ip_address, "21114", "API");
    doctor_tcp(server_ip_address, "21115", "hbbs extra port for nat test");
    doctor_tcp(server_ip_address, "21116", "FastRDServer");
    doctor_tcp(server_ip_address, "21117", "hbbr tcp");
    doctor_tcp(server_ip_address, "21118", "hbbs websocket");
    doctor_tcp(server_ip_address, "21119", "hbbr websocket");

    // TODO: key check
}

fn doctor(server_address_unclean: &str) {
    let server_address3 = server_address_unclean.trim();
    let server_address2 = server_address3.to_lowercase();
    let server_address = server_address2.as_str();
    println!("Checking server:  {server_address}\n");
    if let Ok(server_ipaddr) = server_address.parse::<IpAddr>() {
        // user requested an ip address
        doctor_ip(server_ipaddr, None);
    } else {
        // the passed string is not an ip address
        let ips: Vec<std::net::IpAddr> = lookup_host(server_address).unwrap();
        println!("Found {} IP addresses: ", ips.len());

        ips.iter().for_each(|ip| println!(" - {ip}"));

        ips.iter()
            .for_each(|ip| doctor_ip(*ip, Some(server_address)));
    }
}

// ---------------------------------------------------------------- service context

/// The service's account and data directory (D10).
const SERVICE_USER: &str = "fastrd";
const DEFAULT_DATA_DIR: &str = "/home/FastRDSvr/data";

fn data_dir() -> String {
    std::env::var("FASTRD_DATA").unwrap_or_else(|_| DEFAULT_DATA_DIR.to_owned())
}

#[cfg(unix)]
fn user_name_of(uid: u32) -> Option<String> {
    // SAFETY: getpwuid returns a pointer into static storage or NULL; we copy
    // the name out before any other passwd call.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned(),
        )
    }
}

#[cfg(unix)]
fn uid_of(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: as above.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some((*pw).pw_uid)
        }
    }
}

fn which(cmd: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(cmd))
        .find(|p| p.is_file())
}

/// Before touching the database: become `fastrd` (via sudo, when this is
/// another user and sudo exists) and move to the data directory. A CLI run as
/// root used to leave root-owned -wal/-shm files behind, after which the
/// service could no longer write its own database.
fn enter_service_context(args: &mut Vec<String>) {
    // `release add` takes paths relative to where the admin stands; pin them
    // before the directory changes.
    if args.get(1).map(|s| s.as_str()) == Some("release") && args.get(2).map(|s| s.as_str()) == Some("add") {
        for a in args.iter_mut().skip(3).take(3) {
            if let Ok(p) = std::fs::canonicalize(&*a) {
                *a = p.to_string_lossy().into_owned();
            }
        }
    }
    #[cfg(unix)]
    {
        let me = user_name_of(unsafe { libc::geteuid() }).unwrap_or_default();
        if me != SERVICE_USER
            && std::env::var_os("FASTRD_REEXEC").is_none()
            && uid_of(SERVICE_USER).is_some()
        {
            match (which("sudo"), std::env::current_exe()) {
                (Some(sudo), Ok(exe)) => {
                    let mut cmd = std::process::Command::new(sudo);
                    cmd.args(["-u", SERVICE_USER, "--", "env", "FASTRD_REEXEC=1"]);
                    cmd.arg(format!("FASTRD_DATA={}", data_dir()));
                    for k in ["DB_URL", "FAST_RELEASE_PUBKEY", "FAST_RELEASE_DIR", "MAX_DATABASE_CONNECTIONS", "FAST_TLS_CERT"] {
                        if let Ok(v) = std::env::var(k) {
                            cmd.arg(format!("{k}={v}"));
                        }
                    }
                    cmd.arg(exe).args(&args[1..]);
                    if ALLOW_MIGRATE.load(std::sync::atomic::Ordering::Relaxed) {
                        cmd.arg("--migrate");
                    }
                    eprintln!("(running as {SERVICE_USER} via sudo)");
                    match cmd.status() {
                        Ok(st) => process::exit(st.code().unwrap_or(1)),
                        Err(e) => {
                            eprintln!("ERROR: cannot run sudo: {e}");
                            process::exit(1);
                        }
                    }
                }
                _ => eprintln!(
                    "WARNING: running as {me}, not {SERVICE_USER}; files this creates may not be writable by the service"
                ),
            }
        }
    }
    let dir = data_dir();
    let p = std::path::Path::new(&dir);
    if p.is_dir() {
        let here = std::env::current_dir().ok().and_then(|d| std::fs::canonicalize(d).ok());
        let there = std::fs::canonicalize(p).ok();
        if here != there {
            if let Err(e) = std::env::set_current_dir(p) {
                eprintln!("WARNING: cannot enter {dir}: {e}");
            }
        }
    }
}

/// Tell the running service to reload accounts/bindings/caches now (SIGUSR1).
/// The PID comes from the service's pidfile and is checked to really be a
/// FastRDServer process before anything is sent.
fn notify_server() {
    #[cfg(unix)]
    {
        let Ok(raw) = std::fs::read_to_string(hbbs::common::PID_FILE) else {
            return;
        };
        let Ok(pid) = raw.trim().parse::<i32>() else {
            return;
        };
        if pid <= 1 || !is_server_process(pid) {
            return;
        }
        // SAFETY: plain kill(2) on a validated PID.
        let r = unsafe { libc::kill(pid, libc::SIGUSR1) };
        if r == 0 {
            println!("(running server notified)");
        } else {
            println!("(could not notify the running server; it picks the change up within a minute)");
        }
    }
}

#[cfg(unix)]
fn is_server_process(pid: i32) -> bool {
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .or_else(|| {
            std::process::Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "comm="])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .unwrap_or_default();
    let comm = comm.trim();
    comm.rsplit('/').next() == Some("FastRDServer")
}

/// A new password: prompted twice when not given (preferred), else the
/// argument with a warning. Enforces the minimum length.
fn new_password(arg: Option<&String>) -> String {
    let pw = match arg {
        Some(p) => {
            eprintln!(
                "WARNING: a password on the command line is kept in shell history and visible in ps; \
                 omit it to be prompted instead"
            );
            p.clone()
        }
        None => {
            let a = rpassword::prompt_password("New password: ").unwrap_or_default();
            let b = rpassword::prompt_password("Repeat password: ").unwrap_or_default();
            if a != b {
                println!("ERROR: the passwords differ");
                process::exit(1);
            }
            a
        }
    };
    if let Err(e) = hbbs::account::check_new_password(&pw) {
        println!("ERROR: {e}");
        process::exit(1);
    }
    pw
}

fn die(e: impl std::fmt::Display) -> ! {
    println!("ERROR: {e}");
    process::exit(1);
}

// ---------------------------------------------------------------- accounts

fn db_url() -> String {
    // Same resolution the server uses, so the CLI always edits the database the
    // running service actually reads.
    std::env::var("DB_URL").unwrap_or_else(|_| "db_v2.sqlite3".to_owned())
}

/// `--migrate`: allow this CLI to upgrade the schema (S5).
static ALLOW_MIGRATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn open_db() -> hbbs::database::Database {
    let url = db_url();
    let allow = ALLOW_MIGRATE.load(std::sync::atomic::Ordering::Relaxed);
    match hbbs::database::Database::open_cli(&url, allow).await {
        Ok(db) => db,
        Err(e) if e.downcast_ref::<hbbs::database::NeedsMigration>().is_some() => {
            println!("ERROR: {e}");
            process::exit(1);
        }
        Err(e) => {
            println!("ERROR: cannot open {url}: {e}");
            println!("Run this in the data directory, or set FASTRD_DATA / DB_URL.");
            process::exit(1);
        }
    }
}

/// Refuse to leave the server without an enabled admin.
async fn keep_an_admin(db: &hbbs::database::Database, u: &hbbs::database::User, what: &str) {
    if u.is_admin && u.status == 1 {
        match db.count_other_enabled_admins(&u.guid).await {
            Ok(0) => die(format!("'{}' is the last enabled admin; refusing to {what} it", u.name)),
            Ok(_) => {}
            Err(e) => die(e),
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn user_command(args: &[String]) {
    use hbbs::account;

    sodiumoxide::init().ok();
    let db = open_db().await;

    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    match sub.as_str() {
        "list" => match db.list_users().await {
            Ok(users) if users.is_empty() => println!("(no accounts)"),
            Ok(users) => {
                println!("{:<24} {:<8} {:<7}", "NAME", "STATUS", "ADMIN");
                for u in users {
                    println!(
                        "{:<24} {:<8} {:<7}",
                        u.name,
                        if u.status == 1 { "enabled" } else { "disabled" },
                        if u.is_admin { "yes" } else { "no" }
                    );
                }
            }
            Err(e) => die(e),
        },
        "add" => {
            let Some(name) = args.get(3) else {
                error_then_help("Usage: user add [name] [password]");
                return;
            };
            if let Ok(Some(_)) = db.get_user_by_name(name).await {
                die(format!("account '{name}' already exists"));
            }
            let pw = new_password(args.get(4));
            match account::hash_password(&pw) {
                Ok(hash) => match db.insert_user(name, &hash, false).await {
                    Ok(_) => println!("created account '{name}'"),
                    Err(e) => die(e),
                },
                Err(e) => die(e),
            }
        }
        "passwd" => {
            let Some(name) = args.get(3) else {
                error_then_help("Usage: user passwd [name] [password]");
                return;
            };
            let u = match db.get_user_by_name(name).await {
                Ok(Some(u)) => u,
                Ok(None) => die(format!("no such account '{name}'")),
                Err(e) => die(e),
            };
            let pw = new_password(args.get(4));
            match account::hash_password(&pw) {
                // set_user_password also drops that user's tokens, so every
                // other signed-in device is logged out -- which is the point
                // of resetting a password you think has leaked.
                Ok(hash) => match db.set_user_password(&u.guid, &hash).await {
                    Ok(_) => {
                        account::on_password_changed(name);
                        println!("password changed for '{name}'; other sessions signed out");
                        notify_server();
                    }
                    Err(e) => die(e),
                },
                Err(e) => die(e),
            }
        }
        "disable" | "enable" => {
            let Some(name) = args.get(3) else {
                error_then_help("Usage: user disable|enable [name]");
                return;
            };
            let want = if sub == "enable" { 1 } else { 0 };
            if want == 0 {
                if let Ok(Some(u)) = db.get_user_by_name(name).await {
                    keep_an_admin(&db, &u, "disable").await;
                }
            }
            match db.set_user_status(name, want).await {
                Ok(true) => {
                    println!(
                        "'{name}' is now {}",
                        if want == 1 {
                            "enabled (it signs in again)"
                        } else {
                            "disabled and signed out everywhere"
                        }
                    );
                    notify_server();
                }
                Ok(false) => die(format!("no such account '{name}'")),
                Err(e) => die(e),
            }
        }
        "delete" => {
            let Some(name) = args.get(3) else {
                error_then_help("Usage: user delete [name]");
                return;
            };
            let u = match db.get_user_by_name(name).await {
                Ok(Some(u)) => u,
                Ok(None) => die(format!("no such account '{name}'")),
                Err(e) => die(e),
            };
            keep_an_admin(&db, &u, "delete").await;
            match db.delete_user(&u.guid).await {
                Ok(n) => {
                    println!("deleted '{name}'; {n} device(s) unbound, its sign-ins revoked");
                    notify_server();
                }
                Err(e) => die(e),
            }
        }
        "admin" => {
            let (Some(name), Some(flag)) = (args.get(3), args.get(4)) else {
                error_then_help("Usage: user admin [name] on|off");
                return;
            };
            let on = match flag.to_lowercase().as_str() {
                "on" => true,
                "off" => false,
                _ => {
                    error_then_help("Usage: user admin [name] on|off");
                    return;
                }
            };
            let u = match db.get_user_by_name(name).await {
                Ok(Some(u)) => u,
                Ok(None) => die(format!("no such account '{name}'")),
                Err(e) => die(e),
            };
            if !on {
                keep_an_admin(&db, &u, "demote").await;
            }
            match db.set_user_admin(&u.guid, on).await {
                Ok(()) => println!("'{name}' is {} an admin", if on { "now" } else { "no longer" }),
                Err(e) => die(e),
            }
        }
        // LOCAL FORK: 设备与账号的绑定平时由客户端登录后随心跳上报，
        // 但那要求每台设备都手工登录一次。这几个命令让管理员在服务端直接指派，
        // 同组免密(PunchHole.same_account)依赖的就是这个绑定关系。
        "devices" => {
            let Some(name) = args.get(3) else {
                error_then_help("usage: user devices [name]");
                return;
            };
            match db.get_user_by_name(name).await {
                Ok(Some(u)) => match db.list_peers_of_user(&u.guid, 1000).await {
                    Ok(peers) if peers.is_empty() => println!("(no devices bound to {name})"),
                    Ok(peers) => {
                        println!("{:<14} {:<8}", "DEVICE", "STATUS");
                        for p in peers {
                            println!(
                                "{:<14} {:<8}",
                                p.id,
                                if p.status.unwrap_or(1) == 0 {
                                    "disabled"
                                } else {
                                    "enabled"
                                }
                            );
                        }
                    }
                    Err(e) => die(e),
                },
                Ok(None) => die(format!("no such account: {name}")),
                Err(e) => die(e),
            }
        }
        "bind" => {
            let (Some(name), Some(id)) = (args.get(3), args.get(4)) else {
                error_then_help("usage: user bind [name] [device-id]");
                return;
            };
            let Ok(Some(u)) = db.get_user_by_name(name).await else {
                die(format!("no such account: {name}"));
            };
            // 设备必须先在服务器注册过(连过一次)，否则 peer 表里没有这一行。
            let Ok(Some(_)) = db.get_peer(id).await else {
                die(format!("device {id} has never registered with this server"));
            };
            match db.set_peer_user(id, Some(&u.guid)).await {
                Ok(()) => {
                    println!("bound {id} to {name}");
                    notify_server();
                }
                Err(e) => die(e),
            }
        }
        "unbind" => {
            let Some(id) = args.get(3) else {
                error_then_help("usage: user unbind [device-id]");
                return;
            };
            match db.set_peer_user(id, None).await {
                Ok(()) => {
                    println!("unbound {id}");
                    notify_server();
                }
                Err(e) => die(e),
            }
        }
        _ => error_then_help("Unknown user subcommand"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn token_command(args: &[String]) {
    use hbbs::database::TokenSelector;
    let db = open_db().await;
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    match sub.as_str() {
        "list" => {
            let guid = match args.get(3) {
                Some(name) => match db.get_user_by_name(name).await {
                    Ok(Some(u)) => Some(u.guid),
                    Ok(None) => die(format!("no such account '{name}'")),
                    Err(e) => die(e),
                },
                None => None,
            };
            match db.list_tokens(guid.as_deref()).await {
                Ok(rows) if rows.is_empty() => println!("(no sign-ins)"),
                Ok(rows) => {
                    println!(
                        "{:<9} {:<16} {:<14} {:<4} {:<20} {:<20}",
                        "ID", "USER", "DEVICE", "KIND", "ISSUED", "EXPIRES"
                    );
                    for t in rows {
                        println!(
                            "{:<9} {:<16} {:<14} {:<4} {:<20} {:<20}",
                            t.prefix, t.user, t.device_id, t.kind, t.created_at, t.expires_at
                        );
                    }
                }
                Err(e) => die(e),
            }
        }
        "revoke" => {
            let sel = match (args.get(3).map(|s| s.as_str()), args.get(4)) {
                (Some("--user"), Some(name)) => match db.get_user_by_name(name).await {
                    Ok(Some(u)) => TokenSelector::User(u.guid),
                    Ok(None) => die(format!("no such account '{name}'")),
                    Err(e) => die(e),
                },
                (Some("--device"), Some(id)) => TokenSelector::Device(id.clone()),
                (Some(p), None) if p.len() >= 6 && p.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    TokenSelector::Prefix(p.to_lowercase())
                }
                _ => {
                    error_then_help("Usage: token revoke <id-prefix (6+ hex)|--user name|--device id>");
                    return;
                }
            };
            match db.revoke_tokens(sel).await {
                Ok(0) => println!("(nothing matched)"),
                Ok(n) => {
                    println!("revoked {n} token(s)");
                    notify_server();
                }
                Err(e) => die(e),
            }
        }
        _ => error_then_help("Unknown token subcommand"),
    }
}

// ---------------------------------------------------------------- doctor (local)

#[tokio::main(flavor = "current_thread")]
async fn doctor_local(args: &[String]) {
    let flag = |name: &str| -> Option<String> {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
    };
    sodiumoxide::init().ok();
    let dir = data_dir();
    if std::path::Path::new(&dir).is_dir() {
        let _ = std::env::set_current_dir(&dir);
    }
    println!(
        "Data directory: {}",
        std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default()
    );

    // D10: everything the service writes must belong to it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match uid_of(SERVICE_USER) {
            None => println!("Ownership: no '{SERVICE_USER}' user on this machine (skipped)"),
            Some(uid) => {
                let db = db_url();
                let mut wanted = vec![
                    db.clone(),
                    format!("{db}-wal"),
                    format!("{db}-shm"),
                    "id_ed25519".to_owned(),
                    hbbs::fast_update::release_dir().display().to_string(),
                ];
                if let Ok(rd) = std::fs::read_dir(hbbs::fast_update::release_dir()) {
                    wanted.extend(rd.flatten().map(|e| e.path().display().to_string()));
                }
                for f in wanted {
                    match std::fs::metadata(&f) {
                        Ok(m) if m.uid() == uid => println!("  OK     {f}"),
                        Ok(m) => println!(
                            "  WRONG  {f} is owned by {} -- fix: sudo chown {SERVICE_USER}:{SERVICE_USER} {f}",
                            user_name_of(m.uid()).unwrap_or_else(|| m.uid().to_string())
                        ),
                        Err(_) => println!("  -      {f} (absent)"),
                    }
                }
            }
        }
    }

    // D04.
    match hbbs::database::Database::open_cli(&db_url(), false).await {
        Ok(db) => match hbbs::account::default_password_admins(&db).await {
            Ok(v) if v.is_empty() => println!("Default admin password: not in use"),
            Ok(v) => println!(
                "Default admin password: STILL SET for {v:?} -- accepted from loopback only; change it with `user passwd`"
            ),
            Err(e) => println!("Default admin password: check failed: {e}"),
        },
        Err(e) => println!("Database: {e}"),
    }
    if std::path::Path::new(hbbs::account::INITIAL_ADMIN_FILE).exists() {
        println!(
            "Initial admin password file {} still present: sign in and change the password",
            hbbs::account::INITIAL_ADMIN_FILE
        );
    }

    // D01.
    // D01 rollout check: certificate (and CA) in place before any 1.8 client.
    let cert = flag("--cert").unwrap_or_else(|| {
        hbbs::common::get_arg_or("FAST_TLS_CERT", hbbs::listener::DEFAULT_TLS_CERT.to_owned())
    });
    let key = flag("--key").unwrap_or_else(|| {
        hbbs::common::get_arg_or("FAST_TLS_KEY", hbbs::listener::DEFAULT_TLS_KEY.to_owned())
    });
    let domain = flag("--domain");
    let ca = flag("--ca");
    println!("TLS certificate:");
    let key_path = std::path::Path::new(&key);
    let checks = hbbs::listener::check_cert(
        std::path::Path::new(&cert),
        // The key is root:fastrd 0640; skip it rather than fail when unreadable here.
        std::fs::File::open(key_path).is_ok().then_some(key_path),
        domain.as_deref(),
        ca.as_deref().map(std::path::Path::new),
    );
    for (ok, line) in checks {
        println!("  {}  {line}", if ok { "OK   " } else { "WRONG" });
    }

    // D09: nothing here should talk to the upstream vendor.
    doctor_outbound();
}

fn doctor_outbound() {
    let out = match std::process::Command::new("ss").args(["-tnp"]).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => {
            println!("Outbound connections: `ss` not available (skipped)");
            return;
        }
    };
    let mut vendor: Vec<IpAddr> = Vec::new();
    for h in ["rustdesk.com", "api.rustdesk.com"] {
        if let Ok(ips) = lookup_host(h) {
            vendor.extend(ips);
        }
    }
    let hits: Vec<&str> = out
        .lines()
        .filter(|l| {
            l.split_whitespace().nth(4).map(|peer| {
                let host = peer.rsplit_once(':').map(|x| x.0).unwrap_or(peer);
                let host = host.trim_start_matches('[').trim_end_matches(']');
                host.parse::<IpAddr>().map(|ip| vendor.contains(&ip)).unwrap_or(false)
            }) == Some(true)
        })
        .collect();
    if hits.is_empty() {
        println!("Outbound connections to rustdesk.com: none");
    } else {
        println!("Outbound connections to rustdesk.com:");
        for h in hits {
            println!("  {h}");
        }
    }
}

/// D01 inventory: what each device uses to reach the API. A device on plain
/// HTTP to `<host>:<port-2>` is on the derived address, which a 1.8 client
/// corrects by itself; explicit http elsewhere and IP literals need a look.
#[tokio::main(flavor = "current_thread")]
async fn doctor_devices(args: &[String]) {
    use sqlx::Row;
    use std::ops::DerefMut;
    let plain_port: Option<u16> = args
        .iter()
        .position(|a| a == "--port")
        .and_then(|i| args.get(i + 1))
        .and_then(|p| p.parse::<u16>().ok())
        .map(|p| p.saturating_sub(2));
    let db = open_db().await;
    let rows = match db.conn().await {
        Ok(mut c) => sqlx::query(
            "select device_id, scheme, host, api_at, build from fast_update_status order by device_id",
        )
        .fetch_all(c.deref_mut())
        .await
        .unwrap_or_default(),
        Err(e) => die(e),
    };
    println!("{:<12} {:<6} {:<40} {:<20} {}", "DEVICE", "SCHEME", "HOST", "LAST", "CLASS");
    for r in rows {
        let scheme: String = r.try_get::<Option<String>, _>(1).ok().flatten().unwrap_or_default();
        let host: String = r.try_get::<Option<String>, _>(2).ok().flatten().unwrap_or_default();
        let at = r
            .try_get::<Option<chrono::NaiveDateTime>, _>(3)
            .ok()
            .flatten()
            .map(|t| t.to_string())
            .unwrap_or_default();
        let name = host
            .rsplit_once(':')
            .filter(|(h, _)| !h.ends_with(']') || h.starts_with('['))
            .map(|x| x.0)
            .unwrap_or(&host);
        let port: Option<u16> = host.rsplit_once(':').and_then(|x| x.1.parse().ok());
        let is_ip = name.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_ok();
        let class = if host.is_empty() {
            "no API request seen"
        } else if is_ip {
            "IP form (fix the device's server setting)"
        } else if scheme == "https" {
            "https"
        } else if plain_port.is_some() && port == plain_port {
            "domain + derived address (1.8 switches to https)"
        } else {
            "explicit http"
        };
        println!(
            "{:<12} {:<6} {:<40} {:<20} {}",
            r.try_get::<String, _>(0).unwrap_or_default(),
            scheme,
            host,
            at,
            class
        );
    }
}

#[tokio::main(flavor = "current_thread")]
async fn fast_command(args: &[String]) {
    use hbbs::fast;

    let db = open_db().await;
    let flag = |name: &str| -> Option<String> {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
    };
    let cmd = args[1].to_lowercase();
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    match (cmd.as_str(), sub.as_str()) {
        ("audit", "list") => {
            let kind = flag("--kind").unwrap_or_else(|| "conn".to_owned());
            let limit = flag("--limit").and_then(|s| s.parse().ok()).unwrap_or(50);
            let device = flag("--device");
            match fast::list_audit_cli(&db, device.as_deref(), &kind, limit).await {
                Ok(rows) if rows.is_empty() => println!("(no records)"),
                Ok(rows) => rows.iter().for_each(|r| println!("{r}")),
                Err(e) => println!("ERROR: {e}"),
            }
        }
        ("audit", "purge") => {
            let Some(days) = flag("--days").and_then(|s| s.parse::<i64>().ok()).filter(|d| *d >= 1) else {
                error_then_help("audit purge needs --days N (N >= 1)");
                return;
            };
            match fast::purge(&db, days).await {
                Ok(n) => println!("Deleted {n} rows older than {days} days"),
                Err(e) => println!("ERROR: {e}"),
            }
        }
        ("peer", "nics") => {
            let (Some(id), Some(macs)) = (args.get(3), args.get(4)) else {
                error_then_help("peer nics needs a device id and a comma-separated MAC list");
                return;
            };
            let macs: Vec<String> = macs.split(',').map(|m| m.trim().to_owned()).filter(|m| !m.is_empty()).collect();
            if let Some(bad) = macs.iter().find(|m| !fast::usable_mac(m)) {
                println!("ERROR: {bad} is not a usable hardware MAC (empty, malformed or locally administered)");
                process::exit(1);
            }
            match fast::set_manual_nics(&db, id, &macs).await {
                Ok(true) => println!("Registered {} MAC(s) for {id}. A running server picks this up on the next wake request.", macs.len()),
                Ok(false) => println!("ERROR: no device {id}"),
                Err(e) => println!("ERROR: {e}"),
            }
        }
        ("release", "add") => {
            let (Some(m), Some(s), Some(f)) = (args.get(3), args.get(4), args.get(5)) else {
                error_then_help("release add needs <manifest.json> <manifest.sig> <file>");
                return;
            };
            let pk = flag("--pubkey")
                .or_else(|| std::env::var("FAST_RELEASE_PUBKEY").ok())
                .or_else(|| std::fs::read_to_string("release.pub").ok())
                .unwrap_or_default();
            if pk.trim().is_empty() {
                println!("ERROR: no release public key (--pubkey, FAST_RELEASE_PUBKEY or ./release.pub)");
                process::exit(1);
            }
            match hbbs::fast_update::cli_add(&db, &pk, m, s, f).await {
                Ok(msg) => {
                    println!("{msg}");
                    notify_server();
                }
                Err(e) => {
                    println!("ERROR: {e}");
                    process::exit(1);
                }
            }
        }
        ("release", "list") => match hbbs::fast_update::cli_list(&db).await {
            Ok(rows) if rows.is_empty() => println!("(no releases)"),
            Ok(rows) => rows.iter().for_each(|r| println!("{r}")),
            Err(e) => println!("ERROR: {e}"),
        },
        ("release", "withdraw") | ("release", "promote") => {
            let (Some(p), Some(b)) = (args.get(3), args.get(4).and_then(|s| s.parse::<i64>().ok())) else {
                error_then_help("release withdraw|promote needs <platform> <build>");
                return;
            };
            match hbbs::fast_update::cli_set(&db, &sub, p, b).await {
                Ok(true) => {
                    println!("OK: {sub} {p} build {b}");
                    notify_server();
                }
                Ok(false) => {
                    println!("ERROR: no active release {p} build {b}");
                    process::exit(1);
                }
                Err(e) => println!("ERROR: {e}"),
            }
        }
        ("release", "target") => {
            let (Some(d), Some(c)) = (args.get(3), args.get(4)) else {
                error_then_help("release target needs <device-id> <stable|test>");
                return;
            };
            if !hbbs::fast_update::CHANNELS.contains(&c.as_str()) {
                error_then_help("channel must be stable or test");
                return;
            }
            match hbbs::fast_update::cli_target(&db, d, c).await {
                Ok(()) => {
                    println!("OK: {d} follows {c}");
                    notify_server();
                }
                Err(e) => println!("ERROR: {e}"),
            }
        }
        ("release", "status") => match hbbs::fast_update::cli_status(&db).await {
            Ok(rows) if rows.is_empty() => println!("(no device has reported a build yet)"),
            Ok(rows) => rows.iter().for_each(|r| println!("{r}")),
            Err(e) => println!("ERROR: {e}"),
        },
        _ => error_then_help("Unknown command"),
    }
}

/// D11: `backup [--out DIR] [--keep N] [--recipients FILE] [--tls DIR]`.
#[tokio::main(flavor = "current_thread")]
async fn backup_command(args: &[String]) {
    let opt = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let data = std::env::current_dir().unwrap_or_else(|_| data_dir().into());
    let tls = opt("--tls").map(std::path::PathBuf::from).or_else(|| {
        let from_env = std::env::var("FAST_TLS_CERT")
            .ok()
            .and_then(|c| std::path::Path::new(&c).parent().map(|p| p.to_path_buf()));
        from_env.or_else(|| data.parent().map(|p| p.join("tls")))
    });
    let keep = match opt("--keep").map(|k| k.parse::<usize>()) {
        None => hbbs::backup::DEFAULT_KEEP,
        Some(Ok(k)) if k >= 1 => k,
        _ => die("--keep needs a number of at least 1".to_owned()),
    };
    let o = hbbs::backup::Opts {
        data: data.clone(),
        tls: tls.filter(|p| p.is_dir()),
        out: opt("--out").unwrap_or_else(|| "/home/FastRDSvr/backup".to_owned()).into(),
        recipients: opt("--recipients")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| data.join("backup-recipients.txt")),
        keep,
        age: which("age").unwrap_or_else(|| "/usr/bin/age".into()),
    };
    let db = open_db().await;
    match hbbs::backup::run(&db, &o).await {
        Ok(p) => println!("OK: {}", p.display()),
        Err(e) => {
            println!("ERROR: backup failed: {e}");
            process::exit(1);
        }
    }
}

fn main() {
    let mut args: Vec<_> = env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--migrate") {
        args.remove(i);
        ALLOW_MIGRATE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if args.len() <= 1 {
        print_help();
    }

    let command = args[1].to_lowercase();
    match command.as_str() {
        "genkeypair" => gen_keypair(),
        "validatekeypair" => {
            if args.len() <= 3 {
                error_then_help("You must supply both the public and the secret key");
            }
            let res = validate_keypair(args[2].as_str(), args[3].as_str());
            if let Err(e) = res {
                println!("{e}");
                process::exit(0x0001);
            }
            println!("Key pair is VALID");
        }
        "user" => {
            enter_service_context(&mut args);
            user_command(&args);
        }
        "token" => {
            enter_service_context(&mut args);
            token_command(&args);
        }
        "audit" | "peer" | "release" => {
            enter_service_context(&mut args);
            fast_command(&args);
        }
        "backup" => {
            enter_service_context(&mut args);
            backup_command(&args);
        }
        "doctor" => match args.get(2).map(|s| s.as_str()) {
            // Local checks run as whoever calls them: ownership is what they inspect.
            None | Some("local") => doctor_local(&args),
            Some(a) if a.starts_with("--") => doctor_local(&args),
            Some("devices") => {
                enter_service_context(&mut args);
                doctor_devices(&args);
            }
            Some(addr) => doctor(addr),
        },
        _ => print_help(),
    }
}
