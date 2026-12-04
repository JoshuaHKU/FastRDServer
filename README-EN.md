[中文](README.md) | **English**

# FastRDServer

**The self-hosted server for FastRustDesk.** Besides ID registration and relaying, it gives you, on your own
machine: accounts, passwordless access within an account, a device list, Wake-on-LAN, an access log with
alerts, client update distribution, and a round of hardening for servers exposed to the internet.

An **unofficial fork** of [rustdesk-server](https://github.com/rustdesk/rustdesk-server) open-source edition
**1.1.17**, currently at **1.9.3**. Companion client: **FastRustDesk 1.9.0** (same author, separate repository,
based on RustDesk 1.4.9). The two are meant to be used together.

---

> ### ⚠️ Unofficial fork
>
> This is an **unofficial personal fork** of rustdesk-server. It is **not affiliated with, endorsed by, or
> supported by** RustDesk or Purslane Ltd. "RustDesk" is a trademark of Purslane Ltd; it appears here only to
> describe where the code comes from.
>
> A **personal build**: **no commercial support**, **no warranty**, no fitness for any particular purpose.
> Please do **not** report problems with this fork to RustDesk upstream; it is not their code.

---

## At a glance

The open-source rustdesk-server does two things: ID registration and relaying. Accounts, groups, address books
and auditing belong to the commercial RustDesk Server Pro, so with a self-hosted open-source server the client's
"Address book" and "Accessible devices" pages are mostly empty. This fork fills that in, in the same process,
with no extra web service or database.

| | Capability | In one line |
|---|---|---|
| 👥 | **Accounts, passwordless groups** | Devices bind to the account they sign in with; devices of one account connect without a password, decided on the server |
| 📋 | **Your devices** | "Accessible devices" asks this server and gets only the signed-in account's devices, with device names |
| 🔌 | **Device API, Wake-on-LAN** | Device-signed heartbeat / sysinfo / audit; an online device on the same LAN sends the magic packet |
| 🔔 | **Audit, alerts, disconnect** | Every access is recorded; WeCom / Bark / webhook alerts; remote disconnect; IP / ID blacklists |
| 📦 | **Update distribution** | Your server distributes client builds signed with an offline key; stable / test channels; no release key on the server |
| 🕳️ | **UDP punching, private links, UDP relay** | The server half of UDP hole punching; private-address candidates for devices on one LAN / VPN; KCP over UDP through the relay |
| 🔒 | **Hardening** | Built-in HTTPS, sealed login, split credentials, device-signed binding, rate limits, encrypted backups, no phoning home |

## Features

### 1. Accounts and passwordless access

- Accounts live in the server's SQLite database; passwords are salted **Argon2id** hashes, at least 10 characters.
- Everything is managed with `FastRDServer-utils`: add, passwd, disable / enable, delete, admin, devices, bind, unbind.
  Changing a password or disabling an account **revokes all its sign-ins at once**.
- A new server gets a **random admin password** in the data directory's `initial-admin-password` (mode 0600);
  the file is deleted once the password is changed. There is no admin/admin.
- Devices **bind to the account** they sign in with; devices of one account form a group. From 1.8, binding
  only happens through device-signed requests, so knowing a device ID is not enough to claim it.
- **Passwordless within an account**: the controlling side's punch request carries a credential, the server
  compares its account with the target device's, and sets `PunchHole.same_account`. This relaxes the
  password, **not consent**: a device set to require manual approval still asks.

### 2. Device list

A signalling message lets the client ask this server for its devices: ID, online state, device name, hostname,
platform, last registration. Devices report hostname and platform at registration, and from 1.9.3 the **device
name** set on the device itself (up to 32 characters, via the signed `/api/sysinfo`, returned as
`PeerBrief.name`). Enumeration always checks the server key; with `FAST_LISTPEERS_TOKEN=Y` it returns nothing
without sign-in and only the account's own devices with it.

### 3. Device API and Wake-on-LAN

`/api/heartbeat`, `/api/sysinfo`, `/api/audit/*` (which upstream clients already call) plus `/api/fast/*`.
Requests are signed with the device's own key and checked against the key it registered; heartbeat replies
are signed with the server key, bound to the request nonce, and **nothing in an unverified reply is acted on**.
The server can change only the two blacklist options on a device. Pending commands survive a server restart.

Wake-on-LAN picks up to two online devices of the same account, scored by shared subnet, public address and
wired NIC; they send the magic packet on their next heartbeat. Older devices' MACs can be entered with
`FastRDServer-utils peer nics`.

### 4. Audit, alerts, disconnect, blacklists

Sessions, file transfers and security events are stored (180 days by default, `AUDIT_RETENTION_DAYS`).
Remote disconnect takes about 3 seconds. Alerts go to WeCom, Bark or a JSON webhook per account; alert URLs are
SSRF-guarded (http/https only, every resolved address must be public, no redirects, `NOTIFY_ALLOW_HOSTS` for
LAN receivers). Account-level IP (CIDR allowed) and device-ID blacklists are enforced by the server and again
by the controlled device. The server also alerts admins 20 days before its TLS certificate expires.

### 5. Client update distribution

The server is only a repository: every release carries a manifest signed with an **offline release key**, and
the server holds only the public key (`release add` verifies before storing). Stable and test channels,
strictly increasing build numbers, the last 3 builds kept per channel, resumable downloads, "upgrade this
device" pushes, and `ok` / `failed` / `rolled_back` reports in `release status`. `FAST_UPDATE=N` turns it off.

> The client only has this feature when built with your release public key (`FAST_RELEASE_PUBKEY`);
> the public FastRustDesk binaries are built without it.

### 6. UDP hole punching, private candidates, UDP relay

- **UDP hole punching**: the server answers NAT tests on the signalling port's UDP, forwards the requester's
  UDP port, and turns the controlled side's UDP "punched" notice into a "UDP direct" reply. Clients need no
  change; when punching fails they fall back as before. `UDP_PUNCH=N` turns it off.
- **Private-address candidates (1.9.0)**: 1.9 clients attach up to 4 private addresses (RFC1918, 100.64/10) and
  a one-time secret to punch and relay responses; the server drops non-private addresses and forwards the rest.
- **Relay over UDP (1.9.1 / 1.9.2)**: the relay also accepts KCP on the same port number over UDP; optional FEC
  on request; from 1.9.2 it measures each leg's round trip and reports the far leg in path-probe replies.
  `FAST_RELAY_UDP=N` turns it off.

### 7. Hardening (1.8)

- **Built-in HTTPS** on `P+4` (rustls in-process; PKCS#8 / RSA / EC keys; acme.sh output works). Hot reload on
  `systemctl reload` or file change.
- **Sealed login** (libsodium sealed box to the server key, timestamped, replay-refused within 240 s).
- **Split credentials**: an API token and a signalling credential per sign-in; only SHA-256 hashes stored.
  New clients send a one-time HMAC proof bound to the target device instead of the credential itself.
- **Device-signed binding** with monotonic sequence numbers; signed caps and replies against downgrade.
- **Rate limits and DoS limits** on logins, tokens, device requests, body sizes and slow connections.
- **No phoning home**: upstream's daily version ping is removed.
- Remaining risks are spelled out in the Chinese README (signalling is still plain TCP; a database copy could
  forge signalling proofs, hence encrypted backups).

### 8. Operations

`FastRDServer-utils` groups: `user`, `token`, `audit`, `peer nics`, `release`, `backup`, `doctor`,
`genkeypair` / `validatekeypair`. It switches to the data directory (`FASTRD_DATA`), re-executes as `fastrd`
when run through sudo, and signals the running server to pick up changes. The schema is versioned and migrated
on start; a missing database stops the server instead of silently creating an empty one.

Encrypted backups (`backup`, daily from the shipped timer) contain a consistent database snapshot, the server
key pair, `release.pub`, `.env`, the TLS files and release manifests, encrypted to an **age public key**.
`fastrd-backup-serve` is a forced-command script for a read-only pull account.

The 1.8 restrictions are switched on in stages through environment variables (A: HTTPS on, plain port
unchanged; B: clients move to 1.8; C: `FAST_LOGIN_PLAIN=loopback`, `FAST_LEGACY_BIND=N`,
`FAST_LISTPEERS_TOKEN=Y`, `FAST_RDV_ONLY=Y`, `FAST_PLAIN_API=updates`; D: `FAST_PLAIN_API=off`;
E: `FAST_RDV_RAW=N`). See [docs/environment-variables.md](docs/environment-variables.md).

## Ports

Only `-p` can be set (plus the HTTPS port); the rest are derived the same way on server and client.

| Port (`-p 41116`) | Protocol | Use |
|---|---|---|
| `P-2` = 41114 | TCP | Plain API, kept for older clients (`FAST_PLAIN_API` narrows or closes it) |
| `P-1` = 41115 | TCP | NAT type test |
| `P` = 41116 | **TCP + UDP** | ID registration, signalling, UDP hole punching |
| `P+1` = 41117 | **TCP + UDP** | Relay (FastRDRelay); UDP for 1.9's KCP relay |
| `P+2` = 41118 | TCP | WebSocket ID server |
| `P+3` = 41119 | TCP | WebSocket relay |
| `P+4` = 41120 | TCP | **Account and device API over HTTPS** (`FAST_TLS_PORT`) |

Open each one in the firewall / cloud security group. A missing API port is confusing: remote control works,
only sign-in and the device list fail.

## Requirements

- Linux x86_64. Prebuilt binaries are glibc-linked: Ubuntu 22.04 or equivalent and newer.
- `libssl3`, `sqlite3`; `age` for encrypted backups.
- **A domain name and a certificate for it.** The public FastRustDesk binaries verify against the system's
  public roots, so use a public CA (e.g. Let's Encrypt). A private CA needs your own client build with
  `FAST_API_CA`. Clients configured with an IP address cannot reach the account API.
- FastRustDesk for the extended features: 1.8+ for HTTPS, 1.9+ for private links, UDP relay and device names.
  Upstream RustDesk clients can still use it as a plain ID / relay server.

## Quick start

```bash
sudo apt-get install -y libssl3 sqlite3 age
sudo useradd --system --no-create-home --shell /usr/sbin/nologin fastrd
sudo mkdir -p /home/FastRDSvr/{bin,data,logs,tls,backup}
sudo install -m 755 FastRDServer FastRDRelay FastRDServer-utils /home/FastRDSvr/bin/
sudo chown -R fastrd:fastrd /home/FastRDSvr/{data,logs,backup}
# certificate: fullchain.pem (leaf first) and key.pem in /home/FastRDSvr/tls/, readable by fastrd
# edit -r in FastRDServer.service to rd.example.com:41117
sudo cp systemd/FastRDServer.service systemd/FastRDRelay.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now FastRDServer FastRDRelay
sudo cat /home/FastRDSvr/data/id_ed25519.pub; echo          # the Key clients need
sudo cat /home/FastRDSvr/data/initial-admin-password; echo
FastRDServer-utils user add <name>
FastRDServer-utils doctor --domain rd.example.com
```

Clients: ID server `rd.example.com:41116`, Key `<YOUR_SERVER_PUBLIC_KEY>`; sign in with the same account to
form a group. **`data/id_ed25519` is the server's private key and identity**: back it up and keep it secret.

## Building from source

```bash
sudo apt-get install -y libssl-dev pkg-config build-essential sqlite3 clang libclang-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
git clone https://github.com/JoshuaHKU/FastRDServer.git && cd FastRDServer
cargo build --release --locked
```

1.9 depends on kcp-sys, whose build runs bindgen: install `clang` / `libclang-dev`. If it fails with
`'stddef.h' file not found` (libclang without its builtin headers), set
`KCP_SYS_EXTRA_HEADER_PATH=/usr/lib/gcc/x86_64-linux-gnu/<version>/include`, and `LIBCLANG_PATH` if libclang is elsewhere.

sqlx checks SQL at **compile** time against a schema-only `db_v2.sqlite3`; `build.rs` creates it from
`schema.sql` with the `sqlite3` command. It has nothing to do with the runtime database (`DB_URL`).

## Versions

| Version | Date | Main change | Client |
|---|---|---|---|
| **1.9.3** | 2026-12-04 | Device names | FastRustDesk 1.9.0 |
| 1.9.2 | 2026-12-03 | Relay reports per-leg round trips | 1.9 |
| 1.9.1 | 2026-12-03 | Relay accepts KCP over UDP | 1.9 |
| 1.9.0 | 2026-12-02 | Forwards private-address candidates | 1.9 |
| 1.8.0 | 2026-12-01 | HTTPS, sealed login, split credentials, signed binding, limits, encrypted backups | 1.8 |
| 1.7.0 | 2026-11-30 | Client update distribution | 1.7 |
| 1.6.0 | 2026-11-29 | Device API, Wake-on-LAN, audit and alerts, blacklists; version aligned with the client | 1.6 |
| 1.1.17-fast.2 | 2026-11-25 | Server side of UDP hole punching | 1.4.9-fast / 1.5.0 |

1.6.0–1.9.2 were released internally only; 1.9.3 includes all of them.

## Relationship to upstream

Base: rustdesk-server open-source **1.1.17**. Upstream's ID registration, relay, key checks, bandwidth control
and runtime console are unchanged. The changes are in the account and device API, extra signalling fields
(device enumeration, hostname and platform, passwordless decision, UDP punching, private candidates) and the
admin tools; upstream's version ping is removed. They are not intended for upstream. For the official server,
see [rustdesk/rustdesk-server](https://github.com/rustdesk/rustdesk-server).

## License

**AGPL-3.0**, as upstream; see [LICENSE](LICENSE). The "personal build, no support, no warranty" text above is
a **statement**, not an extra licence term; AGPL-3.0 allows none. ⚠️ **The AGPL network clause matters for a
server**: running it for yourself creates no obligation, but **offering a modified version as a service to
others obliges you to offer them its source**.
