# Configuration & Environment Variables

This document is the single reference for every option that the open‑source
RustDesk server binaries (`hbbs`, `hbbr`) understand: command‑line flags,
environment variables, and configuration files.

> **TL;DR** — For most people the command‑line flags shown by `hbbs --help` /
> `hbbr --help` are all you need. Environment variables are an alternative way to
> set the same options, plus a handful of extra tuning knobs that have no flag.

---

## How configuration is loaded

Both servers read their configuration from the following sources. For
**`hbbs`** the order of precedence, from highest to lowest, is:

1. **Command‑line flag** (e.g. `-p 21116`, `-k mykey`)
2. **`--config <file>`** — an INI file passed with `-c`/`--config`
3. **`.env`** — an INI file named `.env` in the working directory
4. **Inherited process environment** — variables exported before launch

A value set by a higher source overrides the same value from a lower one. Under
the hood every source is turned into a process environment variable, and the
code then reads that variable — so "flag", "config file" and "env var" are just
three ways to set the same thing.

For **`hbbr`** the precedence is: **flag** (`-b`, `-p`, `-k`) → **`.env`** →
**inherited environment**.

`RUST_LOG` is an exception to these rules. Both binaries initialize logging
before loading `.env` (or `hbbs`'s `--config` file), so `RUST_LOG` must be set
in the inherited process environment.

---

## `hbbs` — ID / rendezvous server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | `-` | Public key clients must use, a base64 secret key, or `-` / `_` to load or generate a key pair (`id_ed25519`, `id_ed25519.pub`). `-` and `_` have the same behavior, so explicitly passing `-k _` to `hbbs` is unnecessary. An explicitly empty value disables key validation; see [Keys](#keys-and-encryption). |
| `BIND` | `-b`, `--bind` | all interfaces | **Available since 1.1.17.** Local IPv4 or IPv6 address on which all `hbbs` TCP, UDP, and WebSocket listeners bind. This does not change the addresses advertised to clients. Supported by `--config`, `.env`, and the inherited environment. |
| `PORT` | `-p`, `--port` | `21116` | Main TCP/UDP listening port. `hbbs` also binds `PORT-1` (NAT type test) and `PORT+2` (WebSocket). |
| `RELAY-SERVERS` | `-r`, `--relay-servers` | *(empty)* | Optional relay server override handed to clients, as comma-separated `host` or `host:port` values. Leave empty when `hbbr` uses the same address as `hbbs` and the standard port `21117`; clients derive it automatically. Set this only when the relay uses a different IP/hostname or a non-standard port. |
| `RMEM` | `-M`, `--rmem` | `0` (system default) | UDP receive‑buffer size in bytes. Raise the OS limit first: `sudo sysctl -w net.core.rmem_max=52428800`. |
| *(config file)* | `-c`, `--config` | *(none)* | Path to an extra INI config file (see precedence above). |
| `TEST_HBBS` 🅴 | *(none)* | *(auto)* | UDP self‑test target checked at start‑up. Set to `no` to skip the check (useful behind some NATs/proxies), or to an explicit `host:port`. |
| `ALWAYS_USE_RELAY` 🅴 | *(none)* | `N` | `Y` forces every session through a relay (disables direct/hole‑punched connections). At runtime, send `always-use-relay Y` or `always-use-relay N` to the `hbbs` [loopback console](#runtime-console). |
| `DB_URL` 🅴 | *(none)* | `./db_v2.sqlite3` | Path/URL of the SQLite database file. See [Database](#database). |
| `MAX_DATABASE_CONNECTIONS` 🅴 | *(none)* | `4` | Size of the SQLite connection pool (FastRDServer 1.8.0: default raised from `1`; every acquire times out after 5 s). |
| `UDP_PUNCH` | *(none)* | `Y` | **FastRDServer only.** `N` turns off the server side of UDP hole punching: no UDP `TestNatResponse`, no `udp_port` forwarded in `PunchHole`, and UDP `PunchHoleSent` is ignored. Clients then fall back to TCP punching / relay, as with the upstream server. |

🅴 = set through the inherited process environment.

> `PORT_FOR_API` / `KEY_FOR_API` are only used by RustDesk Server **Pro** and its
> API; they have no effect in the open‑source server.

---

## `hbbr` — relay server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | *(empty)* | The empty default intentionally disables relay key validation, avoiding key-pair setup and mismatch failures. To enable relay key validation, use the same non-empty key as `hbbs`; `-` / `_` have the same behavior and load or generate a key pair. An empty key allows clients without a matching key to use the relay, so choose this tradeoff deliberately on an exposed server. |
| `BIND` | `-b`, `--bind` | all interfaces | **Available since 1.1.17.** Local IPv4 or IPv6 address on which the relay TCP and WebSocket listeners bind. Supported by `.env` and the inherited environment; `hbbr` does not support `--config`. |
| `PORT` | `-p`, `--port` | `21117` | Relay listening port. `hbbr` also binds `PORT+2` for WebSocket relay. **Note:** when set via the `PORT` env var (not `-p`), `hbbr` listens on `PORT + 1`, so a shared `PORT=21116` makes `hbbs`=21116 and `hbbr`=21117. |

### Relay bandwidth / QoS

These have no CLI flag and can also be changed through the `hbbr`
[loopback console](#runtime-console) (`tb`, `sb`, `ls`, `dt`, `t`, …; send `h`
for help).

| Variable | Default | Unit | Description |
|---|---|---|---|
| `SINGLE_BANDWIDTH` | `128` | Mb/s | Normal maximum bandwidth for each relay connection. |
| `TOTAL_BANDWIDTH` | `1024` | Mb/s | Aggregate bandwidth cap shared by all relay connections. |
| `LIMIT_SPEED` | `32` | Mb/s | Per-connection cap applied after a connection is downgraded, and to IPs in `blacklist.txt`. |
| `DOWNGRADE_THRESHOLD` | `0.66` | ratio (0–1) | Fraction of `SINGLE_BANDWIDTH` that a connection's lifetime-average throughput must exceed to trigger downgrade. |
| `DOWNGRADE_START_CHECK` | `1800` | seconds | Delay before a connection becomes eligible for the lifetime-average downgrade check. |

Downgrade is decided independently for each connection; it does **not** check
aggregate relay congestion. After `DOWNGRADE_START_CHECK`, a connection is
capped to `LIMIT_SPEED` once its average throughput since it started exceeds
`SINGLE_BANDWIDTH * DOWNGRADE_THRESHOLD`. A lone transfer can therefore be
downgraded even when the relay is otherwise idle. `TOTAL_BANDWIDTH` is a
separate aggregate cap.

These may also be placed in `.env` using the uppercase spellings shown above
(e.g. `SINGLE_BANDWIDTH=256`).

### Blocklists / blacklists (files, not env vars)

`hbbr` reads two optional files from its working directory at start‑up:

* **`blacklist.txt`** — IPs that are **bandwidth‑limited** (one IP per line;
  anything after the first space on a line is ignored).
* **`blocklist.txt`** — IPs that are **refused** outright.

Both can also be edited live through the `hbbr` loopback console (`ba`/`br`,
`Ba`/`Br`).

### Runtime console

The runtime consoles are TCP command transports built into the services; they
are not `rustdesk-utils` commands or interactive standard-input consoles. A
connection from a loopback address is treated as a single console command:

```bash
# hbbs: toggle forced relay on PORT-1 (21115 by default)
printf 'always-use-relay Y' | nc 127.0.0.1 21115

# hbbr: list commands on its relay PORT (21117 by default)
printf 'h' | nc 127.0.0.1 21117
```

Use the corresponding configured ports if you changed `PORT`.

---

## Database

At runtime the database location comes from **`DB_URL`** (default
`./db_v2.sqlite3`). If unset, `hbbs` creates the SQLite file in its working
directory.

> **FastRDServer 1.8.0:** the service creates a missing database only on a
> first start (the data directory shows no earlier use: no `id_ed25519` before
> the start, no `-wal`/`-shm`, no `releases/`), or when started with `--init`
> (or `FAST_DB_INIT=Y`). Otherwise a missing database stops the service with an
> error instead of silently starting on an empty one. `FastRDServer-utils`
> never creates a database, and refuses to upgrade an older schema unless given `--migrate` (upgrading to v3 while a 1.7 service still runs signs everyone out of it): stop the service, install the new binaries, start the service (it migrates), then use the CLI. When copying the database with the service
> stopped, run `PRAGMA wal_checkpoint(TRUNCATE)` first or copy the `-wal` file
> along with it.

> **Do not confuse `DB_URL` with `DATABASE_URL`.** The `DATABASE_URL` entry in
> the repository's `.env` is used **only at compile time** by `sqlx` to check SQL
> queries; it is **not** read by the running server. Setting `DATABASE_URL` on a
> running server has no effect — use `DB_URL`.

---

## Logging

Both binaries use `flexi_logger`, which honours the standard **`RUST_LOG`**
environment variable (default level `info`). Set it in the process environment
before launching the binary. A value in `.env` or `hbbs`'s `--config` file is
loaded too late and has no effect on logging.

```bash
RUST_LOG=debug hbbs
```

---

## Keys and encryption

The `KEY` / `-k` value can be:

* a **public key** string — clients must present the matching key;
* a **base64‑encoded 64‑byte secret key** — the server derives the public key
  from it;
* **`-` or `_`** — the server loads a key pair from the working directory or
  generates one on first start, writing `id_ed25519` (private) and
  `id_ed25519.pub` (public);
* **empty** — key validation is disabled. `hbbs` still loads or generates key
  files for signing but deliberately leaves its active validation key empty;
  `hbbr` neither loads nor generates a key. Both services then accept clients
  without validating a key. This is the intentional `hbbr` default; use a
  non-empty value when relay key validation is required.

`hbbs` defaults to `-`, so it already loads or generates a key pair without an
explicit `-k _`. `hbbr` intentionally defaults to an empty key to avoid
key-pair setup and mismatch failures. Leave it empty for the default mode
without key validation. To enable relay key validation, give it the same
non-empty key as `hbbs`; both services can reuse key material from a shared
working directory. The `_` value is not a stricter mode than `-` in the current
implementation.

To supply your own key pair, place `id_ed25519` and `id_ed25519.pub` in the
process's **current working directory** before first start. That directory may
differ from the directory containing the executable. For the supervisor Docker
image, the working directory is `/data`.

---

## Docker image variables

The supervisor image (`rustdesk/rustdesk-server-s6`) starts both binaries with
s6 and adds a few convenience variables handled by its service scripts, **not**
by `hbbs`/`hbbr` directly:

| Variable | Default | Description |
|---|---|---|
| `RELAY` | `relay.example.com` | Passed to `hbbs` as `-r $RELAY` (your public address). |
| `ENCRYPTED_ONLY` | `0` | `1` adds `-k _` to both servers. This is redundant for `hbbs`, whose default is `-`, and opts `hbbr` into key validation instead of its intentional empty default. |
| `KEY_PUB` | *(unset)* | If set, written to `/data/id_ed25519.pub` on first start. |
| `KEY_PRIV` | *(unset)* | If set, written to `/data/id_ed25519` on first start. Provide **both** `KEY_PUB` and `KEY_PRIV`, or neither. |

Any variable from the tables above can also be passed straight through the
container's environment (e.g. `-e ALWAYS_USE_RELAY=Y`, `-e RUST_LOG=debug`).

The classic scratch image (`rustdesk/rustdesk-server`) contains only the
binaries and does **not** implement `RELAY`, `ENCRYPTED_ONLY`, `KEY_PUB`, or
`KEY_PRIV`; those variables are ignored by that image.

---

## Examples

### Command line — non-standard ports

```bash
# Tell clients where the relay listens because it is not using port 21117.
hbbs -p 22116 -r rustdesk.example.com:22117
hbbr -p 22117
```

### `.env` file (working directory)

```ini
# Non-standard ports shared by both binaries; hbbr listens on PORT+1.
relay-servers=rustdesk.example.com:22117
PORT=22116
```

### docker-compose

```yaml
services:
  rustdesk-server:
    image: rustdesk/rustdesk-server-s6:latest
    environment:
      - RELAY=rustdesk.example.com:21117
      - ALWAYS_USE_RELAY=Y
      - RUST_LOG=info
      - SINGLE_BANDWIDTH=256
    ports:
      - "21115:21115"
      - "21116:21116"
      - "21116:21116/udp"
      - "21117:21117"
      - "21118:21118"
      - "21119:21119"
    volumes: ["./data:/data"]
    restart: unless-stopped
```

### systemd

```ini
[Service]
Environment=ALWAYS_USE_RELAY=Y
Environment=RUST_LOG=info
ExecStart=/usr/bin/hbbs
```

---

## Port reference

| Port | Proto | Server | Purpose |
|---|---|---|---|
| 21115 | TCP | hbbs | NAT type test (`PORT-1`) |
| 21116 | TCP + UDP | hbbs | ID registration / rendezvous / hole punching (`PORT`) |
| 21117 | TCP | hbbr | Relay (`hbbr PORT`) |
| 21118 | TCP | hbbs | WebSocket rendezvous (`PORT+2`) |
| 21119 | TCP | hbbr | WebSocket relay (`hbbr PORT+2`) |
| 21114 | TCP | hbbs (FastRDServer) | Account / device HTTP API, plain (`PORT-2`; scope set by `FAST_PLAIN_API`) |
| 21120 | TCP | hbbs (FastRDServer) | Account / device HTTP API over TLS (`FAST_TLS_PORT`, default `PORT+4`) |

Ports 21118/21119 are only needed for the web client; you can omit them
otherwise.

---

## FastRDServer (fork) variables

FastRDServer (the FastRustDesk fork of `hbbs`) adds an account and device API
and the switches below. All are read like the upstream variables (flag-less:
`.env`, `--config` file or inherited environment). `Y`/`N` switches also accept
`yes`/`no`, `1`/`0`, `on`/`off`.

### API listeners (1.8.0, D01)

| Variable | Default | Description |
|---|---|---|
| `API_BIND` | all interfaces | Local IP both API listeners bind to. |
| `FAST_TLS_PORT` | `PORT+4` | HTTPS API port (TLS terminated in-process with rustls). `0` disables TLS. If the certificate cannot be loaded the TLS listener waits and retries; the plain listener is unaffected. |
| `FAST_TLS_CERT` | `/home/FastRDSvr/tls/fullchain.pem` | PEM certificate chain, leaf first. |
| `FAST_TLS_KEY` | `/home/FastRDSvr/tls/key.pem` | PEM private key: PKCS#8, RSA (PKCS#1) or SEC1 EC (`openssl ecparam` / acme.sh output) all work. |
| `FAST_PLAIN_API` | `full` | What the plain port (`PORT-2`) serves. `full`: everything (1.7 behaviour). `updates`: only `GET /api/fast/caps`, `POST /api/heartbeat`, `POST /api/sysinfo`, `POST /api/sysinfo_ver`, `POST /api/fast/update/check`, `GET /api/fast/update/file/:platform/:build`, `POST /api/fast/update/report`, `GET /api/health`; anything else answers HTTP 426 `{"error":"https_required"}`. `off`: no plain listener. |

The certificate is reloaded on `SIGHUP` (`systemctl reload FastRDServer`) and
when its files change (checked every 10 minutes). A failed reload keeps the old
certificate and retries every 30 seconds. Once a day the server checks the
expiry date; with fewer than 20 days left it writes alarm `2001`
(`tls_expiring`, device `""`, info `{"days_left": n}`) and pushes it to every
enabled admin's notification channels. Both listeners close connections whose
request headers (or TLS handshake) take longer than 10 seconds.

### Logins and credentials (1.8.0, D02–D06, D19)

| Variable | Default | Description |
|---|---|---|
| `FAST_LOGIN_PLAIN` | `Y` | Whether `/api/login` and `/api/password` accept a plaintext body. `Y`: yes. `loopback`: only from `127.0.0.1`, `::1`, `::ffff:127.0.0.1`. `N`: never (`{"error":"Encrypted login required"}`). Sealed bodies are always accepted; a replayed sealed body within 240 s (twice the accepted clock skew) is refused (`Stale request`). `/api/logout` acts only on API tokens. |
| `FAST_RDV_ONLY` | `N` | Signalling (same-account password-free access, ListPeers, legacy RegisterPk binding) accepts only the `rdv_token` issued at login. `N` also accepts the API token, which 1.7 clients use. Bearer endpoints accept only API tokens in every mode. |
| `FAST_LISTPEERS_TOKEN` | `N` | `Y`: ListPeers without a valid credential answers `error: "login_required"` and no peers. `N`: such a request still gets the full roster (1.7 behaviour). |
| `FAST_LEGACY_BIND` | `Y` | Bind a device to the account whose token it sends in `RegisterPk` (unauthenticated, 1.7 clients). `N`: only the device-signed heartbeat / `POST /api/fast/bind` bind (1.8 clients). |
| `FAST_RDV_RAW` | `Y` | Signalling (PunchHole / RequestRelay / ListPeers) still accepts a raw token. 1.8 clients from build 87 send one-time `p1:` proofs instead (bound to the target device, valid 120 s, single use; D19 step 2). `N`: proofs only -- turn it off once every client sends them. |
| `TRUSTED_PROXIES` | *(empty)* | IPs/CIDRs (comma or space separated) whose `X-Forwarded-For` is believed; the rightmost entry is then the client IP. Empty: the TCP peer is always the client IP. A reverse proxy on the same host makes every client look like loopback unless it is listed here. |
| `NOTIFY_ALLOW_HOSTS` | *(empty)* | Host names (comma or space separated) a notification channel may use even though they resolve to a private or reserved address, e.g. a webhook receiver on the LAN. Without it every address a channel's host resolves to must be public (D14). |
| `FAST_SELF_HOSTS` | *(empty)* | Extra names of this server. Notification channels may not point at them, at the relay host given with `-r`, or at the addresses those names resolve to (hairpin NAT would reach the router or the plain API port). |

Fixed limits (not configurable): per (user name, IP) 5 failed logins in 300 s
lock that pair for 300 s; per IP 20 login requests per 300 s (then HTTP 429
`rate_limited`); per user name 30 failures in an hour add a 2 s delay to every
further attempt; at most 2 password hashes run at once and a request that waits
more than 3 s for one gets 429; Bearer calls 120/min per token; device-signed
calls 60/min per device; ListPeers 20/min per credential (or source IP).
Request bodies: 64 KB for JSON endpoints, 1 MB for `/api/ab`, 256 KB for
device-signed endpoints; a body without `Content-Length` gets 411, any request carrying `Transfer-Encoding` gets 400, a body longer than its `Content-Length` (or 1 MB) is cut off, and the whole body must arrive within 15 s. Bearer and ListPeers requests whose token does not resolve are limited to 20/min per client IP (checked before the database lookup).

A new database gets an `admin` account with a random 20-character password,
written to `initial-admin-password` (mode 0600) in the data directory; only the
path is logged. The file is deleted after that account's password is changed.
An older deployment whose admin still has the password `admin` keeps working
from loopback only, and the server logs an error at start-up. New passwords
must have at least 10 characters.

### Database (1.8.0, D10)

| Variable | Default | Description |
|---|---|---|
| `MAX_DATABASE_CONNECTIONS` | `4` | Pool size; waits, connects and recycles time out after 5 s (HTTP 503 `server_busy`). |
| `FAST_DB_INIT` | `N` | `Y` (or the `--init` flag) lets the service create a missing database even though the data directory has been used before. |
| `FASTRD_DATA` | `/home/FastRDSvr/data` | Data directory `FastRDServer-utils` switches to before touching the database. When run as another user with `sudo` available, the CLI re-runs itself as `fastrd`. |

The schema is versioned in `schema_version` (v1: the 1.7.0 layout, v2: queued
commands and API inventory columns, v3: token kinds and hashed tokens).
Migration runs automatically and is safe to repeat. Tokens are stored as
sha256 hashes from v3 on; sign-ins issued before the upgrade keep working, but
rolling back to 1.7.0 afterwards signs everyone out (remote control is not
affected).

### Device API, notifications, releases (1.6.0 / 1.7.0)

| Variable | Default | Description |
|---|---|---|
| `FAST_HEARTBEAT` | `Y` | `N` stops advertising and serving the heartbeat command channel. |
| `AUDIT_RETENTION_DAYS` | `180` | Access records older than this are purged hourly. |
| `FAST_UPDATE` | `Y` | `N` turns release distribution off. |
| `FAST_RELEASE_DIR` | `releases` | Release store, relative to the working directory. |
| `FAST_RELEASE_PUBKEY` | *(none)* | Release public key for `FastRDServer-utils release add` (else `--pubkey` or `./release.pub`). |

### Rollout check

`FastRDServer-utils doctor --domain <domain> --ca <ca.pem>` checks that the
TLS certificate (`FAST_TLS_CERT`, or `--cert`) loads with its key
(`FAST_TLS_KEY`, or `--key`, when readable), is not expired or within 20 days
of expiry, covers `<domain>`, and chains to `<ca.pem>` -- run it before any 1.8
client is released.

### Signals and files

* `SIGHUP`: reload the TLS certificate. The shipped unit maps
  `systemctl reload FastRDServer` to it.
* Both handlers are installed first thing at start-up; a signal that arrives
  while the database is still opening is acted on once the API is up.
* `SIGUSR1`: refresh device bindings, blacklists and release caches now.
  `FastRDServer-utils` sends it after changing accounts, tokens, bindings or
  releases, using the PID in `FastRDServer.pid` (written to the working
  directory at start-up and checked to be a FastRDServer process).
* `systemd/fastrdserver.logrotate`: install as `/etc/logrotate.d/fastrdserver`
  (daily, 14 kept, `copytruncate`).

