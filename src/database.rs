use async_trait::async_trait;
use hbb_common::{bail, log, tokio, ResultType};
use sodiumoxide::crypto::hash::sha256;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    ConnectOptions, Connection, Error as SqlxError, Row, SqliteConnection,
};
use std::{
    future::Future,
    ops::DerefMut,
    path::PathBuf,
    str::FromStr,
    time::Duration,
};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;
/// A pooled connection. Derefs to `SqliteConnection`.
pub type DbConn = deadpool::managed::Object<DbPool>;

/// 1.8.0 (D10): the newest schema this binary knows. See `Database::migrate`.
pub const SCHEMA_VERSION: i64 = 3;

/// How long any one `get()` may wait for a slot, a new connection or a recycle.
/// Without a bound, one stuck holder used to freeze every request (the 1.7.0
/// deployment deadlocked exactly like that with a pool of one).
const POOL_TIMEOUT: Duration = Duration::from_secs(5);

pub struct DbPool {
    opts: SqliteConnectOptions,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        SqliteConnection::connect_with(&self.opts).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        // A holder dropped mid-transaction (its future cancelled after BEGIN)
        // must not hand the write lock to the next user.
        if let Err(e) = sqlx::query("rollback").execute(&mut *obj).await {
            if !e.to_string().contains("no transaction is active") {
                return Err(e.into());
            }
        }
        Ok(obj.ping().await?)
    }
}

/// Returned (inside the `anyhow` error) when no connection became free within
/// `POOL_TIMEOUT`. HTTP handlers answer 503 for it; the rendezvous side treats
/// it as "no" (not same account, empty peer list).
#[derive(Debug)]
pub struct DbBusy;

impl std::fmt::Display for DbBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "database busy: no connection available")
    }
}

impl std::error::Error for DbBusy {}

pub fn is_busy(e: &hbb_common::anyhow::Error) -> bool {
    e.downcast_ref::<DbBusy>().is_some()
}

fn default_pool() -> deadpool::managed::PoolConfig {
    let n: usize = crate::common::get_arg_or("MAX_DATABASE_CONNECTIONS", "4".to_owned())
        .parse()
        .unwrap_or(4);
    pool_config(n, POOL_TIMEOUT)
}

/// The CLI found an older schema and was not told to migrate it.
#[derive(Debug)]
pub struct NeedsMigration {
    pub from: i64,
    pub to: i64,
}

impl std::fmt::Display for NeedsMigration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the database schema is v{}, this tool needs v{}. Upgrading it while an older \
             FastRDServer is still running signs every user out of that server. Order: \
             1) stop the service, 2) install the new FastRDServer binaries, 3) start the \
             service (it migrates the database itself), then run this command again. \
             To migrate from here anyway (service stopped), add --migrate.",
            self.from, self.to
        )
    }
}

impl std::error::Error for NeedsMigration {}

/// Schema version without changing anything: no `schema_version` table means
/// a 1.7.0 database (v1); no `user` table either means an empty file (treated
/// as current: nothing to protect).
pub async fn peek_schema_version(url: &str) -> ResultType<i64> {
    let opts = SqliteConnectOptions::from_str(url)?
        .read_only(true)
        .busy_timeout(Duration::from_secs(5));
    let mut c = SqliteConnection::connect_with(&opts).await?;
    let has = |name: &'static str| {
        sqlx::query("select count(*) from sqlite_master where type='table' and name=?").bind(name)
    };
    let sv: i64 = has("schema_version").fetch_one(&mut c).await?.get(0);
    if sv > 0 {
        return Ok(sqlx::query("select coalesce(max(version), 1) from schema_version")
            .fetch_one(&mut c)
            .await?
            .get(0));
    }
    let user: i64 = has("user").fetch_one(&mut c).await?.get(0);
    Ok(if user > 0 { 1 } else { SCHEMA_VERSION })
}

/// Whether a missing database file may be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    /// The file must exist. Everything except the service's very first start
    /// opens this way, so a wrong working directory is an error rather than a
    /// silent new, empty database (with a fresh default admin).
    Existing,
    /// Create the file if missing: first service start, or explicit `--init`.
    Create,
}

/// `sqlite://x`, `sqlite:x` or a bare path -> the file on disk.
pub fn db_file_path(url: &str) -> PathBuf {
    let s = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(url);
    let s = s.split('?').next().unwrap_or(s);
    PathBuf::from(s)
}

/// The connection parameters, spelled out. They equal sqlx 0.6's defaults today;
/// writing them down keeps a future sqlx upgrade from silently changing them.
/// `synchronous=FULL` on purpose: a home server without a UPS would rather be a
/// little slower than lose committed rows.
fn connect_options(url: &str, create: bool) -> ResultType<SqliteConnectOptions> {
    let mut opt = SqliteConnectOptions::from_str(url)?
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true)
        .create_if_missing(create);
    opt.log_statements(log::LevelFilter::Debug);
    Ok(opt)
}

/// Pool sizing: `MAX_DATABASE_CONNECTIONS` (default 4). The runtime must be set:
/// deadpool 0.8 with timeouts but `Runtime::None` fails every `get()` with
/// `NoRuntimeSpecified`.
pub fn pool_config(max_size: usize, timeout: Duration) -> deadpool::managed::PoolConfig {
    deadpool::managed::PoolConfig {
        max_size: max_size.max(1),
        timeouts: deadpool::managed::Timeouts {
            wait: Some(timeout),
            create: Some(timeout),
            recycle: Some(timeout),
        },
        runtime: deadpool::Runtime::Tokio1,
    }
}

#[cfg(debug_assertions)]
tokio::task_local! {
    /// Set while a task runs inside `Database::with_conn`. A second acquire in
    /// the same task is how a small pool deadlocks, so debug builds stop there.
    static DB_HELD: ();
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

/// LOCAL FORK: a registered account.
#[derive(Default, Clone)]
pub struct User {
    pub guid: Vec<u8>,
    pub name: String,
    pub password: String,
    pub email: Option<String>,
    pub status: i64,
    pub is_admin: bool,
    pub ab: Option<String>,
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

impl Database {
    /// Open an existing database (CLI, tests, every service start after the
    /// first). Errors if the file is missing.
    pub async fn new(url: &str) -> ResultType<Database> {
        Self::open(url, OpenMode::Existing).await
    }

    pub async fn open(url: &str, mode: OpenMode) -> ResultType<Database> {
        Self::open_with(url, mode, default_pool()).await
    }

    /// The CLI's open (S5): never creates, and upgrades the schema only when
    /// `allow_upgrade` (`--migrate`). A newer schema written while an older
    /// service still runs would sign everyone out of that service (v3 hashes
    /// the tokens it looks up in plaintext).
    pub async fn open_cli(url: &str, allow_upgrade: bool) -> ResultType<Database> {
        if !allow_upgrade {
            let file = db_file_path(url);
            if file.exists() {
                let current = peek_schema_version(url).await?;
                if current < SCHEMA_VERSION {
                    return Err(NeedsMigration {
                        from: current,
                        to: SCHEMA_VERSION,
                    }
                    .into());
                }
            }
        }
        Self::open(url, OpenMode::Existing).await
    }

    pub async fn open_with(
        url: &str,
        mode: OpenMode,
        cfg: deadpool::managed::PoolConfig,
    ) -> ResultType<Database> {
        let file = db_file_path(url);
        let exists = file.exists();
        if !exists && mode == OpenMode::Existing {
            bail!(
                "database {} does not exist (run from the data directory, set DB_URL, \
                 or start the service once with --init to create a new one)",
                file.display()
            );
        }
        if !exists {
            log::warn!("creating new database {}", file.display());
        }
        log::debug!("MAX_DATABASE_CONNECTIONS={}", cfg.max_size);
        let pool = Pool::from_config(
            DbPool {
                opts: connect_options(url, mode == OpenMode::Create)?,
            },
            cfg,
        );
        let db = Database { pool };
        drop(db.conn().await?); // test
        db.migrate().await?;
        Ok(db)
    }

    /// Schema setup, idempotent and safe to run from the CLI while the service
    /// is up. First the objects 1.7.0 had (created if missing), then numbered
    /// steps recorded in `schema_version`, each in its own `BEGIN IMMEDIATE`
    /// transaction so two processes cannot apply the same step twice.
    ///
    /// * v1 -- baseline: everything up to 1.7.0. A database without
    ///   `schema_version` is a 1.7.0 (or fresh) one and is recorded as v1.
    /// * v2 -- `fast_pending`; `fast_update_status` gains scheme/host/api_at
    ///   (API inventory, D01) and bind_seq (D12).
    /// * v3 -- `user_token.kind` and `login_id`; tokens stored as sha256 hex
    ///   (D19). Existing sign-ins stay valid: lookups hash the presented token.
    pub async fn migrate(&self) -> ResultType<i64> {
        self.create_tables().await?;
        crate::fast::migrate(self).await?;
        let mut c = self.conn().await?;
        sqlx::query(
            "create table if not exists schema_version (
                version integer not null,
                applied_at datetime not null default(current_timestamp))",
        )
        .execute(c.deref_mut())
        .await?;
        sqlx::query("begin immediate").execute(c.deref_mut()).await?;
        let r = async {
            let n: i64 = sqlx::query("select count(*) from schema_version")
                .fetch_one(c.deref_mut())
                .await?
                .get(0);
            if n == 0 {
                sqlx::query("insert into schema_version(version) values(1)")
                    .execute(c.deref_mut())
                    .await?;
            }
            Ok::<_, SqlxError>(())
        }
        .await;
        finish_tx(&mut c, r).await?;
        let mut current = schema_version(&mut c).await?;
        for v in 2..=SCHEMA_VERSION {
            if current >= v {
                continue;
            }
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                // Re-read under the write lock: another process may have just
                // applied this step.
                if schema_version(&mut c).await? >= v {
                    return Ok(false);
                }
                apply_step(&mut c, v).await?;
                sqlx::query("insert into schema_version(version) values(?)")
                    .bind(v)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(true)
            }
            .await;
            if finish_tx(&mut c, r).await? {
                log::info!("database schema migrated to v{v}");
            }
            current = v;
        }
        if current > SCHEMA_VERSION {
            log::warn!(
                "database schema v{current} is newer than this binary (v{SCHEMA_VERSION})"
            );
        }
        Ok(current)
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);

            -- LOCAL FORK: accounts, so the address book can be per-user and devices
            -- can be grouped. `peer.user` above is upstream's -- it exists and is
            -- indexed but was never written to; we now point it at user.guid.
            create table if not exists user (
                guid blob primary key not null,
                name varchar(100) not null,
                -- Argon2id encoded string; carries its own salt and parameters.
                -- Not sha256+salt: this server is reachable from the internet, and
                -- a leaked table of fast hashes is a leaked table of passwords.
                password varchar(200) not null,
                email varchar(200),
                status tinyint not null default 1,
                is_admin boolean not null default 0,
                created_at datetime not null default(current_timestamp),
                -- Legacy-mode address book: the whole book as one JSON document.
                -- The client falls back to this shape when /api/ab/personal 404s.
                ab text
            ) without rowid;
            create unique index if not exists index_user_name on user (name);

            -- Opaque bearer tokens rather than JWT: changing a password has to be
            -- able to invalidate sessions on other machines immediately, which a
            -- self-contained token cannot do.
            create table if not exists user_token (
                token varchar(64) primary key not null,
                user_guid blob not null,
                device_id varchar(100),
                created_at datetime not null default(current_timestamp),
                expires_at datetime not null
            ) without rowid;
            create index if not exists index_token_user on user_token (user_guid);
        "
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(())
    }

    /// LOCAL FORK (1.6.0): a pooled connection for the runtime queries in fast.rs,
    /// whose tables the compile-time database does not have.
    ///
    /// 1.8.0: bounded by `POOL_TIMEOUT`; a timeout comes back as `DbBusy`.
    pub async fn conn(&self) -> ResultType<DbConn> {
        #[cfg(debug_assertions)]
        if DB_HELD.try_with(|_| ()).is_ok() {
            // Debug builds only: this is a programming error that deadlocks a
            // small pool under load, and a test must catch it.
            panic!("nested database connection acquire inside Database::with_conn");
        }
        match self.pool.get().await {
            Ok(c) => Ok(c),
            Err(deadpool::managed::PoolError::Timeout(_)) => Err(DbBusy.into()),
            Err(e) => Err(e.into()),
        }
    }

    /// `with_conn` on its own task, for transactions: the caller's future may be
    /// dropped (client gone, timeout) without interrupting the body between
    /// BEGIN and COMMIT, which would otherwise leave the write lock held by a
    /// connection sitting idle in the pool.
    pub async fn with_conn_detached<T, F, Fut>(&self, f: F) -> ResultType<T>
    where
        F: FnOnce(DbConn) -> Fut + Send + 'static,
        Fut: Future<Output = ResultType<T>> + Send + 'static,
        T: Send + 'static,
    {
        let db = self.clone();
        match tokio::spawn(async move { db.with_conn(f).await }).await {
            Ok(r) => r,
            Err(e) => bail!("database task failed: {e}"),
        }
    }

    /// Run `f` with one connection, released when `f`'s future completes. Code
    /// inside must not acquire another connection (debug builds panic if it
    /// does): with a pool of n, n tasks each holding one and waiting for a
    /// second is a deadlock.
    pub async fn with_conn<T, F, Fut>(&self, f: F) -> ResultType<T>
    where
        F: FnOnce(DbConn) -> Fut,
        Fut: Future<Output = ResultType<T>>,
    {
        let c = self.conn().await?;
        #[cfg(debug_assertions)]
        {
            DB_HELD.scope((), f(c)).await
        }
        #[cfg(not(debug_assertions))]
        {
            f(c).await
        }
    }

    /// LOCAL FORK (1.6.0): replace a peer's `info` JSON.
    pub async fn set_peer_info(&self, id: &str, info: &str) -> ResultType<()> {
        sqlx::query("update peer set info=? where id=?")
            .bind(info)
            .bind(id)
            .execute(self.conn().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer where id = ?",
            id
        )
        .fetch_optional(self.conn().await?.deref_mut())
        .await?)
    }

    /// LOCAL FORK: every registered peer, for the device list.
    ///
    /// The in-memory map only holds peers seen since this process started, so it
    /// cannot answer "what devices exist" on its own -- an offline machine would
    /// simply vanish from the list after a server restart. The table is the
    /// authoritative roster; online state is overlaid from memory by the caller.
    ///
    /// `limit` is a hard cap so this can never become an unbounded scan.
    pub async fn list_peers(&self, limit: i64) -> ResultType<Vec<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer order by id limit ?",
            limit
        )
        .fetch_all(self.conn().await?.deref_mut())
        .await?)
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)",
            guid,
            id,
            uuid,
            pk,
            info
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    pub async fn update_pk(
        &self,
        guid: &Vec<u8>,
        id: &str,
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        sqlx::query!(
            "update peer set id=?, pk=?, info=? where guid=?",
            id,
            pk,
            info,
            guid
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(())
    }

    // ---------------------------------------------------------------- accounts

    pub async fn get_user_by_name(&self, name: &str) -> ResultType<Option<User>> {
        Ok(sqlx::query_as!(
            User,
            "select guid, name, password, email, status, is_admin, ab from user where name = ?",
            name
        )
        .fetch_optional(self.conn().await?.deref_mut())
        .await?)
    }

    pub async fn get_user_by_guid(&self, guid: &[u8]) -> ResultType<Option<User>> {
        Ok(sqlx::query_as!(
            User,
            "select guid, name, password, email, status, is_admin, ab from user where guid = ?",
            guid
        )
        .fetch_optional(self.conn().await?.deref_mut())
        .await?)
    }

    pub async fn list_users(&self) -> ResultType<Vec<User>> {
        Ok(sqlx::query_as!(
            User,
            "select guid, name, password, email, status, is_admin, ab from user order by name"
        )
        .fetch_all(self.conn().await?.deref_mut())
        .await?)
    }

    pub async fn insert_user(
        &self,
        name: &str,
        password_hash: &str,
        is_admin: bool,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into user(guid, name, password, is_admin) values(?, ?, ?, ?)",
            guid,
            name,
            password_hash,
            is_admin
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    /// Changing a password drops every token for that user: a password change is
    /// how you evict a device you no longer trust, so leaving old sessions alive
    /// would defeat the point. One transaction, both token kinds.
    pub async fn set_user_password(&self, guid: &[u8], password_hash: &str) -> ResultType<()> {
        let guid = guid.to_vec();
        let hash = password_hash.to_owned();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                sqlx::query("update user set password=? where guid=?")
                    .bind(&hash)
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                sqlx::query("delete from user_token where user_guid=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(())
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Returns false when there is no such account, so the CLI can say so rather
    /// than reporting a silent success.
    ///
    /// 1.8.0 (D03): disabling also deletes the account's tokens in the same
    /// transaction, so a disabled account is signed out everywhere at once and
    /// re-enabling requires a fresh login.
    pub async fn set_user_status(&self, name: &str, status: i64) -> ResultType<bool> {
        let name = name.to_owned();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let n = sqlx::query("update user set status=? where name=?")
                    .bind(status)
                    .bind(&name)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                if n > 0 && status != 1 {
                    sqlx::query(
                        "delete from user_token where user_guid in (select guid from user where name=?)",
                    )
                    .bind(&name)
                    .execute(c.deref_mut())
                    .await?;
                }
                Ok::<_, SqlxError>(n > 0)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Enabled admins other than `except`. Used to keep at least one.
    pub async fn count_other_enabled_admins(&self, except: &[u8]) -> ResultType<i64> {
        let except = except.to_vec();
        self.with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select count(*) from user where is_admin=1 and status=1 and guid<>?",
            )
            .bind(&except)
            .fetch_one(c.deref_mut())
            .await?
            .get(0))
        })
        .await
    }

    pub async fn set_user_admin(&self, guid: &[u8], on: bool) -> ResultType<()> {
        let guid = guid.to_vec();
        self.with_conn(|mut c| async move {
            sqlx::query("update user set is_admin=? where guid=?")
                .bind(on)
                .bind(&guid)
                .execute(c.deref_mut())
                .await?;
            Ok(())
        })
        .await
    }

    /// `user delete`: the account, its tokens, and every device binding to it,
    /// in one transaction. Returns the number of devices unbound.
    pub async fn delete_user(&self, guid: &[u8]) -> ResultType<u64> {
        let guid = guid.to_vec();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let n = sqlx::query("update peer set user=NULL where user=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                sqlx::query("delete from user_token where user_guid=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                sqlx::query("delete from user where guid=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(n)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    pub async fn get_user_ab(&self, guid: &[u8]) -> ResultType<Option<String>> {
        let row = sqlx::query!("select ab from user where guid = ?", guid)
            .fetch_optional(self.conn().await?.deref_mut())
            .await?;
        Ok(row.and_then(|r| r.ab))
    }

    pub async fn set_user_ab(&self, guid: &[u8], ab: &str) -> ResultType<()> {
        sqlx::query!("update user set ab=? where guid=?", ab, guid)
            .execute(self.conn().await?.deref_mut())
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------------ tokens
    //
    // 1.8.0 (D19 step 1): one login issues two tokens sharing a `login_id`:
    // `api` (Bearer) and `rdv` (signalling: same_account, ListPeers, legacy
    // RegisterPk binding). Only sha256(token) is stored, so a leaked database or
    // backup holds nothing a client could present.

    pub async fn insert_token(
        &self,
        token: &str,
        kind: TokenKind,
        login_id: &str,
        user_guid: &[u8],
        device_id: &str,
        expires_at: &str,
    ) -> ResultType<()> {
        let (h, login_id, guid, dev, exp) = (
            token_hash(token),
            login_id.to_owned(),
            user_guid.to_vec(),
            device_id.to_owned(),
            expires_at.to_owned(),
        );
        self.with_conn(|mut c| async move {
            sqlx::query(
                "insert into user_token(token, user_guid, device_id, expires_at, kind, login_id)
                 values(?, ?, ?, ?, ?, ?)",
            )
            .bind(&h)
            .bind(&guid)
            .bind(&dev)
            .bind(&exp)
            .bind(kind.as_str())
            .bind(&login_id)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await
    }

    /// Resolve a token. Expired tokens are rejected in the query, so a stale one
    /// can never authenticate even if cleanup has not run; so are tokens of a
    /// disabled account (D03) and tokens of a kind the caller does not accept.
    ///
    /// `Expired` is reported only for a token that exists, is of an accepted
    /// kind and belongs to an enabled account: the device-binding rules keep the
    /// binding for those and clear it for everything else (D12).
    pub async fn lookup_token(&self, token: &str, kinds: &[TokenKind]) -> ResultType<TokenLookup> {
        if token.is_empty() || kinds.is_empty() {
            return Ok(TokenLookup::Invalid);
        }
        let h = token_hash(token);
        let kinds: Vec<&'static str> = kinds.iter().map(|k| k.as_str()).collect();
        self.with_conn(|mut c| async move {
            let sql = format!(
                "select u.guid, u.name, u.password, u.email, u.status, u.is_admin, u.ab,
                        (t.expires_at > current_timestamp) as live
                 from user u join user_token t on t.user_guid = u.guid
                 where t.token = ? and u.status = 1 and t.kind in ({})",
                vec!["?"; kinds.len()].join(",")
            );
            let mut q = sqlx::query(&sql).bind(&h);
            for k in &kinds {
                q = q.bind(*k);
            }
            let row = q.fetch_optional(c.deref_mut()).await?;
            Ok(match row {
                None => TokenLookup::Invalid,
                Some(r) => {
                    if r.try_get::<bool, _>("live").unwrap_or(false) {
                        TokenLookup::Valid(user_from_row(&r))
                    } else {
                        TokenLookup::Expired
                    }
                }
            })
        })
        .await
    }

    /// D19 step 2: live rdv rows of enabled accounts whose stored hash starts
    /// with `kid` (16 hex chars), with that hash. Normally one row; the proof's
    /// mac decides between collisions.
    pub async fn rdv_rows_by_kid(&self, kid: &str) -> ResultType<Vec<(String, User)>> {
        if kid.len() != 16 || !kid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Vec::new());
        }
        // Range on the primary key: hashes are lower-case hex, 'g' sorts after 'f'.
        let (lo, hi) = (kid.to_ascii_lowercase(), format!("{}g", kid.to_ascii_lowercase()));
        self.with_conn(|mut c| async move {
            let rows = sqlx::query(
                "select t.token as h, u.guid, u.name, u.password, u.email, u.status, u.is_admin, u.ab
                 from user u join user_token t on t.user_guid = u.guid
                 where t.token >= ? and t.token < ? and t.kind = 'rdv' and u.status = 1
                   and t.expires_at > current_timestamp
                 limit 4",
            )
            .bind(&lo)
            .bind(&hi)
            .fetch_all(c.deref_mut())
            .await?;
            Ok(rows
                .iter()
                .map(|r| (r.try_get::<String, _>("h").unwrap_or_default(), user_from_row(r)))
                .collect())
        })
        .await
    }

    pub async fn user_by_token(&self, token: &str, kinds: &[TokenKind]) -> ResultType<Option<User>> {
        Ok(match self.lookup_token(token, kinds).await? {
            TokenLookup::Valid(u) => Some(u),
            _ => None,
        })
    }

    /// Logout: the presented token and its sibling from the same login. Only
    /// an api token logs out (contract r2): an rdv token travels in plaintext
    /// signalling, and capturing one must not let anyone sign the user out.
    /// Returns whether anything was deleted.
    pub async fn delete_token(&self, token: &str) -> ResultType<bool> {
        let h = token_hash(token);
        self.with_conn_detached(move |mut c| async move {
            let Some(row) = sqlx::query("select login_id from user_token where token=? and kind='api'")
                .bind(&h)
                .fetch_optional(c.deref_mut())
                .await?
            else {
                return Ok(false);
            };
            let login: Option<String> = row.try_get::<Option<String>, _>(0).ok().flatten();
            sqlx::query("delete from user_token where token=? or (login_id is not null and login_id=?)")
                .bind(&h)
                .bind(login.unwrap_or_default())
                .execute(c.deref_mut())
                .await?;
            Ok(true)
        })
        .await
    }

    /// One login's two tokens, in one transaction (both or neither).
    pub async fn insert_login(
        &self,
        api: &str,
        rdv: &str,
        login_id: &str,
        user_guid: &[u8],
        device_id: &str,
        expires_at: &str,
    ) -> ResultType<()> {
        let rows = [(token_hash(api), TokenKind::Api), (token_hash(rdv), TokenKind::Rdv)];
        let (login_id, guid, dev, exp) = (
            login_id.to_owned(),
            user_guid.to_vec(),
            device_id.to_owned(),
            expires_at.to_owned(),
        );
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                for (h, kind) in &rows {
                    sqlx::query(
                        "insert into user_token(token, user_guid, device_id, expires_at, kind, login_id)
                         values(?, ?, ?, ?, ?, ?)",
                    )
                    .bind(h)
                    .bind(&guid)
                    .bind(&dev)
                    .bind(&exp)
                    .bind(kind.as_str())
                    .bind(&login_id)
                    .execute(c.deref_mut())
                    .await?;
                }
                Ok::<_, SqlxError>(())
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    pub async fn purge_expired_tokens(&self) -> ResultType<u64> {
        self.with_conn(|mut c| async move {
            Ok(sqlx::query("delete from user_token where expires_at <= current_timestamp")
                .execute(c.deref_mut())
                .await?
                .rows_affected())
        })
        .await
    }

    /// `token list [name]`. Only an 8-character prefix of the stored hash is
    /// shown: enough to name a login for `token revoke`, useless as a credential.
    pub async fn list_tokens(&self, user_guid: Option<&[u8]>) -> ResultType<Vec<TokenInfo>> {
        let guid = user_guid.map(|g| g.to_vec());
        self.with_conn(|mut c| async move {
            let base = "select substr(t.token,1,8) as prefix, u.name as name, t.device_id as device,
                    t.kind as kind, t.created_at as created, t.expires_at as expires
                 from user_token t left join user u on u.guid = t.user_guid";
            let rows = match &guid {
                Some(g) => {
                    sqlx::query(&format!("{base} where t.user_guid=? order by t.created_at"))
                        .bind(g)
                        .fetch_all(c.deref_mut())
                        .await?
                }
                None => {
                    sqlx::query(&format!("{base} order by u.name, t.created_at"))
                        .fetch_all(c.deref_mut())
                        .await?
                }
            };
            Ok(rows
                .iter()
                .map(|r| TokenInfo {
                    prefix: r.try_get("prefix").unwrap_or_default(),
                    user: r.try_get::<Option<String>, _>("name").ok().flatten().unwrap_or_default(),
                    device_id: r.try_get::<Option<String>, _>("device").ok().flatten().unwrap_or_default(),
                    kind: r.try_get("kind").unwrap_or_default(),
                    created_at: r
                        .try_get::<chrono::NaiveDateTime, _>("created")
                        .map(|t| t.to_string())
                        .unwrap_or_default(),
                    expires_at: r
                        .try_get::<chrono::NaiveDateTime, _>("expires")
                        .map(|t| t.to_string())
                        .unwrap_or_default(),
                })
                .collect())
        })
        .await
    }

    /// `token revoke`. A prefix must name exactly one login; it revokes both
    /// tokens of that login. Returns the number of rows deleted.
    pub async fn revoke_tokens(&self, sel: TokenSelector) -> ResultType<u64> {
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let n = match &sel {
                    TokenSelector::Prefix(p) => {
                        if !valid_token_prefix(p) {
                            return Err(SqlxError::Protocol(
                                "a token id prefix is at least 6 lowercase hex characters".into(),
                            ));
                        }
                        let logins: Vec<Option<String>> = sqlx::query(
                            "select distinct coalesce(login_id, token) from user_token where substr(token, 1, ?) = ?",
                        )
                        .bind(p.len() as i64)
                        .bind(p)
                        .fetch_all(c.deref_mut())
                        .await?
                        .iter()
                        .map(|r| r.try_get(0).ok())
                        .collect();
                        if logins.len() > 1 {
                            return Err(SqlxError::Protocol(format!(
                                "prefix {p} matches {} logins; give more characters",
                                logins.len()
                            )));
                        }
                        match logins.into_iter().next().flatten() {
                            None => 0,
                            Some(l) => sqlx::query(
                                "delete from user_token where login_id=? or token=?",
                            )
                            .bind(&l)
                            .bind(&l)
                            .execute(c.deref_mut())
                            .await?
                            .rows_affected(),
                        }
                    }
                    TokenSelector::User(g) => sqlx::query("delete from user_token where user_guid=?")
                        .bind(g)
                        .execute(c.deref_mut())
                        .await?
                        .rows_affected(),
                    // Both tokens of a login carry the device id it was issued to.
                    TokenSelector::Device(d) => sqlx::query("delete from user_token where device_id=?")
                        .bind(d)
                        .execute(c.deref_mut())
                    .await?
                    .rows_affected(),
                };
                Ok(n)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    // ------------------------------------------------------------------ peers

    /// Bind a device to an account. This is what "grouping" is: peers sharing a
    /// `user` are one group, so no separate group table is needed.
    pub async fn set_peer_user(&self, id: &str, user_guid: Option<&[u8]>) -> ResultType<()> {
        sqlx::query!("update peer set user=? where id=?", user_guid, id)
            .execute(self.conn().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn list_peers_of_user(&self, user_guid: &[u8], limit: i64) -> ResultType<Vec<Peer>> {
        // Bind as an owned Vec: sqlx cannot settle on a type for a bare `&[u8]`
        // against a BLOB column here.
        let g = user_guid.to_vec();
        // `guid!` / `id!` etc. are sqlx's not-null overrides. Filtering on a
        // nullable column makes sqlx widen every projected column to Option,
        // which no longer matches `Peer`; the bangs assert what the schema
        // already guarantees.
        Ok(sqlx::query_as!(
            Peer,
            r#"select guid as "guid!", id as "id!", uuid as "uuid!", pk as "pk!",
                      user, status, info as "info!"
               from peer where user = ? order by id limit ?"#,
            g,
            limit
        )
        .fetch_all(self.conn().await?.deref_mut())
        .await?)
    }
}

// ---------------------------------------------------------------- tokens (types)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Bearer credential for the HTTP API.
    Api,
    /// Signalling credential (rendezvous messages, which travel unencrypted).
    Rdv,
}

impl TokenKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TokenKind::Api => "api",
            TokenKind::Rdv => "rdv",
        }
    }
}

pub enum TokenLookup {
    Valid(User),
    /// Exists, accepted kind, enabled account -- but past `expires_at`.
    Expired,
    /// Unknown, revoked, wrong kind, or the account is disabled.
    Invalid,
}

pub struct TokenInfo {
    pub prefix: String,
    pub user: String,
    pub device_id: String,
    pub kind: String,
    pub created_at: String,
    pub expires_at: String,
}

pub enum TokenSelector {
    /// Leading hex characters of the stored hash, as `token list` prints them.
    Prefix(String),
    User(Vec<u8>),
    Device(String),
}

/// `token revoke <prefix>`: 6..=64 lowercase hex characters.
pub fn valid_token_prefix(p: &str) -> bool {
    (6..=64).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What `user_token.token` holds: lowercase hex sha256 of the token.
pub fn token_hash(token: &str) -> String {
    sha256::hash(token.as_bytes())
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn user_from_row(r: &sqlx::sqlite::SqliteRow) -> User {
    User {
        guid: r.try_get("guid").unwrap_or_default(),
        name: r.try_get("name").unwrap_or_default(),
        password: r.try_get("password").unwrap_or_default(),
        email: r.try_get("email").ok().flatten(),
        status: r.try_get("status").unwrap_or(0),
        is_admin: r.try_get("is_admin").unwrap_or(false),
        ab: r.try_get("ab").ok().flatten(),
    }
}

/// COMMIT on Ok, ROLLBACK on Err; the original error wins over a rollback error.
async fn finish_tx<T>(c: &mut DbConn, r: Result<T, SqlxError>) -> ResultType<T> {
    match r {
        Ok(v) => {
            sqlx::query("commit").execute(c.deref_mut()).await?;
            Ok(v)
        }
        Err(e) => {
            if let Err(e2) = sqlx::query("rollback").execute(c.deref_mut()).await {
                log::error!("rollback failed: {e2}");
            }
            Err(e.into())
        }
    }
}

async fn schema_version(c: &mut DbConn) -> Result<i64, SqlxError> {
    Ok(sqlx::query("select coalesce(max(version), 0) from schema_version")
        .fetch_one(c.deref_mut())
        .await?
        .get(0))
}

/// `ALTER TABLE ... ADD COLUMN` has no IF NOT EXISTS in SQLite.
async fn add_column(c: &mut DbConn, sql: &str) -> Result<(), SqlxError> {
    match sqlx::query(sql).execute(c.deref_mut()).await {
        Ok(_) => Ok(()),
        Err(e) if e.to_string().contains("duplicate column") => Ok(()),
        Err(e) => Err(e),
    }
}

async fn apply_step(c: &mut DbConn, v: i64) -> Result<(), SqlxError> {
    match v {
        2 => {
            sqlx::query(
                "create table if not exists fast_pending (
                    id integer primary key autoincrement,
                    device_id varchar(100) not null,
                    kind varchar(16) not null,
                    payload text not null,
                    created_at datetime not null default(current_timestamp),
                    expires_at integer not null)",
            )
            .execute(c.deref_mut())
            .await?;
            sqlx::query(
                "create index if not exists idx_fast_pending_dev on fast_pending(device_id)",
            )
            .execute(c.deref_mut())
            .await?;
            for col in [
                "alter table fast_update_status add column scheme varchar(8)",
                "alter table fast_update_status add column host varchar(255)",
                "alter table fast_update_status add column api_at datetime",
                "alter table fast_update_status add column bind_seq integer",
            ] {
                add_column(c, col).await?;
            }
        }
        3 => {
            add_column(
                c,
                "alter table user_token add column kind text not null default 'api'",
            )
            .await?;
            add_column(c, "alter table user_token add column login_id varchar(64)").await?;
            // Hash the existing tokens in place. Each becomes its own login.
            let rows = sqlx::query("select token from user_token")
                .fetch_all(c.deref_mut())
                .await?;
            for r in rows {
                let t: String = r.try_get(0)?;
                let h = token_hash(&t);
                sqlx::query("update user_token set token=?, login_id=? where token=?")
                    .bind(&h)
                    .bind(&h)
                    .bind(&t)
                    .execute(c.deref_mut())
                    .await?;
            }
            sqlx::query(
                "create index if not exists index_token_login on user_token(login_id)",
            )
            .execute(c.deref_mut())
            .await?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;

    /// A database in a fresh temp dir (never the repo root).
    pub(crate) async fn temp_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
            .await
            .unwrap();
        (dir, db)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn insert_and_get_concurrently() {
        let (_dir, db) = temp_db().await;
        let mut jobs = vec![];
        for i in 0..200 {
            let cloned = db.clone();
            let id = i.to_string();
            jobs.push(tokio::spawn(async move {
                cloned.insert_peer(&id, &[], &[], "").await.unwrap();
                cloned.get_peer(&id).await.unwrap().unwrap();
            }));
        }
        for j in jobs {
            j.await.unwrap();
        }
        assert_eq!(db.list_peers(1000).await.unwrap().len(), 200);
    }

    #[tokio::test]
    async fn missing_file_is_an_error_unless_create() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("nope.sqlite3");
        let url = url.to_str().unwrap();
        let e = Database::new(url).await.err().expect("must fail");
        assert!(e.to_string().contains("does not exist"), "{e}");
        assert!(!std::path::Path::new(url).exists());
        Database::open(url, OpenMode::Create).await.unwrap();
        assert!(std::path::Path::new(url).exists());
        // Now it exists, so the strict open works.
        Database::new(url).await.unwrap();
    }

    /// Exhaustion must report a timeout. Without `Runtime::Tokio1` deadpool
    /// answers every get() with NoRuntimeSpecified instead.
    #[tokio::test]
    async fn pool_exhaustion_is_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("p.sqlite3");
        let db = Database::open_with(
            url.to_str().unwrap(),
            OpenMode::Create,
            pool_config(1, Duration::from_millis(200)),
        )
        .await
        .unwrap();
        let held = db.conn().await.unwrap();
        let e = db.conn().await.err().expect("pool of one is taken");
        assert!(is_busy(&e), "expected DbBusy, got {e}");
        drop(held);
        db.conn().await.unwrap();
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[should_panic(expected = "nested database connection")]
    async fn nested_acquire_panics_in_debug() {
        let (_dir, db) = temp_db().await;
        let db2 = db.clone();
        let _ = db
            .with_conn(|_c| async move {
                let _inner = db2.conn().await;
                Ok(())
            })
            .await;
    }

    /// The CLI and the service each have their own pool on the same file:
    /// concurrent writes wait (busy_timeout) instead of failing.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_pools_write_concurrently() {
        let (dir, a) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        let b = Database::new(url.to_str().unwrap()).await.unwrap();
        let mut jobs = vec![];
        for i in 0..100 {
            let db = if i % 2 == 0 { a.clone() } else { b.clone() };
            jobs.push(tokio::spawn(async move {
                db.insert_peer(&format!("c{i}"), &[], &[], "").await.unwrap();
            }));
        }
        for j in jobs {
            j.await.unwrap();
        }
        assert_eq!(a.list_peers(1000).await.unwrap().len(), 100);
    }

    async fn insert_raw(db: &Database, id: &str) -> ResultType<()> {
        db.insert_peer(id, &[], &[], "").await.map(|_| ())
    }

    /// S2: a caller dropped right after BEGIN must not leave the write lock
    /// behind. Detached bodies finish on their own task...
    #[tokio::test(flavor = "multi_thread")]
    async fn cancelled_detached_tx_releases_lock() {
        let (_dir, db) = temp_db().await;
        let fut = db.with_conn_detached(|mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            sqlx::query("insert into peer(guid, id, uuid, pk, info) values(x'aa', 'tx1', x'', x'', '')")
                .execute(c.deref_mut())
                .await?;
            sqlx::query("commit").execute(c.deref_mut()).await?;
            Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_millis(50), fut).await.is_err());
        tokio::time::timeout(Duration::from_secs(5), insert_raw(&db, "other"))
            .await
            .expect("second writer within the timeout")
            .unwrap();
        // The detached body still completed.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(db.get_peer("tx1").await.unwrap().is_some());
    }

    /// ...and a non-detached holder cancelled mid-transaction is rolled back
    /// by recycle() before the connection is used again.
    #[tokio::test(flavor = "multi_thread")]
    async fn recycle_rolls_back_abandoned_tx() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("r.sqlite3");
        let url = url.to_str().unwrap().to_owned();
        let db = Database::open_with(&url, OpenMode::Create, pool_config(1, Duration::from_secs(2)))
            .await
            .unwrap();
        let fut = db.with_conn(|mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            sqlx::query("insert into peer(guid, id, uuid, pk, info) values(x'bb', 'lost', x'', x'', '')")
                .execute(c.deref_mut())
                .await?;
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_millis(200), fut).await.is_err());
        // Taking the (only) connection again recycles it: ROLLBACK.
        insert_raw(&db, "after").await.unwrap();
        assert!(db.get_peer("lost").await.unwrap().is_none(), "abandoned tx rolled back");
        // Another process can write.
        let other = Database::new(&url).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), insert_raw(&other, "proc2"))
            .await
            .unwrap()
            .unwrap();
    }

    /// S5: the CLI open refuses to upgrade an older schema unless allowed.
    #[tokio::test]
    async fn cli_refuses_to_migrate_without_flag() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.sqlite3");
        let url = path.to_str().unwrap().to_owned();
        {
            let opts = connect_options(&url, true).unwrap();
            let mut c = SqliteConnection::connect_with(&opts).await.unwrap();
            sqlx::query("create table user (guid blob primary key not null, name varchar(100) not null,
                  password varchar(200) not null, email varchar(200), status tinyint not null default 1,
                  is_admin boolean not null default 0, created_at datetime not null default(current_timestamp),
                  ab text) without rowid")
                .execute(&mut c)
                .await
                .unwrap();
        }
        assert_eq!(peek_schema_version(&url).await.unwrap(), 1);
        let e = Database::open_cli(&url, false).await.err().expect("must refuse");
        let nm = e.downcast_ref::<NeedsMigration>().expect("NeedsMigration");
        assert_eq!((nm.from, nm.to), (1, SCHEMA_VERSION));
        assert!(e.to_string().contains("stop the service"));
        assert_eq!(peek_schema_version(&url).await.unwrap(), 1, "nothing changed");
        Database::open_cli(&url, true).await.unwrap();
        assert_eq!(peek_schema_version(&url).await.unwrap(), SCHEMA_VERSION);
        // Current schema: no flag needed.
        Database::open_cli(&url, false).await.unwrap();
    }

    #[tokio::test]
    async fn prefix_must_be_lowercase_hex() {
        let (_dir, db) = temp_db().await;
        assert!(valid_token_prefix("abcdef"));
        assert!(!valid_token_prefix("abcde"));
        assert!(!valid_token_prefix("ABCDEF"));
        assert!(!valid_token_prefix("abc%ef"));
        assert!(db.revoke_tokens(TokenSelector::Prefix("ab%_cd".into())).await.is_err());
        assert!(db.revoke_tokens(TokenSelector::Prefix("abc".into())).await.is_err());
    }

    #[tokio::test]
    async fn migration_is_idempotent() {
        let (_dir, db) = temp_db().await;
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        let mut c = db.conn().await.unwrap();
        let n: i64 = sqlx::query("select count(*) from schema_version")
            .fetch_one(c.deref_mut())
            .await
            .unwrap()
            .get(0);
        assert_eq!(n, SCHEMA_VERSION);
    }

    /// A 1.7.0 database: no schema_version, plaintext tokens. After migrating,
    /// the old token still signs in (lookups hash it) and is stored hashed.
    #[tokio::test]
    async fn upgrade_from_1_7_keeps_logins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite3");
        let url = path.to_str().unwrap().to_owned();
        {
            let opts = connect_options(&url, true).unwrap();
            let mut c = SqliteConnection::connect_with(&opts).await.unwrap();
            for s in [
                "create table peer (guid blob primary key not null, id varchar(100) not null,
                  uuid blob not null, pk blob not null, created_at datetime not null default(current_timestamp),
                  user blob, status tinyint, note varchar(300), info text not null) without rowid",
                "create table user (guid blob primary key not null, name varchar(100) not null,
                  password varchar(200) not null, email varchar(200), status tinyint not null default 1,
                  is_admin boolean not null default 0, created_at datetime not null default(current_timestamp),
                  ab text) without rowid",
                "create table user_token (token varchar(64) primary key not null, user_guid blob not null,
                  device_id varchar(100), created_at datetime not null default(current_timestamp),
                  expires_at datetime not null) without rowid",
                "create table fast_update_status (device_id varchar(100) primary key not null, platform varchar(32),
                  build integer, version varchar(32), seen_at datetime, state varchar(16), from_build integer,
                  to_build integer, error text, state_at datetime)",
                "insert into user(guid, name, password, is_admin) values(x'01', 'alice', 'x', 0)",
                "insert into user_token(token, user_guid, device_id, expires_at)
                  values('oldtoken', x'01', 'dev1', datetime('now', '+1 day'))",
            ] {
                sqlx::query(s).execute(&mut c).await.unwrap();
            }
        }
        let db = Database::new(&url).await.unwrap();
        let u = db
            .user_by_token("oldtoken", &[TokenKind::Api])
            .await
            .unwrap()
            .expect("pre-1.8 login must survive");
        assert_eq!(u.name, "alice");
        let mut c = db.conn().await.unwrap();
        let stored: String = sqlx::query("select token from user_token")
            .fetch_one(c.deref_mut())
            .await
            .unwrap()
            .get(0);
        assert_eq!(stored, token_hash("oldtoken"));
        let v: i64 = schema_version(&mut c).await.unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    async fn user_with_login(db: &Database, name: &str) -> (Vec<u8>, String, String) {
        let g = db.insert_user(name, "x", false).await.unwrap();
        let exp = (chrono::Utc::now() + chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let (a, r) = (format!("api-{name}"), format!("rdv-{name}"));
        db.insert_token(&a, TokenKind::Api, name, &g, "dev", &exp).await.unwrap();
        db.insert_token(&r, TokenKind::Rdv, name, &g, "dev", &exp).await.unwrap();
        (g, a, r)
    }

    #[tokio::test]
    async fn token_kinds_are_separate() {
        let (_dir, db) = temp_db().await;
        let (_, api, rdv) = user_with_login(&db, "bob").await;
        assert!(db.user_by_token(&api, &[TokenKind::Api]).await.unwrap().is_some());
        assert!(db.user_by_token(&rdv, &[TokenKind::Api]).await.unwrap().is_none());
        assert!(db.user_by_token(&rdv, &[TokenKind::Rdv]).await.unwrap().is_some());
        assert!(db.user_by_token(&api, &[TokenKind::Rdv]).await.unwrap().is_none());
        assert!(db
            .user_by_token(&api, &[TokenKind::Rdv, TokenKind::Api])
            .await
            .unwrap()
            .is_some());
        // Logout with the api token drops its rdv sibling too.
        db.delete_token(&api).await.unwrap();
        assert!(db.user_by_token(&rdv, &[TokenKind::Rdv]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn disable_revokes_and_reenable_needs_login() {
        let (_dir, db) = temp_db().await;
        let (_, api, rdv) = user_with_login(&db, "carol").await;
        assert!(db.set_user_status("carol", 0).await.unwrap());
        assert!(db.user_by_token(&api, &[TokenKind::Api]).await.unwrap().is_none());
        assert!(matches!(
            db.lookup_token(&rdv, &[TokenKind::Rdv]).await.unwrap(),
            TokenLookup::Invalid
        ));
        assert!(db.set_user_status("carol", 1).await.unwrap());
        assert!(db.user_by_token(&api, &[TokenKind::Api]).await.unwrap().is_none());
        assert!(db.list_tokens(None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_is_distinguished_from_unknown() {
        let (_dir, db) = temp_db().await;
        let g = db.insert_user("dave", "x", false).await.unwrap();
        db.insert_token("old", TokenKind::Api, "l1", &g, "d", "2000-01-01 00:00:00")
            .await
            .unwrap();
        assert!(matches!(
            db.lookup_token("old", &[TokenKind::Api]).await.unwrap(),
            TokenLookup::Expired
        ));
        assert!(matches!(
            db.lookup_token("never", &[TokenKind::Api]).await.unwrap(),
            TokenLookup::Invalid
        ));
        assert_eq!(db.purge_expired_tokens().await.unwrap(), 1);
        assert!(matches!(
            db.lookup_token("old", &[TokenKind::Api]).await.unwrap(),
            TokenLookup::Invalid
        ));
    }

    #[tokio::test]
    async fn revoke_by_prefix_user_device_and_delete_user() {
        let (_dir, db) = temp_db().await;
        let (g1, a1, _) = user_with_login(&db, "erin").await;
        let (_g2, a2, r2) = user_with_login(&db, "frank").await;
        let p = token_hash(&a2)[..8].to_owned();
        assert_eq!(db.revoke_tokens(TokenSelector::Prefix(p)).await.unwrap(), 2);
        assert!(db.user_by_token(&r2, &[TokenKind::Rdv]).await.unwrap().is_none());
        assert_eq!(db.revoke_tokens(TokenSelector::Device("dev".into())).await.unwrap(), 2);
        assert!(db.user_by_token(&a1, &[TokenKind::Api]).await.unwrap().is_none());
        let (_, a3, _) = user_with_login(&db, "gina").await;
        let gina = db.get_user_by_name("gina").await.unwrap().unwrap();
        assert_eq!(db.revoke_tokens(TokenSelector::User(gina.guid.clone())).await.unwrap(), 2);
        assert!(db.user_by_token(&a3, &[TokenKind::Api]).await.unwrap().is_none());
        // delete clears bindings and tokens.
        db.insert_peer("p1", &[], &[], "").await.unwrap();
        db.set_peer_user("p1", Some(&g1)).await.unwrap();
        user_with_login(&db, "erin2").await;
        assert_eq!(db.delete_user(&g1).await.unwrap(), 1);
        assert!(db.get_peer("p1").await.unwrap().unwrap().user.is_none());
        assert!(db.get_user_by_name("erin").await.unwrap().is_none());
    }
}
