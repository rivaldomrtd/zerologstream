use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// Supported database providers (100% pure-Rust, zero external drivers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbProvider {
    Postgres,
    MySql,
    SqlServer,
    Sqlite,
}

impl DbProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
            Self::SqlServer => "sqlserver",
            Self::Sqlite => "sqlite",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::MySql => "MySQL / MariaDB",
            Self::SqlServer => "SQL Server (MSSQL)",
            Self::Sqlite => "SQLite (Local File)",
        }
    }

    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::MySql => 3306,
            Self::SqlServer => 1433,
            Self::Sqlite => 0,
        }
    }

    #[must_use]
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "mysql" | "mariadb" => Self::MySql,
            "sqlserver" | "mssql" => Self::SqlServer,
            "sqlite" | "sqlite3" => Self::Sqlite,
            _ => Self::Postgres,
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Postgres => Self::MySql,
            Self::MySql => Self::SqlServer,
            Self::SqlServer => Self::Sqlite,
            Self::Sqlite => Self::Postgres,
        }
    }
}

/// SSL/TLS mode for database connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbSslMode {
    Prefer,
    Require,
    Disable,
}

impl DbSslMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::Disable => "disable",
        }
    }

    #[must_use]
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "require" | "verify-full" | "true" => Self::Require,
            "disable" | "false" => Self::Disable,
            _ => Self::Prefer,
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Prefer => Self::Require,
            Self::Require => Self::Disable,
            Self::Disable => Self::Prefer,
        }
    }
}

/// DBeaver-style connection specification for a database audit target.
#[derive(Debug, Clone)]
pub struct DbConnSpec {
    pub name: String,
    pub provider: DbProvider,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
    pub ssl_mode: DbSslMode,
    pub poll_interval_sec: u64,
    pub custom_query: Option<String>,
}

impl DbConnSpec {
    #[must_use]
    pub fn env_var_name(&self) -> String {
        let slug: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("ZLS_DB_{}_PASS", slug.trim_matches('_'))
    }
}

/// Read-only guard for user-provided custom audit queries.
pub fn validate_readonly_query(q: &str) -> Result<()> {
    let trimmed = q.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let upper = trimmed.to_ascii_uppercase();
    if !(upper.starts_with("SELECT ") || upper.starts_with("WITH ") || upper.starts_with("PRAGMA "))
    {
        bail!("custom_query must be read-only (SELECT / WITH / PRAGMA)");
    }
    for banned in [
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "DROP ",
        "ALTER ",
        "TRUNCATE ",
        "EXEC ",
        "MERGE ",
    ] {
        if upper.contains(banned) {
            bail!("custom_query cannot contain mutating keyword: {banned}");
        }
    }
    Ok(())
}

fn contains_dangerous_ddl(sql_text: &str) -> bool {
    let upper = sql_text.to_ascii_uppercase();
    [
        "DROP TABLE",
        "DROP DATABASE",
        "TRUNCATE ",
        "ALTER USER",
        "CREATE USER",
        "GRANT ALL",
        "REVOKE ",
        "INTO OUTFILE",
        "XP_CMDSHELL",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn emit_audit_line(source_name: &str, level: &str, user: &str, src_ip: &str, msg: &str) -> Bytes {
    let raw = format!(
        r#"{{"source":"{}","level":"{}","user":"{}","src_ip":"{}","msg":"{}"}}"#,
        json_escape(source_name),
        level,
        json_escape(user),
        json_escape(src_ip),
        json_escape(msg),
    );
    redact_secrets(Bytes::from(raw))
}

/// Tests a database connection live with a 5-second timeout.
pub async fn test_db_connection(spec: &DbConnSpec) -> Result<String> {
    if let Some(ref q) = spec.custom_query {
        validate_readonly_query(q)?;
    }
    tokio::time::timeout(Duration::from_secs(5), test_db_inner(spec))
        .await
        .context("database connection test timed out after 5s")?
}

async fn test_db_inner(spec: &DbConnSpec) -> Result<String> {
    match spec.provider {
        DbProvider::Postgres => {
            #[cfg(feature = "postgres")]
            {
                let mut cfg = tokio_postgres::Config::new();
                cfg.host(&spec.host);
                cfg.port(if spec.port == 0 { 5432 } else { spec.port });
                cfg.dbname(&spec.database);
                cfg.user(&spec.username);
                cfg.password(&spec.password);
                cfg.connect_timeout(Duration::from_secs(4));
                let (client, conn) = cfg
                    .connect(tokio_postgres::NoTls)
                    .await
                    .context("PostgreSQL connection failed")?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let row = client
                    .query_one("SELECT version()", &[])
                    .await
                    .context("PostgreSQL version query failed")?;
                let ver: &str = row.get(0);
                let short = ver.split(',').next().unwrap_or(ver);
                Ok(format!("OK (PostgreSQL) — {short}"))
            }
            #[cfg(not(feature = "postgres"))]
            bail!("postgres feature not enabled");
        }
        DbProvider::MySql => {
            #[cfg(feature = "mysql")]
            {
                use mysql_async::prelude::Queryable;
                let opts = mysql_async::OptsBuilder::default()
                    .ip_or_hostname(&spec.host)
                    .tcp_port(if spec.port == 0 { 3306 } else { spec.port })
                    .db_name(if spec.database.is_empty() {
                        None
                    } else {
                        Some(spec.database.as_str())
                    })
                    .user(if spec.username.is_empty() {
                        None
                    } else {
                        Some(spec.username.as_str())
                    })
                    .pass(if spec.password.is_empty() {
                        None
                    } else {
                        Some(spec.password.as_str())
                    });
                let pool = mysql_async::Pool::new(opts);
                let mut conn = pool.get_conn().await.context("MySQL connection failed")?;
                let ver: Option<String> = conn.query_first("SELECT VERSION()").await?;
                drop(conn);
                let _ = pool.disconnect().await;
                Ok(format!(
                    "OK (MySQL) — {}",
                    ver.unwrap_or_else(|| "connected".to_string())
                ))
            }
            #[cfg(not(feature = "mysql"))]
            bail!("mysql feature not enabled");
        }
        DbProvider::SqlServer => {
            #[cfg(feature = "sqlserver")]
            {
                let mut cfg = tiberius::Config::new();
                cfg.host(&spec.host);
                cfg.port(if spec.port == 0 { 1433 } else { spec.port });
                if !spec.database.is_empty() {
                    cfg.database(&spec.database);
                }
                cfg.authentication(tiberius::AuthMethod::sql_server(
                    &spec.username,
                    &spec.password,
                ));
                if spec.ssl_mode == DbSslMode::Disable {
                    cfg.encryption(tiberius::EncryptionLevel::NotSupported);
                } else {
                    cfg.trust_cert();
                }
                let addr = cfg.get_addr();
                let tcp = tokio::net::TcpStream::connect(&addr)
                    .await
                    .with_context(|| format!("failed to connect to SQL Server at {addr}"))?;
                tcp.set_nodelay(true)?;
                use tokio_util::compat::TokioAsyncWriteCompatExt;
                let mut client = tiberius::Client::connect(cfg, tcp.compat_write())
                    .await
                    .context("SQL Server TDS handshake failed")?;
                let stream = client.simple_query("SELECT @@VERSION").await?;
                let row = stream.into_row().await?;
                let ver = row
                    .and_then(|r| r.get::<&str, _>(0).map(str::to_string))
                    .unwrap_or_else(|| "connected".to_string());
                let first_line = ver.lines().next().unwrap_or(&ver);
                Ok(format!("OK (SQL Server) — {first_line}"))
            }
            #[cfg(not(feature = "sqlserver"))]
            bail!("sqlserver feature not enabled");
        }
        DbProvider::Sqlite => {
            #[cfg(feature = "sqlite")]
            {
                let db_path = if !spec.database.is_empty() {
                    spec.database.clone()
                } else {
                    spec.host.clone()
                };
                if !Path::new(&db_path).exists() {
                    bail!("SQLite file not found: {db_path}");
                }
                let ver = tokio::task::spawn_blocking(move || -> Result<String> {
                    let conn = rusqlite::Connection::open_with_flags(
                        &db_path,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                    )?;
                    let v: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
                    Ok(v)
                })
                .await??;
                Ok(format!("OK (SQLite) — v{ver}"))
            }
            #[cfg(not(feature = "sqlite"))]
            bail!("sqlite feature not enabled");
        }
    }
}

/// Multi-provider pure-Rust read-only database security & health auditor.
pub struct DbAuditSource {
    id: SourceId,
    spec: DbConnSpec,
}

impl DbAuditSource {
    #[must_use]
    pub fn new(id: SourceId, spec: DbConnSpec) -> Self {
        Self { id, spec }
    }
}

#[async_trait]
impl LogSource for DbAuditSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.spec.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Database
    }

    async fn run(self: Box<Self>, tx: Sender<RawBatch>, cancel: CancellationToken) -> Result<()> {
        if let Some(ref q) = self.spec.custom_query
            && let Err(e) = validate_readonly_query(q)
        {
            let _ = tx.send(RawBatch {
                source_id: self.id,
                ingest_ts_ns: now_ns(),
                lines: vec![emit_audit_line(
                    &self.spec.name,
                    "ERROR",
                    &self.spec.username,
                    &self.spec.host,
                    &format!("[DB_CONFIG_ERR] {e}"),
                )],
            });
            return Ok(());
        }

        let interval_sec = self.spec.poll_interval_sec.max(2);
        let mut tick = tokio::time::interval(Duration::from_secs(interval_sec));
        let mut cache = DbConnCache::default();
        let mut prev_deadlocks: Option<i64> = None;
        let mut prev_aborted: Option<u64> = None;
        let mut tick_idx: u64 = 0;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    tick_idx += 1;
                    let lines = match poll_once(&self.spec, &mut cache, &mut prev_deadlocks, &mut prev_aborted, tick_idx).await {
                        Ok(l) => l,
                        Err(e) => vec![emit_audit_line(
                            &self.spec.name,
                            "ERROR",
                            &self.spec.username,
                            &self.spec.host,
                            &format!("[DB_CONN_ERR] {}: {e}", self.spec.provider.as_str()),
                        )],
                    };
                    if !lines.is_empty() {
                        let _ = tx.send(RawBatch {
                            source_id: self.id,
                            ingest_ts_ns: now_ns(),
                            lines,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct DbConnCache {
    #[cfg(feature = "postgres")]
    pg: Option<tokio_postgres::Client>,
    #[cfg(feature = "mysql")]
    mysql: Option<mysql_async::Pool>,
    #[cfg(feature = "sqlserver")]
    mssql: Option<tiberius::Client<tokio_util::compat::Compat<tokio::net::TcpStream>>>,
}

async fn poll_once(
    spec: &DbConnSpec,
    cache: &mut DbConnCache,
    prev_deadlocks: &mut Option<i64>,
    prev_aborted: &mut Option<u64>,
    tick_idx: u64,
) -> Result<Vec<Bytes>> {
    match spec.provider {
        DbProvider::Postgres => poll_postgres(spec, cache, prev_deadlocks, tick_idx).await,
        DbProvider::MySql => poll_mysql(spec, cache, prev_aborted, tick_idx).await,
        DbProvider::SqlServer => poll_sqlserver(spec, cache, tick_idx).await,
        DbProvider::Sqlite => poll_sqlite(spec, tick_idx).await,
    }
}

#[cfg(feature = "postgres")]
async fn poll_postgres(
    spec: &DbConnSpec,
    cache: &mut DbConnCache,
    prev_deadlocks: &mut Option<i64>,
    tick_idx: u64,
) -> Result<Vec<Bytes>> {
    let need_connect = cache
        .pg
        .as_ref()
        .is_none_or(tokio_postgres::Client::is_closed);
    if need_connect {
        let mut cfg = tokio_postgres::Config::new();
        cfg.host(&spec.host);
        cfg.port(if spec.port == 0 { 5432 } else { spec.port });
        cfg.dbname(&spec.database);
        cfg.user(&spec.username);
        cfg.password(&spec.password);
        cfg.connect_timeout(Duration::from_secs(4));

        let (client, conn) = cfg.connect(tokio_postgres::NoTls).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        cache.pg = Some(client);
    }
    let client = cache.pg.as_ref().expect("cached pg client");

    let mut out = Vec::new();

    if let Ok(stats) = client
        .query_one(
            "SELECT COALESCE(SUM(deadlocks),0)::bigint, COALESCE(SUM(xact_rollback),0)::bigint, COALESCE(SUM(numbackends),0)::bigint FROM pg_stat_database",
            &[],
        )
        .await
    {
        let deadlocks: i64 = stats.get(0);
        let rollbacks: i64 = stats.get(1);
        let backends: i64 = stats.get(2);

        if let Some(prev) = *prev_deadlocks
            && deadlocks > prev
        {
            out.push(emit_audit_line(
                &spec.name,
                "ERROR",
                &spec.username,
                &spec.host,
                &format!(
                    "[DB_DEADLOCK] PostgreSQL deadlock spike +{} (total={deadlocks})",
                    deadlocks - prev
                ),
            ));
        }
        *prev_deadlocks = Some(deadlocks);

        if tick_idx == 1 || tick_idx.is_multiple_of(5) {
            out.push(emit_audit_line(
                &spec.name,
                "INFO",
                &spec.username,
                &spec.host,
                &format!(
                    "[DB_HEALTH] pg ok | conns={backends} | deadlocks={deadlocks} | rollbacks={rollbacks}"
                ),
            ));
        }
    }

    if let Ok(rows) = client
        .query(
            "SELECT pid, COALESCE(usename,''), COALESCE(client_addr::text,'local'), COALESCE(state,''), COALESCE(EXTRACT(EPOCH FROM (now() - query_start))::bigint, 0), COALESCE(wait_event_type,''), LEFT(COALESCE(query,''), 180) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND state IS NOT NULL LIMIT 50",
            &[],
        )
        .await
    {
        for r in rows {
            let pid: i32 = r.get(0);
            let user: &str = r.get(1);
            let ip: &str = r.get(2);
            let state: &str = r.get(3);
            let dur: i64 = r.get(4);
            let wait_type: &str = r.get(5);
            let query: &str = r.get(6);

            if contains_dangerous_ddl(query) {
                out.push(emit_audit_line(
                    &spec.name,
                    "ERROR",
                    user,
                    ip,
                    &format!("[DB_DANGEROUS_DDL] pid={pid} state={state} sql={query}"),
                ));
            } else if wait_type == "Lock" {
                out.push(emit_audit_line(
                    &spec.name,
                    "WARN",
                    user,
                    ip,
                    &format!("[DB_LOCK_WAIT] pid={pid} waiting {dur}s on lock: {query}"),
                ));
            } else if state == "active" && dur >= 5 {
                out.push(emit_audit_line(
                    &spec.name,
                    "WARN",
                    user,
                    ip,
                    &format!("[DB_SLOW_QUERY] pid={pid} running {dur}s: {query}"),
                ));
            }
        }
    }

    if let Some(ref cq) = spec.custom_query
        && !cq.trim().is_empty()
        && let Ok(rows) = client.query(cq.as_str(), &[]).await
    {
        for r in rows.iter().take(25) {
            let mut cols = Vec::with_capacity(r.len());
            for i in 0..r.len() {
                let name = r.columns()[i].name();
                let val: String = r
                    .try_get::<_, String>(i)
                    .or_else(|_| r.try_get::<_, i64>(i).map(|v| v.to_string()))
                    .unwrap_or_else(|_| "<val>".to_string());
                cols.push(format!("{name}={val}"));
            }
            out.push(emit_audit_line(
                &spec.name,
                "INFO",
                &spec.username,
                &spec.host,
                &format!("[DB_ROW] {}", cols.join(" | ")),
            ));
        }
    }

    Ok(out)
}

#[cfg(feature = "mysql")]
async fn poll_mysql(
    spec: &DbConnSpec,
    cache: &mut DbConnCache,
    prev_aborted: &mut Option<u64>,
    tick_idx: u64,
) -> Result<Vec<Bytes>> {
    use mysql_async::prelude::Queryable;

    let pool = cache.mysql.get_or_insert_with(|| {
        let opts = mysql_async::OptsBuilder::default()
            .ip_or_hostname(&spec.host)
            .tcp_port(if spec.port == 0 { 3306 } else { spec.port })
            .db_name(if spec.database.is_empty() {
                None
            } else {
                Some(spec.database.as_str())
            })
            .user(if spec.username.is_empty() {
                None
            } else {
                Some(spec.username.as_str())
            })
            .pass(if spec.password.is_empty() {
                None
            } else {
                Some(spec.password.as_str())
            });
        mysql_async::Pool::new(opts)
    });
    let mut conn = match pool.get_conn().await {
        Ok(c) => c,
        Err(e) => {
            cache.mysql = None;
            return Err(e.into());
        }
    };
    let mut out = Vec::new();

    let status_rows: Vec<(String, String)> = conn
        .query("SHOW GLOBAL STATUS WHERE Variable_name IN ('Aborted_connects','Threads_connected')")
        .await
        .unwrap_or_default();

    let mut aborted = 0_u64;
    let mut threads = 0_u64;
    for (k, v) in status_rows {
        if k == "Aborted_connects" {
            aborted = v.parse().unwrap_or(0);
        } else if k == "Threads_connected" {
            threads = v.parse().unwrap_or(0);
        }
    }
    if let Some(prev) = *prev_aborted
        && aborted > prev
    {
        out.push(emit_audit_line(
            &spec.name,
            "WARN",
            &spec.username,
            &spec.host,
            &format!(
                "[DB_SECURITY] MySQL aborted/failed logins +{} (total={aborted})",
                aborted - prev
            ),
        ));
    }
    *prev_aborted = Some(aborted);

    if tick_idx == 1 || tick_idx.is_multiple_of(5) {
        out.push(emit_audit_line(
            &spec.name,
            "INFO",
            &spec.username,
            &spec.host,
            &format!("[DB_HEALTH] mysql ok | threads={threads} | aborted_connects={aborted}"),
        ));
    }

    let procs: Vec<(u64, String, String, String, i64, String, String)> = conn
        .query(
            "SELECT ID, USER, HOST, COMMAND, TIME, COALESCE(STATE,''), LEFT(COALESCE(INFO,''), 180) FROM information_schema.processlist WHERE ID <> CONNECTION_ID() LIMIT 50",
        )
        .await
        .unwrap_or_default();

    for (id, user, host, cmd, secs, state, info) in procs {
        if contains_dangerous_ddl(&info) {
            out.push(emit_audit_line(
                &spec.name,
                "ERROR",
                &user,
                &host,
                &format!("[DB_DANGEROUS_DDL] id={id} cmd={cmd} sql={info}"),
            ));
        } else if state.to_ascii_lowercase().contains("lock") {
            out.push(emit_audit_line(
                &spec.name,
                "WARN",
                &user,
                &host,
                &format!("[DB_LOCK_WAIT] id={id} {secs}s state={state} sql={info}"),
            ));
        } else if cmd != "Sleep" && secs >= 5 {
            out.push(emit_audit_line(
                &spec.name,
                "WARN",
                &user,
                &host,
                &format!("[DB_SLOW_QUERY] id={id} running {secs}s: {info}"),
            ));
        }
    }

    drop(conn);
    Ok(out)
}

#[cfg(feature = "sqlserver")]
async fn poll_sqlserver(
    spec: &DbConnSpec,
    cache: &mut DbConnCache,
    tick_idx: u64,
) -> Result<Vec<Bytes>> {
    use tokio_util::compat::TokioAsyncWriteCompatExt;

    if cache.mssql.is_none() {
        let mut cfg = tiberius::Config::new();
        cfg.host(&spec.host);
        cfg.port(if spec.port == 0 { 1433 } else { spec.port });
        if !spec.database.is_empty() {
            cfg.database(&spec.database);
        }
        cfg.authentication(tiberius::AuthMethod::sql_server(
            &spec.username,
            &spec.password,
        ));
        if spec.ssl_mode == DbSslMode::Disable {
            cfg.encryption(tiberius::EncryptionLevel::NotSupported);
        } else {
            cfg.trust_cert();
        }

        let addr = cfg.get_addr();
        let tcp = tokio::net::TcpStream::connect(&addr).await?;
        tcp.set_nodelay(true)?;
        cache.mssql = Some(tiberius::Client::connect(cfg, tcp.compat_write()).await?);
    }
    let mut client = cache.mssql.take().expect("cached mssql client");

    let mut out = Vec::new();
    let stream = client
        .simple_query(
            "SELECT TOP 50 s.session_id, COALESCE(s.login_name,''), COALESCE(s.host_name,''), COALESCE(r.status, s.status), COALESCE(CAST(r.blocking_session_id AS INT), 0), COALESCE(r.wait_type,''), COALESCE(CAST(r.total_elapsed_time / 1000 AS INT), 0) FROM sys.dm_exec_sessions s LEFT JOIN sys.dm_exec_requests r ON s.session_id = r.session_id WHERE s.is_user_process = 1",
        )
        .await?;
    let rows = stream.into_first_result().await?;
    let mut active_sessions = 0_usize;

    for r in rows {
        active_sessions += 1;
        let sid: i16 = r.get(0).unwrap_or(0);
        let login: &str = r.get(1).unwrap_or("");
        let host: &str = r.get(2).unwrap_or("");
        let status: &str = r.get(3).unwrap_or("");
        let blk: i32 = r.get(4).unwrap_or(0);
        let wait: &str = r.get(5).unwrap_or("");
        let elapsed: i32 = r.get(6).unwrap_or(0);

        if blk > 0 {
            out.push(emit_audit_line(
                &spec.name,
                "WARN",
                login,
                host,
                &format!(
                    "[DB_BLOCKING] session={sid} blocked_by={blk} wait={wait} elapsed={elapsed}s"
                ),
            ));
        } else if elapsed >= 5 {
            out.push(emit_audit_line(
                &spec.name,
                "WARN",
                login,
                host,
                &format!("[DB_SLOW_QUERY] session={sid} status={status} elapsed={elapsed}s"),
            ));
        }
    }

    if tick_idx == 1 || tick_idx.is_multiple_of(5) {
        out.push(emit_audit_line(
            &spec.name,
            "INFO",
            &spec.username,
            &spec.host,
            &format!("[DB_HEALTH] mssql ok | user_sessions={active_sessions}"),
        ));
    }

    if let Some(ref cq) = spec.custom_query
        && !cq.trim().is_empty()
        && let Ok(st) = client.simple_query(cq.as_str()).await
        && let Ok(crows) = st.into_first_result().await
    {
        for row in crows.into_iter().take(25) {
            let mut cols = Vec::with_capacity(row.len());
            for (idx, col) in row.columns().iter().enumerate() {
                let val = row
                    .try_get::<&str, _>(idx)
                    .ok()
                    .flatten()
                    .map(str::to_string)
                    .or_else(|| {
                        row.try_get::<i64, _>(idx)
                            .ok()
                            .flatten()
                            .map(|v| v.to_string())
                    })
                    .or_else(|| {
                        row.try_get::<i32, _>(idx)
                            .ok()
                            .flatten()
                            .map(|v| v.to_string())
                    })
                    .unwrap_or_else(|| "<val>".to_string());
                cols.push(format!("{}={val}", col.name()));
            }
            out.push(emit_audit_line(
                &spec.name,
                "INFO",
                &spec.username,
                &spec.host,
                &format!("[DB_ROW] {}", cols.join(" | ")),
            ));
        }
    }

    cache.mssql = Some(client);
    Ok(out)
}

#[cfg(feature = "sqlite")]
async fn poll_sqlite(spec: &DbConnSpec, tick_idx: u64) -> Result<Vec<Bytes>> {
    let db_path = if !spec.database.is_empty() {
        spec.database.clone()
    } else {
        spec.host.clone()
    };
    let name = spec.name.clone();
    let custom_query = spec.custom_query.clone();

    tokio::task::spawn_blocking(move || -> Result<Vec<Bytes>> {
        let conn = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let mut out = Vec::new();
        let integrity: String = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        let tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
            [],
            |r| r.get(0),
        )?;
        if integrity != "ok" {
            out.push(emit_audit_line(
                &name,
                "ERROR",
                "local",
                &db_path,
                &format!("[DB_INTEGRITY_FAIL] SQLite quick_check={integrity}"),
            ));
        } else if tick_idx == 1 || tick_idx.is_multiple_of(5) {
            out.push(emit_audit_line(
                &name,
                "INFO",
                "local",
                &db_path,
                &format!("[DB_HEALTH] sqlite ok | tables={tables} | integrity=ok"),
            ));
        }

        if let Some(ref cq) = custom_query
            && !cq.trim().is_empty()
        {
            let mut stmt = conn.prepare(cq)?;
            let col_names: Vec<String> = stmt
                .column_names()
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let mut rows = stmt.query([])?;
            let mut count = 0_usize;
            while let Some(r) = rows.next()? {
                count += 1;
                if count > 25 {
                    break;
                }
                let mut cols = Vec::with_capacity(col_names.len());
                for (i, cname) in col_names.iter().enumerate() {
                    let v = r
                        .get_ref(i)
                        .ok()
                        .map(|vr| match vr {
                            rusqlite::types::ValueRef::Null => "null".to_string(),
                            rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                            rusqlite::types::ValueRef::Real(f) => f.to_string(),
                            rusqlite::types::ValueRef::Text(t) => {
                                String::from_utf8_lossy(t).into_owned()
                            }
                            rusqlite::types::ValueRef::Blob(b) => format!("<{}B>", b.len()),
                        })
                        .unwrap_or_default();
                    cols.push(format!("{cname}={v}"));
                }
                out.push(emit_audit_line(
                    &name,
                    "INFO",
                    "local",
                    &db_path,
                    &format!("[DB_ROW] {}", cols.join(" | ")),
                ));
            }
        }
        Ok(out)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mutating_custom_query() {
        assert!(validate_readonly_query("SELECT * FROM app_logs").is_ok());
        assert!(validate_readonly_query("DROP TABLE users").is_err());
        assert!(validate_readonly_query("SELECT 1; DELETE FROM users").is_err());
    }

    #[tokio::test]
    async fn sqlite_test_connection_and_poll_work() {
        let dir = std::env::temp_dir().join("zls_sqlite_test.db");
        {
            let conn = rusqlite::Connection::open(&dir).expect("open");
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, msg TEXT);",
            )
            .expect("create");
        }
        let spec = DbConnSpec {
            name: "local-sqlite".to_string(),
            provider: DbProvider::Sqlite,
            host: dir.display().to_string(),
            port: 0,
            database: dir.display().to_string(),
            username: String::new(),
            password: String::new(),
            ssl_mode: DbSslMode::Disable,
            poll_interval_sec: 5,
            custom_query: Some("SELECT COUNT(*) AS total FROM logs".to_string()),
        };
        let status = test_db_connection(&spec).await.expect("test conn");
        assert!(status.contains("OK (SQLite)"));

        let mut cache = DbConnCache::default();
        let mut dl = None;
        let mut ab = None;
        let lines = poll_once(&spec, &mut cache, &mut dl, &mut ab, 1)
            .await
            .expect("poll");
        assert!(lines.len() >= 2);
        let _ = std::fs::remove_file(&dir);
    }
}
