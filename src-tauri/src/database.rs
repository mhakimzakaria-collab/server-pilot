//! MySQL/MariaDB management.
//!
//! * Remote databases are reached only through an SSH `direct-tcpip` tunnel bound to 127.0.0.1; credentials
//!   come from Windows Credential Manager. SQL travels over the MySQL protocol, never through a shell.
//! * Read-only is enforced by the SERVER where supported (`SET SESSION TRANSACTION READ ONLY`, verified via
//!   `@@tx_read_only`) and additionally by a statement classifier that understands comments, executable
//!   `/*! ... */` comments, strings, multi-statements, CALL and other write-capable forms.
//! * Write mode must be activated per connection, even for read-write profiles.
//! * Grid edits are parameterized, keyed only by a primary key or a NOT NULL unique key, and each edit must
//!   affect exactly one row; otherwise the whole change set is rolled back.
use crate::error::{AppError, AppResult, lock_err};
use crate::ssh::Session;
use crate::storage::{DatabaseProfile, new_id};
use mysql_async::prelude::Queryable;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SqlRisk {
    Read,
    Modify,
    Destructive,
}

/// Removes comments and string literals and returns the normalised statements (uppercase keywords).
/// MySQL executable comments (`/*! ... */`, `/*!50000 ... */`, MariaDB `/*M! ... */`) are kept as code.
pub fn split_statements(sql: &str) -> Vec<String> {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '-' && next == Some('-') || c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            cur.push(' ');
            continue;
        }
        if c == '/' && next == Some('*') {
            let executable = chars.get(i + 2) == Some(&'!') || (chars.get(i + 2) == Some(&'M') && chars.get(i + 3) == Some(&'!'));
            if executable {
                // Drop only the marker and optional version number; keep the inner SQL.
                i += if chars.get(i + 2) == Some(&'M') { 4 } else { 3 };
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                cur.push(' ');
                continue;
            }
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            cur.push(' ');
            continue;
        }
        if c == '*' && next == Some('/') {
            // Closing marker of an executable comment.
            i += 2;
            cur.push(' ');
            continue;
        }
        if c == '\'' || c == '"' || c == '`' {
            let quote = c;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && quote != '`' {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    if chars.get(i + 1) == Some(&quote) {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
            cur.push_str(if quote == '`' { " IDENT " } else { " 'S' " });
            continue;
        }
        if c == ';' {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_uppercase());
            }
            cur.clear();
            i += 1;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_uppercase());
    }
    out
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SqlAssessment {
    pub risk: SqlRisk,
    /// Statement would act on every row (UPDATE/DELETE without WHERE).
    pub unrestricted: bool,
    /// DDL causes an implicit COMMIT of any open transaction.
    pub implicit_commit: bool,
    pub statement: String,
}

pub fn assess_sql(sql: &str) -> AppResult<SqlAssessment> {
    let statements = split_statements(sql);
    if statements.is_empty() {
        return Err(AppError::invalid("Query is empty."));
    }
    if statements.len() > 1 {
        return Err(AppError::invalid("Run one statement at a time (multiple statements are refused)."));
    }
    let s = &statements[0];
    let words: Vec<&str> = s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|w| !w.is_empty()).collect();
    let first = words.first().copied().unwrap_or("");
    let has = |w: &str| words.contains(&w);
    let unrestricted = matches!(first, "UPDATE" | "DELETE") && !has("WHERE");
    let implicit_commit = matches!(first, "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" | "GRANT" | "REVOKE");
    // Read-only allowlist. Anything not positively recognised as read-only is treated as modifying.
    let read = match first {
        "SELECT" => !(has("INTO") || (has("FOR") && has("UPDATE")) || (has("LOCK") && has("SHARE"))),
        "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "HELP" | "USE" => !has("ANALYZE") || first == "SHOW",
        "WITH" => !(has("UPDATE") || has("DELETE") || has("INSERT") || has("INTO")),
        _ => false,
    };
    let risk = if read {
        SqlRisk::Read
    } else if unrestricted
        || matches!(first, "DROP" | "TRUNCATE" | "GRANT" | "REVOKE" | "SHUTDOWN" | "KILL" | "RENAME" | "PURGE" | "RESET")
        || (first == "ALTER" && has("DROP"))
        || (first == "SELECT" && has("INTO") && (has("OUTFILE") || has("DUMPFILE")))
    {
        SqlRisk::Destructive
    } else {
        SqlRisk::Modify
    };
    Ok(SqlAssessment { risk, unrestricted, implicit_commit, statement: s.chars().take(200).collect() })
}

pub fn classify_sql(sql: &str) -> AppResult<SqlRisk> {
    Ok(assess_sql(sql)?.risk)
}

pub fn quote_ident(name: &str) -> AppResult<String> {
    if name.is_empty() || name.len() > 64 || name.contains('\0') {
        return Err(AppError::invalid("Invalid identifier."));
    }
    Ok(format!("`{}`", name.replace('`', "``")))
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub affected_rows: u64,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub risk: SqlRisk,
}

fn value_to_json(v: &mysql_async::Value) -> serde_json::Value {
    use mysql_async::Value::*;
    match v {
        NULL => serde_json::Value::Null,
        Bytes(b) => match std::str::from_utf8(b) {
            Ok(s) => serde_json::Value::String(s.to_string()),
            Err(_) => serde_json::Value::String(format!("0x{}", hex::encode(&b[..b.len().min(64)]))),
        },
        Int(i) => serde_json::json!(i),
        UInt(u) => serde_json::json!(u),
        Float(f) => serde_json::json!(f),
        Double(d) => serde_json::json!(d),
        Date(y, m, d, h, mi, s, us) => serde_json::Value::String(if *us > 0 {
            format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}.{us:06}")
        } else {
            format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}")
        }),
        Time(neg, d, h, m, s, _) => serde_json::Value::String(format!("{}{}:{m:02}:{s:02}", if *neg { "-" } else { "" }, *d as u32 * 24 + *h as u32)),
    }
}

/// Converts a JSON value from the editing grid into a MySQL parameter (never into SQL text).
pub fn json_to_param(v: &serde_json::Value) -> AppResult<mysql_async::Value> {
    use mysql_async::Value;
    Ok(match v {
        serde_json::Value::Null => Value::NULL,
        serde_json::Value::Bool(b) => Value::Int(*b as i64),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else if let Some(u) = n.as_u64() {
                Value::UInt(u)
            } else {
                Value::Double(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::Bytes(s.clone().into_bytes()),
        _ => return Err(AppError::invalid("Unsupported cell value.")),
    })
}

fn db_err(e: mysql_async::Error) -> AppError {
    let text: String = e.to_string().chars().take(500).collect();
    if let mysql_async::Error::Server(se) = &e {
        return match se.code {
            1062 | 1586 => AppError::new("db_duplicate_key", format!("Duplicate key: {}", se.message)),
            1142 | 1143 | 1044 | 1227 | 1370 => AppError::new("db_permission_denied", format!("The database user lacks the privilege for this operation: {}", se.message)),
            1792 => AppError::new("read_only", format!("Refused by the server: the session is read-only ({})", se.message)),
            1451 | 1452 => AppError::new("db_constraint", format!("Foreign key constraint: {}", se.message)),
            1048 | 1364 => AppError::new("db_constraint", format!("Constraint: {}", se.message)),
            _ => AppError::new("db_error", format!("[{}] {}", se.code, se.message)),
        };
    }
    if matches!(e, mysql_async::Error::Io(_) | mysql_async::Error::Driver(_)) {
        return AppError::new("db_connection_lost", format!("Connection to the database was lost; any open transaction was rolled back by the server. ({text})"));
    }
    AppError::new("db_error", text)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionState {
    pub connection_id: String,
    pub profile_read_only: bool,
    pub write_mode: bool,
    pub in_transaction: bool,
    /// The server itself rejects writes in the current mode (READ ONLY session).
    pub server_enforced_read_only: bool,
    pub server_version: String,
    pub pending_statements: u32,
}

pub struct DbConnection {
    pub profile: DatabaseProfile,
    conn: mysql_async::Conn,
    tunnel: Option<crate::rt::JoinHandle<()>>,
    pub write_mode: bool,
    pub in_transaction: bool,
    pub pending_statements: u32,
    pub server_enforced_read_only: bool,
    pub server_version: String,
}

impl Drop for DbConnection {
    fn drop(&mut self) {
        if let Some(t) = self.tunnel.take() {
            t.abort();
        }
    }
}

/// Opens a loopback listener whose connections are forwarded over SSH to `host:port` as seen by the server.
pub async fn open_tunnel(session: Arc<Session>, host: String, port: u16) -> AppResult<(u16, crate::rt::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| AppError::new("tunnel_failed", format!("Cannot bind local tunnel port: {e}")))?;
    let local_port = listener.local_addr().map_err(|e| AppError::internal(e.to_string()))?.port();
    let task = crate::rt::spawn(async move {
        while let Ok((mut socket, peer)) = listener.accept().await {
            if !peer.ip().is_loopback() {
                continue;
            }
            let handle = session.handle.clone();
            let host = host.clone();
            crate::rt::spawn(async move {
                let Ok(channel) = handle.channel_open_direct_tcpip(host, port as u32, "127.0.0.1", peer.port() as u32).await else {
                    return;
                };
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
            });
        }
    });
    Ok((local_port, task))
}

pub async fn connect(profile: DatabaseProfile, password: Option<String>, session: Option<Arc<Session>>) -> AppResult<DbConnection> {
    let (host, port, tunnel) = match (&profile.server_profile_id, session) {
        (Some(_), Some(session)) => {
            let (local_port, task) = open_tunnel(session, profile.db_host.clone(), profile.db_port).await?;
            ("127.0.0.1".to_string(), local_port, Some(task))
        }
        (Some(_), None) => return Err(AppError::new("ssh_required", "Connect to the server profile first; the database is reached through its SSH tunnel.")),
        (None, _) => {
            if !crate::storage::is_loopback(&profile.db_host) {
                return Err(AppError::invalid("Direct connections are limited to loopback."));
            }
            (profile.db_host.clone(), profile.db_port, None)
        }
    };
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname(host)
        .tcp_port(port)
        .user(Some(profile.db_user.clone()))
        .pass(password)
        .db_name(profile.default_database.clone().filter(|d| !d.is_empty()))
        .prefer_socket(false)
        // affected_rows = matched rows, so "exactly one row" checks work even when values are unchanged.
        .client_found_rows(true);
    let conn = tokio::time::timeout(Duration::from_secs(20), mysql_async::Conn::new(opts))
        .await
        .map_err(|_| AppError::new("timeout", "Database connection timed out."))?
        .map_err(|e| {
            let text = e.to_string();
            if text.contains("Access denied") {
                AppError::new("auth_failed", "Database authentication failed.")
            } else {
                AppError::new("db_connect_failed", format!("Database connection failed: {}", text.chars().take(300).collect::<String>()))
            }
        })?;
    let mut db = DbConnection {
        profile,
        conn,
        tunnel,
        write_mode: false,
        in_transaction: false,
        pending_statements: 0,
        server_enforced_read_only: false,
        server_version: String::new(),
    };
    db.server_version = db.conn.query_first::<String, _>("SELECT VERSION()").await.ok().flatten().unwrap_or_default();
    // Every connection starts read-only (server-enforced where supported), including read-write profiles.
    db.apply_session_mode().await;
    Ok(db)
}

impl DbConnection {
    async fn apply_session_mode(&mut self) {
        let stmt = if self.write_mode { "SET SESSION TRANSACTION READ WRITE" } else { "SET SESSION TRANSACTION READ ONLY" };
        let _ = self.conn.query_drop(stmt).await;
        let ro: Option<i64> = match self.conn.query_first::<i64, _>("SELECT @@session.tx_read_only").await {
            Ok(v) => v,
            Err(_) => self.conn.query_first::<i64, _>("SELECT @@session.transaction_read_only").await.ok().flatten(),
        };
        self.server_enforced_read_only = !self.write_mode && ro == Some(1);
    }

    pub fn state(&self, id: &str) -> ConnectionState {
        ConnectionState {
            connection_id: id.into(),
            profile_read_only: self.profile.read_only,
            write_mode: self.write_mode,
            in_transaction: self.in_transaction,
            server_enforced_read_only: self.server_enforced_read_only,
            server_version: self.server_version.clone(),
            pending_statements: self.pending_statements,
        }
    }

    pub async fn set_write_mode(&mut self, enabled: bool) -> AppResult<()> {
        if enabled && self.profile.read_only {
            return Err(AppError::new("read_only", "This database profile is read-only. Edit the profile to allow write mode."));
        }
        if !enabled && self.in_transaction {
            return Err(AppError::new("transaction_open", "Commit or roll back the open transaction before leaving write mode."));
        }
        self.write_mode = enabled;
        self.apply_session_mode().await;
        Ok(())
    }

    fn require_write(&self) -> AppResult<()> {
        if self.profile.read_only {
            return Err(AppError::new("read_only", "This database profile is read-only. Modifying statements are refused."));
        }
        if !self.write_mode {
            return Err(AppError::new("write_mode_off", "Write mode is off for this connection. Enable write mode explicitly first."));
        }
        Ok(())
    }

    pub async fn begin(&mut self) -> AppResult<()> {
        self.require_write()?;
        if self.in_transaction {
            return Ok(());
        }
        self.conn.query_drop("START TRANSACTION").await.map_err(|e| self.lost(e))?;
        self.in_transaction = true;
        self.pending_statements = 0;
        Ok(())
    }
    pub async fn commit(&mut self) -> AppResult<u32> {
        if !self.in_transaction {
            return Err(AppError::new("no_transaction", "No transaction is open."));
        }
        self.conn.query_drop("COMMIT").await.map_err(|e| self.lost(e))?;
        let n = self.pending_statements;
        self.in_transaction = false;
        self.pending_statements = 0;
        Ok(n)
    }
    pub async fn rollback(&mut self) -> AppResult<u32> {
        if !self.in_transaction {
            return Err(AppError::new("no_transaction", "No transaction is open."));
        }
        let r = self.conn.query_drop("ROLLBACK").await;
        let n = self.pending_statements;
        self.in_transaction = false;
        self.pending_statements = 0;
        r.map_err(db_err)?;
        Ok(n)
    }
    /// Marks the transaction as gone when the connection drops (the server rolls it back).
    fn lost(&mut self, e: mysql_async::Error) -> AppError {
        let err = db_err(e);
        if err.code == "db_connection_lost" {
            self.in_transaction = false;
            self.pending_statements = 0;
        }
        err
    }

    /// Executes one statement from the SQL editor. `confirmed` is required for any modifying statement and
    /// `allow_unrestricted` additionally for UPDATE/DELETE without WHERE.
    pub async fn query(&mut self, sql: &str, confirmed: bool, allow_unrestricted: bool, max_rows: usize) -> AppResult<QueryResult> {
        let a = assess_sql(sql)?;
        if a.risk != SqlRisk::Read {
            self.require_write()?;
            if !confirmed {
                return Err(AppError::new("confirmation_required", "This statement modifies data and requires explicit confirmation.")
                    .with_details(serde_json::to_value(&a).unwrap_or_default()));
            }
            if a.unrestricted && !allow_unrestricted {
                return Err(AppError::new("unrestricted_refused", "UPDATE/DELETE without a WHERE clause affects every row. Confirm 'affect all rows' explicitly to run it.")
                    .with_details(serde_json::to_value(&a).unwrap_or_default()));
            }
        }
        let started = std::time::Instant::now();
        let fut = async {
            let mut result = self.conn.query_iter(sql).await?;
            let columns: Vec<String> = result.columns_ref().iter().map(|c| c.name_str().into_owned()).collect();
            let mut rows = Vec::new();
            let mut truncated = false;
            while let Some(row) = result.next().await? {
                if rows.len() >= max_rows {
                    truncated = true;
                    continue;
                }
                rows.push((0..row.len()).map(|i| row.as_ref(i).map(value_to_json).unwrap_or(serde_json::Value::Null)).collect());
            }
            let affected = result.affected_rows();
            result.drop_result().await?;
            Ok::<_, mysql_async::Error>((columns, rows, truncated, affected))
        };
        let out = tokio::time::timeout(Duration::from_secs(120), fut).await.map_err(|_| AppError::new("timeout", "Query timed out after 120 seconds."))?;
        let (columns, rows, truncated, affected_rows) = out.map_err(|e| self.lost(e))?;
        if a.risk != SqlRisk::Read {
            if a.implicit_commit {
                self.in_transaction = false;
                self.pending_statements = 0;
            } else if self.in_transaction {
                self.pending_statements += 1;
            }
        }
        Ok(QueryResult { columns, rows, affected_rows, truncated, elapsed_ms: started.elapsed().as_millis() as u64, risk: a.risk })
    }

    pub async fn databases(&mut self) -> AppResult<Vec<String>> {
        self.conn.query("SHOW DATABASES").await.map_err(db_err)
    }

    pub async fn tables(&mut self, database: &str) -> AppResult<QueryResult> {
        let started = std::time::Instant::now();
        let rows: Vec<(String, String, Option<String>, Option<u64>, Option<u64>)> = self
            .conn
            .exec(
                "SELECT TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_ROWS, DATA_LENGTH FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME",
                (database,),
            )
            .await
            .map_err(db_err)?;
        Ok(QueryResult {
            columns: vec!["name".into(), "type".into(), "engine".into(), "rows".into(), "dataLength".into()],
            rows: rows.into_iter().map(|(n, t, e, r, d)| vec![n.into(), t.into(), serde_json::json!(e), serde_json::json!(r), serde_json::json!(d)]).collect(),
            affected_rows: 0,
            truncated: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            risk: SqlRisk::Read,
        })
    }

    pub async fn schema(&mut self, database: &str, table: &str) -> AppResult<(QueryResult, String)> {
        let meta = self.table_meta(database, table).await?;
        let create: Option<(String, String)> = self
            .conn
            .query_first(format!("SHOW CREATE TABLE {}.{}", quote_ident(database)?, quote_ident(table)?))
            .await
            .map_err(db_err)?;
        Ok((
            QueryResult {
                columns: vec!["column".into(), "type".into(), "nullable".into(), "key".into(), "default".into(), "extra".into()],
                rows: meta
                    .columns
                    .iter()
                    .map(|c| vec![c.name.clone().into(), c.column_type.clone().into(), (if c.nullable { "YES" } else { "NO" }).into(), c.key.clone().into(), serde_json::json!(c.default), c.extra.clone().into()])
                    .collect(),
                affected_rows: 0,
                truncated: false,
                elapsed_ms: 0,
                risk: SqlRisk::Read,
            },
            create.map(|c| c.1).unwrap_or_default(),
        ))
    }

    pub async fn table_meta(&mut self, database: &str, table: &str) -> AppResult<TableMeta> {
        let cols: Vec<(String, String, String, Option<String>, Option<String>, Option<String>)> = self
            .conn
            .exec(
                "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, EXTRA FROM information_schema.COLUMNS \
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
                (database, table),
            )
            .await
            .map_err(db_err)?;
        if cols.is_empty() {
            return Err(AppError::not_found("Table not found or not visible to this user."));
        }
        let columns: Vec<ColumnMeta> = cols
            .into_iter()
            .map(|(name, column_type, nullable, key, default, extra)| ColumnMeta {
                name,
                column_type,
                nullable: nullable == "YES",
                key: key.unwrap_or_default(),
                default,
                auto_increment: extra.as_deref().unwrap_or("").contains("auto_increment"),
                extra: extra.unwrap_or_default(),
            })
            .collect();
        let idx: Vec<(String, i64, String, i64)> = self
            .conn
            .exec(
                "SELECT INDEX_NAME, NON_UNIQUE, COLUMN_NAME, SEQ_IN_INDEX FROM information_schema.STATISTICS \
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX",
                (database, table),
            )
            .await
            .map_err(db_err)?;
        let mut indexes: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
        for (name, non_unique, col, _) in idx {
            indexes.entry(name).or_insert((non_unique == 0, vec![])).1.push(col);
        }
        let (key_columns, key_kind, reason) = if let Some((_, cols)) = indexes.get("PRIMARY") {
            (cols.clone(), Some("primary".to_string()), None)
        } else if let Some((_, cols)) = indexes
            .iter()
            .filter(|(_, (unique, cols))| *unique && cols.iter().all(|c| columns.iter().any(|m| &m.name == c && !m.nullable)))
            .map(|(_, v)| v)
            .next()
        {
            (cols.clone(), Some("unique".to_string()), None)
        } else {
            (vec![], None, Some("This table has no primary key or NOT NULL unique key, so rows cannot be identified unambiguously. Direct grid editing is disabled; use explicit SQL with a precise WHERE clause instead.".to_string()))
        };
        Ok(TableMeta { database: database.into(), table: table.into(), columns, key_columns, key_kind, edit_disabled_reason: reason })
    }

    pub async fn browse(&mut self, database: &str, table: &str, limit: u32, offset: u64) -> AppResult<QueryResult> {
        let sql = format!("SELECT * FROM {}.{} LIMIT {} OFFSET {}", quote_ident(database)?, quote_ident(table)?, limit.clamp(1, 5000), offset);
        self.query(&sql, false, false, 5000).await
    }

    /// Applies grid edits inside a transaction (opened if needed and left open for commit/rollback).
    /// Any edit that does not affect exactly one row rolls the whole transaction back.
    pub async fn apply_changes(&mut self, database: &str, table: &str, changes: &[RowChange]) -> AppResult<Vec<ChangeResult>> {
        self.require_write()?;
        if changes.is_empty() {
            return Ok(vec![]);
        }
        if changes.len() > 1000 {
            return Err(AppError::invalid("Too many pending changes in one batch (max 1000)."));
        }
        let meta = self.table_meta(database, table).await?;
        let target = format!("{}.{}", quote_ident(database)?, quote_ident(table)?);
        let known = |c: &str| meta.columns.iter().any(|m| m.name == c);
        let mut planned: Vec<(String, Vec<mysql_async::Value>, bool, String)> = Vec::new();
        for change in changes {
            let key_clause = |key: &BTreeMap<String, serde_json::Value>| -> AppResult<(String, Vec<mysql_async::Value>)> {
                if meta.key_columns.is_empty() {
                    return Err(AppError::new("no_row_identity", meta.edit_disabled_reason.clone().unwrap_or_default()));
                }
                let mut given: Vec<&String> = key.keys().collect();
                given.sort();
                let mut expected: Vec<&String> = meta.key_columns.iter().collect();
                expected.sort();
                if given != expected {
                    return Err(AppError::invalid(format!("Rows must be identified by exactly the key columns: {}", meta.key_columns.join(", "))));
                }
                let mut parts = Vec::new();
                let mut params = Vec::new();
                for c in &meta.key_columns {
                    let v = &key[c];
                    if v.is_null() {
                        return Err(AppError::invalid("Key values cannot be NULL."));
                    }
                    parts.push(format!("{} = ?", quote_ident(c)?));
                    params.push(json_to_param(v)?);
                }
                Ok((parts.join(" AND "), params))
            };
            match change {
                RowChange::Insert { values } => {
                    if values.is_empty() {
                        return Err(AppError::invalid("An inserted row needs at least one value."));
                    }
                    let mut cols = Vec::new();
                    let mut params = Vec::new();
                    for (c, v) in values {
                        if !known(c) {
                            return Err(AppError::invalid(format!("Unknown column {c}.")));
                        }
                        cols.push(quote_ident(c)?);
                        params.push(json_to_param(v)?);
                    }
                    let sql = format!("INSERT INTO {target} ({}) VALUES ({})", cols.join(", "), vec!["?"; cols.len()].join(", "));
                    planned.push((sql.clone(), params, false, sql));
                }
                RowChange::Update { key, set } => {
                    if set.is_empty() {
                        continue;
                    }
                    let (where_sql, key_params) = key_clause(key)?;
                    let mut sets = Vec::new();
                    let mut params = Vec::new();
                    for (c, v) in set {
                        if !known(c) {
                            return Err(AppError::invalid(format!("Unknown column {c}.")));
                        }
                        sets.push(format!("{} = ?", quote_ident(c)?));
                        params.push(json_to_param(v)?);
                    }
                    params.extend(key_params);
                    let sql = format!("UPDATE {target} SET {} WHERE {where_sql} LIMIT 2", sets.join(", "));
                    planned.push((sql.clone(), params, true, sql));
                }
                RowChange::Delete { key } => {
                    let (where_sql, params) = key_clause(key)?;
                    let sql = format!("DELETE FROM {target} WHERE {where_sql} LIMIT 2");
                    planned.push((sql.clone(), params, true, sql));
                }
            }
        }
        self.begin().await?;
        let mut results = Vec::new();
        for (sql, params, exactly_one, shown) in planned {
            let r = self.conn.exec_drop(sql.as_str(), mysql_async::Params::Positional(params)).await;
            let affected = self.conn.affected_rows();
            if let Err(e) = r {
                let err = self.lost(e);
                if self.in_transaction {
                    let _ = self.rollback().await;
                }
                return Err(AppError::new(&err.code, format!("{} — the transaction was rolled back; nothing was changed.", err.message)));
            }
            if exactly_one && affected != 1 {
                let _ = self.rollback().await;
                return Err(AppError::new(
                    "ambiguous_change",
                    format!("Expected exactly 1 affected row but got {affected} for `{shown}`. The transaction was rolled back; nothing was changed."),
                ));
            }
            self.pending_statements += 1;
            results.push(ChangeResult { statement: shown, affected_rows: affected, last_insert_id: self.conn.last_insert_id() });
        }
        Ok(results)
    }

    /// Fetches the row(s) a key identifies (preview before update/delete). At most 2 rows are returned so the UI
    /// can detect ambiguity.
    pub async fn preview_row(&mut self, database: &str, table: &str, key: &BTreeMap<String, serde_json::Value>) -> AppResult<QueryResult> {
        let meta = self.table_meta(database, table).await?;
        if meta.key_columns.is_empty() {
            return Err(AppError::new("no_row_identity", meta.edit_disabled_reason.unwrap_or_default()));
        }
        let mut parts = Vec::new();
        let mut params = Vec::new();
        for c in &meta.key_columns {
            let v = key.get(c).ok_or_else(|| AppError::invalid(format!("Missing key column {c}.")))?;
            parts.push(format!("{} = ?", quote_ident(c)?));
            params.push(json_to_param(v)?);
        }
        let sql = format!("SELECT * FROM {}.{} WHERE {} LIMIT 2", quote_ident(database)?, quote_ident(table)?, parts.join(" AND "));
        let mut result = self.conn.exec_iter(sql.as_str(), mysql_async::Params::Positional(params)).await.map_err(db_err)?;
        let columns: Vec<String> = result.columns_ref().iter().map(|c| c.name_str().into_owned()).collect();
        let mut rows = Vec::new();
        while let Some(row) = result.next().await.map_err(db_err)? {
            rows.push((0..row.len()).map(|i| row.as_ref(i).map(value_to_json).unwrap_or(serde_json::Value::Null)).collect());
        }
        drop(result);
        Ok(QueryResult { columns, rows, affected_rows: 0, truncated: false, elapsed_ms: 0, risk: SqlRisk::Read })
    }

    /// Explicit cleanup: rolls back any open transaction before the connection is dropped.
    pub async fn close(&mut self) {
        if self.in_transaction {
            let _ = self.rollback().await;
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ColumnMeta {
    pub name: String,
    pub column_type: String,
    pub nullable: bool,
    pub key: String,
    pub default: Option<String>,
    pub extra: String,
    pub auto_increment: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TableMeta {
    pub database: String,
    pub table: String,
    pub columns: Vec<ColumnMeta>,
    pub key_columns: Vec<String>,
    pub key_kind: Option<String>,
    pub edit_disabled_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", tag = "op")]
pub enum RowChange {
    Insert { values: BTreeMap<String, serde_json::Value> },
    Update { key: BTreeMap<String, serde_json::Value>, set: BTreeMap<String, serde_json::Value> },
    Delete { key: BTreeMap<String, serde_json::Value> },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChangeResult {
    pub statement: String,
    pub affected_rows: u64,
    pub last_insert_id: Option<u64>,
}

#[derive(Default)]
pub struct DbManager {
    conns: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<DbConnection>>>>,
}

impl DbManager {
    pub fn insert(&self, conn: DbConnection) -> AppResult<String> {
        let id = new_id("dbc");
        self.conns.lock().map_err(lock_err)?.insert(id.clone(), Arc::new(tokio::sync::Mutex::new(conn)));
        Ok(id)
    }
    pub fn get(&self, id: &str) -> AppResult<Arc<tokio::sync::Mutex<DbConnection>>> {
        self.conns.lock().map_err(lock_err)?.get(id).cloned().ok_or_else(|| AppError::not_found("Database connection not found. Connect again."))
    }
    pub fn remove(&self, id: &str) -> Option<Arc<tokio::sync::Mutex<DbConnection>>> {
        self.conns.lock().ok()?.remove(id)
    }
}

pub fn to_csv(columns: &[String], rows: &[Vec<serde_json::Value>]) -> String {
    let mut out = crate::export::csv_line(columns);
    for row in rows {
        out.push_str(&crate::export::csv_line(&row.iter().map(crate::export::json_cell).collect::<Vec<_>>()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classification() {
        assert_eq!(classify_sql("SELECT * FROM t").unwrap(), SqlRisk::Read);
        assert_eq!(classify_sql("  show tables; ").unwrap(), SqlRisk::Read);
        assert_eq!(classify_sql("select 'drop table x' as s").unwrap(), SqlRisk::Read);
        assert_eq!(classify_sql("-- drop\nSELECT 1").unwrap(), SqlRisk::Read);
        assert_eq!(classify_sql("UPDATE t SET a=1 WHERE id=2").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("UPDATE t SET a=1").unwrap(), SqlRisk::Destructive);
        assert_eq!(classify_sql("DELETE FROM t").unwrap(), SqlRisk::Destructive);
        assert_eq!(classify_sql("drop table t").unwrap(), SqlRisk::Destructive);
        assert_eq!(classify_sql("SELECT * FROM t INTO OUTFILE '/tmp/x'").unwrap(), SqlRisk::Destructive);
        assert_eq!(classify_sql("INSERT INTO t VALUES (1)").unwrap(), SqlRisk::Modify);
        assert!(classify_sql("SELECT 1; DROP TABLE t").is_err());
        assert!(classify_sql("  ;  ").is_err());
        assert_eq!(classify_sql("select ';' as x").unwrap(), SqlRisk::Read);
    }
    #[test]
    fn write_capable_forms_are_not_read_only() {
        // Executable comments run on the server: they must be treated as code.
        assert_eq!(classify_sql("/*!50000 DROP TABLE t */").unwrap(), SqlRisk::Destructive);
        assert_eq!(classify_sql("SELECT 1 /*! ; DELETE FROM t */").map_err(|e| e.code).unwrap_err(), "invalid_input");
        assert_eq!(classify_sql("/*M!100100 UPDATE t SET a=1 WHERE id=1 */").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("/* plain comment */ SELECT 1").unwrap(), SqlRisk::Read);
        assert_eq!(classify_sql("CALL purge_old_rows()").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("DO RELEASE_LOCK('x')").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("SELECT * FROM t FOR UPDATE").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("SELECT * FROM t LOCK IN SHARE MODE").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("SELECT a INTO @v FROM t").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("LOAD DATA INFILE 'x' INTO TABLE t").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("SET GLOBAL read_only = 0").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("HANDLER t OPEN").unwrap(), SqlRisk::Modify);
        assert_eq!(classify_sql("WITH x AS (SELECT 1) SELECT * FROM x").unwrap(), SqlRisk::Read);
        let a = assess_sql("ALTER TABLE t ADD c INT").unwrap();
        assert!(a.implicit_commit && a.risk == SqlRisk::Modify);
        assert!(assess_sql("DELETE FROM t").unwrap().unrestricted);
        assert!(!assess_sql("DELETE FROM t WHERE id=1").unwrap().unrestricted);
    }
    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(quote_ident("a`b").unwrap(), "`a``b`");
        assert!(quote_ident("").is_err());
    }
    #[test]
    fn params_are_typed_not_interpolated() {
        assert_eq!(json_to_param(&serde_json::json!("x'); DROP TABLE t; --")).unwrap(), mysql_async::Value::Bytes(b"x'); DROP TABLE t; --".to_vec()));
        assert_eq!(json_to_param(&serde_json::json!(5)).unwrap(), mysql_async::Value::Int(5));
        assert_eq!(json_to_param(&serde_json::Value::Null).unwrap(), mysql_async::Value::NULL);
        assert!(json_to_param(&serde_json::json!([1])).is_err());
    }
    #[test]
    fn csv_escapes_and_blocks_formulas() {
        let csv = to_csv(&["a".into(), "b".into()], &[vec!["x,y".into(), "=1+1".into()], vec![serde_json::Value::Null, serde_json::json!(5)]]);
        assert_eq!(csv, "a,b\r\n\"x,y\",'=1+1\r\n,5\r\n");
    }
}
