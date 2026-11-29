//! Retrieval queries over the durable store. Returns rows as JSON.

use crate::storage::Storage;
use rusqlite::params_from_iter;
use rusqlite::types::Value as SqlValue;

#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub user: Option<String>,
    pub uid: Option<u32>,
    pub since_unix_ns: Option<i64>,
    pub until_unix_ns: Option<i64>,
    pub source_ip: Option<String>,
    pub login_ip: Option<String>,
    pub tty: Option<String>,
    pub session_id: Option<String>,
    pub shell: Option<String>,
    pub hostname: Option<String>,
    pub pwd_like: Option<String>,
    pub command_like: Option<String>,
    pub origin: Option<String>,
    pub kind: Option<String>,
    pub exit_code: Option<i32>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

pub fn query_commands(storage: &Storage, f: &Filter) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut where_clauses: Vec<String> = Vec::new();
    let mut vals: Vec<SqlValue> = Vec::new();

    push_eq(
        &mut where_clauses,
        &mut vals,
        "user",
        f.user.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    if let Some(uid) = f.uid {
        where_clauses.push("uid = ?".into());
        vals.push(SqlValue::Integer(uid as i64));
    }
    if let Some(s) = f.since_unix_ns {
        where_clauses.push("timestamp_unix_ns >= ?".into());
        vals.push(SqlValue::Integer(s));
    }
    if let Some(u) = f.until_unix_ns {
        where_clauses.push("timestamp_unix_ns <= ?".into());
        vals.push(SqlValue::Integer(u));
    }
    push_eq(
        &mut where_clauses,
        &mut vals,
        "source_ip",
        f.source_ip.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "login_ip",
        f.login_ip.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "tty",
        f.tty.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "session_id",
        f.session_id.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "shell",
        f.shell.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "hostname",
        f.hostname.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "origin",
        f.origin.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    if let Some(p) = &f.pwd_like {
        where_clauses.push("pwd LIKE ?".into());
        vals.push(SqlValue::Text(format!("%{p}%")));
    }
    if let Some(c) = &f.command_like {
        where_clauses.push("command LIKE ?".into());
        vals.push(SqlValue::Text(format!("%{c}%")));
    }
    if let Some(ec) = f.exit_code {
        where_clauses.push("exit_code = ?".into());
        vals.push(SqlValue::Integer(ec as i64));
    }

    let mut sql = String::from("SELECT * FROM commands");
    if !where_clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY timestamp_unix_ns DESC, id DESC");
    let limit = f.limit.unwrap_or(1000);
    sql.push_str(" LIMIT ?");
    vals.push(SqlValue::Integer(limit as i64));
    sql.push_str(" OFFSET ?");
    vals.push(SqlValue::Integer(f.offset.unwrap_or(0) as i64));

    select_json(storage, &sql, vals)
}

pub fn query_logins(storage: &Storage, f: &Filter) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut where_clauses: Vec<String> = Vec::new();
    let mut vals: Vec<SqlValue> = Vec::new();

    push_eq(
        &mut where_clauses,
        &mut vals,
        "user",
        f.user.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    if let Some(s) = f.since_unix_ns {
        where_clauses.push("timestamp_unix_ns >= ?".into());
        vals.push(SqlValue::Integer(s));
    }
    if let Some(u) = f.until_unix_ns {
        where_clauses.push("timestamp_unix_ns <= ?".into());
        vals.push(SqlValue::Integer(u));
    }
    push_eq(
        &mut where_clauses,
        &mut vals,
        "source_ip",
        f.source_ip.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "tty",
        f.tty.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "kind",
        f.kind.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "origin",
        f.origin.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "hostname",
        f.hostname.as_ref().map(|s| SqlValue::Text(s.clone())),
    );

    let mut sql = String::from("SELECT * FROM logins");
    if !where_clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY timestamp_unix_ns DESC, id DESC LIMIT ? OFFSET ?");
    vals.push(SqlValue::Integer(f.limit.unwrap_or(1000) as i64));
    vals.push(SqlValue::Integer(f.offset.unwrap_or(0) as i64));

    select_json(storage, &sql, vals)
}

pub fn query_sessions(storage: &Storage, f: &Filter) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut where_clauses: Vec<String> = Vec::new();
    let mut vals: Vec<SqlValue> = Vec::new();
    push_eq(
        &mut where_clauses,
        &mut vals,
        "user",
        f.user.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    push_eq(
        &mut where_clauses,
        &mut vals,
        "source_ip",
        f.source_ip.as_ref().map(|s| SqlValue::Text(s.clone())),
    );
    if let Some(s) = f.since_unix_ns {
        where_clauses.push("login_timestamp_unix_ns >= ?".into());
        vals.push(SqlValue::Integer(s));
    }
    if let Some(u) = f.until_unix_ns {
        where_clauses.push("login_timestamp_unix_ns <= ?".into());
        vals.push(SqlValue::Integer(u));
    }
    let mut sql = String::from("SELECT * FROM sessions");
    if !where_clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY login_timestamp_unix_ns DESC, id DESC LIMIT ? OFFSET ?");
    vals.push(SqlValue::Integer(f.limit.unwrap_or(1000) as i64));
    vals.push(SqlValue::Integer(f.offset.unwrap_or(0) as i64));
    select_json(storage, &sql, vals)
}

/// Simple aggregate counts for `usagewatch stats`.
pub fn stats(storage: &Storage) -> rusqlite::Result<serde_json::Value> {
    let count =
        |sql: &str| -> rusqlite::Result<i64> { storage.conn().query_row(sql, [], |r| r.get(0)) };
    let commands = count("SELECT COUNT(*) FROM commands")?;
    let commands_shell = count("SELECT COUNT(*) FROM commands WHERE origin='shell_hook'")?;
    let commands_auditd = count("SELECT COUNT(*) FROM commands WHERE origin='auditd'")?;
    let logins = count("SELECT COUNT(*) FROM logins WHERE kind='login'")?;
    let failed = count("SELECT COUNT(*) FROM logins WHERE kind='failed_login'")?;
    let logouts = count("SELECT COUNT(*) FROM logins WHERE kind='logout'")?;
    let sessions = count("SELECT COUNT(*) FROM sessions")?;
    let users = count("SELECT COUNT(DISTINCT user) FROM commands")?;
    let raw = count("SELECT COUNT(*) FROM raw_events")?;
    let first = storage
        .conn()
        .query_row("SELECT MIN(timestamp_unix_ns) FROM commands", [], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .ok()
        .flatten();
    let last = storage
        .conn()
        .query_row("SELECT MAX(timestamp_unix_ns) FROM commands", [], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .ok()
        .flatten();

    Ok(serde_json::json!({
        "commands_total": commands,
        "commands_shell_hook": commands_shell,
        "commands_auditd": commands_auditd,
        "logins": logins,
        "failed_logins": failed,
        "logouts": logouts,
        "sessions": sessions,
        "distinct_users": users,
        "raw_events": raw,
        "first_command_unix_ns": first,
        "last_command_unix_ns": last,
        "first_command_iso8601_utc": first.map(crate::timefmt::iso8601_utc),
        "last_command_iso8601_utc": last.map(crate::timefmt::iso8601_utc),
    }))
}

fn push_eq(clauses: &mut Vec<String>, vals: &mut Vec<SqlValue>, col: &str, val: Option<SqlValue>) {
    if let Some(v) = val {
        clauses.push(format!("{col} = ?"));
        vals.push(v);
    }
}

fn select_json(
    storage: &Storage,
    sql: &str,
    vals: Vec<SqlValue>,
) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut stmt = storage.conn().prepare(sql)?;
    let col_names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut rows = stmt.query(params_from_iter(vals.iter()))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut obj = serde_json::Map::new();
        for (i, name) in col_names.iter().enumerate() {
            let v = sql_value_to_json(row, i)?;
            obj.insert(name.clone(), v);
        }
        out.push(serde_json::Value::Object(obj));
    }
    Ok(out)
}

fn sql_value_to_json(row: &rusqlite::Row, i: usize) -> rusqlite::Result<serde_json::Value> {
    use rusqlite::types::ValueRef;
    Ok(match row.get_ref(i)? {
        ValueRef::Null => serde_json::Value::Null,
        ValueRef::Integer(n) => serde_json::Value::Number(n.into()),
        ValueRef::Real(f) => serde_json::Number::from_f64(f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        ValueRef::Text(t) => serde_json::Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => serde_json::Value::String(format!("hex:{}", hex(b))),
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
