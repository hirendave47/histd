//! Durable storage. SQLite (WAL + `synchronous=FULL`) as the queryable store,
//! plus an append-only verbatim JSONL archive (`events.jsonl`) with `fsync`.
//!
//! Design for reliability:
//!   * every event inserted in a transaction; `event_id` UNIQUE + `INSERT OR IGNORE`
//!     gives idempotent replay (spool recovery, restart re-read, duplicate delivery).
//!   * raw payload kept verbatim in `raw_json` and mirrored to JSONL for forensics
//!     and out-of-band recovery.
//!   * permissions `0700` on data dir, `0600` on db/archive (we `chmod` in daemon).

use crate::event::{CommandEvent, LoginEvent, PeerCred, RawEvent};
use rusqlite::{params, Connection, OptionalExtension};
use std::io::Write;
use std::path::Path;

pub struct Storage {
    conn: Connection,
    archive_path: Option<std::path::PathBuf>,
    fsync_archive: bool,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    schema_version INTEGER NOT NULL,
    origin TEXT NOT NULL DEFAULT 'unknown',
    transport TEXT NOT NULL DEFAULT 'unknown',

    received_unix_ns INTEGER NOT NULL,
    timestamp_unix_ns INTEGER NOT NULL,
    timestamp_start_unix_ns INTEGER,
    timestamp_iso8601_utc TEXT NOT NULL,
    timestamp_iso8601_local TEXT,
    timestamp_local_tz TEXT,
    duration_ms INTEGER,

    user TEXT NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER,
    effective_uid INTEGER,
    effective_gid INTEGER,
    effective_username TEXT,
    real_username TEXT,
    sudo_user TEXT,
    sudo_uid INTEGER,
    sudo_gid INTEGER,
    original_user TEXT,
    login_user TEXT,

    peer_pid INTEGER,
    peer_uid INTEGER,
    peer_gid INTEGER,
    -- kernel-verified effective uid from SO_PEERCRED (socket events) ; NULL for auditd
    trusted_uid INTEGER,

    tty TEXT,
    session_id TEXT NOT NULL,
    shell_session_pid INTEGER,
    shell TEXT NOT NULL,
    shell_version TEXT,
    pid INTEGER,
    ppid INTEGER,
    hostname TEXT NOT NULL,
    pwd TEXT NOT NULL,

    command TEXT NOT NULL,
    command_seq INTEGER,
    exit_code INTEGER,

    source_ip TEXT,
    source_port INTEGER,
    source_hostname TEXT,
    login_ip TEXT,
    ssh_connection TEXT,
    ssh_tty TEXT,
    ssh_original_command TEXT,
    remote INTEGER NOT NULL DEFAULT 0,

    term TEXT,
    term_program TEXT,
    tmux TEXT,
    screen TEXT,
    machine_id TEXT,
    boot_id TEXT,
    os_release TEXT,
    kernel_release TEXT,

    extra_json TEXT,
    raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_commands_user ON commands(user);
CREATE INDEX IF NOT EXISTS idx_commands_uid ON commands(uid);
CREATE INDEX IF NOT EXISTS idx_commands_ts ON commands(timestamp_unix_ns);
CREATE INDEX IF NOT EXISTS idx_commands_start_ts ON commands(timestamp_start_unix_ns);
CREATE INDEX IF NOT EXISTS idx_commands_session ON commands(session_id);
CREATE INDEX IF NOT EXISTS idx_commands_tty ON commands(tty);
CREATE INDEX IF NOT EXISTS idx_commands_source_ip ON commands(source_ip);
CREATE INDEX IF NOT EXISTS idx_commands_login_ip ON commands(login_ip);
CREATE INDEX IF NOT EXISTS idx_commands_hostname ON commands(hostname);
CREATE INDEX IF NOT EXISTS idx_commands_pid ON commands(pid);
CREATE INDEX IF NOT EXISTS idx_commands_origin ON commands(origin);
CREATE INDEX IF NOT EXISTS idx_commands_shell ON commands(shell);

CREATE TABLE IF NOT EXISTS logins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    schema_version INTEGER NOT NULL,
    kind TEXT NOT NULL,            -- login | logout | failed_login | boot | shutdown
    received_unix_ns INTEGER NOT NULL,
    timestamp_unix_ns INTEGER NOT NULL,
    timestamp_iso8601_utc TEXT NOT NULL,
    user TEXT NOT NULL,
    uid INTEGER,
    tty TEXT,
    source_ip TEXT,
    source_port INTEGER,
    source_hostname TEXT,
    session_pid INTEGER,
    login_timestamp_unix_ns INTEGER,
    logout_timestamp_unix_ns INTEGER,
    duration_secs INTEGER,
    method TEXT,
    hostname TEXT NOT NULL,
    origin TEXT,
    kernel_session TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_logins_user ON logins(user);
CREATE INDEX IF NOT EXISTS idx_logins_ts ON logins(timestamp_unix_ns);
CREATE INDEX IF NOT EXISTS idx_logins_kind ON logins(kind);
CREATE INDEX IF NOT EXISTS idx_logins_tty ON logins(tty);
CREATE INDEX IF NOT EXISTS idx_logins_source_ip ON logins(source_ip);
CREATE INDEX IF NOT EXISTS idx_logins_origin ON logins(origin);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_key TEXT NOT NULL UNIQUE,   -- tty + ':' + pid
    user TEXT NOT NULL,
    uid INTEGER,
    tty TEXT,
    source_ip TEXT,
    source_hostname TEXT,
    method TEXT,
    login_timestamp_unix_ns INTEGER,
    logout_timestamp_unix_ns INTEGER,
    duration_secs INTEGER,
    session_pid INTEGER,
    hostname TEXT,
    origin TEXT,
    kernel_session TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user);
CREATE INDEX IF NOT EXISTS idx_sessions_kernel ON sessions(kernel_session);
CREATE INDEX IF NOT EXISTS idx_sessions_login ON sessions(login_timestamp_unix_ns);

CREATE TABLE IF NOT EXISTS shell_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,            -- shell_session_start | shell_session_end
    timestamp_unix_ns INTEGER NOT NULL,
    timestamp_iso8601_utc TEXT NOT NULL,
    user TEXT NOT NULL,
    uid INTEGER,
    tty TEXT,
    session_id TEXT NOT NULL,
    shell_session_pid INTEGER,
    shell TEXT NOT NULL,
    shell_version TEXT,
    pwd TEXT,
    hostname TEXT NOT NULL,
    source_ip TEXT,
    login_ip TEXT,
    remote INTEGER NOT NULL DEFAULT 0,
    command_count INTEGER,
    extra_json TEXT,
    raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shell_sessions_session ON shell_sessions(session_id);
CREATE INDEX IF NOT EXISTS idx_shell_sessions_user ON shell_sessions(user);

CREATE TABLE IF NOT EXISTS raw_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_unix_ns INTEGER NOT NULL,
    received_iso8601_utc TEXT NOT NULL,
    transport TEXT NOT NULL,
    origin TEXT NOT NULL,
    peer_pid INTEGER,
    peer_uid INTEGER,
    peer_gid INTEGER,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_raw_received ON raw_events(received_unix_ns);
"#;

impl Storage {
    pub fn open(
        db_path: &Path,
        archive_path: Option<&Path>,
        fsync_archive: bool,
        synchronous: &str,
    ) -> rusqlite::Result<Storage> {
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(SCHEMA)?;
        // Re-apply synchronous after opening (PRAGMA in batch already sets it; be explicit).
        let _ = conn.pragma_update(None, "synchronous", synchronous);
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        conn.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version', ?1)",
            params![crate::event::SCHEMA_VERSION.to_string()],
        )?;
        // restrictive perms
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }

        let archive_path = match archive_path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if !p.exists() {
                        let _ = std::fs::File::create(p);
                    }
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
                }
                Some(p.to_path_buf())
            }
            None => None,
        };

        Ok(Storage {
            conn,
            archive_path,
            fsync_archive,
        })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Append a raw event record (always stored) + mirror to JSONL archive.
    pub fn store_raw(&self, raw: &RawEvent) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO raw_events(received_unix_ns, received_iso8601_utc, transport, origin, peer_pid, peer_uid, peer_gid, payload)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                raw.received_unix_ns,
                raw.received_iso8601_utc,
                raw.transport,
                raw.origin,
                raw.peer.and_then(|p| p.pid).map(|x| x as i64),
                raw.peer.map(|p| p.uid as i64),
                raw.peer.map(|p| p.gid as i64),
                raw.payload,
            ],
        )?;
        self.mirror_jsonl(&serde_json::to_string(raw).unwrap_or_else(|_| raw.payload.clone()));
        Ok(())
    }

    /// Insert a normalized command. Idempotent on `event_id`. Returns true if inserted.
    pub fn insert_command(
        &mut self,
        ev: &CommandEvent,
        received_unix_ns: i64,
        transport: &str,
        peer: Option<PeerCred>,
        trusted_uid: Option<u32>,
        raw_json: &str,
    ) -> rusqlite::Result<bool> {
        let origin = ev
            .extra
            .get("origin")
            .and_then(|v| v.as_str())
            .unwrap_or(if transport == "auditd" {
                "auditd"
            } else {
                "shell_hook"
            })
            .to_string();
        let extra_json = serde_json::to_string(&ev.extra).ok();

        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            r#"INSERT OR IGNORE INTO commands(
                event_id, schema_version, origin, transport,
                received_unix_ns, timestamp_unix_ns, timestamp_start_unix_ns,
                timestamp_iso8601_utc, timestamp_iso8601_local, timestamp_local_tz, duration_ms,
                user, uid, gid, effective_uid, effective_gid, effective_username, real_username,
                sudo_user, sudo_uid, sudo_gid, original_user, login_user,
                peer_pid, peer_uid, peer_gid, trusted_uid,
                tty, session_id, shell_session_pid, shell, shell_version, pid, ppid, hostname, pwd,
                command, command_seq, exit_code,
                source_ip, source_port, source_hostname, login_ip, ssh_connection, ssh_tty, ssh_original_command, remote,
                term, term_program, tmux, screen, machine_id, boot_id, os_release, kernel_release,
                extra_json, raw_json
            ) VALUES (
                ?1,?2,?3,?4, ?5,?6,?7, ?8,?9,?10,?11, ?12,?13,?14,?15,?16,?17,?18,
                ?19,?20,?21,?22,?23, ?24,?25,?26,?27, ?28,?29,?30,?31,?32,?33,?34,?35,?36,
                ?37,?38,?39, ?40,?41,?42,?43,?44,?45,?46,?47, ?48,?49,?50,?51,?52,?53,?54,?55, ?56,?57
            )"#,
            params![
                ev.event_id, ev.v, origin, transport,
                received_unix_ns, ev.timestamp_unix_ns, ev.timestamp_start_unix_ns,
                ev.timestamp_iso8601_utc, ev.timestamp_iso8601_local, ev.timestamp_local_tz, ev.duration_ms,
                ev.user, ev.uid as i64, ev.gid as i64, ev.effective_uid as i64, ev.effective_gid as i64,
                ev.effective_username, ev.real_username,
                ev.sudo_user, ev.sudo_uid.map(|x| x as i64), ev.sudo_gid.map(|x| x as i64), ev.original_user, ev.login_user,
                peer.and_then(|p| p.pid).map(|x| x as i64), peer.map(|p| p.uid as i64), peer.map(|p| p.gid as i64),
                trusted_uid.map(|x| x as i64),
                ev.tty, ev.session_id, ev.shell_session_pid.map(|x| x as i64), ev.shell, ev.shell_version,
                ev.pid.map(|x| x as i64), ev.ppid.map(|x| x as i64), ev.hostname, ev.pwd,
                ev.command, ev.command_seq.map(|x| x as i64), ev.exit_code.map(|x| x as i64),
                ev.source_ip, ev.source_port.map(|x| x as i64), ev.source_hostname, ev.login_ip,
                ev.ssh_connection, ev.ssh_tty, ev.ssh_original_command, ev.remote as i64,
                ev.term, ev.term_program, ev.tmux, ev.screen, ev.machine_id, ev.boot_id, ev.os_release, ev.kernel_release,
                extra_json, raw_json,
            ],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Insert a login event; maintain `sessions`. Idempotent on `event_id`.
    pub fn insert_login(
        &mut self,
        ev: &LoginEvent,
        received_unix_ns: i64,
    ) -> rusqlite::Result<bool> {
        let raw_json = serde_json::to_string(&ev.raw).unwrap_or_default();
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            r#"INSERT OR IGNORE INTO logins(
                event_id, schema_version, kind, received_unix_ns, timestamp_unix_ns, timestamp_iso8601_utc,
                user, uid, tty, source_ip, source_port, source_hostname, session_pid,
                login_timestamp_unix_ns, logout_timestamp_unix_ns, duration_secs, method, hostname, origin, raw_json, kernel_session
            ) VALUES (?1,?2,?3,?4,?5,?6, ?7,?8,?9,?10,?11,?12,?13, ?14,?15,?16,?17,?18,?19,?20,?21)"#,
            params![
                ev.event_id, ev.v, ev.kind, received_unix_ns, ev.timestamp_unix_ns, ev.timestamp_iso8601_utc,
                ev.user, ev.uid.map(|x| x as i64), ev.tty, ev.source_ip, ev.source_port.map(|x| x as i64), ev.source_hostname,
                ev.session_pid.map(|x| x as i64),
                ev.login_timestamp_unix_ns, ev.logout_timestamp_unix_ns, ev.duration_secs, ev.method, ev.hostname, ev.origin, raw_json, ev.kernel_session,
            ],
        )?;

        // maintain session pairing for login/logout
        let session_key = format!(
            "{}:{}",
            ev.tty.clone().unwrap_or_default(),
            ev.session_pid.unwrap_or(0)
        );
        match ev.kind.as_str() {
            "login" => {
                tx.execute(
                    r#"INSERT INTO sessions(session_key,user,uid,tty,source_ip,source_hostname,method,login_timestamp_unix_ns,session_pid,hostname,origin,raw_json)
                       VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                       ON CONFLICT(session_key) DO UPDATE SET
                         user=excluded.user, uid=excluded.uid, source_ip=excluded.source_ip,
                         source_hostname=excluded.source_hostname, method=excluded.method,
                         login_timestamp_unix_ns=excluded.login_timestamp_unix_ns, origin=excluded.origin,
                         kernel_session=excluded.kernel_session, raw_json=excluded.raw_json"#,
                    params![
                        session_key, ev.user, ev.uid.map(|x| x as i64), ev.tty, ev.source_ip, ev.source_hostname, ev.method,
                        ev.timestamp_unix_ns, ev.session_pid.map(|x| x as i64), ev.hostname, ev.origin, ev.kernel_session, raw_json,
                    ],
                )?;
            }
            "logout" => {
                let login_ts: Option<i64> = tx
                    .query_row(
                        "SELECT login_timestamp_unix_ns FROM sessions WHERE session_key=?1",
                        params![session_key],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                let dur = login_ts.map(|lt| (ev.timestamp_unix_ns - lt) / 1_000_000_000);
                tx.execute(
                    "UPDATE sessions SET logout_timestamp_unix_ns=?2, duration_secs=?3 WHERE session_key=?1",
                    params![session_key, ev.timestamp_unix_ns, dur],
                )?;
            }
            _ => {}
        }

        tx.commit()?;
        Ok(changed > 0)
    }

    pub fn insert_shell_session(
        &mut self,
        kind: &str,
        ev: &crate::event::ShellSessionEvent,
        received_unix_ns: i64,
        raw_json: &str,
    ) -> rusqlite::Result<bool> {
        let extra_json = serde_json::to_string(&ev.extra).ok();
        let changed = self.conn.execute(
            r#"INSERT OR IGNORE INTO shell_sessions(
                event_id, kind, timestamp_unix_ns, timestamp_iso8601_utc, user, uid, tty, session_id, shell_session_pid,
                shell, shell_version, pwd, hostname, source_ip, login_ip, remote, command_count, extra_json, raw_json
            ) VALUES (?1,?2,?3,?4, ?5,?6,?7,?8,?9, ?10,?11,?12,?13, ?14,?15,?16,?17,?18,?19)"#,
            params![
                ev.event_id, kind, ev.timestamp_unix_ns, ev.timestamp_iso8601_utc, ev.user, ev.uid as i64, ev.tty, ev.session_id,
                ev.shell_session_pid.map(|x| x as i64), ev.shell, ev.shell_version, ev.pwd, ev.hostname,
                ev.source_ip, ev.login_ip, ev.remote as i64, ev.command_count.map(|x| x as i64), extra_json, raw_json,
            ],
        )?;
        let _ = received_unix_ns;
        Ok(changed > 0)
    }

    /// Append a line to the JSONL archive + fsync.
    pub fn mirror_jsonl(&self, line: &str) {
        let Some(path) = &self.archive_path else {
            return;
        };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
        {
            if f.write_all(line.as_bytes()).is_ok()
                && f.write_all(b"\n").is_ok()
                && self.fsync_archive
            {
                let _ = f.sync_all();
            }
        }
    }

    /// Delete commands/logins older than `cutoff_ns`. Returns rows removed.
    pub fn apply_retention(&mut self, cutoff_ns: i64) -> rusqlite::Result<usize> {
        let mut total = 0;
        total += self.conn.execute(
            "DELETE FROM commands WHERE timestamp_unix_ns < ?1",
            params![cutoff_ns],
        )?;
        total += self.conn.execute(
            "DELETE FROM logins WHERE timestamp_unix_ns < ?1",
            params![cutoff_ns],
        )?;
        total += self.conn.execute(
            "DELETE FROM raw_events WHERE received_unix_ns < ?1",
            params![cutoff_ns],
        )?;
        Ok(total)
    }

    pub fn optimize(&self) {
        let _ = self.conn.execute_batch("PRAGMA optimize;");
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    pub fn vacuum(&self) {
        let _ = self.conn.execute_batch("VACUUM;");
    }
}
