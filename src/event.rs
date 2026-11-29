//! Event model. Everything captured is normalized into one of these and stored
//! both as structured columns (for querying) and as verbatim `raw_json`.

use serde::{Deserialize, Serialize};

/// Bump when the on-disk JSON shape changes.
pub const SCHEMA_VERSION: u32 = 1;

/// A single shell command executed by a user.
///
/// The shell hook collects raw strings; `emit` (running as the user) fills in
/// uid/gid/user/tty/pids/env-derived fields; the daemon adds kernel-verified
/// `peer_*` credentials and `received_unix_ns`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandEvent {
    #[serde(default = "schema_version")]
    pub v: u32,
    #[serde(default)]
    pub event_id: String,
    #[serde(default = "kind_command")]
    pub kind: String,

    // ---- timing ----
    /// Completion time, ns since epoch (UTC). Primary sort key.
    pub timestamp_unix_ns: i64,
    #[serde(default)]
    pub timestamp_start_unix_ns: Option<i64>,
    #[serde(default)]
    pub timestamp_iso8601_utc: String,
    /// Human-readable local time + zone as printed by `date` on the host.
    #[serde(default)]
    pub timestamp_iso8601_local: Option<String>,
    #[serde(default)]
    pub timestamp_local_tz: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<i64>,

    // ---- who ----
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default)]
    pub effective_uid: u32,
    #[serde(default)]
    pub effective_gid: u32,
    #[serde(default)]
    pub effective_username: Option<String>,
    #[serde(default)]
    pub real_username: Option<String>,
    #[serde(default)]
    pub sudo_user: Option<String>,
    #[serde(default)]
    pub sudo_uid: Option<u32>,
    #[serde(default)]
    pub sudo_gid: Option<u32>,
    #[serde(default)]
    pub original_user: Option<String>,
    #[serde(default)]
    pub login_user: Option<String>,

    // ---- where / session ----
    #[serde(default)]
    pub tty: Option<String>,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub shell_session_pid: Option<u32>,
    #[serde(default)]
    pub shell: String,
    #[serde(default)]
    pub shell_version: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub ppid: Option<u32>,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub pwd: String,

    // ---- what ----
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub command_seq: Option<u64>,
    #[serde(default)]
    pub exit_code: Option<i32>,

    // ---- source / network ----
    #[serde(default)]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub source_hostname: Option<String>,
    #[serde(default)]
    pub login_ip: Option<String>,
    #[serde(default)]
    pub ssh_connection: Option<String>,
    #[serde(default)]
    pub ssh_tty: Option<String>,
    #[serde(default)]
    pub ssh_original_command: Option<String>,
    #[serde(default)]
    pub remote: bool,

    // ---- environment context ----
    #[serde(default)]
    pub term: Option<String>,
    #[serde(default)]
    pub term_program: Option<String>,
    #[serde(default)]
    pub tmux: Option<String>,
    #[serde(default)]
    pub screen: Option<String>,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub os_release: Option<String>,
    #[serde(default)]
    pub kernel_release: Option<String>,

    /// Anything extra the hook wants to record.
    #[serde(default)]
    pub extra: serde_json::Value,
}

fn schema_version() -> u32 {
    SCHEMA_VERSION
}
fn kind_command() -> String {
    "command".to_string()
}

/// A shell session boundary (start/end of an interactive or non-interactive shell).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellSessionEvent {
    #[serde(default = "schema_version")]
    pub v: u32,
    #[serde(default)]
    pub event_id: String,
    /// `"shell_session_start"` | `"shell_session_end"`.
    pub kind: String,
    pub timestamp_unix_ns: i64,
    #[serde(default)]
    pub timestamp_iso8601_utc: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub tty: Option<String>,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub shell_session_pid: Option<u32>,
    #[serde(default)]
    pub shell: String,
    #[serde(default)]
    pub shell_version: Option<String>,
    #[serde(default)]
    pub pwd: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub login_ip: Option<String>,
    #[serde(default)]
    pub remote: bool,
    #[serde(default)]
    pub command_count: Option<u64>,
    #[serde(default)]
    pub extra: serde_json::Value,
}

/// Union of everything that can arrive over the socket / spool.
///
/// We dispatch on the `kind` string field ourselves (rather than serde's
/// internal tagging) because `CommandEvent` also carries a `kind` field.
#[derive(Debug, Clone)]
pub enum InboundEvent {
    Command(CommandEvent),
    ShellSessionStart(ShellSessionEvent),
    ShellSessionEnd(ShellSessionEvent),
    /// Generic passthrough for forward-compatibility.
    Other(serde_json::Value),
}

impl InboundEvent {
    /// Parse a raw JSON payload received from a hook / spool line.
    pub fn parse(payload: &str) -> Result<InboundEvent, serde_json::Error> {
        let v: serde_json::Value = serde_json::from_str(payload)?;
        let kind = v
            .get("kind")
            .and_then(|k| k.as_str())
            .unwrap_or("")
            .to_string();
        match kind.as_str() {
            "command" => Ok(InboundEvent::Command(serde_json::from_value(v)?)),
            "shell_session_start" => {
                Ok(InboundEvent::ShellSessionStart(serde_json::from_value(v)?))
            }
            "shell_session_end" => Ok(InboundEvent::ShellSessionEnd(serde_json::from_value(v)?)),
            _ => Ok(InboundEvent::Other(v)),
        }
    }
}

/// A normalized login/session event derived from `utmp`/`wtmp`/`btmp`
/// (and optionally other sources).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginEvent {
    pub v: u32,
    pub event_id: String,
    /// `"login"` | `"logout"` | `"failed_login"` | `"boot"` | `"shutdown"`.
    pub kind: String,
    pub timestamp_unix_ns: i64,
    pub timestamp_iso8601_utc: String,
    pub user: String,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub tty: Option<String>,
    #[serde(default)]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub source_hostname: Option<String>,
    #[serde(default)]
    pub session_pid: Option<u32>,
    /// kernel session id (utmp `ut_session`, audit `ses`).
    #[serde(default)]
    pub kernel_session: Option<String>,
    #[serde(default)]
    pub login_timestamp_unix_ns: Option<i64>,
    #[serde(default)]
    pub logout_timestamp_unix_ns: Option<i64>,
    #[serde(default)]
    pub duration_secs: Option<i64>,
    /// `"ssh"` | `"tty"` | `"console"` | `"remote"` | `"unknown"`.
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub hostname: String,
    /// `"wtmp"` | `"btmp"` | `"utmp"` | `"journal"`.
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub raw: serde_json::Value,
}

/// Kernel-verified credentials of the process that sent us an event
/// (from `SO_PEERCRED` on a Unix socket).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PeerCred {
    pub pid: Option<u32>,
    pub uid: u32,
    pub gid: u32,
}

/// A raw message exactly as received, retained verbatim for forensics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawEvent {
    pub received_unix_ns: i64,
    pub received_iso8601_utc: String,
    pub transport: String,
    pub origin: String,
    pub peer: Option<PeerCred>,
    pub payload: String,
}

impl CommandEvent {
    /// Ensure timestamps + id are populated. Called by `emit`.
    pub fn finalize(&mut self) {
        if self.v == 0 {
            self.v = SCHEMA_VERSION;
        }
        if self.kind.is_empty() {
            self.kind = kind_command();
        }
        if self.timestamp_unix_ns == 0 {
            self.timestamp_unix_ns = crate::timefmt::unix_ns_now();
        }
        if self.timestamp_iso8601_utc.is_empty() {
            self.timestamp_iso8601_utc = crate::timefmt::iso8601_utc(self.timestamp_unix_ns);
        }
        if self.event_id.is_empty() {
            self.event_id = uuid::Uuid::new_v4().to_string();
        }
        if let Some(start) = self.timestamp_start_unix_ns {
            if self.duration_ms.is_none() {
                let d = (self.timestamp_unix_ns - start) / 1_000_000;
                if d >= 0 {
                    self.duration_ms = Some(d);
                }
            }
        }
    }
}
