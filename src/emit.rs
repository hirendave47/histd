//! `usagewatch emit-command` — invoked by shell hooks (as the user) after each
//! command. Builds a complete `CommandEvent`, then sends it to the daemon over
//! the Unix socket; if that fails, appends to the spool. Never prints noise and
//! never fails the user's shell (callers add `2>/dev/null || true`).

use crate::event::{CommandEvent, SCHEMA_VERSION};
use crate::nss;
use crate::timefmt;
use crate::transport;
use std::path::Path;

pub struct EmitArgs {
    pub command: String,
    pub exit_code: Option<i32>,
    pub start_unix_ns: Option<i64>,
    pub end_unix_ns: Option<i64>,
    pub timestamp_iso8601_local: Option<String>,
    pub timestamp_local_tz: Option<String>,
    pub shell: String,
    pub shell_version: Option<String>,
    pub session_id: String,
    pub tty: Option<String>,
    pub shell_session_pid: Option<u32>,
    pub pwd: String,
    pub command_seq: Option<u64>,
    pub extra_json: Option<String>,
    pub socket_path: String,
    pub spool_dir: String,
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

pub fn build_command_event(a: &EmitArgs) -> CommandEvent {
    let uid = nss::real_uid();
    let euid = nss::effective_uid();
    let gid = nss::real_gid();
    let egid = nss::effective_gid();

    // username: prefer NSS-resolved real uid, fall back to env.
    let real_username = nss::username_for_uid(uid);
    let user = real_username
        .clone()
        .or_else(|| env("USER"))
        .or_else(|| env("LOGNAME"))
        .unwrap_or_else(|| uid.to_string());
    let effective_username = nss::username_for_uid(euid);

    let end_ns = a.end_unix_ns.unwrap_or_else(timefmt::unix_ns_now);
    let start_ns = a.start_unix_ns;

    // ---- source IP ----
    let ssh_connection = env("SSH_CONNECTION");
    let ssh_client = env("SSH_CLIENT");
    let mut source_ip = None;
    let mut source_port = None;
    let mut login_ip = None;

    if let Some(sc) = &ssh_connection {
        if let Some((cip, cport, _sip, _sport)) = nss::parse_ssh_connection(sc) {
            source_ip = Some(cip.clone());
            source_port = cport;
            login_ip = Some(cip);
        }
    }
    if source_ip.is_none() {
        if let Some(sc) = &ssh_client {
            if let Some((cip, cport)) = nss::parse_ssh_client(sc) {
                source_ip = Some(cip.clone());
                source_port = cport;
                if login_ip.is_none() {
                    login_ip = Some(cip);
                }
            }
        }
    }
    // Non-SSH fallbacks seen in various environments.
    if source_ip.is_none() {
        for k in ["REMOTE_ADDR", "SSH_ORIGINAL_CLIENT_IP", "CLIENT_IP"] {
            if let Some(v) = env(k) {
                source_ip = Some(v);
                break;
            }
        }
    }

    let remote = ssh_connection.is_some() || ssh_client.is_some() || source_ip.is_some();

    let sudo_user = env("SUDO_USER");
    let sudo_uid = env("SUDO_UID").and_then(|v| v.parse::<u32>().ok());
    let sudo_gid = env("SUDO_GID").and_then(|v| v.parse::<u32>().ok());

    let extra = a
        .extra_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::json!({}));

    let tty = a.tty.clone().or_else(|| env("SSH_TTY")).or_else(tty_name);

    CommandEvent {
        v: SCHEMA_VERSION,
        event_id: uuid::Uuid::new_v4().to_string(),
        kind: "command".to_string(),
        timestamp_unix_ns: end_ns,
        timestamp_start_unix_ns: start_ns,
        timestamp_iso8601_utc: timefmt::iso8601_utc(end_ns),
        timestamp_iso8601_local: a.timestamp_iso8601_local.clone(),
        timestamp_local_tz: a.timestamp_local_tz.clone(),
        duration_ms: start_ns
            .map(|s| (end_ns - s) / 1_000_000)
            .filter(|d| *d >= 0),
        user,
        uid,
        gid,
        effective_uid: euid,
        effective_gid: egid,
        effective_username,
        real_username,
        sudo_user,
        sudo_uid,
        sudo_gid,
        original_user: env("SUDO_USER").or_else(|| env("ORIGINAL_USER")),
        login_user: env("LOGNAME").or_else(|| env("USER")),
        tty,
        session_id: a.session_id.clone(),
        shell_session_pid: a.shell_session_pid.or_else(|| Some(nss::pid())),
        shell: a.shell.clone(),
        shell_version: a.shell_version.clone(),
        pid: Some(nss::pid()),
        ppid: nss::ppid(),
        hostname: nss::hostname(),
        pwd: if a.pwd.is_empty() {
            env("PWD").unwrap_or_default()
        } else {
            a.pwd.clone()
        },
        command: a.command.clone(),
        command_seq: a.command_seq,
        exit_code: a.exit_code,
        source_ip,
        source_port,
        source_hostname: None,
        login_ip,
        ssh_connection,
        ssh_tty: env("SSH_TTY"),
        ssh_original_command: env("SSH_ORIGINAL_COMMAND"),
        remote,
        term: env("TERM"),
        term_program: env("TERM_PROGRAM"),
        tmux: env("TMUX"),
        screen: env("STY"),
        machine_id: nss::machine_id(),
        boot_id: nss::boot_id(),
        os_release: nss::os_release(),
        kernel_release: nss::kernel_release(),
        extra,
    }
}

fn tty_name() -> Option<String> {
    // best-effort: /proc/self/fd/0 -> /dev/pts/N
    if let Ok(link) = std::fs::read_link("/proc/self/fd/0") {
        let s = link.to_string_lossy().into_owned();
        if s.starts_with("/dev/") {
            return Some(s.trim_start_matches("/dev/").to_string());
        }
    }
    None
}

/// Emit a command event. Returns true if delivered to socket; false if spooled.
pub fn emit_command(a: &EmitArgs) -> bool {
    let mut ev = build_command_event(a);
    ev.finalize();
    let payload = match serde_json::to_string(&ev) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let sock = Path::new(&a.socket_path);
    match transport::send_to_socket(sock, payload.as_bytes()) {
        Ok(true) => true,
        _ => {
            // spool fallback
            let _ = crate::spool::append_line(
                Path::new(&a.spool_dir),
                ev.uid,
                ev.pid.unwrap_or(0),
                &payload,
            );
            false
        }
    }
}
