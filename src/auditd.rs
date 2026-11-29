//! Linux `auditd` ingestion — the **non-bypassable** command source.
//!
//! `auditd` records every `execve(2)` / `execveat(2)` syscall at the kernel
//! boundary with *kernel-verified* credentials (real/effective uid, login uid
//! `auid`, session id, tty, real `exe`, `cwd`, full `argv`). A non-root user
//! cannot hide a command from it by manipulating environment variables, shell
//! options, `HISTCONTROL`, `PROMPT_COMMAND`, `env -i`, choosing a different
//! shell, etc. Requires the audit rules shipped in `packaging/audit/`.
//!
//! We tail `/var/log/audit/audit.log`, reassemble multi-line event groups by
//! `serial`, and emit `CommandEvent`s with `extra.origin = "auditd"`. These are
//! *also* stored alongside (not merged with) shell-hook events; retrieval can
//! correlate them by `(session_id, pid, timestamp)`.

use crate::event::{CommandEvent, SCHEMA_VERSION};
use crate::timefmt;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom};

pub const EXECVE_SYSCALL_X86_64: u32 = 59;
pub const EXECVEAT_SYSCALL_X86_64: u32 = 322;

/// One parsed audit record line.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub rec_type: String,
    pub sec: i64,
    pub usec: i32,
    pub serial: u64,
    /// key -> raw value. Value has surrounding quotes stripped UNLESS it was
    /// hex-encoded; `was_quoted` tracks original quoting for hex decisions.
    pub fields: Vec<(String, String)>,
    pub was_quoted: Vec<String>,
}

impl AuditRecord {
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    pub fn field_owned(&self, key: &str) -> Option<String> {
        self.field(key).map(|s| s.to_string())
    }
    pub fn was_quoted(&self, key: &str) -> bool {
        self.was_quoted.iter().any(|k| k == key)
    }
    fn unix_ns(&self) -> i64 {
        self.sec * 1_000_000_000 + self.usec as i64 * 1_000
    }
}

/// Parse `type=X msg=audit(sec.usec:serial): k=v ...`.
pub fn parse_line(line: &str) -> Option<AuditRecord> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let mut rec_type = String::new();
    let mut sec = 0i64;
    let mut usec = 0i32;
    let mut serial = 0u64;

    let mut rest = line;

    if let Some(idx) = rest.find("type=") {
        let after = &rest[idx + 5..];
        let end = after
            .find(|c: char| c == ' ' || c == '\t')
            .unwrap_or(after.len());
        rec_type = after[..end].to_string();
        rest = &after[end..];
    }

    if let Some(idx) = rest.find("msg=audit(") {
        let after = &rest[idx + "msg=audit(".len()..];
        if let Some(close) = after.find(')') {
            let inside = &after[..close];
            let mut it = inside.splitn(2, '.');
            sec = it.next().unwrap_or("0").parse().unwrap_or(0);
            let mut us = it.next().unwrap_or("0").splitn(2, ':');
            usec = us.next().unwrap_or("0").parse().unwrap_or(0);
            serial = us.next().unwrap_or("0").parse().unwrap_or(0);
            rest = &after[close + 1..];
            rest = rest.trim_start_matches(':');
        }
    }

    let (fields, was_quoted) = parse_kv(rest);

    if rec_type.is_empty() {
        return None;
    }
    Some(AuditRecord {
        rec_type,
        sec,
        usec,
        serial,
        fields,
        was_quoted,
    })
}

/// Tokenize `k=v k=v`. Value may be `"..."`, `'...'`, `(...)`, or bare.
/// Surrounding quotes are stripped; `was_quoted` records keys that were quoted.
fn parse_kv(s: &str) -> (Vec<(String, String)>, Vec<String>) {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut quoted = Vec::new();
    let mut i = 0usize;
    let n = bytes.len();

    while i < n {
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let key_start = i;
        while i < n && bytes[i] != b'=' && bytes[i] != b' ' && bytes[i] != b'\t' {
            i += 1;
        }
        let key = s[key_start..i].to_string();
        if i >= n || bytes[i] != b'=' {
            if !key.is_empty() {
                out.push((key, String::new()));
            }
            continue;
        }
        i += 1; // skip '='

        let value;
        let mut is_quoted = false;
        if i < n && (bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'(') {
            let open = bytes[i];
            let close = if open == b'(' { b')' } else { open };
            let vstart = i + 1;
            let mut j = vstart;
            // no escapes inside audit quoted strings; find closing
            while j < n && bytes[j] != close {
                j += 1;
            }
            value = s[vstart..j].to_string();
            i = (j + 1).min(n);
            is_quoted = true;
        } else {
            let vstart = i;
            while i < n && bytes[i] != b' ' && bytes[i] != b'\t' {
                i += 1;
            }
            value = s[vstart..i].to_string();
        }
        if !key.is_empty() {
            if is_quoted {
                quoted.push(key.clone());
            }
            out.push((key, value));
        }
    }
    (out, quoted)
}

/// Decode audit's string form. If the value was NOT quoted and is pure even
/// hex, decode it (auditd emits `PROCTITLE` and sometimes `EXECVE` args as raw
/// hex); otherwise return the bytes verbatim.
pub fn audit_unescape(raw: &str, was_quoted: bool) -> Vec<u8> {
    let v = raw.trim();
    if !was_quoted && !v.is_empty() && v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Some(decoded) = hex_decode(v) {
            return decoded;
        }
    }
    v.as_bytes().to_vec()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((hex_val(pair[0])? << 4) | hex_val(pair[1])?);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reassembles multi-line audit events by serial number.
#[derive(Default)]
pub struct AuditReassembler {
    pending: HashMap<u64, PendingEvent>,
}

#[derive(Default)]
struct PendingEvent {
    syscall: Option<AuditRecord>,
    execve: Option<AuditRecord>,
    cwd: Option<String>,
    proctitle: Option<(String, bool)>,
}

impl AuditReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a parsed record; return any completed `CommandEvent`s.
    pub fn feed(&mut self, rec: AuditRecord, hostname: &str) -> Vec<CommandEvent> {
        let serial = rec.serial;
        let mut emitted = Vec::new();

        // EOE marks end of event.
        if rec.rec_type == "EOE" {
            if let Some(p) = self.pending.remove(&serial) {
                if let Some(ev) = build_command_event(p, hostname) {
                    emitted.push(ev);
                }
            }
            return emitted;
        }

        // Capture what we need before moving `rec`.
        let rec_type = rec.rec_type.clone();
        let cwd_val = rec.field_owned("cwd");
        let proctitle_val = rec
            .field_owned("proctitle")
            .map(|p| (p, rec.was_quoted("proctitle")));

        let p = self.pending.entry(serial).or_default();
        match rec_type.as_str() {
            "SYSCALL" => p.syscall = Some(rec),
            "EXECVE" => p.execve = Some(rec),
            "CWD" => {
                if let Some(c) = cwd_val {
                    p.cwd = Some(c);
                }
            }
            "PROCTITLE" => {
                if let Some(pt) = proctitle_val {
                    p.proctitle = Some(pt);
                }
            }
            _ => {}
        }

        // auditd terminates each event group with `EOE`; we emit there so that
        // EXECVE + CWD + PROCTITLE have all been collected. `drain()` flushes
        // any stragglers (e.g. events without EOE).
        emitted
    }

    /// Flush any pending events (e.g., on shutdown or timeout).
    pub fn drain(&mut self, hostname: &str) -> Vec<CommandEvent> {
        let mut out = Vec::new();
        for (_, p) in self.pending.drain() {
            if let Some(ev) = build_command_event(p, hostname) {
                out.push(ev);
            }
        }
        out
    }
}

fn is_exec_syscall(s: &AuditRecord) -> bool {
    let num = s.field("syscall").and_then(|v| v.parse::<u32>().ok());
    match num {
        Some(EXECVE_SYSCALL_X86_64) | Some(EXECVEAT_SYSCALL_X86_64) => true,
        _ => matches!(s.field("syscall"), Some("execve") | Some("execveat")),
    }
}

fn build_command_event(p: PendingEvent, hostname: &str) -> Option<CommandEvent> {
    let syscall = p.syscall?;
    if !is_exec_syscall(&syscall) {
        return None;
    }

    let uid = syscall
        .field("uid")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(u32::MAX);
    let euid = syscall
        .field("euid")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(uid);
    let gid = syscall
        .field("gid")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    let egid = syscall
        .field("egid")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(gid);
    let auid = syscall.field("auid").and_then(|v| v.parse::<u32>().ok());
    let pid = syscall.field("pid").and_then(|v| v.parse::<u32>().ok());
    let ppid = syscall.field("ppid").and_then(|v| v.parse::<u32>().ok());
    let session = syscall.field_owned("ses");
    let tty_raw = syscall.field_owned("tty");
    let comm = syscall.field_owned("comm");
    let exe = syscall.field_owned("exe");
    let key = syscall.field_owned("key");
    let success = syscall.field_owned("success");

    let user = crate::nss::username_for_uid(uid).unwrap_or_else(|| uid.to_string());
    let effective_username = crate::nss::username_for_uid(euid);
    let login_user = auid.and_then(|a| {
        if a == u32::MAX {
            None
        } else {
            crate::nss::username_for_uid(a).or_else(|| Some(a.to_string()))
        }
    });

    // ---- argv reconstruction ----
    let mut argv: Vec<String> = Vec::new();
    if let Some(execve) = &p.execve {
        let argc = execve
            .field("argc")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        for i in 0..argc.max(1) {
            let key = format!("a{i}");
            match execve.field(&key) {
                Some(v) => {
                    let bytes = audit_unescape(v, execve.was_quoted(&key));
                    argv.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                None => break,
            }
        }
    }

    let mut command = if !argv.is_empty() {
        shell_join(&argv)
    } else if let Some((pt, was_quoted)) = &p.proctitle {
        let bytes = audit_unescape(pt, *was_quoted);
        let parts: Vec<String> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if !parts.is_empty() {
            shell_join(&parts)
        } else {
            String::from_utf8_lossy(&bytes).into_owned()
        }
    } else {
        comm.clone().unwrap_or_default()
    };

    if command.is_empty() {
        command = comm.clone().unwrap_or_default();
    }

    let pwd = p.cwd.clone().unwrap_or_default();
    let ts_ns = syscall.unix_ns();
    let tty = match tty_raw.as_deref() {
        Some("(none)") | Some("") | None => None,
        Some(t) => Some(t.to_string()),
    };
    let session_id = session
        .clone()
        .unwrap_or_else(|| format!("audit-ses-{}", pid.unwrap_or(0)));

    // ---- source-IP recovery for non-interactive ssh (no pty, no shell hook) ----
    let env_parent = ppid.map(crate::nss::read_environ).unwrap_or_default();
    let env_self = pid.map(crate::nss::read_environ).unwrap_or_default();
    let envget = |k: &str| -> Option<String> {
        crate::nss::environ_get(&env_parent, k)
            .map(|s| s.to_string())
            .or_else(|| crate::nss::environ_get(&env_self, k).map(|s| s.to_string()))
            .filter(|s| !s.is_empty())
    };
    let ssh_connection = envget("SSH_CONNECTION");
    let ssh_client_env = envget("SSH_CLIENT");
    let ssh_tty = envget("SSH_TTY");
    let sudo_user = envget("SUDO_USER");

    let mut source_ip: Option<String> = None;
    let mut source_port: Option<u16> = None;
    let mut login_ip: Option<String> = None;
    if let Some(sc) = &ssh_connection {
        if let Some((cip, cport, _sip, _sport)) = crate::nss::parse_ssh_connection(sc) {
            source_ip = Some(cip.clone());
            source_port = cport;
            login_ip = Some(cip);
        }
    }
    if source_ip.is_none() {
        if let Some(sc) = &ssh_client_env {
            if let Some((cip, cport)) = crate::nss::parse_ssh_client(sc) {
                source_ip = Some(cip.clone());
                source_port = cport;
                if login_ip.is_none() {
                    login_ip = Some(cip);
                }
            }
        }
    }
    let remote = ssh_connection.is_some() || ssh_client_env.is_some() || source_ip.is_some();

    Some(CommandEvent {
        v: SCHEMA_VERSION,
        event_id: format!("auditd:{}:{}", syscall.serial, ts_ns),
        kind: "command".to_string(),
        timestamp_unix_ns: ts_ns,
        timestamp_start_unix_ns: None,
        timestamp_iso8601_utc: timefmt::iso8601_utc(ts_ns),
        timestamp_iso8601_local: None,
        timestamp_local_tz: None,
        duration_ms: None,
        user,
        uid,
        gid,
        effective_uid: euid,
        effective_gid: egid,
        effective_username,
        real_username: None,
        sudo_user,
        sudo_uid: None,
        sudo_gid: None,
        original_user: None,
        login_user,
        tty,
        session_id,
        shell_session_pid: None,
        shell: comm.clone().unwrap_or_default(),
        shell_version: None,
        pid,
        ppid,
        hostname: hostname.to_string(),
        pwd,
        command,
        command_seq: None,
        exit_code: None,
        source_ip,
        source_port,
        source_hostname: None,
        login_ip,
        ssh_connection,
        ssh_tty,
        ssh_original_command: None,
        remote,
        term: None,
        term_program: None,
        tmux: None,
        screen: None,
        machine_id: crate::nss::machine_id(),
        boot_id: crate::nss::boot_id(),
        os_release: None,
        kernel_release: None,
        extra: serde_json::json!({
            "origin": "auditd",
            "audit_serial": syscall.serial,
            "comm": comm,
            "exe": exe,
            "auid": auid,
            "session": session,
            "key": key,
            "success": success,
            "syscall": syscall.field_owned("syscall"),
            "argv": argv,
        }),
    })
}

/// Render argv into a readable shell-ish command. Exact argv kept in `extra.argv`.
fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if a.is_empty() {
                "''".to_string()
            } else if a
                .chars()
                .all(|c| c.is_alphanumeric() || "-_=./:,@%+".contains(c))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Tails an append-only audit log, feeding an `AuditReassembler`.
pub struct AuditLogTailer {
    pub path: std::path::PathBuf,
    offset: u64,
    inode: u64,
    reassembler: AuditReassembler,
}

impl AuditLogTailer {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        AuditLogTailer {
            path: path.into(),
            offset: 0,
            inode: 0,
            reassembler: AuditReassembler::new(),
        }
    }

    pub fn prime_from_end(&mut self) {
        if let Ok(m) = std::fs::metadata(&self.path) {
            self.offset = m.len();
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                self.inode = m.ino();
            }
        }
    }

    pub fn poll(&mut self, hostname: &str) -> Vec<CommandEvent> {
        let mut out = Vec::new();
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return out,
        };
        let cur_len = meta.len();
        #[cfg(unix)]
        let cur_inode = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        #[cfg(not(unix))]
        let cur_inode = 0u64;

        if self.inode != 0 && cur_inode != self.inode {
            self.offset = 0;
        }
        self.inode = cur_inode;
        if cur_len < self.offset {
            self.offset = 0;
        }

        let file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(_) => return out,
        };
        let mut reader = BufReader::new(file);
        if reader.seek(SeekFrom::Start(self.offset)).is_err() {
            return out;
        }

        let mut line = String::new();
        let mut consumed: u64 = 0;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if !line.ends_with('\n') {
                        // partial line at EOF; don't advance past it
                        break;
                    }
                    consumed += line.len() as u64;
                    if let Some(rec) = parse_line(&line) {
                        out.extend(self.reassembler.feed(rec, hostname));
                    }
                }
                Err(_) => break,
            }
        }
        self.offset += consumed;
        out
    }

    /// Flush reassembler stragglers.
    pub fn drain(&mut self, hostname: &str) -> Vec<CommandEvent> {
        self.reassembler.drain(hostname)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSCALL: &str = r#"type=SYSCALL msg=audit(1714566896.789:12345): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=4 items=2 ppid=1000 pid=1001 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm="bash" exe="/usr/bin/bash" key="histd_exec""#;

    #[test]
    fn parse_syscall_line() {
        let rec = parse_line(SYSCALL).unwrap();
        assert_eq!(rec.rec_type, "SYSCALL");
        assert_eq!(rec.serial, 12345);
        assert_eq!(rec.sec, 1714566896);
        assert_eq!(rec.usec, 789);
        assert_eq!(rec.field("syscall"), Some("59"));
        assert_eq!(rec.field("uid"), Some("1000"));
        assert_eq!(rec.field("auid"), Some("1000"));
        assert_eq!(rec.field("tty"), Some("pts0"));
        assert_eq!(rec.field("comm"), Some("bash"));
        assert_eq!(rec.field("exe"), Some("/usr/bin/bash"));
        assert_eq!(rec.field("key"), Some("histd_exec"));
        assert!(is_exec_syscall(&rec));
    }

    #[test]
    fn parse_execve_line() {
        let line =
            r#"type=EXECVE msg=audit(1714566896.789:12345): argc=3 a0="ls" a1="-la" a2="/tmp""#;
        let rec = parse_line(line).unwrap();
        assert_eq!(rec.rec_type, "EXECVE");
        assert_eq!(rec.field("argc"), Some("3"));
        assert_eq!(rec.field("a0"), Some("ls"));
        assert_eq!(rec.field("a1"), Some("-la"));
        assert_eq!(rec.field("a2"), Some("/tmp"));
        assert!(rec.was_quoted("a0"));
    }

    #[test]
    fn reassemble_full_event() {
        let mut r = AuditReassembler::new();
        let s = parse_line(r#"type=SYSCALL msg=audit(1714566896.789000:1): arch=c000003e syscall=59 success=yes exit=0 ppid=1000 pid=1001 auid=1000 uid=1000 gid=1000 euid=1000 egid=1000 tty=pts0 ses=3 comm="ls" exe="/usr/bin/ls" key="histd_exec""#).unwrap();
        let e = parse_line(r#"type=EXECVE msg=audit(1714566896.789:1): argc=2 a0="ls" a1="-la""#)
            .unwrap();
        let c = parse_line(r#"type=CWD msg=audit(1714566896.789:1): cwd="/home/alice""#).unwrap();
        let pt =
            parse_line(r#"type=PROCTITLE msg=audit(1714566896.789:1): proctitle=6C73002D6C61"#)
                .unwrap();
        let eoe = parse_line(r#"type=EOE msg=audit(1714566896.789:1):"#).unwrap();

        let mut evs = Vec::new();
        evs.extend(r.feed(s, "host"));
        evs.extend(r.feed(e, "host"));
        evs.extend(r.feed(c, "host"));
        evs.extend(r.feed(pt, "host"));
        evs.extend(r.feed(eoe, "host"));
        evs.extend(r.drain("host"));

        assert_eq!(evs.len(), 1, "events={evs:#?}");
        let ev = &evs[0];
        assert_eq!(ev.command, "ls -la");
        assert_eq!(ev.pwd, "/home/alice");
        assert_eq!(ev.uid, 1000);
        assert_eq!(ev.tty.as_deref(), Some("pts0"));
        assert_eq!(ev.timestamp_unix_ns, 1_714_566_896_789_000_000);
        assert_eq!(ev.extra["origin"], "auditd");
    }

    #[test]
    fn proctitle_hex() {
        // "ls\0-la\0"
        let bytes = audit_unescape("6C73002D6C6100", false);
        assert_eq!(bytes, b"ls\0-la\0");
    }

    #[test]
    fn quoted_all_hex_arg_not_decoded() {
        // a printable arg that happens to be all hex digits must NOT be hex-decoded when quoted
        let bytes = audit_unescape("abc123", true);
        assert_eq!(bytes, b"abc123");
    }

    #[test]
    fn quoted_printable_arg() {
        let bytes = audit_unescape("hello world", true);
        assert_eq!(bytes, b"hello world");
    }
}
