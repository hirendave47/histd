//! Parser + watcher for Linux `utmp`/`wtmp`/`btmp` (glibc `struct utmp`, x86_64).
//!
//! * `/var/log/wtmp` – successful logins/logouts + boot/shutdown (append-only)
//! * `/var/log/btmp` – **failed** login attempts (append-only, root-only read)
//! * `/run/utmp`     – current sessions
//!
//! On 64-bit glibc x86_64 the record size is **384** bytes. Layout (offsets):
//!
//! ```text
//! 0    i16   ut_type
//! 4    i32   ut_pid
//! 8    [u8;32]  ut_line
//! 40   [u8;4]   ut_id
//! 44   [u8;32]  ut_user
//! 76   [u8;256] ut_host
//! 332  i16   e_termination
//! 334  i16   e_exit
//! 336  i32   ut_session
//! 340  i32   ut_tv.tv_sec
//! 344  i32   ut_tv.tv_usec
//! 348  [i32;4] ut_addr_v6
//! 364  [u8;20] __glibc_reserved
//! ```
//!
//! We implement it manually (no binding to the C library layout) so it works
//! regardless of which utmp ABI headers are installed; only x86_64 LE is targeted.

use crate::event::{LoginEvent, SCHEMA_VERSION};
use crate::timefmt;
use std::io::{Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const UTMP_RECORD_SIZE: usize = 384;

// ut_type values (glibc <utmp.h>)
pub const UT_EMPTY: i16 = 0;
pub const UT_RUN_LVL: i16 = 1;
pub const UT_BOOT_TIME: i16 = 2;
pub const UT_NEW_TIME: i16 = 3;
pub const UT_OLD_TIME: i16 = 4;
pub const UT_INIT_PROCESS: i16 = 5;
pub const UT_LOGIN_PROCESS: i16 = 6;
pub const UT_USER_PROCESS: i16 = 7;
pub const UT_DEAD_PROCESS: i16 = 8;
pub const UT_ACCOUNTING: i16 = 9;

/// Raw decoded record.
#[derive(Debug, Clone)]
pub struct UtmpRecord {
    pub ut_type: i16,
    pub ut_pid: i32,
    pub ut_line: String,
    pub ut_id: String,
    pub ut_user: String,
    pub ut_host: String,
    pub e_termination: i16,
    pub e_exit: i16,
    pub ut_session: i32,
    pub tv_sec: i32,
    pub tv_usec: i32,
    pub ut_addr_v6: [u8; 16],
}

impl UtmpRecord {
    /// Unix nanoseconds for this record.
    pub fn unix_ns(&self) -> i64 {
        (self.tv_sec as i64) * 1_000_000_000 + (self.tv_usec as i64) * 1_000
    }

    /// Source IP derived from `ut_addr_v6` (network byte order) if non-zero.
    pub fn source_ip_from_addr(&self) -> Option<String> {
        let a = self.ut_addr_v6;
        // IPv4: only first 4 bytes set.
        let v4 = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
        let v4_zero = a[4..].iter().all(|&b| b == 0);
        if !v4.is_unspecified() && v4_zero {
            return Some(v4.to_string());
        }
        let v6 = Ipv6Addr::from(a);
        if !v6.is_unspecified() {
            // IPv4-mapped IPv6 -> canonical IPv4.
            if let Some(m) = v6.to_ipv4_mapped() {
                return Some(m.to_string());
            }
            return Some(v6.to_string());
        }
        None
    }

    /// Source hostname from `ut_host` if it's not an IP literal and not empty.
    pub fn source_hostname(&self) -> Option<String> {
        let h = self.ut_host.trim();
        if h.is_empty() {
            None
        } else if h.parse::<std::net::IpAddr>().is_ok() {
            None
        } else {
            // ut_host can contain "host" or "user@host" etc.; keep raw.
            Some(h.to_string())
        }
    }

    /// Source IP: prefer `ut_addr_v6`, fall back to `ut_host` if it's an IP literal.
    pub fn source_ip(&self) -> Option<String> {
        if let Some(ip) = self.source_ip_from_addr() {
            return Some(ip);
        }
        let h = self.ut_host.trim();
        if h.parse::<std::net::IpAddr>().is_ok() {
            Some(h.to_string())
        } else {
            None
        }
    }

    /// Best-effort login method from line + host.
    pub fn method(&self) -> &'static str {
        if self.source_ip().is_some() {
            "ssh"
        } else if self.ut_line.starts_with("pts/") {
            "remote"
        } else if self.ut_line.starts_with("tty") || self.ut_line.starts_with("console") {
            "console"
        } else {
            "tty"
        }
    }
}

fn read_i16_le(b: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([b[off], b[off + 1]])
}
fn read_i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn cstr_field(b: &[u8], off: usize, len: usize) -> String {
    let slice = &b[off..off + len];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(len);
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

/// Parse a single 384-byte record. Returns `None` if slice too short.
pub fn parse_record(buf: &[u8]) -> Option<UtmpRecord> {
    if buf.len() < UTMP_RECORD_SIZE {
        return None;
    }
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&buf[348..348 + 16]);
    Some(UtmpRecord {
        ut_type: read_i16_le(buf, 0),
        ut_pid: read_i32_le(buf, 4),
        ut_line: cstr_field(buf, 8, 32),
        ut_id: cstr_field(buf, 40, 4),
        ut_user: cstr_field(buf, 44, 32),
        ut_host: cstr_field(buf, 76, 256),
        e_termination: read_i16_le(buf, 332),
        e_exit: read_i16_le(buf, 334),
        ut_session: read_i32_le(buf, 336),
        tv_sec: read_i32_le(buf, 340),
        tv_usec: read_i32_le(buf, 344),
        ut_addr_v6: addr,
    })
}

/// Convert a record into a `LoginEvent`, if it represents something we store.
pub fn record_to_login(
    rec: &UtmpRecord,
    origin: &str,
    kind_override: Option<&str>,
    hostname: &str,
    raw: serde_json::Value,
) -> Option<LoginEvent> {
    let kind = if let Some(k) = kind_override {
        k.to_string()
    } else {
        match rec.ut_type {
            UT_USER_PROCESS => "login".to_string(),
            UT_DEAD_PROCESS => "logout".to_string(),
            UT_BOOT_TIME => "boot".to_string(),
            UT_RUN_LVL => "shutdown".to_string(),
            _ => return None,
        }
    };

    let ts_ns = rec.unix_ns();
    let tty = if rec.ut_line.is_empty() {
        None
    } else {
        Some(rec.ut_line.clone())
    };
    let source_ip = rec.source_ip();
    let source_hostname = rec.source_hostname();
    let method = rec.method().to_string();

    Some(LoginEvent {
        v: SCHEMA_VERSION,
        event_id: format!(
            "{}:{}:{}:{}:{}:{}",
            origin, rec.ut_type, rec.ut_pid, rec.ut_line, rec.tv_sec, rec.tv_usec
        ),
        kind,
        timestamp_unix_ns: ts_ns,
        timestamp_iso8601_utc: timefmt::iso8601_utc(ts_ns),
        user: rec.ut_user.clone(),
        uid: resolve_uid(&rec.ut_user),
        tty,
        source_ip,
        source_port: None,
        source_hostname,
        session_pid: if rec.ut_pid > 0 {
            Some(rec.ut_pid as u32)
        } else {
            None
        },
        kernel_session: Some(rec.ut_session.to_string()),
        login_timestamp_unix_ns: None,
        logout_timestamp_unix_ns: None,
        duration_secs: None,
        method,
        hostname: hostname.to_string(),
        origin: origin.to_string(),
        raw,
    })
}

/// Best-effort uid resolution from username. We store both; `None` if unknown.
fn resolve_uid(user: &str) -> Option<u32> {
    // SAFETY: NSS lookup; failure returns None.
    unsafe {
        let cname = match std::ffi::CString::new(user) {
            Ok(c) => c,
            Err(_) => return None,
        };
        let mut buf = vec![0i8; 1024];
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwnam_r(
            cname.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );
        if rc == 0 && !result.is_null() {
            Some(pwd.pw_uid)
        } else {
            None
        }
    }
}

/// Watches an append-only utmp-style file, yielding new `LoginEvent`s as they appear.
pub struct WtmpWatcher {
    pub path: std::path::PathBuf,
    pub origin: String,
    pub kind_override: Option<String>,
    offset: u64,
    inode: u64,
    /// buffer of bytes not yet forming a full record
    carry: Vec<u8>,
}

impl WtmpWatcher {
    pub fn new(
        path: impl Into<std::path::PathBuf>,
        origin: &str,
        kind_override: Option<&str>,
    ) -> Self {
        WtmpWatcher {
            path: path.into(),
            origin: origin.to_string(),
            kind_override: kind_override.map(|s| s.to_string()),
            offset: 0,
            inode: 0,
            carry: Vec::new(),
        }
    }

    /// On startup, replay the entire existing file (for `wtmp` you may instead
    /// `prime_from_end` to skip history).
    pub fn prime_from_end(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.path) {
            self.offset = meta.len();
            self.inode = inode_of(&meta);
        }
    }

    /// Read any newly appended records. Handles truncation + rotation
    /// (inode change / size shrink => restart from beginning of new file).
    pub fn poll(&mut self) -> Vec<LoginEvent> {
        let mut out = Vec::new();
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return out,
        };
        let cur_inode = inode_of(&meta);
        let cur_len = meta.len();

        if self.inode != 0 && cur_inode != self.inode {
            // file replaced (rotated): restart.
            self.offset = 0;
            self.carry.clear();
        }
        self.inode = cur_inode;

        if cur_len < self.offset {
            // truncated: restart.
            self.offset = 0;
            self.carry.clear();
        }

        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(_) => return out,
        };
        if f.seek(SeekFrom::Start(self.offset)).is_err() {
            return out;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            return out;
        }

        self.offset += buf.len() as u64;

        // Prepend carry, then consume full records.
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(&buf);

        let hostname = crate::nss::hostname();
        let mut idx = 0usize;
        while idx + UTMP_RECORD_SIZE <= data.len() {
            let rec_bytes = &data[idx..idx + UTMP_RECORD_SIZE];
            idx += UTMP_RECORD_SIZE;
            if let Some(rec) = parse_record(rec_bytes) {
                let raw = serde_json::json!({
                    "ut_type": rec.ut_type, "ut_pid": rec.ut_pid, "ut_line": rec.ut_line,
                    "ut_id": rec.ut_id, "ut_user": rec.ut_user, "ut_host": rec.ut_host,
                    "e_termination": rec.e_termination, "e_exit": rec.e_exit,
                    "ut_session": rec.ut_session, "tv_sec": rec.tv_sec, "tv_usec": rec.tv_usec,
                    "ut_addr_v6": rec.ut_addr_v6,
                });
                if let Some(ev) = record_to_login(
                    &rec,
                    &self.origin,
                    self.kind_override.as_deref(),
                    &hostname,
                    raw,
                ) {
                    out.push(ev);
                }
            }
        }
        // Keep trailing partial bytes for next poll.
        self.carry = data[idx..].to_vec();
        // Adjust offset so we re-read carry next time (we already advanced; rewind).
        self.offset -= self.carry.len() as u64;

        out
    }
}

#[cfg(unix)]
fn inode_of(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_record(
        ut_type: i16,
        pid: i32,
        line: &str,
        user: &str,
        host: &str,
        sec: i32,
        usec: i32,
        addr: [u8; 16],
    ) -> Vec<u8> {
        let mut b = vec![0u8; UTMP_RECORD_SIZE];
        b[0..2].copy_from_slice(&ut_type.to_le_bytes());
        b[4..8].copy_from_slice(&pid.to_le_bytes());
        copy_str(&mut b, 8, 32, line);
        copy_str(&mut b, 44, 32, user);
        copy_str(&mut b, 76, 256, host);
        b[340..344].copy_from_slice(&sec.to_le_bytes());
        b[344..348].copy_from_slice(&usec.to_le_bytes());
        b[348..364].copy_from_slice(&addr);
        b
    }

    fn copy_str(b: &mut [u8], off: usize, len: usize, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(len - 1);
        b[off..off + n].copy_from_slice(&bytes[..n]);
    }

    #[test]
    fn record_size_const() {
        assert_eq!(UTMP_RECORD_SIZE, 384);
    }

    #[test]
    fn parse_user_process() {
        let mut addr = [0u8; 16];
        addr[0] = 203;
        addr[1] = 0;
        addr[2] = 113;
        addr[3] = 7;
        let rec = build_record(
            UT_USER_PROCESS,
            1234,
            "pts/0",
            "alice",
            "203.0.113.7",
            1_714_566_896,
            123456,
            addr,
        );
        let parsed = parse_record(&rec).unwrap();
        assert_eq!(parsed.ut_type, UT_USER_PROCESS);
        assert_eq!(parsed.ut_pid, 1234);
        assert_eq!(parsed.ut_line, "pts/0");
        assert_eq!(parsed.ut_user, "alice");
        assert_eq!(parsed.ut_host, "203.0.113.7");
        assert_eq!(parsed.tv_sec, 1_714_566_896);
        assert_eq!(parsed.source_ip().as_deref(), Some("203.0.113.7"));
        assert_eq!(parsed.method(), "ssh");
        assert_eq!(parsed.unix_ns(), 1_714_566_896_123456_000i64);
    }

    #[test]
    fn console_login_no_ip() {
        let rec = build_record(UT_USER_PROCESS, 42, "tty1", "bob", "", 100, 0, [0u8; 16]);
        let parsed = parse_record(&rec).unwrap();
        assert!(parsed.source_ip().is_none());
        assert_eq!(parsed.method(), "console");
    }

    #[test]
    fn ipv6_addr() {
        let mut addr = [0u8; 16];
        addr[15] = 1; // ::1
        let rec = build_record(UT_USER_PROCESS, 1, "pts/1", "c", "", 0, 0, addr);
        let parsed = parse_record(&rec).unwrap();
        assert_eq!(parsed.source_ip().as_deref(), Some("::1"));
    }
}
