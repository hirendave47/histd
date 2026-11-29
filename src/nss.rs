//! Host / name-service helpers.
//!
//! `getpwuid_r` gives us the canonical username for a numeric uid, reading the
//! same NSS sources (files, sss, ldap, …) the rest of the system uses. On RHEL 9
//! and Ubuntu 24.04 both work. We always *also* keep the raw uid, and we keep
//! whatever name the shell reported, so nothing is lost if NSS hiccups.

use std::ffi::{CStr, OsString};
use std::os::unix::ffi::OsStringExt;

/// Resolve `uid` to a username via NSS. Returns `None` if no entry.
pub fn username_for_uid(uid: u32) -> Option<String> {
    // SAFETY: we pass a sufficiently large buffer and only read within it.
    unsafe {
        let mut buf = vec![0i8; 1024];
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() {
            return None;
        }
        if pwd.pw_name.is_null() {
            return None;
        }
        let name = CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }
}

/// Current effective uid of this process.
pub fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Current real uid of this process.
pub fn real_uid() -> u32 {
    unsafe { libc::getuid() }
}

/// Current effective gid.
pub fn effective_gid() -> u32 {
    unsafe { libc::getegid() }
}

/// Current real gid.
pub fn real_gid() -> u32 {
    unsafe { libc::getgid() }
}

/// This process pid.
pub fn pid() -> u32 {
    std::process::id()
}

/// Parent pid.
pub fn ppid() -> Option<u32> {
    // `getppid` is cheap and reliable.
    Some(unsafe { libc::getppid() } as u32)
}

/// Hostname (`gethostname`), trimmed.
pub fn hostname() -> String {
    let mut buf = vec![0u8; 256];
    // SAFETY: buffer sized for HOST_NAME_MAX+1.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).trim().to_string()
}

/// Kernel release, e.g. `6.8.0-31-generic`. Reads `/proc/sys/kernel/osrelease`.
pub fn kernel_release() -> Option<String> {
    read_trim("/proc/sys/kernel/osrelease")
}

/// `/etc/machine-id` (systemd), trimmed.
pub fn machine_id() -> Option<String> {
    read_trim("/etc/machine-id").or_else(|| read_trim("/var/lib/dbus/machine-id"))
}

/// Kernel boot id, `/proc/sys/kernel/random/boot_id`.
pub fn boot_id() -> Option<String> {
    read_trim("/proc/sys/kernel/random/boot_id")
}

/// Short `/etc/os-release` `PRETTY_NAME`, if any.
pub fn os_release() -> Option<String> {
    let content = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            let v = rest.trim().trim_matches('"');
            return Some(v.to_string());
        }
    }
    None
}

fn read_trim(path: &str) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let t = s.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

/// Split a `SSH_CONNECTION` value: `client_ip client_port server_ip server_port`.
pub fn parse_ssh_connection(s: &str) -> Option<(String, Option<u16>, String, Option<u16>)> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let client_ip = parts[0].to_string();
    let client_port = parts[1].parse::<u16>().ok();
    let server_ip = parts.get(2).copied().unwrap_or("").to_string();
    let server_port = parts.get(3).and_then(|p| p.parse::<u16>().ok());
    Some((client_ip, client_port, server_ip, server_port))
}

/// Split `SSH_CLIENT`: `client_ip client_port server_port`.
pub fn parse_ssh_client(s: &str) -> Option<(String, Option<u16>)> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    Some((
        parts[0].to_string(),
        parts.get(1).and_then(|p| p.parse::<u16>().ok()),
    ))
}


/// Read `/proc/<pid>/environ` (NUL-separated `KEY=VAL`). Best-effort; needs root.
/// Used to recover `SSH_CONNECTION`/`SSH_CLIENT`/`SUDO_*` for kernel-auditd
/// events (non-interactive `ssh host 'cmd'`, no-pty, `bash -c`, …) where no
/// shell hook ran and no wtmp login was written.
pub fn read_environ(pid: u32) -> Vec<(String, String)> {
    let path = format!("/proc/{pid}/environ");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for part in bytes.split(|&c| c == 0) {
        if part.is_empty() {
            continue;
        }
        if let Some(eq) = part.iter().position(|&c| c == b'=') {
            let k = String::from_utf8_lossy(&part[..eq]).into_owned();
            let v = String::from_utf8_lossy(&part[eq + 1..]).into_owned();
            out.push((k, v));
        }
    }
    out
}

/// `get` a key from an environ list.
pub fn environ_get<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Best-effort: does `s` look like an IPv4 or IPv6 address (no hostname)?
pub fn looks_like_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// Re-export for completeness.
pub fn os_string_from_bytes(b: Vec<u8>) -> OsString {
    OsString::from_vec(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_connection_parse() {
        let p = parse_ssh_connection("203.0.113.7 51712 192.0.2.10 22").unwrap();
        assert_eq!(p.0, "203.0.113.7");
        assert_eq!(p.1, Some(51712));
        assert_eq!(p.2, "192.0.2.10");
        assert_eq!(p.3, Some(22));
    }

    #[test]
    fn ssh_client_parse() {
        let p = parse_ssh_client("203.0.113.7 51712 22").unwrap();
        assert_eq!(p.0, "203.0.113.7");
        assert_eq!(p.1, Some(51712));
    }

    #[test]
    fn ip_detection() {
        assert!(looks_like_ip("1.2.3.4"));
        assert!(looks_like_ip("::1"));
        assert!(looks_like_ip("2001:db8::1"));
        assert!(!looks_like_ip("example.com"));
        assert!(!looks_like_ip(""));
    }

    #[test]
    fn root_uid_zero_resolves() {
        // On any sane Linux system uid 0 is root. We don't assert the name
        // strictly to stay container-friendly, just that the call doesn't crash.
        let _ = username_for_uid(0);
    }
}
