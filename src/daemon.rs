//! The `usagewatch daemon` service. Single-writer design for SQLite safety:
//!
//!   producers (socket listener, spool drainer, wtmp/btmp watcher, auditd
//!   tailer) --(mpsc)--> single writer thread owning the `Storage`.
//!
//! Everything received is first persisted verbatim as a `raw_events` row +
//! JSONL line, then normalized into `commands`/`logins`/`shell_sessions`.
//! We apply retention periodically and checkpoint WAL on shutdown.

use crate::auditd::AuditLogTailer;
use crate::config::Config;
use crate::event::CommandEvent;
use crate::event::{InboundEvent, LoginEvent, PeerCred, RawEvent, ShellSessionEvent};
use crate::nss;
use crate::spool;
use crate::storage::Storage;
use crate::timefmt;
use crate::transport::{read_frame, SocketServer};
use crate::wtmp::WtmpWatcher;
use std::io::Write;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::Duration;

pub enum DaemonMsg {
    Command {
        ev: Box<CommandEvent>,
        transport: String,
        peer: Option<PeerCred>,
        trusted_uid: Option<u32>,
        raw_json: String,
        origin: String,
    },
    Login(Box<LoginEvent>),
    ShellSession {
        kind: String,
        ev: Box<ShellSessionEvent>,
        raw_json: String,
    },
    Raw(Box<RawEvent>),
    Retention,
}

pub fn run(cfg: Config) -> std::io::Result<()> {
    // ---- directories + permissions ----
    std::fs::create_dir_all(&cfg.data_dir)?;
    std::fs::create_dir_all(&cfg.log_dir)?;
    std::fs::create_dir_all(&cfg.spool_dir)?;
    set_mode(&cfg.data_dir, 0o700);
    set_mode(&cfg.log_dir, 0o700);
    // spool must be writable by any local user (sticky, like /tmp)
    set_mode(&cfg.spool_dir, 0o1777);

    let mut storage = Storage::open(
        &cfg.db_path,
        Some(&cfg.jsonl_archive),
        cfg.fsync_archive,
        &cfg.sqlite_synchronous,
    )
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("open storage: {e}")))?;

    // socket dir
    if let Some(parent) = cfg.socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let cfg = Arc::new(cfg);
    let (tx, rx) = channel::<DaemonMsg>();

    // ---- producers ----
    let server = SocketServer::bind(&cfg.socket_path)?;
    chown_socket(&cfg);
    spawn_socket_thread(server, tx.clone());

    spawn_spool_thread(cfg.clone(), tx.clone());
    spawn_wtmp_thread(cfg.clone(), tx.clone());
    if cfg.auditd_enabled {
        spawn_auditd_thread(cfg.clone(), tx.clone());
    }
    spawn_retention_thread(cfg.clone(), tx.clone());

    log_line(&format!(
        "usagewatch daemon started; socket={} db={} wtmp={} auditd={}",
        cfg.socket_path.display(),
        cfg.db_path.display(),
        cfg.wtmp_path.display(),
        if cfg.auditd_enabled {
            cfg.auditd_log_path.display().to_string()
        } else {
            "off".into()
        }
    ));

    // ---- single writer ----
    let retention = cfg.retention_days;

    for msg in rx {
        let received_ns = timefmt::unix_ns_now();
        match msg {
            DaemonMsg::Raw(raw) => {
                let _ = storage.store_raw(&raw);
            }
            DaemonMsg::Command {
                ev,
                transport,
                peer,
                trusted_uid,
                raw_json,
                origin: _,
            } => {
                // correlate with KERNEL session source-IP. Kernel `sessions`
                // (from wtmp) is authoritative and can't be spoofed by env vars;
                // prefer it over any self-reported hook value.
                let mut ev = ev;
                if let Some(ip) = correlate_source_ip(&storage, &ev) {
                    ev.source_ip = Some(ip.clone());
                    ev.login_ip = Some(ip);
                } else if ev.source_ip.is_none() {
                    // nothing kernel-verified; leave as-is (self-reported hook value or null)
                }
                if let Err(e) = storage.insert_command(
                    &ev,
                    received_ns,
                    &transport,
                    peer,
                    trusted_uid,
                    &raw_json,
                ) {
                    log_line(&format!("insert_command error: {e}"));
                }
                // also mirror normalized to JSONL
                storage.mirror_jsonl(&serde_json::to_string(&*ev).unwrap_or_default());
            }
            DaemonMsg::Login(ev) => {
                if let Err(e) = storage.insert_login(&ev, received_ns) {
                    log_line(&format!("insert_login error: {e}"));
                }
                storage.mirror_jsonl(&serde_json::to_string(&*ev).unwrap_or_default());
            }
            DaemonMsg::ShellSession { kind, ev, raw_json } => {
                if let Err(e) = storage.insert_shell_session(&kind, &ev, received_ns, &raw_json) {
                    log_line(&format!("insert_shell_session error: {e}"));
                }
            }
            DaemonMsg::Retention => {
                if retention > 0 {
                    apply_retention(&mut storage, retention);
                }
            }
        }
    }

    // channel closed => shutdown
    if cfg.optimize_on_shutdown {
        storage.optimize();
    }
    Ok(())
}

fn apply_retention(storage: &mut Storage, retention_days: u64) {
    let cutoff = timefmt::unix_ns_now() - (retention_days as i64) * 86_400 * 1_000_000_000;
    match storage.apply_retention(cutoff) {
        Ok(n) => {
            if n > 0 {
                log_line(&format!("retention removed {n} rows"))
            }
        }
        Err(e) => log_line(&format!("retention error: {e}")),
    }
}

/// Best-effort: find source IP for a kernel-auditd event by session / tty+auid.
fn correlate_source_ip(storage: &Storage, ev: &CommandEvent) -> Option<String> {
    // 1) kernel session id match
    if let Some(ses) = ev.extra.get("session").and_then(|v| v.as_str()) {
        if let Ok(mut stmt) = storage.conn().prepare("SELECT source_ip FROM sessions WHERE kernel_session=?1 AND source_ip IS NOT NULL LIMIT 1") {
            let res: rusqlite::Result<Option<String>> = stmt.query_row(rusqlite::params![ses], |r| r.get(0));
            if let Ok(Some(ip)) = res { if !ip.is_empty() { return Some(ip); } }
        }
    }
    // 2) tty match
    if let Some(tty) = &ev.tty {
        if let Ok(mut stmt) = storage.conn().prepare(
            "SELECT source_ip FROM sessions WHERE tty=?1 AND source_ip IS NOT NULL LIMIT 1",
        ) {
            let res: rusqlite::Result<Option<String>> =
                stmt.query_row(rusqlite::params![tty], |r| r.get(0));
            if let Ok(Some(ip)) = res {
                if !ip.is_empty() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn spawn_socket_thread(server: SocketServer, tx: Sender<DaemonMsg>) {
    let listener = server.listener().try_clone().expect("clone listener");
    std::thread::Builder::new()
        .name("socket".into())
        .spawn(move || {
            let _server = server; // keep socket file alive
            for stream in listener.incoming() {
                match stream {
                    Ok(mut s) => {
                        let peer = crate::transport::peer_cred(&s);
                        let trusted_uid = peer.map(|p| p.uid);
                        let tx = tx.clone();
                        // handle each connection on its own short-lived thread
                        std::thread::spawn(move || {
                            // read frames until client closes
                            while let Ok(Some(buf)) = read_frame(&mut s) {
                                handle_incoming(&buf, peer, trusted_uid, &tx);
                                // one-byte ack
                                let _ = s.write_all(b"\x01");
                            }
                        });
                    }
                    Err(e) => {
                        log_line(&format!("accept error: {e}"));
                    }
                }
            }
        })
        .expect("spawn socket thread");
}

fn handle_incoming(
    buf: &[u8],
    peer: Option<PeerCred>,
    trusted_uid: Option<u32>,
    tx: &Sender<DaemonMsg>,
) {
    let payload = String::from_utf8_lossy(buf).into_owned();
    let received_ns = timefmt::unix_ns_now();

    // always persist raw
    let raw = RawEvent {
        received_unix_ns: received_ns,
        received_iso8601_utc: timefmt::iso8601_utc(received_ns),
        transport: "unix_socket".to_string(),
        origin: detect_origin(&payload),
        peer,
        payload: payload.clone(),
    };
    let _ = tx.send(DaemonMsg::Raw(Box::new(raw)));

    match InboundEvent::parse(&payload) {
        Ok(InboundEvent::Command(mut ev)) => {
            ev.finalize();
            let _ = trusted_uid; // kernel-verified uid stored in `trusted_uid` column
            let raw_json = serde_json::to_string(&ev).unwrap_or_else(|_| payload.clone());
            let _ = tx.send(DaemonMsg::Command {
                ev: Box::new(ev),
                transport: "unix_socket".to_string(),
                peer,
                trusted_uid,
                raw_json,
                origin: "shell_hook".to_string(),
            });
        }
        Ok(InboundEvent::ShellSessionStart(ev)) => {
            let raw_json = serde_json::to_string(&ev).unwrap_or_else(|_| payload.clone());
            let _ = tx.send(DaemonMsg::ShellSession {
                kind: "shell_session_start".into(),
                ev: Box::new(ev),
                raw_json,
            });
        }
        Ok(InboundEvent::ShellSessionEnd(ev)) => {
            let raw_json = serde_json::to_string(&ev).unwrap_or_else(|_| payload.clone());
            let _ = tx.send(DaemonMsg::ShellSession {
                kind: "shell_session_end".into(),
                ev: Box::new(ev),
                raw_json,
            });
        }
        Ok(InboundEvent::Other(_)) => {}
        Err(e) => log_line(&format!(
            "bad inbound json: {e}; payload={}",
            truncate(&payload, 200)
        )),
    }
}

fn detect_origin(payload: &str) -> String {
    if payload.contains("\"origin\":\"auditd\"") || payload.contains("\"origin\": \"auditd\"") {
        "auditd".to_string()
    } else if payload.contains("shell_session") {
        "shell_session".to_string()
    } else {
        "shell_hook".to_string()
    }
}

fn spawn_spool_thread(cfg: Arc<Config>, tx: Sender<DaemonMsg>) {
    let spool_dir = cfg.spool_dir.clone();
    let interval = Duration::from_millis(cfg.poll_interval_ms.max(50));
    std::thread::Builder::new()
        .name("spool".into())
        .spawn(move || loop {
            for item in spool::claim_all(&spool_dir) {
                for line in &item.lines {
                    let payload = line.clone();
                    let received_ns = timefmt::unix_ns_now();
                    let raw = RawEvent {
                        received_unix_ns: received_ns,
                        received_iso8601_utc: timefmt::iso8601_utc(received_ns),
                        transport: "spool".to_string(),
                        origin: detect_origin(&payload),
                        peer: None,
                        payload: payload.clone(),
                    };
                    let _ = tx.send(DaemonMsg::Raw(Box::new(raw)));
                    match InboundEvent::parse(&payload) {
                        Ok(InboundEvent::Command(mut ev)) => {
                            ev.finalize();
                            let raw_json =
                                serde_json::to_string(&ev).unwrap_or_else(|_| payload.clone());
                            let _ = tx.send(DaemonMsg::Command {
                                ev: Box::new(ev),
                                transport: "spool".into(),
                                peer: None,
                                trusted_uid: item.owner_uid,
                                raw_json,
                                origin: "shell_hook".into(),
                            });
                        }
                        Ok(InboundEvent::ShellSessionStart(ev)) => {
                            let raw_json =
                                serde_json::to_string(&ev).unwrap_or_else(|_| payload.clone());
                            let _ = tx.send(DaemonMsg::ShellSession {
                                kind: "shell_session_start".into(),
                                ev: Box::new(ev),
                                raw_json,
                            });
                        }
                        Ok(InboundEvent::ShellSessionEnd(ev)) => {
                            let raw_json =
                                serde_json::to_string(&ev).unwrap_or_else(|_| payload.clone());
                            let _ = tx.send(DaemonMsg::ShellSession {
                                kind: "shell_session_end".into(),
                                ev: Box::new(ev),
                                raw_json,
                            });
                        }
                        _ => {}
                    }
                }
                spool::finish(&item);
            }
            std::thread::sleep(interval);
        })
        .expect("spawn spool thread");
}

fn spawn_wtmp_thread(cfg: Arc<Config>, tx: Sender<DaemonMsg>) {
    let interval = Duration::from_millis(cfg.poll_interval_ms.max(200));
    let wtmp_path = cfg.wtmp_path.clone();
    let btmp_path = cfg.btmp_path.clone();
    let replay = cfg.replay_existing;
    std::thread::Builder::new()
        .name("wtmp".into())
        .spawn(move || {
            let mut wtmp = WtmpWatcher::new(wtmp_path, "wtmp", None);
            let mut btmp = WtmpWatcher::new(btmp_path, "btmp", Some("failed_login"));
            if !replay {
                wtmp.prime_from_end();
                btmp.prime_from_end();
            }
            loop {
                for ev in wtmp.poll() {
                    let raw = RawEvent {
                        received_unix_ns: timefmt::unix_ns_now(),
                        received_iso8601_utc: timefmt::iso8601_utc(timefmt::unix_ns_now()),
                        transport: "wtmp".into(),
                        origin: "wtmp".into(),
                        peer: None,
                        payload: serde_json::to_string(&ev).unwrap_or_default(),
                    };
                    let _ = tx.send(DaemonMsg::Raw(Box::new(raw)));
                    let _ = tx.send(DaemonMsg::Login(Box::new(ev)));
                }
                for ev in btmp.poll() {
                    let raw = RawEvent {
                        received_unix_ns: timefmt::unix_ns_now(),
                        received_iso8601_utc: timefmt::iso8601_utc(timefmt::unix_ns_now()),
                        transport: "btmp".into(),
                        origin: "btmp".into(),
                        peer: None,
                        payload: serde_json::to_string(&ev).unwrap_or_default(),
                    };
                    let _ = tx.send(DaemonMsg::Raw(Box::new(raw)));
                    let _ = tx.send(DaemonMsg::Login(Box::new(ev)));
                }
                std::thread::sleep(interval);
            }
        })
        .expect("spawn wtmp thread");
}

fn spawn_auditd_thread(cfg: Arc<Config>, tx: Sender<DaemonMsg>) {
    let interval = Duration::from_millis(cfg.poll_interval_ms.max(100));
    let path = cfg.auditd_log_path.clone();
    let replay = cfg.replay_existing;
    std::thread::Builder::new()
        .name("auditd".into())
        .spawn(move || {
            let mut tailer = AuditLogTailer::new(path);
            if !replay {
                tailer.prime_from_end();
            }
            let hostname = nss::hostname();
            loop {
                for ev in tailer.poll(&hostname) {
                    let payload = serde_json::to_string(&ev).unwrap_or_default();
                    let received_ns = timefmt::unix_ns_now();
                    let raw = RawEvent {
                        received_unix_ns: received_ns,
                        received_iso8601_utc: timefmt::iso8601_utc(received_ns),
                        transport: "auditd".into(),
                        origin: "auditd".into(),
                        peer: None,
                        payload: payload.clone(),
                    };
                    let _ = tx.send(DaemonMsg::Raw(Box::new(raw)));
                    let _ = tx.send(DaemonMsg::Command {
                        ev: Box::new(ev),
                        transport: "auditd".into(),
                        peer: None,
                        trusted_uid: None,
                        raw_json: payload,
                        origin: "auditd".into(),
                    });
                }
                std::thread::sleep(interval);
            }
        })
        .expect("spawn auditd thread");
}

fn spawn_retention_thread(cfg: Arc<Config>, tx: Sender<DaemonMsg>) {
    let interval = Duration::from_secs(cfg.retention_check_secs.max(60));
    let retention = cfg.retention_days;
    if retention == 0 {
        return; // keep everything
    }
    let tx = tx.clone();
    std::thread::Builder::new()
        .name("retention".into())
        .spawn(move || loop {
            std::thread::sleep(interval);
            let _ = tx.send(DaemonMsg::Retention);
        })
        .expect("spawn retention thread");
}

fn set_mode(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

fn chown_socket(cfg: &Config) {
    let _ = &cfg;
    #[cfg(target_os = "linux")]
    {
        if let Some(group) = &cfg.socket_group {
            // chown root:<group>
            let cgroup = match std::ffi::CString::new(group.as_str()) {
                Ok(c) => c,
                Err(_) => return,
            };
            unsafe {
                let grp = libc::getgrnam(cgroup.as_ptr());
                if !grp.is_null() {
                    let gid = (*grp).gr_gid;
                    let cpath = match std::ffi::CString::new(
                        cfg.socket_path.to_string_lossy().as_bytes(),
                    ) {
                        Ok(c) => c,
                        Err(_) => return,
                    };
                    libc::chown(cpath.as_ptr(), 0, gid as libc::gid_t);
                }
            }
        }
    }
}

fn log_line(msg: &str) {
    let ts = timefmt::iso8601_utc(timefmt::unix_ns_now());
    eprintln!("{ts} usagewatch: {msg}");
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}
