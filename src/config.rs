//! Configuration. Sensible defaults for RHEL 9 + Ubuntu 24.04; everything
//! overridable via a TOML file (`/etc/usagewatch/usagewatch.toml`) and/or env.

use std::path::PathBuf;

pub const DEFAULT_DATA_DIR: &str = "/var/lib/usagewatch";
pub const DEFAULT_LOG_DIR: &str = "/var/log/usagewatch";
pub const DEFAULT_SOCKET: &str = "/run/usagewatch/usagewatch.sock";
pub const DEFAULT_CONFIG: &str = "/etc/usagewatch/usagewatch.toml";

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub log_dir: PathBuf,
    pub socket_path: PathBuf,
    pub db_path: PathBuf,
    pub jsonl_archive: PathBuf,
    pub spool_dir: PathBuf,

    /// wtmp / btmp / utmp sources.
    pub wtmp_path: PathBuf,
    pub btmp_path: PathBuf,
    pub utmp_path: PathBuf,

    /// auditd source.
    pub auditd_enabled: bool,
    pub auditd_log_path: PathBuf,

    /// Replay existing wtmp/btmp/audit from the start, or skip history?
    pub replay_existing: bool,

    /// Seconds between polls for wtmp/btmp/audit/spool.
    pub poll_interval_ms: u64,

    /// 0 = keep everything forever (default: complete usage). Else days.
    pub retention_days: u64,
    pub retention_check_secs: u64,

    /// fsync the JSONL archive after each event.
    pub fsync_archive: bool,
    /// SQLite synchronous mode: `FULL` (default, safest) | `NORMAL`.
    pub sqlite_synchronous: String,
    /// VACUUM / incremental optimize on shutdown.
    pub optimize_on_shutdown: bool,

    /// socket group to chown (e.g. `usagewatch`). None => leave root.
    pub socket_group: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        let data_dir = PathBuf::from(DEFAULT_DATA_DIR);
        let log_dir = PathBuf::from(DEFAULT_LOG_DIR);
        Config {
            spool_dir: data_dir.join("spool"),
            db_path: data_dir.join("usagewatch.db"),
            jsonl_archive: log_dir.join("events.jsonl"),
            socket_path: PathBuf::from(DEFAULT_SOCKET),
            data_dir,
            log_dir,
            wtmp_path: PathBuf::from("/var/log/wtmp"),
            btmp_path: PathBuf::from("/var/log/btmp"),
            utmp_path: PathBuf::from("/run/utmp"),
            auditd_enabled: true,
            auditd_log_path: PathBuf::from("/var/log/audit/audit.log"),
            replay_existing: true,
            poll_interval_ms: 250,
            retention_days: 0,
            retention_check_secs: 3600,
            fsync_archive: true,
            sqlite_synchronous: "FULL".to_string(),
            optimize_on_shutdown: true,
            socket_group: Some("usagewatch".to_string()),
        }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> Config {
        let mut cfg = Config::default();
        if let Ok(text) = std::fs::read_to_string(path) {
            cfg.apply_toml(&text);
        }
        cfg.apply_env();
        // recompute derived paths if data_dir/log_dir were overridden without explicit paths
        cfg
    }

    fn apply_toml(&mut self, text: &str) {
        // Minimal, dependency-free TOML-ish reader for the keys we support.
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'');
            match k {
                "data_dir" => self.data_dir = PathBuf::from(v),
                "log_dir" => self.log_dir = PathBuf::from(v),
                "socket_path" => self.socket_path = PathBuf::from(v),
                "db_path" => self.db_path = PathBuf::from(v),
                "jsonl_archive" => self.jsonl_archive = PathBuf::from(v),
                "spool_dir" => self.spool_dir = PathBuf::from(v),
                "wtmp_path" => self.wtmp_path = PathBuf::from(v),
                "btmp_path" => self.btmp_path = PathBuf::from(v),
                "utmp_path" => self.utmp_path = PathBuf::from(v),
                "auditd_enabled" => self.auditd_enabled = parse_bool(v, self.auditd_enabled),
                "auditd_log_path" => self.auditd_log_path = PathBuf::from(v),
                "replay_existing" => self.replay_existing = parse_bool(v, self.replay_existing),
                "poll_interval_ms" => {
                    self.poll_interval_ms = v.parse().unwrap_or(self.poll_interval_ms)
                }
                "retention_days" => self.retention_days = v.parse().unwrap_or(self.retention_days),
                "retention_check_secs" => {
                    self.retention_check_secs = v.parse().unwrap_or(self.retention_check_secs)
                }
                "fsync_archive" => self.fsync_archive = parse_bool(v, self.fsync_archive),
                "sqlite_synchronous" => self.sqlite_synchronous = v.to_uppercase(),
                "optimize_on_shutdown" => {
                    self.optimize_on_shutdown = parse_bool(v, self.optimize_on_shutdown)
                }
                "socket_group" => {
                    self.socket_group = if v.is_empty() || v == "none" {
                        None
                    } else {
                        Some(v.to_string())
                    }
                }
                _ => {}
            }
        }
    }

    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("USAGEWATCH_DATA_DIR") {
            self.data_dir = PathBuf::from(v);
            self.db_path = self.data_dir.join("usagewatch.db");
            self.spool_dir = self.data_dir.join("spool");
        }
        if let Ok(v) = std::env::var("USAGEWATCH_LOG_DIR") {
            self.log_dir = PathBuf::from(&v);
            self.jsonl_archive = self.log_dir.join("events.jsonl");
        }
        if let Ok(v) = std::env::var("USAGEWATCH_SOCKET") {
            self.socket_path = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("USAGEWATCH_RETENTION_DAYS") {
            if let Ok(d) = v.parse() {
                self.retention_days = d;
            }
        }
        if let Ok(v) = std::env::var("USAGEWATCH_AUDITD_LOG") {
            self.auditd_log_path = PathBuf::from(v);
        }
    }
}

fn parse_bool(v: &str, default: bool) -> bool {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}
