//! histd — Linux x86_64 usage-auditing service.
//!
//! Runs as a systemd service; records every login (source IP, tty, timestamps)
//! and every shell command (timestamp, user, tty, session, source IP, pwd, exit
//! code, duration, …) into durable, queryable storage. Commands are captured
//! non-bypassably at the kernel level (auditd) AND augmented by shell hooks.
//!
//! Retrieval: `histd query commands|logins|sessions …`, `histd stats`.

#![allow(dead_code)]

use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod auditd;
mod config;
mod daemon;
mod emit;
mod event;
mod install;
mod nss;
mod query;
mod spool;
mod storage;
mod table;
mod timefmt;
mod transport;
mod wtmp;

use config::Config;
use emit::EmitArgs;
use query::Filter;

#[derive(Parser)]
#[command(name = "histd", version, about, long_about = None)]
struct Cli {
    /// Path to config file (TOML). Default /etc/histd/histd.toml
    #[arg(long, global = true, env = "HISTD_CONFIG", default_value = config::DEFAULT_CONFIG)]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the service in the foreground (systemd manages this).
    Daemon,

    /// (called by shell hooks) record one shell command.
    EmitCommand {
        #[arg(long, allow_hyphen_values = true)]
        command: String,
        #[arg(long)]
        exit_code: Option<i32>,
        #[arg(long = "start-ns", alias = "start_unix_ns")]
        start_unix_ns: Option<i64>,
        #[arg(long = "end-ns", alias = "end_unix_ns")]
        end_unix_ns: Option<i64>,
        #[arg(long = "timestamp-local", alias = "timestamp_iso8601_local")]
        timestamp_iso8601_local: Option<String>,
        #[arg(long = "timestamp-local-tz", alias = "timestamp_local_tz")]
        timestamp_local_tz: Option<String>,
        #[arg(long, default_value = "unknown")]
        shell: String,
        #[arg(long = "shell-version", alias = "shell_version")]
        shell_version: Option<String>,
        #[arg(long = "session-id", alias = "session_id", default_value = "")]
        session_id: String,
        #[arg(long)]
        tty: Option<String>,
        #[arg(long = "shell-pid", alias = "shell_session_pid")]
        shell_session_pid: Option<u32>,
        #[arg(long, default_value = "")]
        pwd: String,
        #[arg(long = "command-seq", alias = "command_seq")]
        command_seq: Option<u64>,
        #[arg(long = "extra-json", alias = "extra")]
        extra_json: Option<String>,
        #[arg(long, default_value = config::DEFAULT_SOCKET)]
        socket: String,
        #[arg(
            long = "spool-dir",
            alias = "spool_dir",
            default_value = "/var/lib/histd/spool"
        )]
        spool_dir: String,
    },

    /// (called by shell hooks) record shell session start/end.
    EmitShellSession {
        /// `start` or `end`
        phase: String,
        #[arg(long, default_value = "unknown")]
        shell: String,
        #[arg(long = "shell-version", alias = "shell_version")]
        shell_version: Option<String>,
        #[arg(long = "session-id", alias = "session_id", default_value = "")]
        session_id: String,
        #[arg(long)]
        tty: Option<String>,
        #[arg(long = "shell-pid", alias = "shell_pid")]
        shell_pid: Option<u32>,
        #[arg(long, default_value = "")]
        pwd: String,
        #[arg(long, default_value = config::DEFAULT_SOCKET)]
        socket: String,
        #[arg(
            long = "spool-dir",
            alias = "spool_dir",
            default_value = "/var/lib/histd/spool"
        )]
        spool_dir: String,
        #[arg(long = "command-count", alias = "command_count")]
        command_count: Option<u64>,
    },

    /// Retrieve stored history.
    Query {
        /// `commands` | `logins` | `sessions`
        kind: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        uid: Option<u32>,
        /// ISO-8601, or relative like `1h`, `24h`, `7d`, `30m`, `now`.
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long = "source-ip", alias = "source_ip")]
        source_ip: Option<String>,
        #[arg(long = "login-ip", alias = "login_ip")]
        login_ip: Option<String>,
        #[arg(long)]
        tty: Option<String>,
        #[arg(long = "session-id", alias = "session_id")]
        session_id: Option<String>,
        #[arg(long)]
        shell: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long = "pwd-like", alias = "pwd_like")]
        pwd_like: Option<String>,
        #[arg(long = "command-like", alias = "command_like")]
        command_like: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        kind_filter: Option<String>,
        #[arg(long = "exit-code", alias = "exit_code")]
        exit_code: Option<i32>,
        #[arg(long, default_value_t = 1000)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
        /// Output format: `json` (default) | `jsonl` | `table`.
        #[arg(long, default_value = "json")]
        format: String,
        /// Shorthand for `--format table`. Render `ls -l`-style aligned table.
        #[arg(long, alias = "ls", alias = "table-format", default_value_t = false)]
        table: bool,
        /// Comma-separated columns for `--format table` (default: kind-appropriate).
        #[arg(long)]
        columns: Option<String>,
    },

    /// Aggregate statistics.
    Stats,

    /// Install shell hooks + systemd unit + auditd rules + dirs.
    Install {
        #[arg(long, default_value = "/usr/local/bin")]
        bin_prefix: String,
        #[arg(long, default_value = "/etc")]
        sysconfdir: String,
        #[arg(long, default_value = "/var")]
        localstatedir: String,
    },

    /// Self-check: socket, db, auditd, wtmp, permissions.
    Doctor,

    /// Run retention now (delete older than retention_days).
    ApplyRetention,
}

fn main() {
    let cli = Cli::parse();
    let cfg = Config::load(&cli.config);

    let code = match cli.command {
        Commands::Daemon => match daemon::run(cfg) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("daemon error: {e}");
                1
            }
        },

        Commands::EmitCommand {
            command,
            exit_code,
            start_unix_ns,
            end_unix_ns,
            timestamp_iso8601_local,
            timestamp_local_tz,
            shell,
            shell_version,
            session_id,
            tty,
            shell_session_pid,
            pwd,
            command_seq,
            extra_json,
            socket,
            spool_dir,
        } => {
            let args = EmitArgs {
                command,
                exit_code,
                start_unix_ns,
                end_unix_ns,
                timestamp_iso8601_local,
                timestamp_local_tz,
                shell,
                shell_version,
                session_id,
                tty,
                shell_session_pid,
                pwd,
                command_seq,
                extra_json,
                socket_path: socket,
                spool_dir,
            };
            let _ = emit::emit_command(&args);
            0 // never fail the user's shell
        }

        Commands::EmitShellSession {
            phase,
            shell,
            shell_version,
            session_id,
            tty,
            shell_pid,
            pwd,
            socket,
            spool_dir,
            command_count,
        } => {
            emit_shell_session(
                &phase,
                &shell,
                shell_version,
                &session_id,
                tty,
                shell_pid,
                &pwd,
                &socket,
                &spool_dir,
                command_count,
            );
            0
        }

        Commands::Query {
            kind,
            user,
            uid,
            since,
            until,
            source_ip,
            login_ip,
            tty,
            session_id,
            shell,
            hostname,
            pwd_like,
            command_like,
            origin,
            kind_filter,
            exit_code,
            limit,
            offset,
            format,
            table,
            columns,
        } => {
            let effective_format = if table { "table".to_string() } else { format };
            let columns_vec: Option<Vec<String>> = columns.map(|c| {
                c.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            let filter = Filter {
                user,
                uid,
                since_unix_ns: since.as_deref().and_then(parse_when),
                until_unix_ns: until.as_deref().and_then(parse_when),
                source_ip,
                login_ip,
                tty,
                session_id,
                shell,
                hostname,
                pwd_like,
                command_like,
                origin,
                kind: kind_filter,
                exit_code,
                limit: Some(limit),
                offset: Some(offset),
            };
            match query_command(
                &cfg,
                &kind,
                &filter,
                &effective_format,
                columns_vec.as_deref(),
            ) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("query error: {e}");
                    1
                }
            }
        }

        Commands::Stats => {
            match open_storage(&cfg).and_then(|s| query::stats(&s).map_err(io_err)) {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                    0
                }
                Err(e) => {
                    eprintln!("stats error: {e}");
                    1
                }
            }
        }

        Commands::Install {
            bin_prefix,
            sysconfdir,
            localstatedir,
        } => {
            let opts = install::InstallOpts {
                bin_prefix,
                sysconfdir,
                localstatedir,
                ..Default::default()
            };
            match install::install(&opts) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("install error: {e}");
                    1
                }
            }
        }

        Commands::Doctor => {
            doctor(&cfg);
            0
        }

        Commands::ApplyRetention => {
            if cfg.retention_days == 0 {
                println!("retention_days=0 (keep everything); nothing to do");
                0
            } else {
                match open_storage(&cfg) {
                    Ok(mut s) => {
                        let cutoff = timefmt::unix_ns_now()
                            - cfg.retention_days as i64 * 86_400 * 1_000_000_000;
                        match s.apply_retention(cutoff) {
                            Ok(n) => {
                                println!("removed {n} rows");
                                s.optimize();
                                0
                            }
                            Err(e) => {
                                eprintln!("{e}");
                                1
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                }
            }
        }
    };

    std::process::exit(code);
}

fn query_command(
    cfg: &Config,
    kind: &str,
    filter: &Filter,
    format: &str,
    columns: Option<&[String]>,
) -> std::io::Result<()> {
    let s = open_storage(cfg)?;
    let rows = match kind {
        "commands" | "command" => query::query_commands(&s, filter).map_err(io_err)?,
        "logins" | "login" => query::query_logins(&s, filter).map_err(io_err)?,
        "sessions" | "session" => query::query_sessions(&s, filter).map_err(io_err)?,
        other => {
            eprintln!("unknown kind '{other}' (commands|logins|sessions)");
            return Ok(());
        }
    };
    match format {
        "jsonl" => {
            for r in &rows {
                println!("{}", serde_json::to_string(r).unwrap());
            }
        }
        "table" | "ls" | "table-format" => {
            print!("{}", table::render(kind, &rows, columns));
        }
        _ => {
            println!("{}", serde_json::to_string_pretty(&rows).unwrap());
        }
    }
    Ok(())
}

fn open_storage(cfg: &Config) -> std::io::Result<storage::Storage> {
    storage::Storage::open(
        &cfg.db_path,
        Some(&cfg.jsonl_archive),
        cfg.fsync_archive,
        &cfg.sqlite_synchronous,
    )
    .map_err(io_err)
}

fn io_err(e: rusqlite::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, e.to_string())
}

fn emit_shell_session(
    phase: &str,
    shell: &str,
    shell_version: Option<String>,
    session_id: &str,
    tty: Option<String>,
    shell_pid: Option<u32>,
    pwd: &str,
    socket: &str,
    spool_dir: &str,
    command_count: Option<u64>,
) {
    let kind = if phase == "start" {
        "shell_session_start"
    } else {
        "shell_session_end"
    };
    let uid = nss::real_uid();
    let user = nss::username_for_uid(uid)
        .unwrap_or_else(|| std::env::var("USER").unwrap_or_else(|_| uid.to_string()));
    let now = timefmt::unix_ns_now();

    let ssh_connection = std::env::var("SSH_CONNECTION").ok();
    let mut source_ip = None;
    let mut login_ip = None;
    if let Some(sc) = &ssh_connection {
        if let Some((cip, _cport, _sip, _sport)) = nss::parse_ssh_connection(sc) {
            source_ip = Some(cip.clone());
            login_ip = Some(cip);
        }
    }
    let remote = ssh_connection.is_some();

    let ev = event::ShellSessionEvent {
        v: event::SCHEMA_VERSION,
        event_id: uuid::Uuid::new_v4().to_string(),
        kind: kind.to_string(),
        timestamp_unix_ns: now,
        timestamp_iso8601_utc: timefmt::iso8601_utc(now),
        user,
        uid,
        tty,
        session_id: if session_id.is_empty() {
            format!("sh-{}", shell_pid.unwrap_or(0))
        } else {
            session_id.to_string()
        },
        shell_session_pid: shell_pid,
        shell: shell.to_string(),
        shell_version,
        pwd: pwd.to_string(),
        hostname: nss::hostname(),
        source_ip,
        login_ip,
        remote,
        command_count,
        extra: serde_json::json!({}),
    };
    let payload = match serde_json::to_string(&ev) {
        Ok(s) => s,
        Err(_) => return,
    };
    let sock = std::path::Path::new(socket);
    if transport::send_to_socket(sock, payload.as_bytes()).unwrap_or(false) {
        return;
    }
    let _ = spool::append_line(
        std::path::Path::new(spool_dir),
        uid,
        shell_pid.unwrap_or(0),
        &payload,
    );
}

/// Parse `--since`/`--until`: ISO-8601, `now`, or relative `<n><s|m|h|d|w>`.
fn parse_when(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s == "now" {
        return Some(timefmt::unix_ns_now());
    }
    // relative duration suffix
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let mult_ns: i64 = match unit {
        "s" => 1_000_000_000,
        "m" => 60 * 1_000_000_000,
        "h" => 3_600 * 1_000_000_000,
        "d" => 86_400 * 1_000_000_000,
        "w" => 7 * 86_400 * 1_000_000_000,
        _ => 0,
    };
    if mult_ns != 0 {
        if let Ok(n) = num.parse::<i64>() {
            return Some(timefmt::unix_ns_now() - n * mult_ns);
        }
    }
    timefmt::parse_iso8601_to_unix_ns(s)
}

fn doctor(cfg: &Config) {
    println!("histd doctor");
    println!("  socket      : {}", cfg.socket_path.display());
    println!("  db          : {}", cfg.db_path.display());
    println!("  jsonl       : {}", cfg.jsonl_archive.display());
    println!("  spool       : {}", cfg.spool_dir.display());
    println!(
        "  wtmp        : {} (exists={})",
        cfg.wtmp_path.display(),
        cfg.wtmp_path.exists()
    );
    println!(
        "  btmp        : {} (exists={})",
        cfg.btmp_path.display(),
        cfg.btmp_path.exists()
    );
    println!(
        "  utmp        : {} (exists={})",
        cfg.utmp_path.display(),
        cfg.utmp_path.exists()
    );
    println!(
        "  auditd      : enabled={} log={} (exists={})",
        cfg.auditd_enabled,
        cfg.auditd_log_path.display(),
        cfg.auditd_log_path.exists()
    );
    println!("  retention   : {} days (0=keep all)", cfg.retention_days);

    match open_storage(cfg) {
        Ok(s) => {
            let count: i64 = s
                .conn()
                .query_row("SELECT COUNT(*) FROM commands", [], |r| r.get(0))
                .unwrap_or(-1);
            println!("  db OK, commands={count}");
        }
        Err(e) => println!("  db ERROR: {e}"),
    }
    if cfg.socket_path.exists() {
        println!("  socket file present");
    } else {
        println!("  socket file NOT present (daemon not running?)");
    }
    // audit rules check
    if let Ok(out) = std::process::Command::new("auditctl").arg("-l").output() {
        let txt = String::from_utf8_lossy(&out.stdout);
        println!(
            "  auditctl rules mentioning histd: {}",
            txt.lines().filter(|l| l.contains("histd")).count()
        );
    } else {
        println!("  auditctl not available");
    }
    println!("  uid={} hostname={}", nss::real_uid(), nss::hostname());
}
