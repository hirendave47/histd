# usagewatch — Design

## Goals
1. **Complete** usage capture on RHEL 9 + Ubuntu 24.04 (x86_64): every login +
   source IP + timestamps; every shell command + timestamp + user + session +
   source IP + pwd + exit code + duration + detail.
2. **Not bypassable** by a non-root user (no env-var trickery).
3. **Reliable + stable**: no loss, durable, crash-safe, idempotent, recoverable.
4. Runs unattended as a **systemd service**; quiet; never disrupts users.

## Why two capture layers
Shell history files (`~/.bash_history`) are unreliable (written on clean exit,
optional timestamps, `HISTCONTROL`, can be edited/truncated, per-user readable)
and **hookable** (`PROMPT_COMMAND`, `DEBUG`, `set +H`, `env -i`, `--noprofile`,
alternate shells). So:

### Layer 1 — kernel `auditd` (primary, non-bypassable)
`auditd` + rules `-a always,exit -S execve -S execveat -k usagewatch_exec`
(b64+b32). We tail `/var/log/audit/audit.log`, reassemble event groups by
`serial`, emit `CommandEvent{origin=auditd}`. Captures, **kernel-verified**:
`uid`,`euid`,`auid`(login uid),`gid`,`egid`,`pid`,`ppid`,`tty`,`ses`,`comm`,
`exe`,`cwd`,`argv`,`success`,`key`. `auid` = *who actually logged in*, surviving
`sudo`/`su`. We then **correlate** `ses`/`tty` → `sessions` to attach **source
IP**. A non-root user can't hide execs; can't spoof `exe`/`auid`. 
(`auditd` itself must run; we `Wants=auditd`.)

> Note: `execve` argv is *passed by userspace*, so a determined user can lie in
> `argv[0]`, but the **binary `exe`, real uid, auid, cwd cannot be spoofed**;
> `PROCTITLE`/`COMM` cross-check. `execveat`, `bash -c`, scripts, `sudo`, `su`,
> non-interactive all produce `execve`. (Root can do anything; out of scope.)

### Layer 2 — shell hooks (augmentation, rich context)
- bash: `PROMPT_COMMAND` + read `history 1`, `$?`, `$EPOCHREALTIME`, chain
  existing `PROMPT_COMMAND`, preserve `$?`, dedupe empty-enter, don't break
  user config. 
- zsh: native `preexec`/`precmd` + `add-zsh-hook`, `zmodload zsh/datetime`.
- POSIX sh: session-only (no per-command hook); commands still via auditd.
Installed system-wide via `/etc/profile.d/usagewatch.sh` (+bashrc notes); safe
no-op if binary missing; `USAGEWATCH_NO_HOOK=1` opt-out (auditd still records).
Hooks **send to daemon; never block user; never exit nonzero; `2>/dev/null||true`.**

### Sending
`usagewatch emit-command` runs as the user. It builds `CommandEvent`
(uid via `getuid`, username via **NSS `getpwuid_r`**, `SUDO_*`, `SSH_*`, hostname,
machine-id, boot-id, os-release, kernel, tty, session, shell, …). 
Transport: **Unix stream socket** `/run/usagewatch/usagewatch.sock`,
**length-prefixed JSON**, server replies 1-byte ack; daemon reads **`SO_PEERCRED`**
(`SOL_SOCKET`/`SO_PEERCRED`) → `peer_uid`/`peer_gid`/`peer_pid`, stores
**`trusted_uid`** alongside self-reported. Socket `0666`; sender authenticated by `SO_PEERCRED`.
**Spool fallback**: if socket send fails, append JSON line to
`/var/lib/usagewatch/spool/<uid>.<pid>.jsonl` (O_APPEND, atomic line, `1777`
sticky dir); daemon **claims via atomic `rename`→`*.working`, processes,
removes, recovers orphans**; + `replay_existing`. 

## Login / session capture
`wtmp` parser (glibc `struct utmp`, **x86_64 LE, 384-byte records**; offsets
documented in `src/wtmp.rs`). `USER_PROCESS`(7)→login, `DEAD_PROCESS`(8)→logout,
`BOOT_TIME`(2)/`RUN_LVL`→boot/shutdown; pair login↔logout (tty+pid) →
`sessions` + duration. `ut_host` + `ut_addr_v6` (IPv4/IPv6, IPv4-mapped) →
**source IP**; `ut_pid`,`ut_session`. `btmp` → **failed_login**. Watches append-
only files with **rotation + truncation + inode** handling + partial-line carry.
**replay existing on start** (idempotent). `source_ip` also from shell `SSH_*`
and **audit correlation**.

(Documented extension: also ingest `systemd-journald` sshd/PAM records; `wtmp`
+ `auditd` already cover RHEL9/Ubuntu24.)

## Storage
SQLite (`rusqlite`, **bundled**), one DB. **WAL**, **`synchronous=FULL`**,
`foreign_keys`, transactions. Tables: `commands`, `logins`, `sessions`,
`shell_sessions`, `raw_events`, `meta`. `commands` has ~50 columns + `raw_json` +
`extra_json`. **Deterministic `event_id` + UNIQUE + `INSERT OR IGNORE`** =
idempotent. **`raw_events`** + append-only **`events.jsonl` + `fsync`**.
Permissions `0700` dirs / `0600` files. **Single-writer thread** (mpsc);
producers separate threads. **Retention** (`retention_days`, default 0=forever);
`PRAGMA optimize` + `wal_checkpoint` on shutdown. **Recovery**: replay
wtmp/btmp/audit + spool + JSONL.

## Concurrency / stability
- systemd `Type=simple`, `Restart=always`, `RestartSec=1`, no start limit; hardening.
- No panic-path in hot loop (`let _=` on sends; errors logged). 
- Hooks never fail user shell.
- Lock-free producers; SQLite single connection on writer thread.

## Data model (key fields)
`commands`: event_id, schema_version, origin(auditd|shell_hook), transport,
received_unix_ns, timestamp_unix_ns, timestamp_start_unix_ns, timestamp_iso8601_utc,
timestamp_iso8601_local, timestamp_local_tz, duration_ms, user, uid, gid,
effective_uid, effective_gid, effective_username, real_username, sudo_user,
sudo_uid, sudo_gid, original_user, login_user, peer_pid/uid/gid, trusted_uid,
tty, session_id, shell_session_pid, shell, shell_version, pid, ppid, hostname,
pwd, command, command_seq, exit_code, source_ip, source_port, source_hostname,
login_ip, ssh_connection, ssh_tty, ssh_original_command, remote, term,
term_program, tmux, screen, machine_id, boot_id, os_release, kernel_release,
extra_json, raw_json.

`logins`: kind(login|logout|failed_login|boot|shutdown), timestamp*, user, uid,
tty, source_ip, source_port, source_hostname, session_pid, kernel_session,
login/logout_ts, duration_secs, method(ssh|tty|console|remote), hostname, origin,
raw_json. `sessions` adds duration + source.

## Security hardening notes
- Kernel truth over env; `SO_PEERCRED`.
- Root-only storage; restrictive perms; `SOCK_GROUP`.
- systemd sandbox; `NoNewPrivileges`, `ProtectSystem`, `MemoryDenyWriteExecute`, …
- **RHEL9 SELinux / Ubuntu AppArmor** compatibility notes in README; don't
  disable them.
- Never silently bypassed by non-root. Two hard lines honored (no hiding).

## Platform specifics (RHEL9 / Ubuntu24, x86_64)
- glibc `struct utmp` 384B; `ut_addr_v6`; `auditd` available; systemd.
- `wtmp`/`btmp`,`utmp`,`audit.log` paths configurable.
- Rust `libc` `getpwuid_r`/`getpwnam_r`/`getgrnam`/`SO_PEERCRED`.

## Build/test
`cargo build --release --target x86_64-unknown-linux-gnu`; `cargo test`.
Unit tests: time/civil, ISO parse, utmp build/parse + IPv4/IPv6 + method,
auditd line parse + reassemble + proctitle-hex + quoted-hex edge, spool
claim/finish, NSS, SSH parse. `Dockerfile`, `packaging/install.sh`.

## Assumptions made (per request)
x86_64 LE glibc; systemd; auditd present (we install+want it); root service;
kernel ≥5.x; `wtmp`/`btmp`+audit logging on; local Unix socket; "complete usage"
=> default keep everything + also record raw; not root-adversary-proof.
