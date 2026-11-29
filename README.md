# usagewatch

A **Linux x86_64** app (Rust) that runs as a **systemd service** and records, in
detail, *complete* usage of a server, durably stored for later retrieval:

- **Every login** — user, uid, tty, **source IP**, source host, port, session,
  timestamps, login method; **logout** + session duration; **failed logins**
  (btmp); boot/shutdown. Source: kernel-generated `wtmp` / `btmp` / `utmp`.
- **Every shell command** — **date/time stamp** (UTC + local + unix-ns +
  duration), **user** (real + effective + sudo-origin), **tty**, **session id**,
  shell + version, pid/ppid, hostname, **working directory**, **raw command**,
  **exit code**, **source login IP** (and port), remote flag, machine/boot id, …

Two **complementary** capture layers (so nothing is missed and **not be bypassed
by users manipulating environment variables**):

1. **Non-bypassable kernel layer** — Linux **`auditd`** `execve`/`execveat`
   syscall auditing. *Every* executed command is recorded at the kernel boundary
   with **kernel-verified** real/effective uid, **login uid (`auid`)**, session,
   tty, real `exe`, `cwd`, full `argv`, regardless of shell, `HISTCONTROL`,
   `PROMPT_COMMAND`, `env -i`, `bash --noprofile`, `sh`, etc. A normal user
   cannot disable it. Rules in `packaging/audit/usagewatch.rules`.
2. **Rich-context shell layer** — `/etc/profile.d` hooks for **bash**, **zsh**,
   **POSIX sh** that add exit code, duration, local time, exact raw line, session
   id, … via `usagewatch emit-command`. Augmentation only; it can never *hide*
   anything from layer 1. **Not bypassed by env manipulation because layer 1
   always fires.** (A user *can* remove their own hook, but then layer 1 still
   records them.)

**Reliable + stable**: single-writer **SQLite (WAL + `synchronous=FULL`)** +
append-only verbatim **JSONL** archive + `fsync`; **transactions**; **idempotent
deterministic `event_id`** (`INSERT OR IGNORE`, safe replay); **spool fallback**
(if daemon briefly down, `emit` writes spool; daemon drains); **raw event**
preservation; **replay existing `wtmp`/`btmp`/audit on start**; **rotation +
truncation handling**; **retention**; systemd `Restart=always` + hardening;
permissions `0700`/`0600`; **kernel `SO_PEERCRED`** to record/verify sender.

Targets **RHEL 9** and **Ubuntu 24.04**, **x86_64**.

---

## Build

```bash
# toolchain
rustup target add x86_64-unknown-linux-gnu
sudo dnf -y install gcc make sqlite-devel audit          # RHEL 9
# OR sudo apt-get -y install build-essential pkg-config libsqlite3-dev auditd   # Ubuntu 24.04

cargo build --release --target x86_64-unknown-linux-gnu
# binary: target/x86_64-unknown-linux-gnu/release/usagewatch
```

SQLite is bundled (`rusqlite` `bundled`), so no external sqlite needed to build.

## Install (RHEL 9 / Ubuntu 24.04)

```bash
sudo ./packaging/install.sh          # builds, installs binary+hooks+unit+audit rules, enables service
```

or manually:

```bash
sudo install -Dm0755 target/x86_64-unknown-linux-gnu/release/usagewatch /usr/local/bin/usagewatch
sudo groupadd -f usagewatch
sudo usagewatch install              # writes /etc/profile.d, systemd unit, audit rules, dirs
sudo systemctl daemon-reload
sudo systemctl enable --now auditd 2>/dev/null || true
sudo augenrules --load 2>/dev/null || sudo auditctl -R /etc/audit/rules.d/usagewatch.rules
sudo systemctl enable --now usagewatch
# Ubuntu: sudo apt-get install auditd ; ensure /var/log/audit/audit.log
```

Then **start a new login shell** (hooks load via `/etc/profile.d/usagewatch.sh`),
or `. /etc/profile.d/usagewatch.sh`.

```bash
sudo systemctl status usagewatch
sudo usagewatch doctor
```

### RHEL 9 / Ubuntu 24.04 specifics
- Both are systemd + glibc x86_64. `wtmp`/`btmp` at `/var/log/wtmp`,`/var/log/btmp`.
- `auditd`: RHEL has it; Ubuntu `sudo apt-get install auditd`. Log `/var/log/audit/audit.log`.
- **RHEL 9 SELinux**: service is hardened; you may need a small policy to read
  `audit.log` + own `/var/lib/usagewatch`. We ship nothing to disable SELinux;
  check `ausearch -m avc`. (Don't `setenforce 0`.)
- **Ubuntu AppArmor**: unit has no profile; shell hooks are user-side.
- journald is unaffected; `systemctl kill usagewatch` still works; we also write
  our own `/var/log/usagewatch/*`.

## Retrieval

```bash
usagewatch query commands --user alice --since 24h --limit 200
usagewatch query commands --source-ip 203.0.113.7
usagewatch query commands --command-like 'rm -rf' --format jsonl
usagewatch query commands --origin auditd            # kernel-verified only
usagewatch query commands --origin shell_hook         # rich-context only
usagewatch query commands --session-id ... --tty pts/3
usagewatch query logins  --kind failed_login --since 7d
usagewatch query sessions --user alice --since 30d
usagewatch stats
usagewatch query commands ... > out.json
```

`--since/--until` accept ISO-8601 (`2024-05-01T12:34:56Z`) or relative
(`1h`,`24h`,`7d`,`30m`,`now`).

Storage locations (override in `/etc/usagewatch/usagewatch.toml` or env):
- DB: `/var/lib/usagewatch/usagewatch.db` (SQLite, WAL)
- raw JSONL archive: `/var/log/usagewatch/events.jsonl`
- spool: `/var/lib/usagewatch/spool`
- socket: `/run/usagewatch/usagewatch.sock`

### SQL
```sql
sqlite3 /var/lib/usagewatch/usagewatch.db \
 "SELECT timestamp_iso8601_utc,user,source_ip,tty,command,exit_code FROM commands ORDER BY timestamp_unix_ns DESC LIMIT 50;"
```

## CLI
```
usagewatch daemon
usagewatch emit-command ...        # used by hooks; never fails the shell
usagewatch emit-shell-session start|end ...
usagewatch query commands|logins|sessions [filters] [--format json|jsonl]
usagewatch stats
usagewatch install
usagewatch doctor
usagewatch apply-retention
```

## Configuration
`/etc/usagewatch/usagewatch.toml` (all optional) + env `USAGEWATCH_*`. See
`usagewatch install` generated example. Notable: `retention_days` (0=keep
everything), `replay_existing`, `auditd_log_path`, `sqlite_synchronous`,
`fsync_archive`, `socket_group`, `retention_check_secs`.

## Security & privacy
This records **everything users type**, including secrets accidentally typed on
the command line, and every login source IP. Therefore:
- runs as root, **readable only by root / `usagewatch` group**, `0700` dirs,
  `0600` db/archive; socket `0666` + `SO_PEERCRED`; record **kernel-verified**
  `peer_uid`/`trusted_uid`, not just self-reported env.
- **consider encryption-at-rest** + restrict access; **secret scrubbing**
  (redact `PASSWORD=`, `--token`, `AWS_SECRET_ACCESS_KEY`, …) can be layered in
  the `extra`/`command` handling — *not enabled by default because "complete
  usage" is the goal*; treat the DB as sensitive.
- two hard properties kept: it never blocks/interferes with users, and it can't
  be silently bypassed by a non-root user.

See `DESIGN.md` for architecture, data model, reliability, and rationale.

## License
MIT OR Apache-2.0.
