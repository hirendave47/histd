# histd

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
   cannot disable it. Rules in `packaging/audit/histd.rules`.
2. **Rich-context shell layer** — `/etc/profile.d` hooks for **bash**, **zsh**,
   **POSIX sh** that add exit code, duration, local time, exact raw line, session
   id, … via `histd emit-command`. Augmentation only; it can never *hide*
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
# binary: target/x86_64-unknown-linux-gnu/release/histd
```

SQLite is bundled (`rusqlite` `bundled`), so no external sqlite needed to build.

## Install (RHEL 9 / Ubuntu 24.04)

```bash
sudo ./packaging/install.sh          # builds, installs binary+hooks+unit+audit rules, enables service
```

or manually:

```bash
sudo install -Dm0755 target/x86_64-unknown-linux-gnu/release/histd /usr/local/bin/histd
sudo groupadd -f histd
sudo histd install              # writes /etc/profile.d, systemd unit, audit rules, dirs
sudo systemctl daemon-reload
sudo systemctl enable --now auditd 2>/dev/null || true
sudo augenrules --load 2>/dev/null || sudo auditctl -R /etc/audit/rules.d/histd.rules
sudo systemctl enable --now histd
# Ubuntu: sudo apt-get install auditd ; ensure /var/log/audit/audit.log
```

Then **start a new login shell** (hooks load via `/etc/profile.d/histd.sh`),
or `. /etc/profile.d/histd.sh`.

```bash
sudo systemctl status histd
sudo histd doctor
```

### RHEL 9 / Ubuntu 24.04 specifics
- Both are systemd + glibc x86_64. `wtmp`/`btmp` at `/var/log/wtmp`,`/var/log/btmp`.
- `auditd`: RHEL has it; Ubuntu `sudo apt-get install auditd`. Log `/var/log/audit/audit.log`.
- **RHEL 9 SELinux**: service is hardened; you may need a small policy to read
  `audit.log` + own `/var/lib/histd`. We ship nothing to disable SELinux;
  check `ausearch -m avc`. (Don't `setenforce 0`.)
- **Ubuntu AppArmor**: unit has no profile; shell hooks are user-side.
- journald is unaffected; `systemctl kill histd` still works; we also write
  our own `/var/log/histd/*`.

## Retrieval

```bash
histd query commands --user alice --since 24h --limit 200
histd query commands --source-ip 203.0.113.7
histd query commands --command-like 'rm -rf' --format jsonl
histd query commands --origin auditd            # kernel-verified only
histd query commands --origin shell_hook         # rich-context only
histd query commands --session-id ... --tty pts/3
histd query logins  --kind failed_login --since 7d
histd query sessions --user alice --since 30d
histd stats
histd query commands ... > out.json
```

### Table output (like `ls -l`)

Render any `histd query commands|logins|sessions` result as an **`ls -l`-style
aligned table**: a header row + dashed separator, columns padded to width,
numeric columns **right-aligned**, and `command`/name in the **last** column.

**Params** (all optional; combine freely with the normal filters like
`--user`, `--since`, `--source-ip`, `--origin`, `--limit`, …):

| param | effect |
|-------|--------|
| `--format table` | output format `table`. `--format` = `json` (default) \| `jsonl` \| `table` |
| `--table` | **shorthand** for `--format table`. aliases: `--ls`, `--table-format` |
| `--columns a,b,c` | comma-separated columns (any stored field); default = kind-appropriate set below |

```bash
# command history as a table
histd query commands --format table
histd query commands --table                                 # shorthand
histd query commands --table --user alice --since 24h        # combine with filters
histd query commands --table --command-like 'rm -rf'
histd query commands --table --source-ip 203.0.113.7
histd query commands --table --origin auditd                 # kernel-verified only

# custom columns
histd query commands --table --columns user,tty,source_ip,command,exit_code
histd query commands --format table --columns timestamp_iso8601_utc,user,command,exit_code

# logins + sessions tables
histd query logins   --format table
histd query logins   --table --kind failed_login --since 7d
histd query sessions --format table --user alice
```

**Default columns**

- `commands`: `TIMESTAMP USER TTY SRC_IP CWD EXIT ORIGIN SHELL COMMAND`
- `logins`: `TIMESTAMP KIND USER TTY SRC_IP METHOD DURATION ORIGIN`
- `sessions`: `LOGIN LOGOUT USER TTY SRC_IP DURATION METHOD`
  (unix-ns timestamps rendered as ISO-8601 UTC)

**`--columns` keys** are the stored field names, e.g. `timestamp_iso8601_utc`,
`timestamp_iso8601_local`, `timestamp_unix_ns`, `user`, `uid`, `tty`,
`session_id`, `shell`, `shell_version`, `pwd`, `command`, `command_seq`,
`exit_code`, `duration_ms`, `source_ip`, `source_port`, `source_hostname`,
`login_ip`, `ssh_connection`, `remote`, `origin`, `hostname`, `pid`, `ppid`,
`machine_id`, `boot_id`, `effective_uid`, `effective_username`, `sudo_user`,
`kind`, `method`, `duration_secs`, `login_timestamp_unix_ns`, … (see schema).
Custom header = key upper-cased; unknown/empty keys render blank.

**Notes:** non-table `json`/`jsonl` output is unchanged; `(no rows)` printed
when empty; Unicode-aware padding; combine `--table` with `--format` (table
wins). `ls -l`-style also via `--ls`.

`--since/--until` accept ISO-8601 (`2024-05-01T12:34:56Z`) or relative
(`1h`,`24h`,`7d`,`30m`,`now`).

Storage locations (override in `/etc/histd/histd.toml` or env):
- DB: `/var/lib/histd/histd.db` (SQLite, WAL)
- raw JSONL archive: `/var/log/histd/events.jsonl`
- spool: `/var/lib/histd/spool`
- socket: `/run/histd/histd.sock`

### SQL
```sql
sqlite3 /var/lib/histd/histd.db \
 "SELECT timestamp_iso8601_utc,user,source_ip,tty,command,exit_code FROM commands ORDER BY timestamp_unix_ns DESC LIMIT 50;"
```

## CLI
```
histd daemon
histd emit-command ...        # used by hooks; never fails the shell
histd emit-shell-session start|end ...
histd query commands|logins|sessions [filters] [--format json|jsonl|table] [--table] [--columns a,b,c]
histd stats
histd install
histd doctor
histd apply-retention
```

## Configuration
`/etc/histd/histd.toml` (all optional) + env `HISTD_*`. See
`histd install` generated example. Notable: `retention_days` (0=keep
everything), `replay_existing`, `auditd_log_path`, `sqlite_synchronous`,
`fsync_archive`, `socket_group`, `retention_check_secs`.

## Security & privacy
This records **everything users type**, including secrets accidentally typed on
the command line, and every login source IP. Therefore:
- runs as root, **readable only by root / `histd` group**, `0700` dirs,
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
