//! `usagewatch install` — lay down shell hooks, profile.d, systemd unit,
//! auditd rules, dirs, and (on a real Linux host) create the `usagewatch` group.
//! We *write* files; activating systemd/auditd is printed (we don't force it).

use std::fs;
use std::path::Path;

pub const BASH_HOOK: &str = include_str!("../shell/usagewatch.bash");
pub const ZSH_HOOK: &str = include_str!("../shell/usagewatch.zsh");
pub const SH_HOOK: &str = include_str!("../shell/usagewatch.sh");
pub const PROFILE_D: &str = include_str!("../shell/usagewatch.profile.d.sh");
pub const SYSTEMD_UNIT: &str = include_str!("../systemd/usagewatch.service");
pub const AUDIT_RULES: &str = include_str!("../packaging/audit/usagewatch.rules");

pub struct InstallOpts {
    pub bin_prefix: String, // where the usagewatch binary lives (for systemd ExecStart)
    pub sysconfdir: String, // /etc
    pub localstatedir: String, // /var
    pub profile_d: bool,
    pub systemd: bool,
    pub auditd: bool,
    pub shell_hooks_share: bool,
}

impl Default for InstallOpts {
    fn default() -> Self {
        InstallOpts {
            bin_prefix: "/usr/local/bin".into(),
            sysconfdir: "/etc".into(),
            localstatedir: "/var".into(),
            profile_d: true,
            systemd: true,
            auditd: true,
            shell_hooks_share: true,
        }
    }
}

pub fn install(opts: &InstallOpts) -> std::io::Result<()> {
    let etc = Path::new(&opts.sysconfdir);
    let var = Path::new(&opts.localstatedir);

    // config + data + log + spool + socket dirs
    mkdir(etc.join("usagewatch"))?;
    mkdir(var.join("lib/usagewatch/spool"))?;
    mkdir(var.join("log/usagewatch"))?;
    mkdir(Path::new("/run/usagewatch"))?;
    set_mode(&var.join("lib/usagewatch"), 0o700);
    set_mode(&var.join("lib/usagewatch/spool"), 0o1777);
    set_mode(&var.join("log/usagewatch"), 0o700);

    // shell hooks share dir
    if opts.shell_hooks_share {
        let share = Path::new("/usr/local/share/usagewatch");
        mkdir(share)?;
        write(share.join("usagewatch.bash"), BASH_HOOK)?;
        write(share.join("usagewatch.zsh"), ZSH_HOOK)?;
        write(share.join("usagewatch.sh"), SH_HOOK)?;
        // also copy under /etc/usagewatch for offline/minimal systems
        write(etc.join("usagewatch/usagewatch.bash"), BASH_HOOK)?;
        write(etc.join("usagewatch/usagewatch.zsh"), ZSH_HOOK)?;
        write(etc.join("usagewatch/usagewatch.sh"), SH_HOOK)?;
    }

    // profile.d (loads hook for all interactive shells on both RHEL & Ubuntu)
    if opts.profile_d {
        let profd = etc.join("profile.d");
        mkdir(&profd)?;
        write(profd.join("usagewatch.sh"), PROFILE_D)?;
    }

    // systemd unit (rewrite ExecStart to actual bin prefix)
    if opts.systemd {
        let unit_dir = etc.join("systemd/system");
        mkdir(&unit_dir)?;
        let unit = SYSTEMD_UNIT.replace(
            "/usr/local/bin/usagewatch",
            &format!("{}/usagewatch", opts.bin_prefix),
        );
        write(unit_dir.join("usagewatch.service"), &unit)?;
    }

    // auditd rules
    if opts.auditd {
        let audit_dir = etc.join("audit/rules.d");
        mkdir(&audit_dir)?;
        write(audit_dir.join("usagewatch.rules"), AUDIT_RULES)?;
    }

    // example config
    let example = r#"# usagewatch configuration (TOML). All keys optional.
# data_dir = "/var/lib/usagewatch"
# log_dir = "/var/log/usagewatch"
# socket_path = "/run/usagewatch/usagewatch.sock"
# auditd_enabled = true
# auditd_log_path = "/var/log/audit/audit.log"   # Ubuntu uses /var/log/audit too; check
# retention_days = 0          # 0 = keep everything (complete usage)
# sqlite_synchronous = "FULL"
# fsync_archive = true
# replay_existing = true   # replay existing wtmp/audit on start; safe (idempotent event_id)
# socket_group = "usagewatch"
"#;
    let cfgpath = etc.join("usagewatch/usagewatch.toml");
    if !cfgpath.exists() {
        write(&cfgpath, example)?;
    }

    println!("usagewatch installed.");
    println!("  shell hooks : {}/profile.d/usagewatch.sh", etc.display());
    if opts.systemd {
        println!(
            "  systemd unit: {}/systemd/system/usagewatch.service",
            etc.display()
        );
    }
    if opts.auditd {
        println!(
            "  audit rules : {}/audit/rules.d/usagewatch.rules",
            etc.display()
        );
    }
    println!();
    println!("Activate on RHEL 9 / Ubuntu 24.04:");
    println!("  sudo groupadd -f usagewatch");
    println!("  sudo systemctl daemon-reload");
    println!("  sudo systemctl enable --now auditd 2>/dev/null || true");
    println!("  sudo augenrules --load 2>/dev/null || sudo auditctl -R /etc/audit/rules.d/usagewatch.rules");
    println!("  sudo systemctl enable --now usagewatch");
    println!("  # start a new login shell (or `. /etc/profile.d/usagewatch.sh`) to load hooks");
    println!();
    println!("Ubuntu note: ensure auditd is installed (sudo apt-get install auditd) and its log");
    println!("is at /var/log/audit/audit.log; adjust auditd_log_path otherwise.");
    Ok(())
}

fn mkdir(p: impl AsRef<Path>) -> std::io::Result<()> {
    fs::create_dir_all(p)
}

fn write(p: impl AsRef<Path>, content: &str) -> std::io::Result<()> {
    if let Some(parent) = p.as_ref().parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(p, content)
}

fn set_mode(p: impl AsRef<Path>, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
    }
}
