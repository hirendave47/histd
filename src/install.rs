//! `histd install` — lay down shell hooks, profile.d, systemd unit,
//! auditd rules, dirs, and (on a real Linux host) create the `histd` group.
//! We *write* files; activating systemd/auditd is printed (we don't force it).

use std::fs;
use std::path::Path;

pub const BASH_HOOK: &str = include_str!("../shell/histd.bash");
pub const ZSH_HOOK: &str = include_str!("../shell/histd.zsh");
pub const SH_HOOK: &str = include_str!("../shell/histd.sh");
pub const PROFILE_D: &str = include_str!("../shell/histd.profile.d.sh");
pub const SYSTEMD_UNIT: &str = include_str!("../systemd/histd.service");
pub const AUDIT_RULES: &str = include_str!("../packaging/audit/histd.rules");

pub struct InstallOpts {
    pub bin_prefix: String, // where the histd binary lives (for systemd ExecStart)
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
    mkdir(etc.join("histd"))?;
    mkdir(var.join("lib/histd/spool"))?;
    mkdir(var.join("log/histd"))?;
    mkdir(Path::new("/run/histd"))?;
    set_mode(&var.join("lib/histd"), 0o700);
    set_mode(&var.join("lib/histd/spool"), 0o1777);
    set_mode(&var.join("log/histd"), 0o700);

    // shell hooks share dir
    if opts.shell_hooks_share {
        let share = Path::new("/usr/local/share/histd");
        mkdir(share)?;
        write(share.join("histd.bash"), BASH_HOOK)?;
        write(share.join("histd.zsh"), ZSH_HOOK)?;
        write(share.join("histd.sh"), SH_HOOK)?;
        // also copy under /etc/histd for offline/minimal systems
        write(etc.join("histd/histd.bash"), BASH_HOOK)?;
        write(etc.join("histd/histd.zsh"), ZSH_HOOK)?;
        write(etc.join("histd/histd.sh"), SH_HOOK)?;
    }

    // profile.d (loads hook for all interactive shells on both RHEL & Ubuntu)
    if opts.profile_d {
        let profd = etc.join("profile.d");
        mkdir(&profd)?;
        write(profd.join("histd.sh"), PROFILE_D)?;
    }

    // systemd unit (rewrite ExecStart to actual bin prefix)
    if opts.systemd {
        let unit_dir = etc.join("systemd/system");
        mkdir(&unit_dir)?;
        let unit = SYSTEMD_UNIT.replace(
            "/usr/local/bin/histd",
            &format!("{}/histd", opts.bin_prefix),
        );
        write(unit_dir.join("histd.service"), &unit)?;
    }

    // auditd rules
    if opts.auditd {
        let audit_dir = etc.join("audit/rules.d");
        mkdir(&audit_dir)?;
        write(audit_dir.join("histd.rules"), AUDIT_RULES)?;
    }

    // example config
    let example = r#"# histd configuration (TOML). All keys optional.
# data_dir = "/var/lib/histd"
# log_dir = "/var/log/histd"
# socket_path = "/run/histd/histd.sock"
# auditd_enabled = true
# auditd_log_path = "/var/log/audit/audit.log"   # Ubuntu uses /var/log/audit too; check
# retention_days = 0          # 0 = keep everything (complete usage)
# sqlite_synchronous = "FULL"
# fsync_archive = true
# replay_existing = true   # replay existing wtmp/audit on start; safe (idempotent event_id)
# socket_group = "histd"
"#;
    let cfgpath = etc.join("histd/histd.toml");
    if !cfgpath.exists() {
        write(&cfgpath, example)?;
    }

    println!("histd installed.");
    println!("  shell hooks : {}/profile.d/histd.sh", etc.display());
    if opts.systemd {
        println!(
            "  systemd unit: {}/systemd/system/histd.service",
            etc.display()
        );
    }
    if opts.auditd {
        println!(
            "  audit rules : {}/audit/rules.d/histd.rules",
            etc.display()
        );
    }
    println!();
    println!("Activate on RHEL 9 / Ubuntu 24.04:");
    println!("  sudo groupadd -f histd");
    println!("  sudo systemctl daemon-reload");
    println!("  sudo systemctl enable --now auditd 2>/dev/null || true");
    println!(
        "  sudo augenrules --load 2>/dev/null || sudo auditctl -R /etc/audit/rules.d/histd.rules"
    );
    println!("  sudo systemctl enable --now histd");
    println!("  # start a new login shell (or `. /etc/profile.d/histd.sh`) to load hooks");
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
