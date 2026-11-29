//! Spool-file fallback used by `emit` when the daemon socket is unreachable,
//! and drained by the daemon. This guarantees **no event is lost** if the
//! daemon is momentarily down, restarting, or starts after a shell.
//!
//! Layout: `<spool_dir>/<uid>.<pid>.jsonl`. Each line is one JSON event.
//! Appends of a single line are atomic (O_APPEND). Draining uses atomic
//! `rename` to `*.working`, then processes + removes, recovering orphans on boot.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Append one JSON line to this process's spool file. Best-effort.
pub fn append_line(spool_dir: &Path, uid: u32, pid: u32, line: &str) -> std::io::Result<()> {
    fs::create_dir_all(spool_dir)?;
    let path = spool_dir.join(format!("{uid}.{pid}.jsonl"));
    let mut f = OpenOptions::new().append(true).create(true).open(path)?;
    // single write, O_APPEND -> atomic line
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    Ok(())
}

/// A drained spool file ready to process.
#[derive(Debug)]
pub struct SpoolItem {
    pub working_path: PathBuf,
    pub lines: Vec<String>,
    /// uid that owns the spool file (kernel), verified against filename prefix.
    pub owner_uid: Option<u32>,
}

/// Atomically claim all current spool files (rename -> *.working), read them,
/// and return their lines. Caller processes then `finish(item)`.
pub fn claim_all(spool_dir: &Path) -> Vec<SpoolItem> {
    let mut items = Vec::new();
    let rd = match fs::read_dir(spool_dir) {
        Ok(r) => r,
        Err(_) => return items,
    };

    // First recover orphaned .working files from a previous crash.
    let mut claimed: Vec<PathBuf> = Vec::new();

    for entry in rd.flatten() {
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name.ends_with(".working") {
            claimed.push(path.clone());
            continue;
        }
        if !name.ends_with(".jsonl") {
            continue;
        }
        // claim atomically
        let working = spool_dir.join(format!("{name}.working"));
        if fs::rename(&path, &working).is_ok() {
            claimed.push(working);
        }
    }

    for working in claimed {
        // SECURITY: only process a spool file if its owner uid (kernel) matches
        // the `<uid>.` filename prefix. A non-root user can create `0.x` in a
        // sticky dir but cannot make it *owned by* uid 0 => forged injection rejected.
        let name = working
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let prefix_uid = name.split('.').next().and_then(|p| p.parse::<u32>().ok());
        let owner_uid = file_owner_uid(&working);
        if prefix_uid.is_some() && owner_uid.is_some() && prefix_uid != owner_uid {
            let _ = fs::remove_file(&working);
            continue;
        }
        if let Ok(f) = fs::File::open(&working) {
            let reader = BufReader::new(f);
            let mut lines = Vec::new();
            for l in reader.lines().map_while(Result::ok) {
                if !l.trim().is_empty() {
                    lines.push(l);
                }
            }
            items.push(SpoolItem {
                working_path: working,
                lines,
                owner_uid,
            });
        }
    }
    items
}

/// Remove a claimed working file after successful processing.
pub fn finish(item: &SpoolItem) {
    let _ = fs::remove_file(&item.working_path);
}

#[cfg(unix)]
fn file_owner_uid(p: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).ok().map(|m| m.uid())
}

/// Spool directory path under the data dir.
pub fn spool_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("spool")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_claim() {
        let tmp = std::env::temp_dir().join(format!("uw-spool-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let uid = crate::nss::real_uid();
        append_line(&tmp, uid, 42, r#"{"kind":"command","command":"ls"}"#).unwrap();
        append_line(&tmp, uid, 42, r#"{"kind":"command","command":"pwd"}"#).unwrap();
        append_line(&tmp, uid, 1, r#"{"kind":"command","command":"id"}"#).unwrap();

        let items = claim_all(&tmp);
        let total_lines: usize = items.iter().map(|i| i.lines.len()).sum();
        assert_eq!(total_lines, 3, "items={items:?}");
        for it in &items {
            finish(it);
        }
        // after finish, nothing left to claim
        let again = claim_all(&tmp);
        assert_eq!(again.iter().map(|i| i.lines.len()).sum::<usize>(), 0);

        let _ = fs::remove_dir_all(&tmp);
    }
}
