//! `ls -l`-style aligned table rendering for `histd query ... --format table`.
//!
//! Pure + testable. Chooses sensible default columns per `kind`, supports
//! `--columns a,b,c`, right-aligns numeric columns, pads to column width,
//! header + dashed separator. The `command`/`name` column is last.

use serde_json::Value;

/// Default column sets per query kind. `(key, HEADER)`.
pub fn default_columns(kind: &str) -> Vec<(String, String)> {
    match kind {
        "logins" | "login" => vec![
            ("timestamp_iso8601_utc".into(), "TIMESTAMP".into()),
            ("kind".into(), "KIND".into()),
            ("user".into(), "USER".into()),
            ("tty".into(), "TTY".into()),
            ("source_ip".into(), "SRC_IP".into()),
            ("method".into(), "METHOD".into()),
            ("duration_secs".into(), "DURATION".into()),
            ("origin".into(), "ORIGIN".into()),
        ],
        "sessions" | "session" => vec![
            ("__login_time".into(), "LOGIN".into()),
            ("__logout_time".into(), "LOGOUT".into()),
            ("user".into(), "USER".into()),
            ("tty".into(), "TTY".into()),
            ("source_ip".into(), "SRC_IP".into()),
            ("duration_secs".into(), "DURATION".into()),
            ("method".into(), "METHOD".into()),
        ],
        // commands (default)
        _ => vec![
            ("timestamp_iso8601_utc".into(), "TIMESTAMP".into()),
            ("user".into(), "USER".into()),
            ("tty".into(), "TTY".into()),
            ("source_ip".into(), "SRC_IP".into()),
            ("pwd".into(), "CWD".into()),
            ("exit_code".into(), "EXIT".into()),
            ("origin".into(), "ORIGIN".into()),
            ("shell".into(), "SHELL".into()),
            ("command".into(), "COMMAND".into()),
        ],
    }
}

/// Columns that should be right-aligned.
fn is_right_aligned(header: &str, key: &str) -> bool {
    matches!(
        header.to_ascii_uppercase().as_str(),
        "EXIT" | "DURATION" | "UID" | "PID" | "SIZE"
    ) || matches!(key, "exit_code" | "duration_secs" | "uid" | "pid")
}

/// Render rows (serde_json::Value objects) as an aligned table.
pub fn render(kind: &str, rows: &[Value], columns: Option<&[String]>) -> String {
    let cols: Vec<(String, String)> = match columns {
        Some(custom) if !custom.is_empty() => custom
            .iter()
            .map(|k| (k.clone(), header_for_key(k)))
            .collect(),
        _ => default_columns(kind),
    };

    // build cells
    let mut table_rows: Vec<Vec<String>> = Vec::with_capacity(rows.len());
    for row in rows {
        let mut cells = Vec::with_capacity(cols.len());
        for (key, _hdr) in &cols {
            cells.push(cell(row, key));
        }
        table_rows.push(cells);
    }

    let headers: Vec<String> = cols.iter().map(|(_, h)| h.clone()).collect();
    let keys: Vec<String> = cols.iter().map(|(k, _)| k.clone()).collect();
    let right: Vec<bool> = cols.iter().map(|(k, h)| is_right_aligned(h, k)).collect();

    render_raw(&headers, &table_rows, &right, &keys)
}

/// Lower-level renderer (headers + already-extracted string cells).
pub fn render_raw(
    headers: &[String],
    rows: &[Vec<String>],
    right: &[bool],
    _keys: &[String],
) -> String {
    let ncols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(ncols) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let mut out = String::new();

    // header
    for i in 0..ncols {
        let last = i + 1 == ncols;
        out.push_str(&pad(
            &headers[i],
            widths[i],
            right.get(i).copied().unwrap_or(false),
        ));
        if !last {
            out.push_str("  ");
        }
    }
    out.push('\n');

    // separator (ls -l-style has no sep; we add dashes for readability)
    for i in 0..ncols {
        let last = i + 1 == ncols;
        out.push_str(&"-".repeat(widths[i]));
        if !last {
            out.push_str("  ");
        }
    }
    out.push('\n');

    // rows
    for row in rows {
        for i in 0..ncols {
            let last = i + 1 == ncols;
            let cell = row.get(i).map(|s| s.as_str()).unwrap_or("");
            if last {
                // last column not padded
                out.push_str(cell);
            } else {
                out.push_str(&pad(
                    cell,
                    widths[i],
                    right.get(i).copied().unwrap_or(false),
                ));
                out.push_str("  ");
            }
        }
        out.push('\n');
    }

    if rows.is_empty() {
        out.push_str("(no rows)\n");
    }

    out
}

fn pad(s: &str, width: usize, right: bool) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        let spaces = " ".repeat(width - len);
        if right {
            format!("{spaces}{s}")
        } else {
            format!("{s}{spaces}")
        }
    }
}

fn header_for_key(k: &str) -> String {
    k.to_ascii_uppercase().replace('_', " ")
}

/// Extract a cell string from a JSON row, with `ls -l`-friendly formatting.
fn cell(row: &Value, key: &str) -> String {
    // session pseudo-keys
    match key {
        "__login_time" => return ts_from(row.get("login_timestamp_unix_ns")),
        "__logout_time" => return ts_from(row.get("logout_timestamp_unix_ns")),
        _ => {}
    }

    match row.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn ts_from(v: Option<&Value>) -> String {
    match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .map(crate::timefmt::iso8601_utc)
            .unwrap_or_default(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_aligned_table() {
        let rows = vec![
            json!({"timestamp_iso8601_utc":"2024-05-01T12:34:56.000Z","user":"alice","tty":"pts/0","source_ip":"1.2.3.4","pwd":"/root","exit_code":0,"origin":"auditd","shell":"bash","command":"ls -la"}),
            json!({"timestamp_iso8601_utc":"2024-05-01T12:34:57.000Z","user":"bob","tty":"pts/1","source_ip":null,"pwd":"/home/bob","exit_code":1,"origin":"shell_hook","shell":"bash","command":"false"}),
        ];
        let out = render("commands", &rows, None);
        let lines: Vec<&str> = out.lines().collect();
        // header + sep + 2 rows
        assert_eq!(lines.len(), 4, "out=\n{out}");
        assert!(lines[0].starts_with("TIMESTAMP"), "{}", lines[0]);
        assert!(lines[0].contains("USER"));
        assert!(lines[0].contains("COMMAND"));
        assert!(lines[1].contains("---"));
        // 'alice' and 'bob' same column width
        let alice_col = lines[2].find("alice").unwrap();
        let bob_col = lines[3].find("bob").unwrap();
        assert_eq!(alice_col, bob_col, "user column not aligned:\n{out}");
        // exit code right-aligned numeric
        assert!(
            lines[2].contains(" 0 ") || lines[2].contains(" 0  ") || lines[2].ends_with("0"),
            "{}",
            lines[2]
        );
        // command last
        assert!(lines[2].trim_end().ends_with("ls -la"));
        assert!(lines[3].trim_end().ends_with("false"));
    }

    #[test]
    fn custom_columns() {
        let rows = vec![json!({"user":"alice","command":"ls","pwd":"/root"})];
        let cols = vec!["user".to_string(), "command".to_string()];
        let out = render("commands", &rows, Some(&cols));
        assert!(out.contains("USER") && out.contains("COMMAND"), "{out}");
        assert!(!out.contains("TIMESTAMP"), "{out}");
    }

    #[test]
    fn empty_rows() {
        let out = render("commands", &[], None);
        assert!(out.contains("(no rows)"), "{out}");
    }

    #[test]
    fn logins_columns() {
        let rows = vec![
            json!({"kind":"login","user":"alice","tty":"pts/0","source_ip":"1.1.1.1","timestamp_iso8601_utc":"t","method":"ssh","origin":"wtmp"}),
        ];
        let out = render("logins", &rows, None);
        assert!(
            out.contains("KIND") && out.contains("SRC_IP") && out.contains("login"),
            "{out}"
        );
    }

    #[test]
    fn sessions_columns() {
        let rows = vec![
            json!({"user":"alice","tty":"pts/0","source_ip":"1.1.1.1","login_timestamp_unix_ns":0,"duration_secs":60,"method":"ssh"}),
        ];
        let out = render("sessions", &rows, None);
        assert!(
            out.contains("LOGIN") && out.contains("LOGOUT") && out.contains("DURATION"),
            "{out}"
        );
        assert!(out.contains("1970-01-01T00:00:00.000Z"), "{out}");
    }

    #[test]
    fn unicode_width_safe() {
        let rows = vec![json!({"user":"alice","command":"echo héllo"})];
        let cols = vec!["user".to_string(), "command".to_string()];
        let out = render("commands", &rows, Some(&cols));
        assert!(out.contains("héllo"), "{out}");
    }
}
