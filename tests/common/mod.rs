//! Shared by the tests: reading `--verbose` output, and timing scans in which a Git call hangs.

#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::Report;

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_command(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("git -C ") || line.starts_with("lsof ")
}

/// The block for one repository: its title line and everything up to the next blank line.
pub fn repo_block(text: &str, name: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|l| *l != name && !l.starts_with(&format!("{name} · ")))
        .take_while(|l| !l.is_empty())
        .collect();
    assert!(!lines.is_empty(), "no repository `{name}` in:\n{text}");
    lines.join("\n")
}

/// One row as `label · head · fact · fact`, then one command per line. Wrapping is undone,
/// so a test need not know where the lines broke.
pub fn row(text: &str, label: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| {
            indent(l) > 0
                && l.trim_start()
                    .strip_prefix(label)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with("  "))
        })
        .unwrap_or_else(|| panic!("no row `{label}` in:\n{text}"));
    let depth = indent(lines[start]);
    let mut facts: Vec<String> = lines[start]
        .trim()
        .split("  ")
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .map(str::to_owned)
        .collect();
    let mut commands = Vec::new();
    for line in lines[start + 1..]
        .iter()
        .take_while(|l| !l.is_empty() && indent(l) > depth)
    {
        if is_command(line) {
            commands.push(line.trim().to_owned());
        } else {
            facts.push(line.trim().to_owned());
        }
    }
    let mut out = vec![facts.join(" · ")];
    out.extend(commands);
    out.join("\n")
}

/// Per-call limit for a scan in which a Git call hangs. It applies to every call in that
/// scan, so it sits far above the slowest healthy one: under 100 ms for a warmed fake Git,
/// measured with 128 starting at once on a busy 12-core Mac.
pub const HUNG_CALL_LIMIT: Duration = Duration::from_secs(2);

/// Shell action with which a fake Git hangs.
pub const HANG: &str = "exec sleep 30";

/// Less than [`HANG`], so a scan that waits for the hung call cannot pass.
const STOPPED_BY: Duration = Duration::from_secs(20);

/// Writes an executable script through a child process. If the test wrote it itself, another
/// test thread starting a program at that moment would hold the file open for writing too,
/// and Linux would then refuse to run it ("Text file busy").
pub fn write_script(path: &Path, script: impl AsRef<[u8]>) {
    let mut child = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(script.as_ref()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success(), "could not write {path:?}");
}

/// Runs a newly written fake Git once, before anything times it. macOS checks a new
/// executable on its first run and the checks queue, so with many tests writing scripts
/// that run can take seconds. A failure here shows up again in the scan itself.
pub fn warm_up(shim: &Path) {
    let _ = Command::new(shim).arg("--version").output();
}

/// Scans with [`HUNG_CALL_LIMIT`] and checks that the hung call was stopped.
pub fn audit_hung(roots: &[PathBuf], opts: AuditOptions) -> Report {
    let started = Instant::now();
    let report = audit_roots(
        roots,
        &AuditOptions {
            timeout: Some(HUNG_CALL_LIMIT),
            ..opts
        },
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < STOPPED_BY,
        "hung Git call was not stopped: scan took {elapsed:?}"
    );
    report
}
