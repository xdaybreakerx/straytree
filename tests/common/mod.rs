//! Shared by the tests: reading `--verbose` output, and timing scans in which a Git call hangs.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::Report;
use tempfile::TempDir;
use walkdir::WalkDir;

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

pub mod damaged;

pub const BIN: &str = env!("CARGO_BIN_EXE_straytree");

pub fn find_real_bin(name: &str) -> PathBuf {
    let path_var = std::env::var_os("PATH").expect("PATH must be set");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("could not locate `{name}` on PATH");
}

pub fn prepend_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

pub fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("run straytree CLI")
}

pub fn run_cli_with_path(args: &[&str], extra_path: &Path) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .env("PATH", prepend_path(extra_path))
        .output()
        .expect("run straytree CLI")
}

/// The text with every run of whitespace replaced by one space, so wrapped lines can be compared.
pub fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Hashes every file under `root`; records symlink targets instead of following links.
pub fn snapshot_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    for entry_res in WalkDir::new(root).follow_links(false) {
        let Ok(entry) = entry_res else { continue };
        let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
        if entry.path_is_symlink() {
            let target = fs::read_link(entry.path())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            map.insert(rel, format!("SYMLINK:{target}"));
            continue;
        }
        if entry.file_type().is_dir() {
            map.insert(rel, "DIR".to_owned());
            continue;
        }
        match fs::read(entry.path()) {
            Ok(bytes) => {
                let sum = Sha256::digest(&bytes);
                map.insert(rel, format!("{sum:x}"));
            }
            Err(_) => {
                map.insert(rel, "UNREADABLE".to_owned());
            }
        }
    }
    map
}

/// Runs Git for a fixture: no maintenance, fixed identity, optional fixed commit time.
pub fn git_at(dir: &Path, args: &[&str], unix_time: Option<i64>) -> Output {
    let mut cmd = Command::new(find_real_bin("git"));
    cmd.current_dir(dir)
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(ts) = unix_time {
        cmd.env("GIT_AUTHOR_DATE", format!("{ts} +0000"));
        cmd.env("GIT_COMMITTER_DATE", format!("{ts} +0000"));
    }
    cmd.output().expect("git spawn")
}

/// `git_at`, which must succeed; returns trimmed stdout.
pub fn git_checked(dir: &Path, args: &[&str], unix_time: Option<i64>) -> String {
    let out = git_at(dir, args, unix_time);
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    git_checked(dir, args, None)
}

/// Git 2.36–2.41 supports `switch --orphan` but lacks `worktree add --orphan`.
pub fn add_orphan_worktree(repo: &Path, path: &Path, branch: &str) {
    git_setup(
        repo,
        &["worktree", "add", "--detach", path.to_str().unwrap()],
    );
    git_setup(path, &["switch", "--orphan", branch]);
}

pub fn git_setup(dir: &Path, args: &[&str]) {
    git_checked(dir, args, None);
}

/// A disposable python3 process that listens on an ephemeral loopback port, so that a scan
/// sees a live process in a worktree. Never connects to any peer.
pub struct LoopbackListener {
    child: Child,
    pub pid: u32,
    pub port: u16,
}

impl LoopbackListener {
    /// `None` when python3 is missing or does not report a port.
    pub fn spawn_in(cwd: &Path) -> Option<Self> {
        let script = "import socket, sys\n\
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:\n\
            \x20   s.bind(('127.0.0.1', 0))\n\
            \x20   s.listen(1)\n\
            \x20   print(s.getsockname()[1], flush=True)\n\
            \x20   sys.stdin.read()\n";
        let mut child = Command::new("python3")
            .args(["-c", script])
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let pid = child.id();
        let mut reader = BufReader::new(child.stdout.take()?);
        let mut line = String::new();
        let port = match reader.read_line(&mut line) {
            Ok(n) if n > 0 => line.trim().parse::<u16>().ok(),
            _ => None,
        };
        let Some(port) = port else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        Some(Self { child, pid, port })
    }
}

impl Drop for LoopbackListener {
    fn drop(&mut self) {
        let _ = self.child.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A fake `git` at `bin_dir/git` that runs `action` when the subcommand is `target_subcmd` and
/// (if given) the arguments contain `extra_match`; every other call goes to the real Git. The
/// shim is warmed up.
pub fn create_git_fault_shim(
    bin_dir: &Path,
    target_subcmd: &str,
    extra_match: Option<&str>,
    action: &str,
) -> PathBuf {
    fs::create_dir_all(bin_dir).unwrap();
    let real_git = find_real_bin("git");
    let shim_path = bin_dir.join("git");
    let extra_cond = match extra_match {
        Some(pat) => {
            format!("case \"$*\" in\n    *\"{pat}\"*) matched=1 ;;\n    *) matched=0 ;;\nesac")
        }
        None => "matched=1".to_owned(),
    };
    let script = format!(
        r#"#!/bin/sh
subcmd=""
skip_next=0
for arg in "$@"; do
    if [ "$skip_next" = "1" ]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        -c|-C|--git-dir|--work-tree)
            skip_next=1
            continue
            ;;
        -*)
            continue
            ;;
        *)
            subcmd="$arg"
            break
            ;;
    esac
done

if [ "$subcmd" = "{target_subcmd}" ]; then
    {extra_cond}
    if [ "$matched" = "1" ]; then
        {action}
    fi
fi

exec "{real_git}" "$@"
"#,
        real_git = real_git.display(),
    );
    write_script(&shim_path, script);
    warm_up(&shim_path);
    shim_path
}

/// A fake `git` that logs its arguments to `log_file`. It is not warmed up, since that run
/// would be logged too.
pub fn create_git_logging_shim(bin_dir: &Path, log_file: &Path) -> PathBuf {
    fs::create_dir_all(bin_dir).unwrap();
    let real_git = find_real_bin("git");
    let shim_path = bin_dir.join("git");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
exec "{real_git}" "$@"
"#,
        log = log_file.display(),
        real_git = real_git.display(),
    );
    write_script(&shim_path, script);
    shim_path
}

/// A fake `git` in `dir/sentinel-bin` that touches a marker file and exits 99. Returns the folder
/// to put on PATH and the marker, which exists only if Git was started.
pub fn sentinel_git(dir: &Path) -> (PathBuf, PathBuf) {
    let bin_dir = dir.join("sentinel-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let marker = dir.join("git-was-invoked");
    write_script(
        &bin_dir.join("git"),
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", marker.display()),
    );
    (bin_dir, marker)
}

/// `workspace/app`, pushed to an origin outside the workspace.
pub struct Fixture {
    pub _tmp: TempDir,
    pub root: PathBuf,
    pub ws: PathBuf,
    pub app: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let app = ws.join("app");
        let origin = root.join("origin.git");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        git(
            &root,
            &["clone", origin.to_str().unwrap(), app.to_str().unwrap()],
        );
        fs::write(app.join("README.md"), "hello\n").unwrap();
        git(&app, &["add", "README.md"]);
        git(&app, &["commit", "-m", "first"]);
        git(&app, &["push", "-u", "origin", "main"]);
        Self {
            _tmp: tmp,
            root,
            ws,
            app,
        }
    }

    /// Adds `workspace/<name>`, on a new branch of that name or detached.
    pub fn add_worktree(&self, name: &str, detached: bool) -> PathBuf {
        let path = self.ws.join(name);
        let at = path.to_str().unwrap();
        if detached {
            git(&self.app, &["worktree", "add", "--detach", at]);
        } else {
            git(&self.app, &["worktree", "add", "-b", name, at]);
        }
        path
    }

    pub fn scan(&self) -> Report {
        self.scan_with(AuditOptions::default())
    }

    pub fn scan_with(&self, opts: AuditOptions) -> Report {
        audit_roots(std::slice::from_ref(&self.ws), &opts)
    }
}

/// Checks that no internal field is serialized into schema 0.3 JSON.
pub fn assert_schema_0_3_no_internal_metadata(v: &Value) {
    assert_eq!(v["schema_version"], "0.3");
    assert_eq!(
        v["generator"],
        json!({"name": "straytree", "version": env!("CARGO_PKG_VERSION")})
    );
    let top_obj = v.as_object().expect("top object");
    for forbidden in ["overview", "base_label", "scan_now_unix", "has_config"] {
        assert!(
            !top_obj.contains_key(forbidden),
            "internal report field `{forbidden}` must not serialize into JSON"
        );
    }
    let check_finding = |f: &Value| {
        let obj = f.as_object().expect("finding object");
        for key in obj.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "code"
                        | "severity"
                        | "certainty"
                        | "count"
                        | "commit_count"
                        | "next_check"
                        | "branch"
                        | "dirty_breakdown"
                        | "failure_context"
                        | "worktree_record"
                ),
                "unexpected serialized finding key `{key}` in schema 0.3: {f}"
            );
        }
    };
    if let Some(errs) = v["unscoped_errors"].as_array() {
        for f in errs {
            check_finding(f);
        }
    }
    for st in v["stores"].as_array().expect("stores array") {
        let st_obj = st.as_object().expect("store object");
        for forbidden in [
            "branch_list_failed",
            "worktree_list_failed",
            "base_status",
            "main_worktree_path",
        ] {
            assert!(
                !st_obj.contains_key(forbidden),
                "internal store field `{forbidden}` must not serialize into JSON"
            );
        }
        for f in st["findings"].as_array().unwrap() {
            check_finding(f);
        }
        for wt in st["worktrees"].as_array().unwrap() {
            let wt_obj = wt.as_object().expect("worktree object");
            for forbidden in [
                "inspection",
                "canon_path",
                "weight_incomplete",
                "outside_cached",
                "tip_committed",
            ] {
                assert!(
                    !wt_obj.contains_key(forbidden),
                    "internal worktree field `{forbidden}` must not serialize into JSON"
                );
            }
            for f in wt["findings"].as_array().unwrap() {
                check_finding(f);
            }
        }
    }
}

/// Phrases that would claim more than a scan can know, or advise cleanup or a fix.
pub const FORBIDDEN_HUMAN_CLAIMS: &[&str] = &[
    "reclaimable",
    "recoverable",
    "safe to delete",
    "owned by",
    "abandoned",
    "cleanup",
    "kill ",
    "git config remote.",
    "add a fetch",
    "configure a fetch",
    "set remote.",
    "git remote add",
];

/// Checks that `text` has none of [`FORBIDDEN_HUMAN_CLAIMS`], whatever the case.
pub fn assert_no_forbidden_claims(text: &str, label: &str) {
    let lower = text.to_ascii_lowercase();
    for phrase in FORBIDDEN_HUMAN_CLAIMS {
        assert!(
            !lower.contains(phrase),
            "{label}: forbidden claim `{phrase}` found in:\n{text}"
        );
    }
}
