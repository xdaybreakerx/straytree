use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::{EvidenceCode, FailureContext, Severity};
use straytree::render::render_human_report;
use tempfile::TempDir;
use walkdir::WalkDir;

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

const FORBIDDEN_PHRASES: &[&str] = &[
    "reclaimable",
    "recoverable",
    "safe to delete",
    "owned by",
    "abandoned",
    "cleanup",
    "kill ",
    "removable",
];

fn assert_epistemic_wording(text: &str, label: &str) {
    let lower = text.to_ascii_lowercase();
    for phrase in FORBIDDEN_PHRASES {
        assert!(
            !lower.contains(phrase),
            "{label}: forbidden phrase `{phrase}` found in:\n{text}"
        );
    }
    // Check standalone words: "safe", "done", and "merged" (only "squash-merged" / "unmerged" allowed).
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        assert!(
            token != "safe"
                && token != "done"
                && token != "merged"
                && token != "removable"
                && token != "abandoned",
            "{label}: forbidden word `{token}` found in:\n{text}"
        );
    }
}

fn find_real_bin(name: &str) -> PathBuf {
    let path_var = std::env::var_os("PATH").expect("PATH must be set");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("could not locate `{name}` on PATH");
}

fn prepend_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("run straytree CLI")
}

fn run_cli_with_path(args: &[&str], extra_path: &Path) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .env("PATH", prepend_path(extra_path))
        .output()
        .expect("run straytree CLI")
}

fn git_setup_at(dir: &Path, args: &[&str], committer_unix: Option<i64>) {
    let mut cmd = Command::new(find_real_bin("git"));
    cmd.current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Gate B2 Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Gate B2 Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(ts) = committer_unix {
        let val = format!("{ts} +0000");
        cmd.env("GIT_AUTHOR_DATE", &val);
        cmd.env("GIT_COMMITTER_DATE", &val);
    }
    let out = cmd.output().expect("git spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_origin_and_clone_at(root: &Path, name: &str, ts: Option<i64>) -> (PathBuf, PathBuf) {
    let origin = root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git_setup_at(&origin, &["init", "--bare", "-b", "main"], ts);

    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    git_setup_at(&ws, &["clone", origin.to_str().unwrap(), name], ts);

    let local = ws.join(name);
    fs::write(local.join("README.md"), format!("# {name}\n")).unwrap();
    fs::write(local.join(".gitignore"), ".env.local\nnode_modules/\n").unwrap();
    git_setup_at(&local, &["add", "README.md", ".gitignore"], ts);
    git_setup_at(&local, &["commit", "-m", "initial commit"], ts);
    git_setup_at(&local, &["push", "-u", "origin", "main"], ts);
    (origin, local)
}

fn snapshot_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    for entry_res in WalkDir::new(root).follow_links(false) {
        let Ok(entry) = entry_res else { continue };
        let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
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

fn create_git_fault_shim(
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
            format!("case \"$*\" in\n    *{pat}*) matched=1 ;;\n    *) matched=0 ;;\nesac")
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
    fs::write(&shim_path, script).unwrap();
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
    common::warm_up(&shim_path);
    shim_path
}

fn create_git_logging_shim(bin_dir: &Path, log_file: &Path) -> PathBuf {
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
    fs::write(&shim_path, script).unwrap();
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
    shim_path
}

fn assert_schema_0_3_strict(v: &Value) {
    assert_eq!(v["schema_version"], "0.3");
    assert_eq!(v["generator"]["name"], "straytree");
    assert_eq!(v["generator"]["version"], env!("CARGO_PKG_VERSION"));
    let top_obj = v.as_object().expect("top-level object");
    for forbidden in ["overview", "base_label", "scan_now_unix", "has_config"] {
        assert!(
            !top_obj.contains_key(forbidden),
            "internal report field `{forbidden}` leaked into JSON"
        );
    }
    for st in v["stores"].as_array().unwrap() {
        let st_obj = st.as_object().expect("store object");
        for forbidden in [
            "branch_list_failed",
            "worktree_list_failed",
            "base_status",
            "main_worktree_path",
        ] {
            assert!(
                !st_obj.contains_key(forbidden),
                "internal store field `{forbidden}` leaked into JSON"
            );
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
                    "internal worktree field `{forbidden}` leaked into JSON"
                );
            }
        }
    }
}

struct LoopbackListener {
    child: Child,
    port: u16,
}

impl LoopbackListener {
    fn spawn_in(cwd: &Path) -> Option<Self> {
        let py = Command::new("python3")
            .current_dir(cwd)
            .args([
                "-u",
                "-c",
                "import socket, time; s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1); print(s.getsockname()[1], flush=True); time.sleep(30)",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut child = py;
        let stdout = child.stdout.take()?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let port = line.trim().parse::<u16>().ok()?;
        Some(Self { child, port })
    }
}

impl Drop for LoopbackListener {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn cli_rejects_removed_flags_and_invalid_base_refs_at_parse_time() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().to_str().unwrap();

    // Removed flags (--overview, --schema) now exit 64 with empty stdout and no-scan line.
    for args in [
        vec!["--overview", ws],
        vec!["--json", "--overview", ws],
        vec!["--json", "--overview", "--base", "origin/main", ws],
        vec!["--json", "--schema", "0.2", ws],
        vec!["--schema", "0.1", ws],
    ] {
        let out = run_cli(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(64),
            "expected usage exit 64 for {args:?}, stderr: {stderr}"
        );
        assert!(
            out.stdout.is_empty(),
            "usage error must not emit stdout for {args:?}"
        );
        assert_eq!(
            stderr.lines().last(),
            Some("straytree: usage error; no scan was performed (exit 64)"),
            "expected exact final usage stderr line for {args:?}, stderr: {stderr}"
        );
    }

    // --json --base now works unconditionally.
    let json_base = run_cli(&["--json", "--base", "origin/main", ws]);
    assert_eq!(json_base.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&json_base.stdout).unwrap();
    assert_schema_0_3_strict(&v);
    assert_eq!(v["collectors"]["base"], "completed");

    // Invalid --base values rejected at parse time (exit 64).
    let too_long = "a".repeat(256);
    let invalid_cases: Vec<Vec<&str>> = vec![
        vec!["--base", "", ws],
        vec!["--base=-main", ws],
        vec!["--base=--verify", ws],
        vec!["--base", "origin main", ws],
        vec!["--base", "origin\tmain", ws],
        vec!["--base", "origin\nmain", ws],
        vec!["--base", "origin\x1bmain", ws],
        vec!["--base", "origin\u{202e}main", ws],
        vec!["--base", "origin\u{200b}main", ws],
        vec!["--base", "origin\u{feff}main", ws],
        vec!["--base", &too_long, ws],
    ];
    for args in invalid_cases {
        let out = run_cli(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(64),
            "expected parse rejection exit 64 for {args:?}, stdout: {}, stderr: {stderr}",
            String::from_utf8_lossy(&out.stdout),
        );
        assert!(
            out.stdout.is_empty(),
            "parse rejection must not emit stdout for {args:?}"
        );
        assert_eq!(
            stderr.lines().last(),
            Some("straytree: usage error; no scan was performed (exit 64)"),
            "expected exact final usage stderr line for {args:?}, stderr: {stderr}"
        );
    }

    // 255-byte valid ref is accepted at parse time (empty dir -> exit 0).
    let max_valid = "a".repeat(255);
    let ok_out = run_cli(&["--base", &max_valid, "--color=never", ws]);
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "255-byte valid base ref should be accepted, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
}

#[test]
fn default_human_renders_overview_batches_timestamps_and_json_emits_schema_0_3() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-wt");
    fs::create_dir_all(&ws).unwrap();

    let (_, main) = init_origin_and_clone_at(root, "handoff-repo", Some(1_700_000_000));
    let sibling = ws.join("sibling-wt");
    for wt in [&sibling, &external] {
        git_setup_at(
            &main,
            &["worktree", "add", "--detach", wt.to_str().unwrap(), "main"],
            Some(1_700_000_000),
        );
    }
    fs::write(main.join("README.md"), "stashed\n").unwrap();
    git_setup_at(&main, &["stash", "push", "-m", "wip"], Some(1_700_000_000));
    fs::write(sibling.join("draft.txt"), "unfinished\n").unwrap();
    fs::write(external.join("README.md"), "detached commit\n").unwrap();
    git_setup_at(
        &external,
        &["commit", "-am", "detached work"],
        Some(1_700_000_000),
    );
    git_setup_at(
        &main,
        &["config", "--unset-all", "remote.origin.fetch"],
        None,
    );

    let log_file = root.join("git-invocations.log");
    let log_bin = root.join("log-bin");
    create_git_logging_shim(&log_bin, &log_file);

    let ws_s = ws.to_str().unwrap();
    let human_out = run_cli_with_path(&["--verbose", "--redact", "--color=never", ws_s], &log_bin);
    assert_eq!(human_out.status.code(), Some(2));

    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(
        !log_text.contains("rev-parse --verify"),
        "default run without --base must not invoke rev-parse --verify:\n{log_text}"
    );
    assert!(
        !log_text.contains("--left-right"),
        "default run without --base must not invoke rev-list --left-right:\n{log_text}"
    );
    let log_calls = log_text.lines().filter(|l| l.contains(" log ")).count();
    assert_eq!(
        log_calls, 1,
        "default run must batch all worktree tip timestamps into 1 git log --no-walk call:\n{log_text}"
    );
    assert!(
        log_text.contains("--no-walk"),
        "expected batched git log --no-walk call:\n{log_text}"
    );

    let human = String::from_utf8_lossy(&human_out.stdout);
    // Default human view renders overview tables + existing bullets + footer caveats.
    assert!(!human.contains("Base comparison:"));
    assert!(human.contains("TIP COMMITTED"));
    assert!(human.contains("Agent sessions:"));
    assert!(human.contains(
        "Straytree (read-only, local cache only)\nStores: 1 | Worktrees: 3 (1 outside scan root, 2 detached) | Cache dirs: not checked | Processes/ports: not checked\n\n[UNKNOWN] store-01"
    ));
    assert!(human.contains(
        "Summary (exit 2):\n  Store statuses: 0 ok, 0 review, 1 incomplete (unknown)\n  Findings: 4 review (4 within 1 incomplete store), 1 unknown"
    ));

    // JSON always emits schema 0.3 with generator and no internal fields.
    let json_cli = run_cli(&["--json", "--redact", ws_s]);
    assert_eq!(json_cli.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&json_cli.stdout).unwrap();
    assert_schema_0_3_strict(&v);
}

#[test]
fn base_absent_vs_lookup_and_rev_list_faults_preserve_exit_semantics_and_findings() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let (_, clean_repo) = init_origin_and_clone_at(root, "repo-clean", Some(1_700_000_000));
    let ws_s = ws.to_str().unwrap();

    // 1. Legitimate absence on a clean repo: exit remains 0, short default shows Nothing found
    //    and --verbose shows the full informational absence message.
    let absent_clean = run_cli(&["--base", "origin/no-such-ref", "--color=never", ws_s]);
    assert_eq!(absent_clean.status.code(), Some(0));
    let absent_clean_txt = String::from_utf8_lossy(&absent_clean.stdout);
    assert!(
        absent_clean_txt.contains("Nothing found (1)")
            && absent_clean_txt.contains("base origin/no-such-ref not present"),
        "expected clean repo in Nothing found with absent base note:\n{absent_clean_txt}"
    );
    assert!(
        !absent_clean_txt.contains("git_command_failed"),
        "legitimate absence must not emit git_command_failed:\n{absent_clean_txt}"
    );
    assert_epistemic_wording(&absent_clean_txt, "absent clean");

    let absent_clean_v = run_cli(&[
        "--verbose",
        "--base",
        "origin/no-such-ref",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(absent_clean_v.status.code(), Some(0));
    let absent_clean_v_txt = String::from_utf8_lossy(&absent_clean_v.stdout);
    assert!(
        absent_clean_v_txt.contains("base not present in this store"),
        "expected informational absence message in verbose mode:\n{absent_clean_v_txt}"
    );
    assert!(!absent_clean_v_txt.contains("git_command_failed"));

    // Make the repo dirty (review -> exit 1) to verify review findings are retained on exit 2 faults.
    fs::write(clean_repo.join("dirty.txt"), "uncommitted\n").unwrap();

    // 2. Legitimate absence on a review repo: exit remains 1, dirty finding retained.
    let absent_dirty = run_cli(&[
        "--verbose",
        "--base",
        "origin/no-such-ref",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(absent_dirty.status.code(), Some(1));
    let absent_dirty_txt = String::from_utf8_lossy(&absent_dirty.stdout);
    assert!(absent_dirty_txt.contains("base not present in this store"));
    assert!(absent_dirty_txt.contains("dirty_worktree"));
    assert!(!absent_dirty_txt.contains("git_command_failed"));

    // 3. rev-parse --verify faults:
    //    (a) exit 1 WITH stderr output (must NOT be misclassified as legitimate absence!)
    //    (b) exit 128
    //    (c) malformed OID on exit 0
    //    (d) timeout
    for (name, action) in [
        ("exit1_with_stderr", "echo 'corrupt object' >&2\nexit 1"),
        ("exit128", "echo 'fatal: broken' >&2\nexit 128"),
        ("malformed_oid", "printf 'not-a-valid-sha\\n'\nexit 0"),
        ("timeout", common::HANG),
    ] {
        let shim_dir = root.join(format!("shim-revparse-{name}"));
        let shim = create_git_fault_shim(&shim_dir, "rev-parse", Some("--verify"), action);
        let roots = std::slice::from_ref(&ws);
        let opts = AuditOptions {
            base_ref: Some("origin/main".to_owned()),
            now_unix: Some(1_710_000_000),
            timeout: Some(Duration::from_secs(5)),
            git_bin: Some(shim),
            ..AuditOptions::default()
        };
        let rep = if name == "timeout" {
            common::audit_hung(roots, opts)
        } else {
            audit_roots(roots, &opts)
        };
        assert_eq!(
            rep.exit_code, 2,
            "rev-parse fault `{name}` must yield exit 2"
        );
        assert_eq!(rep.stores[0].status, Severity::Unknown);
        assert!(
            rep.stores[0].findings.iter().any(|f| {
                f.code == EvidenceCode::GitCommandFailed
                    && f.severity == Severity::Unknown
                    && f.failure_context == Some(FailureContext::BaseComparison)
            }),
            "rev-parse fault `{name}` must emit GitCommandFailed + BaseComparison"
        );
        assert!(
            rep.stores[0].worktrees[0]
                .findings
                .iter()
                .any(|f| f.code == EvidenceCode::DirtyWorktree),
            "rev-parse fault `{name}` must retain confirmed dirty_worktree finding"
        );
        let rendered = render_human_report(&rep, true, false);
        assert!(
            rendered.contains("unknown"),
            "rev-parse fault `{name}` must show unknown in VS BASE:\n{rendered}"
        );
        assert!(
            !rendered.contains("base not present in this store"),
            "rev-parse fault `{name}` must not masquerade as absent:\n{rendered}"
        );
    }

    // 4. rev-list --left-right faults (exit 128 and malformed output):
    for (name, action) in [
        ("exit128", "echo 'fatal: bad revision' >&2\nexit 128"),
        ("malformed", "printf 'garbage\\n'\nexit 0"),
    ] {
        let shim_dir = root.join(format!("shim-revlist-{name}"));
        let shim = create_git_fault_shim(&shim_dir, "rev-list", Some("--left-right"), action);
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                base_ref: Some("origin/main".to_owned()),
                now_unix: Some(1_710_000_000),
                timeout: Some(Duration::from_secs(5)),
                git_bin: Some(shim),
                ..AuditOptions::default()
            },
        );
        assert_eq!(
            rep.exit_code, 2,
            "rev-list --left-right fault `{name}` must yield exit 2"
        );
        assert!(
            rep.stores[0]
                .findings
                .iter()
                .chain(rep.stores[0].worktrees.iter().flat_map(|w| &w.findings))
                .any(|f| {
                    f.code == EvidenceCode::GitCommandFailed
                        && f.failure_context == Some(FailureContext::BaseComparison)
                }),
            "rev-list fault `{name}` must emit BaseComparison failure"
        );
        assert!(
            rep.stores[0].worktrees[0]
                .findings
                .iter()
                .any(|f| f.code == EvidenceCode::DirtyWorktree),
            "rev-list fault `{name}` must retain confirmed dirty_worktree finding"
        );
    }
}

#[test]
fn base_ahead_behind_and_contained_for_branches_detached_and_external_worktrees() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-agent-wt");
    let ts_base = 1_700_000_000i64;

    let (_, main_wt) = init_origin_and_clone_at(root, "alpha", Some(ts_base));

    // Create an older branch "old-base" at commit 1, then advance main by 2 commits and push.
    git_setup_at(&main_wt, &["branch", "old-base"], Some(ts_base));
    git_setup_at(
        &main_wt,
        &["push", "-u", "origin", "old-base"],
        Some(ts_base),
    );

    fs::write(main_wt.join("m1.txt"), "m1\n").unwrap();
    git_setup_at(&main_wt, &["add", "m1.txt"], Some(ts_base + 3_600));
    git_setup_at(&main_wt, &["commit", "-m", "main 1"], Some(ts_base + 3_600));
    fs::write(main_wt.join("m2.txt"), "m2\n").unwrap();
    git_setup_at(&main_wt, &["add", "m2.txt"], Some(ts_base + 7_200));
    git_setup_at(&main_wt, &["commit", "-m", "main 2"], Some(ts_base + 7_200));
    git_setup_at(&main_wt, &["push", "origin", "main"], Some(ts_base + 7_200));

    // Create a diverged branch from old-base with 1 commit (so vs origin/main: 1 ahead, 2 behind),
    // and push it to origin so the repo stays clean (exit 0!) — verifying --base NEVER creates review findings.
    let ext_branch_wt = external.join("diverged-wt");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/diverged",
            ext_branch_wt.to_str().unwrap(),
            "old-base",
        ],
        Some(ts_base + 10_800),
    );
    fs::write(ext_branch_wt.join("d1.txt"), "d1\n").unwrap();
    git_setup_at(&ext_branch_wt, &["add", "d1.txt"], Some(ts_base + 10_800));
    git_setup_at(
        &ext_branch_wt,
        &["commit", "-m", "diverged 1"],
        Some(ts_base + 10_800),
    );
    git_setup_at(
        &ext_branch_wt,
        &["push", "-u", "origin", "feat/diverged"],
        Some(ts_base + 10_800),
    );

    // Create a detached external worktree on old-base (0 ahead, 2 behind origin/main) — pushed commit, so still exit 0!
    let ext_det_wt = external.join("detached-behind-wt");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "--detach",
            ext_det_wt.to_str().unwrap(),
            "old-base",
        ],
        Some(ts_base),
    );

    let ws_s = ws.to_str().unwrap();
    let out = run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "clean repo with diverged/behind branches vs --base must remain exit 0:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let txt = String::from_utf8_lossy(&out.stdout);
    assert_epistemic_wording(&txt, "base clean repo");
    assert!(txt.contains("Base comparison: origin/main (informational, cached refs only)"));
    // Per-entity "vs base:" bullets are dropped; VS BASE table cells + single footer caveat carry it.
    assert!(
        !txt.contains(": vs base:"),
        "duplicated per-entity vs base bullets must be dropped:\n{txt}"
    );
    assert!(
        txt.contains("0 ahead, 0 behind (contained)"),
        "missing 0/0 contained cell:\n{txt}"
    );
    assert!(
        txt.contains("0 ahead, 2 behind (contained)"),
        "missing 0/2 behind contained cell:\n{txt}"
    );
    assert!(
        txt.contains("1 ahead, 2 behind (not contained)"),
        "missing 1/2 diverged cell:\n{txt}"
    );
    assert!(
        txt.contains(
            "VS BASE uses cached refs only; 'not contained' may still be squash-merged or a stale fetch."
        ),
        "missing single VS BASE footer caveat:\n{txt}"
    );

    // Add 1 local commit on detached external worktree -> now 1 ahead, 2 behind vs origin/main (exit 1 due to detached commit outside cached refs).
    fs::write(ext_det_wt.join("local.txt"), "local\n").unwrap();
    git_setup_at(&ext_det_wt, &["add", "local.txt"], Some(ts_base + 14_400));
    git_setup_at(
        &ext_det_wt,
        &["commit", "-m", "detached ahead"],
        Some(ts_base + 14_400),
    );
    let out2 = run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    assert_eq!(out2.status.code(), Some(1));
    let txt2 = String::from_utf8_lossy(&out2.stdout);
    assert_epistemic_wording(&txt2, "overview base diverged detached");
    assert!(
        txt2.contains("[ext,det]") && txt2.contains("1 ahead, 2 behind (not contained)"),
        "detached external worktree row mismatch:\n{txt2}"
    );
    assert!(
        !txt2.contains(": vs base:"),
        "duplicated per-entity vs base bullets must not appear:\n{txt2}"
    );

    // Also check short default with --base shows compact ahead/behind without forbidden wording.
    let short2 = run_cli(&["--base", "origin/main", "--color=never", ws_s]);
    assert_eq!(short2.status.code(), Some(1));
    let short_txt2 = String::from_utf8_lossy(&short2.stdout);
    assert_epistemic_wording(&short_txt2, "short default base diverged detached");
    assert!(
        short_txt2.contains("1 ahead / 2 behind origin/main")
            && short_txt2.contains("outside scan root"),
        "short default detached external worktree mismatch:\n{short_txt2}"
    );
}

#[test]
fn redaction_leaks_zero_secrets_under_overview_and_base() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ext = root.join("SECRET_EXT_WT_902");
    let ts = 1_700_000_000i64;

    let (_, main_wt) = init_origin_and_clone_at(root, "SECRET_REPO_902", Some(ts));
    git_setup_at(
        &main_wt,
        &["checkout", "-b", "SECRET_BASE_REF_902"],
        Some(ts),
    );
    git_setup_at(
        &main_wt,
        &["push", "-u", "origin", "SECRET_BASE_REF_902"],
        Some(ts),
    );
    git_setup_at(&main_wt, &["checkout", "main"], Some(ts));
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/SECRET_BRANCH_902",
            ext.to_str().unwrap(),
            "main",
        ],
        Some(ts + 3_600),
    );
    fs::write(ext.join("note.txt"), "content\n").unwrap();
    fs::write(ext.join(".env.local"), "API_KEY=SECRET_ENV_902\n").unwrap();
    git_setup_at(&ext, &["add", "note.txt"], Some(ts + 3_600));
    git_setup_at(
        &ext,
        &["commit", "-m", "SECRET_SUBJECT_902"],
        Some(ts + 3_600),
    );

    let ws_s = ws.to_str().unwrap();
    let out = run_cli(&[
        "--verbose",
        "--redact",
        "--base",
        "origin/SECRET_BASE_REF_902",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(out.status.code(), Some(1));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let root_s = root.to_string_lossy();
    for secret in [
        root_s.as_ref(),
        "SECRET_REPO_902",
        "SECRET_BASE_REF_902",
        "SECRET_BRANCH_902",
        "SECRET_EXT_WT_902",
        "SECRET_SUBJECT_902",
        "SECRET_ENV_902",
    ] {
        assert!(
            !combined.contains(secret),
            "redacted --verbose --base leaked `{secret}`:\n{combined}"
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout
            .contains("Base comparison: base (caller-supplied) (informational, cached refs only)"),
        "redacted --verbose output must label base as base (caller-supplied):\n{stdout}"
    );
    assert!(
        stdout.contains(
            "To map them, run the same command locally without --redact: straytree --verbose --base <ref> <same paths>"
        ),
        "redacted --verbose --base must include reconstructed command with <ref> placeholder:\n{stdout}"
    );
    assert_epistemic_wording(&stdout, "redacted overview base");

    // Unredacted local --verbose run shows the sanitized base ref and branch labels.
    let local_out = run_cli(&[
        "--verbose",
        "--base",
        "origin/SECRET_BASE_REF_902",
        "--color=never",
        ws_s,
    ]);
    let local_stdout = String::from_utf8_lossy(&local_out.stdout);
    assert!(local_stdout.contains("Base comparison: origin/SECRET_BASE_REF_902"));
    assert!(local_stdout.contains("feat/SECRET_BRANCH_902"));
}

#[test]
fn tip_age_buckets_future_clock_skew_and_lookup_fault() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let now = 1_800_000_000i64;

    // Create commits at exact known offsets from `now`:
    // - main: 14 days ago -> "14d"
    // - br_hours: 3 hours ago -> "3h"
    // - br_years: 2 years ago -> "2y"
    // - br_future: 1 day in the future -> "future (clock skew?)"
    let (_, main_wt) = init_origin_and_clone_at(root, "age-repo", Some(now - 14 * 86_400));

    let wt_hours = ws.join("age-hours");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/hours",
            wt_hours.to_str().unwrap(),
            "main",
        ],
        Some(now - 3 * 3_600),
    );
    fs::write(wt_hours.join("h.txt"), "h\n").unwrap();
    git_setup_at(&wt_hours, &["add", "h.txt"], Some(now - 3 * 3_600));
    git_setup_at(
        &wt_hours,
        &["commit", "-m", "3h ago"],
        Some(now - 3 * 3_600),
    );
    git_setup_at(
        &wt_hours,
        &["push", "-u", "origin", "feat/hours"],
        Some(now - 3 * 3_600),
    );

    let wt_years = ws.join("age-years");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/years",
            wt_years.to_str().unwrap(),
            "main",
        ],
        Some(now - 2 * 365 * 86_400),
    );
    fs::write(wt_years.join("y.txt"), "y\n").unwrap();
    git_setup_at(&wt_years, &["add", "y.txt"], Some(now - 2 * 365 * 86_400));
    git_setup_at(
        &wt_years,
        &["commit", "-m", "2y ago"],
        Some(now - 2 * 365 * 86_400),
    );
    git_setup_at(
        &wt_years,
        &["push", "-u", "origin", "feat/years"],
        Some(now - 2 * 365 * 86_400),
    );

    let wt_future = ws.join("age-future");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/future",
            wt_future.to_str().unwrap(),
            "main",
        ],
        Some(now + 86_400),
    );
    fs::write(wt_future.join("f.txt"), "f\n").unwrap();
    git_setup_at(&wt_future, &["add", "f.txt"], Some(now + 86_400));
    git_setup_at(&wt_future, &["commit", "-m", "future"], Some(now + 86_400));
    git_setup_at(
        &wt_future,
        &["push", "-u", "origin", "feat/future"],
        Some(now + 86_400),
    );

    let rep = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            now_unix: Some(now),
            ..AuditOptions::default()
        },
    );
    // Future timestamps never create review findings -> clean repo remains exit 0!
    assert_eq!(rep.exit_code, 0);
    // Short default shows clean worktrees under Nothing found; --verbose expands full tip-age tables.
    let rendered_default = render_human_report(&rep, false, false);
    assert!(rendered_default.contains("Nothing found (4)"));
    let rendered = render_human_report(&rep, true, false);
    assert_epistemic_wording(&rendered, "tip age buckets");
    assert!(
        rendered.contains("TIP COMMITTED"),
        "missing column:\n{rendered}"
    );
    assert!(rendered.contains("14d"), "missing 14d bucket:\n{rendered}");
    assert!(rendered.contains("3h"), "missing 3h bucket:\n{rendered}");
    assert!(rendered.contains("2y"), "missing 2y bucket:\n{rendered}");
    assert!(
        rendered.contains("future (clock skew?)"),
        "missing future clock skew bucket:\n{rendered}"
    );
    assert!(
        rendered.contains(
            "Agent sessions: not checked — Straytree has no session evidence; a clean row does not show a worktree is unused."
        ),
        "missing required agent sessions footer:\n{rendered}"
    );
    assert!(
        rendered.contains("committer date") && rendered.contains("not activity evidence"),
        "missing committer date caveat in footer:\n{rendered}"
    );

    // Fault on `git log` -> git_command_failed (exit 2), cell shows "unknown", review findings retained.
    fs::write(main_wt.join("dirty.txt"), "wip\n").unwrap();
    let shim_dir = root.join("shim-log-fault");
    let shim = create_git_fault_shim(&shim_dir, "log", None, "echo 'log broke' >&2\nexit 128");
    let rep_fault = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            now_unix: Some(now),
            git_bin: Some(shim),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_fault.exit_code, 2);
    assert!(
        rep_fault.stores[0]
            .worktrees
            .iter()
            .flat_map(|w| &w.findings)
            .any(|f| {
                f.code == EvidenceCode::GitCommandFailed
                    && f.failure_context == Some(FailureContext::TipTimestampCheck)
            }),
        "git log fault must emit TipTimestampCheck failure"
    );
    assert!(
        rep_fault.stores[0]
            .worktrees
            .iter()
            .flat_map(|w| &w.findings)
            .any(|f| f.code == EvidenceCode::DirtyWorktree),
        "git log fault must retain dirty_worktree finding"
    );
    let fault_txt = render_human_report(&rep_fault, true, false);
    assert!(
        fault_txt.contains("unknown"),
        "git log fault must show unknown in TIP COMMITTED:\n{fault_txt}"
    );
    let fault_short = render_human_report(&rep_fault, false, false);
    assert!(
        fault_short.contains("Couldn't check")
            && fault_short.contains("could not read commit timestamp"),
        "git log fault must appear in short default Couldn't check:\n{fault_short}"
    );
}

#[test]
fn overview_columns_present_omitted_per_collector_and_states_zero_write_and_determinism() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts_old = 1_500_000_000i64; // fixed far in the past -> deterministic "Ny" via CLI too!

    // Store 1: standard repo with cache dir, stale wt, skipped filter wt, and live listener.
    let (_, main_wt) = init_origin_and_clone_at(root, "01-collector-repo", Some(ts_old));
    let nm = main_wt.join("node_modules").join("pkg");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("index.js"), vec![b'x'; 4096]).unwrap();

    let stale_wt = ws.join("01-stale-wt");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/stale",
            stale_wt.to_str().unwrap(),
            "main",
        ],
        Some(ts_old),
    );
    fs::remove_dir_all(&stale_wt).unwrap();

    // Store 2: unborn repository (no commits yet)
    let unborn = ws.join("02-unborn");
    fs::create_dir_all(&unborn).unwrap();
    git_setup_at(&unborn, &["init", "-b", "main"], None);

    // Store 3: bare repository + repo with configured filter (skipped state)
    let (_, filter_wt) = init_origin_and_clone_at(root, "03-filter-repo", Some(ts_old));
    git_setup_at(&filter_wt, &["config", "filter.demo.clean", "cat"], None);

    let before = snapshot_hashes(root);
    let ws_s = ws.to_str().unwrap();

    // 1. --verbose overview alone: includes PATH unredacted, omits VS BASE, CACHE, LIVE.
    let ov_only = run_cli(&["--verbose", "--color=never", ws_s]);
    let ov_only_txt = String::from_utf8_lossy(&ov_only.stdout);
    assert_epistemic_wording(&ov_only_txt, "overview only");
    let wt_header_only = ov_only_txt
        .lines()
        .find(|l| l.trim_start().starts_with("WORKTREE"))
        .expect("missing WORKTREE header");
    let br_header_only = ov_only_txt
        .lines()
        .find(|l| l.trim_start().starts_with("BRANCH"))
        .expect("missing BRANCH header");
    assert!(wt_header_only.contains("PATH"));
    assert!(wt_header_only.contains("HEAD"));
    assert!(wt_header_only.contains("STATE"));
    assert!(wt_header_only.contains("OUTSIDE CACHED"));
    assert!(wt_header_only.contains("TIP COMMITTED"));
    assert!(!wt_header_only.contains("VS BASE"));
    assert!(!wt_header_only.contains("  CACHE"));
    assert!(!wt_header_only.contains("  LIVE"));
    assert!(br_header_only.contains("CHECKED OUT"));
    assert!(br_header_only.contains("UPSTREAM"));
    assert!(br_header_only.contains("OUTSIDE CACHED"));
    assert!(br_header_only.contains("TIP COMMITTED"));
    assert!(!br_header_only.contains("VS BASE"));
    assert!(ov_only_txt.contains("stale"));
    assert!(ov_only_txt.contains("unborn"));
    assert!(ov_only_txt.contains("skipped"));
    assert!(ov_only_txt.contains("Branches: none (unborn)"));

    // 2. --verbose --base origin/main: adds VS BASE, still omits CACHE and LIVE.
    let ov_base = run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    let ov_base_txt = String::from_utf8_lossy(&ov_base.stdout);
    let wt_header_base = ov_base_txt
        .lines()
        .find(|l| l.trim_start().starts_with("WORKTREE"))
        .expect("missing WORKTREE header");
    let br_header_base = ov_base_txt
        .lines()
        .find(|l| l.trim_start().starts_with("BRANCH"))
        .expect("missing BRANCH header");
    assert!(wt_header_base.contains("VS BASE"));
    assert!(br_header_base.contains("VS BASE"));
    assert!(!wt_header_base.contains("  CACHE"));
    assert!(!wt_header_base.contains("  LIVE"));

    // 3. --verbose --weight: adds CACHE, omits VS BASE and LIVE.
    let ov_weight = run_cli(&["--verbose", "--weight", "--color=never", ws_s]);
    let ov_weight_txt = String::from_utf8_lossy(&ov_weight.stdout);
    let wt_header_weight = ov_weight_txt
        .lines()
        .find(|l| l.trim_start().starts_with("WORKTREE"))
        .expect("missing WORKTREE header");
    assert!(wt_header_weight.contains("  CACHE"));
    assert!(ov_weight_txt.contains("4.0 KiB"));
    assert!(!wt_header_weight.contains("VS BASE"));
    assert!(!wt_header_weight.contains("  LIVE"));

    // 4. --verbose --processes --weight --base origin/main with a live listener:
    let listener = LoopbackListener::spawn_in(&main_wt);
    let ov_all = run_cli(&[
        "--verbose",
        "--base",
        "origin/main",
        "--weight",
        "--processes",
        "--color=never",
        ws_s,
    ]);
    let ov_all_txt = String::from_utf8_lossy(&ov_all.stdout);
    let wt_header_all = ov_all_txt
        .lines()
        .find(|l| l.trim_start().starts_with("WORKTREE"))
        .expect("missing WORKTREE header");
    assert!(wt_header_all.contains("VS BASE"));
    assert!(wt_header_all.contains("  CACHE"));
    assert!(wt_header_all.contains("  LIVE"));
    if let Some(ref l) = listener {
        let port_s = l.port.to_string();
        assert!(
            ov_all_txt.contains(&port_s) || ov_all_txt.contains("process_inspection_unavailable"),
            "expected live listener port {port_s} or process_inspection_unavailable:\n{ov_all_txt}"
        );
    }
    drop(listener);

    // Zero-write SHA-256 invariant across all overview/base/weight/processes scans.
    let after = snapshot_hashes(root);
    assert_eq!(before, after, "zero-write SHA-256 invariant violated");

    // Determinism across --jobs=1 and --jobs=8 with the same fixed `now_unix`.
    let fixed_now = 1_800_000_000i64;
    for redact in [false, true] {
        let r1 = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                redact,
                weight: true,
                base_ref: Some("origin/main".to_owned()),
                now_unix: Some(fixed_now),
                jobs: Some(1),
                ..AuditOptions::default()
            },
        );
        let r8 = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                redact,
                weight: true,
                base_ref: Some("origin/main".to_owned()),
                now_unix: Some(fixed_now),
                jobs: Some(8),
                ..AuditOptions::default()
            },
        );
        assert_eq!(
            render_human_report(&r1, false, false),
            render_human_report(&r8, false, false),
            "jobs=1 vs jobs=8 diverged (redact={redact})"
        );
    }

    // CLI --jobs 1 vs --jobs 8 determinism with far-in-the-past commits.
    let cli_j1 = run_cli(&[
        "--redact",
        "--base",
        "origin/main",
        "--weight",
        "--jobs",
        "1",
        "--color=never",
        ws_s,
    ]);
    let cli_j8 = run_cli(&[
        "--redact",
        "--base",
        "origin/main",
        "--weight",
        "--jobs",
        "8",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(cli_j1.status.code(), cli_j8.status.code());
    assert_eq!(
        cli_j1.stdout, cli_j8.stdout,
        "CLI --jobs 1 vs --jobs 8 stdout diverged"
    );
}

#[test]
fn overview_handles_bare_failed_status_and_blocked_processes_honestly() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts_old = 1_700_000_000i64;
    let now = 1_710_000_000i64;

    // 1. Bare hub + linked worktree
    let (origin, seed) = init_origin_and_clone_at(root, "seed-for-bare", Some(ts_old));
    fs::remove_dir_all(&seed).unwrap();
    let bare_hub = ws.join("hub.git");
    git_setup_at(
        &ws,
        &["clone", "--bare", origin.to_str().unwrap(), "hub.git"],
        Some(ts_old),
    );
    let linked = ws.join("hub-main");
    git_setup_at(
        &bare_hub,
        &["worktree", "add", linked.to_str().unwrap(), "main"],
        Some(ts_old),
    );

    let rep_bare = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            base_ref: Some("main".to_owned()),
            now_unix: Some(now),
            ..AuditOptions::default()
        },
    );
    let txt_bare = render_human_report(&rep_bare, true, false);
    assert_epistemic_wording(&txt_bare, "bare hub overview");
    assert!(
        txt_bare.contains("[bare]"),
        "missing bare flag:\n{txt_bare}"
    );
    assert!(txt_bare.contains("bare"), "missing bare state:\n{txt_bare}");

    // 2. Status failure -> STATE is "failed", exit 2.
    let shim_dir = root.join("shim-status-fail");
    let shim = create_git_fault_shim(
        &shim_dir,
        "status",
        None,
        "echo 'status broke' >&2\nexit 128",
    );
    let rep_status_fail = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            now_unix: Some(now),
            git_bin: Some(shim),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_status_fail.exit_code, 2);
    let txt_fail = render_human_report(&rep_status_fail, true, false);
    assert!(
        txt_fail.contains("failed"),
        "status failure must render `failed` in STATE column:\n{txt_fail}"
    );
}
