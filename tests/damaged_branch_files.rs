//! Damaged or unreadable branch files (`refs/heads/...`), unreadable branch folders, and damaged
//! stash refs (`refs/stash`) must never silently hide commits: Straytree reports a failed check
//! and exits 2 while keeping healthy findings, avoiding false alarms, and respecting redaction.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

/// Restores permissions on drop so `TempDir` cleanup always succeeds even if a test fails.
struct PermissionGuard {
    path: PathBuf,
    mode: u32,
}

impl PermissionGuard {
    fn set(path: &Path, new_mode: u32, restore_mode: u32) -> Self {
        fs::set_permissions(path, fs::Permissions::from_mode(new_mode)).unwrap();
        Self {
            path: path.to_path_buf(),
            mode: restore_mode,
        }
    }
}

impl Drop for PermissionGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

fn git_output(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("git spawn")
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_output(dir, args);
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

struct CliRun {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_cli(ws: &Path, extra_args: &[&str]) -> CliRun {
    run_cli_with_env(ws, extra_args, &[])
}

fn run_cli_with_env(ws: &Path, extra_args: &[&str], extra_env: &[(&str, &str)]) -> CliRun {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_straytree"));
    cmd.arg("--color=never")
        .args(extra_args)
        .arg(ws)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn straytree");
    CliRun {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

fn run_json(ws: &Path, extra_args: &[&str]) -> (i32, Value) {
    run_json_with_env(ws, extra_args, &[])
}

fn run_json_with_env(ws: &Path, extra_args: &[&str], extra_env: &[(&str, &str)]) -> (i32, Value) {
    let mut args = vec!["--json"];
    args.extend_from_slice(extra_args);
    let res = run_cli_with_env(ws, &args, extra_env);
    assert!(
        !res.stdout.is_empty(),
        "empty stdout (exit {}): stderr={}",
        res.code,
        res.stderr
    );
    let json: Value = serde_json::from_str(&res.stdout)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", res.stdout));
    assert_eq!(
        Some(res.code as i64),
        json["exit_code"].as_i64(),
        "process exit {} != report.exit_code {}: {}",
        res.code,
        json["exit_code"],
        res.stdout
    );
    assert_eq!(json["schema_version"], "0.3");
    assert_eq!(json["mode"], "read_only_local");
    (res.code, json)
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn assert_safe_human_wording(text: &str) {
    let lower = text.to_lowercase();
    for forbidden in [
        "work was lost",
        "safe to delete",
        "ready to delete",
        "branch -d",
        "worktree prune",
        "worktree repair",
        "git gc",
        "branch_commit_check",
        "branch_list_check",
        "stash_check",
        "git_command_failed",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden text `{forbidden}` in:\n{text}"
        );
    }
}

fn all_findings(json: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    if let Some(errs) = json["unscoped_errors"].as_array() {
        out.extend(errs);
    }
    if let Some(stores) = json["stores"].as_array() {
        for st in stores {
            if let Some(fs) = st["findings"].as_array() {
                out.extend(fs);
            }
            if let Some(wts) = st["worktrees"].as_array() {
                for wt in wts {
                    if let Some(fs) = wt["findings"].as_array() {
                        out.extend(fs);
                    }
                }
            }
        }
    }
    out
}

fn findings_with_context<'a>(json: &'a Value, ctx: &str) -> Vec<&'a Value> {
    all_findings(json)
        .into_iter()
        .filter(|f| f["code"] == "git_command_failed" && f["failure_context"] == ctx)
        .collect()
}

fn run_json_bounded(ws: &Path, extra_args: &[&str]) -> (i32, Value) {
    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_straytree"))
        .args(["--json", "--timeout", "2"])
        .args(extra_args)
        .arg(ws)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let limit = Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("scan hung on special file");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = child.wait_with_output().unwrap();
    let code = status.code().expect("exit code");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(Some(code as i64), json["exit_code"].as_i64());
    (code, json)
}

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    ws: PathBuf,
    app: PathBuf,
}

impl Fixture {
    fn new() -> Self {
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

    fn create_unpushed_branch(&self, name: &str) {
        git(&self.app, &["checkout", "-b", name]);
        git(&self.app, &["commit", "--allow-empty", "-m", "unpushed"]);
        git(&self.app, &["checkout", "main"]);
    }

    fn add_branch_worktree(&self, name: &str, path: &Path) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        git(
            &self.app,
            &["worktree", "add", "-b", name, path.to_str().unwrap()],
        );
        fs::write(path.join("branch.txt"), "branch work\n").unwrap();
        git(path, &["add", "branch.txt"]);
        git(path, &["commit", "-m", "unpushed branch commit"]);
        path.to_path_buf()
    }
}

#[derive(Clone, Copy)]
enum RefDamage {
    Empty,
    Garbled,
    TruncatedOid,
    Unreadable,
    Fifo,
    TooLarge,
}

impl RefDamage {
    const ALL: [Self; 6] = [
        Self::Empty,
        Self::Garbled,
        Self::TruncatedOid,
        Self::Unreadable,
        Self::Fifo,
        Self::TooLarge,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Garbled => "garbled",
            Self::TruncatedOid => "truncated-oid",
            Self::Unreadable => "unreadable",
            Self::Fifo => "fifo",
            Self::TooLarge => "too-large",
        }
    }

    fn apply(self, path: &Path) -> Option<PermissionGuard> {
        match self {
            Self::Empty => {
                fs::write(path, "").unwrap();
                None
            }
            Self::Garbled => {
                fs::write(path, "not-a-commit-id\n").unwrap();
                None
            }
            Self::TruncatedOid => {
                let raw = fs::read_to_string(path).unwrap();
                fs::write(path, &raw[..16.min(raw.len())]).unwrap();
                None
            }
            Self::Unreadable => Some(PermissionGuard::set(path, 0o000, 0o644)),
            Self::Fifo => {
                fs::remove_file(path).unwrap();
                assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
                None
            }
            Self::TooLarge => {
                let f = fs::File::create(path).unwrap();
                f.set_len((1 << 20) + 64).unwrap();
                None
            }
        }
    }
}

#[test]
fn damaged_loose_branch_not_checked_out_exits_2_and_reports_once() {
    for damage in RefDamage::ALL {
        let fx = Fixture::new();
        fx.create_unpushed_branch("feat");
        let ref_path = fx.app.join(".git/refs/heads/feat");
        let _guard = damage.apply(&ref_path);
        if matches!(damage, RefDamage::Unreadable) && fs::File::open(&ref_path).is_ok() {
            continue;
        }

        let (code, json) = if matches!(damage, RefDamage::Fifo) {
            run_json_bounded(&fx.ws, &[])
        } else {
            run_json(&fx.ws, &[])
        };
        assert_eq!(code, 2, "branch {}: {json}", damage.label());
        assert_eq!(json["collectors"]["git"], "incomplete");

        let store = &json["stores"][0];
        assert_eq!(store["status"], "unknown");
        let branches = store["branches"].as_array().unwrap();
        let feat = branches
            .iter()
            .find(|b| b["label"] == "feat")
            .unwrap_or_else(|| {
                panic!("missing damaged branch `feat` ({}): {json}", damage.label())
            });
        assert!(feat["outside_cached_count"].is_null(), "{feat}");
        assert!(feat["tip_committed_unix"].is_null(), "{feat}");
        assert!(feat.get("worktree_id").is_none(), "{feat}");
        assert!(
            branches.iter().any(|b| b["label"] == "main"),
            "healthy branch main missing: {json}"
        );

        let bcc = findings_with_context(&json, "branch_commit_check");
        assert_eq!(bcc.len(), 1, "branch {}: {json}", damage.label());
        assert_eq!(bcc[0]["branch"]["branch_id"], feat["branch_id"]);
        assert_eq!(bcc[0]["branch"]["label"], "feat");
        assert!(bcc[0]["branch"].get("worktree_id").is_none());

        // Must not fabricate missing-upstream or unborn findings for a damaged branch.
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "branch_missing_upstream" && f["code"] != "unborn_branch"),
            "spurious finding for {}: {json}",
            damage.label()
        );

        if !matches!(damage, RefDamage::Fifo) {
            let short = run_cli(&fx.ws, &[]);
            assert_eq!(short.code, 2, "short {}: {}", damage.label(), short.stdout);
            assert_safe_human_wording(&short.stdout);
            assert!(
                short.stdout.contains("feat") && short.stdout.contains("could not read"),
                "short {}:\n{}",
                damage.label(),
                short.stdout
            );

            let verbose = run_cli(&fx.ws, &["--verbose"]);
            assert_eq!(verbose.code, 2);
            assert_safe_human_wording(&verbose.stdout);
            let flat = one_line(&verbose.stdout);
            assert!(
                flat.contains("feat") && flat.contains("could not read"),
                "verbose {}:\n{}",
                damage.label(),
                verbose.stdout
            );
            assert!(
                !flat.contains("no upstream set") && !flat.contains("no commits yet"),
                "verbose {} claimed unread fact:\n{}",
                damage.label(),
                verbose.stdout
            );
        }
    }
}

#[test]
fn several_damaged_and_nested_branches_next_to_healthy_unpushed_are_deterministic() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("z-broken");
    fx.create_unpushed_branch("team/feat");
    fx.create_unpushed_branch("a-broken");
    fx.create_unpushed_branch("healthy-work");

    fs::write(fx.app.join(".git/refs/heads/z-broken"), "").unwrap();
    fs::write(fx.app.join(".git/refs/heads/team/feat"), "corrupt\n").unwrap();
    let a_path = fx.app.join(".git/refs/heads/a-broken");
    let _guard = PermissionGuard::set(&a_path, 0o000, 0o644);
    let readable_as_root = fs::File::open(&a_path).is_ok();

    let (code1, json1) = run_json(&fx.ws, &["--jobs=1"]);
    let (code8, json8) = run_json(&fx.ws, &["--jobs=8"]);
    assert_eq!(code1, 2);
    assert_eq!(code8, 2);
    assert_eq!(json1, json8, "JSON must be independent of --jobs");

    let short1 = run_cli(&fx.ws, &["--jobs=1"]);
    let short8 = run_cli(&fx.ws, &["--jobs=8"]);
    assert_eq!(short1.code, 2);
    assert_eq!(short1.stdout, short8.stdout);
    assert_safe_human_wording(&short1.stdout);

    let verbose1 = run_cli(&fx.ws, &["--verbose", "--jobs=1"]);
    let verbose8 = run_cli(&fx.ws, &["--verbose", "--jobs=8"]);
    assert_eq!(verbose1.code, 2);
    assert_eq!(verbose1.stdout, verbose8.stdout);
    assert_safe_human_wording(&verbose1.stdout);

    let store = &json1["stores"][0];
    let labels: Vec<&str> = store["branches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["label"].as_str().unwrap())
        .collect();
    assert_eq!(
        labels,
        vec!["a-broken", "healthy-work", "main", "team/feat", "z-broken"]
    );

    // Healthy unpushed branch is still reported as before.
    assert!(
        store["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "branch_outside_cached_refs"
                && f["branch"]["label"] == "healthy-work"
                && f["commit_count"] == 1),
        "{store}"
    );

    let expected_damaged: Vec<&str> = if readable_as_root {
        vec!["team/feat", "z-broken"]
    } else {
        vec!["a-broken", "team/feat", "z-broken"]
    };
    let bcc: Vec<&str> = findings_with_context(&json1, "branch_commit_check")
        .into_iter()
        .map(|f| f["branch"]["label"].as_str().unwrap())
        .collect();
    assert_eq!(bcc, expected_damaged, "{json1}");

    for out in [&short1.stdout, &verbose1.stdout] {
        assert!(out.contains("healthy-work"), "{out}");
        assert!(out.contains("1 commit not on any remote"), "{out}");
        for br in &expected_damaged {
            assert!(out.contains(br), "missing `{br}` in:\n{out}");
        }
    }
}

#[test]
fn unreadable_branch_folder_and_unreadable_refs_heads_exit_2() {
    // 1. Subfolder `refs/heads/team/` unreadable (modes 000 and 111) while `main` is healthy.
    for mode in [0o000, 0o111] {
        let fx = Fixture::new();
        fx.create_unpushed_branch("team/secret");
        let team_dir = fx.app.join(".git/refs/heads/team");
        let _guard = PermissionGuard::set(&team_dir, mode, 0o755);
        if fs::read_dir(&team_dir).is_ok() {
            continue;
        }

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "team mode {mode:o}: {json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let blc = findings_with_context(&json, "branch_list_check");
        assert_eq!(blc.len(), 1, "team mode {mode:o}: {json}");
        // Healthy `main` is still listed.
        assert!(
            json["stores"][0]["branches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["label"] == "main"),
            "{json}"
        );

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("refs/heads/team") && short.stdout.contains("could not read"),
            "short mode {mode:o}:\n{}",
            short.stdout
        );

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        assert!(
            one_line(&verbose.stdout).contains("refs/heads/team"),
            "verbose mode {mode:o}:\n{}",
            verbose.stdout
        );
    }

    // 2. `refs/heads` itself unreadable (modes 000 and 111) must exit 2 and NOT claim unborn.
    for mode in [0o000, 0o111] {
        let fx = Fixture::new();
        let heads_dir = fx.app.join(".git/refs/heads");
        let _guard = PermissionGuard::set(&heads_dir, mode, 0o755);
        if fs::read_dir(&heads_dir).is_ok() {
            continue;
        }

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "refs/heads mode {mode:o}: {json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert!(
            !findings_with_context(&json, "branch_list_check").is_empty(),
            "{json}"
        );
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "unborn_branch"),
            "unreadable refs/heads must not report unborn_branch: {json}"
        );
        let wt = &json["stores"][0]["worktrees"][0];
        assert!(
            wt.get("head").is_none_or(|h| h["kind"] != "unborn"),
            "unreadable refs/heads must not mark checkout unborn: {wt}"
        );
    }
}

#[test]
fn checkout_on_damaged_branch_all_four_cases_are_consistent_and_never_unborn() {
    // Case B1: Main checkout on the ONLY branch (`main`), damaged -> exit 2, NOT unborn!
    {
        let fx = Fixture::new();
        fs::write(fx.app.join(".git/refs/heads/main"), "").unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "main only damaged: {json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let store = &json["stores"][0];
        let wt = &store["worktrees"][0];
        let br = &store["branches"][0];
        assert_eq!(br["label"], "main");
        assert_eq!(br["worktree_id"], wt["worktree_id"]);
        assert!(br["outside_cached_count"].is_null());
        assert!(br["tip_committed_unix"].is_null());
        assert_eq!(wt["head"]["kind"], "branch", "{wt}");
        assert_eq!(wt["head"]["branch_id"], br["branch_id"], "{wt}");
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "unborn_branch"),
            "must not emit unborn_branch: {json}"
        );
        let bcc = findings_with_context(&json, "branch_commit_check");
        assert_eq!(bcc.len(), 1, "must report once: {json}");
        assert_eq!(bcc[0]["branch"]["branch_id"], br["branch_id"]);
        assert_eq!(bcc[0]["branch"]["label"], "main");
        assert_eq!(bcc[0]["branch"]["worktree_id"], wt["worktree_id"]);

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("main") && short.stdout.contains("could not read"),
            "{}",
            short.stdout
        );
        assert!(
            !short.stdout.contains("no commits yet"),
            "must not say no commits yet:\n{}",
            short.stdout
        );

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        assert!(!verbose.stdout.contains("unborn"), "{}", verbose.stdout);
        assert!(verbose.stdout.contains("main"), "{}", verbose.stdout);
    }

    // Case B2: Main checkout on damaged branch `feat` alongside healthy `main`.
    {
        let fx = Fixture::new();
        git(&fx.app, &["checkout", "-b", "feat"]);
        git(&fx.app, &["commit", "--allow-empty", "-m", "unpushed"]);
        fs::write(fx.app.join(".git/refs/heads/feat"), "").unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        let store = &json["stores"][0];
        let wt = &store["worktrees"][0];
        let feat = store["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["label"] == "feat")
            .unwrap();
        assert_eq!(wt["head"]["kind"], "branch");
        assert_eq!(wt["head"]["branch_id"], feat["branch_id"]);
        assert_eq!(feat["worktree_id"], wt["worktree_id"]);
        let bcc = findings_with_context(&json, "branch_commit_check");
        assert_eq!(bcc.len(), 1, "{json}");
        assert_eq!(bcc[0]["branch"]["worktree_id"], wt["worktree_id"]);
    }

    // Case C: Linked worktree on damaged branch `feat`, folder PRESENT (with untracked file).
    {
        let fx = Fixture::new();
        let wt_dir = fx.add_branch_worktree("feat", &fx.ws.join("wt-present"));
        fs::write(wt_dir.join("draft.txt"), "unsaved\n").unwrap();
        fs::write(fx.app.join(".git/refs/heads/feat"), "").unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        let store = &json["stores"][0];
        let wt = store["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"].as_str() == wt_dir.to_str())
            .unwrap();
        let feat = store["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["label"] == "feat")
            .unwrap();
        assert_eq!(wt["head"]["kind"], "branch", "{wt}");
        assert_eq!(wt["head"]["branch_id"], feat["branch_id"], "{wt}");
        assert_eq!(feat["worktree_id"], wt["worktree_id"], "{feat}");
        assert!(
            wt["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "dirty_worktree"),
            "dirty worktree finding must be preserved: {wt}"
        );
        let bcc = findings_with_context(&json, "branch_commit_check");
        assert_eq!(bcc.len(), 1, "must report once: {json}");
        assert_eq!(bcc[0]["branch"]["label"], "feat");
        assert_eq!(bcc[0]["branch"]["worktree_id"], wt["worktree_id"]);

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("wt-present")
                && short.stdout.contains("feat")
                && short.stdout.contains("could not read"),
            "{}",
            short.stdout
        );
    }

    // Case D: Linked worktree on damaged branch `feat`, folder MISSING.
    {
        let fx = Fixture::new();
        let wt_dir = fx.add_branch_worktree("feat", &fx.ws.join("wt-missing"));
        fs::remove_dir_all(&wt_dir).unwrap();
        fs::write(fx.app.join(".git/refs/heads/feat"), "").unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        let store = &json["stores"][0];
        let wt = store["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"].as_str() == wt_dir.to_str())
            .unwrap();
        let feat = store["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["label"] == "feat")
            .unwrap();
        assert_eq!(wt["stale"], true);
        assert_eq!(wt["head"]["kind"], "branch", "{wt}");
        assert_eq!(wt["head"]["branch_id"], feat["branch_id"], "{wt}");
        assert!(feat.get("worktree_id").is_none(), "{feat}");
        assert!(
            wt["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "stale_worktree_registration"),
            "{wt}"
        );
        let bcc = findings_with_context(&json, "branch_commit_check");
        assert_eq!(
            bcc.len(),
            1,
            "must not duplicate branch_commit_check: {json}"
        );
        assert_eq!(bcc[0]["branch"]["label"], "feat");
        assert!(
            findings_with_context(&json, "worktree_record_check").is_empty(),
            "{json}"
        );

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(short.stdout.contains("wt-missing"), "{}", short.stdout);
        assert!(
            short.stdout.contains("feat") && short.stdout.contains("could not read"),
            "{}",
            short.stdout
        );

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        assert!(verbose.stdout.contains("feat"), "{}", verbose.stdout);
        assert!(!verbose.stdout.contains("unborn"), "{}", verbose.stdout);
    }

    // Main checkout on `team/feat` when `refs/heads/team/` is chmod 000 -> NOT unborn, exit 2.
    {
        let fx = Fixture::new();
        git(&fx.app, &["checkout", "-b", "team/feat"]);
        git(&fx.app, &["commit", "--allow-empty", "-m", "unpushed"]);
        let team_dir = fx.app.join(".git/refs/heads/team");
        let _guard = PermissionGuard::set(&team_dir, 0o000, 0o755);
        if fs::read_dir(&team_dir).is_err() {
            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "{json}");
            assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
            let wt = &json["stores"][0]["worktrees"][0];
            assert!(
                wt.get("head").is_none_or(|h| h["kind"] != "unborn"),
                "must not mark checkout unborn: {wt}"
            );
            assert!(
                all_findings(&json)
                    .into_iter()
                    .all(|f| f["code"] != "unborn_branch")
            );
        }
    }
}

#[test]
fn damaged_stash_ref_exits_2_with_stash_check() {
    for damage in [
        RefDamage::Empty,
        RefDamage::Garbled,
        RefDamage::Unreadable,
        RefDamage::Fifo,
    ] {
        let fx = Fixture::new();
        fs::write(fx.app.join("README.md"), "modified\n").unwrap();
        git(&fx.app, &["stash", "push", "-m", "saved work"]);
        let stash_ref = fx.app.join(".git/refs/stash");
        assert!(stash_ref.exists());
        let _guard = damage.apply(&stash_ref);
        if matches!(damage, RefDamage::Unreadable) && fs::File::open(&stash_ref).is_ok() {
            continue;
        }

        let (code, json) = if matches!(damage, RefDamage::Fifo) {
            run_json_bounded(&fx.ws, &[])
        } else {
            run_json(&fx.ws, &[])
        };
        assert_eq!(code, 2, "stash {}: {json}", damage.label());
        assert_eq!(json["collectors"]["git"], "incomplete");
        let store = &json["stores"][0];
        assert!(
            store["stashes"].is_null(),
            "stash {}: {store}",
            damage.label()
        );
        let sc = findings_with_context(&json, "stash_check");
        assert_eq!(sc.len(), 1, "stash {}: {json}", damage.label());

        if !matches!(damage, RefDamage::Fifo) {
            let short = run_cli(&fx.ws, &[]);
            assert_eq!(short.code, 2);
            assert_safe_human_wording(&short.stdout);
            assert!(
                short.stdout.contains("could not read stashes"),
                "short stash {}:\n{}",
                damage.label(),
                short.stdout
            );
            let verbose = run_cli(&fx.ws, &["--verbose"]);
            assert_eq!(verbose.code, 2);
            assert_safe_human_wording(&verbose.stdout);
            assert!(
                verbose.stdout.contains("could not read stashes"),
                "verbose stash {}:\n{}",
                damage.label(),
                verbose.stdout
            );
        }
    }
}

#[test]
fn bare_repository_reports_damaged_branch_unreadable_folder_and_damaged_stash() {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let ws = root.join("workspace");
    let origin = root.join("origin.git");
    let seed = root.join("seed");
    let hub = ws.join("hub.git");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    git(
        &root,
        &["clone", origin.to_str().unwrap(), seed.to_str().unwrap()],
    );
    fs::write(seed.join("README.md"), "seed\n").unwrap();
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-m", "initial"]);
    git(&seed, &["push", "-u", "origin", "main"]);
    git(
        &root,
        &[
            "clone",
            "--bare",
            origin.to_str().unwrap(),
            hub.to_str().unwrap(),
        ],
    );
    git(
        &hub,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git(&hub, &["fetch", "origin"]);

    // Create a local branch `team/feat` in the bare repo and damage it, plus an empty `refs/stash`.
    let main_oid = git(&hub, &["rev-parse", "refs/heads/main"]);
    git(&hub, &["update-ref", "refs/heads/team/feat", &main_oid]);
    fs::write(hub.join("refs/heads/team/feat"), "").unwrap();
    fs::write(hub.join("refs/stash"), "").unwrap();

    let (code, json) = run_json(&ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let store = &json["stores"][0];
    assert!(store["stashes"].is_null());
    assert_eq!(findings_with_context(&json, "stash_check").len(), 1);
    let bcc = findings_with_context(&json, "branch_commit_check");
    assert_eq!(bcc.len(), 1, "{json}");
    assert_eq!(bcc[0]["branch"]["label"], "team/feat");

    let short = run_cli(&ws, &[]);
    assert_eq!(short.code, 2);
    assert_safe_human_wording(&short.stdout);
    assert!(short.stdout.contains("team/feat"), "{}", short.stdout);
    assert!(
        short.stdout.contains("could not read stashes"),
        "{}",
        short.stdout
    );

    let verbose = run_cli(&ws, &["--verbose"]);
    assert_eq!(verbose.code, 2);
    assert_safe_human_wording(&verbose.stdout);
    assert!(verbose.stdout.contains("team/feat"), "{}", verbose.stdout);

    // Also verify unreadable branch folder in the bare repository.
    let team_dir = hub.join("refs/heads/team");
    let _guard = PermissionGuard::set(&team_dir, 0o000, 0o755);
    if fs::read_dir(&team_dir).is_err() {
        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
    }
}

#[test]
fn base_comparison_with_damaged_branch_marks_base_incomplete_and_keeps_healthy() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("broken");
    fx.create_unpushed_branch("ahead");
    fs::write(fx.app.join(".git/refs/heads/broken"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &["--base", "origin/main"]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    assert_eq!(json["collectors"]["base"], "incomplete");
    let branches = json["stores"][0]["branches"].as_array().unwrap();
    let broken = branches.iter().find(|b| b["label"] == "broken").unwrap();
    assert_eq!(broken["vs_base"]["status"], "failed", "{broken}");
    let ahead = branches.iter().find(|b| b["label"] == "ahead").unwrap();
    assert_eq!(ahead["vs_base"]["status"], "compared", "{ahead}");
    assert_eq!(ahead["vs_base"]["ahead"], 1, "{ahead}");

    // Also verify when the checked-out branch itself is damaged.
    fs::write(fx.app.join(".git/refs/heads/main"), "").unwrap();
    let (code, json) = run_json(&fx.ws, &["--base", "origin/main"]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["base"], "incomplete");
    let wt = &json["stores"][0]["worktrees"][0];
    assert_eq!(wt["vs_base"]["status"], "failed", "{wt}");
}

#[test]
fn identity_key_gives_damaged_branch_same_branch_key_as_when_healthy() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("feat");
    fx.create_unpushed_branch("team/nested");
    let key_file = fx.root.join("id.key");
    fs::write(&key_file, "0123456789abcdef0123456789abcdef").unwrap();
    let key_arg = key_file.to_str().unwrap();

    let (code_before, before) = run_json(&fx.ws, &["--identity-key", key_arg]);
    assert_eq!(code_before, 1);
    let key_of = |json: &Value, label: &str| -> String {
        json["stores"][0]["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["label"] == label)
            .unwrap()["branch_key"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let feat_key = key_of(&before, "feat");
    let nested_key = key_of(&before, "team/nested");

    fs::write(fx.app.join(".git/refs/heads/feat"), "").unwrap();
    fs::write(fx.app.join(".git/refs/heads/team/nested"), "bad\n").unwrap();

    let (code_after, after) = run_json(&fx.ws, &["--identity-key", key_arg]);
    assert_eq!(code_after, 2);
    assert_eq!(key_of(&after, "feat"), feat_key);
    assert_eq!(key_of(&after, "team/nested"), nested_key);

    let bcc = findings_with_context(&after, "branch_commit_check");
    assert_eq!(bcc.len(), 2);
    assert_eq!(bcc[0]["branch"]["branch_key"], feat_key);
    assert_eq!(bcc[1]["branch"]["branch_key"], nested_key);

    // Redacted keyed scan must keep the exact same branch_key values without labels.
    let (code_red, red) = run_json(&fx.ws, &["--redact", "--identity-key", key_arg]);
    assert_eq!(code_red, 2);
    let red_keys: Vec<&str> = red["stores"][0]["branches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["branch_key"].as_str().unwrap())
        .collect();
    assert!(red_keys.contains(&feat_key.as_str()), "{red}");
    assert!(red_keys.contains(&nested_key.as_str()), "{red}");
}

#[test]
fn redacted_output_hides_branch_names_and_paths_while_reporting_failures() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("secret-branch");
    fx.create_unpushed_branch("secret-team/hidden");
    fs::write(fx.app.join("README.md"), "change\n").unwrap();
    git(&fx.app, &["stash", "push", "-m", "secret stash"]);

    fs::write(fx.app.join(".git/refs/heads/secret-branch"), "").unwrap();
    fs::write(fx.app.join(".git/refs/stash"), "").unwrap();
    let team_dir = fx.app.join(".git/refs/heads/secret-team");
    let _guard = PermissionGuard::set(&team_dir, 0o000, 0o755);

    let (code, json) = run_json(&fx.ws, &["--redact"]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["redacted"], true);
    assert_eq!(json["collectors"]["git"], "incomplete");
    assert_eq!(findings_with_context(&json, "branch_commit_check").len(), 1);
    assert_eq!(findings_with_context(&json, "stash_check").len(), 1);
    if fs::read_dir(&team_dir).is_err() {
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
    }

    let json_text = serde_json::to_string(&json).unwrap();
    let short = run_cli(&fx.ws, &["--redact"]);
    let verbose = run_cli(&fx.ws, &["--redact", "--verbose"]);
    assert_eq!(short.code, 2);
    assert_eq!(verbose.code, 2);

    for out in [&json_text, &short.stdout, &verbose.stdout] {
        for secret in [
            "secret-branch",
            "secret-team",
            "hidden",
            fx.root.to_str().unwrap(),
            "refs/heads",
        ] {
            assert!(!out.contains(secret), "redaction leaked `{secret}`:\n{out}");
        }
    }
    for out in [&short.stdout, &verbose.stdout] {
        assert_safe_human_wording(out);
        assert!(out.contains("could not read"), "{out}");
        assert!(out.contains("could not read stashes"), "{out}");
    }
}

#[test]
fn empty_loose_branch_shadowing_packed_ref_is_reported_and_not_recovered() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("packed-then-damaged");
    git(&fx.app, &["pack-refs", "--all"]);
    let loose = fx.app.join(".git/refs/heads/packed-then-damaged");
    assert!(!loose.exists());
    fs::write(&loose, "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let br = json["stores"][0]["branches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "packed-then-damaged")
        .unwrap();
    // Must not recover commit ID from packed-refs or logs/.
    assert!(br["outside_cached_count"].is_null(), "{br}");
    assert!(br["tip_committed_unix"].is_null(), "{br}");
    assert_eq!(findings_with_context(&json, "branch_commit_check").len(), 1);
}

#[test]
fn damaged_branch_inside_symlinked_refs_dir_exits_2() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("feat");
    let real_refs = fx.root.join("external-refs");
    fs::rename(fx.app.join(".git/refs"), &real_refs).unwrap();
    symlink(&real_refs, fx.app.join(".git/refs")).unwrap();

    // Healthy when symlinked `refs` is intact.
    let (ok_code, ok_json) = run_json(&fx.ws, &[]);
    assert_eq!(ok_code, 1, "{ok_json}");
    assert_eq!(ok_json["collectors"]["git"], "completed");
    assert!(
        all_findings(&ok_json)
            .iter()
            .all(|f| f["code"] != "git_command_failed")
    );

    // Damaged branch inside symlinked `refs/heads/` must be caught.
    fs::write(real_refs.join("heads/feat"), "").unwrap();
    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(findings_with_context(&json, "branch_commit_check").len(), 1);
}

// =========================================================================
// NO FALSE ALARMS (must pass both before and after the change)
// =========================================================================

#[test]
fn no_false_alarm_for_packed_both_and_empty_folders() {
    let fx = Fixture::new();
    // Branch pushed to origin, then packed; another both packed and loose; empty dirs in refs/heads.
    git(&fx.app, &["checkout", "-b", "packed-only"]);
    git(&fx.app, &["push", "-u", "origin", "packed-only"]);
    git(&fx.app, &["checkout", "-b", "both-packed-and-loose"]);
    git(&fx.app, &["push", "-u", "origin", "both-packed-and-loose"]);
    git(&fx.app, &["checkout", "main"]);
    git(&fx.app, &["pack-refs", "--all"]);
    let oid = git(&fx.app, &["rev-parse", "refs/heads/both-packed-and-loose"]);
    fs::write(
        fx.app.join(".git/refs/heads/both-packed-and-loose"),
        format!("{oid}\n"),
    )
    .unwrap();
    fs::create_dir_all(fx.app.join(".git/refs/heads/empty/nested/dir")).unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "false alarm: {json}");
    assert_eq!(json["collectors"]["git"], "completed");
    assert!(all_findings(&json).is_empty(), "{json}");
}

#[test]
fn no_false_alarm_for_reftable_repository() {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let ws = root.join("workspace");
    let origin = root.join("origin.git");
    let app = ws.join("rt-app");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);

    // Skip cleanly on Git versions without `--ref-format=reftable` (e.g. Git 2.43).
    let init = git_output(
        &ws,
        &["init", "--ref-format=reftable", "-b", "main", "rt-app"],
    );
    if !init.status.success() {
        return;
    }
    assert!(
        app.join(".git/refs/heads").is_file(),
        "expected reftable plain file at refs/heads"
    );
    git(&app, &["remote", "add", "origin", origin.to_str().unwrap()]);
    fs::write(app.join("README.md"), "reftable\n").unwrap();
    git(&app, &["add", "README.md"]);
    git(&app, &["commit", "-m", "initial"]);
    git(&app, &["push", "-u", "origin", "main"]);

    let (code, json) = run_json(&ws, &[]);
    assert_eq!(code, 0, "false alarm on reftable repo: {json}");
    assert_eq!(json["collectors"]["git"], "completed");
    assert!(all_findings(&json).is_empty(), "{json}");
}

#[test]
fn no_false_alarm_for_lock_ds_store_and_invalid_branch_filenames() {
    let fx = Fixture::new();
    let heads = fx.app.join(".git/refs/heads");
    fs::write(heads.join("main.lock"), "").unwrap();
    fs::write(heads.join("feat.lock"), "partial").unwrap();
    fs::write(heads.join(".DS_Store"), "finder junk").unwrap();
    fs::write(heads.join(".hidden"), "").unwrap();
    fs::write(heads.join("feat (conflicted copy)"), "").unwrap();
    fs::write(heads.join("bad..name"), "").unwrap();
    fs::write(heads.join("bad@{name"), "").unwrap();
    fs::write(heads.join("trailing."), "").unwrap();
    fs::create_dir_all(heads.join("dir.lock")).unwrap();
    fs::write(heads.join("dir.lock/child"), "").unwrap();
    fs::create_dir_all(heads.join(".dotdir")).unwrap();
    fs::write(heads.join(".dotdir/child"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "false alarm on non-branch junk files: {json}");
    assert_eq!(json["collectors"]["git"], "completed");
    assert!(all_findings(&json).is_empty(), "{json}");
}

#[test]
fn no_false_alarm_for_symbolic_refs_prefer_symlink_refs_and_symlink_loop() {
    let fx = Fixture::new();
    // Dangling textual symbolic ref
    git(
        &fx.app,
        &["symbolic-ref", "refs/heads/alias", "refs/heads/none"],
    );
    // Live textual symbolic ref pointing to main (pushed, no upstream -> skip or give upstream)
    // Prefer symlink refs (both live and dangling)
    let _ = git_output(
        &fx.app,
        &[
            "-c",
            "core.preferSymlinkRefs=true",
            "symbolic-ref",
            "refs/heads/sym-live",
            "refs/heads/main",
        ],
    );
    let _ = git_output(
        &fx.app,
        &[
            "-c",
            "core.preferSymlinkRefs=true",
            "symbolic-ref",
            "refs/heads/sym-dangling",
            "refs/heads/none",
        ],
    );
    // Direct symlink loop inside refs/heads must not loop or false-alarm.
    symlink("loop-self", fx.app.join(".git/refs/heads/loop-self")).unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "false alarm on symbolic refs: {json}");
    assert_eq!(json["collectors"]["git"], "completed");
    assert!(
        all_findings(&json)
            .into_iter()
            .all(|f| f["code"] != "git_command_failed"),
        "{json}"
    );
}

#[test]
fn no_false_alarm_for_case_and_unicode_form_differences() {
    let fx = Fixture::new();
    let oid = git(&fx.app, &["rev-parse", "HEAD"]);

    // 1. NFD filename on disk (e.g. `cafe\u{0301}` where Git on macOS prints NFC `caf\u{00e9}`).
    let nfd = "cafe\u{0301}";
    fs::write(fx.app.join(".git/refs/heads").join(nfd), format!("{oid}\n")).unwrap();

    // 2. Mixed-case branch inside lowercase parent directory (case-insensitive FS).
    fs::create_dir_all(fx.app.join(".git/refs/heads/team")).unwrap();
    git(&fx.app, &["branch", "Team/Feat"]);
    // 3. Packed `MixedCase` plus loose `mixedcase` (healthy).
    git(&fx.app, &["branch", "MixedCase"]);
    git(&fx.app, &["pack-refs", "--all"]);
    fs::write(fx.app.join(".git/refs/heads/mixedcase"), format!("{oid}\n")).unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    // Exit 1 is expected because the new branches have no upstream set; must NEVER exit 2.
    assert_eq!(code, 1, "false alarm on case/Unicode refs: {json}");
    assert_eq!(json["collectors"]["git"], "completed");
    assert!(
        all_findings(&json)
            .into_iter()
            .all(|f| f["code"] != "git_command_failed"),
        "{json}"
    );
}

#[test]
fn no_false_alarm_for_real_unborn_repo_and_orphan_worktree() {
    // 1. Repository with no commits at all keeps its current unborn output.
    {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let origin = root.join("origin.git");
        let empty = ws.join("empty");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        git(&ws, &["init", "-b", "main", "empty"]);
        git(
            &empty,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );

        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 1, "{json}");
        assert_eq!(json["collectors"]["git"], "completed");
        let store = &json["stores"][0];
        assert_eq!(store["worktrees"][0]["head"]["kind"], "unborn");
        assert!(
            store["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "unborn_branch"),
            "{store}"
        );
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "git_command_failed")
        );
    }

    // 2. Real orphan linked worktree (skip on Git versions without `worktree add --orphan`).
    {
        let fx = Fixture::new();
        let orphan_dir = fx.ws.join("wt-orphan");
        let res = git_output(
            &fx.app,
            &[
                "worktree",
                "add",
                "--orphan",
                "-b",
                "orphan-branch",
                orphan_dir.to_str().unwrap(),
            ],
        );
        if !res.status.success() {
            return;
        }
        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 0, "real orphan worktree false alarm: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        let wt = json["stores"][0]["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"].as_str() == orphan_dir.to_str())
            .unwrap();
        assert_eq!(wt["head"]["kind"], "unborn", "{wt}");
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "git_command_failed")
        );
    }
}

#[test]
fn no_false_alarm_when_branch_is_created_or_deleted_during_scan() {
    let real_git = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    assert!(real_git.status.success());
    let real_git_path = String::from_utf8(real_git.stdout)
        .unwrap()
        .trim()
        .to_owned();

    // 1. Branch created right after `for-each-ref refs/heads` runs -> confirmation sees Git lists it.
    {
        let fx = Fixture::new();
        let oid = git(&fx.app, &["rev-parse", "HEAD"]);
        let bin_dir = fx.root.join("bin-create");
        fs::create_dir_all(&bin_dir).unwrap();
        let shim = bin_dir.join("git");
        let marker = fx.root.join("created.flag");
        let new_ref = fx.app.join(".git/refs/heads/created-mid-scan");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             \"$REAL_GIT\" \"$@\"\n\
             rc=$?\n\
             case \" $* \" in\n\
               *\" for-each-ref \"*\" refs/heads\"*)\n\
                 if [ ! -f \"{marker}\" ]; then\n\
                   : > \"{marker}\"\n\
                   printf '%s\\n' \"{oid}\" > \"{new_ref}\"\n\
                 fi\n\
                 ;;\n\
             esac\n\
             exit $rc\n",
            marker = marker.display(),
            oid = oid,
            new_ref = new_ref.display(),
        );
        common::write_script(&shim, script);
        common::warm_up(&shim);

        let path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let (code, json) = run_json_with_env(
            &fx.ws,
            &[],
            &[("REAL_GIT", &real_git_path), ("PATH", &path_env)],
        );
        assert_eq!(
            code, 0,
            "false alarm on concurrently created branch: {json}"
        );
        assert_eq!(json["collectors"]["git"], "completed");
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "git_command_failed"),
            "{json}"
        );
    }

    // 2. Branch deleted right as confirmation checks it -> re-check sees file is gone, no false alarm.
    {
        let fx = Fixture::new();
        let bin_dir = fx.root.join("bin-delete");
        fs::create_dir_all(&bin_dir).unwrap();
        let shim = bin_dir.join("git");
        let marker = fx.root.join("deleted.flag");
        let temp_ref = fx.app.join(".git/refs/heads/deleted-mid-scan");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             case \" $* \" in\n\
               *\" for-each-ref \"*\" refs/heads\"*)\n\
                 \"$REAL_GIT\" \"$@\"\n\
                 rc=$?\n\
                 if [ ! -f \"{marker}\" ]; then\n\
                   : > \"{marker}\"\n\
                   : > \"{temp_ref}\"\n\
                 fi\n\
                 exit $rc\n\
                 ;;\n\
               *\"deleted-mid-scan\"*)\n\
                 rm -f \"{temp_ref}\"\n\
                 exec \"$REAL_GIT\" \"$@\"\n\
                 ;;\n\
             esac\n\
             exec \"$REAL_GIT\" \"$@\"\n",
            marker = marker.display(),
            temp_ref = temp_ref.display(),
        );
        common::write_script(&shim, script);
        common::warm_up(&shim);

        let path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let (code, json) = run_json_with_env(
            &fx.ws,
            &[],
            &[("REAL_GIT", &real_git_path), ("PATH", &path_env)],
        );
        assert_eq!(
            code, 0,
            "false alarm on concurrently deleted branch: {json}"
        );
        assert_eq!(json["collectors"]["git"], "completed");
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "git_command_failed"),
            "{json}"
        );
    }
}
