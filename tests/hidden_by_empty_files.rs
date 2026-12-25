//! Empty or dangling-symlink `packed-refs` files and empty, missing, or unreadable stash logs
//! (`logs/refs/stash`) must never silently hide commits or stashes: Straytree reports the
//! existing `branch_list_check` or `stash_check` and exits 2 while retaining healthy findings,
//! avoiding false alarms, and respecting redaction.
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

fn assert_safe_human_wording(text: &str) {
    let lower = text.to_lowercase();
    for forbidden in [
        "damaged",
        "corrupt",
        "was lost",
        "were lost",
        "safe to delete",
        "ready to delete",
        "branch -d",
        "worktree prune",
        "worktree repair",
        "git gc",
        "git pack-refs",
        "git reflog expire",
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

fn store_findings_with_context<'a>(store: &'a Value, ctx: &str) -> Vec<&'a Value> {
    store["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "git_command_failed" && f["failure_context"] == ctx)
        .collect()
}

fn mkfifo(path: &Path) {
    let out = Command::new("mkfifo")
        .arg(path)
        .output()
        .expect("mkfifo spawn");
    assert!(
        out.status.success(),
        "mkfifo {path:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    ws: PathBuf,
    app: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_name("app")
    }

    fn with_name(name: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let app = ws.join(name);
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

    fn create_stash(&self, msg: &str) {
        fs::write(self.app.join("README.md"), format!("stashed: {msg}\n")).unwrap();
        git(&self.app, &["stash", "push", "-m", msg]);
    }
}

fn init_bare_repo_in(root: &Path, ws: &Path, name: &str) -> PathBuf {
    let origin = root.join(format!("{name}-origin.git"));
    let seed = root.join(format!("{name}-seed"));
    let hub = ws.join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    git(
        root,
        &["clone", origin.to_str().unwrap(), seed.to_str().unwrap()],
    );
    fs::write(seed.join("README.md"), "seed\n").unwrap();
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-m", "initial"]);
    git(&seed, &["push", "-u", "origin", "main"]);
    git(
        root,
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
    hub
}

// =========================================================================
// PART A: empty or dangling-symlink `packed-refs`
// =========================================================================

#[test]
fn empty_packed_refs_reports_branch_list_check_and_keeps_healthy_branches() {
    let fx = Fixture::new();
    fx.create_unpushed_branch("packed-feat");
    git(&fx.app, &["pack-refs", "--all"]);
    // Advance main and push so main is loose and clean; create a healthy loose unpushed branch.
    git(&fx.app, &["commit", "--allow-empty", "-m", "next"]);
    git(&fx.app, &["push"]);
    fx.create_unpushed_branch("loose-wip");

    fs::write(fx.app.join(".git/packed-refs"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let store = &json["stores"][0];
    assert_eq!(store["status"], "unknown");
    let blc = store_findings_with_context(store, "branch_list_check");
    assert_eq!(
        blc.len(),
        1,
        "must emit exactly one branch_list_check: {json}"
    );
    assert!(
        all_findings(&json)
            .into_iter()
            .all(|f| f["code"] != "unborn_branch"),
        "must not emit unborn_branch: {json}"
    );

    // Healthy loose branches that Git did list must still be reported as before.
    let branches = store["branches"].as_array().unwrap();
    let loose = branches
        .iter()
        .find(|b| b["label"] == "loose-wip")
        .expect("healthy loose branch must be retained");
    assert_eq!(loose["outside_cached_count"], 1, "{loose}");
    assert!(
        store["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "branch_outside_cached_refs"
                && f["branch"]["label"] == "loose-wip"),
        "healthy loose branch finding must be retained: {json}"
    );
    // Must not recover packed-feat from logs/.
    assert!(
        branches.iter().all(|b| b["label"] != "packed-feat"),
        "must not recover branch names from logs/: {json}"
    );

    let short = run_cli(&fx.ws, &[]);
    assert_eq!(short.code, 2);
    assert_safe_human_wording(&short.stdout);
    assert!(
        short.stdout.contains("app/.git/packed-refs")
            && short.stdout.contains("empty")
            && short.stdout.contains("missing"),
        "short output must name packed-refs, say it is empty and branches may be missing:\n{}",
        short.stdout
    );
    assert!(short.stdout.contains("loose-wip"), "{}", short.stdout);

    let verbose = run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(verbose.code, 2);
    assert_safe_human_wording(&verbose.stdout);
    assert!(
        verbose.stdout.contains("app/.git/packed-refs")
            && verbose.stdout.contains("empty")
            && verbose.stdout.contains("missing"),
        "verbose output must name packed-refs, say it is empty and branches may be missing:\n{}",
        verbose.stdout
    );
    assert!(verbose.stdout.contains("loose-wip"), "{}", verbose.stdout);
}

#[test]
fn dangling_symlink_and_symlink_to_empty_packed_refs_report_branch_list_check() {
    // 1. Dangling symlink at packed-refs
    {
        let fx = Fixture::new();
        fx.create_unpushed_branch("packed-feat");
        git(&fx.app, &["pack-refs", "--all"]);
        git(&fx.app, &["commit", "--allow-empty", "-m", "next"]);
        git(&fx.app, &["push"]);
        fx.create_unpushed_branch("loose-wip");

        let pr = fx.app.join(".git/packed-refs");
        fs::remove_file(&pr).unwrap();
        symlink(fx.root.join("missing-packed-refs"), &pr).unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
        assert!(
            json["stores"][0]["branches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["label"] == "loose-wip"),
            "healthy loose branch must remain listed: {json}"
        );

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("app/.git/packed-refs") && short.stdout.contains("missing"),
            "{}",
            short.stdout
        );

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        assert!(
            verbose.stdout.contains("app/.git/packed-refs") && verbose.stdout.contains("missing"),
            "{}",
            verbose.stdout
        );
    }

    // 2. Valid symlink pointing to a 0-byte packed-refs file
    {
        let fx = Fixture::new();
        fx.create_unpushed_branch("packed-feat");
        git(&fx.app, &["pack-refs", "--all"]);
        let target = fx.root.join("empty-target-packed-refs");
        fs::write(&target, "").unwrap();
        let pr = fx.app.join(".git/packed-refs");
        fs::remove_file(&pr).unwrap();
        symlink(&target, &pr).unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("app/.git/packed-refs") && short.stdout.contains("empty"),
            "{}",
            short.stdout
        );
    }
}

#[test]
fn empty_or_dangling_packed_refs_never_marks_main_or_linked_checkouts_unborn() {
    for dangling in [false, true] {
        let fx = Fixture::new();
        let wt_present = fx.ws.join("wt-present");
        let wt_missing = fx.ws.join("wt-missing");
        git(
            &fx.app,
            &[
                "worktree",
                "add",
                "-b",
                "feat-present",
                wt_present.to_str().unwrap(),
            ],
        );
        git(
            &wt_present,
            &["commit", "--allow-empty", "-m", "present wip"],
        );
        fs::write(wt_present.join("draft.txt"), "unsaved\n").unwrap();

        git(
            &fx.app,
            &[
                "worktree",
                "add",
                "-b",
                "feat-missing",
                wt_missing.to_str().unwrap(),
            ],
        );
        git(
            &wt_missing,
            &["commit", "--allow-empty", "-m", "missing wip"],
        );

        // Pack all branches (main, feat-present, feat-missing) into packed-refs, then delete wt-missing.
        git(&fx.app, &["pack-refs", "--all"]);
        fs::remove_dir_all(&wt_missing).unwrap();

        let pr = fx.app.join(".git/packed-refs");
        if dangling {
            fs::remove_file(&pr).unwrap();
            symlink(fx.root.join("nowhere"), &pr).unwrap();
        } else {
            fs::write(&pr, "").unwrap();
        }

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "dangling={dangling}: {json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "unborn_branch"),
            "dangling={dangling}: must not emit unborn_branch: {json}"
        );

        let wts = json["stores"][0]["worktrees"].as_array().unwrap();
        assert_eq!(wts.len(), 3, "{json}");
        for wt in wts {
            assert!(
                wt.get("head").is_none_or(|h| h["kind"] != "unborn"),
                "dangling={dangling}: worktree must not be marked unborn: {wt}"
            );
        }

        // Present linked worktree retains its confirmed dirty_worktree finding.
        let present = wts
            .iter()
            .find(|w| w["path"].as_str() == wt_present.to_str())
            .unwrap();
        assert!(
            present["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "dirty_worktree"),
            "present linked worktree must keep dirty_worktree: {present}"
        );

        // Missing linked worktree keeps stale_worktree_registration and is NOT unborn.
        let missing = wts
            .iter()
            .find(|w| w["path"].as_str() == wt_missing.to_str())
            .unwrap();
        assert_eq!(missing["stale"], true, "{missing}");
        assert!(
            missing.get("head").is_none(),
            "stale missing wt head: {missing}"
        );
        assert!(
            missing["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "stale_worktree_registration"),
            "{missing}"
        );

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        let short_lower = short.stdout.to_lowercase();
        assert!(
            !short_lower.contains("unborn") && !short_lower.contains("no commits yet"),
            "dangling={dangling} short:\n{}",
            short.stdout
        );

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        let verbose_lower = verbose.stdout.to_lowercase();
        assert!(
            !verbose_lower.contains("unborn") && !verbose_lower.contains("no commits yet"),
            "dangling={dangling} verbose:\n{}",
            verbose.stdout
        );
    }
}

// =========================================================================
// PART B: empty, missing, unreadable stash logs & mismatched refs/stash
// =========================================================================

#[test]
fn hidden_stash_when_log_empty_missing_unreadable_or_fifo_for_loose_and_packed_refs_stash() {
    #[derive(Clone, Copy)]
    enum LogState {
        ReflogExpire,
        Missing,
        Unreadable,
        Fifo,
    }

    for packed in [false, true] {
        for state in [
            LogState::ReflogExpire,
            LogState::Missing,
            LogState::Unreadable,
            LogState::Fifo,
        ] {
            let fx = Fixture::new();
            fx.create_stash("saved work");
            if packed {
                git(&fx.app, &["pack-refs", "--all"]);
                assert!(!fx.app.join(".git/refs/stash").exists());
            }

            let log_path = fx.app.join(".git/logs/refs/stash");
            let mut _guard: Option<PermissionGuard> = None;
            match state {
                LogState::ReflogExpire => {
                    git(&fx.app, &["reflog", "expire", "--expire=now", "--all"]);
                }
                LogState::Missing => {
                    fs::remove_file(&log_path).unwrap();
                }
                LogState::Unreadable => {
                    _guard = Some(PermissionGuard::set(&log_path, 0o000, 0o644));
                    if fs::File::open(&log_path).is_ok() {
                        // Running as root: chmod 000 does not block reads.
                        continue;
                    }
                }
                LogState::Fifo => {
                    fs::remove_file(&log_path).unwrap();
                    mkfifo(&log_path);
                }
            }

            let (code, json) = if matches!(state, LogState::Fifo) {
                run_json_bounded(&fx.ws, &[])
            } else {
                run_json(&fx.ws, &[])
            };
            assert_eq!(code, 2, "packed={packed}: {json}");
            assert_eq!(json["collectors"]["git"], "incomplete");
            let store = &json["stores"][0];
            assert!(store["stashes"].is_null(), "packed={packed}: {store}");
            assert_eq!(
                store_findings_with_context(store, "stash_check").len(),
                1,
                "packed={packed}: {json}"
            );
            assert!(
                store_findings_with_context(store, "branch_list_check").is_empty(),
                "packed={packed} must not blame branch_list_check: {json}"
            );

            if !matches!(state, LogState::Fifo) {
                let short = run_cli(&fx.ws, &[]);
                assert_eq!(short.code, 2);
                assert_safe_human_wording(&short.stdout);
                assert!(
                    short.stdout.contains("could not read stashes"),
                    "packed={packed} short:\n{}",
                    short.stdout
                );

                let verbose = run_cli(&fx.ws, &["--verbose"]);
                assert_eq!(verbose.code, 2);
                assert_safe_human_wording(&verbose.stdout);
                assert!(
                    verbose.stdout.contains("could not read stashes"),
                    "packed={packed} verbose:\n{}",
                    verbose.stdout
                );
            }
        }
    }
}

#[test]
fn reftable_repo_with_expired_stash_log_reports_stash_check() {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let ws = root.join("workspace");
    let origin = root.join("origin.git");
    let app = ws.join("rt-app");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);

    let init = git_output(
        &ws,
        &["init", "--ref-format=reftable", "-b", "main", "rt-app"],
    );
    if !init.status.success() {
        // Older Git (e.g. 2.43) does not support reftable.
        return;
    }
    git(&app, &["remote", "add", "origin", origin.to_str().unwrap()]);
    fs::write(app.join("README.md"), "reftable\n").unwrap();
    git(&app, &["add", "README.md"]);
    git(&app, &["commit", "-m", "initial"]);
    git(&app, &["push", "-u", "origin", "main"]);

    fs::write(app.join("README.md"), "stashed\n").unwrap();
    git(&app, &["stash", "push", "-m", "rt stash"]);
    git(&app, &["reflog", "expire", "--expire=now", "--all"]);

    let (code, json) = run_json(&ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    assert!(json["stores"][0]["stashes"].is_null(), "{json}");
    assert_eq!(findings_with_context(&json, "stash_check").len(), 1);
}

#[test]
fn stash_log_with_entries_but_unresolvable_refs_stash_reports_stash_check() {
    // 1. Packed refs/stash + emptied packed-refs (both branch_list_check and stash_check).
    {
        let fx = Fixture::new();
        fx.create_stash("packed stash");
        git(&fx.app, &["pack-refs", "--all"]);
        fs::write(fx.app.join(".git/packed-refs"), "").unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let store = &json["stores"][0];
        assert!(store["stashes"].is_null(), "{store}");
        assert_eq!(store_findings_with_context(store, "stash_check").len(), 1);
        assert_eq!(
            store_findings_with_context(store, "branch_list_check").len(),
            1
        );
    }

    // 2. Non-empty stash log with healthy packed-refs and missing refs/stash (only stash_check).
    {
        let fx = Fixture::new();
        fx.create_stash("loose stash");
        fs::remove_file(fx.app.join(".git/refs/stash")).unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        let store = &json["stores"][0];
        assert!(store["stashes"].is_null(), "{store}");
        assert_eq!(store_findings_with_context(store, "stash_check").len(), 1);
        assert!(store_findings_with_context(store, "branch_list_check").is_empty());
    }
}

// =========================================================================
// Bare repo, submodule, multi-repo, --base, --redact
// =========================================================================

#[test]
fn bare_repository_empty_packed_refs_and_empty_or_orphaned_stash_log() {
    // 1. Bare repo with empty packed-refs -> branch_list_check, NOT unborn_branch.
    {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let hub = init_bare_repo_in(&root, &ws, "hub");
        git(&hub, &["pack-refs", "--all"]);
        fs::write(hub.join("packed-refs"), "").unwrap();

        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
        assert!(
            all_findings(&json)
                .into_iter()
                .all(|f| f["code"] != "unborn_branch"),
            "{json}"
        );

        let short = run_cli(&ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("hub.git/packed-refs") && short.stdout.contains("empty"),
            "{}",
            short.stdout
        );
        assert!(
            !short.stdout.to_lowercase().contains("unborn")
                && !short.stdout.to_lowercase().contains("no commits yet"),
            "{}",
            short.stdout
        );
    }

    // 2. Bare repo with resolving refs/stash (loose and packed) and empty/missing stash log.
    for packed in [false, true] {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let hub = init_bare_repo_in(&root, &ws, "hub");
        let main_oid = git(&hub, &["rev-parse", "refs/heads/main"]);
        git(&hub, &["update-ref", "refs/stash", &main_oid]);
        if packed {
            git(&hub, &["pack-refs", "--all"]);
        }
        // Empty stash log (or missing in bare repo where core.logAllRefUpdates is false).
        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 2, "bare packed={packed}: {json}");
        assert!(json["stores"][0]["stashes"].is_null(), "{json}");
        assert_eq!(findings_with_context(&json, "stash_check").len(), 1);
    }

    // 3. Bare repo with non-empty stash log and no resolvable refs/stash.
    {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let hub = init_bare_repo_in(&root, &ws, "hub");
        let main_oid = git(&hub, &["rev-parse", "refs/heads/main"]);
        let log_dir = hub.join("logs/refs");
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(
            log_dir.join("stash"),
            format!(
                "0000000000000000000000000000000000000000 {main_oid} Fixture <fixture@example.invalid> 1700000000 +0000\tWIP on main\n"
            ),
        )
        .unwrap();

        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert!(json["stores"][0]["stashes"].is_null(), "{json}");
        assert_eq!(findings_with_context(&json, "stash_check").len(), 1);
    }
}

#[test]
fn submodule_empty_packed_refs_and_empty_stash_log_only_affect_submodule_store() {
    let fx = Fixture::new();
    let sub_origin = fx.root.join("sub-origin.git");
    let sub_seed = fx.root.join("sub-seed");
    fs::create_dir_all(&sub_origin).unwrap();
    git(&sub_origin, &["init", "--bare", "-b", "main"]);
    git(
        &fx.root,
        &[
            "clone",
            sub_origin.to_str().unwrap(),
            sub_seed.to_str().unwrap(),
        ],
    );
    fs::write(sub_seed.join("lib.txt"), "v1\n").unwrap();
    git(&sub_seed, &["add", "lib.txt"]);
    git(&sub_seed, &["commit", "-m", "sub init"]);
    git(&sub_seed, &["push", "-u", "origin", "main"]);

    git(
        &fx.app,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_origin.to_str().unwrap(),
            "sub",
        ],
    );
    git(&fx.app, &["commit", "-m", "add sub"]);
    git(&fx.app, &["push"]);

    let sub_dir = fx.app.join("sub");
    fs::write(sub_dir.join("lib.txt"), "stashed sub\n").unwrap();
    git(&sub_dir, &["stash", "push", "-m", "sub stash"]);
    git(&sub_dir, &["pack-refs", "--all"]);

    let sub_git_dir = fx.app.join(".git/modules/sub");
    assert!(sub_git_dir.join("packed-refs").exists());
    fs::write(sub_git_dir.join("packed-refs"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    let stores = json["stores"].as_array().unwrap();
    assert_eq!(stores.len(), 2, "{json}");
    let parent = stores
        .iter()
        .find(|s| s["path"].as_str().unwrap().ends_with("/app/.git"))
        .unwrap();
    let sub = stores
        .iter()
        .find(|s| s["path"].as_str().unwrap().ends_with("/modules/sub"))
        .unwrap();
    assert!(
        store_findings_with_context(parent, "branch_list_check").is_empty(),
        "parent must not get branch_list_check: {parent}"
    );
    assert!(
        store_findings_with_context(parent, "stash_check").is_empty(),
        "parent must not get stash_check: {parent}"
    );
    assert_ne!(
        parent["status"], "unknown",
        "parent must not become unknown: {parent}"
    );

    assert_eq!(sub["status"], "unknown", "{sub}");
    assert!(sub["stashes"].is_null(), "{sub}");
    assert_eq!(
        store_findings_with_context(sub, "branch_list_check").len(),
        1
    );
    assert_eq!(store_findings_with_context(sub, "stash_check").len(), 1);
}

#[test]
fn several_repos_only_one_affected_and_deterministic_across_jobs() {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();

    let make_repo = |name: &str| -> PathBuf {
        let origin = root.join(format!("{name}-origin.git"));
        let repo = ws.join(name);
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        git(
            &root,
            &["clone", origin.to_str().unwrap(), repo.to_str().unwrap()],
        );
        fs::write(repo.join("README.md"), format!("{name}\n")).unwrap();
        git(&repo, &["add", "README.md"]);
        git(&repo, &["commit", "-m", "init"]);
        git(&repo, &["push", "-u", "origin", "main"]);
        repo
    };

    let _alpha = make_repo("alpha");
    let beta = make_repo("beta");
    let gamma = make_repo("gamma");

    // beta: empty packed-refs + expired stash log
    git(&beta, &["checkout", "-b", "beta-packed"]);
    git(&beta, &["commit", "--allow-empty", "-m", "beta wip"]);
    git(&beta, &["checkout", "main"]);
    fs::write(beta.join("README.md"), "beta stash\n").unwrap();
    git(&beta, &["stash", "push", "-m", "beta stash"]);
    git(&beta, &["pack-refs", "--all"]);
    fs::write(beta.join(".git/packed-refs"), "").unwrap();

    // gamma: healthy unpushed branch
    git(&gamma, &["checkout", "-b", "gamma-feat"]);
    git(&gamma, &["commit", "--allow-empty", "-m", "gamma wip"]);
    git(&gamma, &["checkout", "main"]);

    let (code1, json1) = run_json(&ws, &["--jobs=1"]);
    let (code4, json4) = run_json(&ws, &["--jobs=4"]);
    assert_eq!(code1, 2);
    assert_eq!(code4, 2);
    assert_eq!(json1, json4, "output must be deterministic across --jobs");

    let stores = json1["stores"].as_array().unwrap();
    assert_eq!(stores.len(), 3);
    let alpha_st = stores
        .iter()
        .find(|s| s["path"].as_str().unwrap().ends_with("/alpha/.git"))
        .unwrap();
    let beta_st = stores
        .iter()
        .find(|s| s["path"].as_str().unwrap().ends_with("/beta/.git"))
        .unwrap();
    let gamma_st = stores
        .iter()
        .find(|s| s["path"].as_str().unwrap().ends_with("/gamma/.git"))
        .unwrap();

    assert_eq!(alpha_st["status"], "ok", "{alpha_st}");
    assert_eq!(beta_st["status"], "unknown", "{beta_st}");
    assert_eq!(
        store_findings_with_context(beta_st, "branch_list_check").len(),
        1
    );
    assert_eq!(store_findings_with_context(beta_st, "stash_check").len(), 1);
    assert_eq!(gamma_st["status"], "review", "{gamma_st}");
    assert!(
        gamma_st["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "branch_outside_cached_refs"
                && f["branch"]["label"] == "gamma-feat"),
        "{gamma_st}"
    );
}

#[test]
fn base_comparison_with_empty_packed_refs_marks_base_incomplete_and_keeps_loose_branch() {
    let fx = Fixture::new();
    git(&fx.app, &["pack-refs", "--all"]);
    // Refresh origin/main as a loose remote-tracking ref and create a loose unpushed branch.
    let main_oid = git(&fx.app, &["rev-parse", "refs/remotes/origin/main"]);
    fs::create_dir_all(fx.app.join(".git/refs/remotes/origin")).unwrap();
    fs::write(
        fx.app.join(".git/refs/remotes/origin/main"),
        format!("{main_oid}\n"),
    )
    .unwrap();
    // Create loose unpushed branch `ahead` while `main` stays packed-only.
    git(&fx.app, &["branch", "ahead", "refs/remotes/origin/main"]);
    let ahead_wt = fx.ws.join("wt-ahead");
    git(
        &fx.app,
        &["worktree", "add", ahead_wt.to_str().unwrap(), "ahead"],
    );
    git(&ahead_wt, &["commit", "--allow-empty", "-m", "ahead 1"]);

    fs::write(fx.app.join(".git/packed-refs"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &["--base", "origin/main"]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    assert_eq!(json["collectors"]["base"], "incomplete");
    assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);

    let store = &json["stores"][0];
    let ahead = store["branches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "ahead")
        .unwrap();
    assert_eq!(ahead["vs_base"]["status"], "compared", "{ahead}");
    assert_eq!(ahead["vs_base"]["ahead"], 1, "{ahead}");

    // Main checkout (whose branch `main` was packed) is NOT unborn and has failed vs_base.
    let main_wt = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str() == fx.app.to_str())
        .unwrap();
    assert!(main_wt.get("head").is_none(), "{main_wt}");
    assert_eq!(main_wt["vs_base"]["status"], "failed", "{main_wt}");
}

#[test]
fn redacted_output_hides_repo_identity_for_empty_or_dangling_packed_refs_and_stash_log() {
    for dangling in [false, true] {
        let fx = Fixture::with_name("secret-repo-name");
        fx.create_unpushed_branch("secret-branch-name");
        fx.create_stash("secret stash note");
        git(&fx.app, &["pack-refs", "--all"]);

        let pr = fx.app.join(".git/packed-refs");
        if dangling {
            fs::remove_file(&pr).unwrap();
            symlink(fx.root.join("secret-missing-target"), &pr).unwrap();
        } else {
            fs::write(&pr, "").unwrap();
        }

        let (code, json) = run_json(&fx.ws, &["--redact"]);
        assert_eq!(code, 2, "dangling={dangling}: {json}");
        assert_eq!(json["redacted"], true);
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert_eq!(findings_with_context(&json, "branch_list_check").len(), 1);
        assert_eq!(findings_with_context(&json, "stash_check").len(), 1);
        assert!(json["stores"][0]["stashes"].is_null());

        let json_text = serde_json::to_string(&json).unwrap();
        let short = run_cli(&fx.ws, &["--redact"]);
        let verbose = run_cli(&fx.ws, &["--redact", "--verbose"]);
        assert_eq!(short.code, 2);
        assert_eq!(verbose.code, 2);

        for out in [
            &json_text,
            &short.stdout,
            &verbose.stdout,
            &short.stderr,
            &verbose.stderr,
        ] {
            for secret in [
                "secret-repo-name",
                "secret-branch-name",
                "secret-missing-target",
                "secret stash note",
                fx.root.to_str().unwrap(),
            ] {
                assert!(
                    !out.contains(secret),
                    "dangling={dangling}: redaction leaked `{secret}`:\n{out}"
                );
            }
        }

        for out in [&short.stdout, &verbose.stdout] {
            assert_safe_human_wording(out);
            assert!(out.contains("packed-refs"), "dangling={dangling}:\n{out}");
            assert!(out.contains("missing"), "dangling={dangling}:\n{out}");
            if !dangling {
                assert!(out.contains("empty"), "{out}");
            }
            assert!(out.contains("could not read stashes"), "{out}");
            assert!(
                !out.to_lowercase().contains("unborn")
                    && !out.to_lowercase().contains("no commits yet"),
                "{out}"
            );
        }
    }
}

// =========================================================================
// NO DOUBLE REPORTING & NO FALSE ALARMS (must pass both before and after)
// =========================================================================

#[test]
fn already_failing_packed_refs_is_reported_once_not_twice() {
    let cases: &[(&str, &[u8])] = &[
        ("nul-bytes", b"\0\0\0\0"),
        ("single-newline", b"\n"),
        ("garbled", b"not-a-valid-packed-refs-line\n"),
    ];
    for (label, bytes) in cases {
        let fx = Fixture::new();
        git(&fx.app, &["pack-refs", "--all"]);
        fs::write(fx.app.join(".git/packed-refs"), bytes).unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{label}: {json}");
        assert_eq!(
            findings_with_context(&json, "branch_list_check").len(),
            1,
            "{label}: must not report branch_list_check twice: {json}"
        );
    }

    // Unreadable packed-refs (chmod 000)
    {
        let fx = Fixture::new();
        git(&fx.app, &["pack-refs", "--all"]);
        let pr = fx.app.join(".git/packed-refs");
        let _guard = PermissionGuard::set(&pr, 0o000, 0o644);
        if fs::File::open(&pr).is_err() {
            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "unreadable: {json}");
            assert_eq!(
                findings_with_context(&json, "branch_list_check").len(),
                1,
                "unreadable must not report branch_list_check twice: {json}"
            );
        }
    }
}

#[test]
fn no_false_alarms_for_healthy_packed_refs_stashes_reftable_and_real_unborn() {
    // 1. No packed-refs file at all -> exit 0
    {
        let fx = Fixture::new();
        let pr = fx.app.join(".git/packed-refs");
        if pr.exists() {
            fs::remove_file(&pr).unwrap();
        }
        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 0, "no packed-refs: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        assert!(all_findings(&json).is_empty(), "{json}");
    }

    // 2. Header-only packed-refs -> exit 0
    {
        let fx = Fixture::new();
        fs::write(
            fx.app.join(".git/packed-refs"),
            "# pack-refs with: peeled fully-peeled sorted \n",
        )
        .unwrap();
        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 0, "header-only packed-refs: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        assert!(all_findings(&json).is_empty(), "{json}");
    }

    // 3. Valid symlink packed-refs (git-new-workdir style) -> exit 0
    {
        let fx = Fixture::new();
        git(&fx.app, &["pack-refs", "--all"]);
        let shared = fx.root.join("shared-packed-refs");
        fs::rename(fx.app.join(".git/packed-refs"), &shared).unwrap();
        symlink(&shared, fx.app.join(".git/packed-refs")).unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 0, "valid symlink packed-refs: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        assert!(all_findings(&json).is_empty(), "{json}");
    }

    // 4. Right after `git stash drop` (of last stash) and `git stash clear`, loose and packed -> exit 0
    for packed in [false, true] {
        for use_clear in [false, true] {
            let fx = Fixture::new();
            fx.create_stash("temp stash");
            if packed {
                git(&fx.app, &["pack-refs", "--all"]);
            }
            if use_clear {
                git(&fx.app, &["stash", "clear"]);
            } else {
                git(&fx.app, &["stash", "drop"]);
            }

            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 0, "packed={packed} clear={use_clear}: {json}");
            assert_eq!(json["collectors"]["git"], "completed");
            assert_eq!(json["stores"][0]["stashes"], 0, "{json}");
            assert!(all_findings(&json).is_empty(), "{json}");
        }
    }

    // 5. Packed and healthy stash -> exit 1, stashes == 1, completed
    {
        let fx = Fixture::new();
        fx.create_stash("healthy packed stash");
        git(&fx.app, &["pack-refs", "--all"]);
        assert!(!fx.app.join(".git/refs/stash").exists());

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 1, "healthy packed stash: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        assert_eq!(json["stores"][0]["stashes"], 1, "{json}");
        assert!(findings_with_context(&json, "stash_check").is_empty());
    }

    // 6. packed-refs alongside packed-refs.lock / packed-refs.new -> exit 0
    {
        let fx = Fixture::new();
        git(&fx.app, &["pack-refs", "--all"]);
        fs::write(fx.app.join(".git/packed-refs.lock"), "").unwrap();
        fs::write(fx.app.join(".git/packed-refs.new"), "").unwrap();

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 0, "packed-refs.lock/.new present: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        assert!(all_findings(&json).is_empty(), "{json}");
    }

    // 7. Reftable repository (clean, and with healthy stash) -> no false alarm
    {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let origin = root.join("origin.git");
        let app = ws.join("rt-app");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);

        let init = git_output(
            &ws,
            &["init", "--ref-format=reftable", "-b", "main", "rt-app"],
        );
        if init.status.success() {
            git(&app, &["remote", "add", "origin", origin.to_str().unwrap()]);
            fs::write(app.join("README.md"), "reftable\n").unwrap();
            git(&app, &["add", "README.md"]);
            git(&app, &["commit", "-m", "initial"]);
            git(&app, &["push", "-u", "origin", "main"]);

            let (code, json) = run_json(&ws, &[]);
            assert_eq!(code, 0, "clean reftable: {json}");
            assert_eq!(json["collectors"]["git"], "completed");

            fs::write(app.join("README.md"), "rt stash\n").unwrap();
            git(&app, &["stash", "push", "-m", "rt healthy"]);
            let (code, json) = run_json(&ws, &[]);
            assert_eq!(code, 1, "reftable with healthy stash: {json}");
            assert_eq!(json["collectors"]["git"], "completed");
            assert_eq!(json["stores"][0]["stashes"], 1, "{json}");
        }
    }

    // 8. Real unborn repository (no packed-refs) and real orphan worktree (non-empty packed-refs)
    {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let origin = root.join("origin.git");
        let app = ws.join("unborn-app");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        git(&ws, &["init", "-b", "main", "unborn-app"]);
        git(&app, &["remote", "add", "origin", origin.to_str().unwrap()]);

        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 1, "real unborn repo: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        assert_eq!(json["stores"][0]["worktrees"][0]["head"]["kind"], "unborn");
        assert!(
            json["stores"][0]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "unborn_branch"),
            "{json}"
        );
    }
    {
        let fx = Fixture::new();
        let orphan_wt = fx.ws.join("wt-orphan");
        git(
            &fx.app,
            &[
                "worktree",
                "add",
                "--orphan",
                "-b",
                "docs",
                orphan_wt.to_str().unwrap(),
            ],
        );
        git(&fx.app, &["pack-refs", "--all"]);

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 0, "real orphan wt with healthy packed-refs: {json}");
        assert_eq!(json["collectors"]["git"], "completed");
        let wt = json["stores"][0]["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"].as_str() == orphan_wt.to_str())
            .unwrap();
        assert_eq!(wt["head"]["kind"], "unborn", "{wt}");
    }

    // 9. Concurrent rewrite of packed-refs via atomic rename of packed-refs.new -> no false alarm
    {
        let fx = Fixture::new();
        git(&fx.app, &["pack-refs", "--all"]);
        let pr = fx.app.join(".git/packed-refs");
        let content = fs::read(&pr).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let pr_bg = pr.clone();
        let tmp_new = fx.app.join(".git/packed-refs.new");
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                if fs::write(&tmp_new, &content).is_ok() {
                    let _ = fs::rename(&tmp_new, &pr_bg);
                }
            }
        });
        for _ in 0..3 {
            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 0, "concurrent packed-refs rewrite: {json}");
            assert_eq!(json["collectors"]["git"], "completed");
            assert!(all_findings(&json).is_empty(), "{json}");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        handle.join().unwrap();
    }
}

#[test]
fn ordinary_scan_starts_no_additional_git_processes() {
    let fx = Fixture::new();
    git(&fx.app, &["pack-refs", "--all"]);

    let real_git = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .expect("locate git");
    assert!(real_git.status.success());
    let real_git = String::from_utf8(real_git.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let log_file = fx.root.join("git-calls.log");
    let shim_dir = fx.root.join("git-shim");
    fs::create_dir_all(&shim_dir).unwrap();
    let shim_path = shim_dir.join("git");
    common::write_script(
        &shim_path,
        format!(
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log_file.display(),
            real_git
        ),
    );
    common::warm_up(&shim_path);
    let _ = fs::remove_file(&log_file);

    let path_env = format!(
        "{}:{}",
        shim_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let (code, json) = run_json_with_env(&fx.ws, &[], &[("PATH", &path_env)]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["collectors"]["git"], "completed");

    let calls: Vec<String> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    // No extra `rev-parse --verify ... refs/stash` or `for-each-ref ... refs/stash` calls on an
    // ordinary repository without stashes.
    assert!(
        calls.iter().all(|c| !c.contains("refs/stash")),
        "ordinary scan must not invoke Git on refs/stash; calls:\n{}",
        calls.join("\n")
    );
}
