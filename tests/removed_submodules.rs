//! Regression tests for issue #31: removed or checkoutless submodule repositories kept under
//! `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` must have their branches,
//! detached commits and stashes reported, while clean leftovers and ordinary layouts cause no
//! false alarms.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use straytree::audit::{AuditOptions, audit_roots};
use straytree::identity::IdentityKey;
use straytree::model::Report;
use straytree::render::render_human_report;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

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

fn git_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, args).output().expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn commit_file(repo: &Path, name: &str, contents: &str) {
    let file = repo.join(name);
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&file, contents).unwrap();
    git(repo, &["add", "-f", name]);
    git(repo, &["commit", "-m", name]);
}

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    ws: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let home = root.join("home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();
        Self {
            _tmp: tmp,
            root,
            ws,
            home,
        }
    }

    /// Creates a bare origin outside `ws` and a pushed clone at `at`.
    fn clone_with_origin(&self, label: &str, at: &Path) -> PathBuf {
        let origin = self.root.join("remotes").join(format!("{label}.git"));
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        git(
            &self.root,
            &["clone", origin.to_str().unwrap(), at.to_str().unwrap()],
        );
        commit_file(at, "README.md", "hello\n");
        git(at, &["push", "-u", "origin", "main"]);
        origin
    }

    /// Adds a submodule at `sub_path` inside `parent`, commits and pushes `parent`.
    fn add_submodule(&self, parent: &Path, seed_label: &str, sub_path: &str) -> PathBuf {
        let seed = self.root.join("seeds").join(seed_label);
        let origin = self.clone_with_origin(seed_label, &seed);
        git(
            parent,
            &["submodule", "add", origin.to_str().unwrap(), sub_path],
        );
        git(parent, &["commit", "-m", &format!("add {sub_path}")]);
        git(parent, &["push"]);
        parent.join(sub_path)
    }

    fn canary(&self) -> PathBuf {
        self.root.join("CANARY")
    }

    fn canary_program(&self, name: &str, body: &str) -> String {
        let path = self.root.join(name);
        common::write_script(
            &path,
            format!("#!/bin/sh\ntouch '{}'\n{body}\n", self.canary().display()),
        );
        path.to_str().unwrap().to_owned()
    }

    fn run_cli(&self, target: &Path, extra_args: &[&str]) -> (i32, String, String) {
        let out = Command::new(BIN)
            .arg("--color=never")
            .args(extra_args)
            .arg(target)
            .env("HOME", &self.home)
            .env_remove("XDG_CONFIG_HOME")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("spawn straytree");
        (
            out.status.code().expect("exit code"),
            String::from_utf8(out.stdout).expect("utf8 stdout"),
            String::from_utf8(out.stderr).expect("utf8 stderr"),
        )
    }

    fn run_json(&self, target: &Path, extra_args: &[&str]) -> (i32, Value) {
        let mut args = vec!["--json"];
        args.extend_from_slice(extra_args);
        let (code, stdout, stderr) = self.run_cli(target, &args);
        assert!(!stdout.is_empty(), "empty stdout (exit {code}): {stderr}");
        let json: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {stdout}"));
        assert_eq!(Some(code as i64), json["exit_code"].as_i64(), "{stdout}");
        assert_eq!(json["schema_version"], "0.3");
        assert_eq!(json["mode"], "read_only_local");
        (code, json)
    }

    /// Runs every `git -C ...` command printed in `--verbose` output from an unrelated empty
    /// directory and asserts each succeeds without modifying anything.
    fn verify_verbose_commands(&self, verbose_text: &str) -> Vec<(String, String)> {
        let elsewhere = self.root.join("cmd-cwd");
        fs::create_dir_all(&elsewhere).unwrap();
        let commands: Vec<&str> = verbose_text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("git -C "))
            .collect();
        let mut outputs = Vec::new();
        for cmd in commands {
            let out = Command::new("sh")
                .args(["-c", cmd])
                .current_dir(&elsewhere)
                .env("HOME", &self.home)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .output()
                .expect("run printed command");
            assert!(
                out.status.success(),
                "printed command failed: `{cmd}`\nstderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            outputs.push((
                cmd.to_owned(),
                String::from_utf8(out.stdout).unwrap().trim().to_owned(),
            ));
        }
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        outputs
    }
}

fn find_store<'a>(json: &'a Value, path_suffix: &str) -> Option<&'a Value> {
    json["stores"].as_array()?.iter().find(|st| {
        st["path"]
            .as_str()
            .is_some_and(|p| p.ends_with(path_suffix))
    })
}

fn all_store_codes(store: &Value) -> Vec<String> {
    let mut codes = Vec::new();
    if let Some(fs) = store["findings"].as_array() {
        for f in fs {
            if let Some(c) = f["code"].as_str() {
                codes.push(c.to_owned());
            }
        }
    }
    if let Some(wts) = store["worktrees"].as_array() {
        for wt in wts {
            if let Some(fs) = wt["findings"].as_array() {
                for f in fs {
                    if let Some(c) = f["code"].as_str() {
                        codes.push(c.to_owned());
                    }
                }
            }
        }
    }
    codes
}

#[test]
fn deinit_and_git_rm_report_branch_detached_and_stash_and_commands_work() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");

    // 1. Unpushed branch + stash, then `git submodule deinit -f sub`.
    git(&sub, &["switch", "-c", "work"]);
    commit_file(&sub, "branch-work.txt", "unpushed on branch\n");
    fs::write(sub.join("README.md"), "stashed change\n").unwrap();
    git(&sub, &["stash", "push", "-m", "saved-stash"]);
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let sub_store = find_store(&json, "app/.git/modules/sub").expect("removed submodule store");
    assert_eq!(sub_store["status"], "review");
    assert_eq!(sub_store["stashes"], 1);
    let codes = all_store_codes(sub_store);
    assert!(
        codes.iter().any(|c| c == "branch_outside_cached_refs"),
        "{sub_store}"
    );
    assert!(
        codes.iter().any(|c| c == "branch_missing_upstream"),
        "{sub_store}"
    );
    assert!(
        codes.iter().any(|c| c == "shared_stash_present"),
        "{sub_store}"
    );
    assert!(
        !codes.iter().any(|c| c == "stale_worktree_registration"),
        "{sub_store}"
    );
    assert!(!codes.iter().any(|c| c == "dirty_worktree"), "{sub_store}");
    assert!(
        sub_store["worktrees"][0].get("stale").is_none(),
        "{sub_store}"
    );

    let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(vcode, 1);
    assert!(verbose.contains("app/.git/modules/sub"), "{verbose}");
    let ran = fx.verify_verbose_commands(&verbose);
    assert!(
        ran.iter().any(|(_, out)| out.contains("branch-work.txt")),
        "expected unpushed branch commit in command output: {ran:?}"
    );
    assert!(
        ran.iter().any(|(_, out)| out.contains("saved-stash")),
        "expected stash entry in command output: {ran:?}"
    );

    // 2. Re-init, create a detached unpushed commit, then `git rm -f sub` + commit so
    //    `core.worktree` still points at the now-missing folder.
    git(&app, &["submodule", "update", "--init"]);
    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "detached-work.txt", "unpushed detached\n");
    let detached_oid = git(&sub, &["rev-parse", "HEAD"]);
    git(&app, &["rm", "-f", "sub"]);
    git(&app, &["commit", "-m", "remove sub"]);
    git(&app, &["push"]);
    let _ = fs::remove_file(fx.canary());
    assert!(!sub.exists());

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let sub_store = find_store(&json, "app/.git/modules/sub").expect("removed submodule store");
    let wt = &sub_store["worktrees"][0];
    assert_eq!(wt["detached"], true, "{sub_store}");
    assert_eq!(wt["head"]["kind"], "detached", "{sub_store}");
    assert!(wt.get("stale").is_none(), "{sub_store}");
    let det_finding = wt["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "detached_tip_outside_cached_refs")
        .expect("detached finding");
    assert_eq!(det_finding["commit_count"], 1);
    assert!(det_finding.get("next_check").is_none());

    let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
    assert_eq!(scode, 1);
    assert!(short.contains("app/.git/modules/sub"), "{short}");
    assert!(short.contains("submodule without a checkout"), "{short}");

    let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(vcode, 1);
    let ran = fx.verify_verbose_commands(&verbose);
    assert!(
        ran.iter()
            .any(|(cmd, out)| cmd.contains("app/.git/modules/sub")
                && out.contains(&detached_oid[..7])),
        "expected detached commit in command output: {ran:?}\n{verbose}"
    );
}

#[test]
fn deleted_linked_worktree_reports_submodule_commits() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");

    let wt = fx.ws.join("app-wt");
    git(
        &app,
        &["worktree", "add", "-b", "wt-branch", wt.to_str().unwrap()],
    );
    git(&wt, &["push", "-u", "origin", "wt-branch"]);
    git(&wt, &["submodule", "update", "--init"]);
    commit_file(&wt.join("sub"), "wt-sub-work.txt", "unpushed in wt sub\n");
    let expected_oid = git(&wt.join("sub"), &["rev-parse", "HEAD"]);
    fs::remove_dir_all(&wt).unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let wt_sub_store = find_store(&json, "app/.git/worktrees/app-wt/modules/sub")
        .expect("linked worktree removed submodule store");
    assert_eq!(wt_sub_store["status"], "review");
    let wt_codes = all_store_codes(wt_sub_store);
    assert!(
        wt_codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{wt_sub_store}"
    );
    assert!(
        !wt_codes.iter().any(|c| c == "stale_worktree_registration"),
        "{wt_sub_store}"
    );

    let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
    assert_eq!(scode, 1);
    assert!(
        short.contains("app/.git/worktrees/app-wt/modules/sub"),
        "{short}"
    );

    let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(vcode, 1);
    let ran = fx.verify_verbose_commands(&verbose);
    assert!(
        ran.iter().any(
            |(cmd, out)| cmd.contains("app/.git/worktrees/app-wt/modules/sub")
                && out.contains(&expected_oid[..7])
        ),
        "expected detached wt submodule commit in command output: {ran:?}\n{verbose}"
    );
}

#[test]
fn nested_slashed_and_bare_parent_removed_submodules_are_reported() {
    let fx = Fixture::new();

    // 1. Nested (`outer/inner`) and slashed (`libs/foo`) submodules in a normal checkout.
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let slashed = fx.add_submodule(&app, "foo", "libs/foo");
    commit_file(&slashed, "slashed.txt", "unpushed slashed\n");
    git(&app, &["rm", "-f", "libs/foo"]);
    git(&app, &["commit", "-m", "remove libs/foo"]);
    git(&app, &["push"]);

    let outer = fx.add_submodule(&app, "outer", "outer");
    let inner = fx.add_submodule(&outer, "inner", "inner");
    git(&inner, &["checkout", "--detach", "HEAD"]);
    commit_file(&inner, "inner.txt", "unpushed inner\n");
    // First keep `outer` in place and remove only `inner`.
    git(&outer, &["submodule", "deinit", "-f", "inner"]);
    git(&outer, &["push"]);
    git(&app, &["commit", "-am", "bump outer"]);
    git(&app, &["push"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let slashed_store = find_store(&json, "app/.git/modules/libs/foo").expect("slashed submodule");
    assert_eq!(slashed_store["status"], "review");
    let inner_store =
        find_store(&json, "app/.git/modules/outer/modules/inner").expect("nested inner submodule");
    assert_eq!(inner_store["status"], "review");
    assert!(
        all_store_codes(inner_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs")
    );

    // Now also remove `outer` itself (with its own unpushed detached commit): BOTH `outer` and
    // nested `outer/modules/inner` must still be found and reported.
    git(&outer, &["checkout", "--detach", "HEAD"]);
    commit_file(&outer, "outer.txt", "unpushed outer\n");
    git(&app, &["rm", "-f", "outer"]);
    git(&app, &["commit", "-m", "remove outer"]);
    git(&app, &["push"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    assert_eq!(
        find_store(&json, "app/.git/modules/outer").unwrap()["status"],
        "review"
    );
    assert_eq!(
        find_store(&json, "app/.git/modules/outer/modules/inner").unwrap()["status"],
        "review"
    );

    // 2. Bare parent with a deleted linked worktree whose submodule has an unpushed commit,
    //    plus a submodule directly under `hub.git/modules/direct`.
    let hub_ws = fx.root.join("bare-ws");
    fs::create_dir_all(&hub_ws).unwrap();
    let app_origin = fx.root.join("remotes/app.git");
    let hub = hub_ws.join("hub.git");
    git(
        &hub_ws,
        &[
            "clone",
            "--bare",
            app_origin.to_str().unwrap(),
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
    git(&hub, &["branch", "--set-upstream-to=origin/main", "main"]);

    // Add a branch in `hub` that still has `libs/foo` (HEAD~3).
    let with_sub_sha = git(&app, &["rev-list", "--max-parents=0", "HEAD"]);
    let _ = with_sub_sha;
    let bare_wt = fx.root.join("bare-wt");
    git(
        &hub,
        &[
            "worktree",
            "add",
            "-b",
            "bare-wt-br",
            bare_wt.to_str().unwrap(),
        ],
    );
    git(&bare_wt, &["push", "-u", "origin", "bare-wt-br"]);
    let bare_sub = fx.add_submodule(&bare_wt, "bare-sub", "sub");
    git(&bare_sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&bare_sub, "bare-wt-sub.txt", "unpushed in bare wt sub\n");
    fs::remove_dir_all(&bare_wt).unwrap();

    // Also place a removed submodule directly under `hub.git/modules/direct` (copying a real
    // submodule repo with an unpushed detached commit).
    let direct_src = fx.root.join("direct-holder");
    fx.clone_with_origin("direct-parent", &direct_src);
    let direct_sub = fx.add_submodule(&direct_src, "direct-sub", "direct");
    git(&direct_sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&direct_sub, "direct.txt", "unpushed direct\n");
    git(&direct_src, &["submodule", "deinit", "-f", "direct"]);
    fs::create_dir_all(hub.join("modules")).unwrap();
    fs::rename(
        direct_src.join(".git/modules/direct"),
        hub.join("modules/direct"),
    )
    .unwrap();

    let (code, json) = fx.run_json(&hub_ws, &[]);
    assert_eq!(code, 1, "{json}");
    let wt_mod = find_store(&json, "hub.git/worktrees/bare-wt/modules/sub")
        .expect("bare parent worktree submodule");
    assert_eq!(wt_mod["status"], "review");
    assert!(
        all_store_codes(wt_mod)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs")
    );
    let direct_mod =
        find_store(&json, "hub.git/modules/direct").expect("bare parent direct submodule");
    assert_eq!(direct_mod["status"], "review");
    assert!(
        all_store_codes(direct_mod)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs")
    );
}

#[test]
fn unreadable_modules_and_unopenable_submodule_exit_2_and_keep_confirmed_findings() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub_good = fx.add_submodule(&app, "good", "good");
    let sub_bad = fx.add_submodule(&app, "bad", "bad");
    let sub_inner = fx.add_submodule(&sub_bad, "inner", "inner");

    // Put confirmed unpushed commits in `good` and `bad/inner`.
    git(&sub_good, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub_good, "good.txt", "unpushed good\n");
    git(&sub_inner, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub_inner, "inner.txt", "unpushed inner\n");
    git(&sub_bad, &["submodule", "deinit", "-f", "inner"]);
    git(&app, &["submodule", "deinit", "-f", "good"]);
    git(&app, &["submodule", "deinit", "-f", "bad"]);

    // 1. Corrupt `bad` (remove its HEAD) so Git cannot open `app/.git/modules/bad`.
    fs::remove_file(app.join(".git/modules/bad/HEAD")).unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let app_store = find_store(&json, "app/.git").expect("parent store");
    assert_eq!(app_store["status"], "unknown");
    assert!(
        app_store["findings"].as_array().unwrap().iter().any(
            |f| f["code"] == "git_command_failed" && f["failure_context"] == "common_dir_check"
        ),
        "{app_store}"
    );
    // Confirmed findings in both `good` AND nested `bad/modules/inner` must survive!
    assert_eq!(
        find_store(&json, "app/.git/modules/good").unwrap()["status"],
        "review"
    );
    assert_eq!(
        find_store(&json, "app/.git/modules/bad/modules/inner").unwrap()["status"],
        "review"
    );

    // 2. Unreadable `<common_dir>/modules` -> exit 2 while keeping parent's dirty finding.
    fs::write(app.join("dirty.txt"), "untracked parent work\n").unwrap();
    let modules_dir = app.join(".git/modules");
    let _guard = PermissionGuard::set(&modules_dir, 0o000, 0o755);
    if fs::read_dir(&modules_dir).is_err() {
        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let app_store = find_store(&json, "app/.git").expect("parent store");
        let codes = all_store_codes(app_store);
        assert!(
            codes.iter().any(|c| c == "inaccessible_path"),
            "{app_store}"
        );
        assert!(codes.iter().any(|c| c == "dirty_worktree"), "{app_store}");
    }
    drop(_guard);

    // 3. Unreadable `<common_dir>/worktrees/<id>/modules` -> exit 2.
    let fx2 = Fixture::new();
    let app2 = fx2.ws.join("app2");
    fx2.clone_with_origin("app2", &app2);
    fx2.add_submodule(&app2, "sub2", "sub");
    let wt2 = fx2.ws.join("wt2");
    git(
        &app2,
        &["worktree", "add", "-b", "wt2-br", wt2.to_str().unwrap()],
    );
    git(&wt2, &["push", "-u", "origin", "wt2-br"]);
    git(&wt2, &["submodule", "update", "--init"]);
    fs::remove_dir_all(&wt2).unwrap();

    let wt_modules = app2.join(".git/worktrees/wt2/modules");
    let _guard2 = PermissionGuard::set(&wt_modules, 0o000, 0o755);
    if fs::read_dir(&wt_modules).is_err() {
        let (code, json) = fx2.run_json(&fx2.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let st = find_store(&json, "app2/.git").expect("app2 store");
        assert!(
            all_store_codes(st).iter().any(|c| c == "inaccessible_path"),
            "{st}"
        );
    }
}

#[test]
fn redaction_identity_keys_and_jobs_determinism_on_removed_submodules() {
    let fx = Fixture::new();
    let app = fx.ws.join("secret-app");
    fx.clone_with_origin("secret-app", &app);
    let sub_a = fx.add_submodule(&app, "secret-alpha", "libs/secret-alpha");
    let sub_b = fx.add_submodule(&app, "secret-beta", "secret-beta");

    git(&sub_a, &["switch", "-c", "secret-branch"]);
    commit_file(&sub_a, "a.txt", "work a\n");
    git(&sub_b, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub_b, "b.txt", "work b\n");
    git(&app, &["rm", "-f", "libs/secret-alpha", "secret-beta"]);
    git(&app, &["commit", "-m", "remove both"]);
    git(&app, &["push"]);

    let key_bytes = vec![0x42u8; 32];
    let key_path = fx.root.join("id.key");
    fs::write(&key_path, &key_bytes).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Determinism across `--jobs=1` and `--jobs=8` and repeated scans.
    let (c1, j1_raw, _) = fx.run_cli(
        &fx.ws,
        &[
            "--json",
            "--jobs=1",
            "--identity-key",
            key_path.to_str().unwrap(),
        ],
    );
    let (c8, j8_raw, _) = fx.run_cli(
        &fx.ws,
        &[
            "--json",
            "--jobs=8",
            "--identity-key",
            key_path.to_str().unwrap(),
        ],
    );
    assert_eq!(c1, 1);
    assert_eq!(c8, 1);
    assert_eq!(j1_raw, j8_raw, "JSON differed across --jobs");

    let key = IdentityKey::from_bytes(key_bytes).unwrap();
    let r1 = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            identity_key: Some(key.clone()),
            jobs: Some(1),
            now_unix: Some(1_800_000_000),
            ..AuditOptions::default()
        },
    );
    let r2 = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            identity_key: Some(key),
            jobs: Some(8),
            redact: true,
            now_unix: Some(1_800_000_000),
            ..AuditOptions::default()
        },
    );
    assert_eq!(r1.stores.len(), 3);
    assert_eq!(r2.stores.len(), 3);
    for (s1, s2) in r1.stores.iter().zip(&r2.stores) {
        assert_eq!(s1.store_key, s2.store_key);
        assert!(s1.store_key.is_some());
        assert_eq!(s1.worktrees[0].worktree_key, s2.worktrees[0].worktree_key);
        assert!(s1.worktrees[0].worktree_key.is_some());
        for (b1, b2) in s1.branches.iter().zip(&s2.branches) {
            assert_eq!(b1.meta.branch_key, b2.meta.branch_key);
        }
    }

    // Redaction across JSON, short human, and verbose human.
    for extra in [
        &["--json", "--redact"][..],
        &["--redact"][..],
        &["--verbose", "--redact"][..],
    ] {
        let (code, out, err) = fx.run_cli(&fx.ws, extra);
        assert_eq!(code, 1);
        for secret in [
            "secret-app",
            "secret-alpha",
            "secret-beta",
            "secret-branch",
            fx.root.to_str().unwrap(),
        ] {
            assert!(
                !(out.contains(secret) || err.contains(secret)),
                "redaction leak `{secret}` for {extra:?}:\n{out}\n{err}"
            );
        }
        if extra.contains(&"--verbose") {
            assert!(
                !out.contains("git -C"),
                "redacted verbose printed command:\n{out}"
            );
        }
        if !extra.contains(&"--json") {
            assert!(
                out.contains("submodule without a checkout"),
                "redacted human output should identify removed submodule:\n{out}"
            );
        }
    }
}

#[test]
fn submodule_with_linked_worktree_after_deinit_and_git_rm() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");

    let sub_wt = fx.ws.join("sub-wt");
    git(
        &sub,
        &[
            "worktree",
            "add",
            "-b",
            "sub-wt-br",
            sub_wt.to_str().unwrap(),
        ],
    );
    git(&sub_wt, &["push", "-u", "origin", "sub-wt-br"]);

    // 1. Clean `deinit` while `sub-wt` is still present: must stay clean (exit 0, no status failure).
    git(&app, &["submodule", "deinit", "-f", "sub"]);
    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["collectors"]["git"], "completed");

    // 2. Re-init, add an unpushed detached commit in `sub`, then `git rm -f sub`:
    //    `sub-wt` is still clean while `app/.git/modules/sub` reports the detached commit!
    git(&app, &["submodule", "update", "--init"]);
    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "lost-in-sub.txt", "unpushed detached\n");
    let detached_oid = git(&sub, &["rev-parse", "HEAD"]);
    git(&app, &["rm", "-f", "sub"]);
    git(&app, &["commit", "-m", "remove sub"]);
    git(&app, &["push"]);
    let _ = fs::remove_file(fx.canary());

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let sub_store = find_store(&json, "app/.git/modules/sub").expect("sub store");
    assert_eq!(sub_store["worktrees"].as_array().unwrap().len(), 2);
    assert!(
        all_store_codes(sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{sub_store}"
    );
    assert!(
        !all_store_codes(sub_store)
            .iter()
            .any(|c| c == "git_command_failed"),
        "{sub_store}"
    );

    let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(vcode, 1);
    let ran = fx.verify_verbose_commands(&verbose);
    assert!(
        ran.iter().any(|(_, out)| out.contains(&detached_oid[..7])),
        "{ran:?}\n{verbose}"
    );
}

#[test]
fn removed_submodule_blocks_repo_programs_in_config() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");

    // Create a commit claiming a signature and a stash in the submodule, then configure
    // hostile programs in its repo config before removing its folder.
    let tree = git(&sub, &["rev-parse", "HEAD^{tree}"]);
    let raw = format!(
        "tree {tree}\n\
         author F <f@example.invalid> 1700000000 +0000\n\
         committer F <f@example.invalid> 1700000000 +0000\n\
         gpgsig -----BEGIN PGP SIGNATURE-----\n \n fixture\n -----END PGP SIGNATURE-----\n\
         \nsigned\n"
    );
    let mut child = git_cmd(&sub, &["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write as _;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let oid = String::from_utf8(out.stdout).unwrap();
    git(&sub, &["checkout", "--detach", oid.trim()]);
    fs::write(sub.join("README.md"), "stash\n").unwrap();
    git(&sub, &["stash", "push"]);

    let verifier = fx.canary_program("verifier", "echo 'gpg: Good signature' >&2");
    let fsmon = fx.canary_program("fsmon", "exit 0");
    let filter = fx.canary_program("filter", "cat");
    git(&sub, &["config", "gpg.program", &verifier]);
    git(&sub, &["config", "log.showSignature", "true"]);
    git(&sub, &["config", "core.fsmonitor", &fsmon]);
    git(&sub, &["config", "filter.fixture.clean", &filter]);
    git(&app, &["rm", "-f", "sub"]);
    git(&app, &["commit", "-m", "remove sub"]);
    git(&app, &["push"]);
    let _ = fs::remove_file(fx.canary());

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert!(
        !fx.canary().exists(),
        "scan ran a program from removed submodule config"
    );
    assert_eq!(code, 1, "{json}");
    let sub_store = find_store(&json, "app/.git/modules/sub").expect("sub store");
    assert_eq!(sub_store["stashes"], 1);
    assert!(
        all_store_codes(sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{sub_store}"
    );
}

#[test]
fn symlinked_modules_folder_and_entries_are_followed_without_duplication_or_loops() {
    // 1. Move `.git/modules` elsewhere after `deinit` and leave a symlink to it.
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");
    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "moved-modules.txt", "unpushed behind symlink\n");
    let expected_oid = git(&sub, &["rev-parse", "HEAD"]);
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    let moved_modules = fx.root.join("saved-modules");
    fs::rename(app.join(".git/modules"), &moved_modules).unwrap();
    symlink(&moved_modules, app.join(".git/modules")).unwrap();

    // Also place a sibling repo in `ws`, and add symlinks inside `moved_modules`:
    // - a duplicate symlink to `sub`
    // - a symlink to the already-scanned sibling repo
    // - a symlink loop to `.` and a symlink to `app/.git`
    let sibling = fx.ws.join("sibling");
    fx.clone_with_origin("sibling", &sibling);
    symlink(moved_modules.join("sub"), moved_modules.join("sub-dup")).unwrap();
    symlink(sibling.join(".git"), moved_modules.join("sibling-link")).unwrap();
    symlink(&moved_modules, moved_modules.join("loop")).unwrap();
    symlink(app.join(".git"), moved_modules.join("parent-link")).unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    assert_eq!(json["collectors"]["git"], "completed");
    // Exactly 3 stores: `app`, `sibling`, and `saved-modules/sub` (no duplicates!).
    assert_eq!(json["summary"]["stores_scanned"], 3, "{json}");
    let sub_store = find_store(&json, "saved-modules/sub").expect("symlinked submodule store");
    assert_eq!(sub_store["status"], "review");
    assert!(
        all_store_codes(sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{sub_store}"
    );
    let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(vcode, 1);
    let ran = fx.verify_verbose_commands(&verbose);
    assert!(
        ran.iter().any(|(_, out)| out.contains(&expected_oid[..7])),
        "{ran:?}\n{verbose}"
    );

    // 2. Dangling symlink inside `modules/` -> exit 2 while keeping confirmed findings.
    symlink(
        fx.root.join("does-not-exist"),
        moved_modules.join("dangling"),
    )
    .unwrap();
    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let app_store = find_store(&json, "app/.git").expect("app store");
    assert!(
        all_store_codes(app_store)
            .iter()
            .any(|c| c == "inaccessible_path"),
        "{app_store}"
    );
    assert_eq!(
        find_store(&json, "saved-modules/sub").unwrap()["status"],
        "review"
    );
    fs::remove_file(moved_modules.join("dangling")).unwrap();

    // 3. Symlink inside `modules/` pointing to an unreadable directory -> exit 2.
    let locked_target = fx.root.join("locked-target");
    fs::create_dir_all(&locked_target).unwrap();
    symlink(&locked_target, moved_modules.join("locked-link")).unwrap();
    let _guard = PermissionGuard::set(&locked_target, 0o000, 0o755);
    if fs::read_dir(&locked_target).is_err() {
        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let app_store = find_store(&json, "app/.git").expect("app store");
        assert!(
            all_store_codes(app_store)
                .iter()
                .any(|c| c == "inaccessible_path"),
            "{app_store}"
        );
    }
    drop(_guard);
    fs::remove_file(moved_modules.join("locked-link")).unwrap();

    // 4. Dangling symlink at `.git/modules` itself -> exit 2.
    let fx2 = Fixture::new();
    let app2 = fx2.ws.join("app2");
    fx2.clone_with_origin("app2", &app2);
    symlink(fx2.root.join("missing-modules"), app2.join(".git/modules")).unwrap();
    let (code, json) = fx2.run_json(&fx2.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let app2_store = find_store(&json, "app2/.git").expect("app2 store");
    assert!(
        all_store_codes(app2_store)
            .iter()
            .any(|c| c == "inaccessible_path"),
        "{app2_store}"
    );
}

#[test]
fn no_false_alarms_for_clean_leftovers_live_checkouts_and_ordinary_layouts() {
    let fx = Fixture::new();

    // 1. Plain repository without submodules.
    let plain = fx.ws.join("plain");
    fx.clone_with_origin("plain", &plain);

    // 2. Repository with an active submodule in place + its own linked worktree.
    let active = fx.ws.join("active");
    fx.clone_with_origin("active", &active);
    let active_sub = fx.add_submodule(&active, "active-sub", "sub");
    let active_sub_wt = fx.ws.join("active-sub-wt");
    git(
        &active_sub,
        &[
            "worktree",
            "add",
            "-b",
            "sub-branch",
            active_sub_wt.to_str().unwrap(),
        ],
    );
    git(&active_sub_wt, &["push", "-u", "origin", "sub-branch"]);

    // 3. Clean `deinit` (all commits on remote).
    let deinited = fx.ws.join("deinited");
    fx.clone_with_origin("deinited", &deinited);
    fx.add_submodule(&deinited, "deinit-sub", "sub");
    git(&deinited, &["submodule", "deinit", "-f", "sub"]);

    // 4. Clean `git rm` (all commits on remote).
    let removed = fx.ws.join("removed");
    fx.clone_with_origin("removed", &removed);
    fx.add_submodule(&removed, "rm-sub", "sub");
    git(&removed, &["rm", "-f", "sub"]);
    git(&removed, &["commit", "-m", "remove sub"]);
    git(&removed, &["push"]);

    // 5. Switching to a branch without the submodule (`--recurse-submodules`).
    let switched = fx.ws.join("switched");
    fx.clone_with_origin("switched", &switched);
    git(&switched, &["branch", "no-sub"]);
    git(&switched, &["push", "-u", "origin", "no-sub"]);
    fx.add_submodule(&switched, "sw-sub", "sub");
    git(&switched, &["checkout", "--recurse-submodules", "no-sub"]);

    // 6. `git worktree remove --force` on a worktree with a submodule.
    let wt_removed = fx.ws.join("wt-removed");
    fx.clone_with_origin("wt-removed", &wt_removed);
    fx.add_submodule(&wt_removed, "wt-rm-sub", "sub");
    let temp_wt = fx.root.join("temp-wt");
    git(
        &wt_removed,
        &[
            "worktree",
            "add",
            "-b",
            "temp-wt-br",
            temp_wt.to_str().unwrap(),
        ],
    );
    git(&temp_wt, &["push", "-u", "origin", "temp-wt-br"]);
    git(&temp_wt, &["submodule", "update", "--init"]);
    // Git 2.36..2.43 require `--force --force` when a worktree has an initialized submodule.
    let status = git_cmd(
        &wt_removed,
        &[
            "worktree",
            "remove",
            "--force",
            "--force",
            temp_wt.to_str().unwrap(),
        ],
    )
    .status()
    .unwrap();
    assert!(status.success());

    // 7. Never-initialised submodule (fresh clone without `submodule update --init`).
    let never_init = fx.ws.join("never-init");
    let origin_with_sub = fx.root.join("remotes/active.git");
    git(
        &fx.ws,
        &[
            "clone",
            origin_with_sub.to_str().unwrap(),
            never_init.to_str().unwrap(),
        ],
    );

    // 8. Clean bare parent.
    let bare = fx.ws.join("bare-parent.git");
    let plain_origin = fx.root.join("remotes/plain.git");
    git(
        &fx.ws,
        &[
            "clone",
            "--bare",
            plain_origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    git(
        &bare,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git(&bare, &["fetch", "origin"]);
    git(&bare, &["branch", "--set-upstream-to=origin/main", "main"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "unexpected non-zero on clean layouts: {json}");
    assert_eq!(json["summary"]["review"], 0, "{json}");
    assert_eq!(json["summary"]["unknown"], 0, "{json}");
    assert_eq!(json["collectors"]["git"], "completed");

    let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
    assert_eq!(scode, 0);
    assert!(!short.contains("Needs a look"), "{short}");
    assert!(!short.contains("Couldn't check"), "{short}");

    // 9. Live submodule whose folder sits outside the scan roots (reached via a linked worktree
    //    inside the scan root) must be audited as a live checkout, never as a removed submodule.
    let live_outer_ws = fx.root.join("outer-parent-ws");
    let live_scan_ws = fx.root.join("scan-wt-only");
    fs::create_dir_all(&live_outer_ws).unwrap();
    fs::create_dir_all(&live_scan_ws).unwrap();
    let parent_out = live_outer_ws.join("parent");
    fx.clone_with_origin("parent-out", &parent_out);
    fx.add_submodule(&parent_out, "out-sub", "sub");

    let wt_in = live_scan_ws.join("wt-in");
    git(
        &parent_out,
        &["worktree", "add", "-b", "wt-in-br", wt_in.to_str().unwrap()],
    );
    git(&wt_in, &["push", "-u", "origin", "wt-in-br"]);

    let (code, json) = fx.run_json(&live_scan_ws, &[]);
    assert_eq!(
        code, 0,
        "clean live out-of-root submodule must stay clean: {json}"
    );
    let sub_store = find_store(&json, "parent/.git/modules/sub")
        .expect("live out-of-root submodule should be audited as a live checkout");
    assert_eq!(sub_store["status"], "ok", "{sub_store}");
    assert!(
        sub_store["worktrees"][0]["path"]
            .as_str()
            .is_some_and(|p| p.ends_with("parent/sub")),
        "must report live checkout path, not .git/modules/sub: {sub_store}"
    );
    assert_eq!(sub_store["worktrees"][0]["outside_scan_root"], true);
    let (scode, short, _) = fx.run_cli(&live_scan_ws, &[]);
    assert_eq!(scode, 0);
    assert!(!short.contains("submodule without a checkout"), "{short}");
}

#[test]
fn repo_without_modules_folder_costs_no_extra_git_processes() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);

    let log_file = fx.root.join("git-calls.log");
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let real_git = real_git.trim();
    let shim = fx.root.join("counting-git");
    common::write_script(
        &shim,
        format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log_file.display(),
            real_git
        ),
    );
    common::warm_up(&shim);
    fs::write(&log_file, "").unwrap();

    let report: Report = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim.clone()),
            ..AuditOptions::default()
        },
    );
    assert_eq!(report.exit_code, 0);
    let calls_without_modules = fs::read_to_string(&log_file).unwrap();
    let count_without = calls_without_modules.lines().count();
    assert!(count_without > 0);
    assert!(!calls_without_modules.contains("core.worktree"));
    assert!(!calls_without_modules.contains("/modules"));

    // Adding an empty `modules` folder also spawns zero extra Git processes.
    fs::write(&log_file, "").unwrap();
    fs::create_dir_all(app.join(".git/modules")).unwrap();
    let report2 = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim),
            ..AuditOptions::default()
        },
    );
    assert_eq!(report2.exit_code, 0);
    let count_empty_modules = fs::read_to_string(&log_file).unwrap().lines().count();
    assert_eq!(count_without, count_empty_modules);

    // Human rendering matches clean output.
    let text = render_human_report(&report, false, false);
    assert!(text.contains("Nothing found (1)"));
}

#[test]
fn base_comparison_and_replaced_submodule_folder_work_on_removed_submodule() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");

    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "ahead1.txt", "1\n");
    commit_file(&sub, "ahead2.txt", "2\n");

    // Replace `app/sub` with an unrelated repository: `app/.git/modules/sub`'s `core.worktree`
    // exists on disk, but its `.git` no longer points back to `app/.git/modules/sub`!
    fs::remove_dir_all(&sub).unwrap();
    fx.clone_with_origin("replacement", &sub);

    let (code, json) = fx.run_json(&fx.ws, &["--base", "origin/main"]);
    assert_eq!(code, 1, "{json}");
    assert_eq!(json["collectors"]["base"], "completed");

    let sub_store = find_store(&json, "app/.git/modules/sub")
        .expect("old submodule store must still be reported when folder holds another repo");
    assert_eq!(sub_store["status"], "review");
    let wt = &sub_store["worktrees"][0];
    assert_eq!(wt["vs_base"]["status"], "compared", "{sub_store}");
    assert_eq!(wt["vs_base"]["ahead"], 2, "{sub_store}");
    assert_eq!(wt["vs_base"]["behind"], 0, "{sub_store}");
    assert_eq!(wt["vs_base"]["contained"], false, "{sub_store}");
    assert!(
        find_store(&json, "app/sub/.git").is_some(),
        "replacement repo at app/sub must also be reported: {json}"
    );
}

#[test]
fn separate_git_dir_moved_main_checkout_keeps_main_behavior() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);

    let store = fx.root.join("store");
    git(
        &fx.root,
        &[
            "init",
            "--separate-git-dir",
            store.to_str().unwrap(),
            app.to_str().unwrap(),
        ],
    );

    let real_app = fx.root.join("real/app");
    fs::create_dir_all(real_app.parent().unwrap()).unwrap();
    fs::rename(&app, &real_app).unwrap();
    fs::write(real_app.join("README.md"), "uncommitted change\n").unwrap();

    let wt_x = fx.ws.join("x");
    git(
        &real_app,
        &["worktree", "add", "-b", "x", wt_x.to_str().unwrap()],
    );

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(
        code, 2,
        "must not hide unknown separate-git-dir checkout: {json}"
    );
    assert_eq!(json["collectors"]["git"], "incomplete");
    let st = find_store(&json, "store").expect("separate git dir store");
    assert_eq!(st["status"], "unknown");
    let store_wt = st["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|wt| wt["path"].as_str().is_some_and(|p| p.ends_with("/store")))
        .expect("main store entry");
    assert!(
        store_wt["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "git_command_failed" && f["failure_context"] == "status_check"),
        "{st}"
    );
    assert!(
        st["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "git_command_failed" && f["failure_context"] == "stash_check"),
        "{st}"
    );

    let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
    assert_eq!(scode, 2);
    assert!(short.contains("git status failed"), "{short}");
    assert!(short.contains("could not read stashes"), "{short}");
    assert!(!short.contains("submodule without a checkout"), "{short}");
}

#[test]
fn one_removed_submodule_does_not_re_audit_other_repositories() {
    let fx = Fixture::new();
    let mut others = Vec::new();
    for i in 0..8 {
        let name = format!("other-{i:02}");
        let repo = fx.ws.join(&name);
        fx.clone_with_origin(&name, &repo);
        others.push(repo);
    }
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");

    let log_file = fx.root.join("per-repo-git.log");
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let real_git = real_git.trim();
    let shim = fx.root.join("counting-git");
    common::write_script(
        &shim,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$PWD\" >> '{}'\nexec '{}' \"$@\"\n",
            log_file.display(),
            real_git
        ),
    );
    common::warm_up(&shim);

    let count_by_dir = |log: &str, dir: &Path| -> usize {
        let target = dir.to_str().unwrap();
        log.lines().filter(|line| *line == target).count()
    };

    // Baseline: `app/sub` is in place.
    fs::write(&log_file, "").unwrap();
    let before = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim.clone()),
            jobs: Some(1),
            ..AuditOptions::default()
        },
    );
    assert_eq!(before.exit_code, 0);
    let before_log = fs::read_to_string(&log_file).unwrap();
    let before_counts: Vec<usize> = others
        .iter()
        .map(|repo| count_by_dir(&before_log, repo))
        .collect();
    let before_app = count_by_dir(&before_log, &app);
    assert!(before_counts.iter().all(|&c| c > 0));

    // Commit in `sub` without pushing and deinit it.
    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "unpushed.txt", "unpushed\n");
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    fs::write(&log_file, "").unwrap();
    let after = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim),
            jobs: Some(1),
            ..AuditOptions::default()
        },
    );
    assert_eq!(after.exit_code, 1);
    assert!(after.stores.iter().any(|st| {
        st.path
            .as_deref()
            .is_some_and(|p| p.ends_with("app/.git/modules/sub"))
    }));
    let after_log = fs::read_to_string(&log_file).unwrap();
    let after_counts: Vec<usize> = others
        .iter()
        .map(|repo| count_by_dir(&after_log, repo))
        .collect();
    let after_app = count_by_dir(&after_log, &app);

    assert_eq!(
        before_counts, after_counts,
        "other repositories were audited more than once when a removed submodule was present"
    );
    assert_eq!(
        before_app, after_app,
        "parent repository was audited more than once when its submodule was removed"
    );
}

#[test]
fn unreadable_or_malformed_submodule_checkout_exits_2_and_is_never_called_removed() {
    // 1a. `outer/app` with submodule `sub`, linked worktree `scan/sub-wt`, untracked file in
    //     `outer/app/sub`, then `chmod 000 outer/app/sub`; scan `scan`.
    {
        let fx = Fixture::new();
        let outer_app = fx.root.join("outer/app");
        fx.clone_with_origin("outer-app", &outer_app);
        let sub = fx.add_submodule(&outer_app, "sub-a", "sub");
        fs::write(sub.join("draft.txt"), "untracked work\n").unwrap();

        let sub_wt = fx.ws.join("sub-wt");
        git(
            &sub,
            &[
                "worktree",
                "add",
                "-b",
                "sub-wt-br",
                sub_wt.to_str().unwrap(),
            ],
        );
        git(&sub_wt, &["push", "-u", "origin", "sub-wt-br"]);

        let _guard = PermissionGuard::set(&sub, 0o000, 0o755);
        if fs::read_dir(&sub).is_err() {
            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "{json}");
            assert_eq!(json["collectors"]["git"], "incomplete");
            let sub_store = find_store(&json, "outer/app/.git/modules/sub").expect("sub store");
            assert_eq!(sub_store["status"], "unknown", "{sub_store}");
            assert!(
                all_store_codes(sub_store)
                    .iter()
                    .any(|c| c == "inaccessible_path"),
                "{sub_store}"
            );
            let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
            assert_eq!(scode, 2);
            assert!(!short.contains("submodule without a checkout"), "{short}");
            assert!(short.contains("Couldn't check"), "{short}");
        }
    }

    // 1b. `outer/parent` with slashed submodule `libs/foo` (untracked file), linked worktree
    //     `scan/wt-in`, then `chmod 000 outer/parent/libs`; scan `scan`.
    {
        let fx = Fixture::new();
        let outer_parent = fx.root.join("outer/parent");
        fx.clone_with_origin("outer-parent", &outer_parent);
        let foo = fx.add_submodule(&outer_parent, "libs-foo", "libs/foo");
        fs::write(foo.join("draft.txt"), "untracked work\n").unwrap();

        let wt_in = fx.ws.join("wt-in");
        git(
            &outer_parent,
            &["worktree", "add", "-b", "wt-in-br", wt_in.to_str().unwrap()],
        );
        git(&wt_in, &["push", "-u", "origin", "wt-in-br"]);

        let libs_dir = outer_parent.join("libs");
        let _guard = PermissionGuard::set(&libs_dir, 0o000, 0o755);
        if fs::read_dir(&libs_dir).is_err() {
            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "{json}");
            assert_eq!(json["collectors"]["git"], "incomplete");
            let foo_store =
                find_store(&json, "outer/parent/.git/modules/libs/foo").expect("foo store");
            assert_eq!(foo_store["status"], "unknown", "{foo_store}");
            let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
            assert_eq!(scode, 2);
            assert!(!short.contains("submodule without a checkout"), "{short}");
        }
    }

    // 1c & 1d. `ws/app` with dirty submodule `sub` + unpushed commit: `chmod 000` on `ws/app/sub`,
    //          `chmod 000` on `ws/app/sub/.git`, malformed `.git`, oversized `.git`, symlink loop.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-1c", &app);
        let sub = fx.add_submodule(&app, "sub-1c", "sub");
        git(&sub, &["checkout", "--detach", "HEAD"]);
        commit_file(&sub, "unpushed.txt", "keep me\n");
        git(&app, &["commit", "-am", "bump"]);
        git(&app, &["push"]);
        fs::write(sub.join("dirty.txt"), "dirty\n").unwrap();

        let assert_incomplete_not_removed = |label: &str, expect_permission_err: bool| {
            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "{label}: {json}");
            assert_eq!(json["collectors"]["git"], "incomplete", "{label}");
            let sub_store = find_store(&json, "app/.git/modules/sub").expect("sub store");
            assert_eq!(sub_store["status"], "unknown", "{label}: {sub_store}");
            let codes = all_store_codes(sub_store);
            assert!(
                codes
                    .iter()
                    .any(|c| c == "detached_tip_outside_cached_refs"),
                "{label}: must retain unpushed commits: {sub_store}"
            );
            let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
            assert_eq!(scode, 2, "{label}");
            assert!(
                !short.contains("submodule without a checkout"),
                "{label}:\n{short}"
            );
            if expect_permission_err {
                assert!(
                    codes.iter().any(|c| c == "inaccessible_path"),
                    "{label}: {sub_store}"
                );
                assert!(
                    short.contains("permission or I/O error"),
                    "{label}:\n{short}"
                );
            } else {
                assert!(
                    !codes.iter().any(|c| c == "inaccessible_path"),
                    "{label}: must not claim permission error: {sub_store}"
                );
                assert!(
                    codes.iter().any(|c| c == "git_command_failed"),
                    "{label}: {sub_store}"
                );
                assert!(
                    short.contains(
                        "folder not confirmed as this worktree; changed files not checked"
                    ),
                    "{label}:\n{short}"
                );
                assert!(
                    !short.contains("permission or I/O error"),
                    "{label}:\n{short}"
                );
            }
        };

        // chmod 000 on `ws/app/sub`
        let guard = PermissionGuard::set(&sub, 0o000, 0o755);
        if fs::read_dir(&sub).is_err() {
            assert_incomplete_not_removed("chmod 000 sub dir", true);
        }
        drop(guard);

        // chmod 000 on `ws/app/sub/.git`
        let dot_git = sub.join(".git");
        let orig_dot_git = fs::read(&dot_git).unwrap();
        let guard = PermissionGuard::set(&dot_git, 0o000, 0o644);
        if fs::File::open(&dot_git).is_err() {
            assert_incomplete_not_removed("chmod 000 sub/.git", true);
        }
        drop(guard);

        // Malformed `.git`
        fs::write(&dot_git, "not-a-gitdir-line\n").unwrap();
        assert_incomplete_not_removed("malformed .git", false);

        // Dangling `gitdir:` in `.git`
        fs::write(&dot_git, "gitdir: /nonexistent/straytree/target\n").unwrap();
        assert_incomplete_not_removed("dangling gitdir .git", false);

        // Oversized `.git` (> 1 MiB)
        let big = fs::File::create(&dot_git).unwrap();
        big.set_len((1 << 20) + 16).unwrap();
        drop(big);
        assert_incomplete_not_removed("oversized .git", false);

        // Symlink loop at `.git`
        fs::remove_file(&dot_git).unwrap();
        symlink(&dot_git, &dot_git).unwrap();
        assert_incomplete_not_removed("symlink loop .git", false);

        // Restore so cleanup is clean.
        fs::remove_file(&dot_git).unwrap();
        fs::write(&dot_git, orig_dot_git).unwrap();
    }
}

#[test]
fn failed_worktree_list_on_removed_submodule_never_runs_status_on_git_dir() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    // Make `HEAD` a dangling symlink (unborn symlink ref) so `is_bare_repo_dir` is false.
    let mod_dir = app.join(".git/modules/sub");
    fs::remove_file(mod_dir.join("HEAD")).unwrap();
    symlink("refs/heads/unborn-symref", mod_dir.join("HEAD")).unwrap();

    let status_log = fx.root.join("status-calls.log");
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let real_git = real_git.trim();
    let shim = fx.root.join("fail-wt-list-git");
    common::write_script(
        &shim,
        format!(
            "#!/bin/sh\n\
             case \"$PWD\" in\n\
               */.git/modules/sub)\n\
                 for a in \"$@\"; do\n\
                   if [ \"$a\" = \"status\" ]; then\n\
                     printf '%s\\n' \"$PWD\" >> '{}'\n\
                   fi\n\
                   if [ \"$a\" = \"worktree\" ]; then\n\
                     exit 128\n\
                   fi\n\
                 done\n\
                 ;;\n\
             esac\n\
             exec '{}' \"$@\"\n",
            status_log.display(),
            real_git
        ),
    );
    common::warm_up(&shim);

    let report = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim),
            ..AuditOptions::default()
        },
    );
    assert_eq!(report.exit_code, 2);
    assert!(
        !status_log.exists(),
        "git status must never run on a removed submodule's Git directory"
    );
    let sub_store = report
        .stores
        .iter()
        .find(|st| {
            st.path
                .as_deref()
                .is_some_and(|p| p.ends_with("app/.git/modules/sub"))
        })
        .expect("sub store");
    assert!(
        sub_store.worktrees.iter().all(|wt| {
            !wt.findings
                .iter()
                .any(|f| f.code == straytree::model::EvidenceCode::DirtyWorktree)
        }),
        "must not report Git directory files as dirty_worktree: {sub_store:?}"
    );
}

#[test]
fn symlinked_worktrees_dir_is_followed_and_dangling_or_unreadable_exits_2() {
    // 1. Move `.git/worktrees` elsewhere and leave a symlink to it; submodule inside a
    //    deleted linked worktree must still be found and reported.
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");

    let wt = fx.ws.join("app-wt");
    git(
        &app,
        &["worktree", "add", "-b", "wt-br", wt.to_str().unwrap()],
    );
    git(&wt, &["push", "-u", "origin", "wt-br"]);
    git(&wt, &["submodule", "update", "--init"]);
    commit_file(
        &wt.join("sub"),
        "wt-sub.txt",
        "unpushed behind symlinked worktrees\n",
    );
    fs::remove_dir_all(&wt).unwrap();

    let saved_wt = fx.root.join("saved-worktrees");
    fs::rename(app.join(".git/worktrees"), &saved_wt).unwrap();
    symlink(&saved_wt, app.join(".git/worktrees")).unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let wt_sub_store = find_store(&json, "saved-worktrees/app-wt/modules/sub")
        .expect("submodule under symlinked worktrees dir");
    assert_eq!(wt_sub_store["status"], "review", "{wt_sub_store}");
    assert!(
        all_store_codes(wt_sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{wt_sub_store}"
    );

    // 2. Dangling symlink at `.git/worktrees` -> exit 2, reported once.
    let fx2 = Fixture::new();
    let app2 = fx2.ws.join("app2");
    fx2.clone_with_origin("app2", &app2);
    symlink(
        fx2.root.join("missing-worktrees"),
        app2.join(".git/worktrees"),
    )
    .unwrap();
    let (code, json) = fx2.run_json(&fx2.ws, &[]);
    assert_eq!(code, 2, "{json}");
    let app2_store = find_store(&json, "app2/.git").expect("app2 store");
    let unknown_count = app2_store["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["severity"] == "unknown")
        .count();
    assert_eq!(
        unknown_count, 1,
        "must report dangling worktrees symlink once: {app2_store}"
    );

    // 3. Symlinked `.git/worktrees` pointing to an unreadable directory -> exit 2, reported once.
    fs::remove_file(app2.join(".git/worktrees")).unwrap();
    let locked_wt = fx2.root.join("locked-worktrees");
    fs::create_dir_all(&locked_wt).unwrap();
    symlink(&locked_wt, app2.join(".git/worktrees")).unwrap();
    let _guard = PermissionGuard::set(&locked_wt, 0o000, 0o755);
    if fs::read_dir(&locked_wt).is_err() {
        let (code, json) = fx2.run_json(&fx2.ws, &[]);
        assert_eq!(code, 2, "{json}");
        let app2_store = find_store(&json, "app2/.git").expect("app2 store");
        let unknown_count = app2_store["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["severity"] == "unknown")
            .count();
        assert_eq!(
            unknown_count, 1,
            "must not double-report unreadable symlinked worktrees: {app2_store}"
        );
    }
}

#[test]
fn nested_submodule_found_when_outer_live_checkout_check_fails() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let outer = fx.add_submodule(&app, "outer", "outer");
    let inner = fx.add_submodule(&outer, "inner", "inner");
    git(&inner, &["checkout", "--detach", "HEAD"]);
    commit_file(&inner, "inner-work.txt", "unpushed in inner\n");
    git(&outer, &["submodule", "deinit", "-f", "inner"]);
    git(&app, &["submodule", "deinit", "-f", "outer"]);

    // Point `core.worktree` to a tilde-path for a non-existent user so `rev-parse
    // --git-common-dir` succeeds on `outer` while `git config --type=path --get core.worktree`
    // (`live_checkout_dir`) fails.
    let outer_cfg = app.join(".git/modules/outer/config");
    git(
        &fx.root,
        &[
            "config",
            "-f",
            outer_cfg.to_str().unwrap(),
            "core.worktree",
            "~straytree_no_such_user_99999/outer",
        ],
    );

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    let app_store = find_store(&json, "app/.git").expect("app store");
    assert!(
        app_store["findings"].as_array().unwrap().iter().any(
            |f| f["code"] == "git_command_failed" && f["failure_context"] == "common_dir_check"
        ),
        "{app_store}"
    );
    let inner_store =
        find_store(&json, "app/.git/modules/outer/modules/inner").expect("nested inner store");
    assert_eq!(inner_store["status"], "review", "{inner_store}");
    assert!(
        all_store_codes(inner_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{inner_store}"
    );
}

#[test]
fn half_deleted_submodule_with_only_objects_and_refs_exits_2() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    let mod_dir = app.join(".git/modules/sub");
    fs::remove_file(mod_dir.join("HEAD")).unwrap();
    fs::remove_file(mod_dir.join("config")).unwrap();
    let _ = fs::remove_dir_all(mod_dir.join("logs"));
    assert!(mod_dir.join("objects").is_dir());
    assert!(mod_dir.join("refs").is_dir());

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "half-deleted submodule must exit 2: {json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let app_store = find_store(&json, "app/.git").expect("app store");
    assert!(
        app_store["findings"].as_array().unwrap().iter().any(
            |f| f["code"] == "git_command_failed" && f["failure_context"] == "common_dir_check"
        ),
        "{app_store}"
    );
}

#[test]
fn commondir_in_modules_folder_fails_common_dir_check_without_opening_target() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);

    // Unrelated repository outside the scan folder with a distinctive branch and unpushed work.
    let secret = fx.root.join("elsewhere/secret");
    fx.clone_with_origin("secret", &secret);
    git(&secret, &["checkout", "-b", "secret-unpushed-branch"]);
    commit_file(&secret, "secret.txt", "do not open\n");

    // Plant a crafted `modules/evil` directory containing `HEAD` and a `commondir` pointing
    // at `elsewhere/secret/.git`.
    let evil = app.join(".git/modules/evil");
    fs::create_dir_all(&evil).unwrap();
    fs::write(evil.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        evil.join("commondir"),
        format!("{}\n", secret.join(".git").display()),
    )
    .unwrap();

    // Wrap `git` to confirm Git is never started for `modules/evil` or `elsewhere/secret`.
    let log_file = fx.root.join("commondir-git.log");
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let shim = fx.root.join("log-git");
    common::write_script(
        &shim,
        format!(
            "#!/bin/sh\nprintf '%s | %s\\n' \"$PWD\" \"${{GIT_DIR:-}}\" >> '{}'\nexec '{}' \"$@\"\n",
            log_file.display(),
            real_git.trim()
        ),
    );
    common::warm_up(&shim);
    fs::write(&log_file, "").unwrap();

    let report = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim),
            jobs: Some(1),
            ..AuditOptions::default()
        },
    );
    assert_eq!(report.exit_code, 2, "{report:?}");
    assert_eq!(report.stores.len(), 1, "{report:?}");
    let app_store = &report.stores[0];
    assert!(
        app_store.findings.iter().any(|f| {
            f.code == straytree::model::EvidenceCode::GitCommandFailed
                && f.failure_context == Some(straytree::model::FailureContext::CommonDirCheck)
        }),
        "expected common_dir_check failure on app: {app_store:?}"
    );
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("secret-unpushed-branch"), "{json}");
    assert!(!json.contains("elsewhere/secret"), "{json}");

    let git_log = fs::read_to_string(&log_file).unwrap();
    assert!(
        !git_log.contains("modules/evil") && !git_log.contains("elsewhere/secret"),
        "Git must never be invoked on modules/evil or its commondir target:\n{git_log}"
    );
}

#[test]
fn verbose_commands_work_when_symlinked_module_git_dir_is_named_dot_git() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let sub = fx.add_submodule(&app, "sub", "sub");

    // Leave detached unpushed commit, local branch, and stash inside the submodule, then deinit.
    git(&sub, &["checkout", "-b", "leftover-br"]);
    commit_file(&sub, "br.txt", "branch commit\n");
    fs::write(sub.join("br.txt"), "stashed edit\n").unwrap();
    git(&sub, &["stash", "push", "-m", "leftover stash"]);
    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "det.txt", "detached commit\n");
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    // Move `.git/modules/sub` to a directory literally named `.git` and symlink to it.
    let ext_dot_git = fx.root.join("external/.git");
    fs::create_dir_all(ext_dot_git.parent().unwrap()).unwrap();
    fs::rename(app.join(".git/modules/sub"), &ext_dot_git).unwrap();
    symlink(&ext_dot_git, app.join(".git/modules/sub")).unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let sub_store = find_store(&json, "external/.git").expect("symlinked .git module store");
    assert!(
        sub_store["worktrees"][0]["path"]
            .as_str()
            .is_some_and(|p| p.ends_with("external/.git")),
        "worktree path must retain /.git: {sub_store}"
    );

    let (vcode, verbose, stderr) = fx.run_cli(&fx.ws, &["--verbose"]);
    assert_eq!(vcode, 1, "{stderr}");
    let git_cmds: Vec<&str> = verbose
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("git -C "))
        .collect();
    assert!(
        git_cmds.iter().any(|c| c.contains("--git-dir=.")),
        "expected --git-dir=. commands for symlinked .git module:\n{verbose}"
    );
    for cmd in &git_cmds {
        let out = Command::new("sh")
            .args(["-c", cmd])
            .current_dir("/")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "suggested verbose command failed: `{cmd}`\nstderr: {}\nverbose:\n{verbose}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn non_submodule_linked_worktree_moved_malformed_and_dangling_match_main() {
    for outside in [false, true] {
        let loc = if outside { "outside" } else { "in-root" };

        // 1a. Parent repository moved away so `<wt>/.git` points to a missing path.
        {
            let fx = Fixture::new();
            let app = fx.ws.join("app");
            fx.clone_with_origin("app-1a", &app);
            let wt = if outside {
                fx.root.join("elsewhere-1a")
            } else {
                fx.ws.join("wt")
            };
            git(
                &app,
                &["worktree", "add", "-b", "wt-br", wt.to_str().unwrap()],
            );
            git(&wt, &["push", "-u", "origin", "wt-br"]);

            let moved_app = fx.ws.join("app-moved");
            fs::rename(&app, &moved_app).unwrap();

            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "{loc} moved parent: {json}");
            let app_store = find_store(&json, "app-moved/.git").expect("moved app store");
            let wt_entry = app_store["worktrees"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| {
                    w["path"]
                        .as_str()
                        .is_some_and(|p| p.ends_with(wt.file_name().unwrap().to_str().unwrap()))
                })
                .expect("linked wt entry");
            assert!(
                wt_entry.get("head").is_none(),
                "{loc} moved parent must leave out unconfirmed head: {wt_entry}"
            );
            let wt_codes: Vec<&str> = wt_entry["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["code"].as_str())
                .collect();
            assert!(
                !wt_codes.contains(&"inaccessible_path"),
                "{loc} moved parent must not claim inaccessible_path: {wt_entry}"
            );
            assert!(
                wt_codes.contains(&"git_command_failed"),
                "{loc} moved parent must report status_check failure: {wt_entry}"
            );

            let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
            assert_eq!(scode, 2, "{loc} moved parent");
            assert!(
                short.contains("folder not confirmed as this worktree; changed files not checked"),
                "{loc} moved parent:\n{short}"
            );
            assert!(
                short.contains("could not resolve git directory"),
                "{loc} moved parent:\n{short}"
            );
            assert!(
                !short.contains("permission or I/O error"),
                "{loc} moved parent must not claim permission error:\n{short}"
            );
        }

        // 1b & 1c. Malformed `.git` and dangling `gitdir:` on a linked worktree.
        for (case_name, contents) in [
            ("malformed", "nonsense\n"),
            ("dangling", "gitdir: /nonexistent/straytree/missing\n"),
        ] {
            let fx = Fixture::new();
            let app = fx.ws.join("app");
            fx.clone_with_origin("app-1bc", &app);
            let wt = if outside {
                fx.root.join("elsewhere-1bc")
            } else {
                fx.ws.join("wt")
            };
            git(
                &app,
                &["worktree", "add", "-b", "wt-br", wt.to_str().unwrap()],
            );
            git(&wt, &["push", "-u", "origin", "wt-br"]);

            fs::write(wt.join(".git"), contents).unwrap();

            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "{loc} {case_name}: {json}");
            let app_store = find_store(&json, "app/.git").expect("app store");
            let wt_entry = app_store["worktrees"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| {
                    w["path"]
                        .as_str()
                        .is_some_and(|p| p.ends_with(wt.file_name().unwrap().to_str().unwrap()))
                })
                .expect("linked wt entry");
            assert!(
                wt_entry.get("head").is_none(),
                "{loc} {case_name} must leave out unconfirmed head: {wt_entry}"
            );
            let wt_codes: Vec<&str> = wt_entry["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["code"].as_str())
                .collect();
            assert!(
                !wt_codes.contains(&"inaccessible_path"),
                "{loc} {case_name} must not claim inaccessible_path: {wt_entry}"
            );
            assert!(
                wt_codes.contains(&"git_command_failed"),
                "{loc} {case_name}: {wt_entry}"
            );

            let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
            assert_eq!(scode, 2, "{loc} {case_name}");
            assert!(
                short.contains("folder not confirmed as this worktree; changed files not checked"),
                "{loc} {case_name}:\n{short}"
            );
            assert!(
                short.contains("could not resolve git directory"),
                "{loc} {case_name}:\n{short}"
            );
            assert!(
                !short.contains("permission or I/O error"),
                "{loc} {case_name} must not claim permission error:\n{short}"
            );
        }
    }
}

#[test]
fn submodule_git_dir_is_never_silently_dropped_when_checkout_unreadable() {
    // 2a. `ws/app/sub` removed with `git rm`, replaced by a symlink to a `chmod 000` folder,
    //     with an unpushed branch in `.git/modules/sub`.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-2a", &app);
        let sub = fx.add_submodule(&app, "sub-2a", "sub");
        git(&sub, &["checkout", "-b", "unpushed-2a"]);
        commit_file(&sub, "work.txt", "keep me\n");
        git(&app, &["rm", "-f", "sub"]);
        git(&app, &["commit", "-m", "remove sub"]);
        git(&app, &["push"]);

        let locked = fx.root.join("locked-target-2a");
        fs::create_dir_all(&locked).unwrap();
        symlink(&locked, app.join("sub")).unwrap();

        let _guard = PermissionGuard::set(&locked, 0o000, 0o755);
        if fs::read_dir(&locked).is_err() {
            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "2a must exit 2: {json}");
            let sub_store = find_store(&json, "app/.git/modules/sub").expect("2a submodule store");
            let codes = all_store_codes(sub_store);
            assert!(
                codes.iter().any(|c| c == "inaccessible_path"),
                "2a must report unreadable checkout: {sub_store}"
            );
            assert!(
                codes.iter().any(|c| c == "branch_outside_cached_refs"),
                "2a must retain unpushed branch: {sub_store}"
            );
        }
    }

    // 2b. Bare `ws/hub.git` with `modules/sub` whose `core.worktree` lies below a `chmod 000`
    //     folder.
    {
        let fx = Fixture::new();
        let seed_app = fx.root.join("seed-hub-parent");
        fx.clone_with_origin("hub-parent-2b", &seed_app);
        let sub = fx.add_submodule(&seed_app, "hub-sub-2b", "sub");
        git(&sub, &["checkout", "--detach", "HEAD"]);
        commit_file(&sub, "hub-sub.txt", "unpushed in bare hub sub\n");

        let hub = fx.ws.join("hub.git");
        git(
            &fx.root,
            &[
                "clone",
                "--bare",
                seed_app.to_str().unwrap(),
                hub.to_str().unwrap(),
            ],
        );
        // Move the submodule's Git dir into `hub.git/modules/sub` and point `core.worktree`
        // below a `chmod 000` directory.
        let hub_sub_mod = hub.join("modules/sub");
        fs::create_dir_all(hub_sub_mod.parent().unwrap()).unwrap();
        fs::rename(seed_app.join(".git/modules/sub"), &hub_sub_mod).unwrap();

        let locked_parent = fx.root.join("locked-hub-parent-2b");
        fs::create_dir_all(locked_parent.join("sub")).unwrap();
        git(
            &fx.root,
            &[
                "config",
                "-f",
                hub_sub_mod.join("config").to_str().unwrap(),
                "core.worktree",
                locked_parent.join("sub").to_str().unwrap(),
            ],
        );

        let _guard = PermissionGuard::set(&locked_parent, 0o000, 0o755);
        if fs::read_dir(&locked_parent).is_err() {
            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "2b must exit 2: {json}");
            let sub_store =
                find_store(&json, "hub.git/modules/sub").expect("2b bare hub submodule store");
            let codes = all_store_codes(sub_store);
            assert!(
                codes.iter().any(|c| c == "inaccessible_path"),
                "2b must report unreadable checkout: {sub_store}"
            );
            assert!(
                codes
                    .iter()
                    .any(|c| c == "detached_tip_outside_cached_refs"),
                "2b must retain unpushed commit: {sub_store}"
            );
        }
    }

    // 2c. Outside linked worktree replaced by a plain folder (no `.git`) that holds an
    //     unreadable `sub/.git`, with an unpushed commit in `.git/worktrees/<id>/modules/sub`.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-2c", &app);
        fx.add_submodule(&app, "sub-2c", "sub");

        let elsewhere = fx.root.join("elsewhere-2c");
        git(
            &app,
            &[
                "worktree",
                "add",
                "-b",
                "wt-2c",
                elsewhere.to_str().unwrap(),
            ],
        );
        git(&elsewhere, &["push", "-u", "origin", "wt-2c"]);
        git(&elsewhere, &["submodule", "update", "--init"]);

        let ext_sub = elsewhere.join("sub");
        git(&ext_sub, &["checkout", "--detach", "HEAD"]);
        commit_file(&ext_sub, "unpushed-2c.txt", "unpushed commit in 2c\n");
        git(&elsewhere, &["commit", "-am", "bump sub"]);
        git(&elsewhere, &["push"]);

        // Turn `elsewhere` into a plain folder (not a checkout) and make `sub/.git` unreadable.
        fs::remove_file(elsewhere.join(".git")).unwrap();
        let sub_dot_git = ext_sub.join(".git");
        let _guard = PermissionGuard::set(&sub_dot_git, 0o000, 0o644);
        if fs::File::open(&sub_dot_git).is_err() {
            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "2c must exit 2: {json}");
            let wt_sub_store =
                find_store(&json, "worktrees/elsewhere-2c/modules/sub").expect("2c sub store");
            let codes = all_store_codes(wt_sub_store);
            assert!(
                codes.iter().any(|c| c == "inaccessible_path"),
                "2c must report unreadable checkout: {wt_sub_store}"
            );
            assert!(
                codes
                    .iter()
                    .any(|c| c == "detached_tip_outside_cached_refs"),
                "2c must retain unpushed commit: {wt_sub_store}"
            );
        }
    }
}

#[test]
fn unreadable_worktree_record_is_reported_once() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app-record", &app);
    let wt = fx.ws.join("wt");
    git(&app, &["worktree", "add", "--detach", wt.to_str().unwrap()]);
    let record = app.join(".git/worktrees/wt");

    // Without read or search permission, and with read but no search permission.
    for mode in [0o000, 0o444] {
        let _guard = PermissionGuard::set(&record, mode, 0o755);
        if fs::symlink_metadata(record.join("HEAD")).is_ok() {
            return; // Running as root: permissions do not apply.
        }
        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "mode {mode:o}: {json}");
        let store = find_store(&json, "app/.git").expect("app store");
        assert_eq!(
            all_store_codes(store),
            ["git_command_failed"],
            "mode {mode:o}: the unreadable record must be reported once: {store}"
        );
    }
}

#[test]
fn clean_detached_removed_submodule_without_local_branches_exits_zero() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app-det", &app);
    let sub = fx.add_submodule(&app, "sub-det", "sub");
    git(&app, &["push"]);

    // Detach HEAD on the pushed commit and delete the only local branch, then deinit.
    git(&sub, &["checkout", "--detach", "HEAD"]);
    git(&sub, &["branch", "-d", "main"]);
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(
        code, 0,
        "clean detached removed submodule must exit 0: {json}"
    );
    let sub_store = find_store(&json, "app/.git/modules/sub").expect("removed sub store");
    assert_eq!(sub_store["status"], "ok", "{sub_store}");
    assert!(
        all_store_codes(sub_store).is_empty(),
        "must not emit unborn_branch or any other finding: {sub_store}"
    );

    let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
    assert_eq!(scode, 0, "{short}");
    assert!(
        !short.contains("no commits yet"),
        "must not claim unborn branch:\n{short}"
    );
}

#[test]
fn unpushed_detached_removed_submodule_without_local_branches_reports_detached_not_unborn() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app-det-up", &app);
    let sub = fx.add_submodule(&app, "sub-det-up", "sub");
    git(&app, &["push"]);

    git(&sub, &["checkout", "--detach", "HEAD"]);
    git(&sub, &["branch", "-d", "main"]);
    commit_file(&sub, "draft.txt", "unpushed detached commit\n");
    git(&app, &["submodule", "deinit", "-f", "sub"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let sub_store = find_store(&json, "app/.git/modules/sub").expect("removed sub store");
    let codes = all_store_codes(sub_store);
    assert!(
        codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "must report unpushed detached commit: {sub_store}"
    );
    assert!(
        !codes.iter().any(|c| c == "unborn_branch"),
        "must not falsely report unborn_branch: {sub_store}"
    );
}

#[test]
fn submodules_named_objects_refs_and_head_under_shared_prefix_are_all_reported() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app-names", &app);
    let sub_objects = fx.add_submodule(&app, "sub-obj", "lib/objects");
    let sub_refs = fx.add_submodule(&app, "sub-refs", "lib/refs");
    let sub_head = fx.add_submodule(&app, "sub-head", "lib/HEAD");
    git(&app, &["push"]);

    git(&sub_objects, &["checkout", "-b", "unpushed-obj"]);
    commit_file(&sub_objects, "o.txt", "unpushed in lib/objects\n");
    git(&sub_refs, &["checkout", "-b", "unpushed-refs"]);
    commit_file(&sub_refs, "r.txt", "unpushed in lib/refs\n");
    git(&sub_head, &["checkout", "-b", "unpushed-head"]);
    commit_file(&sub_head, "h.txt", "unpushed in lib/HEAD\n");

    git(&app, &["submodule", "deinit", "-f", "--all"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(
        code, 1,
        "must report all three submodules without exit 2: {json}"
    );
    for (suffix, branch) in [
        ("app/.git/modules/lib/objects", "unpushed-obj"),
        ("app/.git/modules/lib/refs", "unpushed-refs"),
        ("app/.git/modules/lib/HEAD", "unpushed-head"),
    ] {
        let store = find_store(&json, suffix)
            .unwrap_or_else(|| panic!("missing submodule store {suffix}: {json}"));
        assert!(
            store["branches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["label"] == branch && b["outside_cached_count"] == 1),
            "missing unpushed branch {branch} in {suffix}: {store}"
        );
    }
}

#[test]
fn bare_repo_with_unborn_head_and_detached_worktree_keeps_unborn_branch() {
    let fx = Fixture::new();
    let seed = fx.root.join("seed-bare");
    let origin = fx.clone_with_origin("bare-unborn-origin", &seed);

    let bare = fx.ws.join("empty.git");
    git(
        &fx.ws,
        &["init", "--bare", "-b", "main", bare.to_str().unwrap()],
    );
    git(
        &bare,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    git(&bare, &["fetch", "origin"]);
    let side = fx.ws.join("side");
    git(
        &bare,
        &[
            "worktree",
            "add",
            "--detach",
            side.to_str().unwrap(),
            "origin/main",
        ],
    );

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "unborn bare HEAD must still exit 1: {json}");
    let store = find_store(&json, "empty.git").expect("bare store");
    assert!(
        all_store_codes(store).iter().any(|c| c == "unborn_branch"),
        "detached linked worktree must not suppress unborn bare HEAD: {store}"
    );
}

#[test]
fn bare_repo_with_detached_head_and_no_branches_reports_detached_commits() {
    let fx = Fixture::new();
    let seed = fx.root.join("seed-bare-detached");
    let origin = fx.clone_with_origin("bare-detached-origin", &seed);
    let bare = fx.ws.join("hub.git");
    git(
        &fx.ws,
        &[
            "clone",
            "--bare",
            origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    git(
        &bare,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    let oid = git(&bare, &["rev-parse", "HEAD"]);
    git(&bare, &["update-ref", "--no-deref", "HEAD", &oid]);
    git(&bare, &["update-ref", "-d", "refs/heads/main"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let store = find_store(&json, "hub.git").expect("bare store");
    let codes = all_store_codes(store);
    assert!(!codes.iter().any(|c| c == "unborn_branch"), "{store}");
    assert!(
        codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{store}"
    );

    for args in [&[][..], &["--verbose"][..]] {
        let (code, stdout, stderr) = fx.run_cli(&fx.ws, args);
        assert_eq!(code, 1, "{stdout}\n{stderr}");
        assert!(stdout.contains("detached"), "{stdout}");
        assert!(!stdout.contains("no commits yet"), "{stdout}");
    }
}
