//! Regression tests for issue #35: when a scan follows a checkout outside the scan root
//! (linked worktree outside the root, main checkout outside the root, or enclosing checkout
//! when scanning a subfolder), its initialised submodules must be audited too — while
//! unrelated clones outside the root, skipped folders inside the root (e.g. `node_modules`),
//! and `core.worktree` pointers outside the followed checkout stay unreported.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use straytree::audit::{AuditOptions, audit_roots};
use straytree::identity::IdentityKey;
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
}

fn find_worktree<'a>(json: &'a Value, path_suffix: &str) -> Option<(&'a Value, &'a Value)> {
    for st in json["stores"].as_array()? {
        for wt in st["worktrees"].as_array()? {
            if wt["path"]
                .as_str()
                .is_some_and(|p| p.ends_with(path_suffix))
            {
                return Some((st, wt));
            }
        }
    }
    None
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
fn outside_linked_worktree_submodule_reports_commits_files_branches_and_stashes() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");

    let elsewhere = fx.root.join("elsewhere");
    git(
        &app,
        &["worktree", "add", "-b", "wt", elsewhere.to_str().unwrap()],
    );
    git(&elsewhere, &["push", "-u", "origin", "wt"]);
    git(&elsewhere, &["submodule", "update", "--init"]);

    let sub = elsewhere.join("sub");
    // Unpushed detached commit; record and push the gitlink in `elsewhere` so `elsewhere`
    // itself is completely clean.
    commit_file(&sub, "only-here.txt", "unpushed detached\n");
    git(&elsewhere, &["commit", "-am", "bump sub"]);
    git(&elsewhere, &["push"]);

    // Case 1: unpushed detached commit only (parent worktree clean).
    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let (sub_store, sub_wt) =
        find_worktree(&json, "elsewhere/sub").expect("outside linked worktree submodule");
    assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
    assert_eq!(sub_wt["detached"], true, "{sub_wt}");
    assert!(
        all_store_codes(sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{sub_store}"
    );
    let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
    assert_eq!(scode, 1);
    assert!(short.contains("elsewhere/sub"), "{short}");
    assert!(short.contains("outside scan root"), "{short}");
    assert!(!short.contains("submodule without a checkout"), "{short}");

    // Also verify dirty files, unpushed local branch, and stash on that outside submodule.
    git(&sub, &["branch", "wip-branch"]);
    fs::write(sub.join("README.md"), "stashed\n").unwrap();
    git(&sub, &["stash", "push", "-m", "outside-stash"]);
    fs::write(sub.join("draft.txt"), "untracked work\n").unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let (sub_store, _) = find_worktree(&json, "elsewhere/sub").expect("outside submodule");
    let codes = all_store_codes(sub_store);
    assert!(codes.iter().any(|c| c == "dirty_worktree"), "{sub_store}");
    assert!(
        codes.iter().any(|c| c == "shared_stash_present"),
        "{sub_store}"
    );
    assert!(
        codes.iter().any(|c| c == "branch_outside_cached_refs"),
        "{sub_store}"
    );
    assert!(
        codes.iter().any(|c| c == "branch_missing_upstream"),
        "{sub_store}"
    );
}

#[test]
fn outside_main_checkout_submodule_is_reported_when_scanning_linked_worktree() {
    let fx = Fixture::new();
    let main_out = fx.root.join("outside-main");
    fx.clone_with_origin("main-out", &main_out);
    let sub = fx.add_submodule(&main_out, "sub", "sub");

    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "main-sub-work.txt", "unpushed in outside main sub\n");
    git(&main_out, &["commit", "-am", "bump sub"]);
    git(&main_out, &["push"]);

    let wt_in = fx.ws.join("wt-in");
    git(
        &main_out,
        &["worktree", "add", "-b", "wt-in-br", wt_in.to_str().unwrap()],
    );
    git(&wt_in, &["push", "-u", "origin", "wt-in-br"]);

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let (sub_store, sub_wt) =
        find_worktree(&json, "outside-main/sub").expect("outside main checkout submodule");
    assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
    assert!(
        all_store_codes(sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{sub_store}"
    );
}

#[test]
fn scanning_subfolder_of_checkout_reports_its_submodules_outside_that_subfolder() {
    let fx = Fixture::new();
    let app = fx.root.join("app");
    fx.clone_with_origin("app", &app);
    commit_file(&app, "src/lib.rs", "pub fn f() {}\n");
    git(&app, &["push"]);
    let sub = fx.add_submodule(&app, "sub", "sub");

    git(&sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sub, "sub-work.txt", "unpushed in sibling sub\n");
    git(&app, &["commit", "-am", "bump sub"]);
    git(&app, &["push"]);

    // Scan starts in `app/src`; `app` is reported via enclosing_checkout, and `app/sub` lies
    // inside `app` and outside `app/src`.
    let scan_root = app.join("src");
    let (code, json) = fx.run_json(&scan_root, &[]);
    assert_eq!(code, 1, "{json}");
    let (sub_store, sub_wt) =
        find_worktree(&json, "app/sub").expect("submodule of enclosing checkout");
    assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
    assert!(
        all_store_codes(sub_store)
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{sub_store}"
    );
}

#[test]
fn nested_submodule_inside_outside_worktree_is_reported() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    let outer = fx.add_submodule(&app, "outer", "outer");
    fx.add_submodule(&outer, "inner", "inner");
    git(&outer, &["push"]);
    git(&app, &["commit", "-am", "add inner"]);
    git(&app, &["push"]);

    let elsewhere = fx.root.join("elsewhere-nested");
    git(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "nested-wt",
            elsewhere.to_str().unwrap(),
        ],
    );
    git(&elsewhere, &["push", "-u", "origin", "nested-wt"]);
    git(
        &elsewhere,
        &["submodule", "update", "--init", "--recursive"],
    );

    let nested_inner = elsewhere.join("outer/inner");
    commit_file(&nested_inner, "deep.txt", "deep unpushed\n");
    git(&elsewhere.join("outer"), &["commit", "-am", "bump inner"]);
    // Keep outer's commit pushed? Leave inner unpushed while pushing outer or keeping outer
    // clean by leaving inner dirty/unpushed: commit inner, leave outer clean except gitlink, or
    // test untracked file + unpushed commit in inner.
    fs::write(nested_inner.join("draft.txt"), "nested dirty\n").unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    let (inner_store, inner_wt) =
        find_worktree(&json, "elsewhere-nested/outer/inner").expect("nested outside submodule");
    assert_eq!(inner_wt["outside_scan_root"], true, "{inner_wt}");
    let codes = all_store_codes(inner_store);
    assert!(
        codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{inner_store}"
    );
    assert!(codes.iter().any(|c| c == "dirty_worktree"), "{inner_store}");
}

#[test]
fn unrelated_clone_node_modules_submodule_and_escaped_core_worktree_stay_unreported() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    commit_file(&app, ".gitignore", "unrelated/\nsym-link\n");
    git(&app, &["push"]);

    // 1. Submodule inside `node_modules` inside the scan folder: skipped by discovery and
    //    must stay unreported (and never called removed).
    let nm_sub = fx.add_submodule(&app, "nm-sub", "node_modules/nm-sub");
    git(&nm_sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&nm_sub, "nm-work.txt", "inside node_modules\n");
    git(&app, &["commit", "-am", "bump nm-sub"]);
    git(&app, &["push"]);

    // 2. Outside linked worktree with an unrelated clone inside it: must stay unreported.
    let elsewhere = fx.root.join("elsewhere-wt");
    git(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "ext-wt",
            elsewhere.to_str().unwrap(),
        ],
    );
    git(&elsewhere, &["push", "-u", "origin", "ext-wt"]);
    let unrelated = elsewhere.join("unrelated/clone-repo");
    fx.clone_with_origin("unrelated", &unrelated);
    commit_file(&unrelated, "secret.txt", "unrelated unpushed\n");

    // 3. A submodule whose `core.worktree` points outside the followed checkout (even if that
    //    folder's `.git` points back to the module git dir): config must not lead the scan
    //    to an arbitrary folder outside the followed checkout.
    let escaped_target = fx.root.join("arbitrary-folder");
    let escaped_holder = fx.root.join("escaped-holder");
    fx.clone_with_origin("escaped-parent", &escaped_holder);
    let escaped_sub = fx.add_submodule(&escaped_holder, "escaped-sub", "sub");
    git(&escaped_sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&escaped_sub, "escaped.txt", "arbitrary folder work\n");
    fs::rename(&escaped_sub, &escaped_target).unwrap();
    let wt_mod = app.join(".git/worktrees/elsewhere-wt/modules/escaped");
    fs::create_dir_all(wt_mod.parent().unwrap()).unwrap();
    fs::rename(escaped_holder.join(".git/modules/sub"), &wt_mod).unwrap();
    fs::write(
        escaped_target.join(".git"),
        format!("gitdir: {}\n", wt_mod.display()),
    )
    .unwrap();
    git(
        &fx.root,
        &[
            "config",
            "-f",
            wt_mod.join("config").to_str().unwrap(),
            "core.worktree",
            escaped_target.to_str().unwrap(),
        ],
    );

    // 4. Also test a symlink inside `elsewhere` escaping outside `elsewhere`:
    let sym_target = fx.root.join("sym-escape-target");
    let sym_holder = fx.root.join("sym-holder");
    fx.clone_with_origin("sym-parent", &sym_holder);
    let sym_sub = fx.add_submodule(&sym_holder, "sym-sub", "sub");
    git(&sym_sub, &["checkout", "--detach", "HEAD"]);
    commit_file(&sym_sub, "sym.txt", "sym escaped work\n");
    fs::rename(&sym_sub, &sym_target).unwrap();
    let wt_sym_mod = app.join(".git/worktrees/elsewhere-wt/modules/sym-escaped");
    fs::rename(sym_holder.join(".git/modules/sub"), &wt_sym_mod).unwrap();
    symlink(&sym_target, elsewhere.join("sym-link")).unwrap();
    fs::write(
        sym_target.join(".git"),
        format!("gitdir: {}\n", wt_sym_mod.display()),
    )
    .unwrap();
    git(
        &fx.root,
        &[
            "config",
            "-f",
            wt_sym_mod.join("config").to_str().unwrap(),
            "core.worktree",
            elsewhere.join("sym-link").to_str().unwrap(),
        ],
    );

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "none of these should be reported: {json}");
    assert!(
        find_worktree(&json, "node_modules/nm-sub").is_none(),
        "{json}"
    );
    assert!(find_worktree(&json, "clone-repo").is_none(), "{json}");
    assert!(find_worktree(&json, "arbitrary-folder").is_none(), "{json}");
    assert!(
        find_worktree(&json, "sym-escape-target").is_none(),
        "{json}"
    );
    assert!(find_worktree(&json, "sym-link").is_none(), "{json}");
}

#[test]
fn clean_outside_submodule_keeps_exit_0_and_unreadable_outside_submodule_exits_2() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");

    let elsewhere = fx.root.join("elsewhere-clean");
    git(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "clean-wt",
            elsewhere.to_str().unwrap(),
        ],
    );
    git(&elsewhere, &["push", "-u", "origin", "clean-wt"]);
    git(&elsewhere, &["submodule", "update", "--init"]);

    // Clean outside submodule: exit 0, reported under Nothing found with outside_scan_root: true.
    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "{json}");
    let (sub_store, sub_wt) =
        find_worktree(&json, "elsewhere-clean/sub").expect("clean outside submodule");
    assert_eq!(sub_store["status"], "ok", "{sub_store}");
    assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");

    // Make `elsewhere-clean/sub/.git` unreadable (while also having an unpushed commit in it):
    // must exit 2 AND retain the unpushed commit from the module's Git directory!
    let sub = elsewhere.join("sub");
    commit_file(&sub, "retained.txt", "unpushed before chmod\n");
    let dot_git = sub.join(".git");
    let _guard = PermissionGuard::set(&dot_git, 0o000, 0o644);
    if fs::File::open(&dot_git).is_err() {
        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "{json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert!(
            json["stores"].as_array().unwrap().iter().any(|st| {
                all_store_codes(st)
                    .iter()
                    .any(|c| c == "detached_tip_outside_cached_refs")
            }),
            "unpushed commit must still be retained when .git is unreadable: {json}"
        );
    }
}

#[test]
fn redaction_identity_keys_and_jobs_determinism_for_outside_submodules() {
    let fx = Fixture::new();
    let app = fx.ws.join("secret-app");
    fx.clone_with_origin("secret-app", &app);
    fx.add_submodule(&app, "secret-sub", "secret-sub");

    let elsewhere = fx.root.join("secret-elsewhere");
    git(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "secret-wt",
            elsewhere.to_str().unwrap(),
        ],
    );
    git(&elsewhere, &["push", "-u", "origin", "secret-wt"]);
    git(&elsewhere, &["submodule", "update", "--init"]);

    let sub = elsewhere.join("secret-sub");
    git(&sub, &["switch", "-c", "secret-sub-branch"]);
    commit_file(&sub, "work.txt", "unpushed\n");
    git(&elsewhere, &["commit", "-am", "bump"]);
    git(&elsewhere, &["push"]);

    let key_bytes = vec![0x55u8; 32];
    let key_path = fx.root.join("id.key");
    fs::write(&key_path, &key_bytes).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let (c1, j1, _) = fx.run_cli(
        &fx.ws,
        &[
            "--json",
            "--jobs=1",
            "--identity-key",
            key_path.to_str().unwrap(),
        ],
    );
    let (c8, j8, _) = fx.run_cli(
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
    assert_eq!(j1, j8, "output differed across --jobs");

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
    assert_eq!(r1.stores.len(), r2.stores.len());
    for (s1, s2) in r1.stores.iter().zip(&r2.stores) {
        assert_eq!(s1.store_key, s2.store_key);
        assert_eq!(s1.worktrees[0].worktree_key, s2.worktrees[0].worktree_key);
    }

    for extra in [
        &["--json", "--redact"][..],
        &["--redact"][..],
        &["--verbose", "--redact"][..],
    ] {
        let (code, out, err) = fx.run_cli(&fx.ws, extra);
        assert_eq!(code, 1);
        for secret in [
            "secret-app",
            "secret-sub",
            "secret-elsewhere",
            "secret-wt",
            "secret-sub-branch",
            fx.root.to_str().unwrap(),
        ] {
            assert!(
                !(out.contains(secret) || err.contains(secret)),
                "redaction leak `{secret}` for {extra:?}:\n{out}\n{err}"
            );
        }
        if extra.contains(&"--verbose") {
            assert!(!out.contains("git -C"), "{out}");
        }
    }
}

#[test]
fn outside_submodule_does_not_re_audit_other_repos_and_in_root_scans_cost_no_extra_git_calls() {
    let fx = Fixture::new();
    let mut others = Vec::new();
    for i in 0..6 {
        let name = format!("other-{i:02}");
        let repo = fx.ws.join(&name);
        fx.clone_with_origin(&name, &repo);
        others.push(repo);
    }
    let app = fx.ws.join("app");
    fx.clone_with_origin("app", &app);
    fx.add_submodule(&app, "sub", "sub");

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

    // Baseline: all repos and `app/sub` are inside `ws`, no outside worktrees.
    fs::write(&log_file, "").unwrap();
    let baseline = audit_roots(
        std::slice::from_ref(&fx.ws),
        &AuditOptions {
            git_bin: Some(shim.clone()),
            jobs: Some(1),
            ..AuditOptions::default()
        },
    );
    assert_eq!(baseline.exit_code, 0);
    let baseline_log = fs::read_to_string(&log_file).unwrap();
    let baseline_counts: Vec<usize> = others
        .iter()
        .map(|repo| count_by_dir(&baseline_log, repo))
        .collect();
    assert!(baseline_counts.iter().all(|&c| c > 0));
    assert!(!baseline_log.contains("/.git/modules"));

    // Now add an outside linked worktree with an initialised submodule that has an unpushed commit.
    let elsewhere = fx.root.join("elsewhere-perf");
    git(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "perf-wt",
            elsewhere.to_str().unwrap(),
        ],
    );
    git(&elsewhere, &["push", "-u", "origin", "perf-wt"]);
    git(&elsewhere, &["submodule", "update", "--init"]);
    commit_file(&elsewhere.join("sub"), "unpushed.txt", "unpushed\n");
    git(&elsewhere, &["commit", "-am", "bump"]);
    git(&elsewhere, &["push"]);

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
        st.worktrees.iter().any(|wt| {
            wt.path
                .as_deref()
                .is_some_and(|p| p.ends_with("elsewhere-perf/sub"))
        })
    }));
    let after_log = fs::read_to_string(&log_file).unwrap();
    let after_counts: Vec<usize> = others
        .iter()
        .map(|repo| count_by_dir(&after_log, repo))
        .collect();
    assert_eq!(
        baseline_counts, after_counts,
        "other repositories must not be re-audited when an outside submodule is followed"
    );
}

#[test]
fn live_nested_submodule_found_when_enclosing_submodule_lost_checkout_or_failed() {
    let fx = Fixture::new();
    let app = fx.root.join("app");
    fx.clone_with_origin("app", &app);
    commit_file(&app, "src/lib.rs", "pub fn f() {}\n");
    git(&app, &["push"]);

    let outer = fx.add_submodule(&app, "outer", "outer");
    let deep = fx.add_submodule(&outer, "deep", "deep");
    git(&outer, &["push"]);
    git(&app, &["commit", "-am", "add outer and deep"]);
    git(&app, &["push"]);

    // Make an unpushed detached commit in `app/outer/deep`, then delete ONLY `app/outer/.git`
    // so `outer` has lost its checkout while `app/outer/deep` is still a live checkout.
    git(&deep, &["checkout", "--detach", "HEAD"]);
    commit_file(&deep, "deep-work.txt", "unpushed deep commit\n");
    fs::write(deep.join("deep-draft.txt"), "untracked deep work\n").unwrap();
    fs::remove_file(outer.join(".git")).unwrap();

    // 1. Scan `app/src` (so `app` is outside the scan root): `outer` still has a non-empty
    //    folder without `.git` (so it is reported unconfirmed, exit 2), AND `app/outer/deep`
    //    must be reported as a live submodule checkout outside the scan root.
    let scan_root = app.join("src");
    let (code, json) = fx.run_json(&scan_root, &[]);
    assert_eq!(code, 2, "{json}");
    let (deep_store, deep_wt) =
        find_worktree(&json, "app/outer/deep").expect("live nested submodule below lost outer");
    assert_eq!(deep_wt["outside_scan_root"], true, "{deep_wt}");
    let deep_codes = all_store_codes(deep_store);
    assert!(
        deep_codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{deep_store}"
    );
    assert!(
        deep_codes.iter().any(|c| c == "dirty_worktree"),
        "{deep_store}"
    );
    let (scode, short, _) = fx.run_cli(&scan_root, &[]);
    assert_eq!(scode, 2);
    assert!(
        short.contains("folder not confirmed as this worktree"),
        "{short}"
    );
    assert!(short.contains("app/outer/deep"), "{short}");

    // 2. Also break `app/.git/modules/outer` so it cannot be opened (`ProbeOutcome::Failed`):
    //    scan must exit 2 AND STILL report the live nested checkout `app/outer/deep`.
    fs::remove_file(app.join(".git/modules/outer/HEAD")).unwrap();
    let (code, json) = fx.run_json(&scan_root, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let (deep_store, deep_wt) =
        find_worktree(&json, "app/outer/deep").expect("live nested submodule below broken outer");
    assert_eq!(deep_wt["outside_scan_root"], true, "{deep_wt}");
    let deep_codes = all_store_codes(deep_store);
    assert!(
        deep_codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{deep_store}"
    );
    assert!(
        deep_codes.iter().any(|c| c == "dirty_worktree"),
        "{deep_store}"
    );
}

#[test]
fn nested_submodules_found_when_outer_known_via_linked_worktree_and_separate_git_dir() {
    // 2a. `outer/app` outside `ws`, with submodule `sub` and nested `sub/inner` holding an
    //     unpushed commit (pointers committed & pushed), and a linked worktree of `sub` at
    //     `ws/sub-wt`; scan `ws`.
    {
        let fx = Fixture::new();
        let outer_app = fx.root.join("outer/app");
        fx.clone_with_origin("outer-app-2a", &outer_app);
        let sub = fx.add_submodule(&outer_app, "sub-2a", "sub");
        let inner = fx.add_submodule(&sub, "inner-2a", "inner");
        git(&sub, &["push"]);
        git(&outer_app, &["commit", "-am", "add nested inner"]);
        git(&outer_app, &["push"]);

        git(&inner, &["checkout", "--detach", "HEAD"]);
        commit_file(&inner, "inner-unpushed.txt", "unpushed in inner\n");
        git(&sub, &["commit", "-am", "bump inner pointer"]);
        git(&sub, &["push"]);
        git(&outer_app, &["commit", "-am", "bump sub pointer"]);
        git(&outer_app, &["push"]);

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

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 1, "2a must report unpushed nested inner: {json}");
        let (inner_store, inner_wt) =
            find_worktree(&json, "outer/app/sub/inner").expect("2a nested inner checkout");
        assert_eq!(inner_wt["outside_scan_root"], true, "{inner_wt}");
        assert!(
            all_store_codes(inner_store)
                .iter()
                .any(|c| c == "detached_tip_outside_cached_refs"),
            "{inner_store}"
        );
    }

    // 2b. `ws/app` with nested `outer/inner`, linked worktree `elsewhere` outside `ws`,
    //     unpushed commit in `elsewhere/outer/inner`, and linked worktree of `elsewhere/outer`
    //     at `ws/outer-wt`; scan `ws`.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-2b", &app);
        let outer = fx.add_submodule(&app, "outer-2b", "outer");
        fx.add_submodule(&outer, "inner-2b", "inner");
        git(&outer, &["push"]);
        git(&app, &["commit", "-am", "add outer and inner"]);
        git(&app, &["push"]);

        let elsewhere = fx.root.join("elsewhere-2b");
        git(
            &app,
            &[
                "worktree",
                "add",
                "-b",
                "ext-br",
                elsewhere.to_str().unwrap(),
            ],
        );
        git(&elsewhere, &["push", "-u", "origin", "ext-br"]);
        git(
            &elsewhere,
            &["submodule", "update", "--init", "--recursive"],
        );

        let ext_outer = elsewhere.join("outer");
        let ext_inner = ext_outer.join("inner");
        git(&ext_inner, &["checkout", "--detach", "HEAD"]);
        commit_file(&ext_inner, "ext-inner.txt", "unpushed in elsewhere inner\n");
        git(&ext_outer, &["checkout", "-b", "ext-outer-br"]);
        git(&ext_outer, &["commit", "-am", "bump inner pointer"]);
        git(&ext_outer, &["push", "-u", "origin", "ext-outer-br"]);
        git(&elsewhere, &["commit", "-am", "bump outer pointer"]);
        git(&elsewhere, &["push"]);

        let outer_wt = fx.ws.join("outer-wt");
        git(
            &ext_outer,
            &[
                "worktree",
                "add",
                "-b",
                "outer-wt-br",
                outer_wt.to_str().unwrap(),
            ],
        );
        git(&outer_wt, &["push", "-u", "origin", "outer-wt-br"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "2b must report unpushed elsewhere/outer/inner: {json}"
        );
        let (inner_store, inner_wt) =
            find_worktree(&json, "elsewhere-2b/outer/inner").expect("2b nested inner checkout");
        assert_eq!(inner_wt["outside_scan_root"], true, "{inner_wt}");
        assert!(
            all_store_codes(inner_store)
                .iter()
                .any(|c| c == "detached_tip_outside_cached_refs"),
            "{inner_store}"
        );
    }

    // 2c. `--separate-git-dir` repository outside `ws` with `core.worktree` set and a
    //     submodule holding an unpushed commit, reached through a linked worktree in `ws`.
    {
        let fx = Fixture::new();
        let origin = fx.root.join("remotes/sep-app.git");
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        let outer_app = fx.root.join("outer-sep/app");
        let sep_store = fx.root.join("sep-store");
        fs::create_dir_all(outer_app.parent().unwrap()).unwrap();
        git(
            &fx.root,
            &[
                "init",
                "-b",
                "main",
                "--separate-git-dir",
                sep_store.to_str().unwrap(),
                outer_app.to_str().unwrap(),
            ],
        );
        git(
            &outer_app,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        git(
            &outer_app,
            &["config", "core.worktree", outer_app.to_str().unwrap()],
        );
        commit_file(&outer_app, "README.md", "hello\n");
        git(&outer_app, &["push", "-u", "origin", "main"]);

        let sub = fx.add_submodule(&outer_app, "sep-sub", "sub");
        git(&sub, &["checkout", "--detach", "HEAD"]);
        commit_file(&sub, "sep-unpushed.txt", "unpushed in sep sub\n");
        git(&outer_app, &["commit", "-am", "bump sub"]);
        git(&outer_app, &["push"]);

        let sep_wt = fx.ws.join("sep-wt");
        git(
            &outer_app,
            &[
                "worktree",
                "add",
                "-b",
                "sep-wt-br",
                sep_wt.to_str().unwrap(),
            ],
        );
        git(&sep_wt, &["push", "-u", "origin", "sep-wt-br"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "2c must report submodule in separate-git-dir repo: {json}"
        );
        let (sub_store, sub_wt) =
            find_worktree(&json, "outer-sep/app/sub").expect("2c separate-git-dir submodule");
        assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "detached_tip_outside_cached_refs"),
            "{sub_store}"
        );
    }
}

#[test]
fn weight_does_not_double_count_outside_submodule_known_via_linked_worktree() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app-weight", &app);
    fx.add_submodule(&app, "sub-weight", "sub");

    let elsewhere = fx.root.join("elsewhere-weight");
    git(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "weight-wt",
            elsewhere.to_str().unwrap(),
        ],
    );
    git(&elsewhere, &["push", "-u", "origin", "weight-wt"]);
    git(&elsewhere, &["submodule", "update", "--init"]);

    let ext_sub = elsewhere.join("sub");
    fs::write(ext_sub.join(".gitignore"), "node_modules/\n").unwrap();
    git(&ext_sub, &["add", ".gitignore"]);
    git(&ext_sub, &["commit", "-m", "ignore node_modules"]);
    git(&ext_sub, &["push", "origin", "HEAD:refs/heads/main"]);
    git(&ext_sub, &["fetch", "origin"]);
    git(&elsewhere, &["commit", "-am", "bump sub"]);
    git(&elsewhere, &["push"]);

    let nm_dir = ext_sub.join("node_modules");
    fs::create_dir_all(&nm_dir).unwrap();
    fs::write(nm_dir.join("blob.bin"), vec![0x61u8; 102_400]).unwrap();

    // Linked worktree of `elsewhere/sub` inside `ws` makes `elsewhere/sub`'s store already
    // known before submodule expansion.
    let sub_wt = fx.ws.join("sub-wt");
    git(
        &ext_sub,
        &[
            "worktree",
            "add",
            "-b",
            "sub-wt-br",
            sub_wt.to_str().unwrap(),
        ],
    );
    git(&sub_wt, &["push", "-u", "origin", "sub-wt-br"]);

    let (code, json) = fx.run_json(&fx.ws, &["--weight"]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(
        json["summary"]["reclaimable_cache_bytes"].as_u64(),
        Some(102_400),
        "cache must not be counted twice: {json}"
    );
    let (_, elsewhere_wt) = find_worktree(&json, "elsewhere-weight").expect("elsewhere wt");
    assert_eq!(
        elsewhere_wt["reclaimable_cache_bytes"].as_u64(),
        Some(0),
        "parent outside worktree must report 0 bytes: {elsewhere_wt}"
    );
    let (_, ext_sub_wt) = find_worktree(&json, "elsewhere-weight/sub").expect("elsewhere/sub wt");
    assert_eq!(
        ext_sub_wt["reclaimable_cache_bytes"].as_u64(),
        Some(102_400),
        "outside submodule must report 102400 bytes: {ext_sub_wt}"
    );
}

#[test]
fn outside_submodules_respect_skipped_and_excluded_folders() {
    // 4a. Linked worktree `elsewhere` outside `ws` with submodules under `node_modules/`,
    //     under `vendor/` (configured in `exclude_dirs`), and a nested submodule under
    //     `sub/node_modules/`. None of them may be reported.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-skip", &app);
        let sub = fx.add_submodule(&app, "sub-ok", "sub");
        let deep_nm = fx.add_submodule(&sub, "deep-nm", "node_modules/deep-nm");
        git(&sub, &["push"]);
        git(&app, &["commit", "-am", "add nested nm sub"]);
        let _ = deep_nm;
        fx.add_submodule(&app, "hidden-nm", "node_modules/hidden-nm");
        fx.add_submodule(&app, "hidden-ex", "vendor/hidden-ex");
        git(&app, &["push"]);

        let elsewhere = fx.root.join("elsewhere-skip");
        git(
            &app,
            &[
                "worktree",
                "add",
                "-b",
                "skip-wt",
                elsewhere.to_str().unwrap(),
            ],
        );
        git(&elsewhere, &["push", "-u", "origin", "skip-wt"]);
        git(
            &elsewhere,
            &["submodule", "update", "--init", "--recursive"],
        );

        for rel in [
            "node_modules/hidden-nm",
            "vendor/hidden-ex",
            "sub/node_modules/deep-nm",
        ] {
            let p = elsewhere.join(rel);
            git(&p, &["checkout", "--detach", "HEAD"]);
            commit_file(&p, "unpushed.txt", "should stay skipped\n");
            fs::write(p.join("dirty.txt"), "dirty\n").unwrap();
        }

        let cfg = fx.root.join("straytree.json");
        fs::write(&cfg, r#"{"exclude_dirs": ["vendor"]}"#).unwrap();

        let (code, json) = fx.run_json(&fx.ws, &["--config", cfg.to_str().unwrap()]);
        assert_eq!(
            code, 1,
            "parent worktrees show dirty gitlink pointers, so check skipped stores directly: {json}"
        );
        for skipped in ["hidden-nm", "hidden-ex", "deep-nm"] {
            assert!(
                find_worktree(&json, skipped).is_none() && !json.to_string().contains(skipped),
                "skipped outside submodule `{skipped}` must not be reported: {json}"
            );
        }
        // Commit & push pointers so parent worktrees are clean: exit code must be 0.
        git(&elsewhere.join("sub"), &["checkout", "-b", "sub-clean-br"]);
        git(&elsewhere.join("sub"), &["commit", "-am", "bump deep-nm"]);
        git(
            &elsewhere.join("sub"),
            &["push", "-u", "origin", "sub-clean-br"],
        );
        git(&elsewhere, &["commit", "-am", "bump skipped pointers"]);
        git(&elsewhere, &["push"]);
        // Also remove dirty files from the skipped submodules so parent status is clean.
        for rel in [
            "node_modules/hidden-nm",
            "vendor/hidden-ex",
            "sub/node_modules/deep-nm",
        ] {
            fs::remove_file(elsewhere.join(rel).join("dirty.txt")).unwrap();
        }
        let (code, json) = fx.run_json(&fx.ws, &["--config", cfg.to_str().unwrap()]);
        assert_eq!(
            code, 0,
            "only skipped outside submodules had commits: {json}"
        );
    }

    // 4b. Scanning `app/src` when `app` has a submodule at `app/node_modules/x`: must stay out.
    {
        let fx = Fixture::new();
        let app = fx.root.join("app-subroot");
        fx.clone_with_origin("app-subroot", &app);
        commit_file(&app, "src/main.rs", "fn main() {}\n");
        let nm_sub = fx.add_submodule(&app, "nm-x", "node_modules/x");
        git(&nm_sub, &["checkout", "--detach", "HEAD"]);
        commit_file(&nm_sub, "unpushed.txt", "inside node_modules\n");
        git(&app, &["commit", "-am", "bump nm-x"]);
        git(&app, &["push"]);

        let (code, json) = fx.run_json(&app.join("src"), &[]);
        assert_eq!(code, 0, "app/node_modules/x must stay skipped: {json}");
        assert!(find_worktree(&json, "node_modules/x").is_none(), "{json}");
    }
}

#[test]
fn unreadable_linked_worktree_retains_submodule_commits_and_reports_unreadable() {
    for outside in [true, false] {
        let label = if outside { "outside" } else { "in-root" };
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-unreadable-wt", &app);
        fx.add_submodule(&app, "sub-unreadable-wt", "sub");

        let wt = if outside {
            fx.root.join("elsewhere-locked")
        } else {
            fx.ws.join("app-wt")
        };
        git(
            &app,
            &["worktree", "add", "-b", "wt-br", wt.to_str().unwrap()],
        );
        git(&wt, &["push", "-u", "origin", "wt-br"]);
        git(&wt, &["submodule", "update", "--init"]);

        let wt_sub = wt.join("sub");
        git(&wt_sub, &["checkout", "--detach", "HEAD"]);
        commit_file(&wt_sub, "sub-unpushed.txt", "keep this commit\n");
        git(&wt, &["commit", "-am", "bump sub"]);
        git(&wt, &["push"]);

        // Case A: `chmod 000` on the linked worktree folder itself.
        {
            let _guard = PermissionGuard::set(&wt, 0o000, 0o755);
            if fs::read_dir(&wt).is_err() {
                let (code, json) = fx.run_json(&fx.ws, &[]);
                assert_eq!(code, 2, "{label} chmod 000 wt: {json}");
                assert_eq!(json["collectors"]["git"], "incomplete", "{label}");

                let wt_sub_store = json["stores"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| {
                        s["path"].as_str().is_some_and(|p| {
                            p.contains("/worktrees/") && p.ends_with("/modules/sub")
                        })
                    })
                    .expect("worktree submodule store must be reported");
                let sub_codes = all_store_codes(wt_sub_store);
                assert!(
                    sub_codes
                        .iter()
                        .any(|c| c == "detached_tip_outside_cached_refs"),
                    "{label} chmod 000 wt must report commits in modules/sub: {wt_sub_store}"
                );
                assert!(
                    sub_codes.iter().any(|c| c == "inaccessible_path"),
                    "{label} chmod 000 wt must mark modules/sub unreadable: {wt_sub_store}"
                );

                let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
                assert_eq!(scode, 2, "{label} chmod 000 wt");
                assert!(
                    !short.contains("submodule without a checkout"),
                    "{label} must not call unreadable submodule removed:\n{short}"
                );
                assert!(
                    !short.contains("worktree folder missing"),
                    "{label} must not call unreadable worktree missing:\n{short}"
                );
            }
        }

        // Case B: `chmod 000` on `<wt>/.git`.
        {
            let dot_git = wt.join(".git");
            let _guard = PermissionGuard::set(&dot_git, 0o000, 0o644);
            if fs::File::open(&dot_git).is_err() {
                let (code, json) = fx.run_json(&fx.ws, &[]);
                assert_eq!(code, 2, "{label} chmod 000 wt/.git: {json}");
                assert_eq!(json["collectors"]["git"], "incomplete", "{label}");

                let wt_sub_store = json["stores"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| {
                        s["path"].as_str().is_some_and(|p| {
                            p.contains("/worktrees/") && p.ends_with("/modules/sub")
                        })
                    })
                    .expect("worktree submodule store must be reported when wt/.git is 000");
                let sub_codes = all_store_codes(wt_sub_store);
                assert!(
                    sub_codes
                        .iter()
                        .any(|c| c == "detached_tip_outside_cached_refs"),
                    "{label} chmod 000 wt/.git must report commits in sub: {wt_sub_store}"
                );

                let (scode, short, _) = fx.run_cli(&fx.ws, &[]);
                assert_eq!(scode, 2, "{label} chmod 000 wt/.git");
                assert!(
                    !short.contains("worktree folder missing"),
                    "{label} chmod 000 wt/.git must not call worktree missing:\n{short}"
                );
            }
        }
    }
}

#[test]
fn nested_submodule_found_when_known_outer_submodule_loses_git_file() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    fx.clone_with_origin("app-f3", &app);
    let outer = fx.add_submodule(&app, "outer-f3", "outer");
    fx.add_submodule(&outer, "inner-f3", "inner");
    git(&outer, &["push"]);
    git(&app, &["commit", "-am", "add outer and inner"]);
    git(&app, &["push"]);

    let wt = fx.root.join("elsewhere-f3");
    git(
        &app,
        &["worktree", "add", "-b", "wt-f3", wt.to_str().unwrap()],
    );
    git(&wt, &["push", "-u", "origin", "wt-f3"]);
    git(&wt, &["submodule", "update", "--init", "--recursive"]);

    let wt_outer = wt.join("outer");
    let wt_inner = wt_outer.join("inner");
    git(&wt_inner, &["checkout", "--detach", "HEAD"]);
    commit_file(&wt_inner, "inner-f3.txt", "unpushed in nested inner\n");
    fs::write(wt_inner.join("draft.txt"), "untracked in nested inner\n").unwrap();

    // Commit and push submodule pointers so `wt` and `wt/outer` have no unpushed work of
    // their own.
    git(&wt_outer, &["checkout", "-b", "outer-f3-br"]);
    git(&wt_outer, &["commit", "-am", "bump inner pointer"]);
    git(&wt_outer, &["push", "-u", "origin", "outer-f3-br"]);
    git(&wt, &["commit", "-am", "bump outer pointer"]);
    git(&wt, &["push"]);

    // Add a linked worktree of `wt/outer` inside `ws` so `wt/outer`'s store is already known,
    // then delete `wt/outer/.git`.
    let outer_wt = fx.ws.join("outer-wt");
    git(
        &wt_outer,
        &[
            "worktree",
            "add",
            "-b",
            "outer-wt-f3",
            outer_wt.to_str().unwrap(),
        ],
    );
    git(&outer_wt, &["push", "-u", "origin", "outer-wt-f3"]);
    fs::remove_file(wt_outer.join(".git")).unwrap();

    let (code, json) = fx.run_json(&fx.ws, &[]);
    assert_eq!(
        code, 2,
        "must report unconfirmed lost outer (exit 2) and live nested inner: {json}"
    );
    let (inner_store, inner_wt) =
        find_worktree(&json, "elsewhere-f3/outer/inner").expect("nested inner checkout");
    assert_eq!(inner_wt["outside_scan_root"], true, "{inner_wt}");
    let inner_codes = all_store_codes(inner_store);
    assert!(
        inner_codes
            .iter()
            .any(|c| c == "detached_tip_outside_cached_refs"),
        "{inner_store}"
    );
    assert!(
        inner_codes.iter().any(|c| c == "dirty_worktree"),
        "{inner_store}"
    );
}

#[test]
fn outside_linked_worktree_losing_git_file_still_reports_live_submodules() {
    for mode in ["deleted", "elsewhere"] {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("app-lw", &app);
        let sub = fx.add_submodule(&app, "sub-lw", "sub");
        fx.add_submodule(&sub, "nest-lw", "nested");
        git(&sub, &["push"]);
        git(&app, &["commit", "-am", "add sub and nested"]);
        git(&app, &["push"]);

        let wt = fx.root.join("out-wt");
        git(
            &app,
            &["worktree", "add", "-b", "wt-out", wt.to_str().unwrap()],
        );
        git(&wt, &["push", "-u", "origin", "wt-out"]);
        git(&wt, &["submodule", "update", "--init", "--recursive"]);

        let wt_sub = wt.join("sub");
        let wt_nested = wt_sub.join("nested");
        git(&wt_sub, &["checkout", "-b", "secret-sub"]);
        commit_file(&wt_sub, "sub.txt", "unpushed in sub\n");
        git(&wt_nested, &["checkout", "-b", "secret-nested"]);
        commit_file(&wt_nested, "nested.txt", "unpushed in nested\n");

        let wt_dot_git = wt.join(".git");
        if mode == "deleted" {
            fs::remove_file(&wt_dot_git).unwrap();
        } else {
            let other = fx.root.join("other-repo");
            fx.clone_with_origin("other-lw", &other);
            fs::write(
                &wt_dot_git,
                format!("gitdir: {}\n", other.join(".git").display()),
            )
            .unwrap();
        }

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 1, "mode={mode}: {json}");
        let (sub_store, sub_wt) =
            find_worktree(&json, "out-wt/sub").unwrap_or_else(|| panic!("mode={mode}: {json}"));
        assert_eq!(sub_wt["outside_scan_root"], true, "mode={mode}: {sub_wt}");
        assert!(
            sub_store["branches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["label"] == "secret-sub" && b["outside_cached_count"] == 1),
            "mode={mode}: {sub_store}"
        );
        let (nest_store, nest_wt) = find_worktree(&json, "out-wt/sub/nested")
            .unwrap_or_else(|| panic!("mode={mode}: {json}"));
        assert_eq!(nest_wt["outside_scan_root"], true, "mode={mode}: {nest_wt}");
        assert!(
            nest_store["branches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["label"] == "secret-nested" && b["outside_cached_count"] == 1),
            "mode={mode}: {nest_store}"
        );
    }
}

#[test]
fn outside_separate_git_dir_and_subwt_keep_following_submodules_when_dot_git_breaks() {
    for mode in ["deleted", "garbled", "unreadable", "elsewhere"] {
        // Case A: --separate-git-dir main outside with core.worktree set, reached via ws/wt.
        {
            let fx = Fixture::new();
            let seed = fx.root.join("seed-app");
            let origin = fx.clone_with_origin("sep-app", &seed);
            let sub = fx.add_submodule(&seed, "sep-sub", "sub");
            fx.add_submodule(&sub, "sep-nest", "nested");
            git(&sub, &["push"]);
            git(&seed, &["commit", "-am", "add sub and nested"]);
            git(&seed, &["push"]);

            let out_git = fx.root.join("out-app.git");
            let out_app = fx.root.join("out-app");
            git(
                &fx.root,
                &[
                    "clone",
                    "--separate-git-dir",
                    out_git.to_str().unwrap(),
                    origin.to_str().unwrap(),
                    out_app.to_str().unwrap(),
                ],
            );
            git(
                &out_app,
                &["config", "core.worktree", out_app.to_str().unwrap()],
            );
            git(&out_app, &["submodule", "update", "--init", "--recursive"]);
            let ws_wt = fx.ws.join("wt");
            git(
                &out_app,
                &["worktree", "add", "-b", "ws-wt", ws_wt.to_str().unwrap()],
            );
            git(&ws_wt, &["push", "-u", "origin", "ws-wt"]);

            let out_sub = out_app.join("sub");
            let out_nested = out_sub.join("nested");
            git(&out_sub, &["checkout", "-b", "secret-sep-sub"]);
            commit_file(&out_sub, "s.txt", "unpushed\n");
            git(&out_nested, &["checkout", "-b", "secret-sep-nest"]);
            commit_file(&out_nested, "n.txt", "unpushed\n");

            let dot_git = out_app.join(".git");
            let _guard = match mode {
                "deleted" => {
                    fs::remove_file(&dot_git).unwrap();
                    None
                }
                "garbled" => {
                    fs::write(&dot_git, "not a gitdir pointer\n").unwrap();
                    None
                }
                "elsewhere" => {
                    fs::write(
                        &dot_git,
                        format!("gitdir: {}\n", seed.join(".git").display()),
                    )
                    .unwrap();
                    None
                }
                "unreadable" => {
                    let g = PermissionGuard::set(&dot_git, 0o000, 0o644);
                    if fs::File::open(&dot_git).is_ok() {
                        continue;
                    }
                    Some(g)
                }
                _ => unreachable!(),
            };

            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert!(
                matches!(code, 1 | 2),
                "sepw mode={mode}: unexpected exit {code}: {json}"
            );
            let (sub_store, _) = find_worktree(&json, "out-app/sub")
                .unwrap_or_else(|| panic!("sepw mode={mode}: missing sub: {json}"));
            assert!(
                sub_store["branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b["label"] == "secret-sep-sub" && b["outside_cached_count"] == 1),
                "sepw mode={mode}: {sub_store}"
            );
            let (nest_store, _) = find_worktree(&json, "out-app/sub/nested")
                .unwrap_or_else(|| panic!("sepw mode={mode}: missing nested: {json}"));
            assert!(
                nest_store["branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b["label"] == "secret-sep-nest" && b["outside_cached_count"] == 1),
                "sepw mode={mode}: {nest_store}"
            );
        }

        // Case B: outside submodule reached only via its own linked worktree inside `ws`.
        {
            let fx = Fixture::new();
            let out_app = fx.root.join("out-app");
            fx.clone_with_origin("subwt-app", &out_app);
            let out_sub = fx.add_submodule(&out_app, "subwt-sub", "sub");
            let out_nested = fx.add_submodule(&out_sub, "subwt-nest", "nested");
            git(&out_sub, &["push"]);
            git(&out_app, &["commit", "-am", "add sub and nested"]);
            git(&out_app, &["push"]);

            let ws_subwt = fx.ws.join("subwt");
            git(
                &out_sub,
                &[
                    "worktree",
                    "add",
                    "-b",
                    "ws-subwt",
                    ws_subwt.to_str().unwrap(),
                ],
            );
            git(&ws_subwt, &["push", "-u", "origin", "ws-subwt"]);

            git(&out_nested, &["checkout", "-b", "secret-subwt-nest"]);
            commit_file(&out_nested, "n.txt", "unpushed\n");

            let dot_git = out_sub.join(".git");
            let _guard = match mode {
                "deleted" => {
                    fs::remove_file(&dot_git).unwrap();
                    None
                }
                "garbled" => {
                    fs::write(&dot_git, "not a gitdir pointer\n").unwrap();
                    None
                }
                "elsewhere" => {
                    fs::write(
                        &dot_git,
                        format!("gitdir: {}\n", out_app.join(".git").display()),
                    )
                    .unwrap();
                    None
                }
                "unreadable" => {
                    let g = PermissionGuard::set(&dot_git, 0o000, 0o644);
                    if fs::File::open(&dot_git).is_ok() {
                        continue;
                    }
                    Some(g)
                }
                _ => unreachable!(),
            };

            let (code, json) = fx.run_json(&fx.ws, &[]);
            assert!(
                matches!(code, 1 | 2),
                "subwt mode={mode}: unexpected exit {code}: {json}"
            );
            let (nest_store, _) = find_worktree(&json, "out-app/sub/nested")
                .unwrap_or_else(|| panic!("subwt mode={mode}: missing nested: {json}"));
            assert!(
                nest_store["branches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b["label"] == "secret-subwt-nest" && b["outside_cached_count"] == 1),
                "subwt mode={mode}: {nest_store}"
            );
        }
    }
}

#[test]
fn outside_submodule_with_unset_core_worktree_still_audits_live_checkout() {
    // 1. Standard submodule name matching path (Review 6 reproduction).
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("unset-app", &app);
        fx.add_submodule(&app, "unset-sub", "sub");
        git(&app, &["push"]);

        let outside = fx.root.join("outside");
        git(
            &app,
            &["worktree", "add", "--detach", outside.to_str().unwrap()],
        );
        git(&outside, &["submodule", "update", "--init"]);

        let exclude = app.join(".git/worktrees/outside/modules/sub/info/exclude");
        fs::write(&exclude, ".env\n").unwrap();
        let out_sub = outside.join("sub");
        fs::write(out_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();
        git(&out_sub, &["config", "--unset", "core.worktree"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "must report live .env when core.worktree unset: {json}"
        );
        let (sub_store, sub_wt) =
            find_worktree(&json, "outside/sub").expect("live outside/sub checkout");
        assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "ignored_possible_local_config"),
            "must report ignored local config: {sub_store}"
        );

        let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(vcode, 1, "{verbose}");
        assert!(
            !verbose.contains("submodule without a checkout"),
            "must not claim no checkout:\n{verbose}"
        );
    }

    // 2. Custom `--name` submodule resolved through `.gitmodules` when `core.worktree` is unset.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("unset-named-app", &app);
        let sub_seed = fx.root.join("seed-named-sub");
        let sub_origin = fx.clone_with_origin("unset-named-sub", &sub_seed);
        git(
            &app,
            &[
                "submodule",
                "add",
                "--name",
                "custom-mod-name",
                sub_origin.to_str().unwrap(),
                "libs/actual-sub",
            ],
        );
        git(&app, &["commit", "-m", "add custom-named submodule"]);
        git(&app, &["push"]);

        let outside = fx.root.join("outside-named");
        git(
            &app,
            &["worktree", "add", "--detach", outside.to_str().unwrap()],
        );
        git(&outside, &["submodule", "update", "--init"]);

        let out_sub = outside.join("libs/actual-sub");
        fs::write(out_sub.join("draft.txt"), "untracked work\n").unwrap();
        git(&out_sub, &["config", "--unset", "core.worktree"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "must resolve custom-named submodule via .gitmodules: {json}"
        );
        let (sub_store, sub_wt) = find_worktree(&json, "outside-named/libs/actual-sub")
            .expect("live custom-named outside submodule");
        assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "dirty_worktree"),
            "{sub_store}"
        );
    }

    // 3. Custom `--name` submodule whose path has trailing whitespace (quoted in `.gitmodules`).
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("unset-space-app", &app);
        let sub_seed = fx.root.join("seed-space-sub");
        let sub_origin = fx.clone_with_origin("unset-space-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        git(
            &app,
            &[
                "submodule",
                "add",
                "--name",
                "custom-space",
                sub_origin.to_str().unwrap(),
                "libs/actual ",
            ],
        );
        git(&app, &["commit", "-m", "add trailing-space submodule"]);
        git(&app, &["push"]);

        let outside = fx.root.join("outside-space");
        git(
            &app,
            &["worktree", "add", "--detach", outside.to_str().unwrap()],
        );
        git(&outside, &["submodule", "update", "--init"]);

        let out_sub = outside.join("libs/actual ");
        fs::write(out_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();
        git(&out_sub, &["config", "--unset", "core.worktree"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "must preserve quoted trailing whitespace in .gitmodules: {json}"
        );
        let (sub_store, sub_wt) = find_worktree(&json, "outside-space/libs/actual ")
            .expect("live trailing-space outside submodule");
        assert_eq!(sub_wt["outside_scan_root"], true, "{sub_wt}");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "ignored_possible_local_config"),
            "{sub_store}"
        );
    }

    // 4. U+00A0 trailing space, line continuation, and section comment in `.gitmodules`.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("unset-nbsp-app", &app);
        let sub_seed = fx.root.join("seed-nbsp-sub");
        let sub_origin = fx.clone_with_origin("unset-nbsp-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        let nbsp_path = "libs/actual\u{00a0}";
        git(
            &app,
            &[
                "submodule",
                "add",
                "--name",
                "custom-nbsp",
                sub_origin.to_str().unwrap(),
                nbsp_path,
            ],
        );
        // Rewrite `.gitmodules` with a section comment and backslash line continuation.
        fs::write(
            app.join(".gitmodules"),
            format!(
                "[submodule \"custom-nbsp\"] # [note]\n\tpath = libs/\\\nactual\u{00a0}\n\turl = {}\n",
                sub_origin.display()
            ),
        )
        .unwrap();
        git(&app, &["add", ".gitmodules"]);
        git(&app, &["commit", "-m", "add nbsp submodule"]);
        git(&app, &["push"]);

        let outside = fx.root.join("outside-nbsp");
        git(
            &app,
            &["worktree", "add", "--detach", outside.to_str().unwrap()],
        );
        git(&outside, &["submodule", "update", "--init"]);

        let out_sub = outside.join(nbsp_path);
        fs::write(out_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();
        git(&out_sub, &["config", "--unset", "core.worktree"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "must resolve U+00A0 + line continuation + comment via git config: {json}"
        );
        let (sub_store, _) = find_worktree(&json, &format!("outside-nbsp/{nbsp_path}"))
            .expect("live nbsp outside submodule");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "ignored_possible_local_config"),
            "{sub_store}"
        );
    }

    // 5. Stale `core.worktree` (pointing to a nonexistent or empty dir while checkout `.git`
    //    still points back) must exit 2 (unconfirmed) and never claim "submodule without a checkout".
    for stale_kind in ["nonexistent", "empty"] {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("stale-cw-app", &app);
        let sub_seed = fx.root.join("seed-stale-cw");
        let sub_origin = fx.clone_with_origin("stale-cw-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        git(
            &app,
            &[
                "submodule",
                "add",
                "--name",
                "custom-stale",
                sub_origin.to_str().unwrap(),
                "libs/actual",
            ],
        );
        git(&app, &["commit", "-m", "add custom submodule"]);
        git(&app, &["push"]);

        let outside = fx.root.join("outside-stale");
        git(
            &app,
            &["worktree", "add", "--detach", outside.to_str().unwrap()],
        );
        git(&outside, &["submodule", "update", "--init"]);

        let out_sub = outside.join("libs/actual");
        fs::write(out_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();
        let bad_target = fx.root.join(format!("bad-target-{stale_kind}"));
        if stale_kind == "empty" {
            fs::create_dir_all(&bad_target).unwrap();
        }
        git(
            &out_sub,
            &["config", "core.worktree", bad_target.to_str().unwrap()],
        );

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "stale_kind={stale_kind} must exit 2: {json}");
        let (sub_store, _) = find_worktree(&json, "worktrees/outside-stale/modules/custom-stale")
            .unwrap_or_else(|| panic!("stale_kind={stale_kind}: missing store: {json}"));
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "git_command_failed"),
            "stale_kind={stale_kind} must report status_check failure: {sub_store}"
        );

        let (vcode, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(vcode, 2, "stale_kind={stale_kind}: {verbose}");
        assert!(
            !verbose.contains("submodule without a checkout"),
            "stale_kind={stale_kind} must not claim no checkout:\n{verbose}"
        );
    }

    // 6. Custom `--name ./custom` (normalized by Git to `modules/custom` while `.gitmodules`
    //    keeps `./custom`) with `core.worktree` unset still audits live `.env`.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("unset-dotname-app", &app);
        let sub_seed = fx.root.join("seed-dotname-sub");
        let sub_origin = fx.clone_with_origin("unset-dotname-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        git(
            &app,
            &[
                "submodule",
                "add",
                "--name",
                "./custom",
                sub_origin.to_str().unwrap(),
                "libs/actual",
            ],
        );
        git(&app, &["commit", "-m", "add dot-prefixed submodule"]);
        git(&app, &["push"]);

        let outside = fx.root.join("outside-dotname");
        git(
            &app,
            &["worktree", "add", "--detach", outside.to_str().unwrap()],
        );
        git(&outside, &["submodule", "update", "--init"]);

        let out_sub = outside.join("libs/actual");
        fs::write(out_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();
        git(&out_sub, &["config", "--unset", "core.worktree"]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 1,
            "must recover normalized --name ./custom via .gitmodules: {json}"
        );
        let (sub_store, _) =
            find_worktree(&json, "outside-dotname/libs/actual").expect("live ./custom submodule");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "ignored_possible_local_config"),
            "{sub_store}"
        );
    }

    // 7. Directly discovered in-root submodule whose `core.worktree` was pointed at an empty
    //    directory must exit 2 (unconfirmed) rather than falsely reporting clean.
    {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        fx.clone_with_origin("direct-stale-app", &app);
        let sub = fx.add_submodule(&app, "direct-stale-sub", "sub");
        git(&app, &["push"]);

        fs::write(sub.join("draft.txt"), "untracked work\n").unwrap();
        let empty = fx.root.join("empty-dir");
        fs::create_dir_all(&empty).unwrap();
        git(&sub, &["config", "core.worktree", empty.to_str().unwrap()]);

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 2,
            "directly discovered submodule with stale core.worktree must exit 2: {json}"
        );
        let (sub_store, _) = find_worktree(&json, "app/.git/modules/sub").expect("sub store");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "git_command_failed"),
            "{sub_store}"
        );
    }

    // 8. Scanning only a submodule's own linked worktree (parent repo absent from scan root)
    //    with `core.worktree` unset, empty dir, or nonexistent dir must recover the live checkout
    //    or report unconfirmed (exit 2), never falsely claiming "submodule without a checkout".
    for mode in ["unset", "empty", "nonexistent"] {
        let fx = Fixture::new();
        let sub_seed = fx.root.join("seed-solo-sub");
        let sub_origin = fx.clone_with_origin("solo-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        let simple = fx.root.join("simple");
        git(&fx.root, &["init", "-b", "main", simple.to_str().unwrap()]);
        git(
            &simple,
            &["submodule", "add", sub_origin.to_str().unwrap(), "sub"],
        );
        git(&simple, &["commit", "-m", "add"]);

        let solo = fx.ws.join("solo");
        let simple_sub = simple.join("sub");
        git(
            &simple_sub,
            &["worktree", "add", "--detach", solo.to_str().unwrap()],
        );
        fs::write(simple_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();

        match mode {
            "unset" => {
                git(&simple_sub, &["config", "--unset", "core.worktree"]);
            }
            "empty" => {
                let empty = fx.root.join("solo-empty");
                fs::create_dir_all(&empty).unwrap();
                git(
                    &simple_sub,
                    &["config", "core.worktree", empty.to_str().unwrap()],
                );
            }
            "nonexistent" => {
                let missing = fx.root.join("solo-nonexistent");
                git(
                    &simple_sub,
                    &["config", "core.worktree", missing.to_str().unwrap()],
                );
            }
            _ => unreachable!(),
        }

        let (code, json) = fx.run_json(&fx.ws, &[]);
        if mode == "unset" {
            assert_eq!(code, 1, "solo unset must recover .env and exit 1: {json}");
            let (sub_store, _) = find_worktree(&json, "simple/sub").expect("recovered simple/sub");
            assert!(
                all_store_codes(sub_store)
                    .iter()
                    .any(|c| c == "ignored_possible_local_config"),
                "{sub_store}"
            );
        } else {
            assert_eq!(code, 2, "solo {mode} must exit 2: {json}");
            let (sub_store, _) =
                find_worktree(&json, "simple/.git/modules/sub").expect("unconfirmed sub store");
            assert!(
                all_store_codes(sub_store)
                    .iter()
                    .any(|c| c == "git_command_failed"),
                "{sub_store}"
            );
        }
        let (_, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert!(
            !verbose.contains("submodule without a checkout"),
            "solo {mode} must not claim no checkout:\n{verbose}"
        );
    }

    // 9. Deleting/moving a submodule's `.git` while its folder still exists with files
    //    (e.g. `.env`), scanned only via `solo`, must exit 2 (unconfirmed), never exit 0.
    {
        let fx = Fixture::new();
        let sub_seed = fx.root.join("seed-mvgit-sub");
        let sub_origin = fx.clone_with_origin("mvgit-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        let simple = fx.root.join("simple-mvgit");
        git(&fx.root, &["init", "-b", "main", simple.to_str().unwrap()]);
        git(
            &simple,
            &["submodule", "add", sub_origin.to_str().unwrap(), "sub"],
        );
        git(&simple, &["commit", "-m", "add"]);

        let solo = fx.ws.join("solo");
        let simple_sub = simple.join("sub");
        git(
            &simple_sub,
            &["worktree", "add", "--detach", solo.to_str().unwrap()],
        );
        fs::write(simple_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();
        fs::rename(simple_sub.join(".git"), fx.root.join("saved-pointer")).unwrap();

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 2,
            "missing .git on non-empty submodule folder must exit 2: {json}"
        );
        let (sub_store, _) =
            find_worktree(&json, "simple-mvgit/.git/modules/sub").expect("unconfirmed sub");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "git_command_failed"),
            "{sub_store}"
        );
        let (_, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert!(
            !verbose.contains("submodule without a checkout"),
            "must not claim no checkout:\n{verbose}"
        );
    }

    // 10. Parent initialized with `--separate-git-dir` (no `core.worktree` on parent) +
    //     `solo` linked worktree scan with unset/empty/nonexistent `core.worktree` on `sub`
    //     cannot confirm the checkout is gone and must exit 2 (unconfirmed).
    for mode in ["unset", "empty", "nonexistent"] {
        let fx = Fixture::new();
        let sub_seed = fx.root.join("seed-sep-parent-sub");
        let sub_origin = fx.clone_with_origin("sep-parent-sub", &sub_seed);
        fs::write(sub_seed.join(".gitignore"), ".env\n").unwrap();
        git(&sub_seed, &["add", ".gitignore"]);
        git(&sub_seed, &["commit", "-m", "ignore env"]);
        git(&sub_seed, &["push"]);

        let admin = fx.root.join("admin");
        let separate = fx.root.join("separate");
        git(
            &fx.root,
            &[
                "init",
                "-b",
                "main",
                "--separate-git-dir",
                admin.to_str().unwrap(),
                separate.to_str().unwrap(),
            ],
        );
        git(
            &separate,
            &["submodule", "add", sub_origin.to_str().unwrap(), "sub"],
        );
        git(&separate, &["commit", "-m", "add"]);

        let solo = fx.ws.join("solo");
        let sep_sub = separate.join("sub");
        git(
            &sep_sub,
            &["worktree", "add", "--detach", solo.to_str().unwrap()],
        );
        fs::write(sep_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();

        match mode {
            "unset" => {
                git(&sep_sub, &["config", "--unset", "core.worktree"]);
            }
            "empty" => {
                let empty = fx.root.join("sep-empty");
                fs::create_dir_all(&empty).unwrap();
                git(
                    &sep_sub,
                    &["config", "core.worktree", empty.to_str().unwrap()],
                );
            }
            "nonexistent" => {
                let missing = fx.root.join("sep-missing");
                git(
                    &sep_sub,
                    &["config", "core.worktree", missing.to_str().unwrap()],
                );
            }
            _ => unreachable!(),
        }

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(
            code, 2,
            "separate-git-dir parent solo {mode} must exit 2: {json}"
        );
        let (sub_store, _) =
            find_worktree(&json, "admin/modules/sub").expect("unconfirmed admin sub");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "git_command_failed"),
            "{sub_store}"
        );
        let (_, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert!(
            !verbose.contains("submodule without a checkout"),
            "separate-git-dir parent solo {mode} must not claim no checkout:\n{verbose}"
        );
    }

    // 11. Damaged `.git` entries on a submodule (truncated gitdir pointer to a non-Git dir,
    //     pointer to `logs/`, pointer to a regular file, or an empty `.git` dir) must exit 2
    //     (unconfirmed), never falsely claim "submodule without a checkout".
    for mode in [
        "truncated_dir",
        "logs_dir",
        "regular_file",
        "empty_dot_git_dir",
    ] {
        let fx = Fixture::new();
        let sub_seed = fx.root.join("seed-badgit-sub");
        let sub_origin = fx.clone_with_origin("badgit-sub", &sub_seed);
        let simple = fx.root.join("simple-badgit");
        git(&fx.root, &["init", "-b", "main", simple.to_str().unwrap()]);
        git(
            &simple,
            &["submodule", "add", sub_origin.to_str().unwrap(), "sub"],
        );
        git(&simple, &["commit", "-m", "add"]);

        let solo = fx.ws.join("solo");
        let simple_sub = simple.join("sub");
        git(
            &simple_sub,
            &["worktree", "add", "--detach", solo.to_str().unwrap()],
        );
        let exclude = simple.join(".git/modules/sub/info/exclude");
        fs::write(&exclude, ".env\n").unwrap();
        fs::write(simple_sub.join(".env"), "LOCAL_SECRET=1\n").unwrap();

        let dot_git = simple_sub.join(".git");
        match mode {
            "truncated_dir" => {
                fs::write(&dot_git, "gitdir: ../.git/modules\n").unwrap();
            }
            "logs_dir" => {
                fs::write(&dot_git, "gitdir: ../.git/modules/sub/logs\n").unwrap();
            }
            "regular_file" => {
                fs::write(simple_sub.join("plain.txt"), "not a git dir\n").unwrap();
                fs::write(&dot_git, "gitdir: plain.txt\n").unwrap();
            }
            "empty_dot_git_dir" => {
                fs::remove_file(&dot_git).unwrap();
                fs::create_dir(&dot_git).unwrap();
            }
            _ => unreachable!(),
        }

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "damaged .git ({mode}) must exit 2: {json}");
        let (sub_store, _) =
            find_worktree(&json, "simple-badgit/.git/modules/sub").expect("unconfirmed sub");
        assert!(
            all_store_codes(sub_store)
                .iter()
                .any(|c| c == "git_command_failed"),
            "damaged .git ({mode}) must emit status_check: {sub_store}"
        );
        let (_, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert!(
            !verbose.contains("submodule without a checkout"),
            "damaged .git ({mode}) must not claim no checkout:\n{verbose}"
        );
    }

    // 12. Parent cloned with `--separate-git-dir` (no `core.worktree` set on parent) and
    //     scanned via a linked worktree must still report initialized outside submodules and
    //     nested submodules (intact, missing parent `.git`, or unset outer `core.worktree`),
    //     while skipping `node_modules/skip`.
    for mode in ["intact", "missing_parent_git", "unset_sub_cw"] {
        let fx = Fixture::new();
        let seed_parent = fx.root.join("seed-sep-nocw-parent");
        let parent_origin = fx.clone_with_origin("sep-nocw-parent", &seed_parent);
        let seed_sub = fx.add_submodule(&seed_parent, "sep-nocw-sub", "sub");
        let seed_inner = fx.add_submodule(&seed_sub, "sep-nocw-inner", "inner");
        commit_file(&seed_inner, "inner.txt", "base\n");
        git(&seed_inner, &["push"]);
        commit_file(&seed_sub, "file.txt", "base\n");
        git(&seed_sub, &["commit", "-am", "add inner"]);
        git(&seed_sub, &["push"]);
        fx.add_submodule(&seed_parent, "sep-nocw-skip", "node_modules/skip");
        git(&seed_parent, &["commit", "-am", "add sub and skip"]);
        git(&seed_parent, &["push"]);

        let metadata = fx.root.join("metadata");
        let app = fx.root.join("app-sep");
        git(
            &fx.root,
            &[
                "clone",
                "--separate-git-dir",
                metadata.to_str().unwrap(),
                parent_origin.to_str().unwrap(),
                app.to_str().unwrap(),
            ],
        );
        git(&app, &["submodule", "update", "--init", "--recursive"]);
        let wt = fx.ws.join("wt");
        git(&app, &["worktree", "add", "--detach", wt.to_str().unwrap()]);

        let app_sub = app.join("sub");
        let app_inner = app_sub.join("inner");
        let app_skip = app.join("node_modules/skip");
        fs::write(app_sub.join("file.txt"), "base\ndirty\n").unwrap();
        git(&app_sub, &["stash", "push", "-m", "review-stash"]);
        git(&app_sub, &["commit", "--allow-empty", "-m", "local"]);
        fs::write(app_sub.join("draft.txt"), "outer draft\n").unwrap();

        fs::write(app_inner.join("inner.txt"), "base\ndirty\n").unwrap();
        git(&app_inner, &["stash", "push", "-m", "inner-stash"]);
        git(
            &app_inner,
            &["commit", "--allow-empty", "-m", "inner-local"],
        );
        fs::write(app_inner.join("draft.txt"), "inner draft\n").unwrap();

        git(&app_skip, &["commit", "--allow-empty", "-m", "skip-local"]);

        match mode {
            "intact" => {}
            "missing_parent_git" => {
                fs::remove_file(app.join(".git")).unwrap();
            }
            "unset_sub_cw" => {
                git(&app_sub, &["config", "--unset", "core.worktree"]);
            }
            _ => unreachable!(),
        }

        let (code, json) = fx.run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "mode={mode}: {json}");

        let sub_suffix = if mode == "intact" {
            "app-sep/sub"
        } else {
            "metadata/modules/sub"
        };
        let (sub_store, _) = find_worktree(&json, sub_suffix)
            .unwrap_or_else(|| panic!("mode={mode}: missing {sub_suffix}: {json}"));
        let sub_codes = all_store_codes(sub_store);
        assert!(
            sub_codes
                .iter()
                .any(|c| c == "detached_tip_outside_cached_refs"),
            "mode={mode}: missing sub commit: {sub_store}"
        );
        assert!(
            sub_codes.iter().any(|c| c == "shared_stash_present"),
            "mode={mode}: missing sub stash: {sub_store}"
        );

        let (inner_store, _) = find_worktree(&json, "app-sep/sub/inner")
            .unwrap_or_else(|| panic!("mode={mode}: missing app-sep/sub/inner: {json}"));
        let inner_codes = all_store_codes(inner_store);
        assert!(
            inner_codes
                .iter()
                .any(|c| c == "detached_tip_outside_cached_refs"),
            "mode={mode}: missing inner commit: {inner_store}"
        );
        assert!(
            inner_codes.iter().any(|c| c == "shared_stash_present"),
            "mode={mode}: missing inner stash: {inner_store}"
        );
        assert!(
            inner_codes.iter().any(|c| c == "dirty_worktree"),
            "mode={mode}: missing inner draft: {inner_store}"
        );

        assert!(
            find_worktree(&json, "node_modules/skip").is_none(),
            "mode={mode}: node_modules/skip must stay excluded: {json}"
        );

        let (_, verbose, _) = fx.run_cli(&fx.ws, &["--verbose"]);
        assert!(
            !verbose.contains("submodule without a checkout"),
            "mode={mode} must not claim no checkout:\n{verbose}"
        );
    }
}
