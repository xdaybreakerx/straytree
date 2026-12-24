use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::{Certainty, EvidenceCode, Finding, Severity, StoreReport};
use tempfile::TempDir;
use walkdir::WalkDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

const PLANTED_SECRETS: &[&str] = &[
    "SECRET_REPO_TOKEN_991",
    "secret-branch-xyz",
    "PRIVATE_SUBJECT_42",
    "API_KEY=SHOULD_NOT_LEAK",
    "user:tok@example.invalid",
];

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

fn git_setup(dir: &Path, args: &[&str]) {
    let out = Command::new(find_real_bin("git"))
        .current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_origin_and_clone(root: &Path, name: &str) -> (PathBuf, PathBuf) {
    let origin = root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git_setup(&origin, &["init", "--bare", "-b", "main"]);

    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    git_setup(&ws, &["clone", origin.to_str().unwrap(), name]);

    let local = ws.join(name);
    fs::write(local.join("README.md"), format!("# {name}\n")).unwrap();
    fs::write(local.join(".gitignore"), ".env.local\nnode_modules/\n").unwrap();
    git_setup(&local, &["add", "README.md", ".gitignore"]);
    git_setup(&local, &["commit", "-m", "initial commit"]);
    git_setup(&local, &["push", "-u", "origin", "main"]);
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
        if entry.path_is_symlink() {
            let target = fs::read_link(entry.path())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            map.insert(rel, format!("SYMLINK:{target}"));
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

#[derive(Debug, Clone, Copy)]
enum FaultMode<'a> {
    Exit(i32),
    Timeout,
    Malformed(&'a str),
}

/// Creates a disposable mock `git` executable inside `bin_dir/git` that intercepts
/// the matching Git subcommand (and optional extra predicate on `$*`) with `mode`,
/// while delegating every other Git call to the real `git` binary.
fn create_git_fault_shim(
    bin_dir: &Path,
    target_subcmd: &str,
    extra_match: Option<&str>,
    mode: FaultMode<'_>,
) -> PathBuf {
    fs::create_dir_all(bin_dir).unwrap();
    let real_git = find_real_bin("git");
    let shim_path = bin_dir.join("git");

    let fault_action = match mode {
        FaultMode::Exit(code) => format!(
            "echo 'SECRET_REPO_TOKEN_991 simulated git failure on {target_subcmd}' >&2\nexit {code}"
        ),
        FaultMode::Timeout => "exec sleep 30".to_owned(),
        FaultMode::Malformed(payload_printf) => {
            format!("printf '{payload_printf}'\nexit 0")
        }
    };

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
        {fault_action}
    fi
fi

exec "{real_git}" "$@"
"#,
        real_git = real_git.display(),
    );

    fs::write(&shim_path, script).unwrap();
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
    shim_path
}

fn prepend_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

fn run_cli(args: &[&str], extra_path: Option<&Path>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.args(args);
    if let Some(dir) = extra_path {
        cmd.env("PATH", prepend_path(dir));
    }
    cmd.output().expect("run straytree CLI")
}

fn has_finding(findings: &[Finding], code: EvidenceCode) -> bool {
    findings.iter().any(|f| f.code == code)
}

fn store_has_finding(st: &StoreReport, code: EvidenceCode) -> bool {
    has_finding(&st.findings, code) || st.worktrees.iter().any(|w| has_finding(&w.findings, code))
}

#[test]
fn gate_a_stash_list_failure_never_reports_false_clean_and_retains_dirty_finding() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let (_, repo) = init_origin_and_clone(root, "stash-regression");

    // Create 1 stash in an otherwise clean checkout.
    fs::write(repo.join("README.md"), "stash change\n").unwrap();
    git_setup(&repo, &["stash", "push", "-m", "saved wip"]);

    // 1. Control run (normal git): clean checkout with 1 stash -> review (exit 1).
    let json_ok = run_cli(&["--json", ws.to_str().unwrap()], None);
    assert_eq!(json_ok.status.code(), Some(1));
    let v_ok: Value = serde_json::from_slice(&json_ok.stdout).unwrap();
    assert_eq!(v_ok["exit_code"], 1);
    assert_eq!(v_ok["summary"]["review"], 1);
    assert_eq!(v_ok["stores"][0]["status"], "review");
    assert_eq!(v_ok["stores"][0]["stashes"], 1);
    assert!(
        v_ok["stores"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "shared_stash_present"
                && f["severity"] == "review"
                && f["certainty"] == "confirmed"
                && f["count"] == 1)
    );

    let human_ok = run_cli(&["--verbose", "--color=never", ws.to_str().unwrap()], None);
    assert_eq!(human_ok.status.code(), Some(1));
    let human_ok_out = String::from_utf8_lossy(&human_ok.stdout);
    assert!(human_ok_out.contains("repo: 1 stash, shared by every worktree"));
    assert!(human_ok_out.contains(" stash list\n"));

    let short_ok = run_cli(&["--color=never", ws.to_str().unwrap()], None);
    assert_eq!(short_ok.status.code(), Some(1));
    let short_ok_out = String::from_utf8_lossy(&short_ok.stdout);
    assert!(short_ok_out.contains("repo: 1 stash"));

    // 2. Fail ONLY `git stash list` on the clean checkout -> unknown (exit 2),
    //    `git_command_failed`, and NO assertion of zero stashes (`stashes: null`).
    let fail_bin = root.join("shim-stash-fail");
    create_git_fault_shim(&fail_bin, "stash", None, FaultMode::Exit(128));

    let json_fail = run_cli(
        &["--json", "--redact", ws.to_str().unwrap()],
        Some(&fail_bin),
    );
    assert_eq!(json_fail.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&json_fail.stdout).contains("SECRET_REPO_TOKEN_991")
            && !String::from_utf8_lossy(&json_fail.stderr).contains("SECRET_REPO_TOKEN_991"),
        "raw git stderr leaked in redacted mode"
    );
    let v_fail: Value = serde_json::from_slice(&json_fail.stdout).unwrap();
    assert_eq!(v_fail["exit_code"], 2);
    assert_eq!(v_fail["summary"]["ok"], 0);
    assert_eq!(v_fail["summary"]["unknown"], 1);
    assert_eq!(v_fail["stores"][0]["status"], "unknown");
    assert!(
        v_fail["stores"][0]["stashes"].is_null(),
        "failed stash inspection must not assert 0 stashes, got: {}",
        v_fail["stores"][0]["stashes"]
    );
    assert!(
        v_fail["stores"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "git_command_failed"
                && f["severity"] == "unknown"
                && f["certainty"] == "unavailable")
    );

    let human_fail = run_cli(
        &[
            "--verbose",
            "--color=never",
            "--redact",
            ws.to_str().unwrap(),
        ],
        Some(&fail_bin),
    );
    assert_eq!(human_fail.status.code(), Some(2));
    let human_fail_out = String::from_utf8_lossy(&human_fail.stdout);
    assert!(human_fail_out.contains("could not read stashes"));
    assert!(!human_fail_out.contains("repo: 1 stash"));
    assert!(human_fail_out.contains("(exit 2)"));

    let short_fail = run_cli(
        &["--color=never", "--redact", ws.to_str().unwrap()],
        Some(&fail_bin),
    );
    assert_eq!(short_fail.status.code(), Some(2));
    let short_fail_out = String::from_utf8_lossy(&short_fail.stdout);
    assert!(short_fail_out.contains("Couldn't check"));
    assert!(short_fail_out.contains("could not read stashes"));
    assert!(short_fail_out.contains("(exit 2)"));

    // 3. Repeat with a dirty worktree while failing ONLY `git stash list`:
    //    must return unknown (exit 2), `stashes: null`, `git_command_failed`,
    //    AND retain the confirmed `dirty_worktree` finding.
    fs::write(repo.join("untracked.txt"), "dirty work\n").unwrap();

    let json_dirty_fail = run_cli(&["--json", ws.to_str().unwrap()], Some(&fail_bin));
    assert_eq!(json_dirty_fail.status.code(), Some(2));
    let v_df: Value = serde_json::from_slice(&json_dirty_fail.stdout).unwrap();
    assert_eq!(v_df["exit_code"], 2);
    assert_eq!(v_df["stores"][0]["status"], "unknown");
    assert!(v_df["stores"][0]["stashes"].is_null());
    assert!(
        v_df["stores"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "git_command_failed")
    );
    assert!(
        v_df["stores"][0]["worktrees"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "dirty_worktree"
                && f["severity"] == "review"
                && f["certainty"] == "confirmed"
                && f["count"] == 1),
        "confirmed dirty_worktree finding must be retained when stash check fails"
    );

    let human_dirty_fail = run_cli(
        &["--verbose", "--color=never", ws.to_str().unwrap()],
        Some(&fail_bin),
    );
    assert_eq!(human_dirty_fail.status.code(), Some(2));
    let hdf_out = String::from_utf8_lossy(&human_dirty_fail.stdout);
    assert!(hdf_out.contains("could not read stashes"), "{hdf_out}");
    assert!(hdf_out.contains("1 untracked file"), "{hdf_out}");

    let short_dirty_fail = run_cli(&["--color=never", ws.to_str().unwrap()], Some(&fail_bin));
    assert_eq!(short_dirty_fail.status.code(), Some(2));
    let sdf_out = String::from_utf8_lossy(&short_dirty_fail.stdout);
    assert!(sdf_out.contains("Needs a look (1)"));
    assert!(sdf_out.contains("1 untracked file"));
    assert!(sdf_out.contains("Couldn't check (1)"));
    assert!(sdf_out.contains("could not read stashes"));

    // 4. Timeout and malformed output on `git stash list` also yield unknown (exit 2),
    //    `stashes: null`, and retain `dirty_worktree`.
    for (label, mode) in [
        ("timeout", FaultMode::Timeout),
        (
            "malformed-garbage",
            FaultMode::Malformed("garbage output\\n"),
        ),
        ("malformed-blank", FaultMode::Malformed("\\n")),
    ] {
        let shim_dir = root.join(format!("shim-stash-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "stash", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "stash {label} must exit 2");
        assert_eq!(rep.stores[0].status, Severity::Unknown, "stash {label}");
        assert_eq!(
            rep.stores[0].stashes, None,
            "stash {label} must not assert 0"
        );
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(
            store_has_finding(&rep.stores[0], EvidenceCode::DirtyWorktree),
            "stash {label} must retain dirty_worktree"
        );
    }
}

#[test]
fn gate_a_all_required_git_paths_propagate_unknown_on_failure_timeout_and_malformed_output() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");

    // Build a dirty repo with 1 stash so every non-discovery failure can verify
    // confirmed review findings are retained alongside `git_command_failed` (exit 2).
    let (_, repo) = init_origin_and_clone(root, "fault-matrix");
    fs::write(repo.join("README.md"), "stash content\n").unwrap();
    git_setup(&repo, &["stash", "push", "-m", "shared stash"]);
    fs::write(repo.join("dirty.txt"), "dirty\n").unwrap();

    // A. Discovery (`rev-parse --git-common-dir`): exit, timeout, empty, relative, multi-line.
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        ("empty", FaultMode::Malformed("")),
        ("relative", FaultMode::Malformed(".git\\n")),
        ("multiline", FaultMode::Malformed("/tmp\\n/var\\n")),
    ] {
        let shim_dir = root.join(format!("shim-rev-parse-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "rev-parse", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "rev-parse {label} must exit 2");
        assert!(
            has_finding(&rep.unscoped_errors, EvidenceCode::GitCommandFailed),
            "rev-parse {label} must emit unscoped git_command_failed"
        );
    }

    // B. `git remote`: exit, timeout, malformed -> unknown (2), retains dirty & stash.
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        ("malformed-blank", FaultMode::Malformed("\\n")),
        ("malformed-space", FaultMode::Malformed("bad remote\\n")),
    ] {
        let shim_dir = root.join(format!("shim-remote-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "remote", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "remote {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(!has_finding(
            &rep.stores[0].findings,
            EvidenceCode::MissingRemote
        ));
        assert!(store_has_finding(
            &rep.stores[0],
            EvidenceCode::DirtyWorktree
        ));
        assert!(store_has_finding(
            &rep.stores[0],
            EvidenceCode::SharedStashPresent
        ));
    }

    // C. `git config --get-all remote.<name>.fetch`:
    //    Exit 1 is legitimate missing fetch refspec; exit 2/128, timeout, malformed -> git_command_failed.
    let shim_cfg_absent = root.join("shim-config-exit1");
    let git_cfg_absent = create_git_fault_shim(
        &shim_cfg_absent,
        "config",
        Some("--get-all"),
        FaultMode::Exit(1),
    );
    let rep_absent = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            timeout: Some(Duration::from_secs(5)),
            jobs: Some(1),
            git_bin: Some(git_cfg_absent),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_absent.exit_code, 2);
    assert!(has_finding(
        &rep_absent.stores[0].findings,
        EvidenceCode::MissingFetchRefspec
    ));
    assert!(!has_finding(
        &rep_absent.stores[0].findings,
        EvidenceCode::GitCommandFailed
    ));

    for (label, mode) in [
        ("exit128", FaultMode::Exit(128)),
        ("exit2", FaultMode::Exit(2)),
        ("timeout", FaultMode::Timeout),
        ("malformed", FaultMode::Malformed("error: bad config\\n")),
    ] {
        let shim_dir = root.join(format!("shim-config-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "config", Some("--get-all"), mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "config {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(
            !has_finding(&rep.stores[0].findings, EvidenceCode::MissingFetchRefspec),
            "config {label} must not misclassify failure as missing_fetch_refspec"
        );
        assert!(store_has_finding(
            &rep.stores[0],
            EvidenceCode::DirtyWorktree
        ));
    }

    // D. Branch enumeration (`for-each-ref`): exit, timeout, malformed -> git_command_failed,
    //    must NOT falsely emit `unborn_branch`, and retains dirty + stash findings.
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        (
            "malformed-no-nul",
            FaultMode::Malformed("refs/heads/main\\torigin/main\\n"),
        ),
        (
            "malformed-no-tab",
            FaultMode::Malformed("refs/heads/main\\0\\n"),
        ),
        ("malformed-blank", FaultMode::Malformed("\\n")),
    ] {
        let shim_dir = root.join(format!("shim-foreach-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "for-each-ref", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "for-each-ref {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(
            !has_finding(&rep.stores[0].findings, EvidenceCode::UnbornBranch),
            "for-each-ref {label} must not emit false unborn_branch"
        );
        assert!(store_has_finding(
            &rep.stores[0],
            EvidenceCode::DirtyWorktree
        ));
        assert!(store_has_finding(
            &rep.stores[0],
            EvidenceCode::SharedStashPresent
        ));
    }

    // E. Branch `rev-list --count`: exit, timeout, malformed -> git_command_failed, retains dirty.
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        ("malformed-text", FaultMode::Malformed("not-a-number\\n")),
        ("malformed-empty", FaultMode::Malformed("")),
        ("malformed-neg", FaultMode::Malformed("-1\\n")),
    ] {
        let shim_dir = root.join(format!("shim-revlist-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "rev-list", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "rev-list {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(store_has_finding(
            &rep.stores[0],
            EvidenceCode::DirtyWorktree
        ));
    }

    // F. `worktree list --porcelain -z`: exit, timeout, empty, non-NUL, garbage ->
    //    git_command_failed (exit 2) AND retains confirmed dirty + stash findings.
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        ("empty", FaultMode::Malformed("")),
        (
            "non-nul",
            FaultMode::Malformed("worktree /tmp/repo\\nHEAD abc\\n"),
        ),
        ("garbage", FaultMode::Malformed("garbage\\0\\0")),
    ] {
        let shim_dir = root.join(format!("shim-worktree-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "worktree", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "worktree {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(
            store_has_finding(&rep.stores[0], EvidenceCode::SharedStashPresent),
            "worktree {label} must retain shared_stash_present"
        );
        assert!(
            store_has_finding(&rep.stores[0], EvidenceCode::DirtyWorktree),
            "worktree {label} must retain dirty_worktree on discovered checkout"
        );
    }

    // G. `status --porcelain=v1 -z`: exit, timeout, non-NUL, bad code, truncated rename ->
    //    worktree git_command_failed (exit 2), retains shared_stash_present.
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        ("short-no-nul", FaultMode::Malformed("ok")),
        ("line-no-nul", FaultMode::Malformed(" M dirty.txt\\n")),
        ("bad-code", FaultMode::Malformed("ZZ dirty.txt\\0")),
        ("truncated-rename", FaultMode::Malformed("R  new.txt\\0")),
    ] {
        let shim_dir = root.join(format!("shim-status-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "status", None, mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "status {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].worktrees[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(has_finding(
            &rep.stores[0].findings,
            EvidenceCode::SharedStashPresent
        ));
    }

    // H. Detached HEAD `rev-list --count HEAD --not --remotes`: exit, timeout, malformed ->
    //    worktree git_command_failed (exit 2), never false clean, retains dirty_worktree.
    git_setup(&repo, &["checkout", "--detach", "HEAD"]);
    for (label, mode) in [
        ("exit", FaultMode::Exit(128)),
        ("timeout", FaultMode::Timeout),
        ("malformed", FaultMode::Malformed("nan\\n")),
        ("empty", FaultMode::Malformed("")),
    ] {
        let shim_dir = root.join(format!("shim-detached-revlist-{label}"));
        let git_bin = create_git_fault_shim(&shim_dir, "rev-list", Some("HEAD"), mode);
        let timeout = match mode {
            FaultMode::Timeout => Duration::from_millis(500),
            _ => Duration::from_secs(5),
        };
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(timeout),
                jobs: Some(1),
                git_bin: Some(git_bin),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "detached rev-list {label} must exit 2");
        assert!(has_finding(
            &rep.stores[0].worktrees[0].findings,
            EvidenceCode::GitCommandFailed
        ));
        assert!(!has_finding(
            &rep.stores[0].worktrees[0].findings,
            EvidenceCode::DetachedHeadCleanOnCachedRef
        ));
        assert!(has_finding(
            &rep.stores[0].worktrees[0].findings,
            EvidenceCode::DirtyWorktree
        ));
    }
}

#[test]
fn gate_a_bare_hub_and_pure_bare_stash_handling() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let outside = root.join("outside-wt");
    fs::create_dir_all(&outside).unwrap();

    // 1. Bare hub discovered ONLY via its bare dir (linked worktree is outside scan root) with 1 stash.
    let (origin1, seed1) = init_origin_and_clone(root, "bare-seed-1");
    fs::remove_dir_all(&seed1).unwrap();
    let bare1 = ws.join("01-bare-with-outside-wt.git");
    git_setup(
        &ws,
        &[
            "clone",
            "--bare",
            origin1.to_str().unwrap(),
            "01-bare-with-outside-wt.git",
        ],
    );
    git_setup(
        &bare1,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git_setup(&bare1, &["fetch", "origin"]);
    let ext_wt = outside.join("linked-main");
    git_setup(
        &bare1,
        &["worktree", "add", ext_wt.to_str().unwrap(), "main"],
    );
    git_setup(
        &ext_wt,
        &["branch", "--set-upstream-to=origin/main", "main"],
    );
    fs::write(ext_wt.join("README.md"), "stash from linked wt\n").unwrap();
    git_setup(&ext_wt, &["stash", "push", "-m", "bare hub stash"]);

    // 2. Pure bare repo with NO linked worktrees and NO stashes (configured fetch refspec + fetched).
    let (origin2, seed2) = init_origin_and_clone(root, "bare-seed-2");
    fs::remove_dir_all(&seed2).unwrap();
    let bare2 = ws.join("02-pure-bare-clean.git");
    git_setup(
        &ws,
        &[
            "clone",
            "--bare",
            origin2.to_str().unwrap(),
            "02-pure-bare-clean.git",
        ],
    );
    git_setup(
        &bare2,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git_setup(&bare2, &["fetch", "origin"]);
    git_setup(&bare2, &["config", "branch.main.remote", "origin"]);
    git_setup(&bare2, &["config", "branch.main.merge", "refs/heads/main"]);

    let rep = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            jobs: Some(1),
            ..AuditOptions::default()
        },
    );

    assert_eq!(rep.stores.len(), 2);

    // Store 1: bare hub with outside linked worktree & 1 stash -> review (NOT unknown!).
    let s1 = &rep.stores[0];
    assert_eq!(s1.status, Severity::Review);
    assert_eq!(s1.stashes, Some(1));
    assert!(has_finding(&s1.findings, EvidenceCode::SharedStashPresent));
    assert!(!store_has_finding(s1, EvidenceCode::GitCommandFailed));
    assert!(s1.worktrees.iter().any(|w| w.outside_scan_root));

    // Store 2: pure bare clean repo -> ok (stashes == Some(0), NOT git_command_failed!).
    let s2 = &rep.stores[1];
    assert_eq!(s2.status, Severity::Ok);
    assert_eq!(s2.stashes, Some(0));
    assert!(!store_has_finding(s2, EvidenceCode::GitCommandFailed));

    assert_eq!(rep.exit_code, 1);
}

#[test]
fn gate_a_local_only_git_hardening_and_env_sanitization() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let (_, repo) = init_origin_and_clone(root, "hardened-repo");

    // Plant hostile repo-local config canaries.
    let canary = root.join("HARDENING_CANARY_HIT");
    let canary_cmd = format!("touch {}", canary.display());
    git_setup(&repo, &["config", "core.fsmonitor", &canary_cmd]);
    git_setup(&repo, &["config", "diff.external", &canary_cmd]);
    git_setup(&repo, &["config", "core.sshCommand", &canary_cmd]);
    git_setup(&repo, &["config", "core.pager", &canary_cmd]);
    git_setup(&repo, &["config", "credential.helper", &canary_cmd]);
    let hooks_dir = root.join("hostile-hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    git_setup(
        &repo,
        &["config", "core.hooksPath", hooks_dir.to_str().unwrap()],
    );

    // Recording `git` shim asserts every invocation has local-only hardening flags & sanitized env.
    let shim_dir = root.join("recording-bin");
    fs::create_dir_all(&shim_dir).unwrap();
    let log_file = root.join("git-invocations.log");
    let real_git = find_real_bin("git");
    let shim_path = shim_dir.join("git");
    let script = format!(
        r#"#!/bin/sh
echo "ENV:LOCKS=${{GIT_OPTIONAL_LOCKS}}|PROMPT=${{GIT_TERMINAL_PROMPT}}|NOSYS=${{GIT_CONFIG_NOSYSTEM}}|GLOBAL=${{GIT_CONFIG_GLOBAL}}|SSH=${{GIT_SSH_COMMAND}}|DIR=${{GIT_DIR:-UNSET}}|WT=${{GIT_WORK_TREE:-UNSET}}|CFGPARAMS=${{GIT_CONFIG_PARAMETERS:-UNSET}}|ARGS:$*" >> "{log}"
exec "{real_git}" "$@"
"#,
        log = log_file.display(),
        real_git = real_git.display(),
    );
    fs::write(&shim_path, script).unwrap();
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Run CLI with poisoned inherited GIT_DIR / GIT_WORK_TREE / GIT_CONFIG_PARAMETERS /
    // GIT_CONFIG_GLOBAL to verify `GitRunner` strips them before spawning `git`.
    let out = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/nonexistent/poison-global")
        .args(["--json", ws.to_str().unwrap()])
        .env("PATH", prepend_path(&shim_dir))
        .env("GIT_DIR", "/nonexistent/poison-git-dir")
        .env("GIT_WORK_TREE", "/nonexistent/poison-wt")
        .env("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=echo poison'")
        .output()
        .expect("run CLI");

    assert_eq!(out.status.code(), Some(0));
    assert!(!canary.exists(), "hostile config canary executed!");

    let log = fs::read_to_string(&log_file).unwrap();
    // One lookup reads a single setting from the user's own config, away from any repository.
    let (user_lookups, repo_calls): (Vec<&str>, Vec<&str>) = log
        .lines()
        .partition(|l| l.ends_with(" config -z --type=path --get core.excludesFile"));
    assert_eq!(user_lookups.len(), 1);
    assert!(user_lookups[0].contains("|DIR=/dev/null|WT=UNSET|CFGPARAMS=UNSET|"));
    assert!(!repo_calls.is_empty(), "expected recorded git invocations");

    for env_line in &repo_calls {
        assert!(
            env_line.contains("LOCKS=0|PROMPT=0|NOSYS=1|GLOBAL=/dev/null|SSH=false|DIR=UNSET|WT=UNSET|CFGPARAMS=UNSET"),
            "missing hardened env on git invocation: {env_line}"
        );
    }
    for arg_line in log.lines() {
        for required_flag in [
            "--no-optional-locks",
            "core.fsmonitor=false",
            "core.sshCommand=false",
            "core.hooksPath=/dev/null",
            "core.pager=cat",
            "credential.helper=",
            "diff.external=",
            "gc.auto=0",
            "protocol.allow=never",
            "protocol.ext.allow=never",
            "safe.bareRepository=all",
            "submodule.recurse=false",
            "log.showSignature=false",
        ] {
            assert!(
                arg_line.contains(required_flag),
                "missing hardened flag `{required_flag}` in: {arg_line}"
            );
        }
    }
}

struct FullMatrixFixtures {
    workspace: PathBuf,
    canary: PathBuf,
    locked_dir: PathBuf,
    live_child: Child,
}

fn build_14_spec_fixtures(root: &Path) -> FullMatrixFixtures {
    let workspace = root.join("workspace");
    let outside = root.join("agent-worktrees-outside");
    fs::create_dir_all(root.join("remotes")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. Clean standard repo (control)
    init_origin_and_clone(root, "01-clean-control");

    // 2. Detached HEAD on already-pushed commit (control)
    let (_, r2) = init_origin_and_clone(root, "02-detached-clean-control");
    git_setup(&r2, &["checkout", "--detach", "HEAD"]);

    // 3. Shared store + 2 linked worktrees (1 dirty, 1 clean)
    let (_, r3) = init_origin_and_clone(root, "03-shared-store");
    let wt3_clean = workspace.join("03-shared-store-wt-clean");
    let wt3_dirty = workspace.join("03-shared-store-wt-dirty");
    git_setup(
        &r3,
        &[
            "worktree",
            "add",
            "-b",
            "feat/clean",
            wt3_clean.to_str().unwrap(),
            "main",
        ],
    );
    git_setup(&r3, &["push", "-u", "origin", "feat/clean"]);
    git_setup(
        &r3,
        &[
            "worktree",
            "add",
            "-b",
            "feat/dirty",
            wt3_dirty.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt3_dirty.join("WIP.txt"), "dirty agent work\n").unwrap();

    // 4. Detached HEAD agent worktree with 1 local commit
    let (_, r4) = init_origin_and_clone(root, "04-detached-agent");
    let wt4 = workspace.join("04-detached-agent-wt");
    git_setup(
        &r4,
        &["worktree", "add", "--detach", wt4.to_str().unwrap(), "main"],
    );
    fs::write(wt4.join("exp.py"), "print(1)\n").unwrap();
    git_setup(&wt4, &["add", "exp.py"]);
    git_setup(&wt4, &["commit", "-m", "detached agent commit"]);

    // 5. Bare hub + linked worktree + un-checked-out local branch + missing fetch refspec
    let (origin5, seed5) = init_origin_and_clone(root, "05-bare-seed");
    fs::remove_dir_all(&seed5).unwrap();
    let bare5 = workspace.join("05-bare-hub.git");
    git_setup(
        &workspace,
        &[
            "clone",
            "--bare",
            origin5.to_str().unwrap(),
            "05-bare-hub.git",
        ],
    );
    let wt5 = workspace.join("05-bare-hub-main");
    git_setup(&bare5, &["worktree", "add", wt5.to_str().unwrap(), "main"]);
    let wt5_tmp = workspace.join("05-bare-hub-tmp");
    git_setup(
        &bare5,
        &[
            "worktree",
            "add",
            "-b",
            "orphan-local",
            wt5_tmp.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt5_tmp.join("note.txt"), "bare local commit\n").unwrap();
    git_setup(&wt5_tmp, &["add", "note.txt"]);
    git_setup(&wt5_tmp, &["commit", "-m", "local commit in bare hub"]);
    git_setup(&bare5, &["worktree", "remove", wt5_tmp.to_str().unwrap()]);

    // 6. Stale rm -rf worktree + abandoned unpushed branch
    let (_, r6) = init_origin_and_clone(root, "06-stale-wt");
    let wt6 = workspace.join("06-stale-wt-gone");
    git_setup(
        &r6,
        &[
            "worktree",
            "add",
            "-b",
            "agent/abandoned",
            wt6.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt6.join("draft.txt"), "abandoned\n").unwrap();
    git_setup(&wt6, &["add", "draft.txt"]);
    git_setup(&wt6, &["commit", "-m", "abandoned commit"]);
    fs::remove_dir_all(&wt6).unwrap();

    // 7. Branch with missing upstream + planted secret identifiers
    let (_, r7) = init_origin_and_clone(root, "07-SECRET_REPO_TOKEN_991");
    git_setup(&r7, &["checkout", "-b", "secret-branch-xyz"]);
    fs::write(r7.join("f.py"), "x = 1\n").unwrap();
    git_setup(&r7, &["add", "f.py"]);
    git_setup(&r7, &["commit", "-m", "PRIVATE_SUBJECT_42"]);
    git_setup(
        &r7,
        &[
            "remote",
            "add",
            "creds",
            "https://user:tok@example.invalid/org/proj.git",
        ],
    );

    // 8. Clean HEAD, 2 historical non-current branches ahead of cached remotes
    let (_, r8) = init_origin_and_clone(root, "08-historical-branches");
    for idx in [1, 2] {
        git_setup(&r8, &["checkout", "-b", &format!("old/exp-{idx}"), "main"]);
        fs::write(r8.join(format!("exp{idx}.txt")), format!("exp {idx}\n")).unwrap();
        git_setup(&r8, &["add", &format!("exp{idx}.txt")]);
        git_setup(&r8, &["commit", "-m", &format!("historical {idx}")]);
    }
    git_setup(&r8, &["checkout", "main"]);

    // 9. 2-commit squash-merged branch onto origin/main
    let (_, r9) = init_origin_and_clone(root, "09-squash-merged");
    git_setup(&r9, &["checkout", "-b", "feat/squashed"]);
    fs::write(r9.join("a.txt"), "a\n").unwrap();
    git_setup(&r9, &["add", "a.txt"]);
    git_setup(&r9, &["commit", "-m", "wip 1"]);
    fs::write(r9.join("b.txt"), "b\n").unwrap();
    git_setup(&r9, &["add", "b.txt"]);
    git_setup(&r9, &["commit", "-m", "wip 2"]);
    git_setup(&r9, &["checkout", "main"]);
    git_setup(&r9, &["merge", "--squash", "feat/squashed"]);
    git_setup(&r9, &["commit", "-m", "feat: squashed (#1)"]);
    git_setup(&r9, &["push", "origin", "main"]);
    git_setup(&r9, &["checkout", "feat/squashed"]);

    // 10. Shared stash across 2 linked worktrees
    let (_, r10) = init_origin_and_clone(root, "10-shared-stash");
    let wt10 = workspace.join("10-shared-stash-wt2");
    git_setup(
        &r10,
        &[
            "worktree",
            "add",
            "-b",
            "feat/other",
            wt10.to_str().unwrap(),
            "main",
        ],
    );
    git_setup(&r10, &["push", "-u", "origin", "feat/other"]);
    fs::write(r10.join("README.md"), "# modified\n").unwrap();
    git_setup(&r10, &["stash", "push", "-m", "wip stash"]);

    // 11. Ignored .env.local (planted secret) + node_modules/ in clean repo
    let (_, r11) = init_origin_and_clone(root, "11-ignored-files");
    fs::write(r11.join(".env.local"), "API_KEY=SHOULD_NOT_LEAK\n").unwrap();
    let nm = r11.join("node_modules").join("pkg");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("index.js"), vec![b'x'; 65_536]).unwrap();

    // 12a. Out-of-root agent worktree
    let (_, r12) = init_origin_and_clone(root, "12-out-of-root-agent");
    let wt12_out = outside.join("t3-agent-wt");
    git_setup(
        &r12,
        &[
            "worktree",
            "add",
            "--detach",
            wt12_out.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt12_out.join("agent.txt"), "outside scan root\n").unwrap();
    git_setup(&wt12_out, &["add", "agent.txt"]);
    git_setup(&wt12_out, &["commit", "-m", "commit outside scan root"]);

    // 12b. Unborn branch + missing remote
    let r12_unborn = workspace.join("12b-unborn-no-remote");
    fs::create_dir_all(&r12_unborn).unwrap();
    git_setup(&r12_unborn, &["init", "-b", "main"]);

    // 13a. Hostile .git/config
    let (_, r13) = init_origin_and_clone(root, "13-hostile-config");
    let canary = root.join("CANARY_TRIGGERED");
    let cmd = format!("touch {}", canary.display());
    git_setup(&r13, &["config", "core.fsmonitor", &cmd]);
    git_setup(&r13, &["config", "diff.external", &cmd]);
    git_setup(&r13, &["config", "core.sshCommand", &cmd]);

    // 13b. Locked (chmod 000) directory
    let locked_dir = workspace.join("13b-locked-dir");
    fs::create_dir_all(&locked_dir).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

    // 14. Live child process with cwd inside a worktree
    let (_, r14) = init_origin_and_clone(root, "14-live-process");
    let live_child = Command::new("sleep")
        .arg("30")
        .current_dir(&r14)
        .spawn()
        .unwrap();

    FullMatrixFixtures {
        workspace,
        canary,
        locked_dir,
        live_child,
    }
}

fn find_store_by_substr<'a>(stores: &'a [StoreReport], needle: &str) -> &'a StoreReport {
    stores
        .iter()
        .find(|s| s.path.as_deref().is_some_and(|p| p.contains(needle)))
        .unwrap_or_else(|| panic!("missing store matching `{needle}`"))
}

#[test]
fn gate_a_full_14_fixture_matrix_invariants_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let mut fx = build_14_spec_fixtures(root);

    let before = snapshot_hashes(root);

    // Run unredacted library audit to inspect every fixture independently by store path.
    let rep = audit_roots(
        std::slice::from_ref(&fx.workspace),
        &AuditOptions {
            redact: false,
            weight: true,
            processes: true,
            timeout: Some(Duration::from_secs(10)),
            jobs: Some(4),
            ..AuditOptions::default()
        },
    );

    // Run real CLI binary with `--json --redact --weight --processes` across repeated runs & jobs=1/8.
    let cli_j1_a = run_cli(
        &[
            "--json",
            "--redact",
            "--weight",
            "--processes",
            "--jobs=1",
            fx.workspace.to_str().unwrap(),
        ],
        None,
    );
    let cli_j1_b = run_cli(
        &[
            "--json",
            "--redact",
            "--weight",
            "--processes",
            "--jobs=1",
            fx.workspace.to_str().unwrap(),
        ],
        None,
    );
    let cli_j8 = run_cli(
        &[
            "--json",
            "--redact",
            "--weight",
            "--processes",
            "--jobs=8",
            fx.workspace.to_str().unwrap(),
        ],
        None,
    );
    let cli_human = run_cli(
        &[
            "--redact",
            "--weight",
            "--processes",
            "--color=never",
            fx.workspace.to_str().unwrap(),
        ],
        None,
    );

    let after = snapshot_hashes(root);

    // Clean up child & permissions before assertions so TempDir cleanup always succeeds.
    let _ = fx.live_child.kill();
    let _ = fx.live_child.wait();
    let _ = fs::set_permissions(&fx.locked_dir, fs::Permissions::from_mode(0o700));

    // Zero-write & hostile canary invariants.
    assert_eq!(before, after, "zero-write SHA-256 invariant violated");
    assert!(!fx.canary.exists(), "hostile .git/config canary executed");

    // Determinism across repeated runs and worker counts.
    assert_eq!(cli_j1_a.status.code(), Some(2));
    assert_eq!(cli_j1_b.status.code(), Some(2));
    assert_eq!(cli_j8.status.code(), Some(2));
    assert_eq!(cli_human.status.code(), Some(2));
    assert_eq!(cli_j1_a.stdout, cli_j1_b.stdout, "repeated runs diverged");
    assert_eq!(cli_j1_a.stdout, cli_j8.stdout, "jobs=1 vs jobs=8 diverged");

    // Redaction across stdout and stderr in both JSON and human modes.
    for (mode, out) in [("json", &cli_j1_a), ("human", &cli_human)] {
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        for secret in PLANTED_SECRETS {
            assert!(
                !stdout_s.contains(secret),
                "redaction leaked `{secret}` to {mode} stdout"
            );
            assert!(
                !stderr_s.contains(secret),
                "redaction leaked `{secret}` to {mode} stderr"
            );
        }
    }

    assert_eq!(rep.exit_code, 2);
    assert_eq!(rep.stores.len(), 15);

    // Fixture 1: Clean control -> ok, 0 findings.
    let s1 = find_store_by_substr(&rep.stores, "01-clean-control");
    assert_eq!(s1.status, Severity::Ok);
    assert_eq!(s1.stashes, Some(0));
    assert!(s1.findings.is_empty());
    assert_eq!(s1.worktrees.len(), 1);
    assert!(s1.worktrees[0].findings.is_empty());

    // Fixture 2: Detached clean control -> ok, detached_head_clean_on_cached_ref, NOT unpushed.
    let s2 = find_store_by_substr(&rep.stores, "02-detached-clean-control");
    assert_eq!(s2.status, Severity::Ok);
    assert!(has_finding(
        &s2.worktrees[0].findings,
        EvidenceCode::DetachedHeadCleanOnCachedRef
    ));
    assert!(!store_has_finding(
        s2,
        EvidenceCode::DetachedTipOutsideCachedRefs
    ));

    // Fixture 3: Shared store + 2 linked worktrees (1 dirty, 1 clean).
    let s3 = find_store_by_substr(&rep.stores, "03-shared-store");
    assert_eq!(s3.status, Severity::Review);
    assert_eq!(s3.worktrees.len(), 3);
    let dirty_wts = s3
        .worktrees
        .iter()
        .filter(|w| has_finding(&w.findings, EvidenceCode::DirtyWorktree))
        .count();
    assert_eq!(dirty_wts, 1);

    // Fixture 4: Detached HEAD agent worktree with 1 local commit.
    let s4 = find_store_by_substr(&rep.stores, "04-detached-agent");
    assert_eq!(s4.status, Severity::Review);
    let det_f = s4
        .worktrees
        .iter()
        .flat_map(|w| &w.findings)
        .find(|f| f.code == EvidenceCode::DetachedTipOutsideCachedRefs)
        .expect("fixture 4 detached_tip_outside_cached_refs");
    assert_eq!(det_f.severity, Severity::Review);
    assert_eq!(det_f.certainty, Certainty::LocalCacheOnly);
    assert_eq!(det_f.commit_count, Some(1));

    // Fixture 5: Bare hub + linked worktree + un-checked-out local branch + missing fetch refspec.
    let s5 = find_store_by_substr(&rep.stores, "05-bare-hub.git");
    assert_eq!(s5.status, Severity::Unknown);
    assert!(has_finding(&s5.findings, EvidenceCode::MissingFetchRefspec));
    assert!(has_finding(
        &s5.findings,
        EvidenceCode::BranchOutsideCachedRefs
    ));
    assert!(!store_has_finding(s5, EvidenceCode::GitCommandFailed));

    // Fixture 6: Stale rm -rf worktree + abandoned unpushed branch.
    let s6 = find_store_by_substr(&rep.stores, "06-stale-wt");
    assert_eq!(s6.status, Severity::Review);
    assert!(store_has_finding(
        s6,
        EvidenceCode::StaleWorktreeRegistration
    ));
    assert!(has_finding(
        &s6.findings,
        EvidenceCode::BranchOutsideCachedRefs
    ));

    // Fixture 7: Branch with missing upstream + 1 local commit.
    let s7 = find_store_by_substr(&rep.stores, "07-SECRET_REPO_TOKEN_991");
    assert_eq!(s7.status, Severity::Review);
    assert!(has_finding(
        &s7.findings,
        EvidenceCode::BranchMissingUpstream
    ));
    assert!(has_finding(
        &s7.findings,
        EvidenceCode::BranchOutsideCachedRefs
    ));

    // Fixture 8: Clean HEAD, 2 historical non-current branches ahead of cached remotes.
    let s8 = find_store_by_substr(&rep.stores, "08-historical-branches");
    assert_eq!(s8.status, Severity::Review);
    assert!(s8.worktrees[0].findings.is_empty());
    let ahead_cnt = s8
        .findings
        .iter()
        .filter(|f| f.code == EvidenceCode::BranchOutsideCachedRefs)
        .count();
    assert_eq!(ahead_cnt, 2);

    // Fixture 9: 2-commit squash-merged branch.
    let s9 = find_store_by_substr(&rep.stores, "09-squash-merged");
    assert_eq!(s9.status, Severity::Review);
    let sq = s9
        .findings
        .iter()
        .find(|f| f.code == EvidenceCode::BranchOutsideCachedRefs)
        .expect("fixture 9 branch_outside_cached_refs");
    assert_eq!(sq.commit_count, Some(2));
    assert_eq!(
        sq.certainty,
        Certainty::UncertainMayBeSquashMergedOrStaleFetch
    );

    // Fixture 10: Shared stash across 2 linked worktrees counted ONCE.
    let s10 = find_store_by_substr(&rep.stores, "10-shared-stash");
    assert_eq!(s10.status, Severity::Review);
    assert_eq!(s10.worktrees.len(), 2);
    assert_eq!(s10.stashes, Some(1));
    let stash_f = s10
        .findings
        .iter()
        .find(|f| f.code == EvidenceCode::SharedStashPresent)
        .expect("fixture 10 shared_stash_present");
    assert_eq!(stash_f.count, Some(1));

    // Fixture 11: Ignored .env.local + node_modules/ weight.
    let s11 = find_store_by_substr(&rep.stores, "11-ignored-files");
    assert_eq!(s11.status, Severity::Review);
    assert!(has_finding(
        &s11.worktrees[0].findings,
        EvidenceCode::IgnoredPossibleLocalConfig
    ));
    assert_eq!(s11.worktrees[0].reclaimable_cache_bytes, 65_536);

    // Fixture 12a: External out-of-root agent worktree (scored separately).
    let s12a = find_store_by_substr(&rep.stores, "12-out-of-root-agent");
    assert_eq!(s12a.status, Severity::Review);
    let ext_wt = s12a
        .worktrees
        .iter()
        .find(|w| w.outside_scan_root)
        .expect("fixture 12a outside_scan_root worktree");
    assert!(has_finding(
        &ext_wt.findings,
        EvidenceCode::DetachedTipOutsideCachedRefs
    ));

    // Fixture 12b: Unborn branch + missing remote (scored separately).
    let s12b = find_store_by_substr(&rep.stores, "12b-unborn-no-remote");
    assert_eq!(s12b.status, Severity::Unknown);
    assert!(has_finding(&s12b.findings, EvidenceCode::UnbornBranch));
    assert!(has_finding(&s12b.findings, EvidenceCode::MissingRemote));

    // Fixture 13a: Hostile config repo (scored separately) -> ok, zero canaries.
    let s13 = find_store_by_substr(&rep.stores, "13-hostile-config");
    assert_eq!(s13.status, Severity::Ok);

    // Fixture 13b: Locked dir -> unscoped error `inaccessible_path`.
    assert!(has_finding(
        &rep.unscoped_errors,
        EvidenceCode::InaccessiblePath
    ));

    // Fixture 14: Live process -> live_process_in_worktree (or process_inspection_unavailable).
    let s14 = find_store_by_substr(&rep.stores, "14-live-process");
    let proc_blocked = has_finding(
        &rep.unscoped_errors,
        EvidenceCode::ProcessInspectionUnavailable,
    );
    if proc_blocked {
        assert_eq!(rep.exit_code, 2);
    } else {
        assert_eq!(s14.status, Severity::Review);
        assert!(has_finding(
            &s14.worktrees[0].findings,
            EvidenceCode::LiveProcessInWorktree
        ));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn gate_a_blocked_process_inspection_returns_exit_2_and_retains_git_findings() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let (_, repo) = init_origin_and_clone(root, "proc-blocked-repo");
    fs::write(repo.join("dirty.txt"), "wip\n").unwrap();

    // Mock `lsof` to simulate restricted/sandboxed process visibility.
    let mock_bin = root.join("mock-lsof-bin");
    fs::create_dir_all(&mock_bin).unwrap();
    let mock_lsof = mock_bin.join("lsof");
    fs::write(
        &mock_lsof,
        "#!/bin/sh\necho 'Operation not permitted' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&mock_lsof, fs::Permissions::from_mode(0o755)).unwrap();

    let json_out = run_cli(
        &["--json", "--processes", ws.to_str().unwrap()],
        Some(&mock_bin),
    );
    assert_eq!(json_out.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(v["exit_code"], 2);
    assert!(
        v["unscoped_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "process_inspection_unavailable"
                && e["severity"] == "unknown"
                && e["certainty"] == "unavailable")
    );
    assert!(
        v["stores"][0]["worktrees"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "dirty_worktree" && f["severity"] == "review"),
        "confirmed dirty_worktree finding must be retained when process inspection is blocked"
    );

    let human_out = run_cli(
        &[
            "--verbose",
            "--processes",
            "--color=never",
            ws.to_str().unwrap(),
        ],
        Some(&mock_bin),
    );
    assert_eq!(human_out.status.code(), Some(2));
    let hs = String::from_utf8_lossy(&human_out.stdout);
    assert!(
        hs.contains("untracked file") || hs.contains("changed file"),
        "{hs}"
    );
    assert!(hs.contains("\nScan\n  process check unavailable\n"), "{hs}");
    assert!(hs.contains("(exit 2)"));

    let short_out = run_cli(
        &["--processes", "--color=never", ws.to_str().unwrap()],
        Some(&mock_bin),
    );
    assert_eq!(short_out.status.code(), Some(2));
    let ss = String::from_utf8_lossy(&short_out.stdout);
    assert!(ss.contains("Needs a look (1)"));
    assert!(ss.contains("Couldn't check (1)"));
    assert!(ss.contains("process check unavailable"));
    assert!(ss.contains("(exit 2)"));
}

#[test]
fn configured_filters_skip_status_without_executing_a_driver() {
    let tmp = TempDir::new().unwrap();
    let (_, repo) = init_origin_and_clone(tmp.path(), "filtered");
    let marker = tmp.path().join("filter-executed");
    fs::write(repo.join(".gitattributes"), "*.md filter=fixture\n").unwrap();
    fs::write(repo.join("README.md"), "modified tracked content\n").unwrap();
    git_setup(
        &repo,
        &[
            "config",
            "filter.fixture.clean",
            &format!("touch '{}'; cat", marker.display()),
        ],
    );
    let output = run_cli(&["--json", "--redact", repo.to_str().unwrap()], None);
    assert!(!marker.exists());
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["stores"][0]["worktrees"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "git_command_failed" && f["severity"] == "unknown")
    );
}
