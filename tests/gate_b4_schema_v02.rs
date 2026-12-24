use std::collections::BTreeMap;
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use straytree::audit::{AuditOptions, audit_roots};
use tempfile::TempDir;
use walkdir::WalkDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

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
        .env("GIT_AUTHOR_NAME", "Gate B4 Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Gate B4 Fixture")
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
    fs::write(&shim_path, script).unwrap();
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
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

fn assert_schema_0_3_envelope(v: &Value) {
    assert_eq!(v["schema_version"], "0.3");
    assert_eq!(
        v["generator"],
        json!({
            "name": "straytree",
            "version": env!("CARGO_PKG_VERSION")
        })
    );
    let top = v.as_object().expect("top object");
    for forbidden in ["overview", "base_label", "scan_now_unix", "has_config"] {
        assert!(
            !top.contains_key(forbidden),
            "internal key `{forbidden}` leaked into 0.3 JSON"
        );
    }
}

#[test]
fn cli_usage_errors_for_removed_flags_and_invalid_base_and_json_base_succeeds() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().to_str().unwrap();

    for args in [
        vec!["--json", "--schema", "0.1", ws],
        vec!["--json", "--schema", "0.2", ws],
        vec!["--json", "--schema", "0.3", ws],
        vec!["--schema", "0.1", ws],
        vec!["--schema", "0.2", ws],
        vec!["--overview", ws],
        vec!["--json", "--overview", ws],
        vec!["--json", "--overview", "--base", "origin/main", ws],
        vec!["--json", "--base", "", ws],
        vec!["--json", "--base=-bad", ws],
        vec!["--json", "--base", "origin main", ws],
        vec!["--json", "--base", "origin\u{202e}m", ws],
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
            "usage error must not write to stdout for {args:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(
            stderr.lines().last(),
            Some("straytree: usage error; no scan was performed (exit 64)"),
            "expected exact final usage stderr line for {args:?}, stderr: {stderr}"
        );
    }

    // Valid --json --base origin/main on empty dir succeeds with exit 0 and emits schema 0.3 + generator.
    let ok = run_cli(&["--json", "--base", "origin/main", ws]);
    assert_eq!(ok.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_schema_0_3_envelope(&v);
    assert_eq!(v["collectors"]["base"], "completed");
    assert_eq!(
        v["base"],
        json!({
            "label": "origin/main",
            "present_in_stores": 0,
            "absent_in_stores": 0
        })
    );
}

#[test]
fn schema_0_3_is_unconditional_and_batches_tip_timestamps_into_one_git_log_call() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-wt");
    let ts = 1_700_000_000i64;

    let (_, main) = init_origin_and_clone_at(root, "budget-repo", Some(ts));
    let branch_wt = ws.join("branch-wt");
    git_setup_at(
        &main,
        &[
            "worktree",
            "add",
            "-b",
            "feat/extra",
            branch_wt.to_str().unwrap(),
            "main",
        ],
        Some(ts + 3_600),
    );
    fs::write(branch_wt.join("f.txt"), "branch commit\n").unwrap();
    git_setup_at(&branch_wt, &["add", "f.txt"], Some(ts + 3_600));
    git_setup_at(
        &branch_wt,
        &["commit", "-m", "branch work"],
        Some(ts + 3_600),
    );

    git_setup_at(
        &main,
        &[
            "worktree",
            "add",
            "--detach",
            external.to_str().unwrap(),
            "main",
        ],
        Some(ts + 7_200),
    );
    fs::write(external.join("README.md"), "detached commit\n").unwrap();
    git_setup_at(
        &external,
        &["commit", "-am", "detached work"],
        Some(ts + 7_200),
    );

    // Add a stale worktree, a stash, dirty file, and cache dir.
    let stale = ws.join("stale-wt");
    git_setup_at(
        &main,
        &[
            "worktree",
            "add",
            "--detach",
            stale.to_str().unwrap(),
            "main",
        ],
        Some(ts),
    );
    fs::remove_dir_all(&stale).unwrap();
    fs::write(main.join("README.md"), "stashed\n").unwrap();
    git_setup_at(&main, &["stash", "push", "-m", "wip"], Some(ts));
    fs::write(branch_wt.join("dirty.txt"), "dirty\n").unwrap();
    let nm = main.join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("a.js"), vec![b'x'; 2048]).unwrap();

    let ws_s = ws.to_str().unwrap();

    // Every --json flag combination emits schema 0.3 with generator.
    for extra in [
        vec![],
        vec!["--redact"],
        vec!["--weight"],
        vec!["--redact", "--weight"],
    ] {
        let mut args = vec!["--json"];
        args.extend(&extra);
        args.push(ws_s);

        let out = run_cli(&args);
        assert_eq!(out.status.code(), Some(1));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_schema_0_3_envelope(&v);
    }

    // Verify git call budget: all 3 active non-unborn worktrees batch into 1 git log --no-walk call.
    let log_v03 = root.join("git-v03.log");
    let bin_v03 = root.join("bin-v03");
    create_git_logging_shim(&bin_v03, &log_v03);
    let out_v03 = run_cli_with_path(&["--json", ws_s], &bin_v03);
    assert_eq!(out_v03.status.code(), Some(1));
    let v03_lines: Vec<String> = fs::read_to_string(&log_v03)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let log_calls = v03_lines.iter().filter(|l| l.contains(" log ")).count();
    assert_eq!(
        log_calls, 1,
        "0.3 must batch all 3 active worktrees into 1 git log --no-walk call:\n{v03_lines:#?}"
    );
    assert!(
        v03_lines.iter().any(|l| l.contains("--no-walk")),
        "expected batched --no-walk log call:\n{v03_lines:#?}"
    );
    assert!(
        v03_lines.iter().any(|l| l.contains("committerdate:unix")),
        "expected committerdate:unix in for-each-ref:\n{v03_lines:#?}"
    );
}

#[test]
fn schema_0_3_fields_across_complex_workspace() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-superset-wt");
    let ts = 1_700_000_000i64;

    // Store 1: clean repo
    init_origin_and_clone_at(root, "01-clean", Some(ts));

    // Store 2: complex repo with branch, detached external wt, stale wt, dirty file, stash, ignored config, cache dir
    let (_, r2) = init_origin_and_clone_at(root, "02-complex", Some(ts));
    git_setup_at(
        &r2,
        &[
            "worktree",
            "add",
            "--detach",
            external.to_str().unwrap(),
            "main",
        ],
        Some(ts + 1_000),
    );
    fs::write(external.join("README.md"), "detached commit\n").unwrap();
    git_setup_at(
        &external,
        &["commit", "-am", "detached work"],
        Some(ts + 1_000),
    );

    let stale = ws.join("02-stale");
    git_setup_at(
        &r2,
        &[
            "worktree",
            "add",
            "-b",
            "feat/abandoned-branch",
            stale.to_str().unwrap(),
            "main",
        ],
        Some(ts + 2_000),
    );
    fs::write(stale.join("s.txt"), "branch commit\n").unwrap();
    git_setup_at(&stale, &["add", "s.txt"], Some(ts + 2_000));
    git_setup_at(&stale, &["commit", "-m", "branch work"], Some(ts + 2_000));
    fs::remove_dir_all(&stale).unwrap();

    fs::write(r2.join("README.md"), "stash edit\n").unwrap();
    git_setup_at(&r2, &["stash", "push", "-m", "shared stash"], Some(ts));
    fs::write(r2.join("dirty.txt"), "wip\n").unwrap();
    fs::write(r2.join(".env.local"), "KEY=VAL\n").unwrap();
    let nm = r2.join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("dep.js"), vec![b'a'; 1024]).unwrap();

    // Store 3: bare hub + linked worktree + missing fetch refspec (unknown store with review findings)
    let (origin3, seed3) = init_origin_and_clone_at(root, "seed3", Some(ts));
    fs::remove_dir_all(&seed3).unwrap();
    let bare_hub = ws.join("03-hub.git");
    git_setup_at(
        &ws,
        &["clone", "--bare", origin3.to_str().unwrap(), "03-hub.git"],
        Some(ts),
    );
    let hub_wt = ws.join("03-hub-main");
    git_setup_at(
        &bare_hub,
        &["worktree", "add", hub_wt.to_str().unwrap(), "main"],
        Some(ts),
    );

    // Store 4: unborn repository
    let unborn = ws.join("04-unborn");
    fs::create_dir_all(&unborn).unwrap();
    git_setup_at(&unborn, &["init", "-b", "main"], None);

    // Unscoped locked directory
    let locked = ws.join("05-locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    let ws_s = ws.to_str().unwrap();

    for extra in [
        vec![],
        vec!["--redact"],
        vec!["--weight"],
        vec!["--redact", "--weight"],
    ] {
        let mut args = vec!["--json"];
        args.extend(&extra);
        args.push(ws_s);

        let out = run_cli(&args);
        assert_eq!(out.status.code(), Some(2));

        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_schema_0_3_envelope(&v);
        assert_eq!(v["collectors"]["base"], "not_requested");
        assert!(v.get("base").is_none());

        // Verify worktree.head and tip_committed_unix presence on bare, stale, unborn, detached, branch.
        let stores = v["stores"].as_array().unwrap();
        assert_eq!(stores.len(), 4);

        // Store 1 (clean branch worktree)
        let wt_clean = &stores[0]["worktrees"][0];
        assert_eq!(
            wt_clean["head"],
            json!({"kind": "branch", "branch_id": "br-01"})
        );
        assert_eq!(wt_clean["tip_committed_unix"], json!(ts));

        // Store 2 (branch, detached external, stale)
        let s2_wts = stores[1]["worktrees"].as_array().unwrap();
        let det_wt = s2_wts.iter().find(|w| w["detached"] == true).unwrap();
        assert_eq!(det_wt["head"], json!({"kind": "detached"}));
        assert_eq!(det_wt["tip_committed_unix"], json!(ts + 1_000));

        let stale_wt = s2_wts.iter().find(|w| w["stale"] == true).unwrap();
        assert!(stale_wt["head"].is_object());
        assert!(stale_wt["tip_committed_unix"].is_i64());

        // Store 3 (bare hub + linked worktree)
        let s3_wts = stores[2]["worktrees"].as_array().unwrap();
        let bare_wt = s3_wts.iter().find(|w| w["bare"] == true).unwrap();
        assert!(bare_wt.get("head").is_none());
        assert!(bare_wt.get("tip_committed_unix").is_none());

        // Store 4 (unborn)
        let s4_wt = &stores[3]["worktrees"][0];
        assert_eq!(s4_wt["head"], json!({"kind": "unborn"}));
        assert!(s4_wt.get("tip_committed_unix").is_none());
        assert_eq!(stores[3]["branches"], json!([]));
    }

    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));
}

#[test]
fn branch_metadata_and_ids_match_human_output_and_branch_rev_list_failure() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    let (_, main) = init_origin_and_clone_at(root, "branch-meta-repo", Some(ts));

    // br-01: feat/alpha (not checked out, no upstream, 1 commit outside cached remotes)
    git_setup_at(&main, &["checkout", "-b", "feat/alpha"], Some(ts + 100));
    fs::write(main.join("alpha.txt"), "a\n").unwrap();
    git_setup_at(&main, &["add", "alpha.txt"], Some(ts + 100));
    git_setup_at(&main, &["commit", "-m", "alpha commit"], Some(ts + 100));
    git_setup_at(&main, &["checkout", "main"], Some(ts + 100));

    // br-02: feat/beta (checked out in sibling worktree, no upstream, 2 commits outside cached remotes)
    let beta_wt = ws.join("beta-wt");
    git_setup_at(
        &main,
        &[
            "worktree",
            "add",
            "-b",
            "feat/beta",
            beta_wt.to_str().unwrap(),
            "main",
        ],
        Some(ts + 200),
    );
    fs::write(beta_wt.join("b1.txt"), "b1\n").unwrap();
    git_setup_at(&beta_wt, &["add", "b1.txt"], Some(ts + 200));
    git_setup_at(&beta_wt, &["commit", "-m", "beta 1"], Some(ts + 200));
    fs::write(beta_wt.join("b2.txt"), "b2\n").unwrap();
    git_setup_at(&beta_wt, &["add", "b2.txt"], Some(ts + 300));
    git_setup_at(&beta_wt, &["commit", "-m", "beta 2"], Some(ts + 300));

    // br-03: main (checked out in main wt, has upstream, 0 commits outside cached remotes)
    let ws_s = ws.to_str().unwrap();

    let json_local = run_cli(&["--json", ws_s]);
    let human_local = run_cli(&["--verbose", "--color=never", ws_s]);
    let json_redacted = run_cli(&["--json", "--redact", ws_s]);
    let human_redacted = run_cli(&["--verbose", "--redact", "--color=never", ws_s]);

    assert_eq!(json_local.status.code(), Some(1));
    assert_eq!(human_local.status.code(), Some(1));
    assert_eq!(json_redacted.status.code(), Some(1));
    assert_eq!(human_redacted.status.code(), Some(1));

    let v_local: Value = serde_json::from_slice(&json_local.stdout).unwrap();
    let v_redacted: Value = serde_json::from_slice(&json_redacted.stdout).unwrap();
    let h_local = String::from_utf8_lossy(&human_local.stdout);
    let h_redacted = String::from_utf8_lossy(&human_redacted.stdout);

    let branches = v_local["stores"][0]["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 3);

    // Order is alphabetical by refs/heads/: feat/alpha (br-01), feat/beta (br-02), main (br-03).
    assert_eq!(branches[0]["branch_id"], "br-01");
    assert_eq!(branches[0]["label"], "feat/alpha");
    assert!(branches[0].get("worktree_id").is_none());
    assert_eq!(branches[0]["has_upstream"], false);
    assert_eq!(branches[0]["outside_cached_count"], 1);
    assert_eq!(branches[0]["tip_committed_unix"], ts + 100);

    let beta_wt_id = v_local["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str().unwrap().ends_with("beta-wt"))
        .unwrap()["worktree_id"]
        .as_str()
        .unwrap();
    let main_wt_id = v_local["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str().unwrap().ends_with("branch-meta-repo"))
        .unwrap()["worktree_id"]
        .as_str()
        .unwrap();

    assert_eq!(branches[1]["branch_id"], "br-02");
    assert_eq!(branches[1]["label"], "feat/beta");
    assert_eq!(branches[1]["worktree_id"], beta_wt_id);
    assert_eq!(branches[1]["has_upstream"], false);
    assert_eq!(branches[1]["outside_cached_count"], 2);
    assert_eq!(branches[1]["tip_committed_unix"], ts + 300);

    assert_eq!(branches[2]["branch_id"], "br-03");
    assert_eq!(branches[2]["label"], "main");
    assert_eq!(branches[2]["worktree_id"], main_wt_id);
    assert_eq!(branches[2]["has_upstream"], true);
    assert_eq!(branches[2]["outside_cached_count"], 0);
    assert_eq!(branches[2]["tip_committed_unix"], ts);

    // Human output names the same branches: by label locally, by the same IDs when redacted.
    let alpha = common::row(&h_local, "feat/alpha");
    assert!(
        alpha.contains("1 commit not on any remote, no upstream set"),
        "{h_local}"
    );
    let beta = common::row(&h_local, "beta-wt");
    assert!(
        beta.starts_with("beta-wt · feat/beta · 2 commits not on any remote, no upstream set"),
        "{h_local}"
    );
    assert!(common::row(&h_local, "branch-meta-repo").starts_with("branch-meta-repo · main · "));
    assert!(!h_local.contains("br-0"), "{h_local}");
    let alpha = common::row(&h_redacted, "br-01");
    assert!(
        alpha.contains("1 commit not on any remote, no upstream set"),
        "{h_redacted}"
    );
    let beta = common::row(&h_redacted, &format!("store-01/{beta_wt_id}"));
    assert!(
        beta.contains("· br-02 · 2 commits not on any remote, no upstream set"),
        "{h_redacted}"
    );

    // Redacted JSON omits labels while keeping branch_id and worktree_id.
    let r_branches = v_redacted["stores"][0]["branches"].as_array().unwrap();
    for br in r_branches {
        assert!(br.get("label").is_none());
    }
    assert_eq!(r_branches[1]["branch_id"], "br-02");
    assert_eq!(r_branches[1]["worktree_id"], beta_wt_id);

    // Verify finding.branch on branch_missing_upstream & branch_outside_cached_refs.
    let st_findings = v_local["stores"][0]["findings"].as_array().unwrap();
    let beta_outside = st_findings
        .iter()
        .find(|f| f["code"] == "branch_outside_cached_refs" && f["branch"]["branch_id"] == "br-02")
        .expect("missing branch_outside_cached_refs for br-02");
    assert_eq!(
        beta_outside["branch"],
        json!({
            "branch_id": "br-02",
            "label": "feat/beta",
            "worktree_id": beta_wt_id
        })
    );

    // Inject rev-list failure only on refs/heads/feat/beta -> outside_cached_count: null + finding.branch!
    let shim_dir = root.join("shim-branch-revlist");
    let shim = create_git_fault_shim(
        &shim_dir,
        "rev-list",
        Some("refs/heads/feat/beta"),
        "echo 'rev-list fail' >&2\nexit 128",
    );
    let rep_fail = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            git_bin: Some(shim),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_fail.exit_code, 2);
    let v_fail: Value = serde_json::to_value(&rep_fail).unwrap();
    let fail_beta = &v_fail["stores"][0]["branches"][1];
    assert_eq!(fail_beta["branch_id"], "br-02");
    assert!(
        fail_beta
            .as_object()
            .unwrap()
            .contains_key("outside_cached_count")
            && fail_beta["outside_cached_count"].is_null(),
        "failed branch rev-list must emit explicit null outside_cached_count: {fail_beta}"
    );
    let rev_fail_finding = v_fail["stores"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f["code"] == "git_command_failed" && f["failure_context"] == "branch_commit_check"
        })
        .expect("missing branch_commit_check failure");
    assert_eq!(
        rev_fail_finding["branch"],
        json!({
            "branch_id": "br-02",
            "label": "feat/beta",
            "worktree_id": beta_wt_id
        })
    );
}

#[test]
fn dirty_breakdown_matches_porcelain_cases_and_total_equals_count() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    let (_, repo) = init_origin_and_clone_at(root, "dirty-cases", Some(ts));
    // Seed tracked files so we can create staged, unstaged, overlap, rename, and conflict states.
    fs::write(repo.join("staged.txt"), "base\n").unwrap();
    fs::write(repo.join("unstaged.txt"), "base\n").unwrap();
    fs::write(repo.join("both.txt"), "base\n").unwrap();
    fs::write(repo.join("rename_old.txt"), "rename content\n").unwrap();
    fs::write(repo.join("conflict.txt"), "base\n").unwrap();
    git_setup_at(
        &repo,
        &[
            "add",
            "staged.txt",
            "unstaged.txt",
            "both.txt",
            "rename_old.txt",
            "conflict.txt",
        ],
        Some(ts),
    );
    git_setup_at(&repo, &["commit", "-m", "seed files"], Some(ts));

    // Create two diverging edits to conflict.txt to trigger a real UU merge conflict.
    git_setup_at(&repo, &["checkout", "-b", "side"], Some(ts + 10));
    fs::write(repo.join("conflict.txt"), "side change\n").unwrap();
    git_setup_at(&repo, &["commit", "-am", "side conflict"], Some(ts + 10));

    git_setup_at(&repo, &["checkout", "main"], Some(ts + 20));
    fs::write(repo.join("conflict.txt"), "main change\n").unwrap();
    git_setup_at(&repo, &["commit", "-am", "main conflict"], Some(ts + 20));
    git_setup_at(&repo, &["push", "origin", "main"], Some(ts + 20));

    // Merge side into main (expected to fail with conflict on conflict.txt).
    let merge_out = Command::new(find_real_bin("git"))
        .current_dir(&repo)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(["merge", "side"])
        .env("GIT_AUTHOR_NAME", "Gate B4 Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Gate B4 Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert!(!merge_out.status.success(), "expected merge conflict");

    // 1. Staged-only edit (M )
    fs::write(repo.join("staged.txt"), "staged\n").unwrap();
    git_setup_at(&repo, &["add", "staged.txt"], Some(ts + 30));

    // 2. Unstaged-only edit ( M)
    fs::write(repo.join("unstaged.txt"), "unstaged\n").unwrap();

    // 3. Staged + unstaged overlap (MM)
    fs::write(repo.join("both.txt"), "staged part\n").unwrap();
    git_setup_at(&repo, &["add", "both.txt"], Some(ts + 30));
    fs::write(repo.join("both.txt"), "unstaged part\n").unwrap();

    // 4. Staged rename (R )
    git_setup_at(
        &repo,
        &["mv", "rename_old.txt", "rename_new.txt"],
        Some(ts + 30),
    );

    // 5. Untracked file (??)
    fs::write(repo.join("untracked.txt"), "new\n").unwrap();

    // 6. Untracked directory (?? untracked_dir/)
    fs::create_dir_all(repo.join("untracked_dir")).unwrap();
    fs::write(repo.join("untracked_dir").join("nested.txt"), "nested\n").unwrap();

    // 7. Ignored local config (.env.local) — must NOT be counted in dirty_breakdown!
    fs::write(repo.join(".env.local"), "SECRET=1\n").unwrap();

    let out = run_cli(&["--json", ws.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let wt_findings = v["stores"][0]["worktrees"][0]["findings"]
        .as_array()
        .unwrap();
    let dirty = wt_findings
        .iter()
        .find(|f| f["code"] == "dirty_worktree")
        .expect("missing dirty_worktree finding");

    // Expected:
    // tracked = 5 (staged.txt, unstaged.txt, both.txt, rename_new.txt, conflict.txt)
    // staged = 3 (staged.txt, both.txt, rename_new.txt)
    // unstaged = 2 (unstaged.txt, both.txt)
    // staged_and_unstaged = 1 (both.txt)
    // conflicts = 1 (conflict.txt)
    // untracked = 2 (untracked.txt, untracked_dir/)
    // untracked_dirs = 1 (untracked_dir/)
    // total = 7
    assert_eq!(dirty["count"], 7);
    assert_eq!(
        dirty["dirty_breakdown"],
        json!({
            "total": 7,
            "tracked": 5,
            "staged": 3,
            "unstaged": 2,
            "staged_and_unstaged": 1,
            "conflicts": 1,
            "untracked": 2,
            "untracked_dirs": 1
        })
    );
    assert_eq!(dirty["dirty_breakdown"]["total"], dirty["count"]);

    // Ignored finding has no dirty_breakdown.
    let ignored = wt_findings
        .iter()
        .find(|f| f["code"] == "ignored_possible_local_config")
        .expect("missing ignored_possible_local_config");
    assert!(ignored.get("dirty_breakdown").is_none());
}

#[test]
fn failure_context_set_on_every_injected_failure_and_tip_null_on_fault() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    let (_, repo) = init_origin_and_clone_at(root, "fault-repo", Some(ts));
    let det_wt = ws.join("fault-detached");
    git_setup_at(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            det_wt.to_str().unwrap(),
            "main",
        ],
        Some(ts + 60),
    );
    fs::write(repo.join("dirty.txt"), "wip\n").unwrap();

    let collect_contexts = |v: &Value| -> Vec<String> {
        let mut out = Vec::new();
        for f in v["unscoped_errors"].as_array().unwrap() {
            if f["code"] == "git_command_failed" {
                out.push(f["failure_context"].as_str().unwrap().to_owned());
            }
        }
        for st in v["stores"].as_array().unwrap() {
            for f in st["findings"].as_array().unwrap() {
                if f["code"] == "git_command_failed" {
                    out.push(f["failure_context"].as_str().unwrap().to_owned());
                }
            }
            for wt in st["worktrees"].as_array().unwrap() {
                for f in wt["findings"].as_array().unwrap() {
                    if f["code"] == "git_command_failed" {
                        out.push(f["failure_context"].as_str().unwrap().to_owned());
                    }
                }
            }
        }
        out
    };

    // The detached worktree is at `main`, and its commits are counted by ID.
    let main = Command::new(find_real_bin("git"))
        .current_dir(&repo)
        .args(["rev-parse", "main"])
        .output()
        .expect("git spawn");
    assert!(main.status.success());
    let main = String::from_utf8(main.stdout).unwrap();
    let detached_count = format!("{} --not", main.trim());

    let cases: &[(&str, &str, Option<&str>, &str, &str)] = &[
        (
            "common_dir",
            "rev-parse",
            Some("--git-common-dir"),
            "exit 128",
            "common_dir_check",
        ),
        ("remote", "remote", None, "exit 128", "remote_list_check"),
        (
            "fetch_refspec",
            "config",
            Some("--get-all"),
            "exit 128",
            "fetch_refspec_check",
        ),
        ("stash", "stash", None, "exit 128", "stash_check"),
        (
            "worktree_list",
            "worktree",
            None,
            "exit 128",
            "worktree_list_check",
        ),
        (
            "branch_list",
            "for-each-ref",
            None,
            "exit 128",
            "branch_list_check",
        ),
        (
            "branch_commit",
            "rev-list",
            Some("refs/heads/main"),
            "exit 128",
            "branch_commit_check",
        ),
        ("status", "status", None, "exit 128", "status_check"),
        (
            "detached_commit",
            "rev-list",
            Some(&detached_count),
            "exit 128",
            "detached_commit_check",
        ),
        (
            "tip_log_exit",
            "log",
            Some("--no-walk"),
            "exit 128",
            "tip_timestamp_check",
        ),
        (
            "tip_log_malformed",
            "log",
            Some("--no-walk"),
            "printf 'not-valid\\n'\nexit 0",
            "tip_timestamp_check",
        ),
    ];

    for (name, subcmd, extra, action, expected_ctx) in cases {
        let shim_dir = root.join(format!("shim-{name}"));
        let shim = create_git_fault_shim(&shim_dir, subcmd, *extra, action);
        let rep = audit_roots(
            std::slice::from_ref(&ws),
            &AuditOptions {
                timeout: Some(Duration::from_secs(5)),
                git_bin: Some(shim),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.exit_code, 2, "case `{name}` must return exit 2");
        let v: Value = serde_json::to_value(&rep).unwrap();
        let ctxs = collect_contexts(&v);
        assert!(
            ctxs.iter().any(|c| c == expected_ctx),
            "case `{name}` missing failure_context `{expected_ctx}`, got {ctxs:?}"
        );

        if *expected_ctx == "tip_timestamp_check" {
            // Active worktrees must have explicit null tip_committed_unix, retain dirty_worktree,
            // and branch tip_committed_unix from for-each-ref stays populated!
            let st = &v["stores"][0];
            for wt in st["worktrees"].as_array().unwrap() {
                assert!(
                    wt.as_object().unwrap().contains_key("tip_committed_unix")
                        && wt["tip_committed_unix"].is_null(),
                    "case `{name}` must emit tip_committed_unix: null on active worktree: {wt}"
                );
            }
            assert!(
                st["worktrees"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .flat_map(|w| w["findings"].as_array().unwrap())
                    .any(|f| f["code"] == "dirty_worktree"),
                "case `{name}` must retain dirty_worktree finding"
            );
            assert_eq!(st["branches"][0]["tip_committed_unix"], json!(ts));
        }

        if *expected_ctx == "stash_check" {
            assert!(v["stores"][0]["stashes"].is_null());
        }

        if *expected_ctx == "worktree_list_check" {
            let wt = &v["stores"][0]["worktrees"][0];
            assert!(wt.get("head").is_none());
            assert!(
                wt.as_object().unwrap().contains_key("tip_committed_unix")
                    && wt["tip_committed_unix"].is_null(),
                "worktree_list_check fallback must emit tip_committed_unix: null: {wt}"
            );
        }
    }

    // Repo-configured filter -> status_skipped_repo_filter
    git_setup_at(&repo, &["config", "filter.demo.clean", "cat"], None);
    let out_filter = run_cli(&["--json", ws.to_str().unwrap()]);
    assert_eq!(out_filter.status.code(), Some(2));
    let v_filter: Value = serde_json::from_slice(&out_filter.stdout).unwrap();
    let ctxs_filter = collect_contexts(&v_filter);
    assert!(
        ctxs_filter
            .iter()
            .any(|c| c == "status_skipped_repo_filter"),
        "expected status_skipped_repo_filter, got {ctxs_filter:?}"
    );
}

#[test]
fn base_comparison_in_schema_0_2_compared_not_present_and_failed() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-base-wt");
    let ts = 1_700_000_000i64;

    // Store 1: has origin/main, old-base (0 ahead, 2 behind -> contained: true),
    // feat/diverged in external wt (1 ahead, 2 behind -> contained: false),
    // detached external wt ahead (1 ahead, 2 behind -> contained: false), stale wt (no vs_base).
    let (_, main_wt) = init_origin_and_clone_at(root, "01-has-base", Some(ts));
    git_setup_at(&main_wt, &["branch", "old-base"], Some(ts));
    git_setup_at(&main_wt, &["push", "-u", "origin", "old-base"], Some(ts));

    fs::write(main_wt.join("m1.txt"), "m1\n").unwrap();
    git_setup_at(&main_wt, &["add", "m1.txt"], Some(ts + 100));
    git_setup_at(&main_wt, &["commit", "-m", "m1"], Some(ts + 100));
    fs::write(main_wt.join("m2.txt"), "m2\n").unwrap();
    git_setup_at(&main_wt, &["add", "m2.txt"], Some(ts + 200));
    git_setup_at(&main_wt, &["commit", "-m", "m2"], Some(ts + 200));
    git_setup_at(&main_wt, &["push", "origin", "main"], Some(ts + 200));

    let div_wt = external.join("diverged");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/diverged",
            div_wt.to_str().unwrap(),
            "old-base",
        ],
        Some(ts + 300),
    );
    fs::write(div_wt.join("d1.txt"), "d1\n").unwrap();
    git_setup_at(&div_wt, &["add", "d1.txt"], Some(ts + 300));
    git_setup_at(&div_wt, &["commit", "-m", "d1"], Some(ts + 300));
    git_setup_at(
        &div_wt,
        &["push", "-u", "origin", "feat/diverged"],
        Some(ts + 300),
    );

    let det_wt = external.join("detached");
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "--detach",
            det_wt.to_str().unwrap(),
            "old-base",
        ],
        Some(ts),
    );

    // Store 2: clean repo with branch `trunk` (no `origin/main` -> base_not_present).
    let origin2 = root.join("remotes").join("02-no-base.git");
    fs::create_dir_all(&origin2).unwrap();
    git_setup_at(&origin2, &["init", "--bare", "-b", "trunk"], Some(ts));
    git_setup_at(
        &ws,
        &["clone", origin2.to_str().unwrap(), "02-no-base"],
        Some(ts),
    );
    let repo2 = ws.join("02-no-base");
    fs::write(repo2.join("README.md"), "trunk\n").unwrap();
    git_setup_at(&repo2, &["add", "README.md"], Some(ts));
    git_setup_at(&repo2, &["commit", "-m", "trunk init"], Some(ts));
    git_setup_at(&repo2, &["push", "-u", "origin", "trunk"], Some(ts));

    // Verify absence alone on clean Store 2 stays exit 0 (informational).
    let absent_only = run_cli(&["--json", "--base", "origin/main", repo2.to_str().unwrap()]);
    assert_eq!(absent_only.status.code(), Some(0));
    let v_absent: Value = serde_json::from_slice(&absent_only.stdout).unwrap();
    assert_schema_0_3_envelope(&v_absent);
    assert_eq!(v_absent["collectors"]["base"], "completed");
    assert_eq!(
        v_absent["base"],
        json!({
            "label": "origin/main",
            "present_in_stores": 0,
            "absent_in_stores": 1
        })
    );
    assert_eq!(
        v_absent["stores"][0]["branches"][0]["vs_base"],
        json!({"status": "base_not_present"})
    );
    assert_eq!(
        v_absent["stores"][0]["worktrees"][0]["vs_base"],
        json!({"status": "base_not_present"})
    );

    // Now scan full workspace (Store 1 + Store 2 — both clean, so exit 0!).
    let out = run_cli(&["--json", "--base", "origin/main", ws.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["collectors"]["base"], "completed");
    assert_eq!(
        v["base"],
        json!({
            "label": "origin/main",
            "present_in_stores": 1,
            "absent_in_stores": 1
        })
    );

    let s1 = &v["stores"][0];
    let s1_branches = s1["branches"].as_array().unwrap();
    // Alphabetical: feat/diverged, main, old-base
    assert_eq!(s1_branches[0]["label"], "feat/diverged");
    assert_eq!(
        s1_branches[0]["vs_base"],
        json!({"status": "compared", "ahead": 1, "behind": 2, "contained": false})
    );
    assert_eq!(s1_branches[1]["label"], "main");
    assert_eq!(
        s1_branches[1]["vs_base"],
        json!({"status": "compared", "ahead": 0, "behind": 0, "contained": true})
    );
    assert_eq!(s1_branches[2]["label"], "old-base");
    assert_eq!(
        s1_branches[2]["vs_base"],
        json!({"status": "compared", "ahead": 0, "behind": 2, "contained": true})
    );

    let s1_det = s1["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["detached"] == true)
        .unwrap();
    assert_eq!(
        s1_det["vs_base"],
        json!({"status": "compared", "ahead": 0, "behind": 2, "contained": true})
    );

    // Now make Store 1 dirty and inject (a) rev-parse --verify fault, (b) rev-list --left-right fault.
    fs::write(main_wt.join("dirty.txt"), "wip\n").unwrap();

    let shim_rp = create_git_fault_shim(
        &root.join("shim-base-rp"),
        "rev-parse",
        Some("--verify"),
        "echo 'broken ref' >&2\nexit 128",
    );
    let rep_rp = audit_roots(
        std::slice::from_ref(&main_wt),
        &AuditOptions {
            base_ref: Some("origin/main".to_owned()),
            git_bin: Some(shim_rp),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_rp.exit_code, 2);
    let v_rp: Value = serde_json::to_value(&rep_rp).unwrap();
    assert_eq!(v_rp["collectors"]["base"], "incomplete");
    assert_eq!(
        v_rp["base"],
        json!({
            "label": "origin/main",
            "present_in_stores": 0,
            "absent_in_stores": 0
        })
    );
    assert!(
        v_rp["stores"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "git_command_failed" && f["failure_context"] == "base_comparison")
    );
    for br in v_rp["stores"][0]["branches"].as_array().unwrap() {
        assert_eq!(br["vs_base"], json!({"status": "failed"}));
    }
    for wt in v_rp["stores"][0]["worktrees"].as_array().unwrap() {
        assert_eq!(wt["vs_base"], json!({"status": "failed"}));
    }
    assert!(
        v_rp["stores"][0]["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|w| w["findings"].as_array().unwrap())
            .any(|f| f["code"] == "dirty_worktree")
    );

    let shim_rl = create_git_fault_shim(
        &root.join("shim-base-rl"),
        "rev-list",
        Some("--left-right"),
        "echo 'bad range' >&2\nexit 128",
    );
    let rep_rl = audit_roots(
        std::slice::from_ref(&main_wt),
        &AuditOptions {
            base_ref: Some("origin/main".to_owned()),
            git_bin: Some(shim_rl),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_rl.exit_code, 2);
    let v_rl: Value = serde_json::to_value(&rep_rl).unwrap();
    assert_eq!(v_rl["collectors"]["base"], "incomplete");
    assert_eq!(v_rl["base"]["present_in_stores"], 1);
    assert_eq!(v_rl["base"]["absent_in_stores"], 0);
    // Branch base comparison failure must carry both failure_context and branch metadata.
    assert!(
        v_rl["stores"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| {
                f["code"] == "git_command_failed"
                    && f["failure_context"] == "base_comparison"
                    && f["branch"]["branch_id"].is_string()
            })
    );
    for br in v_rl["stores"][0]["branches"].as_array().unwrap() {
        assert_eq!(br["vs_base"], json!({"status": "failed"}));
    }
}

#[test]
fn redaction_leak_check_jobs_determinism_and_zero_write_in_schema_0_2() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ext = root.join("SECRET_EXT_WT_B4");
    let ts = 1_700_000_000i64;

    let (_, main1) = init_origin_and_clone_at(root, "SECRET_REPO_B4_A", Some(ts));
    git_setup_at(&main1, &["checkout", "-b", "SECRET_BASE_B4"], Some(ts));
    git_setup_at(
        &main1,
        &["push", "-u", "origin", "SECRET_BASE_B4"],
        Some(ts),
    );
    git_setup_at(&main1, &["checkout", "main"], Some(ts));
    git_setup_at(
        &main1,
        &[
            "worktree",
            "add",
            "-b",
            "feat/SECRET_BRANCH_B4",
            ext.to_str().unwrap(),
            "main",
        ],
        Some(ts + 3_600),
    );
    fs::write(ext.join("note.txt"), "content\n").unwrap();
    fs::write(ext.join(".env.local"), "TOKEN=SECRET_ENV_B4\n").unwrap();
    git_setup_at(&ext, &["add", "note.txt"], Some(ts + 3_600));
    git_setup_at(
        &ext,
        &["commit", "-m", "SECRET_SUBJECT_B4"],
        Some(ts + 3_600),
    );
    fs::write(main1.join("README.md"), "stash content\n").unwrap();
    git_setup_at(
        &main1,
        &["stash", "push", "-m", "SECRET_STASH_B4"],
        Some(ts + 3_600),
    );
    fs::write(ext.join("wip.txt"), "dirty\n").unwrap();
    let nm = ext.join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("pkg.js"), vec![b'z'; 4096]).unwrap();

    // Add a second and third repo to exercise multi-worker concurrency (--jobs 1 vs --jobs 8).
    init_origin_and_clone_at(root, "SECRET_REPO_B4_B", Some(ts + 10));
    init_origin_and_clone_at(root, "SECRET_REPO_B4_C", Some(ts + 20));

    let before = snapshot_hashes(root);
    let ws_s = ws.to_str().unwrap();

    let red_j1 = run_cli(&[
        "--json",
        "--redact",
        "--base",
        "origin/SECRET_BASE_B4",
        "--weight",
        "--jobs",
        "1",
        ws_s,
    ]);
    let red_j8 = run_cli(&[
        "--json",
        "--redact",
        "--base",
        "origin/SECRET_BASE_B4",
        "--weight",
        "--jobs",
        "8",
        ws_s,
    ]);
    assert_eq!(red_j1.status.code(), Some(1));
    assert_eq!(red_j8.status.code(), Some(1));
    assert_eq!(
        red_j1.stdout, red_j8.stdout,
        "redacted 0.3 stdout diverged between --jobs 1 and --jobs 8"
    );

    let unred_j1 = run_cli(&[
        "--json",
        "--base",
        "origin/SECRET_BASE_B4",
        "--weight",
        "--jobs",
        "1",
        ws_s,
    ]);
    let unred_j8 = run_cli(&[
        "--json",
        "--base",
        "origin/SECRET_BASE_B4",
        "--weight",
        "--jobs",
        "8",
        ws_s,
    ]);
    assert_eq!(unred_j1.status.code(), Some(1));
    assert_eq!(unred_j8.status.code(), Some(1));
    assert_eq!(
        unred_j1.stdout, unred_j8.stdout,
        "unredacted 0.3 stdout diverged between --jobs 1 and --jobs 8"
    );

    // Zero-write SHA-256 invariant
    let after = snapshot_hashes(root);
    assert_eq!(before, after, "zero-write SHA-256 invariant violated");

    // Redaction leak check across stdout and stderr
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&red_j1.stdout),
        String::from_utf8_lossy(&red_j1.stderr)
    );
    let root_s = root.to_string_lossy();
    for secret in [
        root_s.as_ref(),
        "SECRET_REPO_B4_A",
        "SECRET_REPO_B4_B",
        "SECRET_REPO_B4_C",
        "SECRET_EXT_WT_B4",
        "SECRET_BASE_B4",
        "SECRET_BRANCH_B4",
        "SECRET_SUBJECT_B4",
        "SECRET_STASH_B4",
        "SECRET_ENV_B4",
    ] {
        assert!(
            !combined.contains(secret),
            "redacted 0.3 JSON leaked `{secret}`:\n{combined}"
        );
    }

    // Structural redaction check: all labels and paths omitted, IDs/counts/timestamps/booleans/statuses retained.
    let v: Value = serde_json::from_slice(&red_j1.stdout).unwrap();
    assert_schema_0_3_envelope(&v);
    assert_eq!(v["redacted"], true);
    assert_eq!(v["collectors"]["base"], "completed");
    assert_eq!(
        v["base"],
        json!({
            "present_in_stores": 1,
            "absent_in_stores": 2
        })
    );
    assert!(v["base"].get("label").is_none());

    for st in v["stores"].as_array().unwrap() {
        assert!(st.get("path").is_none());
        assert!(st["store_id"].is_string());
        for br in st["branches"].as_array().unwrap() {
            assert!(br.get("label").is_none());
            assert!(br["branch_id"].is_string());
            assert!(br["has_upstream"].is_boolean());
            assert!(br["tip_committed_unix"].is_i64());
            assert!(br["vs_base"]["status"].is_string());
        }
        for f in st["findings"].as_array().unwrap() {
            if let Some(b) = f.get("branch") {
                assert!(b.get("label").is_none());
                assert!(b["branch_id"].is_string());
            }
        }
        for wt in st["worktrees"].as_array().unwrap() {
            assert!(wt.get("path").is_none());
            assert!(wt["worktree_id"].is_string());
            assert!(wt["head"]["kind"].is_string());
            assert!(wt["tip_committed_unix"].is_i64());
            assert!(wt["vs_base"]["status"].is_string());
        }
    }
}
