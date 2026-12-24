use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use walkdir::WalkDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

const REDACTED_LINE_1: &str = "IDs (store-NN, wt-NN, br-NN) are positional for this scan only and renumber when repositories, worktrees or branches are added or removed.";
const REDACTED_LINE_2_PREFIX: &str = "To map them, run the same command locally without --redact: ";
const VS_BASE_CAVEAT: &str =
    "VS BASE uses cached refs only; 'not contained' may still be squash-merged or a stale fetch.";
const USAGE_FINAL_LINE: &str = "straytree: usage error; no scan was performed (exit 64)";

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("run straytree CLI")
}

fn git_setup_at(dir: &Path, args: &[&str], committer_unix: Option<i64>) {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Gate B6 Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Gate B6 Fixture")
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

fn init_origin_and_clone_at(root: &Path, name: &str, ts: i64) -> (PathBuf, PathBuf) {
    let origin = root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git_setup_at(&origin, &["init", "--bare", "-b", "main"], Some(ts));

    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    git_setup_at(&ws, &["clone", origin.to_str().unwrap(), name], Some(ts));

    let local = ws.join(name);
    fs::write(local.join("README.md"), format!("# {name}\n")).unwrap();
    git_setup_at(&local, &["add", "README.md"], Some(ts));
    git_setup_at(&local, &["commit", "-m", "initial commit"], Some(ts));
    git_setup_at(&local, &["push", "-u", "origin", "main"], Some(ts));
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

#[test]
fn ok_stores_collapse_by_default_and_expand_with_verbose() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    // Store 1: OK store (clean, upstream tracked, pushed).
    let (_, _ok_repo) = init_origin_and_clone_at(root, "01-clean-service", ts);

    // Store 2: Review store (dirty file).
    let (_, rev_repo) = init_origin_and_clone_at(root, "02-dirty-service", ts);
    fs::write(rev_repo.join("draft.txt"), "wip\n").unwrap();

    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ws_s = ws.to_str().unwrap();

    // Default human output (B.8 short view): dirty repo in Needs a look, clean repo in Nothing found, no tables.
    let def = run_cli(&["--color=never", ws_s]);
    assert_eq!(def.status.code(), Some(1));
    let def_txt = String::from_utf8_lossy(&def.stdout);

    assert!(
        def_txt.contains("Needs a look (1)"),
        "default short report missing Needs a look:\n{def_txt}"
    );
    assert!(
        def_txt.contains("02-dirty-service") && def_txt.contains("1 untracked file"),
        "default short report missing dirty service:\n{def_txt}"
    );
    assert!(
        def_txt.contains("Nothing found (1)") && def_txt.contains("01-clean-service"),
        "default short report missing clean service in Nothing found:\n{def_txt}"
    );
    assert!(
        !def_txt.contains("  Worktrees:\n") && !def_txt.contains("  Branches:\n"),
        "default short report should omit overview tables:\n{def_txt}"
    );

    // --verbose expands EVERY store, including OK ones, with full tables and Root header.
    let verb = run_cli(&["--verbose", "--color=never", ws_s]);
    assert_eq!(verb.status.code(), Some(1));
    let verb_txt = String::from_utf8_lossy(&verb.stdout);

    assert!(
        verb_txt.contains(&format!("Root: {}\n", ws_canon.display())),
        "--verbose human report missing Root line:\n{verb_txt}"
    );
    assert!(
        verb_txt.contains("[REVIEW] store-02 (02-dirty-service/.git)"),
        "--verbose review store header missing relative path:\n{verb_txt}"
    );
    assert!(
        !verb_txt.contains("clean store(s) inspected with no review/unknown findings"),
        "--verbose must not collapse OK stores:\n{verb_txt}"
    );
    assert!(
        verb_txt.contains("[OK] store-01 (01-clean-service/.git)"),
        "--verbose must expand OK store header with relative path:\n{verb_txt}"
    );
    assert_eq!(
        verb_txt.matches("  Worktrees:\n").count(),
        2,
        "--verbose must render Worktrees tables for both stores:\n{verb_txt}"
    );
    assert_eq!(
        verb_txt.matches("  Branches:\n").count(),
        2,
        "--verbose must render Branches tables for both stores:\n{verb_txt}"
    );
}

#[test]
fn branch_table_truncation_respects_findings_checked_out_base_and_verbose() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    let (_, repo) = init_origin_and_clone_at(root, "01-many-branches", ts);

    // 3 clean pushed branches that are contained in origin/main and not checked out.
    for (idx, name) in ["rel/v1", "rel/v2", "rel/v3"].iter().enumerate() {
        let b_ts = ts + ((idx as i64 + 1) * 60);
        git_setup_at(&repo, &["checkout", "-b", name], Some(b_ts));
        git_setup_at(&repo, &["push", "-u", "origin", name], Some(b_ts));
    }

    // 1 clean pushed branch that has 1 commit ahead of origin/main (NOT contained in origin/main),
    // has upstream and is pushed, so ZERO Git findings, and not checked out.
    git_setup_at(
        &repo,
        &["checkout", "-b", "feat/pushed-ahead", "main"],
        Some(ts + 300),
    );
    fs::write(repo.join("ahead.txt"), "pushed ahead\n").unwrap();
    git_setup_at(&repo, &["add", "ahead.txt"], Some(ts + 300));
    git_setup_at(&repo, &["commit", "-m", "pushed ahead"], Some(ts + 300));
    git_setup_at(
        &repo,
        &["push", "-u", "origin", "feat/pushed-ahead"],
        Some(ts + 300),
    );

    // 1 local-only branch with findings (missing upstream + outside cached remotes), not checked out.
    git_setup_at(
        &repo,
        &["checkout", "-b", "feat/local-wip", "main"],
        Some(ts + 400),
    );
    fs::write(repo.join("wip.txt"), "local wip\n").unwrap();
    git_setup_at(&repo, &["add", "wip.txt"], Some(ts + 400));
    git_setup_at(&repo, &["commit", "-m", "local wip"], Some(ts + 400));

    // Return to main (checked out in wt-01).
    git_setup_at(&repo, &["checkout", "main"], Some(ts + 500));

    let ws_s = ws.to_str().unwrap();

    // 1. Default without --base (B.8 short view): shows feat/local-wip (finding) on its own branch line;
    //    hides clean non-checked-out branches feat/pushed-ahead, rel/v1, rel/v2, rel/v3.
    let def = run_cli(&["--color=never", ws_s]);
    assert_eq!(def.status.code(), Some(1));
    let def_txt = String::from_utf8_lossy(&def.stdout);
    assert!(
        def_txt.contains("01-many-branches · branch feat/local-wip"),
        "finding branch must show on its own line:\n{def_txt}"
    );
    assert!(
        def_txt.contains("01-many-branches"),
        "checked-out worktree must show:\n{def_txt}"
    );
    assert!(
        !def_txt.contains("feat/pushed-ahead"),
        "clean non-checked-out branch without --base must be hidden:\n{def_txt}"
    );
    for hidden in ["rel/v1", "rel/v2", "rel/v3"] {
        assert!(
            !def_txt.contains(hidden),
            "clean non-checked-out branch `{hidden}` must be hidden:\n{def_txt}"
        );
    }
    assert!(
        !def_txt.contains(VS_BASE_CAVEAT),
        "VS BASE caveat must not appear without --base:\n{def_txt}"
    );

    // 2. --verbose with --base origin/main: shows all 6 branches in full table, drops duplicated vs-base bullets,
    //    and adds single VS BASE footer caveat.
    let with_base = run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    assert_eq!(with_base.status.code(), Some(1));
    let base_txt = String::from_utf8_lossy(&with_base.stdout);
    assert!(
        base_txt.contains("feat/local-wip"),
        "finding branch must show:\n{base_txt}"
    );
    assert!(
        base_txt.contains("feat/pushed-ahead"),
        "not-contained branch must show under --verbose --base:\n{base_txt}"
    );
    assert!(
        base_txt.contains("(main)"),
        "checked-out branch must show:\n{base_txt}"
    );
    assert!(
        !base_txt.contains(": vs base:"),
        "duplicated per-entity vs base bullets must be dropped:\n{base_txt}"
    );
    assert!(
        base_txt.contains(VS_BASE_CAVEAT),
        "expected single VS BASE footer caveat:\n{base_txt}"
    );

    // 3. --verbose lists all 6 branches and omits the truncation line.
    let verb = run_cli(&["--verbose", "--color=never", ws_s]);
    assert_eq!(verb.status.code(), Some(1));
    let verb_txt = String::from_utf8_lossy(&verb.stdout);
    for br in [
        "feat/local-wip",
        "feat/pushed-ahead",
        "main",
        "rel/v1",
        "rel/v2",
        "rel/v3",
    ] {
        assert!(
            verb_txt.contains(br),
            "--verbose must show branch `{br}`:\n{verb_txt}"
        );
    }
    assert!(
        !verb_txt.contains("more branch(es) without findings"),
        "--verbose must not print truncation line:\n{verb_txt}"
    );

    // 4. Edge case: detached dirty worktree + 2 clean non-checked-out branches in short default.
    let tmp2 = TempDir::new().unwrap();
    let ws2 = tmp2.path().join("workspace");
    let (_, det_repo) = init_origin_and_clone_at(tmp2.path(), "all-hidden", ts);
    git_setup_at(&det_repo, &["checkout", "-b", "rel/a"], Some(ts + 60));
    git_setup_at(&det_repo, &["push", "-u", "origin", "rel/a"], Some(ts + 60));
    git_setup_at(&det_repo, &["checkout", "--detach", "main"], Some(ts + 120));
    fs::write(det_repo.join("dirty.txt"), "wip\n").unwrap();

    let det_out = run_cli(&["--color=never", ws2.to_str().unwrap()]);
    assert_eq!(det_out.status.code(), Some(1));
    let det_txt = String::from_utf8_lossy(&det_out.stdout);
    assert!(
        det_txt.contains("all-hidden")
            && det_txt.contains("1 untracked file")
            && det_txt.contains("detached"),
        "short default should show dirty detached worktree cleanly:\n{det_txt}"
    );
    assert!(
        !det_txt.contains("rel/a") && !det_txt.contains("BRANCH  "),
        "short default should omit clean non-checked-out branches and tables:\n{det_txt}"
    );
}

#[test]
fn unredacted_path_column_shows_relative_and_absolute_paths_and_omits_when_redacted() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-wt");
    let ts = 1_700_000_000i64;

    // Store 1: standard repo with:
    // - main worktree -> PATH = "."
    // - nested worktree inside main worktree -> PATH = ".worktrees/nested"
    // - external worktree outside main worktree -> PATH = canonical absolute path
    let (_, main_wt) = init_origin_and_clone_at(root, "01-paths-repo", ts);
    let nested_wt = main_wt.join(".worktrees").join("nested");
    fs::create_dir_all(nested_wt.parent().unwrap()).unwrap();
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/nested",
            nested_wt.to_str().unwrap(),
            "main",
        ],
        Some(ts + 60),
    );
    git_setup_at(
        &main_wt,
        &[
            "worktree",
            "add",
            "--detach",
            external.to_str().unwrap(),
            "main",
        ],
        Some(ts + 120),
    );
    // Make dirty so the store expands by default.
    fs::write(main_wt.join("wip.txt"), "wip\n").unwrap();

    // Store 2: bare hub + linked worktree -> both show absolute canonical paths.
    let (origin2, seed2) = init_origin_and_clone_at(root, "seed-bare", ts);
    fs::remove_dir_all(&seed2).unwrap();
    let bare_hub = ws.join("02-hub.git");
    git_setup_at(
        &ws,
        &["clone", "--bare", origin2.to_str().unwrap(), "02-hub.git"],
        Some(ts),
    );
    let bare_linked = ws.join("02-hub-linked");
    git_setup_at(
        &bare_hub,
        &["worktree", "add", bare_linked.to_str().unwrap(), "main"],
        Some(ts),
    );

    let ws_s = ws.to_str().unwrap();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ext_canon = fs::canonicalize(&external).unwrap();

    let local = run_cli(&["--verbose", "--color=never", ws_s]);
    assert_eq!(local.status.code(), Some(2));
    let local_txt = String::from_utf8_lossy(&local.stdout);

    let wt_headers: Vec<&str> = local_txt
        .lines()
        .filter(|l| l.trim_start().starts_with("WORKTREE"))
        .collect();
    assert_eq!(wt_headers.len(), 2);
    for hdr in wt_headers {
        assert!(
            hdr.contains("PATH"),
            "unredacted worktree table must include PATH column:\n{local_txt}"
        );
    }

    assert!(
        local_txt.contains(&format!("Root: {}\n", ws_canon.display())),
        "unredacted report must print Root line:\n{local_txt}"
    );
    assert!(
        local_txt.contains("[REVIEW] store-01 (01-paths-repo/.git)"),
        "store-01 header must show relative store path:\n{local_txt}"
    );
    assert!(
        local_txt.contains("01-paths-repo  "),
        "main worktree PATH cell must be relative to scan root (`01-paths-repo`):\n{local_txt}"
    );
    assert!(
        local_txt.contains("01-paths-repo/.worktrees/nested"),
        "nested worktree PATH cell must be relative to scan root (`01-paths-repo/.worktrees/nested`):\n{local_txt}"
    );
    assert!(
        local_txt.contains(&ext_canon.display().to_string()),
        "external worktree PATH cell must be absolute canonical path:\n{local_txt}"
    );
    assert!(
        local_txt.contains("[UNKNOWN] store-02 (02-hub.git)"),
        "bare hub header must show relative path (`02-hub.git`):\n{local_txt}"
    );
    assert!(
        local_txt.contains("02-hub-linked"),
        "bare-linked worktree PATH cell must show relative path (`02-hub-linked`):\n{local_txt}"
    );

    // Redacted --verbose run omits PATH column and Root line completely and leaks no paths.
    let redacted = run_cli(&["--verbose", "--redact", "--color=never", ws_s]);
    assert_eq!(redacted.status.code(), Some(2));
    let red_txt = String::from_utf8_lossy(&redacted.stdout);
    assert!(
        !red_txt.contains("Root:"),
        "redacted output must not print Root line:\n{red_txt}"
    );
    for hdr in red_txt
        .lines()
        .filter(|l| l.trim_start().starts_with("WORKTREE"))
    {
        assert!(
            !hdr.contains("PATH"),
            "redacted worktree table must omit PATH column:\n{red_txt}"
        );
    }
    assert!(!red_txt.contains(".worktrees/nested"));
    assert!(!red_txt.contains("01-paths-repo"));
    assert!(!red_txt.contains("external-wt"));
    assert!(!red_txt.contains("02-hub"));
}

#[test]
fn redacted_guidance_reconstructs_flags_without_leaking_paths_config_or_base_ref() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    let (_, repo) = init_origin_and_clone_at(root, "SECRET_GUIDE_REPO", ts);
    fs::write(repo.join("wip.txt"), "wip\n").unwrap();

    let cfg_path = root.join("SECRET_GUIDE_CFG.json");
    fs::write(&cfg_path, r#"{"default_jobs": 1}"#).unwrap();

    let ws_s = ws.to_str().unwrap();
    let cfg_s = cfg_path.to_str().unwrap();
    let root_s = root.to_string_lossy();

    let cases: Vec<(Vec<&str>, &str, bool)> = vec![
        (
            vec!["--redact", "--color=never", ws_s],
            "straytree --json <same paths>",
            false,
        ),
        (
            vec![
                "--redact",
                "--base",
                "origin/SECRET_BASE_99",
                "--color=never",
                ws_s,
            ],
            "straytree --json --base <ref> <same paths>",
            false,
        ),
        (
            vec![
                "--redact",
                "--weight",
                "--processes",
                "--verbose",
                "--base",
                "origin/SECRET_BASE_99",
                "--color=never",
                ws_s,
            ],
            "straytree --weight --processes --verbose --base <ref> <same paths>",
            true,
        ),
        (
            vec![
                "--redact",
                "--verbose",
                "--config",
                cfg_s,
                "--weight",
                "--color=never",
                ws_s,
            ],
            "straytree --weight --verbose --config <file> <same paths>",
            true,
        ),
        (
            vec![
                "--redact",
                "--config",
                cfg_s,
                "--weight",
                "--color=never",
                ws_s,
            ],
            "straytree --weight --json --config <file> <same paths>",
            false,
        ),
    ];

    for (args, expected_cmd, is_verbose) in cases {
        let out = run_cli(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}");

        for secret in [
            root_s.as_ref(),
            "SECRET_GUIDE_REPO",
            "SECRET_BASE_99",
            "SECRET_GUIDE_CFG",
        ] {
            assert!(
                !combined.contains(secret),
                "args {args:?}: leaked `{secret}`:\n{combined}"
            );
        }

        if is_verbose {
            assert!(
                stdout.contains(REDACTED_LINE_1),
                "args {args:?}: missing first redacted guidance line:\n{stdout}"
            );
            let expected_line_2 = format!("{REDACTED_LINE_2_PREFIX}{expected_cmd}");
            assert!(
                stdout.contains(&expected_line_2),
                "args {args:?}: expected `{expected_line_2}` in:\n{stdout}"
            );
        } else {
            let expected_short = format!(
                "IDs (store-NN, wt-NN, br-NN) are positional for this scan and renumber if repos change. Map locally: {expected_cmd}"
            );
            assert!(
                stdout.contains(&expected_short),
                "args {args:?}: expected short guidance `{expected_short}` in:\n{stdout}"
            );
        }
    }

    // Unredacted output omits redacted guidance lines.
    let unred = run_cli(&["--color=never", ws_s]);
    let unred_txt = String::from_utf8_lossy(&unred.stdout);
    assert!(!unred_txt.contains("IDs (store-NN, wt-NN, br-NN)"));
    assert!(!unred_txt.contains(REDACTED_LINE_2_PREFIX));
}

#[test]
fn schema_0_3_with_generator_json_base_removed_flags_and_zero_writes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ts = 1_700_000_000i64;

    let (_, repo) = init_origin_and_clone_at(root, "SECRET_SCHEMA_REPO", ts);
    git_setup_at(&repo, &["checkout", "-b", "feat/SECRET_BR"], Some(ts + 60));
    fs::write(repo.join("f.txt"), "f\n").unwrap();
    git_setup_at(&repo, &["add", "f.txt"], Some(ts + 60));
    git_setup_at(&repo, &["commit", "-m", "feat commit"], Some(ts + 60));

    let ws_s = ws.to_str().unwrap();
    let before = snapshot_hashes(root);

    // 1. Unredacted --json --base works unconditionally and emits schema 0.3 + generator.
    let unred = run_cli(&["--json", "--base", "origin/main", ws_s]);
    assert_eq!(unred.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&unred.stdout).unwrap();
    assert_eq!(v["schema_version"], "0.3");
    assert_eq!(
        v["generator"],
        json!({
            "name": "straytree",
            "version": env!("CARGO_PKG_VERSION")
        })
    );
    assert_eq!(v["collectors"]["base"], "completed");
    assert_eq!(v["base"]["label"], "origin/main");
    assert_eq!(v["base"]["present_in_stores"], 1);
    assert_eq!(v["base"]["absent_in_stores"], 0);
    assert_eq!(
        v["stores"][0]["branches"][0]["vs_base"],
        json!({"status": "compared", "ahead": 1, "behind": 0, "contained": false})
    );

    // 2. Redacted --json --base omits base.label, paths, and branch labels.
    let red = run_cli(&["--json", "--redact", "--base", "origin/main", ws_s]);
    assert_eq!(red.status.code(), Some(1));
    let red_str = String::from_utf8_lossy(&red.stdout);
    assert!(!red_str.contains("SECRET_SCHEMA_REPO"));
    assert!(!red_str.contains("SECRET_BR"));
    assert!(!red_str.contains("origin/main"));
    let vr: Value = serde_json::from_slice(&red.stdout).unwrap();
    assert_eq!(vr["schema_version"], "0.3");
    assert_eq!(
        vr["generator"],
        json!({
            "name": "straytree",
            "version": env!("CARGO_PKG_VERSION")
        })
    );
    assert!(vr["base"].get("label").is_none());
    assert!(vr["stores"][0].get("path").is_none());
    assert!(vr["stores"][0]["branches"][0].get("label").is_none());

    // 3. Removed flags (--schema, --overview) exit 64 with empty stdout and exact no-scan line.
    for args in [
        vec!["--overview", ws_s],
        vec!["--json", "--overview", ws_s],
        vec!["--schema", "0.2", ws_s],
        vec!["--json", "--schema", "0.1", ws_s],
        vec!["--json", "--schema", "0.2", ws_s],
        vec!["--json", "--schema", "0.3", ws_s],
    ] {
        let out = run_cli(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(64),
            "args {args:?}: stderr={stderr}"
        );
        assert!(out.stdout.is_empty(), "args {args:?}: stdout must be empty");
        assert_eq!(
            stderr.lines().last(),
            Some(USAGE_FINAL_LINE),
            "args {args:?}: unexpected final stderr line:\n{stderr}"
        );
    }

    assert_eq!(
        before,
        snapshot_hashes(root),
        "zero-write SHA-256 invariant violated"
    );
}

#[test]
fn human_relative_paths_single_root_multi_root_outside_home_and_json_absolute() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let fake_home = root.join("home");
    let root_a = root.join("root-a");
    let root_b = root.join("root-b");
    let ext_in_home = fake_home.join(".codex").join("worktrees").join("ext-home");
    let ext_outside_home = root.join("outside-plain");
    fs::create_dir_all(ext_in_home.parent().unwrap()).unwrap();
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    let ts = 1_700_000_000i64;

    // Build repo-a inside root-a with an in-root sibling and two outside-root worktrees
    let origin_a = root.join("remotes").join("app.git");
    fs::create_dir_all(&origin_a).unwrap();
    git_setup_at(&origin_a, &["init", "--bare", "-b", "main"], Some(ts));
    git_setup_at(
        &root_a,
        &["clone", origin_a.to_str().unwrap(), "app"],
        Some(ts),
    );
    let app = root_a.join("app");
    fs::write(app.join("README.md"), "# app\n").unwrap();
    git_setup_at(&app, &["add", "README.md"], Some(ts));
    git_setup_at(&app, &["commit", "-m", "init"], Some(ts));
    git_setup_at(&app, &["push", "-u", "origin", "main"], Some(ts));
    let app_sib = root_a.join("app-feature");
    git_setup_at(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "feature",
            app_sib.to_str().unwrap(),
            "main",
        ],
        Some(ts + 60),
    );
    git_setup_at(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            ext_in_home.to_str().unwrap(),
            "main",
        ],
        Some(ts + 120),
    );
    git_setup_at(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            ext_outside_home.to_str().unwrap(),
            "main",
        ],
        Some(ts + 180),
    );
    fs::write(app.join("wip.txt"), "wip\n").unwrap();

    // Build clean repo-b inside root-b
    let origin_b = root.join("remotes").join("lib.git");
    fs::create_dir_all(&origin_b).unwrap();
    git_setup_at(&origin_b, &["init", "--bare", "-b", "main"], Some(ts));
    git_setup_at(
        &root_b,
        &["clone", origin_b.to_str().unwrap(), "lib"],
        Some(ts),
    );
    let lib = root_b.join("lib");
    fs::write(lib.join("README.md"), "# lib\n").unwrap();
    git_setup_at(&lib, &["add", "README.md"], Some(ts));
    git_setup_at(&lib, &["commit", "-m", "init"], Some(ts));
    git_setup_at(&lib, &["push", "-u", "origin", "main"], Some(ts));

    let root_a_canon = fs::canonicalize(&root_a).unwrap();
    let root_b_canon = fs::canonicalize(&root_b).unwrap();
    let app_canon = fs::canonicalize(&app).unwrap();
    let app_git_canon = fs::canonicalize(app.join(".git")).unwrap();
    let ext_home_canon = fs::canonicalize(&ext_in_home).unwrap();
    let ext_plain_canon = fs::canonicalize(&ext_outside_home).unwrap();

    // 1. Single root (--verbose) with fake HOME: in-root paths relative, outside under HOME -> ~/...,
    //    outside not under HOME -> absolute canonical path.
    let single = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["--verbose", "--color=never", root_a.to_str().unwrap()])
        .env("HOME", &fake_home)
        .output()
        .expect("run straytree CLI");
    assert_eq!(single.status.code(), Some(1));
    let single_txt = String::from_utf8_lossy(&single.stdout);
    assert!(
        single_txt.starts_with(&format!(
            "Straytree (read-only, local cache only)\nRoot: {}\n",
            root_a_canon.display()
        )),
        "single root header mismatch:\n{single_txt}"
    );
    assert!(single_txt.contains("[REVIEW] store-01 (app/.git)"));
    assert!(
        single_txt.contains("(app): dirty_worktree"),
        "missing relative worktree path on dirty finding:\n{single_txt}"
    );
    assert!(single_txt.contains("app-feature"));
    assert!(
        single_txt.contains("~/.codex/worktrees/ext-home"),
        "outside-root worktree under HOME must abbreviate to ~/...:\n{single_txt}"
    );
    assert!(
        single_txt.contains("(~/.codex/worktrees/ext-home) [outside scan root, detached]"),
        "outside-root worktree under HOME must keep outside-scan-root marker:\n{single_txt}"
    );
    assert!(
        single_txt.contains(&ext_plain_canon.display().to_string()),
        "outside-root worktree outside HOME must stay absolute:\n{single_txt}"
    );
    assert!(
        !single_txt.contains(&app_git_canon.display().to_string()),
        "in-root store path should not repeat full root prefix:\n{single_txt}"
    );

    // 2. Single root passed as the repo itself (--verbose): store is `.git`, main wt is `.`, sibling is outside (absolute).
    let repo_root = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["--verbose", "--color=never", app.to_str().unwrap()])
        .env("HOME", &fake_home)
        .output()
        .expect("run straytree CLI");
    assert_eq!(repo_root.status.code(), Some(1));
    let repo_root_txt = String::from_utf8_lossy(&repo_root.stdout);
    assert!(repo_root_txt.contains(&format!("Root: {}\n", app_canon.display())));
    assert!(repo_root_txt.contains("[REVIEW] store-01 (.git)"));
    assert!(repo_root_txt.contains("(.): dirty_worktree"));
    assert!(
        repo_root_txt.contains(&fs::canonicalize(&app_sib).unwrap().display().to_string()),
        "sibling worktree outside repo root must stay absolute:\n{repo_root_txt}"
    );

    // 3. Multiple roots (--verbose): numbered Root [1] / Root [2] headers and [1]/ / [2]/ prefixes.
    let multi = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "--verbose",
            "--color=never",
            root_b.to_str().unwrap(),
            root_a.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .expect("run straytree CLI");
    assert_eq!(multi.status.code(), Some(1));
    let multi_txt = String::from_utf8_lossy(&multi.stdout);
    assert!(
        multi_txt.starts_with(&format!(
            "Straytree (read-only, local cache only)\nRoot [1]: {}\nRoot [2]: {}\n",
            root_a_canon.display(),
            root_b_canon.display()
        )),
        "multi-root header mismatch:\n{multi_txt}"
    );
    assert!(
        multi_txt.contains("[REVIEW] store-01 ([1]/app/.git)"),
        "store in root [1] must have [1]/ prefix:\n{multi_txt}"
    );
    assert!(
        multi_txt.contains("[1]/app-feature"),
        "worktree in root [1] must have [1]/ prefix:\n{multi_txt}"
    );
    assert!(
        multi_txt.contains("[OK] store-02 ([2]/lib/.git)"),
        "clean store in root [2] must have [2]/ prefix:\n{multi_txt}"
    );
    assert!(
        multi_txt.contains("~/.codex/worktrees/ext-home"),
        "outside-root worktree under HOME keeps ~/... in multi-root mode:\n{multi_txt}"
    );

    // 4. Redacted --verbose human output omits Root lines and paths completely.
    let red = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "--verbose",
            "--redact",
            "--color=never",
            root_a.to_str().unwrap(),
            root_b.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .expect("run straytree CLI");
    assert_eq!(red.status.code(), Some(1));
    let red_txt = String::from_utf8_lossy(&red.stdout);
    assert!(!red_txt.contains("Root:"));
    assert!(!red_txt.contains("Root [1]:"));
    assert!(!red_txt.contains("ext-home"));
    assert!(!red_txt.contains("app-feature"));
    assert!(red_txt.starts_with("Straytree (read-only, local cache only)\nStores: 2"));

    // 5. Unredacted JSON output still preserves full absolute canonical paths (never relative or ~).
    let json_out = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["--json", root_a.to_str().unwrap(), root_b.to_str().unwrap()])
        .env("HOME", &fake_home)
        .output()
        .expect("run straytree CLI");
    assert_eq!(json_out.status.code(), Some(1));
    let j: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(
        j["stores"][0]["path"],
        app_git_canon.to_string_lossy().as_ref()
    );
    let wt_paths: Vec<&str> = j["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["path"].as_str().unwrap())
        .collect();
    assert!(wt_paths.contains(&app_canon.to_string_lossy().as_ref()));
    assert!(wt_paths.contains(&ext_home_canon.to_string_lossy().as_ref()));
    assert!(wt_paths.contains(&ext_plain_canon.to_string_lossy().as_ref()));
    assert!(
        wt_paths
            .iter()
            .all(|p| !p.starts_with('~') && p.starts_with('/')),
        "JSON worktree paths must remain absolute: {wt_paths:?}"
    );
}
