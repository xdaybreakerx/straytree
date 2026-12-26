mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::{EvidenceCode, FailureContext, Severity};
use straytree::render::render_human_report;
use tempfile::TempDir;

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

fn init_origin_and_clone_at(root: &Path, name: &str, ts: Option<i64>) -> (PathBuf, PathBuf) {
    let origin = root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    common::git_checked(&origin, &["init", "--bare", "-b", "main"], ts);

    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    common::git_checked(&ws, &["clone", origin.to_str().unwrap(), name], ts);

    let local = ws.join(name);
    fs::write(local.join("README.md"), format!("# {name}\n")).unwrap();
    fs::write(local.join(".gitignore"), ".env.local\nnode_modules/\n").unwrap();
    common::git_checked(&local, &["add", "README.md", ".gitignore"], ts);
    common::git_checked(&local, &["commit", "-m", "initial commit"], ts);
    common::git_checked(&local, &["push", "-u", "origin", "main"], ts);
    (origin, local)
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
        let out = common::run_cli(&args);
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
    let json_base = common::run_cli(&["--json", "--base", "origin/main", ws]);
    assert_eq!(json_base.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&json_base.stdout).unwrap();
    common::assert_schema_0_3_no_internal_metadata(&v);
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
        let out = common::run_cli(&args);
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
    let ok_out = common::run_cli(&["--base", &max_valid, "--color=never", ws]);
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
        common::git_checked(
            &main,
            &["worktree", "add", "--detach", wt.to_str().unwrap(), "main"],
            Some(1_700_000_000),
        );
    }
    fs::write(main.join("README.md"), "stashed\n").unwrap();
    common::git_checked(&main, &["stash", "push", "-m", "wip"], Some(1_700_000_000));
    fs::write(sibling.join("draft.txt"), "unfinished\n").unwrap();
    fs::write(external.join("README.md"), "detached commit\n").unwrap();
    common::git_checked(
        &external,
        &["commit", "-am", "detached work"],
        Some(1_700_000_000),
    );
    common::git_checked(
        &main,
        &["config", "--unset-all", "remote.origin.fetch"],
        None,
    );

    let log_file = root.join("git-invocations.log");
    let log_bin = root.join("log-bin");
    common::create_git_logging_shim(&log_bin, &log_file);

    let ws_s = ws.to_str().unwrap();
    let human_out =
        common::run_cli_with_path(&["--verbose", "--redact", "--color=never", ws_s], &log_bin);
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
    // --verbose shows each checkout once, with tip ages and the footer caveats.
    assert!(!human.contains("Base:"), "{human}");
    assert!(
        human.starts_with("Straytree · 1 repo, 3 worktrees\n\nstore-01"),
        "{human}"
    );
    for id in ["wt-01", "wt-02", "wt-03"] {
        let row = common::row(&human, &format!("store-01/{id}"));
        assert!(row.contains("last commit "), "{human}");
        assert_eq!(
            human.matches(&format!("store-01/{id}")).count(),
            1,
            "{human}"
        );
    }
    assert!(human.contains("Straytree can't tell whether an agent or person"));
    assert!(human.ends_with("(exit 2)\n"), "{human}");

    // JSON always emits schema 0.3 with generator and no internal fields.
    let json_cli = common::run_cli(&["--json", "--redact", ws_s]);
    assert_eq!(json_cli.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&json_cli.stdout).unwrap();
    common::assert_schema_0_3_no_internal_metadata(&v);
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
    let absent_clean = common::run_cli(&["--base", "origin/no-such-ref", "--color=never", ws_s]);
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

    let absent_clean_v = common::run_cli(&[
        "--verbose",
        "--base",
        "origin/no-such-ref",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(absent_clean_v.status.code(), Some(0));
    let absent_clean_v_txt = String::from_utf8_lossy(&absent_clean_v.stdout);
    assert!(
        absent_clean_v_txt.contains("base origin/no-such-ref not present"),
        "expected informational absence message in verbose mode:\n{absent_clean_v_txt}"
    );
    assert!(!absent_clean_v_txt.contains("git_command_failed"));

    // Make the repo dirty (review -> exit 1) to verify review findings are retained on exit 2 faults.
    fs::write(clean_repo.join("dirty.txt"), "uncommitted\n").unwrap();

    // 2. Legitimate absence on a review repo: exit remains 1, dirty finding retained.
    let absent_dirty = common::run_cli(&[
        "--verbose",
        "--base",
        "origin/no-such-ref",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(absent_dirty.status.code(), Some(1));
    let absent_dirty_txt = String::from_utf8_lossy(&absent_dirty.stdout);
    assert!(absent_dirty_txt.contains("base origin/no-such-ref not present"));
    assert!(absent_dirty_txt.contains("1 untracked file"));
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
        let shim = common::create_git_fault_shim(&shim_dir, "rev-parse", Some("--verify"), action);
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
            rendered.contains("could not compare against base ref"),
            "rev-parse fault `{name}` must say the comparison failed:\n{rendered}"
        );
        assert!(
            !rendered.contains("not present"),
            "rev-parse fault `{name}` must not masquerade as absent:\n{rendered}"
        );
    }

    // 4. rev-list --left-right faults (exit 128 and malformed output):
    for (name, action) in [
        ("exit128", "echo 'fatal: bad revision' >&2\nexit 128"),
        ("malformed", "printf 'garbage\\n'\nexit 0"),
    ] {
        let shim_dir = root.join(format!("shim-revlist-{name}"));
        let shim =
            common::create_git_fault_shim(&shim_dir, "rev-list", Some("--left-right"), action);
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
    common::git_checked(&main_wt, &["branch", "old-base"], Some(ts_base));
    common::git_checked(
        &main_wt,
        &["push", "-u", "origin", "old-base"],
        Some(ts_base),
    );

    fs::write(main_wt.join("m1.txt"), "m1\n").unwrap();
    common::git_checked(&main_wt, &["add", "m1.txt"], Some(ts_base + 3_600));
    common::git_checked(&main_wt, &["commit", "-m", "main 1"], Some(ts_base + 3_600));
    fs::write(main_wt.join("m2.txt"), "m2\n").unwrap();
    common::git_checked(&main_wt, &["add", "m2.txt"], Some(ts_base + 7_200));
    common::git_checked(&main_wt, &["commit", "-m", "main 2"], Some(ts_base + 7_200));
    common::git_checked(&main_wt, &["push", "origin", "main"], Some(ts_base + 7_200));

    // Create a diverged branch from old-base with 1 commit (so vs origin/main: 1 ahead, 2 behind),
    // and push it to origin so the repo stays clean (exit 0!) — verifying --base NEVER creates review findings.
    let ext_branch_wt = external.join("diverged-wt");
    common::git_checked(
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
    common::git_checked(&ext_branch_wt, &["add", "d1.txt"], Some(ts_base + 10_800));
    common::git_checked(
        &ext_branch_wt,
        &["commit", "-m", "diverged 1"],
        Some(ts_base + 10_800),
    );
    common::git_checked(
        &ext_branch_wt,
        &["push", "-u", "origin", "feat/diverged"],
        Some(ts_base + 10_800),
    );

    // Create a detached external worktree on old-base (0 ahead, 2 behind origin/main) — pushed commit, so still exit 0!
    let ext_det_wt = external.join("detached-behind-wt");
    common::git_checked(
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
    let out = common::run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "clean repo with diverged/behind branches vs --base must remain exit 0:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let txt = String::from_utf8_lossy(&out.stdout);
    assert_epistemic_wording(&txt, "base clean repo");
    assert!(
        txt.contains("\nBase: origin/main (cached refs only)\n"),
        "{txt}"
    );
    // Each comparison sits on the row it belongs to.
    let alpha = common::repo_block(&txt, "alpha");
    assert!(
        common::row(&alpha, "alpha").contains("0 ahead / 0 behind origin/main"),
        "missing 0/0 comparison:\n{txt}"
    );
    assert!(
        txt.contains("0 ahead / 2 behind origin/main"),
        "missing 0/2 comparison:\n{txt}"
    );
    assert!(
        txt.contains("1 ahead / 2 behind origin/main"),
        "missing 1/2 comparison:\n{txt}"
    );
    assert!(
        txt.contains("Commits shown as ahead of the base may already be squash-merged or rebased."),
        "missing base footer caveat:\n{txt}"
    );

    // Add 1 local commit on detached external worktree -> now 1 ahead, 2 behind vs origin/main (exit 1 due to detached commit outside cached refs).
    fs::write(ext_det_wt.join("local.txt"), "local\n").unwrap();
    common::git_checked(&ext_det_wt, &["add", "local.txt"], Some(ts_base + 14_400));
    common::git_checked(
        &ext_det_wt,
        &["commit", "-m", "detached ahead"],
        Some(ts_base + 14_400),
    );
    let out2 = common::run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    assert_eq!(out2.status.code(), Some(1));
    let txt2 = String::from_utf8_lossy(&out2.stdout);
    assert_epistemic_wording(&txt2, "overview base diverged detached");
    let detached_path = fs::canonicalize(&ext_det_wt).unwrap();
    let detached = common::row(&txt2, detached_path.to_str().unwrap());
    for fact in [
        "· detached · ",
        "outside scan root",
        "1 ahead / 2 behind origin/main",
    ] {
        assert!(detached.contains(fact), "missing `{fact}`:\n{txt2}");
    }

    // Also check short default with --base shows compact ahead/behind without forbidden wording.
    let short2 = common::run_cli(&["--base", "origin/main", "--color=never", ws_s]);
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
    common::git_checked(
        &main_wt,
        &["checkout", "-b", "SECRET_BASE_REF_902"],
        Some(ts),
    );
    common::git_checked(
        &main_wt,
        &["push", "-u", "origin", "SECRET_BASE_REF_902"],
        Some(ts),
    );
    common::git_checked(&main_wt, &["checkout", "main"], Some(ts));
    common::git_checked(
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
    common::git_checked(&ext, &["add", "note.txt"], Some(ts + 3_600));
    common::git_checked(
        &ext,
        &["commit", "-m", "SECRET_SUBJECT_902"],
        Some(ts + 3_600),
    );

    let ws_s = ws.to_str().unwrap();
    let out = common::run_cli(&[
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
        stdout.contains("\nBase: caller-supplied ref (cached refs only)\n"),
        "redacted --verbose output must not name the base:\n{stdout}"
    );
    assert!(!stdout.contains("git -C"), "{stdout}");
    assert!(
        stdout.contains("Map locally: straytree --json --base <ref> <same paths>"),
        "redacted --verbose --base must include reconstructed command with <ref> placeholder:\n{stdout}"
    );
    assert_epistemic_wording(&stdout, "redacted overview base");

    // Unredacted local --verbose run shows the sanitized base ref and branch labels.
    let local_out = common::run_cli(&[
        "--verbose",
        "--base",
        "origin/SECRET_BASE_REF_902",
        "--color=never",
        ws_s,
    ]);
    let local_stdout = String::from_utf8_lossy(&local_out.stdout);
    assert!(local_stdout.contains("Base: origin/SECRET_BASE_REF_902"));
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
    common::git_checked(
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
    common::git_checked(&wt_hours, &["add", "h.txt"], Some(now - 3 * 3_600));
    common::git_checked(
        &wt_hours,
        &["commit", "-m", "3h ago"],
        Some(now - 3 * 3_600),
    );
    common::git_checked(
        &wt_hours,
        &["push", "-u", "origin", "feat/hours"],
        Some(now - 3 * 3_600),
    );

    let wt_years = ws.join("age-years");
    common::git_checked(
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
    common::git_checked(&wt_years, &["add", "y.txt"], Some(now - 2 * 365 * 86_400));
    common::git_checked(
        &wt_years,
        &["commit", "-m", "2y ago"],
        Some(now - 2 * 365 * 86_400),
    );
    common::git_checked(
        &wt_years,
        &["push", "-u", "origin", "feat/years"],
        Some(now - 2 * 365 * 86_400),
    );

    let wt_future = ws.join("age-future");
    common::git_checked(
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
    common::git_checked(&wt_future, &["add", "f.txt"], Some(now + 86_400));
    common::git_checked(&wt_future, &["commit", "-m", "future"], Some(now + 86_400));
    common::git_checked(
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
    for age in [
        "last commit 14 days ago",
        "last commit 3 hours ago",
        "last commit 2 years ago",
        "last commit in the future (clock skew?)",
    ] {
        assert!(rendered.contains(age), "missing `{age}`:\n{rendered}");
    }
    assert!(
        rendered.contains("Straytree can't tell whether an agent or person is still using")
            && rendered.contains("does not mean a worktree is unused"),
        "missing session caveat:\n{rendered}"
    );
    assert!(
        rendered.contains("committer date, not a sign of activity"),
        "missing committer date caveat in footer:\n{rendered}"
    );

    // Fault on `git log` -> git_command_failed (exit 2), cell shows "unknown", review findings retained.
    fs::write(main_wt.join("dirty.txt"), "wip\n").unwrap();
    let shim_dir = root.join("shim-log-fault");
    let shim =
        common::create_git_fault_shim(&shim_dir, "log", None, "echo 'log broke' >&2\nexit 128");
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
        fault_txt.contains("could not read commit timestamp"),
        "git log fault must be explained in --verbose:\n{fault_txt}"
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
    common::git_checked(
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
    common::git_checked(&unborn, &["init", "-b", "main"], None);

    // Store 3: bare repository + repo with configured filter (skipped state)
    let (_, filter_wt) = init_origin_and_clone_at(root, "03-filter-repo", Some(ts_old));
    common::git_checked(&filter_wt, &["config", "filter.demo.clean", "cat"], None);

    let before = common::snapshot_hashes(root);
    let ws_s = ws.to_str().unwrap();

    // 1. --verbose alone: says nothing about what was not asked for.
    let ov_only = common::run_cli(&["--verbose", "--color=never", ws_s]);
    let ov_only_txt = String::from_utf8_lossy(&ov_only.stdout);
    assert_epistemic_wording(&ov_only_txt, "overview only");
    for fact in [
        "worktree folder missing (stale registration)",
        "no commits yet (unborn branch)",
        "files not checked (Git filter configured)",
        "upstream set",
        "last commit ",
    ] {
        assert!(
            ov_only_txt.contains(fact),
            "missing `{fact}`:\n{ov_only_txt}"
        );
    }
    let absent = [
        "not checked)",
        "Caches:",
        "Processes:",
        "Base:",
        " ahead / ",
    ];
    for words in absent {
        assert!(!ov_only_txt.contains(words), "`{words}`:\n{ov_only_txt}");
    }

    // 2. --base adds comparisons, and still nothing about caches or processes.
    let ov_base = common::run_cli(&["--verbose", "--base", "origin/main", "--color=never", ws_s]);
    let ov_base_txt = String::from_utf8_lossy(&ov_base.stdout);
    assert!(ov_base_txt.contains("Base: origin/main"));
    assert!(ov_base_txt.contains(" ahead / "), "{ov_base_txt}");
    assert!(!ov_base_txt.contains("Caches:") && !ov_base_txt.contains("Processes:"));

    // 3. --weight adds cache sizes.
    let ov_weight = common::run_cli(&["--verbose", "--weight", "--color=never", ws_s]);
    let ov_weight_txt = String::from_utf8_lossy(&ov_weight.stdout);
    assert!(ov_weight_txt.contains("\nCaches: 4.0 KiB in known build/dependency folders\n"));
    assert!(ov_weight_txt.contains("4.0 KiB cache"), "{ov_weight_txt}");
    assert!(!ov_weight_txt.contains(" ahead / ") && !ov_weight_txt.contains("Processes:"));

    // 4. Everything, with a live listener.
    let listener = common::LoopbackListener::spawn_in(&main_wt);
    let ov_all = common::run_cli(&[
        "--verbose",
        "--base",
        "origin/main",
        "--weight",
        "--processes",
        "--color=never",
        ws_s,
    ]);
    let ov_all_txt = String::from_utf8_lossy(&ov_all.stdout);
    for words in [" ahead / ", "Caches: ", "Processes: "] {
        assert!(
            ov_all_txt.contains(words),
            "missing `{words}`:\n{ov_all_txt}"
        );
    }
    if let Some(ref l) = listener {
        assert!(
            ov_all_txt.contains(&format!(":{}", l.port))
                || ov_all_txt.contains("process check unavailable"),
            "expected live listener port {} or an unavailable check:\n{ov_all_txt}",
            l.port
        );
    }
    drop(listener);

    // Zero-write SHA-256 invariant across all overview/base/weight/processes scans.
    let after = common::snapshot_hashes(root);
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
    let cli_j1 = common::run_cli(&[
        "--redact",
        "--base",
        "origin/main",
        "--weight",
        "--jobs",
        "1",
        "--color=never",
        ws_s,
    ]);
    let cli_j8 = common::run_cli(&[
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
    common::git_checked(
        &ws,
        &["clone", "--bare", origin.to_str().unwrap(), "hub.git"],
        Some(ts_old),
    );
    let linked = ws.join("hub-main");
    common::git_checked(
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
        txt_bare.contains("bare repo"),
        "missing bare flag:\n{txt_bare}"
    );

    // 2. Status failure -> STATE is "failed", exit 2.
    let shim_dir = root.join("shim-status-fail");
    let shim = common::create_git_fault_shim(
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
        txt_fail.contains("git status failed"),
        "status failure must be explained:\n{txt_fail}"
    );
}
