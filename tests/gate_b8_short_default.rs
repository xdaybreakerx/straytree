mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use straytree::model::{BranchMeta, Certainty, DirtyBreakdown, EvidenceCode, Finding, Severity};
use straytree::render::{
    ALL_EVIDENCE_CODES, ALL_FAILURE_CONTEXTS, EVIDENCE_PHRASES, FAILURE_CONTEXT_PHRASES,
    evidence_base_phrase, failure_context_base_phrase, format_finding_plain,
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

const FORBIDDEN_WORDS: &[&str] = &[
    "safe",
    "unused",
    "scratch",
    "ready to delete",
    "inactive",
    "abandoned",
];

fn assert_no_forbidden_words(text: &str, label: &str) {
    let lower = text.to_ascii_lowercase();
    for phrase in FORBIDDEN_WORDS {
        if phrase.contains(' ') {
            assert!(
                !lower.contains(phrase),
                "{label}: forbidden phrase `{phrase}` found in:\n{text}"
            );
        } else {
            for token in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
                assert!(
                    token != *phrase,
                    "{label}: forbidden word `{phrase}` found in:\n{text}"
                );
            }
        }
    }
}

fn init_origin_and_clone(root: &Path, ws: &Path, name: &str) -> (PathBuf, PathBuf) {
    let origin = root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    common::git_setup(&origin, &["init", "--bare", "-b", "main"]);

    fs::create_dir_all(ws).unwrap();
    common::git_setup(ws, &["clone", origin.to_str().unwrap(), name]);

    let local = ws.join(name);
    fs::write(local.join("README.md"), format!("# {name}\n")).unwrap();
    common::git_setup(&local, &["add", "README.md"]);
    common::git_setup(&local, &["commit", "-m", "initial commit"]);
    common::git_setup(&local, &["push", "-u", "origin", "main"]);
    (origin, local)
}

#[test]
fn table_driven_every_finding_code_and_failure_context_has_plain_phrase() {
    assert_eq!(EVIDENCE_PHRASES.len(), ALL_EVIDENCE_CODES.len());
    for code in ALL_EVIDENCE_CODES {
        let base = evidence_base_phrase(code);
        assert!(!base.is_empty(), "empty phrase for {}", code.as_str());
        assert_no_forbidden_words(base, code.as_str());
        assert!(
            EVIDENCE_PHRASES
                .iter()
                .any(|&(k, v)| k == code.as_str() && v == base),
            "EVIDENCE_PHRASES missing {}",
            code.as_str()
        );

        let f_simple = Finding::simple(code, Severity::Review, Certainty::Confirmed);
        let plain = format_finding_plain(&f_simple, false, true, false);
        assert!(!plain.is_empty());
        assert_no_forbidden_words(&plain, code.as_str());
        assert!(
            !plain.contains(code.as_str()),
            "plain phrase for {} leaked raw code: {plain}",
            code.as_str()
        );
    }

    assert_eq!(FAILURE_CONTEXT_PHRASES.len(), ALL_FAILURE_CONTEXTS.len());
    for ctx in ALL_FAILURE_CONTEXTS {
        let base = failure_context_base_phrase(ctx);
        assert!(!base.is_empty(), "empty phrase for {}", ctx.as_str());
        assert_no_forbidden_words(base, ctx.as_str());
        assert!(
            FAILURE_CONTEXT_PHRASES
                .iter()
                .any(|&(k, v)| k == ctx.as_str() && v == base),
            "FAILURE_CONTEXT_PHRASES missing {}",
            ctx.as_str()
        );

        let f = Finding::simple(
            EvidenceCode::GitCommandFailed,
            Severity::Unknown,
            Certainty::Unavailable,
        )
        .with_failure(ctx);
        let plain = format_finding_plain(&f, false, false, false);
        assert_eq!(plain, base);
        assert_no_forbidden_words(&plain, ctx.as_str());
    }

    // Specific count/detail formatting spot checks
    let dirty_untracked = Finding::with_count(
        EvidenceCode::DirtyWorktree,
        Severity::Review,
        Certainty::Confirmed,
        2,
    )
    .with_dirty_breakdown(DirtyBreakdown {
        total: 2,
        untracked: 2,
        ..DirtyBreakdown::default()
    });
    assert_eq!(
        format_finding_plain(&dirty_untracked, false, false, false),
        "2 untracked files"
    );

    let dirty_staged = Finding::with_count(
        EvidenceCode::DirtyWorktree,
        Severity::Review,
        Certainty::Confirmed,
        3,
    )
    .with_dirty_breakdown(DirtyBreakdown {
        total: 3,
        tracked: 3,
        staged: 1,
        unstaged: 2,
        ..DirtyBreakdown::default()
    });
    assert_eq!(
        format_finding_plain(&dirty_staged, false, false, false),
        "3 changed files (1 staged, 2 unstaged)"
    );

    let br_finding = Finding::with_commits(
        EvidenceCode::BranchOutsideCachedRefs,
        Severity::Review,
        Certainty::UncertainMayBeSquashMergedOrStaleFetch,
        1,
    )
    .with_branch(BranchMeta {
        branch_id: "br-01".to_owned(),
        branch_key: None,
        label: Some("feature".to_owned()),
        worktree_id: Some("wt-01".to_owned()),
    });
    assert_eq!(
        format_finding_plain(&br_finding, false, true, false),
        "1 commit not on any remote (feature)"
    );
    assert_eq!(
        format_finding_plain(&br_finding, true, true, false),
        "1 commit not on any remote (br-01)"
    );

    let stash = Finding::with_count(
        EvidenceCode::SharedStashPresent,
        Severity::Review,
        Certainty::Confirmed,
        1,
    );
    assert_eq!(
        format_finding_plain(&stash, false, false, true),
        "repo: 1 stash"
    );

    let local_cfg = Finding::with_count(
        EvidenceCode::IgnoredPossibleLocalConfig,
        Severity::Review,
        Certainty::Heuristic,
        1,
    )
    .with_local_config_names(vec![".env.local".to_owned()]);
    assert_eq!(
        format_finding_plain(&local_cfg, false, false, false),
        "looks like local config: .env.local (ignored file)"
    );
    assert_eq!(
        format_finding_plain(&local_cfg, true, false, false),
        "1 ignored file looks like local config"
    );
}

#[test]
fn grouping_order_omits_empty_groups_and_all_clean_says_so_plainly() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");

    // 1. All clean -> exit 0, omits Needs a look and Couldn't check, says Nothing found plainly.
    let (_, clean1) = init_origin_and_clone(root, &ws, "01-clean-a");
    let (_, _clean2) = init_origin_and_clone(root, &ws, "02-clean-b");

    let out_clean = common::run_cli(&["--color=never", ws.to_str().unwrap()]);
    assert_eq!(out_clean.status.code(), Some(0));
    let txt_clean = String::from_utf8_lossy(&out_clean.stdout);
    assert_no_forbidden_words(&txt_clean, "all-clean");
    assert!(!txt_clean.contains("Needs a look"));
    assert!(!txt_clean.contains("Couldn't check"));
    assert!(txt_clean.contains("Nothing found (2) — all checked worktrees look clean."));
    assert!(txt_clean.contains("0 need a look · 0 couldn't check · 2 nothing found (exit 0)"));
    assert!(
        txt_clean.contains("Compared with your last fetch only. Nothing was fetched.\n"),
        "a clean scan with a remote must keep the cached-refs caveat:\n{txt_clean}"
    );
    assert!(!txt_clean.contains("squash-merged"), "{txt_clean}");
    assert!(
        txt_clean
            .contains("Straytree can't tell whether an agent or person is still using a worktree.")
    );
    assert!(txt_clean.contains(
        "More: --verbose for details and commands, --json for tools, --help for other options."
    ));

    // 2. Add a dirty file (review) and an unborn/no-remote repo (unknown + review) -> all 3 groups in strict order.
    fs::write(clean1.join("draft.txt"), "wip\n").unwrap();
    let unborn = ws.join("03-unborn");
    fs::create_dir_all(&unborn).unwrap();
    common::git_setup(&unborn, &["init", "-b", "main"]);

    let out_mixed = common::run_cli(&["--color=never", ws.to_str().unwrap()]);
    assert_eq!(out_mixed.status.code(), Some(2));
    let txt_mixed = String::from_utf8_lossy(&out_mixed.stdout);
    assert_no_forbidden_words(&txt_mixed, "mixed");

    let pos_look = txt_mixed
        .find("Needs a look (")
        .expect("missing Needs a look");
    let pos_unk = txt_mixed
        .find("Couldn't check (")
        .expect("missing Couldn't check");
    let pos_ok = txt_mixed
        .find("Nothing found (")
        .expect("missing Nothing found");
    assert!(
        pos_look < pos_unk && pos_unk < pos_ok,
        "group order must be Needs a look -> Couldn't check -> Nothing found:\n{txt_mixed}"
    );
    assert!(txt_mixed.contains("(exit 2)"));
    assert!(
        !txt_mixed.contains("git -C "),
        "short default must not include per-finding commands:\n{txt_mixed}"
    );
}

#[test]
fn every_json_review_and_unknown_finding_appears_in_short_view() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");

    // Build a workspace covering all major finding types:
    // - dirty worktree (untracked + tracked)
    // - shared stash
    // - detached commit outside cached refs (outside scan root)
    // - checked-out branch outside cached refs + missing upstream
    // - non-checked-out branch outside cached refs + missing upstream
    // - stale worktree registration
    // - ignored local config (.env.local)
    // - missing fetch refspec (bare hub)
    // - unborn branch + missing remote
    // - locked directory (inaccessible_path unscoped)
    let (_, app) = init_origin_and_clone(root, &ws, "01-app");
    fs::write(app.join("README.md"), "stash me\n").unwrap();
    common::git_setup(&app, &["stash", "push", "-m", "wip stash"]);
    fs::write(app.join("todo.txt"), "todo\n").unwrap();
    fs::write(app.join(".gitignore"), ".env.local\n").unwrap();
    fs::write(app.join(".env.local"), "SECRET_KEY=val\n").unwrap();

    // Unchecked-out branch with 2 commits outside cached refs
    common::git_setup(&app, &["checkout", "-b", "old-spike"]);
    fs::write(app.join("s1.txt"), "1\n").unwrap();
    common::git_setup(&app, &["add", "s1.txt"]);
    common::git_setup(&app, &["commit", "-m", "s1"]);
    fs::write(app.join("s2.txt"), "2\n").unwrap();
    common::git_setup(&app, &["add", "s2.txt"]);
    common::git_setup(&app, &["commit", "-m", "s2"]);
    common::git_setup(&app, &["checkout", "main"]);

    // Checked-out feature worktree with 1 commit and no upstream
    let feat_wt = ws.join("01-app-feature");
    common::git_setup(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "feat/wip",
            feat_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(feat_wt.join("f.txt"), "f\n").unwrap();
    common::git_setup(&feat_wt, &["add", "f.txt"]);
    common::git_setup(&feat_wt, &["commit", "-m", "feat"]);

    // Outside-root detached worktree with 1 local commit
    let ext_wt = root.join("external-wt");
    common::git_setup(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            ext_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(ext_wt.join("d.txt"), "d\n").unwrap();
    common::git_setup(&ext_wt, &["add", "d.txt"]);
    common::git_setup(&ext_wt, &["commit", "-m", "det"]);

    // Stale worktree
    let stale_wt = ws.join("01-app-stale");
    common::git_setup(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            stale_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::remove_dir_all(&stale_wt).unwrap();

    // Bare hub with missing fetch refspec
    let (origin2, seed2) = init_origin_and_clone(root, &ws, "seed-bare");
    fs::remove_dir_all(&seed2).unwrap();
    common::git_setup(
        &ws,
        &["clone", "--bare", origin2.to_str().unwrap(), "02-hub.git"],
    );

    // Unborn + missing remote
    let unborn = ws.join("03-unborn");
    fs::create_dir_all(&unborn).unwrap();
    common::git_setup(&unborn, &["init", "-b", "main"]);

    // Locked dir
    let locked = ws.join("04-locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    let ws_s = ws.to_str().unwrap();
    let json_out = common::run_cli(&["--json", ws_s]);
    let short_out = common::run_cli(&["--color=never", ws_s]);
    let red_out = common::run_cli(&["--redact", "--color=never", ws_s]);
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));

    assert_eq!(json_out.status.code(), Some(2));
    assert_eq!(short_out.status.code(), Some(2));
    assert_eq!(red_out.status.code(), Some(2));

    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let short_txt = String::from_utf8_lossy(&short_out.stdout);
    let red_txt = String::from_utf8_lossy(&red_out.stdout);

    assert_no_forbidden_words(&short_txt, "coverage unredacted");
    assert_no_forbidden_words(&red_txt, "coverage redacted");

    fn short_phrase(code: &str) -> &'static str {
        match code {
            "dirty_worktree" => "untracked",
            "detached_tip_outside_cached_refs" => "not on any remote (detached)",
            "branch_outside_cached_refs" => "not on any remote",
            "branch_missing_upstream" => "no upstream set",
            "unborn_branch" => "no commits yet (unborn branch)",
            "stale_worktree_registration" => "worktree folder missing (stale registration)",
            "shared_stash_present" => "repo: 1 stash",
            "ignored_possible_local_config" => "looks like local config",
            "missing_remote" => "no remote configured",
            "missing_fetch_refspec" => "no fetch refspec configured",
            "inaccessible_path" => "could not read directory or file",
            "git_command_failed" => "failed",
            "process_inspection_unavailable" => "process check unavailable",
            "live_process_in_worktree" => "pid",
            other => panic!("unexpected review/unknown code {other}"),
        }
    }

    // Walk EVERY review and unknown finding in the JSON and verify its plain evidence appears in short view.
    let mut checked_findings = 0usize;
    let check_finding_present = |f: &Value, text: &str| {
        let sev = f["severity"].as_str().unwrap();
        if sev == "ok" {
            return false;
        }
        let needle = short_phrase(f["code"].as_str().unwrap());
        let code = f["code"].as_str().unwrap();
        assert!(
            text.contains(needle),
            "JSON finding `{code}` ({sev}) not reflected by `{needle}` in short view:\n{text}"
        );
        true
    };

    for st in v["stores"].as_array().unwrap() {
        for f in st["findings"].as_array().unwrap() {
            if check_finding_present(f, &short_txt) {
                checked_findings += 1;
            }
            check_finding_present(f, &red_txt);
        }
        for wt in st["worktrees"].as_array().unwrap() {
            for f in wt["findings"].as_array().unwrap() {
                if check_finding_present(f, &short_txt) {
                    checked_findings += 1;
                }
                check_finding_present(f, &red_txt);
            }
        }
    }
    for err in v["unscoped_errors"].as_array().unwrap() {
        if check_finding_present(err, &short_txt) {
            checked_findings += 1;
        }
        check_finding_present(err, &red_txt);
    }
    // Count per phrase, including the findings whose longer phrase contains it, so that one of
    // several findings of the same kind going missing is noticed.
    let mut expected: BTreeMap<&str, usize> = BTreeMap::new();
    let mut findings: Vec<&Value> = v["unscoped_errors"].as_array().unwrap().iter().collect();
    for st in v["stores"].as_array().unwrap() {
        findings.extend(st["findings"].as_array().unwrap());
        for wt in st["worktrees"].as_array().unwrap() {
            findings.extend(wt["findings"].as_array().unwrap());
        }
    }
    for f in findings.into_iter().filter(|f| f["severity"] != "ok") {
        *expected
            .entry(short_phrase(f["code"].as_str().unwrap()))
            .or_default() += 1;
    }
    for needle in expected.keys() {
        let count: usize = expected
            .iter()
            .filter(|(phrase, _)| phrase.contains(needle))
            .map(|(_, n)| n)
            .sum();
        let seen = short_txt.matches(needle).count();
        assert!(
            seen >= count,
            "{count} findings need `{needle}` but the short view has it {seen} times:\n{short_txt}"
        );
    }
    assert!(
        checked_findings >= 11,
        "expected >= 11 findings checked, got {checked_findings}"
    );

    // Unchecked-out branch gets its own line with repo prefix.
    assert!(
        short_txt.contains("01-app · branch old-spike")
            && short_txt.contains("2 commits not on any remote"),
        "unchecked-out branch must get its own line:\n{short_txt}"
    );
    assert!(
        short_txt.contains("looks like local config: .env.local (ignored file)"),
        "unredacted short view should name ignored local config:\n{short_txt}"
    );
    assert!(
        !red_txt.contains(".env.local")
            && red_txt.contains("1 ignored file looks like local config"),
        "redacted short view must omit ignored filename:\n{red_txt}"
    );
    assert!(
        !short_txt.contains("branch_outside_cached_refs")
            && !short_txt.contains("dirty_worktree")
            && !short_txt.contains("shared_stash_present"),
        "short default must not contain raw finding codes:\n{short_txt}"
    );
}

#[test]
fn redaction_leaks_zero_secrets_and_determinism_holds_in_short_default() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let ext = root.join("SECRET_EXT_808");

    let (_, repo) = init_origin_and_clone(root, &ws, "SECRET_REPO_808");
    common::git_setup(&repo, &["checkout", "-b", "SECRET_BASE_808"]);
    common::git_setup(&repo, &["push", "-u", "origin", "SECRET_BASE_808"]);
    common::git_setup(&repo, &["checkout", "main"]);
    common::git_setup(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/SECRET_BRANCH_808",
            ext.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(ext.join("note.txt"), "wip\n").unwrap();
    fs::write(ext.join(".gitignore"), ".env.local\n").unwrap();
    fs::write(ext.join(".env.local"), "API_KEY=SECRET_ENV_808\n").unwrap();
    common::git_setup(&ext, &["add", "note.txt", ".gitignore"]);
    common::git_setup(&ext, &["commit", "-m", "SECRET_SUBJECT_808"]);

    let cfg = root.join("SECRET_CFG_808.json");
    fs::write(&cfg, r#"{"default_jobs": 1}"#).unwrap();

    let before = common::snapshot_hashes(root);
    let ws_s = ws.to_str().unwrap();
    let cfg_s = cfg.to_str().unwrap();

    let j1 = common::run_cli(&[
        "--redact",
        "--weight",
        "--base",
        "origin/SECRET_BASE_808",
        "--config",
        cfg_s,
        "--jobs=1",
        "--color=never",
        ws_s,
    ]);
    let j8 = common::run_cli(&[
        "--redact",
        "--weight",
        "--base",
        "origin/SECRET_BASE_808",
        "--config",
        cfg_s,
        "--jobs=8",
        "--color=never",
        ws_s,
    ]);
    assert_eq!(j1.status.code(), Some(1));
    assert_eq!(j8.status.code(), Some(1));
    assert_eq!(
        j1.stdout, j8.stdout,
        "short redacted output must be deterministic across --jobs"
    );
    assert_eq!(
        before,
        common::snapshot_hashes(root),
        "zero-write invariant violated"
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&j1.stdout),
        String::from_utf8_lossy(&j1.stderr)
    );
    for secret in [
        root.to_string_lossy().as_ref(),
        "SECRET_REPO_808",
        "SECRET_BASE_808",
        "SECRET_BRANCH_808",
        "SECRET_EXT_808",
        "SECRET_SUBJECT_808",
        "SECRET_ENV_808",
        "SECRET_CFG_808",
        ".env.local",
    ] {
        assert!(
            !combined.contains(secret),
            "short redacted output leaked `{secret}`:\n{combined}"
        );
    }

    let stdout = String::from_utf8_lossy(&j1.stdout);
    assert_no_forbidden_words(&stdout, "short redacted");
    assert!(stdout.contains("IDs (store-NN, wt-NN, br-NN)"));
    assert!(stdout.contains("straytree --weight --json --base <ref> --config <file> <same paths>"));
}

#[test]
fn outside_root_home_abbreviation_multi_root_and_optional_collectors_in_short_default() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let fake_home = root.join("home");
    let root_a = root.join("root-a");
    let root_b = root.join("root-b");
    let ext_home = fake_home.join(".codex").join("worktrees").join("ext-home");
    let ext_plain = root.join("ext-plain");
    fs::create_dir_all(ext_home.parent().unwrap()).unwrap();

    let (_, app) = init_origin_and_clone(root, &root_a, "app");
    let (_, lib) = init_origin_and_clone(root, &root_b, "lib");

    // Advance app main by 1 commit vs origin/main, add node_modules cache, add external worktrees.
    fs::write(app.join("m.txt"), "m\n").unwrap();
    common::git_setup(&app, &["add", "m.txt"]);
    common::git_setup(&app, &["commit", "-m", "ahead"]);
    let nm = app.join("node_modules").join("pkg");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("index.js"), vec![b'x'; 8192]).unwrap();

    common::git_setup(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            ext_home.to_str().unwrap(),
            "origin/main",
        ],
    );
    fs::write(ext_home.join("e.txt"), "e\n").unwrap();
    common::git_setup(&ext_home, &["add", "e.txt"]);
    common::git_setup(&ext_home, &["commit", "-m", "ext commit"]);

    common::git_setup(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            ext_plain.to_str().unwrap(),
            "origin/main",
        ],
    );
    fs::write(lib.join("draft.txt"), "draft\n").unwrap();

    let listener = common::LoopbackListener::spawn_in(&app).expect("python3 is needed");
    let out = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "--weight",
            "--processes",
            "--base",
            "origin/main",
            "--color=never",
            root_b.to_str().unwrap(),
            root_a.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .expect("run straytree");
    assert_eq!(out.status.code(), Some(1), "{:?}", out.stderr);
    let txt = String::from_utf8_lossy(&out.stdout);
    assert_no_forbidden_words(&txt, "multi-root optional collectors");

    // Multi-root headers and [1]/ / [2]/ prefixes
    assert!(txt.contains("Root [1]: "));
    assert!(txt.contains("Root [2]: "));
    assert!(txt.contains("[1]/app"));
    assert!(txt.contains("[2]/lib"));

    // Outside-root formatting: ~/... under HOME, absolute outside HOME, both marked outside scan root
    assert!(
        txt.contains("~/.codex/worktrees/ext-home") && txt.contains("outside scan root"),
        "missing ~/... outside-root marker:\n{txt}"
    );
    let ext_plain_canon = fs::canonicalize(&ext_plain).unwrap();
    assert!(
        txt.contains(&ext_plain_canon.display().to_string()),
        "outside-root outside HOME must stay absolute:\n{txt}"
    );

    // Optional collectors inline facts
    assert!(
        txt.contains("8.0 KiB cache"),
        "missing --weight inline fact:\n{txt}"
    );
    assert!(
        txt.contains("1 ahead / 0 behind origin/main"),
        "missing --base inline fact:\n{txt}"
    );
    let port_tok = format!(":{}", listener.port);
    assert!(
        txt.contains(&port_tok),
        "expected listener port `{port_tok}`:\n{txt}"
    );
}

const CLEAN_NOTE: &str = "Compared with your last fetch only. Nothing was fetched.\n";

fn short_view(args: &[&str]) -> String {
    let out = common::run_cli(args);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_no_forbidden_words(&text, "short view");
    text
}

fn commit(dir: &Path, file: &str) {
    fs::write(dir.join(file), file).unwrap();
    common::git_setup(dir, &["add", file]);
    common::git_setup(dir, &["commit", "-m", file]);
}

#[test]
fn clean_scan_says_nothing_about_remotes_when_none_was_compared() {
    let tmp = TempDir::new().unwrap();
    // No remote and no commits: nothing is said about remotes.
    let without = tmp.path().join("without-remote");
    let local = without.join("local");
    fs::create_dir_all(&local).unwrap();
    common::git_setup(&local, &["init", "-b", "main"]);
    let text = short_view(&["--color=never", without.to_str().unwrap()]);
    assert!(text.contains("no remote configured"), "{text}");
    assert!(!text.contains("Compared with your last fetch"), "{text}");
}

#[test]
fn cached_refs_note_follows_what_was_compared_with_remote_refs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let clean = root.join("clean");
    init_origin_and_clone(root, &clean, "app");

    let no_remote = root.join("no-remote");
    let local = no_remote.join("local");
    fs::create_dir_all(&local).unwrap();
    common::git_setup(&local, &["init", "-b", "main"]);
    commit(&local, "a.txt");

    let detached = root.join("detached");
    let local = detached.join("local");
    fs::create_dir_all(&local).unwrap();
    common::git_setup(&local, &["init", "-b", "main"]);
    commit(&local, "a.txt");
    common::git_setup(&local, &["checkout", "--detach"]);
    commit(&local, "b.txt");

    // A bare clone has a remote but no fetch refspec.
    let no_refspec = root.join("no-refspec");
    let (origin, _) = init_origin_and_clone(root, &root.join("seed"), "hub");
    fs::create_dir_all(&no_refspec).unwrap();
    common::git_setup(
        &no_refspec,
        &["clone", "--bare", origin.to_str().unwrap(), "hub.git"],
    );

    // Cached remote refs without any remote: an ordinary repository and a bare hub.
    let orphaned = root.join("orphaned");
    let local = orphaned.join("app");
    fs::create_dir_all(&local).unwrap();
    common::git_setup(&local, &["init", "-b", "main"]);
    commit(&local, "a.txt");
    common::git_setup(&local, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    commit(&local, "b.txt");
    let text = short_view(&["--color=never", orphaned.to_str().unwrap()]);
    assert!(text.contains("1 commit not on any remote"), "{text}");
    assert!(
        text.contains("Nothing was fetched, and unpushed commits may already be squash-merged"),
        "{text}"
    );

    let removed = root.join("removed");
    fs::create_dir_all(&removed).unwrap();
    common::git_setup(
        &removed,
        &["clone", "--bare", origin.to_str().unwrap(), "hub.git"],
    );
    let hub = removed.join("hub.git");
    common::git_setup(
        &hub,
        &[
            "fetch",
            "origin",
            "+refs/heads/main:refs/remotes/origin/main",
        ],
    );
    common::git_setup(&hub, &["remote", "remove", "origin"]);
    let text = short_view(&[
        "--color=never",
        "--base",
        "origin/main",
        removed.to_str().unwrap(),
    ]);
    assert!(text.contains("no remote configured"), "{text}");
    assert!(text.contains("behind origin/main"), "{text}");
    assert!(text.contains(CLEAN_NOTE), "{text}");

    // Leftover remote-tracking refs and no refspec: ahead/behind counts still use them.
    let leftover = root.join("leftover");
    fs::create_dir_all(&leftover).unwrap();
    common::git_setup(
        &leftover,
        &["clone", "--bare", origin.to_str().unwrap(), "hub.git"],
    );
    common::git_setup(
        &leftover.join("hub.git"),
        &[
            "fetch",
            "origin",
            "+refs/heads/main:refs/remotes/origin/main",
        ],
    );
    let text = short_view(&[
        "--color=never",
        "--base",
        "origin/main",
        leftover.to_str().unwrap(),
    ]);
    assert!(text.contains("behind origin/main"), "{text}");
    assert!(text.contains(CLEAN_NOTE), "{text}");

    for (ws, noted) in [
        (&clean, true),
        (&no_remote, false),
        (&detached, false),
        (&no_refspec, true),
    ] {
        for redact in [false, true] {
            let mut args = vec!["--color=never"];
            if redact {
                args.push("--redact");
            }
            args.push(ws.to_str().unwrap());
            let text = short_view(&args);
            let claims = text.contains("on any remote");
            assert_eq!(claims, ws != &clean, "{text}");
            // With no cached remote refs, "not on any remote" is simply true.
            assert_eq!(
                text.contains("Compared with your last fetch only."),
                noted,
                "{text}"
            );
            if !noted {
                assert!(!text.contains("squash-merged"), "{text}");
            }
        }
    }
}

#[test]
fn missing_upstream_says_whether_commits_are_on_a_remote() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    let (_, app) = init_origin_and_clone(tmp.path(), &ws, "app");

    common::git_setup(&app, &["branch", "--no-track", "none-missing", "main"]);
    common::git_setup(&app, &["checkout", "-b", "some-missing"]);
    commit(&app, "s1.txt");
    commit(&app, "s2.txt");
    common::git_setup(&app, &["checkout", "-b", "count-unknown", "main"]);
    commit(&app, "u1.txt");
    let parent = Command::new("git")
        .current_dir(&app)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let parent = String::from_utf8(parent.stdout).unwrap();
    let parent = parent.trim();
    commit(&app, "u2.txt");
    common::git_setup(&app, &["checkout", "main"]);
    // A missing parent commit makes the count fail for this branch only.
    fs::remove_file(
        app.join(".git/objects")
            .join(&parent[..2])
            .join(&parent[2..]),
    )
    .unwrap();

    let text = short_view(&["--color=never", ws.to_str().unwrap()]);
    for (branch, phrase) in [
        ("none-missing", "no upstream set, no unpushed commits"),
        (
            "some-missing",
            "2 commits not on any remote, no upstream set",
        ),
        ("count-unknown", "no upstream set, unpushed commits unknown"),
        (
            "count-unknown",
            "could not check branch commits against remotes",
        ),
    ] {
        let label = format!("branch {branch} ");
        assert!(
            text.lines()
                .any(|l| l.contains(&label) && l.ends_with(phrase)),
            "missing `{phrase}` for {branch}:\n{text}"
        );
    }
    // One phrase per branch, not the count twice.
    assert_eq!(text.matches("2 commits").count(), 1, "{text}");
}

#[test]
fn redacted_hint_command_maps_every_id_in_the_redacted_report() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    let (_, app) = init_origin_and_clone(tmp.path(), &ws, "app");
    init_origin_and_clone(tmp.path(), &ws, "lib");
    common::git_setup(&app, &["branch", "--no-track", "spare", "main"]);
    let feature = tmp.path().join("feature");
    common::git_setup(
        &app,
        &[
            "worktree",
            "add",
            "-b",
            "feat",
            feature.to_str().unwrap(),
            "main",
        ],
    );
    commit(&feature, "f.txt");

    let ws_s = ws.to_str().unwrap();
    let red = short_view(&[
        "--redact",
        "--weight",
        "--timeout",
        "30",
        "--jobs",
        "2",
        "--color=never",
        ws_s,
    ]);
    let command = red
        .lines()
        .find_map(|l| l.split_once("Map locally: straytree "))
        .expect("redacted hint")
        .1;
    let mut args: Vec<&str> = command
        .strip_suffix(" <same paths>")
        .unwrap()
        .split(' ')
        .collect();
    assert_eq!(command, "--timeout 30 --weight --json <same paths>");
    args.push(ws_s);
    let json: Value = serde_json::from_slice(&common::run_cli(&args).stdout).unwrap();

    let mut mapped = 0;
    let mut store = String::new();
    // Rows read `store-01/wt-01 …` or `store-01 · branch br-02 …`.
    for token in red
        .lines()
        .filter(|l| l.starts_with("  store-") || l.starts_with("  Nothing"))
        .flat_map(|l| l.split(|c: char| !c.is_ascii_alphanumeric() && c != '-'))
    {
        let (list, key, name) = match token.split_once('-').map(|(kind, _)| kind) {
            Some("store") => {
                store = token.to_owned();
                continue;
            }
            Some("wt") => ("worktrees", "worktree_id", "path"),
            Some("br") => ("branches", "branch_id", "label"),
            _ => continue,
        };
        let found = json["stores"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["store_id"] == store.as_str())
            .unwrap_or_else(|| panic!("{store} not mapped"));
        assert!(found["path"].is_string(), "{store} has no path");
        assert!(
            found[list]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e[key] == token && e[name].is_string()),
            "{store} {token} not mapped by `{command}`:\n{red}"
        );
        mapped += 1;
    }
    assert!(mapped >= 4, "expected worktree and branch IDs:\n{red}");
}

#[test]
fn filter_advice_appears_only_when_files_were_skipped() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    let (_, app) = init_origin_and_clone(tmp.path(), &ws, "app");
    fs::write(app.join("draft.txt"), "x\n").unwrap();
    let text = short_view(&[ws.to_str().unwrap()]);
    assert!(!text.contains("Git filters are programs"), "{text}");
    assert!(!text.contains("run git status"), "{text}");

    common::git_setup(&app, &["config", "filter.demo.clean", "cat"]);
    let text = short_view(&[ws.to_str().unwrap()]);
    assert!(text.contains("Git filters are programs"), "{text}");
}

#[test]
fn squash_wording_needs_unpushed_commits_where_there_is_a_remote() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    // Compared with a remote, with nothing unpushed.
    init_origin_and_clone(tmp.path(), &ws, "pushed");
    // Unpushed, with no remote to have been squash-merged into.
    let local = ws.join("local");
    fs::create_dir_all(&local).unwrap();
    common::git_setup(&local, &["init", "-b", "main"]);
    commit(&local, "one.txt");

    let text = short_view(&[ws.to_str().unwrap()]);
    assert!(text.contains("1 commit not on any remote"), "{text}");
    assert!(text.contains(CLEAN_NOTE), "{text}");
    assert!(!text.contains("squash-merged"), "{text}");
}
