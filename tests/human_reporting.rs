use std::collections::BTreeMap;
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use walkdir::WalkDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

const FORBIDDEN_HUMAN_CLAIMS: &[&str] = &[
    "reclaimable",
    "recoverable",
    "safe to delete",
    "owned by",
    "abandoned",
    "cleanup",
    "kill ",
    "git config remote.",
    "add a fetch",
    "configure a fetch",
    "set remote.",
    "git remote add",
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

fn prepend_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

fn run_cli_with_path(args: &[&str], extra_path: Option<&Path>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.args(args);
    if let Some(dir) = extra_path {
        cmd.env("PATH", prepend_path(dir));
    }
    cmd.output().expect("run straytree CLI")
}

fn create_git_fault_shim(
    bin_dir: &Path,
    target_subcmd: &str,
    extra_match: Option<&str>,
    action: &str,
) {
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
}

fn assert_schema_0_3_no_internal_metadata(v: &Value) {
    assert_eq!(v["schema_version"], "0.3");
    assert_eq!(v["generator"]["name"], "straytree");
    assert_eq!(v["generator"]["version"], env!("CARGO_PKG_VERSION"));
    let top_obj = v.as_object().expect("top object");
    for forbidden in ["overview", "base_label", "scan_now_unix", "has_config"] {
        assert!(
            !top_obj.contains_key(forbidden),
            "internal report field `{forbidden}` must not serialize into JSON"
        );
    }
    let check_finding = |f: &Value| {
        let obj = f.as_object().expect("finding object");
        for key in obj.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "code"
                        | "severity"
                        | "certainty"
                        | "count"
                        | "commit_count"
                        | "next_check"
                        | "branch"
                        | "dirty_breakdown"
                        | "failure_context"
                ),
                "unexpected serialized finding key `{key}` in schema 0.3: {f}"
            );
        }
    };
    if let Some(errs) = v["unscoped_errors"].as_array() {
        for f in errs {
            check_finding(f);
        }
    }
    if let Some(stores) = v["stores"].as_array() {
        for st in stores {
            let st_obj = st.as_object().expect("store object");
            for forbidden in [
                "branch_list_failed",
                "worktree_list_failed",
                "base_status",
                "main_worktree_path",
            ] {
                assert!(
                    !st_obj.contains_key(forbidden),
                    "internal store field `{forbidden}` must not serialize into JSON"
                );
            }
            for f in st["findings"].as_array().unwrap() {
                check_finding(f);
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
                        "internal worktree field `{forbidden}` must not serialize into JSON"
                    );
                }
                for f in wt["findings"].as_array().unwrap() {
                    check_finding(f);
                }
            }
        }
    }
}

fn git_setup(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Human Report Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Human Report Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        // Fixed old tips keep relative ages stable across worker-count comparisons.
        .env("GIT_COMMITTER_DATE", "1577836800 +0000")
        .env("GIT_AUTHOR_DATE", "1577836800 +0000")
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
    git_setup(&local, &["add", "README.md"]);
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

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("run straytree CLI")
}

fn assert_no_forbidden_claims(text: &str, label: &str) {
    let lower = text.to_ascii_lowercase();
    for phrase in FORBIDDEN_HUMAN_CLAIMS {
        assert!(
            !lower.contains(phrase),
            "{label}: forbidden claim `{phrase}` found in:\n{text}"
        );
    }
}

#[test]
fn handoff_exit_2_report_separates_findings_flags_worktrees_shows_clean_and_scopes_hints() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let external = root.join("external-agent-wt-77");
    fs::create_dir_all(&ws).unwrap();

    let (_, main) = init_origin_and_clone(root, "fictional-SECRET_REPO_77");
    let sibling = ws.join("sibling-wt-77");
    for wt in [&sibling, &external] {
        git_setup(
            &main,
            &["worktree", "add", "--detach", wt.to_str().unwrap(), "main"],
        );
    }

    // 1 shared stash
    fs::write(main.join("README.md"), "pending stash\n").unwrap();
    git_setup(&main, &["stash", "push", "-m", "SECRET_STASH_77"]);
    // 1 dirty path in detached sibling
    fs::write(sibling.join("draft.txt"), "unfinished\n").unwrap();
    // 1 detached commit outside cached remotes in external checkout
    fs::write(external.join("README.md"), "interrupted task\n").unwrap();
    git_setup(&external, &["commit", "-am", "SECRET_COMMIT_77"]);
    // Remove fetch refspec -> unknown store with 4 review findings retained
    git_setup(&main, &["config", "--unset-all", "remote.origin.fetch"]);

    let before = snapshot_hashes(root);
    let ws_s = ws.to_str().unwrap();

    let json_out = run_cli(&["--json", "--redact", ws_s]);
    let redacted_out = run_cli(&["--verbose", "--redact", "--color=never", ws_s]);
    let redacted_verbose_out = run_cli(&["--redact", "--verbose", "--color=never", ws_s]);
    let unredacted_out = run_cli(&["--verbose", "--color=never", ws_s]);

    let after = snapshot_hashes(root);
    assert_eq!(before, after, "zero-write SHA-256 invariant violated");

    for (label, out) in [
        ("json", &json_out),
        ("redacted", &redacted_out),
        ("redacted-verbose", &redacted_verbose_out),
        ("unredacted", &unredacted_out),
    ] {
        assert_eq!(out.status.code(), Some(2), "{label}: expected exit 2");
    }

    // Existing JSON contract preserved (and internal metadata fields are skipped).
    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_schema_0_3_no_internal_metadata(&v);
    assert_eq!(v["redacted"], true);
    assert_eq!(v["exit_code"], 2);
    assert_eq!(v["summary"]["ok"], 0);
    assert_eq!(v["summary"]["review"], 0);
    assert_eq!(v["summary"]["unknown"], 1);
    let wts = v["stores"][0]["worktrees"].as_array().unwrap();
    assert_eq!(wts.len(), 3);

    let ext_id = wts.iter().find(|w| w["outside_scan_root"] == true).unwrap()["worktree_id"]
        .as_str()
        .unwrap();
    let clean_id = wts
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] != true)
        .unwrap()["worktree_id"]
        .as_str()
        .unwrap();
    let sib_id = wts
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] == true)
        .unwrap()["worktree_id"]
        .as_str()
        .unwrap();

    // Redaction safety: zero path or identifier leaks in stdout or stderr.
    let root_s = root.to_string_lossy();
    for (label, out) in [
        ("redacted", &redacted_out),
        ("redacted-verbose", &redacted_verbose_out),
    ] {
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        for secret in [
            root_s.as_ref(),
            "SECRET_REPO_77",
            "SECRET_STASH_77",
            "SECRET_COMMIT_77",
            "external-agent-wt-77",
            "sibling-wt-77",
        ] {
            assert!(
                !combined.contains(secret),
                "{label}: leaked `{secret}`:\n{combined}"
            );
        }
    }

    let human = String::from_utf8_lossy(&redacted_out.stdout);
    assert_no_forbidden_claims(&human, "redacted human");

    // 1. The summary counts the same rows as the default view.
    assert!(
        human.contains("also couldn't be fully checked") && human.contains("(exit 2)"),
        "missing summary line:\n{human}"
    );

    // 2. Flag external/detached worktrees, confirmed missing fetch refspec, dirty and detached
    //    work, branch association, and a single shared stash.
    assert!(
        human.starts_with("Straytree · 1 repo, 3 worktrees\n"),
        "{human}"
    );
    let main = common::row(&human, &format!("store-01/{clean_id}"));
    for fact in [
        "· br-01 · ",
        "repo: no fetch refspec configured (remote comparison unknown)",
        "repo: 1 stash, shared by every worktree",
        "no upstream set",
    ] {
        assert!(main.contains(fact), "missing `{fact}`:\n{human}");
    }
    let ext = common::row(&human, &format!("store-01/{ext_id}"));
    for fact in [
        "· detached · ",
        "1 commit not on any remote",
        "outside scan root",
    ] {
        assert!(ext.contains(fact), "missing `{fact}`:\n{human}");
    }
    let sib = common::row(&human, &format!("store-01/{sib_id}"));
    assert!(
        sib.contains("· detached · 1 untracked file"),
        "missing detached marker or dirty breakdown:\n{human}"
    );
    assert!(
        human.contains("may already be squash-merged or rebased"),
        "{human}"
    );

    // 4. No commands without paths, and explain local ID mapping.
    assert!(!human.contains("git -C"), "{human}");
    assert!(
        human.contains(
            "IDs (store-NN, wt-NN, br-NN) are positional for this scan and renumber if repos change. Map locally: straytree --json <same paths>"
        ),
        "missing redacted ID mapping guidance:\n{human}"
    );

    // The command it names maps the same positional IDs to real local paths and branches.
    let mapping = run_cli(&["--json", ws_s]);
    let mapping: Value = serde_json::from_slice(&mapping.stdout).unwrap();
    let path_of = |id: &str| {
        let worktrees = mapping["stores"][0]["worktrees"].as_array().unwrap();
        let wt = worktrees.iter().find(|w| w["worktree_id"] == id).unwrap();
        wt["path"].as_str().unwrap().to_owned()
    };
    for (id, folder) in [
        (ext_id, &external),
        (clean_id, &ws.join("fictional-SECRET_REPO_77")),
        (sib_id, &sibling),
    ] {
        assert_eq!(
            path_of(id),
            fs::canonicalize(folder).unwrap().to_str().unwrap()
        );
    }
    let branch = &mapping["stores"][0]["branches"][0];
    assert_eq!(branch["branch_id"], "br-01");
    assert_eq!(branch["label"], "main");
    assert_eq!(branch["worktree_id"], clean_id);

    // Unredacted rerun maps the exact same positional IDs to real local paths and branch labels.
    let unredacted = String::from_utf8_lossy(&unredacted_out.stdout);
    assert_no_forbidden_claims(&unredacted, "unredacted human");
    assert!(
        !unredacted.contains("Map locally:"),
        "unredacted output should not include redacted guidance:\n{unredacted}"
    );
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ext_canon = fs::canonicalize(&external).unwrap();
    assert!(
        unredacted.starts_with(&format!("Straytree · {} · ", ws_canon.display())),
        "unredacted report missing scan root:\n{unredacted}"
    );
    // Real paths and branch names, and no positional IDs.
    let main = common::row(&unredacted, "fictional-SECRET_REPO_77");
    assert!(
        main.starts_with("fictional-SECRET_REPO_77 · main · "),
        "{unredacted}"
    );
    let ext = common::row(&unredacted, &ext_canon.display().to_string());
    assert!(
        ext.contains(&format!(
            "git -C {} log --oneline HEAD --not --remotes --",
            ext_canon.display()
        )),
        "{unredacted}"
    );
    let sib = common::row(&unredacted, "sibling-wt-77");
    assert!(
        sib.contains("sibling-wt-77 --no-optional-locks status --short --untracked-files=normal"),
        "{unredacted}"
    );
    assert!(main.contains(" stash list"), "{unredacted}");
    assert!(
        main.contains(r"config --get-regexp '^remote\..*\.fetch$'"),
        "{unredacted}"
    );
    for id in ["store-0", "wt-0", "br-0"] {
        assert!(!unredacted.contains(id), "`{id}`:\n{unredacted}");
    }

    // The order of the flags does not matter.
    assert_eq!(redacted_out.stdout, redacted_verbose_out.stdout);
}

#[test]
fn skipped_worktrees_are_distinguished_from_inspected_clean_worktrees() {
    // A. Bare hub + 1 clean linked worktree + 1 stale removed worktree.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let origin = root.join("remotes").join("bare-hub.git");
    let ws = root.join("workspace");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&ws).unwrap();
    git_setup(&origin, &["init", "--bare", "-b", "main"]);

    let seed = root.join("seed");
    git_setup(root, &["clone", origin.to_str().unwrap(), "seed"]);
    fs::write(seed.join("README.md"), "# bare hub\n").unwrap();
    git_setup(&seed, &["add", "README.md"]);
    git_setup(&seed, &["commit", "-m", "init"]);
    git_setup(&seed, &["push", "-u", "origin", "main"]);

    let bare_hub = ws.join("01-hub.git");
    git_setup(
        &ws,
        &["clone", "--bare", origin.to_str().unwrap(), "01-hub.git"],
    );
    let clean_wt = ws.join("02-hub-clean");
    let stale_wt = ws.join("03-hub-stale");
    git_setup(
        &bare_hub,
        &["worktree", "add", clean_wt.to_str().unwrap(), "main"],
    );
    git_setup(
        &bare_hub,
        &[
            "worktree",
            "add",
            "-b",
            "feat/removed",
            stale_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::remove_dir_all(&stale_wt).unwrap();

    let out = run_cli(&["--redact", "--color=never", ws.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_no_forbidden_claims(&text, "bare-hub human");

    // Worktrees sorted by path: 01-hub.git (wt-01, bare), 02-hub-clean (wt-02, clean), 03-hub-stale (wt-03, stale).
    assert!(
        text.contains("store-01/wt-01") && text.contains("bare repo"),
        "bare entry must be marked bare in short default:\n{text}"
    );
    assert!(
        text.contains("store-01/wt-02")
            && text.contains("1 commit not on any remote, no upstream set (br-02)"),
        "linked worktree must appear with its checked-out branch findings:\n{text}"
    );
    assert!(
        text.contains("store-01/wt-03")
            && text.contains("worktree folder missing (stale registration)"),
        "stale worktree must appear with plain phrase in short default:\n{text}"
    );

    let out_v = run_cli(&[
        "--redact",
        "--verbose",
        "--color=never",
        ws.to_str().unwrap(),
    ]);
    assert_eq!(out_v.status.code(), Some(2));
    let text_v = String::from_utf8_lossy(&out_v.stdout);
    assert!(common::row(&text_v, "store-01/wt-01").starts_with("store-01/wt-01 · bare repo · "));
    assert!(
        common::row(&text_v, "store-01/wt-02").contains("1 commit not on any remote"),
        "{text_v}"
    );
    assert!(
        common::row(&text_v, "store-01/wt-03")
            .contains("worktree folder missing (stale registration)"),
        "{text_v}"
    );

    // B. Pure bare store with a stash and zero active checkouts -> bare-safe stash hint.
    let tmp_bare = TempDir::new().unwrap();
    let root_b = tmp_bare.path();
    let ws_b = root_b.join("workspace");
    fs::create_dir_all(&ws_b).unwrap();
    let (origin_b, src) = init_origin_and_clone(root_b, "src");
    fs::remove_dir_all(&src).unwrap();
    let bare_only = ws_b.join("pure-bare.git");
    git_setup(
        &ws_b,
        &[
            "clone",
            "--bare",
            origin_b.to_str().unwrap(),
            "pure-bare.git",
        ],
    );
    git_setup(
        &bare_only,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git_setup(&bare_only, &["fetch", "origin"]);
    git_setup(
        &bare_only,
        &["branch", "--set-upstream-to=origin/main", "main"],
    );
    let tmp_wt = root_b.join("tmp-wt-for-stash");
    git_setup(
        &bare_only,
        &["worktree", "add", tmp_wt.to_str().unwrap(), "main"],
    );
    fs::write(tmp_wt.join("README.md"), "stash in bare\n").unwrap();
    git_setup(&tmp_wt, &["stash", "push", "-m", "bare stash"]);
    git_setup(
        &bare_only,
        &["worktree", "remove", tmp_wt.to_str().unwrap()],
    );

    let bare_out = run_cli(&["--verbose", "--color=never", ws_b.to_str().unwrap()]);
    assert_eq!(bare_out.status.code(), Some(1));
    let bare_text = String::from_utf8_lossy(&bare_out.stdout);
    assert_no_forbidden_claims(&bare_text, "pure-bare human");
    let hub = common::row(&bare_text, "pure-bare.git");
    assert!(
        hub.starts_with("pure-bare.git · bare repo · repo: 1 stash"),
        "{bare_text}"
    );
    assert!(
        hub.contains("pure-bare.git rev-list --walk-reflogs --count refs/stash"),
        "pure bare stash command must be bare-safe:\n{bare_text}"
    );
    assert!(!hub.contains(" stash list"), "{bare_text}");

    // C. Repo with configured Git filter skips status conservatively and never reports clean.
    let tmp_flt = TempDir::new().unwrap();
    let root_f = tmp_flt.path();
    let (_, filtered) = init_origin_and_clone(root_f, "filtered-repo");
    let canary = root_f.join("FILTER_CANARY");
    fs::write(filtered.join(".gitattributes"), "*.md filter=fixture\n").unwrap();
    git_setup(
        &filtered,
        &[
            "config",
            "filter.fixture.clean",
            &format!("sh -c 'touch \"{}\" && cat'", canary.display()),
        ],
    );

    let flt_out = run_cli(&[
        "--verbose",
        "--redact",
        "--color=never",
        root_f.join("workspace").to_str().unwrap(),
    ]);
    assert_eq!(flt_out.status.code(), Some(2));
    assert!(!canary.exists(), "configured filter executed");
    let flt_text = String::from_utf8_lossy(&flt_out.stdout);
    assert_no_forbidden_claims(&flt_text, "filtered human");
    assert!(
        common::row(&flt_text, "store-01/wt-01")
            .contains("files not checked (Git filter configured)"),
        "filter-skipped checkout must report why status was skipped:\n{flt_text}"
    );
    assert!(
        !flt_text.contains("nothing found ·"),
        "filter-skipped checkout must never be reported as having nothing:\n{flt_text}"
    );
}

#[test]
fn clean_ok_stores_are_discoverable_with_cached_ref_caveats_and_bare_distinction() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();

    // 1. Standard clean repo
    init_origin_and_clone(root, "01-standard-clean");

    // 2. Detached clean repo (on pushed commit)
    let (origin2, r2) = init_origin_and_clone(root, "02-detached-clean");
    git_setup(&r2, &["checkout", "--detach", "HEAD"]);

    // 3. Pure bare clean repo with fetch refspec configured and fetched
    let bare3 = ws.join("03-bare-clean.git");
    git_setup(
        &ws,
        &[
            "clone",
            "--bare",
            origin2.to_str().unwrap(),
            "03-bare-clean.git",
        ],
    );
    git_setup(
        &bare3,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git_setup(&bare3, &["fetch", "origin"]);
    git_setup(&bare3, &["branch", "--set-upstream-to=origin/main", "main"]);

    let out = run_cli(&["--redact", "--color=never", ws.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_no_forbidden_claims(&text, "all-ok human");

    assert!(text.contains("Straytree · 3 repos, 3 worktrees"));
    assert!(text.contains("Nothing found (3)"));
    assert!(
        text.contains("store-01/wt-01"),
        "standard clean store missing:\n{text}"
    );
    assert!(
        text.contains("store-02/wt-01") && text.contains("detached"),
        "detached clean store must show detached tag:\n{text}"
    );
    assert!(
        text.contains("store-03/wt-01") && text.contains("bare repo"),
        "bare ok store must distinguish bare entry:\n{text}"
    );
    assert!(text.contains("0 need a look · 0 couldn't check · 3 nothing found (exit 0)"));
    assert!(text.contains(
        "IDs (store-NN, wt-NN, br-NN) are positional for this scan and renumber if repos change. Map locally: straytree --json <same paths>"
    ));

    let out_v = run_cli(&[
        "--redact",
        "--verbose",
        "--color=never",
        ws.to_str().unwrap(),
    ]);
    assert_eq!(out_v.status.code(), Some(0));
    let text_v = String::from_utf8_lossy(&out_v.stdout);
    assert!(text_v.starts_with("Straytree · 3 repos, 3 worktrees\n"));
    for (label, start) in [
        ("store-01/wt-01", "store-01/wt-01 · br-01 · nothing found"),
        (
            "store-02/wt-01",
            "store-02/wt-01 · detached · nothing found · detached HEAD on a remote commit",
        ),
        (
            "store-03/wt-01",
            "store-03/wt-01 · bare repo · no files to check",
        ),
    ] {
        assert!(common::row(&text_v, label).starts_with(start), "{text_v}");
    }
    assert!(text_v.contains("0 need a look · 0 couldn't check · 3 nothing found (exit 0)"));
}

#[test]
fn multi_store_and_unscoped_error_summary_counts_and_squash_caveat() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();

    // 1. OK store
    init_origin_and_clone(root, "01-ok");

    // 2. Review store: 2-commit squash-merged branch (2 review findings: branch_missing_upstream + branch_outside_cached_refs)
    let (_, r2) = init_origin_and_clone(root, "02-review-squash");
    git_setup(&r2, &["checkout", "-b", "feat/squash-me"]);
    fs::write(r2.join("a.txt"), "a\n").unwrap();
    git_setup(&r2, &["add", "a.txt"]);
    git_setup(&r2, &["commit", "-m", "part 1"]);
    fs::write(r2.join("b.txt"), "b\n").unwrap();
    git_setup(&r2, &["add", "b.txt"]);
    git_setup(&r2, &["commit", "-m", "part 2"]);
    git_setup(&r2, &["checkout", "main"]);
    git_setup(&r2, &["merge", "--squash", "feat/squash-me"]);
    git_setup(&r2, &["commit", "-m", "squashed"]);
    git_setup(&r2, &["push", "origin", "main"]);

    // 3. Unknown store with 2 review findings (unborn_branch + dirty_worktree) and 1 unknown (missing_remote)
    let r3 = ws.join("03-unknown-unborn");
    fs::create_dir_all(&r3).unwrap();
    git_setup(&r3, &["init", "-b", "main"]);
    fs::write(r3.join("untracked.txt"), "wip\n").unwrap();

    // 4. Unscoped locked directory (1 unknown unscoped finding)
    let locked = ws.join("04-locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    let out = run_cli(&[
        "--verbose",
        "--redact",
        "--color=never",
        ws.to_str().unwrap(),
    ]);
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));

    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_no_forbidden_claims(&text, "multi-store human");

    assert!(
        common::row(&text, "br-01").contains("2 commits not on any remote, no upstream set"),
        "squash-merged branch must identify its commits:\n{text}"
    );
    assert!(
        text.contains("unpushed commits may already be squash-merged or rebased"),
        "{text}"
    );
    assert!(
        text.contains("\nScan\n  could not read directory or file (permission or I/O error)\n"),
        "unscoped failure must be listed:\n{text}"
    );
    // Three worktrees; the branch and the unreadable folder are not worktrees.
    assert!(
        text.contains("which count worktrees: 2 entries for a branch, repository or scan.")
            && text
                .contains("1 worktree counted as needing a look also couldn't be fully checked.")
            && text.contains("1 needs a look · 0 couldn't check · 2 nothing found (exit 2)"),
        "summary mismatch:\n{text}"
    );
}

#[test]
fn missing_fetch_refspec_is_distinguished_from_failed_or_unavailable_config_check() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();

    // Confirmed missing fetch refspec (remote exists, remote.origin.fetch unset) + dirty file.
    let (_, repo) = init_origin_and_clone(root, "fetch-check-repo");
    fs::write(repo.join("wip.txt"), "unfinished\n").unwrap();
    git_setup(&repo, &["config", "--unset-all", "remote.origin.fetch"]);

    let ws_s = ws.to_str().unwrap();
    let before = snapshot_hashes(root);

    let missing_human = run_cli(&["--verbose", "--redact", "--color=never", ws_s]);
    let missing_json = run_cli(&["--json", "--redact", ws_s]);
    assert_eq!(missing_human.status.code(), Some(2));
    assert_eq!(missing_json.status.code(), Some(2));

    let v_missing: Value = serde_json::from_slice(&missing_json.stdout).unwrap();
    assert_schema_0_3_no_internal_metadata(&v_missing);
    let st_findings = v_missing["stores"][0]["findings"].as_array().unwrap();
    assert!(st_findings.iter().any(|f| {
        f["code"] == "missing_fetch_refspec"
            && f["severity"] == "unknown"
            && f["certainty"] == "unavailable"
    }));

    let h_missing = String::from_utf8_lossy(&missing_human.stdout);
    assert_no_forbidden_claims(&h_missing, "confirmed missing fetch refspec");
    assert!(
        h_missing.contains("repo: no fetch refspec configured (remote comparison unknown)"),
        "expected confirmed missing fetch refspec text:\n{h_missing}"
    );
    assert!(
        !h_missing.contains("could not read fetch refspec"),
        "confirmed missing refspec must not look like a failed check:\n{h_missing}"
    );

    // Now restore the fetch refspec, and inject a failing `git config` check (exit 128).
    git_setup(
        &repo,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    let fail_bin = root.join("mock-git-config-fail");
    create_git_fault_shim(
        &fail_bin,
        "config",
        Some("remote."),
        "echo 'SECRET_CONFIG_ERR simulated config failure' >&2\nexit 128",
    );

    let failed_human = run_cli_with_path(
        &["--verbose", "--redact", "--color=never", ws_s],
        Some(&fail_bin),
    );
    let failed_json = run_cli_with_path(&["--json", "--redact", ws_s], Some(&fail_bin));
    assert_eq!(failed_human.status.code(), Some(2));
    assert_eq!(failed_json.status.code(), Some(2));

    let v_failed: Value = serde_json::from_slice(&failed_json.stdout).unwrap();
    assert_schema_0_3_no_internal_metadata(&v_failed);
    let st_failed_findings = v_failed["stores"][0]["findings"].as_array().unwrap();
    assert!(
        st_failed_findings.iter().any(|f| {
            f["code"] == "git_command_failed"
                && f["severity"] == "unknown"
                && f["certainty"] == "unavailable"
        }),
        "failed config check must emit git_command_failed: {v_failed}"
    );
    assert!(
        !st_failed_findings
            .iter()
            .any(|f| f["code"] == "missing_fetch_refspec"),
        "failed config check must never be misclassified as missing_fetch_refspec: {v_failed}"
    );
    // Confirmed dirty finding must be retained when fetch refspec check fails.
    assert!(
        v_failed["stores"][0]["worktrees"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "dirty_worktree" && f["count"] == 1)
    );

    let h_failed = String::from_utf8_lossy(&failed_human.stdout);
    assert_no_forbidden_claims(&h_failed, "failed fetch refspec check");
    assert!(
        !h_failed.contains("SECRET_CONFIG_ERR"),
        "redacted output leaked stderr"
    );
    assert!(
        common::row(&h_failed, "store-01/wt-01")
            .contains("repo: could not read fetch refspec (remote comparison unknown)"),
        "expected failed/unavailable fetch refspec check text:\n{h_failed}"
    );
    assert!(
        !h_failed.contains("no fetch refspec configured"),
        "failed check must not report missing_fetch_refspec:\n{h_failed}"
    );

    // Also verify malformed fetch refspec output yields the same failed/unavailable distinction.
    let malformed_bin = root.join("mock-git-config-malformed");
    create_git_fault_shim(
        &malformed_bin,
        "config",
        Some("remote."),
        "printf 'bad value with spaces\\n'\nexit 0",
    );
    let mal_human = run_cli_with_path(
        &["--verbose", "--redact", "--color=never", ws_s],
        Some(&malformed_bin),
    );
    assert_eq!(mal_human.status.code(), Some(2));
    let h_mal = String::from_utf8_lossy(&mal_human.stdout);
    assert!(
        common::row(&h_mal, "store-01/wt-01")
            .contains("repo: could not read fetch refspec (remote comparison unknown)"),
        "malformed fetch refspec output should report check failed/unavailable:\n{h_mal}"
    );

    // Restore original unset state for snapshot verification? No — we modified repo config intentionally
    // between the two sub-cases, so verify read-only invariant on the second state directly.
    let before_second = snapshot_hashes(root);
    let _ = run_cli_with_path(&["--redact", "--color=never", ws_s], Some(&fail_bin));
    assert_eq!(
        before_second,
        snapshot_hashes(root),
        "zero-write invariant violated"
    );
    let _ = before;
}

#[test]
fn dirty_breakdown_handles_overlap_renames_conflicts_ignored_and_untracked_dirs_honestly() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();

    // Repo A: staged, unstaged, overlap (MM), rename (R ), rename+edit (RM), untracked file,
    // untracked directory with multiple files inside, and ignored entries (.env.local, node_modules/, misc.log).
    let (_, r1) = init_origin_and_clone(root, "01-dirty-breakdown");
    fs::write(
        r1.join(".gitignore"),
        ".env.local\nnode_modules/\nmisc.log\n",
    )
    .unwrap();
    fs::write(r1.join("staged.txt"), "base\n").unwrap();
    fs::write(r1.join("unstaged.txt"), "base\n").unwrap();
    fs::write(r1.join("overlap.txt"), "base\n").unwrap();
    fs::write(r1.join("rename-a.txt"), "rename a unique content 12345\n").unwrap();
    fs::write(r1.join("rename-b.txt"), "rename b unique content 67890\n").unwrap();
    git_setup(&r1, &["add", "."]);
    git_setup(&r1, &["commit", "-m", "seed tracked files"]);
    git_setup(&r1, &["push", "origin", "main"]);

    // 1. Staged only (M )
    fs::write(r1.join("staged.txt"), "staged change\n").unwrap();
    git_setup(&r1, &["add", "staged.txt"]);
    // 2. Unstaged only ( M)
    fs::write(r1.join("unstaged.txt"), "unstaged change\n").unwrap();
    // 3. Both staged and unstaged (MM)
    fs::write(r1.join("overlap.txt"), "staged v1\n").unwrap();
    git_setup(&r1, &["add", "overlap.txt"]);
    fs::write(r1.join("overlap.txt"), "unstaged v2\n").unwrap();
    // 4. Staged rename (R ) — counts as 1 unique path, 1 tracked, 1 staged
    git_setup(&r1, &["mv", "rename-a.txt", "renamed-a.txt"]);
    // 5. Staged rename + unstaged modification (RM) — counts as 1 unique path, 1 tracked, 1 staged, 1 unstaged, 1 in both
    git_setup(&r1, &["mv", "rename-b.txt", "renamed-b.txt"]);
    fs::write(
        r1.join("renamed-b.txt"),
        "rename b unique content 67890\nextra unstaged edit\n",
    )
    .unwrap();
    // 6. Untracked file
    fs::write(r1.join("loose.txt"), "untracked file\n").unwrap();
    // 7. Untracked directory containing multiple files (collapsed by --untracked-files=normal)
    let untracked_dir = r1.join("scratch-dir");
    fs::create_dir_all(&untracked_dir).unwrap();
    fs::write(untracked_dir.join("one.txt"), "1\n").unwrap();
    fs::write(untracked_dir.join("two.txt"), "2\n").unwrap();
    fs::write(untracked_dir.join("three.txt"), "3\n").unwrap();
    // Ignored entries (MUST NOT count toward dirty total or breakdown)
    fs::write(r1.join(".env.local"), "API_KEY=SHOULD_NOT_LEAK\n").unwrap();
    fs::create_dir_all(r1.join("node_modules").join("pkg")).unwrap();
    fs::write(r1.join("node_modules").join("pkg").join("a.js"), "x\n").unwrap();
    fs::write(r1.join("misc.log"), "ignored log\n").unwrap();

    // Repo B: Real unmerged conflict (UU) — counted in tracked + unmerged conflict, NOT staged/unstaged.
    let (_, r2) = init_origin_and_clone(root, "02-merge-conflict");
    git_setup(&r2, &["checkout", "-b", "side"]);
    fs::write(r2.join("README.md"), "side change\n").unwrap();
    git_setup(&r2, &["commit", "-am", "side commit"]);
    git_setup(&r2, &["push", "-u", "origin", "side"]);
    git_setup(&r2, &["checkout", "main"]);
    fs::write(r2.join("README.md"), "main conflicting change\n").unwrap();
    git_setup(&r2, &["commit", "-am", "main commit"]);
    git_setup(&r2, &["push", "origin", "main"]);
    // Trigger conflict (expect non-zero exit from git merge)
    let merge_out = Command::new("git")
        .current_dir(&r2)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(["merge", "side"])
        .env("GIT_AUTHOR_NAME", "Human Report Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Human Report Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("git merge");
    assert!(
        !merge_out.status.success(),
        "expected merge conflict in 02-merge-conflict"
    );

    let ws_s = ws.to_str().unwrap();
    let before = snapshot_hashes(root);
    let json_out = run_cli(&["--json", "--redact", ws_s]);
    let human_out = run_cli(&["--verbose", "--redact", "--color=never", ws_s]);
    let after = snapshot_hashes(root);

    assert_eq!(before, after, "zero-write SHA-256 invariant violated");
    assert_eq!(json_out.status.code(), Some(1));
    assert_eq!(human_out.status.code(), Some(1));

    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_schema_0_3_no_internal_metadata(&v);

    // Store 1 JSON unique total = 7 (5 tracked + 2 untracked; ignored excluded).
    let st1_wt = &v["stores"][0]["worktrees"][0];
    let st1_dirty = st1_wt["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "dirty_worktree")
        .unwrap();
    assert_eq!(st1_dirty["count"], 7);
    assert!(
        st1_wt["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "ignored_possible_local_config" && f["count"] == 1)
    );
    assert!(
        st1_wt["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "ignored_unclassified_present" && f["count"] == 1)
    );

    // Store 2 JSON unique total = 1 (the conflicted README.md).
    let st2_dirty = v["stores"][1]["worktrees"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "dirty_worktree")
        .unwrap();
    assert_eq!(st2_dirty["count"], 1);

    let human = String::from_utf8_lossy(&human_out.stdout);
    assert_no_forbidden_claims(&human, "dirty breakdown human");
    assert!(!human.contains("SHOULD_NOT_LEAK"));

    // Repo A: 7 unique paths = 2 staged only, 1 unstaged only, 2 both, 2 untracked (1 dir).
    assert!(
        common::row(&human, "store-01/wt-01")
            .contains("7 changed files (2 staged, 1 unstaged, 2 staged and unstaged, 2 untracked"),
        "unexpected dirty breakdown for repo A:\n{human}"
    );
    // Repo B: 1 unmerged conflict, neither staged nor unstaged.
    assert!(
        common::row(&human, "store-02/wt-01").contains("1 changed file (1 merge conflict)"),
        "unexpected conflict breakdown for repo B:\n{human}"
    );
}

#[test]
fn branch_findings_use_deterministic_redacted_ids_safe_local_labels_and_single_shared_stash() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    fs::create_dir_all(&ws).unwrap();

    let (_, main_wt) = init_origin_and_clone(root, "branch-assoc-repo");

    // Branch 1 (br-01): agent/secret-alpha — missing upstream + 1 commit outside cached remotes (not checked out).
    git_setup(&main_wt, &["checkout", "-b", "agent/secret-alpha"]);
    fs::write(main_wt.join("alpha.txt"), "alpha\n").unwrap();
    git_setup(&main_wt, &["add", "alpha.txt"]);
    git_setup(&main_wt, &["commit", "-m", "alpha commit"]);
    git_setup(&main_wt, &["checkout", "main"]);

    // Branch 2 (br-02): feat/secret-beta — checked out in linked worktree, missing upstream + 2 commits outside cached remotes.
    let linked_wt = ws.join("branch-assoc-beta-wt");
    git_setup(
        &main_wt,
        &[
            "worktree",
            "add",
            "-b",
            "feat/secret-beta",
            linked_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(linked_wt.join("beta1.txt"), "b1\n").unwrap();
    git_setup(&linked_wt, &["add", "beta1.txt"]);
    git_setup(&linked_wt, &["commit", "-m", "beta 1"]);
    fs::write(linked_wt.join("beta2.txt"), "b2\n").unwrap();
    git_setup(&linked_wt, &["add", "beta2.txt"]);
    git_setup(&linked_wt, &["commit", "-m", "beta 2"]);

    // Linked detached worktree (wt-03 or sorted) with 1 detached commit outside cached remotes.
    let detached_wt = ws.join("branch-assoc-detached-wt");
    git_setup(
        &main_wt,
        &[
            "worktree",
            "add",
            "--detach",
            detached_wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(detached_wt.join("det.txt"), "detached\n").unwrap();
    git_setup(&detached_wt, &["add", "det.txt"]);
    git_setup(&detached_wt, &["commit", "-m", "detached commit"]);

    // Single shared stash across all 3 worktrees.
    fs::write(main_wt.join("README.md"), "stash change\n").unwrap();
    git_setup(&main_wt, &["stash", "push", "-m", "SECRET_STASH_SHARED"]);

    let ws_s = ws.to_str().unwrap();
    let before = snapshot_hashes(root);

    let red_j1 = run_cli(&["--verbose", "--redact", "--jobs=1", "--color=never", ws_s]);
    let red_j8 = run_cli(&["--verbose", "--redact", "--jobs=8", "--color=never", ws_s]);
    let json_j1 = run_cli(&["--json", "--redact", "--jobs=1", ws_s]);
    let json_j8 = run_cli(&["--json", "--redact", "--jobs=8", ws_s]);
    let local_out = run_cli(&["--verbose", "--color=never", ws_s]);

    let after = snapshot_hashes(root);
    assert_eq!(before, after, "zero-write SHA-256 invariant violated");

    assert_eq!(red_j1.status.code(), Some(1));
    assert_eq!(red_j8.status.code(), Some(1));
    assert_eq!(
        red_j1.stdout, red_j8.stdout,
        "redacted human output must be deterministic across --jobs"
    );
    assert_eq!(
        json_j1.stdout, json_j8.stdout,
        "redacted JSON output must be deterministic across --jobs"
    );

    let v: Value = serde_json::from_slice(&json_j1.stdout).unwrap();
    assert_schema_0_3_no_internal_metadata(&v);
    assert_eq!(v["stores"][0]["stashes"], 1);
    let stash_count = v["stores"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "shared_stash_present")
        .count();
    assert_eq!(
        stash_count, 1,
        "shared stash must be counted once per store"
    );

    let beta_wt_id = {
        let local_json = run_cli(&["--json", ws_s]);
        let lv: Value = serde_json::from_slice(&local_json.stdout).unwrap();
        let beta_canon = fs::canonicalize(&linked_wt).unwrap();
        lv["stores"][0]["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"].as_str() == Some(beta_canon.to_str().unwrap()))
            .unwrap()["worktree_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let red_text = String::from_utf8_lossy(&red_j1.stdout);
    assert_no_forbidden_claims(&red_text, "branch assoc redacted");
    for secret in [
        "agent/secret-alpha",
        "feat/secret-beta",
        "SECRET_STASH_SHARED",
        "branch-assoc-repo",
    ] {
        assert!(
            !red_text.contains(secret),
            "redacted output leaked `{secret}`:\n{red_text}"
        );
    }

    // Deterministic per-store opaque branch IDs (sorted: agent/secret-alpha -> br-01, feat/secret-beta -> br-02, main -> br-03).
    let alpha = common::row(&red_text, "br-01");
    assert!(
        alpha.starts_with("br-01 · 1 commit not on any remote, no upstream set"),
        "missing redacted br-01 finding:\n{red_text}"
    );
    let beta = common::row(&red_text, &format!("store-01/{beta_wt_id}"));
    assert!(
        beta.contains("· br-02 · 2 commits not on any remote, no upstream set"),
        "missing redacted br-02 finding:\n{red_text}"
    );
    assert!(
        red_text
            .lines()
            .any(|l| l.contains("  detached  1 commit not on any remote")),
        "missing detached commit:\n{red_text}"
    );
    assert_eq!(
        red_text.matches("1 stash").count(),
        1,
        "shared stash must appear once per store:\n{red_text}"
    );

    // Local (unredacted) output names the same rows by branch.
    let local_text = String::from_utf8_lossy(&local_out.stdout);
    assert_no_forbidden_claims(&local_text, "branch assoc local");
    let alpha = common::row(&local_text, "agent/secret-alpha");
    assert!(
        alpha.contains("1 commit not on any remote, no upstream set")
            && alpha.contains("log --oneline refs/heads/agent/secret-alpha --not --remotes"),
        "{local_text}"
    );
    let beta = common::row(&local_text, "branch-assoc-beta-wt");
    assert!(
        beta.starts_with(
            "branch-assoc-beta-wt · feat/secret-beta · 2 commits not on any remote, no upstream set"
        ),
        "{local_text}"
    );

    // Also verify rev-list failure on one branch associates the unknown finding with that branch.
    let fail_rev = root.join("mock-git-revlist-fail");
    create_git_fault_shim(
        &fail_rev,
        "rev-list",
        Some("agent/secret-alpha"),
        "exit 128",
    );
    let rev_fail_out = run_cli_with_path(
        &["--verbose", "--redact", "--color=never", ws_s],
        Some(&fail_rev),
    );
    assert_eq!(rev_fail_out.status.code(), Some(2));
    let rev_fail_text = String::from_utf8_lossy(&rev_fail_out.stdout);
    assert!(
        common::row(&rev_fail_text, "br-01")
            .contains("could not check branch commits against remotes"),
        "branch rev-list failure should be associated with br-01:\n{rev_fail_text}"
    );
    assert!(
        common::row(&rev_fail_text, &format!("store-01/{beta_wt_id}"))
            .contains("2 commits not on any remote"),
        "other branch confirmed findings must be retained on rev-list failure:\n{rev_fail_text}"
    );
}
