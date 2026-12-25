//! Damaged or unreadable linked worktree records under `<common_dir>/worktrees/` must never
//! silently drop unpushed commits: Straytree reports a failed check and exits 2 while keeping
//! confirmed findings, avoiding false alarms, and respecting redaction.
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

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
        .expect("git spawn");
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
    let out = Command::new(env!("CARGO_BIN_EXE_straytree"))
        .arg("--color=never")
        .args(extra_args)
        .arg(ws)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("spawn straytree");
    CliRun {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

fn run_json(ws: &Path, extra_args: &[&str]) -> (i32, Value) {
    let mut args = vec!["--json"];
    args.extend_from_slice(extra_args);
    let res = run_cli(ws, &args);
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
        "worktree prune",
        "worktree repair",
        "git gc",
        "worktree_record_check",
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

fn record_check_findings(findings: &[Value]) -> Vec<&Value> {
    findings
        .iter()
        .filter(|f| {
            f["code"] == "git_command_failed" && f["failure_context"] == "worktree_record_check"
        })
        .collect()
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

    fn add_detached_worktree(&self, path: &Path) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        git(
            &self.app,
            &["worktree", "add", "--detach", path.to_str().unwrap()],
        );
        fs::write(path.join("work.txt"), "unpushed\n").unwrap();
        git(path, &["add", "work.txt"]);
        git(path, &["commit", "-m", "unpushed detached commit"]);
        path.to_path_buf()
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
enum HeadDamage {
    Empty,
    Garbled,
    /// Git lists the half it can read, padded with zeros.
    HalfWritten,
    Missing,
    Unreadable,
}

impl HeadDamage {
    const ALL: [Self; 5] = [
        Self::Empty,
        Self::Garbled,
        Self::HalfWritten,
        Self::Missing,
        Self::Unreadable,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Garbled => "garbled",
            Self::HalfWritten => "half-written",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
        }
    }

    fn apply(self, head_path: &Path) -> Option<PermissionGuard> {
        match self {
            Self::Empty => {
                fs::write(head_path, "").unwrap();
                None
            }
            Self::Garbled => {
                fs::write(head_path, "not-a-valid-ref-or-oid\n").unwrap();
                None
            }
            Self::HalfWritten => {
                let head = fs::read_to_string(head_path).unwrap();
                fs::write(head_path, &head[..20]).unwrap();
                None
            }
            Self::Missing => {
                fs::remove_file(head_path).unwrap();
                None
            }
            Self::Unreadable => Some(PermissionGuard::set(head_path, 0o000, 0o644)),
        }
    }
}

#[derive(Clone, Copy)]
enum GitdirDamage {
    Empty,
    OnlyWhitespace,
    Missing,
    Unreadable,
}

impl GitdirDamage {
    const ALL: [Self; 4] = [
        Self::Empty,
        Self::OnlyWhitespace,
        Self::Missing,
        Self::Unreadable,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::OnlyWhitespace => "whitespace",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
        }
    }

    fn apply(self, gitdir_path: &Path) -> Option<PermissionGuard> {
        match self {
            Self::Empty => {
                fs::write(gitdir_path, "").unwrap();
                None
            }
            Self::OnlyWhitespace => {
                fs::write(gitdir_path, "   \t\n").unwrap();
                None
            }
            Self::Missing => {
                fs::remove_file(gitdir_path).unwrap();
                None
            }
            Self::Unreadable => Some(PermissionGuard::set(gitdir_path, 0o000, 0o644)),
        }
    }
}

#[test]
fn damaged_head_with_missing_folder_exits_2_and_keeps_stale_finding() {
    for damage in HeadDamage::ALL {
        let fx = Fixture::new();
        let wt = fx.add_detached_worktree(&fx.ws.join("wt1"));
        fs::remove_dir_all(&wt).unwrap();
        let head_path = fx.app.join(".git/worktrees/wt1/HEAD");
        let _guard = damage.apply(&head_path);
        if matches!(damage, HeadDamage::Unreadable) && fs::File::open(&head_path).is_ok() {
            continue;
        }

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "HEAD {}: {json}", damage.label());
        assert_eq!(json["collectors"]["git"], "incomplete");

        let store = &json["stores"][0];
        let wts = store["worktrees"].as_array().unwrap();
        let wt_entry = wts.iter().find(|w| w["path"].as_str() == wt.to_str());
        if let Some(entry) = wt_entry {
            assert_eq!(entry["stale"], true, "HEAD {}: {entry}", damage.label());
            assert!(
                entry.get("head").is_none(),
                "damaged HEAD must not report unborn or detached: {entry}"
            );
            let findings = entry["findings"].as_array().unwrap();
            assert!(
                findings
                    .iter()
                    .any(|f| f["code"] == "stale_worktree_registration"),
                "HEAD {} must retain stale finding: {entry}",
                damage.label()
            );
            let rec = record_check_findings(findings);
            assert_eq!(rec.len(), 1, "HEAD {}: {entry}", damage.label());
            assert_eq!(rec[0]["severity"], "unknown");
            assert_eq!(rec[0]["certainty"], "unavailable");
            assert_eq!(rec[0]["worktree_record"], head_path.to_str().unwrap());
            assert!(
                record_check_findings(store["findings"].as_array().unwrap()).is_empty(),
                "HEAD {} should not duplicate on store: {store}",
                damage.label()
            );
        } else {
            // If a Git version omits a worktree with missing/unreadable HEAD from
            // `git worktree list`, the disk check must still report it on the store.
            let rec = record_check_findings(store["findings"].as_array().unwrap());
            assert_eq!(rec.len(), 1, "HEAD {}: {store}", damage.label());
            assert_eq!(rec[0]["worktree_record"], head_path.to_str().unwrap());
        }

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2, "HEAD {}", damage.label());
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("app/.git/worktrees/wt1/HEAD"),
            "HEAD {} short missing record path:\n{}",
            damage.label(),
            short.stdout
        );
        assert!(
            short.stdout.contains("commit could not be read"),
            "HEAD {} short missing commit message:\n{}",
            damage.label(),
            short.stdout
        );
        if wt_entry.is_some() {
            assert!(
                short
                    .stdout
                    .contains("worktree folder missing (stale registration)"),
                "HEAD {} short missing stale phrase:\n{}",
                damage.label(),
                short.stdout
            );
        }

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2, "HEAD {}", damage.label());
        assert_safe_human_wording(&verbose.stdout);
        let verbose_flat = one_line(&verbose.stdout);
        assert!(
            verbose_flat.contains("app/.git/worktrees/wt1/HEAD"),
            "HEAD {} verbose missing record path:\n{}",
            damage.label(),
            verbose.stdout
        );
        assert!(
            verbose_flat.contains("commit could not be read"),
            "HEAD {} verbose missing commit message:\n{}",
            damage.label(),
            verbose.stdout
        );
    }
}

#[test]
fn damaged_head_with_present_folder_exits_2_and_reports_record() {
    for damage in HeadDamage::ALL {
        let fx = Fixture::new();
        let wt = fx.add_detached_worktree(&fx.ws.join("wt1"));
        let head_path = fx.app.join(".git/worktrees/wt1/HEAD");
        let _guard = damage.apply(&head_path);
        if matches!(damage, HeadDamage::Unreadable) && fs::File::open(&head_path).is_ok() {
            continue;
        }

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "present HEAD {}: {json}", damage.label());
        assert_eq!(json["collectors"]["git"], "incomplete");

        let store = &json["stores"][0];
        let wt_entry = store["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["path"].as_str() == wt.to_str());
        if let Some(entry) = wt_entry {
            assert!(
                entry.get("head").is_none(),
                "present HEAD {} must omit head instead of claiming unborn: {entry}",
                damage.label()
            );
            let rec = record_check_findings(entry["findings"].as_array().unwrap());
            assert_eq!(rec.len(), 1, "present HEAD {}: {entry}", damage.label());
            assert_eq!(rec[0]["worktree_record"], head_path.to_str().unwrap());
        } else {
            let rec = record_check_findings(store["findings"].as_array().unwrap());
            assert_eq!(rec.len(), 1, "present HEAD {}: {store}", damage.label());
            assert_eq!(rec[0]["worktree_record"], head_path.to_str().unwrap());
        }

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("app/.git/worktrees/wt1/HEAD"),
            "present HEAD {} short:\n{}",
            damage.label(),
            short.stdout
        );
        assert!(short.stdout.contains("commit could not be read"));

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        let verbose_flat = one_line(&verbose.stdout);
        assert!(
            verbose_flat.contains("app/.git/worktrees/wt1/HEAD"),
            "present HEAD {} verbose:\n{}",
            damage.label(),
            verbose.stdout
        );
        assert!(
            verbose_flat.contains("commit could not be read"),
            "present HEAD {} verbose:\n{}",
            damage.label(),
            verbose.stdout
        );
    }
}

#[test]
fn damaged_gitdir_reports_when_folder_missing_or_outside_and_stays_quiet_when_read_inside() {
    for damage in GitdirDamage::ALL {
        // 1. Folder missing -> failed check on the store, exit 2.
        {
            let fx = Fixture::new();
            let wt = fx.add_detached_worktree(&fx.ws.join("wt1"));
            fs::remove_dir_all(&wt).unwrap();
            let gitdir_path = fx.app.join(".git/worktrees/wt1/gitdir");
            let _guard = damage.apply(&gitdir_path);
            if matches!(damage, GitdirDamage::Unreadable) && fs::File::open(&gitdir_path).is_ok() {
                continue;
            }

            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "gitdir {} missing: {json}", damage.label());
            assert_eq!(json["collectors"]["git"], "incomplete");
            let store = &json["stores"][0];
            let rec = record_check_findings(store["findings"].as_array().unwrap());
            assert_eq!(rec.len(), 1, "gitdir {} missing: {store}", damage.label());
            assert_eq!(rec[0]["worktree_record"], gitdir_path.to_str().unwrap());

            let short = run_cli(&fx.ws, &[]);
            assert_eq!(short.code, 2);
            assert_safe_human_wording(&short.stdout);
            assert!(
                short.stdout.contains("app/.git/worktrees/wt1/gitdir"),
                "gitdir {} missing short:\n{}",
                damage.label(),
                short.stdout
            );
            assert!(short.stdout.contains("commit could not be read"));

            let verbose = run_cli(&fx.ws, &["--verbose"]);
            assert_eq!(verbose.code, 2);
            assert_safe_human_wording(&verbose.stdout);
            assert!(
                verbose.stdout.contains("app/.git/worktrees/wt1/gitdir"),
                "gitdir {} missing verbose:\n{}",
                damage.label(),
                verbose.stdout
            );
        }

        // 2. Folder present OUTSIDE the scanned folder -> failed check on the store, exit 2.
        {
            let fx = Fixture::new();
            let outside_wt = fx.add_detached_worktree(&fx.root.join("outside/wt1"));
            assert!(outside_wt.exists());
            let gitdir_path = fx.app.join(".git/worktrees/wt1/gitdir");
            let _guard = damage.apply(&gitdir_path);
            if matches!(damage, GitdirDamage::Unreadable) && fs::File::open(&gitdir_path).is_ok() {
                continue;
            }

            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 2, "gitdir {} outside: {json}", damage.label());
            assert_eq!(json["collectors"]["git"], "incomplete");
            let store = &json["stores"][0];
            let rec = record_check_findings(store["findings"].as_array().unwrap());
            assert_eq!(rec.len(), 1, "gitdir {} outside: {store}", damage.label());
            assert_eq!(rec[0]["worktree_record"], gitdir_path.to_str().unwrap());
        }

        // 3. Folder present INSIDE the scanned folder -> scan reads its commits from there,
        // so NO worktree_record_check failed check is added and the unpushed commit IS reported.
        {
            let fx = Fixture::new();
            let wt = fx.add_detached_worktree(&fx.ws.join("wt1"));
            let gitdir_path = fx.app.join(".git/worktrees/wt1/gitdir");
            let _guard = damage.apply(&gitdir_path);
            if matches!(damage, GitdirDamage::Unreadable) && fs::File::open(&gitdir_path).is_ok() {
                continue;
            }

            let (code, json) = run_json(&fx.ws, &[]);
            assert_eq!(code, 1, "gitdir {} inside: {json}", damage.label());
            assert_eq!(json["collectors"]["git"], "completed");
            let any_rec = all_findings(&json)
                .into_iter()
                .filter(|f| f["failure_context"] == "worktree_record_check")
                .count();
            assert_eq!(
                any_rec,
                0,
                "gitdir {} inside false alarm: {json}",
                damage.label()
            );

            let wt_entry = json["stores"][0]["worktrees"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["path"].as_str() == wt.to_str())
                .unwrap_or_else(|| {
                    panic!("wt1 missing for gitdir {} inside: {json}", damage.label())
                });
            assert!(
                wt_entry["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == "detached_tip_outside_cached_refs"
                        && f["commit_count"] == 1),
                "gitdir {} inside did not report unpushed commit: {wt_entry}",
                damage.label()
            );
        }
    }
}

#[test]
fn unreadable_worktrees_dir_exits_2_and_names_directory() {
    for mode in [0o000, 0o111] {
        let fx = Fixture::new();
        let wt = fx.add_detached_worktree(&fx.root.join("outside/wt1"));
        assert!(wt.exists());
        let wt_dir = fx.app.join(".git/worktrees");
        let _guard = PermissionGuard::set(&wt_dir, mode, 0o755);
        if fs::read_dir(&wt_dir).is_ok() {
            continue;
        }

        let (code, json) = run_json(&fx.ws, &[]);
        assert_eq!(code, 2, "mode {mode:o}: {json}");
        assert_eq!(json["collectors"]["git"], "incomplete");
        let store = &json["stores"][0];
        let rec = record_check_findings(store["findings"].as_array().unwrap());
        assert_eq!(rec.len(), 1, "mode {mode:o}: {store}");
        assert_eq!(rec[0]["worktree_record"], wt_dir.to_str().unwrap());

        let short = run_cli(&fx.ws, &[]);
        assert_eq!(short.code, 2);
        assert_safe_human_wording(&short.stdout);
        assert!(
            short.stdout.contains("app/.git/worktrees"),
            "mode {mode:o} short:\n{}",
            short.stdout
        );
        assert!(
            short.stdout.contains("commits could not be read"),
            "mode {mode:o} short:\n{}",
            short.stdout
        );

        let verbose = run_cli(&fx.ws, &["--verbose"]);
        assert_eq!(verbose.code, 2);
        assert_safe_human_wording(&verbose.stdout);
        let verbose_flat = one_line(&verbose.stdout);
        assert!(
            verbose_flat.contains("app/.git/worktrees"),
            "mode {mode:o} verbose:\n{}",
            verbose.stdout
        );
        assert!(
            verbose_flat.contains("commits could not be read"),
            "mode {mode:o} verbose:\n{}",
            verbose.stdout
        );
    }
}

#[test]
fn several_damaged_records_are_reported_deterministically_across_jobs() {
    let fx = Fixture::new();
    let wt_z = fx.add_detached_worktree(&fx.ws.join("z-empty-gitdir"));
    let wt_a = fx.add_detached_worktree(&fx.ws.join("a-missing-gitdir"));
    let wt_m = fx.add_detached_worktree(&fx.ws.join("m-empty-head"));
    fs::remove_dir_all(&wt_z).unwrap();
    fs::remove_dir_all(&wt_a).unwrap();
    fs::remove_dir_all(&wt_m).unwrap();
    fs::write(fx.app.join(".git/worktrees/z-empty-gitdir/gitdir"), "").unwrap();
    fs::remove_file(fx.app.join(".git/worktrees/a-missing-gitdir/gitdir")).unwrap();
    fs::write(fx.app.join(".git/worktrees/m-empty-head/HEAD"), "").unwrap();

    let (code1, json1) = run_json(&fx.ws, &["--jobs=1"]);
    let (code8, json8) = run_json(&fx.ws, &["--jobs=8"]);
    assert_eq!(code1, 2);
    assert_eq!(code8, 2);
    assert_eq!(json1, json8, "JSON output must not depend on --jobs");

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

    // Store-level damaged records appear in sorted record name order (`a-...` before `z-...`).
    let store_recs: Vec<&str> =
        record_check_findings(json1["stores"][0]["findings"].as_array().unwrap())
            .into_iter()
            .map(|f| f["worktree_record"].as_str().unwrap())
            .collect();
    assert_eq!(
        store_recs,
        vec![
            fx.app
                .join(".git/worktrees/a-missing-gitdir/gitdir")
                .to_str()
                .unwrap(),
            fx.app
                .join(".git/worktrees/z-empty-gitdir/gitdir")
                .to_str()
                .unwrap(),
        ]
    );

    // Worktree-level damaged HEAD is reported on `m-empty-head`.
    let m_entry = json1["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str() == wt_m.to_str())
        .unwrap();
    let m_recs = record_check_findings(m_entry["findings"].as_array().unwrap());
    assert_eq!(m_recs.len(), 1);
    assert_eq!(
        m_recs[0]["worktree_record"],
        fx.app
            .join(".git/worktrees/m-empty-head/HEAD")
            .to_str()
            .unwrap()
    );

    for out in [&short1.stdout, &verbose1.stdout] {
        assert!(
            out.contains("app/.git/worktrees/a-missing-gitdir/gitdir"),
            "{out}"
        );
        assert!(
            out.contains("app/.git/worktrees/z-empty-gitdir/gitdir"),
            "{out}"
        );
        assert!(
            out.contains("app/.git/worktrees/m-empty-head/HEAD"),
            "{out}"
        );
    }
}

#[test]
fn healthy_worktree_unpushed_commits_are_preserved_next_to_damaged_record() {
    let fx = Fixture::new();
    let healthy_detached = fx.add_detached_worktree(&fx.ws.join("healthy-detached"));
    let healthy_branch = fx.add_branch_worktree("feat-ok", &fx.ws.join("healthy-branch"));
    let broken_head = fx.add_detached_worktree(&fx.ws.join("broken-head"));
    let broken_gitdir = fx.add_detached_worktree(&fx.ws.join("broken-gitdir"));
    fs::remove_dir_all(&broken_head).unwrap();
    fs::remove_dir_all(&broken_gitdir).unwrap();
    fs::write(fx.app.join(".git/worktrees/broken-head/HEAD"), "").unwrap();
    fs::write(fx.app.join(".git/worktrees/broken-gitdir/gitdir"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2);
    assert_eq!(json["collectors"]["git"], "incomplete");
    let store = &json["stores"][0];
    assert_eq!(store["status"], "unknown");

    // Healthy detached worktree still reports its unpushed commit.
    let detached_entry = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str() == healthy_detached.to_str())
        .unwrap();
    assert!(
        detached_entry["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "detached_tip_outside_cached_refs" && f["commit_count"] == 1),
        "{detached_entry}"
    );

    // Healthy branch worktree still reports its unpushed branch commit.
    assert!(
        store["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "branch_outside_cached_refs"
                && f["branch"]["label"] == "feat-ok"
                && f["commit_count"] == 1),
        "{store}"
    );
    assert!(
        store["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["path"].as_str() == healthy_branch.to_str())
    );

    // Both damaged records are also reported.
    assert_eq!(
        record_check_findings(store["findings"].as_array().unwrap()).len(),
        1
    );
    let broken_entry = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str() == broken_head.to_str())
        .unwrap();
    assert_eq!(
        record_check_findings(broken_entry["findings"].as_array().unwrap()).len(),
        1
    );

    let short = run_cli(&fx.ws, &[]);
    assert_eq!(short.code, 2);
    assert_safe_human_wording(&short.stdout);
    assert!(short.stdout.contains("healthy-detached"));
    assert!(short.stdout.contains("healthy-branch"));
    assert!(short.stdout.contains("1 commit not on any remote"));
    assert!(short.stdout.contains("app/.git/worktrees/broken-head/HEAD"));
    assert!(
        short
            .stdout
            .contains("app/.git/worktrees/broken-gitdir/gitdir")
    );
}

#[test]
fn bare_repository_with_linked_worktrees_reports_damaged_records() {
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
    fs::write(seed.join("README.md"), "bare seed\n").unwrap();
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

    // Add two linked worktrees to the bare repo: one with damaged HEAD, one with empty gitdir.
    let wt_head = ws.join("wt-head");
    let wt_gitdir = ws.join("wt-gitdir");
    git(
        &hub,
        &["worktree", "add", "--detach", wt_head.to_str().unwrap()],
    );
    git(&wt_head, &["commit", "--allow-empty", "-m", "unpushed 1"]);
    git(
        &hub,
        &["worktree", "add", "--detach", wt_gitdir.to_str().unwrap()],
    );
    git(&wt_gitdir, &["commit", "--allow-empty", "-m", "unpushed 2"]);

    fs::remove_dir_all(&wt_head).unwrap();
    fs::remove_dir_all(&wt_gitdir).unwrap();
    fs::write(hub.join("worktrees/wt-head/HEAD"), "").unwrap();
    fs::write(hub.join("worktrees/wt-gitdir/gitdir"), "").unwrap();

    let (code, json) = run_json(&ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let store = &json["stores"][0];
    let store_recs = record_check_findings(store["findings"].as_array().unwrap());
    assert_eq!(store_recs.len(), 1, "{store}");
    assert_eq!(
        store_recs[0]["worktree_record"],
        hub.join("worktrees/wt-gitdir/gitdir").to_str().unwrap()
    );
    let wt_entry = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str() == wt_head.to_str())
        .unwrap();
    let wt_recs = record_check_findings(wt_entry["findings"].as_array().unwrap());
    assert_eq!(wt_recs.len(), 1, "{wt_entry}");
    assert_eq!(
        wt_recs[0]["worktree_record"],
        hub.join("worktrees/wt-head/HEAD").to_str().unwrap()
    );

    let short = run_cli(&ws, &[]);
    assert_eq!(short.code, 2);
    assert_safe_human_wording(&short.stdout);
    assert!(
        short.stdout.contains("hub.git/worktrees/wt-head/HEAD"),
        "{}",
        short.stdout
    );
    assert!(
        short.stdout.contains("hub.git/worktrees/wt-gitdir/gitdir"),
        "{}",
        short.stdout
    );

    let verbose = run_cli(&ws, &["--verbose"]);
    assert_eq!(verbose.code, 2);
    assert_safe_human_wording(&verbose.stdout);
    assert!(
        verbose.stdout.contains("hub.git/worktrees/wt-head/HEAD"),
        "{}",
        verbose.stdout
    );
    assert!(
        verbose
            .stdout
            .contains("hub.git/worktrees/wt-gitdir/gitdir"),
        "{}",
        verbose.stdout
    );

    // Also verify unreadable `worktrees/` on the bare repository.
    let wt_dir = hub.join("worktrees");
    let _guard = PermissionGuard::set(&wt_dir, 0o000, 0o755);
    if fs::read_dir(&wt_dir).is_err() {
        let (code, json) = run_json(&ws, &[]);
        assert_eq!(code, 2, "{json}");
        let recs = record_check_findings(json["stores"][0]["findings"].as_array().unwrap());
        assert_eq!(recs.len(), 1, "{json}");
        assert_eq!(recs[0]["worktree_record"], wt_dir.to_str().unwrap());
    }
}

#[test]
fn stray_files_and_empty_folders_in_worktrees_cause_no_false_alarm() {
    let fx = Fixture::new();
    let wt_dir = fx.app.join(".git/worktrees");
    fs::create_dir_all(wt_dir.join("empty-dir")).unwrap();
    fs::create_dir_all(wt_dir.join("misc-dir")).unwrap();
    fs::write(wt_dir.join(".DS_Store"), "finder junk\n").unwrap();
    fs::write(wt_dir.join("notes.txt"), "plain file\n").unwrap();
    fs::write(
        wt_dir.join("misc-dir/README.txt"),
        "neither HEAD nor gitdir\n",
    )
    .unwrap();

    // Clean repo with only stray files and empty/non-record folders must stay exit 0.
    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 0, "false alarm on stray files/empty folders: {json}");
    assert_eq!(json["collectors"]["git"], "completed");

    // Adding a real damaged record alongside them reports ONLY that damaged record.
    let wt = fx.add_detached_worktree(&fx.ws.join("real-damaged"));
    fs::remove_dir_all(&wt).unwrap();
    fs::write(wt_dir.join("real-damaged/gitdir"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    let recs = record_check_findings(json["stores"][0]["findings"].as_array().unwrap());
    assert_eq!(recs.len(), 1, "{json}");
    assert_eq!(
        recs[0]["worktree_record"],
        wt_dir.join("real-damaged/gitdir").to_str().unwrap()
    );
}

#[test]
fn real_orphan_worktree_keeps_unborn_head_while_damaged_head_exits_2() {
    let fx = Fixture::new();

    // 1. Genuine orphan worktree: present, moved, and deleted must stay unborn with no error.
    let orphan_deleted = fx.ws.join("orphan-deleted");
    git(
        &fx.app,
        &[
            "worktree",
            "add",
            "--orphan",
            "-b",
            "orphan-deleted",
            orphan_deleted.to_str().unwrap(),
        ],
    );
    fs::remove_dir_all(&orphan_deleted).unwrap();

    let orphan_moved_old = fx.ws.join("orphan-moved");
    git(
        &fx.app,
        &[
            "worktree",
            "add",
            "--orphan",
            "-b",
            "orphan-moved",
            orphan_moved_old.to_str().unwrap(),
        ],
    );
    let orphan_moved_new = fx.ws.join("orphan-moved-now");
    fs::rename(&orphan_moved_old, &orphan_moved_new).unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "real orphans must not exit 2: {json}");
    assert_eq!(json["collectors"]["git"], "completed");
    let wts = json["stores"][0]["worktrees"].as_array().unwrap();
    let del_entry = wts
        .iter()
        .find(|w| w["path"].as_str() == orphan_deleted.to_str())
        .unwrap();
    assert_eq!(del_entry["head"]["kind"], "unborn", "{del_entry}");
    assert_eq!(del_entry["findings"].as_array().unwrap().len(), 1);
    let moved_entry = wts
        .iter()
        .find(|w| w["path"].as_str() == orphan_moved_old.to_str())
        .unwrap();
    assert_eq!(moved_entry["head"]["kind"], "unborn", "{moved_entry}");
    assert!(moved_entry.get("moved_to").is_some(), "{moved_entry}");

    // 2. Alongside those real orphans, a damaged HEAD worktree MUST exit 2 and omit `head`.
    let damaged = fx.add_detached_worktree(&fx.ws.join("damaged"));
    fs::remove_dir_all(&damaged).unwrap();
    fs::write(fx.app.join(".git/worktrees/damaged/HEAD"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    let wts = json["stores"][0]["worktrees"].as_array().unwrap();
    let damaged_entry = wts
        .iter()
        .find(|w| w["path"].as_str() == damaged.to_str())
        .unwrap();
    assert!(damaged_entry.get("head").is_none(), "{damaged_entry}");
    assert_eq!(
        record_check_findings(damaged_entry["findings"].as_array().unwrap()).len(),
        1
    );
    // Real orphan stays unborn and error-free.
    let del_entry = wts
        .iter()
        .find(|w| w["path"].as_str() == orphan_deleted.to_str())
        .unwrap();
    assert_eq!(del_entry["head"]["kind"], "unborn", "{del_entry}");
    assert!(record_check_findings(del_entry["findings"].as_array().unwrap()).is_empty());
}

/// Git reads more forms of `HEAD` than a plain branch or commit, such as the symlink that
/// `core.preferSymlinkRefs` writes. What Git could read is not damaged.
#[test]
fn head_that_git_can_read_is_not_called_damaged() {
    let fx = Fixture::new();
    let symlinked = fx.add_branch_worktree("symlinked", &fx.ws.join("symlinked"));
    let annotated = fx.add_detached_worktree(&fx.ws.join("annotated"));
    fs::remove_dir_all(&symlinked).unwrap();
    fs::remove_dir_all(&annotated).unwrap();
    let records = fx.app.join(".git/worktrees");
    fs::remove_file(records.join("symlinked/HEAD")).unwrap();
    symlink("refs/heads/symlinked", records.join("symlinked/HEAD")).unwrap();
    let oid = fs::read_to_string(records.join("annotated/HEAD")).unwrap();
    fs::write(
        records.join("annotated/HEAD"),
        format!("{}\nnote\n", oid.trim()),
    )
    .unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 1, "{json}");
    assert_eq!(json["collectors"]["git"], "completed");
    let findings = all_findings(&json);
    assert!(findings.iter().all(|f| f["code"] != "git_command_failed"));
    for code in [
        "detached_tip_outside_cached_refs",
        "branch_missing_upstream",
    ] {
        assert!(findings.iter().any(|f| f["code"] == code), "{code}: {json}");
    }
}

/// The record is intact here. Naming it would send people to the wrong file.
#[test]
fn unreadable_branch_of_a_missing_worktree_is_not_blamed_on_its_record() {
    let fx = Fixture::new();
    let wt = fx.add_branch_worktree("feat", &fx.ws.join("wt1"));
    fs::remove_dir_all(&wt).unwrap();
    fs::write(fx.app.join(".git/refs/heads/feat"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    assert_eq!(json["collectors"]["git"], "incomplete");
    let store = &json["stores"][0];
    let feat = store["branches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "feat")
        .unwrap();
    let entry = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str() == wt.to_str())
        .unwrap();
    assert_eq!(entry["head"]["kind"], "branch", "{entry}");
    assert_eq!(entry["head"]["branch_id"], feat["branch_id"], "{entry}");
    let wt_findings = entry["findings"].as_array().unwrap();
    assert_eq!(wt_findings.len(), 1, "{entry}");
    assert_eq!(wt_findings[0]["code"], "stale_worktree_registration");
    let bcc: Vec<&Value> = all_findings(&json)
        .into_iter()
        .filter(|f| f["failure_context"] == "branch_commit_check")
        .collect();
    assert_eq!(bcc.len(), 1, "{json}");
    assert_eq!(bcc[0]["branch"]["branch_id"], feat["branch_id"]);
    assert_eq!(bcc[0]["branch"]["label"], "feat");
    assert!(
        all_findings(&json)
            .iter()
            .all(|f| f["failure_context"] != "worktree_record_check")
    );
}

/// With a linked worktree Git still opens the repository, and lists the main checkout with an
/// all-zero commit ID. That is not a branch without commits.
#[test]
fn damaged_head_of_the_main_checkout_is_named_and_not_called_unborn() {
    let fx = Fixture::new();
    let linked = fx.add_detached_worktree(&fx.ws.join("wt1"));
    let head_path = fx.app.join(".git/HEAD");
    fs::write(&head_path, "").unwrap();

    let (code, json) = run_json(&fx.ws, &[]);
    assert_eq!(code, 2, "{json}");
    let entries = json["stores"][0]["worktrees"].as_array().unwrap();
    let entry = |path: &Path| {
        let found = entries.iter().find(|w| w["path"].as_str() == path.to_str());
        found.unwrap_or_else(|| panic!("{path:?} missing: {json}"))
    };
    let main = entry(&fx.app);
    assert!(main.get("head").is_none(), "{main}");
    let rec = record_check_findings(main["findings"].as_array().unwrap());
    assert_eq!(rec.len(), 1, "{main}");
    assert_eq!(rec[0]["worktree_record"], head_path.to_str().unwrap());
    assert!(
        entry(&linked)["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "detached_tip_outside_cached_refs"),
        "{json}"
    );
}

#[test]
fn redacted_output_hides_record_names_and_paths_while_reporting_failure() {
    let fx = Fixture::new();
    let secret_head = fx.add_detached_worktree(&fx.ws.join("secret-head-wt"));
    let secret_gitdir = fx.add_detached_worktree(&fx.ws.join("secret-gitdir-wt"));
    fs::remove_dir_all(&secret_head).unwrap();
    fs::remove_dir_all(&secret_gitdir).unwrap();
    fs::write(fx.app.join(".git/worktrees/secret-head-wt/HEAD"), "").unwrap();
    fs::write(fx.app.join(".git/worktrees/secret-gitdir-wt/gitdir"), "").unwrap();

    let (code, json) = run_json(&fx.ws, &["--redact"]);
    assert_eq!(code, 2);
    assert_eq!(json["redacted"], true);
    assert_eq!(json["collectors"]["git"], "incomplete");

    let json_text = serde_json::to_string(&json).unwrap();
    let short = run_cli(&fx.ws, &["--redact"]);
    let verbose = run_cli(&fx.ws, &["--redact", "--verbose"]);
    assert_eq!(short.code, 2);
    assert_eq!(verbose.code, 2);

    // Every worktree_record_check finding retains `failure_context` but omits `worktree_record`.
    let rec_findings: Vec<&Value> = all_findings(&json)
        .into_iter()
        .filter(|f| f["failure_context"] == "worktree_record_check")
        .collect();
    assert_eq!(rec_findings.len(), 2, "{json}");
    for f in rec_findings {
        assert_eq!(f["code"], "git_command_failed");
        assert!(
            f.get("worktree_record").is_none(),
            "redacted JSON must omit worktree_record: {f}"
        );
    }

    for out in [&json_text, &short.stdout, &verbose.stdout] {
        for secret in [
            "secret-head-wt",
            "secret-gitdir-wt",
            fx.root.to_str().unwrap(),
            "/worktrees/",
        ] {
            assert!(!out.contains(secret), "redaction leaked `{secret}`:\n{out}");
        }
    }

    for out in [&short.stdout, &verbose.stdout] {
        assert_safe_human_wording(out);
        assert!(
            one_line(out).contains("could not read worktree record; commit could not be read"),
            "redacted human output must explain failure:\n{out}"
        );
    }
}

#[test]
fn special_fifo_in_worktree_record_does_not_hang_and_exits_2() {
    let fx = Fixture::new();
    let wt = fx.add_detached_worktree(&fx.ws.join("fifo-wt"));
    fs::remove_dir_all(&wt).unwrap();
    // Empty `gitdir` makes Git skip this entry in `git worktree list`, so only Straytree's
    // own bounded disk reader opens `HEAD` (a FIFO) and must return without blocking.
    let rec_dir = fx.app.join(".git/worktrees/fifo-wt");
    fs::write(rec_dir.join("gitdir"), "").unwrap();
    let head_path = rec_dir.join("HEAD");
    fs::remove_file(&head_path).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&head_path)
            .status()
            .unwrap()
            .success()
    );

    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_straytree"))
        .args(["--json", "--timeout", "2"])
        .arg(&fx.ws)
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
            panic!("scan hung on FIFO in worktree record");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = child.wait_with_output().unwrap();
    assert_eq!(status.code(), Some(2));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["exit_code"], 2);
    assert_eq!(json["collectors"]["git"], "incomplete");
    let rec = record_check_findings(json["stores"][0]["findings"].as_array().unwrap());
    assert_eq!(rec.len(), 1, "{json}");
    assert_eq!(rec[0]["worktree_record"], rec_dir.to_str().unwrap());
}
