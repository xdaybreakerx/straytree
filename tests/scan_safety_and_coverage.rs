//! Regression tests: work inside the scan roots is reported or explicitly left unchecked.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use straytree::audit::{AuditOptions, audit_roots};
use straytree::config::UserConfig;
use straytree::model::{
    EvidenceCode, FailureContext, Finding, Report, StoreReport, WorktreeHead, WorktreeReport,
};
use tempfile::TempDir;

fn git_command(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(["-c", "maintenance.auto=false"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir, args).output().expect("git spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A pushed clone at `at`, with its bare origin kept outside the scanned workspace.
fn clone_with_origin(fx: &Fixture, at: &Path) -> PathBuf {
    let name = at.file_name().unwrap().to_str().unwrap();
    let origin = fx.root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    git(
        &fx.root,
        &["clone", origin.to_str().unwrap(), at.to_str().unwrap()],
    );
    commit_file(at, "README.md", "hello\n");
    git(at, &["push", "-u", "origin", "main"]);
    origin
}

fn commit_file(repo: &Path, name: &str, contents: &str) {
    fs::write(repo.join(name), contents).unwrap();
    git(repo, &["add", "-f", name]);
    git(repo, &["commit", "-m", name]);
}

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    ws: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        Self {
            _tmp: tmp,
            root,
            ws,
        }
    }

    /// Adds `name` as a submodule of `parent` and pushes the result.
    fn add_submodule(&self, parent: &Path, name: &str) -> PathBuf {
        let origin = clone_with_origin(self, &self.root.join("seeds").join(name));
        git(
            parent,
            &["submodule", "add", origin.to_str().unwrap(), name],
        );
        git(parent, &["commit", "-m", "add submodule"]);
        git(parent, &["push"]);
        parent.join(name)
    }
}

fn scan(root: &Path) -> Report {
    scan_with(root, AuditOptions::default())
}

fn scan_with(root: &Path, opts: AuditOptions) -> Report {
    audit_roots(&[root.to_path_buf()], &opts)
}

fn find_worktree<'a>(
    report: &'a Report,
    path: &Path,
) -> Option<(&'a StoreReport, &'a WorktreeReport)> {
    report.stores.iter().find_map(|st| {
        st.worktrees
            .iter()
            .find(|wt| wt.path.as_deref() == path.to_str())
            .map(|wt| (st, wt))
    })
}

fn worktree<'a>(report: &'a Report, path: &Path) -> (&'a StoreReport, &'a WorktreeReport) {
    find_worktree(report, path).unwrap_or_else(|| {
        let listed: Vec<_> = report
            .stores
            .iter()
            .flat_map(|st| st.worktrees.iter().map(|wt| wt.path.clone()))
            .collect();
        panic!("{path:?} missing from report: {listed:?}")
    })
}

fn has(findings: &[Finding], code: EvidenceCode) -> bool {
    findings.iter().any(|f| f.code == code)
}

fn has_failure(findings: &[Finding], context: FailureContext) -> bool {
    findings.iter().any(|f| f.failure_context == Some(context))
}

#[test]
fn submodule_work_is_reported_at_its_checkout() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    let lib = fx.add_submodule(&app, "lib");

    let clean = scan(&fx.ws);
    assert_eq!(clean.exit_code, 0, "a clean submodule adds no finding");
    assert_eq!(clean.summary.stores_scanned, 2);

    // Commit in the submodule and record it upstream in the parent only.
    commit_file(&lib, "fix.rs", "unpushed\n");
    git(&app, &["commit", "-am", "bump lib"]);
    git(&app, &["push"]);
    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 1);
    let (store, wt) = worktree(&report, &lib);
    assert!(has(&store.findings, EvidenceCode::BranchOutsideCachedRefs));
    assert_eq!(store.main_worktree_path.as_deref(), Some(lib.as_path()));
    assert!(matches!(wt.head, WorktreeHead::Branch(_)));
    assert!(!wt.outside_scan_root);
    assert_eq!(store.worktrees.len(), 1);

    // Without filters, uncommitted submodule edits still show up in the parent as well.
    fs::write(lib.join("fix.rs"), "edited\n").unwrap();
    let report = scan(&fx.ws);
    for path in [&app, &lib] {
        let findings = &worktree(&report, path).1.findings;
        assert!(has(findings, EvidenceCode::DirtyWorktree), "{path:?}");
    }
}

#[test]
fn checkout_with_separate_git_dir_is_inspected() {
    let fx = Fixture::new();
    let repo = fx.ws.join("split");
    let store = fx.root.join("elsewhere.git");
    git(
        &fx.ws,
        &[
            "init",
            "-b",
            "main",
            "--separate-git-dir",
            store.to_str().unwrap(),
            repo.to_str().unwrap(),
        ],
    );
    commit_file(&repo, "a.txt", "a\n");
    fs::write(repo.join("draft.md"), "work\n").unwrap();

    let report = scan(&fx.ws);
    let (store, wt) = worktree(&report, &repo);
    assert!(has(&wt.findings, EvidenceCode::DirtyWorktree));
    assert!(!has(&wt.findings, EvidenceCode::GitCommandFailed));
    assert_eq!(store.worktrees.len(), 1);
}

#[test]
fn moved_worktrees_are_inspected_where_they_are() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    let (feat, det) = (fx.ws.join("app-feat"), fx.ws.join("app-det"));
    git(
        &app,
        &["worktree", "add", "-b", "feat", feat.to_str().unwrap()],
    );
    git(&app, &["push", "-u", "origin", "feat"]);
    git(
        &app,
        &["worktree", "add", "--detach", det.to_str().unwrap()],
    );
    commit_file(&det, "experiment.py", "print(1)\n");
    let (moved_feat, moved_det) = (fx.ws.join("moved-feat"), fx.ws.join("moved-det"));
    fs::rename(&feat, &moved_feat).unwrap();
    fs::rename(&det, &moved_det).unwrap();
    fs::write(moved_feat.join("precious.txt"), "wip\n").unwrap();

    for jobs in [1, 4] {
        let report = scan_with(
            &fx.ws,
            AuditOptions {
                jobs: Some(jobs),
                ..AuditOptions::default()
            },
        );
        assert_eq!(report.exit_code, 1);
        assert_eq!(report.summary.worktrees_scanned, 5);
        for old in [&feat, &det] {
            assert!(worktree(&report, old).1.stale);
        }
        let (_, wt) = worktree(&report, &moved_feat);
        assert!(!wt.stale && has(&wt.findings, EvidenceCode::DirtyWorktree));
        assert!(
            matches!(&wt.head, WorktreeHead::Branch(b) if b.label.as_deref() == Some("feat")
                && b.worktree_id.as_deref() == Some(wt.worktree_id.as_str()))
        );
        let (_, wt) = worktree(&report, &moved_det);
        assert!(wt.detached);
        assert!(has(
            &wt.findings,
            EvidenceCode::DetachedTipOutsideCachedRefs
        ));
    }
}

#[test]
fn repositories_nested_in_a_checkout_are_scanned() {
    let fx = Fixture::new();
    let outer = fx.ws.join("outer");
    clone_with_origin(&fx, &outer);
    commit_file(&outer, ".gitignore", "clones/\n");
    git(&outer, &["push"]);
    let inner = outer.join("clones").join("inner");
    clone_with_origin(&fx, &inner);
    commit_file(&inner, "new.rs", "unpushed\n");
    fs::write(inner.join("draft.md"), "work\n").unwrap();

    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 1);
    let (store, wt) = worktree(&report, &inner);
    assert!(has(&store.findings, EvidenceCode::BranchOutsideCachedRefs));
    assert!(has(&wt.findings, EvidenceCode::DirtyWorktree));
    assert!(
        worktree(&report, &outer)
            .1
            .findings
            .iter()
            .all(|f| { f.code == EvidenceCode::IgnoredUnclassifiedPresent })
    );
}

#[test]
fn bare_repository_carried_inside_a_clone_is_never_opened() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    git(&app, &["init", "--bare", "fixtures/carried.git"]);
    // Its config arrives with the clone, so it must not be treated as a local repository.
    git(
        &app.join("fixtures/carried.git"),
        &["symbolic-ref", "HEAD", "refs/heads/carried"],
    );

    let report = scan(&fx.ws);
    assert_eq!(report.summary.stores_scanned, 1);
    assert_eq!(report.stores[0].worktrees.len(), 1);
}

#[test]
fn broken_git_entry_inside_a_checkout_is_not_reported_clean() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    fs::create_dir_all(app.join("damaged/.git")).unwrap();

    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 2);
    assert_eq!(report.summary.worktrees_scanned, 1);
    assert!(has_failure(
        &worktree(&report, &app).0.findings,
        FailureContext::CommonDirCheck
    ));
}

#[test]
fn cache_named_folders_hide_only_caches() {
    let fx = Fixture::new();
    let in_build = fx.ws.join("build").join("tool");
    let named_target = fx.ws.join("target");
    let app = fx.ws.join("app");
    let app_dist = app.join("dist");
    let in_app_build = app.join("build").join("dependency");
    let in_modules = fx.ws.join("node_modules").join("package");
    for repo in [
        &in_build,
        &named_target,
        &app,
        &app_dist,
        &in_app_build,
        &in_modules,
    ] {
        clone_with_origin(&fx, repo);
    }

    let report = scan(&fx.ws);
    for repo in [&in_build, &named_target, &app, &app_dist] {
        worktree(&report, repo);
    }
    // Documented limits: dependency caches, and build output inside a checkout.
    assert_eq!(report.summary.stores_scanned, 4);

    let configured = |config: UserConfig| {
        scan_with(
            &fx.ws,
            AuditOptions {
                config,
                ..AuditOptions::default()
            },
        )
    };
    let excluded = configured(UserConfig {
        exclude_dirs: vec!["build".to_owned(), "target".to_owned()],
        ..UserConfig::default()
    });
    assert_eq!(excluded.summary.stores_scanned, 2);
    let declared_cache = configured(UserConfig {
        extra_rebuildable_dirs: vec!["build".to_owned()],
        ..UserConfig::default()
    });
    assert!(find_worktree(&declared_cache, &in_build).is_none());
}

#[test]
fn scan_root_below_a_checkout_reports_that_checkout() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    let deep = app.join("src/deep");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("wip.rs"), "work\n").unwrap();

    let report = scan(&deep);
    assert_eq!(report.exit_code, 1);
    let (_, wt) = worktree(&report, &app);
    assert!(wt.outside_scan_root && has(&wt.findings, EvidenceCode::DirtyWorktree));

    // A missing path stays an error and does not borrow the parent's report.
    let missing = scan(&app.join("no-such-folder"));
    assert_eq!(missing.exit_code, 2);
    assert!(missing.stores.is_empty());
}

#[test]
fn outer_repository_joins_a_populated_root_only_when_it_tracks_files_there() {
    let fx = Fixture::new();
    // A dotfiles repository around an ordinary folder of clones.
    git(&fx.root, &["init", "-b", "main"]);
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    let report = scan(&fx.ws);
    assert_eq!(report.summary.stores_scanned, 1);
    worktree(&report, &app);

    // A monorepo folder that also holds a clone.
    commit_file(&fx.root, "workspace/notes.md", "tracked here\n");
    let report = scan(&fx.ws);
    assert_eq!(report.summary.stores_scanned, 2);
    worktree(&report, &fx.root);

    // A checkout named as the root never pulls in its parent.
    assert_eq!(scan(&app).summary.stores_scanned, 1);
}

#[test]
fn nested_checkouts_do_not_share_cache_bytes_or_processes() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    let nested = app.join(".worktrees/feat");
    git(
        &app,
        &["worktree", "add", "-b", "feat", nested.to_str().unwrap()],
    );
    let in_cache = app.join("build/feat2");
    git(
        &app,
        &["worktree", "add", "-b", "feat2", in_cache.to_str().unwrap()],
    );
    let clone = app.join("clone");
    clone_with_origin(&fx, &clone);
    for (dir, bytes) in [(&app, 1), (&nested, 10), (&in_cache, 100), (&clone, 1000)] {
        fs::create_dir_all(dir.join("node_modules")).unwrap();
        fs::write(dir.join("node_modules/blob"), vec![0u8; bytes]).unwrap();
    }
    let mut child = Command::new("sleep")
        .arg("30")
        .current_dir(&nested)
        .spawn()
        .unwrap();

    let report = scan_with(
        &fx.ws,
        AuditOptions {
            weight: true,
            processes: true,
            ..AuditOptions::default()
        },
    );
    child.kill().unwrap();
    child.wait().unwrap();

    for (dir, bytes) in [(&app, 1), (&nested, 10), (&in_cache, 100), (&clone, 1000)] {
        let (_, wt) = worktree(&report, dir);
        assert_eq!(wt.reclaimable_cache_bytes, bytes, "{dir:?}");
        let sees_child = wt.live_processes.iter().any(|p| p.pid == child.id());
        assert_eq!(sees_child, dir == &nested, "{dir:?}");
    }
    assert_eq!(report.summary.reclaimable_cache_bytes, 1111);
}
