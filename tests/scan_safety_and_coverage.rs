//! Regression tests for two promises: a scan never runs a program named in repository
//! config, and work inside the scan roots is reported or explicitly left unchecked.
#![cfg(unix)]

mod common;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use straytree::audit::{AuditOptions, audit_roots};
use straytree::config::UserConfig;
use straytree::model::{
    EvidenceCode, FailureContext, Finding, Report, StoreReport, WorktreeHead, WorktreeReport,
};
use straytree::render::render_human_report;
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

    fn canary(&self) -> PathBuf {
        self.root.join("CANARY")
    }

    /// An executable that records that it ran, then behaves like `body`.
    fn canary_program(&self, name: &str, body: &str) -> String {
        let path = self.root.join(name);
        fs::write(
            &path,
            format!("#!/bin/sh\ntouch '{}'\n{body}\n", self.canary().display()),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_owned()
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

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

/// Runs the CLI as a user whose `~/.gitconfig` holds `config`.
fn scan_as_user(fx: &Fixture, config: &str) -> serde_json::Value {
    let home = fx.root.join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join(".gitconfig"), config).unwrap();
    let out = Command::new(BIN)
        .args(["--json", fx.ws.to_str().unwrap()])
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("GIT_CONFIG_GLOBAL")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout).unwrap()
}

fn json_codes(report: &serde_json::Value) -> Vec<&str> {
    report["stores"][0]["worktrees"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect()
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
fn configured_signature_verifier_never_runs_or_breaks_the_scan() {
    let fx = Fixture::new();
    let repo = fx.ws.join("signed");
    clone_with_origin(&fx, &repo);

    // Write a commit that claims a signature, without needing a key.
    let tree = git(&repo, &["rev-parse", "HEAD^{tree}"]);
    let raw = format!(
        "tree {tree}\n\
         author F <f@example.invalid> 1700000000 +0000\n\
         committer F <f@example.invalid> 1700000000 +0000\n\
         gpgsig -----BEGIN PGP SIGNATURE-----\n \n fixture\n -----END PGP SIGNATURE-----\n\
         \nsigned\n"
    );
    let mut child = git_command(&repo, &["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let oid = String::from_utf8(out.stdout).unwrap();
    git(&repo, &["update-ref", "refs/heads/main", oid.trim()]);
    git(&repo, &["push", "--force", "origin", "main"]);
    // `git stash list` is a log too.
    fs::write(repo.join("README.md"), "stashed\n").unwrap();
    git(&repo, &["stash", "push"]);

    let verifier = fx.canary_program("verifier", "echo 'gpg: Good signature' >&2");
    git(&repo, &["config", "gpg.program", &verifier]);
    git(&repo, &["config", "log.showSignature", "true"]);

    // The fixture is only meaningful if plain Git would run the verifier.
    git(&repo, &["log", "-1"]);
    assert!(fx.canary().exists(), "fixture does not reach the verifier");
    fs::remove_file(fx.canary()).unwrap();

    let report = scan(&fx.ws);
    assert!(!fx.canary().exists(), "scan ran the repository's verifier");
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.stores[0].stashes, Some(1));
    assert!(!has_failure(
        &worktree(&report, &repo).1.findings,
        FailureContext::TipTimestampCheck
    ));
}

#[test]
fn submodule_filters_never_run_and_parent_findings_survive() {
    for nested in [false, true] {
        let fx = Fixture::new();
        let app = fx.ws.join("app");
        clone_with_origin(&fx, &app);
        let mut submodule = fx.add_submodule(&app, "lib");
        if nested {
            submodule = fx.add_submodule(&submodule, "inner");
        }
        commit_file(&submodule, ".gitattributes", "*.txt filter=fixture\n");
        commit_file(&submodule, "data.txt", "before\n");
        let filter = fx.canary_program("filter", "cat");
        git(&submodule, &["config", "filter.fixture.clean", &filter]);
        fs::write(submodule.join("data.txt"), "after!\n").unwrap();
        fs::write(app.join("draft.md"), "parent work\n").unwrap();

        git(&app, &["status"]);
        assert!(fx.canary().exists(), "fixture does not reach the filter");
        fs::remove_file(fx.canary()).unwrap();

        let report = scan(&fx.ws);
        assert!(!fx.canary().exists(), "scan ran a submodule filter");
        assert_eq!(report.exit_code, 2);
        let parent = &worktree(&report, &app).1.findings;
        assert!(has(parent, EvidenceCode::DirtyWorktree));
        assert!(has_failure(parent, FailureContext::StatusSkippedRepoFilter));
        let text = render_human_report(&report, false, false);
        for row in [
            "submodule files not checked (possible Git filter)",
            "files not checked (Git filter configured)",
        ] {
            assert!(text.contains(row), "{text}");
        }
        assert_eq!(text.matches(FILTER_ADVICE).count(), 1, "{text}");
    }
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

/// A Git that notes the folder of every call in `git.log`, then runs `before` and the real
/// Git.
fn recording_git(fx: &Fixture, before: &str) -> PathBuf {
    let shim = fx.root.join("recording-git");
    let log = fx.root.join("git.log");
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\npwd -P >> '{}'\n{before}\nexec git \"$@\"\n",
            log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    common::warm_up(&shim);
    let _ = fs::remove_file(log);
    shim
}

/// Scans with [`recording_git`], and returns the folders Git ran in.
fn scan_recording(fx: &Fixture, shim: &Path, root: &Path) -> (Report, Vec<PathBuf>) {
    let log = fx.root.join("git.log");
    let _ = fs::remove_file(&log);
    let report = scan_with(
        root,
        AuditOptions {
            git_bin: Some(shim.to_path_buf()),
            ..AuditOptions::default()
        },
    );
    let calls = fs::read_to_string(&log).unwrap_or_default();
    (report, calls.lines().map(PathBuf::from).collect())
}

/// Whether `path` is `dir` or below it, however either is spelled.
fn is_inside(path: &Path, dir: &Path) -> bool {
    let id = |p: &Path| fs::metadata(p).map(|m| (m.dev(), m.ino())).ok();
    path.ancestors().any(|a| id(a) == id(dir))
}

/// A clone that carries a bare repository as tracked files, under `fixtures/evil.git`.
fn clone_carrying_a_bare_repository(fx: &Fixture) -> PathBuf {
    let seed = fx.root.join("seeds/app");
    let origin = clone_with_origin(fx, &seed);
    let evil = seed.join("fixtures/evil.git");
    git(
        &seed,
        &["init", "--bare", "-b", "main", "fixtures/evil.git"],
    );
    // Git would run this if it opened the repository and then looked at files.
    let program = fx.canary_program("fsmonitor", "exit 1");
    git(&evil, &["config", "core.fsmonitor", &program]);
    // Empty folders are not cloned, and a repository needs these two.
    fs::write(evil.join("objects/keep"), "").unwrap();
    fs::write(evil.join("refs/keep"), "").unwrap();
    git(&seed, &["add", "-f", "fixtures"]);
    git(&seed, &["commit", "-m", "carry a bare repository"]);
    git(&seed, &["push"]);

    let app = fx.ws.join("app");
    git(
        &fx.root,
        &["clone", origin.to_str().unwrap(), app.to_str().unwrap()],
    );
    app
}

#[test]
fn tracked_bare_repository_is_never_opened_from_inside_its_checkout() {
    let fx = Fixture::new();
    let app = clone_carrying_a_bare_repository(&fx);
    let evil = app.join("fixtures/evil.git");
    assert!(evil.join("HEAD").is_file() && evil.join("refs").is_dir());
    let shim = recording_git(&fx, "");

    let mut roots = vec![
        app.clone(),
        app.join("fixtures"),
        evil.clone(),
        evil.join("objects"),
    ];
    // Where names ignore case, the root need not be spelled as the index has it.
    if app.join("FIXTURES").exists() {
        roots.push(app.join("FIXTURES"));
        roots.push(app.join("FIXTURES/EVIL.GIT"));
    }
    for root in roots {
        let (report, calls) = scan_recording(&fx, &shim, &root);
        assert_eq!(report.summary.stores_scanned, 1, "{root:?}");
        assert_eq!(report.summary.worktrees_scanned, 1, "{root:?}");
        assert_eq!(report.exit_code, 0, "{root:?}");
        assert!(!calls.is_empty(), "{root:?}");
        let opened: Vec<_> = calls.iter().filter(|dir| is_inside(dir, &evil)).collect();
        assert!(opened.is_empty(), "{root:?}: Git ran in {opened:?}");
        assert!(!fx.canary().exists(), "{root:?}");
    }
}

#[test]
fn scan_root_laid_out_as_a_git_directory_is_never_opened() {
    let fx = Fixture::new();
    let seed = fx.root.join("seeds/app");
    let origin = clone_with_origin(&fx, &seed);
    git(&seed, &["init", "--bare", "-b", "main", "carried.git"]);
    let carried = seed.join("carried.git");
    git(&carried, &["config", "straytree.carried", "yes"]);
    fs::write(carried.join("objects/keep"), "").unwrap();
    fs::write(carried.join("refs/keep"), "").unwrap();
    // Git takes `admin` for a Git directory that shares `carried.git`, config included.
    fs::create_dir_all(seed.join("admin")).unwrap();
    fs::write(seed.join("admin/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(seed.join("admin/commondir"), "../carried.git\n").unwrap();
    git(&seed, &["add", "-f", "admin", "carried.git"]);
    let library = clone_with_origin(&fx, &fx.root.join("seeds/library"));
    git(
        &seed,
        &["submodule", "add", library.to_str().unwrap(), "admin/sub"],
    );
    git(&seed, &["commit", "-m", "carry a Git directory"]);
    git(&seed, &["push"]);
    let app = fx.ws.join("app");
    git(
        &fx.root,
        &["clone", origin.to_str().unwrap(), app.to_str().unwrap()],
    );
    git(&app, &["submodule", "update", "--init"]);
    fs::write(app.join("draft.txt"), "work\n").unwrap();
    git(&app, &["add", "draft.txt"]);

    // Git reports the settings it reads in its trace.
    let trace = fx.root.join("trace.json");
    let shim = recording_git(
        &fx,
        &format!(
            "export GIT_TRACE2_EVENT='{}' GIT_TRACE2_CONFIG_PARAMS='straytree.*'",
            trace.display()
        ),
    );
    let read_carried_config =
        || fs::read_to_string(&trace).is_ok_and(|text| text.contains("straytree.carried"));
    Command::new(&shim)
        .args(["ls-files"])
        .current_dir(app.join("admin"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(read_carried_config(), "fixture does not reach the config");

    let mut roots = vec![app.join("admin")];
    if app.join("ADMIN").exists() {
        roots.push(app.join("ADMIN"));
    }
    for root in roots {
        fs::remove_file(&trace).unwrap();
        let (report, _) = scan_recording(&fx, &shim, &root);
        assert!(trace.exists(), "{root:?}");
        assert!(!read_carried_config(), "{root:?}");
        assert_eq!(report.exit_code, 1, "{root:?}");
        let (_, wt) = worktree(&report, &app);
        assert!(has(&wt.findings, EvidenceCode::DirtyWorktree), "{root:?}");
    }
}

#[test]
fn bare_repository_is_not_opened_when_tracking_cannot_be_checked() {
    let fx = Fixture::new();
    let app = clone_carrying_a_bare_repository(&fx);
    let shim = recording_git(&fx, "case \" $* \" in *\" ls-files -z \"*) exit 1;; esac");

    let (report, calls) = scan_recording(&fx, &shim, &app.join("fixtures"));
    assert_eq!(report.exit_code, 2);
    assert!(has_failure(
        &report.unscoped_errors,
        FailureContext::CommonDirCheck
    ));
    let evil = app.join("fixtures/evil.git");
    assert!(!calls.iter().any(|dir| is_inside(dir, &evil)));
}

#[test]
fn untracked_bare_repositories_below_a_home_checkout_are_still_scanned() {
    let fx = Fixture::new();
    // A dotfiles repository around the folder of repositories.
    git(&fx.root, &["init", "-b", "main"]);
    commit_file(&fx.root, ".profile", "dotfiles\n");
    let origin = clone_with_origin(&fx, &fx.root.join("seeds/app"));
    let bare = fx.ws.join("app.git");
    git(
        &fx.root,
        &[
            "clone",
            "--bare",
            origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    // Outside the scan root, so only the bare repository leads to it.
    let linked = fx.root.join("elsewhere");
    git(
        &bare,
        &["worktree", "add", "-b", "feat", linked.to_str().unwrap()],
    );
    fs::write(linked.join("draft.txt"), "work\n").unwrap();
    let shim = recording_git(&fx, "");

    for root in [&fx.ws, &bare] {
        let (report, calls) = scan_recording(&fx, &shim, root);
        assert_eq!(report.summary.stores_scanned, 1, "{root:?}");
        let (_, wt) = worktree(&report, &linked);
        assert!(has(&wt.findings, EvidenceCode::DirtyWorktree), "{root:?}");
        assert!(calls.iter().any(|dir| is_inside(dir, &bare)), "{root:?}");
    }
}

#[test]
fn bare_hub_is_scanned_from_the_hub_its_repository_and_a_worktree() {
    let fx = Fixture::new();
    let origin = clone_with_origin(&fx, &fx.root.join("seeds/app"));
    let hub = fx.ws.join("app");
    fs::create_dir_all(&hub).unwrap();
    git(
        &hub,
        &["clone", "--bare", origin.to_str().unwrap(), ".bare"],
    );
    fs::write(hub.join(".git"), "gitdir: ./.bare\n").unwrap();
    git(&hub, &["worktree", "add", "main", "main"]);
    fs::write(hub.join("main/draft.txt"), "work\n").unwrap();

    for root in [hub.clone(), hub.join(".bare"), hub.join("main")] {
        let report = scan(&root);
        assert_eq!(report.summary.stores_scanned, 1, "{root:?}");
        let (_, wt) = worktree(&report, &hub.join("main"));
        assert!(has(&wt.findings, EvidenceCode::DirtyWorktree), "{root:?}");
    }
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

#[test]
fn files_the_user_ignores_everywhere_are_not_untracked_work() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    fs::write(app.join("editor.swp"), "x").unwrap();
    fs::create_dir_all(fx.root.join("home")).unwrap();
    fs::write(fx.root.join("home/my ignore"), "*.swp\n.env.shared\n").unwrap();
    let user_config = "[core]\n\texcludesFile = ~/my ignore\n";

    let report = scan_as_user(&fx, "");
    assert_eq!(json_codes(&report), ["dirty_worktree"]);
    let report = scan_as_user(&fx, user_config);
    assert_eq!(json_codes(&report), ["ignored_unclassified_present"]);
    assert_eq!(report["exit_code"], 0);

    // An ignored file that looks like local config is still worth a look.
    fs::write(app.join(".env.shared"), "x").unwrap();
    let report = scan_as_user(&fx, user_config);
    assert!(json_codes(&report).contains(&"ignored_possible_local_config"));
    fs::remove_file(app.join(".env.shared")).unwrap();

    // A user config Git cannot read hides nothing.
    let report = scan_as_user(&fx, "[broken");
    assert_eq!(json_codes(&report), ["dirty_worktree"]);

    // The repository's own setting wins, as it does in Git.
    git(&app, &["config", "core.excludesFile", "/dev/null"]);
    let report = scan_as_user(&fx, user_config);
    assert_eq!(json_codes(&report), ["dirty_worktree"]);
}

#[test]
fn only_the_ignore_file_is_taken_from_user_config() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    commit_file(&app, ".gitattributes", "*.txt filter=fixture\n");
    commit_file(&app, "data.txt", "before\n");
    git(&app, &["push"]);
    fs::write(app.join("data.txt"), "after!\n").unwrap();
    let program = fx.canary_program("program", "cat");
    let report = scan_as_user(
        &fx,
        &format!(
            "[core]\n\texcludesFile = /dev/null\n\tfsmonitor = {program}\n\
             [filter \"fixture\"]\n\tclean = {program}\n"
        ),
    );
    assert!(!fx.canary().exists(), "scan ran a program from user config");
    assert_eq!(json_codes(&report), ["dirty_worktree"]);
}

#[test]
fn bare_hub_with_a_git_pointer_file_reads_stashes() {
    let fx = Fixture::new();
    let origin = clone_with_origin(&fx, &fx.root.join("seeds/app"));
    let hub = fx.ws.join("app");
    fs::create_dir_all(&hub).unwrap();
    git(
        &hub,
        &["clone", "--bare", origin.to_str().unwrap(), ".bare"],
    );
    fs::write(hub.join(".git"), "gitdir: ./.bare\n").unwrap();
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

    // No checkout yet.
    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.stores[0].stashes, Some(0));

    git(&hub, &["worktree", "add", "main", "main"]);
    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.summary.worktrees_scanned, 2);

    fs::write(hub.join("main/README.md"), "stashed\n").unwrap();
    git(&hub.join("main"), &["stash", "push"]);
    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.stores[0].stashes, Some(1));

    // The stash outlives its last checkout.
    git(&hub, &["worktree", "remove", "main"]);
    let report = scan(&fx.ws);
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.stores[0].stashes, Some(1));
}

#[test]
fn skipped_file_advice_covers_submodules_and_names_what_was_skipped() {
    let fx = Fixture::new();
    let app = fx.ws.join("app");
    clone_with_origin(&fx, &app);
    let lib = fx.add_submodule(&app, "lib");
    git(&lib, &["config", "filter.fixture.clean", "cat"]);

    // The parent's status fails for another reason: its own files are not blamed on a filter.
    let tree = Command::new("git")
        .current_dir(&app)
        .args(["rev-parse", "HEAD^{tree}"])
        .output()
        .unwrap();
    let tree = String::from_utf8(tree.stdout).unwrap();
    let tree = tree.trim();
    fs::remove_file(app.join(".git/objects").join(&tree[..2]).join(&tree[2..])).unwrap();

    let report = scan(&fx.ws);
    assert!(has_failure(
        &worktree(&report, &app).1.findings,
        FailureContext::StatusCheck
    ));
    let text = render_human_report(&report, false, false);
    let parent = text
        .lines()
        .find(|l| l.starts_with("  app "))
        .expect("parent row");
    assert!(
        parent.contains("submodule files not checked (possible Git filter)"),
        "{text}"
    );
    assert!(!parent.contains("Git filter configured"), "{text}");
    assert!(text.contains(FILTER_ADVICE), "{text}");
}

const FILTER_ADVICE: &str = "Git filters are programs, so Straytree doesn't run them. \
     If you trust a skipped repository and its submodules, run git status there.\n";

#[test]
fn cached_refs_note_is_kept_if_the_refs_cannot_be_listed() {
    let fx = Fixture::new();
    let repo = fx.ws.join("solo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    commit_file(&repo, "a.txt", "a\n");

    let note = "Compared with your last fetch only.";
    let text = render_human_report(&scan(&fx.ws), false, false);
    assert!(!text.contains(note), "{text}");

    let wrapper = fx.root.join("git-without-remote-refs");
    fs::write(
        &wrapper,
        "#!/bin/sh\nfor a; do [ \"$a\" = refs/remotes ] && exit 1; done\nexec git \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let report = scan_with(
        &fx.ws,
        AuditOptions {
            git_bin: Some(wrapper),
            ..AuditOptions::default()
        },
    );
    let text = render_human_report(&report, false, false);
    assert!(text.contains(note), "{text}");
}
