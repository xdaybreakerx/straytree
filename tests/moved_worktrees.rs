//! A worktree folder moved without `git worktree move` is one worktree: the missing
//! registration points at the folder that still claims it, and only when that is certain.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::{Report, WorktreeReport};
use straytree::render::render_human_report;
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "maintenance.auto=false"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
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

/// `workspace/app`, pushed to an origin outside the workspace.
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

    /// Adds `workspace/<name>`, on a new branch of that name or detached.
    fn add_worktree(&self, name: &str, detached: bool) -> PathBuf {
        let path = self.ws.join(name);
        let at = path.to_str().unwrap();
        if detached {
            git(&self.app, &["worktree", "add", "--detach", at]);
        } else {
            git(&self.app, &["worktree", "add", "-b", name, at]);
        }
        path
    }

    /// Moves a folder by hand, leaving Git's registration behind.
    fn mv(&self, from: &Path, to: &str) -> PathBuf {
        let to = self.root.join(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::rename(from, &to).unwrap();
        to
    }

    fn scan(&self) -> Report {
        self.scan_with(AuditOptions::default())
    }

    fn scan_with(&self, opts: AuditOptions) -> Report {
        audit_roots(std::slice::from_ref(&self.ws), &opts)
    }
}

fn entry<'a>(report: &'a Report, path: &Path) -> &'a WorktreeReport {
    report.stores[0]
        .worktrees
        .iter()
        .find(|wt| wt.path.as_deref() == path.to_str())
        .unwrap_or_else(|| panic!("{path:?} missing: {:?}", report.stores[0].worktrees))
}

fn json_entry(report: &Report, id: &str) -> serde_json::Value {
    let json = serde_json::to_value(report).unwrap();
    json["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|wt| wt["worktree_id"] == id)
        .unwrap()
        .clone()
}

/// The missing entry at `old` points at `new` and carries the same recorded head.
fn assert_linked(report: &Report, old: &Path, new: &Path) {
    let (from, to) = (entry(report, old), entry(report, new));
    assert!(from.stale && !to.stale);
    assert_eq!(from.moved_to.as_ref(), Some(&to.worktree_id));
    assert_eq!(to.moved_to, None);
    let from = json_entry(report, &from.worktree_id);
    let to = json_entry(report, &to.worktree_id);
    assert_eq!(from["moved_to"], to["worktree_id"]);
    assert!(from["head"].is_object());
    assert_eq!(from["head"], to["head"]);
    assert!(from["tip_committed_unix"].is_i64());
    assert_eq!(from["tip_committed_unix"], to["tip_committed_unix"]);
    assert_eq!(from["findings"][0]["code"], "stale_worktree_registration");
}

fn assert_unlinked(report: &Report) {
    for wt in &report.stores[0].worktrees {
        assert_eq!(wt.moved_to, None, "{wt:?}");
        let json = json_entry(report, &wt.worktree_id);
        assert!(json.get("moved_to").is_none());
        if wt.stale {
            assert!(json["head"].is_object(), "{json}");
            assert!(json["tip_committed_unix"].is_i64(), "{json}");
        }
    }
}

#[test]
fn moved_worktree_on_a_branch_is_linked_and_shown_once() {
    let fx = Fixture::new();
    let old = fx.add_worktree("feature", false);
    let new = fx.mv(&old, "workspace/elsewhere/feature");
    fs::write(new.join("notes.txt"), "draft\n").unwrap();

    let report = fx.scan();
    assert_linked(&report, &old, &new);
    assert_eq!(report.exit_code, 1);

    let short = render_human_report(&report, false, false);
    let rows: Vec<&str> = short.lines().filter(|l| l.contains("feature")).collect();
    assert_eq!(rows.len(), 1, "{short}");
    assert!(
        rows[0].trim_start().starts_with("elsewhere/feature "),
        "{short}"
    );
    assert!(
        rows[0].contains("folder moved here from feature (old registration)"),
        "{short}"
    );
    assert!(rows[0].contains("1 untracked file"), "{short}");
    assert!(!short.contains("folder missing"), "{short}");

    let verbose = render_human_report(&report, true, false);
    let moved = common::row(&verbose, "elsewhere/feature");
    assert!(
        moved.contains("folder moved here from feature (old registration)"),
        "{verbose}"
    );
    assert!(moved.contains(" worktree list --verbose"), "{verbose}");
    assert!(!verbose.contains("folder missing"), "{verbose}");
    assert!(!verbose.contains("prune"), "{verbose}");
}

#[test]
fn moved_detached_worktree_is_linked() {
    let fx = Fixture::new();
    let old = fx.add_worktree("probe", true);
    let new = fx.mv(&old, "workspace/probe-moved");

    let report = fx.scan();
    assert_linked(&report, &old, &new);
    let id = &entry(&report, &old).worktree_id;
    assert_eq!(json_entry(&report, id)["head"]["kind"], "detached");
}

#[test]
fn folder_moved_outside_the_scanned_folders_is_reported_as_missing() {
    let fx = Fixture::new();
    let old = fx.add_worktree("feature", false);
    fx.mv(&old, "outside/feature");

    let report = fx.scan();
    assert!(entry(&report, &old).stale);
    assert_unlinked(&report);
    let short = render_human_report(&report, false, false);
    assert!(
        short.contains("worktree folder missing (stale registration)"),
        "{short}"
    );
}

#[test]
fn deleted_worktree_is_reported_as_missing() {
    let fx = Fixture::new();
    let old = fx.add_worktree("feature", false);
    fs::remove_dir_all(&old).unwrap();

    let report = fx.scan();
    assert!(entry(&report, &old).stale);
    assert_unlinked(&report);
    let short = render_human_report(&report, false, false);
    assert!(
        short.contains("worktree folder missing (stale registration)"),
        "{short}"
    );
    assert!(!short.contains("moved"), "{short}");
}

#[test]
fn recorded_values_that_no_longer_exist_are_omitted_without_a_new_failure() {
    let fx = Fixture::new();
    let branch = fx.add_worktree("branch-gone", false);
    let commit = fx.add_worktree("commit-gone", true);
    let live = fx.add_worktree("live", false);
    fs::remove_dir_all(&branch).unwrap();
    fs::remove_dir_all(&commit).unwrap();
    git(&fx.app, &["update-ref", "-d", "refs/heads/branch-gone"]);
    fs::write(
        fx.app.join(".git/worktrees/commit-gone/HEAD"),
        format!("{}\n", "1".repeat(40)),
    )
    .unwrap();

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    for path in [&branch, &commit] {
        let wt = entry(&report, path);
        let json = json_entry(&report, &wt.worktree_id);
        assert!(json.get("tip_committed_unix").is_none(), "{json}");
        assert_eq!(json["findings"].as_array().unwrap().len(), 1);
    }
    let json = |path| json_entry(&report, &entry(&report, path).worktree_id);
    // Git records a branch without commits as unborn, whether or not it ever had one.
    assert_eq!(json(&branch)["head"]["kind"], "unborn");
    assert!(json(&commit).get("head").is_none());
    assert!(json(&live)["tip_committed_unix"].is_i64());
}

#[test]
fn failed_check_of_a_recorded_commit_is_reported_not_read_as_deleted() {
    let fx = Fixture::new();
    let gone = fx.add_worktree("gone", true);
    fs::write(gone.join("work.txt"), "work\n").unwrap();
    git(&gone, &["add", "work.txt"]);
    git(&gone, &["commit", "-m", "only here"]);
    let oid = git(&gone, &["rev-parse", "HEAD"]);
    fs::remove_dir_all(&gone).unwrap();

    // Both the existence check and the timestamp read must report their failures.
    for failing in ["rev-parse", "log"] {
        let wrapper = fx.root.join(format!("git-failing-{failing}"));
        fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\ncase \"$*\" in *{failing}*{oid}*) exit 128;; esac\nexec git \"$@\"\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

        let report = fx.scan_with(AuditOptions {
            git_bin: Some(wrapper),
            ..AuditOptions::default()
        });
        assert_eq!(report.exit_code, 2, "{failing}");
        let json = json_entry(&report, &entry(&report, &gone).worktree_id);
        assert_eq!(json["head"]["kind"], "detached");
        assert!(json["tip_committed_unix"].is_null(), "{json}");
        assert!(json.as_object().unwrap().contains_key("tip_committed_unix"));
        assert_eq!(json["findings"][0]["code"], "stale_worktree_registration");
        assert_eq!(
            json["findings"][1]["failure_context"],
            "tip_timestamp_check"
        );
    }
}

#[test]
fn moved_orphan_worktree_keeps_its_unborn_head() {
    let fx = Fixture::new();
    let old = fx.ws.join("orphan");
    git(
        &fx.app,
        &[
            "worktree",
            "add",
            "--orphan",
            "-b",
            "orphan",
            old.to_str().unwrap(),
        ],
    );
    let new = fx.mv(&old, "workspace/orphan-moved");

    let report = fx.scan();
    let from = entry(&report, &old);
    assert_eq!(
        from.moved_to.as_ref(),
        Some(&entry(&report, &new).worktree_id)
    );
    let from = json_entry(&report, &from.worktree_id);
    assert_eq!(from["head"]["kind"], "unborn");
    assert!(from.get("tip_committed_unix").is_none());
}

#[test]
fn folder_moved_onto_another_registered_path_is_linked_and_read_as_itself() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", false);
    let b = fx.add_worktree("b", false);
    fs::remove_dir_all(&b).unwrap();
    fs::rename(&a, &b).unwrap();

    let report = fx.scan();
    let (from, to) = (entry(&report, &a), entry(&report, &b));
    assert_eq!(from.moved_to.as_ref(), Some(&to.worktree_id));
    let from = json_entry(&report, &from.worktree_id);
    let to = json_entry(&report, &to.worktree_id);
    // The folder now at `b` is the checkout of branch `a`.
    assert_eq!(from["head"], to["head"]);
    let branch = report.stores[0]
        .branches
        .iter()
        .find(|br| br.meta.label.as_deref() == Some("a"))
        .unwrap();
    assert_eq!(to["head"]["branch_id"], branch.meta.branch_id.as_str());
    assert_eq!(
        branch.meta.worktree_id.as_deref(),
        to["worktree_id"].as_str()
    );
}

#[test]
fn copy_and_folder_on_another_registered_path_are_not_linked() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", false);
    let b = fx.add_worktree("b", false);
    let c = fx.ws.join("c");
    fs::create_dir(&c).unwrap();
    fs::copy(a.join(".git"), c.join(".git")).unwrap();
    fs::remove_dir_all(&b).unwrap();
    fs::rename(&a, &b).unwrap();

    let report = fx.scan();
    assert!(entry(&report, &a).stale);
    entry(&report, &b);
    entry(&report, &c);
    for wt in &report.stores[0].worktrees {
        assert_eq!(wt.moved_to, None, "{wt:?}");
    }
}

#[test]
fn two_worktrees_moved_at_once_each_link_to_their_own_folder() {
    let fx = Fixture::new();
    // Same commit, and the new names sort in the opposite order to the old ones.
    let first = fx.add_worktree("first", true);
    let second = fx.add_worktree("second", true);
    let first_new = fx.mv(&first, "workspace/z-first");
    let second_new = fx.mv(&second, "workspace/a-second");

    let report = fx.scan();
    assert_linked(&report, &first, &first_new);
    assert_linked(&report, &second, &second_new);
}

#[test]
fn copy_of_a_present_worktree_is_not_linked() {
    let fx = Fixture::new();
    let original = fx.add_worktree("feature", false);
    let copy = fx.ws.join("feature-copy");
    fs::create_dir(&copy).unwrap();
    fs::copy(original.join(".git"), copy.join(".git")).unwrap();

    let report = fx.scan();
    assert!(!entry(&report, &original).stale);
    entry(&report, &copy);
    assert_unlinked(&report);
}

#[test]
fn two_folders_claiming_one_missing_registration_are_not_linked() {
    let fx = Fixture::new();
    let old = fx.add_worktree("feature", false);
    let new = fx.mv(&old, "workspace/moved");
    let copy = fx.ws.join("moved-copy");
    fs::create_dir(&copy).unwrap();
    fs::copy(new.join(".git"), copy.join(".git")).unwrap();

    let report = fx.scan();
    assert!(entry(&report, &old).stale);
    assert_unlinked(&report);
}

#[test]
fn registration_with_a_relative_path_is_linked() {
    let fx = Fixture::new();
    let old = fx.add_worktree("feature", false);
    let registration = fx.app.join(".git/worktrees/feature/gitdir");
    fs::write(&registration, "../../../../feature/.git\n").unwrap();
    // Older Git cannot read relative registrations.
    if !git(&fx.app, &["worktree", "list"]).contains(old.to_str().unwrap()) {
        return;
    }
    let new = fx.mv(&old, "workspace/moved");

    assert_linked(&fx.scan(), &old, &new);
}

#[test]
fn redacted_reports_link_by_id_and_leak_nothing() {
    let fx = Fixture::new();
    let old = fx.add_worktree("private-branch", false);
    fx.mv(&old, "workspace/private-folder");
    let oid = git(&fx.app, &["rev-parse", "HEAD"]);

    let report = fx.scan_with(AuditOptions {
        redact: true,
        ..AuditOptions::default()
    });
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"moved_to\":\"wt-"), "{json}");
    let short = render_human_report(&report, false, false);
    assert!(
        short.contains("folder moved here from store-01/wt-"),
        "{short}"
    );
    let verbose = render_human_report(&report, true, false);
    assert!(
        verbose.contains("folder moved here from store-01/wt-"),
        "{verbose}"
    );

    for output in [&json, &short, &verbose] {
        for secret in [
            "private-branch",
            "private-folder",
            fx.root.to_str().unwrap(),
            &oid[..7],
        ] {
            assert!(!output.contains(secret), "{secret} leaked: {output}");
        }
    }
}

/// Where Git itself says `dir/.git` leads, or `None` when Git rejects it.
fn git_dir_of(dir: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "--path-format=absolute", "--git-dir"])
        .output()
        .unwrap();
    out.status
        .success()
        .then(|| fs::canonicalize(String::from_utf8(out.stdout).unwrap().trim_end()).unwrap())
}

/// Moves `alpha` away and puts a second folder beside it with `pointer` as its `.git` file.
fn moved_alpha_with_second_folder(
    fx: &Fixture,
    pointer: impl Fn(&str) -> String,
) -> (PathBuf, PathBuf, PathBuf) {
    let old = fx.add_worktree("alpha", false);
    let new = fx.mv(&old, "workspace/moved");
    let second = fx.ws.join("second");
    fs::create_dir(&second).unwrap();
    let original = fs::read_to_string(new.join(".git")).unwrap();
    fs::write(second.join(".git"), pointer(original.trim_end())).unwrap();
    (old, new, second)
}

#[test]
fn second_claimant_is_counted_however_git_accepts_its_pointer() {
    for ending in ["\r\n", "\n\r\n\n", ""] {
        let fx = Fixture::new();
        let (old, new, second) =
            moved_alpha_with_second_folder(&fx, |line| format!("{line}{ending}"));
        assert_eq!(git_dir_of(&second), git_dir_of(&new), "{ending:?}");

        let report = fx.scan();
        assert_eq!(entry(&report, &old).moved_to, None, "{ending:?}");
    }
}

#[test]
fn pointer_git_rejects_is_not_a_claimant() {
    let fx = Fixture::new();
    let (old, new, second) = moved_alpha_with_second_folder(&fx, |line| format!("{line} \n"));
    assert_eq!(git_dir_of(&second), None);

    let report = fx.scan();
    assert_eq!(
        entry(&report, &old).moved_to.as_ref(),
        Some(&entry(&report, &new).worktree_id)
    );
}

#[test]
fn second_claimant_through_a_symlinked_git_directory_is_counted() {
    let fx = Fixture::new();
    let (old, new, second) = moved_alpha_with_second_folder(&fx, str::to_owned);
    fs::remove_file(second.join(".git")).unwrap();
    symlink(git_dir_of(&new).unwrap(), second.join(".git")).unwrap();
    assert_eq!(git_dir_of(&second), git_dir_of(&new));

    assert_eq!(entry(&fx.scan(), &old).moved_to, None);
}

/// Git passes over a `.git` folder that is not a Git directory, so running it there answers
/// for the copy around it.
#[test]
fn second_claimant_behind_a_git_folder_git_passes_over_is_counted() {
    for head in [None, Some("ref: main\n")] {
        let fx = Fixture::new();
        let old = fx.add_worktree("alpha", false);
        let new = fx.mv(&old, "workspace/moved");
        let copy = fx.root.join("copy");
        let inner = copy.join("inner");
        fs::create_dir_all(inner.join(".git")).unwrap();
        if let Some(head) = head {
            fs::create_dir(inner.join(".git/objects")).unwrap();
            fs::create_dir(inner.join(".git/refs")).unwrap();
            fs::write(inner.join(".git/HEAD"), head).unwrap();
        }
        fs::copy(new.join(".git"), copy.join(".git")).unwrap();
        assert_eq!(git_dir_of(&inner), git_dir_of(&new), "{head:?}");

        let report = audit_roots(&[fx.ws.clone(), inner], &AuditOptions::default());
        for wt in report.stores.iter().flat_map(|st| &st.worktrees) {
            assert_eq!(wt.moved_to, None, "{head:?}: {wt:?}");
        }
    }
}

#[test]
fn a_move_is_linked_with_other_repositories_inside_and_around_it() {
    let fx = Fixture::new();
    let old = fx.add_worktree("alpha", false);
    let new = fx.mv(&old, "workspace/moved");
    let nested = new.join("nested");
    fs::create_dir(&nested).unwrap();
    git(&nested, &["init", "-b", "main"]);
    // The workspace is inside another repository, which tracks a file there.
    git(&fx.root, &["init", "-b", "main"]);
    fs::write(fx.ws.join("notes.txt"), "notes\n").unwrap();
    git(&fx.root, &["add", "workspace/notes.txt"]);

    let report = fx.scan();
    let entries: Vec<&WorktreeReport> = report.stores.iter().flat_map(|st| &st.worktrees).collect();
    let at = |path: &Path| {
        let found = entries
            .iter()
            .find(|wt| wt.path.as_deref() == path.to_str());
        found.unwrap_or_else(|| panic!("{path:?}: {entries:?}"))
    };
    at(&nested);
    at(&fx.root);
    assert_eq!(at(&old).moved_to.as_ref(), Some(&at(&new).worktree_id));
}

#[test]
fn second_claimant_spelled_in_another_case_is_counted() {
    let fx = Fixture::new();
    let (old, new, second) = moved_alpha_with_second_folder(&fx, |line| {
        line.replace("worktrees/alpha", "worktrees/ALPHA")
    });
    // Only a case-insensitive file system lets Git follow this pointer.
    if git_dir_of(&second).is_none() {
        return;
    }
    assert!(new.exists());

    assert_eq!(entry(&fx.scan(), &old).moved_to, None);
}

#[test]
fn pointer_through_a_symlink_is_resolved_on_disk() {
    let fx = Fixture::new();
    let alpha = fx.add_worktree("alpha", false);
    let beta = fx.add_worktree("beta", false);
    let new = fx.mv(&alpha, "workspace/moved");
    fs::remove_dir_all(&beta).unwrap();

    // `<common>/link/../worktrees/alpha` reads as alpha but leads to beta on disk.
    let common = fx.app.join(".git");
    let other = fx.root.join("other");
    fs::create_dir_all(other.join("child")).unwrap();
    fs::create_dir_all(other.join("worktrees")).unwrap();
    symlink(common.join("worktrees/beta"), other.join("worktrees/alpha")).unwrap();
    symlink(other.join("child"), common.join("link")).unwrap();
    fs::write(
        new.join(".git"),
        format!("gitdir: {}/link/../worktrees/alpha\n", common.display()),
    )
    .unwrap();
    assert_eq!(git_dir_of(&new), Some(common.join("worktrees/beta")));

    let report = fx.scan();
    assert_eq!(entry(&report, &alpha).moved_to, None);
    assert_eq!(
        entry(&report, &beta).moved_to.as_ref(),
        Some(&entry(&report, &new).worktree_id)
    );
}

/// A `git` that cannot resolve the common directory of the folder named `name`.
fn git_failing_to_resolve(fx: &Fixture, name: &str) -> PathBuf {
    let wrapper = fx.root.join("git-wrapper");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\ncase \"$PWD $*\" in */{name}\\ *--git-common-dir*) exit 128;; esac\nexec git \"$@\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    wrapper
}

#[test]
fn unresolved_folder_that_may_claim_the_registration_prevents_the_link() {
    let fx = Fixture::new();
    let (old, _, _) = moved_alpha_with_second_folder(&fx, |line| format!("{line}\n"));

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(git_failing_to_resolve(&fx, "second")),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 2);
    assert_eq!(entry(&report, &old).moved_to, None);
}

#[test]
fn unresolved_folder_that_cannot_claim_the_registration_keeps_the_link() {
    let fx = Fixture::new();
    let old = fx.add_worktree("alpha", false);
    let new = fx.mv(&old, "workspace/moved");
    let unrelated = fx.ws.join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    git(&unrelated, &["init", "-b", "main"]);

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(git_failing_to_resolve(&fx, "unrelated")),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 2);
    assert_eq!(
        entry(&report, &old).moved_to.as_ref(),
        Some(&entry(&report, &new).worktree_id)
    );
}

/// Runs the CLI with a deadline, so that a blocked read fails the test instead of hanging it.
fn scan_within(fx: &Fixture, limit: Duration) -> (i32, serde_json::Value) {
    let report = fx.root.join("report.json");
    // Git itself blocks on some of these files, so every call needs a limit.
    let per_call = common::HUNG_CALL_LIMIT.as_secs().to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_straytree"))
        .args(["--json", "--timeout", &per_call])
        .arg(&fx.ws)
        .stdout(fs::File::create(&report).unwrap())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > limit {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("scan still running after {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    // Without the repository the callers' checks would pass without testing anything.
    assert_eq!(json["stores"].as_array().unwrap().len(), 1, "{json}");
    (status.code().unwrap(), json)
}

/// A registration Git does not list, whose `gitdir` is `special`, claimed by a folder.
fn claim_unlisted_registration(fx: &Fixture, special: impl Fn(&Path)) {
    let registration = fx.app.join(".git/worktrees/.shadow");
    fs::create_dir_all(&registration).unwrap();
    special(&registration.join("gitdir"));
    let folder = fx.ws.join("shadow");
    fs::create_dir(&folder).unwrap();
    fs::write(
        folder.join(".git"),
        format!("gitdir: {}\n", registration.display()),
    )
    .unwrap();
}

fn special_files() -> [fn(&Path); 5] {
    [
        |path| {
            assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
        },
        |path| symlink("/dev/zero", path).unwrap(),
        |path| fs::create_dir(path).unwrap(),
        |path| symlink(path, path).unwrap(),
        |path| {
            UnixListener::bind(path).map(drop).unwrap_or_else(|_| {
                // The path is too long for a socket address.
                symlink("/dev/null", path).unwrap();
            });
        },
    ]
}

#[test]
fn registration_file_git_skips_cannot_hang_the_scan() {
    for (case, make) in special_files().into_iter().enumerate() {
        let fx = Fixture::new();
        fx.add_worktree("alpha", false);
        claim_unlisted_registration(&fx, make);
        // Git cannot enumerate the registrations, so only our reader opens the file.
        let worktrees = fx.app.join(".git/worktrees");
        fs::set_permissions(&worktrees, fs::Permissions::from_mode(0o111)).unwrap();

        let (code, _) = scan_within(&fx, Duration::from_secs(30));
        fs::set_permissions(&worktrees, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code, 2, "case {case}");
    }
}

#[test]
fn registration_file_that_cannot_be_read_safely_prevents_links() {
    for (case, make) in special_files().into_iter().enumerate() {
        let fx = Fixture::new();
        let old = fx.add_worktree("alpha", false);
        fx.mv(&old, "workspace/moved");
        claim_unlisted_registration(&fx, make);

        let (_, json) = scan_within(&fx, Duration::from_secs(30));
        // Git may fail to list worktrees here; either way nothing is linked.
        assert!(
            !json.to_string().contains("moved_to"),
            "case {case}: {json}"
        );
    }
}

#[test]
fn pointer_file_larger_than_git_accepts_is_not_a_claimant() {
    let fx = Fixture::new();
    let (old, new, second) =
        moved_alpha_with_second_folder(&fx, |line| format!("{line}{}", "\n".repeat(32 << 20)));
    assert_eq!(git_dir_of(&second), None);

    let report = fx.scan();
    assert_eq!(
        entry(&report, &old).moved_to.as_ref(),
        Some(&entry(&report, &new).worktree_id)
    );
}

#[test]
fn pointer_file_of_the_largest_size_git_accepts_is_a_claimant() {
    let fx = Fixture::new();
    let (old, new, second) = moved_alpha_with_second_folder(&fx, |line| {
        format!("{line}{}", "\n".repeat((1 << 20) - line.len()))
    });
    assert_eq!(git_dir_of(&second), git_dir_of(&new));

    assert_eq!(entry(&fx.scan(), &old).moved_to, None);
}

/// Another repository, `workspace/<name>`, with a registered worktree outside the scan root.
fn other_repository(fx: &Fixture, name: &str) -> (PathBuf, PathBuf) {
    let repo = fx.ws.join(name);
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["commit", "--allow-empty", "-m", "first"]);
    let outside = fx.root.join(format!("{name}-outside"));
    git(
        &repo,
        &["worktree", "add", "-b", "side", outside.to_str().unwrap()],
    );
    (repo, outside)
}

fn assert_no_link_whatever_the_jobs(roots: &[PathBuf]) {
    for jobs in [1, 8] {
        let report = audit_roots(
            roots,
            &AuditOptions {
                jobs: Some(jobs),
                ..AuditOptions::default()
            },
        );
        for wt in report.stores.iter().flat_map(|st| &st.worktrees) {
            assert_eq!(wt.moved_to, None, "jobs {jobs}: {wt:?}");
        }
    }
}

#[test]
fn claim_from_another_repository_outside_the_scan_root_prevents_the_link() {
    // One name sorts before `app` and one after, so both store orders are covered.
    for name in ["aaa", "zzz"] {
        let fx = Fixture::new();
        let old = fx.add_worktree("alpha", false);
        let new = fx.mv(&old, "workspace/moved");
        let (_, outside) = other_repository(&fx, name);
        fs::copy(new.join(".git"), outside.join(".git")).unwrap();

        assert_no_link_whatever_the_jobs(std::slice::from_ref(&fx.ws));
    }
}

#[test]
fn claim_from_a_submodule_outside_the_scan_root_prevents_the_link() {
    let fx = Fixture::new();
    let old = fx.add_worktree("alpha", false);
    let new = fx.mv(&old, "workspace/moved");
    let (repo, outside) = other_repository(&fx, "zzz");
    let source = fx.root.join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-b", "main"]);
    git(&source, &["commit", "--allow-empty", "-m", "first"]);
    git(
        &outside,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            source.to_str().unwrap(),
            "sub",
        ],
    );
    git(&outside, &["commit", "-m", "add submodule"]);
    assert!(repo.exists());
    fs::copy(new.join(".git"), outside.join("sub/.git")).unwrap();

    assert_no_link_whatever_the_jobs(std::slice::from_ref(&fx.ws));
}

#[test]
fn claim_from_the_checkout_around_a_scan_root_prevents_the_link() {
    let fx = Fixture::new();
    let old = fx.add_worktree("alpha", false);
    let new = fx.mv(&old, "workspace/moved");
    let around = fx.root.join("around");
    let inner = around.join("inner");
    fs::create_dir_all(inner.join("repo")).unwrap();
    git(&inner.join("repo"), &["init", "-b", "main"]);
    fs::copy(new.join(".git"), around.join(".git")).unwrap();

    assert_no_link_whatever_the_jobs(&[fx.ws.clone(), inner]);
}
