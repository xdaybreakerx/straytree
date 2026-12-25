//! A registered folder that no longer holds that registration's checkout: what the
//! registration records is reported, because nothing else may still point at it.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use straytree::audit::{AuditOptions, audit_roots};
use straytree::identity::IdentityKey;
use straytree::model::Report;
use straytree::render::render_human_report;
use tempfile::TempDir;

mod common;

const UNPUSHED: &str = "detached_tip_outside_cached_refs";
const STALE: &str = "stale_worktree_registration";
const LEAD: &str = "old registration for this folder";
/// What `--verbose` says on the registration's own row.
const OWN_ROW: &str = "the folder now holds a different checkout";
const EMPTIED: &str = "folder is no longer a checkout";
const ELSEWHERE: &str = "this registration points to another repository's checkout";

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

    /// Worktrees `a` and `b`, with a commit that only `b` has.
    fn pair(&self, detached: bool) -> (PathBuf, PathBuf) {
        let a = self.add_worktree("a", detached);
        let b = self.add_worktree("b", detached);
        commit(&b, "only-in-b.txt");
        (a, b)
    }

    fn scan(&self) -> Report {
        self.scan_with(AuditOptions::default())
    }

    fn scan_with(&self, opts: AuditOptions) -> Report {
        audit_roots(std::slice::from_ref(&self.ws), &opts)
    }

    /// A `git` that fails when its folder and arguments match the shell `pattern`.
    fn failing_git(&self, pattern: &str) -> PathBuf {
        self.fake_git(pattern, "exit 128")
    }

    /// A `git` that does `action` instead where its folder and arguments match `pattern`.
    fn fake_git(&self, pattern: &str, action: &str) -> PathBuf {
        let wrapper = self.root.join("git-wrapper");
        fs::write(
            &wrapper,
            format!("#!/bin/sh\ncase \"$PWD $*\" in {pattern}) {action};; esac\nexec git \"$@\"\n"),
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        wrapper
    }
}

fn commit(dir: &Path, file: &str) -> String {
    fs::write(dir.join(file), "work\n").unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-m", file]);
    git(dir, &["rev-parse", "HEAD"])
}

fn copy_over(from: &Path, to: &Path) {
    fs::remove_dir_all(to).unwrap();
    let status = Command::new("cp")
        .arg("-R")
        .args([from, to])
        .status()
        .unwrap();
    assert!(status.success());
}

fn move_over(from: &Path, to: &Path) {
    fs::remove_dir_all(to).unwrap();
    fs::rename(from, to).unwrap();
}

fn worktrees(report: &Report) -> Vec<Value> {
    serde_json::to_value(report).unwrap()["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .clone()
}

fn entries_at(report: &Report, path: &Path) -> Vec<Value> {
    worktrees(report)
        .into_iter()
        .filter(|wt| wt["path"].as_str() == path.to_str())
        .collect()
}

/// The checkout now at `path`, then the registration it replaced.
fn replaced_pair(report: &Report, path: &Path) -> (Value, Value) {
    let [now, old]: [Value; 2] = entries_at(report, path)
        .try_into()
        .unwrap_or_else(|all| panic!("expected two entries at {path:?}: {all:?}"));
    assert!(now.get("stale").is_none(), "{now}");
    assert!(now.get("replaced_by").is_none(), "{now}");
    assert_eq!(old["stale"], true, "{old}");
    assert_eq!(old["replaced_by"], now["worktree_id"], "{old}");
    (now, old)
}

fn codes(wt: &Value) -> Vec<&str> {
    wt["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect()
}

/// How many commits the whole report counts as detached and unpushed.
fn unpushed_findings(report: &Report) -> usize {
    worktrees(report)
        .iter()
        .flat_map(codes)
        .filter(|&code| code == UNPUSHED)
        .count()
}

fn both_views(report: &Report) -> [String; 2] {
    [false, true].map(|verbose| {
        let out = render_human_report(report, verbose, false);
        let lower = out.to_lowercase();
        assert!(!lower.contains("prune"), "{out}");
        assert!(!lower.contains("safe to"), "{out}");
        out
    })
}

/// `--verbose` wraps at 100 columns, so long phrases are compared with the wrapping undone.
fn unwrapped(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn row<'a>(short: &'a str, name: &str) -> &'a str {
    let rows: Vec<&str> = short
        .lines()
        .filter(|l| l.starts_with(&format!("  {name} ")))
        .collect();
    assert_eq!(rows.len(), 1, "one row for {name}: {short}");
    rows[0]
}

fn assert_holds_unpushed_commit(old: &Value) {
    assert_eq!(old["head"]["kind"], "detached", "{old}");
    assert_eq!(old["detached"], true, "{old}");
    assert!(old["tip_committed_unix"].is_i64(), "{old}");
    assert_eq!(codes(old), [STALE, UNPUSHED], "{old}");
    assert_eq!(old["findings"][1]["commit_count"], 1, "{old}");
    // The folder's `HEAD` is another worktree's, so no command is offered to run there.
    assert!(old["findings"][1].get("next_check").is_none(), "{old}");
}

#[test]
fn folder_copied_over_a_deleted_worktree_reports_its_commit() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    copy_over(&a, &b);

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.summary.review, 1);
    assert_eq!(report.summary.worktrees_scanned, 4);
    let (now, old) = replaced_pair(&report, &b);
    assert_holds_unpushed_commit(&old);
    assert_eq!(codes(&now), ["detached_head_clean_on_cached_ref"]);
    assert!(old.get("moved_to").is_none());

    let [short, verbose] = both_views(&report);
    let phrase = format!("{LEAD} still records 1 commit not on any remote (detached)");
    assert!(row(&short, "b").contains(&phrase), "{short}");
    assert!(
        short.contains("1 needs a look · 0 couldn't check · 2 nothing found (exit 1)"),
        "{short}"
    );
    let own = format!("{OWN_ROW}; this registration still records 1 commit not on any remote");
    assert!(unwrapped(&verbose).contains(&own), "{verbose}");
}

#[test]
fn folder_moved_over_a_deleted_worktree_reports_its_commit() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    move_over(&a, &b);

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    let (now, old) = replaced_pair(&report, &b);
    assert_holds_unpushed_commit(&old);
    let moved = &entries_at(&report, &a)[0];
    assert_eq!(moved["moved_to"], now["worktree_id"]);
    assert!(moved.get("replaced_by").is_none());
    assert_eq!(unpushed_findings(&report), 1);

    let [short, _] = both_views(&report);
    let row = row(&short, "b");
    assert!(row.contains("folder moved here from a"), "{short}");
    assert!(
        row.contains(&format!("{LEAD} still records 1 commit")),
        "{short}"
    );
}

#[test]
fn replaced_branch_registration_keeps_its_branch_and_commits() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(false);
    copy_over(&a, &b);

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    let (now, old) = replaced_pair(&report, &b);
    let store = &serde_json::to_value(&report).unwrap()["stores"][0];
    let branch = |id: &Value| {
        store["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|br| &br["branch_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(branch(&now["head"]["branch_id"])["label"], "a");
    let kept = branch(&old["head"]["branch_id"]);
    assert_eq!(kept["label"], "b");
    assert_eq!(kept["outside_cached_count"], 1);
    assert!(kept.get("worktree_id").is_none(), "{kept}");
    assert_eq!(codes(&old), [STALE]);
    assert!(old["tip_committed_unix"].is_i64());

    let [short, verbose] = both_views(&report);
    let phrase = format!("{LEAD} still records branch b");
    assert!(row(&short, "b").contains(&phrase), "{short}");
    assert!(
        short.contains("app · branch b") && short.contains("1 commit not on any remote"),
        "{short}"
    );
    let own = format!("{OWN_ROW}; this registration is still recorded");
    assert!(unwrapped(&verbose).contains(&own), "{verbose}");
}

#[test]
fn replaced_registration_on_a_cached_commit_claims_no_unpushed_work() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", true);
    let b = fx.add_worktree("b", true);
    copy_over(&a, &b);

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    let (_, old) = replaced_pair(&report, &b);
    assert_eq!(old["head"]["kind"], "detached");
    assert_eq!(codes(&old), [STALE]);
    let [short, _] = both_views(&report);
    assert!(
        row(&short, "b").contains(&format!("{LEAD} is still recorded")),
        "{short}"
    );
}

#[test]
fn missing_detached_worktree_reports_its_unpushed_commit() {
    let fx = Fixture::new();
    let gone = fx.add_worktree("gone", true);
    commit(&gone, "lost.txt");
    let pushed = fx.add_worktree("pushed", true);
    fs::remove_dir_all(&gone).unwrap();
    fs::remove_dir_all(&pushed).unwrap();

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    assert_holds_unpushed_commit(&entries_at(&report, &gone)[0]);
    assert_eq!(codes(&entries_at(&report, &pushed)[0]), [STALE]);
    let [short, _] = both_views(&report);
    assert!(
        row(&short, "gone").contains("1 commit not on any remote (detached)"),
        "{short}"
    );
}

#[test]
fn moved_detached_worktree_counts_its_commit_once() {
    let fx = Fixture::new();
    let old = fx.add_worktree("probe", true);
    commit(&old, "probe.txt");
    let new = fx.ws.join("probe-moved");
    fs::rename(&old, &new).unwrap();

    let report = fx.scan();
    assert_eq!(codes(&entries_at(&report, &old)[0]), [STALE]);
    assert_eq!(codes(&entries_at(&report, &new)[0]), [UNPUSHED]);
}

#[test]
fn two_replaced_registrations_are_each_reported() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    let c = fx.add_worktree("c", true);
    let d = fx.add_worktree("d", true);
    commit(&d, "only-in-d.txt");
    copy_over(&a, &b);
    copy_over(&c, &d);

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    for folder in [&b, &d] {
        assert_holds_unpushed_commit(&replaced_pair(&report, folder).1);
    }
    let [short, _] = both_views(&report);
    for name in ["b", "d"] {
        assert!(row(&short, name).contains(LEAD), "{short}");
    }
}

#[test]
fn swapped_folders_link_each_replaced_registration() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    commit(&a, "only-in-a.txt");
    let aside = fx.ws.join("aside");
    fs::rename(&a, &aside).unwrap();
    fs::rename(&b, &a).unwrap();
    fs::rename(&aside, &b).unwrap();

    let report = fx.scan();
    // Both registrations are out of date, though both checkouts were found.
    assert_eq!(report.exit_code, 1);
    let (now_a, old_a) = replaced_pair(&report, &a);
    let (now_b, old_b) = replaced_pair(&report, &b);
    assert_eq!(old_a["moved_to"], now_b["worktree_id"]);
    assert_eq!(old_b["moved_to"], now_a["worktree_id"]);
    // Each commit is where its folder is now.
    assert_eq!(unpushed_findings(&report), 2);
    assert_eq!(codes(&now_a), [UNPUSHED]);
    assert_eq!(codes(&now_b), [UNPUSHED]);
    let [short, _] = both_views(&report);
    assert!(
        row(&short, "a").contains("folder moved here from b"),
        "{short}"
    );
    assert!(!short.contains(LEAD), "{short}");
}

#[test]
fn swapped_branch_folders_suggest_no_missing_work() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", false);
    let b = fx.add_worktree("b", false);
    for (folder, branch) in [(&a, "a"), (&b, "b")] {
        git(folder, &["push", "-u", "origin", branch]);
    }
    let aside = fx.ws.join("aside");
    fs::rename(&a, &aside).unwrap();
    fs::rename(&b, &a).unwrap();
    fs::rename(&aside, &b).unwrap();

    let report = fx.scan();
    assert_eq!(report.exit_code, 1);
    let [short, verbose] = both_views(&report);
    assert!(
        row(&short, "a").ends_with("folder moved here from b (old registration)"),
        "{short}"
    );
    assert!(
        row(&short, "b").ends_with("folder moved here from a (old registration)"),
        "{short}"
    );
    for out in [&short, &verbose] {
        assert!(!out.contains("folder missing"), "{out}");
        assert!(!out.contains("old registration for this folder"), "{out}");
        assert!(!out.contains(OWN_ROW), "{out}");
    }
}

#[test]
fn failed_read_of_the_folder_head_shows_it_as_unknown() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(false);
    copy_over(&a, &b);

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(fx.failing_git("*/b\\ *symbolic-ref*")),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 2);
    let (now, old) = replaced_pair(&report, &b);
    assert!(now.get("head").is_none(), "{now}");
    assert_eq!(old["head"]["kind"], "branch");
    assert_eq!(codes(&old), [STALE]);
    let store = &serde_json::to_value(&report).unwrap()["stores"][0];
    assert_eq!(
        store["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["failure_context"] == "common_dir_check")
            .count(),
        1
    );
}

#[test]
fn failed_checks_of_a_replaced_commit_are_reported() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    let oid = git(&b, &["rev-parse", "HEAD"]);
    copy_over(&a, &b);

    for (command, context) in [
        ("rev-list", "detached_commit_check"),
        ("log", "tip_timestamp_check"),
    ] {
        let report = fx.scan_with(AuditOptions {
            git_bin: Some(fx.failing_git(&format!("*\\ {command}\\ *{oid}*"))),
            ..AuditOptions::default()
        });
        assert_eq!(report.exit_code, 2, "{command}");
        let (_, old) = replaced_pair(&report, &b);
        assert_eq!(codes(&old)[0], STALE, "{old}");
        assert!(
            old["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["failure_context"] == context),
            "{old}"
        );
        let [short, _] = both_views(&report);
        assert!(short.contains("old registration: "), "{short}");
        assert!(short.contains(LEAD), "{short}");
    }
}

/// Git reads an oversized `gitdir`; the scan does not, so it cannot tell whose checkout
/// the folder is.
#[test]
fn unreadable_replaced_registration_leaves_the_branch_unknown_and_keeps_the_commit() {
    for detached in [true, false] {
        let fx = Fixture::new();
        let (a, b) = fx.pair(detached);
        copy_over(&a, &b);
        let pointer = fx.app.join(".git/worktrees/a/gitdir");
        let padded = fs::read_to_string(&pointer).unwrap() + &"\n".repeat(2 << 20);
        fs::write(&pointer, padded).unwrap();

        let report = fx.scan();
        assert_eq!(report.exit_code, 2);
        let entries = entries_at(&report, &b);
        assert_eq!(entries.len(), 1, "{entries:?}");
        if detached {
            assert!(codes(&entries[0]).contains(&UNPUSHED), "{entries:?}");
        } else {
            assert!(entries[0].get("head").is_none(), "{entries:?}");
        }
    }
}

#[test]
fn redacted_reports_name_nothing() {
    let fx = Fixture::new();
    let a = fx.add_worktree("private-first", true);
    let b = fx.add_worktree("private-second", true);
    let oid = commit(&b, "private-file.txt");
    let c = fx.add_worktree("private-third", false);
    let d = fx.add_worktree("private-fourth", false);
    copy_over(&a, &b);
    copy_over(&c, &d);

    let report = fx.scan_with(AuditOptions {
        redact: true,
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 1);
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"replaced_by\":\"wt-"), "{json}");
    let [short, verbose] = both_views(&report);
    assert!(
        short.contains("old registration for this folder still records branch br-"),
        "{short}"
    );
    for output in [&json, &short, &verbose] {
        for secret in ["private-", fx.root.to_str().unwrap(), &oid[..7]] {
            assert!(!output.contains(secret), "{secret} leaked: {output}");
        }
    }
}

#[test]
fn identity_keys_are_stable_and_tell_the_two_entries_apart() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    let key = IdentityKey::from_bytes(vec![7; 32]).unwrap();
    let scan = |redact| {
        fx.scan_with(AuditOptions {
            redact,
            identity_key: Some(key.clone()),
            ..AuditOptions::default()
        })
    };
    let before = entries_at(&scan(false), &b)[0]["worktree_key"].clone();
    copy_over(&a, &b);

    let report = scan(false);
    let (now, old) = replaced_pair(&report, &b);
    assert_eq!(now["worktree_key"], before);
    assert_ne!(old["worktree_key"], before);
    let keys = |report: &Report| -> Vec<String> {
        worktrees(report)
            .iter()
            .map(|wt| wt["worktree_key"].as_str().unwrap().to_owned())
            .collect()
    };
    let first = keys(&report);
    assert_eq!(first.iter().collect::<BTreeSet<_>>().len(), first.len());
    assert_eq!(keys(&scan(false)), first);
    assert_eq!(keys(&scan(true)), first);
}

#[test]
fn replaced_entries_do_not_depend_on_jobs() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    copy_over(&a, &b);
    let other = fx.ws.join("other");
    git(&fx.root, &["init", "-b", "main", other.to_str().unwrap()]);
    commit(&other, "other.txt");

    let report = |jobs| {
        serde_json::to_value(fx.scan_with(AuditOptions {
            jobs: Some(jobs),
            now_unix: Some(2_000_000_000),
            ..AuditOptions::default()
        }))
        .unwrap()
    };
    let one = report(1);
    assert_eq!(one["summary"]["stores_scanned"], 2);
    assert_eq!(report(8), one);
}

#[test]
fn processes_are_matched_to_the_checkout_not_the_replaced_registration() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    copy_over(&a, &b);
    let mut sleeper = Command::new("sleep")
        .arg("60")
        .current_dir(&b)
        .spawn()
        .unwrap();

    let report = fx.scan_with(AuditOptions {
        processes: true,
        ..AuditOptions::default()
    });
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();

    let (now, old) = replaced_pair(&report, &b);
    assert_eq!(now["live_process_count"], 1, "{now}");
    assert_eq!(old["live_process_count"], 0, "{old}");
    assert_eq!(report.summary.live_processes, 1);
}

/// The only entry of the fixture's own store at `path`.
fn only_entry(report: &Report, path: &Path) -> Value {
    let store = store_of(report, "app");
    let mut found = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|wt| wt["path"].as_str() == path.to_str());
    let wt = found.next().expect("entry").clone();
    assert!(found.next().is_none(), "{store}");
    wt
}

/// The store whose Git directory is under the folder `name`.
fn store_of(report: &Report, name: &str) -> Value {
    serde_json::to_value(report).unwrap()["stores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|st| {
            st["path"]
                .as_str()
                .unwrap()
                .contains(&format!("/{name}/.git"))
        })
        .unwrap_or_else(|| panic!("no store {name}"))
        .clone()
}

/// A repository at `path` holding one uncommitted file.
fn init_with_work(path: &Path) {
    fs::create_dir_all(path).unwrap();
    git(path, &["init", "-b", "main"]);
    commit(path, "theirs.txt");
    fs::write(path.join("draft.txt"), "draft\n").unwrap();
}

/// `b`'s commit is reported, and the replaced entry names nothing in this store.
fn assert_replaced_alone(report: &Report, path: &Path, lead: &str) {
    assert_ne!(report.exit_code, 0);
    let old = only_entry(report, path);
    assert_eq!(old["stale"], true, "{old}");
    assert!(old.get("replaced_by").is_none(), "{old}");
    assert_holds_unpushed_commit(&old);
    let [short, verbose] = both_views(report);
    // What sat in the folder before is not known where another repository is there.
    let (summary, own) = if lead == ELSEWHERE {
        let phrase =
            format!("{lead}; it records 1 commit not on any remote (detached, stale registration)");
        (phrase.clone(), phrase)
    } else {
        (
            format!(
                "this {lead}; its registration still records 1 commit not on any remote (detached)"
            ),
            format!("the {lead}; this registration still records 1 commit not on any remote"),
        )
    };
    assert!(short.contains(&summary), "{short}");
    assert!(unwrapped(&verbose).contains(&own), "{verbose}");
    assert!(!short.contains("folder missing"), "{short}");
}

#[test]
fn a_clone_in_the_folder_is_audited_and_the_commit_reported() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    fs::remove_dir_all(&b).unwrap();
    git(
        &fx.ws,
        &["clone", fx.root.join("origin.git").to_str().unwrap(), "b"],
    );
    fs::write(b.join("draft.txt"), "draft\n").unwrap();

    let report = fx.scan();
    assert_replaced_alone(&report, &b, ELSEWHERE);
    let clone = store_of(&report, "b");
    assert_eq!(
        clone["worktrees"][0]["findings"][0]["code"],
        "dirty_worktree"
    );
}

#[test]
fn another_repositorys_checkout_in_the_folder_is_not_read_as_the_old_one() {
    type Put = fn(&Fixture, &Path);
    let cases: [(&str, Put); 3] = [
        ("init", |_, b| init_with_work(b)),
        ("worktree", |fx, b| {
            let other = fx.ws.join("other");
            init_with_work(&other);
            git(
                &other,
                &["worktree", "add", "--detach", b.to_str().unwrap()],
            );
        }),
        ("submodule", |fx, b| {
            let origin = fx.root.join("origin.git");
            git(
                &fx.app,
                &[
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    origin.to_str().unwrap(),
                    "sub",
                ],
            );
            // A submodule keeps its Git directory in the superproject.
            let module = fx.app.join(".git/modules/sub");
            git(&module, &["config", "core.worktree", b.to_str().unwrap()]);
            fs::create_dir(b).unwrap();
            fs::write(b.join(".git"), format!("gitdir: {}\n", module.display())).unwrap();
        }),
    ];
    for (name, put) in cases {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", true);
        commit(&b, "only-in-b.txt");
        fs::remove_dir_all(&b).unwrap();
        put(&fx, &b);

        let report = fx.scan();
        let old = only_entry(&report, &b);
        assert_eq!(old["stale"], true, "{name}: {old}");
        assert_replaced_alone(&report, &b, ELSEWHERE);
    }
}

#[test]
fn a_clone_outside_the_scanned_folders_is_still_audited() {
    let fx = Fixture::new();
    let outside = fx.root.join("elsewhere/b");
    git(
        &fx.app,
        &["worktree", "add", "--detach", outside.to_str().unwrap()],
    );
    commit(&outside, "only-in-b.txt");
    fs::remove_dir_all(&outside).unwrap();
    init_with_work(&outside);

    let one = |jobs| {
        fx.scan_with(AuditOptions {
            jobs: Some(jobs),
            now_unix: Some(2_000_000_000),
            ..AuditOptions::default()
        })
    };
    let report = one(1);
    assert_replaced_alone(&report, &outside, ELSEWHERE);
    assert_eq!(report.summary.stores_scanned, 2);
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .contains("dirty_worktree")
    );
    assert_eq!(
        serde_json::to_value(one(8)).unwrap(),
        serde_json::to_value(report).unwrap()
    );
}

/// Git calls a folder without `.git` prunable, unless the worktree is locked.
#[test]
fn a_folder_that_is_no_longer_a_checkout_is_not_called_missing() {
    for locked in [false, true] {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", true);
        commit(&b, "only-in-b.txt");
        if locked {
            git(&fx.app, &["worktree", "lock", b.to_str().unwrap()]);
        }
        fs::remove_dir_all(&b).unwrap();
        fs::create_dir(&b).unwrap();
        fs::write(b.join("notes.txt"), "notes\n").unwrap();

        let report = fx.scan();
        assert_replaced_alone(&report, &b, EMPTIED);
        assert_eq!(report.exit_code, 1);
    }
}

#[test]
fn a_checkout_moved_away_before_a_clone_took_its_folder_is_linked() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    let moved = fx.ws.join("moved");
    fs::rename(&b, &moved).unwrap();
    init_with_work(&b);

    let report = fx.scan();
    let old = only_entry(&report, &b);
    assert_eq!(old["moved_to"], only_entry(&report, &moved)["worktree_id"]);
    assert_eq!(codes(&old), [STALE]);
    assert_eq!(codes(&only_entry(&report, &moved)), [UNPUSHED]);
}

#[test]
fn an_odd_git_entry_is_a_failed_check_not_a_replacement() {
    type Spoil = fn(&Path);
    let cases: [(&str, Spoil); 6] = [
        ("junk", |dot_git| fs::write(dot_git, "junk\n").unwrap()),
        ("dangling", |dot_git| {
            fs::write(dot_git, "gitdir: /nowhere/at/all\n").unwrap();
        }),
        ("dangling symlink", |dot_git| {
            std::os::unix::fs::symlink("/nowhere/at/all", dot_git).unwrap();
        }),
        ("empty folder", |dot_git| fs::create_dir(dot_git).unwrap()),
        ("plain folder", |dot_git| {
            fs::write(dot_git, "gitdir: ..\n").unwrap();
        }),
        ("fifo", |dot_git| {
            let fifo = Command::new("mkfifo").arg(dot_git).status().unwrap();
            assert!(fifo.success());
        }),
    ];
    for (name, spoil) in cases {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", true);
        commit(&b, "only-in-b.txt");
        fs::remove_file(b.join(".git")).unwrap();
        spoil(&b.join(".git"));

        let report = fx.scan();
        assert_eq!(report.exit_code, 2, "{name}");
        let entry = only_entry(&report, &b);
        // Git itself calls some of these prunable, which is stale as before.
        assert!(entry.get("replaced_by").is_none(), "{name}: {entry}");
        assert!(codes(&entry).contains(&UNPUSHED), "{name}: {entry}");
        let [short, _] = both_views(&report);
        assert!(!short.contains(LEAD), "{name}: {short}");
        assert!(!short.contains(ELSEWHERE), "{name}: {short}");
        assert!(!short.contains(EMPTIED), "{name}: {short}");
    }
}

#[test]
fn a_moved_repository_has_not_replaced_its_worktrees() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    fs::rename(&fx.app, fx.ws.join("app-moved")).unwrap();

    let report = fx.scan();
    assert_eq!(report.exit_code, 2);
    let store = store_of(&report, "app-moved");
    for wt in store["worktrees"].as_array().unwrap() {
        assert!(wt.get("stale").is_none(), "{wt}");
    }
    let [short, _] = both_views(&report);
    assert!(!short.contains(LEAD), "{short}");
    assert!(!short.contains(EMPTIED), "{short}");
}

/// Ordinary ways to reach a worktree are never read as a replacement.
#[test]
fn ordinary_layouts_are_not_replacements() {
    let fx = Fixture::new();
    fx.add_worktree("plain", true);

    // Relative pointers, both ways.
    let relative = fx.add_worktree("relative", true);
    fs::write(
        relative.join(".git"),
        "gitdir: ../app/.git/worktrees/relative\n",
    )
    .unwrap();

    // Registered through a symlinked parent folder.
    let linked_parent = fx.root.join("alias");
    std::os::unix::fs::symlink(&fx.ws, &linked_parent).unwrap();
    git(
        &fx.app,
        &[
            "worktree",
            "add",
            "--detach",
            linked_parent.join("through-link").to_str().unwrap(),
        ],
    );

    // Moved away, with a symlink left where it was registered.
    let pointed = fx.add_worktree("pointed", true);
    let target = fx.ws.join("pointed-target");
    fs::rename(&pointed, &target).unwrap();
    std::os::unix::fs::symlink(&target, &pointed).unwrap();

    // A Git directory kept apart from its checkout, and a bare repository.
    let apart = fx.ws.join("apart");
    let store = fx.ws.join("apart.git");
    git(
        &fx.root,
        &[
            "init",
            "-b",
            "main",
            "--separate-git-dir",
            store.to_str().unwrap(),
            apart.to_str().unwrap(),
        ],
    );
    commit(&apart, "apart.txt");
    let bare = fx.ws.join("hub.git");
    git(
        &fx.root,
        &[
            "clone",
            "--bare",
            fx.root.join("origin.git").to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    for (repo, name) in [(&apart, "from-apart"), (&bare, "from-hub")] {
        let path = fx.ws.join(name);
        git(
            repo,
            &["worktree", "add", "--detach", path.to_str().unwrap()],
        );
    }

    // `fx.root` is canonical; the scan is also run through the path as it was handed out,
    // which on macOS goes through the `/var` symlink to `/private/var`.
    for root in [
        fx.ws.clone(),
        fx._tmp.path().join("workspace"),
        linked_parent,
    ] {
        let report = audit_roots(&[root], &AuditOptions::default());
        let json = serde_json::to_string(&report).unwrap();
        for absent in ["replaced_by", STALE, "common_dir_check"] {
            assert!(!json.contains(absent), "{absent}: {json}");
        }
        let [short, _] = both_views(&report);
        assert!(!short.contains(LEAD), "{short}");
        assert!(!short.contains(EMPTIED), "{short}");
    }
}

/// Git resolves a `.git` that is a symlink to a pointer file as usual.
#[test]
fn a_symlinked_git_file_is_not_a_replacement() {
    for unpushed in [false, true] {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", true);
        if unpushed {
            commit(&b, "only-in-b.txt");
        }
        fs::rename(b.join(".git"), fx.ws.join("pointer")).unwrap();
        std::os::unix::fs::symlink("../pointer", b.join(".git")).unwrap();

        let report = fx.scan();
        assert_eq!(report.exit_code, i32::from(unpushed));
        let entry = only_entry(&report, &b);
        assert!(entry.get("stale").is_none(), "{entry}");
        assert_eq!(unpushed_findings(&report), usize::from(unpushed));
        let [short, _] = both_views(&report);
        assert!(!short.contains(LEAD), "{short}");
    }
}

#[test]
fn a_repository_git_refuses_is_a_failed_check_not_a_replacement() {
    type Put = fn(&Fixture, &Path);
    let clone: Put = |fx, b| {
        let origin = fx.root.join("origin.git");
        git(&fx.ws, &["clone", origin.to_str().unwrap(), "b"]);
        fs::write(b.join(".git/HEAD"), "").unwrap();
    };
    let apart: Put = |fx, b| {
        let store = fx.root.join("apart.git");
        git(
            &fx.root,
            &[
                "init",
                "--separate-git-dir",
                store.to_str().unwrap(),
                b.to_str().unwrap(),
            ],
        );
        fs::write(store.join("HEAD"), "").unwrap();
    };
    // Another worktree of this repository, whose registration Git refuses.
    let sibling: Put = |fx, b| {
        let a = fx.add_worktree("a", true);
        fs::create_dir(b).unwrap();
        fs::copy(a.join(".git"), b.join(".git")).unwrap();
        fs::write(fx.app.join(".git/worktrees/a/HEAD"), "").unwrap();
    };
    for (name, put) in [("clone", clone), ("apart", apart), ("sibling", sibling)] {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", true);
        commit(&b, "only-in-b.txt");
        fs::remove_dir_all(&b).unwrap();
        put(&fx, &b);

        let report = fx.scan();
        assert_eq!(report.exit_code, 2, "{name}");
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("replaced_by"), "{name}: {json}");
        assert!(json.contains("common_dir_check"), "{name}: {json}");
        let [short, verbose] = both_views(&report);
        for out in [&short, &verbose] {
            for claim in [LEAD, ELSEWHERE, EMPTIED] {
                assert!(!out.contains(claim), "{name}: {out}");
            }
        }
        // The registration still records its commit.
        let store = store_of(&report, "app");
        let entry = store["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|wt| wt["path"].as_str() == b.to_str())
            .unwrap();
        assert!(entry.get("stale").is_none(), "{name}: {entry}");
        assert!(codes(entry).contains(&UNPUSHED), "{name}: {entry}");
    }
}

/// A copied repository lists folders that hold the original's checkouts, and never held its own.
#[test]
fn a_copied_repository_claims_no_history_for_the_original_folders() {
    let fx = Fixture::new();
    let feature = fx.add_worktree("feature", true);
    commit(&feature, "work.txt");
    let backup = fx.root.join("backup");
    fs::create_dir(&backup).unwrap();
    let status = Command::new("cp")
        .arg("-R")
        .args([&fx.app, &backup.join("app")])
        .status()
        .unwrap();
    assert!(status.success());

    let report = audit_roots(std::slice::from_ref(&backup), &AuditOptions::default());
    let [short, verbose] = both_views(&report);
    let phrase = format!("{ELSEWHERE}; it records 1 commit not on any remote");
    for out in [&short, &verbose] {
        assert!(unwrapped(out).contains(&phrase), "{out}");
        assert!(!out.contains(LEAD), "{out}");
        assert!(!out.contains("old registration for this folder"), "{out}");
        assert!(!out.contains(OWN_ROW), "{out}");
    }
}

/// Past a broken `.git` folder, Git goes on to the checkout around it and answers for that.
#[test]
fn an_unconfirmed_folder_reports_nothing_read_from_a_parent_checkout() {
    let fx = Fixture::new();
    let b = fx.app.join("b");
    git(
        &fx.app,
        &["worktree", "add", "--detach", b.to_str().unwrap()],
    );
    commit(&b, "only-in-b.txt");
    fs::remove_dir_all(&b).unwrap();
    let origin = fx.root.join("origin.git");
    git(&fx.app, &["clone", origin.to_str().unwrap(), "b"]);
    fs::write(b.join(".git/HEAD"), "").unwrap();
    fs::write(fx.app.join("draft.txt"), "the parent's own\n").unwrap();

    for base_ref in [None, Some("main".to_owned())] {
        let with_base = base_ref.is_some();
        let report = fx.scan_with(AuditOptions {
            base_ref,
            ..AuditOptions::default()
        });
        assert_eq!(report.exit_code, 2);
        let entry = only_entry(&report, &b);
        assert!(entry.get("stale").is_none(), "{entry}");
        assert_eq!(entry["detached"], true, "{entry}");
        assert_eq!(codes(&entry), ["git_command_failed", UNPUSHED], "{entry}");
        assert_eq!(entry["findings"][0]["failure_context"], "status_check");
        assert_eq!(entry["findings"][1]["commit_count"], 1, "{entry}");
        for finding in entry["findings"].as_array().unwrap() {
            assert!(finding.get("next_check").is_none(), "{entry}");
        }
        if with_base {
            let expected = serde_json::json!(
                {"status": "compared", "ahead": 1, "behind": 0, "contained": false}
            );
            assert_eq!(entry["vs_base"], expected, "{entry}");
        }

        let id = entry["worktree_id"].as_str().unwrap();
        let [short, verbose] = both_views(&report);
        for out in [&short, &verbose] {
            assert!(out.contains("changed files not checked"), "{out}");
            assert!(!out.contains("git status failed"), "{out}");
        }
        assert!(!verbose.contains(&format!("next [in {id}")), "{verbose}");
    }
}

/// A linked `.git` that Git cannot open lets it go on to the parent in the same way.
#[test]
fn a_broken_link_to_its_own_registration_is_not_a_confirmed_folder() {
    let fx = Fixture::new();
    let b = fx.app.join("b");
    git(
        &fx.app,
        &["worktree", "add", "--detach", b.to_str().unwrap()],
    );
    let registration = fx.app.join(".git/worktrees/b");
    fs::remove_file(b.join(".git")).unwrap();
    std::os::unix::fs::symlink(&registration, b.join(".git")).unwrap();
    fs::remove_file(registration.join("commondir")).unwrap();
    fs::write(fx.app.join("draft.txt"), "the parent's own\n").unwrap();

    let report = fx.scan();
    assert_eq!(report.exit_code, 2);
    let entry = only_entry(&report, &b);
    assert!(!codes(&entry).contains(&"dirty_worktree"), "{entry}");
}

/// Runs every command printed in `verbose` through `sh`, and returns what the ones under
/// `row` showed. No command may run in `not_in`, where Git would answer for something else.
fn run_commands(verbose: &str, row: &str, not_in: &[&Path]) -> String {
    let sh = |command: &str| {
        for folder in not_in {
            let inside = format!("-C {} ", folder.display());
            assert!(!command.contains(&inside), "{command}\n{verbose}");
        }
        let out = Command::new("sh")
            .args(["-c", command])
            .current_dir("/")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{command}: {}\n{verbose}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    for line in verbose.lines().map(str::trim) {
        if line.starts_with("git -C ") {
            sh(line);
        }
    }
    let shown: Vec<String> = row
        .lines()
        .skip(1)
        .filter(|command| command.starts_with("git -C "))
        .map(sh)
        .collect();
    assert!(!shown.is_empty(), "no command for {row}\n{verbose}");
    shown.join("")
}

/// The row's commands list exactly the commit that the row counts.
fn assert_shows_only(shown: &str, oid: &str) {
    let commits: Vec<&str> = shown
        .lines()
        .filter(|line| {
            line.split_once(' ')
                .is_some_and(|(id, _)| id.len() >= 7 && id.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .collect();
    assert_eq!(commits.len(), 1, "{shown}");
    assert!(
        oid.starts_with(commits[0].split(' ').next().unwrap()),
        "{shown}"
    );
}

#[test]
fn commands_for_a_replaced_detached_registration_show_its_commit() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    let oid = git(&b, &["rev-parse", "HEAD"]);
    copy_over(&a, &b);

    let [_, verbose] = both_views(&fx.scan());
    let old = common::row(&verbose, "b (old registration)");
    assert!(old.contains("records 1 commit"), "{verbose}");
    assert!(old.contains("last commit "), "{verbose}");
    assert_shows_only(&run_commands(&verbose, &old, &[&b]), &oid);
    let now = common::row(&verbose, "b");
    assert!(
        now.contains("detached HEAD on a remote commit") && !now.contains("not on any remote"),
        "{verbose}"
    );
}

#[test]
fn commands_for_a_replaced_branch_registration_show_its_commit() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(false);
    let oid = git(&b, &["rev-parse", "HEAD"]);
    copy_over(&a, &b);

    let [_, verbose] = both_views(&fx.scan());
    let old = common::row(&verbose, "b (old registration)");
    assert!(old.contains("last commit "), "{verbose}");
    let (_, branches) = verbose.split_once("Branches not checked out").unwrap();
    let branch = common::row(branches, "b");
    assert!(branch.contains("1 commit not on any remote"), "{verbose}");
    assert_shows_only(&run_commands(&verbose, &branch, &[&b]), &oid);
}

#[test]
fn commands_for_a_missing_detached_worktree_show_its_commit() {
    let fx = Fixture::new();
    let gone = fx.add_worktree("gone", true);
    let oid = commit(&gone, "lost.txt");
    fs::remove_dir_all(&gone).unwrap();
    git(&fx.app, &["stash", "list"]);

    let [_, verbose] = both_views(&fx.scan());
    let row = common::row(&verbose, "gone");
    assert!(row.contains("1 commit not on any remote"), "{verbose}");
    assert_shows_only(&run_commands(&verbose, &row, &[&gone]), &oid);
}

#[test]
fn commands_for_an_unconfirmed_folder_show_its_commit() {
    let fx = Fixture::new();
    let b = fx.app.join("b");
    git(
        &fx.app,
        &["worktree", "add", "--detach", b.to_str().unwrap()],
    );
    let oid = commit(&b, "only-in-b.txt");
    fs::remove_dir_all(&b).unwrap();
    let origin = fx.root.join("origin.git");
    git(&fx.app, &["clone", origin.to_str().unwrap(), "b"]);
    fs::write(b.join(".git/HEAD"), "").unwrap();

    let [short, verbose] = both_views(&fx.scan());
    assert!(
        short.contains("folder not confirmed as this worktree; changed files not checked"),
        "{short}"
    );
    let row = common::row(&verbose, "app/b");
    assert!(row.contains("1 commit not on any remote"), "{verbose}");
    assert_shows_only(&run_commands(&verbose, &row, &[&b]), &oid);
}

/// The header's counts and the sum of the footer's three, which must be the same worktrees.
fn counts(output: &str) -> (usize, usize, usize) {
    let number = |text: &str| -> usize { text.trim().split(' ').next().unwrap().parse().unwrap() };
    let header = output.lines().next().unwrap();
    let part = |word: &str| {
        header
            .split([',', '·'])
            .find(|part| part.contains(word))
            .map_or(0, number)
    };
    let footer = output.lines().find(|l| l.contains("(exit ")).unwrap();
    let total = footer.split(" · ").map(number).sum();
    (part("worktree"), part("old registration"), total)
}

#[test]
fn header_and_footer_count_the_same_worktrees() {
    let fx = Fixture::new();
    // Replaced (folded), moved (folded), missing (kept) and a bare repository.
    let (a, b) = fx.pair(true);
    copy_over(&a, &b);
    let moved = fx.add_worktree("moved-from", true);
    fs::rename(&moved, fx.ws.join("moved-to")).unwrap();
    let gone = fx.add_worktree("gone", true);
    commit(&gone, "lost.txt");
    fs::remove_dir_all(&gone).unwrap();
    let bare = fx.ws.join("hub.git");
    let origin = fx.root.join("origin.git");
    git(
        &fx.root,
        &[
            "clone",
            "--bare",
            origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    // A branch that is not checked out is listed, but is not a worktree.
    git(&fx.app, &["branch", "spare"]);

    for redact in [false, true] {
        let report = fx.scan_with(AuditOptions {
            redact,
            ..AuditOptions::default()
        });
        let [short, verbose] = both_views(&report);
        // app, a, b, moved-to, gone and the bare entry; b's and moved-from's registrations.
        for out in [&short, &verbose] {
            assert_eq!(counts(out), (6, 2, 6), "{out}");
            assert!(out.contains(", 2 old registrations\n"), "{out}");
            assert!(
                out.contains("2 entries for a branch, repository or scan"),
                "{out}"
            );
        }
        assert_eq!(report.summary.worktrees_scanned, 8);
    }
}

#[test]
fn header_names_no_old_registrations_when_there_are_none() {
    let fx = Fixture::new();
    fx.add_worktree("a", true);
    for out in both_views(&fx.scan()) {
        assert_eq!(counts(&out), (2, 0, 2), "{out}");
        assert!(!out.contains("old registration"), "{out}");
        assert!(!out.contains("Not in the totals"), "{out}");
    }
}

#[test]
fn verbose_shows_every_commit_the_detached_row_counts() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", true);
    for n in 0..7 {
        commit(&a, &format!("{n}.txt"));
    }
    let [_, verbose] = both_views(&fx.scan());
    let row = common::row(&verbose, "a");
    assert!(row.contains("7 commits not on any remote"), "{verbose}");
    let shown = run_commands(&verbose, &row, &[]);
    assert_eq!(shown.lines().count(), 7, "{shown}");
}

#[test]
fn ignored_files_read_as_nothing_found_and_other_only_beside_local_config() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", false);
    git(&a, &["push", "-u", "origin", "a"]);
    fs::write(fx.app.join(".git/info/exclude"), "out/\n.env\n").unwrap();
    for folder in [&fx.app, &a] {
        fs::create_dir(folder.join("out")).unwrap();
        fs::write(folder.join("out/x"), "x\n").unwrap();
    }
    fs::write(a.join(".env"), "x\n").unwrap();

    let [_, verbose] = both_views(&fx.scan());
    let plain = common::row(&verbose, "app");
    assert!(
        plain.contains("nothing found · 1 ignored file or folder"),
        "{verbose}"
    );
    assert!(
        run_commands(&verbose, &plain, &[]).contains("!! out/"),
        "{verbose}"
    );
    let config = common::row(&verbose, "a");
    assert!(
        config.contains("1 other ignored file or folder"),
        "{verbose}"
    );
    assert!(!config.contains("nothing found"), "{verbose}");
}

#[test]
fn base_comparison_is_read_with_the_checkout_that_is_there_now() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    copy_over(&a, &b);

    let [short, verbose] = both_views(&fx.scan_with(AuditOptions {
        base_ref: Some("main".to_owned()),
        ..AuditOptions::default()
    }));
    let summary = row(&short, "b");
    let compared = summary.find("0 ahead / 0 behind main").expect(&short);
    assert!(compared < summary.find(LEAD).expect(&short), "{short}");
    assert!(summary.ends_with("(detached)"), "{short}");
    assert!(
        common::row(&verbose, "b").contains("behind main"),
        "{verbose}"
    );
    let old = common::row(&verbose, "b (old registration)");
    assert!(!old.contains("behind main"), "{verbose}");
}

#[test]
fn redacted_old_registration_row_is_aligned_and_names_the_checkout_there_now() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    copy_over(&a, &b);

    let report = fx.scan_with(AuditOptions {
        redact: true,
        ..AuditOptions::default()
    });
    let store = &serde_json::to_value(&report).unwrap()["stores"][0];
    let old = store["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|wt| wt.get("replaced_by").is_some())
        .unwrap();
    let id = |value: &Value| format!("store-01/{}", value.as_str().unwrap());
    let [_, verbose] = both_views(&report);
    let line = |label: &str| {
        verbose
            .lines()
            .find(|l| l.trim_start().starts_with(label))
            .unwrap_or_else(|| panic!("no row {label}: {verbose}"))
    };
    let old_line = line(&format!("{} (old registration)", id(&old["worktree_id"])));
    let now_line = line(&format!("{}  ", id(&old["replaced_by"])));
    assert_eq!(
        old_line.find("detached"),
        now_line.find("detached"),
        "{verbose}"
    );
    let named = format!("a different checkout ({})", id(&old["replaced_by"]));
    assert!(unwrapped(&verbose).contains(&named), "{verbose}");
}

#[test]
fn folding_a_moved_folder_keeps_the_commit_only_its_old_registration_reports() {
    let fx = Fixture::new();
    let old = fx.add_worktree("probe", true);
    let oid = commit(&old, "probe.txt");
    let new = fx.ws.join("moved");
    fs::rename(&old, &new).unwrap();

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(fx.failing_git("*/moved\\ *rev-list\\ --count*")),
        base_ref: Some("main".to_owned()),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 2);
    assert_eq!(codes(&entries_at(&report, &old)[0]), [STALE, UNPUSHED]);
    let [short, verbose] = both_views(&report);
    let carried = "old registration: 1 commit not on any remote";
    for out in [&short, &verbose] {
        assert!(unwrapped(out).contains(carried), "{out}");
        assert!(out.contains(", 1 old registration\n"), "{out}");
    }
    // Its unchecked items put it under both headings; this is the first.
    let summary = short.lines().find(|l| l.starts_with("  moved ")).unwrap();
    assert!(
        summary.find("behind main").expect(&short) < summary.find(carried).expect(&short),
        "{short}"
    );
    let moved = common::row(&verbose, "moved");
    assert_shows_only(&run_commands(&verbose, &moved, &[&old]), &oid);
}

#[test]
fn an_emptied_folder_is_not_labelled_as_an_old_registration() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    fs::remove_dir_all(&b).unwrap();
    fs::create_dir(&b).unwrap();
    fs::write(b.join("notes.txt"), "notes\n").unwrap();

    let [_, verbose] = both_views(&fx.scan());
    assert!(verbose.contains("b (stale registration)"), "{verbose}");
    assert!(!verbose.contains("old registration"), "{verbose}");
}

/// Deletes `folder` and leaves a symlink to `target` in its place.
fn link_over(target: &Path, folder: &Path) {
    fs::remove_dir_all(folder).unwrap();
    std::os::unix::fs::symlink(target, folder).unwrap();
}

/// The non-stale entry at `now` and the registration at `linked`, whose folder is a link there.
fn linked_pair(report: &Report, linked: &Path, now: &Path) -> (Value, Value) {
    let (holder, old) = (only_entry(report, now), only_entry(report, linked));
    assert!(holder.get("stale").is_none(), "{holder}");
    assert!(holder.get("replaced_by").is_none(), "{holder}");
    assert_eq!(old["stale"], true, "{old}");
    assert_eq!(old["replaced_by"], holder["worktree_id"], "{old}");
    (holder, old)
}

#[test]
fn a_link_to_another_worktree_does_not_hide_the_replaced_detached_commit() {
    // Both directions, so that the replaced registration sorts before and after the holder.
    for (kept, gone) in [("a", "b"), ("b", "a")] {
        let fx = Fixture::new();
        let kept = fx.add_worktree(kept, true);
        let gone = fx.add_worktree(gone, true);
        let oid = commit(&gone, "only-here.txt");
        link_over(&kept, &gone);

        let report = fx.scan();
        assert_eq!(report.exit_code, 1);
        assert_eq!(worktrees(&report).len(), 3, "{:?}", worktrees(&report));
        let (holder, old) = linked_pair(&report, &gone, &kept);
        assert_holds_unpushed_commit(&old);
        assert_eq!(codes(&holder), ["detached_head_clean_on_cached_ref"]);
        assert_eq!(unpushed_findings(&report), 1);

        let [short, verbose] = both_views(&report);
        let (kept_name, gone_name) = (
            kept.file_name().unwrap().to_str().unwrap(),
            gone.file_name().unwrap().to_str().unwrap(),
        );
        let phrase = format!(
            "old registration for {gone_name}, which now leads here, still records 1 commit not on any remote (detached)"
        );
        assert!(row(&short, kept_name).contains(&phrase), "{short}");
        assert!(!short.contains(LEAD), "{short}");
        assert_eq!(counts(&short), (2, 1, 2), "{short}");
        assert_eq!(counts(&verbose), (2, 1, 2), "{verbose}");
        let own = common::row(&verbose, &format!("{gone_name} (old registration)"));
        assert!(
            own.contains("the folder now links to a different checkout"),
            "{verbose}"
        );
        assert_shows_only(&run_commands(&verbose, &own, &[&gone, &kept]), &oid);
    }
}

#[test]
fn links_to_one_worktree_keep_each_replaced_branch_and_its_commits() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(false);
    let c = fx.add_worktree("c", false);
    commit(&c, "only-in-c.txt");
    link_over(&a, &b);
    link_over(&a, &c);

    let report = fx.scan_with(AuditOptions {
        identity_key: Some(IdentityKey::from_bytes(vec![7; 32]).unwrap()),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 1);
    assert_eq!(worktrees(&report).len(), 4, "{:?}", worktrees(&report));
    let holder = linked_pair(&report, &b, &a).0;
    let store = serde_json::to_value(&report).unwrap()["stores"][0].clone();
    let mut keys = BTreeSet::new();
    for (path, name) in [(&b, "b"), (&c, "c")] {
        let old = linked_pair(&report, path, &a).1;
        assert_eq!(old["head"]["kind"], "branch", "{old}");
        assert!(old["tip_committed_unix"].is_i64(), "{old}");
        assert_eq!(codes(&old), [STALE], "{old}");
        keys.insert(old["worktree_key"].as_str().unwrap().to_owned());
        let branch = store["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|br| br["label"] == name)
            .unwrap();
        assert_eq!(branch["outside_cached_count"], 1, "{branch}");
    }
    keys.insert(holder["worktree_key"].as_str().unwrap().to_owned());
    assert_eq!(keys.len(), 3, "{keys:?}");
    let [short, _] = both_views(&report);
    for name in ["b", "c"] {
        let phrase = format!("old registration for {name}, which now leads here, ");
        assert!(row(&short, "a").contains(&phrase), "{short}");
    }
}

/// Git lists relative registrations at the folder they resolve to, so both read as `a`.
#[test]
fn a_link_between_relative_registrations_does_not_hide_the_commit() {
    let fx = Fixture::new();
    git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
    let (a, b) = fx.pair(true);
    link_over(&a, &b);

    let report = fx.scan();
    let stale: Vec<Value> = worktrees(&report)
        .into_iter()
        .filter(|wt| wt["stale"] == true)
        .collect();
    let [old] = stale.as_slice() else {
        panic!("{stale:?}");
    };
    assert_holds_unpushed_commit(old);
    assert_eq!(old["replaced_by"], only_live(&report, &a)["worktree_id"]);
    assert_eq!(unpushed_findings(&report), 1);
}

/// The one entry at `path` that is not stale.
fn only_live(report: &Report, path: &Path) -> Value {
    let live: Vec<Value> = entries_at(report, path)
        .into_iter()
        .filter(|wt| wt.get("stale").is_none())
        .collect();
    let [wt] = live.as_slice() else {
        panic!("one live entry at {path:?}: {live:?}");
    };
    wt.clone()
}

#[test]
fn a_link_to_the_main_checkout_lists_it_once() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    link_over(&fx.app, &b);

    let report = fx.scan();
    assert_eq!(worktrees(&report).len(), 2, "{:?}", worktrees(&report));
    assert_holds_unpushed_commit(&linked_pair(&report, &b, &fx.app).1);
}

#[test]
fn a_link_to_another_repositorys_checkout_reports_the_commit_at_the_link() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    let other = fx.ws.join("other");
    init_with_work(&other);
    link_over(&other, &b);

    let report = fx.scan();
    assert_replaced_alone(&report, &b, ELSEWHERE);
    assert_eq!(
        store_of(&report, "other")["worktrees"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_link_to_a_plain_folder_reports_the_commit_at_the_link() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    let plain = fx.ws.join("plain");
    fs::create_dir(&plain).unwrap();
    link_over(&plain, &b);

    assert_replaced_alone(&fx.scan(), &b, EMPTIED);
}

#[test]
fn a_copy_of_the_linked_worktree_is_not_taken_for_the_registration_behind_the_link() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    link_over(&a, &b);
    let copy = fx.ws.join("copy");
    let status = Command::new("cp")
        .arg("-R")
        .args([&a, &copy])
        .status()
        .unwrap();
    assert!(status.success());

    let report = fx.scan();
    for wt in worktrees(&report) {
        assert!(wt.get("moved_to").is_none(), "{wt}");
    }
    assert_eq!(unpushed_findings(&report), 1);
}

#[test]
fn a_carried_unpushed_commit_says_detached_once() {
    let fx = Fixture::new();
    let old = fx.add_worktree("probe", true);
    commit(&old, "probe.txt");
    fs::rename(&old, fx.ws.join("moved")).unwrap();

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(fx.failing_git("*/moved\\ *rev-list\\ --count*")),
        ..AuditOptions::default()
    });
    let [short, _] = both_views(&report);
    let rows: Vec<&str> = short
        .lines()
        .filter(|line| line.starts_with("  moved "))
        .collect();
    assert!(
        rows[0].contains("old registration: 1 commit not on any remote (detached)"),
        "{short}"
    );
    for row in rows {
        assert!(row.matches("detached").count() <= 1, "{short}");
    }
}

/// Every commit on no remote that Git lists as reachable from a registration.
fn unpushed_by_git(fx: &Fixture) -> BTreeSet<String> {
    let listed = git(&fx.app, &["worktree", "list", "--porcelain"]);
    let mut args = vec!["rev-list"];
    args.extend(listed.lines().filter_map(|line| line.strip_prefix("HEAD ")));
    args.extend(["--not", "--remotes"]);
    git(&fx.app, &args).lines().map(str::to_owned).collect()
}

/// Checks that the report leaves out none of [`unpushed_by_git`], and returns how many
/// commits it counts, so that one counted twice shows.
fn assert_none_missing(fx: &Fixture, report: &Report) -> usize {
    let json = serde_json::to_value(report).unwrap();
    let mut reported = BTreeSet::new();
    let mut counted = 0;
    for (store, found) in json["stores"]
        .as_array()
        .unwrap()
        .iter()
        .zip(&report.stores)
    {
        let entries = store["worktrees"].as_array().unwrap();
        for (wt, entry) in entries.iter().zip(&found.worktrees) {
            let findings = wt["findings"].as_array().unwrap();
            let Some(finding) = findings.iter().find(|f| f["code"] == UNPUSHED) else {
                continue;
            };
            let oid = entry.recorded_oid.as_deref().unwrap();
            let commits = git(&fx.app, &["rev-list", oid, "--not", "--remotes"]);
            assert_eq!(finding["commit_count"], commits.lines().count(), "{wt}");
            counted += commits.lines().count();
            reported.extend(commits.lines().map(str::to_owned));
        }
    }
    assert_eq!(reported, unpushed_by_git(fx), "{json}");
    counted
}

/// Git lists relative registrations at the folder they resolve to, which can make it
/// impossible to tell them apart. A commit may then be counted twice, but never left out.
#[test]
fn a_moved_worktree_with_a_link_to_another_one_left_behind_counts_its_commit() {
    for relative in [false, true] {
        let fx = Fixture::new();
        git(
            &fx.app,
            &["config", "worktree.useRelativePaths", &relative.to_string()],
        );
        let (a, b) = fx.pair(true);
        let moved = fx.ws.join("moved");
        fs::rename(&b, &moved).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();

        let report = fx.scan();
        let counted = assert_none_missing(&fx, &report);
        if !relative {
            assert_eq!(counted, 1);
            let old = only_entry(&report, &b);
            assert_eq!(old["moved_to"], only_entry(&report, &moved)["worktree_id"]);
        }
    }
}

#[test]
fn a_move_is_matched_to_the_registration_that_records_it_not_where_its_link_leads() {
    for relative in [false, true] {
        let fx = Fixture::new();
        git(
            &fx.app,
            &["config", "worktree.useRelativePaths", &relative.to_string()],
        );
        let [a, b, c] = [("a", 3), ("b", 1), ("c", 2)].map(|(name, commits)| {
            let path = fx.add_worktree(name, true);
            for n in 0..commits {
                commit(&path, &format!("{name}-{n}.txt"));
            }
            path
        });
        let moved = fx.ws.join("moved");
        fs::rename(&b, &moved).unwrap();
        move_over(&c, &a);
        std::os::unix::fs::symlink(&a, &b).unwrap();

        let report = fx.scan();
        let counted = assert_none_missing(&fx, &report);
        let replaced_a: Vec<Value> = entries_at(&report, &a)
            .into_iter()
            .filter(|wt| wt["stale"] == true && wt.to_string().contains("\"commit_count\":3"))
            .collect();
        let [replaced_a] = replaced_a.as_slice() else {
            panic!("{:?}", worktrees(&report));
        };
        assert!(replaced_a.get("moved_to").is_none(), "{replaced_a}");
        if !relative {
            assert_eq!(counted, 6);
            let old = only_entry(&report, &b);
            assert_eq!(old["moved_to"], only_entry(&report, &moved)["worktree_id"]);
        }
    }
}

#[test]
fn a_link_left_to_where_a_worktree_moved_reads_as_that_one_worktree() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    let moved = fx.ws.join("moved");
    fs::rename(&b, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &b).unwrap();

    let report = fx.scan();
    assert_eq!(assert_none_missing(&fx, &report), 1);
    assert_eq!(worktrees(&report).len(), 2, "{:?}", worktrees(&report));
    let entry = only_entry(&report, &moved);
    assert!(entry.get("stale").is_none(), "{entry}");
}

#[test]
fn a_link_left_elsewhere_by_a_moved_worktree_keeps_the_move() {
    for other_repository in [true, false] {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", true);
        commit(&b, "only-in-b.txt");
        let moved = fx.ws.join("moved");
        fs::rename(&b, &moved).unwrap();
        let target = fx.ws.join("target");
        if other_repository {
            init_with_work(&target);
        } else {
            fs::create_dir(&target).unwrap();
        }
        std::os::unix::fs::symlink(&target, &b).unwrap();

        let report = fx.scan();
        assert_eq!(assert_none_missing(&fx, &report), 1);
        let store = store_of(&report, "app");
        let entries = store["worktrees"].as_array().unwrap();
        let at = |path: &Path| {
            entries
                .iter()
                .find(|wt| wt["path"].as_str() == path.to_str())
                .unwrap_or_else(|| panic!("{path:?}: {store}"))
        };
        assert_eq!(at(&b)["moved_to"], at(&moved)["worktree_id"], "{store}");
    }
}

/// A moved folder shares its registration's `HEAD`, so a match with another is wrong. Only a
/// stand-in for Git can show the two differing.
#[test]
fn a_move_is_not_linked_where_the_two_heads_differ() {
    for detached in [true, false] {
        let fx = Fixture::new();
        let b = fx.add_worktree("b", detached);
        commit(&b, "only-in-b.txt");
        fs::rename(&b, fx.ws.join("moved")).unwrap();
        let (pattern, answer) = if detached {
            (
                "*/moved\\ *rev-parse\\ --verify*HEAD*",
                git(&fx.app, &["rev-parse", "HEAD"]),
            )
        } else {
            ("*/moved\\ *symbolic-ref*", "refs/heads/main".to_owned())
        };

        let report = fx.scan_with(AuditOptions {
            git_bin: Some(fx.fake_git(pattern, &format!("echo {answer}; exit 0"))),
            ..AuditOptions::default()
        });
        let old = only_entry(&report, &b);
        assert!(old.get("moved_to").is_none(), "{old}");
        if detached {
            assert_holds_unpushed_commit(&old);
        }
    }
}

/// Where `Parent` and `PARENT` name one folder, which is where spellings can part.
fn ignores_case(fx: &Fixture) -> bool {
    fs::create_dir(fx.ws.join("Parent")).unwrap();
    fx.ws.join("PARENT").exists()
}

/// Rewrites the registration `id` to record `ws/<folder>` relative to itself.
fn record_relative(fx: &Fixture, id: &str, folder: &str) {
    let gitdir = fx.app.join(".git/worktrees").join(id).join("gitdir");
    fs::write(gitdir, format!("../../../../{folder}/.git\n")).unwrap();
}

#[test]
fn a_relative_move_is_matched_whatever_capitals_its_parent_is_recorded_with() {
    let fx = Fixture::new();
    if !ignores_case(&fx) {
        return;
    }
    let b = fx.add_worktree("Parent/b", true);
    commit(&b, "only-in-b.txt");
    record_relative(&fx, "b", "PARENT/b");
    let moved = fx.ws.join("moved");
    fs::rename(&b, &moved).unwrap();

    let report = fx.scan();
    assert_eq!(assert_none_missing(&fx, &report), 1);
    let old: Vec<Value> = worktrees(&report)
        .into_iter()
        .filter(|wt| wt["stale"] == true)
        .collect();
    assert_eq!(
        old[0]["moved_to"],
        only_entry(&report, &moved)["worktree_id"]
    );
}

#[test]
fn capitals_in_relative_registrations_hide_no_commit_behind_a_link() {
    let fx = Fixture::new();
    if !ignores_case(&fx) {
        return;
    }
    let [a, b, c] = [("a", "Parent", 3), ("b", "PARENT", 1), ("c", "Parent", 2)].map(
        |(name, parent, commits)| {
            let path = fx.add_worktree(&format!("Parent/{name}"), true);
            for n in 0..commits {
                commit(&path, &format!("{name}-{n}.txt"));
            }
            record_relative(&fx, name, &format!("{parent}/{name}"));
            path
        },
    );
    fs::rename(&b, fx.ws.join("moved")).unwrap();
    move_over(&c, &a);
    std::os::unix::fs::symlink("a", &b).unwrap();

    let report = fx.scan();
    assert_eq!(assert_none_missing(&fx, &report), 6);
}

#[derive(Debug, Clone, Copy)]
enum Change {
    Move(&'static str, &'static str),
    Copy(&'static str, &'static str),
    Delete(&'static str),
    /// A symlink to the first, at the second.
    Link(&'static str, &'static str),
}

const LAYOUTS: &[&[Change]] = {
    use Change::{Copy, Delete, Link, Move};
    &[
        &[],
        &[Move("b", "moved")],
        &[Delete("b")],
        &[Delete("b"), Link("a", "b")],
        &[Delete("b"), Link("app", "b")],
        &[Move("b", "moved"), Link("a", "b")],
        &[Move("b", "moved"), Link("moved", "b")],
        &[
            Move("b", "moved"),
            Delete("a"),
            Move("c", "a"),
            Link("a", "b"),
        ],
        &[Delete("a"), Move("c", "a")],
        &[Delete("b"), Copy("a", "b")],
        &[Move("b", "moved"), Copy("moved", "copy")],
        &[Move("a", "spare"), Move("b", "a"), Move("spare", "b")],
        &[Copy("b", "b-copy")],
        &[Delete("b"), Delete("c"), Link("a", "b"), Link("a", "c")],
        &[Move("b", "copy1"), Copy("copy1", "copy2"), Link("a", "b")],
        &[Delete("b"), Copy("a", "b"), Copy("a", "a-copy")],
        &[
            Move("a", "moved-a"),
            Move("b", "moved-b"),
            Move("c", "a"),
            Link("a", "b"),
        ],
    ]
};

/// Every commit on no remote that a finding covers, on a detached entry or a branch.
fn reported_commits(fx: &Fixture, report: &Report) -> BTreeSet<String> {
    let json = serde_json::to_value(report).unwrap();
    let mut revs = Vec::new();
    for (store, found) in json["stores"]
        .as_array()
        .unwrap()
        .iter()
        .zip(&report.stores)
    {
        for finding in store["findings"].as_array().unwrap() {
            if finding["code"] == "branch_outside_cached_refs" {
                revs.push(finding["branch"]["label"].as_str().unwrap().to_owned());
            }
        }
        let entries = store["worktrees"].as_array().unwrap();
        for (wt, entry) in entries.iter().zip(&found.worktrees) {
            if codes(wt).contains(&UNPUSHED) {
                revs.push(entry.recorded_oid.clone().unwrap());
            }
        }
    }
    revs.iter()
        .flat_map(|rev| {
            let commits = git(&fx.app, &["rev-list", rev, "--not", "--remotes"]);
            commits.lines().map(str::to_owned).collect::<Vec<_>>()
        })
        .collect()
}

fn assert_layout_hides_nothing(changes: &[Change], relative: bool, detached: bool) {
    let fx = Fixture::new();
    git(
        &fx.app,
        &["config", "worktree.useRelativePaths", &relative.to_string()],
    );
    for name in ["a", "b", "c"] {
        let path = fx.add_worktree(name, detached);
        commit(&path, &format!("only-in-{name}.txt"));
    }
    let at = |name: &str| fx.ws.join(name);
    for &change in changes {
        match change {
            Change::Move(from, to) => fs::rename(at(from), at(to)).unwrap(),
            Change::Copy(from, to) => {
                let status = Command::new("cp")
                    .arg("-R")
                    .args([at(from), at(to)])
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            Change::Delete(name) => fs::remove_dir_all(at(name)).unwrap(),
            Change::Link(to, from) => std::os::unix::fs::symlink(at(to), at(from)).unwrap(),
        }
    }

    let unpushed = unpushed_by_git(&fx);
    assert_eq!(unpushed.len(), 3, "{changes:?}");
    let report = fx.scan();
    let missing: Vec<_> = unpushed
        .difference(&reported_commits(&fx, &report))
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "{changes:?}, relative {relative}, detached {detached}: {missing:?} missing from {:?}",
        worktrees(&report)
    );
}

#[test]
fn no_layout_leaves_an_unpushed_commit_out() {
    std::thread::scope(|scope| {
        for changes in LAYOUTS {
            scope.spawn(move || {
                for relative in [false, true] {
                    for detached in [false, true] {
                        assert_layout_hides_nothing(changes, relative, detached);
                    }
                }
            });
        }
    });
}

#[test]
fn a_head_that_moves_during_the_scan_hides_no_commit() {
    let fx = Fixture::new();
    let b = fx.add_worktree("b", true);
    commit(&b, "only-in-b.txt");
    // Another tip with more commits on no remote, so that its count shows.
    let other = fx.add_worktree("other", true);
    commit(&other, "one.txt");
    let elsewhere = commit(&other, "two.txt");
    fs::rename(&b, fx.ws.join("moved")).unwrap();

    let head = fx.app.join(".git/worktrees/b/HEAD");
    let moves_head = format!("echo {elsewhere} > '{}'", head.display());
    let report = fx.scan_with(AuditOptions {
        git_bin: Some(fx.fake_git("*/moved\\ *rev-list\\ --count*", &moves_head)),
        base_ref: Some("main".to_owned()),
        ..AuditOptions::default()
    });
    assert_eq!(fs::read_to_string(head).unwrap().trim(), elsewhere);
    let now = only_entry(&report, &fx.ws.join("moved"));
    assert_eq!(codes(&now), [UNPUSHED], "{now}");
    assert_eq!(now["findings"][0]["commit_count"], 1, "{now}");
    assert_eq!(now["vs_base"]["ahead"], 1, "{now}");
}

fn copy_dir(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .arg("-R")
        .args([from, to])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn copy_of_a_present_worktree_reports_unpushed_commit_once() {
    for relative in [false, true] {
        for detached in [true, false] {
            for copy_name in ["a-copy", "0-copy"] {
                let fx = Fixture::new();
                git(
                    &fx.app,
                    &["config", "worktree.useRelativePaths", &relative.to_string()],
                );
                let orig = fx.add_worktree("a", detached);
                commit(&orig, "only-in-a.txt");
                let copy = fx.ws.join(copy_name);
                copy_dir(&orig, &copy);

                // Clean copy: must still not look clean in human views, and must link in JSON.
                let clean = fx.scan();
                assert_eq!(clean.exit_code, 1);
                for wt in worktrees(&clean) {
                    assert!(wt.get("moved_to").is_none(), "{wt}");
                }
                let orig_entry = only_entry(&clean, &orig);
                let copy_entry = only_entry(&clean, &copy);
                assert!(orig_entry.get("shares_registration_with").is_none());
                assert_eq!(
                    copy_entry["shares_registration_with"],
                    orig_entry["worktree_id"]
                );
                if detached {
                    assert_eq!(assert_none_missing(&fx, &clean), 1);
                    assert_eq!(codes(&orig_entry), [UNPUSHED]);
                    assert!(codes(&copy_entry).is_empty(), "{copy_entry}");
                }
                let [short, verbose] = both_views(&clean);
                assert_eq!(counts(&short), (3, 0, 3), "{short}");
                assert_eq!(counts(&verbose), (3, 0, 3), "{verbose}");
                assert!(
                    row(&short, copy_name)
                        .contains("same Git registration as a; commits reported there"),
                    "{short}"
                );
                assert!(
                    !row(&short, copy_name).contains("commit not on any remote"),
                    "{short}"
                );
                assert!(
                    short.contains("2 need a look · 0 couldn't check · 1 nothing found (exit 1)"),
                    "{short}"
                );
                let copy_verbose = common::row(&verbose, copy_name);
                assert!(
                    copy_verbose.contains("same Git registration as a; commits reported there"),
                    "{verbose}"
                );
                assert!(!copy_verbose.contains("nothing found"), "{verbose}");

                // Dirty copy with an ignored local-config file: per-copy findings stay on copy.
                fs::write(fx.app.join(".git/info/exclude"), ".env\n").unwrap();
                fs::write(copy.join("draft.txt"), "draft\n").unwrap();
                fs::write(copy.join(".env"), "SECRET=1\n").unwrap();
                let dirty = fx.scan();
                let orig_entry = only_entry(&dirty, &orig);
                let copy_entry = only_entry(&dirty, &copy);
                assert_eq!(
                    copy_entry["shares_registration_with"],
                    orig_entry["worktree_id"]
                );
                let copy_codes = codes(&copy_entry);
                assert!(copy_codes.contains(&"dirty_worktree"), "{copy_entry}");
                assert!(
                    copy_codes.contains(&"ignored_possible_local_config"),
                    "{copy_entry}"
                );
                assert!(!copy_codes.contains(&UNPUSHED), "{copy_entry}");
                assert!(!codes(&orig_entry).contains(&"dirty_worktree"));
                if detached {
                    assert_eq!(assert_none_missing(&fx, &dirty), 1);
                }
                let [short, verbose] = both_views(&dirty);
                assert!(
                    row(&short, copy_name).contains("1 untracked file"),
                    "{short}"
                );
                assert!(row(&short, copy_name).contains(".env"), "{short}");
                assert!(
                    common::row(&verbose, copy_name).contains("1 untracked file"),
                    "{verbose}"
                );
            }
        }
    }
}

#[test]
fn two_copies_of_a_missing_worktree_report_unpushed_commit_once() {
    for relative in [false, true] {
        for detached in [true, false] {
            let fx = Fixture::new();
            git(
                &fx.app,
                &["config", "worktree.useRelativePaths", &relative.to_string()],
            );
            let old = fx.add_worktree("a", detached);
            commit(&old, "only-in-a.txt");
            let copy1 = fx.ws.join("copy1");
            let copy2 = fx.ws.join("copy2");
            fs::rename(&old, &copy1).unwrap();
            copy_dir(&copy1, &copy2);
            fs::write(copy2.join("draft.txt"), "draft\n").unwrap();

            let report = fx.scan();
            assert_eq!(report.exit_code, 1);
            for wt in worktrees(&report) {
                assert!(wt.get("moved_to").is_none(), "{wt}");
            }
            let old_entry = only_entry(&report, &old);
            let c1 = only_entry(&report, &copy1);
            let c2 = only_entry(&report, &copy2);
            assert_eq!(old_entry["stale"], true);
            assert!(c1.get("shares_registration_with").is_none());
            assert_eq!(old_entry["shares_registration_with"], c1["worktree_id"]);
            assert_eq!(c2["shares_registration_with"], c1["worktree_id"]);
            assert_eq!(codes(&old_entry), [STALE]);
            assert!(codes(&c2).contains(&"dirty_worktree"));
            assert!(!codes(&c2).contains(&UNPUSHED));
            if detached {
                assert_eq!(assert_none_missing(&fx, &report), 1);
                assert_eq!(codes(&c1), [UNPUSHED]);
            }

            let [short, verbose] = both_views(&report);
            assert_eq!(counts(&short), (4, 0, 4), "{short}");
            assert_eq!(counts(&verbose), (4, 0, 4), "{verbose}");
            assert!(
                short.contains("3 need a look · 0 couldn't check · 1 nothing found (exit 1)"),
                "{short}"
            );
            assert!(
                row(&short, "copy2")
                    .contains("same Git registration as copy1; commits reported there"),
                "{short}"
            );
            assert!(row(&short, "copy2").contains("1 untracked file"), "{short}");
            assert!(
                !row(&short, "copy2").contains("commit not on any remote"),
                "{short}"
            );
            assert!(
                row(&short, "a").contains("same Git registration as copy1"),
                "{short}"
            );
            assert!(
                !row(&short, "a").contains("commit not on any remote"),
                "{short}"
            );
            if detached {
                assert!(
                    row(&short, "a").contains("commits reported there"),
                    "{short}"
                );
            }
        }
    }
}

#[test]
fn two_copies_of_a_replaced_worktree_report_unpushed_commit_once() {
    let fx = Fixture::new();
    let (a, b) = fx.pair(true);
    commit(&a, "only-in-a.txt");
    let copy1 = fx.ws.join("copy1");
    let copy2 = fx.ws.join("copy2");
    fs::rename(&a, &copy1).unwrap();
    copy_dir(&copy1, &copy2);
    fs::rename(&b, &a).unwrap();

    let report = fx.scan();
    assert_eq!(assert_none_missing(&fx, &report), 2);
    let (_, old_a) = replaced_pair(&report, &a);
    let c1 = only_entry(&report, &copy1);
    let c2 = only_entry(&report, &copy2);
    assert!(old_a.get("moved_to").is_none(), "{old_a}");
    assert_eq!(old_a["shares_registration_with"], c1["worktree_id"]);
    assert_eq!(c2["shares_registration_with"], c1["worktree_id"]);
    assert_eq!(codes(&old_a), [STALE]);
    assert_eq!(codes(&c1), [UNPUSHED]);
    assert!(codes(&c2).is_empty(), "{c2}");
    let [short, verbose] = both_views(&report);
    assert!(
        row(&short, "a").contains("shares its Git registration with copy1; commits reported there"),
        "{short}"
    );
    assert!(
        unwrapped(&verbose)
            .contains("shares its Git registration with copy1 (commits reported there)"),
        "{verbose}"
    );
}

/// If HEAD moves during the scan so two copies report different commit IDs, neither commit
/// is dropped.
#[test]
fn copies_with_different_reported_commits_keep_both() {
    let fx = Fixture::new();
    let a = fx.add_worktree("a", true);
    let oid_a = commit(&a, "only-in-a.txt");
    let other = fx.add_worktree("other", true);
    commit(&other, "one.txt");
    let oid_other = commit(&other, "two.txt");
    let copy = fx.ws.join("a-copy");
    copy_dir(&a, &copy);

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(fx.fake_git(
            "*/a-copy\\ *rev-parse\\ --verify*HEAD*",
            &format!("echo {oid_other}; exit 0"),
        )),
        ..AuditOptions::default()
    });
    let orig_entry = only_entry(&report, &a);
    let copy_entry = only_entry(&report, &copy);
    assert_eq!(codes(&orig_entry), [UNPUSHED], "{orig_entry}");
    assert_eq!(orig_entry["findings"][0]["commit_count"], 1, "{orig_entry}");
    assert_eq!(codes(&copy_entry), [UNPUSHED], "{copy_entry}");
    assert_eq!(copy_entry["findings"][0]["commit_count"], 2, "{copy_entry}");
    // Confirm the original commit wasn't lost either.
    assert!(reported_commits(&fx, &report).contains(&oid_a));
    assert!(reported_commits(&fx, &report).contains(&oid_other));
}

/// The old registrations in the report, except one at `gone`. Git before 2.48 ignores
/// `worktree.useRelativePaths`, and then lists each at its own path instead of behind the link.
fn old_registrations(report: &Report, gone: Option<&Path>) -> Vec<Value> {
    let gone = gone.map(|path| path.to_str().unwrap());
    worktrees(report)
        .into_iter()
        .filter(|wt| wt["stale"] == true && wt["path"].as_str() != gone)
        .collect()
}

#[test]
fn relative_registrations_sharing_a_folder_link_moved_worktree() {
    // Case 2a: relative, b moved to moved, symlink b -> a (detached and branch).
    for detached in [true, false] {
        let fx = Fixture::new();
        git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
        let (a, b) = fx.pair(detached);
        let moved = fx.ws.join("moved");
        fs::rename(&b, &moved).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();

        let report = fx.scan();
        let moved_entry = only_entry(&report, &moved);
        let stale = old_registrations(&report, None);
        let [old_b] = stale.as_slice() else {
            panic!("expected one stale entry: {stale:?}");
        };
        let listed_at = Path::new(old_b["path"].as_str().unwrap());
        assert!([&a, &b].iter().any(|path| *path == listed_at), "{old_b}");
        assert_eq!(old_b["moved_to"], moved_entry["worktree_id"], "{old_b}");
        if detached {
            assert_eq!(assert_none_missing(&fx, &report), 1);
            assert_eq!(codes(old_b), [STALE]);
            assert_eq!(codes(&moved_entry), [UNPUSHED]);
        }
        let [short, verbose] = both_views(&report);
        assert_eq!(counts(&short), (3, 1, 3), "{short}");
        assert_eq!(counts(&verbose), (3, 1, 3), "{verbose}");
        assert!(
            row(&short, "moved").contains(&format!(
                "folder moved here from {} (old registration)",
                listed_at.file_name().unwrap().display()
            )),
            "{short}"
        );
    }

    // Case 2c: relative, b moved, c moved over a, symlink b -> a (detached and branch).
    for detached in [true, false] {
        let fx = Fixture::new();
        git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
        let [a, b, c] = [("a", 3), ("b", 1), ("c", 2)].map(|(name, commits)| {
            let path = fx.add_worktree(name, detached);
            for n in 0..commits {
                commit(&path, &format!("{name}-{n}.txt"));
            }
            path
        });
        let moved = fx.ws.join("moved");
        fs::rename(&b, &moved).unwrap();
        move_over(&c, &a);
        std::os::unix::fs::symlink(&a, &b).unwrap();

        let report = fx.scan();
        if detached {
            assert_eq!(assert_none_missing(&fx, &report), 6);
        }
        let moved_entry = only_entry(&report, &moved);
        let old_entries = old_registrations(&report, Some(&c));
        assert_eq!(old_entries.len(), 2, "{old_entries:?}");
        let linked: Vec<&Value> = old_entries
            .iter()
            .filter(|wt| wt.get("moved_to").is_some())
            .collect();
        let unlinked: Vec<&Value> = old_entries
            .iter()
            .filter(|wt| wt.get("moved_to").is_none())
            .collect();
        assert_eq!(linked.len(), 1, "{old_entries:?}");
        assert_eq!(unlinked.len(), 1, "{old_entries:?}");
        assert_eq!(linked[0]["moved_to"], moved_entry["worktree_id"]);
        if detached {
            assert_eq!(codes(linked[0]), [STALE]);
            assert_eq!(unlinked[0]["findings"][1]["commit_count"], 3);
        }
    }

    // Case 2d: relative a and b detached on the SAME commit; b moved, symlink b -> a.
    // a's live `.git` opens `worktrees/a`, proving it cannot be `worktrees/b`.
    let fx = Fixture::new();
    git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
    let a = fx.add_worktree("a", true);
    let shared_oid = commit(&a, "shared.txt");
    let b = fx.ws.join("b");
    git(
        &fx.app,
        &[
            "worktree",
            "add",
            "--detach",
            b.to_str().unwrap(),
            &shared_oid,
        ],
    );
    let moved = fx.ws.join("moved");
    fs::rename(&b, &moved).unwrap();
    std::os::unix::fs::symlink(&a, &b).unwrap();

    let report = fx.scan();
    let moved_entry = only_entry(&report, &moved);
    let stale = old_registrations(&report, None);
    assert_eq!(stale.len(), 1, "{stale:?}");
    assert_eq!(stale[0]["moved_to"], moved_entry["worktree_id"]);
    assert_eq!(codes(&stale[0]), [STALE]);
    // Both a and moved are separate registrations on the same commit, so each reports it once.
    assert_eq!(unpushed_findings(&report), 2);
}

/// A `git` wrapper that reverses the linked-worktree stanzas of `git worktree list --porcelain -z`.
fn git_reversing_worktree_list(fx: &Fixture) -> PathBuf {
    let wrapper = fx.root.join("git-reverse-wt");
    let script = r#"#!/bin/sh
case "$*" in
  *"worktree list --porcelain -z"*)
    exec python3 -c '
import subprocess, sys
out = subprocess.check_output(["git", *sys.argv[1:]])
stanzas = [s for s in out.split(b"\0\0") if s]
if len(stanzas) > 2:
    stanzas = [stanzas[0], *reversed(stanzas[1:])]
sys.stdout.buffer.write(b"\0\0".join(stanzas) + b"\0\0")
' "$@"
    ;;
esac
exec git "$@"
"#;
    fs::write(&wrapper, script).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    wrapper
}

#[test]
fn relative_registrations_sharing_a_folder_have_unique_stable_keys() {
    let key = IdentityKey::from_bytes(vec![42; 32]).unwrap();
    for detached in [true, false] {
        let fx = Fixture::new();
        git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
        let (a, b) = fx.pair(detached);
        let c = fx.add_worktree("c", detached);
        commit(&c, "only-in-c.txt");

        let scan = |redact, jobs, git_bin| {
            fx.scan_with(AuditOptions {
                redact,
                jobs: Some(jobs),
                identity_key: Some(key.clone()),
                git_bin,
                now_unix: Some(2_000_000_000),
                ..AuditOptions::default()
            })
        };

        let before = scan(false, 1, None);
        let a_key_before = only_entry(&before, &a)["worktree_key"].clone();
        let app_key_before = only_entry(&before, &fx.app)["worktree_key"].clone();

        link_over(&a, &b);
        link_over(&a, &c);

        let r1 = scan(false, 1, None);
        let r8 = scan(false, 8, None);
        let r_redacted = scan(true, 1, None);
        let r_reversed = scan(false, 1, Some(git_reversing_worktree_list(&fx)));

        let keys = |r: &Report| -> Vec<String> {
            worktrees(r)
                .iter()
                .map(|wt| wt["worktree_key"].as_str().unwrap().to_owned())
                .collect()
        };
        let first = keys(&r1);
        assert_eq!(first.len(), 4);
        assert_eq!(
            first.iter().collect::<BTreeSet<_>>().len(),
            4,
            "every entry must have a unique key: {first:?}"
        );
        // Non-colliding entries keep their exact pre-existing keys.
        assert_eq!(only_live(&r1, &a)["worktree_key"], a_key_before);
        assert_eq!(only_entry(&r1, &fx.app)["worktree_key"], app_key_before);
        // Identical across jobs, redaction, and reversed `git worktree list` order.
        assert_eq!(keys(&r8), first);
        assert_eq!(keys(&r_redacted), first);
        assert_eq!(keys(&r_reversed), first);
        assert_eq!(
            serde_json::to_value(&r1).unwrap(),
            serde_json::to_value(&r_reversed).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&r1).unwrap(),
            serde_json::to_value(&r8).unwrap()
        );
    }

    // Also test multiple relative registrations pointing to a plain (non-checkout) folder.
    let fx = Fixture::new();
    git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
    let b = fx.add_worktree("b", true);
    let c = fx.add_worktree("c", true);
    commit(&b, "b.txt");
    commit(&c, "c.txt");
    let plain = fx.ws.join("plain");
    fs::create_dir(&plain).unwrap();
    link_over(&plain, &b);
    link_over(&plain, &c);

    let r1 = fx.scan_with(AuditOptions {
        identity_key: Some(key.clone()),
        now_unix: Some(2_000_000_000),
        ..AuditOptions::default()
    });
    let r_rev = fx.scan_with(AuditOptions {
        identity_key: Some(key),
        git_bin: Some(git_reversing_worktree_list(&fx)),
        now_unix: Some(2_000_000_000),
        ..AuditOptions::default()
    });
    let keys: Vec<String> = worktrees(&r1)
        .iter()
        .map(|wt| wt["worktree_key"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), 3, "{keys:?}");
    assert_eq!(
        serde_json::to_value(&r1).unwrap(),
        serde_json::to_value(&r_rev).unwrap()
    );
}

/// The registration of a moved worktree is opened by the folder it moved to, which has a key
/// of its own. The old entry's key must still come from the registration, not the commit.
#[test]
fn keys_of_registrations_sharing_a_folder_survive_new_commits() {
    let key = IdentityKey::from_bytes(vec![7; 32]).unwrap();
    let fx = Fixture::new();
    git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
    let [a, b, c] = ["a", "b", "c"].map(|name| {
        let path = fx.add_worktree(name, true);
        commit(&path, &format!("only-in-{name}.txt"));
        path
    });
    let moved = fx.ws.join("moved");
    fs::rename(&b, &moved).unwrap();
    move_over(&c, &a);
    std::os::unix::fs::symlink(&a, &b).unwrap();

    let keys = || -> BTreeSet<String> {
        let report = fx.scan_with(AuditOptions {
            identity_key: Some(key.clone()),
            ..AuditOptions::default()
        });
        worktrees(&report)
            .iter()
            .map(|wt| wt["worktree_key"].as_str().unwrap().to_owned())
            .collect()
    };
    let before = keys();
    assert_eq!(before.len(), 6, "{before:?}");
    for folder in [&moved, &a] {
        commit(folder, "later.txt");
        assert_eq!(keys(), before, "after a commit in {folder:?}");
    }
}

#[test]
fn copied_and_relative_worktrees_do_not_depend_on_jobs() {
    let fx = Fixture::new();
    git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
    let a = fx.add_worktree("a", true);
    let b = fx.add_worktree("b", true);
    let c = fx.add_worktree("c", true);
    commit(&a, "a.txt");
    commit(&b, "b.txt");
    commit(&c, "c.txt");
    copy_dir(&a, &fx.ws.join("a-copy"));
    fs::rename(&b, fx.ws.join("b-moved")).unwrap();
    std::os::unix::fs::symlink(&a, &b).unwrap();
    fs::rename(&c, fx.ws.join("c-copy1")).unwrap();
    copy_dir(&fx.ws.join("c-copy1"), &fx.ws.join("c-copy2"));

    let other = fx.ws.join("other");
    init_with_work(&other);
    let key = IdentityKey::from_bytes(vec![99; 32]).unwrap();

    let scan = |jobs| {
        serde_json::to_value(fx.scan_with(AuditOptions {
            jobs: Some(jobs),
            identity_key: Some(key.clone()),
            now_unix: Some(2_000_000_000),
            ..AuditOptions::default()
        }))
        .unwrap()
    };
    let one = scan(1);
    assert_eq!(one["summary"]["stores_scanned"], 2);
    assert_eq!(scan(8), one);
}

#[test]
fn redacted_shared_registration_and_relative_reports_name_nothing() {
    let fx = Fixture::new();
    git(&fx.app, &["config", "worktree.useRelativePaths", "true"]);
    let a = fx.add_worktree("private-alpha", true);
    let oid_a = commit(&a, "private-file-a.txt");
    copy_dir(&a, &fx.ws.join("private-alpha-copy"));

    let b = fx.add_worktree("private-beta", false);
    let oid_b = commit(&b, "private-file-b.txt");
    let b1 = fx.ws.join("private-beta-one");
    let b2 = fx.ws.join("private-beta-two");
    fs::rename(&b, &b1).unwrap();
    copy_dir(&b1, &b2);

    let c = fx.add_worktree("private-gamma", true);
    let oid_c = commit(&c, "private-file-c.txt");
    fs::rename(&c, fx.ws.join("private-gamma-moved")).unwrap();
    std::os::unix::fs::symlink(&a, &c).unwrap();

    let report = fx.scan_with(AuditOptions {
        redact: true,
        identity_key: Some(IdentityKey::from_bytes(vec![11; 32]).unwrap()),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 1);
    let json = serde_json::to_string(&report).unwrap();
    assert!(
        json.contains("\"shares_registration_with\":\"wt-"),
        "{json}"
    );
    assert!(json.contains("\"moved_to\":\"wt-"), "{json}");
    let [short, verbose] = both_views(&report);
    assert!(
        short.contains("same Git registration as store-01/wt-"),
        "{short}"
    );
    assert!(
        verbose.contains("same Git registration as store-01/wt-"),
        "{verbose}"
    );
    for output in [&json, &short, &verbose] {
        for secret in [
            "private-",
            fx.root.to_str().unwrap(),
            &oid_a[..7],
            &oid_b[..7],
            &oid_c[..7],
        ] {
            assert!(!output.contains(secret), "{secret} leaked: {output}");
        }
    }
}
