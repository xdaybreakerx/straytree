//! `--verbose` for people: plain words, real paths, pasteable read-only commands.

mod common;

use common::one_line;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::{
    Certainty, EvidenceCode, FailureContext, Finding, Report, Severity, WorktreeInspection,
};
use straytree::render::{
    ALL_EVIDENCE_CODES, ALL_FAILURE_CONTEXTS, evidence_base_phrase, failure_context_base_phrase,
    render_human_report,
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");
const FILTER_ADVICE: &str = "Git filters are programs, so Straytree doesn't run them.";
const SQUASH: &str = "squash-merged or rebased";

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    workspace: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let workspace = root.join("workspace");
        let home = root.join("home");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&home).unwrap();
        Self {
            _tmp: tmp,
            root,
            workspace,
            home,
        }
    }

    /// A repository with one commit and no remote.
    fn local_repo(&self, at: &Path) -> PathBuf {
        fs::create_dir_all(at).unwrap();
        common::git(at, &["init", "-b", "main"]);
        common::git(at, &["commit", "--allow-empty", "-m", "one"]);
        at.to_path_buf()
    }

    /// A repository in the workspace whose `main` is pushed.
    fn pushed_repo(&self, name: &str) -> PathBuf {
        let origin = self.root.join(format!("{name}-origin.git"));
        fs::create_dir_all(&origin).unwrap();
        common::git(&origin, &["init", "--bare", "-b", "main"]);
        let repo = self.workspace.join(name);
        common::git(
            &self.workspace,
            &["clone", origin.to_str().unwrap(), repo.to_str().unwrap()],
        );
        common::git(&repo, &["commit", "--allow-empty", "-m", "one"]);
        common::git(&repo, &["push", "-u", "origin", "main"]);
        repo
    }

    fn run(&self, home: &Path, args: &[&str]) -> String {
        let out = Command::new(BIN)
            .args(args)
            .arg("--color=never")
            .arg(&self.workspace)
            .env("HOME", home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("run straytree");
        assert!(
            matches!(out.status.code(), Some(0..=2)),
            "exit {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn verbose(&self) -> String {
        self.run(&self.home, &["--verbose"])
    }

    fn report(&self) -> Report {
        audit_roots(
            std::slice::from_ref(&self.workspace),
            &AuditOptions::default(),
        )
    }
}

fn assert_no_codes_or_ids(text: &str) {
    for code in ALL_EVIDENCE_CODES {
        assert!(!text.contains(code.as_str()), "{}:\n{text}", code.as_str());
    }
    for context in ALL_FAILURE_CONTEXTS {
        let code = context.as_str();
        assert!(!text.contains(code), "{code}:\n{text}");
    }
    for id in ["store-0", "wt-0", "br-0"] {
        assert!(!text.contains(id), "`{id}`:\n{text}");
    }
}

#[test]
fn every_finding_and_failure_reason_appears_in_plain_words() {
    let fx = Fixture::new();
    fx.pushed_repo("app");
    let report = fx.report();

    let mut cases: Vec<(Finding, &str)> = ALL_EVIDENCE_CODES
        .into_iter()
        .filter(|&code| code != EvidenceCode::GitCommandFailed)
        .map(|code| {
            let finding = Finding::simple(code, Severity::Review, Certainty::Confirmed);
            (finding, evidence_base_phrase(code))
        })
        .collect();
    cases.extend(ALL_FAILURE_CONTEXTS.into_iter().map(|context| {
        let finding = Finding::simple(
            EvidenceCode::GitCommandFailed,
            Severity::Unknown,
            Certainty::Unavailable,
        )
        .with_failure(context);
        (finding, failure_context_base_phrase(context))
    }));

    for (finding, phrase) in cases {
        // On a checkout, across a repository, and outside any repository.
        for place in 0..3 {
            let mut injected = report.clone();
            // On a checkout that was otherwise inspected, a filter skip means a submodule's.
            if finding.failure_context == Some(FailureContext::StatusSkippedRepoFilter) {
                injected.stores[0].worktrees[0].inspection = WorktreeInspection::SkippedRepoFilter;
            }
            let findings = match place {
                0 => &mut injected.stores[0].worktrees[0].findings,
                1 => &mut injected.stores[0].findings,
                _ => &mut injected.unscoped_errors,
            };
            findings.push(finding.clone());
            let text = render_human_report(&injected, true, false);
            assert!(
                one_line(&text).contains(phrase),
                "place {place}, missing `{phrase}`:\n{text}"
            );
            assert_no_codes_or_ids(&text);
        }
    }
}

#[test]
fn redacted_verbose_shows_no_path_name_or_base() {
    let fx = Fixture::new();
    let repo = fx.pushed_repo("secretrepo");
    common::git(&repo, &["branch", "secretbase"]);
    common::git(&repo, &["checkout", "-b", "secretbranch"]);
    fs::write(repo.join(".gitignore"), ".env.secretname\n").unwrap();
    common::git(&repo, &["add", ".gitignore"]);
    common::git(&repo, &["commit", "-m", "secretsubject"]);
    fs::write(repo.join(".env.secretname"), "x\n").unwrap();
    fs::write(repo.join("secretfile.txt"), "x\n").unwrap();
    common::git(&repo, &["branch", "secretspare"]);
    let gone = fx.root.join("secretgone");
    common::git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "secretstale",
            gone.to_str().unwrap(),
        ],
    );
    fs::remove_dir_all(&gone).unwrap();

    let local = fx.run(&fx.home, &["--verbose", "--base", "secretbase"]);
    for shown in [
        "secretrepo",
        "secretbranch",
        "secretspare",
        ".env.secretname",
    ] {
        assert!(local.contains(shown), "`{shown}`:\n{local}");
    }
    assert_no_codes_or_ids(&local);

    let redacted = fx.run(
        &fx.home,
        &[
            "--verbose",
            "--redact",
            "--weight",
            "--processes",
            "--base",
            "secretbase",
        ],
    );
    assert!(redacted.contains("store-01/wt-01"), "{redacted}");
    for leaked in ["secret", fx.root.to_str().unwrap(), "git -C"] {
        assert!(!redacted.contains(leaked), "`{leaked}`:\n{redacted}");
    }
}

#[test]
fn printed_commands_reach_awkward_folders_from_anywhere() {
    let fx = Fixture::new();
    let names = [
        "with space",
        "it's",
        "say \"hi\"",
        "$HOME",
        "`touch pwned`",
        "$(touch pwned)",
        "-dash",
        "a;b&c|d",
        "star*[1]",
        "~tilde",
        "trail\\",
        "ünïcode",
    ];
    for (i, name) in names.iter().enumerate() {
        let repo = fx.local_repo(&fx.workspace.join(name));
        fs::write(repo.join(format!("marker-{i}.txt")), "x\n").unwrap();
    }

    let elsewhere = fx.root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    // With the workspace under HOME the commands start `~/`, otherwise at `/`.
    for home in [&fx.root, &fx.home] {
        let text = fx.run(home, &["--verbose"]);
        let commands: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| {
                l.starts_with("git -C ") && l.ends_with("status --short --untracked-files=normal")
            })
            .collect();
        assert_eq!(commands.len(), names.len(), "{text}");
        assert_eq!(
            commands.iter().all(|c| c.starts_with("git -C ~/")),
            home == &fx.root,
            "{text}"
        );

        let mut seen: Vec<String> = Vec::new();
        for command in commands {
            let out = Command::new("sh")
                .args(["-c", command])
                .current_dir(&elsewhere)
                .env("HOME", home)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{command}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            seen.push(String::from_utf8(out.stdout).unwrap().trim().to_owned());
        }
        seen.sort();
        let mut expected: Vec<String> = (0..names.len())
            .map(|i| format!("?? marker-{i}.txt"))
            .collect();
        expected.sort();
        assert_eq!(seen, expected);
    }
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn unicode_whitespace_preserves_branches_and_linked_worktrees() {
    let fx = Fixture::new();
    let repo = fx.pushed_repo("app");
    let linked = "a\u{3000}b";
    let spare = "c\u{a0}d";
    common::git(&repo, &["branch", spare]);
    common::git(&repo, &["worktree", "add", "-b", linked, "../../linked"]);

    let report = fx.report();
    assert_eq!(report.exit_code, 1);
    let store = &report.stores[0];
    assert_eq!(store.worktrees.len(), 2);
    assert_eq!(store.branches.len(), 3);
    for name in ["main", r"a\u{3000}b", r"c\u{a0}d"] {
        let branch = store
            .branches
            .iter()
            .find(|b| b.meta.label.as_deref() == Some(name))
            .unwrap();
        assert_eq!(branch.meta.worktree_id.is_some(), name != r"c\u{a0}d");
    }

    let text = fx.verbose();
    assert!(text.contains(r"a\u{3000}b"), "{text}");
    assert!(text.contains(r"c\u{a0}d"), "{text}");
    assert!(!text.contains(linked) && !text.contains(spare));
}

#[test]
fn awkward_branch_names_are_quoted_in_commands() {
    let fx = Fixture::new();
    let repo = fx.local_repo(&fx.workspace.join("app"));
    let names = ["a$HOME", "b`id`", "c'd", "e;f"];
    for name in names {
        common::git(&repo, &["branch", name]);
    }
    let text = fx.verbose();
    for name in names {
        let row = common::row(&text, name);
        let command = row
            .lines()
            .find(|l| l.contains(" log --oneline "))
            .unwrap_or_else(|| panic!("no log command for {name}:\n{text}"));
        let out = Command::new("sh")
            .args(["-c", command])
            .env("HOME", &fx.home)
            .output()
            .unwrap();
        assert!(out.status.success(), "{command}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("one"),
            "{command}"
        );
    }
}

#[test]
fn a_path_that_cannot_be_printed_as_it_is_gets_no_command() {
    let fx = Fixture::new();
    for name in ["tab\there", "bidi\u{202e}x"] {
        let repo = fx.local_repo(&fx.workspace.join(name));
        fs::write(repo.join("draft.txt"), "x\n").unwrap();
    }
    let text = fx.verbose();
    assert_eq!(text.matches("1 untracked file").count(), 2, "{text}");
    assert!(!text.contains("git -C"), "{text}");
}

#[test]
fn nothing_found_is_never_said_of_a_checkout_with_something_to_report() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    common::git(&app, &["commit", "--allow-empty", "-m", "unpushed"]);
    // A second checkout of the same branch, which Git allows when forced.
    let twin = fx.workspace.join("app-twin");
    common::git(
        &app,
        &["worktree", "add", "-f", twin.to_str().unwrap(), "main"],
    );
    let notes = fx.pushed_repo("notes");
    fs::write(notes.join(".git/info/exclude"), "*.log\n").unwrap();
    fs::write(notes.join("x.log"), "x\n").unwrap();
    fx.pushed_repo("quiet");

    let text = fx.verbose();
    for label in ["app", "app-twin"] {
        let row = common::row(&text, label);
        assert!(row.contains("1 commit not on any remote"), "{text}");
        assert!(!row.contains("nothing found"), "{text}");
    }
    let ignored = common::row(&text, "notes");
    assert!(
        ignored.contains("nothing found · 1 ignored file or folder"),
        "{text}"
    );
    assert!(!ignored.contains("other ignored"), "{text}");
    assert!(
        ignored.contains("status --short --untracked-files=normal --ignored=matching"),
        "{text}"
    );
    assert!(
        common::row(&text, "quiet").contains("nothing found"),
        "{text}"
    );

    let short = fx.run(&fx.home, &[]);
    let twin_row = short.lines().find(|l| l.contains("app-twin")).unwrap();
    assert!(twin_row.contains("1 commit not on any remote"), "{short}");
}

#[test]
fn no_status_command_is_printed_where_a_git_filter_skipped_files() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    let other = fx.workspace.join("app-other");
    common::git(
        &app,
        &["worktree", "add", "-b", "side", other.to_str().unwrap()],
    );
    fs::write(other.join("draft.txt"), "x\n").unwrap();
    common::git(&app, &["config", "filter.demo.clean", "cat"]);

    let text = fx.verbose();
    assert!(
        text.contains("files not checked (Git filter configured)"),
        "{text}"
    );
    for line in text
        .lines()
        .filter(|l| l.trim_start().starts_with("git -C"))
    {
        assert!(!line.contains(" status"), "{line}");
    }
    assert!(text.contains(FILTER_ADVICE), "{text}");
}

#[test]
fn filter_advice_appears_only_when_files_were_skipped() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    fs::write(app.join("draft.txt"), "x\n").unwrap();
    let text = fx.verbose();
    assert!(text.contains("1 untracked file"), "{text}");
    assert!(!text.contains("Git filters are programs"), "{text}");
    assert!(!text.contains("run git status"), "{text}");
}

#[test]
fn squash_wording_needs_unpushed_commits_where_there_is_a_remote() {
    let fx = Fixture::new();
    // Compared with a remote, with nothing unpushed.
    fx.pushed_repo("pushed");
    // Unpushed, with no remote to have been squash-merged into.
    fx.local_repo(&fx.workspace.join("local"));

    let text = fx.verbose();
    assert!(text.contains("1 commit not on any remote"), "{text}");
    assert!(
        text.contains("\nCompared with your last fetch only. Nothing was fetched.\n"),
        "{text}"
    );
    assert!(!text.contains(SQUASH), "{text}");
}

#[test]
fn verbose_stays_within_100_columns_apart_from_commands_and_footers() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    fs::write(app.join(".git/info/exclude"), ".env*\n*.log\n").unwrap();
    for i in 0..8 {
        fs::write(app.join(format!(".env.environment-{i}")), "x\n").unwrap();
    }
    fs::write(app.join("x.log"), "x\n").unwrap();
    fs::write(app.join("draft.txt"), "x\n").unwrap();
    common::git(&app, &["commit", "--allow-empty", "-m", "unpushed"]);

    let text = fx.verbose();
    let body = text.split("\nCommands follow").next().unwrap();
    for line in body.lines().skip(1) {
        let fixed = line.trim_start().starts_with("git -C");
        assert!(fixed || line.chars().count() <= 100, "{line}\n{text}");
    }
    // All the names, not only the first three.
    assert!(text.contains(".env.environment-7"), "{text}");
}

const SETTINGS_WARNING: &str = "Commands follow each repository's own Git settings";

/// Runs each printed `git` command containing `part` through `sh`, with `config` as the
/// person's own Git settings.
fn run_printed(fx: &Fixture, text: &str, part: &str, config: &Path) -> Vec<String> {
    let commands: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("git -C ") && l.contains(part))
        .collect();
    assert!(!commands.is_empty(), "no `{part}` command:\n{text}");
    commands
        .into_iter()
        .map(|command| {
            let out = Command::new("sh")
                .args(["-c", command])
                .current_dir(&fx.root)
                .env("HOME", &fx.home)
                .env("GIT_CONFIG_GLOBAL", config)
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{command}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        })
        .collect()
}

#[test]
fn log_commands_are_not_confused_by_files_named_like_the_revision() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    let detached = fx.workspace.join("detached");
    let gone = fx.workspace.join("gone");
    for path in [&detached, &gone] {
        common::git(
            &app,
            &["worktree", "add", "--detach", path.to_str().unwrap()],
        );
    }
    common::git(&app, &["commit", "--allow-empty", "-m", "unpushed"]);
    common::git(&detached, &["commit", "--allow-empty", "-m", "unpushed"]);
    common::git(&gone, &["commit", "--allow-empty", "-m", "unpushed"]);
    common::git(&app, &["branch", "spike"]);
    let recorded = Command::new("git")
        .current_dir(&gone)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let recorded = String::from_utf8(recorded.stdout).unwrap();
    fs::remove_dir_all(&gone).unwrap();
    fs::create_dir_all(app.join("refs/heads")).unwrap();
    for file in ["HEAD", "refs/heads/spike", recorded.trim()] {
        fs::write(app.join(file), "x\n").unwrap();
    }
    fs::write(detached.join("HEAD"), "x\n").unwrap();

    let text = fx.verbose();
    let shown = run_printed(&fx, &text, " log --oneline ", Path::new("/dev/null"));
    assert_eq!(shown.len(), 4, "{text}");
    assert!(
        shown.iter().all(|log| log.contains("unpushed")),
        "{shown:?}"
    );
}

#[test]
fn status_commands_show_what_was_counted_whatever_the_settings() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    fs::write(app.join(".git/info/exclude"), "*.log\n").unwrap();
    fs::create_dir(app.join("logs")).unwrap();
    for name in ["logs/a.log", "logs/b.log", "draft.txt"] {
        fs::write(app.join(name), "x\n").unwrap();
    }
    let empty = fx.workspace.join("empty");
    fs::create_dir(&empty).unwrap();
    common::git(&empty, &["init", "-b", "main"]);
    let config = fx.root.join("person.gitconfig");
    fs::write(&config, "[status]\n\tshowUntrackedFiles = no\n").unwrap();

    let text = fx.verbose();
    assert!(text.contains("2 ignored files or folders"), "{text}");
    let app_status = run_printed(&fx, &text, "/app --no-optional-locks status", &config);
    for line in ["?? draft.txt", "!! logs/a.log", "!! logs/b.log"] {
        assert!(app_status[0].contains(line), "{app_status:?}");
    }
    let unborn = run_printed(&fx, &text, "/empty --no-optional-locks status", &config);
    assert!(unborn[0].contains("No commits yet on main"), "{unborn:?}");
}

#[test]
fn the_settings_warning_follows_printed_commands_only() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    assert!(!fx.verbose().contains(SETTINGS_WARNING));

    fs::write(app.join("draft.txt"), "x\n").unwrap();
    assert!(fx.verbose().contains(SETTINGS_WARNING));
    assert!(
        !fx.run(&fx.home, &["--verbose", "--redact"])
            .contains(SETTINGS_WARNING)
    );
    assert!(!fx.run(&fx.home, &[]).contains(SETTINGS_WARNING));
}

#[test]
fn redacted_output_has_no_process_command() {
    let fx = Fixture::new();
    let app = fx.pushed_repo("app");
    let mut sleeper = Command::new("sleep")
        .arg("60")
        .current_dir(&app)
        .spawn()
        .unwrap();
    let text = fx.run(&fx.home, &["--verbose", "--redact", "--processes"]);
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();

    assert!(text.contains("running:"), "{text}");
    assert!(!text.contains("lsof"), "{text}");
    assert!(!text.contains("git -C"), "{text}");
}

#[test]
fn a_bare_git_folder_at_the_scan_root_is_named_dot() {
    let fx = Fixture::new();
    let seed = fx.local_repo(&fx.root.join("seed"));
    common::git(
        &fx.root,
        &[
            "clone",
            "--bare",
            seed.to_str().unwrap(),
            fx.workspace.join(".git").to_str().unwrap(),
        ],
    );
    let hub = fx.workspace.join(".git");
    common::git(&hub, &["worktree", "add", "../main", "main"]);
    common::git(&hub, &["branch", "other", "main"]);

    let short = fx.run(&fx.home, &[]);
    assert!(short.contains("\n  . · branch other "), "{short}");
    assert!(!short.contains(".git · "), "{short}");

    let text = fx.verbose();
    let block = common::repo_block(&text, ".");
    assert!(block.contains("Branches not checked out"), "{text}");
    assert!(!text.lines().any(|line| line == ".git"), "{text}");

    for args in [&["--redact"][..], &["--redact", "--verbose"][..]] {
        let redacted = fx.run(&fx.home, args);
        assert!(redacted.contains("store-01"), "{redacted}");
        assert!(
            !redacted.contains(fx.workspace.to_str().unwrap()),
            "{redacted}"
        );
    }
}
