//! Old Git version detection and messaging when Git lacks flags Straytree needs.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};
use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::Report;
use straytree::render::render_human_report;
use tempfile::TempDir;

mod common;

fn find_real_git() -> PathBuf {
    let path_var = std::env::var_os("PATH").expect("PATH must be set");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("git");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("could not locate git on PATH");
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(find_real_git())
        .current_dir(dir)
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Fixture User")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture User")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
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
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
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

    fn add_repo(&self, name: &str) -> PathBuf {
        let origin = self.root.join("remotes").join(format!("{name}.git"));
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-b", "main"]);
        let repo = self.ws.join(name);
        git(
            &self.root,
            &["clone", origin.to_str().unwrap(), repo.to_str().unwrap()],
        );
        fs::write(repo.join("README.md"), format!("# {name}\n")).unwrap();
        git(&repo, &["add", "README.md"]);
        git(&repo, &["commit", "-m", "initial commit"]);
        git(&repo, &["push", "-u", "origin", "main"]);
        repo
    }

    /// Creates a fake `git` wrapper script that logs every `--version` call's `$PWD`
    /// to `log_file`, executes `version_action` on `--version`, executes `fault_action`
    /// when `"$PWD $*"` matches `fault_pattern`, and delegates everything else to real `git`.
    fn fake_git(
        &self,
        name: &str,
        fault_pattern: Option<&str>,
        fault_action: &str,
        version_action: Option<&str>,
    ) -> (PathBuf, PathBuf) {
        let real_git = find_real_git();
        let wrapper = self.root.join(format!("git-wrapper-{name}"));
        let log_file = self.root.join(format!("version-calls-{name}.log"));
        let version_clause = match version_action {
            Some(action) => format!(
                "case \" $* \" in\n  *\" --version \"*) printf '%s\\n' \"$PWD\" >> \"{}\"; {action} ;;\nesac\n",
                log_file.display()
            ),
            None => format!(
                "case \" $* \" in\n  *\" --version \"*) printf '%s\\n' \"$PWD\" >> \"{}\" ;;\nesac\n",
                log_file.display()
            ),
        };
        let fault_clause = match fault_pattern {
            Some(pat) => format!("case \"$PWD $*\" in\n  *\"{pat}\"*) {fault_action} ;;\nesac\n"),
            None => String::new(),
        };
        let script = format!(
            "#!/bin/sh\nset -eu\n{fault_clause}{version_clause}exec \"{}\" \"$@\"\n",
            real_git.display()
        );
        fs::write(&wrapper, script).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        common::warm_up(&wrapper);
        // `warm_up` invokes `--version` itself, so reset the counter before scanning.
        let _ = fs::remove_file(&log_file);
        (wrapper, log_file)
    }

    fn scan_with(&self, opts: AuditOptions) -> Report {
        audit_roots(std::slice::from_ref(&self.ws), &opts)
    }
}

fn read_version_calls(log_file: &Path) -> Vec<String> {
    match fs::read_to_string(log_file) {
        Ok(content) => content.lines().map(str::to_owned).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("failed to read {log_file:?}: {e}"),
    }
}

#[test]
fn old_git_with_several_repositories_explains_once_and_checks_version_once() {
    let fx = Fixture::new();
    let alpha = fx.add_repo("alpha");
    let _beta = fx.add_repo("beta");
    let gamma = fx.add_repo("gamma");

    // Leave confirmed findings in two repos to verify they are retained on exit 2.
    fs::write(alpha.join("README.md"), "modified\n").unwrap();
    fs::write(gamma.join("README.md"), "stashed\n").unwrap();
    git(&gamma, &["stash", "push", "-m", "saved work"]);

    let (wrapper, log_file) = fx.fake_git(
        "old-2-35",
        Some("worktree list"),
        "exit 129",
        Some("echo 'git version 2.35.1.windows.2'; exit 0"),
    );

    let report = fx.scan_with(AuditOptions {
        git_bin: Some(wrapper.clone()),
        jobs: Some(4),
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 2);

    // Asked at most once across all 3 failing repositories, and outside the scanned workspace.
    let calls = read_version_calls(&log_file);
    assert_eq!(calls.len(), 1, "expected 1 --version call, got {calls:?}");
    assert!(
        !Path::new(&calls[0]).starts_with(&fx.ws),
        "git --version ran inside scanned workspace: {:?}",
        calls[0]
    );

    // Every confirmed finding and existing failure_context is preserved.
    let json: Value = serde_json::to_value(&report).unwrap();
    assert_eq!(json["collectors"]["git"], "incomplete");
    let stores = json["stores"].as_array().unwrap();
    assert_eq!(stores.len(), 3);
    for st in stores {
        assert!(
            st["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "git_command_failed"
                    && f["failure_context"] == "worktree_list_check"),
            "missing worktree_list_check in {st}"
        );
    }
    let all_codes: Vec<&str> = stores
        .iter()
        .flat_map(|s| {
            s["findings"].as_array().unwrap().iter().chain(
                s["worktrees"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .flat_map(|w| w["findings"].as_array().unwrap().iter()),
            )
        })
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert!(all_codes.contains(&"dirty_worktree"), "{all_codes:?}");
    assert!(all_codes.contains(&"shared_stash_present"), "{all_codes:?}");

    let expected_note = "Git 2.35.1 is installed; Straytree needs Git 2.36 or newer. Upgrade Git and run the scan again.";
    for verbose in [false, true] {
        let out = render_human_report(&report, verbose, false);
        assert_eq!(
            out.matches(expected_note).count(),
            1,
            "verbose={verbose} should state old Git message exactly once:\n{out}"
        );
        assert!(out.contains("could not list worktrees"), "{out}");
    }

    // Redacted human output is sensible too: shows the numeric version once and leaks nothing.
    let redacted = fx.scan_with(AuditOptions {
        git_bin: Some(wrapper),
        redact: true,
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    assert_eq!(redacted.exit_code, 2);
    for verbose in [false, true] {
        let out = render_human_report(&redacted, verbose, false);
        assert_eq!(
            out.matches(expected_note).count(),
            1,
            "redacted verbose={verbose} should state old Git message once:\n{out}"
        );
        for forbidden in [
            fx.root.to_str().unwrap(),
            "alpha",
            "beta",
            "gamma",
            "windows",
        ] {
            assert!(
                !out.contains(forbidden),
                "redacted output leaked {forbidden:?}:\n{out}"
            );
        }
    }
}

#[test]
fn git_too_old_for_path_format_explains_version_once() {
    let fx = Fixture::new();
    let _alpha = fx.add_repo("alpha");
    let _beta = fx.add_repo("beta");

    // Case 1: Real Git < 2.31 behavior: `git rev-parse --path-format=absolute --git-common-dir`
    // exits 0 and prints `--path-format=absolute\n.git\n`.
    let (wrapper_230, log_230) = fx.fake_git(
        "old-2-30",
        Some("--path-format=absolute"),
        "printf -- '--path-format=absolute\\n.git\\n'; exit 0",
        Some("echo 'git version 2.30.2'; exit 0"),
    );
    let report = fx.scan_with(AuditOptions {
        git_bin: Some(wrapper_230),
        jobs: Some(4),
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    assert_eq!(report.exit_code, 2);
    assert_eq!(read_version_calls(&log_230).len(), 1);

    let json: Value = serde_json::to_value(&report).unwrap();
    let unscoped = json["unscoped_errors"].as_array().unwrap();
    assert_eq!(unscoped.len(), 2, "{json}");
    for err in unscoped {
        assert_eq!(err["code"], "git_command_failed");
        assert_eq!(err["failure_context"], "common_dir_check");
    }
    assert_eq!(
        json["unsupported_git_version"],
        json!({ "installed": "2.30.2", "minimum_required": "2.36" })
    );
    let expected_230 = "Git 2.30.2 is installed; Straytree needs Git 2.36 or newer. Upgrade Git and run the scan again.";
    for verbose in [false, true] {
        let out = render_human_report(&report, verbose, false);
        assert!(out.contains("could not resolve git directory"), "{out}");
        assert_eq!(out.matches(expected_230).count(), 1, "{out}");
    }

    // Case 2: Numeric comparison (2.9 is older than 2.36) and pre-2.15 failure on
    // `--no-optional-locks`, where `git --version` must still succeed without that flag.
    let (wrapper_29, log_29) = fx.fake_git(
        "old-2-9",
        Some("--no-optional-locks"),
        "exit 129",
        Some("echo 'git version 2.9.5'; exit 0"),
    );
    let report_29 = fx.scan_with(AuditOptions {
        git_bin: Some(wrapper_29),
        redact: true,
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    assert_eq!(report_29.exit_code, 2);
    assert_eq!(read_version_calls(&log_29).len(), 1);
    let json_29: Value = serde_json::to_value(&report_29).unwrap();
    assert_eq!(
        json_29["unsupported_git_version"],
        json!({ "installed": "2.9.5", "minimum_required": "2.36" })
    );
    let out_29 = render_human_report(&report_29, false, false);
    assert_eq!(
        out_29
            .matches("Git 2.9.5 is installed; Straytree needs Git 2.36 or newer.")
            .count(),
        1,
        "{out_29}"
    );
}

#[test]
fn new_enough_git_failing_worktree_list_keeps_message_unchanged() {
    let fx = Fixture::new();
    let _alpha = fx.add_repo("alpha");

    for (tag, version_line) in [
        ("apple-2-39", "git version 2.39.5 (Apple Git-154)"),
        ("rc-2-36", "git version 2.36.0-rc1"),
    ] {
        let (wrapper, log_file) = fx.fake_git(
            tag,
            Some("worktree list"),
            "exit 128",
            Some(&format!("echo '{version_line}'; exit 0")),
        );
        let report = fx.scan_with(AuditOptions {
            git_bin: Some(wrapper),
            now_unix: Some(1_800_000_000),
            ..AuditOptions::default()
        });
        assert_eq!(report.exit_code, 2, "{tag}");
        assert_eq!(
            read_version_calls(&log_file).len(),
            1,
            "{tag} should check git --version once"
        );

        let json: Value = serde_json::to_value(&report).unwrap();
        assert!(
            json.get("unsupported_git_version").is_none(),
            "{tag} must not emit unsupported_git_version: {json}"
        );
        assert!(
            json["stores"][0]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "git_command_failed"
                    && f["failure_context"] == "worktree_list_check")
        );

        for verbose in [false, true] {
            let out = render_human_report(&report, verbose, false);
            assert!(out.contains("could not list worktrees"), "{tag}\n{out}");
            assert!(!out.contains("2.36"), "{tag}\n{out}");
            assert!(!out.contains("Upgrade Git"), "{tag}\n{out}");
            assert!(!out.contains("is installed"), "{tag}\n{out}");
        }
    }
}

#[test]
fn unreadable_git_version_keeps_output_byte_identical_to_new_enough_git() {
    let fx = Fixture::new();
    let _alpha = fx.add_repo("alpha");

    let (baseline_git, _) = fx.fake_git(
        "baseline-2-40",
        Some("worktree list"),
        "exit 128",
        Some("echo 'git version 2.40.0'; exit 0"),
    );
    let baseline = fx.scan_with(AuditOptions {
        git_bin: Some(baseline_git),
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    let baseline_short = render_human_report(&baseline, false, false);
    let baseline_verbose = render_human_report(&baseline, true, false);
    let baseline_json = serde_json::to_string_pretty(&baseline).unwrap();

    for (tag, action) in [
        ("garbage", "echo 'not a git version'; exit 0"),
        ("empty", "exit 0"),
        ("nonzero", "exit 1"),
    ] {
        let (wrapper, log_file) = fx.fake_git(tag, Some("worktree list"), "exit 128", Some(action));
        let report = fx.scan_with(AuditOptions {
            git_bin: Some(wrapper),
            now_unix: Some(1_800_000_000),
            ..AuditOptions::default()
        });
        assert_eq!(report.exit_code, 2, "{tag}");
        assert_eq!(
            read_version_calls(&log_file).len(),
            1,
            "{tag} should attempt git --version once"
        );
        assert_eq!(
            render_human_report(&report, false, false),
            baseline_short,
            "{tag} short output changed"
        );
        assert_eq!(
            render_human_report(&report, true, false),
            baseline_verbose,
            "{tag} verbose output changed"
        );
        assert_eq!(
            serde_json::to_string_pretty(&report).unwrap(),
            baseline_json,
            "{tag} JSON output changed"
        );
    }
}

#[test]
fn clean_scan_and_unrelated_failures_make_no_version_call() {
    let fx = Fixture::new();
    let _alpha = fx.add_repo("alpha");
    let beta = fx.add_repo("beta");
    fs::write(beta.join("README.md"), "dirty\n").unwrap();

    // 1. No failures at all -> zero --version calls.
    let (clean_git, clean_log) = fx.fake_git("clean", None, "", None);
    let clean_report = fx.scan_with(AuditOptions {
        git_bin: Some(clean_git),
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    assert_eq!(clean_report.exit_code, 1);
    assert!(
        read_version_calls(&clean_log).is_empty(),
        "clean scan must not run git --version"
    );
    let clean_json: Value = serde_json::to_value(&clean_report).unwrap();
    assert!(clean_json.get("unsupported_git_version").is_none());

    // 2. Unrelated failure (stash list fails) -> zero --version calls.
    let (stash_git, stash_log) = fx.fake_git(
        "stash-fail",
        Some("stash list"),
        "exit 128",
        Some("echo 'git version 2.34.1'; exit 0"),
    );
    let stash_report = fx.scan_with(AuditOptions {
        git_bin: Some(stash_git),
        now_unix: Some(1_800_000_000),
        ..AuditOptions::default()
    });
    assert_eq!(stash_report.exit_code, 2);
    assert!(
        read_version_calls(&stash_log).is_empty(),
        "unrelated stash failure must not run git --version"
    );

    // 3. Timeout on worktree list -> zero --version calls (a timeout is not an old Git).
    let (timeout_git, timeout_log) = fx.fake_git(
        "wt-timeout",
        Some("worktree list"),
        common::HANG,
        Some("echo 'git version 2.34.1'; exit 0"),
    );
    let timeout_report = common::audit_hung(
        std::slice::from_ref(&fx.ws),
        AuditOptions {
            git_bin: Some(timeout_git),
            timeout: Some(Duration::from_millis(120)),
            now_unix: Some(1_800_000_000),
            ..AuditOptions::default()
        },
    );
    assert_eq!(timeout_report.exit_code, 2);
    assert!(
        read_version_calls(&timeout_log).is_empty(),
        "timed-out worktree list must not run git --version"
    );
}

#[test]
fn json_output_for_old_git_is_additive_and_safe_when_redacted() {
    let fx = Fixture::new();
    let repo = fx.add_repo("secret-project");
    fs::write(repo.join("README.md"), "unfinished\n").unwrap();

    let (wrapper, _) = fx.fake_git(
        "json-2-9",
        Some("worktree list"),
        "exit 129",
        Some("echo 'git version 2.9 (Internal Secret Build /private/path)'; exit 0"),
    );

    for redact in [false, true] {
        let report = fx.scan_with(AuditOptions {
            git_bin: Some(wrapper.clone()),
            redact,
            now_unix: Some(1_800_000_000),
            ..AuditOptions::default()
        });
        assert_eq!(report.exit_code, 2);
        let raw = serde_json::to_string_pretty(&report).unwrap();
        let json: Value = serde_json::from_str(&raw).unwrap();

        assert_eq!(json["schema_version"], "0.3");
        assert_eq!(json["mode"], "read_only_local");
        assert_eq!(json["redacted"], redact);
        assert_eq!(json["exit_code"], 2);
        assert_eq!(json["collectors"]["git"], "incomplete");
        assert_eq!(
            json["unsupported_git_version"],
            json!({ "installed": "2.9", "minimum_required": "2.36" })
        );

        // Vendor suffix is never echoed in JSON (unredacted or redacted).
        assert!(!raw.contains("Internal Secret Build"), "{raw}");
        assert!(!raw.contains("/private/path"), "{raw}");
        if redact {
            assert!(!raw.contains("secret-project"), "{raw}");
            assert!(!raw.contains(fx.root.to_str().unwrap()), "{raw}");
            assert!(json["stores"][0].get("path").is_none());
            assert!(json["stores"][0]["worktrees"][0].get("path").is_none());
        }

        // Confirmed findings and existing failure_context are intact.
        assert!(
            json["stores"][0]["worktrees"][0]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "dirty_worktree")
        );
        assert!(
            json["stores"][0]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "git_command_failed"
                    && f["failure_context"] == "worktree_list_check")
        );
    }
}

#[test]
fn cli_exits_2_and_prints_old_git_message_once_across_repos() {
    let fx = Fixture::new();
    let app = fx.add_repo("app");
    let _lib = fx.add_repo("lib");
    fs::write(app.join("README.md"), "wip\n").unwrap();

    let bin_dir = fx.root.join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let real_git = find_real_git();
    let fake_git = bin_dir.join("git");
    let script = format!(
        "#!/bin/sh\nset -eu\ncase \" $* \" in\n  *\" worktree list \"*) exit 129 ;;\n  *\" --version \"*) echo 'git version 2.34.1'; exit 0 ;;\nesac\nexec \"{}\" \"$@\"\n",
        real_git.display()
    );
    fs::write(&fake_git, script).unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
    common::warm_up(&fake_git);

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![bin_dir];
    paths.extend(std::env::split_paths(&orig_path));
    let path_env = std::env::join_paths(paths).unwrap();

    for extra_args in [&[][..], &["--verbose"][..], &["--redact"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_straytree"))
            .arg("--color=never")
            .args(extra_args)
            .arg(&fx.ws)
            .env("PATH", &path_env)
            .output()
            .expect("run straytree");
        assert_eq!(out.status.code(), Some(2), "{extra_args:?}");
        assert!(
            out.stderr.is_empty(),
            "unexpected stderr for {extra_args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            stdout
                .matches("Git 2.34.1 is installed; Straytree needs Git 2.36 or newer. Upgrade Git and run the scan again.")
                .count(),
            1,
            "{extra_args:?}:\n{stdout}"
        );
    }

    let json_out = Command::new(env!("CARGO_BIN_EXE_straytree"))
        .args(["--json", "--color=never"])
        .arg(&fx.ws)
        .env("PATH", &path_env)
        .output()
        .expect("run straytree --json");
    assert_eq!(json_out.status.code(), Some(2));
    assert!(json_out.stderr.is_empty());
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(
        parsed["unsupported_git_version"],
        json!({ "installed": "2.34.1", "minimum_required": "2.36" })
    );
}
