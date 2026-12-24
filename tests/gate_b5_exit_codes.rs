use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");
const USAGE_FINAL_LINE: &str = "straytree: usage error; no scan was performed (exit 64)";
const CONFIG_FINAL_LINE: &str = "straytree: config error; no scan was performed (exit 78)";
const HELP_EXIT_CODES_LINE: &str = "Exit codes: 0 ok, 1 review, 2 incomplete (report produced), 64 usage error, 78 config error (no scan performed)";

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("run straytree CLI")
}

fn run_cli_with_path(args: &[&str], extra_path: &Path) -> Output {
    let orig = std::env::var_os("PATH").unwrap_or_default();
    let mut joined = std::ffi::OsString::from(extra_path.as_os_str());
    joined.push(":");
    joined.push(orig);
    Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .env("PATH", joined)
        .output()
        .expect("run straytree CLI")
}

fn git_setup(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git setup");
    assert!(
        out.status.success(),
        "git {:?} in {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        dir,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_origin_and_clone(root: &Path, ws: &Path, name: &str) -> (PathBuf, PathBuf) {
    let remotes = root.join("_remotes");
    fs::create_dir_all(&remotes).unwrap();
    let origin = remotes.join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git_setup(&origin, &["init", "--bare", "-b", "main"]);

    let repo = ws.join(name);
    fs::create_dir_all(&repo).unwrap();
    git_setup(&repo, &["init", "-b", "main"]);
    git_setup(&repo, &["config", "user.name", "Fixture"]);
    git_setup(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git_setup(
        &repo,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    fs::write(repo.join("README.md"), format!("# {name}\n")).unwrap();
    git_setup(&repo, &["add", "README.md"]);
    git_setup(&repo, &["commit", "-m", "initial commit"]);
    git_setup(&repo, &["push", "-u", "origin", "main"]);
    (origin, repo)
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = entry.expect("walkdir entry");
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(entry.path()).expect("symlink metadata");
        let val = if meta.file_type().is_symlink() {
            format!(
                "symlink:{}",
                fs::read_link(entry.path()).unwrap().to_string_lossy()
            )
        } else if meta.is_dir() {
            "dir".to_owned()
        } else {
            let bytes = fs::read(entry.path()).expect("read file for snapshot");
            let mut h = Sha256::new();
            h.update(&bytes);
            format!("file:{:x}", h.finalize())
        };
        map.insert(rel, val);
    }
    map
}

fn assert_usage_error(out: &Output, label: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(64),
        "{label}: expected exit 64, got {:?}\nstdout: {}\nstderr: {stderr}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stdout.is_empty(),
        "{label}: expected empty stdout, got:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("error:"),
        "{label}: expected clap formatted error on stderr, got:\n{stderr}"
    );
    assert!(
        stderr.ends_with(&format!("\n{USAGE_FINAL_LINE}\n")),
        "{label}: expected exact final line on its own line, got:\n{stderr}"
    );
    assert_eq!(
        stderr.lines().last(),
        Some(USAGE_FINAL_LINE),
        "{label}: unexpected final stderr line:\n{stderr}"
    );
}

fn assert_config_error(out: &Output, label: &str, redacted: bool) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(78),
        "{label}: expected exit 78, got {:?}\nstdout: {}\nstderr: {stderr}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stdout.is_empty(),
        "{label}: expected empty stdout, got:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    if redacted {
        assert_eq!(
            stderr,
            format!("config error: unable to read or parse configuration\n{CONFIG_FINAL_LINE}\n"),
            "{label}: unexpected redacted config stderr:\n{stderr}"
        );
    } else {
        let lines: Vec<&str> = stderr.lines().collect();
        assert!(
            lines.len() >= 2,
            "{label}: expected config error message plus final line, got:\n{stderr}"
        );
        assert!(
            lines[0].starts_with("config error: "),
            "{label}: expected existing config error prefix, got:\n{stderr}"
        );
        assert_eq!(
            lines.last().copied(),
            Some(CONFIG_FINAL_LINE),
            "{label}: unexpected final stderr line:\n{stderr}"
        );
        assert!(
            stderr.ends_with(&format!("\n{CONFIG_FINAL_LINE}\n")),
            "{label}: expected trailing newline after final stderr line:\n{stderr}"
        );
    }
}

#[test]
fn usage_errors_return_64_with_empty_stdout_and_exact_final_stderr_line() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().to_str().unwrap();
    let too_long_base = "a".repeat(256);

    let cases: Vec<(&str, Vec<&str>)> = vec![
        // Unknown flags. Only the long `--version` exists.
        ("unknown long flag", vec!["--no-such-flag", ws]),
        ("unknown short flag", vec!["-z", ws]),
        ("unknown --versions", vec!["--versions"]),
        ("unknown -V", vec!["-V"]),
        // Invalid values.
        ("invalid --base empty", vec!["--base", "", ws]),
        ("invalid --base leading dash", vec!["--base=-main", ws]),
        (
            "invalid --base whitespace",
            vec!["--base", "origin main", ws],
        ),
        (
            "invalid --base bidi",
            vec!["--base", "origin\u{202e}main", ws],
        ),
        (
            "invalid --base too long",
            vec!["--base", &too_long_base, ws],
        ),
        // Removed flags now fail as unknown flags (exit 64).
        ("removed --schema", vec!["--json", "--schema", "0.2", ws]),
        (
            "removed --schema 0.1",
            vec!["--json", "--schema", "0.1", ws],
        ),
        (
            "removed --schema 0.3",
            vec!["--json", "--schema", "0.3", ws],
        ),
        (
            "removed --schema without --json",
            vec!["--schema", "0.2", ws],
        ),
        ("removed --overview", vec!["--overview", ws]),
        (
            "removed --overview with --json",
            vec!["--json", "--overview", ws],
        ),
        ("invalid --timeout 0", vec!["--timeout", "0", ws]),
        ("invalid --timeout negative", vec!["--timeout=-1", ws]),
        (
            "invalid --timeout non-numeric",
            vec!["--timeout", "abc", ws],
        ),
        ("invalid --jobs non-numeric", vec!["--jobs", "abc", ws]),
        ("invalid --color", vec!["--color", "neon", ws]),
        // Missing values.
        ("missing --base value", vec!["--base"]),
        ("missing --timeout value", vec!["--timeout"]),
        ("missing --jobs value", vec!["--jobs"]),
        ("missing --config value", vec!["--config"]),
        ("missing --color value", vec!["--color"]),
    ];

    for (label, args) in cases {
        let out = run_cli(&args);
        assert_usage_error(&out, label);
    }
}

#[test]
fn config_errors_return_78_with_empty_stdout_exact_stderr_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let ws_s = ws.to_str().unwrap();

    let secret = "SECRET_CONFIG_MARKER_7891";
    let missing_cfg = tmp.path().join(format!("{secret}-missing.json"));
    let dir_cfg = tmp.path().join(format!("{secret}-dir"));
    fs::create_dir_all(&dir_cfg).unwrap();
    let bad_json_cfg = tmp.path().join(format!("{secret}-bad.json"));
    fs::write(&bad_json_cfg, format!("{{not valid json {secret}")).unwrap();
    let bad_val_jobs_cfg = tmp.path().join(format!("{secret}-bad-jobs.json"));
    fs::write(
        &bad_val_jobs_cfg,
        format!("{{\"default_jobs\":\"{secret}\"}}"),
    )
    .unwrap();
    let bad_val_timeout_cfg = tmp.path().join(format!("{secret}-bad-timeout.json"));
    fs::write(&bad_val_timeout_cfg, r#"{"default_timeout_secs": -5}"#).unwrap();
    let bad_val_dirs_cfg = tmp.path().join(format!("{secret}-bad-dirs.json"));
    fs::write(&bad_val_dirs_cfg, r#"{"extra_rebuildable_dirs": 123}"#).unwrap();
    let bad_val_type_cfg = tmp.path().join(format!("{secret}-bad-type.json"));
    fs::write(&bad_val_type_cfg, "[]").unwrap();

    let mut cases: Vec<(&str, PathBuf)> = vec![
        ("unreadable missing config", missing_cfg),
        ("unreadable directory config", dir_cfg),
        ("invalid JSON config", bad_json_cfg),
        ("invalid value default_jobs string", bad_val_jobs_cfg),
        ("invalid value negative timeout", bad_val_timeout_cfg),
        ("invalid value extra_rebuildable_dirs int", bad_val_dirs_cfg),
        ("invalid top-level JSON array", bad_val_type_cfg),
    ];

    // Also test a chmod 000 unreadable file when not running as root.
    let chmod_cfg = tmp.path().join(format!("{secret}-chmod000.json"));
    fs::write(&chmod_cfg, "{}").unwrap();
    fs::set_permissions(&chmod_cfg, fs::Permissions::from_mode(0o000)).unwrap();
    let can_still_read = fs::read_to_string(&chmod_cfg).is_ok();
    if !can_still_read {
        cases.push(("unreadable chmod 000 config", chmod_cfg.clone()));
    }

    for (label, cfg_path) in &cases {
        let cfg_s = cfg_path.to_str().unwrap();

        // Unredacted human invocation.
        let unredacted = run_cli(&["--config", cfg_s, ws_s]);
        assert_config_error(&unredacted, &format!("{label} (unredacted)"), false);

        // Redacted human invocation: no path or content leak.
        let redacted = run_cli(&["--redact", "--config", cfg_s, ws_s]);
        assert_config_error(&redacted, &format!("{label} (redacted)"), true);
        let red_stderr = String::from_utf8_lossy(&redacted.stderr);
        assert!(
            !red_stderr.contains(secret) && !red_stderr.contains(cfg_s),
            "{label} (redacted): leaked path or secret marker in stderr:\n{red_stderr}"
        );

        // Redacted JSON invocation: still exit 78, empty stdout, no leak.
        let redacted_json = run_cli(&["--json", "--redact", "--config", cfg_s, ws_s]);
        assert_config_error(&redacted_json, &format!("{label} (json+redacted)"), true);
        let red_json_stderr = String::from_utf8_lossy(&redacted_json.stderr);
        assert!(
            !red_json_stderr.contains(secret) && !red_json_stderr.contains(cfg_s),
            "{label} (json+redacted): leaked path or secret marker in stderr:\n{red_json_stderr}"
        );
    }

    // Restore permissions so TempDir cleans up cleanly.
    let _ = fs::set_permissions(&chmod_cfg, fs::Permissions::from_mode(0o644));

    // Sanity: valid config succeeds with exit 0.
    let valid_cfg = tmp.path().join("valid.json");
    fs::write(
        &valid_cfg,
        r#"{"default_jobs": 1, "default_timeout_secs": 10}"#,
    )
    .unwrap();
    let ok = run_cli(&["--json", "--config", valid_cfg.to_str().unwrap(), ws_s]);
    assert_eq!(ok.status.code(), Some(0));
    assert!(ok.stderr.is_empty());
}

#[test]
fn help_exits_0_and_documents_exit_codes_and_version() {
    for flag in ["--help", "-h"] {
        let out = run_cli(&[flag]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag}: expected exit 0, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "{flag}: expected empty stderr, got:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(HELP_EXIT_CODES_LINE),
            "{flag}: expected exit-code footer in help output:\n{stdout}"
        );
        assert!(
            stdout.contains("--version"),
            "{flag}: expected --version in help output:\n{stdout}"
        );
    }
}

#[test]
fn scan_exit_codes_0_1_2_are_unchanged_on_synthetic_fixtures() {
    // Exit 0: clean repo with origin remote and fetch refspec.
    let tmp_ok = TempDir::new().unwrap();
    let ws_ok = tmp_ok.path().join("ws");
    fs::create_dir_all(&ws_ok).unwrap();
    init_origin_and_clone(tmp_ok.path(), &ws_ok, "clean-repo");
    let ws_ok_s = ws_ok.to_str().unwrap();

    for args in [
        vec!["--color=never", ws_ok_s],
        vec!["--json", ws_ok_s],
        vec!["--json", "--base", "origin/main", ws_ok_s],
    ] {
        let out = run_cli(&args);
        assert_eq!(out.status.code(), Some(0), "expected exit 0 for {args:?}");
        assert!(
            !out.stdout.is_empty(),
            "expected report on stdout for {args:?}"
        );
        assert!(out.stderr.is_empty(), "expected empty stderr for {args:?}");
    }

    // Exit 1: dirty repo (review finding).
    let tmp_rev = TempDir::new().unwrap();
    let ws_rev = tmp_rev.path().join("ws");
    fs::create_dir_all(&ws_rev).unwrap();
    let (_, dirty_repo) = init_origin_and_clone(tmp_rev.path(), &ws_rev, "dirty-repo");
    fs::write(dirty_repo.join("untracked.txt"), "work in progress\n").unwrap();
    let ws_rev_s = ws_rev.to_str().unwrap();

    for args in [
        vec!["--color=never", ws_rev_s],
        vec!["--json", ws_rev_s],
        vec!["--json", "--base", "origin/main", ws_rev_s],
    ] {
        let out = run_cli(&args);
        assert_eq!(out.status.code(), Some(1), "expected exit 1 for {args:?}");
        assert!(
            !out.stdout.is_empty(),
            "expected report on stdout for {args:?}"
        );
        assert!(out.stderr.is_empty(), "expected empty stderr for {args:?}");
    }

    // Exit 2: incomplete scan (missing remote -> unknown, report still produced).
    let tmp_unk = TempDir::new().unwrap();
    let ws_unk = tmp_unk.path().join("ws");
    fs::create_dir_all(&ws_unk).unwrap();
    let no_remote = ws_unk.join("local-only");
    fs::create_dir_all(&no_remote).unwrap();
    git_setup(&no_remote, &["init", "-b", "main"]);
    git_setup(&no_remote, &["config", "user.name", "Fixture"]);
    git_setup(
        &no_remote,
        &["config", "user.email", "fixture@example.invalid"],
    );
    fs::write(no_remote.join("README.md"), "local only\n").unwrap();
    git_setup(&no_remote, &["add", "README.md"]);
    git_setup(&no_remote, &["commit", "-m", "initial"]);
    let ws_unk_s = ws_unk.to_str().unwrap();

    let unk_human = run_cli(&["--color=never", ws_unk_s]);
    assert_eq!(unk_human.status.code(), Some(2));
    let human_stdout = String::from_utf8_lossy(&unk_human.stdout);
    assert!(
        human_stdout.contains("(exit 2)"),
        "human report:\n{human_stdout}"
    );
    assert!(unk_human.stderr.is_empty());

    for schema_args in [
        vec!["--json", ws_unk_s],
        vec!["--json", "--base", "origin/main", ws_unk_s],
    ] {
        let unk_json = run_cli(&schema_args);
        assert_eq!(unk_json.status.code(), Some(2));
        let parsed: Value =
            serde_json::from_slice(&unk_json.stdout).expect("exit 2 must emit valid JSON report");
        assert_eq!(parsed["exit_code"], 2);
        let stderr = String::from_utf8_lossy(&unk_json.stderr);
        assert!(
            !stderr.contains("no scan was performed"),
            "incomplete scan exit 2 must not print no-scan error line:\n{stderr}"
        );
    }
}

#[test]
fn version_prints_one_line_and_runs_no_scan() {
    let tmp = TempDir::new().unwrap();
    let sentinel_bin = tmp.path().join("sentinel-bin");
    fs::create_dir_all(&sentinel_bin).unwrap();
    let git_invoked = tmp.path().join("git-was-invoked");
    let fake_git = sentinel_bin.join("git");
    fs::write(
        &fake_git,
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", git_invoked.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let ws_s = ws.to_str().unwrap();

    let out = run_cli_with_path(&["--version", ws_s], &sentinel_bin);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("straytree {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(out.stderr.is_empty());
    assert!(!git_invoked.exists(), "--version ran a scan");

    // A scan of the same folder does call Git, so the check above can fail.
    run_cli_with_path(&[ws_s], &sentinel_bin);
    assert!(git_invoked.exists());
}

#[test]
fn error_paths_perform_zero_writes_and_run_no_scan() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();

    let (_, repo) = init_origin_and_clone(tmp.path(), &ws, "target-repo");
    fs::write(repo.join("dirty.txt"), "uncommitted\n").unwrap();

    // Plant hostile git config canary inside the repo.
    let canary = tmp.path().join("canary-ran");
    let canary_cmd = format!("touch '{}'", canary.display());
    git_setup(&repo, &["config", "core.fsmonitor", &canary_cmd]);
    git_setup(&repo, &["config", "diff.external", &canary_cmd]);
    git_setup(&repo, &["config", "core.sshCommand", &canary_cmd]);

    // Plant a sentinel `git` wrapper on PATH that records any git invocation.
    let sentinel_bin = tmp.path().join("sentinel-bin");
    fs::create_dir_all(&sentinel_bin).unwrap();
    let git_invoked = tmp.path().join("git-was-invoked");
    let fake_git = sentinel_bin.join("git");
    fs::write(
        &fake_git,
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", git_invoked.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let missing_cfg = tmp.path().join("missing.json");
    let bad_cfg = tmp.path().join("bad.json");
    fs::write(&bad_cfg, "{not json").unwrap();

    let before = snapshot_tree(&ws);
    let ws_s = ws.to_str().unwrap();
    let missing_s = missing_cfg.to_str().unwrap();
    let bad_s = bad_cfg.to_str().unwrap();

    // Exercise both usage (64) and config (78) error paths targeting the workspace.
    for (label, args, expected_code) in [
        ("unknown flag", vec!["--does-not-exist", ws_s], 64),
        ("removed --overview", vec!["--overview", ws_s], 64),
        (
            "removed --schema",
            vec!["--json", "--schema", "0.2", ws_s],
            64,
        ),
        ("invalid --base", vec!["--base=-bad", ws_s], 64),
        ("invalid --timeout 0", vec!["--timeout", "0", ws_s], 64),
        ("missing --config", vec!["--config", missing_s, ws_s], 78),
        ("invalid --config", vec!["--config", bad_s, ws_s], 78),
        (
            "redacted invalid --config",
            vec!["--json", "--redact", "--config", bad_s, ws_s],
            78,
        ),
    ] {
        let out = run_cli_with_path(&args, &sentinel_bin);
        assert_eq!(out.status.code(), Some(expected_code), "{label}");
        assert!(out.stdout.is_empty(), "{label}: stdout must be empty");
    }

    assert_eq!(
        snapshot_tree(&ws),
        before,
        "workspace was modified on error path"
    );
    assert!(
        !git_invoked.exists(),
        "git was invoked during usage/config error path — a scan should not have run"
    );
    assert!(
        !canary.exists(),
        "hostile config canary executed during usage/config error path"
    );
}

#[test]
fn unknown_config_keys_are_config_errors() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("ws");
    init_origin_and_clone(root, &ws, "app");
    let config = root.join("config.json");
    fs::write(&config, r#"{"exclude_dir": ["app"]}"#).unwrap();
    let (config, ws) = (config.to_str().unwrap(), ws.to_str().unwrap());

    let out = run_cli(&["--config", config, ws]);
    assert_eq!(out.status.code(), Some(78));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("unknown field `exclude_dir`"), "{stderr}");
    assert!(stderr.contains("`exclude_dirs`"), "{stderr}");
    assert!(stderr.trim_end().ends_with(CONFIG_FINAL_LINE), "{stderr}");

    let out = run_cli(&["--redact", "--config", config, ws]);
    assert_eq!(out.status.code(), Some(78));
    assert!(
        !String::from_utf8(out.stderr)
            .unwrap()
            .contains("exclude_dir")
    );
}

#[test]
fn closed_output_pipe_keeps_the_scan_exit_code() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let (_, repo) = init_origin_and_clone(tmp.path(), &ws, "app");
    for expected in [0, 1] {
        for args in [&["--json"][..], &["--verbose"][..], &[][..]] {
            let mut child = Command::new(BIN)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .arg(&ws)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdout.take());
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(expected), "{args:?}: {stderr}");
            assert!(stderr.is_empty(), "{args:?}: {stderr}");
        }
        fs::write(repo.join("draft.md"), "work\n").unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unwritable_report_exits_2_with_a_reason() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    init_origin_and_clone(tmp.path(), &ws, "app");
    let out = Command::new(BIN)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg(&ws)
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("could not write the report")
    );
}
