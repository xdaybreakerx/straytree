use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use sha2::{Digest, Sha256};
use straytree::identity::{hmac_sha256, hmac_sha256_128_hex};
use tempfile::TempDir;
use walkdir::WalkDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");
const CONFIG_FINAL_LINE: &str = "straytree: config error; no scan was performed (exit 78)";
const USAGE_FINAL_LINE: &str = "straytree: usage error; no scan was performed (exit 64)";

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
        .current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Gate B7 Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Gate B7 Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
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

fn init_origin_and_clone(root: &Path, ws: &Path, name: &str) -> (PathBuf, PathBuf) {
    let origin = root.join("remotes").join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git_setup(&origin, &["init", "--bare", "-b", "main"]);

    fs::create_dir_all(ws).unwrap();
    git_setup(ws, &["clone", origin.to_str().unwrap(), name]);

    let local = ws.join(name);
    fs::write(local.join("README.md"), format!("# {name}\n")).unwrap();
    git_setup(&local, &["add", "README.md"]);
    git_setup(&local, &["commit", "-m", "initial commit"]);
    git_setup(&local, &["push", "-u", "origin", "main"]);
    (origin, local)
}

fn write_key_file(path: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn is_hex_len(value: Option<&Value>, expected_len: usize) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| {
        s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn is_key_val(value: Option<&Value>) -> bool {
    is_hex_len(value, 32)
}

fn snapshot_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    for entry_res in WalkDir::new(root).follow_links(false) {
        let Ok(entry) = entry_res else { continue };
        let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
        if entry.file_type().is_symlink() {
            map.insert(
                rel,
                format!(
                    "SYMLINK:{}",
                    fs::read_link(entry.path()).unwrap().to_string_lossy()
                ),
            );
            continue;
        }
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

#[test]
fn help_lists_identity_key_and_missing_value_exits_64() {
    let help = run_cli(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(
        stdout.contains("--identity-key <FILE>"),
        "--help missing --identity-key <FILE>:\n{stdout}"
    );

    let missing_val = run_cli(&["--identity-key"]);
    assert_eq!(missing_val.status.code(), Some(64));
    assert!(missing_val.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&missing_val.stderr);
    assert_eq!(stderr.lines().last(), Some(USAGE_FINAL_LINE));
}

#[test]
fn bad_identity_key_files_exit_78_with_zero_writes_no_scan_and_redacted_stderr() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("CANARY_SCAN_ROOT_78");
    let (_, repo) = init_origin_and_clone(root, &ws, "repo");
    fs::write(repo.join("dirty.txt"), "wip\n").unwrap();

    // Sentinel git binary on PATH proves zero git commands run on key-file errors.
    let sentinel_bin = root.join("sentinel-bin");
    fs::create_dir_all(&sentinel_bin).unwrap();
    let git_invoked = root.join("git-invoked");
    let fake_git = sentinel_bin.join("git");
    fs::write(
        &fake_git,
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", git_invoked.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let keys_dir = root.join("keys");
    let missing_key = keys_dir.join("CANARY_KEY_MISSING.key");
    let empty_key = keys_dir.join("CANARY_KEY_EMPTY.key");
    let short_key = keys_dir.join("CANARY_KEY_SHORT.key");
    let dir_key = keys_dir.join("CANARY_KEY_DIR");
    let unreadable_key = keys_dir.join("CANARY_KEY_CHMOD000.key");

    let short_secret = b"SHORT_SECRET_15";
    assert_eq!(short_secret.len(), 15);
    write_key_file(&empty_key, b"", 0o600);
    write_key_file(&short_key, short_secret, 0o600);
    fs::create_dir_all(&dir_key).unwrap();
    write_key_file(&unreadable_key, b"UNREADABLE_SECRET_BYTES_32_CHARS", 0o000);

    let mut cases: Vec<(&str, PathBuf)> = vec![
        ("missing", missing_key),
        ("empty", empty_key),
        ("short (15 bytes)", short_key),
        ("directory", dir_key),
    ];
    if fs::read(&unreadable_key).is_err() {
        cases.push(("chmod 000", unreadable_key.clone()));
    }

    let before = snapshot_hashes(&ws);
    let ws_s = ws.to_str().unwrap();

    for (label, key_path) in &cases {
        let key_s = key_path.to_str().unwrap();

        // Redacted JSON invocation
        let red = run_cli_with_path(
            &["--json", "--redact", "--identity-key", key_s, ws_s],
            &sentinel_bin,
        );
        let red_err = String::from_utf8_lossy(&red.stderr);
        assert_eq!(
            red.status.code(),
            Some(78),
            "{label} (redacted): stderr={red_err}"
        );
        assert!(
            red.stdout.is_empty(),
            "{label} (redacted): stdout not empty"
        );
        assert_eq!(
            red_err.lines().last(),
            Some(CONFIG_FINAL_LINE),
            "{label} (redacted): bad final line:\n{red_err}"
        );
        assert!(
            !red_err.contains("CANARY_SCAN_ROOT_78")
                && !red_err.contains(ws_s)
                && !red_err.contains("CANARY_KEY_")
                && !red_err.contains("SHORT_SECRET_15")
                && !red_err.contains("UNREADABLE_SECRET"),
            "{label} (redacted): leaked path or key bytes:\n{red_err}"
        );

        // Unredacted JSON invocation
        let unred = run_cli_with_path(&["--json", "--identity-key", key_s, ws_s], &sentinel_bin);
        let unred_err = String::from_utf8_lossy(&unred.stderr);
        assert_eq!(
            unred.status.code(),
            Some(78),
            "{label} (unredacted): stderr={unred_err}"
        );
        assert!(
            unred.stdout.is_empty(),
            "{label} (unredacted): stdout not empty"
        );
        assert_eq!(
            unred_err.lines().last(),
            Some(CONFIG_FINAL_LINE),
            "{label} (unredacted): bad final line:\n{unred_err}"
        );
        assert!(
            !unred_err.contains("SHORT_SECRET_15") && !unred_err.contains("UNREADABLE_SECRET"),
            "{label} (unredacted): leaked key bytes:\n{unred_err}"
        );
    }

    let _ = fs::set_permissions(&unreadable_key, fs::Permissions::from_mode(0o600));
    assert!(!git_invoked.exists(), "git ran on bad identity key");
    assert_eq!(before, snapshot_hashes(&ws), "fixture modified on bad key");
}

#[test]
fn key_file_errors_name_the_specific_reason_in_both_modes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("CANARY_SCAN_ROOT_REASON");
    fs::create_dir_all(&ws).unwrap();
    let keys = root.join("keys");
    let short_key = keys.join("CANARY_KEY_SHORT.key");
    let large_key = keys.join("CANARY_KEY_LARGE.key");
    let empty_key = keys.join("CANARY_KEY_EMPTY.key");
    let missing_key = keys.join("CANARY_KEY_MISSING.key");
    write_key_file(&short_key, b"SHORT_SECRET_15", 0o600);
    write_key_file(&large_key, &vec![b'K'; 1024 * 1024 + 1], 0o600);
    write_key_file(&empty_key, b"", 0o600);

    let ws_s = ws.to_str().unwrap();
    let cases: [(&PathBuf, &str); 4] = [
        (&short_key, "is too short (15 bytes; minimum 16 bytes)"),
        (
            &large_key,
            "is too large (more than 1048576 bytes; maximum 1 MiB)",
        ),
        (&empty_key, "is empty (minimum 16 bytes)"),
        (&missing_key, "could not be read"),
    ];
    for (key_path, reason) in cases {
        let key_s = key_path.to_str().unwrap();
        for redact in [true, false] {
            let mut args = vec!["--json"];
            if redact {
                args.push("--redact");
            }
            args.extend(["--identity-key", key_s, ws_s]);
            let out = run_cli(&args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.code(),
                Some(78),
                "{key_s} redact={redact}: {err}"
            );
            assert!(out.stdout.is_empty());
            let first = err.lines().next().unwrap_or_default();
            assert!(
                first.starts_with("config error: identity key file") && first.contains(reason),
                "{key_s} redact={redact}: expected {reason:?}, got:\n{err}"
            );
            assert_eq!(err.lines().last(), Some(CONFIG_FINAL_LINE));
            assert!(!err.contains("SHORT_SECRET_15") && !err.contains("KKKKKKKK"));
            if redact {
                assert!(
                    !err.contains("CANARY_"),
                    "redacted stderr leaked a path:\n{err}"
                );
            } else {
                assert!(
                    err.contains(key_s),
                    "unredacted stderr should name the file:\n{err}"
                );
            }
        }
    }
    // The two size failures must not share a message.
    let short = String::from_utf8_lossy(
        &run_cli(&[
            "--json",
            "--redact",
            "--identity-key",
            short_key.to_str().unwrap(),
            ws_s,
        ])
        .stderr,
    )
    .into_owned();
    let large = String::from_utf8_lossy(
        &run_cli(&[
            "--json",
            "--redact",
            "--identity-key",
            large_key.to_str().unwrap(),
            ws_s,
        ])
        .stderr,
    )
    .into_owned();
    assert_ne!(short.lines().next(), large.lines().next());
}

#[test]
fn permissive_key_file_warns_on_stderr_and_continues_without_leaking_key_or_redacted_path() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    init_origin_and_clone(root, &ws, "clean-repo");

    let secret_bytes = b"SECRET_KEY_VALUE_32_BYTES_012345";
    let strict_key = root.join("strict.key");
    write_key_file(&strict_key, secret_bytes, 0o600);

    let ws_s = ws.to_str().unwrap();

    // 0600 key produces no warning.
    let ok = run_cli(&[
        "--json",
        "--identity-key",
        strict_key.to_str().unwrap(),
        ws_s,
    ]);
    assert_eq!(ok.status.code(), Some(0));
    assert!(
        ok.stderr.is_empty(),
        "0600 key should not warn: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Group- and world-readable keys warn on stderr and still complete the scan.
    for (name, mode) in [
        ("CANARY_GROUP_READ.key", 0o640),
        ("CANARY_WORLD_READ.key", 0o604),
        ("CANARY_BOTH_READ.key", 0o644),
    ] {
        let key_path = root.join(name);
        write_key_file(&key_path, secret_bytes, mode);
        let key_s = key_path.to_str().unwrap();

        let out = run_cli(&["--json", "--identity-key", key_s, ws_s]);
        assert_eq!(out.status.code(), Some(0), "mode {mode:o} failed");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("warning:"),
            "mode {mode:o} missing warning:\n{stderr}"
        );
        assert!(
            !stderr.contains("SECRET_KEY_VALUE"),
            "mode {mode:o} leaked key bytes:\n{stderr}"
        );

        let red = run_cli(&["--json", "--redact", "--identity-key", key_s, ws_s]);
        assert_eq!(red.status.code(), Some(0), "redacted mode {mode:o} failed");
        let red_err = String::from_utf8_lossy(&red.stderr);
        assert!(
            red_err.contains("warning:"),
            "redacted mode {mode:o} missing warning:\n{red_err}"
        );
        assert!(
            !red_err.contains(name)
                && !red_err.contains(key_s)
                && !red_err.contains("SECRET_KEY_VALUE"),
            "redacted mode {mode:o} leaked key path or bytes:\n{red_err}"
        );
    }
}

#[test]
fn field_presence_absence_key_formats_generator_version_and_redaction_canaries() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("CANARY_WS_DIR");
    let (_, repo) = init_origin_and_clone(root, &ws, "CANARY_REPO_NAME");
    git_setup(&repo, &["checkout", "-b", "feat/CANARY_BRANCH_NAME"]);
    fs::write(repo.join("work.txt"), "local commit\n").unwrap();
    git_setup(&repo, &["add", "work.txt"]);
    git_setup(&repo, &["commit", "-m", "local work"]);
    let linked = ws.join("CANARY_LINKED_WT");
    git_setup(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            linked.to_str().unwrap(),
            "main",
        ],
    );

    let key_bytes = b"KEY_MATERIAL_CANARY_DO_NOT_PRINT";
    let key_path = root.join("id.key");
    write_key_file(&key_path, key_bytes, 0o600);

    let ws_s = ws.to_str().unwrap();
    let key_s = key_path.to_str().unwrap();
    let before = snapshot_hashes(&ws);

    // 1. Unredacted keyless
    let plain_out = run_cli(&["--json", "--base", "origin/main", ws_s]);
    assert_eq!(plain_out.status.code(), Some(1));
    let plain: Value = serde_json::from_slice(&plain_out.stdout).unwrap();
    assert_eq!(plain["schema_version"], "0.3");
    assert_eq!(plain["generator"]["name"], "straytree");
    assert_eq!(plain["generator"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(plain.get("identity").is_none());
    let p_scope = &plain["scan_scope"];
    assert_eq!(p_scope["root_count"], 1);
    assert_eq!(
        p_scope["roots"],
        serde_json::json!([fs::canonicalize(&ws).unwrap().to_string_lossy()])
    );
    assert!(p_scope.get("root_keys").is_none());
    assert_eq!(p_scope["digest_kind"], "sha256");
    assert!(is_hex_len(p_scope.get("config_digest"), 64));
    assert_eq!(plain["base"]["label"], "origin/main");
    assert!(plain["base"].get("ref_key").is_none());
    assert!(plain["stores"][0].get("store_key").is_none());
    assert!(
        plain["stores"][0]["worktrees"][0]
            .get("worktree_key")
            .is_none()
    );
    assert!(
        plain["stores"][0]["branches"][0]
            .get("branch_key")
            .is_none()
    );
    assert!(
        plain["stores"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f.get("branch"))
            .all(|b| b.get("branch_key").is_none())
    );

    // 2. Redacted keyless
    let red_keyless_out = run_cli(&["--json", "--redact", "--base", "origin/main", ws_s]);
    assert_eq!(red_keyless_out.status.code(), Some(1));
    let red_keyless: Value = serde_json::from_slice(&red_keyless_out.stdout).unwrap();
    assert!(red_keyless.get("identity").is_none());
    let rk_scope = &red_keyless["scan_scope"];
    assert_eq!(rk_scope["root_count"], 1);
    assert!(rk_scope.get("roots").is_none());
    assert!(rk_scope.get("root_keys").is_none());
    assert!(rk_scope.get("config_digest").is_none());
    assert!(rk_scope.get("digest_kind").is_none());
    assert!(red_keyless["base"].get("label").is_none());
    assert!(red_keyless["base"].get("ref_key").is_none());

    // 3. Unredacted keyed (with --base)
    let keyed_out = run_cli(&[
        "--json",
        "--identity-key",
        key_s,
        "--base",
        "origin/main",
        ws_s,
    ]);
    assert_eq!(keyed_out.status.code(), Some(1));
    let keyed: Value = serde_json::from_slice(&keyed_out.stdout).unwrap();
    assert_eq!(keyed["identity"]["algorithm"], "hmac-sha256-128");
    assert!(is_key_val(keyed["identity"].get("key_check")));
    let k_scope = &keyed["scan_scope"];
    assert_eq!(k_scope["root_count"], 1);
    assert!(k_scope.get("roots").is_some());
    assert_eq!(k_scope["root_keys"].as_array().unwrap().len(), 1);
    assert!(is_key_val(k_scope["root_keys"].get(0)));
    assert_eq!(k_scope["digest_kind"], "hmac");
    assert!(is_key_val(k_scope.get("config_digest")));
    assert_eq!(keyed["base"]["label"], "origin/main");
    assert!(is_key_val(keyed["base"].get("ref_key")));

    // 4. Redacted keyed (with --base): exact keys match unredacted keyed, zero plaintext leaks.
    let red_keyed_out = run_cli(&[
        "--json",
        "--redact",
        "--identity-key",
        key_s,
        "--base",
        "origin/main",
        ws_s,
    ]);
    assert_eq!(red_keyed_out.status.code(), Some(1));
    let red_text = String::from_utf8_lossy(&red_keyed_out.stdout);
    for canary in [
        "CANARY_WS_DIR",
        "CANARY_REPO_NAME",
        "CANARY_BRANCH_NAME",
        "CANARY_LINKED_WT",
        "origin/main",
        "KEY_MATERIAL_CANARY",
        ws_s,
    ] {
        assert!(
            !red_text.contains(canary),
            "redacted keyed JSON leaked `{canary}`:\n{red_text}"
        );
    }
    let red_keyed: Value = serde_json::from_slice(&red_keyed_out.stdout).unwrap();
    assert_eq!(red_keyed["identity"], keyed["identity"]);
    assert!(red_keyed["scan_scope"].get("roots").is_none());
    assert_eq!(red_keyed["scan_scope"]["root_count"], 1);
    assert_eq!(
        red_keyed["scan_scope"]["root_keys"],
        keyed["scan_scope"]["root_keys"]
    );
    assert_eq!(
        red_keyed["scan_scope"]["config_digest"],
        keyed["scan_scope"]["config_digest"]
    );
    assert_eq!(red_keyed["scan_scope"]["digest_kind"], "hmac");
    assert!(red_keyed["base"].get("label").is_none());
    assert_eq!(red_keyed["base"]["ref_key"], keyed["base"]["ref_key"]);

    let st_k = &keyed["stores"][0];
    let st_rk = &red_keyed["stores"][0];
    assert!(is_key_val(st_rk.get("store_key")));
    assert_eq!(st_rk["store_key"], st_k["store_key"]);
    assert!(st_rk.get("path").is_none());

    for (wk, wrk) in st_k["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .zip(st_rk["worktrees"].as_array().unwrap())
    {
        assert!(is_key_val(wrk.get("worktree_key")));
        assert_eq!(wrk["worktree_key"], wk["worktree_key"]);
        assert!(wrk.get("path").is_none());
    }

    for (bk, brk) in st_k["branches"]
        .as_array()
        .unwrap()
        .iter()
        .zip(st_rk["branches"].as_array().unwrap())
    {
        assert!(is_key_val(brk.get("branch_key")));
        assert_eq!(brk["branch_key"], bk["branch_key"]);
        assert!(brk.get("label").is_none());
    }

    let branch_findings: Vec<&Value> = st_rk["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.get("branch").is_some())
        .collect();
    assert!(
        !branch_findings.is_empty(),
        "expected branch-scoped findings"
    );
    for (fk, frk) in st_k["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.get("branch").is_some())
        .zip(branch_findings)
    {
        assert!(is_key_val(frk["branch"].get("branch_key")));
        assert_eq!(frk["branch"]["branch_key"], fk["branch"]["branch_key"]);
        assert!(frk["branch"].get("label").is_none());
    }

    // 5. Keyed without --base omits top-level base object entirely.
    let no_base: Value =
        serde_json::from_slice(&run_cli(&["--json", "--identity-key", key_s, ws_s]).stdout)
            .unwrap();
    assert!(no_base.get("base").is_none());

    // 6. Human output is byte-identical with and without --identity-key.
    let human_plain = run_cli(&["--color=never", ws_s]);
    let human_keyed = run_cli(&["--color=never", "--identity-key", key_s, ws_s]);
    assert_eq!(human_plain.stdout, human_keyed.stdout);
    assert_eq!(human_plain.status.code(), human_keyed.status.code());

    // 7. Verify exact domain-separated payload contract from §2.
    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_git = fs::canonicalize(repo.join(".git")).unwrap();
    let canon_repo = fs::canonicalize(&repo).unwrap();
    assert_eq!(
        red_keyed["identity"]["key_check"].as_str().unwrap(),
        hmac_sha256_128_hex(key_bytes, &[b"keycheck\0v1"])
    );
    assert_eq!(
        red_keyed["scan_scope"]["root_keys"][0].as_str().unwrap(),
        hmac_sha256_128_hex(
            key_bytes,
            &[b"root\0", canon_ws.to_str().unwrap().as_bytes()]
        )
    );
    assert_eq!(
        red_keyed["base"]["ref_key"].as_str().unwrap(),
        hmac_sha256_128_hex(key_bytes, &[b"base\0", b"origin/main"])
    );
    assert_eq!(
        st_rk["store_key"].as_str().unwrap(),
        hmac_sha256_128_hex(
            key_bytes,
            &[b"store\0", canon_git.to_str().unwrap().as_bytes()]
        )
    );
    let expected_repo_wt_key = hmac_sha256_128_hex(
        key_bytes,
        &[
            b"wt\0",
            canon_git.to_str().unwrap().as_bytes(),
            b"\0",
            canon_repo.to_str().unwrap().as_bytes(),
        ],
    );
    assert!(
        st_rk["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["worktree_key"] == expected_repo_wt_key)
    );
    let expected_br_key = hmac_sha256_128_hex(
        key_bytes,
        &[
            b"branch\0",
            canon_git.to_str().unwrap().as_bytes(),
            b"\0",
            b"refs/heads/feat/CANARY_BRANCH_NAME",
        ],
    );
    assert!(
        st_rk["branches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["branch_key"] == expected_br_key)
    );

    assert_eq!(before, snapshot_hashes(&ws), "scan modified fixture");
}

#[test]
fn determinism_across_jobs_root_order_and_key_stability_when_repos_added_or_stale() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let (_, app) = init_origin_and_clone(root, &ws, "beta-app");
    let (_, lib) = init_origin_and_clone(root, &ws, "gamma-lib");

    git_setup(&app, &["checkout", "-b", "feat/keep-me"]);
    fs::write(app.join("note.txt"), "note\n").unwrap();
    git_setup(&app, &["add", "note.txt"]);
    git_setup(&app, &["commit", "-m", "branch commit"]);

    let stale_wt = ws.join("stale-wt");
    git_setup(
        &app,
        &[
            "worktree",
            "add",
            "--detach",
            stale_wt.to_str().unwrap(),
            "main",
        ],
    );

    let key_a = root.join("a.key");
    let key_b = root.join("b.key");
    write_key_file(&key_a, &[0x11u8; 32], 0o600);
    // Test a key longer than the 64-byte SHA-256 HMAC block size as well.
    write_key_file(&key_b, &[0x22u8; 100], 0o600);

    let app_s = app.to_str().unwrap();
    let lib_s = lib.to_str().unwrap();
    let ws_s = ws.to_str().unwrap();
    let ka = key_a.to_str().unwrap();
    let kb = key_b.to_str().unwrap();

    // 1. Determinism across --jobs 1 vs --jobs 8 and root order ([app, lib] vs [lib, app] vs duplicate).
    let j1 = run_cli(&[
        "--json",
        "--redact",
        "--identity-key",
        ka,
        "--jobs",
        "1",
        app_s,
        lib_s,
    ]);
    let j8 = run_cli(&[
        "--json",
        "--redact",
        "--identity-key",
        ka,
        "--jobs",
        "8",
        lib_s,
        app_s,
    ]);
    let dup = run_cli(&[
        "--json",
        "--redact",
        "--identity-key",
        ka,
        "--jobs",
        "2",
        lib_s,
        app_s,
        lib_s,
    ]);
    assert_eq!(
        j1.stdout, j8.stdout,
        "jobs or root order changed keyed JSON"
    );
    assert_eq!(j1.stdout, dup.stdout, "duplicate root changed keyed JSON");

    // 2. Different key changes key_check, root_keys, config_digest, base.ref_key, and all entity keys.
    let v_a: Value = serde_json::from_slice(
        &run_cli(&[
            "--json",
            "--redact",
            "--identity-key",
            ka,
            "--base",
            "main",
            ws_s,
        ])
        .stdout,
    )
    .unwrap();
    let v_b: Value = serde_json::from_slice(
        &run_cli(&[
            "--json",
            "--redact",
            "--identity-key",
            kb,
            "--base",
            "main",
            ws_s,
        ])
        .stdout,
    )
    .unwrap();
    assert_ne!(v_a["identity"]["key_check"], v_b["identity"]["key_check"]);
    assert_ne!(
        v_a["scan_scope"]["root_keys"],
        v_b["scan_scope"]["root_keys"]
    );
    assert_ne!(
        v_a["scan_scope"]["config_digest"],
        v_b["scan_scope"]["config_digest"]
    );
    assert_ne!(v_a["base"]["ref_key"], v_b["base"]["ref_key"]);
    assert_ne!(v_a["stores"][0]["store_key"], v_b["stores"][0]["store_key"]);
    assert_ne!(
        v_a["stores"][0]["worktrees"][0]["worktree_key"],
        v_b["stores"][0]["worktrees"][0]["worktree_key"]
    );
    assert_ne!(
        v_a["stores"][0]["branches"][0]["branch_key"],
        v_b["stores"][0]["branches"][0]["branch_key"]
    );

    // 3. Key stability when an unrelated repo sorts first (shifting positional store IDs)
    //    AND when a linked worktree is deleted on disk (becomes stale).
    let before_shift: Value =
        serde_json::from_slice(&run_cli(&["--json", "--identity-key", ka, ws_s]).stdout).unwrap();
    let beta_before = before_shift["stores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["path"].as_str().unwrap().contains("beta-app"))
        .unwrap();
    assert_eq!(beta_before["store_id"], "store-01");
    let beta_store_key = beta_before["store_key"].as_str().unwrap().to_owned();
    let stale_wt_key_before = beta_before["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["path"].as_str().unwrap().contains("stale-wt"))
        .unwrap()["worktree_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let feat_br_key_before = beta_before["branches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "feat/keep-me")
        .unwrap()["branch_key"]
        .as_str()
        .unwrap()
        .to_owned();

    // Add an unrelated repo sorting before beta-app, and rm -rf stale-wt.
    init_origin_and_clone(root, &ws, "aaa-inserted");
    fs::remove_dir_all(&stale_wt).unwrap();

    let after_shift: Value =
        serde_json::from_slice(&run_cli(&["--json", "--identity-key", ka, ws_s]).stdout).unwrap();
    let beta_after = after_shift["stores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["path"].as_str().unwrap().contains("beta-app"))
        .unwrap();
    assert_eq!(
        beta_after["store_id"], "store-02",
        "positional store_id should shift"
    );
    assert_eq!(
        beta_after["store_key"].as_str().unwrap(),
        beta_store_key,
        "store_key must remain stable across positional shift"
    );
    let stale_wt_after = beta_after["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["stale"] == true)
        .unwrap();
    assert_eq!(
        stale_wt_after["worktree_key"].as_str().unwrap(),
        stale_wt_key_before,
        "worktree_key must remain stable after rm -rf (canonical ancestor)"
    );
    let feat_br_after = beta_after["branches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "feat/keep-me")
        .unwrap();
    assert_eq!(
        feat_br_after["branch_key"].as_str().unwrap(),
        feat_br_key_before,
        "branch_key must remain stable across positional shift"
    );
}

#[test]
fn config_digest_tracks_result_affecting_settings_and_ignores_jobs_color_default_jobs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    init_origin_and_clone(root, &ws, "repo");

    let key = root.join("k.key");
    write_key_file(&key, b"0123456789abcdef0123456789abcdef", 0o600);
    let ws_s = ws.to_str().unwrap();
    let k_s = key.to_str().unwrap();

    let cfg_jobs = root.join("jobs.json");
    fs::write(&cfg_jobs, r#"{"default_jobs": 2}"#).unwrap();

    let cfg_timeout_default = root.join("timeout10.json");
    fs::write(&cfg_timeout_default, r#"{"default_timeout_secs": 10}"#).unwrap();

    let cfg_timeout_25 = root.join("timeout25.json");
    fs::write(&cfg_timeout_25, r#"{"default_timeout_secs": 25}"#).unwrap();

    let cfg_excl = root.join("excl.json");
    fs::write(&cfg_excl, r#"{"exclude_dirs": ["vendor"]}"#).unwrap();

    let cfg_rebuild = root.join("rebuild.json");
    fs::write(
        &cfg_rebuild,
        r#"{"extra_rebuildable_dirs": ["custom_cache"]}"#,
    )
    .unwrap();

    let cfg_patterns = root.join("patterns.json");
    fs::write(
        &cfg_patterns,
        r#"{"extra_local_config_patterns": ["*.localcfg"]}"#,
    )
    .unwrap();

    let digest = |prefix: &[&str], extra: &[&str]| -> String {
        let mut args = vec!["--json"];
        args.extend_from_slice(prefix);
        args.extend_from_slice(extra);
        args.push(ws_s);
        let out = run_cli(&args);
        assert!(
            matches!(out.status.code(), Some(0..=2)),
            "args {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["scan_scope"]["config_digest"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // Test both keyed (hmac) and keyless unredacted (sha256).
    for prefix in [vec!["--identity-key", k_s], vec![]] {
        let baseline = digest(&prefix, &[]);
        // Must NOT change for jobs, default_jobs, color, default timeout=10, or verbose.
        assert_eq!(
            baseline,
            digest(
                &prefix,
                &[
                    "--config",
                    cfg_jobs.to_str().unwrap(),
                    "--jobs",
                    "4",
                    "--color",
                    "always",
                    "--verbose",
                ]
            ),
            "jobs/default_jobs/color/verbose must not change config_digest"
        );
        assert_eq!(
            baseline,
            digest(
                &prefix,
                &["--config", cfg_timeout_default.to_str().unwrap()]
            ),
            "explicit default timeout 10s should match implicit 10s"
        );
        assert_eq!(
            baseline,
            digest(&prefix, &["--timeout", "10"]),
            "--timeout 10 should match default 10s"
        );

        // MUST change for every result-affecting setting.
        assert_ne!(
            baseline,
            digest(&prefix, &["--config", cfg_excl.to_str().unwrap()]),
            "exclude_dirs must change config_digest"
        );
        assert_ne!(
            baseline,
            digest(&prefix, &["--config", cfg_rebuild.to_str().unwrap()]),
            "extra_rebuildable_dirs must change config_digest"
        );
        assert_ne!(
            baseline,
            digest(&prefix, &["--config", cfg_patterns.to_str().unwrap()]),
            "extra_local_config_patterns must change config_digest"
        );
        let t25_cfg = digest(&prefix, &["--config", cfg_timeout_25.to_str().unwrap()]);
        let t25_cli = digest(&prefix, &["--timeout", "25"]);
        assert_ne!(baseline, t25_cfg, "timeout 25 must change config_digest");
        assert_eq!(
            t25_cfg, t25_cli,
            "same effective timeout via CLI or config must produce same digest"
        );
        assert_ne!(
            baseline,
            digest(&prefix, &["--weight"]),
            "--weight must change config_digest"
        );
        assert_ne!(
            baseline,
            digest(&prefix, &["--processes"]),
            "--processes must change config_digest"
        );
        let b_main = digest(&prefix, &["--base", "main"]);
        let b_origin = digest(&prefix, &["--base", "origin/main"]);
        assert_ne!(baseline, b_main, "--base must change config_digest");
        assert_ne!(
            b_main, b_origin,
            "different --base refs must change config_digest"
        );
    }
}

#[test]
fn hmac_sha256_matches_rfc_4231_vectors_in_integration_test() {
    // RFC 4231 Test Case 2
    let mac = hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]);
    let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // RFC 4231 Test Case 5 (128-bit truncation)
    assert_eq!(
        hmac_sha256_128_hex(&[0x0cu8; 20], &[b"Test With Truncation"]),
        "a3b6167473100ee06e0c796c2955552b"
    );
}
