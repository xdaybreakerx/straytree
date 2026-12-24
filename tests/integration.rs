use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use sha2::{Digest, Sha256};
use straytree::audit::{AuditOptions, audit_roots};
use straytree::config::UserConfig;
use tempfile::TempDir;
use walkdir::WalkDir;

fn git_setup(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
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
    fs::write(
        local.join(".gitignore"),
        ".env.local\nnode_modules/\ncustom_cache/\n*.customcfg\n",
    )
    .unwrap();
    git_setup(&local, &["add", "README.md", ".gitignore"]);
    git_setup(&local, &["commit", "-m", "initial"]);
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

#[test]
fn full_mvp_and_polish_invariants() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ws = root.join("workspace");
    let outside = root.join("outside-agent");
    fs::create_dir_all(&outside).unwrap();

    // 1. Clean control
    init_origin_and_clone(root, "01-clean");

    // 2. Detached clean control
    let (_, r2) = init_origin_and_clone(root, "02-detached-clean");
    git_setup(&r2, &["checkout", "--detach", "HEAD"]);

    // 3. Shared store + dirty worktree + shared stash
    let (_, r3) = init_origin_and_clone(root, "03-shared");
    let wt3 = ws.join("03-shared-wt");
    git_setup(
        &r3,
        &[
            "worktree",
            "add",
            "-b",
            "feat/dirty",
            wt3.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt3.join("wip.txt"), "wip\n").unwrap();
    fs::write(r3.join("README.md"), "stash me\n").unwrap();
    git_setup(&r3, &["stash", "push", "-m", "shared stash"]);

    // 4. Out-of-root detached agent worktree with unpushed commit + planted markers
    let (_, r4) = init_origin_and_clone(root, "04-REPO_NAME_MARKER_991");
    let wt4 = outside.join("agent-wt");
    git_setup(
        &r4,
        &["worktree", "add", "--detach", wt4.to_str().unwrap(), "main"],
    );
    fs::write(wt4.join("agent.txt"), "SYNTHETIC_ENV_SENTINEL_99\n").unwrap();
    git_setup(&wt4, &["add", "agent.txt"]);
    git_setup(&wt4, &["commit", "-m", "COMMIT_MSG_MARKER_42"]);

    // 5. Ignored .env.local + customcfg + node_modules + custom_cache weight
    let (_, r5) = init_origin_and_clone(root, "05-weight");
    fs::write(r5.join(".env.local"), "SYNTHETIC_ENV_SENTINEL_99\n").unwrap();
    fs::write(r5.join("app.customcfg"), "local\n").unwrap();
    let nm = r5.join("node_modules").join("pkg");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("index.js"), vec![b'x'; 8192]).unwrap();
    let cc = r5.join("custom_cache");
    fs::create_dir_all(&cc).unwrap();
    fs::write(cc.join("blob.bin"), vec![b'y'; 4096]).unwrap();

    // 6. Hostile .git/config canary + locked dir
    let (_, r6) = init_origin_and_clone(root, "06-hostile");
    let canary = root.join("CANARY_HIT");
    let canary_cmd = format!("touch {}", canary.display());
    git_setup(&r6, &["config", "core.fsmonitor", &canary_cmd]);
    git_setup(&r6, &["config", "diff.external", &canary_cmd]);
    git_setup(&r6, &["config", "core.sshCommand", &canary_cmd]);

    let locked = ws.join("06b-locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    // 7. Live child process inside worktree
    let (_, r7) = init_origin_and_clone(root, "07-live-proc");
    let mut live_child = Command::new("sleep")
        .arg("30")
        .current_dir(&r7)
        .spawn()
        .unwrap();

    // User-level config outside scanned repos
    let cfg_path = root.join("user-config.json");
    fs::write(
        &cfg_path,
        r#"{
            "extra_rebuildable_dirs": ["custom_cache"],
            "extra_local_config_patterns": ["*.customcfg"]
        }"#,
    )
    .unwrap();
    let cfg = UserConfig::load(Some(&cfg_path)).unwrap();

    let opts_sync = AuditOptions {
        redact: true,
        weight: true,
        processes: true,
        timeout: Some(Duration::from_secs(10)),
        jobs: Some(1),
        config: cfg.clone(),
        ..AuditOptions::default()
    };
    let opts_conc = AuditOptions {
        jobs: Some(8),
        ..opts_sync.clone()
    };

    let before = snapshot_hashes(root);
    let rep_sync = audit_roots(std::slice::from_ref(&ws), &opts_sync);
    let rep_conc = audit_roots(std::slice::from_ref(&ws), &opts_conc);
    let after = snapshot_hashes(root);

    let _ = live_child.kill();
    let _ = live_child.wait();
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));

    assert_eq!(before, after, "zero-write SHA-256 invariant violated");
    assert!(!canary.exists(), "hostile config canary executed!");

    let j1 = serde_json::to_string(&rep_sync).unwrap();
    let j2 = serde_json::to_string(&rep_conc).unwrap();
    assert_eq!(j1, j2, "jobs=1 vs jobs=8 output diverged");

    for marker in [
        "REPO_NAME_MARKER_991",
        "COMMIT_MSG_MARKER_42",
        "SYNTHETIC_ENV_SENTINEL_99",
    ] {
        assert!(!j1.contains(marker), "redaction leaked {marker}");
    }

    assert!(j1.contains(r#""next_check":"git status --short""#));
    assert_eq!(rep_conc.summary.stores_scanned, 7);
    assert_eq!(rep_conc.summary.worktrees_outside_root, 1);
    assert_eq!(rep_conc.summary.reclaimable_cache_bytes, 8192 + 4096);
    assert!(rep_conc.summary.live_processes >= 1);
    assert_eq!(rep_conc.summary.unscoped_errors, 1);
    assert_eq!(rep_conc.exit_code, 2);
}
