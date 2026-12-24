use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};
use straytree::render::render_human_report;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_straytree");

const HANDOFF_SECRETS: &[&str] = &[
    "HANDOFF_SECRET_REPO_881",
    "feat/secret-squash-881",
    "agent/removed-wt-881",
    "PRIVATE_COMMIT_SUBJECT_881",
    "PRIVATE_STASH_NOTE_881",
    "tool-b-checkout",
    "handoff-sibling-wt",
    "handoff-removed-wt",
];

const FORBIDDEN_HUMAN_CLAIMS: &[&str] = &[
    "reclaimable",
    "recoverable",
    "safe to delete",
    "owned by",
    "abandoned",
    "cleanup",
    "kill ",
];

fn find_real_bin(name: &str) -> PathBuf {
    let path_var = std::env::var_os("PATH").expect("PATH must be set");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("could not locate `{name}` on PATH");
}

fn git_setup(dir: &Path, args: &[&str]) {
    let out = Command::new(find_real_bin("git"))
        .current_dir(dir)
        // Keep background Git maintenance out of the zero-write inventory.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Handoff Fixture")
        .env("GIT_AUTHOR_EMAIL", "handoff@example.invalid")
        .env("GIT_COMMITTER_NAME", "Handoff Fixture")
        .env("GIT_COMMITTER_EMAIL", "handoff@example.invalid")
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

fn snapshot_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    for entry_res in walkdir::WalkDir::new(root).follow_links(false) {
        let Ok(entry) = entry_res else { continue };
        let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
        if entry.path_is_symlink() {
            let target = fs::read_link(entry.path())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            map.insert(rel, format!("SYMLINK:{target}"));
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

#[cfg(target_os = "macos")]
fn prepend_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

fn run_cli(args: &[&str], extra_path: Option<&Path>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.args(args);
    #[cfg(target_os = "macos")]
    if let Some(dir) = extra_path {
        cmd.env("PATH", prepend_path(dir));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = extra_path;
    cmd.output().expect("run straytree CLI")
}

struct LoopbackListener {
    child: Child,
    pid: u32,
    port: u16,
}

impl LoopbackListener {
    /// Spawns a disposable local-only loopback listener (`127.0.0.1:0`) with its
    /// working directory inside `cwd`. Never connects to any peer.
    fn spawn(cwd: &Path) -> Self {
        let script = concat!(
            "import socket, sys\n",
            "with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:\n",
            "    s.bind(('127.0.0.1', 0))\n",
            "    s.listen(1)\n",
            "    print(s.getsockname()[1], flush=True)\n",
            "    sys.stdin.read()\n",
        );
        let mut child = Command::new(find_real_bin("python3"))
            .args(["-c", script])
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn python3 loopback listener");

        let pid = child.id();
        let stdout = child.stdout.take().expect("listener stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("read listener ephemeral port");
        let port: u16 = line.trim().parse().unwrap_or_else(|e| {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
            }
            panic!("invalid listener port `{line}`: {e}; stderr: {err}");
        });

        Self { child, pid, port }
    }
}

impl Drop for LoopbackListener {
    fn drop(&mut self) {
        let _ = self.child.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct HandoffFixture {
    _tmp: TempDir,
    root: PathBuf,
    workspace: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    sibling_wt: PathBuf,
    listener: LoopbackListener,
}

impl HandoffFixture {
    const PRIMARY_CACHE_BYTES: u64 = 4_096;
    const SIBLING_CACHE_BYTES: u64 = 12_288;
    const EXTERNAL_CACHE_BYTES: u64 = 20_480;
    const EXTERNAL_SYMLINK_BYTES: u64 = 262_144;

    fn total_cache_bytes() -> u64 {
        Self::PRIMARY_CACHE_BYTES + Self::SIBLING_CACHE_BYTES + Self::EXTERNAL_CACHE_BYTES
    }

    fn build() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let workspace = root.join("workspace");
        let external_agents = root.join("external-agents");
        let external_store = root.join("external-store").join("shared-deps");
        let origin = root
            .join("remotes")
            .join("handoff-HANDOFF_SECRET_REPO_881.git");

        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&external_agents).unwrap();
        fs::create_dir_all(&external_store).unwrap();
        fs::create_dir_all(&origin).unwrap();

        // External target that must never be counted across symlinks.
        fs::write(
            external_store.join("giant.bin"),
            vec![b'E'; Self::EXTERNAL_SYMLINK_BYTES as usize],
        )
        .unwrap();

        // Initialize bare origin and primary checkout inside workspace.
        git_setup(&origin, &["init", "--bare", "-b", "main"]);
        git_setup(
            &workspace,
            &[
                "clone",
                origin.to_str().unwrap(),
                "handoff-HANDOFF_SECRET_REPO_881",
            ],
        );
        let primary = workspace.join("handoff-HANDOFF_SECRET_REPO_881");
        fs::write(primary.join("README.md"), "# handoff project\n").unwrap();
        fs::write(
            primary.join(".gitignore"),
            ".env.local\nnode_modules/\ntarget/\n.venv/\n",
        )
        .unwrap();
        git_setup(&primary, &["add", "README.md", ".gitignore"]);
        git_setup(&primary, &["commit", "-m", "initial commit"]);
        git_setup(&primary, &["push", "-u", "origin", "main"]);

        // Scenario 5 (squash merge): 2-commit branch squash-merged onto origin/main,
        // still present locally with no upstream.
        git_setup(&primary, &["checkout", "-b", "feat/secret-squash-881"]);
        fs::write(primary.join("part1.txt"), "part 1\n").unwrap();
        git_setup(&primary, &["add", "part1.txt"]);
        git_setup(&primary, &["commit", "-m", "PRIVATE_COMMIT_SUBJECT_881 1"]);
        fs::write(primary.join("part2.txt"), "part 2\n").unwrap();
        git_setup(&primary, &["add", "part2.txt"]);
        git_setup(&primary, &["commit", "-m", "PRIVATE_COMMIT_SUBJECT_881 2"]);
        git_setup(&primary, &["checkout", "main"]);
        git_setup(&primary, &["merge", "--squash", "feat/secret-squash-881"]);
        git_setup(&primary, &["commit", "-m", "squash merge feature"]);
        git_setup(&primary, &["push", "origin", "main"]);

        // Scenario 1 (shared stash): 1 stash on the shared store, counted once.
        fs::write(primary.join("README.md"), "# pending stash change\n").unwrap();
        git_setup(&primary, &["stash", "push", "-m", "PRIVATE_STASH_NOTE_881"]);

        // Scenario 4 (primary cache + external symlink boundaries):
        let primary_nm = primary.join("node_modules").join("pkg");
        fs::create_dir_all(&primary_nm).unwrap();
        fs::write(
            primary_nm.join("index.js"),
            vec![b'a'; Self::PRIMARY_CACHE_BYTES as usize],
        )
        .unwrap();
        symlink(
            &external_store,
            primary.join("node_modules").join("linked-external"),
        )
        .unwrap();
        symlink(&external_store, primary.join(".venv")).unwrap();

        // Scenario 1 + 2 + 3 + 4 (sibling checkout): detached HEAD, interrupted work
        // created by a child process that exits before scan, separate cache, and live listener.
        let sibling_wt = workspace.join("handoff-sibling-wt");
        git_setup(
            &primary,
            &[
                "worktree",
                "add",
                "--detach",
                sibling_wt.to_str().unwrap(),
                "main",
            ],
        );
        // Simulate an interrupted task process that commits on detached HEAD, leaves dirty
        // files, and exits non-zero before the audit runs.
        let interrupted_sibling = Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'detached work\\n' > detached.txt && \
                 git add detached.txt && \
                 git commit -m 'PRIVATE_COMMIT_SUBJECT_881 sibling' && \
                 printf 'unfinished edit\\n' >> README.md && \
                 printf 'scratch\\n' > wip-notes.txt && \
                 exit 1",
            ])
            .current_dir(&sibling_wt)
            .env("GIT_AUTHOR_NAME", "Handoff Fixture")
            .env("GIT_AUTHOR_EMAIL", "handoff@example.invalid")
            .env("GIT_COMMITTER_NAME", "Handoff Fixture")
            .env("GIT_COMMITTER_EMAIL", "handoff@example.invalid")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("simulate interrupted sibling task");
        assert_eq!(interrupted_sibling.status.code(), Some(1));

        let sibling_target = sibling_wt.join("target").join("debug");
        fs::create_dir_all(&sibling_target).unwrap();
        fs::write(
            sibling_target.join("artifact.bin"),
            vec![b'b'; Self::SIBLING_CACHE_BYTES as usize],
        )
        .unwrap();

        // Scenario 1 + 2 + 4 (external out-of-root checkout): detached HEAD with 2 commits,
        // dirty file, own cache, and file symlink pointing outside the worktree.
        let external_wt = external_agents.join("tool-b-checkout");
        git_setup(
            &primary,
            &[
                "worktree",
                "add",
                "--detach",
                external_wt.to_str().unwrap(),
                "main",
            ],
        );
        let interrupted_external = Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'ext 1\\n' > ext1.txt && \
                 git add ext1.txt && \
                 git commit -m 'PRIVATE_COMMIT_SUBJECT_881 ext 1' && \
                 printf 'ext 2\\n' > ext2.txt && \
                 git add ext2.txt && \
                 git commit -m 'PRIVATE_COMMIT_SUBJECT_881 ext 2' && \
                 printf 'untracked draft\\n' > draft.txt && \
                 exit 1",
            ])
            .current_dir(&external_wt)
            .env("GIT_AUTHOR_NAME", "Handoff Fixture")
            .env("GIT_AUTHOR_EMAIL", "handoff@example.invalid")
            .env("GIT_COMMITTER_NAME", "Handoff Fixture")
            .env("GIT_COMMITTER_EMAIL", "handoff@example.invalid")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("simulate interrupted external task");
        assert_eq!(interrupted_external.status.code(), Some(1));

        let external_venv = external_wt.join(".venv").join("lib");
        fs::create_dir_all(&external_venv).unwrap();
        fs::write(
            external_venv.join("site.bin"),
            vec![b'c'; Self::EXTERNAL_CACHE_BYTES as usize],
        )
        .unwrap();
        symlink(
            external_store.join("giant.bin"),
            external_venv.join("ext_blob.bin"),
        )
        .unwrap();

        // Scenario 5 (removed checkout + surviving branch):
        let removed_wt = workspace.join("handoff-removed-wt");
        git_setup(
            &primary,
            &[
                "worktree",
                "add",
                "-b",
                "agent/removed-wt-881",
                removed_wt.to_str().unwrap(),
                "main",
            ],
        );
        fs::write(removed_wt.join("surviving.txt"), "branch survives rm\n").unwrap();
        git_setup(&removed_wt, &["add", "surviving.txt"]);
        git_setup(
            &removed_wt,
            &["commit", "-m", "PRIVATE_COMMIT_SUBJECT_881 removed"],
        );
        fs::remove_dir_all(&removed_wt).unwrap();

        // Scenario 3 (leftover dev server listener in sibling checkout):
        let listener = LoopbackListener::spawn(&sibling_wt);

        Self {
            _tmp: tmp,
            root,
            workspace,
            sibling_wt,
            listener,
        }
    }
}

fn assert_redacted_no_leaks(out: &Output, root: &Path, label: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let root_s = root.to_string_lossy();
    for secret in HANDOFF_SECRETS
        .iter()
        .copied()
        .chain(std::iter::once(root_s.as_ref()))
    {
        assert!(
            !stdout.contains(secret),
            "{label}: leaked `{secret}` to stdout:\n{stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "{label}: leaked `{secret}` to stderr:\n{stderr}"
        );
    }
}

fn assert_no_cleanup_or_ownership_claims(human_stdout: &str, label: &str) {
    let lower = human_stdout.to_ascii_lowercase();
    for phrase in FORBIDDEN_HUMAN_CLAIMS {
        assert!(
            !lower.contains(phrase),
            "{label}: human output implied cleanup/ownership with `{phrase}`:\n{human_stdout}"
        );
    }
}

fn assert_core_handoff_git_findings(v: &Value, label: &str) {
    assert_eq!(v["schema_version"], "0.3", "{label}");
    assert_eq!(v["generator"]["name"], "straytree", "{label}");
    assert_eq!(
        v["generator"]["version"],
        env!("CARGO_PKG_VERSION"),
        "{label}"
    );
    assert_eq!(v["mode"], "read_only_local", "{label}");
    assert_eq!(v["redacted"], true, "{label}");

    // Existing summary keys preserved.
    assert_eq!(v["summary"]["stores_scanned"], 1, "{label}");
    assert_eq!(v["summary"]["worktrees_scanned"], 4, "{label}");
    assert_eq!(v["summary"]["worktrees_outside_root"], 1, "{label}");

    let store = &v["stores"][0];
    // Scenario 1: shared stash counted once across all 4 worktrees.
    assert_eq!(store["stashes"], 1, "{label}");
    let store_findings = store["findings"].as_array().unwrap();
    let stash_findings: Vec<&Value> = store_findings
        .iter()
        .filter(|f| f["code"] == "shared_stash_present")
        .collect();
    assert_eq!(stash_findings.len(), 1, "{label}: stash counted once");
    assert_eq!(stash_findings[0]["count"], 1, "{label}");

    // Scenario 1 + 5: branches counted once at store scope; squash-merged (2 commits)
    // and removed-checkout surviving branch (1 commit) both carry uncertainty certainty.
    let branch_outside: Vec<&Value> = store_findings
        .iter()
        .filter(|f| f["code"] == "branch_outside_cached_refs")
        .collect();
    assert_eq!(
        branch_outside.len(),
        2,
        "{label}: expected 2 branches outside cached refs (counted once)"
    );
    let mut branch_counts: Vec<u64> = branch_outside
        .iter()
        .map(|f| f["commit_count"].as_u64().unwrap())
        .collect();
    branch_counts.sort_unstable();
    assert_eq!(branch_counts, vec![1, 2], "{label}");
    for f in &branch_outside {
        assert_eq!(
            f["certainty"], "uncertain_may_be_squash_merged_or_stale_fetch",
            "{label}"
        );
        assert_eq!(f["severity"], "review", "{label}");
    }
    let missing_up = store_findings
        .iter()
        .filter(|f| f["code"] == "branch_missing_upstream")
        .count();
    assert_eq!(missing_up, 2, "{label}");

    let wts = store["worktrees"].as_array().unwrap();
    assert_eq!(wts.len(), 4, "{label}");

    // External checkout (Scenario 1 + 2): outside scan root, detached (2 commits), dirty (1).
    let external = wts
        .iter()
        .find(|w| w["outside_scan_root"] == true)
        .expect("external worktree");
    let ext_findings = external["findings"].as_array().unwrap();
    assert!(
        ext_findings
            .iter()
            .any(|f| f["code"] == "dirty_worktree" && f["severity"] == "review" && f["count"] == 1),
        "{label}: external dirty_worktree missing"
    );
    assert!(
        ext_findings
            .iter()
            .any(|f| f["code"] == "detached_tip_outside_cached_refs"
                && f["certainty"] == "local_cache_only"
                && f["commit_count"] == 2),
        "{label}: external detached_tip_outside_cached_refs missing"
    );

    // Stale checkout (Scenario 5): stale registration preserved.
    let stale = wts
        .iter()
        .find(|w| w["stale"] == true)
        .expect("stale worktree");
    assert!(
        stale["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "stale_worktree_registration"
                && f["severity"] == "review"
                && f["certainty"] == "confirmed"),
        "{label}: stale_worktree_registration missing"
    );

    // Sibling checkout (Scenario 2): inside scan root, detached (1 commit), dirty (2).
    let sibling = wts
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] == true)
        .expect("sibling detached worktree");
    let sib_findings = sibling["findings"].as_array().unwrap();
    assert!(
        sib_findings
            .iter()
            .any(|f| f["code"] == "dirty_worktree" && f["severity"] == "review" && f["count"] == 2),
        "{label}: sibling dirty_worktree missing"
    );
    assert!(
        sib_findings
            .iter()
            .any(|f| f["code"] == "detached_tip_outside_cached_refs"
                && f["certainty"] == "local_cache_only"
                && f["commit_count"] == 1),
        "{label}: sibling detached_tip_outside_cached_refs missing"
    );
}

#[test]
fn gate_b_cohesive_handoff_collectors_individually_and_together() {
    let fx = HandoffFixture::build();
    let ws = fx.workspace.to_str().unwrap();
    let before = snapshot_hashes(&fx.root);

    // 1. Core Git only (both optional collectors omitted).
    let git_only_json = run_cli(&["--json", "--redact", ws], None);
    assert_eq!(git_only_json.status.code(), Some(1));
    assert_redacted_no_leaks(&git_only_json, &fx.root, "git-only json");
    let v_git: Value = serde_json::from_slice(&git_only_json.stdout).unwrap();
    assert_core_handoff_git_findings(&v_git, "git-only");
    assert_eq!(v_git["collectors"]["git"], "completed");
    assert_eq!(v_git["collectors"]["weight"], "not_requested");
    assert_eq!(v_git["collectors"]["processes"], "not_requested");
    assert_eq!(v_git["summary"]["reclaimable_cache_bytes"], 0);
    assert_eq!(v_git["summary"]["live_processes"], 0);

    let git_only_human = run_cli(&["--redact", "--verbose", "--color=never", ws], None);
    assert_eq!(git_only_human.status.code(), Some(1));
    assert_redacted_no_leaks(&git_only_human, &fx.root, "git-only human");
    let h_git = String::from_utf8_lossy(&git_only_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_git, "git-only human");
    assert!(h_git.contains("Cache dirs: not checked"));
    assert!(h_git.contains("Processes/ports: not checked"));
    assert!(h_git.contains("cache_dirs=not checked"));
    assert!(h_git.contains("cwd_processes=not checked"));
    assert!(!h_git.contains("cache=0 B"));
    assert!(!h_git.contains("live=0"));

    // 2. Optional `--weight` only (`--processes` omitted).
    let weight_only_json = run_cli(&["--json", "--redact", "--weight", ws], None);
    assert_eq!(weight_only_json.status.code(), Some(1));
    assert_redacted_no_leaks(&weight_only_json, &fx.root, "weight-only json");
    let v_weight: Value = serde_json::from_slice(&weight_only_json.stdout).unwrap();
    assert_core_handoff_git_findings(&v_weight, "weight-only");
    assert_eq!(v_weight["collectors"]["git"], "completed");
    assert_eq!(v_weight["collectors"]["weight"], "completed");
    assert_eq!(v_weight["collectors"]["processes"], "not_requested");
    assert_eq!(
        v_weight["summary"]["reclaimable_cache_bytes"],
        HandoffFixture::total_cache_bytes()
    );
    assert_eq!(v_weight["summary"]["live_processes"], 0);

    // Scenario 4: separate per-worktree cache counts and symlink boundary respected.
    let wts_w = v_weight["stores"][0]["worktrees"].as_array().unwrap();
    let ext_w = wts_w
        .iter()
        .find(|w| w["outside_scan_root"] == true)
        .unwrap();
    let sib_w = wts_w
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] == true)
        .unwrap();
    let stale_w = wts_w.iter().find(|w| w["stale"] == true).unwrap();
    let primary_w = wts_w
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] != true && w["stale"] != true)
        .unwrap();
    assert_eq!(
        primary_w["reclaimable_cache_bytes"],
        HandoffFixture::PRIMARY_CACHE_BYTES
    );
    assert_eq!(
        sib_w["reclaimable_cache_bytes"],
        HandoffFixture::SIBLING_CACHE_BYTES
    );
    assert_eq!(
        ext_w["reclaimable_cache_bytes"],
        HandoffFixture::EXTERNAL_CACHE_BYTES
    );
    assert_eq!(stale_w["reclaimable_cache_bytes"], 0);

    let weight_only_human = run_cli(
        &["--redact", "--weight", "--verbose", "--color=never", ws],
        None,
    );
    assert_eq!(weight_only_human.status.code(), Some(1));
    assert_redacted_no_leaks(&weight_only_human, &fx.root, "weight-only human");
    let h_weight = String::from_utf8_lossy(&weight_only_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_weight, "weight-only human");
    assert!(h_weight.contains("Cache dirs: 36.0 KiB"));
    assert!(h_weight.contains("Processes/ports: not checked"));
    assert!(h_weight.contains("cache_dirs=4.0 KiB"));
    assert!(h_weight.contains("cache_dirs=12.0 KiB"));
    assert!(h_weight.contains("cache_dirs=20.0 KiB"));
    assert!(h_weight.contains("cache_dirs=n/a"));
    assert!(h_weight.contains("cwd_processes=not checked"));

    // 3. Optional `--processes` only (`--weight` omitted).
    let proc_only_json = run_cli(&["--json", "--redact", "--processes", ws], None);
    assert_eq!(proc_only_json.status.code(), Some(1));
    assert_redacted_no_leaks(&proc_only_json, &fx.root, "processes-only json");
    let v_proc: Value = serde_json::from_slice(&proc_only_json.stdout).unwrap();
    assert_core_handoff_git_findings(&v_proc, "processes-only");
    assert_eq!(v_proc["collectors"]["git"], "completed");
    assert_eq!(v_proc["collectors"]["weight"], "not_requested");
    assert_eq!(v_proc["collectors"]["processes"], "completed");
    assert_eq!(v_proc["summary"]["reclaimable_cache_bytes"], 0);
    assert_eq!(v_proc["summary"]["live_processes"], 1);

    // Scenario 3: simulated listener PID + listening port mapped to sibling checkout only.
    let wts_p = v_proc["stores"][0]["worktrees"].as_array().unwrap();
    let sib_p = wts_p
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] == true)
        .unwrap();
    assert_eq!(sib_p["live_process_count"], 1);
    let procs = sib_p["live_processes"].as_array().unwrap();
    assert_eq!(procs.len(), 1);
    assert_eq!(procs[0]["pid"], fx.listener.pid);
    assert!(
        procs[0]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_u64() == Some(u64::from(fx.listener.port))),
        "expected listening port {} on pid {}, got: {procs:?}",
        fx.listener.port,
        fx.listener.pid
    );
    assert!(
        sib_p["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "live_process_in_worktree"
                && f["severity"] == "review"
                && f["certainty"] == "confirmed")
    );
    // Other worktrees must have 0 live processes.
    for wt in wts_p {
        if wt["worktree_id"] != sib_p["worktree_id"] {
            assert_eq!(wt["live_process_count"], 0);
        }
    }

    let proc_only_human = run_cli(
        &["--redact", "--processes", "--verbose", "--color=never", ws],
        None,
    );
    assert_eq!(proc_only_human.status.code(), Some(1));
    assert_redacted_no_leaks(&proc_only_human, &fx.root, "processes-only human");
    let h_proc = String::from_utf8_lossy(&proc_only_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_proc, "processes-only human");
    assert!(h_proc.contains("Cache dirs: not checked"));
    assert!(h_proc.contains("Processes/ports: 1 matched by cwd"));
    assert!(h_proc.contains("cache_dirs=not checked"));
    assert!(h_proc.contains(&format!(
        "pid {}, ports: {}",
        fx.listener.pid, fx.listener.port
    )));

    // 4. Combined `--weight --processes` in redacted output (deterministic across runs).
    let combined_a = run_cli(&["--json", "--redact", "--weight", "--processes", ws], None);
    let combined_b = run_cli(&["--json", "--redact", "--weight", "--processes", ws], None);
    assert_eq!(combined_a.status.code(), Some(1));
    assert_eq!(combined_b.status.code(), Some(1));
    assert_eq!(
        combined_a.stdout, combined_b.stdout,
        "combined redacted JSON diverged across repeated runs"
    );
    assert_redacted_no_leaks(&combined_a, &fx.root, "combined json");
    let v_both: Value = serde_json::from_slice(&combined_a.stdout).unwrap();
    assert_core_handoff_git_findings(&v_both, "combined");
    assert_eq!(v_both["collectors"]["git"], "completed");
    assert_eq!(v_both["collectors"]["weight"], "completed");
    assert_eq!(v_both["collectors"]["processes"], "completed");
    assert_eq!(
        v_both["summary"]["reclaimable_cache_bytes"],
        HandoffFixture::total_cache_bytes()
    );
    assert_eq!(v_both["summary"]["live_processes"], 1);

    let combined_human = run_cli(
        &[
            "--redact",
            "--weight",
            "--processes",
            "--verbose",
            "--color=never",
            ws,
        ],
        None,
    );
    assert_eq!(combined_human.status.code(), Some(1));
    assert_redacted_no_leaks(&combined_human, &fx.root, "combined human");
    let h_both = String::from_utf8_lossy(&combined_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_both, "combined human");
    assert!(h_both.contains("Cache dirs: 36.0 KiB"));
    assert!(h_both.contains("Processes/ports: 1 matched by cwd"));
    assert!(h_both.contains(&format!(
        "pid {}, ports: {}",
        fx.listener.pid, fx.listener.port
    )));

    // Strictly read-only across all collector runs (including zero loose objects for squash merge).
    let after = snapshot_hashes(&fx.root);
    assert_eq!(before, after, "zero-write SHA-256 invariant violated");
}

#[cfg(target_os = "macos")]
#[test]
fn gate_b_restricted_visibility_blocked_process_and_port_checks() {
    let fx = HandoffFixture::build();
    let ws = fx.workspace.to_str().unwrap();
    let real_lsof = find_real_bin("lsof");

    // A. Full process + port inspection blocked: exit 2, retains all Git review findings + weight.
    let block_all_bin = fx.root.join("mock-lsof-all-blocked");
    fs::create_dir_all(&block_all_bin).unwrap();
    let mock_all = block_all_bin.join("lsof");
    fs::write(
        &mock_all,
        "#!/bin/sh\necho 'HANDOFF_SECRET_REPO_881 permission denied' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&mock_all, fs::Permissions::from_mode(0o755)).unwrap();

    let all_json = run_cli(
        &["--json", "--redact", "--weight", "--processes", ws],
        Some(&block_all_bin),
    );
    assert_eq!(all_json.status.code(), Some(2));
    assert_redacted_no_leaks(&all_json, &fx.root, "blocked-all json");
    let v_all: Value = serde_json::from_slice(&all_json.stdout).unwrap();
    assert_eq!(v_all["exit_code"], 2);
    assert_core_handoff_git_findings(&v_all, "blocked-all");
    assert_eq!(v_all["collectors"]["git"], "completed");
    assert_eq!(v_all["collectors"]["weight"], "completed");
    assert_eq!(v_all["collectors"]["processes"], "incomplete");
    assert_eq!(
        v_all["summary"]["reclaimable_cache_bytes"],
        HandoffFixture::total_cache_bytes()
    );
    assert_eq!(v_all["summary"]["review"], 1);
    assert!(
        v_all["unscoped_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "process_inspection_unavailable"
                && e["severity"] == "unknown"
                && e["certainty"] == "unavailable")
    );

    let all_human = run_cli(
        &[
            "--redact",
            "--weight",
            "--processes",
            "--verbose",
            "--color=never",
            ws,
        ],
        Some(&block_all_bin),
    );
    assert_eq!(all_human.status.code(), Some(2));
    assert_redacted_no_leaks(&all_human, &fx.root, "blocked-all human");
    let h_all = String::from_utf8_lossy(&all_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_all, "blocked-all human");
    assert!(h_all.contains("Processes/ports: incomplete (0 matched by cwd)"));
    assert!(h_all.contains("cwd_processes=0 (incomplete)"));
    assert!(h_all.contains("process_inspection_unavailable (unavailable)"));
    assert!(h_all.contains("dirty_worktree"));
    assert!(h_all.contains("(exit 2)"));

    // B. Port-only check blocked while CWD process visibility works:
    //    exit 2, retains visible listener process AND all Git review findings,
    //    and explicitly marks ports unknown rather than confirmed absent.
    let block_ports_bin = fx.root.join("mock-lsof-ports-blocked");
    fs::create_dir_all(&block_ports_bin).unwrap();
    let mock_ports = block_ports_bin.join("lsof");
    fs::write(
        &mock_ports,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *-iTCP*) echo 'Operation not permitted' >&2; exit 1 ;;\n\
               *) exec \"{}\" \"$@\" ;;\n\
             esac\n",
            real_lsof.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_ports, fs::Permissions::from_mode(0o755)).unwrap();

    let ports_json = run_cli(
        &["--json", "--redact", "--processes", ws],
        Some(&block_ports_bin),
    );
    assert_eq!(ports_json.status.code(), Some(2));
    assert_redacted_no_leaks(&ports_json, &fx.root, "blocked-ports json");
    let v_ports: Value = serde_json::from_slice(&ports_json.stdout).unwrap();
    assert_eq!(v_ports["exit_code"], 2);
    assert_core_handoff_git_findings(&v_ports, "blocked-ports");
    assert_eq!(v_ports["collectors"]["git"], "completed");
    assert_eq!(v_ports["collectors"]["weight"], "not_requested");
    assert_eq!(v_ports["collectors"]["processes"], "incomplete");
    assert_eq!(v_ports["summary"]["live_processes"], 1);
    assert!(
        v_ports["unscoped_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "process_inspection_unavailable")
    );
    let sib = v_ports["stores"][0]["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["outside_scan_root"] == false && w["detached"] == true)
        .unwrap();
    assert_eq!(sib["live_process_count"], 1);
    assert_eq!(sib["live_processes"][0]["pid"], fx.listener.pid);

    let ports_human = run_cli(
        &["--redact", "--processes", "--verbose", "--color=never", ws],
        Some(&block_ports_bin),
    );
    assert_eq!(ports_human.status.code(), Some(2));
    assert_redacted_no_leaks(&ports_human, &fx.root, "blocked-ports human");
    let h_ports = String::from_utf8_lossy(&ports_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_ports, "blocked-ports human");
    assert!(h_ports.contains("Cache dirs: not checked"));
    assert!(h_ports.contains("Processes/ports: incomplete (1 matched by cwd)"));
    assert!(h_ports.contains(&format!("pid {}, ports: unknown", fx.listener.pid)));
    assert!(h_ports.contains("process_inspection_unavailable (unavailable)"));
    assert!(h_ports.contains("(exit 2)"));
}

#[cfg(target_os = "linux")]
#[test]
fn gate_b_restricted_visibility_blocked_process_and_port_checks() {
    use straytree::audit::{AuditOptions, audit_roots};
    use straytree::model::CollectorStatus;

    let fx = HandoffFixture::build();

    // A. Blocked /proc root: exit 2, retains all Git review findings + cache weight.
    let missing_proc = fx.root.join("blocked-proc");
    let rep_all = audit_roots(
        std::slice::from_ref(&fx.workspace),
        &AuditOptions {
            redact: true,
            weight: true,
            processes: true,
            proc_root: Some(missing_proc),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_all.exit_code, 2);
    assert_eq!(rep_all.collectors.git, CollectorStatus::Completed);
    assert_eq!(rep_all.collectors.weight, CollectorStatus::Completed);
    assert_eq!(rep_all.collectors.processes, CollectorStatus::Incomplete);
    let v_all = serde_json::to_value(&rep_all).unwrap();
    assert_core_handoff_git_findings(&v_all, "linux-blocked-all");
    assert_eq!(
        rep_all.summary.reclaimable_cache_bytes,
        HandoffFixture::total_cache_bytes()
    );
    assert!(
        v_all["unscoped_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "process_inspection_unavailable")
    );
    let h_all = render_human_report(&rep_all, true, false);
    assert_no_cleanup_or_ownership_claims(&h_all, "linux-blocked-all human");
    assert!(h_all.contains("Processes/ports: incomplete (0 matched by cwd)"));
    assert!(h_all.contains("cwd_processes=0 (incomplete)"));
    assert!(h_all.contains("process_inspection_unavailable (unavailable)"));

    // B. Partial /proc (visible listener PID in sibling worktree, missing net/tcp & fd):
    //    exit 2, retains visible process + all Git review findings, marks ports unknown.
    let partial_proc = fx.root.join("partial-proc");
    for d in ["self", "net", &fx.listener.pid.to_string()] {
        fs::create_dir_all(partial_proc.join(d)).unwrap();
    }
    symlink(
        &fx.sibling_wt,
        partial_proc.join(fx.listener.pid.to_string()).join("cwd"),
    )
    .unwrap();
    fs::write(
        partial_proc.join(fx.listener.pid.to_string()).join("comm"),
        "python3\n",
    )
    .unwrap();

    let rep_ports = audit_roots(
        std::slice::from_ref(&fx.workspace),
        &AuditOptions {
            redact: true,
            weight: false,
            processes: true,
            proc_root: Some(partial_proc),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep_ports.exit_code, 2);
    assert_eq!(rep_ports.collectors.git, CollectorStatus::Completed);
    assert_eq!(rep_ports.collectors.weight, CollectorStatus::NotRequested);
    assert_eq!(rep_ports.collectors.processes, CollectorStatus::Incomplete);
    assert_eq!(rep_ports.summary.live_processes, 1);
    let v_ports = serde_json::to_value(&rep_ports).unwrap();
    assert_core_handoff_git_findings(&v_ports, "linux-blocked-ports");
    let h_ports = render_human_report(&rep_ports, true, false);
    assert_no_cleanup_or_ownership_claims(&h_ports, "linux-blocked-ports human");
    assert!(h_ports.contains("Cache dirs: not checked"));
    assert!(h_ports.contains("Processes/ports: incomplete (1 matched by cwd)"));
    assert!(h_ports.contains(&format!("pid {}, ports: unknown", fx.listener.pid)));
    assert!(h_ports.contains("process_inspection_unavailable (unavailable)"));
}

#[test]
fn gate_b_incomplete_weight_visibility_retains_review_on_exit_2() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let origin = root.join("remotes").join("weight-restricted.git");
    let ws = root.join("workspace");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&ws).unwrap();

    git_setup(&origin, &["init", "--bare", "-b", "main"]);
    git_setup(&ws, &["clone", origin.to_str().unwrap(), "repo"]);
    let repo = ws.join("repo");
    fs::write(repo.join("README.md"), "# repo\n").unwrap();
    fs::write(repo.join(".gitignore"), "node_modules/\n").unwrap();
    git_setup(&repo, &["add", "README.md", ".gitignore"]);
    git_setup(&repo, &["commit", "-m", "initial"]);
    git_setup(&repo, &["push", "-u", "origin", "main"]);

    // Confirmed Git review finding + partially unreadable cache directory.
    fs::write(repo.join("dirty.txt"), "unsaved work\n").unwrap();
    let nm = repo.join("node_modules");
    let locked_sub = nm.join("locked-sub");
    fs::create_dir_all(&locked_sub).unwrap();
    fs::write(nm.join("readable.bin"), vec![b'x'; 4_096]).unwrap();
    fs::write(locked_sub.join("hidden.bin"), vec![b'y'; 8_192]).unwrap();
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();

    // Without --weight: weight is not_requested, git completes with review (exit 1).
    let no_weight = run_cli(&["--json", "--redact", ws.to_str().unwrap()], None);
    // With --weight: weight is incomplete (exit 2), retains dirty_worktree + partial bytes.
    let with_weight_json = run_cli(
        &["--json", "--redact", "--weight", ws.to_str().unwrap()],
        None,
    );
    let with_weight_human = run_cli(
        &[
            "--redact",
            "--weight",
            "--verbose",
            "--color=never",
            ws.to_str().unwrap(),
        ],
        None,
    );

    // Restore permissions before assertions so TempDir cleanup always succeeds.
    let _ = fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o700));

    assert_eq!(no_weight.status.code(), Some(1));
    let v_no: Value = serde_json::from_slice(&no_weight.stdout).unwrap();
    assert_eq!(v_no["collectors"]["git"], "completed");
    assert_eq!(v_no["collectors"]["weight"], "not_requested");
    assert_eq!(v_no["collectors"]["processes"], "not_requested");

    assert_eq!(with_weight_json.status.code(), Some(2));
    let v_w: Value = serde_json::from_slice(&with_weight_json.stdout).unwrap();
    assert_eq!(v_w["exit_code"], 2);
    assert_eq!(v_w["collectors"]["git"], "completed");
    assert_eq!(v_w["collectors"]["weight"], "incomplete");
    assert_eq!(v_w["collectors"]["processes"], "not_requested");
    assert_eq!(v_w["summary"]["reclaimable_cache_bytes"], 4_096);
    let wt_findings = v_w["stores"][0]["worktrees"][0]["findings"]
        .as_array()
        .unwrap();
    assert!(
        wt_findings
            .iter()
            .any(|f| f["code"] == "dirty_worktree" && f["severity"] == "review"),
        "confirmed dirty_worktree finding must be retained on exit 2"
    );
    assert!(
        wt_findings
            .iter()
            .any(|f| f["code"] == "inaccessible_path" && f["severity"] == "unknown"),
        "unreadable cache subdir must emit inaccessible_path"
    );

    assert_eq!(with_weight_human.status.code(), Some(2));
    let h_w = String::from_utf8_lossy(&with_weight_human.stdout);
    assert_no_cleanup_or_ownership_claims(&h_w, "incomplete-weight human");
    assert!(h_w.contains("Cache dirs: 4.0 KiB (incomplete)"));
    assert!(h_w.contains("Processes/ports: not checked"));
    assert!(h_w.contains("cache_dirs=4.0 KiB (incomplete)"));
    assert!(h_w.contains("dirty_worktree"));
    assert!(h_w.contains("inaccessible_path"));
    assert!(h_w.contains("(exit 2)"));
}

#[test]
fn gate_b_render_human_report_marks_omitted_collectors_honestly_without_reclaim_claims() {
    use straytree::audit::{AuditOptions, audit_roots};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let origin = root.join("remotes").join("clean-ctrl.git");
    let ws = root.join("workspace");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&ws).unwrap();
    git_setup(&origin, &["init", "--bare", "-b", "main"]);
    git_setup(&ws, &["clone", origin.to_str().unwrap(), "clean-ctrl"]);
    let repo = ws.join("clean-ctrl");
    fs::write(repo.join("README.md"), "# clean\n").unwrap();
    git_setup(&repo, &["add", "README.md"]);
    git_setup(&repo, &["commit", "-m", "init"]);
    git_setup(&repo, &["push", "-u", "origin", "main"]);

    let rep = audit_roots(
        std::slice::from_ref(&ws),
        &AuditOptions {
            redact: true,
            weight: false,
            processes: false,
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.exit_code, 0);
    let rendered = render_human_report(&rep, true, false);
    assert_no_cleanup_or_ownership_claims(&rendered, "clean-ctrl verbose");
    assert!(rendered.contains("Cache dirs: not checked"));
    assert!(rendered.contains("Processes/ports: not checked"));
    assert!(rendered.contains("cache_dirs=not checked | cwd_processes=not checked"));
    assert!(rendered.contains(
        "Summary (exit 0):\n  Store statuses: 1 ok, 0 review, 0 incomplete (unknown)\n  Findings: 0 review, 0 unknown"
    ));
}
