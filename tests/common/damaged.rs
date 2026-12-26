//! Helpers for the tests of damaged repositories. Commits are made at a fixed time, so ages
//! do not drift between runs.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

/// Restores permissions on drop so `TempDir` cleanup always succeeds even if a test fails.
pub struct PermissionGuard {
    pub path: PathBuf,
    pub mode: u32,
}

impl PermissionGuard {
    pub fn set(path: &Path, new_mode: u32, restore_mode: u32) -> Self {
        fs::set_permissions(path, fs::Permissions::from_mode(new_mode)).unwrap();
        Self {
            path: path.to_path_buf(),
            mode: restore_mode,
        }
    }
}

impl Drop for PermissionGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

pub fn git_output(dir: &Path, args: &[&str]) -> std::process::Output {
    super::git_at(dir, args, Some(1_700_000_000))
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_output(dir, args);
    assert!(
        out.status.success(),
        "git {args:?} failed in {dir:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

pub struct CliRun {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_cli(ws: &Path, extra_args: &[&str]) -> CliRun {
    run_cli_with_env(ws, extra_args, &[])
}

pub fn run_cli_with_env(ws: &Path, extra_args: &[&str], extra_env: &[(&str, &str)]) -> CliRun {
    let mut cmd = Command::new(super::BIN);
    cmd.arg("--color=never")
        .args(extra_args)
        .arg(ws)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn straytree");
    CliRun {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

pub fn run_json(ws: &Path, extra_args: &[&str]) -> (i32, Value) {
    run_json_with_env(ws, extra_args, &[])
}

pub fn run_json_with_env(
    ws: &Path,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
) -> (i32, Value) {
    let mut args = vec!["--json"];
    args.extend_from_slice(extra_args);
    let res = run_cli_with_env(ws, &args, extra_env);
    assert!(
        !res.stdout.is_empty(),
        "empty stdout (exit {}): stderr={}",
        res.code,
        res.stderr
    );
    let json: Value = serde_json::from_str(&res.stdout)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", res.stdout));
    assert_eq!(
        Some(res.code as i64),
        json["exit_code"].as_i64(),
        "process exit {} != report.exit_code {}: {}",
        res.code,
        json["exit_code"],
        res.stdout
    );
    assert_eq!(json["schema_version"], "0.3");
    assert_eq!(json["mode"], "read_only_local");
    (res.code, json)
}

pub fn all_findings(json: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    if let Some(errs) = json["unscoped_errors"].as_array() {
        out.extend(errs);
    }
    if let Some(stores) = json["stores"].as_array() {
        for st in stores {
            if let Some(fs) = st["findings"].as_array() {
                out.extend(fs);
            }
            if let Some(wts) = st["worktrees"].as_array() {
                for wt in wts {
                    if let Some(fs) = wt["findings"].as_array() {
                        out.extend(fs);
                    }
                }
            }
        }
    }
    out
}

pub fn findings_with_context<'a>(json: &'a Value, ctx: &str) -> Vec<&'a Value> {
    all_findings(json)
        .into_iter()
        .filter(|f| f["code"] == "git_command_failed" && f["failure_context"] == ctx)
        .collect()
}

pub fn run_json_bounded(ws: &Path, extra_args: &[&str]) -> (i32, Value) {
    let started = Instant::now();
    let mut child = Command::new(super::BIN)
        .args(["--json", "--timeout", "2"])
        .args(extra_args)
        .arg(ws)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let limit = Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("scan hung on special file");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = child.wait_with_output().unwrap();
    let code = status.code().expect("exit code");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(Some(code as i64), json["exit_code"].as_i64());
    (code, json)
}

/// Makes the bare repository `origin` in a new folder, clones it to `dest`, commits `file` and
/// pushes `main`.
pub fn pushed_clone(origin: &Path, dest: &Path, file: &str, content: &str, message: &str) {
    fs::create_dir_all(origin).unwrap();
    git(origin, &["init", "--bare", "-b", "main"]);
    git(
        origin.parent().unwrap(),
        &["clone", origin.to_str().unwrap(), dest.to_str().unwrap()],
    );
    fs::write(dest.join(file), content).unwrap();
    git(dest, &["add", file]);
    git(dest, &["commit", "-m", message]);
    git(dest, &["push", "-u", "origin", "main"]);
}

pub struct Fixture {
    _tmp: TempDir,
    pub root: PathBuf,
    pub ws: PathBuf,
    pub app: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        Self::with_name("app")
    }

    pub fn with_name(name: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("workspace");
        let app = ws.join(name);
        fs::create_dir_all(&ws).unwrap();
        pushed_clone(
            &root.join("origin.git"),
            &app,
            "README.md",
            "hello\n",
            "first",
        );
        Self {
            _tmp: tmp,
            root,
            ws,
            app,
        }
    }

    pub fn create_unpushed_branch(&self, name: &str) {
        git(&self.app, &["checkout", "-b", name]);
        git(&self.app, &["commit", "--allow-empty", "-m", "unpushed"]);
        git(&self.app, &["checkout", "main"]);
    }

    pub fn create_stash(&self, msg: &str) {
        fs::write(self.app.join("README.md"), format!("stashed: {msg}\n")).unwrap();
        git(&self.app, &["stash", "push", "-m", msg]);
    }

    pub fn add_detached_worktree(&self, path: &Path) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        git(
            &self.app,
            &["worktree", "add", "--detach", path.to_str().unwrap()],
        );
        fs::write(path.join("work.txt"), "unpushed\n").unwrap();
        git(path, &["add", "work.txt"]);
        git(path, &["commit", "-m", "unpushed detached commit"]);
        path.to_path_buf()
    }

    pub fn add_branch_worktree(&self, name: &str, path: &Path) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        git(
            &self.app,
            &["worktree", "add", "-b", name, path.to_str().unwrap()],
        );
        fs::write(path.join("branch.txt"), "branch work\n").unwrap();
        git(path, &["add", "branch.txt"]);
        git(path, &["commit", "-m", "unpushed branch commit"]);
        path.to_path_buf()
    }
}

/// A bare hub `<ws>/<name>.git`, cloned from an origin that holds one commit on `main`.
pub fn init_bare_repo_in(root: &Path, ws: &Path, name: &str) -> PathBuf {
    let origin = root.join(format!("{name}-origin.git"));
    let seed = root.join(format!("{name}-seed"));
    let hub = ws.join(format!("{name}.git"));
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    git(
        root,
        &["clone", origin.to_str().unwrap(), seed.to_str().unwrap()],
    );
    fs::write(seed.join("README.md"), "seed\n").unwrap();
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-m", "initial"]);
    git(&seed, &["push", "-u", "origin", "main"]);
    git(
        root,
        &[
            "clone",
            "--bare",
            origin.to_str().unwrap(),
            hub.to_str().unwrap(),
        ],
    );
    git(
        &hub,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git(&hub, &["fetch", "origin"]);
    hub
}
