use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use thiserror::Error;

use crate::collectors::{canonical_path, is_possible_local_config};
use crate::model::{BaseAheadBehind, DirtyBreakdown, Replacement};

#[derive(Debug, Error)]
pub enum GitError {
    #[error("failed to spawn git: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("git command timed out after {0:?}")]
    Timeout(Duration),
    #[error("git exited with status {0:?}")]
    NonZero(Option<i32>),
    #[error("status skipped because a repository filter could execute")]
    UnsafeFilter,
    #[error("status would enter a submodule whose filter could execute")]
    UnsafeSubmoduleFilter,
    #[error("git produced malformed output: {0}")]
    MalformedOutput(&'static str),
}

/// Hardened read-only, local-only Git configuration overrides applied to every invocation.
pub const HARDENED_GIT_ARGS: &[&str] = &[
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.sshCommand=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.pager=cat",
    "-c",
    "core.askPass=",
    "-c",
    "credential.helper=",
    "-c",
    "diff.external=",
    "-c",
    "gc.auto=0",
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "safe.bareRepository=all",
    "-c",
    "submodule.recurse=false",
    // `git log` and `git stash list` would otherwise run the configured `gpg.program`.
    "-c",
    "log.showSignature=false",
];

/// Keeps `git status` out of submodule work trees. Moved submodule HEADs are still reported.
pub const IGNORE_SUBMODULE_CONTENTS: &str = "--ignore-submodules=dirty";

/// Runs a prepared command with bounded execution and pipe draining.
pub fn run_output_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, GitError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    // Keep ownership of Child until it is reaped, including on minimal Linux
    // systems without an external kill executable. Pipe EOF normally wakes us.
    let start = std::time::Instant::now();
    let (tx, rx) = mpsc::channel();
    let drain = |mut pipe: Box<dyn Read + Send>, stdout: bool| {
        let tx = tx.clone();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
            let _ = tx.send((stdout, result));
        });
    };
    drain(Box::new(stdout_pipe.take().expect("piped stdout")), true);
    drain(Box::new(stderr_pipe.take().expect("piped stderr")), false);
    drop(tx);
    let mut stdout = None;
    let mut stderr = None;
    let status = loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            if child.try_wait()?.is_none() {
                child.kill()?;
                child.wait()?;
            }
            return Err(GitError::Timeout(timeout));
        }
        if stdout.is_some() && stderr.is_some() {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            thread::sleep(remaining.min(Duration::from_millis(1)));
        } else {
            match rx.recv_timeout(remaining) {
                Ok((true, data)) => stdout = Some(data),
                Ok((false, data)) => stderr = Some(data),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    child.wait()?;
                    return Err(GitError::MalformedOutput("pipe reader stopped"));
                }
            }
        }
    };
    let stdout = stdout.expect("stdout received")?;
    let stderr = stderr.expect("stderr received")?;

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Minimum Git version required for `git worktree list --porcelain -z` and
/// `git rev-parse --path-format=absolute`.
pub const MIN_GIT_VERSION: (u32, u32) = (2, 36);
pub const MIN_GIT_VERSION_STR: &str = "2.36";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: Option<u32>,
}

impl GitVersion {
    pub fn is_supported(self) -> bool {
        (self.major, self.minor) >= MIN_GIT_VERSION
    }
}

impl fmt::Display for GitVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.patch {
            Some(patch) => write!(f, "{}.{}.{}", self.major, self.minor, patch),
            None => write!(f, "{}.{}", self.major, self.minor),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GitRunner {
    pub timeout: Duration,
    pub git_bin: PathBuf,
    /// The user's own `core.excludesFile`, applied to `git status`.
    user_excludes_file: Option<OsString>,
    /// When set, commands run directly in this Git directory set `GIT_DIR` to it and
    /// `GIT_WORK_TREE=.` so a missing `core.worktree` in a removed submodule does not fail.
    worktree_override_dir: Option<PathBuf>,
    inspected: Arc<Mutex<BTreeSet<PathBuf>>>,
    possible_old_git: Arc<AtomicBool>,
    git_version: Arc<OnceLock<Option<GitVersion>>>,
}

/// Settings in one repository's config that change how `git status` may be run.
#[derive(Debug, Default)]
struct StatusConfig {
    has_filter: bool,
    sets_excludes_file: bool,
}

impl GitRunner {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            git_bin: PathBuf::from("git"),
            user_excludes_file: None,
            worktree_override_dir: None,
            inspected: Arc::default(),
            possible_old_git: Arc::default(),
            git_version: Arc::default(),
        }
    }

    pub fn with_git_bin(timeout: Duration, git_bin: PathBuf) -> Self {
        Self {
            timeout,
            git_bin,
            user_excludes_file: None,
            worktree_override_dir: None,
            inspected: Arc::default(),
            possible_old_git: Arc::default(),
            git_version: Arc::default(),
        }
    }

    /// Returns a clone sharing this runner's state that sets `GIT_DIR` and `GIT_WORK_TREE=.`
    /// only when invoked directly in `git_dir`, without weakening any other protection.
    pub fn with_worktree_override(&self, git_dir: &Path) -> Self {
        let mut cloned = self.clone();
        cloned.worktree_override_dir = Some(git_dir.to_path_buf());
        cloned
    }

    /// Marks that a check failed in a way an older Git version could explain.
    pub fn note_possible_old_git(&self) {
        self.possible_old_git.store(true, Ordering::Relaxed);
    }

    /// Whether any check failed in a way an older Git version could explain.
    pub fn should_check_git_version(&self) -> bool {
        self.possible_old_git.load(Ordering::Relaxed)
    }

    /// Runs `git --version` at most once per `GitRunner`, outside any scanned repository,
    /// using this runner's hardened flags, sanitized environment, binary, and timeout.
    pub fn git_version(&self) -> Option<GitVersion> {
        *self.git_version.get_or_init(|| {
            #[cfg(unix)]
            let safe_dir = PathBuf::from("/");
            #[cfg(not(unix))]
            let safe_dir = std::env::temp_dir();

            let mut cmd = self.base_command(&safe_dir, false);
            // Omit `--no-optional-locks` (Git 2.15+) so even older Git binaries can answer
            // `--version`; `GIT_OPTIONAL_LOCKS=0` is still set in the environment and
            // `GIT_DIR=/dev/null` keeps any repository out of this lookup.
            cmd.args(
                HARDENED_GIT_ARGS
                    .iter()
                    .copied()
                    .filter(|&arg| arg != "--no-optional-locks"),
            )
            .env("GIT_DIR", "/dev/null")
            .arg("--version");
            let output = run_output_with_timeout(cmd, self.timeout).ok()?;
            if !output.status.success() {
                return None;
            }
            parse_git_version(&output.stdout).ok()
        })
    }

    fn record(&self, dir: &Path) {
        self.inspected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.to_path_buf());
    }

    /// Every directory `git` was run in or sent into, for checks that span repositories.
    pub fn inspected_dirs(&self) -> BTreeSet<PathBuf> {
        self.inspected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reads `core.excludesFile` from the user's own Git config, the one setting taken from
    /// there, so files they ignore everywhere are not reported as untracked. If it cannot be
    /// read, those files are reported rather than hidden.
    pub fn with_user_excludes(mut self) -> Self {
        let mut cmd = self.command(Path::new("."), true);
        // No repository takes part in this lookup.
        cmd.env("GIT_DIR", "/dev/null").args([
            "config",
            "-z",
            "--type=path",
            "--get",
            "core.excludesFile",
        ]);
        self.user_excludes_file = run_output_with_timeout(cmd, self.timeout)
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| parse_config_path(&out.stdout).ok());
        self
    }

    /// Runs `git` with hardened read-only, local-only flags, sanitized env, and a timeout,
    /// returning the raw `Output` so callers can distinguish specific non-zero exit codes
    /// and empty output (never log raw stderr).
    pub fn run_output(&self, dir: &Path, args: &[&str]) -> Result<Output, GitError> {
        // Status can invoke clean/process drivers even with hooks and fsmonitor disabled.
        // It also runs a second `git status` in each submodule, which reads that
        // submodule's own config.
        self.record(dir);
        let mut excludes_file = None;
        if args.first() == Some(&"status") {
            if self
                .worktree_override_dir
                .as_deref()
                .is_some_and(|ov| ov == dir)
            {
                return Err(GitError::MalformedOutput(
                    "git status refused on checkoutless git directory",
                ));
            }
            let config = self.status_config(dir)?;
            if config.has_filter {
                return Err(GitError::UnsafeFilter);
            }
            if !args.contains(&IGNORE_SUBMODULE_CONTENTS) && self.submodule_filter_possible(dir)? {
                return Err(GitError::UnsafeSubmoduleFilter);
            }
            // Command-line config would override the repository's own choice.
            if !config.sets_excludes_file {
                excludes_file = self.user_excludes_file.as_ref();
            }
        }
        let mut cmd = self.command(dir, false);
        if let Some(path) = excludes_file {
            let mut setting = OsString::from("core.excludesFile=");
            setting.push(path);
            cmd.arg("-c").arg(setting);
        }
        cmd.args(args);
        run_output_with_timeout(cmd, self.timeout)
    }

    /// `git` with hardened flags and a sanitized environment. System and user config stay
    /// out unless `with_user_config` is set.
    fn command(&self, dir: &Path, with_user_config: bool) -> Command {
        let mut cmd = self.base_command(dir, with_user_config);
        if self
            .worktree_override_dir
            .as_deref()
            .is_some_and(|ov| ov == dir)
        {
            cmd.env("GIT_DIR", dir).env("GIT_WORK_TREE", ".");
        }
        cmd.args(HARDENED_GIT_ARGS);
        cmd
    }

    fn base_command(&self, dir: &Path, with_user_config: bool) -> Command {
        let mut cmd = Command::new(&self.git_bin);
        cmd.current_dir(dir)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_PAGER", "cat")
            .env("GIT_ASKPASS", "")
            .env("SSH_ASKPASS", "")
            .env("GIT_SSH_COMMAND", "false")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_NAMESPACE")
            .env_remove("GIT_SUPER_PREFIX")
            .env_remove("GIT_CONFIG")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_SSH");
        if !with_user_config {
            cmd.env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null");
        }
        cmd
    }

    /// Inspects only key names, including worktree config and conditional includes.
    fn status_config(&self, dir: &Path) -> Result<StatusConfig, GitError> {
        match self.run_bytes(
            dir,
            &[
                "config",
                "--includes",
                "--name-only",
                "--get-regexp",
                r"^(filter\..*\.(clean|process|smudge)|core\.excludesfile)$",
            ],
        ) {
            Ok(names) => {
                let is_excludes = |name: &[u8]| name == b"core.excludesfile";
                let mut names = names.split(|&b| b == b'\n').filter(|name| !name.is_empty());
                Ok(StatusConfig {
                    has_filter: names.clone().any(|name| !is_excludes(name)),
                    sets_excludes_file: names.any(is_excludes),
                })
            }
            Err(GitError::NonZero(Some(1))) => Ok(StatusConfig::default()), // no matching keys
            Err(error) => Err(error),
        }
    }

    /// Whether any checked-out submodule below `dir` configures a filter, or cannot be
    /// inspected well enough to rule one out.
    fn submodule_filter_possible(&self, dir: &Path) -> Result<bool, GitError> {
        let list = |repo: &Path| {
            self.run_bytes(repo, &["ls-files", "--stage", "-z"])
                .and_then(|bytes| parse_gitlink_paths(&bytes))
                .map(|links| {
                    links
                        .into_iter()
                        .map(|link| repo.join(link))
                        .filter(|path| std::fs::symlink_metadata(path.join(".git")).is_ok())
                        // `git status` looks into each of these, even one not listed itself.
                        .inspect(|path| self.record(path))
                        .collect::<Vec<PathBuf>>()
                })
        };
        let mut pending = list(dir)?;
        while let Some(submodule) = pending.pop() {
            if self
                .status_config(&submodule)
                .map_or(true, |config| config.has_filter)
            {
                return Ok(true);
            }
            match list(&submodule) {
                Ok(nested) => pending.extend(nested),
                Err(_) => return Ok(true),
            }
        }
        Ok(false)
    }

    /// Runs `git` with hardened read-only, local-only flags, sanitized env, and a timeout.
    pub fn run_bytes(&self, dir: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
        let output = self.run_output(dir, args)?;
        if !output.status.success() {
            return Err(GitError::NonZero(output.status.code()));
        }
        Ok(output.stdout)
    }
}

fn strip_single_trailing_newline(bytes: &[u8]) -> &[u8] {
    if let Some(stripped) = bytes.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"\n") {
        stripped
    } else {
        bytes
    }
}

pub(crate) fn bytes_to_pathbuf(bytes: &[u8]) -> Result<PathBuf, GitError> {
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(GitError::MalformedOutput("empty or NUL path"));
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        let s =
            std::str::from_utf8(bytes).map_err(|_| GitError::MalformedOutput("non-UTF-8 path"))?;
        Ok(PathBuf::from(s))
    }
}

/// Parses `git --version` output, such as `git version 2.39.5 (Apple Git-154)`,
/// `git version 2.35.1.windows.2`, or `git version 2.36.0-rc1`.
pub fn parse_git_version(out: &[u8]) -> Result<GitVersion, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in git version"));
    }
    let text =
        std::str::from_utf8(out).map_err(|_| GitError::MalformedOutput("non-UTF-8 git version"))?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line.chars().any(char::is_control) {
        return Err(GitError::MalformedOutput("control char in git version"));
    }
    let Some(rest) = line.strip_prefix("git version ") else {
        return Err(GitError::MalformedOutput("missing git version prefix"));
    };
    let token = rest
        .split_whitespace()
        .next()
        .filter(|tok| !tok.is_empty() && rest.starts_with(tok))
        .ok_or(GitError::MalformedOutput("empty git version token"))?;

    fn take_digits(s: &str) -> Result<(u32, &str), GitError> {
        let len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 {
            return Err(GitError::MalformedOutput("missing git version number"));
        }
        let num = s[..len]
            .parse::<u32>()
            .map_err(|_| GitError::MalformedOutput("git version number overflow"))?;
        Ok((num, &s[len..]))
    }

    let (major, after_major) = take_digits(token)?;
    let Some(from_minor) = after_major.strip_prefix('.') else {
        return Err(GitError::MalformedOutput("missing minor git version"));
    };
    let (minor, after_minor) = take_digits(from_minor)?;
    let patch = if let Some(from_patch) = after_minor.strip_prefix('.') {
        let (patch_num, after_patch) = take_digits(from_patch)?;
        if !after_patch.is_empty()
            && !(after_patch.starts_with(['.', '-', '+']) && after_patch.len() > 1)
        {
            return Err(GitError::MalformedOutput("malformed git patch version"));
        }
        Some(patch_num)
    } else if after_minor.is_empty()
        || (after_minor.starts_with(['-', '+']) && after_minor.len() > 1)
    {
        None
    } else {
        return Err(GitError::MalformedOutput("malformed git minor version"));
    };

    Ok(GitVersion {
        major,
        minor,
        patch,
    })
}

/// Parses `git ls-files --stage -z` and returns the paths of gitlinks (submodules).
pub fn parse_gitlink_paths(out: &[u8]) -> Result<Vec<PathBuf>, GitError> {
    if out.is_empty() {
        return Ok(Vec::new());
    }
    let Some(records) = out.strip_suffix(b"\0") else {
        return Err(GitError::MalformedOutput(
            "ls-files output missing NUL terminator",
        ));
    };
    let mut paths = Vec::new();
    for record in records.split(|&b| b == 0) {
        let Some(tab) = record.iter().position(|&b| b == b'\t') else {
            return Err(GitError::MalformedOutput("missing tab in ls-files record"));
        };
        if record.starts_with(b"160000 ") {
            paths.push(bytes_to_pathbuf(&record[tab + 1..])?);
        }
    }
    Ok(paths)
}

/// Parses `git config -z --type=path --get` output. An empty value is a valid setting.
pub fn parse_config_path(out: &[u8]) -> Result<OsString, GitError> {
    let Some(value) = out.strip_suffix(b"\0") else {
        return Err(GitError::MalformedOutput("config path missing NUL"));
    };
    if value.is_empty() {
        return Ok(OsString::new());
    }
    bytes_to_pathbuf(value).map(PathBuf::into_os_string)
}

/// Parses `git rev-parse --is-inside-work-tree`.
pub fn parse_inside_work_tree(out: &[u8]) -> Result<bool, GitError> {
    match strip_single_trailing_newline(out) {
        b"true" => Ok(true),
        b"false" => Ok(false),
        _ => Err(GitError::MalformedOutput("unexpected work tree answer")),
    }
}

/// Parses `git symbolic-ref HEAD` on exit 0.
pub fn parse_symbolic_ref(out: &[u8]) -> Result<String, GitError> {
    let name = std::str::from_utf8(strip_single_trailing_newline(out))
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 symbolic ref"))?;
    if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GitError::MalformedOutput("invalid symbolic ref"));
    }
    Ok(name.to_owned())
}

/// Parses `git rev-parse --path-format=absolute` output for a single existing directory
/// (`--git-common-dir`, `--git-dir` or `--show-toplevel`).
pub fn parse_absolute_dir(out: &[u8]) -> Result<PathBuf, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in directory path"));
    }
    let line = strip_single_trailing_newline(out);
    if line.is_empty() {
        return Err(GitError::MalformedOutput("empty directory path"));
    }
    if line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(GitError::MalformedOutput("multi-line directory path"));
    }
    let path = bytes_to_pathbuf(line)?;
    if !path.is_absolute() {
        return Err(GitError::MalformedOutput("non-absolute directory path"));
    }
    if !path.is_dir() {
        return Err(GitError::MalformedOutput(
            "path is not an existing directory",
        ));
    }
    Ok(canonical_path(&path))
}

/// Parses `git remote`. Empty output is legitimate (no configured remotes).
pub fn parse_remotes(out: &[u8]) -> Result<Vec<String>, GitError> {
    if out.is_empty() {
        return Ok(Vec::new());
    }
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in git remote output"));
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 git remote output"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if body.is_empty() {
        return Err(GitError::MalformedOutput("blank line in git remote output"));
    }
    let mut remotes = Vec::new();
    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(GitError::MalformedOutput("invalid remote name"));
        }
        remotes.push(line.to_owned());
    }
    Ok(remotes)
}

/// Parses `git config --get-all remote.<name>.fetch` on exit 0.
pub fn parse_fetch_refspecs(out: &[u8]) -> Result<Vec<String>, GitError> {
    if out.is_empty() {
        return Ok(Vec::new());
    }
    if out.contains(&0) {
        return Err(GitError::MalformedOutput(
            "NUL byte in fetch refspec output",
        ));
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 fetch refspec output"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if body.is_empty() {
        return Err(GitError::MalformedOutput(
            "blank line in fetch refspec output",
        ));
    }
    let mut specs = Vec::new();
    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(GitError::MalformedOutput("invalid fetch refspec value"));
        }
        specs.push(line.to_owned());
    }
    Ok(specs)
}

/// Parses `git stash list`. Empty output is legitimate (0 stashes).
/// Each non-empty line must follow Git's `stash@{<index>}:` reflog format.
pub fn parse_stash_list(out: &[u8]) -> Result<usize, GitError> {
    if out.is_empty() {
        return Ok(0);
    }
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in stash list output"));
    }
    let body = strip_single_trailing_newline(out);
    if body.is_empty() {
        return Err(GitError::MalformedOutput("blank line in stash list output"));
    }
    let mut count = 0usize;
    for raw_line in body.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some(rest) = line.strip_prefix(b"stash@{") else {
            return Err(GitError::MalformedOutput("malformed stash list entry"));
        };
        let digit_len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if digit_len == 0 || !rest[digit_len..].starts_with(b"}:") {
            return Err(GitError::MalformedOutput("malformed stash index format"));
        }
        count += 1;
    }
    Ok(count)
}

/// Parses `git for-each-ref --format=%(refname) refs/stash` for pure bare stores.
pub fn parse_bare_stash_ref(out: &[u8]) -> Result<bool, GitError> {
    if out.is_empty() {
        return Ok(false);
    }
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in stash ref check"));
    }
    let body = strip_single_trailing_newline(out);
    if body == b"refs/stash" {
        Ok(true)
    } else {
        Err(GitError::MalformedOutput("unexpected refs/stash output"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchRef {
    pub full_ref: String,
    pub upstream: String,
    pub committer_unix: Option<i64>,
}

fn parse_unix_timestamp_str(s: &str) -> Result<i64, GitError> {
    if s.is_empty() {
        return Err(GitError::MalformedOutput("empty unix timestamp"));
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GitError::MalformedOutput("non-numeric unix timestamp"));
    }
    s.parse::<i64>()
        .map_err(|_| GitError::MalformedOutput("unix timestamp overflow"))
}

/// Parses `git log -1 --format=%ct HEAD` output. Must be a single integer Unix timestamp line.
pub fn parse_unix_timestamp(out: &[u8]) -> Result<i64, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in unix timestamp"));
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 unix timestamp"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    parse_unix_timestamp_str(body)
}

/// Parses batched `git log --no-walk --format=%H%x09%ct <oids...> --` output.
/// Must contain at least one `<oid>\t<unix_ts>` line with 40- or 64-char hex OIDs.
pub fn parse_commit_timestamps(out: &[u8]) -> Result<BTreeMap<String, i64>, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in commit timestamps"));
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 commit timestamps"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if body.is_empty() {
        return Err(GitError::MalformedOutput("empty commit timestamps output"));
    }
    let mut map = BTreeMap::new();
    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some((oid, ts_str)) = line.split_once('\t') else {
            return Err(GitError::MalformedOutput(
                "missing tab in commit timestamps output",
            ));
        };
        if ts_str.contains('\t') {
            return Err(GitError::MalformedOutput(
                "extra tab in commit timestamps output",
            ));
        }
        if !(oid.len() == 40 || oid.len() == 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GitError::MalformedOutput(
                "invalid commit oid in commit timestamps output",
            ));
        }
        let ts = parse_unix_timestamp_str(ts_str)?;
        map.insert(oid.to_ascii_lowercase(), ts);
    }
    Ok(map)
}

/// Parses `git rev-parse --verify --quiet --end-of-options <REF>^{commit}` output on exit 0.
/// Must be a single 40-char (SHA-1) or 64-char (SHA-256) hexadecimal commit object ID.
pub fn parse_commit_oid(out: &[u8]) -> Result<String, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in commit oid"));
    }
    let text =
        std::str::from_utf8(out).map_err(|_| GitError::MalformedOutput("non-UTF-8 commit oid"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if !(body.len() == 40 || body.len() == 64) || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GitError::MalformedOutput("invalid commit oid"));
    }
    Ok(body.to_owned())
}

/// Parses `git rev-list --left-right --count <base_oid>...<tip>` output.
/// Git emits `<behind>\t<ahead>\n` where left is base-only (behind) and right is tip-only (ahead).
pub fn parse_rev_list_left_right_count(out: &[u8]) -> Result<BaseAheadBehind, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput(
            "NUL byte in rev-list left-right count",
        ));
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 rev-list left-right count"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let Some((left_str, right_str)) = body.split_once('\t') else {
        return Err(GitError::MalformedOutput(
            "missing tab in rev-list left-right count",
        ));
    };
    if left_str.is_empty()
        || right_str.is_empty()
        || !left_str.bytes().all(|b| b.is_ascii_digit())
        || !right_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(GitError::MalformedOutput(
            "non-numeric rev-list left-right count",
        ));
    }
    let behind = left_str
        .parse::<usize>()
        .map_err(|_| GitError::MalformedOutput("rev-list behind count overflow"))?;
    let ahead = right_str
        .parse::<usize>()
        .map_err(|_| GitError::MalformedOutput("rev-list ahead count overflow"))?;
    Ok(BaseAheadBehind { ahead, behind })
}

fn parse_for_each_ref_branches_inner(
    out: &[u8],
    expect_committer_unix: bool,
) -> Result<Vec<BranchRef>, GitError> {
    if out.is_empty() {
        return Ok(Vec::new());
    }
    let trimmed_end = strip_single_trailing_newline(out);
    let Some(records_bytes) = trimmed_end.strip_suffix(b"\0") else {
        return Err(GitError::MalformedOutput(
            "for-each-ref output missing NUL terminator",
        ));
    };

    let mut branches = Vec::new();
    for (idx, raw) in records_bytes.split(|&b| b == 0).enumerate() {
        let rec_bytes = if idx > 0 {
            raw.strip_prefix(b"\r\n")
                .or_else(|| raw.strip_prefix(b"\n"))
                .unwrap_or(raw)
        } else {
            raw
        };
        if rec_bytes.contains(&b'\n') || rec_bytes.contains(&b'\r') {
            return Err(GitError::MalformedOutput(
                "embedded newline in for-each-ref record",
            ));
        }
        let rec = std::str::from_utf8(rec_bytes)
            .map_err(|_| GitError::MalformedOutput("non-UTF-8 for-each-ref record"))?;
        let Some((full_ref, rest)) = rec.split_once('\t') else {
            return Err(GitError::MalformedOutput(
                "missing tab delimiter in for-each-ref record",
            ));
        };
        let (upstream, committer_unix) = if expect_committer_unix {
            let Some((up, ts_str)) = rest.split_once('\t') else {
                return Err(GitError::MalformedOutput(
                    "missing committer timestamp in for-each-ref record",
                ));
            };
            if ts_str.contains('\t') {
                return Err(GitError::MalformedOutput(
                    "extra tab delimiter in for-each-ref record",
                ));
            }
            (up, Some(parse_unix_timestamp_str(ts_str)?))
        } else {
            if rest.contains('\t') {
                return Err(GitError::MalformedOutput(
                    "extra tab delimiter in for-each-ref record",
                ));
            }
            (rest, None)
        };
        let Some(short) = full_ref.strip_prefix("refs/heads/") else {
            return Err(GitError::MalformedOutput(
                "branch ref missing refs/heads/ prefix",
            ));
        };
        if short.is_empty()
            || full_ref
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(GitError::MalformedOutput("invalid branch ref name"));
        }
        if upstream
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(GitError::MalformedOutput("invalid upstream ref name"));
        }
        branches.push(BranchRef {
            full_ref: full_ref.to_owned(),
            upstream: upstream.to_owned(),
            committer_unix,
        });
    }

    Ok(branches)
}

/// Parses `git for-each-ref --format=%(refname)%09%(upstream:short)%00 refs/heads`.
/// Empty output is legitimate (unborn repository with no local branch refs).
pub fn parse_for_each_ref_branches(out: &[u8]) -> Result<Vec<BranchRef>, GitError> {
    parse_for_each_ref_branches_inner(out, false)
}

/// Parses `git for-each-ref --format=%(refname)%09%(upstream:short)%09%(committerdate:unix)%00 refs/heads`.
/// Empty output is legitimate (unborn repository with no local branch refs).
pub fn parse_for_each_ref_branches_with_committer(out: &[u8]) -> Result<Vec<BranchRef>, GitError> {
    parse_for_each_ref_branches_inner(out, true)
}

/// Parses `git rev-list --count ...` output. Must be a single non-negative integer line.
pub fn parse_rev_list_count(out: &[u8]) -> Result<usize, GitError> {
    if out.contains(&0) {
        return Err(GitError::MalformedOutput("NUL byte in rev-list count"));
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| GitError::MalformedOutput("non-UTF-8 rev-list count"))?;
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GitError::MalformedOutput("non-numeric rev-list count"));
    }
    body.parse::<usize>()
        .map_err(|_| GitError::MalformedOutput("rev-list count overflow"))
}

/// Pre-resolved checkout override applied to a `PorcelainWorktree` entry before auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckoutOverride {
    /// Submodule without a checkout folder (`core.worktree` unset, missing, or pointing elsewhere).
    NoCheckout,
    /// Checkout folder or its `.git` entry could not be read due to permissions or I/O error.
    Unreadable,
    /// Checkout folder and `.git` are readable, but `.git` does not lead to a valid Git directory.
    Unconfirmed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PorcelainWorktree {
    pub path: PathBuf,
    pub bare: bool,
    pub detached: bool,
    pub prunable: bool,
    pub head_unborn: bool,
    pub head_oid: Option<String>,
    pub branch: Option<String>,
    /// Never set by Git: the folder no longer holds this registration's checkout, and these
    /// fields are what the registration still records.
    pub replaced: Option<Replacement>,
    /// Never set by Git: this replaced registration's folder is also listed by the entry
    /// with this path, which stands for the checkout there.
    pub shares_folder_with: Option<PathBuf>,
    /// Never set by the parser: the path a linked registration is listed at, on the entry
    /// that stands for that registration.
    pub registered: Option<PathBuf>,
    /// Never set by the parser: Git could not read this linked registration's `HEAD`.
    pub head_damaged: bool,
    /// Never set by the parser: with `head_damaged`, the record itself is intact and names a
    /// branch that could not be read.
    pub branch_damaged: bool,
    /// Never set by the parser: path of the damaged record file matched on disk, for
    /// unredacted reporting.
    pub damaged_record_path: Option<PathBuf>,
    /// Never set by the parser: pre-resolved checkout override when the folder is absent,
    /// unreadable (permission/I/O error), or unconfirmed (malformed/dangling `.git`).
    pub checkout_override: Option<CheckoutOverride>,
}

/// Parses `git worktree list --porcelain -z`.
///
/// Older Git lists a linked worktree with a blank `gitdir` file at an empty path. That entry
/// is left out, so the others can still be read: the check of the records on disk reports it.
/// A valid Git store always emits at least one NUL-terminated stanza ending with `\0\0`.
pub fn parse_worktree_porcelain_z(out: &[u8]) -> Result<Vec<PorcelainWorktree>, GitError> {
    if out.is_empty() {
        return Err(GitError::MalformedOutput("empty worktree list output"));
    }
    if !out.ends_with(b"\0\0") {
        return Err(GitError::MalformedOutput(
            "worktree list output missing NUL stanza terminator",
        ));
    }

    let mut list = Vec::new();
    let mut cur: Option<PorcelainWorktree> = None;

    // Exclude the very last NUL so each stanza ends with a single empty token.
    for raw in out[..out.len() - 1].split(|&b| b == 0) {
        if raw.is_empty() {
            let Some(wt) = cur.take() else {
                return Err(GitError::MalformedOutput(
                    "empty stanza in worktree list output",
                ));
            };
            list.push(wt);
            continue;
        }

        if cur.is_none() {
            let Some(path_bytes) = raw.strip_prefix(b"worktree ") else {
                return Err(GitError::MalformedOutput(
                    "worktree stanza does not start with worktree path",
                ));
            };
            let blank_linked = path_bytes.is_empty() && !list.is_empty();
            let path = if blank_linked {
                PathBuf::new()
            } else {
                bytes_to_pathbuf(path_bytes)?
            };
            if !path.is_absolute() && !blank_linked {
                return Err(GitError::MalformedOutput(
                    "worktree path in porcelain output is not absolute",
                ));
            }
            cur = Some(PorcelainWorktree {
                path,
                bare: false,
                detached: false,
                prunable: false,
                head_unborn: false,
                head_oid: None,
                branch: None,
                replaced: None,
                shares_folder_with: None,
                registered: None,
                head_damaged: false,
                branch_damaged: false,
                damaged_record_path: None,
                checkout_override: None,
            });
            continue;
        }

        let wt = cur.as_mut().expect("checked is_some above");
        if raw == b"bare" {
            wt.bare = true;
        } else if raw == b"detached" {
            wt.detached = true;
        } else if raw == b"prunable" || raw.starts_with(b"prunable ") {
            wt.prunable = true;
        } else if raw == b"locked" || raw.starts_with(b"locked ") {
            // Valid attribute; tracked for porcelain validation only.
        } else if let Some(sha) = raw.strip_prefix(b"HEAD ") {
            if sha.is_empty() || !sha.iter().all(|b| b.is_ascii_hexdigit()) {
                return Err(GitError::MalformedOutput(
                    "invalid HEAD oid in worktree list",
                ));
            }
            if sha.iter().all(|&b| b == b'0') {
                wt.head_unborn = true;
                wt.head_oid = None;
            } else {
                let oid = std::str::from_utf8(sha).map_err(|_| {
                    GitError::MalformedOutput("non-UTF-8 HEAD oid in worktree list")
                })?;
                wt.head_oid = Some(oid.to_ascii_lowercase());
            }
        } else if let Some(branch) = raw.strip_prefix(b"branch ") {
            let b_str = std::str::from_utf8(branch)
                .map_err(|_| GitError::MalformedOutput("non-UTF-8 branch in worktree list"))?;
            if b_str.is_empty() || b_str.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(GitError::MalformedOutput(
                    "invalid branch ref in worktree list",
                ));
            }
            wt.branch = Some(b_str.to_owned());
        } else {
            return Err(GitError::MalformedOutput(
                "unrecognized attribute in worktree porcelain output",
            ));
        }
    }

    if cur.is_some() || list.is_empty() {
        return Err(GitError::MalformedOutput("incomplete worktree list output"));
    }
    list.retain(|wt| !wt.path.as_os_str().is_empty());

    Ok(list)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusCounts {
    pub dirty: usize,
    pub dirty_breakdown: DirtyBreakdown,
    pub local_config: usize,
    pub local_config_names: Vec<String>,
    pub unclassified_ignored: usize,
}

fn is_valid_porcelain_xy(x: u8, y: u8) -> bool {
    if (x == b'?' && y == b'?') || (x == b'!' && y == b'!') {
        return true;
    }
    if x == b' ' && y == b' ' {
        return false;
    }
    let valid = |b: u8| matches!(b, b' ' | b'M' | b'T' | b'A' | b'D' | b'R' | b'C' | b'U');
    valid(x) && valid(y)
}

fn is_unmerged_xy(x: u8, y: u8) -> bool {
    matches!(
        (x, y),
        (b'D', b'D')
            | (b'A', b'A')
            | (b'A', b'U')
            | (b'U', b'A')
            | (b'D', b'U')
            | (b'U', b'D')
            | (b'U', b'U')
    ) || x == b'U'
        || y == b'U'
}

/// Parses `git status --porcelain=v1 -z --ignored=matching --untracked-files=normal`.
/// Empty output is legitimate (clean worktree with no dirty or ignored entries).
pub fn parse_status_porcelain_z(
    out: &[u8],
    rebuildable: &BTreeSet<String>,
    extra_local_patterns: &[String],
) -> Result<StatusCounts, GitError> {
    if out.is_empty() {
        return Ok(StatusCounts::default());
    }
    let Some(trimmed) = out.strip_suffix(b"\0") else {
        return Err(GitError::MalformedOutput(
            "status output missing NUL terminator",
        ));
    };

    let mut counts = StatusCounts::default();
    let tokens: Vec<&[u8]> = trimmed.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.len() < 4 || tok[2] != b' ' {
            return Err(GitError::MalformedOutput(
                "malformed status porcelain entry",
            ));
        }
        let x = tok[0];
        let y = tok[1];
        if !is_valid_porcelain_xy(x, y) {
            return Err(GitError::MalformedOutput("invalid status porcelain code"));
        }
        if x == b'!' && y == b'!' {
            let path_str = String::from_utf8_lossy(&tok[3..]);
            let trimmed_path = path_str.trim_end_matches('/');
            let base = Path::new(trimmed_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if is_possible_local_config(&base, extra_local_patterns) {
                counts.local_config += 1;
                if !base.is_empty() {
                    counts.local_config_names.push(base);
                }
            } else if !rebuildable.contains(&base) {
                counts.unclassified_ignored += 1;
            }
            i += 1;
            continue;
        }
        counts.dirty += 1;
        counts.dirty_breakdown.total += 1;
        if x == b'?' && y == b'?' {
            counts.dirty_breakdown.untracked += 1;
            if tok[3..].ends_with(b"/") {
                counts.dirty_breakdown.untracked_dirs += 1;
            }
        } else {
            counts.dirty_breakdown.tracked += 1;
            if is_unmerged_xy(x, y) {
                counts.dirty_breakdown.conflicts += 1;
            } else {
                let staged = x != b' ';
                let unstaged = y != b' ';
                if staged {
                    counts.dirty_breakdown.staged += 1;
                }
                if unstaged {
                    counts.dirty_breakdown.unstaged += 1;
                }
                if staged && unstaged {
                    counts.dirty_breakdown.staged_and_unstaged += 1;
                }
            }
        }
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            if i + 1 >= tokens.len() || tokens[i + 1].is_empty() {
                return Err(GitError::MalformedOutput(
                    "truncated rename/copy status entry",
                ));
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    counts.local_config_names.sort();
    counts.local_config_names.dedup();
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::process::Command;

    #[test]
    fn parse_git_version_real_formats_numeric_ordering_and_malformed() {
        let apple = parse_git_version(b"git version 2.39.5 (Apple Git-154)\n").unwrap();
        assert_eq!(apple.to_string(), "2.39.5");
        assert!(apple.is_supported());

        let windows = parse_git_version(b"git version 2.35.1.windows.2\r\n").unwrap();
        assert_eq!(windows.to_string(), "2.35.1");
        assert!(!windows.is_supported());

        let rc = parse_git_version(b"git version 2.36.0-rc1\n").unwrap();
        assert_eq!(rc.to_string(), "2.36.0");
        assert!(rc.is_supported());

        let dot_rc = parse_git_version(b"git version 2.36.0.rc1\n").unwrap();
        assert_eq!(dot_rc.to_string(), "2.36.0");
        assert!(dot_rc.is_supported());

        // Numeric comparison: 2.9 is older than 2.36 even though "9" > "3".
        let two_nine = parse_git_version(b"git version 2.9\n").unwrap();
        assert_eq!(two_nine.to_string(), "2.9");
        assert!(!two_nine.is_supported());

        let two_nine_five = parse_git_version(b"git version 2.9.5\n").unwrap();
        assert_eq!(two_nine_five.to_string(), "2.9.5");
        assert!(!two_nine_five.is_supported());

        let ancient = parse_git_version(b"git version 1.8.3.1\n").unwrap();
        assert_eq!(ancient.to_string(), "1.8.3");
        assert!(!ancient.is_supported());

        let future = parse_git_version(b"git version 3.0.0\n").unwrap();
        assert_eq!(future.to_string(), "3.0.0");
        assert!(future.is_supported());

        for bad in [
            &b""[..],
            b"\n",
            b"2.35.1\n",
            b"git version\n",
            b"git version \n",
            b"git version  2.35.1\n",
            b"git version unknown\n",
            b"git version 2\n",
            b"git version 2.\n",
            b"git version 2.abc\n",
            b"git version 2.35abc\n",
            b"git version 2.35.\n",
            b"git version 2.35-\n",
            b"git version 2.35.1abc\n",
            b"git version 2.35.1.\n",
            b"git version 2.35.1\nextra\n",
            b"git version 2.35.1\0",
            b"git version 2.35.1 \x1b[31m\n",
            b"git version 99999999999999999999.0.0\n",
            b"git version \xff\xfe\n",
        ] {
            assert!(parse_git_version(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn parse_absolute_dir_valid_and_malformed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let valid_dir = tmp.path().join("repo.git");
        std::fs::create_dir(&valid_dir).unwrap();

        let with_nl = format!("{}\n", valid_dir.display());
        let parsed = parse_absolute_dir(with_nl.as_bytes()).unwrap();
        assert_eq!(parsed, canonical_path(&valid_dir));

        // Empty, whitespace, multi-line, relative, non-existent, and NUL outputs must fail.
        assert!(parse_absolute_dir(b"").is_err());
        assert!(parse_absolute_dir(b"\n").is_err());
        assert!(parse_absolute_dir(b"relative/path/.git\n").is_err());
        assert!(parse_absolute_dir(b"/nonexistent/path/for/straytree/test\n").is_err());
        let multi = format!("{}\nextra\n", valid_dir.display());
        assert!(parse_absolute_dir(multi.as_bytes()).is_err());
        let with_nul = format!("{}\0\n", valid_dir.display());
        assert!(parse_absolute_dir(with_nul.as_bytes()).is_err());
    }

    #[test]
    fn parse_gitlink_paths_returns_only_submodules() {
        let oid = "a".repeat(40);
        let listing =
            format!("100644 {oid} 0\tREADME\0160000 {oid} 0\tlibs/a b\0100755 {oid} 0\t160000 x\0");
        assert_eq!(
            parse_gitlink_paths(listing.as_bytes()).unwrap(),
            vec![PathBuf::from("libs/a b")]
        );
        assert!(parse_gitlink_paths(b"").unwrap().is_empty());
        assert!(parse_gitlink_paths(b"160000 abc 0\tsub").is_err());
        assert!(parse_gitlink_paths(b"160000 abc 0 sub\0").is_err());
        assert!(parse_gitlink_paths(b"160000 abc 0\t\0").is_err());
    }

    #[test]
    fn parse_config_path_accepts_empty_and_rejects_malformed() {
        assert_eq!(
            parse_config_path(b"/home/me/my ignore\0").unwrap(),
            "/home/me/my ignore"
        );
        assert_eq!(parse_config_path(b"\0").unwrap(), "");
        assert!(parse_config_path(b"").is_err());
        assert!(parse_config_path(b"/a\n").is_err());
        assert!(parse_config_path(b"/a\0/b\0").is_err());
    }

    #[test]
    fn parse_work_tree_answer_and_symbolic_ref() {
        assert!(parse_inside_work_tree(b"true\n").unwrap());
        assert!(!parse_inside_work_tree(b"false\n").unwrap());
        assert!(parse_inside_work_tree(b"").is_err());
        assert_eq!(
            parse_symbolic_ref(b"refs/heads/feat/x\n").unwrap(),
            "refs/heads/feat/x"
        );
        assert!(parse_symbolic_ref(b"\n").is_err());
        assert!(parse_symbolic_ref(b"a\nb\n").is_err());
    }

    #[test]
    fn parse_remotes_distinguishes_empty_from_malformed() {
        assert_eq!(parse_remotes(b"").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_remotes(b"origin\nupstream\n").unwrap(),
            vec!["origin".to_owned(), "upstream".to_owned()]
        );

        assert!(parse_remotes(b"\n").is_err());
        assert!(parse_remotes(b"origin\n\n").is_err());
        assert!(parse_remotes(b"bad remote\n").is_err());
        assert!(parse_remotes(b"origin\0").is_err());
        assert!(parse_remotes(b"\xff\xfe\n").is_err());
    }

    #[test]
    fn parse_fetch_refspecs_valid_and_malformed() {
        assert_eq!(parse_fetch_refspecs(b"").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_fetch_refspecs(b"+refs/heads/*:refs/remotes/origin/*\n").unwrap(),
            vec!["+refs/heads/*:refs/remotes/origin/*".to_owned()]
        );

        assert!(parse_fetch_refspecs(b"\n").is_err());
        assert!(parse_fetch_refspecs(b"error: bad config\n").is_err());
        assert!(parse_fetch_refspecs(b"+refs/heads/*\0").is_err());
    }

    #[test]
    fn parse_stash_list_distinguishes_empty_from_malformed() {
        assert_eq!(parse_stash_list(b"").unwrap(), 0);
        assert_eq!(
            parse_stash_list(b"stash@{0}: WIP on main: abc1234 init\n").unwrap(),
            1
        );
        assert_eq!(
            parse_stash_list(b"stash@{0}: On main: first\nstash@{1}: WIP on main: second\n")
                .unwrap(),
            2
        );
        // Non-UTF-8 commit message with valid ASCII stash prefix is still accepted.
        assert_eq!(parse_stash_list(b"stash@{0}: WIP \xff\xfe\n").unwrap(), 1);

        assert!(parse_stash_list(b"\n").is_err());
        assert!(parse_stash_list(b"garbage\n").is_err());
        assert!(parse_stash_list(b"stash@{abc}: bad\n").is_err());
        assert!(parse_stash_list(b"stash@{0}: ok\n\n").is_err());
        assert!(parse_stash_list(b"stash@{0}: ok\0").is_err());
    }

    #[test]
    fn parse_bare_stash_ref_valid_and_malformed() {
        assert!(!parse_bare_stash_ref(b"").unwrap());
        assert!(parse_bare_stash_ref(b"refs/stash\n").unwrap());
        assert!(parse_bare_stash_ref(b"refs/heads/main\n").is_err());
        assert!(parse_bare_stash_ref(b"\n").is_err());
    }

    #[test]
    fn parse_for_each_ref_branches_distinguishes_unborn_from_malformed() {
        assert_eq!(parse_for_each_ref_branches(b"").unwrap(), Vec::new());
        let rows = parse_for_each_ref_branches(
            b"refs/heads/feat/x\t\x00\nrefs/heads/main\torigin/main\x00\n",
        )
        .unwrap();
        assert_eq!(
            rows,
            vec![
                BranchRef {
                    full_ref: "refs/heads/feat/x".to_owned(),
                    upstream: String::new(),
                    committer_unix: None,
                },
                BranchRef {
                    full_ref: "refs/heads/main".to_owned(),
                    upstream: "origin/main".to_owned(),
                    committer_unix: None,
                },
            ]
        );

        // Non-empty malformed outputs must NOT masquerade as unborn (empty) or missing upstream.
        assert!(parse_for_each_ref_branches(b"\n").is_err());
        assert!(parse_for_each_ref_branches(b"\0").is_err());
        assert!(parse_for_each_ref_branches(b"refs/heads/main\torigin/main\n").is_err());
        assert!(parse_for_each_ref_branches(b"refs/heads/main\x00\n").is_err());
        assert!(parse_for_each_ref_branches(b"main\torigin/main\x00\n").is_err());
        assert!(parse_for_each_ref_branches(b"refs/heads/\torigin/main\x00\n").is_err());
        assert!(parse_for_each_ref_branches(b"refs/heads/main\ta\tb\x00\n").is_err());
    }

    #[test]
    fn parse_for_each_ref_branches_with_committer_valid_and_malformed() {
        assert_eq!(
            parse_for_each_ref_branches_with_committer(b"").unwrap(),
            Vec::new()
        );
        let rows = parse_for_each_ref_branches_with_committer(
            b"refs/heads/feat/x\t\t1700000000\x00\nrefs/heads/main\torigin/main\t1700001234\x00\n",
        )
        .unwrap();
        assert_eq!(
            rows,
            vec![
                BranchRef {
                    full_ref: "refs/heads/feat/x".to_owned(),
                    upstream: String::new(),
                    committer_unix: Some(1_700_000_000),
                },
                BranchRef {
                    full_ref: "refs/heads/main".to_owned(),
                    upstream: "origin/main".to_owned(),
                    committer_unix: Some(1_700_001_234),
                },
            ]
        );

        assert!(
            parse_for_each_ref_branches_with_committer(b"refs/heads/main\torigin/main\x00\n")
                .is_err()
        );
        assert!(
            parse_for_each_ref_branches_with_committer(
                b"refs/heads/main\torigin/main\tnot-a-ts\x00\n"
            )
            .is_err()
        );
        assert!(
            parse_for_each_ref_branches_with_committer(b"refs/heads/main\torigin/main\t\x00\n")
                .is_err()
        );
        assert!(
            parse_for_each_ref_branches_with_committer(
                b"refs/heads/main\torigin/main\t123\textra\x00\n"
            )
            .is_err()
        );
    }

    #[test]
    fn parse_commit_oid_rev_list_left_right_and_unix_timestamp() {
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_commit_oid(format!("{sha1}\n").as_bytes()).unwrap(),
            sha1
        );
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(parse_commit_oid(sha256.as_bytes()).unwrap(), sha256);
        assert!(parse_commit_oid(b"").is_err());
        assert!(parse_commit_oid(b"01234567\n").is_err());
        assert!(parse_commit_oid(b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n").is_err());
        assert!(parse_commit_oid(format!("{sha1}\n{sha1}\n").as_bytes()).is_err());

        assert_eq!(
            parse_rev_list_left_right_count(b"3\t2\n").unwrap(),
            BaseAheadBehind {
                ahead: 2,
                behind: 3,
            }
        );
        assert_eq!(
            parse_rev_list_left_right_count(b"0\t0\r\n").unwrap(),
            BaseAheadBehind {
                ahead: 0,
                behind: 0,
            }
        );
        assert!(parse_rev_list_left_right_count(b"").is_err());
        assert!(parse_rev_list_left_right_count(b"2\n").is_err());
        assert!(parse_rev_list_left_right_count(b"2 3\n").is_err());
        assert!(parse_rev_list_left_right_count(b"2\t-1\n").is_err());
        assert!(parse_rev_list_left_right_count(b"2\t3\t4\n").is_err());

        assert_eq!(
            parse_unix_timestamp(b"1700000000\n").unwrap(),
            1_700_000_000
        );
        assert_eq!(parse_unix_timestamp(b"-86400\n").unwrap(), -86400);
        assert!(parse_unix_timestamp(b"").is_err());
        assert!(parse_unix_timestamp(b"\n").is_err());
        assert!(parse_unix_timestamp(b"+100\n").is_err());
        assert!(parse_unix_timestamp(b"1700000000\n1700000001\n").is_err());
    }

    #[test]
    fn parse_rev_list_count_valid_and_malformed() {
        assert_eq!(parse_rev_list_count(b"0\n").unwrap(), 0);
        assert_eq!(parse_rev_list_count(b"42\n").unwrap(), 42);
        assert_eq!(parse_rev_list_count(b"7").unwrap(), 7);

        assert!(parse_rev_list_count(b"").is_err());
        assert!(parse_rev_list_count(b"\n").is_err());
        assert!(parse_rev_list_count(b"-1\n").is_err());
        assert!(parse_rev_list_count(b"abc\n").is_err());
        assert!(parse_rev_list_count(b"1\n2\n").is_err());
        assert!(parse_rev_list_count(b"0\0").is_err());
    }

    #[test]
    fn parse_worktree_porcelain_z_valid_and_malformed() {
        let valid = b"worktree /tmp/repo\0HEAD 0123456789abcdef\0branch refs/heads/main\0\0\
                      worktree /tmp/wt\0HEAD 0123456789abcdef\0detached\0locked reason\0\0\
                      worktree /tmp/gone\0HEAD 0123456789abcdef\0prunable missing\0\0";
        let wts = parse_worktree_porcelain_z(valid).unwrap();
        assert_eq!(wts.len(), 3);
        assert!(!wts[0].detached && !wts[0].prunable && !wts[0].bare);
        assert_eq!(wts[0].branch.as_deref(), Some("refs/heads/main"));
        assert!(wts[1].detached);
        assert_eq!(wts[1].branch, None);
        assert!(wts[2].prunable);

        let bare = b"worktree /tmp/hub.git\0bare\0\0";
        let bare_wts = parse_worktree_porcelain_z(bare).unwrap();
        assert_eq!(bare_wts.len(), 1);
        assert!(bare_wts[0].bare);

        let blank_gitdir = b"worktree /tmp/repo\0HEAD 0123456789abcdef\0branch refs/heads/main\0\0\
                             worktree \0HEAD 0123456789abcdef\0detached\0prunable x\0\0\
                             worktree /tmp/wt\0HEAD 0123456789abcdef\0detached\0\0";
        let paths: Vec<PathBuf> = parse_worktree_porcelain_z(blank_gitdir)
            .unwrap()
            .into_iter()
            .map(|wt| wt.path)
            .collect();
        assert_eq!(paths, [Path::new("/tmp/repo"), Path::new("/tmp/wt")]);

        assert!(parse_worktree_porcelain_z(b"").is_err());
        assert!(parse_worktree_porcelain_z(b"worktree /tmp/repo\nHEAD abc\n").is_err());
        assert!(parse_worktree_porcelain_z(b"worktree /tmp/repo\0bare\0").is_err());
        assert!(parse_worktree_porcelain_z(b"HEAD 0123456789abcdef\0\0").is_err());
        assert!(parse_worktree_porcelain_z(b"worktree \0bare\0\0").is_err());
        assert!(parse_worktree_porcelain_z(b"worktree relative/wt\0bare\0\0").is_err());
        assert!(parse_worktree_porcelain_z(b"worktree /tmp/repo\0garbage\0\0").is_err());
        assert!(parse_worktree_porcelain_z(b"worktree /tmp/repo\0HEAD nothex!\0\0").is_err());
    }

    #[test]
    fn parse_status_porcelain_z_distinguishes_clean_from_malformed() {
        let rebuildable: BTreeSet<String> = ["node_modules".to_owned()].into_iter().collect();
        let extra: Vec<String> = Vec::new();

        assert_eq!(
            parse_status_porcelain_z(b"", &rebuildable, &extra).unwrap(),
            StatusCounts::default()
        );
        assert_eq!(
            parse_status_porcelain_z(
                b" M a.txt\0?? b.txt\0R  new.txt\0old.txt\0!! .env.local\0!! node_modules/\0!! misc.log\0",
                &rebuildable,
                &extra,
            )
            .unwrap(),
            StatusCounts {
                dirty: 3,
                dirty_breakdown: DirtyBreakdown {
                    total: 3,
                    tracked: 2,
                    staged: 1,
                    unstaged: 1,
                    staged_and_unstaged: 0,
                    conflicts: 0,
                    untracked: 1,
                    untracked_dirs: 0,
                },
                local_config: 1,
                local_config_names: vec![".env.local".to_owned()],
                unclassified_ignored: 1,
            }
        );

        // Overlap (MM, RM, CM), all 7 unmerged conflict codes, copies, ignored, and untracked dirs.
        let complex = parse_status_porcelain_z(
            b"M  s.txt\0 M u.txt\0MM both.txt\0RM rnew.txt\0rold.txt\0C  cnew.txt\0corig.txt\0UU c1.txt\0AA c2.txt\0DD c3.txt\0AU c4.txt\0UA c5.txt\0DU c6.txt\0UD c7.txt\0?? file.txt\0?? unexpanded_dir/\0!! .env.local\0!! ignored_dir/\0",
            &rebuildable,
            &extra,
        )
        .unwrap();
        assert_eq!(complex.dirty, 14);
        assert_eq!(
            complex.dirty_breakdown,
            DirtyBreakdown {
                total: 14,
                tracked: 12,
                staged: 4,
                unstaged: 3,
                staged_and_unstaged: 2,
                conflicts: 7,
                untracked: 2,
                untracked_dirs: 1,
            }
        );
        assert_eq!(complex.local_config, 1);
        assert_eq!(complex.unclassified_ignored, 1);

        // Malformed outputs must fail instead of returning clean or miscounting.
        assert!(parse_status_porcelain_z(b"ok", &rebuildable, &extra).is_err());
        assert!(parse_status_porcelain_z(b" M a.txt\n", &rebuildable, &extra).is_err());
        assert!(parse_status_porcelain_z(b"ZZ a.txt\0", &rebuildable, &extra).is_err());
        assert!(parse_status_porcelain_z(b"   a.txt\0", &rebuildable, &extra).is_err());
        assert!(parse_status_porcelain_z(b"M  \0", &rebuildable, &extra).is_err());
        assert!(parse_status_porcelain_z(b"R  new.txt\0", &rebuildable, &extra).is_err());
        assert!(parse_status_porcelain_z(b"R  new.txt\0\0", &rebuildable, &extra).is_err());
    }

    #[test]
    fn parse_commit_timestamps_valid_and_malformed() {
        let sha1_a = "a".repeat(40);
        let sha1_b = "B".repeat(40);
        let sha256 = "0123456789abcdef".repeat(4);
        let payload = format!("{sha1_a}\t1700000000\n{sha1_b}\t-60\n{sha256}\t1800000000\n");
        let parsed = parse_commit_timestamps(payload.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[&sha1_a], 1_700_000_000);
        assert_eq!(parsed[&"b".repeat(40)], -60);
        assert_eq!(parsed[&sha256], 1_800_000_000);

        // Empty, bad oid, missing/extra tab, non-numeric ts, NUL, blank lines must fail.
        assert!(parse_commit_timestamps(b"").is_err());
        assert!(parse_commit_timestamps(b"\n").is_err());
        assert!(parse_commit_timestamps(b"short\t1700000000\n").is_err());
        assert!(parse_commit_timestamps(format!("{sha1_a}\n").as_bytes()).is_err());
        assert!(parse_commit_timestamps(format!("{sha1_a}\t1700\textra\n").as_bytes()).is_err());
        assert!(parse_commit_timestamps(format!("{sha1_a}\tabc\n").as_bytes()).is_err());
        assert!(parse_commit_timestamps(format!("{sha1_a}\t1700\0\n").as_bytes()).is_err());
        assert!(parse_commit_timestamps(format!("{sha1_a}\t1700\n\n").as_bytes()).is_err());
    }

    #[test]
    fn run_output_with_timeout_kills_slow_process_quickly() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let start = std::time::Instant::now();
        let err = run_output_with_timeout(cmd, Duration::from_millis(120)).unwrap_err();
        assert!(matches!(err, GitError::Timeout(_)));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timeout took too long: {:?}",
            start.elapsed()
        );
    }
}
