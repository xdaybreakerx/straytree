use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::audit::{
    FolderId, MAX_RECORDED_PATH, folder_id, gitdir_line, has_git_entry, if_present,
    is_within_any_root, maybe_old_git_error, pointer_path, read_pointer_file, resolve_common_dir,
    resolve_forgiving,
};
use crate::collectors::{canonical_or_ancestor_path, is_same_dir, is_within_root};
use crate::git::{GitError, GitRunner, bytes_to_pathbuf, parse_config_path};
use crate::model::{Certainty, EvidenceCode, FailureContext, Finding, Severity};

const MAX_MODULES_DIR_DEPTH: usize = 32;
const MAX_SUBMODULE_NESTING: usize = 16;
const MAX_MODULES_DIRS_VISITED: usize = 4096;

/// State of a checkout folder belonging to a Git directory (either a store's main checkout
/// or a linked worktree under `<common_dir>/worktrees/<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum CheckoutState {
    /// Confirmed live checkout at this canonical path (folder exists and its `.git` points back).
    Live(PathBuf),
    /// Confirmed absent (folder missing, `.git` missing, or readable `.git` points elsewhere),
    /// retaining the recorded/normalized checkout path when known so submodules below it stay
    /// in scope.
    Gone(Option<PathBuf>),
    /// Folder or its `.git` entry could not be read due to permissions or I/O error.
    Unreadable(PathBuf),
    /// Folder and `.git` are readable, but `.git` does not lead to a valid Git directory
    /// (malformed/oversized `.git`, non-regular `.git`, dangling pointer/symlink, or loop).
    Unconfirmed(PathBuf),
    /// Checkout location is not known (bare repo, non-submodule `--separate-git-dir` store
    /// without `core.worktree`, or linked worktree with missing/damaged `gitdir`).
    #[default]
    Unknown,
}

impl CheckoutState {
    fn path(&self) -> Option<&Path> {
        match self {
            Self::Live(p) | Self::Unreadable(p) | Self::Unconfirmed(p) => Some(p.as_path()),
            Self::Gone(p) => p.as_deref(),
            Self::Unknown => None,
        }
    }

    fn live_path(&self) -> Option<&Path> {
        match self {
            Self::Live(p) => Some(p.as_path()),
            _ => None,
        }
    }
}

/// Pre-resolved checkout states for one store, computed once before any store is audited.
#[derive(Debug, Default)]
pub(crate) struct StoreCheckouts {
    pub main: CheckoutState,
    pub linked: Vec<(PathBuf, CheckoutState)>,
}

/// Result of expanding `stores_map` with removed and outside submodule repositories and
/// pre-resolving checkouts before auditing any store.
pub(crate) struct SubmoduleExpansion {
    pub override_stores: BTreeSet<PathBuf>,
    pub submodule_stores: BTreeSet<PathBuf>,
    pub store_checkouts: BTreeMap<PathBuf, StoreCheckouts>,
    pub known_checkouts: BTreeSet<PathBuf>,
    pub store_errors: BTreeMap<PathBuf, Vec<Finding>>,
    pub nesting_overflow: bool,
}

/// Result of probing one candidate Git directory found under a `modules/` folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleCandidateState {
    /// The Git directory itself could not be opened, failed ownership/commondir checks, or
    /// its `core.worktree` config could not be read.
    CannotOpen,
    /// `core.worktree` confirmed a live checkout.
    Live {
        followed_outside: bool,
        in_skipped_folder: bool,
    },
    /// `core.worktree` is unset, missing, or holds a readable `.git` pointing elsewhere.
    Gone,
    /// The folder or its `.git` could not be read due to permissions or I/O error.
    Unreadable { in_skipped_folder: bool },
    /// The folder and `.git` are readable, but `.git` does not lead to a valid Git directory.
    Unconfirmed { in_skipped_folder: bool },
}

/// Exhaustive outcome for every candidate Git directory found under a `modules/` folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleDecision {
    /// (a) Audit at its confirmed live checkout folder.
    AuditLiveCheckout,
    /// (b) Audit from its Git directory as "submodule without a checkout".
    AuditWithoutCheckout,
    /// (c) Audit from its Git directory with exit 2 (permission or I/O error on its folder).
    AuditUnreadableCheckout,
    /// (c) Audit from its Git directory with exit 2 (folder not confirmed as this worktree).
    AuditUnconfirmedCheckout,
    /// (d) Report a failed `common_dir_check` (exit 2) because the Git directory couldn't open.
    ReportFailedCheck,
    /// (e) Leave out: in a discovery-skipped folder, or live at a folder the scan doesn't follow.
    LeaveOut,
}

/// Single exhaustive decision rule for every Git directory found under a `modules/` folder.
pub(crate) fn decide_module_candidate(state: ModuleCandidateState) -> ModuleDecision {
    match state {
        ModuleCandidateState::CannotOpen => ModuleDecision::ReportFailedCheck,
        ModuleCandidateState::Live {
            followed_outside: true,
            in_skipped_folder: false,
        } => ModuleDecision::AuditLiveCheckout,
        ModuleCandidateState::Live { .. } => ModuleDecision::LeaveOut,
        ModuleCandidateState::Gone => ModuleDecision::AuditWithoutCheckout,
        ModuleCandidateState::Unreadable {
            in_skipped_folder: false,
        } => ModuleDecision::AuditUnreadableCheckout,
        ModuleCandidateState::Unconfirmed {
            in_skipped_folder: false,
        } => ModuleDecision::AuditUnconfirmedCheckout,
        ModuleCandidateState::Unreadable {
            in_skipped_folder: true,
        }
        | ModuleCandidateState::Unconfirmed {
            in_skipped_folder: true,
        } => ModuleDecision::LeaveOut,
    }
}

#[derive(Default)]
struct DirSet {
    paths: BTreeSet<PathBuf>,
    ids: BTreeSet<FolderId>,
}

impl DirSet {
    fn from_paths(iter: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut set = Self::default();
        for p in iter {
            set.insert(p);
        }
        set
    }

    fn contains(&self, canon: &Path) -> bool {
        self.paths.contains(canon) || folder_id(canon).is_some_and(|id| self.ids.contains(&id))
    }

    fn insert(&mut self, canon: PathBuf) -> bool {
        let id_new = folder_id(&canon).is_none_or(|id| self.ids.insert(id));
        id_new && self.paths.insert(canon)
    }
}

fn run_parallel<T: Sync, R: Send>(items: &[T], jobs: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if jobs <= 1 || items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    let worker_count = jobs.min(items.len());
    let next_idx = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    let res = f(&items[i]);
                    if let Ok(mut guard) = slots.lock() {
                        guard[i] = Some(res);
                    }
                }
            });
        }
    });
    slots
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect()
}

/// Whether `dir_uid` is accepted by Git's `safe.directory` ownership rule on Unix for
/// effective user `euid` and optional `sudo_uid` (from `SUDO_UID` when running as root).
pub(crate) fn is_owned_by_effective_user(dir_uid: u32, euid: u32, sudo_uid: Option<u32>) -> bool {
    dir_uid == euid || (euid == 0 && sudo_uid == Some(dir_uid))
}

#[cfg(unix)]
fn parse_sudo_uid(val: Option<&OsStr>) -> Option<u32> {
    let text = val?.to_str()?;
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<u32>().ok())
        .flatten()
}

/// Checks ownership of `git_dir` via `stat` before invoking Git with `GIT_DIR` set (which
/// bypasses Git's `safe.directory` ownership check). Costs zero extra Git processes.
fn git_dir_owned_by_current_user(git_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = fs::metadata(git_dir) else {
            return false;
        };
        let euid = unsafe { libc::geteuid() };
        let sudo_uid = (euid == 0)
            .then(|| parse_sudo_uid(std::env::var_os("SUDO_UID").as_deref()))
            .flatten();
        is_owned_by_effective_user(meta.uid(), euid, sudo_uid)
    }
    #[cfg(not(unix))]
    {
        let _ = git_dir;
        true
    }
}

fn common_dir_failure() -> Finding {
    Finding::simple(
        EvidenceCode::GitCommandFailed,
        Severity::Unknown,
        Certainty::Unavailable,
    )
    .with_failure(FailureContext::CommonDirCheck)
}

fn inaccessible_finding() -> Finding {
    Finding::simple(
        EvidenceCode::InaccessiblePath,
        Severity::Unknown,
        Certainty::Unavailable,
    )
}

fn symlink_meta_if_present(path: &Path) -> io::Result<Option<fs::Metadata>> {
    if_present(fs::symlink_metadata(path))
}

fn is_non_dir_entry(path: &Path) -> io::Result<bool> {
    let Some(lmeta) = symlink_meta_if_present(path)? else {
        return Ok(false);
    };
    if lmeta.is_symlink() {
        // Symlink to a directory is a directory (e.g., a symlinked submodule), not a Git
        // metadata file. Dangling/unreadable symlinks still count as non-dir so broken
        // `HEAD`/`config`/`commondir` entries are not silently skipped.
        Ok(!fs::metadata(path).is_ok_and(|m| m.is_dir()))
    } else {
        Ok(!lmeta.is_dir())
    }
}

fn has_modules_entry(common_dir: &Path) -> bool {
    symlink_meta_if_present(&common_dir.join("modules")).is_ok_and(|m| m.is_some())
}

/// Classifies `path` as a directory (following symlinks), absent/non-directory, or error
/// (including dangling symlinks, symlink loops, and permission errors).
fn check_dir_entry(path: &Path) -> io::Result<bool> {
    let Some(lmeta) = symlink_meta_if_present(path)? else {
        return Ok(false);
    };
    if lmeta.is_symlink() {
        Ok(fs::metadata(path)?.is_dir())
    } else {
        Ok(lmeta.is_dir())
    }
}

fn read_sorted_entries(dir: &Path) -> io::Result<Option<Vec<fs::DirEntry>>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let mut entries: Vec<(OsString, fs::DirEntry)> = Vec::new();
    for entry_res in rd {
        let entry = entry_res?;
        entries.push((entry.file_name(), entry));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(entries.into_iter().map(|(_, e)| e).collect()))
}

/// Resolves `.` and `..` lexically without following symlinks in the tail, so a recorded
/// `core.worktree` path inside a skipped folder (e.g. `node_modules/sub`) keeps that prefix
/// even if `sub` is a symlink elsewhere.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn is_eloop(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Classifies an I/O error encountered while verifying a checkout folder or `.git` entry:
/// missing targets, symlink loops, oversized files, and non-regular files are `Unconfirmed`
/// (readable, but doesn't lead to a Git directory), while permission and other I/O errors
/// are `Unreadable`.
fn classify_io_err(err: &io::Error, path: PathBuf) -> CheckoutState {
    if matches!(
        err.kind(),
        ErrorKind::NotFound
            | ErrorKind::NotADirectory
            | ErrorKind::FileTooLarge
            | ErrorKind::InvalidData
    ) || is_eloop(err)
    {
        CheckoutState::Unconfirmed(path)
    } else {
        CheckoutState::Unreadable(path)
    }
}

/// Strictly checks Git's repository layout (`HEAD` with a ref or OID plus `objects/` and
/// `refs/`/`reftable/`, or a linked worktree admin dir with `commondir` and `gitdir`) before
/// accepting another directory as a replacement repository. Unlike `is_git_dir_candidate`, this
/// rejects non-repository directories such as `logs/` that happen to hold `HEAD` and `refs/`.
fn is_valid_git_dir_layout(dir: &Path) -> io::Result<bool> {
    let is_dir = |name: &str| -> io::Result<bool> {
        Ok(if_present(fs::metadata(dir.join(name)))?.is_some_and(|m| m.is_dir()))
    };
    let Some(head_bytes) = read_pointer_file(&dir.join("HEAD"))? else {
        return Ok(false);
    };
    let head = head_bytes.trim_ascii();
    let valid_head = head.starts_with(b"ref:")
        || ((head.len() == 40 || head.len() == 64) && head.iter().all(|b| b.is_ascii_hexdigit()));
    if !valid_head {
        return Ok(false);
    }
    let has_objects = is_dir("objects")?;
    let has_refs = is_dir("refs")? || is_dir("reftable")?;
    if has_objects && has_refs {
        return Ok(true);
    }
    Ok(is_non_dir_entry(&dir.join("commondir"))? && is_non_dir_entry(&dir.join("gitdir"))?)
}

fn classify_other_git_target(pointed: &Path, canon_wt: PathBuf) -> CheckoutState {
    match fs::metadata(pointed) {
        Ok(meta) if meta.is_dir() => match is_valid_git_dir_layout(pointed) {
            Ok(true) => CheckoutState::Gone(Some(canon_wt)),
            Ok(false) => CheckoutState::Unconfirmed(canon_wt),
            Err(ref e) => classify_io_err(e, canon_wt),
        },
        Ok(_) => CheckoutState::Unconfirmed(canon_wt),
        Err(ref e) => classify_io_err(e, canon_wt),
    }
}

/// Verifies whether `wt_path` is a live checkout whose `.git` points back to `expected_git_dir`.
///
/// Only a missing folder, missing `.git`, or a readable `.git` resolving to another valid Git
/// directory returns `CheckoutState::Gone`. Permission/I/O errors return `Unreadable`; readable
/// entries that fail to resolve to a Git directory (malformed/oversized `.git`, FIFO, empty
/// `.git` directory, pointer to a non-Git file/directory, dangling pointer, symlink loop)
/// return `Unconfirmed`.
fn verify_checkout_dir(wt_path: &Path, expected_git_dir: &Path, norm_base: &Path) -> CheckoutState {
    let normalized = || canonical_or_ancestor_path(&resolve_forgiving(norm_base, wt_path));

    match check_dir_entry(wt_path) {
        Ok(true) => {}
        Ok(false) => return CheckoutState::Gone(Some(normalized())),
        Err(ref e) => return classify_io_err(e, normalized()),
    }
    let canon_wt = match fs::canonicalize(wt_path) {
        Ok(p) => p,
        Err(ref e) => return classify_io_err(e, normalized()),
    };
    if is_same_dir(&canon_wt, expected_git_dir) {
        return CheckoutState::Gone(None);
    }

    let dot_git = canon_wt.join(".git");
    let dot_meta = match symlink_meta_if_present(&dot_git) {
        Ok(None) => return CheckoutState::Gone(Some(canon_wt)),
        Err(ref e) => return classify_io_err(e, canon_wt),
        Ok(Some(meta)) if meta.is_symlink() => match fs::metadata(&dot_git) {
            Ok(m) => m,
            Err(ref e) => return classify_io_err(e, canon_wt),
        },
        Ok(Some(meta)) => meta,
    };

    if dot_meta.is_dir() {
        return match fs::canonicalize(&dot_git) {
            Ok(pointed) if is_same_dir(&pointed, expected_git_dir) => CheckoutState::Live(canon_wt),
            Ok(pointed) => classify_other_git_target(&pointed, canon_wt),
            Err(ref e) => classify_io_err(e, canon_wt),
        };
    }
    if !dot_meta.is_file() {
        return CheckoutState::Unconfirmed(canon_wt);
    }

    let bytes = match read_pointer_file(&dot_git) {
        Ok(None) => return CheckoutState::Gone(Some(canon_wt)),
        Ok(Some(bytes)) => bytes,
        Err(ref e) => return classify_io_err(e, canon_wt),
    };
    let Some(rel_or_abs) = gitdir_line(&bytes) else {
        return CheckoutState::Unconfirmed(canon_wt);
    };
    match fs::canonicalize(canon_wt.join(rel_or_abs)) {
        Ok(pointed) if is_same_dir(&pointed, expected_git_dir) => CheckoutState::Live(canon_wt),
        Ok(pointed) => classify_other_git_target(&pointed, canon_wt),
        Err(ref e) => classify_io_err(e, canon_wt),
    }
}

fn dir_has_entries(dir: &Path) -> io::Result<bool> {
    let mut rd = fs::read_dir(dir)?;
    match rd.next() {
        Some(Ok(_)) => Ok(true),
        Some(Err(e)) => Err(e),
        None => Ok(false),
    }
}

/// Resolves a repository's checkout from its configured `core.worktree`, returning both the
/// lexically normalized recorded path (when set) and its verified `CheckoutState`.
fn resolve_core_worktree_checkout(
    runner: &GitRunner,
    git_dir: &Path,
    is_submodule: bool,
) -> Result<(Option<PathBuf>, CheckoutState), GitError> {
    if !git_dir_owned_by_current_user(git_dir) {
        return Err(GitError::MalformedOutput(
            "git directory owned by another user",
        ));
    }
    let absent = if is_submodule {
        CheckoutState::Gone(None)
    } else {
        CheckoutState::Unknown
    };
    let mod_runner = runner.with_worktree_override(git_dir);
    let out = match mod_runner.run_bytes(
        git_dir,
        &[
            "config",
            "--includes",
            "-z",
            "--type=path",
            "--get",
            "core.worktree",
        ],
    ) {
        Ok(bytes) => bytes,
        Err(GitError::NonZero(Some(1))) => return Ok((None, absent)),
        Err(err) => return Err(err),
    };
    let raw = parse_config_path(&out)?;
    if raw.is_empty() {
        return Ok((None, absent));
    }
    let raw_path = PathBuf::from(raw);
    let wt_path = if raw_path.is_absolute() {
        raw_path
    } else {
        git_dir.join(raw_path)
    };
    let recorded = lexical_normalize(&wt_path);
    let state = match verify_checkout_dir(&wt_path, git_dir, git_dir) {
        // When a submodule's configured `core.worktree` still exists as a non-empty folder
        // with no `.git` entry (for example `.git` was deleted or moved away), its files
        // cannot be confirmed as gone or safely inspected: report it unconfirmed (exit 2)
        // instead of claiming "submodule without a checkout".
        CheckoutState::Gone(Some(canon_wt))
            if is_submodule
                && symlink_meta_if_present(&canon_wt.join(".git")).is_ok_and(|m| m.is_none()) =>
        {
            match dir_has_entries(&canon_wt) {
                Ok(true) => CheckoutState::Unconfirmed(canon_wt),
                Ok(false) => CheckoutState::Gone(Some(canon_wt)),
                Err(ref e)
                    if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
                {
                    CheckoutState::Gone(Some(canon_wt))
                }
                Err(ref e) => classify_io_err(e, canon_wt),
            }
        }
        other => other,
    };
    Ok((Some(recorded), state))
}

enum EnclosingParent {
    /// Confirmed enclosing checkout folder and relative module path under `modules/`.
    Checkout(PathBuf, PathBuf),
    /// Enclosing parent is a bare repository (has no checkout folder).
    Bare,
    /// Enclosing parent checkout folder could not be determined (e.g. `--separate-git-dir`
    /// parent without `core.worktree`, or damaged linked worktree record).
    Unknown,
}

fn is_bare_git_dir(runner: &GitRunner, git_dir: &Path) -> bool {
    if !git_dir_owned_by_current_user(git_dir) {
        return false;
    }
    let mod_runner = runner.with_worktree_override(git_dir);
    matches!(
        mod_runner.run_bytes(
            git_dir,
            &["config", "--includes", "-z", "--type=bool", "--get", "core.bare"],
        ),
        Ok(ref bytes) if bytes == b"true\0"
    )
}

/// Infers the enclosing checkout folder and relative module path from a submodule Git
/// directory's own path (`<parent_git>/modules/<rel>` or
/// `<parent_git>/worktrees/<id>/modules/<rel>`) when the parent store was not itself
/// discovered in the scan.
fn enclosing_parent_checkout_and_rel(runner: &GitRunner, common_dir: &Path) -> EnclosingParent {
    enclosing_parent_checkout_and_rel_depth(runner, common_dir, 0)
}

fn enclosing_parent_checkout_and_rel_depth(
    runner: &GitRunner,
    common_dir: &Path,
    depth: usize,
) -> EnclosingParent {
    if depth > MAX_SUBMODULE_NESTING {
        return EnclosingParent::Unknown;
    }
    let mut cur = common_dir.parent();
    for _ in 0..=MAX_MODULES_DIR_DEPTH {
        let Some(dir) = cur else {
            break;
        };
        if dir.file_name() == Some(OsStr::new("modules"))
            && let Some(parent_git) = dir.parent()
        {
            let Ok(rel) = common_dir.strip_prefix(dir) else {
                return EnclosingParent::Unknown;
            };
            let rel = rel.to_path_buf();
            if parent_git.parent().and_then(|p| p.file_name()) == Some(OsStr::new("worktrees"))
                && is_non_dir_entry(&parent_git.join("HEAD")).unwrap_or(false)
                && is_non_dir_entry(&parent_git.join("gitdir")).unwrap_or(false)
            {
                return match resolve_linked_checkout(parent_git)
                    .and_then(|(_, st)| st.path().map(Path::to_path_buf))
                {
                    Some(p) => EnclosingParent::Checkout(p, rel),
                    None => EnclosingParent::Unknown,
                };
            }
            if is_git_dir_candidate(parent_git).unwrap_or(false) {
                if parent_git.file_name() == Some(OsStr::new(".git"))
                    && let Some(parent_wt) = parent_git.parent()
                {
                    return EnclosingParent::Checkout(canonical_or_ancestor_path(parent_wt), rel);
                }
                let parent_is_sub = is_submodule_git_dir(parent_git);
                if let Ok((_, st)) =
                    resolve_core_worktree_checkout(runner, parent_git, parent_is_sub)
                    && let Some(p) = st.path()
                {
                    return EnclosingParent::Checkout(p.to_path_buf(), rel);
                }
                if parent_is_sub {
                    return match enclosing_parent_checkout_and_rel_depth(
                        runner,
                        parent_git,
                        depth + 1,
                    ) {
                        EnclosingParent::Checkout(grand_wt, parent_rel) => {
                            EnclosingParent::Checkout(
                                lexical_normalize(&grand_wt.join(parent_rel)),
                                rel,
                            )
                        }
                        EnclosingParent::Bare => EnclosingParent::Bare,
                        EnclosingParent::Unknown => EnclosingParent::Unknown,
                    };
                }
                return if is_bare_git_dir(runner, parent_git) {
                    EnclosingParent::Bare
                } else {
                    EnclosingParent::Unknown
                };
            }
        }
        cur = dir.parent();
    }
    EnclosingParent::Unknown
}

/// Resolves the main checkout state of `common_dir` once before any store is audited.
/// Uses filesystem checks first; only queries `core.worktree` for submodule stores or
/// stores with a `modules` directory whose main checkout was not discovered on disk.
fn resolve_main_checkout(
    runner: &GitRunner,
    common_dir: &Path,
    store_dirs: &[PathBuf],
    is_submodule: bool,
) -> Result<CheckoutState, GitError> {
    for dir in store_dirs {
        if !is_same_dir(dir, common_dir)
            && let CheckoutState::Live(canon) = verify_checkout_dir(dir, common_dir, dir)
        {
            return Ok(CheckoutState::Live(canon));
        }
    }
    if !is_submodule
        && common_dir.file_name() == Some(OsStr::new(".git"))
        && let Some(parent) = common_dir.parent()
    {
        return Ok(verify_checkout_dir(parent, common_dir, parent));
    }
    if is_submodule || has_modules_entry(common_dir) {
        let (recorded_wt, state) =
            resolve_core_worktree_checkout(runner, common_dir, is_submodule)?;
        if is_submodule && matches!(state, CheckoutState::Gone(_)) {
            return match enclosing_parent_checkout_and_rel(runner, common_dir) {
                EnclosingParent::Checkout(parent_wt, rel_path) => {
                    let (_, fb) =
                        fallback_submodule_checkout(runner, &parent_wt, &rel_path, common_dir);
                    Ok(match fb {
                        CheckoutState::Live(wt) if recorded_wt.is_none() => CheckoutState::Live(wt),
                        CheckoutState::Live(wt) | CheckoutState::Unconfirmed(wt) => {
                            CheckoutState::Unconfirmed(wt)
                        }
                        CheckoutState::Unreadable(wt) => CheckoutState::Unreadable(wt),
                        CheckoutState::Gone(_) | CheckoutState::Unknown => state,
                    })
                }
                EnclosingParent::Bare => Ok(state),
                EnclosingParent::Unknown => {
                    Ok(CheckoutState::Unconfirmed(common_dir.to_path_buf()))
                }
            };
        }
        return Ok(state);
    }
    Ok(CheckoutState::Unknown)
}

/// Resolves the checkout state of a linked worktree admin directory (`worktrees/<id>`).
fn resolve_linked_checkout(wt_admin_dir: &Path) -> Option<(PathBuf, CheckoutState)> {
    let bytes = read_pointer_file(&wt_admin_dir.join("gitdir")).ok()??;
    let recorded = pointer_path(&bytes, b" \t\r\n")?;
    if recorded.as_os_str().len() > MAX_RECORDED_PATH {
        return None;
    }
    let folder = match recorded.parent() {
        Some(parent) if recorded.ends_with(".git") => parent.to_path_buf(),
        _ => recorded,
    };
    let resolved = resolve_forgiving(wt_admin_dir, &folder);
    let listed_as = if folder.is_absolute() {
        folder
    } else {
        resolved.clone()
    };
    Some((
        listed_as,
        verify_checkout_dir(&resolved, wt_admin_dir, wt_admin_dir),
    ))
}

fn is_git_dir_candidate(dir: &Path) -> io::Result<bool> {
    let is_dir = |name: &str| -> io::Result<bool> {
        Ok(if_present(fs::metadata(dir.join(name)))?.is_some_and(|m| m.is_dir()))
    };
    let has_head = is_non_dir_entry(&dir.join("HEAD"))?;
    let has_config = is_non_dir_entry(&dir.join("config"))?;
    let has_objects = is_dir("objects")?;
    let has_refs = is_dir("refs")?;
    let has_commondir = is_non_dir_entry(&dir.join("commondir"))?;
    Ok(
        (has_head && (has_objects || has_refs || has_commondir || has_config))
            || (has_config && (has_objects || has_refs)),
    )
}

fn is_headless_objects_and_refs_dir(dir: &Path) -> io::Result<bool> {
    let is_dir = |p: PathBuf| -> io::Result<bool> {
        Ok(if_present(fs::metadata(p))?.is_some_and(|m| m.is_dir()))
    };
    let objects = dir.join("objects");
    let refs = dir.join("refs");
    if !is_dir(objects.clone())? || !is_dir(refs.clone())? {
        return Ok(false);
    }
    let objects_looks_git = is_dir(objects.join("pack"))? || is_dir(objects.join("info"))?;
    let refs_looks_git =
        is_dir(refs.join("heads"))? || is_dir(refs.join("tags"))? || is_dir(refs.join("remotes"))?;
    Ok(objects_looks_git && refs_looks_git)
}

fn is_submodule_git_dir(common_dir: &Path) -> bool {
    let is_parent_git = |parent: &Path| {
        is_git_dir_candidate(parent).unwrap_or(false)
            || (parent.parent().and_then(|p| p.file_name()) == Some(OsStr::new("worktrees"))
                && is_non_dir_entry(&parent.join("HEAD")).unwrap_or(false)
                && is_non_dir_entry(&parent.join("gitdir")).unwrap_or(false))
    };
    let mut cur = common_dir.parent();
    for _ in 0..=MAX_MODULES_DIR_DEPTH {
        let Some(dir) = cur else {
            break;
        };
        if dir.file_name() == Some(OsStr::new("modules")) && dir.parent().is_some_and(is_parent_git)
        {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Whether `store` lies strictly below another known store's `modules/` directory by path
/// (directly or across nested `modules/` levels).
fn has_known_ancestor_store(store: &Path, known: &DirSet) -> bool {
    let mut cur = store.parent();
    for _ in 0..=(MAX_MODULES_DIR_DEPTH * MAX_SUBMODULE_NESTING) {
        let Some(dir) = cur else {
            break;
        };
        if dir.file_name() == Some(OsStr::new("modules"))
            && let Some(parent) = dir.parent()
        {
            if !is_same_dir(parent, store) && known.contains(parent) {
                return true;
            }
            if parent.parent().and_then(|p| p.file_name()) == Some(OsStr::new("worktrees"))
                && let Some(grand) = parent.parent().and_then(|p| p.parent())
                && !is_same_dir(grand, store)
                && known.contains(grand)
            {
                return true;
            }
        }
        cur = dir.parent();
    }
    false
}

fn outside_only(checkout: Option<&Path>, canon_roots: &[PathBuf]) -> Option<PathBuf> {
    checkout
        .filter(|dir| !is_within_any_root(dir, canon_roots))
        .map(Path::to_path_buf)
}

/// Whether `wt_path` lies inside `parent_checkout` under a folder that discovery skips:
/// `.git`, any name in `exclude_dirs`, or a rebuildable cache ancestor (such as `node_modules`
/// or `build`) that is not itself a checkout. Returns `false` if `wt_path` is not under
/// `parent_checkout`.
fn is_skipped_under_checkout(
    wt_path: &Path,
    parent_checkout: &Path,
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
) -> bool {
    let Ok(rel) = wt_path.strip_prefix(parent_checkout) else {
        return false;
    };
    let mut cur = parent_checkout.to_path_buf();
    let parts: Vec<&OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let name = part.to_string_lossy();
        if name == ".git" || exclude_dirs.iter().any(|ex| ex == name.as_ref()) {
            return true;
        }
        if idx + 1 < parts.len() && rebuildable.contains(name.as_ref()) && !has_git_entry(&cur) {
            return true;
        }
    }
    false
}

struct ScopeRules<'a> {
    canon_roots: &'a [PathBuf],
    rebuildable: &'a BTreeSet<String>,
    exclude_dirs: &'a [String],
}

impl ScopeRules<'_> {
    fn is_followed_outside(&self, canon_wt: &Path, outside_checkout: Option<&Path>) -> bool {
        outside_checkout.is_some_and(|parent_wt| {
            !is_within_any_root(canon_wt, self.canon_roots)
                && is_within_root(canon_wt, parent_wt)
                && !is_same_dir(canon_wt, parent_wt)
        })
    }

    fn is_skipped(
        &self,
        recorded_wt: Option<&Path>,
        verified_wt: &Path,
        parent_checkout: Option<&Path>,
    ) -> bool {
        let Some(parent) = parent_checkout else {
            return false;
        };
        recorded_wt.is_some_and(|r| {
            is_skipped_under_checkout(r, parent, self.rebuildable, self.exclude_dirs)
        }) || is_skipped_under_checkout(verified_wt, parent, self.rebuildable, self.exclude_dirs)
    }
}

struct LinkedWalk {
    checkout: Option<(PathBuf, CheckoutState)>,
    modules: Vec<(PathBuf, PathBuf)>,
}

/// Raw filesystem walk of one store's `<common_dir>/modules` and `<common_dir>/worktrees/*/modules`,
/// independent of inherited checkout context so each store is walked strictly once.
#[derive(Default)]
struct RawStoreWalk {
    main_modules: Vec<(PathBuf, PathBuf)>,
    linked: Vec<LinkedWalk>,
    inaccessible: usize,
    common_dir_failures: usize,
}

struct RawWalkBudget {
    visited: BTreeSet<FolderId>,
    visited_dirs: usize,
    inaccessible: usize,
    common_dir_failures: usize,
}

impl RawWalkBudget {
    fn new() -> Self {
        Self {
            visited: BTreeSet::new(),
            visited_dirs: 0,
            inaccessible: 0,
            common_dir_failures: 0,
        }
    }

    fn walk_modules_root(&mut self, modules_dir: &Path, out: &mut Vec<(PathBuf, PathBuf)>) {
        match check_dir_entry(modules_dir) {
            Ok(true) => self.walk_modules_dir(modules_dir, modules_dir, 0, out),
            Ok(false) => {}
            Err(_) => self.inaccessible += 1,
        }
    }

    fn walk_modules_dir(
        &mut self,
        modules_root: &Path,
        dir: &Path,
        depth: usize,
        out: &mut Vec<(PathBuf, PathBuf)>,
    ) {
        if depth > MAX_MODULES_DIR_DEPTH || self.visited_dirs >= MAX_MODULES_DIRS_VISITED {
            self.inaccessible += 1;
            return;
        }
        let Some(id) = folder_id(dir) else {
            self.inaccessible += 1;
            return;
        };
        if !self.visited.insert(id) {
            return;
        }
        self.visited_dirs += 1;

        let entries = match read_sorted_entries(dir) {
            Ok(Some(entries)) => entries,
            Ok(None) => return,
            Err(_) => {
                self.inaccessible += 1;
                return;
            }
        };

        for entry in entries {
            let path = entry.path();
            match check_dir_entry(&path) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => {
                    self.inaccessible += 1;
                    continue;
                }
            }
            let rel_path = path
                .strip_prefix(modules_root)
                .map(Path::to_path_buf)
                .unwrap_or_default();
            match is_git_dir_candidate(&path) {
                Err(_) => self.inaccessible += 1,
                Ok(true) => {
                    // A submodule's Git directory never has a `commondir` file of its own;
                    // one inside `modules/` could redirect Git to an arbitrary repository.
                    match symlink_meta_if_present(&path.join("commondir")) {
                        Ok(Some(_)) => {
                            self.common_dir_failures += 1;
                            continue;
                        }
                        Err(_) => {
                            self.inaccessible += 1;
                            continue;
                        }
                        Ok(None) => {}
                    }
                    match fs::canonicalize(&path) {
                        Ok(canon) => out.push((canon, rel_path)),
                        Err(_) => self.inaccessible += 1,
                    }
                }
                Ok(false) => {
                    let before_out = out.len();
                    let before_inacc = self.inaccessible;
                    let before_cd = self.common_dir_failures;
                    self.walk_modules_dir(modules_root, &path, depth + 1, out);
                    if out.len() == before_out
                        && self.inaccessible == before_inacc
                        && self.common_dir_failures == before_cd
                    {
                        match is_headless_objects_and_refs_dir(&path) {
                            Ok(true) => match fs::canonicalize(&path) {
                                Ok(canon) => out.push((canon, rel_path)),
                                Err(_) => self.inaccessible += 1,
                            },
                            Ok(false) => {}
                            Err(_) => self.inaccessible += 1,
                        }
                    }
                }
            }
        }
    }

    fn walk_store(common_dir: &Path) -> RawStoreWalk {
        let mut budget = Self::new();
        let mut walk = RawStoreWalk::default();
        budget.walk_modules_root(&common_dir.join("modules"), &mut walk.main_modules);

        let worktrees_dir = common_dir.join("worktrees");
        let walk_worktrees = match symlink_meta_if_present(&worktrees_dir) {
            Ok(Some(lmeta)) if lmeta.is_symlink() => match fs::metadata(&worktrees_dir) {
                Ok(meta) if meta.is_dir() => true,
                Ok(_) => false,
                // Report dangling symlink here (`scan_worktree_records_on_disk` ignores
                // `NotFound`), while letting it report `ELOOP`/unreadable once.
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    budget.inaccessible += 1;
                    false
                }
                Err(_) => false,
            },
            Ok(Some(lmeta)) if lmeta.is_dir() => true,
            _ => false,
        };

        if walk_worktrees
            && folder_id(&worktrees_dir).is_some_and(|id| budget.visited.insert(id))
            && let Ok(Some(wt_entries)) = read_sorted_entries(&worktrees_dir)
        {
            for entry in wt_entries {
                let path = entry.path();
                if !matches!(check_dir_entry(&path), Ok(true)) {
                    continue;
                }
                let checkout = resolve_linked_checkout(&path);
                let mut modules = Vec::new();
                let modules_dir = path.join("modules");
                // A record that cannot be searched is already reported, once, by
                // `scan_worktree_records_on_disk`.
                let record_unreadable = symlink_meta_if_present(&modules_dir)
                    .is_err_and(|e| e.kind() == ErrorKind::PermissionDenied);
                if !record_unreadable {
                    budget.walk_modules_root(&modules_dir, &mut modules);
                }
                walk.linked.push(LinkedWalk { checkout, modules });
            }
        }

        walk.inaccessible = budget.inaccessible;
        walk.common_dir_failures = budget.common_dir_failures;
        walk
    }
}

const MAX_GITMODULES_BYTES: u64 = 256 * 1024;

/// Reads all `submodule.<name>.path` entries from `<parent_wt>/.gitmodules` using Git's own
/// config parser with `--no-includes` (never following symlinks for `.gitmodules` and rejecting
/// absolute paths or `..` components). Returns `(matching_name_paths, other_paths)` where
/// `matching_name_paths` contains entries whose lexically normalized submodule name matches
/// `rel_path` (e.g. `./custom` matching `modules/custom`).
fn gitmodules_submodule_paths(
    runner: &GitRunner,
    parent_wt: &Path,
    sub_common: &Path,
    rel_path: &Path,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let gm = parent_wt.join(".gitmodules");
    let Ok(meta) = fs::symlink_metadata(&gm) else {
        return (Vec::new(), Vec::new());
    };
    if !meta.is_file() || meta.len() > MAX_GITMODULES_BYTES {
        return (Vec::new(), Vec::new());
    }
    let res = if let Some(gm_str) = gm.to_str() {
        runner.run_bytes(
            sub_common,
            &[
                "config",
                "--no-includes",
                "-z",
                "--file",
                gm_str,
                "--get-regexp",
                r"^submodule\..*\.path$",
            ],
        )
    } else {
        runner.run_bytes(
            parent_wt,
            &[
                "config",
                "--no-includes",
                "-z",
                "--file",
                ".gitmodules",
                "--get-regexp",
                r"^submodule\..*\.path$",
            ],
        )
    };
    let Ok(out) = res else {
        return (Vec::new(), Vec::new());
    };
    let mut matching = Vec::new();
    let mut others = Vec::new();
    for rec in out.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(nl) = rec.iter().position(|&b| b == b'\n') else {
            continue;
        };
        let key = &rec[..nl];
        let val = &rec[nl + 1..];
        if val.is_empty() {
            continue;
        }
        let Some(name_bytes) = key
            .strip_prefix(b"submodule.")
            .and_then(|k| k.strip_suffix(b".path"))
        else {
            continue;
        };
        let Ok(p) = bytes_to_pathbuf(val) else {
            continue;
        };
        if p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            continue;
        }
        let name_matches = bytes_to_pathbuf(name_bytes)
            .ok()
            .is_some_and(|np| lexical_normalize(&np) == rel_path);
        if name_matches {
            matching.push(p);
        } else {
            others.push(p);
        }
    }
    (matching, others)
}

/// When `core.worktree` is unset or stale on a submodule repository, checks
/// `<parent_wt>/<rel_path>` (and, if different, `submodule.<name>.path` entries from
/// `<parent_wt>/.gitmodules`) so a live, unreadable, or unconfirmed checkout whose `.git`
/// still points back is not misclassified as "submodule without a checkout".
fn fallback_submodule_checkout(
    runner: &GitRunner,
    parent_wt: &Path,
    rel_path: &Path,
    sub_common: &Path,
) -> (Option<PathBuf>, CheckoutState) {
    if rel_path.as_os_str().is_empty() {
        return (None, CheckoutState::Gone(None));
    }
    let direct = lexical_normalize(&parent_wt.join(rel_path));
    let state = verify_checkout_dir(&direct, sub_common, parent_wt);
    if !matches!(state, CheckoutState::Gone(_)) {
        return (Some(direct), state);
    }
    let (matching, others) = gitmodules_submodule_paths(runner, parent_wt, sub_common, rel_path);
    for alt_rel in matching.into_iter().rev() {
        if alt_rel == rel_path {
            continue;
        }
        let alt = lexical_normalize(&parent_wt.join(&alt_rel));
        let alt_state = verify_checkout_dir(&alt, sub_common, parent_wt);
        if !matches!(alt_state, CheckoutState::Gone(_)) {
            return (Some(alt), alt_state);
        }
    }
    for alt_rel in others.into_iter().rev() {
        if alt_rel == rel_path {
            continue;
        }
        let alt = lexical_normalize(&parent_wt.join(&alt_rel));
        let alt_state = verify_checkout_dir(&alt, sub_common, parent_wt);
        if matches!(alt_state, CheckoutState::Live(_)) {
            return (Some(alt), alt_state);
        }
    }
    (Some(direct), state)
}

struct ModuleCandidate {
    git_dir: PathBuf,
    rel_path: PathBuf,
    owner_checkout: Option<PathBuf>,
    outside_checkout: Option<PathBuf>,
}

enum ProbeOutcome {
    LeaveOut,
    AddStore {
        common_dir: PathBuf,
        main_state: CheckoutState,
        next_owner: Option<PathBuf>,
        next_outside: Option<PathBuf>,
    },
    Failed {
        maybe_old_git: bool,
        nested_walk: Option<RawStoreWalk>,
    },
}

/// Checks whether a relative submodule path (such as `node_modules/skip`) traverses a folder
/// that discovery skips, used when the parent checkout path itself is unknown.
fn is_skipped_relative_path(
    rel_path: &Path,
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
) -> bool {
    let parts: Vec<&OsStr> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for (idx, part) in parts.iter().enumerate() {
        let name = part.to_string_lossy();
        if name == ".git" || exclude_dirs.iter().any(|ex| ex == name.as_ref()) {
            return true;
        }
        if idx + 1 < parts.len() && rebuildable.contains(name.as_ref()) {
            return true;
        }
    }
    false
}

/// When a submodule's parent store has `CheckoutState::Unknown` (for example a
/// `--separate-git-dir` repository without `core.worktree` set), checks whether an ancestor
/// of the verified submodule checkout `wt` has a `.git` pointing back to `parent_common`.
fn infer_live_parent_checkout(wt: &Path, parent_common: &Path) -> Option<PathBuf> {
    let mut cur = wt.parent();
    for _ in 0..=MAX_MODULES_DIR_DEPTH {
        let anc = cur?;
        if let CheckoutState::Live(live) = verify_checkout_dir(anc, parent_common, anc) {
            return Some(live);
        }
        cur = anc.parent();
    }
    None
}

fn probe_candidate(
    runner: &GitRunner,
    cand: &ModuleCandidate,
    parent_common: &Path,
    known: &DirSet,
    rules: &ScopeRules<'_>,
    nesting: usize,
) -> ProbeOutcome {
    let mod_dir = &cand.git_dir;
    let fail = |dir: &Path, maybe_old_git: bool, walk_nested: bool| ProbeOutcome::Failed {
        maybe_old_git,
        nested_walk: (walk_nested && nesting < MAX_SUBMODULE_NESTING)
            .then(|| RawWalkBudget::walk_store(dir)),
    };

    let mut fail_dir = mod_dir.to_path_buf();
    let mut fail_old_git = false;
    let mut walk_nested_on_fail = true;
    let mut sub_common = PathBuf::new();
    let mut checkout_state = CheckoutState::Unknown;

    let cand_state = if !matches!(
        symlink_meta_if_present(&mod_dir.join("commondir")),
        Ok(None)
    ) {
        walk_nested_on_fail = false;
        ModuleCandidateState::CannotOpen
    } else if !git_dir_owned_by_current_user(mod_dir) {
        ModuleCandidateState::CannotOpen
    } else {
        let mod_runner = runner.with_worktree_override(mod_dir);
        match resolve_common_dir(&mod_runner, mod_dir) {
            Err(ref err) => {
                fail_old_git = maybe_old_git_error(err);
                ModuleCandidateState::CannotOpen
            }
            Ok(resolved_common) => {
                if !is_same_dir(&resolved_common, mod_dir)
                    && !git_dir_owned_by_current_user(&resolved_common)
                {
                    fail_dir = resolved_common;
                    ModuleCandidateState::CannotOpen
                } else if known.contains(&resolved_common) {
                    return ProbeOutcome::LeaveOut;
                } else {
                    sub_common = resolved_common;
                    match resolve_core_worktree_checkout(&mod_runner, &sub_common, true) {
                        Err(ref err) => {
                            fail_dir = sub_common.clone();
                            fail_old_git = maybe_old_git_error(err);
                            ModuleCandidateState::CannotOpen
                        }
                        Ok(pair) => {
                            let parent_for_skip = cand
                                .owner_checkout
                                .as_deref()
                                .or(cand.outside_checkout.as_deref());
                            let (recorded_wt, state) = match pair {
                                (None, CheckoutState::Gone(None)) => match parent_for_skip {
                                    Some(parent_wt) => fallback_submodule_checkout(
                                        runner,
                                        parent_wt,
                                        &cand.rel_path,
                                        &sub_common,
                                    ),
                                    None if !is_bare_git_dir(runner, parent_common) => {
                                        // Parent checkout is unknown (e.g. `--separate-git-dir`
                                        // without `core.worktree`): cannot confirm that an unset
                                        // `core.worktree` means the checkout is gone.
                                        (None, CheckoutState::Unconfirmed(sub_common.clone()))
                                    }
                                    None => (None, CheckoutState::Gone(None)),
                                },
                                (orig_recorded, CheckoutState::Gone(orig_path)) => {
                                    match parent_for_skip {
                                        Some(parent_wt) => {
                                            let (fb_recorded, fb_state) =
                                                fallback_submodule_checkout(
                                                    runner,
                                                    parent_wt,
                                                    &cand.rel_path,
                                                    &sub_common,
                                                );
                                            match fb_state {
                                                // `core.worktree` points somewhere absent/other,
                                                // yet the submodule's folder still holds a `.git`
                                                // pointing back. Do not claim "without a checkout"
                                                // or let Git run against the stale `core.worktree`:
                                                // report unconfirmed/unreadable (exit 2).
                                                CheckoutState::Live(wt)
                                                | CheckoutState::Unconfirmed(wt) => {
                                                    (fb_recorded, CheckoutState::Unconfirmed(wt))
                                                }
                                                CheckoutState::Unreadable(wt) => {
                                                    (fb_recorded, CheckoutState::Unreadable(wt))
                                                }
                                                CheckoutState::Gone(_) | CheckoutState::Unknown => {
                                                    (orig_recorded, CheckoutState::Gone(orig_path))
                                                }
                                            }
                                        }
                                        None if !is_bare_git_dir(runner, parent_common) => (
                                            orig_recorded,
                                            CheckoutState::Unconfirmed(sub_common.clone()),
                                        ),
                                        None => (orig_recorded, CheckoutState::Gone(orig_path)),
                                    }
                                }
                                other => other,
                            };
                            let cs = match &state {
                                CheckoutState::Live(wt) => {
                                    if cand.owner_checkout.is_none()
                                        && cand.outside_checkout.is_none()
                                        && !is_within_any_root(wt, rules.canon_roots)
                                        && !is_bare_git_dir(runner, parent_common)
                                    {
                                        if let Some(inferred_parent) =
                                            infer_live_parent_checkout(wt, parent_common)
                                        {
                                            let inferred_outside = outside_only(
                                                Some(&inferred_parent),
                                                rules.canon_roots,
                                            );
                                            ModuleCandidateState::Live {
                                                followed_outside: rules.is_followed_outside(
                                                    wt,
                                                    inferred_outside.as_deref(),
                                                ),
                                                in_skipped_folder: rules.is_skipped(
                                                    recorded_wt.as_deref(),
                                                    wt,
                                                    Some(&inferred_parent),
                                                ),
                                            }
                                        } else {
                                            // Parent checkout is unknown (e.g. `--separate-git-dir`
                                            // without `core.worktree` and broken parent `.git`):
                                            // audit commits/stashes from the module Git directory
                                            // with exit 2 unless the module path itself lies in a
                                            // skipped folder.
                                            let skipped = is_skipped_relative_path(
                                                &cand.rel_path,
                                                rules.rebuildable,
                                                rules.exclude_dirs,
                                            );
                                            checkout_state = CheckoutState::Unconfirmed(wt.clone());
                                            ModuleCandidateState::Unconfirmed {
                                                in_skipped_folder: skipped,
                                            }
                                        }
                                    } else {
                                        ModuleCandidateState::Live {
                                            followed_outside: rules.is_followed_outside(
                                                wt,
                                                cand.outside_checkout.as_deref(),
                                            ),
                                            in_skipped_folder: rules.is_skipped(
                                                recorded_wt.as_deref(),
                                                wt,
                                                parent_for_skip,
                                            ),
                                        }
                                    }
                                }
                                CheckoutState::Gone(_) | CheckoutState::Unknown => {
                                    ModuleCandidateState::Gone
                                }
                                CheckoutState::Unreadable(wt) => ModuleCandidateState::Unreadable {
                                    in_skipped_folder: rules.is_skipped(
                                        recorded_wt.as_deref(),
                                        wt,
                                        parent_for_skip,
                                    ) || (parent_for_skip.is_none()
                                        && is_skipped_relative_path(
                                            &cand.rel_path,
                                            rules.rebuildable,
                                            rules.exclude_dirs,
                                        )),
                                },
                                CheckoutState::Unconfirmed(wt) => {
                                    ModuleCandidateState::Unconfirmed {
                                        in_skipped_folder: rules.is_skipped(
                                            recorded_wt.as_deref(),
                                            wt,
                                            parent_for_skip,
                                        ) || (parent_for_skip.is_none()
                                            && is_skipped_relative_path(
                                                &cand.rel_path,
                                                rules.rebuildable,
                                                rules.exclude_dirs,
                                            )),
                                    }
                                }
                            };
                            if checkout_state == CheckoutState::Unknown {
                                checkout_state = state;
                            }
                            cs
                        }
                    }
                }
            }
        }
    };

    match decide_module_candidate(cand_state) {
        ModuleDecision::AuditLiveCheckout => {
            let CheckoutState::Live(wt) = checkout_state else {
                unreachable!("AuditLiveCheckout only comes from CheckoutState::Live");
            };
            ProbeOutcome::AddStore {
                common_dir: sub_common,
                main_state: CheckoutState::Live(wt.clone()),
                next_owner: Some(wt.clone()),
                next_outside: Some(wt),
            }
        }
        ModuleDecision::AuditWithoutCheckout => ProbeOutcome::AddStore {
            common_dir: sub_common,
            main_state: checkout_state,
            next_owner: cand.owner_checkout.clone(),
            next_outside: cand.outside_checkout.clone(),
        },
        ModuleDecision::AuditUnreadableCheckout | ModuleDecision::AuditUnconfirmedCheckout => {
            let wt_path = checkout_state
                .path()
                .filter(|p| !is_same_dir(p, &sub_common))
                .map(Path::to_path_buf);
            let next_owner = wt_path
                .as_deref()
                .filter(|p| {
                    cand.owner_checkout
                        .as_deref()
                        .is_none_or(|owner| is_within_root(p, owner))
                })
                .map(Path::to_path_buf)
                .or_else(|| cand.owner_checkout.clone());
            let next_outside = if cand.owner_checkout.is_none() && cand.outside_checkout.is_none() {
                outside_only(wt_path.as_deref(), rules.canon_roots)
            } else {
                wt_path
                    .as_deref()
                    .filter(|p| {
                        cand.outside_checkout
                            .as_deref()
                            .is_some_and(|out| is_within_root(p, out))
                    })
                    .and_then(|p| outside_only(Some(p), rules.canon_roots))
                    .or_else(|| cand.outside_checkout.clone())
            };
            ProbeOutcome::AddStore {
                common_dir: sub_common,
                main_state: checkout_state,
                next_owner,
                next_outside,
            }
        }
        ModuleDecision::ReportFailedCheck => fail(&fail_dir, fail_old_git, walk_nested_on_fail),
        ModuleDecision::LeaveOut => ProbeOutcome::LeaveOut,
    }
}

/// Computes the `(owner_checkout, outside_checkout)` context to pass to a store's direct
/// submodules under `<common_dir>/modules`.
fn main_modules_context(
    common_dir: &Path,
    main_state: &CheckoutState,
    inherited_owner: Option<&Path>,
    inherited_outside: Option<&Path>,
    canon_roots: &[PathBuf],
) -> (Option<PathBuf>, Option<PathBuf>) {
    match main_state {
        CheckoutState::Live(p) => (Some(p.clone()), outside_only(Some(p), canon_roots)),
        CheckoutState::Gone(None) | CheckoutState::Unknown => (
            inherited_owner.map(Path::to_path_buf),
            inherited_outside.map(Path::to_path_buf),
        ),
        CheckoutState::Gone(Some(p)) => {
            if inherited_owner.is_some() || inherited_outside.is_some() {
                (
                    inherited_owner.map(Path::to_path_buf),
                    inherited_outside.map(Path::to_path_buf),
                )
            } else {
                (Some(p.clone()), outside_only(Some(p), canon_roots))
            }
        }
        CheckoutState::Unreadable(p) | CheckoutState::Unconfirmed(p)
            if is_same_dir(p, common_dir) =>
        {
            (
                inherited_owner.map(Path::to_path_buf),
                inherited_outside.map(Path::to_path_buf),
            )
        }
        CheckoutState::Unreadable(p) | CheckoutState::Unconfirmed(p) => {
            let owner = if inherited_owner.is_none_or(|io| is_within_root(p, io)) {
                Some(p.clone())
            } else {
                inherited_owner.map(Path::to_path_buf)
            };
            let outside = if let Some(io) = inherited_outside {
                if is_within_root(p, io) {
                    outside_only(Some(p), canon_roots)
                } else {
                    Some(io.to_path_buf())
                }
            } else if inherited_owner.is_none() {
                outside_only(Some(p), canon_roots)
            } else {
                None
            };
            (owner, outside)
        }
    }
}

/// Resolves checkouts and expands `stores_map` in place with all unreached submodule
/// repositories under `<common_dir>/modules` and `<common_dir>/worktrees/*/modules`,
/// walking strictly parent-to-child so each store is walked once with its final context.
///
/// Repositories with no `modules` folder cost zero extra Git processes.
pub(crate) fn expand_stores_with_submodules(
    runner: &GitRunner,
    stores_map: &mut BTreeMap<PathBuf, Vec<PathBuf>>,
    discovered_checkouts: &BTreeSet<PathBuf>,
    canon_roots: &[PathBuf],
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
    jobs: usize,
) -> SubmoduleExpansion {
    let rules = ScopeRules {
        canon_roots,
        rebuildable,
        exclude_dirs,
    };
    let mut known = DirSet::from_paths(stores_map.keys().cloned());
    let mut override_stores = BTreeSet::new();
    let mut submodule_stores = BTreeSet::new();
    let mut store_checkouts: BTreeMap<PathBuf, StoreCheckouts> = BTreeMap::new();
    let mut known_checkouts = discovered_checkouts.clone();
    let mut store_errors: BTreeMap<PathBuf, Vec<Finding>> = BTreeMap::new();
    let mut nesting_overflow = false;

    // 1. Resolve every already-known store's main checkout once before walking or auditing.
    let initial_stores: Vec<(PathBuf, Vec<PathBuf>, bool)> = stores_map
        .iter()
        .map(|(dir, dirs)| (dir.clone(), dirs.clone(), is_submodule_git_dir(dir)))
        .collect();
    let initial_mains = run_parallel(&initial_stores, jobs, |(dir, dirs, is_sub)| {
        resolve_main_checkout(runner, dir, dirs, *is_sub)
    });
    let initial_keys: Vec<PathBuf> = initial_stores.iter().map(|(d, _, _)| d.clone()).collect();
    for ((common_dir, _, is_sub), main_res) in initial_stores.into_iter().zip(initial_mains) {
        if is_sub {
            submodule_stores.insert(common_dir.clone());
        }
        let main = match main_res {
            Ok(state) => {
                if let Some(live) = state.live_path() {
                    known_checkouts.insert(live.to_path_buf());
                }
                state
            }
            Err(ref err) => {
                if maybe_old_git_error(err) {
                    runner.note_possible_old_git();
                }
                store_errors
                    .entry(common_dir.clone())
                    .or_default()
                    .push(common_dir_failure());
                if is_sub {
                    CheckoutState::Unreadable(common_dir.clone())
                } else {
                    CheckoutState::Unknown
                }
            }
        };
        store_checkouts.insert(
            common_dir,
            StoreCheckouts {
                main,
                linked: Vec::new(),
            },
        );
    }

    // 2. Inspect disk layout of initial stores once (zero Git calls) to build the parent->child
    //    order so every store below another known store's `modules/` is walked only after its
    //    parent has passed down its final checkout context.
    let mut raw_walks: BTreeMap<PathBuf, RawStoreWalk> = BTreeMap::new();
    let mut in_degree: BTreeMap<PathBuf, usize> = BTreeMap::new();
    for common_dir in &initial_keys {
        let walk = RawWalkBudget::walk_store(common_dir);
        for lw in &walk.linked {
            if let Some((listed, st)) = &lw.checkout {
                if let Some(live) = st.live_path() {
                    known_checkouts.insert(live.to_path_buf());
                }
                store_checkouts
                    .entry(common_dir.clone())
                    .or_default()
                    .linked
                    .push((listed.clone(), st.clone()));
            }
        }
        let mut direct_known_children = BTreeSet::new();
        for (child, _) in walk
            .main_modules
            .iter()
            .chain(walk.linked.iter().flat_map(|lw| lw.modules.iter()))
        {
            if known.contains(child) && !is_same_dir(child, common_dir) {
                direct_known_children.insert(child.clone());
            }
        }
        for child in direct_known_children {
            *in_degree.entry(child).or_default() += 1;
        }
        raw_walks.insert(common_dir.clone(), walk);
    }

    let mut walked: BTreeSet<PathBuf> = BTreeSet::new();
    let mut inherited_ctx: BTreeMap<PathBuf, (Option<PathBuf>, Option<PathBuf>)> = BTreeMap::new();
    let mut frontier: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)> = initial_keys
        .iter()
        .filter(|dir| {
            in_degree.get(*dir).copied().unwrap_or(0) == 0 && !has_known_ancestor_store(dir, &known)
        })
        .cloned()
        .map(|dir| (dir, None, None, 0usize))
        .collect();

    loop {
        if frontier.is_empty() {
            // Walk any remaining unwalked initial stores (e.g. symlink cycles among known
            // stores, or a store whose unreached ancestor was left out).
            for dir in &initial_keys {
                if !walked.contains(dir) {
                    let (owner, outside) = inherited_ctx.remove(dir).unwrap_or((None, None));
                    frontier.push((dir.clone(), owner, outside, 0));
                }
            }
            if frontier.is_empty() {
                break;
            }
        }

        let mut pending: Vec<(ModuleCandidate, PathBuf, usize)> = Vec::new();
        let mut pending_by_dir: BTreeMap<PathBuf, usize> = BTreeMap::new();
        let mut next_frontier: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)> = Vec::new();

        let queue_pending = |pending: &mut Vec<(ModuleCandidate, PathBuf, usize)>,
                             pending_by_dir: &mut BTreeMap<PathBuf, usize>,
                             cand: ModuleCandidate,
                             owner: PathBuf,
                             nesting: usize| {
            if let Some(&idx) = pending_by_dir.get(&cand.git_dir) {
                if pending[idx].0.owner_checkout.is_none() {
                    pending[idx].0.owner_checkout = cand.owner_checkout;
                }
                if pending[idx].0.outside_checkout.is_none() {
                    pending[idx].0.outside_checkout = cand.outside_checkout;
                }
            } else {
                pending_by_dir.insert(cand.git_dir.clone(), pending.len());
                pending.push((cand, owner, nesting));
            }
        };

        let handoff_child =
            |(child, rel_path): (PathBuf, PathBuf),
             parent_common: &Path,
             owner_wt: Option<PathBuf>,
             outside_wt: Option<PathBuf>,
             nesting: usize,
             known: &DirSet,
             store_checkouts: &mut BTreeMap<PathBuf, StoreCheckouts>,
             known_checkouts: &mut BTreeSet<PathBuf>,
             submodule_stores: &mut BTreeSet<PathBuf>,
             store_errors: &mut BTreeMap<PathBuf, Vec<Finding>>,
             in_degree: &mut BTreeMap<PathBuf, usize>,
             inherited_ctx: &mut BTreeMap<PathBuf, (Option<PathBuf>, Option<PathBuf>)>,
             walked: &BTreeSet<PathBuf>,
             next_frontier: &mut Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)>,
             pending: &mut Vec<(ModuleCandidate, PathBuf, usize)>,
             pending_by_dir: &mut BTreeMap<PathBuf, usize>,
             nesting_overflow: &mut bool| {
                if known.contains(&child) {
                    if is_same_dir(&child, parent_common) {
                        return;
                    }
                    submodule_stores.insert(child.clone());
                    let entry = store_checkouts.entry(child.clone()).or_default();
                    if entry.main == CheckoutState::Unknown {
                        match resolve_core_worktree_checkout(runner, &child, true) {
                            Ok((_, state)) => {
                                if let Some(live) = state.live_path() {
                                    known_checkouts.insert(live.to_path_buf());
                                }
                                entry.main = state;
                            }
                            Err(ref err) => {
                                if maybe_old_git_error(err) {
                                    runner.note_possible_old_git();
                                }
                                store_errors
                                    .entry(child.clone())
                                    .or_default()
                                    .push(common_dir_failure());
                                entry.main = CheckoutState::Unreadable(child.clone());
                            }
                        }
                    }
                    if let CheckoutState::Gone(ref orig_path) = entry.main
                        && let Some(parent_wt) = owner_wt.as_deref().or(outside_wt.as_deref())
                    {
                        let unset_core_wt = orig_path.is_none();
                        let (_, fb) =
                            fallback_submodule_checkout(runner, parent_wt, &rel_path, &child);
                        match fb {
                            CheckoutState::Live(live) if unset_core_wt => {
                                known_checkouts.insert(live.clone());
                                entry.main = CheckoutState::Live(live);
                            }
                            CheckoutState::Live(wt) | CheckoutState::Unconfirmed(wt) => {
                                entry.main = CheckoutState::Unconfirmed(wt);
                            }
                            CheckoutState::Unreadable(wt) => {
                                entry.main = CheckoutState::Unreadable(wt);
                            }
                            CheckoutState::Gone(_) | CheckoutState::Unknown => {}
                        }
                    }
                    let ctx = inherited_ctx.entry(child.clone()).or_default();
                    if ctx.0.is_none() {
                        ctx.0 = owner_wt;
                    }
                    if ctx.1.is_none() {
                        ctx.1 = outside_wt;
                    }
                    let rem = match in_degree.get_mut(&child) {
                        Some(deg) => {
                            *deg = deg.saturating_sub(1);
                            *deg
                        }
                        None => 0,
                    };
                    if rem == 0 && !walked.contains(&child) {
                        let (co, cx) = inherited_ctx.remove(&child).unwrap_or((None, None));
                        if nesting < MAX_SUBMODULE_NESTING {
                            next_frontier.push((child, co, cx, nesting + 1));
                        } else {
                            *nesting_overflow = true;
                        }
                    }
                } else {
                    queue_pending(
                        pending,
                        pending_by_dir,
                        ModuleCandidate {
                            git_dir: child,
                            rel_path,
                            owner_checkout: owner_wt,
                            outside_checkout: outside_wt,
                        },
                        parent_common.to_path_buf(),
                        nesting,
                    );
                }
            };

        for (common_dir, inherited_owner, inherited_outside, nesting) in
            std::mem::take(&mut frontier)
        {
            if !walked.insert(common_dir.clone()) {
                continue;
            }
            let main_state = store_checkouts
                .get(&common_dir)
                .map(|sc| sc.main.clone())
                .unwrap_or_default();
            let walk = raw_walks
                .remove(&common_dir)
                .unwrap_or_else(|| RawWalkBudget::walk_store(&common_dir));

            let sc = store_checkouts.entry(common_dir.clone()).or_default();
            if sc.linked.is_empty() {
                for lw in &walk.linked {
                    if let Some((listed, st)) = &lw.checkout {
                        if let Some(live) = st.live_path() {
                            known_checkouts.insert(live.to_path_buf());
                        }
                        sc.linked.push((listed.clone(), st.clone()));
                    }
                }
            }
            if walk.inaccessible > 0 || walk.common_dir_failures > 0 {
                let errs = store_errors.entry(common_dir.clone()).or_default();
                errs.extend(std::iter::repeat_with(inaccessible_finding).take(walk.inaccessible));
                errs.extend(
                    std::iter::repeat_with(common_dir_failure).take(walk.common_dir_failures),
                );
            }

            let (main_owner, main_outside) = main_modules_context(
                &common_dir,
                &main_state,
                inherited_owner.as_deref(),
                inherited_outside.as_deref(),
                canon_roots,
            );
            for child in walk.main_modules {
                handoff_child(
                    child,
                    &common_dir,
                    main_owner.clone(),
                    main_outside.clone(),
                    nesting,
                    &known,
                    &mut store_checkouts,
                    &mut known_checkouts,
                    &mut submodule_stores,
                    &mut store_errors,
                    &mut in_degree,
                    &mut inherited_ctx,
                    &walked,
                    &mut next_frontier,
                    &mut pending,
                    &mut pending_by_dir,
                    &mut nesting_overflow,
                );
            }
            for lw in walk.linked {
                let wt_owner = lw
                    .checkout
                    .as_ref()
                    .and_then(|(_, st)| st.path().map(Path::to_path_buf));
                let wt_outside = outside_only(wt_owner.as_deref(), canon_roots);
                for child in lw.modules {
                    handoff_child(
                        child,
                        &common_dir,
                        wt_owner.clone(),
                        wt_outside.clone(),
                        nesting,
                        &known,
                        &mut store_checkouts,
                        &mut known_checkouts,
                        &mut submodule_stores,
                        &mut store_errors,
                        &mut in_degree,
                        &mut inherited_ctx,
                        &walked,
                        &mut next_frontier,
                        &mut pending,
                        &mut pending_by_dir,
                        &mut nesting_overflow,
                    );
                }
            }
        }

        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            pending_by_dir.clear();
            let outcomes = run_parallel(&batch, jobs, |(cand, owner, nesting)| {
                probe_candidate(runner, cand, owner, &known, &rules, *nesting)
            });

            for ((cand, owner, nesting), outcome) in batch.into_iter().zip(outcomes) {
                match outcome {
                    ProbeOutcome::LeaveOut => {}
                    ProbeOutcome::AddStore {
                        common_dir: sub_common,
                        main_state,
                        next_owner,
                        next_outside,
                    } => {
                        if known.insert(sub_common.clone()) {
                            let entry_dir = match &main_state {
                                CheckoutState::Live(wt) => {
                                    known_checkouts.insert(wt.clone());
                                    wt.clone()
                                }
                                _ => {
                                    override_stores.insert(sub_common.clone());
                                    sub_common.clone()
                                }
                            };
                            stores_map.insert(sub_common.clone(), vec![entry_dir]);
                            submodule_stores.insert(sub_common.clone());
                            store_checkouts.insert(
                                sub_common.clone(),
                                StoreCheckouts {
                                    main: main_state,
                                    linked: Vec::new(),
                                },
                            );
                            if nesting < MAX_SUBMODULE_NESTING {
                                next_frontier.push((
                                    sub_common,
                                    next_owner,
                                    next_outside,
                                    nesting + 1,
                                ));
                            } else {
                                nesting_overflow = true;
                            }
                        }
                    }
                    ProbeOutcome::Failed {
                        maybe_old_git,
                        nested_walk,
                    } => {
                        if maybe_old_git {
                            runner.note_possible_old_git();
                        }
                        let errs = store_errors.entry(owner.clone()).or_default();
                        errs.push(common_dir_failure());
                        if let Some(nwalk) = nested_walk {
                            errs.extend(
                                std::iter::repeat_with(inaccessible_finding)
                                    .take(nwalk.inaccessible),
                            );
                            errs.extend(
                                std::iter::repeat_with(common_dir_failure)
                                    .take(nwalk.common_dir_failures),
                            );
                            for child in nwalk.main_modules {
                                handoff_child(
                                    child,
                                    &owner,
                                    cand.owner_checkout.clone(),
                                    cand.outside_checkout.clone(),
                                    nesting + 1,
                                    &known,
                                    &mut store_checkouts,
                                    &mut known_checkouts,
                                    &mut submodule_stores,
                                    &mut store_errors,
                                    &mut in_degree,
                                    &mut inherited_ctx,
                                    &walked,
                                    &mut next_frontier,
                                    &mut pending,
                                    &mut pending_by_dir,
                                    &mut nesting_overflow,
                                );
                            }
                            for lw in nwalk.linked {
                                let wt_owner = lw
                                    .checkout
                                    .as_ref()
                                    .and_then(|(_, st)| st.path().map(Path::to_path_buf));
                                let wt_outside = outside_only(wt_owner.as_deref(), canon_roots);
                                for child in lw.modules {
                                    handoff_child(
                                        child,
                                        &owner,
                                        wt_owner.clone(),
                                        wt_outside.clone(),
                                        nesting + 1,
                                        &known,
                                        &mut store_checkouts,
                                        &mut known_checkouts,
                                        &mut submodule_stores,
                                        &mut store_errors,
                                        &mut in_degree,
                                        &mut inherited_ctx,
                                        &walked,
                                        &mut next_frontier,
                                        &mut pending,
                                        &mut pending_by_dir,
                                        &mut nesting_overflow,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        next_frontier.sort_by(|a, b| a.0.cmp(&b.0));
        frontier = next_frontier;
    }

    SubmoduleExpansion {
        override_stores,
        submodule_stores,
        store_checkouts,
        known_checkouts,
        store_errors,
        nesting_overflow,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ModuleCandidateState, ModuleDecision, decide_module_candidate, is_owned_by_effective_user,
    };

    #[test]
    fn decide_module_candidate_covers_every_state_exhaustively() {
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::CannotOpen),
            ModuleDecision::ReportFailedCheck
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Live {
                followed_outside: true,
                in_skipped_folder: false,
            }),
            ModuleDecision::AuditLiveCheckout
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Live {
                followed_outside: true,
                in_skipped_folder: true,
            }),
            ModuleDecision::LeaveOut
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Live {
                followed_outside: false,
                in_skipped_folder: false,
            }),
            ModuleDecision::LeaveOut
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Live {
                followed_outside: false,
                in_skipped_folder: true,
            }),
            ModuleDecision::LeaveOut
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Gone),
            ModuleDecision::AuditWithoutCheckout
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Unreadable {
                in_skipped_folder: false,
            }),
            ModuleDecision::AuditUnreadableCheckout
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Unreadable {
                in_skipped_folder: true,
            }),
            ModuleDecision::LeaveOut
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Unconfirmed {
                in_skipped_folder: false,
            }),
            ModuleDecision::AuditUnconfirmedCheckout
        );
        assert_eq!(
            decide_module_candidate(ModuleCandidateState::Unconfirmed {
                in_skipped_folder: true,
            }),
            ModuleDecision::LeaveOut
        );
    }

    #[test]
    fn effective_user_ownership_matches_git_safe_directory_rule() {
        assert!(is_owned_by_effective_user(1000, 1000, None));
        assert!(is_owned_by_effective_user(1000, 1000, Some(2000)));
        assert!(!is_owned_by_effective_user(2000, 1000, None));
        assert!(!is_owned_by_effective_user(2000, 1000, Some(2000)));
        assert!(!is_owned_by_effective_user(0, 1000, None));

        assert!(is_owned_by_effective_user(0, 0, None));
        assert!(is_owned_by_effective_user(0, 0, Some(1000)));
        assert!(is_owned_by_effective_user(1000, 0, Some(1000)));
        assert!(!is_owned_by_effective_user(2000, 0, Some(1000)));
        assert!(!is_owned_by_effective_user(1000, 0, None));
    }

    #[cfg(unix)]
    #[test]
    fn parse_sudo_uid_accepts_only_valid_unsigned_decimal() {
        use super::parse_sudo_uid;
        use std::ffi::OsStr;

        assert_eq!(parse_sudo_uid(Some(OsStr::new("1000"))), Some(1000));
        assert_eq!(parse_sudo_uid(Some(OsStr::new("0"))), Some(0));
        assert_eq!(parse_sudo_uid(None), None);
        assert_eq!(parse_sudo_uid(Some(OsStr::new(""))), None);
        assert_eq!(parse_sudo_uid(Some(OsStr::new("-1"))), None);
        assert_eq!(parse_sudo_uid(Some(OsStr::new("1000abc"))), None);
        assert_eq!(
            parse_sudo_uid(Some(OsStr::new("99999999999999999999"))),
            None
        );
    }
}
