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
use crate::git::{GitError, GitRunner, parse_config_path};
use crate::model::{Certainty, EvidenceCode, FailureContext, Finding, Severity};

const MAX_MODULES_DIR_DEPTH: usize = 32;
const MAX_SUBMODULE_NESTING: usize = 16;
const MAX_MODULES_DIRS_VISITED: usize = 4096;

/// State of a checkout folder belonging to a Git directory (either a store's main checkout
/// or a linked worktree under `<common_dir>/worktrees/<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum CheckoutState {
    Live(PathBuf),
    Gone,
    Unreadable(PathBuf),
    #[default]
    Unknown,
}

impl CheckoutState {
    fn path(&self) -> Option<&Path> {
        match self {
            Self::Live(p) | Self::Unreadable(p) => Some(p.as_path()),
            Self::Gone | Self::Unknown => None,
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

fn is_file_or_symlink(path: &Path) -> io::Result<bool> {
    Ok(symlink_meta_if_present(path)?.is_some_and(|m| m.is_file() || m.is_symlink()))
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

/// Verifies whether `wt_path` is a live checkout whose `.git` points back to `expected_git_dir`.
///
/// Only a missing folder, missing `.git`, or a readable `.git` pointing elsewhere returns
/// `CheckoutState::Gone`. Permission errors, symlink loops, malformed/oversized `.git`,
/// dangling pointers, and failed canonicalisation return `CheckoutState::Unreadable`.
fn verify_checkout_dir(wt_path: &Path, expected_git_dir: &Path, norm_base: &Path) -> CheckoutState {
    let normalized = || canonical_or_ancestor_path(&resolve_forgiving(norm_base, wt_path));

    match check_dir_entry(wt_path) {
        Ok(true) => {}
        Ok(false) => return CheckoutState::Gone,
        Err(_) => return CheckoutState::Unreadable(normalized()),
    }
    let Ok(canon_wt) = fs::canonicalize(wt_path) else {
        return CheckoutState::Unreadable(normalized());
    };
    if is_same_dir(&canon_wt, expected_git_dir) {
        return CheckoutState::Gone;
    }

    let dot_git = canon_wt.join(".git");
    let dot_meta = match symlink_meta_if_present(&dot_git) {
        Ok(None) => return CheckoutState::Gone,
        Err(_) => return CheckoutState::Unreadable(canon_wt),
        Ok(Some(meta)) if meta.is_symlink() => match fs::metadata(&dot_git) {
            Ok(m) => m,
            Err(_) => return CheckoutState::Unreadable(canon_wt),
        },
        Ok(Some(meta)) => meta,
    };

    if dot_meta.is_dir() {
        return match fs::canonicalize(&dot_git) {
            Ok(pointed) if is_same_dir(&pointed, expected_git_dir) => CheckoutState::Live(canon_wt),
            Ok(_) => CheckoutState::Gone,
            Err(_) => CheckoutState::Unreadable(canon_wt),
        };
    }
    if !dot_meta.is_file() {
        return CheckoutState::Unreadable(canon_wt);
    }

    let bytes = match read_pointer_file(&dot_git) {
        Ok(None) => return CheckoutState::Gone,
        Ok(Some(bytes)) => bytes,
        Err(_) => return CheckoutState::Unreadable(canon_wt),
    };
    let Some(rel_or_abs) = gitdir_line(&bytes) else {
        return CheckoutState::Unreadable(canon_wt);
    };
    match fs::canonicalize(canon_wt.join(rel_or_abs)) {
        Ok(pointed) if is_same_dir(&pointed, expected_git_dir) => CheckoutState::Live(canon_wt),
        Ok(_) => CheckoutState::Gone,
        Err(_) => CheckoutState::Unreadable(canon_wt),
    }
}

/// Resolves a repository's checkout from its configured `core.worktree`.
fn resolve_core_worktree_checkout(
    runner: &GitRunner,
    git_dir: &Path,
    is_submodule: bool,
) -> Result<CheckoutState, GitError> {
    if !git_dir_owned_by_current_user(git_dir) {
        return Err(GitError::MalformedOutput(
            "git directory owned by another user",
        ));
    }
    let absent = if is_submodule {
        CheckoutState::Gone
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
        Err(GitError::NonZero(Some(1))) => return Ok(absent),
        Err(err) => return Err(err),
    };
    let raw = parse_config_path(&out)?;
    if raw.is_empty() {
        return Ok(absent);
    }
    let raw_path = PathBuf::from(raw);
    let wt_path = if raw_path.is_absolute() {
        raw_path
    } else {
        git_dir.join(raw_path)
    };
    Ok(verify_checkout_dir(&wt_path, git_dir, git_dir))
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
        return resolve_core_worktree_checkout(runner, common_dir, is_submodule);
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
    let has_head = is_file_or_symlink(&dir.join("HEAD"))?;
    let has_config = is_file_or_symlink(&dir.join("config"))?;
    let has_objects = is_dir("objects")?;
    let has_refs = is_dir("refs")?;
    let has_commondir = is_file_or_symlink(&dir.join("commondir"))?;
    Ok(
        (has_head && (has_objects || has_refs || has_commondir || has_config))
            || (has_config && (has_objects || has_refs))
            || (has_objects && has_refs),
    )
}

fn is_submodule_git_dir(common_dir: &Path) -> bool {
    let is_parent_git = |parent: &Path| {
        is_git_dir_candidate(parent).unwrap_or(false)
            || (parent.parent().and_then(|p| p.file_name()) == Some(OsStr::new("worktrees"))
                && is_file_or_symlink(&parent.join("HEAD")).unwrap_or(false)
                && is_file_or_symlink(&parent.join("gitdir")).unwrap_or(false))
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

fn outside_only(checkout: Option<&Path>, canon_roots: &[PathBuf]) -> Option<PathBuf> {
    checkout
        .filter(|dir| !is_within_any_root(dir, canon_roots))
        .map(Path::to_path_buf)
}

/// Whether `wt_path` relative to `parent_checkout` lies in a folder that discovery skips:
/// `.git`, any name in `exclude_dirs`, or a rebuildable cache ancestor (such as `node_modules`
/// or `build`) that is not itself a checkout.
fn is_skipped_under_checkout(
    wt_path: &Path,
    parent_checkout: &Path,
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
) -> bool {
    let Ok(rel) = wt_path.strip_prefix(parent_checkout) else {
        return true;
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
    fn within_unskipped(&self, wt_path: &Path, parent_wt: &Path) -> bool {
        is_within_root(wt_path, parent_wt)
            && !is_same_dir(wt_path, parent_wt)
            && !is_skipped_under_checkout(wt_path, parent_wt, self.rebuildable, self.exclude_dirs)
    }

    fn allows_outside(&self, wt_path: &Path, outside_checkout: Option<&Path>) -> bool {
        outside_checkout.is_some_and(|parent_wt| {
            !is_within_any_root(wt_path, self.canon_roots)
                && self.within_unskipped(wt_path, parent_wt)
        })
    }

    fn reports_unreadable(&self, wt_path: &Path, cand: &ModuleCandidate) -> bool {
        self.allows_outside(wt_path, cand.outside_checkout.as_deref())
            || (is_within_any_root(wt_path, self.canon_roots)
                && cand
                    .owner_checkout
                    .as_deref()
                    .is_some_and(|owner_wt| self.within_unskipped(wt_path, owner_wt)))
    }
}

struct ModuleCandidate {
    git_dir: PathBuf,
    owner_checkout: Option<PathBuf>,
    outside_checkout: Option<PathBuf>,
}

#[derive(Default)]
struct DiskModulesWalk {
    candidates: Vec<ModuleCandidate>,
    seen_known_submodules: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>)>,
    linked_checkouts: Vec<(PathBuf, CheckoutState)>,
    inaccessible: usize,
    common_dir_failures: usize,
}

struct WalkBudget<'a> {
    owner_common_dir: &'a Path,
    known: &'a DirSet,
    canon_roots: &'a [PathBuf],
    visited: BTreeSet<FolderId>,
    visited_dirs: usize,
    out: DiskModulesWalk,
}

impl<'a> WalkBudget<'a> {
    fn new(owner_common_dir: &'a Path, known: &'a DirSet, canon_roots: &'a [PathBuf]) -> Self {
        Self {
            owner_common_dir,
            known,
            canon_roots,
            visited: BTreeSet::new(),
            visited_dirs: 0,
            out: DiskModulesWalk::default(),
        }
    }

    fn walk_modules_root(
        &mut self,
        modules_dir: &Path,
        nesting: usize,
        owner_checkout: Option<&Path>,
        outside_checkout: Option<&Path>,
    ) {
        match check_dir_entry(modules_dir) {
            Ok(true) => {
                self.walk_modules_dir(modules_dir, 0, nesting, owner_checkout, outside_checkout);
            }
            Ok(false) => {}
            Err(_) => self.out.inaccessible += 1,
        }
    }

    fn walk_modules_dir(
        &mut self,
        dir: &Path,
        depth: usize,
        nesting: usize,
        owner_checkout: Option<&Path>,
        outside_checkout: Option<&Path>,
    ) {
        if depth > MAX_MODULES_DIR_DEPTH
            || nesting > MAX_SUBMODULE_NESTING
            || self.visited_dirs >= MAX_MODULES_DIRS_VISITED
        {
            self.out.inaccessible += 1;
            return;
        }
        let Some(id) = folder_id(dir) else {
            self.out.inaccessible += 1;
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
                self.out.inaccessible += 1;
                return;
            }
        };

        for entry in entries {
            let path = entry.path();
            match check_dir_entry(&path) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => {
                    self.out.inaccessible += 1;
                    continue;
                }
            }
            match is_git_dir_candidate(&path) {
                Err(_) => self.out.inaccessible += 1,
                Ok(true) => {
                    // A submodule's Git directory never has a `commondir` file of its own;
                    // one inside `modules/` could redirect Git to an arbitrary repository.
                    match symlink_meta_if_present(&path.join("commondir")) {
                        Ok(Some(_)) => {
                            self.out.common_dir_failures += 1;
                            continue;
                        }
                        Err(_) => {
                            self.out.inaccessible += 1;
                            continue;
                        }
                        Ok(None) => {}
                    }
                    match fs::canonicalize(&path) {
                        Ok(canon) if self.known.contains(&canon) => {
                            if !is_same_dir(&canon, self.owner_common_dir) {
                                self.out.seen_known_submodules.push((
                                    canon,
                                    owner_checkout.map(Path::to_path_buf),
                                    outside_checkout.map(Path::to_path_buf),
                                ));
                            }
                        }
                        Ok(canon) => self.out.candidates.push(ModuleCandidate {
                            git_dir: canon,
                            owner_checkout: owner_checkout.map(Path::to_path_buf),
                            outside_checkout: outside_checkout.map(Path::to_path_buf),
                        }),
                        Err(_) => self.out.inaccessible += 1,
                    }
                }
                Ok(false) => self.walk_modules_dir(
                    &path,
                    depth + 1,
                    nesting,
                    owner_checkout,
                    outside_checkout,
                ),
            }
        }
    }

    fn walk_store_roots(
        &mut self,
        common_dir: &Path,
        main_state: &CheckoutState,
        inherited_owner: Option<&Path>,
        inherited_outside: Option<&Path>,
        nesting: usize,
    ) {
        let main_owner = main_state.path().or(inherited_owner);
        let main_outside = match main_state.path() {
            Some(p) => outside_only(Some(p), self.canon_roots),
            None => inherited_outside.map(Path::to_path_buf),
        };
        self.walk_modules_root(
            &common_dir.join("modules"),
            nesting,
            main_owner,
            main_outside.as_deref(),
        );

        let worktrees_dir = common_dir.join("worktrees");
        match symlink_meta_if_present(&worktrees_dir) {
            Ok(Some(lmeta)) if lmeta.is_symlink() => match fs::metadata(&worktrees_dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return,
                // Report dangling symlink here (`scan_worktree_records_on_disk` ignores
                // `NotFound`), while letting it report `ELOOP`/unreadable once.
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    self.out.inaccessible += 1;
                    return;
                }
                Err(_) => return,
            },
            Ok(Some(lmeta)) if lmeta.is_dir() => {}
            _ => return,
        }
        if folder_id(&worktrees_dir).is_none_or(|id| !self.visited.insert(id)) {
            return;
        }
        let Ok(Some(wt_entries)) = read_sorted_entries(&worktrees_dir) else {
            return;
        };

        for entry in wt_entries {
            let path = entry.path();
            if !matches!(check_dir_entry(&path), Ok(true)) {
                continue;
            }
            let linked = resolve_linked_checkout(&path);
            let wt_owner = linked.as_ref().and_then(|(_, st)| st.path());
            let wt_outside = outside_only(wt_owner, self.canon_roots);
            self.walk_modules_root(
                &path.join("modules"),
                nesting,
                wt_owner,
                wt_outside.as_deref(),
            );
            if let Some(entry) = linked {
                self.out.linked_checkouts.push(entry);
            }
        }
    }
}

enum ProbeOutcome {
    Skip,
    AddStore {
        common_dir: PathBuf,
        main_state: CheckoutState,
        next_owner: Option<PathBuf>,
        next_outside: Option<PathBuf>,
    },
    Failed {
        maybe_old_git: bool,
        nested_candidates: Vec<ModuleCandidate>,
        nested_inaccessible: usize,
        nested_common_dir_failures: usize,
    },
}

fn probe_candidate(
    runner: &GitRunner,
    cand: &ModuleCandidate,
    owner_common_dir: &Path,
    known: &DirSet,
    rules: &ScopeRules<'_>,
    nesting: usize,
) -> ProbeOutcome {
    let mod_dir = &cand.git_dir;
    let fail = |dir: &Path, maybe_old_git: bool, walk_nested: bool| {
        if !walk_nested || nesting >= MAX_SUBMODULE_NESTING {
            return ProbeOutcome::Failed {
                maybe_old_git,
                nested_candidates: Vec::new(),
                nested_inaccessible: 0,
                nested_common_dir_failures: 0,
            };
        }
        let mut budget = WalkBudget::new(owner_common_dir, known, rules.canon_roots);
        budget.walk_store_roots(
            dir,
            &CheckoutState::Unknown,
            cand.owner_checkout.as_deref(),
            cand.outside_checkout.as_deref(),
            nesting + 1,
        );
        ProbeOutcome::Failed {
            maybe_old_git,
            nested_candidates: budget.out.candidates,
            nested_inaccessible: budget.out.inaccessible,
            nested_common_dir_failures: budget.out.common_dir_failures,
        }
    };

    if !matches!(
        symlink_meta_if_present(&mod_dir.join("commondir")),
        Ok(None)
    ) {
        return fail(mod_dir, false, false);
    }
    if !git_dir_owned_by_current_user(mod_dir) {
        return fail(mod_dir, false, true);
    }

    let mod_runner = runner.with_worktree_override(mod_dir);
    let sub_common = match resolve_common_dir(&mod_runner, mod_dir) {
        Ok(dir) => dir,
        Err(ref err) => return fail(mod_dir, maybe_old_git_error(err), true),
    };
    if !is_same_dir(&sub_common, mod_dir) && !git_dir_owned_by_current_user(&sub_common) {
        return fail(&sub_common, false, true);
    }
    if known.contains(&sub_common) {
        return ProbeOutcome::Skip;
    }

    match resolve_core_worktree_checkout(&mod_runner, &sub_common, true) {
        Ok(CheckoutState::Live(wt))
            if rules.allows_outside(&wt, cand.outside_checkout.as_deref()) =>
        {
            ProbeOutcome::AddStore {
                common_dir: sub_common,
                main_state: CheckoutState::Live(wt.clone()),
                next_owner: Some(wt.clone()),
                next_outside: Some(wt),
            }
        }
        Ok(CheckoutState::Live(_)) => ProbeOutcome::Skip,
        Ok(CheckoutState::Gone | CheckoutState::Unknown) => ProbeOutcome::AddStore {
            common_dir: sub_common,
            main_state: CheckoutState::Gone,
            next_owner: cand.owner_checkout.clone(),
            next_outside: cand.outside_checkout.clone(),
        },
        Ok(CheckoutState::Unreadable(wt_path)) if rules.reports_unreadable(&wt_path, cand) => {
            let next_outside =
                outside_only(Some(&wt_path), rules.canon_roots).or(cand.outside_checkout.clone());
            ProbeOutcome::AddStore {
                common_dir: sub_common,
                main_state: CheckoutState::Unreadable(wt_path.clone()),
                next_owner: Some(wt_path),
                next_outside,
            }
        }
        Ok(CheckoutState::Unreadable(_)) => ProbeOutcome::Skip,
        Err(ref err) => fail(&sub_common, maybe_old_git_error(err), true),
    }
}

/// Resolves checkouts and expands `stores_map` in place with all unreached submodule
/// repositories under `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` (both
/// removed submodules and live submodules inside followed checkouts outside `canon_roots`,
/// including nested ones) before any store is audited.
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
    let mut seen_candidates = DirSet::default();
    let mut override_stores = BTreeSet::new();
    let mut submodule_stores = BTreeSet::new();
    let mut store_checkouts: BTreeMap<PathBuf, StoreCheckouts> = BTreeMap::new();
    let mut known_checkouts = discovered_checkouts.clone();
    let mut store_errors: BTreeMap<PathBuf, Vec<Finding>> = BTreeMap::new();
    let mut requeued_known = BTreeSet::new();
    let mut nesting_overflow = false;

    // Resolve every already-known store's main checkout once before walking or auditing.
    let initial_stores: Vec<(PathBuf, Vec<PathBuf>, bool)> = stores_map
        .iter()
        .map(|(dir, dirs)| (dir.clone(), dirs.clone(), is_submodule_git_dir(dir)))
        .collect();
    let initial_mains = run_parallel(&initial_stores, jobs, |(dir, dirs, is_sub)| {
        resolve_main_checkout(runner, dir, dirs, *is_sub)
    });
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

    let mut frontier: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)> = known
        .paths
        .iter()
        .cloned()
        .map(|dir| (dir, None, None, 0usize))
        .collect();

    while !frontier.is_empty() {
        let mut pending: Vec<(ModuleCandidate, PathBuf, usize)> = Vec::new();
        let mut next_frontier: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)> = Vec::new();

        for (common_dir, inherited_owner, inherited_outside, nesting) in
            std::mem::take(&mut frontier)
        {
            let main_state = store_checkouts
                .get(&common_dir)
                .map(|sc| sc.main.clone())
                .unwrap_or_default();
            let mut budget = WalkBudget::new(&common_dir, &known, canon_roots);
            budget.walk_store_roots(
                &common_dir,
                &main_state,
                inherited_owner.as_deref(),
                inherited_outside.as_deref(),
                nesting,
            );

            for (_, st) in &budget.out.linked_checkouts {
                if let Some(live) = st.live_path() {
                    known_checkouts.insert(live.to_path_buf());
                }
            }
            let sc = store_checkouts.entry(common_dir.clone()).or_default();
            if sc.linked.is_empty() && !budget.out.linked_checkouts.is_empty() {
                sc.linked = budget.out.linked_checkouts;
            }
            if budget.out.inaccessible > 0 || budget.out.common_dir_failures > 0 {
                let errs = store_errors.entry(common_dir.clone()).or_default();
                errs.extend(
                    std::iter::repeat_with(inaccessible_finding).take(budget.out.inaccessible),
                );
                errs.extend(
                    std::iter::repeat_with(common_dir_failure).take(budget.out.common_dir_failures),
                );
            }

            for (known_sub, sub_owner, sub_outside) in budget.out.seen_known_submodules {
                submodule_stores.insert(known_sub.clone());
                let entry = store_checkouts.entry(known_sub.clone()).or_default();
                let mut rewalk = entry.main == CheckoutState::Gone && sub_outside.is_some();
                if entry.main == CheckoutState::Unknown {
                    match resolve_core_worktree_checkout(runner, &known_sub, true) {
                        Ok(state) => {
                            if let Some(live) = state.live_path() {
                                known_checkouts.insert(live.to_path_buf());
                            }
                            entry.main = state;
                            rewalk = true;
                        }
                        Err(ref err) => {
                            if maybe_old_git_error(err) {
                                runner.note_possible_old_git();
                            }
                            store_errors
                                .entry(known_sub.clone())
                                .or_default()
                                .push(common_dir_failure());
                            entry.main = CheckoutState::Unreadable(known_sub.clone());
                        }
                    }
                }
                if rewalk && requeued_known.insert(known_sub.clone()) {
                    if nesting < MAX_SUBMODULE_NESTING {
                        next_frontier.push((known_sub, sub_owner, sub_outside, nesting + 1));
                    } else {
                        nesting_overflow = true;
                    }
                }
            }

            for cand in budget.out.candidates {
                if seen_candidates.insert(cand.git_dir.clone()) {
                    pending.push((cand, common_dir.clone(), nesting));
                }
            }
        }

        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            let outcomes = run_parallel(&batch, jobs, |(cand, owner, nesting)| {
                probe_candidate(runner, cand, owner, &known, &rules, *nesting)
            });

            for ((_, owner, nesting), outcome) in batch.into_iter().zip(outcomes) {
                match outcome {
                    ProbeOutcome::Skip => {}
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
                        nested_candidates,
                        nested_inaccessible,
                        nested_common_dir_failures,
                    } => {
                        if maybe_old_git {
                            runner.note_possible_old_git();
                        }
                        let errs = store_errors.entry(owner.clone()).or_default();
                        errs.push(common_dir_failure());
                        errs.extend(
                            std::iter::repeat_with(inaccessible_finding).take(nested_inaccessible),
                        );
                        errs.extend(
                            std::iter::repeat_with(common_dir_failure)
                                .take(nested_common_dir_failures),
                        );
                        for nested in nested_candidates {
                            if seen_candidates.insert(nested.git_dir.clone()) {
                                pending.push((nested, owner.clone(), nesting + 1));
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
    use super::is_owned_by_effective_user;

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
