use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::audit::{
    FolderId, MAX_RECORDED_PATH, folder_id, gitdir_line, if_present, is_within_any_root,
    maybe_old_git_error, named_git_dir, pointer_path, read_pointer_file, resolve_common_dir,
    resolve_forgiving,
};
use crate::collectors::{canonical_or_ancestor_path, is_same_dir, is_within_root};
use crate::git::{GitError, GitRunner, parse_config_path};
use crate::model::{Certainty, EvidenceCode, FailureContext, Finding, Severity};

/// Maximum directory depth inside a single `modules/` tree (handles slash-separated names
/// such as `modules/libs/foo`, while bounding pathological trees).
const MAX_MODULES_DIR_DEPTH: usize = 32;

/// Maximum levels of nested submodules (`modules/a/modules/b/...`).
const MAX_SUBMODULE_NESTING: usize = 16;

/// Maximum directories visited while walking `modules/` trees for one store.
const MAX_MODULES_DIRS_VISITED: usize = 4096;

/// Whether `dir_uid` is accepted by Git's `safe.directory` ownership rule on Unix for
/// effective user `euid` and optional `sudo_uid` (from `SUDO_UID` when running as root).
pub(crate) fn is_owned_by_effective_user(dir_uid: u32, euid: u32, sudo_uid: Option<u32>) -> bool {
    if dir_uid == euid {
        return true;
    }
    euid == 0 && sudo_uid == Some(dir_uid)
}

#[cfg(unix)]
fn parse_sudo_uid(val: Option<&OsStr>) -> Option<u32> {
    let text = val?.to_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

/// Checks ownership of the resolved Git directory before invoking Git with `GIT_DIR` set
/// (which bypasses Git's own `safe.directory` ownership check). Uses `stat` only, costing
/// zero extra Git processes.
fn git_dir_owned_by_current_user(git_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = fs::metadata(git_dir) else {
            return false;
        };
        let euid = unsafe { libc::geteuid() };
        let sudo_uid = if euid == 0 {
            parse_sudo_uid(std::env::var_os("SUDO_UID").as_deref())
        } else {
            None
        };
        is_owned_by_effective_user(meta.uid(), euid, sudo_uid)
    }
    #[cfg(not(unix))]
    {
        let _ = git_dir;
        true
    }
}

/// A candidate submodule Git directory found under `<common_dir>/modules` or
/// `<common_dir>/worktrees/<id>/modules`, paired with:
/// - `owner_checkout`: the confirmed checkout that owns that `modules/` directory (whether
///   inside or outside the scan roots), used to recognize unreadable in-root submodules;
/// - `outside_checkout`: the followed checkout outside the scan roots (if any), used to
///   follow live outside submodules.
struct ModuleCandidate {
    git_dir: PathBuf,
    owner_checkout: Option<PathBuf>,
    outside_checkout: Option<PathBuf>,
}

/// Result of walking `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` on disk.
#[derive(Default)]
struct DiskModulesWalk {
    /// Candidate submodule Git directories (canonical paths) not yet in `known_common_dirs`,
    /// sorted deterministically.
    candidates: Vec<ModuleCandidate>,
    /// Already-known stores encountered under this store's `modules/` folders (other than
    /// the parent store itself), so `audit_store` knows they are submodule Git directories.
    seen_known_submodules: Vec<PathBuf>,
    /// Number of unreadable directories, dangling/unreadable symlinks, stat errors, or walk
    /// bounds hit.
    inaccessible: usize,
}

/// Checks `symlink_metadata(path)` without following symlinks:
/// - `Ok(Some(meta))` if present,
/// - `Ok(None)` if `NotFound` or `NotADirectory`,
/// - `Err(e)` on permission or other I/O error.
fn symlink_meta_if_present(path: &Path) -> io::Result<Option<fs::Metadata>> {
    if_present(fs::symlink_metadata(path))
}

/// Whether `dir` inside a `modules/` tree looks like a Git directory (healthy or damaged),
/// rather than a plain intermediate namespace folder such as `modules/libs` for `libs/foo`.
///
/// Propagates permission and I/O errors so an unreadable candidate directory is never
/// silently skipped. A folder containing both `objects/` and `refs/` directories is treated
/// as a (possibly half-deleted) Git directory even if `HEAD` and `config` are gone.
fn is_git_dir_candidate(dir: &Path) -> io::Result<bool> {
    let is_file_or_link =
        |name: &str| -> io::Result<bool> {
            Ok(symlink_meta_if_present(&dir.join(name))?
                .is_some_and(|m| m.is_file() || m.is_symlink()))
        };
    let is_dir_entry = |name: &str| -> io::Result<bool> {
        Ok(if_present(fs::metadata(dir.join(name)))?.is_some_and(|m| m.is_dir()))
    };

    let has_head = is_file_or_link("HEAD")?;
    let has_config = is_file_or_link("config")?;
    let has_objects = is_dir_entry("objects")?;
    let has_refs = is_dir_entry("refs")?;
    let has_commondir = is_file_or_link("commondir")?;

    Ok(
        (has_head && (has_objects || has_refs || has_commondir || has_config))
            || (has_config && (has_objects || has_refs))
            || (has_objects && has_refs),
    )
}

/// Whether `parent` is a Git directory or a linked worktree admin directory
/// (`<common_dir>/worktrees/<id>`).
fn is_parent_git_or_worktree_admin_dir(parent: &Path) -> bool {
    if is_git_dir_candidate(parent).unwrap_or(false) {
        return true;
    }
    let under_worktrees = parent
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("worktrees");
    if !under_worktrees {
        return false;
    }
    let has_head = symlink_meta_if_present(&parent.join("HEAD"))
        .ok()
        .flatten()
        .is_some_and(|m| m.is_file() || m.is_symlink());
    let has_gitdir = symlink_meta_if_present(&parent.join("gitdir"))
        .ok()
        .flatten()
        .is_some_and(|m| m.is_file() || m.is_symlink());
    has_head && has_gitdir
}

/// Whether `common_dir` lies below a `modules` directory belonging to a parent Git directory
/// (`<parent_git_dir>/modules/...` or `<parent_git_dir>/worktrees/<id>/modules/...`).
///
/// Distinguishes submodule Git directories from ordinary `--separate-git-dir` repositories
/// when a store was discovered only through one of its linked worktrees.
pub(crate) fn is_submodule_git_dir(common_dir: &Path) -> bool {
    let mut cur = common_dir.parent();
    for _ in 0..=MAX_MODULES_DIR_DEPTH {
        let Some(dir) = cur else {
            break;
        };
        if dir.file_name().and_then(|n| n.to_str()) == Some("modules")
            && let Some(parent) = dir.parent()
            && is_parent_git_or_worktree_admin_dir(parent)
        {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Resolves the confirmed main checkout directory of `common_dir`, when one exists on disk
/// and its `.git` points back to `common_dir`. Uses filesystem checks only (zero Git calls).
fn main_checkout_dir(common_dir: &Path, store_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in store_dirs {
        if !is_same_dir(dir, common_dir)
            && let Ok(pointed) = named_git_dir(dir)
            && is_same_dir(&pointed, common_dir)
            && let Ok(canon) = fs::canonicalize(dir)
        {
            return Some(canon);
        }
    }
    if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
        && let Some(parent) = common_dir.parent()
        && let Ok(canon) = fs::canonicalize(parent)
        && let Ok(pointed) = named_git_dir(&canon)
        && is_same_dir(&pointed, common_dir)
    {
        return Some(canon);
    }
    None
}

/// Resolves the confirmed checkout directory of a linked worktree admin dir
/// (`<common_dir>/worktrees/<id>`), when the folder exists and its `.git` points back to
/// `wt_admin_dir`. Uses bounded filesystem reads only (zero Git calls).
fn worktree_checkout_dir(wt_admin_dir: &Path) -> Option<PathBuf> {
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
    let canon = fs::canonicalize(&resolved).ok()?;
    if !canon.is_dir() {
        return None;
    }
    let pointed = named_git_dir(&canon).ok()?;
    is_same_dir(&pointed, wt_admin_dir).then_some(canon)
}

/// Returns `Some(checkout)` only when `checkout` lies outside every scanned root.
fn outside_only(checkout: Option<&Path>, canon_roots: &[PathBuf]) -> Option<PathBuf> {
    checkout
        .filter(|dir| !is_within_any_root(dir, canon_roots))
        .map(Path::to_path_buf)
}

struct WalkBudget<'a> {
    owner_common_dir: &'a Path,
    known_common_dirs: &'a BTreeSet<PathBuf>,
    known_ids: &'a BTreeSet<FolderId>,
    canon_roots: &'a [PathBuf],
    visited: BTreeSet<FolderId>,
    visited_dirs: usize,
    out: DiskModulesWalk,
}

impl<'a> WalkBudget<'a> {
    fn new(
        owner_common_dir: &'a Path,
        known_common_dirs: &'a BTreeSet<PathBuf>,
        known_ids: &'a BTreeSet<FolderId>,
        canon_roots: &'a [PathBuf],
    ) -> Self {
        Self {
            owner_common_dir,
            known_common_dirs,
            known_ids,
            canon_roots,
            visited: BTreeSet::new(),
            visited_dirs: 0,
            out: DiskModulesWalk::default(),
        }
    }

    fn is_known(&self, canon: &Path) -> bool {
        self.known_common_dirs.contains(canon)
            || folder_id(canon).is_some_and(|id| self.known_ids.contains(&id))
    }

    fn walk_modules_root(
        &mut self,
        modules_dir: &Path,
        nesting: usize,
        owner_checkout: Option<&Path>,
        outside_checkout: Option<&Path>,
    ) {
        let lmeta = match symlink_meta_if_present(modules_dir) {
            Ok(None) => return,
            Ok(Some(meta)) => meta,
            Err(_) => {
                self.out.inaccessible += 1;
                return;
            }
        };
        if lmeta.is_symlink() {
            // Follow symlinked `modules` folders as Git does; a dangling symlink, symlink
            // loop, or unreadable target is a failed check.
            match fs::metadata(modules_dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return,
                Err(_) => {
                    self.out.inaccessible += 1;
                    return;
                }
            }
        } else if !lmeta.is_dir() {
            return;
        }
        self.walk_modules_dir(modules_dir, 0, nesting, owner_checkout, outside_checkout);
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

        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
            Err(_) => {
                self.out.inaccessible += 1;
                return;
            }
        };

        let mut entries: Vec<(OsString, fs::DirEntry)> = Vec::new();
        for entry_res in rd {
            match entry_res {
                Ok(entry) => entries.push((entry.file_name(), entry)),
                Err(_) => {
                    self.out.inaccessible += 1;
                    return;
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (_name, entry) in entries {
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(_) => {
                    self.out.inaccessible += 1;
                    continue;
                }
            };
            if ft.is_symlink() {
                // Follow symlinks inside `modules/` as Git does; dangling symlinks, loops,
                // and unreadable targets fail the check.
                match fs::metadata(&path) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => continue,
                    Err(_) => {
                        self.out.inaccessible += 1;
                        continue;
                    }
                }
            } else if !ft.is_dir() {
                continue;
            }
            match is_git_dir_candidate(&path) {
                Err(_) => {
                    self.out.inaccessible += 1;
                }
                Ok(true) => match fs::canonicalize(&path) {
                    Ok(canon) => {
                        if self.is_known(&canon) {
                            if !is_same_dir(&canon, self.owner_common_dir) {
                                self.out.seen_known_submodules.push(canon);
                            }
                        } else {
                            self.out.candidates.push(ModuleCandidate {
                                git_dir: canon,
                                owner_checkout: owner_checkout.map(Path::to_path_buf),
                                outside_checkout: outside_checkout.map(Path::to_path_buf),
                            });
                        }
                    }
                    Err(_) => {
                        self.out.inaccessible += 1;
                    }
                },
                Ok(false) => {
                    self.walk_modules_dir(
                        &path,
                        depth + 1,
                        nesting,
                        owner_checkout,
                        outside_checkout,
                    );
                }
            }
        }
    }

    fn walk_store_roots(
        &mut self,
        common_dir: &Path,
        store_dirs: &[PathBuf],
        inherited_owner: Option<&Path>,
        inherited_outside: Option<&Path>,
        nesting: usize,
    ) {
        let main_owner = main_checkout_dir(common_dir, store_dirs)
            .or_else(|| inherited_owner.map(Path::to_path_buf));
        let main_outside = outside_only(main_owner.as_deref(), self.canon_roots)
            .or_else(|| inherited_outside.map(Path::to_path_buf));
        self.walk_modules_root(
            &common_dir.join("modules"),
            nesting,
            main_owner.as_deref(),
            main_outside.as_deref(),
        );

        let worktrees_dir = common_dir.join("worktrees");
        match symlink_meta_if_present(&worktrees_dir) {
            Ok(None) => return,
            Err(_) => return,
            Ok(Some(lmeta)) => {
                if lmeta.is_symlink() {
                    // Follow symlinked `<common_dir>/worktrees` as Git and
                    // `scan_worktree_records_on_disk` do. Report a dangling symlink here
                    // (since `scan_worktree_records_on_disk` ignores `NotFound`), while
                    // letting `scan_worktree_records_on_disk` report `ELOOP`/unreadable
                    // targets once without duplicating.
                    match fs::metadata(&worktrees_dir) {
                        Ok(meta) if meta.is_dir() => {}
                        Ok(_) => return,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::NotFound | ErrorKind::NotADirectory
                            ) =>
                        {
                            self.out.inaccessible += 1;
                            return;
                        }
                        Err(_) => return,
                    }
                } else if !lmeta.is_dir() {
                    return;
                }
            }
        }

        let Some(wt_dir_id) = folder_id(&worktrees_dir) else {
            return;
        };
        if !self.visited.insert(wt_dir_id) {
            return;
        }

        let rd = match fs::read_dir(&worktrees_dir) {
            Ok(rd) => rd,
            Err(_) => return,
        };
        let mut wt_entries: Vec<(OsString, fs::DirEntry)> = Vec::new();
        for entry_res in rd {
            match entry_res {
                Ok(entry) => wt_entries.push((entry.file_name(), entry)),
                Err(_) => {
                    self.out.inaccessible += 1;
                    return;
                }
            }
        }
        wt_entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (_name, entry) in wt_entries {
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(_) => {
                    self.out.inaccessible += 1;
                    continue;
                }
            };
            if ft.is_symlink() {
                if !fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
                    continue;
                }
            } else if !ft.is_dir() {
                continue;
            }
            let wt_owner = worktree_checkout_dir(&path);
            let wt_outside = outside_only(wt_owner.as_deref(), self.canon_roots);
            self.walk_modules_root(
                &path.join("modules"),
                nesting,
                wt_owner.as_deref(),
                wt_outside.as_deref(),
            );
        }
    }
}

/// Result of checking whether a submodule Git directory has a live checkout at `core.worktree`.
pub(crate) enum LiveCheckout {
    /// `core.worktree` is unset, missing, empty, or holds a readable `.git` pointing elsewhere.
    None,
    /// A real checkout folder exists at `canon_wt` and its `.git` points back to this Git dir.
    Live(PathBuf),
    /// `core.worktree` points to a folder whose existence, canonical path, or `.git` entry
    /// could not be confirmed safely (permission error, symlink loop, oversized/malformed
    /// `.git`, dangling pointer, or failed canonicalisation).
    Unreadable(PathBuf),
}

/// Checks whether `git_dir` currently has a real checkout folder on disk at its configured
/// `core.worktree` whose `.git` points back to `git_dir`.
///
/// Only a missing folder, missing `.git`, or a readable `.git` that points elsewhere counts as
/// `LiveCheckout::None`. Any permission error, symlink loop, malformed/oversized `.git`,
/// dangling pointer, or failed canonicalisation returns `LiveCheckout::Unreadable`.
pub(crate) fn live_checkout_dir(
    runner: &GitRunner,
    git_dir: &Path,
) -> Result<LiveCheckout, GitError> {
    if !git_dir_owned_by_current_user(git_dir) {
        return Err(GitError::MalformedOutput(
            "git directory owned by another user",
        ));
    }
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
        // Exit 1 means `core.worktree` is not set (e.g. after `git submodule deinit`).
        Err(GitError::NonZero(Some(1))) => return Ok(LiveCheckout::None),
        Err(err) => return Err(err),
    };
    let raw = parse_config_path(&out)?;
    if raw.is_empty() {
        return Ok(LiveCheckout::None);
    }
    let raw_path = PathBuf::from(raw);
    let wt_path = if raw_path.is_absolute() {
        raw_path
    } else {
        git_dir.join(raw_path)
    };
    let normalized_wt = || canonical_or_ancestor_path(&resolve_forgiving(git_dir, &wt_path));

    // Check `symlink_metadata` first so a dangling symlink or symlink loop at `wt_path` is
    // distinguished from a genuinely missing folder.
    match if_present(fs::symlink_metadata(&wt_path)) {
        Ok(None) => return Ok(LiveCheckout::None),
        Err(_) => return Ok(LiveCheckout::Unreadable(normalized_wt())),
        Ok(Some(lmeta)) => {
            if lmeta.is_symlink() {
                match fs::metadata(&wt_path) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => return Ok(LiveCheckout::None),
                    Err(_) => return Ok(LiveCheckout::Unreadable(normalized_wt())),
                }
            } else if !lmeta.is_dir() {
                return Ok(LiveCheckout::None);
            }
        }
    }

    let Ok(canon_wt) = fs::canonicalize(&wt_path) else {
        return Ok(LiveCheckout::Unreadable(normalized_wt()));
    };
    if is_same_dir(&canon_wt, git_dir) {
        return Ok(LiveCheckout::None);
    }

    let dot_git = canon_wt.join(".git");
    let dot_meta = match if_present(fs::symlink_metadata(&dot_git)) {
        Ok(None) => return Ok(LiveCheckout::None),
        Err(_) => return Ok(LiveCheckout::Unreadable(canon_wt)),
        Ok(Some(meta)) => meta,
    };

    let effective_meta = if dot_meta.is_symlink() {
        match fs::metadata(&dot_git) {
            Ok(meta) => meta,
            Err(_) => return Ok(LiveCheckout::Unreadable(canon_wt)),
        }
    } else {
        dot_meta
    };

    if effective_meta.is_dir() {
        return match fs::canonicalize(&dot_git) {
            Ok(pointed) if is_same_dir(&pointed, git_dir) => Ok(LiveCheckout::Live(canon_wt)),
            Ok(_) => Ok(LiveCheckout::None),
            Err(_) => Ok(LiveCheckout::Unreadable(canon_wt)),
        };
    }

    if !effective_meta.is_file() {
        return Ok(LiveCheckout::Unreadable(canon_wt));
    }

    let bytes = match read_pointer_file(&dot_git) {
        Ok(None) => return Ok(LiveCheckout::None),
        Ok(Some(bytes)) => bytes,
        Err(_) => return Ok(LiveCheckout::Unreadable(canon_wt)),
    };
    let Some(rel_or_abs) = gitdir_line(&bytes) else {
        return Ok(LiveCheckout::Unreadable(canon_wt));
    };
    let target = canon_wt.join(rel_or_abs);
    match fs::canonicalize(&target) {
        Ok(pointed) if is_same_dir(&pointed, git_dir) => Ok(LiveCheckout::Live(canon_wt)),
        Ok(_) => Ok(LiveCheckout::None),
        Err(_) => Ok(LiveCheckout::Unreadable(canon_wt)),
    }
}

/// Whether `live_wt` is an eligible submodule checkout inside the followed outside checkout
/// `outside_checkout`, and outside every scanned root.
fn is_allowed_outside_submodule(
    live_wt: &Path,
    outside_checkout: Option<&Path>,
    canon_roots: &[PathBuf],
) -> bool {
    let Some(parent_wt) = outside_checkout else {
        return false;
    };
    !is_within_any_root(live_wt, canon_roots)
        && is_within_root(live_wt, parent_wt)
        && !is_same_dir(live_wt, parent_wt)
}

/// Whether `wt_path` inside a scanned root lies under a folder name that discovery skips
/// (`exclude_dirs`, `.git`, or a rebuildable cache ancestor like `node_modules`).
fn is_skipped_in_root_checkout(
    wt_path: &Path,
    owner_checkout: &Path,
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
) -> bool {
    let Ok(rel) = wt_path.strip_prefix(owner_checkout) else {
        return true;
    };
    let components: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    for (idx, name) in components.iter().enumerate() {
        if *name == ".git" || exclude_dirs.iter().any(|ex| ex == name) {
            return true;
        }
        // Rebuildable cache directories (e.g. `node_modules`) are skipped as ancestors inside a
        // checkout.
        if idx + 1 < components.len() && rebuildable.contains(*name) {
            return true;
        }
    }
    false
}

/// Whether an unreadable submodule checkout at `wt_path` should be reported as an unreadable
/// checkout (exit 2) rather than skipped (as for `node_modules` or escaped `core.worktree`).
fn is_reportable_unreadable_submodule(
    wt_path: &Path,
    cand: &ModuleCandidate,
    canon_roots: &[PathBuf],
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
) -> bool {
    if is_allowed_outside_submodule(wt_path, cand.outside_checkout.as_deref(), canon_roots) {
        return true;
    }
    if is_within_any_root(wt_path, canon_roots)
        && let Some(owner_wt) = cand.owner_checkout.as_deref()
        && is_within_root(wt_path, owner_wt)
        && !is_same_dir(wt_path, owner_wt)
        && !is_skipped_in_root_checkout(wt_path, owner_wt, rebuildable, exclude_dirs)
    {
        return true;
    }
    false
}

enum ProbeOutcome {
    /// Already audited via a live folder, or a live checkout inside an excluded/unfollowed place.
    Skip,
    /// A live submodule checkout inside a followed outside checkout: audit as a normal checkout.
    LiveOutside {
        common_dir: PathBuf,
        worktree_dir: PathBuf,
    },
    /// Removed submodule ready to audit at its canonical common directory.
    Removed(PathBuf),
    /// A submodule checkout folder or its `.git` could not be read: audit `common_dir` with
    /// `SkippedUnreadableCheckout` (emits `inaccessible_path`, exit 2, never called removed)
    /// while still reporting commits/branches/stashes in the Git directory.
    UnreadableCheckout(PathBuf),
    /// Could not be opened or its config could not be read; also carries any nested submodule
    /// candidates found inside it so a broken outer submodule cannot hide a healthy inner one.
    Failed {
        maybe_old_git: bool,
        nested_candidates: Vec<ModuleCandidate>,
        nested_inaccessible: usize,
    },
}

#[allow(clippy::too_many_arguments)]
fn probe_candidate(
    runner: &GitRunner,
    cand: &ModuleCandidate,
    owner_common_dir: &Path,
    known_common_dirs: &BTreeSet<PathBuf>,
    known_ids: &BTreeSet<FolderId>,
    canon_roots: &[PathBuf],
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
    nesting: usize,
) -> ProbeOutcome {
    let mod_dir = &cand.git_dir;
    let walk_nested_on_failure = |dir: &Path| {
        let mut nested_budget =
            WalkBudget::new(owner_common_dir, known_common_dirs, known_ids, canon_roots);
        if nesting < MAX_SUBMODULE_NESTING {
            nested_budget.walk_store_roots(
                dir,
                &[],
                cand.owner_checkout.as_deref(),
                cand.outside_checkout.as_deref(),
                nesting + 1,
            );
        }
        (nested_budget.out.candidates, nested_budget.out.inaccessible)
    };
    if !git_dir_owned_by_current_user(mod_dir) {
        let (nested_candidates, nested_inaccessible) = walk_nested_on_failure(mod_dir);
        return ProbeOutcome::Failed {
            maybe_old_git: false,
            nested_candidates,
            nested_inaccessible,
        };
    }
    let mod_runner = runner.with_worktree_override(mod_dir);
    match resolve_common_dir(&mod_runner, mod_dir) {
        Err(ref err) => {
            let (nested_candidates, nested_inaccessible) = walk_nested_on_failure(mod_dir);
            ProbeOutcome::Failed {
                maybe_old_git: maybe_old_git_error(err),
                nested_candidates,
                nested_inaccessible,
            }
        }
        Ok(sub_common_dir) => {
            if !is_same_dir(&sub_common_dir, mod_dir)
                && !git_dir_owned_by_current_user(&sub_common_dir)
            {
                let (nested_candidates, nested_inaccessible) =
                    walk_nested_on_failure(&sub_common_dir);
                return ProbeOutcome::Failed {
                    maybe_old_git: false,
                    nested_candidates,
                    nested_inaccessible,
                };
            }
            if known_common_dirs.contains(&sub_common_dir)
                || folder_id(&sub_common_dir).is_some_and(|id| known_ids.contains(&id))
            {
                return ProbeOutcome::Skip;
            }
            match live_checkout_dir(&mod_runner, &sub_common_dir) {
                Ok(LiveCheckout::Live(live_wt)) => {
                    if is_allowed_outside_submodule(
                        &live_wt,
                        cand.outside_checkout.as_deref(),
                        canon_roots,
                    ) {
                        ProbeOutcome::LiveOutside {
                            common_dir: sub_common_dir,
                            worktree_dir: live_wt,
                        }
                    } else {
                        ProbeOutcome::Skip
                    }
                }
                Ok(LiveCheckout::None) => ProbeOutcome::Removed(sub_common_dir),
                Ok(LiveCheckout::Unreadable(wt_path)) => {
                    if is_reportable_unreadable_submodule(
                        &wt_path,
                        cand,
                        canon_roots,
                        rebuildable,
                        exclude_dirs,
                    ) {
                        ProbeOutcome::UnreadableCheckout(sub_common_dir)
                    } else {
                        ProbeOutcome::Skip
                    }
                }
                Err(ref err) => {
                    let (nested_candidates, nested_inaccessible) =
                        walk_nested_on_failure(&sub_common_dir);
                    ProbeOutcome::Failed {
                        maybe_old_git: maybe_old_git_error(err),
                        nested_candidates,
                        nested_inaccessible,
                    }
                }
            }
        }
    }
}

/// Result of expanding `stores_map` with removed and outside submodule repositories before auditing.
pub(crate) struct SubmoduleExpansion {
    /// Stores added as checkoutless/unreadable submodules requiring `GIT_DIR`/`GIT_WORK_TREE` override.
    pub override_stores: BTreeSet<PathBuf>,
    /// All canonical store paths confirmed to live under a parent's `modules/` directory
    /// (including already-discovered submodules reached via linked worktrees).
    pub submodule_stores: BTreeSet<PathBuf>,
    /// Stores whose configured checkout folder or `.git` entry could not be read.
    pub unreadable_checkout_stores: BTreeSet<PathBuf>,
    /// Live submodule checkout paths followed inside outside checkouts (so `--weight` skips
    /// nested submodule caches when measuring their parent).
    pub followed_checkouts: BTreeSet<PathBuf>,
    /// Incomplete-check findings attributed to each parent store's canonical `common_dir`.
    pub store_errors: BTreeMap<PathBuf, Vec<Finding>>,
    /// True if nested submodule expansion hit `MAX_SUBMODULE_NESTING`.
    pub nesting_overflow: bool,
}

/// Expands `stores_map` in place with all unreached submodule repositories under
/// `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` (both removed submodules and
/// live submodules inside followed checkouts outside `canon_roots`, including nested ones)
/// before any store is audited, so each repository is audited only once per pass.
///
/// Repositories with no `modules` folder cost zero extra Git processes. Repositories already
/// reached through a folder are skipped without spawning Git.
pub(crate) fn expand_stores_with_submodules(
    runner: &GitRunner,
    stores_map: &mut BTreeMap<PathBuf, Vec<PathBuf>>,
    canon_roots: &[PathBuf],
    rebuildable: &BTreeSet<String>,
    exclude_dirs: &[String],
    jobs: usize,
) -> SubmoduleExpansion {
    let mut known_common_dirs: BTreeSet<PathBuf> = stores_map.keys().cloned().collect();
    let mut known_ids: BTreeSet<FolderId> = known_common_dirs
        .iter()
        .filter_map(|p| folder_id(p))
        .collect();
    let mut override_stores: BTreeSet<PathBuf> = BTreeSet::new();
    let mut submodule_stores: BTreeSet<PathBuf> = BTreeSet::new();
    let mut unreadable_checkout_stores: BTreeSet<PathBuf> = BTreeSet::new();
    let mut followed_checkouts: BTreeSet<PathBuf> = BTreeSet::new();
    let mut store_errors: BTreeMap<PathBuf, Vec<Finding>> = BTreeMap::new();
    let mut seen_candidates: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_candidate_ids: BTreeSet<FolderId> = BTreeSet::new();
    let mut nesting_overflow = false;

    let mut frontier: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)> = known_common_dirs
        .iter()
        .cloned()
        .map(|dir| (dir, None, None, 0usize))
        .collect();

    while !frontier.is_empty() {
        let mut pending: Vec<(ModuleCandidate, PathBuf, usize)> = Vec::new();
        for (common_dir, inherited_owner, inherited_outside, nesting) in
            std::mem::take(&mut frontier)
        {
            let store_dirs = stores_map.get(&common_dir).cloned().unwrap_or_default();
            let mut budget =
                WalkBudget::new(&common_dir, &known_common_dirs, &known_ids, canon_roots);
            budget.walk_store_roots(
                &common_dir,
                &store_dirs,
                inherited_owner.as_deref(),
                inherited_outside.as_deref(),
                nesting,
            );
            if budget.out.inaccessible > 0 {
                let errs = store_errors.entry(common_dir.clone()).or_default();
                for _ in 0..budget.out.inaccessible {
                    errs.push(Finding::simple(
                        EvidenceCode::InaccessiblePath,
                        Severity::Unknown,
                        Certainty::Unavailable,
                    ));
                }
            }
            for known_sub in budget.out.seen_known_submodules {
                submodule_stores.insert(known_sub);
            }
            for cand in budget.out.candidates {
                let id_new =
                    folder_id(&cand.git_dir).is_none_or(|id| seen_candidate_ids.insert(id));
                if id_new && seen_candidates.insert(cand.git_dir.clone()) {
                    pending.push((cand, common_dir.clone(), nesting));
                }
            }
        }

        let mut next_frontier: Vec<(PathBuf, Option<PathBuf>, Option<PathBuf>, usize)> = Vec::new();
        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            let outcomes: Vec<ProbeOutcome> = if jobs <= 1 || batch.len() <= 1 {
                batch
                    .iter()
                    .map(|(cand, owner, nesting)| {
                        probe_candidate(
                            runner,
                            cand,
                            owner,
                            &known_common_dirs,
                            &known_ids,
                            canon_roots,
                            rebuildable,
                            exclude_dirs,
                            *nesting,
                        )
                    })
                    .collect()
            } else {
                let worker_count = jobs.min(batch.len());
                let next_idx = AtomicUsize::new(0);
                let slots: Mutex<Vec<Option<ProbeOutcome>>> =
                    Mutex::new((0..batch.len()).map(|_| None).collect());
                thread::scope(|s| {
                    for _ in 0..worker_count {
                        s.spawn(|| {
                            loop {
                                let i = next_idx.fetch_add(1, Ordering::Relaxed);
                                if i >= batch.len() {
                                    break;
                                }
                                let (ref cand, ref owner, nesting) = batch[i];
                                let outcome = probe_candidate(
                                    runner,
                                    cand,
                                    owner,
                                    &known_common_dirs,
                                    &known_ids,
                                    canon_roots,
                                    rebuildable,
                                    exclude_dirs,
                                    nesting,
                                );
                                if let Ok(mut guard) = slots.lock() {
                                    guard[i] = Some(outcome);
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
            };

            for ((cand, owner, nesting), outcome) in batch.into_iter().zip(outcomes) {
                match outcome {
                    ProbeOutcome::Skip => {}
                    ProbeOutcome::LiveOutside {
                        common_dir: sub_common,
                        worktree_dir,
                    } => {
                        let id_new = folder_id(&sub_common).is_none_or(|id| known_ids.insert(id));
                        if id_new && known_common_dirs.insert(sub_common.clone()) {
                            followed_checkouts.insert(worktree_dir.clone());
                            stores_map.insert(sub_common.clone(), vec![worktree_dir.clone()]);
                            submodule_stores.insert(sub_common.clone());
                            if nesting < MAX_SUBMODULE_NESTING {
                                next_frontier.push((
                                    sub_common,
                                    Some(worktree_dir.clone()),
                                    Some(worktree_dir),
                                    nesting + 1,
                                ));
                            } else {
                                nesting_overflow = true;
                            }
                        }
                    }
                    ProbeOutcome::Removed(sub_common) => {
                        let id_new = folder_id(&sub_common).is_none_or(|id| known_ids.insert(id));
                        if id_new && known_common_dirs.insert(sub_common.clone()) {
                            stores_map.insert(sub_common.clone(), vec![sub_common.clone()]);
                            override_stores.insert(sub_common.clone());
                            submodule_stores.insert(sub_common.clone());
                            if nesting < MAX_SUBMODULE_NESTING {
                                next_frontier.push((
                                    sub_common,
                                    cand.owner_checkout,
                                    cand.outside_checkout,
                                    nesting + 1,
                                ));
                            } else {
                                nesting_overflow = true;
                            }
                        }
                    }
                    ProbeOutcome::UnreadableCheckout(sub_common) => {
                        let id_new = folder_id(&sub_common).is_none_or(|id| known_ids.insert(id));
                        if id_new && known_common_dirs.insert(sub_common.clone()) {
                            stores_map.insert(sub_common.clone(), vec![sub_common.clone()]);
                            override_stores.insert(sub_common.clone());
                            submodule_stores.insert(sub_common.clone());
                            unreadable_checkout_stores.insert(sub_common.clone());
                            if nesting < MAX_SUBMODULE_NESTING {
                                next_frontier.push((
                                    sub_common,
                                    cand.owner_checkout,
                                    cand.outside_checkout,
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
                    } => {
                        if maybe_old_git {
                            runner.note_possible_old_git();
                        }
                        let errs = store_errors.entry(owner.clone()).or_default();
                        errs.push(
                            Finding::simple(
                                EvidenceCode::GitCommandFailed,
                                Severity::Unknown,
                                Certainty::Unavailable,
                            )
                            .with_failure(FailureContext::CommonDirCheck),
                        );
                        for _ in 0..nested_inaccessible {
                            errs.push(Finding::simple(
                                EvidenceCode::InaccessiblePath,
                                Severity::Unknown,
                                Certainty::Unavailable,
                            ));
                        }
                        for nested in nested_candidates {
                            let id_new = folder_id(&nested.git_dir)
                                .is_none_or(|id| seen_candidate_ids.insert(id));
                            if id_new && seen_candidates.insert(nested.git_dir.clone()) {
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
        unreadable_checkout_stores,
        followed_checkouts,
        store_errors,
        nesting_overflow,
    }
}

#[cfg(test)]
mod tests {
    use super::is_owned_by_effective_user;

    #[test]
    fn effective_user_ownership_matches_git_safe_directory_rule() {
        // Non-root user: must match euid exactly; SUDO_UID is ignored.
        assert!(is_owned_by_effective_user(1000, 1000, None));
        assert!(is_owned_by_effective_user(1000, 1000, Some(2000)));
        assert!(!is_owned_by_effective_user(2000, 1000, None));
        assert!(!is_owned_by_effective_user(2000, 1000, Some(2000)));
        assert!(!is_owned_by_effective_user(0, 1000, None));

        // Root user: accepts root (0) and SUDO_UID, rejects any other UID.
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
