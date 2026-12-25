use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::audit::{
    FolderId, folder_id, if_present, maybe_old_git_error, named_git_dir, resolve_common_dir,
};
use crate::collectors::is_same_dir;
use crate::git::{GitError, GitRunner, parse_config_path};
use crate::model::{Certainty, EvidenceCode, FailureContext, Finding, Severity};

/// Maximum directory depth inside a single `modules/` tree (handles slash-separated names
/// such as `modules/libs/foo`, while bounding pathological trees).
const MAX_MODULES_DIR_DEPTH: usize = 32;

/// Maximum levels of nested submodules (`modules/a/modules/b/...`).
const MAX_SUBMODULE_NESTING: usize = 16;

/// Maximum directories visited while walking `modules/` trees for one store.
const MAX_MODULES_DIRS_VISITED: usize = 4096;

/// Result of walking `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` on disk.
#[derive(Default)]
struct DiskModulesWalk {
    /// Candidate submodule Git directories (canonical paths) not yet in `known_common_dirs`,
    /// sorted deterministically.
    candidates: Vec<PathBuf>,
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
/// silently skipped.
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
    if !has_head && !has_config {
        return Ok(false);
    }
    let has_objects = is_dir_entry("objects")?;
    let has_refs = is_dir_entry("refs")?;
    let has_commondir = is_file_or_link("commondir")?;

    Ok(
        (has_head && (has_objects || has_refs || has_commondir || has_config))
            || (has_config && (has_objects || has_refs)),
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

struct WalkBudget<'a> {
    owner_common_dir: &'a Path,
    known_common_dirs: &'a BTreeSet<PathBuf>,
    known_ids: &'a BTreeSet<FolderId>,
    visited: BTreeSet<FolderId>,
    visited_dirs: usize,
    out: DiskModulesWalk,
}

impl<'a> WalkBudget<'a> {
    fn new(
        owner_common_dir: &'a Path,
        known_common_dirs: &'a BTreeSet<PathBuf>,
        known_ids: &'a BTreeSet<FolderId>,
    ) -> Self {
        Self {
            owner_common_dir,
            known_common_dirs,
            known_ids,
            visited: BTreeSet::new(),
            visited_dirs: 0,
            out: DiskModulesWalk::default(),
        }
    }

    fn is_known(&self, canon: &Path) -> bool {
        self.known_common_dirs.contains(canon)
            || folder_id(canon).is_some_and(|id| self.known_ids.contains(&id))
    }

    fn walk_modules_root(&mut self, modules_dir: &Path, nesting: usize) {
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
        self.walk_modules_dir(modules_dir, 0, nesting);
    }

    fn walk_modules_dir(&mut self, dir: &Path, depth: usize, nesting: usize) {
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
                            self.out.candidates.push(canon);
                        }
                    }
                    Err(_) => {
                        self.out.inaccessible += 1;
                    }
                },
                Ok(false) => {
                    self.walk_modules_dir(&path, depth + 1, nesting);
                }
            }
        }
    }

    fn walk_store_roots(&mut self, common_dir: &Path, nesting: usize) {
        self.walk_modules_root(&common_dir.join("modules"), nesting);

        let worktrees_dir = common_dir.join("worktrees");
        let meta = match symlink_meta_if_present(&worktrees_dir) {
            Ok(Some(meta)) if !meta.is_symlink() && meta.is_dir() => meta,
            _ => return,
        };
        let _ = meta;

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
            self.walk_modules_root(&path.join("modules"), nesting);
        }
    }
}

/// Checks whether `git_dir` currently has a real checkout folder on disk at its configured
/// `core.worktree` whose `.git` points back to `git_dir`.
///
/// Returns:
/// - `Ok(Some(canon_wt))` when the checkout exists and points back to `git_dir`.
/// - `Ok(None)` when `core.worktree` is unset, missing, empty, or no longer points here.
/// - `Err(err)` when Git failed to read the repository's config (for example damaged config).
pub(crate) fn live_checkout_dir(
    runner: &GitRunner,
    git_dir: &Path,
) -> Result<Option<PathBuf>, GitError> {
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
        Err(GitError::NonZero(Some(1))) => return Ok(None),
        Err(err) => return Err(err),
    };
    let raw = parse_config_path(&out)?;
    if raw.is_empty() {
        return Ok(None);
    }
    let raw_path = PathBuf::from(raw);
    let wt_path = if raw_path.is_absolute() {
        raw_path
    } else {
        git_dir.join(raw_path)
    };
    let Some(meta) = if_present(fs::metadata(&wt_path)).ok().flatten() else {
        return Ok(None);
    };
    if !meta.is_dir() {
        return Ok(None);
    }
    let Ok(canon_wt) = fs::canonicalize(&wt_path) else {
        return Ok(None);
    };
    if is_same_dir(&canon_wt, git_dir) {
        return Ok(None);
    }
    match named_git_dir(&canon_wt) {
        Ok(pointed) if is_same_dir(&pointed, git_dir) => Ok(Some(canon_wt)),
        _ => Ok(None),
    }
}

enum ProbeOutcome {
    /// Already audited via a live folder or has a live checkout on disk (possibly outside roots).
    Skip,
    /// Removed submodule ready to audit at its canonical common directory.
    Removed(PathBuf),
    /// Could not be opened or its config could not be read; also carries any nested submodule
    /// candidates found inside it so a broken outer submodule cannot hide a healthy inner one.
    Failed {
        maybe_old_git: bool,
        nested_candidates: Vec<PathBuf>,
        nested_inaccessible: usize,
    },
}

fn probe_candidate(
    runner: &GitRunner,
    mod_dir: &Path,
    owner_common_dir: &Path,
    known_common_dirs: &BTreeSet<PathBuf>,
    known_ids: &BTreeSet<FolderId>,
    nesting: usize,
) -> ProbeOutcome {
    let mod_runner = runner.with_worktree_override(mod_dir);
    match resolve_common_dir(&mod_runner, mod_dir) {
        Err(ref err) => {
            let mut nested_budget = WalkBudget::new(owner_common_dir, known_common_dirs, known_ids);
            if nesting < MAX_SUBMODULE_NESTING {
                nested_budget.walk_store_roots(mod_dir, nesting + 1);
            }
            ProbeOutcome::Failed {
                maybe_old_git: maybe_old_git_error(err),
                nested_candidates: nested_budget.out.candidates,
                nested_inaccessible: nested_budget.out.inaccessible,
            }
        }
        Ok(sub_common_dir) => {
            if known_common_dirs.contains(&sub_common_dir)
                || folder_id(&sub_common_dir).is_some_and(|id| known_ids.contains(&id))
            {
                return ProbeOutcome::Skip;
            }
            match live_checkout_dir(&mod_runner, &sub_common_dir) {
                Ok(Some(_)) => ProbeOutcome::Skip,
                Ok(None) => ProbeOutcome::Removed(sub_common_dir),
                Err(ref err) => ProbeOutcome::Failed {
                    maybe_old_git: maybe_old_git_error(err),
                    nested_candidates: Vec::new(),
                    nested_inaccessible: 0,
                },
            }
        }
    }
}

/// Result of expanding `stores_map` with removed submodule Git directories before auditing.
pub(crate) struct SubmoduleExpansion {
    /// Stores added from `modules/` discovery that require `GIT_DIR`/`GIT_WORK_TREE` override.
    pub override_stores: BTreeSet<PathBuf>,
    /// All canonical store paths confirmed to live under a parent's `modules/` directory
    /// (including already-discovered submodules reached via linked worktrees).
    pub submodule_stores: BTreeSet<PathBuf>,
    /// Incomplete-check findings attributed to each parent store's canonical `common_dir`.
    pub store_errors: BTreeMap<PathBuf, Vec<Finding>>,
    /// True if nested submodule expansion hit `MAX_SUBMODULE_NESTING`.
    pub nesting_overflow: bool,
}

/// Expands `stores_map` in place with all unreached submodule Git directories under
/// `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` (including nested submodules)
/// before any store is audited, so each repository is audited only once per pass.
///
/// Repositories with no `modules` folder cost zero extra Git processes. Repositories already
/// reached through a folder are skipped without spawning Git.
pub(crate) fn expand_stores_with_removed_submodules(
    runner: &GitRunner,
    stores_map: &mut BTreeMap<PathBuf, Vec<PathBuf>>,
    jobs: usize,
) -> SubmoduleExpansion {
    let mut known_common_dirs: BTreeSet<PathBuf> = stores_map.keys().cloned().collect();
    let mut known_ids: BTreeSet<FolderId> = known_common_dirs
        .iter()
        .filter_map(|p| folder_id(p))
        .collect();
    let mut override_stores: BTreeSet<PathBuf> = BTreeSet::new();
    let mut submodule_stores: BTreeSet<PathBuf> = BTreeSet::new();
    let mut store_errors: BTreeMap<PathBuf, Vec<Finding>> = BTreeMap::new();
    let mut seen_candidates: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_candidate_ids: BTreeSet<FolderId> = BTreeSet::new();
    let mut nesting_overflow = false;

    let mut frontier: Vec<(PathBuf, usize)> = known_common_dirs
        .iter()
        .cloned()
        .map(|dir| (dir, 0usize))
        .collect();

    while !frontier.is_empty() {
        let mut pending: Vec<(PathBuf, PathBuf, usize)> = Vec::new();
        for (common_dir, nesting) in std::mem::take(&mut frontier) {
            let mut budget = WalkBudget::new(&common_dir, &known_common_dirs, &known_ids);
            budget.walk_store_roots(&common_dir, nesting);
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
                let id_new = folder_id(&cand).is_none_or(|id| seen_candidate_ids.insert(id));
                if id_new && seen_candidates.insert(cand.clone()) {
                    pending.push((cand, common_dir.clone(), nesting));
                }
            }
        }

        let mut next_frontier: Vec<(PathBuf, usize)> = Vec::new();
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

            for ((_cand, owner, nesting), outcome) in batch.into_iter().zip(outcomes) {
                match outcome {
                    ProbeOutcome::Skip => {}
                    ProbeOutcome::Removed(sub_common) => {
                        let id_new = folder_id(&sub_common).is_none_or(|id| known_ids.insert(id));
                        if id_new && known_common_dirs.insert(sub_common.clone()) {
                            stores_map.insert(sub_common.clone(), vec![sub_common.clone()]);
                            override_stores.insert(sub_common.clone());
                            submodule_stores.insert(sub_common.clone());
                            if nesting < MAX_SUBMODULE_NESTING {
                                next_frontier.push((sub_common, nesting + 1));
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
                            let id_new =
                                folder_id(&nested).is_none_or(|id| seen_candidate_ids.insert(id));
                            if id_new && seen_candidates.insert(nested.clone()) {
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
        store_errors,
        nesting_overflow,
    }
}
