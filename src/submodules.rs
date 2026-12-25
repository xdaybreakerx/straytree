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
pub(crate) const MAX_SUBMODULE_NESTING: usize = 16;

/// Maximum directories visited while walking `modules/` trees for one store.
const MAX_MODULES_DIRS_VISITED: usize = 4096;

/// Result of walking `<common_dir>/modules` and `<common_dir>/worktrees/*/modules` on disk.
#[derive(Default)]
struct DiskModulesWalk {
    /// Candidate submodule Git directories (canonical paths), sorted deterministically.
    candidates: Vec<PathBuf>,
    /// Number of unreadable directories, stat errors, or walk bounds hit.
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
/// Never follows symlinks. Any permission or I/O error on the probed entries propagates so
/// an unreadable candidate directory is never silently skipped.
fn is_git_dir_candidate(dir: &Path) -> io::Result<bool> {
    let is_file_or_link =
        |name: &str| -> io::Result<bool> {
            Ok(symlink_meta_if_present(&dir.join(name))?
                .is_some_and(|m| m.is_file() || m.is_symlink()))
        };
    let is_dir_entry = |name: &str| -> io::Result<bool> {
        Ok(symlink_meta_if_present(&dir.join(name))?.is_some_and(|m| m.is_dir()))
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

struct WalkBudget<'a> {
    known_common_dirs: &'a BTreeSet<PathBuf>,
    known_ids: &'a BTreeSet<FolderId>,
    visited: BTreeSet<FolderId>,
    visited_dirs: usize,
    out: DiskModulesWalk,
}

impl<'a> WalkBudget<'a> {
    fn new(known_common_dirs: &'a BTreeSet<PathBuf>, known_ids: &'a BTreeSet<FolderId>) -> Self {
        Self {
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
        let meta = match symlink_meta_if_present(modules_dir) {
            Ok(None) => return,
            Ok(Some(meta)) => meta,
            Err(_) => {
                self.out.inaccessible += 1;
                return;
            }
        };
        // Never follow symlinks out of the repository or into loops.
        if meta.is_symlink() || !meta.is_dir() {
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
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            match is_git_dir_candidate(&path) {
                Err(_) => {
                    self.out.inaccessible += 1;
                }
                Ok(true) => match fs::canonicalize(&path) {
                    Ok(canon) => {
                        if !self.is_known(&canon) {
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
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(_) => {
                    self.out.inaccessible += 1;
                    continue;
                }
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            self.walk_modules_root(&entry.path().join("modules"), nesting);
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
    known_common_dirs: &BTreeSet<PathBuf>,
    known_ids: &BTreeSet<FolderId>,
    nesting: usize,
) -> ProbeOutcome {
    let mod_runner = runner.with_worktree_override(mod_dir);
    match resolve_common_dir(&mod_runner, mod_dir) {
        Err(ref err) => {
            let mut nested_budget = WalkBudget::new(known_common_dirs, known_ids);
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

/// Result of scanning every audited store's `modules/` and `worktrees/*/modules/` trees.
pub(crate) struct DiscoveredSubmodules {
    /// Newly discovered removed submodule Git directories to audit in the next pass.
    pub new_submodules: BTreeSet<PathBuf>,
    /// Incomplete-check findings attributed to each parent store's canonical `common_dir`.
    pub store_errors: BTreeMap<PathBuf, Vec<Finding>>,
}

/// Finds unreached submodule Git directories under `<common_dir>/modules` and
/// `<common_dir>/worktrees/*/modules` for every store currently in `known_common_dirs`.
///
/// Repositories with no `modules` folder cost zero extra Git processes. Repositories already
/// reached through a folder (`known_common_dirs`) are skipped without spawning Git.
pub(crate) fn discover_removed_submodules(
    runner: &GitRunner,
    known_common_dirs: &BTreeSet<PathBuf>,
    already_removed: &BTreeSet<PathBuf>,
    jobs: usize,
) -> DiscoveredSubmodules {
    let known_ids: BTreeSet<FolderId> = known_common_dirs
        .iter()
        .filter_map(|p| folder_id(p))
        .collect();
    let mut store_errors: BTreeMap<PathBuf, Vec<Finding>> = BTreeMap::new();
    // Map each unique candidate dir to the first parent store (in sorted canonical order) that
    // owns it, so any failure is attributed deterministically regardless of `--jobs`.
    let mut candidate_owners: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();

    for common_dir in known_common_dirs {
        let mut budget = WalkBudget::new(known_common_dirs, &known_ids);
        budget.walk_store_roots(common_dir, 0);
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
        for cand in budget.out.candidates {
            if !already_removed.contains(&cand) {
                candidate_owners
                    .entry(cand)
                    .or_insert_with(|| common_dir.clone());
            }
        }
    }

    let mut new_submodules: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_candidates: BTreeSet<PathBuf> = candidate_owners.keys().cloned().collect();
    let mut pending: Vec<(PathBuf, PathBuf, usize)> = candidate_owners
        .into_iter()
        .map(|(cand, owner)| (cand, owner, 0usize))
        .collect();

    while !pending.is_empty() {
        let batch = std::mem::take(&mut pending);
        let outcomes: Vec<ProbeOutcome> = if jobs <= 1 || batch.len() <= 1 {
            batch
                .iter()
                .map(|(cand, _owner, nesting)| {
                    probe_candidate(runner, cand, known_common_dirs, &known_ids, *nesting)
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
                            let (ref cand, _, nesting) = batch[i];
                            let outcome = probe_candidate(
                                runner,
                                cand,
                                known_common_dirs,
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
                    if !already_removed.contains(&sub_common) {
                        new_submodules.insert(sub_common);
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
                        if !already_removed.contains(&nested)
                            && seen_candidates.insert(nested.clone())
                        {
                            pending.push((nested, owner.clone(), nesting + 1));
                        }
                    }
                }
            }
        }
    }

    DiscoveredSubmodules {
        new_submodules,
        store_errors,
    }
}
