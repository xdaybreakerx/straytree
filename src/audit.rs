use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use walkdir::WalkDir;

#[cfg(not(target_os = "linux"))]
use crate::collectors::collect_live_processes;
#[cfg(target_os = "linux")]
use crate::collectors::collect_live_processes_with_proc_root;
use crate::collectors::{
    AMBIGUOUS_CACHE_DIRS, build_rebuildable_set, canonical_or_ancestor_path, canonical_path,
    is_same_dir, is_within_root, measure_rebuildable_weight,
};
use crate::config::UserConfig;
use crate::git::{
    CheckoutOverride, GitError, GitRunner, IGNORE_SUBMODULE_CONTENTS, MIN_GIT_VERSION_STR,
    PorcelainWorktree, bytes_to_pathbuf, parse_absolute_dir, parse_bare_stash_ref,
    parse_commit_oid, parse_commit_timestamps, parse_fetch_refspecs,
    parse_for_each_ref_branches_with_committer, parse_inside_work_tree, parse_remotes,
    parse_rev_list_count, parse_rev_list_left_right_count, parse_stash_list,
    parse_status_porcelain_z, parse_symbolic_ref, parse_worktree_porcelain_z,
};
use crate::identity::{
    IDENTITY_ALGORITHM, IdentityKey, keyless_config_digest, serialize_normalized_config,
};
use crate::model::{
    BaseAheadBehind, BaseComparison, BaseStoreStatus, BranchMeta, BranchOverview, Certainty,
    CollectorStatus, CollectorSummary, EvidenceCode, FailureContext, Finding, GeneratorInfo,
    IdentityInfo, OutsideCachedCount, PackedRefsIssue, Replacement, Report, SCHEMA_VERSION,
    ScanScope, Severity, StoreReport, Summary, TipTimestamp, UnsupportedGitVersion, WorktreeHead,
    WorktreeInspection, WorktreeReport,
};

#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub redact: bool,
    pub weight: bool,
    pub processes: bool,
    pub timeout: Option<Duration>,
    pub jobs: Option<usize>,
    pub config: UserConfig,
    /// Whether `--config` was supplied on the CLI (used only for redacted command hints; never stores the path).
    pub has_config: bool,
    /// Whether to honour `core.excludesFile` from the user's own Git config, as the CLI does.
    pub user_excludes: bool,
    /// Optional override for the `git` executable path (defaults to `"git"` on `PATH`).
    pub git_bin: Option<PathBuf>,
    /// Optional Linux `/proc` root override for synthetic offline tests.
    pub proc_root: Option<PathBuf>,
    /// Optional local base ref for informational ahead/behind comparison.
    pub base_ref: Option<String>,
    /// Optional local HMAC-SHA256 identity key for stable JSON keys across scans.
    pub identity_key: Option<IdentityKey>,
    /// Internal scan-start Unix timestamp override for deterministic tests (never exposed via CLI/env).
    pub now_unix: Option<i64>,
}

fn default_jobs() -> usize {
    thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(1)
}

fn is_bare_repo_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

pub(crate) fn is_within_any_root(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| is_within_root(path, r))
}

fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Sanitizes a local branch label for safe terminal output by escaping control,
/// whitespace, BiDi, and zero-width formatting characters and bounding length.
pub fn safe_branch_label(raw: &str) -> String {
    const MAX_CHARS: usize = 120;
    let mut out = String::with_capacity(raw.len().min(MAX_CHARS));
    let mut count = 0usize;
    let mut truncated = false;

    for c in raw.chars() {
        if is_unsafe_terminal_char(c) {
            let escaped = c.escape_default().to_string();
            let len = escaped.chars().count();
            if count + len > MAX_CHARS {
                truncated = true;
                break;
            }
            out.push_str(&escaped);
            count += len;
        } else {
            if count + 1 > MAX_CHARS {
                truncated = true;
                break;
            }
            out.push(c);
            count += 1;
        }
    }

    if truncated {
        out.push_str("...");
    }
    out
}

/// Validates a caller-supplied `--base <REF>` argument at CLI parse time.
/// Rejects empty strings, leading `-`, whitespace/control/BiDi/zero-width characters,
/// and values longer than 255 bytes.
pub fn validate_base_ref(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("base ref must not be empty".to_owned());
    }
    if raw.len() > 255 {
        return Err("base ref must be at most 255 bytes".to_owned());
    }
    if raw.starts_with('-') {
        return Err("base ref must not start with '-'".to_owned());
    }
    if raw.chars().any(is_unsafe_terminal_char) {
        return Err(
            "base ref must not contain whitespace, control, BiDi, or zero-width characters"
                .to_owned(),
        );
    }
    Ok(raw.to_owned())
}

fn resolve_base_commit(
    runner: &GitRunner,
    dir: &Path,
    base_ref: &str,
) -> Result<Option<String>, GitError> {
    let spec = format!("{base_ref}^{{commit}}");
    let output = runner.run_output(
        dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
    )?;
    if output.status.success() {
        let oid = parse_commit_oid(&output.stdout)?;
        return Ok(Some(oid));
    }
    if output.status.code() == Some(1) && output.stdout.is_empty() && output.stderr.is_empty() {
        return Ok(None);
    }
    Err(GitError::NonZero(output.status.code()))
}

fn compare_against_base(
    runner: &GitRunner,
    dir: &Path,
    base_oid: &str,
    tip: &str,
) -> Result<BaseAheadBehind, GitError> {
    let range = format!("{base_oid}...{tip}");
    let out = runner.run_bytes(dir, &["rev-list", "--left-right", "--count", &range, "--"])?;
    parse_rev_list_left_right_count(&out)
}

pub(crate) fn maybe_old_git_error(err: &GitError) -> bool {
    matches!(err, GitError::NonZero(_) | GitError::MalformedOutput(_))
}

pub(crate) fn resolve_common_dir(runner: &GitRunner, dir: &Path) -> Result<PathBuf, GitError> {
    let out = runner.run_bytes(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    parse_absolute_dir(&out)
}

pub(crate) fn has_git_entry(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(".git")).is_ok()
}

/// Finds checkouts and bare repositories under `root`.
///
/// Checkouts are walked too, because clones and submodules inside them are separate
/// repositories. Bare repositories are only accepted outside checkouts: a clone can carry
/// a bare repository, config included, as ordinary tracked files, but never a `.git` entry.
/// A root inside a checkout needs [`join_enclosing_checkout`] as well, because the walk
/// does not see what is above the root.
fn discover_under_root(
    root: &Path,
    rebuildable: &BTreeSet<String>,
    config: &UserConfig,
    errors: &mut Vec<Finding>,
) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    let mut checkout_depth: Option<usize> = None;
    let mut it = WalkDir::new(root).follow_links(false).into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            errors.push(Finding::simple(
                EvidenceCode::InaccessiblePath,
                Severity::Unknown,
                Certainty::Unavailable,
            ));
            continue;
        };
        if checkout_depth.is_some_and(|depth| entry.depth() <= depth) {
            checkout_depth = None;
        }
        if !entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path();
        let is_checkout = has_git_entry(path);
        if path != root {
            let name = entry.file_name().to_string_lossy();
            let name = name.as_ref();
            let excluded = name == ".git" || config.exclude_dirs.iter().any(|ex| ex == name);
            let may_hold_repos = is_checkout
                || (checkout_depth.is_none()
                    && AMBIGUOUS_CACHE_DIRS.contains(&name)
                    && !config.extra_rebuildable_dirs.iter().any(|ex| ex == name));
            if excluded || (rebuildable.contains(name) && !may_hold_repos) {
                it.skip_current_dir();
                continue;
            }
        }
        if is_checkout {
            found.insert(path.to_path_buf());
            checkout_depth.get_or_insert(entry.depth());
        } else if checkout_depth.is_none() && is_bare_repo_dir(path) {
            found.insert(path.to_path_buf());
            it.skip_current_dir();
        }
    }
    found
}

/// The checkout a scan root sits inside, when the root itself is not a checkout.
fn enclosing_checkout(root: &Path) -> Option<&Path> {
    if !root.is_dir() || has_git_entry(root) {
        return None;
    }
    root.ancestors().skip(1).find(|dir| has_git_entry(dir))
}

/// The files tracked by the repository at `checkout`, relative to it.
fn tracked_files(runner: &GitRunner, checkout: &Path) -> Result<Vec<PathBuf>, GitError> {
    runner
        .run_bytes(checkout, &["ls-files", "-z"])?
        .split(|&b| b == 0)
        .filter(|file| !file.is_empty())
        .map(bytes_to_pathbuf)
        .collect()
}

/// Whether any of the `tracked` files of `checkout` is below `dir`, a folder inside it.
/// Folders are matched on disk, so that the case or form of a name makes no difference.
/// An answer that cannot be had counts as yes.
fn tracks_below(tracked: &[PathBuf], checkout: &Path, dir: &Path) -> bool {
    let (Ok(inner), Some(id)) = (dir.strip_prefix(checkout), folder_id(dir)) else {
        return true;
    };
    let depth = inner.components().count();
    let at_depth: BTreeSet<PathBuf> = tracked
        .iter()
        .map(|file| file.components().take(depth).collect())
        .collect();
    at_depth.iter().any(|part| {
        let part = checkout.join(part);
        // A tracked link to `dir` is not a file below it.
        fs::symlink_metadata(&part).is_ok_and(|meta| meta.is_dir())
            && folder_id(&part).as_ref() == Some(&id)
    })
}

/// Whether `outer`, the checkout around `root`, is scanned along with what was `found`
/// under the root. It is if nothing was found, or if it tracks files there, so that a
/// dotfiles repository in the home directory does not join every scan.
///
/// This also removes from `found` the bare repositories that `outer` tracks files in:
/// those arrive with a clone, config included. If that cannot be checked, they are all
/// removed and the scan is marked incomplete.
///
/// Git runs only in `outer`, never in the root, and only if something was found. Git takes
/// a folder laid out as a Git directory for one, and reads the config that it leads to.
fn join_enclosing_checkout(
    runner: &GitRunner,
    outer: &Path,
    root: &Path,
    found: &mut BTreeSet<PathBuf>,
    errors: &mut Vec<Finding>,
) -> bool {
    if found.is_empty() {
        return true;
    }
    let tracked = tracked_files(runner, outer);
    let tracked_below = |dir: &Path| match &tracked {
        Ok(files) => tracks_below(files, outer, dir),
        Err(_) => true,
    };
    let carried: Vec<PathBuf> = found
        .iter()
        .filter(|dir| !has_git_entry(dir) && is_bare_repo_dir(dir) && tracked_below(dir))
        .cloned()
        .collect();
    if !carried.is_empty()
        && let Err(ref err) = tracked
    {
        if maybe_old_git_error(err) {
            runner.note_possible_old_git();
        }
        errors.push(
            Finding::simple(
                EvidenceCode::GitCommandFailed,
                Severity::Unknown,
                Certainty::Unavailable,
            )
            .with_failure(FailureContext::CommonDirCheck),
        );
    }
    for dir in &carried {
        found.remove(dir);
    }
    found.is_empty() || tracked_below(root)
}

/// A checkout on disk that `git worktree list` does not report at its real path.
struct UnlistedCheckout {
    worktree: PorcelainWorktree,
    /// The checkout uses the store's own Git directory rather than `worktrees/<id>`.
    is_main: bool,
}

/// `None` when there is nothing at the path; any other failure leaves the answer open.
pub(crate) fn if_present<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Git rejects a larger `.git` file.
const MAX_POINTER_BYTES: u64 = 1 << 20;

/// The longest registered checkout path that is resolved.
pub(crate) const MAX_RECORDED_PATH: usize = 4096;

/// Reads a small regular file from a repository, which may be hostile: the open cannot
/// block, and the type and size are those of the file that was opened.
///
/// `Ok(None)` means there is nothing there. A file over the limit is a `FileTooLarge`
/// error, and anything else that is not a stable regular file is an error too.
pub(crate) fn read_pointer_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    // Checked first so that a device is not opened at all, and again once open.
    let regular = |meta: fs::Metadata| {
        if meta.is_file() {
            Ok(meta.len())
        } else {
            Err(io::Error::from(ErrorKind::InvalidData))
        }
    };
    let Some(meta) = if_present(fs::metadata(path))? else {
        return Ok(None);
    };
    regular(meta)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let Some(file) = if_present(options.open(path))? else {
        return Ok(None);
    };
    let len = regular(file.metadata()?)?;
    if len > MAX_POINTER_BYTES {
        return Err(ErrorKind::FileTooLarge.into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_POINTER_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        // It changed while it was read.
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

/// The path in the contents of a Git pointer file, which Git reads as a C string.
pub(crate) fn pointer_path(bytes: &[u8], trailing: &[u8]) -> Option<PathBuf> {
    let end = bytes.iter().rposition(|b| !trailing.contains(b))? + 1;
    let path = bytes[..end].split(|&b| b == 0).next()?;
    bytes_to_pathbuf(path).ok()
}

/// Resolves `path` as Git resolves a relative registration: symlinks are read and followed,
/// so that `..` after one means what it means to Git, and every other component keeps the
/// spelling it has here, there or not. Canonicalizing would take the spelling on disk, which
/// can differ on a case-insensitive filesystem.
pub(crate) fn resolve_forgiving(base: &Path, path: &Path) -> PathBuf {
    let owned = |path: &Path| -> Vec<OsString> {
        path.components()
            .map(|part| part.as_os_str().to_owned())
            .collect()
    };
    let mut rest = VecDeque::from(owned(&base.join(path)));
    let mut resolved = PathBuf::new();
    // Git follows one link more than the system's `MAXSYMLINKS`, which is 32 on macOS and no
    // higher than 40 on Linux.
    let mut links_left = 41;
    while let Some(part) = rest.pop_front() {
        if part == ".." {
            resolved.pop();
        } else if part != "." {
            resolved.push(&part);
            if links_left > 0
                && let Ok(target) = fs::read_link(&resolved)
            {
                links_left -= 1;
                // An absolute target then replaces what is resolved so far.
                resolved.pop();
                for part in owned(&target).into_iter().rev() {
                    rest.push_front(part);
                }
            }
        }
    }
    resolved
}

/// The path in the contents of a `.git` file.
pub(crate) fn gitdir_line(bytes: &[u8]) -> Option<PathBuf> {
    pointer_path(bytes.strip_prefix(b"gitdir: ")?, b"\r\n")
}

/// The registration of this store that `dir/.git` leads to, as the checkout folder it
/// records.
struct Claim {
    /// The canonical registration directory under `<common_dir>/worktrees/<id>`.
    git_dir: PathBuf,
    /// The path Git lists the registration at, before any link in it is followed.
    listed_as: PathBuf,
    /// The folder that path leads to on disk.
    folder: PathBuf,
}

/// This follows how Git itself reads `.git`, so that a folder Git treats as a checkout of
/// a registration is never missed. `Ok(None)` means `dir` is certainly not one, and an
/// error means that cannot be told.
fn claimed_registration(dir: &Path, common_dir: &Path) -> io::Result<Option<Claim>> {
    let dot_git = dir.join(".git");
    let Some(meta) = if_present(fs::metadata(&dot_git))? else {
        return Ok(None);
    };
    let target = if meta.is_dir() {
        // Possibly a symlink to a registration folder.
        dot_git
    } else if meta.is_file() {
        let bytes = match read_pointer_file(&dot_git) {
            Err(e) if e.kind() == ErrorKind::FileTooLarge => return Ok(None),
            result => result?,
        };
        let Some(path) = bytes.as_deref().and_then(gitdir_line) else {
            return Ok(None);
        };
        dir.join(path)
    } else {
        return Ok(None);
    };
    let Some(git_dir) = if_present(fs::canonicalize(target))? else {
        return Ok(None);
    };
    let Some(parent) = git_dir.parent() else {
        return Ok(None);
    };
    if !is_same_dir(parent, &common_dir.join("worktrees")) {
        return Ok(None);
    }
    // Git reads a registration of any size, so one that is too large is an open question.
    let Some(bytes) = read_pointer_file(&git_dir.join("gitdir"))? else {
        return Ok(None);
    };
    let Some(recorded) = pointer_path(&bytes, b" \t\r\n") else {
        return Ok(None);
    };
    // No real path is this long, and resolving one component at a time would be slow.
    if recorded.as_os_str().len() > MAX_RECORDED_PATH {
        return Err(ErrorKind::InvalidData.into());
    }
    // Drop the `.git` before resolving: it may be a symlink, and the question is which
    // folder it is in, not where it points.
    let folder = match recorded.parent() {
        Some(parent) if recorded.ends_with(".git") => parent.to_path_buf(),
        _ => recorded,
    };
    let Some(id) = git_dir.file_name() else {
        return Ok(None);
    };
    let resolved = resolve_forgiving(&common_dir.join("worktrees").join(id), &folder);
    Ok(Some(Claim {
        git_dir,
        // Git lists an absolute path as written, and resolves a relative one.
        listed_as: if folder.is_absolute() {
            folder
        } else {
            resolved.clone()
        },
        folder: canonical_or_ancestor_path(&resolved),
    }))
}

/// The registration `dir` is a checkout of, when its folder is some other one.
fn foreign_registration(dir: &Path, common_dir: &Path) -> io::Result<Option<Claim>> {
    Ok(claimed_registration(dir, common_dir)?.filter(|claim| !is_same_dir(&claim.folder, dir)))
}

/// What the folder of a linked registration holds.
#[derive(Clone, Copy)]
enum Occupant {
    /// The registration's own checkout.
    Own,
    /// Another checkout of the same repository.
    SameStore,
    /// Some other repository's checkout.
    OtherStore,
    NotACheckout,
}

/// The Git directory that `dir/.git` is or points to, resolved on disk. Anything that names
/// none, or cannot be read, is an error.
pub(crate) fn named_git_dir(dir: &Path) -> io::Result<PathBuf> {
    let dot_git = dir.join(".git");
    let target = if fs::metadata(&dot_git)?.is_dir() {
        dot_git
    } else {
        let bytes = read_pointer_file(&dot_git)?;
        let path = bytes.as_deref().and_then(gitdir_line);
        dir.join(path.ok_or_else(|| io::Error::from(ErrorKind::InvalidData))?)
    };
    fs::canonicalize(target)
}

/// Whether Git opens what `dir/.git` names, rather than refusing it or answering for a
/// repository further up.
fn git_opens(runner: &GitRunner, dir: &Path) -> bool {
    let opened = runner
        .run_bytes(dir, &["rev-parse", "--path-format=absolute", "--git-dir"])
        .and_then(|out| parse_absolute_dir(&out));
    matches!(
        (opened, named_git_dir(dir)),
        (Ok(opened), Ok(named)) if is_same_dir(&opened, &named)
    )
}

/// What the existing folder `dir`, listed by a linked registration of this store, holds.
///
/// Anything unreadable or odd is an error. A checkout reported here still has to be one
/// that Git opens.
fn folder_occupant(dir: &Path, common_dir: &Path) -> io::Result<Occupant> {
    if let Some(claim) = claimed_registration(dir, common_dir)? {
        return Ok(if is_same_dir(&claim.folder, dir) {
            Occupant::Own
        } else {
            Occupant::SameStore
        });
    }
    if if_present(fs::symlink_metadata(dir.join(".git")))?.is_none() {
        return Ok(Occupant::NotACheckout);
    }
    // A dangling pointer is what a moved repository leaves behind, so it proves nothing.
    let git_dir = named_git_dir(dir)?;
    if is_same_dir(&git_dir, common_dir) {
        return Ok(Occupant::SameStore);
    }
    // A registration of this store that names no folder says nothing either way.
    if git_dir
        .parent()
        .is_some_and(|parent| is_same_dir(parent, &common_dir.join("worktrees")))
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(Occupant::OtherStore)
}

#[cfg(unix)]
pub(crate) type FolderId = (u64, u64);
#[cfg(not(unix))]
pub(crate) type FolderId = PathBuf;

/// Identifies a folder however its path is spelled or linked to.
pub(crate) fn folder_id(dir: &Path) -> Option<FolderId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(dir).ok().map(|meta| (meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        fs::canonicalize(dir).ok()
    }
}

/// Which of several registrations that all resolve to `dir` is the one `dir/.git` leads to.
/// `own` are their indexes in `wts`. `None` when that cannot be told.
fn holding_registration(
    runner: &GitRunner,
    common_dir: &Path,
    wts: &[PorcelainWorktree],
    own: &[usize],
) -> Option<usize> {
    if let &[only] = own {
        return Some(only);
    }
    let dir = &wts[*own.first()?].path;
    let claim = claimed_registration(dir, common_dir).ok().flatten()?;
    let mut matching: Vec<usize> = own
        .iter()
        .copied()
        .filter(|&i| wts[i].path == claim.listed_as)
        .collect();
    if let &[only] = matching.as_slice() {
        return Some(only);
    }
    // Relative registrations are all listed at the folder they resolve to, so compare what
    // each records with the `HEAD` that the folder's own registration has.
    if matching.is_empty() {
        matching = own.to_vec();
    }
    let found = inspect_unlisted_checkout(runner, dir, common_dir)
        .ok()
        .flatten()?
        .worktree;
    matching
        .into_iter()
        .find(|&i| wts[i].branch == found.branch && wts[i].head_oid == found.head_oid)
}

/// Finds listed registrations that lead to one folder, through a symlink for instance. Only
/// one of them can stand for the checkout there; each of the others is mapped to its index.
/// Registrations of a folder where the choice cannot be made become unconfirmed.
fn shared_folders(
    runner: &GitRunner,
    common_dir: &Path,
    wts: &[PorcelainWorktree],
    occupants: &mut [Option<io::Result<Occupant>>],
) -> BTreeMap<usize, usize> {
    let mut folders = BTreeMap::new();
    for (index, wt) in wts.iter().enumerate() {
        if occupants[index].is_some()
            && let Some(id) = folder_id(&wt.path)
        {
            folders.entry(id).or_insert_with(Vec::new).push(index);
        }
    }
    let mut behind = BTreeMap::new();
    for listed in folders.into_values().filter(|listed| listed.len() > 1) {
        let with = |wanted: fn(&Occupant) -> bool| -> Vec<usize> {
            listed
                .iter()
                .copied()
                .filter(|&i| matches!(&occupants[i], Some(Ok(found)) if wanted(found)))
                .collect()
        };
        let own = with(|found| matches!(found, Occupant::Own));
        let same = with(|found| matches!(found, Occupant::SameStore));
        let holder = if own.is_empty() {
            same.first().copied()
        } else {
            holding_registration(runner, common_dir, wts, &own)
        };
        match holder {
            Some(holder) => behind.extend(
                own.into_iter()
                    .chain(same)
                    .filter(|&i| i != holder)
                    .map(|i| (i, holder)),
            ),
            None => {
                for i in own {
                    occupants[i] = Some(Err(ErrorKind::InvalidData.into()));
                }
            }
        }
    }
    behind
}

/// The registered path of a folder that is itself a symlink, without following it.
fn unfollowed_link(path: &Path) -> Option<PathBuf> {
    let is_link = fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink());
    let (parent, name) = path.parent().zip(path.file_name())?;
    is_link.then(|| canonical_or_ancestor_path(parent).join(name))
}

/// Whether the two entries are known to have different `HEAD`s. A moved folder and its
/// registration share one Git directory, so then one is not where the other's folder went.
fn heads_differ(a: &WorktreeReport, b: &WorktreeReport) -> bool {
    // A branch, or none for a detached commit.
    let on = |wt: &WorktreeReport| match &wt.recorded_branch {
        Some(branch) => Some(Some(branch.clone())),
        None => wt.detached.then_some(None),
    };
    on(a).zip(on(b)).is_some_and(|(a, b)| a != b)
        || (a.recorded_oid.as_ref())
            .zip(b.recorded_oid.as_ref())
            .is_some_and(|(a, b)| a != b)
}

/// Returns the commit count reported by `detached_tip_outside_cached_refs` on `wt`, if any.
fn detached_finding_count(wt: &WorktreeReport) -> Option<usize> {
    wt.findings
        .iter()
        .find(|f| f.code == EvidenceCode::DetachedTipOutsideCachedRefs)
        .and_then(|f| f.commit_count)
}

/// Drops `detached_tip_outside_cached_refs` from `from` only when `to` carries the same
/// finding (same commit count) for the same non-empty commit ID.
fn drop_duplicate_detached_commit(
    worktrees: &mut [WorktreeReport],
    from: usize,
    to: usize,
) -> bool {
    if from == to {
        return false;
    }
    let same_oid = worktrees[from].recorded_oid.is_some()
        && worktrees[from].recorded_oid == worktrees[to].recorded_oid;
    let from_count = detached_finding_count(&worktrees[from]);
    let to_count = detached_finding_count(&worktrees[to]);
    if same_oid && from_count.is_some() && from_count == to_count {
        worktrees[from]
            .findings
            .retain(|f| f.code != EvidenceCode::DetachedTipOutsideCachedRefs);
        worktrees[from].outside_cached = OutsideCachedCount::NotApplicable;
        true
    } else {
        false
    }
}

/// Whether `wt` is a missing or replaced registration that can be linked as moved or shared.
fn registration_is_gone(wt: &WorktreeReport) -> bool {
    wt.replaced.is_some()
        || wt.stale
            && wt.canon_path.as_deref().is_some_and(|path| {
                fs::symlink_metadata(path).is_err_and(|error| error.kind() == ErrorKind::NotFound)
            })
}

/// Whether `wt` is a live confirmed checkout whose `.git` leads to a different registration
/// directory than `git_dir`, proving it cannot be the registration `git_dir`.
fn confirmed_different_git_dir(wt: &WorktreeReport, common_dir: &Path, git_dir: &Path) -> bool {
    if !wt.folder_confirmed() || wt.bare {
        return false;
    }
    let Some(dir) = wt.canon_path.as_deref() else {
        return false;
    };
    matches!(
        claimed_registration(dir, common_dir),
        Ok(Some(own)) if !is_same_dir(&own.git_dir, git_dir)
    )
}

/// Foreign claimants grouped by canonical registration directory (`common_dir/worktrees/<id>`).
struct RegistrationClaims<'a> {
    listed_as: PathBuf,
    claimants: Vec<&'a PathBuf>,
}

/// Finds the unique registration entry in `st.worktrees` that matches `(git_dir, listed_as)`
/// and `target` (the live folder claiming it), excluding entries whose `HEAD` differs from
/// `target` or live folders that open a different registration directory, and ensuring no
/// other registration claiming `listed_as` could also match that entry.
fn unique_registration_entry(
    st: &StoreReport,
    common_dir: &Path,
    git_dir: &Path,
    listed_as: &Path,
    target: usize,
    all_claims: &BTreeMap<PathBuf, RegistrationClaims<'_>>,
) -> Option<usize> {
    let entries: Vec<usize> = (0..st.worktrees.len())
        .filter(|&i| {
            st.worktrees[i].registered.as_deref() == Some(listed_as)
                && !confirmed_different_git_dir(&st.worktrees[i], common_dir, git_dir)
                && !heads_differ(&st.worktrees[i], &st.worktrees[target])
        })
        .collect();
    let &[old] = entries.as_slice() else {
        return None;
    };
    // If another registration directory also records `listed_as` and has a claimant whose
    // HEAD is unknown or does not differ from `old`, we cannot be sure which registration
    // `old` is.
    let contested = all_claims.iter().any(|(other_git_dir, other)| {
        !is_same_dir(other_git_dir, git_dir)
            && other.listed_as == listed_as
            && other.claimants.iter().any(|other_dir| {
                match st.worktrees.iter().find(|wt| {
                    wt.canon_path
                        .as_deref()
                        .is_some_and(|path| is_same_dir(path, other_dir))
                }) {
                    Some(other_wt) => !heads_differ(&st.worktrees[old], other_wt),
                    None => true,
                }
            })
    });
    if contested { None } else { Some(old) }
}

/// Sets `moved_to` where a missing or replaced registration has certainly moved to another
/// entry, and `shares_registration_with` where multiple entries certainly share one Git
/// directory / registration.
///
/// Runs once every store is audited, because a folder that any store led the scan into may
/// claim another store's registration. `inspected` holds every directory the scan looked in.
/// Anything short of certainty stays unlinked.
fn link_moved_worktrees(stores: &mut [(&Path, StoreReport)], inspected: BTreeSet<PathBuf>) {
    let listed = stores
        .iter()
        .flat_map(|(_, st)| st.worktrees.iter().filter_map(|wt| wt.canon_path.clone()));
    // Git answers for a checkout around the directory it runs in, and passes over a `.git`
    // it cannot use, so every folder above with one counts.
    let folders: BTreeSet<PathBuf> = inspected
        .into_iter()
        .chain(listed)
        .flat_map(|dir| {
            dir.ancestors()
                .filter(|a| has_git_entry(a))
                .map(canonical_path)
                .collect::<Vec<_>>()
        })
        .collect();

    for (common_dir, st) in stores {
        if st.worktree_list_failed {
            continue;
        }
        let mut claims: BTreeMap<PathBuf, RegistrationClaims<'_>> = BTreeMap::new();
        let mut claims_complete = true;
        for dir in &folders {
            match foreign_registration(dir, common_dir) {
                Ok(None) => {}
                Ok(Some(claim)) => {
                    let entry = claims
                        .entry(claim.git_dir)
                        .or_insert_with(|| RegistrationClaims {
                            listed_as: claim.listed_as,
                            claimants: Vec::new(),
                        });
                    if !entry.claimants.iter().any(|other| is_same_dir(other, dir)) {
                        entry.claimants.push(dir);
                    }
                }
                // This folder could be a second claimant of any registration.
                Err(_) => claims_complete = false,
            }
        }

        // Pass 1: link genuine single-claimant moves (`moved_to`).
        if claims_complete {
            for (git_dir, reg_claims) in &claims {
                let [claimant] = reg_claims.claimants.as_slice() else {
                    continue;
                };
                let Some(new) = st.worktrees.iter().position(|wt| {
                    wt.canon_path
                        .as_deref()
                        .is_some_and(|path| is_same_dir(path, claimant))
                }) else {
                    continue;
                };
                let Some(old) = unique_registration_entry(
                    st,
                    common_dir,
                    git_dir,
                    &reg_claims.listed_as,
                    new,
                    &claims,
                ) else {
                    continue;
                };
                if registration_is_gone(&st.worktrees[old])
                    && !heads_differ(&st.worktrees[old], &st.worktrees[new])
                {
                    st.worktrees[old].moved_to = Some(st.worktrees[new].worktree_id.clone());
                    // One worktree's commits are reported once, where its folder is now.
                    drop_duplicate_detached_commit(&mut st.worktrees, old, new);
                }
            }
        }

        // Pass 2: link entries that certainly share one Git directory / registration
        // (for example a copied worktree folder, or a missing/replaced registration claimed
        // by multiple copies). Never sets `moved_to`.
        let mut live_groups: BTreeMap<PathBuf, (Option<PathBuf>, Vec<usize>)> = BTreeMap::new();
        for (idx, wt) in st.worktrees.iter().enumerate() {
            if wt.bare || !wt.folder_confirmed() {
                continue;
            }
            let Some(dir) = wt.canon_path.as_deref() else {
                continue;
            };
            let resolved = match claimed_registration(dir, common_dir) {
                Ok(Some(claim)) => Some((claim.git_dir, Some(claim.listed_as))),
                _ => match named_git_dir(dir) {
                    Ok(gd) if is_same_dir(&gd, common_dir) => Some((gd, None)),
                    _ => None,
                },
            };
            if let Some((git_dir, listed_as)) = resolved {
                let entry = live_groups
                    .entry(git_dir)
                    .or_insert((listed_as, Vec::new()));
                entry.1.push(idx);
            }
        }

        for (git_dir, (listed_as, members)) in live_groups {
            let foreign_count = claims.get(&git_dir).map_or(0, |c| c.claimants.len());
            if members.len() < 2 && foreign_count < 2 {
                continue;
            }
            // Pick one deterministic primary entry to report the shared HEAD's commits:
            // 1. The live registered/main checkout for this Git directory, if present.
            // 2. Otherwise, the member already named by `branches[].worktree_id` (so
            //    branch and detached reporting agree).
            // 3. Otherwise, the first member carrying `detached_tip_outside_cached_refs`.
            // 4. Otherwise, the first member in deterministic path order.
            let is_registered_or_main = |idx: usize| -> bool {
                let wt = &st.worktrees[idx];
                if listed_as.is_some() {
                    wt.registered.is_some()
                } else {
                    st.main_worktree_path
                        .as_deref()
                        .is_some_and(|main| wt.canon_path.as_deref() == Some(main))
                }
            };
            let is_branch_owner = |idx: usize| -> bool {
                let id = st.worktrees[idx].worktree_id.as_str();
                st.branches
                    .iter()
                    .any(|br| br.meta.worktree_id.as_deref() == Some(id))
            };
            let primary = members
                .iter()
                .copied()
                .find(|&idx| is_registered_or_main(idx))
                .or_else(|| members.iter().copied().find(|&idx| is_branch_owner(idx)))
                .or_else(|| {
                    members
                        .iter()
                        .copied()
                        .find(|&idx| detached_finding_count(&st.worktrees[idx]).is_some())
                })
                .unwrap_or(members[0]);
            let primary_id = st.worktrees[primary].worktree_id.clone();

            for &idx in &members {
                if idx == primary {
                    continue;
                }
                st.worktrees[idx].shares_registration_with = Some(primary_id.clone());
                let dropped = drop_duplicate_detached_commit(&mut st.worktrees, idx, primary);
                st.worktrees[idx].detached_commit_deduplicated = dropped;
            }

            // When the original folder is missing or replaced and multiple copies claim its
            // registration, link that stale registration entry too (without setting `moved_to`).
            if claims_complete
                && let Some(ref listed_as) = listed_as
                && st.worktrees[primary].registered.is_none()
                && let Some(old) =
                    unique_registration_entry(st, common_dir, &git_dir, listed_as, primary, &claims)
                && st.worktrees[old].moved_to.is_none()
                && registration_is_gone(&st.worktrees[old])
            {
                st.worktrees[old].shares_registration_with = Some(primary_id);
                let dropped = drop_duplicate_detached_commit(&mut st.worktrees, old, primary);
                st.worktrees[old].detached_commit_deduplicated = dropped;
            }
        }
    }
}

/// Describes a discovered directory missing from `git worktree list`: a linked worktree
/// moved without `git worktree move`, a submodule, or a repository whose Git directory
/// lives elsewhere. Returns `None` for a bare hub's `.git` pointer, which has no files.
fn inspect_unlisted_checkout(
    runner: &GitRunner,
    dir: &Path,
    common_dir: &Path,
) -> Result<Option<UnlistedCheckout>, GitError> {
    let inside = runner.run_bytes(dir, &["rev-parse", "--is-inside-work-tree"])?;
    if !parse_inside_work_tree(&inside)? {
        return Ok(None);
    }
    let resolve = |flag: &str| {
        runner
            .run_bytes(dir, &["rev-parse", "--path-format=absolute", flag])
            .and_then(|out| parse_absolute_dir(&out))
    };
    if !is_same_dir(&resolve("--show-toplevel")?, dir) {
        // Git ignored a broken `.git` here and answered for a repository further up.
        return Err(GitError::MalformedOutput(".git entry is not a repository"));
    }
    let git_dir = resolve("--git-dir")?;
    let head_oid = match resolve_base_commit(runner, dir, "HEAD") {
        Ok(oid) => oid,
        Err(err) => {
            if let Some(br_ref) = read_head_branch_ref(&git_dir.join("HEAD"))
                && !git_resolves_commit(runner, dir, &br_ref)
            {
                return Ok(Some(UnlistedCheckout {
                    worktree: PorcelainWorktree {
                        path: dir.to_path_buf(),
                        detached: false,
                        head_unborn: false,
                        head_oid: None,
                        branch: Some(br_ref),
                        head_damaged: true,
                        branch_damaged: true,
                        ..PorcelainWorktree::default()
                    },
                    is_main: is_same_dir(&git_dir, common_dir),
                }));
            }
            return Err(err);
        }
    };
    let branch = match runner.run_bytes(dir, &["symbolic-ref", "--quiet", "HEAD"]) {
        Ok(out) => Some(parse_symbolic_ref(&out)?),
        Err(GitError::NonZero(Some(1))) => None,
        Err(error) => return Err(error),
    };
    Ok(Some(UnlistedCheckout {
        worktree: PorcelainWorktree {
            path: dir.to_path_buf(),
            detached: branch.is_none(),
            head_unborn: head_oid.is_none(),
            head_oid,
            branch,
            ..PorcelainWorktree::default()
        },
        is_main: is_same_dir(&git_dir, common_dir),
    }))
}

/// The stores, by common Git directory, with the discovered directories that lead to each.
type StorePairs = Vec<(PathBuf, Vec<PathBuf>)>;

/// Audits every store that the discovered directories and their removed submodules belong to.
fn audit_discovered(
    runner: &GitRunner,
    discovered_set: &BTreeSet<PathBuf>,
    canon_roots: &[PathBuf],
    jobs: usize,
    opts: &AuditOptions,
    rebuildable: &BTreeSet<String>,
    unscoped_errors: &mut Vec<Finding>,
) -> (StorePairs, Vec<StoreReport>) {
    let discovered: Vec<PathBuf> = discovered_set.iter().cloned().collect();

    type ResolvedStore = (PathBuf, Result<PathBuf, GitError>);

    // Resolve --git-common-dir concurrently with deterministic deduplication.
    let resolved: Vec<ResolvedStore> = if jobs <= 1 || discovered.len() <= 1 {
        discovered
            .into_iter()
            .map(|dir| {
                let res = resolve_common_dir(runner, &dir);
                (dir, res)
            })
            .collect()
    } else {
        let worker_count = jobs.min(discovered.len());
        let next_idx = AtomicUsize::new(0);
        let slots: Mutex<Vec<Option<ResolvedStore>>> =
            Mutex::new((0..discovered.len()).map(|_| None).collect());
        thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        if i >= discovered.len() {
                            break;
                        }
                        let dir = discovered[i].clone();
                        let res = resolve_common_dir(runner, &dir);
                        if let Ok(mut guard) = slots.lock() {
                            guard[i] = Some((dir, res));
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

    let mut stores_map: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for (dir, res) in resolved {
        match res {
            Ok(common) => {
                stores_map.entry(common).or_default().push(dir);
            }
            Err(ref err) => {
                if maybe_old_git_error(err) {
                    runner.note_possible_old_git();
                }
                unscoped_errors.push(
                    Finding::simple(
                        EvidenceCode::GitCommandFailed,
                        Severity::Unknown,
                        Certainty::Unavailable,
                    )
                    .with_failure(FailureContext::CommonDirCheck),
                );
            }
        }
    }

    let mut sub_expansion = crate::submodules::expand_stores_with_submodules(
        runner,
        &mut stores_map,
        discovered_set,
        canon_roots,
        rebuildable,
        &opts.config.exclude_dirs,
        jobs,
    );
    if sub_expansion.nesting_overflow {
        unscoped_errors.push(Finding::simple(
            EvidenceCode::InaccessiblePath,
            Severity::Unknown,
            Certainty::Unavailable,
        ));
    }
    let override_stores = &sub_expansion.override_stores;
    let submodule_stores = &sub_expansion.submodule_stores;
    let store_checkouts = &sub_expansion.store_checkouts;
    let all_checkouts = &sub_expansion.known_checkouts;
    let default_checkouts = crate::submodules::StoreCheckouts::default();

    let store_pairs: StorePairs = stores_map.into_iter().collect();

    // Audit unique stores concurrently into pre-indexed deterministic slots.
    let mut stores: Vec<StoreReport> = if jobs <= 1 || store_pairs.len() <= 1 {
        store_pairs
            .iter()
            .enumerate()
            .map(|(idx, (common_dir, store_dirs))| {
                let needs_override = override_stores.contains(common_dir);
                let is_submodule = needs_override || submodule_stores.contains(common_dir);
                let checkouts = store_checkouts
                    .get(common_dir)
                    .unwrap_or(&default_checkouts);
                audit_store(
                    runner,
                    common_dir,
                    store_dirs,
                    all_checkouts,
                    canon_roots,
                    idx + 1,
                    opts,
                    rebuildable,
                    needs_override,
                    is_submodule,
                    checkouts,
                )
            })
            .collect()
    } else {
        let worker_count = jobs.min(store_pairs.len());
        let next_idx = AtomicUsize::new(0);
        let slots: Mutex<Vec<Option<StoreReport>>> = Mutex::new(vec![None; store_pairs.len()]);
        thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        if i >= store_pairs.len() {
                            break;
                        }
                        let (ref common_dir, ref store_dirs) = store_pairs[i];
                        let needs_override = override_stores.contains(common_dir);
                        let is_submodule = needs_override || submodule_stores.contains(common_dir);
                        let checkouts = store_checkouts
                            .get(common_dir)
                            .unwrap_or(&default_checkouts);
                        let st = audit_store(
                            runner,
                            common_dir,
                            store_dirs,
                            all_checkouts,
                            canon_roots,
                            i + 1,
                            opts,
                            rebuildable,
                            needs_override,
                            is_submodule,
                            checkouts,
                        );
                        if let Ok(mut guard) = slots.lock() {
                            guard[i] = Some(st);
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

    for ((common_dir, _), st) in store_pairs.iter().zip(stores.iter_mut()) {
        if let Some(errs) = sub_expansion.store_errors.remove(common_dir) {
            st.findings.extend(errs);
            st.status = compute_store_status(st);
        }
    }

    (store_pairs, stores)
}

pub fn audit_roots(scan_roots: &[PathBuf], opts: &AuditOptions) -> Report {
    let scan_now_unix = opts.now_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let base_label = opts.base_ref.as_deref().map(|raw| {
        if opts.redact {
            "base (caller-supplied)".to_owned()
        } else {
            safe_branch_label(raw)
        }
    });

    let roots_in: Vec<PathBuf> = if scan_roots.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        scan_roots.to_vec()
    };
    let timeout = opts
        .timeout
        .or_else(|| {
            opts.config
                .default_timeout_secs
                .filter(|&t| t > 0)
                .map(Duration::from_secs)
        })
        .unwrap_or(Duration::from_secs(10));
    let jobs = opts
        .jobs
        .or(opts.config.default_jobs)
        .filter(|&j| j > 0)
        .unwrap_or_else(default_jobs);

    let rebuildable = build_rebuildable_set(&opts.config.extra_rebuildable_dirs);

    let canon_roots: Vec<PathBuf> = roots_in
        .iter()
        .map(|r| canonical_or_ancestor_path(r))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let scope_roots = (!opts.redact).then(|| {
        let mut roots: Vec<String> = canon_roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect();
        roots.sort();
        roots
    });
    let scope_root_keys = opts.identity_key.as_ref().map(|k| {
        let mut keys: Vec<String> = canon_roots.iter().map(|r| k.root_key(r)).collect();
        keys.sort();
        keys
    });
    let normalized_cfg_bytes = serialize_normalized_config(
        &opts.config,
        timeout,
        opts.weight,
        opts.processes,
        opts.base_ref.as_deref(),
    );
    let (config_digest, digest_kind) = match opts.identity_key.as_ref() {
        Some(k) => (Some(k.config_digest(&normalized_cfg_bytes)), Some("hmac")),
        None if !opts.redact => (
            Some(keyless_config_digest(&normalized_cfg_bytes)),
            Some("sha256"),
        ),
        None => (None, None),
    };
    let scan_scope = ScanScope {
        root_count: canon_roots.len(),
        roots: scope_roots,
        root_keys: scope_root_keys,
        config_digest,
        digest_kind,
    };
    let identity = opts.identity_key.as_ref().map(|k| IdentityInfo {
        algorithm: IDENTITY_ALGORITHM,
        key_check: k.key_check(),
    });
    let base_ref_key = opts
        .base_ref
        .as_deref()
        .zip(opts.identity_key.as_ref())
        .map(|(raw, k)| k.base_ref_key(raw));
    let runner = match &opts.git_bin {
        Some(bin) => GitRunner::with_git_bin(timeout, bin.clone()),
        None => GitRunner::new(timeout),
    };
    let runner = if opts.user_excludes {
        runner.with_user_excludes()
    } else {
        runner
    };

    let mut unscoped_errors: Vec<Finding> = Vec::new();
    let mut discovered_set: BTreeSet<PathBuf> = BTreeSet::new();

    for root in &canon_roots {
        let mut found = discover_under_root(root, &rebuildable, &opts.config, &mut unscoped_errors);
        // A root below a checkout still belongs to it.
        if let Some(outer) = enclosing_checkout(root)
            && join_enclosing_checkout(&runner, outer, root, &mut found, &mut unscoped_errors)
        {
            discovered_set.insert(outer.to_path_buf());
        }
        discovered_set.extend(found);
    }

    // A clone or another repository's worktree can take a registered folder outside the
    // scan roots. It is followed like that folder was, so another pass audits it too.
    let discovery_errors = unscoped_errors.len();
    let (store_pairs, stores) = loop {
        unscoped_errors.truncate(discovery_errors);
        let (store_pairs, stores) = audit_discovered(
            &runner,
            &discovered_set,
            &canon_roots,
            jobs,
            opts,
            &rebuildable,
            &mut unscoped_errors,
        );
        let newcomers: Vec<PathBuf> = stores
            .iter()
            .flat_map(|st| &st.worktrees)
            .filter(|wt| wt.replaced == Some(Replacement::OtherRepository))
            .filter_map(|wt| wt.canon_path.clone())
            .filter(|dir| !discovered_set.contains(dir) && has_git_entry(dir))
            .collect();
        if newcomers.is_empty() {
            break (store_pairs, stores);
        }
        discovered_set.extend(newcomers);
    };

    let mut paired: Vec<(&Path, StoreReport)> = store_pairs
        .iter()
        .map(|(common_dir, _)| common_dir.as_path())
        .zip(stores)
        .collect();
    link_moved_worktrees(&mut paired, runner.inspected_dirs());
    let mut stores: Vec<StoreReport> = paired.into_iter().map(|(_, st)| st).collect();

    let mut active_wt_roots: Vec<PathBuf> = Vec::new();
    for st in &stores {
        for wt in &st.worktrees {
            if !wt.bare
                && !wt.stale
                && !matches!(
                    wt.inspection,
                    WorktreeInspection::SkippedNoCheckout
                        | WorktreeInspection::SkippedUnreadableCheckout
                )
                && !(st.needs_worktree_override && wt.inspection == WorktreeInspection::Unconfirmed)
                && let Some(ref cp) = wt.canon_path
            {
                active_wt_roots.push(cp.clone());
            }
        }
    }

    // Optional Collector 3: Live processes & ports
    let processes_status = if opts.processes {
        #[cfg(target_os = "linux")]
        let proc_res = collect_live_processes_with_proc_root(
            opts.proc_root.as_deref(),
            &active_wt_roots,
            timeout,
        );
        #[cfg(not(target_os = "linux"))]
        let proc_res = collect_live_processes(&active_wt_roots, timeout);
        for st in &mut stores {
            for wt in &mut st.worktrees {
                if !wt.stale
                    && let Some(ref cp) = wt.canon_path
                    && let Some(procs) = proc_res.by_worktree.get(cp)
                    && !procs.is_empty()
                {
                    wt.live_process_count = procs.len();
                    wt.live_processes = procs.clone();
                    wt.findings.push(Finding::with_count(
                        EvidenceCode::LiveProcessInWorktree,
                        Severity::Review,
                        Certainty::Confirmed,
                        procs.len(),
                    ));
                }
            }
            st.status = compute_store_status(st);
        }
        if !proc_res.complete {
            unscoped_errors.push(Finding::simple(
                EvidenceCode::ProcessInspectionUnavailable,
                Severity::Unknown,
                Certainty::Unavailable,
            ));
            CollectorStatus::Incomplete
        } else {
            CollectorStatus::Completed
        }
    } else {
        CollectorStatus::NotRequested
    };

    let weight_status = if !opts.weight {
        CollectorStatus::NotRequested
    } else if stores
        .iter()
        .any(|st| st.worktrees.iter().any(|wt| wt.weight_incomplete))
    {
        CollectorStatus::Incomplete
    } else {
        CollectorStatus::Completed
    };

    let git_incomplete = unscoped_errors.iter().any(|f| {
        matches!(
            f.code,
            EvidenceCode::InaccessiblePath | EvidenceCode::GitCommandFailed
        )
    }) || stores.iter().any(|st| {
        st.findings.iter().any(|f| f.severity == Severity::Unknown)
            || st.worktrees.iter().any(|wt| {
                wt.findings.iter().any(|f| {
                    f.severity == Severity::Unknown
                        && !(wt.weight_incomplete && f.code == EvidenceCode::InaccessiblePath)
                })
            })
    });
    let git_status = if git_incomplete {
        CollectorStatus::Incomplete
    } else {
        CollectorStatus::Completed
    };

    let base_collector_status = if opts.base_ref.is_none() {
        CollectorStatus::NotRequested
    } else if stores.iter().any(|st| {
        st.base_status == BaseStoreStatus::Failed
            || st.branch_list_failed
            || st.worktree_list_failed
            || st
                .branches
                .iter()
                .any(|b| b.vs_base == BaseComparison::Failed)
            || st
                .worktrees
                .iter()
                .any(|w| w.vs_base == BaseComparison::Failed)
            || st.findings.iter().any(|f| {
                f.code == EvidenceCode::GitCommandFailed
                    && matches!(
                        f.failure_context,
                        Some(FailureContext::BaseComparison | FailureContext::WorktreeRecordCheck)
                    )
            })
            || st.worktrees.iter().any(|w| {
                w.findings.iter().any(|f| {
                    f.code == EvidenceCode::GitCommandFailed
                        && f.failure_context == Some(FailureContext::BaseComparison)
                })
            })
    }) {
        CollectorStatus::Incomplete
    } else {
        CollectorStatus::Completed
    };

    let collectors = CollectorSummary {
        git: git_status,
        weight: weight_status,
        processes: processes_status,
        base: base_collector_status,
    };

    let mut summary = Summary {
        stores_scanned: stores.len(),
        unscoped_errors: unscoped_errors.len(),
        ..Summary::default()
    };

    for st in &stores {
        match st.status {
            Severity::Ok => summary.ok += 1,
            Severity::Review => summary.review += 1,
            Severity::Unknown => summary.unknown += 1,
        }
        summary.worktrees_scanned += st.worktrees.len();
        for wt in &st.worktrees {
            if wt.outside_scan_root {
                summary.worktrees_outside_root += 1;
            }
            summary.reclaimable_cache_bytes = summary
                .reclaimable_cache_bytes
                .saturating_add(wt.reclaimable_cache_bytes);
            summary.live_processes += wt.live_process_count;
        }
    }

    let exit_code = if summary.unknown > 0 || summary.unscoped_errors > 0 {
        2
    } else if summary.review > 0 {
        1
    } else {
        0
    };

    let unsupported_git_version = if runner.should_check_git_version() {
        runner
            .git_version()
            .filter(|v| !v.is_supported())
            .map(|v| UnsupportedGitVersion {
                installed: v.to_string(),
                minimum_required: MIN_GIT_VERSION_STR,
            })
    } else {
        None
    };

    Report {
        schema_version: SCHEMA_VERSION,
        generator: GeneratorInfo::default(),
        identity,
        scan_scope,
        mode: "read_only_local",
        redacted: opts.redact,
        exit_code,
        collectors,
        unsupported_git_version,
        summary,
        stores,
        unscoped_errors,
        base_label,
        base_ref_key,
        scan_now_unix,
        has_config: opts.has_config,
        timeout_secs: opts.timeout.map(|t| t.as_secs()),
    }
}

/// Counts the commits of a detached `rev` that are on no cached remote ref. Without a
/// confirmed folder there is no checkout to call clean, or to run `next_check` in.
fn check_detached_commits(runner: &GitRunner, dir: &Path, rev: &str, wtr: &mut WorktreeReport) {
    match runner
        .run_bytes(
            dir,
            &["rev-list", "--count", rev, "--not", "--remotes", "--"],
        )
        .and_then(|bytes| parse_rev_list_count(&bytes))
    {
        Err(_) => {
            wtr.outside_cached = OutsideCachedCount::Unknown;
            wtr.findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::DetachedCommitCheck),
            );
        }
        Ok(n) if n > 0 => {
            wtr.outside_cached = OutsideCachedCount::Count(n);
            let mut finding = Finding::with_commits(
                EvidenceCode::DetachedTipOutsideCachedRefs,
                Severity::Review,
                Certainty::LocalCacheOnly,
                n,
            );
            if !wtr.folder_confirmed() {
                finding.next_check = None;
            }
            wtr.findings.push(finding);
        }
        Ok(_) => {
            wtr.outside_cached = OutsideCachedCount::Count(0);
            if wtr.folder_confirmed() {
                wtr.findings.push(Finding::simple(
                    EvidenceCode::DetachedHeadCleanOnCachedRef,
                    Severity::Ok,
                    Certainty::LocalCacheOnly,
                ));
            }
        }
    }
}

struct ActiveWorktreeCheck<'a> {
    detached: bool,
    head_unborn: bool,
    head_damaged: bool,
    head_oid: Option<&'a str>,
    /// Set when the folder is not confirmed as this registration's checkout. Git may then
    /// answer there for a parent checkout, so it is run here, in the store, on the recorded
    /// commit and never in the folder.
    unconfirmed_store: Option<&'a Path>,
    collect_tip_timestamps: bool,
    batch_tips: Option<&'a BTreeMap<String, i64>>,
    base_status: BaseStoreStatus,
    base_oid: Option<&'a str>,
    /// Every known checkout, so nested ones are not measured twice.
    checkouts: &'a BTreeSet<PathBuf>,
}

/// Changed and ignored files, read by `git status` in the checkout itself.
fn inspect_status(
    runner: &GitRunner,
    wt_canon: &Path,
    opts: &AuditOptions,
    rebuildable: &BTreeSet<String>,
    wtr: &mut WorktreeReport,
) {
    const STATUS_ARGS: [&str; 5] = [
        "status",
        "--porcelain=v1",
        "-z",
        "--ignored=matching",
        "--untracked-files=normal",
    ];
    let status = match runner.run_bytes(wt_canon, &STATUS_ARGS) {
        // Keep this checkout's own findings and report the submodule contents as unchecked.
        Err(GitError::UnsafeSubmoduleFilter) => {
            wtr.findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::StatusSkippedRepoFilter),
            );
            let mut args = STATUS_ARGS.to_vec();
            args.push(IGNORE_SUBMODULE_CONTENTS);
            runner.run_bytes(wt_canon, &args)
        }
        other => other,
    };
    match status.and_then(|bytes| {
        parse_status_porcelain_z(
            &bytes,
            rebuildable,
            &opts.config.extra_local_config_patterns,
        )
    }) {
        Err(GitError::UnsafeFilter) => {
            wtr.inspection = WorktreeInspection::SkippedRepoFilter;
            wtr.findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::StatusSkippedRepoFilter),
            );
        }
        Err(_) => {
            wtr.inspection = WorktreeInspection::StatusFailed;
            wtr.findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::StatusCheck),
            );
        }
        Ok(counts) => {
            wtr.inspection = WorktreeInspection::Inspected;
            if counts.dirty > 0 {
                wtr.findings.push(
                    Finding::with_count(
                        EvidenceCode::DirtyWorktree,
                        Severity::Review,
                        Certainty::Confirmed,
                        counts.dirty,
                    )
                    .with_dirty_breakdown(counts.dirty_breakdown),
                );
            }
            if counts.local_config > 0 {
                let mut f = Finding::with_count(
                    EvidenceCode::IgnoredPossibleLocalConfig,
                    Severity::Review,
                    Certainty::Heuristic,
                    counts.local_config,
                );
                if !opts.redact {
                    f = f.with_local_config_names(counts.local_config_names);
                }
                wtr.findings.push(f);
            }
            if counts.unclassified_ignored > 0 {
                wtr.findings.push(Finding::with_count(
                    EvidenceCode::IgnoredUnclassifiedPresent,
                    Severity::Ok,
                    Certainty::Heuristic,
                    counts.unclassified_ignored,
                ));
            }
        }
    }
}

fn inspect_active_worktree(
    runner: &GitRunner,
    wt_canon: &Path,
    check: &ActiveWorktreeCheck<'_>,
    opts: &AuditOptions,
    rebuildable: &BTreeSet<String>,
    wtr: &mut WorktreeReport,
) {
    if opts.weight {
        let weight = measure_rebuildable_weight(wt_canon, rebuildable, check.checkouts);
        wtr.reclaimable_cache_bytes = weight.bytes;
        if weight.had_inaccessible {
            wtr.weight_incomplete = true;
            wtr.findings.push(Finding::simple(
                EvidenceCode::InaccessiblePath,
                Severity::Unknown,
                Certainty::Unavailable,
            ));
        }
    }

    let (git_dir, tip) = match check.unconfirmed_store {
        Some(store) => {
            wtr.inspection = WorktreeInspection::Unconfirmed;
            wtr.findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::StatusCheck),
            );
            (store, check.head_oid)
        }
        None => {
            inspect_status(runner, wt_canon, opts, rebuildable, wtr);
            // Count the commit Git listed, which is what a move is matched on, even where
            // `HEAD` has moved since.
            (
                wt_canon,
                (!check.head_damaged).then(|| check.head_oid.unwrap_or("HEAD")),
            )
        }
    };

    if check.detached
        && let Some(tip) = tip
    {
        check_detached_commits(runner, git_dir, tip, wtr);
    }

    if check.collect_tip_timestamps {
        if check.head_unborn || check.head_damaged {
            wtr.tip_committed = TipTimestamp::NotApplicable;
        } else if let Some(ts) = check
            .head_oid
            .and_then(|oid| check.batch_tips.and_then(|map| map.get(oid)))
            .copied()
        {
            wtr.tip_committed = TipTimestamp::Unix(ts);
        } else {
            wtr.tip_committed = TipTimestamp::Unknown;
            wtr.findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::TipTimestampCheck),
            );
        }
    }

    if opts.base_ref.is_some() {
        if check.head_unborn {
            wtr.vs_base = BaseComparison::NotApplicable;
        } else {
            match check.base_status {
                BaseStoreStatus::NotRequested => {
                    wtr.vs_base = BaseComparison::NotRequested;
                }
                BaseStoreStatus::NotPresent => {
                    wtr.vs_base = BaseComparison::BaseNotPresent;
                }
                BaseStoreStatus::Failed => {
                    wtr.vs_base = BaseComparison::Failed;
                }
                BaseStoreStatus::Resolved => {
                    if let (Some(oid), Some(tip)) = (check.base_oid, tip) {
                        match compare_against_base(runner, git_dir, oid, tip) {
                            Ok(ab) => wtr.vs_base = BaseComparison::Compared(ab),
                            Err(_) => {
                                wtr.vs_base = BaseComparison::Failed;
                                wtr.findings.push(
                                    Finding::simple(
                                        EvidenceCode::GitCommandFailed,
                                        Severity::Unknown,
                                        Certainty::Unavailable,
                                    )
                                    .with_failure(FailureContext::BaseComparison),
                                );
                            }
                        }
                    } else {
                        wtr.vs_base = BaseComparison::Failed;
                    }
                }
            }
        }
    }
}

/// Whether `<common_dir>` uses the reftable backend (marked by a plain file at `refs/heads`).
fn is_reftable_store(common_dir: &Path) -> bool {
    fs::symlink_metadata(common_dir.join("refs").join("heads")).is_ok_and(|m| m.is_file())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StashLogState {
    Missing,
    Empty,
    NonEmpty,
    UnreadableOrSpecial,
}

/// Checks `<common_dir>/logs/refs/stash` using metadata only (never reads huge logs or opens FIFOs).
fn inspect_stash_log(common_dir: &Path) -> StashLogState {
    let log_path = common_dir.join("logs").join("refs").join("stash");
    let lmeta = match fs::symlink_metadata(&log_path) {
        Ok(m) => m,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return StashLogState::Missing;
        }
        Err(_) => return StashLogState::UnreadableOrSpecial,
    };
    let meta = if lmeta.is_symlink() {
        match fs::metadata(&log_path) {
            Ok(m) => m,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return StashLogState::Missing;
            }
            Err(_) => return StashLogState::UnreadableOrSpecial,
        }
    } else {
        lmeta
    };
    if !meta.is_file() {
        return StashLogState::UnreadableOrSpecial;
    }
    if meta.len() == 0 {
        StashLogState::Empty
    } else {
        StashLogState::NonEmpty
    }
}

fn read_at(file: &mut fs::File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    file.seek(io::SeekFrom::Start(offset))?;
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Fast, bounded check for whether `<common_dir>/packed-refs` might contain `refs/stash`.
///
/// Returns `false` only when `packed-refs` is absent, empty, or proven not to list `refs/stash`.
/// Never reads a large sorted `packed-refs` whole and never blocks on a FIFO. Returns `true`
/// when `refs/stash` is found or when a bounded binary search cannot rule it out (so the caller
/// asks Git).
fn packed_refs_may_contain_stash(path: &Path) -> bool {
    const TARGET: &[u8] = b"refs/stash";
    const LINEAR_THRESHOLD: u64 = 8 * 1024;
    const PROBE_WINDOW: usize = 4 * 1024;

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return false;
        }
        Err(_) => return true,
    };
    if !meta.is_file() {
        return true;
    }
    if meta.len() == 0 {
        return false;
    }

    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = match options.open(path) {
        Ok(f) => f,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return false;
        }
        Err(_) => return true,
    };
    let file_len = match file.metadata() {
        Ok(m) if m.is_file() => m.len(),
        _ => return true,
    };
    if file_len == 0 {
        return false;
    }

    fn extract_ref_name(line: &[u8]) -> Option<&[u8]> {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"^") {
            return None;
        }
        let sp = line.iter().position(|&b| b == b' ')?;
        Some(&line[sp + 1..])
    }

    if file_len <= LINEAR_THRESHOLD {
        let mut buf = Vec::with_capacity(file_len as usize);
        if (&file)
            .take(LINEAR_THRESHOLD + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() as u64 > LINEAR_THRESHOLD
        {
            return true;
        }
        return buf
            .split(|&b| b == b'\n')
            .any(|line| extract_ref_name(line) == Some(TARGET));
    }

    let mut head_buf = [0u8; PROBE_WINDOW];
    let head_n = match read_at(&mut file, 0, &mut head_buf) {
        Ok(n) if n > 0 => n,
        _ => return true,
    };
    let Some(first_nl) = head_buf[..head_n].iter().position(|&b| b == b'\n') else {
        return true;
    };
    let first_line = head_buf[..first_nl]
        .strip_suffix(b"\r")
        .unwrap_or(&head_buf[..first_nl]);
    let is_sorted = first_line
        .strip_prefix(b"# pack-refs with:")
        .is_some_and(|traits| {
            traits
                .split(|b| b.is_ascii_whitespace())
                .any(|tok| tok == b"sorted")
        });
    if !is_sorted {
        return true;
    }

    let mut lo: u64 = (first_nl + 1) as u64;
    let mut hi: u64 = file_len;
    let mut probe = [0u8; PROBE_WINDOW];

    while hi.saturating_sub(lo) > LINEAR_THRESHOLD {
        let mid = lo + (hi - lo) / 2;
        let max_read = (hi - mid).min(PROBE_WINDOW as u64) as usize;
        let n = match read_at(&mut file, mid, &mut probe[..max_read]) {
            Ok(n) if n > 0 => n,
            _ => return true,
        };
        let chunk = &probe[..n];
        let Some(first_break) = chunk.iter().position(|&b| b == b'\n') else {
            return true;
        };
        let mut rel = first_break + 1;
        let mut found_ref = None;
        while rel < n {
            let Some(end_off) = chunk[rel..].iter().position(|&b| b == b'\n') else {
                break;
            };
            let line_start = mid + rel as u64;
            let line_end = line_start + end_off as u64 + 1;
            let line = &chunk[rel..rel + end_off];
            if let Some(name) = extract_ref_name(line) {
                found_ref = Some((line_start, line_end, name));
                break;
            }
            rel += end_off + 1;
        }
        let Some((line_start, line_end, name)) = found_ref else {
            if mid + n as u64 >= hi {
                break;
            }
            return true;
        };
        match name.cmp(TARGET) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => {
                if line_end <= lo {
                    return true;
                }
                lo = line_end;
            }
            std::cmp::Ordering::Greater => {
                if line_start >= hi {
                    break;
                }
                hi = line_start;
            }
        }
    }

    let rem = hi.saturating_sub(lo);
    if rem > LINEAR_THRESHOLD * 2 {
        return true;
    }
    let mut tail = vec![0u8; rem as usize];
    let n = match read_at(&mut file, lo, &mut tail) {
        Ok(n) => n,
        Err(_) => return true,
    };
    if n as u64 != rem {
        return true;
    }
    tail.split(|&b| b == b'\n')
        .any(|line| extract_ref_name(line) == Some(TARGET))
}

/// Checks `<common_dir>/packed-refs` using size and type only (never opens or reads it).
/// Returns `Some` only for the silent cases Git accepts without error: a 0-byte file (or valid
/// symlink to a 0-byte file) and a dangling symlink.
fn inspect_packed_refs(common_dir: &Path, redact: bool) -> Option<PackedRefsIssue> {
    if is_reftable_store(common_dir) {
        return None;
    }
    let path = common_dir.join("packed-refs");
    let lmeta = fs::symlink_metadata(&path).ok()?;
    let shown_path = || (!redact).then(|| path.to_string_lossy().into_owned());
    if lmeta.is_symlink() {
        match fs::metadata(&path) {
            Ok(tmeta) if tmeta.is_file() && tmeta.len() == 0 => {
                Some(PackedRefsIssue::Empty { path: shown_path() })
            }
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Some(PackedRefsIssue::DanglingSymlink { path: shown_path() })
            }
            _ => None,
        }
    } else if lmeta.is_file() && lmeta.len() == 0 {
        Some(PackedRefsIssue::Empty { path: shown_path() })
    } else {
        None
    }
}

/// Checks `<common_dir>/packed-refs` and looks again before reporting, so a concurrent rewrite
/// (via `packed-refs.lock` or `packed-refs.new`) does not cause a false alarm.
///
/// Returns `(issue, recovered)`. `recovered` is `true` when `packed-refs` initially looked
/// empty/dangling and then had content (or disappeared) on re-check.
fn check_packed_refs_with_recheck(
    common_dir: &Path,
    redact: bool,
) -> (Option<PackedRefsIssue>, bool) {
    if inspect_packed_refs(common_dir, redact).is_none() {
        return (None, false);
    }

    let lock_path = common_dir.join("packed-refs.lock");
    let new_path = common_dir.join("packed-refs.new");
    let rewriting =
        || fs::symlink_metadata(&lock_path).is_ok() || fs::symlink_metadata(&new_path).is_ok();

    if rewriting() {
        for _ in 0..15 {
            thread::sleep(Duration::from_millis(10));
            if inspect_packed_refs(common_dir, redact).is_none() {
                return (None, true);
            }
            if !rewriting() {
                break;
            }
        }
    } else {
        thread::yield_now();
    }

    match inspect_packed_refs(common_dir, redact) {
        Some(issue) => (Some(issue), false),
        None => (None, true),
    }
}

fn inspect_store_stashes(
    runner: &GitRunner,
    entry_dir: &Path,
    common_dir: &Path,
    worktrees: &[WorktreeReport],
) -> Result<usize, GitError> {
    let reftable = is_reftable_store(common_dir);

    // Reject non-regular files (such as FIFOs) at refs/stash or logs/refs/stash before
    // invoking Git so we never block on them.
    if !reftable {
        if let Ok(meta) = fs::symlink_metadata(common_dir.join("refs").join("stash"))
            && !meta.is_file()
            && !meta.is_symlink()
        {
            return Err(GitError::MalformedOutput("damaged refs/stash"));
        }
        if matches!(
            inspect_stash_log(common_dir),
            StashLogState::UnreadableOrSpecial
        ) {
            return Err(GitError::MalformedOutput("unreadable stash log"));
        }
    }

    // `entry_dir` may be a bare repository, or a folder whose `.git` file only points at one.
    let stash_wt = worktrees
        .iter()
        .find(|wt| {
            !wt.bare
                && wt.folder_confirmed()
                && !wt.findings.iter().any(|f| {
                    matches!(
                        f.failure_context,
                        Some(
                            FailureContext::WorktreeRecordCheck | FailureContext::BranchCommitCheck
                        )
                    )
                })
        })
        .and_then(|wt| wt.canon_path.as_deref());

    let list_stashes = || -> Result<usize, GitError> {
        if let Some(dir) = stash_wt {
            let out = runner.run_bytes(dir, &["stash", "list"])?;
            parse_stash_list(&out)
        } else {
            let ref_out = runner.run_bytes(
                entry_dir,
                &["for-each-ref", "--format=%(refname)", "refs/stash"],
            )?;
            if !parse_bare_stash_ref(&ref_out)? {
                Ok(0)
            } else {
                let cnt_out = runner.run_bytes(
                    entry_dir,
                    &["rev-list", "--walk-reflogs", "--count", "refs/stash", "--"],
                )?;
                parse_rev_list_count(&cnt_out)
            }
        }
    };

    let (count, saw_stash_ref) = if let Some(dir) = stash_wt {
        if reftable {
            let ref_out = runner.run_bytes(
                entry_dir,
                &["for-each-ref", "--format=%(refname)", "refs/stash"],
            )?;
            if !parse_bare_stash_ref(&ref_out)? {
                (0, false)
            } else {
                let out = runner.run_bytes(dir, &["stash", "list"])?;
                (parse_stash_list(&out)?, true)
            }
        } else {
            let out = runner.run_bytes(dir, &["stash", "list"])?;
            (parse_stash_list(&out)?, false)
        }
    } else {
        // No checkout to run in: `git stash list` requires a worktree,
        // so inspect `refs/stash` directly using read-only plumbing commands.
        let ref_out = runner.run_bytes(
            entry_dir,
            &["for-each-ref", "--format=%(refname)", "refs/stash"],
        )?;
        if !parse_bare_stash_ref(&ref_out)? {
            (0, false)
        } else {
            let cnt_out = runner.run_bytes(
                entry_dir,
                &["rev-list", "--walk-reflogs", "--count", "refs/stash", "--"],
            )?;
            (parse_rev_list_count(&cnt_out)?, true)
        }
    };

    if count > 0 {
        return Ok(count);
    }

    if saw_stash_ref {
        // `for-each-ref refs/stash` saw `refs/stash`, yet no stash was listed.
        // Look again before reporting in case of a concurrent stash change.
        let retry = list_stashes()?;
        if retry > 0 {
            return Ok(retry);
        }
        if git_resolves_commit(runner, entry_dir, "refs/stash") {
            return Err(GitError::MalformedOutput(
                "refs/stash resolves without stash log entries",
            ));
        }
    }

    if !reftable
        && let Some(retry) =
            verify_no_damaged_stash_ref(runner, entry_dir, common_dir, &list_stashes)?
    {
        return Ok(retry);
    }
    Ok(0)
}

/// Whether `component` is a valid single `/`-separated component of a Git branch ref name.
fn is_valid_branch_component(component: &str) -> bool {
    !component.is_empty()
        && !component.starts_with('.')
        && !component.ends_with(".lock")
        && !component.contains("..")
        && !component.contains("@{")
        && !component.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
}

/// Whether `short` (relative to `refs/heads/`) obeys `git-check-ref-format(1)`.
fn is_valid_branch_name(short: &str) -> bool {
    if short.is_empty()
        || short.starts_with('/')
        || short.ends_with('/')
        || short.ends_with('.')
        || short.contains("..")
        || short.contains("@{")
    {
        return false;
    }
    short.split('/').all(is_valid_branch_component)
}

/// Parses a single-line Git textual symbolic ref (`ref: <target>`).
fn parse_symref_target(bytes: &[u8]) -> Option<&str> {
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    let body = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    if body.contains(&b'\n') || body.contains(&b'\r') {
        return None;
    }
    let rest = body.strip_prefix(b"ref:")?;
    let trimmed = rest
        .iter()
        .position(|b| !b" \t".contains(b))
        .map_or(&[][..], |start| &rest[start..]);
    let trimmed = trimmed
        .iter()
        .rposition(|b| !b" \t".contains(b))
        .map_or(&[][..], |end| &trimmed[..=end]);
    let text = std::str::from_utf8(trimmed).ok()?;
    if text.is_empty() || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(text)
}

/// Whether `bytes` is a syntactically valid textual symbolic ref (`ref: refs/...`).
fn is_valid_symref_contents(bytes: &[u8]) -> bool {
    parse_symref_target(bytes)
        .and_then(|target| target.strip_prefix("refs/"))
        .is_some_and(is_valid_branch_name)
}

/// Reads a `HEAD` file (or `core.preferSymlinkRefs` symlink) on disk and returns its target
/// `refs/heads/<name>` branch ref if it is a valid branch symbolic ref.
fn read_head_branch_ref(head_path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(head_path).ok()?;
    if meta.is_symlink() {
        let target = fs::read_link(head_path).ok()?;
        let s = target.to_str()?;
        return s
            .strip_prefix("refs/heads/")
            .filter(|short| is_valid_branch_name(short))
            .map(|_| s.to_owned());
    }
    let bytes = read_pointer_file(head_path).ok()??;
    let target = parse_symref_target(&bytes)?;
    target
        .strip_prefix("refs/heads/")
        .filter(|short| is_valid_branch_name(short))
        .map(|_| target.to_owned())
}

/// Identifies a file on disk without following symlinks, for case/Unicode-insensitive matching.
fn file_id(path: &Path) -> Option<FolderId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        fs::canonicalize(path).ok()
    }
}

fn same_disk_file(a: &Path, b: &Path) -> bool {
    file_id(a).zip(file_id(b)).is_some_and(|(x, y)| x == y)
}

/// Whether Git currently resolves `rev` to a valid commit object.
fn git_resolves_commit(runner: &GitRunner, dir: &Path, rev: &str) -> bool {
    let spec = format!("{rev}^{{commit}}");
    runner
        .run_output(
            dir,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &spec,
            ],
        )
        .ok()
        .is_some_and(|out| out.status.success() && parse_commit_oid(&out.stdout).is_ok())
}

/// Whether Git currently recognizes `rev` as a valid symbolic ref (including a dangling one).
fn git_is_symbolic_ref(runner: &GitRunner, dir: &Path, rev: &str) -> bool {
    runner
        .run_output(dir, &["symbolic-ref", "--quiet", rev])
        .ok()
        .is_some_and(|out| out.status.success() && parse_symbolic_ref(&out.stdout).is_ok())
}

/// Confirms that `<common_dir>/refs/stash`, `<common_dir>/packed-refs`, and
/// `<common_dir>/logs/refs/stash` do not hide a stash or a damaged stash ref behind a
/// zero-stash result from `git stash list` or `git for-each-ref refs/stash`.
///
/// Ordinary repositories without stashes start zero additional Git processes: neither loose
/// file exists and sorted `packed-refs` is checked by bounded binary search. Returns
/// `Ok(Some(n))` if a concurrent stash creation is observed on re-check.
fn verify_no_damaged_stash_ref(
    runner: &GitRunner,
    entry_dir: &Path,
    common_dir: &Path,
    list_stashes: &dyn Fn() -> Result<usize, GitError>,
) -> Result<Option<usize>, GitError> {
    let stash_path = common_dir.join("refs").join("stash");
    let mut suspicious_stash_ref = false;
    match fs::symlink_metadata(&stash_path) {
        Ok(meta) if meta.is_symlink() => {
            suspicious_stash_ref = true;
        }
        Ok(_) => match read_pointer_file(&stash_path) {
            Ok(None) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                if !git_resolves_commit(runner, entry_dir, "refs/stash")
                    && fs::symlink_metadata(&stash_path).is_ok()
                {
                    return Err(GitError::MalformedOutput("unreadable refs/stash"));
                }
                suspicious_stash_ref = true;
            }
            Err(_) => {
                // Non-regular file (FIFO, socket, device, directory) or >1 MiB: never pass to Git.
                if fs::symlink_metadata(&stash_path).is_ok() {
                    return Err(GitError::MalformedOutput("damaged refs/stash"));
                }
            }
            Ok(Some(bytes)) => {
                if is_valid_symref_contents(&bytes)
                    || (bytes.starts_with(b"ref:")
                        && git_is_symbolic_ref(runner, entry_dir, "refs/stash"))
                    || git_resolves_commit(runner, entry_dir, "refs/stash")
                {
                    suspicious_stash_ref = true;
                } else if fs::symlink_metadata(&stash_path).is_ok() {
                    return Err(GitError::MalformedOutput("damaged refs/stash"));
                }
            }
        },
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
        Err(_) => return Err(GitError::MalformedOutput("unreadable refs/stash")),
    }

    let log_state = inspect_stash_log(common_dir);
    if matches!(log_state, StashLogState::UnreadableOrSpecial) {
        return Err(GitError::MalformedOutput("unreadable stash log"));
    }

    if !suspicious_stash_ref
        && (!matches!(log_state, StashLogState::Missing)
            || packed_refs_may_contain_stash(&common_dir.join("packed-refs")))
    {
        suspicious_stash_ref = true;
    }

    if !suspicious_stash_ref && matches!(log_state, StashLogState::Missing) {
        return Ok(None);
    }

    let resolves = git_resolves_commit(runner, entry_dir, "refs/stash");
    if resolves || matches!(log_state, StashLogState::NonEmpty) {
        let retry = list_stashes()?;
        if retry > 0 {
            return Ok(Some(retry));
        }
        if git_resolves_commit(runner, entry_dir, "refs/stash") {
            return Err(GitError::MalformedOutput(
                "refs/stash resolves without stash log entries",
            ));
        }
        match inspect_stash_log(common_dir) {
            StashLogState::NonEmpty => {
                return Err(GitError::MalformedOutput(
                    "stash log has entries without resolvable refs/stash",
                ));
            }
            StashLogState::UnreadableOrSpecial => {
                return Err(GitError::MalformedOutput("unreadable stash log"));
            }
            StashLogState::Missing | StashLogState::Empty => {}
        }
    }

    Ok(None)
}

#[derive(Default)]
struct DiskBranchScan {
    /// Confirmed damaged or unreadable loose branch refs (`refs/heads/<name>`), sorted.
    damaged_refs: Vec<String>,
    /// Unreadable directories (`refs/heads` or subdirectories below it), sorted.
    unreadable_dirs: Vec<PathBuf>,
}

fn walk_heads_dir(
    dir: &Path,
    rel_prefix: &str,
    listed_refs: &BTreeSet<String>,
    candidates: &mut Vec<(PathBuf, String)>,
    unreadable_dirs: &mut Vec<PathBuf>,
) {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
        Err(_) => {
            unreadable_dirs.push(dir.to_path_buf());
            return;
        }
    };

    let mut entries = Vec::new();
    for entry_res in rd {
        match entry_res {
            Ok(entry) => entries.push((entry.file_name(), entry)),
            Err(_) => {
                unreadable_dirs.push(dir.to_path_buf());
                return;
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, entry) in entries {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_valid_branch_component(name_str) {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let path = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                if is_valid_branch_name(&rel) {
                    candidates.push((path, format!("refs/heads/{rel}")));
                }
                continue;
            }
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_heads_dir(&path, &rel, listed_refs, candidates, unreadable_dirs);
            continue;
        }
        if !is_valid_branch_name(&rel) {
            continue;
        }
        let full_ref = format!("refs/heads/{rel}");
        if listed_refs.contains(&full_ref) {
            continue;
        }
        candidates.push((path, full_ref));
    }
}

/// Finds loose branch files under `<common_dir>/refs/heads` that Git omitted (damaged,
/// empty, garbled, unreadable, or special files) and unreadable folders under `refs/heads`.
///
/// Ordinary healthy repositories hit the fast path (`listed_refs.contains`) and start zero
/// additional Git processes. Reftable repositories (where `refs/heads` is a plain file),
/// packed branches, empty folders, symbolic refs, invalid filenames, case/Unicode variants,
/// and concurrent creates/deletes never trigger false alarms.
fn scan_branch_files_on_disk(
    runner: &GitRunner,
    entry_dir: &Path,
    common_dir: &Path,
    listed_refs: &BTreeSet<String>,
) -> DiskBranchScan {
    let mut scan = DiskBranchScan::default();
    let heads_dir = common_dir.join("refs").join("heads");
    match fs::metadata(&heads_dir) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return scan;
        }
        Err(_) => {
            scan.unreadable_dirs.push(heads_dir);
            return scan;
        }
        Ok(meta) if meta.is_file() => {
            // Reftable repositories keep a plain marker file at `refs/heads`.
            return scan;
        }
        Ok(meta) if !meta.is_dir() => {
            scan.unreadable_dirs.push(heads_dir);
            return scan;
        }
        Ok(_) => {}
    }

    let mut candidates = Vec::new();
    walk_heads_dir(
        &heads_dir,
        "",
        listed_refs,
        &mut candidates,
        &mut scan.unreadable_dirs,
    );

    for (disk_path, full_ref) in candidates {
        match read_pointer_file(&disk_path) {
            Ok(None) => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                if !git_resolves_commit(runner, entry_dir, &full_ref)
                    && fs::symlink_metadata(&disk_path).is_ok()
                {
                    scan.damaged_refs.push(full_ref);
                }
            }
            Err(_) => {
                // Non-regular file (FIFO, device, socket) or >1 MiB: never pass to Git.
                if fs::symlink_metadata(&disk_path).is_ok() {
                    scan.damaged_refs.push(full_ref);
                }
            }
            Ok(Some(bytes)) => {
                if is_valid_symref_contents(&bytes) {
                    continue;
                }
                if bytes.starts_with(b"ref:") && git_is_symbolic_ref(runner, entry_dir, &full_ref) {
                    continue;
                }
                if git_resolves_commit(runner, entry_dir, &full_ref) {
                    continue;
                }
                if fs::symlink_metadata(&disk_path).is_ok() {
                    scan.damaged_refs.push(full_ref);
                }
            }
        }
    }

    scan.damaged_refs.sort();
    scan.damaged_refs.dedup();
    scan.unreadable_dirs.sort();
    scan.unreadable_dirs.dedup();
    scan
}

fn is_under_unreadable_dir(common_dir: &Path, full_ref: &str, unreadable_dirs: &[PathBuf]) -> bool {
    if unreadable_dirs.is_empty() {
        return false;
    }
    let ref_path = common_dir.join(full_ref);
    unreadable_dirs.iter().any(|dir| {
        ref_path.starts_with(dir)
            || ref_path
                .ancestors()
                .skip(1)
                .any(|anc| is_same_dir(anc, dir))
    })
}

/// The committer time of a missing entry's recorded commit, or `None` when the store no
/// longer has it. Asked one at a time: a missing object would fail the batch for every entry.
fn recorded_tip(runner: &GitRunner, dir: &Path, oid: &str) -> Result<Option<i64>, GitError> {
    if resolve_base_commit(runner, dir, oid)?.is_none() {
        return Ok(None);
    }
    let out = runner.run_bytes(dir, &["log", "--no-walk", "--format=%H%x09%ct", oid, "--"])?;
    match parse_commit_timestamps(&out)?.get(oid) {
        Some(ts) => Ok(Some(*ts)),
        None => Err(GitError::MalformedOutput("commit timestamp missing")),
    }
}

fn worktree_record_failure(record_path: Option<&Path>, redact: bool) -> Finding {
    let mut f = Finding::simple(
        EvidenceCode::GitCommandFailed,
        Severity::Unknown,
        Certainty::Unavailable,
    )
    .with_failure(FailureContext::WorktreeRecordCheck);
    if !redact && let Some(path) = record_path {
        f = f.with_worktree_record(path.to_string_lossy().into_owned());
    }
    f
}

/// Whether `bytes` is a syntactically valid Git `HEAD` file: either a `ref: refs/...`
/// symbolic ref or a non-zero 40- or 64-character hex commit OID.
fn is_valid_head_contents(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.contains(&0) {
        return false;
    }
    let body = if let Some(stripped) = bytes.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"\n") {
        stripped
    } else {
        bytes
    };
    if body.is_empty() || body.contains(&b'\n') || body.contains(&b'\r') {
        return false;
    }
    if let Some(rest) = body.strip_prefix(b"ref:") {
        let trimmed = rest
            .iter()
            .position(|b| !b" \t".contains(b))
            .map_or(&[][..], |start| &rest[start..]);
        let trimmed = trimmed
            .iter()
            .rposition(|b| !b" \t".contains(b))
            .map_or(&[][..], |end| &trimmed[..=end]);
        return trimmed.starts_with(b"refs/")
            && trimmed.len() > b"refs/".len()
            && !trimmed.iter().any(|&b| b <= 0x20 || b == 0x7f);
    }
    let trimmed = body
        .iter()
        .rposition(|b| !b" \t".contains(b))
        .map_or(&[][..], |end| &body[..=end]);
    (trimmed.len() == 40 || trimmed.len() == 64)
        && trimmed.iter().all(u8::is_ascii_hexdigit)
        && !trimmed.iter().all(|&b| b == b'0')
}

enum HeadState {
    Missing,
    Valid,
    Damaged,
}

enum GitdirState {
    Missing,
    Valid { listed_as: PathBuf },
    Damaged,
}

struct DiskWorktreeRecord {
    dir: PathBuf,
    canon_dir: Option<PathBuf>,
    dir_unreadable: bool,
    head: HeadState,
    gitdir: GitdirState,
}

/// Inspects `<common_dir>/worktrees` in deterministic name order using bounded file reads.
///
/// Returns `Ok(Vec::new())` when `<common_dir>/worktrees` does not exist or is not a
/// directory, and `Err` when it exists but cannot be read. Plain files inside `worktrees/`
/// and subdirectories holding neither `HEAD` nor `gitdir` are ignored.
fn scan_worktree_records_on_disk(common_dir: &Path) -> io::Result<Vec<DiskWorktreeRecord>> {
    let worktrees_dir = common_dir.join("worktrees");
    let read_dir = match fs::read_dir(&worktrees_dir) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };

    let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res?;
        entries.push((entry.file_name(), entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut records = Vec::new();
    for (_name, entry_path) in entries {
        let meta = match if_present(fs::symlink_metadata(&entry_path)) {
            Ok(None) => continue,
            Ok(Some(meta)) => meta,
            Err(_) => {
                records.push(DiskWorktreeRecord {
                    dir: entry_path,
                    canon_dir: None,
                    dir_unreadable: true,
                    head: HeadState::Damaged,
                    gitdir: GitdirState::Damaged,
                });
                continue;
            }
        };
        if meta.is_file() {
            continue;
        }
        if meta.is_symlink() {
            match if_present(fs::metadata(&entry_path)) {
                Ok(None) => continue,
                Ok(Some(target)) if !target.is_dir() => continue,
                Ok(Some(_)) => {}
                Err(_) => {
                    records.push(DiskWorktreeRecord {
                        dir: entry_path,
                        canon_dir: None,
                        dir_unreadable: true,
                        head: HeadState::Damaged,
                        gitdir: GitdirState::Damaged,
                    });
                    continue;
                }
            }
        } else if !meta.is_dir() {
            continue;
        }

        let head_path = entry_path.join("HEAD");
        let gitdir_path = entry_path.join("gitdir");
        let head_meta = if_present(fs::symlink_metadata(&head_path));
        let gitdir_meta = if_present(fs::symlink_metadata(&gitdir_path));

        if matches!(head_meta, Ok(None)) && matches!(gitdir_meta, Ok(None)) {
            continue;
        }
        if head_meta.is_err() || gitdir_meta.is_err() {
            records.push(DiskWorktreeRecord {
                canon_dir: fs::canonicalize(&entry_path).ok(),
                dir: entry_path,
                dir_unreadable: true,
                head: HeadState::Damaged,
                gitdir: GitdirState::Damaged,
            });
            continue;
        }

        let head = match head_meta.unwrap() {
            None => HeadState::Missing,
            Some(_) => match read_pointer_file(&head_path) {
                Ok(Some(bytes)) if is_valid_head_contents(&bytes) => HeadState::Valid,
                _ => HeadState::Damaged,
            },
        };
        let gitdir = match gitdir_meta.unwrap() {
            None => GitdirState::Missing,
            Some(_) => match read_pointer_file(&gitdir_path) {
                Ok(Some(bytes)) => match pointer_path(&bytes, b" \t\r\n") {
                    Some(recorded) if recorded.as_os_str().len() <= MAX_RECORDED_PATH => {
                        let folder = match recorded.parent() {
                            Some(parent) if recorded.ends_with(".git") => parent.to_path_buf(),
                            _ => recorded,
                        };
                        let resolved = resolve_forgiving(&entry_path, &folder);
                        let listed_as = if folder.is_absolute() {
                            folder
                        } else {
                            resolved
                        };
                        GitdirState::Valid { listed_as }
                    }
                    _ => GitdirState::Damaged,
                },
                _ => GitdirState::Damaged,
            },
        };

        records.push(DiskWorktreeRecord {
            canon_dir: fs::canonicalize(&entry_path).ok(),
            dir: entry_path,
            dir_unreadable: false,
            head,
            gitdir,
        });
    }

    Ok(records)
}

struct DiskRegistration {
    id: OsString,
    git_dir: PathBuf,
    listed_as: PathBuf,
    head_branch: Option<String>,
    head_oid: Option<String>,
}

/// Reads registrations under `<common_dir>/worktrees` in deterministic name order.
/// Only called when two or more entries in a store share a `worktree_key`.
fn read_disk_registrations(common_dir: &Path) -> Vec<DiskRegistration> {
    let worktrees_dir = common_dir.join("worktrees");
    let Ok(entries) = fs::read_dir(&worktrees_dir) else {
        return Vec::new();
    };
    let mut names: Vec<(OsString, PathBuf)> = entries
        .flatten()
        .map(|entry| (entry.file_name(), entry.path()))
        .collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let mut regs = Vec::new();
    for (id, path) in names {
        let Ok(git_dir) = fs::canonicalize(&path) else {
            continue;
        };
        let Ok(Some(bytes)) = read_pointer_file(&git_dir.join("gitdir")) else {
            continue;
        };
        let Some(recorded) = pointer_path(&bytes, b" \t\r\n") else {
            continue;
        };
        if recorded.as_os_str().len() > MAX_RECORDED_PATH {
            continue;
        }
        let folder = match recorded.parent() {
            Some(parent) if recorded.ends_with(".git") => parent.to_path_buf(),
            _ => recorded,
        };
        let resolved = resolve_forgiving(&worktrees_dir.join(&id), &folder);
        let listed_as = if folder.is_absolute() {
            folder
        } else {
            resolved
        };
        let (head_branch, head_oid) = match read_pointer_file(&git_dir.join("HEAD")) {
            Ok(Some(head_bytes)) => {
                let end = head_bytes
                    .iter()
                    .rposition(|b| !b" \t\r\n".contains(b))
                    .map_or(0, |pos| pos + 1);
                let trimmed = &head_bytes[..end];
                if let Some(rest) = trimmed.strip_prefix(b"ref:") {
                    let ref_bytes = rest
                        .iter()
                        .position(|b| !b" \t".contains(b))
                        .map_or(&[][..], |start| &rest[start..]);
                    let branch = std::str::from_utf8(ref_bytes)
                        .ok()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    (branch, None)
                } else {
                    let oid = parse_commit_oid(trimmed)
                        .ok()
                        .map(|s| s.to_ascii_lowercase());
                    (None, oid)
                }
            }
            _ => (None, None),
        };
        regs.push(DiskRegistration {
            id,
            git_dir,
            listed_as,
            head_branch,
            head_oid,
        });
    }
    regs
}

/// Replaces `worktree_key` ONLY for entries that currently collide in `worktrees`, leaving
/// every unique key untouched. Matching against sorted on-disk registration directories
/// keeps keys stable across scans and independent of `git worktree list` order or `--jobs`.
fn resolve_duplicate_worktree_keys(
    common_dir: &Path,
    worktrees: &mut [WorktreeReport],
    wt_key_paths: &[PathBuf],
    key: &IdentityKey,
) {
    let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, wt) in worktrees.iter().enumerate() {
        if let Some(ref k) = wt.worktree_key {
            by_key.entry(k.clone()).or_default().push(idx);
        }
    }
    let colliding_groups: Vec<Vec<usize>> = by_key
        .into_values()
        .filter(|indices| indices.len() > 1)
        .collect();
    if colliding_groups.is_empty() {
        return;
    }

    let disk_regs = read_disk_registrations(common_dir);
    let mut used_regs = vec![false; disk_regs.len()];
    let mut claimed_by_unique: Vec<PathBuf> = Vec::new();
    for (idx, wt) in worktrees.iter().enumerate() {
        let is_colliding = colliding_groups.iter().any(|g| g.contains(&idx));
        // A moved or copied folder has no registration listed at it: the one its `.git` leads
        // to belongs to the entry at the recorded path, which may be one of those colliding.
        if !is_colliding
            && wt.registered.is_some()
            && wt.folder_confirmed()
            && let Some(dir) = wt.canon_path.as_deref()
            && let Ok(Some(claim)) = claimed_registration(dir, common_dir)
        {
            claimed_by_unique.push(claim.git_dir);
        }
    }

    for mut indices in colliding_groups {
        indices.sort_by(|&a, &b| {
            let order = |i: usize| {
                let wt = &worktrees[i];
                (
                    &wt.recorded_branch,
                    &wt.recorded_oid,
                    wt.detached,
                    wt.stale,
                    &wt_key_paths[i],
                )
            };
            order(a).cmp(&order(b))
        });

        let mut unmatched = Vec::new();
        for idx in indices {
            let wt = &worktrees[idx];
            let key_path = &wt_key_paths[idx];
            let target_listed = wt.registered.as_deref().unwrap_or(key_path.as_path());
            let matched = disk_regs.iter().enumerate().position(|(r, reg)| {
                if used_regs[r]
                    || claimed_by_unique
                        .iter()
                        .any(|gd| is_same_dir(gd, &reg.git_dir))
                {
                    return false;
                }
                let path_matches =
                    reg.listed_as == target_listed || is_same_dir(&reg.listed_as, key_path);
                if !path_matches {
                    return false;
                }
                if wt.recorded_branch.is_some() {
                    reg.head_branch == wt.recorded_branch
                } else if wt.detached && wt.recorded_oid.is_some() {
                    reg.head_branch.is_none() && reg.head_oid == wt.recorded_oid
                } else {
                    false
                }
            });
            if let Some(r) = matched {
                used_regs[r] = true;
                let replaced = worktrees[idx].replaced_by.is_some();
                worktrees[idx].worktree_key = Some(key.registration_worktree_key(
                    common_dir,
                    key_path,
                    replaced,
                    &disk_regs[r].id,
                ));
            } else {
                unmatched.push(idx);
            }
        }

        let mut seen_discriminators: BTreeMap<(Option<String>, Option<String>, bool), usize> =
            BTreeMap::new();
        for idx in unmatched {
            let wt = &worktrees[idx];
            let sig = (
                wt.recorded_branch.clone(),
                wt.recorded_oid.clone(),
                wt.detached,
            );
            let ordinal = {
                let count = seen_discriminators.entry(sig).or_default();
                let current = *count;
                *count += 1;
                current
            };
            let branch = wt.recorded_branch.as_deref().unwrap_or("");
            let oid = wt.recorded_oid.as_deref().unwrap_or("");
            let discriminator = format!("{branch}\0{oid}\0{}\0{ordinal}", u8::from(wt.detached));
            let replaced = wt.replaced_by.is_some();
            worktrees[idx].worktree_key = Some(key.disambiguated_worktree_key(
                common_dir,
                &wt_key_paths[idx],
                replaced,
                discriminator.as_bytes(),
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_store(
    runner: &GitRunner,
    common_dir: &Path,
    store_dirs: &[PathBuf],
    discovered: &BTreeSet<PathBuf>,
    canon_roots: &[PathBuf],
    store_num: usize,
    opts: &AuditOptions,
    rebuildable: &BTreeSet<String>,
    needs_worktree_override: bool,
    is_submodule_store: bool,
    store_checkouts: &crate::submodules::StoreCheckouts,
) -> StoreReport {
    let override_runner;
    let runner = if needs_worktree_override {
        override_runner = runner.with_worktree_override(common_dir);
        &override_runner
    } else {
        runner
    };
    let entry_dir = store_dirs[0].as_path();
    let mut findings: Vec<Finding> = Vec::new();

    let last_fetch_age_days = fs::metadata(common_dir.join("FETCH_HEAD"))
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .map(|d| d.as_secs() / 86_400);

    // 1. Remotes and fetch refspecs
    let mut may_have_cached_remote_refs = true;
    match runner
        .run_bytes(entry_dir, &["remote"])
        .and_then(|bytes| parse_remotes(&bytes))
    {
        Err(_) => findings.push(
            Finding::simple(
                EvidenceCode::GitCommandFailed,
                Severity::Unknown,
                Certainty::Unavailable,
            )
            .with_failure(FailureContext::RemoteListCheck),
        ),
        Ok(remotes) if remotes.is_empty() => {
            // If this cannot be read, keep the caveat.
            may_have_cached_remote_refs = runner
                .run_bytes(
                    entry_dir,
                    &[
                        "for-each-ref",
                        "--count=1",
                        "--format=%(refname)",
                        "refs/remotes",
                    ],
                )
                .map_or(true, |refs| !refs.is_empty());
            findings.push(Finding::simple(
                EvidenceCode::MissingRemote,
                Severity::Unknown,
                Certainty::Unavailable,
            ));
        }
        Ok(remotes) => {
            let mut has_fetch_spec = false;
            let mut config_failed = false;
            for rem in remotes {
                let key = format!("remote.{rem}.fetch");
                match runner.run_bytes(entry_dir, &["config", "--get-all", &key]) {
                    Ok(bytes) => match parse_fetch_refspecs(&bytes) {
                        Ok(specs) => {
                            if !specs.is_empty() {
                                has_fetch_spec = true;
                            }
                        }
                        Err(_) => {
                            config_failed = true;
                        }
                    },
                    // `git config --get-all` exits 1 when the key is legitimately absent.
                    Err(GitError::NonZero(Some(1))) => {}
                    Err(_) => {
                        config_failed = true;
                    }
                }
            }
            if config_failed {
                findings.push(
                    Finding::simple(
                        EvidenceCode::GitCommandFailed,
                        Severity::Unknown,
                        Certainty::Unavailable,
                    )
                    .with_failure(FailureContext::FetchRefspecCheck),
                );
            } else if !has_fetch_spec {
                findings.push(Finding::simple(
                    EvidenceCode::MissingFetchRefspec,
                    Severity::Unknown,
                    Certainty::Unavailable,
                ));
            }
        }
    }

    // Optional base ref resolution (runs no git commands when --base is absent).
    let (base_status, base_oid) = match opts.base_ref.as_deref() {
        None => (BaseStoreStatus::NotRequested, None),
        Some(base_ref) => match resolve_base_commit(runner, entry_dir, base_ref) {
            Ok(Some(oid)) => (BaseStoreStatus::Resolved, Some(oid)),
            Ok(None) => (BaseStoreStatus::NotPresent, None),
            Err(_) => {
                findings.push(
                    Finding::simple(
                        EvidenceCode::GitCommandFailed,
                        Severity::Unknown,
                        Certainty::Unavailable,
                    )
                    .with_failure(FailureContext::BaseComparison),
                );
                (BaseStoreStatus::Failed, None)
            }
        },
    };

    // 2. Enumerate worktrees (needed before stash check in case `entry_dir` is a bare hub).
    let mut worktrees = Vec::new();
    let mut wt_branch_refs: Vec<(Option<String>, bool, bool)> = Vec::new();
    let mut active_branch_to_wt: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let mut worktree_list_failed = false;
    let mut listed_paths: Vec<PathBuf> = Vec::new();
    let mut disk_records: Option<Vec<DiskWorktreeRecord>> = None;
    let mut matched_disk_records: Vec<bool> = Vec::new();
    let main_worktree_path: Option<PathBuf>;
    match runner
        .run_bytes(entry_dir, &["worktree", "list", "--porcelain", "-z"])
        .and_then(|bytes| parse_worktree_porcelain_z(&bytes))
    {
        Err(ref err) => {
            if maybe_old_git_error(err) {
                runner.note_possible_old_git();
            }
            worktree_list_failed = true;
            main_worktree_path = if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
            {
                common_dir.parent().map(canonical_path)
            } else {
                None
            };
            // Never run working-tree checks (status, ignored files, cache size) when
            // `needs_worktree_override` is set: `entry_dir` is the Git directory itself.
            if matches!(
                store_checkouts.main,
                crate::submodules::CheckoutState::Unreadable(_)
            ) {
                findings.push(Finding::simple(
                    EvidenceCode::InaccessiblePath,
                    Severity::Unknown,
                    Certainty::Unavailable,
                ));
            }
            // Retain confirmed working-tree findings on the discovered non-bare entry even when
            // full worktree enumeration fails.
            if !needs_worktree_override && !is_bare_repo_dir(entry_dir) {
                let wt_canon = canonical_path(entry_dir);
                let wt_key_path = canonical_or_ancestor_path(entry_dir);
                let outside = !is_within_any_root(&wt_canon, canon_roots);
                let mut wtr = WorktreeReport {
                    worktree_id: "wt-01".to_owned(),
                    worktree_key: opts
                        .identity_key
                        .as_ref()
                        .map(|k| k.worktree_key(common_dir, &wt_key_path)),
                    path: (!opts.redact).then(|| wt_canon.to_string_lossy().into_owned()),
                    outside_scan_root: outside,
                    bare: false,
                    detached: false,
                    stale: false,
                    reclaimable_cache_bytes: 0,
                    live_process_count: 0,
                    live_processes: Vec::new(),
                    findings: Vec::new(),
                    canon_path: Some(wt_canon.clone()),
                    weight_incomplete: false,
                    inspection: WorktreeInspection::Inspected,
                    head: WorktreeHead::Unknown,
                    outside_cached: OutsideCachedCount::Unknown,
                    tip_committed: TipTimestamp::Unknown,
                    moved_to: None,
                    replaced: None,
                    replaced_by: None,
                    shares_registration_with: None,
                    detached_commit_deduplicated: false,
                    registered: None,
                    linked: false,
                    recorded_oid: None,
                    recorded_branch: None,
                    vs_base: match base_status {
                        BaseStoreStatus::NotRequested => BaseComparison::NotRequested,
                        BaseStoreStatus::NotPresent => BaseComparison::BaseNotPresent,
                        BaseStoreStatus::Resolved | BaseStoreStatus::Failed => {
                            BaseComparison::Failed
                        }
                    },
                };
                // Run weight + status without assuming HEAD state when worktree list failed.
                inspect_active_worktree(
                    runner,
                    &wt_canon,
                    &ActiveWorktreeCheck {
                        detached: false,
                        head_unborn: true,
                        head_damaged: false,
                        head_oid: None,
                        unconfirmed_store: None,
                        collect_tip_timestamps: false,
                        batch_tips: None,
                        base_status: BaseStoreStatus::NotRequested,
                        base_oid: None,
                        checkouts: discovered,
                    },
                    &AuditOptions {
                        base_ref: None,
                        ..opts.clone()
                    },
                    rebuildable,
                    &mut wtr,
                );
                worktrees.push(wtr);
                wt_branch_refs.push((None, false, false));
            }
        }
        Ok(mut wts) => {
            let listed = wts.len();
            // The main checkout has no registration, but its `HEAD` can still point to a
            // damaged branch (Git then emits an all-zero commit ID with no `branch` line).
            for (idx, wt) in wts.iter_mut().enumerate() {
                if idx > 0 {
                    wt.registered = Some(wt.path.clone());
                    listed_paths.push(wt.path.clone());
                }
                // Git could not read `HEAD` (or the branch it names) if it prints neither a
                // branch nor `detached`. The ID is then all zeros, or a half-written one padded
                // with zeros. An all-zero ID without a `refs/heads/` branch cannot be a real
                // unborn branch either.
                let on_branch = wt
                    .branch
                    .as_deref()
                    .is_some_and(|b| b.starts_with("refs/heads/"));
                let unread = wt.branch.is_none() && !wt.detached;
                if !wt.bare && !on_branch && (wt.head_unborn || unread) {
                    wt.head_damaged = true;
                    wt.head_unborn = false;
                    wt.head_oid = None;
                    wt.detached = false;
                    wt.branch = None;
                    if idx == 0 {
                        // Main checkout's `HEAD` is `<common_dir>/HEAD`.
                        let head_path = common_dir.join("HEAD");
                        if let Some(br_ref) = read_head_branch_ref(&head_path) {
                            wt.branch = Some(br_ref);
                            wt.branch_damaged = true;
                        } else {
                            wt.damaged_record_path = Some(head_path);
                        }
                    }
                }
            }
            match scan_worktree_records_on_disk(common_dir) {
                Ok(records) => {
                    matched_disk_records = vec![false; records.len()];
                    disk_records = Some(records);
                }
                Err(_) => {
                    findings.push(worktree_record_failure(
                        Some(&common_dir.join("worktrees")),
                        opts.redact,
                    ));
                }
            }
            for dir in store_dirs {
                if !has_git_entry(dir) || wts.iter().any(|wt| is_same_dir(&wt.path, dir)) {
                    continue;
                }
                match inspect_unlisted_checkout(runner, dir, common_dir) {
                    Ok(None) => {}
                    Ok(Some(found)) => {
                        // Git lists the Git directory itself when it cannot tell where the
                        // main checkout is.
                        let listed_as_git_dir =
                            !wts[0].bare && is_same_dir(&wts[0].path, common_dir);
                        if found.is_main && listed_as_git_dir {
                            wts[0].path = found.worktree.path;
                        } else {
                            wts.push(found.worktree);
                        }
                    }
                    Err(_) => findings.push(
                        Finding::simple(
                            EvidenceCode::GitCommandFailed,
                            Severity::Unknown,
                            Certainty::Unavailable,
                        )
                        .with_failure(FailureContext::CommonDirCheck),
                    ),
                }
            }
            // Apply pre-resolved main checkout state for submodule stores (and stores
            // audited with `needs_worktree_override`). Non-submodule stores keep `main`'s
            // behavior when their main checkout is unknown.
            if (needs_worktree_override || is_submodule_store)
                && let Some(first) = wts.first_mut()
                && !first.bare
            {
                let git_dir_listed = needs_worktree_override
                    || is_same_dir(&first.path, common_dir)
                    || (common_dir.file_name().is_some_and(|n| n == ".git")
                        && common_dir
                            .parent()
                            .is_some_and(|p| is_same_dir(&first.path, p)));
                if git_dir_listed {
                    match &store_checkouts.main {
                        crate::submodules::CheckoutState::Live(live_wt) => {
                            let confirmed = runner
                                .run_bytes(live_wt, &["rev-parse", "--show-toplevel"])
                                .and_then(|b| parse_absolute_dir(&b))
                                .is_ok_and(|top| is_same_dir(&top, live_wt));
                            if confirmed {
                                first.path = live_wt.clone();
                            } else {
                                first.checkout_override = Some(CheckoutOverride::Unconfirmed);
                                first.path = common_dir.to_path_buf();
                            }
                        }
                        crate::submodules::CheckoutState::Gone(_) => {
                            first.checkout_override = Some(CheckoutOverride::NoCheckout);
                            first.path = common_dir.to_path_buf();
                        }
                        crate::submodules::CheckoutState::Unreadable(_) => {
                            first.checkout_override = Some(CheckoutOverride::Unreadable);
                            first.path = common_dir.to_path_buf();
                        }
                        crate::submodules::CheckoutState::Unconfirmed(_) => {
                            first.checkout_override = Some(CheckoutOverride::Unconfirmed);
                            first.path = common_dir.to_path_buf();
                        }
                        crate::submodules::CheckoutState::Unknown => {
                            if needs_worktree_override {
                                first.checkout_override = Some(CheckoutOverride::NoCheckout);
                                first.path = common_dir.to_path_buf();
                            }
                        }
                    }
                }
            }
            // Apply pre-resolved unreadable state for linked worktrees ONLY when the folder
            // or its `.git` cannot be read due to permissions/I/O error (never for moved,
            // malformed, or dangling `.git` entries, which stay on `main`'s exact path).
            for wt in wts.iter_mut().skip(1) {
                if wt.bare {
                    continue;
                }
                let wt_canon = canonical_or_ancestor_path(&wt.path);
                let unreadable = store_checkouts.linked.iter().any(|(listed, state)| {
                    matches!(state, crate::submodules::CheckoutState::Unreadable(_))
                        && (listed == &wt.path || canonical_or_ancestor_path(listed) == wt_canon)
                });
                if unreadable {
                    wt.checkout_override = Some(CheckoutOverride::Unreadable);
                }
            }
            // A listed folder may no longer hold the registration's checkout: a worktree
            // moved or copied onto it, a clone, or nothing at all. The registration then
            // gets a `stale` entry, and another checkout of this repository there is read
            // from the folder's own `.git`.
            let mut replaced = Vec::new();
            let mut unverified = BTreeSet::new();
            let common_dir_failure = || {
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::CommonDirCheck)
            };
            let mut occupants: Vec<Option<io::Result<Occupant>>> = Vec::with_capacity(listed);
            for (index, wt) in wts[..listed].iter().enumerate() {
                // A missing folder is stale in any case; a bare, checkoutless, unreadable, or
                // unconfirmed-submodule entry has no confirmed checkout folder to inspect.
                if wt.bare || wt.checkout_override.is_some() || !wt.path.exists() {
                    occupants.push(None);
                    continue;
                }
                // The main checkout has no registration to replace, and Git may list the
                // Git directory in its place.
                let occupant = if index > 0 {
                    folder_occupant(&wt.path, common_dir)
                } else {
                    foreign_registration(&wt.path, common_dir).map(|other| match other {
                        Some(_) => Occupant::SameStore,
                        None => Occupant::Own,
                    })
                };
                // What is there is confirmed only once Git itself opens it. A regular `.git`
                // file needs no such check for this registration's own checkout: where it is
                // broken Git stops, but past a broken `.git` link it can go on to a parent.
                let pointer_file =
                    || fs::symlink_metadata(wt.path.join(".git")).is_ok_and(|meta| meta.is_file());
                let occupant = occupant.and_then(|found| {
                    let unopened = match found {
                        Occupant::Own => index > 0 && !pointer_file(),
                        Occupant::SameStore | Occupant::OtherStore => true,
                        Occupant::NotACheckout => false,
                    };
                    if unopened && !git_opens(runner, &wt.path) {
                        Err(ErrorKind::InvalidData.into())
                    } else {
                        Ok(found)
                    }
                });
                occupants.push(Some(occupant));
            }
            let behind = shared_folders(runner, common_dir, &wts[..listed], &mut occupants);
            let holders: BTreeMap<usize, PathBuf> = behind
                .into_iter()
                .map(|(index, holder)| (index, wts[holder].path.clone()))
                .collect();
            for (index, (wt, occupant)) in wts.iter_mut().zip(occupants).enumerate() {
                let Some(occupant) = occupant else {
                    continue;
                };
                if let Some(holder) = holders.get(&index) {
                    wt.replaced = Some(Replacement::SameRepository);
                    wt.shares_folder_with = Some(holder.clone());
                    continue;
                }
                match occupant {
                    Ok(Occupant::Own) => continue,
                    Ok(Occupant::OtherStore) => {
                        wt.replaced = Some(Replacement::OtherRepository);
                        continue;
                    }
                    Ok(Occupant::NotACheckout) => {
                        wt.replaced = Some(Replacement::NotACheckout);
                        continue;
                    }
                    Ok(Occupant::SameStore) => replaced.push(PorcelainWorktree {
                        replaced: Some(Replacement::SameRepository),
                        ..wt.clone()
                    }),
                    // Whose checkout this is cannot be told, so no branch is shown for it.
                    // A detached commit is still the registration's to report.
                    Err(_) => {
                        if !wt.prunable {
                            wt.branch = None;
                            unverified.insert(wt.path.clone());
                            findings.push(common_dir_failure());
                        }
                        continue;
                    }
                }
                let found = inspect_unlisted_checkout(runner, &wt.path, common_dir);
                if found.is_err() {
                    findings.push(common_dir_failure());
                }
                // Unread, the folder's HEAD is unknown: the replaced one must not stand in.
                let found = found.ok().flatten().map(|found| found.worktree);
                let found = found.unwrap_or_default();
                wt.prunable = false;
                // This entry is now the checkout; its registration is the replaced one.
                wt.registered = None;
                wt.head_damaged = found.head_damaged;
                wt.branch_damaged = found.branch_damaged;
                wt.damaged_record_path = None;
                wt.detached = found.detached;
                wt.head_unborn = found.head_unborn;
                wt.head_oid = found.head_oid;
                wt.branch = found.branch;
            }
            main_worktree_path = wts
                .first()
                .filter(|wt| !wt.bare && wt.checkout_override.is_none())
                .map(|wt| canonical_path(&wt.path));
            wts.extend(replaced);
            // A replaced registration follows the checkout now in its folder.
            // Break ties deterministically so order never depends on `git worktree list`.
            wts.sort_by(|a, b| {
                let fa = a.shares_folder_with.as_ref().unwrap_or(&a.path);
                let fb = b.shares_folder_with.as_ref().unwrap_or(&b.path);
                (
                    fa,
                    a.replaced.is_some(),
                    &a.path,
                    &a.branch,
                    &a.head_oid,
                    a.detached,
                    a.head_unborn,
                    a.head_damaged,
                    a.prunable,
                )
                    .cmp(&(
                        fb,
                        b.replaced.is_some(),
                        &b.path,
                        &b.branch,
                        &b.head_oid,
                        b.detached,
                        b.head_unborn,
                        b.head_damaged,
                        b.prunable,
                    ))
            });
            if let Some(ref records) = disk_records {
                for wt in &mut wts {
                    if !wt.head_damaged || wt.registered.is_none() {
                        continue;
                    }
                    let target = wt.registered.as_deref().unwrap_or(&wt.path);
                    let target_canon = canonical_or_ancestor_path(target);
                    let listed_here = |rec: &DiskWorktreeRecord| {
                        matches!(
                            &rec.gitdir,
                            GitdirState::Valid { listed_as }
                                if listed_as == target
                                    || canonical_or_ancestor_path(listed_as) == target_canon
                        )
                    };
                    if let Some(r) = records.iter().enumerate().position(|(idx, rec)| {
                        !matched_disk_records[idx]
                            && !matches!(rec.head, HeadState::Valid)
                            && listed_here(rec)
                    }) {
                        matched_disk_records[r] = true;
                        wt.damaged_record_path = Some(records[r].dir.join("HEAD"));
                    } else if let Some(rec) = records.iter().find(|rec| listed_here(rec)) {
                        // The record is intact, so it is the branch it names that is not.
                        wt.branch_damaged = true;
                        if wt.branch.is_none() {
                            wt.branch = read_head_branch_ref(&rec.dir.join("HEAD"));
                        }
                    }
                }
            }
            let wt_canons: Vec<PathBuf> = wts.iter().map(|wt| canonical_path(&wt.path)).collect();
            let kept = wts
                .iter()
                .zip(&wt_canons)
                .filter(|(wt, _)| wt.replaced.is_none() && wt.checkout_override.is_none())
                .map(|(_, canon)| canon);
            let checkouts: BTreeSet<PathBuf> = discovered.iter().chain(kept).cloned().collect();
            let batch_tips: Option<BTreeMap<String, i64>> = {
                let unique_oids: BTreeSet<&str> = wts
                    .iter()
                    .zip(&wt_canons)
                    .filter(|(wt, canon)| {
                        !wt.bare
                            && !wt.prunable
                            && wt.replaced.is_none()
                            && canon.exists()
                            && !wt.head_unborn
                    })
                    .filter_map(|(wt, _)| wt.head_oid.as_deref())
                    .collect();
                if unique_oids.is_empty() {
                    None
                } else {
                    let mut args: Vec<&str> = Vec::with_capacity(unique_oids.len() + 4);
                    args.push("log");
                    args.push("--no-walk");
                    args.push("--format=%H%x09%ct");
                    args.extend(unique_oids.iter().copied());
                    args.push("--");
                    runner
                        .run_bytes(entry_dir, &args)
                        .and_then(|bytes| parse_commit_timestamps(&bytes))
                        .ok()
                }
            };

            let mut wt_key_paths: Vec<PathBuf> = Vec::with_capacity(wts.len());
            for (wt_idx, (wt, wt_canon)) in wts.into_iter().zip(wt_canons).enumerate() {
                // A replaced registration whose folder is a link, or leads where another
                // entry is, keeps the path it records, which is what tells the two apart.
                let registered = wt
                    .replaced
                    .and_then(|_| unfollowed_link(&wt.path))
                    .or_else(|| wt.shares_folder_with.as_ref().map(|_| wt.path.clone()));
                let shown = registered.as_ref().unwrap_or(&wt_canon);
                let linked = *shown != wt_canon;
                let wt_key_path = if linked {
                    shown.clone()
                } else {
                    canonical_or_ancestor_path(&wt.path)
                };
                wt_key_paths.push(wt_key_path.clone());
                let outside = !is_within_any_root(shown, canon_roots);
                // The checkout of this store now in a replaced folder sorts before it.
                let replaced_by = wt
                    .replaced
                    .and_then(|_| {
                        worktrees.iter().rev().find(|now: &&WorktreeReport| {
                            now.replaced.is_none() && now.canon_path.as_ref() == Some(&wt_canon)
                        })
                    })
                    .map(|now| now.worktree_id.clone());
                let mut wtr = WorktreeReport {
                    worktree_id: format!("wt-{:02}", wt_idx + 1),
                    worktree_key: opts.identity_key.as_ref().map(|k| {
                        if replaced_by.is_some() {
                            k.replaced_worktree_key(common_dir, &wt_key_path)
                        } else {
                            k.worktree_key(common_dir, &wt_key_path)
                        }
                    }),
                    path: (!opts.redact).then(|| shown.to_string_lossy().into_owned()),
                    outside_scan_root: outside,
                    bare: wt.bare,
                    detached: wt.detached,
                    stale: false,
                    reclaimable_cache_bytes: 0,
                    live_process_count: 0,
                    live_processes: Vec::new(),
                    findings: Vec::new(),
                    canon_path: Some(wt_canon.clone()),
                    weight_incomplete: false,
                    inspection: WorktreeInspection::Inspected,
                    head: if wt.bare {
                        WorktreeHead::NotApplicable
                    } else if wt.detached {
                        WorktreeHead::Detached
                    } else if wt.head_unborn {
                        WorktreeHead::Unborn
                    } else {
                        WorktreeHead::Unknown
                    },
                    outside_cached: OutsideCachedCount::NotApplicable,
                    tip_committed: TipTimestamp::NotApplicable,
                    moved_to: None,
                    replaced: wt.replaced,
                    replaced_by,
                    shares_registration_with: None,
                    detached_commit_deduplicated: false,
                    registered: wt.registered.clone(),
                    linked,
                    recorded_oid: wt.head_oid.clone(),
                    recorded_branch: wt.branch.clone(),
                    vs_base: if opts.base_ref.is_some() {
                        BaseComparison::NotApplicable
                    } else {
                        BaseComparison::NotRequested
                    },
                };

                if wt.bare {
                    wtr.inspection = WorktreeInspection::SkippedBare;
                    worktrees.push(wtr);
                    wt_branch_refs.push((None, false, false));
                    continue;
                }
                if let Some(override_kind) = wt.checkout_override {
                    wtr.inspection = match override_kind {
                        CheckoutOverride::NoCheckout => WorktreeInspection::SkippedNoCheckout,
                        CheckoutOverride::Unreadable => {
                            wtr.findings.push(Finding::simple(
                                EvidenceCode::InaccessiblePath,
                                Severity::Unknown,
                                Certainty::Unavailable,
                            ));
                            WorktreeInspection::SkippedUnreadableCheckout
                        }
                        CheckoutOverride::Unconfirmed => {
                            wtr.findings.push(
                                Finding::simple(
                                    EvidenceCode::GitCommandFailed,
                                    Severity::Unknown,
                                    Certainty::Unavailable,
                                )
                                .with_failure(FailureContext::StatusCheck),
                            );
                            WorktreeInspection::Unconfirmed
                        }
                    };
                    if let Some(ref br_ref) = wt.branch {
                        active_branch_to_wt
                            .entry(br_ref.clone())
                            .or_insert_with(|| (wtr.worktree_id.clone(), false));
                    }
                    if wt.head_damaged && !wt.branch_damaged {
                        wtr.findings.push(worktree_record_failure(
                            wt.damaged_record_path.as_deref(),
                            opts.redact,
                        ));
                    } else if wt.head_unborn {
                        wtr.head = WorktreeHead::Unborn;
                        wtr.tip_committed = TipTimestamp::NotApplicable;
                    } else if let Some(oid) = wt.head_oid.as_deref() {
                        let known = batch_tips.as_ref().and_then(|map| map.get(oid));
                        let tip = match known {
                            Some(ts) => Ok(Some(*ts)),
                            None => recorded_tip(runner, entry_dir, oid),
                        };
                        match tip {
                            Ok(Some(ts)) => wtr.tip_committed = TipTimestamp::Unix(ts),
                            Ok(None) => {}
                            Err(_) => {
                                wtr.tip_committed = TipTimestamp::Unknown;
                                wtr.findings.push(
                                    Finding::simple(
                                        EvidenceCode::GitCommandFailed,
                                        Severity::Unknown,
                                        Certainty::Unavailable,
                                    )
                                    .with_failure(FailureContext::TipTimestampCheck),
                                );
                            }
                        }
                        if wt.detached {
                            check_detached_commits(runner, entry_dir, oid, &mut wtr);
                        }
                        if opts.base_ref.is_some() {
                            match base_status {
                                BaseStoreStatus::NotRequested => {
                                    wtr.vs_base = BaseComparison::NotRequested;
                                }
                                BaseStoreStatus::NotPresent => {
                                    wtr.vs_base = BaseComparison::BaseNotPresent;
                                }
                                BaseStoreStatus::Failed => {
                                    wtr.vs_base = BaseComparison::Failed;
                                }
                                BaseStoreStatus::Resolved => {
                                    if let Some(ref base_oid) = base_oid {
                                        match compare_against_base(runner, entry_dir, base_oid, oid)
                                        {
                                            Ok(ab) => wtr.vs_base = BaseComparison::Compared(ab),
                                            Err(_) => {
                                                wtr.vs_base = BaseComparison::Failed;
                                                wtr.findings.push(
                                                    Finding::simple(
                                                        EvidenceCode::GitCommandFailed,
                                                        Severity::Unknown,
                                                        Certainty::Unavailable,
                                                    )
                                                    .with_failure(FailureContext::BaseComparison),
                                                );
                                            }
                                        }
                                    } else {
                                        wtr.vs_base = BaseComparison::Failed;
                                    }
                                }
                            }
                        }
                    } else if opts.base_ref.is_some() {
                        wtr.vs_base = match base_status {
                            BaseStoreStatus::NotRequested => BaseComparison::NotRequested,
                            BaseStoreStatus::NotPresent => BaseComparison::BaseNotPresent,
                            BaseStoreStatus::Resolved | BaseStoreStatus::Failed => {
                                BaseComparison::Failed
                            }
                        };
                    }
                    worktrees.push(wtr);
                    wt_branch_refs.push((wt.branch, wt.head_unborn, wt.branch_damaged));
                    continue;
                }
                if wt.replaced.is_some() || wt.prunable || !wt_canon.exists() {
                    wtr.stale = true;
                    wtr.head = WorktreeHead::NotApplicable;
                    wtr.inspection = WorktreeInspection::SkippedStale;
                    wtr.findings.push(Finding::simple(
                        EvidenceCode::StaleWorktreeRegistration,
                        Severity::Review,
                        Certainty::Confirmed,
                    ));
                    // Report what the registration still records, so the entry can be matched.
                    // A commit that is gone is left out; a check that fails is reported.
                    // Branch damage is attached once in step 4 on the branch entry itself.
                    if wt.head_damaged && !wt.branch_damaged {
                        wtr.findings.push(worktree_record_failure(
                            wt.damaged_record_path.as_deref(),
                            opts.redact,
                        ));
                    } else if wt.head_unborn {
                        wtr.head = WorktreeHead::Unborn;
                    } else if let Some(oid) = wt.head_oid.as_deref() {
                        let known = batch_tips.as_ref().and_then(|map| map.get(oid));
                        let tip = match known {
                            Some(ts) => Ok(Some(*ts)),
                            None => recorded_tip(runner, entry_dir, oid),
                        };
                        match tip {
                            Ok(Some(ts)) => wtr.tip_committed = TipTimestamp::Unix(ts),
                            Ok(None) => {}
                            Err(_) => {
                                wtr.tip_committed = TipTimestamp::Unknown;
                                wtr.findings.push(
                                    Finding::simple(
                                        EvidenceCode::GitCommandFailed,
                                        Severity::Unknown,
                                        Certainty::Unavailable,
                                    )
                                    .with_failure(FailureContext::TipTimestampCheck),
                                );
                            }
                        }
                        if wt.detached && wtr.tip_committed != TipTimestamp::NotApplicable {
                            wtr.head = WorktreeHead::Detached;
                            // Only the registration may still hold these commits.
                            check_detached_commits(runner, entry_dir, oid, &mut wtr);
                        }
                    }
                    worktrees.push(wtr);
                    wt_branch_refs.push((wt.branch, wt.head_unborn, wt.branch_damaged));
                    continue;
                }

                if let Some(ref br_ref) = wt.branch {
                    let is_primary = wt.registered.is_some()
                        || main_worktree_path
                            .as_deref()
                            .is_some_and(|main| main == wt_canon.as_path());
                    match active_branch_to_wt.get_mut(br_ref) {
                        Some((id, existing_primary)) if is_primary && !*existing_primary => {
                            *id = wtr.worktree_id.clone();
                            *existing_primary = true;
                        }
                        None => {
                            active_branch_to_wt
                                .insert(br_ref.clone(), (wtr.worktree_id.clone(), is_primary));
                        }
                        _ => {}
                    }
                }

                inspect_active_worktree(
                    runner,
                    &wt_canon,
                    &ActiveWorktreeCheck {
                        detached: wt.detached,
                        head_unborn: wt.head_unborn,
                        head_damaged: wt.head_damaged,
                        head_oid: wt.head_oid.as_deref(),
                        unconfirmed_store: unverified.contains(&wt.path).then_some(entry_dir),
                        collect_tip_timestamps: true,
                        batch_tips: batch_tips.as_ref(),
                        base_status,
                        base_oid: base_oid.as_deref(),
                        checkouts: &checkouts,
                    },
                    opts,
                    rebuildable,
                    &mut wtr,
                );
                if wt.head_damaged && !wt.branch_damaged {
                    wtr.findings.push(worktree_record_failure(
                        wt.damaged_record_path.as_deref(),
                        opts.redact,
                    ));
                }
                worktrees.push(wtr);
                wt_branch_refs.push((wt.branch, wt.head_unborn, wt.branch_damaged));
            }
            if let Some(key) = opts.identity_key.as_ref() {
                resolve_duplicate_worktree_keys(common_dir, &mut worktrees, &wt_key_paths, key);
            }
        }
    }

    // 3. Shared stashes (counted once per store; never assert 0 on failure)
    let stashes = match inspect_store_stashes(runner, entry_dir, common_dir, &worktrees) {
        Ok(0) => Some(0),
        Ok(n) => {
            findings.push(Finding::with_count(
                EvidenceCode::SharedStashPresent,
                Severity::Review,
                Certainty::Confirmed,
                n,
            ));
            Some(n)
        }
        Err(_) => {
            findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::StashCheck),
            );
            None
        }
    };

    // 4. Local branch enumeration and reachability against cached remotes
    let mut branches: Vec<BranchOverview> = Vec::new();
    let mut branch_list_failed = false;
    let mut for_each_ref_failed = false;
    let mut packed_refs_issue: Option<PackedRefsIssue> = None;
    let mut unreadable_branch_dirs: Vec<PathBuf> = Vec::new();
    let mut branch_lookup: BTreeMap<String, (BranchMeta, OutsideCachedCount)> = BTreeMap::new();
    let list_branches = || {
        runner
            .run_bytes(
                entry_dir,
                &[
                    "for-each-ref",
                    "--format=%(refname)%09%(upstream:short)%09%(committerdate:unix)%00",
                    "refs/heads",
                ],
            )
            .and_then(|bytes| parse_for_each_ref_branches_with_committer(&bytes))
    };
    let mut branch_rows_res = list_branches();
    if branch_rows_res.is_ok() {
        let (issue, recovered) = check_packed_refs_with_recheck(common_dir, opts.redact);
        if recovered {
            branch_rows_res = list_branches();
            if branch_rows_res.is_ok() {
                let (recheck_issue, _) = check_packed_refs_with_recheck(common_dir, opts.redact);
                packed_refs_issue = recheck_issue;
            }
        } else {
            packed_refs_issue = issue;
        }
    }

    match branch_rows_res {
        Err(_) => {
            for_each_ref_failed = true;
            branch_list_failed = true;
            findings.push(
                Finding::simple(
                    EvidenceCode::GitCommandFailed,
                    Severity::Unknown,
                    Certainty::Unavailable,
                )
                .with_failure(FailureContext::BranchListCheck),
            );
        }
        Ok(rows) => {
            let listed_refs: BTreeSet<String> =
                rows.iter().map(|row| row.full_ref.clone()).collect();
            let disk_scan = scan_branch_files_on_disk(runner, entry_dir, common_dir, &listed_refs);
            if let Some(issue) = packed_refs_issue.clone() {
                branch_list_failed = true;
                findings.push(
                    Finding::simple(
                        EvidenceCode::GitCommandFailed,
                        Severity::Unknown,
                        Certainty::Unavailable,
                    )
                    .with_failure(FailureContext::BranchListCheck)
                    .with_packed_refs_issue(issue),
                );
            }
            unreadable_branch_dirs = disk_scan.unreadable_dirs;
            if !unreadable_branch_dirs.is_empty() {
                branch_list_failed = true;
                for dir in &unreadable_branch_dirs {
                    let mut f = Finding::simple(
                        EvidenceCode::GitCommandFailed,
                        Severity::Unknown,
                        Certainty::Unavailable,
                    )
                    .with_failure(FailureContext::BranchListCheck);
                    if !opts.redact {
                        f = f.with_unreadable_branch_dir(dir.to_string_lossy().into_owned());
                    }
                    findings.push(f);
                }
            }

            let has_bare = worktrees.iter().any(|w| w.bare);
            let has_detached_commit = worktrees
                .iter()
                .any(|w| w.detached && w.recorded_oid.is_some());
            let has_unborn_worktree = worktrees
                .iter()
                .any(|w| matches!(w.head, WorktreeHead::Unborn));
            if rows.is_empty()
                && disk_scan.damaged_refs.is_empty()
                && !branch_list_failed
                && (has_bare || !has_detached_commit || has_unborn_worktree)
            {
                findings.push(Finding::simple(
                    EvidenceCode::UnbornBranch,
                    Severity::Review,
                    Certainty::Confirmed,
                ));
            } else {
                enum BranchEntry {
                    Healthy(crate::git::BranchRef),
                    Damaged(String),
                }
                impl BranchEntry {
                    fn full_ref(&self) -> &str {
                        match self {
                            BranchEntry::Healthy(r) => &r.full_ref,
                            BranchEntry::Damaged(r) => r,
                        }
                    }
                }

                let mut entries: Vec<BranchEntry> =
                    rows.into_iter().map(BranchEntry::Healthy).collect();
                for mut full_ref in disk_scan.damaged_refs {
                    // On case- or Unicode-insensitive filesystems, align the ref spelling with
                    // the active checkout's `HEAD` when both point to the same loose file.
                    if !active_branch_to_wt.contains_key(&full_ref) {
                        let disk_path = common_dir.join(&full_ref);
                        if let Some(matched_key) = active_branch_to_wt
                            .keys()
                            .find(|k| same_disk_file(&common_dir.join(k), &disk_path))
                            .cloned()
                        {
                            full_ref = matched_key;
                        }
                    }
                    if !entries.iter().any(|e| e.full_ref() == full_ref) {
                        entries.push(BranchEntry::Damaged(full_ref));
                    }
                }
                entries.sort_by(|a, b| a.full_ref().cmp(b.full_ref()));

                for (br_idx, entry) in entries.into_iter().enumerate() {
                    let branch_id = format!("br-{:02}", br_idx + 1);
                    match entry {
                        BranchEntry::Healthy(row) => {
                            let short_name = row
                                .full_ref
                                .strip_prefix("refs/heads/")
                                .unwrap_or(&row.full_ref);
                            let branch_meta = BranchMeta {
                                branch_id,
                                branch_key: opts
                                    .identity_key
                                    .as_ref()
                                    .map(|k| k.branch_key(common_dir, &row.full_ref)),
                                label: (!opts.redact).then(|| safe_branch_label(short_name)),
                                worktree_id: active_branch_to_wt
                                    .get(&row.full_ref)
                                    .map(|(id, _)| id.clone()),
                            };
                            if row.upstream.is_empty() {
                                findings.push(
                                    Finding::simple(
                                        EvidenceCode::BranchMissingUpstream,
                                        Severity::Review,
                                        Certainty::Confirmed,
                                    )
                                    .with_branch(branch_meta.clone()),
                                );
                            }
                            let outside_cached = match runner
                                .run_bytes(
                                    entry_dir,
                                    &[
                                        "rev-list",
                                        "--count",
                                        &row.full_ref,
                                        "--not",
                                        "--remotes",
                                        "--",
                                    ],
                                )
                                .and_then(|bytes| parse_rev_list_count(&bytes))
                            {
                                Err(_) => {
                                    findings.push(
                                        Finding::simple(
                                            EvidenceCode::GitCommandFailed,
                                            Severity::Unknown,
                                            Certainty::Unavailable,
                                        )
                                        .with_failure(FailureContext::BranchCommitCheck)
                                        .with_branch(branch_meta.clone()),
                                    );
                                    OutsideCachedCount::Unknown
                                }
                                Ok(n) if n > 0 => {
                                    findings.push(
                                        Finding::with_commits(
                                            EvidenceCode::BranchOutsideCachedRefs,
                                            Severity::Review,
                                            Certainty::UncertainMayBeSquashMergedOrStaleFetch,
                                            n,
                                        )
                                        .with_branch(branch_meta.clone()),
                                    );
                                    OutsideCachedCount::Count(n)
                                }
                                Ok(_) => OutsideCachedCount::Count(0),
                            };

                            let tip_committed = row
                                .committer_unix
                                .map(TipTimestamp::Unix)
                                .unwrap_or(TipTimestamp::Unknown);

                            let vs_base = match base_status {
                                BaseStoreStatus::NotRequested => BaseComparison::NotRequested,
                                BaseStoreStatus::NotPresent => BaseComparison::BaseNotPresent,
                                BaseStoreStatus::Failed => BaseComparison::Failed,
                                BaseStoreStatus::Resolved => {
                                    if let Some(ref oid) = base_oid {
                                        match compare_against_base(
                                            runner,
                                            entry_dir,
                                            oid,
                                            &row.full_ref,
                                        ) {
                                            Ok(ab) => BaseComparison::Compared(ab),
                                            Err(_) => {
                                                findings.push(
                                                    Finding::simple(
                                                        EvidenceCode::GitCommandFailed,
                                                        Severity::Unknown,
                                                        Certainty::Unavailable,
                                                    )
                                                    .with_failure(FailureContext::BaseComparison)
                                                    .with_branch(branch_meta.clone()),
                                                );
                                                BaseComparison::Failed
                                            }
                                        }
                                    } else {
                                        BaseComparison::Failed
                                    }
                                }
                            };

                            branch_lookup.insert(
                                row.full_ref.clone(),
                                (branch_meta.clone(), outside_cached),
                            );
                            branches.push(BranchOverview {
                                meta: branch_meta,
                                has_upstream: !row.upstream.is_empty(),
                                worktree_list_unknown: worktree_list_failed,
                                outside_cached,
                                tip_committed,
                                vs_base,
                                ref_unreadable: false,
                            });
                        }
                        BranchEntry::Damaged(full_ref) => {
                            let short_name =
                                full_ref.strip_prefix("refs/heads/").unwrap_or(&full_ref);
                            let branch_meta = BranchMeta {
                                branch_id,
                                branch_key: opts
                                    .identity_key
                                    .as_ref()
                                    .map(|k| k.branch_key(common_dir, &full_ref)),
                                label: (!opts.redact).then(|| safe_branch_label(short_name)),
                                worktree_id: active_branch_to_wt
                                    .get(&full_ref)
                                    .map(|(id, _)| id.clone()),
                            };
                            findings.push(
                                Finding::simple(
                                    EvidenceCode::GitCommandFailed,
                                    Severity::Unknown,
                                    Certainty::Unavailable,
                                )
                                .with_failure(FailureContext::BranchCommitCheck)
                                .with_branch(branch_meta.clone())
                                .with_ref_unreadable(),
                            );
                            let vs_base = match base_status {
                                BaseStoreStatus::NotRequested => BaseComparison::NotRequested,
                                BaseStoreStatus::NotPresent => BaseComparison::BaseNotPresent,
                                BaseStoreStatus::Resolved | BaseStoreStatus::Failed => {
                                    BaseComparison::Failed
                                }
                            };
                            branch_lookup.insert(
                                full_ref,
                                (branch_meta.clone(), OutsideCachedCount::Unknown),
                            );
                            branches.push(BranchOverview {
                                meta: branch_meta,
                                has_upstream: false,
                                worktree_list_unknown: worktree_list_failed,
                                outside_cached: OutsideCachedCount::Unknown,
                                tip_committed: TipTimestamp::Unknown,
                                vs_base,
                                ref_unreadable: true,
                            });
                        }
                    }
                }
            }
        }
    }

    // Populate branch HEAD metadata and outside-cached count for active non-detached worktrees.
    if !worktree_list_failed {
        let lookup_branch = |br_ref: &str| {
            branch_lookup.get(br_ref).or_else(|| {
                let target = common_dir.join(br_ref);
                branch_lookup
                    .iter()
                    .find(|(k, _)| same_disk_file(&common_dir.join(k), &target))
                    .map(|(_, v)| v)
            })
        };
        let branch_may_be_hidden = |wt_br_ref: Option<&str>, branch_damaged: bool| {
            branch_damaged
                || packed_refs_issue.is_some()
                || for_each_ref_failed
                || wt_br_ref.is_some_and(|r| {
                    is_under_unreadable_dir(common_dir, r, &unreadable_branch_dirs)
                })
        };
        for (wtr, (wt_br_ref, head_unborn, branch_damaged)) in
            worktrees.iter_mut().zip(wt_branch_refs)
        {
            if wtr.bare || wtr.detached {
                continue;
            }
            let matched_branch = wt_br_ref.as_deref().and_then(lookup_branch);
            let hidden = branch_may_be_hidden(wt_br_ref.as_deref(), branch_damaged);
            if wtr.stale {
                // Only the recorded branch name; there are no files or commits to count.
                if let Some((meta, outside)) = matched_branch {
                    if wtr.tip_committed != TipTimestamp::NotApplicable
                        || branch_damaged
                        || *outside == OutsideCachedCount::Unknown
                    {
                        wtr.head = WorktreeHead::Branch(meta.clone());
                    }
                } else {
                    if head_unborn && hidden {
                        wtr.head = WorktreeHead::NotApplicable;
                    }
                    if branch_damaged && !branch_list_failed {
                        wtr.findings.push(
                            Finding::simple(
                                EvidenceCode::GitCommandFailed,
                                Severity::Unknown,
                                Certainty::Unavailable,
                            )
                            .with_failure(FailureContext::BranchCommitCheck),
                        );
                    }
                }
                continue;
            }
            if let Some((meta, outside)) = matched_branch {
                wtr.head = WorktreeHead::Branch(meta.clone());
                wtr.outside_cached = *outside;
                if head_unborn && *outside == OutsideCachedCount::Unknown && opts.base_ref.is_some()
                {
                    wtr.vs_base = match base_status {
                        BaseStoreStatus::NotRequested => BaseComparison::NotRequested,
                        BaseStoreStatus::NotPresent => BaseComparison::BaseNotPresent,
                        BaseStoreStatus::Resolved | BaseStoreStatus::Failed => {
                            BaseComparison::Failed
                        }
                    };
                }
            } else if head_unborn && !hidden {
                wtr.head = WorktreeHead::Unborn;
                wtr.outside_cached = OutsideCachedCount::NotApplicable;
            } else {
                wtr.head = WorktreeHead::Unknown;
                wtr.outside_cached = OutsideCachedCount::Unknown;
                if head_unborn && opts.base_ref.is_some() {
                    wtr.vs_base = match base_status {
                        BaseStoreStatus::NotRequested => BaseComparison::NotRequested,
                        BaseStoreStatus::NotPresent => BaseComparison::BaseNotPresent,
                        BaseStoreStatus::Resolved | BaseStoreStatus::Failed => {
                            BaseComparison::Failed
                        }
                    };
                }
                if branch_damaged && !branch_list_failed {
                    wtr.findings.push(
                        Finding::simple(
                            EvidenceCode::GitCommandFailed,
                            Severity::Unknown,
                            Certainty::Unavailable,
                        )
                        .with_failure(FailureContext::BranchCommitCheck),
                    );
                }
            }
        }
    }

    if !worktree_list_failed && let Some(ref records) = disk_records {
        let read_from_folder: Vec<PathBuf> = worktrees
            .iter()
            .filter(|wt| {
                !wt.bare
                    && wt.folder_confirmed()
                    && !matches!(wt.head, WorktreeHead::Unknown | WorktreeHead::NotApplicable)
                    && !wt.findings.iter().any(|f| {
                        matches!(
                            f.failure_context,
                            Some(
                                FailureContext::WorktreeRecordCheck
                                    | FailureContext::DetachedCommitCheck
                            )
                        )
                    })
            })
            .filter_map(|wt| wt.canon_path.as_deref())
            .filter_map(|dir| named_git_dir(dir).ok())
            .collect();

        for (idx, rec) in records.iter().enumerate() {
            if matched_disk_records[idx] {
                continue;
            }
            let found_and_read = rec
                .canon_dir
                .as_deref()
                .is_some_and(|rd| read_from_folder.iter().any(|gd| is_same_dir(gd, rd)));
            if found_and_read {
                continue;
            }
            // Git read the `HEAD` of every record it lists, or the entry already says that it
            // could not. It accepts more than `is_valid_head_contents`, such as a symlink.
            let listed = match &rec.gitdir {
                GitdirState::Valid { listed_as } => {
                    let canon = canonical_or_ancestor_path(listed_as);
                    listed_paths
                        .iter()
                        .any(|p| p == listed_as || canonical_or_ancestor_path(p) == canon)
                }
                _ => false,
            };
            if listed {
                continue;
            }
            let affected = if rec.dir_unreadable {
                rec.dir.clone()
            } else {
                match (&rec.head, &rec.gitdir) {
                    (HeadState::Valid, GitdirState::Missing | GitdirState::Damaged) => {
                        rec.dir.join("gitdir")
                    }
                    (HeadState::Missing | HeadState::Damaged, GitdirState::Valid { .. }) => {
                        rec.dir.join("HEAD")
                    }
                    _ => rec.dir.clone(),
                }
            };
            findings.push(worktree_record_failure(Some(&affected), opts.redact));
        }
    }

    if worktree_list_failed {
        findings.push(
            Finding::simple(
                EvidenceCode::GitCommandFailed,
                Severity::Unknown,
                Certainty::Unavailable,
            )
            .with_failure(FailureContext::WorktreeListCheck),
        );
    }

    let mut store = StoreReport {
        store_id: format!("store-{store_num:02}"),
        store_key: opts.identity_key.as_ref().map(|k| k.store_key(common_dir)),
        path: (!opts.redact).then(|| common_dir.to_string_lossy().into_owned()),
        status: Severity::Ok,
        last_fetch_age_days,
        stashes,
        worktrees,
        findings,
        branches,
        branch_list_failed,
        worktree_list_failed,
        base_status,
        may_have_cached_remote_refs,
        main_worktree_path,
        needs_worktree_override,
    };
    store.status = compute_store_status(&store);
    store
}

fn compute_store_status(st: &StoreReport) -> Severity {
    let mut best = Severity::Ok;
    for f in &st.findings {
        if f.severity < best {
            best = f.severity;
        }
    }
    for wt in &st.worktrees {
        for f in &wt.findings {
            if f.severity < best {
                best = f.severity;
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::{safe_branch_label, validate_base_ref};

    #[cfg(unix)]
    #[test]
    fn read_pointer_file_answers_at_once_for_anything_but_a_small_regular_file() {
        use super::{MAX_POINTER_BYTES, read_pointer_file};
        use std::io::ErrorKind;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::{fs, process::Command};

        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name);
        let kind = |name: &str| read_pointer_file(&at(name)).map_err(|e| e.kind());

        fs::write(at("file"), "gitdir: x\n").unwrap();
        assert_eq!(kind("file"), Ok(Some(b"gitdir: x\n".to_vec())));
        assert_eq!(kind("missing"), Ok(None));
        assert_eq!(kind("file/below"), Ok(None));
        symlink(at("missing"), at("dangling")).unwrap();
        assert_eq!(kind("dangling"), Ok(None));

        let fifo = Command::new("mkfifo").arg(at("fifo")).status().unwrap();
        assert!(fifo.success());
        fs::create_dir(at("dir")).unwrap();
        symlink("/dev/zero", at("device")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(at("socket")).unwrap();
        for name in ["fifo", "dir", "device", "socket"] {
            assert_eq!(kind(name), Err(ErrorKind::InvalidData), "{name}");
        }
        symlink(at("loop"), at("loop")).unwrap();
        assert!(kind("loop").is_err());

        fs::write(at("locked"), "x").unwrap();
        fs::set_permissions(at("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        // Root can read it anyway.
        if fs::File::open(at("locked")).is_err() {
            assert_eq!(kind("locked"), Err(ErrorKind::PermissionDenied));
        }

        let large = fs::File::create(at("large")).unwrap();
        large.set_len(MAX_POINTER_BYTES).unwrap();
        assert!(kind("large").is_ok());
        large.set_len(MAX_POINTER_BYTES + 1).unwrap();
        assert_eq!(kind("large"), Err(ErrorKind::FileTooLarge));
    }

    #[test]
    fn validate_base_ref_accepts_valid_and_rejects_invalid() {
        assert_eq!(validate_base_ref("origin/main").unwrap(), "origin/main");
        assert_eq!(validate_base_ref("main").unwrap(), "main");
        assert_eq!(
            validate_base_ref("refs/remotes/origin/release/v1.0").unwrap(),
            "refs/remotes/origin/release/v1.0"
        );
        assert_eq!(validate_base_ref(&"a".repeat(255)).unwrap().len(), 255);

        assert!(validate_base_ref("").is_err());
        assert!(validate_base_ref("-main").is_err());
        assert!(validate_base_ref("--verify").is_err());
        assert!(validate_base_ref("origin main").is_err());
        assert!(validate_base_ref("origin\tmain").is_err());
        assert!(validate_base_ref("origin\nmain").is_err());
        assert!(validate_base_ref("origin\x1bmain").is_err());
        assert!(validate_base_ref("origin\u{202e}main").is_err());
        assert!(validate_base_ref("origin\u{200b}main").is_err());
        assert!(validate_base_ref("origin\u{feff}main").is_err());
        assert!(validate_base_ref(&"a".repeat(256)).is_err());
    }

    #[test]
    fn safe_branch_label_preserves_normal_and_sanitizes_unsafe_chars() {
        assert_eq!(safe_branch_label("main"), "main");
        assert_eq!(safe_branch_label("feat/retry-queue"), "feat/retry-queue");
        assert_eq!(safe_branch_label("release/v1.0_rc1"), "release/v1.0_rc1");

        // Escape control, whitespace, BiDi overrides, and zero-width format characters.
        let unsafe_name = "feat/\x1b[31mred\r\n\t\u{202e}spoof\u{200b}\u{feff}";
        let sanitized = safe_branch_label(unsafe_name);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\t'));
        assert!(!sanitized.contains('\u{202e}'));
        assert!(!sanitized.contains('\u{200b}'));
        assert!(!sanitized.contains('\u{feff}'));
        assert!(sanitized.starts_with("feat/"));

        // Bound overly long labels safely on UTF-8 boundaries.
        let long = "é".repeat(150);
        let bounded = safe_branch_label(&long);
        assert!(bounded.ends_with("..."));
        assert_eq!(bounded.chars().count(), 123);
    }

    #[test]
    fn packed_refs_may_contain_stash_handles_small_large_sorted_unsorted_and_special() {
        use super::packed_refs_may_contain_stash;
        use std::fmt::Write as _;
        use std::fs;

        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name);
        let oid = "1111111111111111111111111111111111111111";

        // Missing, empty, header-only
        assert!(!packed_refs_may_contain_stash(&at("missing")));
        fs::write(at("empty"), "").unwrap();
        assert!(!packed_refs_may_contain_stash(&at("empty")));
        fs::write(
            at("header-only"),
            "# pack-refs with: peeled fully-peeled sorted \n",
        )
        .unwrap();
        assert!(!packed_refs_may_contain_stash(&at("header-only")));

        // Small files (sorted and unsorted)
        fs::write(
            at("small-with"),
            format!("# pack-refs with: peeled fully-peeled sorted \n{oid} refs/heads/main\n{oid} refs/stash\n"),
        )
        .unwrap();
        assert!(packed_refs_may_contain_stash(&at("small-with")));

        fs::write(
            at("small-without"),
            format!("{oid} refs/heads/main\n{oid} refs/stas\n{oid} refs/stasha\n"),
        )
        .unwrap();
        assert!(!packed_refs_may_contain_stash(&at("small-without")));

        // Large sorted file (> 100 KB) with peeled tag lines: absent vs present at various spots
        let build_large =
            |include_stash: bool, before_count: usize, after_count: usize| -> String {
                let mut s = String::from("# pack-refs with: peeled fully-peeled sorted \n");
                for i in 0..before_count {
                    let _ = writeln!(s, "{oid} refs/heads/branch-{i:06}");
                }
                let _ = writeln!(s, "{oid} refs/stas");
                let _ = writeln!(s, "^{oid}");
                if include_stash {
                    let _ = writeln!(s, "{oid} refs/stash");
                }
                let _ = writeln!(s, "{oid} refs/stasha");
                for i in 0..after_count {
                    let _ = writeln!(s, "{oid} refs/tags/tag-{i:06}");
                    let _ = writeln!(s, "^{oid}");
                }
                s
            };

        fs::write(at("large-absent"), build_large(false, 2000, 2000)).unwrap();
        assert!(!packed_refs_may_contain_stash(&at("large-absent")));

        fs::write(at("large-middle"), build_large(true, 2000, 2000)).unwrap();
        assert!(packed_refs_may_contain_stash(&at("large-middle")));

        fs::write(at("large-start"), build_large(true, 0, 3000)).unwrap();
        assert!(packed_refs_may_contain_stash(&at("large-start")));

        fs::write(at("large-end"), build_large(true, 3000, 0)).unwrap();
        assert!(packed_refs_may_contain_stash(&at("large-end")));

        // Large unsorted file conservatively returns true so the caller asks Git.
        let mut unsorted = String::new();
        for i in 0..500 {
            let _ = writeln!(unsorted, "{oid} refs/heads/branch-{i:06}");
        }
        fs::write(at("large-unsorted"), unsorted).unwrap();
        assert!(packed_refs_may_contain_stash(&at("large-unsorted")));

        #[cfg(unix)]
        {
            let fifo = std::process::Command::new("mkfifo")
                .arg(at("fifo"))
                .status()
                .unwrap();
            assert!(fifo.success());
            // Must return immediately without blocking on the FIFO.
            assert!(packed_refs_may_contain_stash(&at("fifo")));
        }
    }
}
