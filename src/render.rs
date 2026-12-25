use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::model::{
    BaseAheadBehind, BaseComparison, BaseStoreStatus, BranchMeta, BranchOverview, CollectorStatus,
    DirtyBreakdown, EvidenceCode, FailureContext, Finding, OutsideCachedCount, PackedRefsIssue,
    ProcessInfo, Replacement, Report, Severity, StoreReport, TipTimestamp, WorktreeHead,
    WorktreeInspection, WorktreeReport,
};

/// All `EvidenceCode` variants in canonical order (for table-driven tests and cross-tool parity).
pub const ALL_EVIDENCE_CODES: [EvidenceCode; 16] = [
    EvidenceCode::DirtyWorktree,
    EvidenceCode::DetachedTipOutsideCachedRefs,
    EvidenceCode::DetachedHeadCleanOnCachedRef,
    EvidenceCode::BranchOutsideCachedRefs,
    EvidenceCode::BranchMissingUpstream,
    EvidenceCode::UnbornBranch,
    EvidenceCode::StaleWorktreeRegistration,
    EvidenceCode::SharedStashPresent,
    EvidenceCode::IgnoredPossibleLocalConfig,
    EvidenceCode::IgnoredUnclassifiedPresent,
    EvidenceCode::LiveProcessInWorktree,
    EvidenceCode::MissingRemote,
    EvidenceCode::MissingFetchRefspec,
    EvidenceCode::InaccessiblePath,
    EvidenceCode::GitCommandFailed,
    EvidenceCode::ProcessInspectionUnavailable,
];

/// All `FailureContext` variants in canonical order.
pub const ALL_FAILURE_CONTEXTS: [FailureContext; 13] = [
    FailureContext::CommonDirCheck,
    FailureContext::RemoteListCheck,
    FailureContext::FetchRefspecCheck,
    FailureContext::StashCheck,
    FailureContext::WorktreeListCheck,
    FailureContext::BranchListCheck,
    FailureContext::BranchCommitCheck,
    FailureContext::StatusSkippedRepoFilter,
    FailureContext::StatusCheck,
    FailureContext::DetachedCommitCheck,
    FailureContext::BaseComparison,
    FailureContext::TipTimestampCheck,
    FailureContext::WorktreeRecordCheck,
];

/// Canonical plain-English base phrase for every `EvidenceCode`.
/// Tests hold this table to `evidence_base_phrase`.
pub const EVIDENCE_PHRASES: &[(&str, &str)] = &[
    ("dirty_worktree", "uncommitted changes"),
    (
        "detached_tip_outside_cached_refs",
        "detached commits not on any remote",
    ),
    (
        "detached_head_clean_on_cached_ref",
        "detached HEAD on a remote commit",
    ),
    ("branch_outside_cached_refs", "commits not on any remote"),
    ("branch_missing_upstream", "no upstream set"),
    ("unborn_branch", "no commits yet (unborn branch)"),
    (
        "stale_worktree_registration",
        "worktree folder missing (stale registration)",
    ),
    ("shared_stash_present", "stash present"),
    (
        "ignored_possible_local_config",
        "ignored file looks like local config",
    ),
    (
        "ignored_unclassified_present",
        "ignored files or folders present",
    ),
    ("live_process_in_worktree", "running process in worktree"),
    ("missing_remote", "no remote configured"),
    ("missing_fetch_refspec", "no fetch refspec configured"),
    (
        "inaccessible_path",
        "could not read directory or file (permission or I/O error)",
    ),
    ("git_command_failed", "git check failed"),
    (
        "process_inspection_unavailable",
        "process check unavailable",
    ),
];

/// Canonical plain-English base phrase for every `FailureContext` of `git_command_failed`.
/// Tests hold this table to `failure_context_base_phrase`.
pub const FAILURE_CONTEXT_PHRASES: &[(&str, &str)] = &[
    ("common_dir_check", "could not resolve git directory"),
    ("remote_list_check", "could not list remotes"),
    ("fetch_refspec_check", "could not read fetch refspec"),
    ("stash_check", "could not read stashes"),
    ("worktree_list_check", "could not list worktrees"),
    ("branch_list_check", "could not list branches"),
    (
        "branch_commit_check",
        "could not check branch commits against remotes",
    ),
    (
        "status_skipped_repo_filter",
        "files not checked (Git filter configured)",
    ),
    ("status_check", "git status failed"),
    (
        "detached_commit_check",
        "could not check detached commits against remotes",
    ),
    ("base_comparison", "could not compare against base ref"),
    ("tip_timestamp_check", "could not read commit timestamp"),
    (
        "worktree_record_check",
        "could not read worktree record; commit could not be read",
    ),
];

/// Compiler-checked plain base phrase for any `EvidenceCode`.
pub fn evidence_base_phrase(code: EvidenceCode) -> &'static str {
    match code {
        EvidenceCode::DirtyWorktree => "uncommitted changes",
        EvidenceCode::DetachedTipOutsideCachedRefs => "detached commits not on any remote",
        EvidenceCode::DetachedHeadCleanOnCachedRef => "detached HEAD on a remote commit",
        EvidenceCode::BranchOutsideCachedRefs => "commits not on any remote",
        EvidenceCode::BranchMissingUpstream => "no upstream set",
        EvidenceCode::UnbornBranch => "no commits yet (unborn branch)",
        EvidenceCode::StaleWorktreeRegistration => "worktree folder missing (stale registration)",
        EvidenceCode::SharedStashPresent => "stash present",
        EvidenceCode::IgnoredPossibleLocalConfig => "ignored file looks like local config",
        EvidenceCode::IgnoredUnclassifiedPresent => "ignored files or folders present",
        EvidenceCode::LiveProcessInWorktree => "running process in worktree",
        EvidenceCode::MissingRemote => "no remote configured",
        EvidenceCode::MissingFetchRefspec => "no fetch refspec configured",
        EvidenceCode::InaccessiblePath => {
            "could not read directory or file (permission or I/O error)"
        }
        EvidenceCode::GitCommandFailed => "git check failed",
        EvidenceCode::ProcessInspectionUnavailable => "process check unavailable",
    }
}

/// Compiler-checked plain base phrase for any `FailureContext`.
pub fn failure_context_base_phrase(ctx: FailureContext) -> &'static str {
    match ctx {
        FailureContext::CommonDirCheck => "could not resolve git directory",
        FailureContext::RemoteListCheck => "could not list remotes",
        FailureContext::FetchRefspecCheck => "could not read fetch refspec",
        FailureContext::StashCheck => "could not read stashes",
        FailureContext::WorktreeListCheck => "could not list worktrees",
        FailureContext::BranchListCheck => "could not list branches",
        FailureContext::BranchCommitCheck => "could not check branch commits against remotes",
        FailureContext::StatusSkippedRepoFilter => "files not checked (Git filter configured)",
        FailureContext::StatusCheck => "git status failed",
        FailureContext::DetachedCommitCheck => "could not check detached commits against remotes",
        FailureContext::BaseComparison => "could not compare against base ref",
        FailureContext::TipTimestampCheck => "could not read commit timestamp",
        FailureContext::WorktreeRecordCheck => {
            "could not read worktree record; commit could not be read"
        }
    }
}

struct PathDisplayContext {
    roots: Vec<PathBuf>,
    home_dirs: Vec<PathBuf>,
}

impl PathDisplayContext {
    fn from_report(report: &Report) -> Self {
        if report.redacted {
            return Self {
                roots: Vec::new(),
                home_dirs: Vec::new(),
            };
        }
        let roots: Vec<PathBuf> = report
            .scan_scope
            .roots
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(PathBuf::from)
            .collect();
        let mut home_dirs: Vec<PathBuf> = Vec::new();
        if let Some(home_os) = std::env::var_os("HOME")
            && !home_os.is_empty()
        {
            let home = PathBuf::from(home_os);
            if home.is_absolute() {
                if let Ok(canon) = std::fs::canonicalize(&home)
                    && canon != home
                {
                    home_dirs.push(canon);
                }
                home_dirs.push(home);
            }
        }
        Self { roots, home_dirs }
    }

    fn format_path(&self, raw: &str, outside_scan_root: bool) -> String {
        format_display_path(raw, outside_scan_root, &self.roots, &self.home_dirs)
    }
}

fn format_display_path(
    raw: &str,
    outside_scan_root: bool,
    roots: &[PathBuf],
    home_dirs: &[PathBuf],
) -> String {
    let raw_path = Path::new(raw);
    if !outside_scan_root && !roots.is_empty() {
        let mut best: Option<(usize, usize, usize, &Path)> = None;
        for (idx, root) in roots.iter().enumerate() {
            if let Ok(rel) = raw_path.strip_prefix(root) {
                let comp_len = root.components().count();
                let byte_len = root.as_os_str().len();
                let replace = match best {
                    None => true,
                    Some((best_comp, best_bytes, _, _)) => {
                        (comp_len, byte_len) > (best_comp, best_bytes)
                    }
                };
                if replace {
                    best = Some((comp_len, byte_len, idx, rel));
                }
            }
        }
        if let Some((_, _, idx, rel)) = best {
            let rel_str = rel.to_string_lossy();
            let formatted = if roots.len() == 1 {
                if rel_str.is_empty() {
                    ".".to_owned()
                } else {
                    rel_str.into_owned()
                }
            } else if rel_str.is_empty() {
                format!("[{}]", idx + 1)
            } else {
                format!("[{}]/{rel_str}", idx + 1)
            };
            return sanitize_table_cell(&formatted);
        }
    }

    // Outside every scan root (or no roots available): keep absolute path,
    // abbreviating the user's home directory to `~` in human output only.
    let mut best_home: Option<(usize, usize, &Path)> = None;
    for home in home_dirs {
        if let Ok(rel) = raw_path.strip_prefix(home) {
            let comp_len = home.components().count();
            let byte_len = home.as_os_str().len();
            let replace = match best_home {
                None => true,
                Some((best_comp, best_bytes, _)) => (comp_len, byte_len) > (best_comp, best_bytes),
            };
            if replace {
                best_home = Some((comp_len, byte_len, rel));
            }
        }
    }
    if let Some((_, _, rel)) = best_home {
        let rel_str = rel.to_string_lossy();
        let formatted = if rel_str.is_empty() {
            "~".to_owned()
        } else {
            format!("~/{rel_str}")
        };
        return sanitize_table_cell(&formatted);
    }

    sanitize_table_cell(raw)
}

pub fn color_badge(status: Severity, use_color: bool) -> String {
    let label = format!("[{}]", status.as_str().to_uppercase());
    if !use_color {
        return label;
    }
    match status {
        Severity::Unknown => format!("\x1b[35m{label}\x1b[0m"),
        Severity::Review => format!("\x1b[33m{label}\x1b[0m"),
        Severity::Ok => format!("\x1b[32m{label}\x1b[0m"),
    }
}

pub fn format_bytes(b: u64) -> String {
    const UNIT: u64 = 1024;
    if b < UNIT {
        return format!("{b} B");
    }
    let units = ['K', 'M', 'G', 'T', 'P', 'E'];
    let mut div = UNIT;
    let mut exp = 0;
    let mut n = b / UNIT;
    while n >= UNIT && exp + 1 < units.len() {
        div *= UNIT;
        exp += 1;
        n /= UNIT;
    }
    format!("{:.1} {}iB", b as f64 / div as f64, units[exp])
}

fn plural(n: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if n == 1 { singular } else { plural }
}

/// Age of a commit, as `--verbose` words it.
pub fn format_relative_age(committed_unix: i64, now_unix: i64) -> String {
    if committed_unix > now_unix {
        return "in the future (clock skew?)".to_owned();
    }
    let delta = (i128::from(now_unix) - i128::from(committed_unix)) as u64;
    const MINUTE: u64 = 60;
    const HOUR: u64 = 3_600;
    const DAY: u64 = 86_400;
    const YEAR: u64 = 86_400 * 365;
    let (n, unit) = if delta < MINUTE {
        (delta, "second")
    } else if delta < HOUR {
        (delta / MINUTE, "minute")
    } else if delta < DAY {
        (delta / HOUR, "hour")
    } else if delta < YEAR {
        (delta / DAY, "day")
    } else {
        (delta / YEAR, "year")
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

/// Characters that are never printed as they are.
pub(crate) fn is_unprintable(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn sanitize_table_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if is_unprintable(c) {
            out.push_str(&c.escape_default().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

/// `view` is the output option that prints IDs next to their paths and labels.
fn reconstruct_unredacted_command(report: &Report, view: Option<&'static str>) -> String {
    let mut parts: Vec<&str> = vec!["straytree"];
    // A timeout decides which checks finish, and so what is numbered. `--jobs` does not.
    let timeout = report.timeout_secs.map(|secs| format!("--timeout {secs}"));
    parts.extend(timeout.as_deref());
    if report.collectors.weight != CollectorStatus::NotRequested {
        parts.push("--weight");
    }
    if report.collectors.processes != CollectorStatus::NotRequested {
        parts.push("--processes");
    }
    parts.extend(view);
    if report.base_label.is_some() {
        parts.push("--base <ref>");
    }
    if report.has_config {
        parts.push("--config <file>");
    }
    parts.push("<same paths>");
    parts.join(" ")
}

pub fn render_human_report(report: &Report, verbose: bool, use_color: bool) -> String {
    if verbose {
        render_verbose_human_report(report, use_color)
    } else {
        render_short_human_report(report, use_color)
    }
}

fn format_short_dirty(d: DirtyBreakdown) -> String {
    if d.tracked == 0 && d.untracked > 0 {
        if d.untracked_dirs > 0 {
            return format!(
                "{} untracked {} ({} {})",
                d.untracked,
                plural(d.untracked, "path", "paths"),
                d.untracked_dirs,
                plural(d.untracked_dirs, "dir", "dirs")
            );
        }
        return format!(
            "{} untracked {}",
            d.untracked,
            plural(d.untracked, "file", "files")
        );
    }

    let mut parts = Vec::new();
    let staged_only = d.staged.saturating_sub(d.staged_and_unstaged);
    let unstaged_only = d.unstaged.saturating_sub(d.staged_and_unstaged);
    if staged_only > 0 {
        parts.push(format!("{staged_only} staged"));
    }
    if unstaged_only > 0 {
        parts.push(format!("{unstaged_only} unstaged"));
    }
    if d.staged_and_unstaged > 0 {
        parts.push(format!("{} staged and unstaged", d.staged_and_unstaged));
    }
    if d.conflicts > 0 {
        parts.push(format!(
            "{} merge {}",
            d.conflicts,
            plural(d.conflicts, "conflict", "conflicts")
        ));
    }
    if d.untracked > 0 {
        if d.untracked_dirs > 0 {
            parts.push(format!(
                "{} untracked ({} {})",
                d.untracked,
                d.untracked_dirs,
                plural(d.untracked_dirs, "dir", "dirs")
            ));
        } else {
            parts.push(format!("{} untracked", d.untracked));
        }
    }

    if parts.is_empty() {
        format!("{} changed {}", d.total, plural(d.total, "file", "files"))
    } else {
        format!(
            "{} changed {} ({})",
            d.total,
            plural(d.total, "file", "files"),
            parts.join(", ")
        )
    }
}

fn branch_display_name(br: &BranchMeta, redacted: bool) -> String {
    if !redacted && let Some(label) = br.label.as_deref() {
        return sanitize_table_cell(label);
    }
    br.branch_id.clone()
}

fn format_local_config(f: &Finding, redacted: bool, max_names: usize) -> String {
    if !redacted && !f.local_config_names.is_empty() {
        let sanitized: Vec<String> = f
            .local_config_names
            .iter()
            .map(|name| sanitize_table_cell(name))
            .collect();
        let total = f.count.unwrap_or(sanitized.len());
        if sanitized.len() == 1 && total == 1 {
            return format!("looks like local config: {} (ignored file)", sanitized[0]);
        }
        let shown: Vec<&str> = sanitized
            .iter()
            .take(max_names)
            .map(String::as_str)
            .collect();
        let extra = sanitized.len().saturating_sub(shown.len());
        let names_str = if extra > 0 {
            format!("{}, +{extra} more", shown.join(", "))
        } else {
            shown.join(", ")
        };
        return format!(
            "looks like local config: {names_str} ({total} ignored {})",
            plural(total, "file", "files")
        );
    }
    match f.count {
        Some(1) => "1 ignored file looks like local config".to_owned(),
        Some(n) => format!("{n} ignored files look like local config"),
        None => evidence_base_phrase(f.code).to_owned(),
    }
}

/// Format a finding into a short plain-English phrase for the default human report.
pub fn format_finding_plain(
    f: &Finding,
    redacted: bool,
    include_branch: bool,
    repo_wide: bool,
) -> String {
    let branch_suffix = if include_branch {
        f.branch
            .as_ref()
            .map(|b| format!(" ({})", branch_display_name(b, redacted)))
            .unwrap_or_default()
    } else {
        String::new()
    };

    let body = match f.code {
        EvidenceCode::DirtyWorktree => match f.dirty_breakdown {
            Some(d) => format_short_dirty(d),
            None => match f.count {
                Some(n) => format!("{n} changed {}", plural(n, "file", "files")),
                None => evidence_base_phrase(f.code).to_owned(),
            },
        },
        EvidenceCode::DetachedTipOutsideCachedRefs => match f.commit_count {
            Some(n) => format!(
                "{n} {} not on any remote (detached)",
                plural(n, "commit", "commits")
            ),
            None => evidence_base_phrase(f.code).to_owned(),
        },
        EvidenceCode::DetachedHeadCleanOnCachedRef => evidence_base_phrase(f.code).to_owned(),
        EvidenceCode::BranchOutsideCachedRefs => match f.commit_count {
            Some(n) => format!(
                "{n} {} not on any remote{branch_suffix}",
                plural(n, "commit", "commits")
            ),
            None => format!("{}{branch_suffix}", evidence_base_phrase(f.code)),
        },
        EvidenceCode::BranchMissingUpstream => {
            format!("{}{branch_suffix}", evidence_base_phrase(f.code))
        }
        EvidenceCode::UnbornBranch => evidence_base_phrase(f.code).to_owned(),
        EvidenceCode::StaleWorktreeRegistration => evidence_base_phrase(f.code).to_owned(),
        EvidenceCode::SharedStashPresent => match f.count {
            Some(n) => format!("{n} {}", plural(n, "stash", "stashes")),
            None => evidence_base_phrase(f.code).to_owned(),
        },
        EvidenceCode::IgnoredPossibleLocalConfig => format_local_config(f, redacted, 3),
        EvidenceCode::IgnoredUnclassifiedPresent => match f.count {
            Some(n) => format!(
                "{n} ignored {}",
                plural(n, "file or folder", "files or folders")
            ),
            None => evidence_base_phrase(f.code).to_owned(),
        },
        EvidenceCode::LiveProcessInWorktree => match f.count {
            Some(n) => format!(
                "{n} running {} in worktree",
                plural(n, "process", "processes")
            ),
            None => evidence_base_phrase(f.code).to_owned(),
        },
        EvidenceCode::MissingRemote => evidence_base_phrase(f.code).to_owned(),
        EvidenceCode::MissingFetchRefspec => evidence_base_phrase(f.code).to_owned(),
        EvidenceCode::InaccessiblePath => evidence_base_phrase(f.code).to_owned(),
        EvidenceCode::GitCommandFailed => match f.failure_context {
            Some(FailureContext::BranchCommitCheck) if f.ref_unreadable => {
                format!("could not read branch; commits could not be checked{branch_suffix}")
            }
            Some(FailureContext::BranchListCheck) => match &f.packed_refs_issue {
                Some(PackedRefsIssue::Empty { .. }) => {
                    "packed-refs is empty; some branches may be missing from the report".to_owned()
                }
                Some(PackedRefsIssue::DanglingSymlink { .. }) => {
                    "packed-refs is a symlink to a missing target; some branches may be missing from the report"
                        .to_owned()
                }
                None => format!(
                    "{}{branch_suffix}",
                    failure_context_base_phrase(FailureContext::BranchListCheck)
                ),
            },
            Some(ctx) => format!("{}{branch_suffix}", failure_context_base_phrase(ctx)),
            None => format!("{}{branch_suffix}", evidence_base_phrase(f.code)),
        },
        EvidenceCode::ProcessInspectionUnavailable => evidence_base_phrase(f.code).to_owned(),
    };

    if repo_wide {
        format!("repo: {body}")
    } else {
        body
    }
}

const FOLDER_UNCONFIRMED: &str = "folder not confirmed as this worktree; changed files not checked";

fn status_not_run(wt: &WorktreeReport, f: &Finding) -> bool {
    wt.inspection == WorktreeInspection::Unconfirmed
        && f.failure_context == Some(FailureContext::StatusCheck)
}

/// A registration to report as replaced. One whose folder was found elsewhere is reported
/// as moved instead.
fn is_replaced(wt: &WorktreeReport) -> bool {
    wt.replaced.is_some() && wt.moved_to.is_none()
}

/// What a view says about a registration whose folder no longer holds its checkout. The
/// summary says it on the row of whatever is in the folder; `--verbose` on a row of its own,
/// whose head already names a branch or a detached commit. A branch's commits are counted
/// where the branch is listed. `now` is the ID of the checkout in the folder, for a redacted
/// row of its own, which has no path to pair it with. `name` is what the registration's own
/// row is called, for a summary that folds it into the row of a folder at another path.
fn replaced_registration_phrase(
    wt: &WorktreeReport,
    redacted: bool,
    own_row: bool,
    now_id: Option<&str>,
    name: &str,
    shared_target: Option<&str>,
) -> String {
    let unpushed = wt
        .findings
        .iter()
        .find(|f| f.code == EvidenceCode::DetachedTipOutsideCachedRefs)
        .and_then(|f| f.commit_count)
        .map(|n| format!("{n} {} not on any remote", plural(n, "commit", "commits")));
    let branch = match &wt.head {
        WorktreeHead::Branch(br) => Some(branch_display_name(br, redacted)),
        _ => None,
    };
    let shared_note = |target: &str| {
        if wt.detached_commit_deduplicated {
            format!("same Git registration as {target}; commits reported there")
        } else {
            format!("same Git registration as {target}")
        }
    };
    let now = match wt.replaced {
        // Nothing shows that another repository's checkout ever took over: a copied
        // repository lists folders that never held its own.
        Some(Replacement::OtherRepository) => {
            let lead = "this registration points to another repository's checkout";
            if let Some(target) = shared_target {
                let note = shared_note(target);
                return if wt.detached_commit_deduplicated {
                    format!("{lead}; {note} (detached, stale registration)")
                } else if let Some(br) = branch {
                    format!("{lead}; it records branch {br}; {note} (stale registration)")
                } else {
                    format!("{lead}; {note} (stale registration)")
                };
            }
            return match (unpushed, branch) {
                (Some(commits), _) => {
                    format!("{lead}; it records {commits} (detached, stale registration)")
                }
                (None, Some(br)) => {
                    format!("{lead}; it records branch {br} (stale registration)")
                }
                (None, None) => format!("{lead} (stale registration)"),
            };
        }
        Some(Replacement::NotACheckout) => "is no longer a checkout",
        _ if wt.linked => "now links to a different checkout",
        _ => "now holds a different checkout",
    };
    if own_row {
        let id = now_id.map(|id| format!(" ({id})")).unwrap_or_default();
        if let Some(target) = shared_target
            && wt.detached_commit_deduplicated
        {
            return format!(
                "the folder {now}{id}; this registration shares its Git registration with {target} (commits reported there)"
            );
        }
        let holds = match unpushed {
            Some(commits) => format!("still records {commits}"),
            None => "is still recorded".to_owned(),
        };
        let suffix = shared_target
            .map(|target| format!(" ({})", shared_note(target)))
            .unwrap_or_default();
        return format!("the folder {now}{id}; this registration {holds}{suffix}");
    }
    let records = if let Some(target) = shared_target
        && wt.detached_commit_deduplicated
    {
        format!("shares its Git registration with {target}; commits reported there (detached)")
    } else {
        let base = match (&unpushed, branch) {
            (Some(commits), _) => format!("still records {commits} (detached)"),
            (None, Some(br)) => format!("still records branch {br}"),
            (None, None) => "is still recorded".to_owned(),
        };
        match shared_target {
            Some(target) => format!("{base} ({})", shared_note(target)),
            None => base,
        }
    };
    if wt.replaced == Some(Replacement::NotACheckout) {
        format!("this folder is no longer a checkout; its registration {records}")
    } else if wt.linked && wt.replaced_by.is_some() {
        format!("old registration for {name}, which now leads here, {records}")
    } else {
        format!("old registration for this folder {records}")
    }
}

/// Whether commits in this store were counted against cached remote-tracking refs.
fn remote_compared(st: &StoreReport) -> bool {
    let no_comparison = st.findings.iter().any(|f| {
        matches!(
            f.code,
            EvidenceCode::MissingRemote | EvidenceCode::MissingFetchRefspec
        ) || matches!(
            f.failure_context,
            Some(FailureContext::RemoteListCheck | FailureContext::FetchRefspecCheck)
        )
    });
    let counted = |c: OutsideCachedCount| matches!(c, OutsideCachedCount::Count(_));
    !no_comparison
        && (st.branches.iter().any(|b| counted(b.outside_cached))
            || st.worktrees.iter().any(|w| counted(w.outside_cached)))
}

/// One phrase for a branch without an upstream, including what is known about its commits.
fn format_short_missing_upstream(
    st: &StoreReport,
    br: &BranchMeta,
    redacted: bool,
    include_branch: bool,
) -> String {
    let count = st
        .branches
        .iter()
        .find(|b| b.meta.branch_id == br.branch_id)
        .map(|b| b.outside_cached);
    let body = match count {
        Some(OutsideCachedCount::Count(n)) if n > 0 => format!(
            "{n} {} not on any remote, no upstream set",
            plural(n, "commit", "commits")
        ),
        // Zero means nothing if there was no usable remote to compare with.
        Some(OutsideCachedCount::Count(0)) if remote_compared(st) => {
            "no upstream set, no unpushed commits".to_owned()
        }
        _ => "no upstream set, unpushed commits unknown".to_owned(),
    };
    if include_branch {
        format!("{body} ({})", branch_display_name(br, redacted))
    } else {
        body
    }
}

/// Whether anything reported for this store was compared with cached remote refs.
/// Without such refs, what it says about remotes is simply true.
fn used_cached_refs(st: &StoreReport) -> bool {
    let counted = |c: OutsideCachedCount| matches!(c, OutsideCachedCount::Count(_));
    let compared = |b: BaseComparison| matches!(b, BaseComparison::Compared(_));
    st.may_have_cached_remote_refs
        && (st
            .branches
            .iter()
            .any(|b| counted(b.outside_cached) || compared(b.vs_base))
            || st
                .worktrees
                .iter()
                .any(|w| counted(w.outside_cached) || compared(w.vs_base)))
}

/// The footer explains these rows once.
const SUBMODULE_FILES_SKIPPED: &str = "submodule files not checked (possible Git filter)";

/// Up to `limit` processes by name, PID and ports.
fn format_processes(procs: &[ProcessInfo], proc_status: CollectorStatus, limit: usize) -> String {
    let mut parts = Vec::new();
    for proc in procs.iter().take(limit) {
        let cmd = if proc.command.is_empty() {
            "process".to_owned()
        } else {
            sanitize_table_cell(&proc.command)
        };
        if !proc.ports.is_empty() {
            let ports = proc
                .ports
                .iter()
                .map(|p| format!(":{p}"))
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("{cmd} pid {} {ports}", proc.pid));
        } else if proc_status == CollectorStatus::Incomplete {
            parts.push(format!("{cmd} pid {} (ports unknown)", proc.pid));
        } else {
            parts.push(format!("{cmd} pid {}", proc.pid));
        }
    }
    let extra = procs.len().saturating_sub(limit);
    if extra > 0 {
        parts.push(format!("+{extra} more"));
    }
    parts.join(", ")
}

fn format_short_heading(title: &str, count: usize, status: Severity, use_color: bool) -> String {
    let text = format!("{title} ({count})");
    if !use_color {
        return text;
    }
    match status {
        Severity::Review => format!("\x1b[33m{text}\x1b[0m"),
        Severity::Unknown => format!("\x1b[35m{text}\x1b[0m"),
        Severity::Ok => format!("\x1b[32m{text}\x1b[0m"),
    }
}

fn short_store_name(st: &StoreReport, path_ctx: &PathDisplayContext, redacted: bool) -> String {
    if redacted {
        return st.store_id.clone();
    }
    if let Some(ref main_path) = st.main_worktree_path {
        let s = main_path.to_string_lossy();
        let outside = !path_ctx.roots.iter().any(|r| main_path.starts_with(r));
        return path_ctx.format_path(&s, outside);
    }
    if let Some(ref p) = st.path {
        let formatted = path_ctx.format_path(p, false);
        if let Some(stripped) = formatted.strip_suffix("/.git") {
            return if stripped.is_empty() {
                ".".to_owned()
            } else {
                stripped.to_owned()
            };
        }
        return formatted;
    }
    st.store_id.clone()
}

fn short_worktree_name(
    st: &StoreReport,
    wt: &WorktreeReport,
    path_ctx: &PathDisplayContext,
    redacted: bool,
) -> String {
    if redacted {
        return format!("{}/{}", st.store_id, wt.worktree_id);
    }
    match wt.path.as_deref() {
        Some(p) => path_ctx.format_path(p, wt.outside_scan_root),
        None => format!("{}/{}", st.store_id, wt.worktree_id),
    }
}

fn store_anchor_worktree_index(st: &StoreReport) -> Option<usize> {
    // Repository-wide commands run here, so never in a folder that is missing or unconfirmed.
    if let Some(ref main_path) = st.main_worktree_path
        && let Some(idx) = st.worktrees.iter().position(|w| {
            w.folder_confirmed() && w.canon_path.as_ref().is_some_and(|cp| cp == main_path)
        })
    {
        return Some(idx);
    }
    if let Some(idx) = st.worktrees.iter().position(|w| w.bare) {
        return Some(idx);
    }
    if let Some(idx) = st.worktrees.iter().position(|w| w.folder_confirmed()) {
        return Some(idx);
    }
    st.worktrees.iter().position(|w| {
        matches!(
            w.inspection,
            WorktreeInspection::SkippedNoCheckout | WorktreeInspection::SkippedUnreadableCheckout
        ) || (st.needs_worktree_override && w.inspection == WorktreeInspection::Unconfirmed)
    })
}

fn render_aligned_rows(out: &mut String, rows: &[(String, String)]) {
    let pad_width = rows
        .iter()
        .map(|(label, _)| label.chars().count())
        .filter(|&w| w <= 42)
        .max()
        .unwrap_or(0);
    for (label, detail) in rows {
        if detail.is_empty() {
            let _ = writeln!(out, "  {label}");
        } else {
            let len = label.chars().count();
            let gap = if len <= pad_width {
                (pad_width - len) + 3
            } else {
                3
            };
            let _ = write!(out, "  {label}");
            for _ in 0..gap {
                out.push(' ');
            }
            let _ = writeln!(out, "{detail}");
        }
    }
}

fn render_wrapped_names(out: &mut String, names: &[String]) {
    const MAX_LINE: usize = 78;
    let mut line = String::from("  ");
    for (i, name) in names.iter().enumerate() {
        let sep = if i == 0 { "" } else { ", " };
        if i > 0 && line.chars().count() + sep.len() + name.chars().count() > MAX_LINE {
            let _ = writeln!(out, "{line},");
            line = format!("  {name}");
        } else {
            line.push_str(sep);
            line.push_str(name);
        }
    }
    if !line.trim().is_empty() {
        let _ = writeln!(out, "{line}");
    }
}

fn format_short_vs_base(
    cmp: BaseComparison,
    base_label: Option<&str>,
    redacted: bool,
) -> Option<String> {
    match cmp {
        BaseComparison::Compared(BaseAheadBehind { ahead, behind }) => {
            let target = if redacted {
                "base".to_owned()
            } else {
                sanitize_table_cell(base_label.unwrap_or("base"))
            };
            Some(format!("{ahead} ahead / {behind} behind {target}"))
        }
        BaseComparison::NotRequested
        | BaseComparison::NotApplicable
        | BaseComparison::BaseNotPresent
        | BaseComparison::Failed => None,
    }
}

/// A read-only look at the evidence behind a phrase, printed only by `--verbose`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Inspect {
    Status,
    Ignored,
    /// Commits reachable from this revision but from no cached remote ref.
    Unpushed(String),
    DetachedCommits,
    Stashes,
    Branches,
    Remotes,
    Refspecs,
    Worktrees,
    Processes(Vec<u32>),
}

/// One thing the report says about a row, worded for both human views.
struct Fact {
    severity: Severity,
    /// The default summary's words.
    short: String,
    /// The `--verbose` words: the same, without what its columns already show.
    full: String,
    inspect: Option<Inspect>,
    /// Said about an old registration folded into this row, not about the checkout in it.
    /// Both views read it after what describes the checkout.
    from_old: bool,
}

impl Fact {
    fn new(severity: Severity, phrase: impl Into<String>, inspect: Option<Inspect>) -> Self {
        let phrase = phrase.into();
        Self {
            severity,
            short: phrase.clone(),
            full: phrase,
            inspect,
            from_old: false,
        }
    }
}

/// A checkout, a branch that is not checked out, or a repository with no checkout.
struct Row<'a> {
    label: String,
    worktree: Option<&'a WorktreeReport>,
    branch: Option<&'a BranchOverview>,
    facts: Vec<Fact>,
    /// What the row is: bare, outside the scan root, detached.
    tags: Vec<String>,
    /// Cache size and base comparison, when they were asked for.
    collected: Vec<String>,
}

impl<'a> Row<'a> {
    fn new(label: String) -> Self {
        Self {
            label,
            worktree: None,
            branch: None,
            facts: Vec::new(),
            tags: Vec::new(),
            collected: Vec::new(),
        }
    }

    fn phrases(&self, severity: Severity) -> Vec<String> {
        self.facts
            .iter()
            .filter(|f| f.severity == severity)
            .map(|f| f.short.clone())
            .collect()
    }

    /// The phrases about the checkout, then the ones carried from an old registration.
    fn split_phrases(&self, severity: Severity) -> (Vec<String>, Vec<String>) {
        let (old, own): (Vec<&Fact>, Vec<&Fact>) = self
            .facts
            .iter()
            .filter(|f| f.severity == severity)
            .partition(|f| f.from_old);
        let words = |facts: Vec<&Fact>| facts.iter().map(|f| f.short.clone()).collect();
        (words(own), words(old))
    }
}

struct Repo<'a> {
    store: &'a StoreReport,
    name: String,
    anchor: Option<usize>,
    /// In the report's order. A moved folder's old entry is left out.
    worktrees: Vec<Row<'a>>,
    /// Repository-wide facts when there is no checkout to show them on.
    repo_wide: Row<'a>,
    /// Branches that no listed checkout accounts for, including ones with nothing to say.
    branches: Vec<Row<'a>>,
}

/// Everything both human views say, so that they cannot say different things.
struct Overview<'a> {
    repos: Vec<Repo<'a>>,
    scan: Vec<Fact>,
    has_skipped_files: bool,
    has_unpushed_finding: bool,
}

/// The rows of the default summary's three groups.
#[derive(Default)]
struct Groups {
    needs_look: Vec<(String, String)>,
    couldnt_check: Vec<(String, String)>,
    nothing_found: Vec<(String, String)>,
    nothing_found_has_collector_facts: bool,
    /// Every checkout is counted once, under the first heading that lists it.
    worktrees_need_look: usize,
    worktrees_unchecked: usize,
    worktrees_nothing_found: usize,
    /// Registrations shown with another row, not as worktrees of their own.
    old_registrations: usize,
    /// Rows under the headings that are a branch, a repository or the scan itself.
    other_rows: usize,
    /// Worktrees listed under both of the first two headings.
    listed_twice: usize,
}

/// A branch label is only usable in a command if it is the branch's real name. Git forbids
/// `\` and `..` in names, so either one means the label was escaped or cut short.
fn branch_rev(br: &BranchMeta) -> Option<String> {
    br.label
        .as_deref()
        .filter(|name| !name.contains('\\') && !name.ends_with("..."))
        .map(|name| format!("refs/heads/{name}"))
}

fn format_worktree_record_phrase(
    st: &StoreReport,
    record_path: &str,
    path_ctx: &PathDisplayContext,
    repo_wide: bool,
) -> String {
    let raw = Path::new(record_path);
    let outside = !path_ctx.roots.iter().any(|r| raw.starts_with(r));
    let shown = path_ctx.format_path(record_path, outside);
    let is_worktrees_dir = st
        .path
        .as_deref()
        .is_some_and(|store_path| raw == Path::new(store_path).join("worktrees"));
    let body = if is_worktrees_dir {
        format!("could not read worktree records at {shown}; commits could not be read")
    } else {
        format!("could not read worktree record {shown}; commit could not be read")
    };
    if repo_wide {
        format!("repo: {body}")
    } else {
        body
    }
}

fn format_unreadable_branch_dir_phrase(
    dir_path: &str,
    path_ctx: &PathDisplayContext,
    repo_wide: bool,
) -> String {
    let raw = Path::new(dir_path);
    let outside = !path_ctx.roots.iter().any(|r| raw.starts_with(r));
    let shown = path_ctx.format_path(dir_path, outside);
    let body = format!("could not read branch folder {shown}; branches could not be listed");
    if repo_wide {
        format!("repo: {body}")
    } else {
        body
    }
}

fn format_packed_refs_issue_phrase(
    issue: &PackedRefsIssue,
    path_ctx: &PathDisplayContext,
    repo_wide: bool,
) -> String {
    let format_name = |path: &Option<String>| match path.as_deref() {
        Some(p) => {
            let raw = Path::new(p);
            let outside = !path_ctx.roots.iter().any(|r| raw.starts_with(r));
            path_ctx.format_path(p, outside)
        }
        None => "packed-refs".to_owned(),
    };
    let body = match issue {
        PackedRefsIssue::Empty { path } => format!(
            "{} is empty; some branches may be missing from the report",
            format_name(path)
        ),
        PackedRefsIssue::DanglingSymlink { path } => format!(
            "{} is a symlink to a missing target; some branches may be missing from the report",
            format_name(path)
        ),
    };
    if repo_wide {
        format!("repo: {body}")
    } else {
        body
    }
}

/// Words a finding for both views. `rev` is what a command should list unpushed commits from.
fn finding_fact(
    report: &Report,
    st: &StoreReport,
    f: &Finding,
    rev: Option<String>,
    in_branch_row: bool,
    repo_wide: bool,
    path_ctx: &PathDisplayContext,
) -> Fact {
    let redacted = report.redacted;
    let unpushed = || rev.clone().map(Inspect::Unpushed);
    let (short, mut full) = match (&f.branch, f.code) {
        (Some(br), EvidenceCode::BranchMissingUpstream) => (
            format_short_missing_upstream(st, br, redacted, !in_branch_row),
            format_short_missing_upstream(st, br, redacted, false),
        ),
        (_, EvidenceCode::GitCommandFailed)
            if f.failure_context == Some(FailureContext::WorktreeRecordCheck) && !redacted =>
        {
            let phrase = match f.worktree_record.as_deref() {
                Some(record_path) => {
                    format_worktree_record_phrase(st, record_path, path_ctx, repo_wide)
                }
                None => format_finding_plain(f, redacted, false, repo_wide),
            };
            (phrase.clone(), phrase)
        }
        (_, EvidenceCode::GitCommandFailed)
            if f.failure_context == Some(FailureContext::BranchListCheck) && !redacted =>
        {
            let phrase = if let Some(dir_path) = f.unreadable_branch_dir.as_deref() {
                format_unreadable_branch_dir_phrase(dir_path, path_ctx, repo_wide)
            } else if let Some(issue) = &f.packed_refs_issue {
                format_packed_refs_issue_phrase(issue, path_ctx, repo_wide)
            } else {
                format_finding_plain(f, redacted, false, repo_wide)
            };
            (phrase.clone(), phrase)
        }
        _ => (
            format_finding_plain(f, redacted, !in_branch_row, repo_wide),
            format_finding_plain(f, redacted, false, repo_wide),
        ),
    };
    let inspect = match f.code {
        EvidenceCode::DirtyWorktree => Some(Inspect::Status),
        EvidenceCode::IgnoredPossibleLocalConfig => {
            full = format_local_config(f, redacted, usize::MAX);
            Some(Inspect::Ignored)
        }
        EvidenceCode::DetachedTipOutsideCachedRefs => {
            if let Some(trimmed) = full.strip_suffix(" (detached)") {
                full = trimmed.to_owned();
            }
            Some(Inspect::DetachedCommits)
        }
        EvidenceCode::BranchOutsideCachedRefs => unpushed(),
        EvidenceCode::BranchMissingUpstream => {
            let count = f.branch.as_ref().and_then(|br| {
                st.branches
                    .iter()
                    .find(|b| b.meta.branch_id == br.branch_id)
            });
            match count.map(|b| b.outside_cached) {
                Some(OutsideCachedCount::Count(n)) if n > 0 => unpushed(),
                _ => Some(Inspect::Branches),
            }
        }
        EvidenceCode::UnbornBranch => Some(Inspect::Status),
        EvidenceCode::StaleWorktreeRegistration => Some(Inspect::Worktrees),
        EvidenceCode::SharedStashPresent => {
            let working = st.worktrees.iter().filter(|w| !w.bare && !w.stale);
            if working.count() > 1 {
                full.push_str(", shared by every worktree");
            }
            Some(Inspect::Stashes)
        }
        EvidenceCode::MissingRemote => Some(Inspect::Remotes),
        EvidenceCode::MissingFetchRefspec => {
            full.push_str(" (remote comparison unknown)");
            Some(Inspect::Refspecs)
        }
        EvidenceCode::GitCommandFailed => {
            if matches!(
                f.failure_context,
                Some(FailureContext::RemoteListCheck | FailureContext::FetchRefspecCheck)
            ) {
                full.push_str(" (remote comparison unknown)");
            }
            None
        }
        _ => None,
    };
    Fact {
        severity: f.severity,
        short,
        full,
        inspect,
        from_old: false,
    }
}

fn worktree_row<'a>(
    report: &Report,
    st: &'a StoreReport,
    idx: usize,
    anchor: Option<usize>,
    path_ctx: &PathDisplayContext,
) -> Row<'a> {
    let wt = &st.worktrees[idx];
    let mut row = Row::new(short_worktree_name(st, wt, path_ctx, report.redacted));
    row.worktree = Some(wt);
    let mut has_detached_phrase = false;
    let mut has_inaccessible = false;

    for f in &wt.findings {
        if f.severity == Severity::Ok {
            continue;
        }
        has_detached_phrase |= f.code == EvidenceCode::DetachedTipOutsideCachedRefs;
        has_inaccessible |= f.code == EvidenceCode::InaccessiblePath;
        let mut fact = finding_fact(report, st, f, None, false, false, path_ctx);
        if f.code == EvidenceCode::LiveProcessInWorktree && !wt.live_processes.is_empty() {
            let status = report.collectors.processes;
            fact.short = format_processes(&wt.live_processes, status, 3);
            fact.full = format!(
                "running: {}",
                format_processes(&wt.live_processes, status, usize::MAX)
            );
            fact.inspect = Some(Inspect::Processes(
                wt.live_processes.iter().map(|p| p.pid).collect(),
            ));
        } else if f.failure_context == Some(FailureContext::StatusSkippedRepoFilter)
            // The repository's own filter skips the whole check; a submodule's does not.
            && wt.inspection != WorktreeInspection::SkippedRepoFilter
        {
            fact = Fact::new(f.severity, SUBMODULE_FILES_SKIPPED, None);
        } else if status_not_run(wt, f) {
            fact = Fact::new(f.severity, FOLDER_UNCONFIRMED, None);
        }
        // `HEAD` in this folder may be another checkout's, so name the recorded commit.
        if !wt.folder_confirmed() && fact.inspect == Some(Inspect::DetachedCommits) {
            fact.inspect = wt.recorded_oid.clone().map(Inspect::Unpushed);
        }
        row.facts.push(fact);
    }
    // One phrase says what became of a replaced folder and what its registration holds.
    if is_replaced(wt) {
        let inspect = row
            .facts
            .iter()
            .find_map(|f| match &f.inspect {
                Some(i @ Inspect::Unpushed(_)) => Some(i.clone()),
                _ => None,
            })
            .unwrap_or(Inspect::Worktrees);
        row.facts.retain(|f| f.severity != Severity::Review);
        let now_id = wt
            .replaced_by
            .as_deref()
            .filter(|_| report.redacted)
            .map(|id| format!("{}/{id}", st.store_id));
        let shared_target = wt
            .shares_registration_with
            .as_deref()
            .and_then(|id| st.worktrees.iter().find(|w| w.worktree_id == id))
            .map(|target| short_worktree_name(st, target, path_ctx, report.redacted));
        row.facts.insert(
            0,
            Fact {
                severity: Severity::Review,
                short: replaced_registration_phrase(
                    wt,
                    report.redacted,
                    false,
                    None,
                    &row.label,
                    shared_target.as_deref(),
                ),
                full: replaced_registration_phrase(
                    wt,
                    report.redacted,
                    true,
                    now_id.as_deref(),
                    &row.label,
                    shared_target.as_deref(),
                ),
                inspect: Some(inspect),
                from_old: false,
            },
        );
    }
    if wt.weight_incomplete && !wt.bare && !wt.stale {
        if wt.reclaimable_cache_bytes > 0 {
            row.facts.push(Fact::new(
                Severity::Unknown,
                format!(
                    "{} cache (incomplete)",
                    format_bytes(wt.reclaimable_cache_bytes)
                ),
                None,
            ));
        } else if !has_inaccessible {
            row.facts
                .push(Fact::new(Severity::Unknown, "cache size incomplete", None));
        }
    }

    if wt.bare {
        row.tags.push("bare repo".to_owned());
    }
    if wt.inspection == WorktreeInspection::SkippedNoCheckout {
        row.tags.push("submodule without a checkout".to_owned());
    }
    if wt.outside_scan_root {
        row.tags.push("outside scan root".to_owned());
    }
    if wt.detached && !has_detached_phrase {
        row.tags.push("detached".to_owned());
    }

    if !wt.bare && !wt.stale {
        if report.collectors.weight != CollectorStatus::NotRequested
            && !wt.weight_incomplete
            && wt.reclaimable_cache_bytes > 0
        {
            row.collected.push(format!(
                "{} cache",
                format_bytes(wt.reclaimable_cache_bytes)
            ));
        }
        if report.collectors.base != CollectorStatus::NotRequested {
            if let Some(vs) =
                format_short_vs_base(wt.vs_base, report.base_label.as_deref(), report.redacted)
            {
                row.collected.push(vs);
            } else if anchor == Some(idx) && st.base_status == BaseStoreStatus::NotPresent {
                row.collected.extend(base_not_present(report));
            }
        }
    }
    row
}

fn base_not_present(report: &Report) -> Option<String> {
    if report.redacted {
        Some("caller-supplied base not present".to_owned())
    } else {
        report
            .base_label
            .as_deref()
            .map(|b| format!("base {} not present", sanitize_table_cell(b)))
    }
}

fn repo_overview<'a>(
    report: &Report,
    st: &'a StoreReport,
    path_ctx: &PathDisplayContext,
) -> Repo<'a> {
    let anchor = store_anchor_worktree_index(st);
    let index_of: BTreeMap<&str, usize> = st
        .worktrees
        .iter()
        .enumerate()
        .map(|(i, w)| (w.worktree_id.as_str(), i))
        .collect();
    let name = short_store_name(st, path_ctx, report.redacted);
    let mut worktrees: Vec<Row> = (0..st.worktrees.len())
        .map(|idx| worktree_row(report, st, idx, anchor, path_ctx))
        .collect();
    let mut repo_wide = Row::new(name.clone());

    // Branches that no listed checkout accounts for, in `br-NN` order.
    let mut branches: BTreeMap<&str, Row> = BTreeMap::new();
    let branch_row = |meta: &BranchMeta, overview: Option<&'a BranchOverview>| {
        let mut row = Row::new(branch_display_name(meta, report.redacted));
        row.branch = overview;
        if let Some(b) = overview
            && report.collectors.base != CollectorStatus::NotRequested
        {
            row.collected.extend(format_short_vs_base(
                b.vs_base,
                report.base_label.as_deref(),
                report.redacted,
            ));
        }
        row
    };
    for b in &st.branches {
        let checked_out = b
            .meta
            .worktree_id
            .as_deref()
            .is_some_and(|id| index_of.contains_key(id));
        if !checked_out {
            branches.insert(&b.meta.branch_id, branch_row(&b.meta, Some(b)));
        }
    }

    for f in &st.findings {
        if f.severity == Severity::Ok {
            continue;
        }
        if f.code == EvidenceCode::BranchOutsideCachedRefs {
            // The missing-upstream phrase for this branch already gives the count.
            let id = f.branch.as_ref().map(|b| &b.branch_id);
            if st.findings.iter().any(|other| {
                other.code == EvidenceCode::BranchMissingUpstream
                    && other.branch.as_ref().map(|b| &b.branch_id) == id
            }) {
                continue;
            }
        }
        if let Some(br) = &f.branch {
            if let Some(&idx) = br.worktree_id.as_deref().and_then(|id| index_of.get(id)) {
                let rev = if st.worktrees[idx].folder_confirmed() {
                    Some("HEAD".to_owned())
                } else {
                    branch_rev(br)
                };
                worktrees[idx]
                    .facts
                    .push(finding_fact(report, st, f, rev, false, false, path_ctx));
            } else {
                let overview = st
                    .branches
                    .iter()
                    .find(|b| b.meta.branch_id == br.branch_id);
                branches
                    .entry(&br.branch_id)
                    .or_insert_with(|| branch_row(br, overview))
                    .facts
                    .push(finding_fact(
                        report,
                        st,
                        f,
                        branch_rev(br),
                        true,
                        false,
                        path_ctx,
                    ));
            }
        } else if let Some(idx) = anchor {
            let fact = finding_fact(report, st, f, None, false, true, path_ctx);
            worktrees[idx].facts.push(fact);
        } else {
            let fact = finding_fact(report, st, f, None, false, false, path_ctx);
            repo_wide.facts.push(fact);
        }
    }

    // A branch's findings name one checkout. Any other checkout of it, or one whose branch
    // is unknown, must still not read as having nothing to report.
    let mut branch_commits_shared_on_target = vec![false; st.worktrees.len()];
    for (idx, wt) in st.worktrees.iter().enumerate() {
        if wt.bare || wt.stale || wt.detached {
            continue;
        }
        let shared_owner = match &wt.head {
            WorktreeHead::Branch(meta) => meta
                .worktree_id
                .as_deref()
                .filter(|&id| id != wt.worktree_id),
            _ => None,
        };
        let shared = shared_owner.is_some();
        match wt.outside_cached {
            OutsideCachedCount::Count(n) if shared && n > 0 => {
                if let Some(target_id) = wt.shares_registration_with.as_deref()
                    && shared_owner == Some(target_id)
                    && let Some(&target_idx) = index_of.get(target_id)
                {
                    let target_name = short_worktree_name(
                        st,
                        &st.worktrees[target_idx],
                        path_ctx,
                        report.redacted,
                    );
                    worktrees[idx].facts.push(Fact::new(
                        Severity::Review,
                        format!("same Git registration as {target_name}; commits reported there"),
                        Some(Inspect::Worktrees),
                    ));
                    branch_commits_shared_on_target[idx] = true;
                } else {
                    let rev = if wt.folder_confirmed() {
                        Some("HEAD".to_owned())
                    } else if let WorktreeHead::Branch(meta) = &wt.head {
                        branch_rev(meta)
                    } else {
                        None
                    };
                    worktrees[idx].facts.push(Fact::new(
                        Severity::Review,
                        format!("{n} {} not on any remote", plural(n, "commit", "commits")),
                        rev.map(Inspect::Unpushed),
                    ));
                }
            }
            OutsideCachedCount::Unknown
                if shared || (st.branch_list_failed && anchor != Some(idx)) =>
            {
                worktrees[idx].facts.push(Fact::new(
                    Severity::Unknown,
                    "unpushed commits unknown",
                    None,
                ));
            }
            _ => {}
        }
    }

    // Note entries that share a Git registration with another entry in this store.
    // An entry whose detached commit finding was deduplicated onto the target must not
    // look clean, so it carries a Review fact naming that entry.
    for (idx, wt) in st.worktrees.iter().enumerate() {
        let Some(target_id) = wt.shares_registration_with.as_deref() else {
            continue;
        };
        if is_replaced(wt) || branch_commits_shared_on_target[idx] {
            continue;
        }
        let Some(&target_idx) = index_of.get(target_id) else {
            continue;
        };
        let target_name =
            short_worktree_name(st, &st.worktrees[target_idx], path_ctx, report.redacted);
        if wt.detached_commit_deduplicated {
            worktrees[idx].facts.push(Fact {
                severity: Severity::Review,
                short: format!(
                    "same Git registration as {target_name}; commits reported there (detached)"
                ),
                full: format!("same Git registration as {target_name}; commits reported there"),
                inspect: Some(Inspect::Worktrees),
                from_old: false,
            });
            worktrees[idx].tags.retain(|t| t != "detached");
        } else if wt.stale {
            worktrees[idx].facts.push(Fact::new(
                Severity::Review,
                format!("same Git registration as {target_name}"),
                Some(Inspect::Worktrees),
            ));
        } else {
            worktrees[idx]
                .tags
                .push(format!("same Git registration as {target_name}"));
        }
    }

    // A moved folder is one worktree: show it once, at its new path, and name the old one
    // there.
    let mut moved_away: BTreeSet<usize> = BTreeSet::new();
    for (old, wt) in st.worktrees.iter().enumerate() {
        if let Some(&new) = wt.moved_to.as_deref().and_then(|id| index_of.get(id)) {
            let from = short_worktree_name(st, wt, path_ctx, report.redacted);
            let carried = std::mem::take(&mut worktrees[old].facts);
            worktrees[new].facts.insert(
                0,
                Fact::new(
                    Severity::Review,
                    format!("folder moved here from {from} (old registration)"),
                    Some(Inspect::Worktrees),
                ),
            );
            // Whatever the moved row doesn't already report goes with it.
            let stale = evidence_base_phrase(EvidenceCode::StaleWorktreeRegistration);
            for mut fact in carried {
                let reported = worktrees[new].facts.iter().any(|f| f.full == fact.full);
                if fact.short == stale || reported {
                    continue;
                }
                fact.short = format!("old registration: {}", fact.short);
                fact.full = format!("old registration: {}", fact.full);
                fact.from_old = true;
                worktrees[new].facts.push(fact);
            }
            moved_away.insert(old);
        }
    }
    let worktrees = worktrees
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !moved_away.contains(i))
        .map(|(_, row)| row)
        .collect();

    Repo {
        store: st,
        name,
        anchor,
        worktrees,
        repo_wide,
        branches: branches.into_values().collect(),
    }
}

fn overview<'a>(report: &'a Report, path_ctx: &PathDisplayContext) -> Overview<'a> {
    let repos: Vec<Repo> = report
        .stores
        .iter()
        .map(|st| repo_overview(report, st, path_ctx))
        .collect();

    let mut scan: Vec<Fact> = report
        .unscoped_errors
        .iter()
        .filter(|err| err.severity != Severity::Ok)
        .map(|err| {
            Fact::new(
                err.severity,
                format_finding_plain(err, report.redacted, false, false),
                None,
            )
        })
        .collect();
    let all_findings = || {
        report
            .stores
            .iter()
            .flat_map(|s| {
                s.findings
                    .iter()
                    .chain(s.worktrees.iter().flat_map(|w| &w.findings))
            })
            .chain(&report.unscoped_errors)
    };
    if report.collectors.processes == CollectorStatus::Incomplete
        && !all_findings().any(|f| f.code == EvidenceCode::ProcessInspectionUnavailable)
    {
        scan.push(Fact::new(
            Severity::Unknown,
            "process check incomplete",
            None,
        ));
    }

    let has_skipped_files =
        all_findings().any(|f| f.failure_context == Some(FailureContext::StatusSkippedRepoFilter));
    let has_unpushed_finding = report.stores.iter().any(|st| {
        st.may_have_cached_remote_refs
            && st
                .findings
                .iter()
                .chain(st.worktrees.iter().flat_map(|w| &w.findings))
                .any(|f| {
                    matches!(
                        f.code,
                        EvidenceCode::BranchOutsideCachedRefs
                            | EvidenceCode::DetachedTipOutsideCachedRefs
                    )
                })
    });

    Overview {
        repos,
        scan,
        has_skipped_files,
        has_unpushed_finding,
    }
}

/// The row that a replaced registration's row is folded into, where one holds its folder.
/// Such a registration is counted, and labelled, as an old one.
fn folded_into(rows: &[Row], row: &Row) -> Option<usize> {
    let now = row
        .worktree
        .filter(|wt| is_replaced(wt))?
        .replaced_by
        .as_deref()?;
    rows.iter()
        .position(|r| r.worktree.is_some_and(|wt| wt.worktree_id == now))
}

fn group_rows(overview: &Overview) -> Groups {
    let mut groups = Groups::default();
    for repo in &overview.repos {
        // A moved folder's old entry has no row left at all.
        groups.old_registrations += repo.store.worktrees.len() - repo.worktrees.len();
        let replaced_into = |row: &Row| folded_into(&repo.worktrees, row);
        for (idx, row) in repo.worktrees.iter().enumerate() {
            if replaced_into(row).is_some() {
                groups.old_registrations += 1;
                continue;
            }
            let (mut review, mut old_review) = row.split_phrases(Severity::Review);
            let (mut unknown, mut old_unknown) = row.split_phrases(Severity::Unknown);
            let mut tags = row.tags.clone();
            // The phrase already says `detached` where it reports commits.
            let says_detached = |f: &Fact| f.short.contains("(detached");
            if row.facts.iter().any(|f| f.from_old && says_detached(f)) {
                tags.retain(|t| t != "detached");
            }
            let replaced = repo
                .worktrees
                .iter()
                .filter(|old| replaced_into(old) == Some(idx));
            let own = row.worktree.is_some_and(is_replaced).then_some(row);
            if own.is_some() {
                for phrase in &mut unknown {
                    *phrase = format!("stale registration: {phrase}");
                }
            }
            for old in replaced {
                old_review.extend(old.phrases(Severity::Review));
                old_unknown.extend(
                    old.phrases(Severity::Unknown)
                        .into_iter()
                        .map(|phrase| format!("old registration: {phrase}")),
                );
                if old.facts.iter().any(says_detached) {
                    tags.retain(|t| t != "detached");
                }
            }
            let extras: Vec<String> = tags.iter().chain(&row.collected).cloned().collect();
            if review.is_empty()
                && unknown.is_empty()
                && old_review.is_empty()
                && old_unknown.is_empty()
            {
                groups.nothing_found_has_collector_facts |= !row.collected.is_empty();
                groups.worktrees_nothing_found += 1;
                groups
                    .nothing_found
                    .push((row.label.clone(), extras.join(" · ")));
                continue;
            }
            // Tags and the base comparison describe the checkout that is there now, so they
            // come before anything said about an old registration.
            if review.is_empty() && old_review.is_empty() {
                groups.worktrees_unchecked += 1;
                unknown.extend(extras);
                unknown.extend(old_unknown);
            } else {
                unknown.extend(old_unknown);
                groups.worktrees_need_look += 1;
                groups.listed_twice += usize::from(!unknown.is_empty());
                review.extend(extras);
                review.extend(old_review);
                groups
                    .needs_look
                    .push((row.label.clone(), review.join(" · ")));
            }
            if !unknown.is_empty() {
                groups
                    .couldnt_check
                    .push((row.label.clone(), unknown.join(" · ")));
            }
        }

        // Rows without a checkout appear only when they have something to report.
        let branch_rows = repo.branches.iter().map(|row| {
            let label = format!("{} · branch {}", repo.name, row.label);
            (label, row, row.collected.as_slice())
        });
        let repo_row = std::iter::once((repo.name.clone(), &repo.repo_wide, [].as_slice()));
        for (label, row, extras) in repo_row.chain(branch_rows) {
            for (severity, group) in [
                (Severity::Review, &mut groups.needs_look),
                (Severity::Unknown, &mut groups.couldnt_check),
            ] {
                let mut parts = row.phrases(severity);
                if !parts.is_empty() {
                    parts.extend(extras.iter().cloned());
                    groups.other_rows += 1;
                    group.push((label.clone(), parts.join(" · ")));
                }
            }
        }
    }
    for fact in &overview.scan {
        let group = match fact.severity {
            Severity::Review => &mut groups.needs_look,
            Severity::Unknown => &mut groups.couldnt_check,
            Severity::Ok => continue,
        };
        groups.other_rows += 1;
        group.push(("scan root".to_owned(), fact.short.clone()));
    }
    groups
}

fn write_header(out: &mut String, report: &Report, groups: &Groups, path_ctx: &PathDisplayContext) {
    let repos = report.summary.stores_scanned;
    let worktrees =
        groups.worktrees_need_look + groups.worktrees_unchecked + groups.worktrees_nothing_found;
    let mut counts = format!(
        "{repos} {}, {worktrees} {}",
        plural(repos, "repo", "repos"),
        plural(worktrees, "worktree", "worktrees")
    );
    if groups.old_registrations > 0 {
        let n = groups.old_registrations;
        let _ = write!(
            counts,
            ", {n} old {}",
            plural(n, "registration", "registrations")
        );
    }

    if !report.redacted && path_ctx.roots.len() == 1 {
        let root_str = path_ctx.roots[0].to_string_lossy();
        let root_display = format_display_path(&root_str, true, &[], &path_ctx.home_dirs);
        let _ = writeln!(out, "Straytree · {root_display} · {counts}");
    } else {
        let _ = writeln!(out, "Straytree · {counts}");
        if !report.redacted && path_ctx.roots.len() > 1 {
            for (idx, root) in path_ctx.roots.iter().enumerate() {
                let root_str = root.to_string_lossy();
                let root_display = format_display_path(&root_str, true, &[], &path_ctx.home_dirs);
                let _ = writeln!(out, "Root [{}]: {root_display}", idx + 1);
            }
        }
    }

    if let Some(ref base_label) = report.base_label {
        if report.redacted {
            let _ = writeln!(out, "Base: caller-supplied ref (cached refs only)");
        } else {
            let _ = writeln!(
                out,
                "Base: {} (cached refs only)",
                sanitize_table_cell(base_label)
            );
        }
    }
}

/// The caveats and totals that end both human views.
fn write_footer(
    out: &mut String,
    report: &Report,
    overview: &Overview,
    groups: &Groups,
    verbose: bool,
) {
    let printed_git = out.lines().any(|l| l.trim_start().starts_with("git -C "));
    let _ = writeln!(out);
    if let Some(ref git) = report.unsupported_git_version {
        let _ = writeln!(
            out,
            "Git {} is installed; Straytree needs Git {} or newer. Upgrade Git and run the scan again.",
            git.installed, git.minimum_required
        );
    }
    if printed_git {
        let _ = writeln!(
            out,
            "Commands follow each repository's own Git settings, which can start other programs. Run them only in repositories you trust."
        );
    }
    if report.stores.iter().any(used_cached_refs) {
        let squash = if overview.has_unpushed_finding {
            ", and unpushed commits may already be squash-merged or rebased"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "Compared with your last fetch only. Nothing was fetched{squash}."
        );
    }
    if report.collectors.weight != CollectorStatus::NotRequested {
        let _ = writeln!(
            out,
            "Cache sizes cover known build/dependency folders; actual disk savings may vary."
        );
    }
    if report.collectors.processes != CollectorStatus::NotRequested {
        let _ = writeln!(
            out,
            "Process matches show working directory only, not which agent or task owns them."
        );
    }
    if overview.has_skipped_files {
        let _ = writeln!(
            out,
            "Git filters are programs, so Straytree doesn't run them. If you trust a skipped repository and its submodules, run git status there."
        );
    }
    if verbose {
        if report.base_label.is_some() {
            let _ = writeln!(
                out,
                "Commits shown as ahead of the base may already be squash-merged or rebased."
            );
        }
        let _ = writeln!(
            out,
            "Last commit is the tip's committer date, not a sign of activity."
        );
        let _ = writeln!(
            out,
            "Nothing found does not mean a worktree is unused or its work is backed up."
        );
    }
    if report.redacted && !report.stores.is_empty() {
        let _ = writeln!(
            out,
            "IDs (store-NN, wt-NN, br-NN) are positional for this scan and renumber if repos change. Map locally: {}",
            reconstruct_unredacted_command(report, Some("--json"))
        );
    }
    let _ = writeln!(
        out,
        "Straytree can't tell whether an agent or person is still using a worktree."
    );
    // The totals count worktrees. Say what that leaves out, so that they cannot read as all.
    if groups.other_rows > 0 {
        let n = groups.other_rows;
        let _ = writeln!(
            out,
            "Not in the totals below, which count worktrees: {n} {} for a branch, repository or scan.",
            plural(n, "entry", "entries")
        );
    }
    if groups.listed_twice > 0 {
        let n = groups.listed_twice;
        let _ = writeln!(
            out,
            "{n} {} counted as needing a look also couldn't be fully checked.",
            plural(n, "worktree", "worktrees")
        );
    }
    let _ = writeln!(
        out,
        "{} {} · {} couldn't check · {} nothing found (exit {})",
        groups.worktrees_need_look,
        plural(groups.worktrees_need_look, "needs a look", "need a look"),
        groups.worktrees_unchecked,
        groups.worktrees_nothing_found,
        report.exit_code
    );
}

fn render_short_human_report(report: &Report, use_color: bool) -> String {
    let path_ctx = PathDisplayContext::from_report(report);
    let overview = overview(report, &path_ctx);
    let groups = group_rows(&overview);
    let Groups {
        needs_look,
        couldnt_check,
        nothing_found,
        nothing_found_has_collector_facts,
        ..
    } = &groups;
    let mut out = String::new();
    write_header(&mut out, report, &groups, &path_ctx);

    // Render non-empty groups in strict order: Needs a look -> Couldn't check -> Nothing found
    if !needs_look.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            format_short_heading(
                "Needs a look",
                needs_look.len(),
                Severity::Review,
                use_color
            )
        );
        render_aligned_rows(&mut out, needs_look);
    }

    if !couldnt_check.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            format_short_heading(
                "Couldn't check",
                couldnt_check.len(),
                Severity::Unknown,
                use_color
            )
        );
        render_aligned_rows(&mut out, couldnt_check);
    }

    let all_nothing_found = needs_look.is_empty() && couldnt_check.is_empty();
    if !nothing_found.is_empty() || all_nothing_found {
        let heading = format_short_heading(
            "Nothing found",
            nothing_found.len(),
            Severity::Ok,
            use_color,
        );
        if all_nothing_found && nothing_found.is_empty() {
            let _ = writeln!(out, "\n{heading}");
            let _ = writeln!(out, "  No Git repositories found.");
        } else {
            if all_nothing_found {
                let _ = writeln!(out, "\n{heading} — all checked worktrees look clean.");
            } else {
                let _ = writeln!(out, "\n{heading}");
            }
            if *nothing_found_has_collector_facts || nothing_found.len() <= 5 {
                render_aligned_rows(&mut out, nothing_found);
            } else {
                let names: Vec<String> = nothing_found
                    .iter()
                    .map(|(l, d)| {
                        if d.is_empty() {
                            l.clone()
                        } else {
                            format!("{l} ({d})")
                        }
                    })
                    .collect();
                render_wrapped_names(&mut out, &names);
            }
        }
    }

    write_footer(&mut out, report, &overview, &groups, false);
    let _ = writeln!(
        out,
        "More: --verbose for details and commands, --json for tools, --help for other options."
    );

    out
}

/// A word the shell reads back unchanged.
fn shell_quote(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./+,:@%".contains(c);
    if !word.is_empty() && !word.starts_with('-') && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// `raw` as a shell argument, with the home directory as `~`. `None` when printing it
/// would have to change it, because a command with the wrong path is worse than none.
fn shell_path(raw: &str, home_dirs: &[PathBuf]) -> Option<String> {
    // U+FFFD stands in for bytes that were not UTF-8.
    if raw.chars().any(|c| is_unprintable(c) || c == '\u{FFFD}') {
        return None;
    }
    let under_home = home_dirs
        .iter()
        .filter_map(|home| Path::new(raw).strip_prefix(home).ok())
        .filter_map(Path::to_str)
        .min_by_key(|rest| rest.len());
    Some(match under_home {
        Some("") => "~".to_owned(),
        // The tilde only expands while it and the slash after it stay unquoted.
        Some(rest) => format!("~/{}", shell_quote(rest)),
        None => shell_quote(raw),
    })
}

/// Where a row's commands run.
struct Target {
    dir: Option<String>,
    bare: bool,
    /// Repository without a checkout folder (e.g. a removed submodule), whose `core.worktree`
    /// may point to a missing folder and must be overridden per command.
    no_checkout: bool,
    /// A Git filter kept files from being checked somewhere in this repository, so no
    /// command here may run one.
    filtered: bool,
    /// No commits yet, which `status` says only with `--branch`.
    unborn: bool,
    redacted: bool,
}

fn inspection_commands(target: &Target, facts: &[&Fact]) -> Vec<String> {
    // Redacted output has no commands of any kind.
    if target.redacted {
        return Vec::new();
    }
    // Same order as the words: work to look at first.
    let mut facts = facts.to_vec();
    facts.sort_by_key(|f| f.severity != Severity::Review);
    let wanted = |i: &Inspect| facts.iter().any(|f| f.inspect.as_ref() == Some(i));
    let mut commands: Vec<String> = Vec::new();
    for inspect in facts.iter().filter_map(|f| f.inspect.as_ref()) {
        if let Inspect::Processes(pids) = inspect {
            let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
            commands.push(format!("lsof -a -d cwd -p {}", pids.join(",")));
            continue;
        }
        let Some(dir) = &target.dir else {
            continue;
        };
        let args = match inspect {
            // `--no-optional-locks` keeps status from rewriting the index.
            Inspect::Status | Inspect::Ignored
                if !target.filtered && !target.bare && !target.no_checkout =>
            {
                // As the scan counts, whatever the person's own settings are.
                let mut status =
                    "--no-optional-locks status --short --untracked-files=normal".to_owned();
                if wanted(&Inspect::Ignored) {
                    status.push_str(" --ignored=matching");
                }
                if target.unborn {
                    status.push_str(" --branch");
                }
                status
            }
            Inspect::Status if target.bare || target.no_checkout => {
                "for-each-ref refs/heads".to_owned()
            }
            Inspect::Status | Inspect::Ignored => continue,
            Inspect::Unpushed(rev) => {
                format!("log --oneline {} --not --remotes --", shell_quote(rev))
            }
            Inspect::DetachedCommits => "log --oneline HEAD --not --remotes --".to_owned(),
            // `git stash list` needs a working tree.
            Inspect::Stashes if target.bare => {
                "rev-list --walk-reflogs --count refs/stash --".to_owned()
            }
            Inspect::Stashes => "stash list".to_owned(),
            Inspect::Branches => "branch -vv".to_owned(),
            Inspect::Remotes => "remote -v".to_owned(),
            Inspect::Refspecs => r"config --get-regexp '^remote\..*\.fetch$'".to_owned(),
            Inspect::Worktrees => "worktree list --verbose".to_owned(),
            Inspect::Processes(_) => continue,
        };
        if target.no_checkout {
            commands.push(format!("git -C {dir} --git-dir=. --work-tree=. {args}"));
        } else {
            commands.push(format!("git -C {dir} {args}"));
        }
    }
    let mut seen = BTreeSet::new();
    commands.retain(|c| seen.insert(c.clone()));
    commands
}

const LINE_WIDTH: usize = 100;

/// Packs `parts` into lines of `width`, joined by ` · `. A part too long for one line is
/// broken at its spaces.
fn wrap_parts(parts: &[String], width: usize) -> Vec<String> {
    let len = |s: &str| s.chars().count();
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for part in parts {
        if !line.is_empty() && len(&line) + 3 + len(part) <= width {
            line.push_str(" · ");
            line.push_str(part);
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        if len(part) <= width {
            line.push_str(part);
            continue;
        }
        for word in part.split(' ') {
            if !line.is_empty() && len(&line) + 1 + len(word) > width {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// The head column of a checkout.
fn head_name(wt: &WorktreeReport, redacted: bool) -> String {
    if wt.bare {
        return "bare repo".to_owned();
    }
    match &wt.head {
        WorktreeHead::Branch(meta) => branch_display_name(meta, redacted),
        WorktreeHead::Detached => "detached".to_owned(),
        WorktreeHead::Unborn => "unborn".to_owned(),
        WorktreeHead::Unknown if !wt.stale => "branch unknown".to_owned(),
        WorktreeHead::Unknown | WorktreeHead::NotApplicable => "-".to_owned(),
    }
}

/// Everything `--verbose` says about a row, in reading order.
fn row_details(report: &Report, st: &StoreReport, row: &Row) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    for severity in [Severity::Review, Severity::Unknown] {
        for fact in row
            .facts
            .iter()
            .filter(|f| f.severity == severity && !f.from_old)
        {
            if !parts.contains(&fact.full) {
                parts.push(fact.full.clone());
            }
        }
    }
    if parts.is_empty() {
        let no_files = row
            .worktree
            .is_some_and(|wt| wt.bare || wt.inspection == WorktreeInspection::SkippedNoCheckout);
        parts.push(if no_files {
            "no files to check".to_owned()
        } else {
            "nothing found".to_owned()
        });
    }
    // Informational findings. They are not work to look at, but they are worth knowing.
    if let Some(wt) = row.worktree {
        let beside_config = wt
            .findings
            .iter()
            .any(|f| f.code == EvidenceCode::IgnoredPossibleLocalConfig);
        for f in wt.findings.iter().filter(|f| f.severity == Severity::Ok) {
            let mut phrase = format_finding_plain(f, report.redacted, false, false);
            if f.code == EvidenceCode::IgnoredUnclassifiedPresent && beside_config {
                phrase = phrase.replacen(" ignored ", " other ignored ", 1);
            }
            parts.push(phrase);
        }
    }
    parts.extend(
        row.tags
            .iter()
            .filter(|t| *t != "bare repo" && *t != "detached")
            .cloned(),
    );
    parts.extend(row.collected.iter().cloned());

    // A missing folder's branch is listed with the branches, which say the rest. What a
    // replaced registration last committed is still shown with it.
    if let Some(wt) = row
        .worktree
        .filter(|wt| wt.stale && matches!(wt.head, WorktreeHead::Branch(_)))
    {
        if is_replaced(wt)
            && let TipTimestamp::Unix(ts) = wt.tip_committed
        {
            parts.push(format!(
                "last commit {}",
                format_relative_age(ts, report.scan_now_unix)
            ));
        }
        return parts;
    }

    let branch = row
        .branch
        .or_else(|| match row.worktree.map(|wt| &wt.head) {
            Some(WorktreeHead::Branch(meta)) => st
                .branches
                .iter()
                .find(|b| b.meta.branch_id == meta.branch_id),
            _ => None,
        });
    // A branch without one has a finding that says so.
    if branch.is_some_and(|b| b.has_upstream) {
        parts.push("upstream set".to_owned());
    }
    let tip = row
        .worktree
        .map(|wt| wt.tip_committed)
        .or(row.branch.map(|b| b.tip_committed));
    match tip {
        Some(TipTimestamp::Unix(ts)) => parts.push(format!(
            "last commit {}",
            format_relative_age(ts, report.scan_now_unix)
        )),
        Some(TipTimestamp::Unknown) if row.branch.is_some_and(|b| !b.ref_unreadable) => {
            parts.push("last commit date unknown".to_owned());
        }
        _ => {}
    }
    // Last, so that nothing about the checkout reads as part of the old registration.
    parts.extend(
        row.facts
            .iter()
            .filter(|f| f.from_old)
            .map(|f| f.full.clone()),
    );
    parts
}

/// One row of a repository block: name, optional head, then wrapped details and commands.
fn write_detail_row(
    out: &mut String,
    indent: usize,
    (label, label_width): (&str, usize),
    head: Option<(&str, usize)>,
    details: &[String],
    commands: &[String],
) {
    let pad = |s: &str, width: usize| {
        let gap = width.saturating_sub(s.chars().count());
        format!("{s}{}", " ".repeat(gap))
    };
    let mut lead = format!("{}{}  ", " ".repeat(indent), pad(label, label_width));
    let mut column = indent + label_width + 2;
    let mut fits = label.chars().count() <= label_width;
    if let Some((head, head_width)) = head {
        let _ = write!(lead, "{}  ", pad(head, head_width));
        column += head_width + 2;
        fits &= head.chars().count() <= head_width;
    }
    let mut lines = wrap_parts(details, LINE_WIDTH.saturating_sub(column));
    if !fits {
        let _ = writeln!(out, "{}", lead.trim_end());
        lead = " ".repeat(column);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            lead = " ".repeat(column);
        }
        let _ = writeln!(out, "{}", format!("{lead}{line}").trim_end());
    }
    for command in commands {
        let _ = writeln!(out, "{}{command}", " ".repeat(column));
    }
}

/// The widest entry that still leaves room for details.
fn column_width<'s>(entries: impl Iterator<Item = &'s str>, max: usize) -> usize {
    entries
        .map(|s| s.chars().count())
        .filter(|&w| w <= max)
        .max()
        .unwrap_or(0)
}

fn write_repo(
    out: &mut String,
    report: &Report,
    repo: &Repo,
    path_ctx: &PathDisplayContext,
    use_color: bool,
) {
    let st = repo.store;
    let anchor = repo.anchor.map(|i| &st.worktrees[i]);
    let filtered = st.worktrees.iter().any(|w| {
        w.findings
            .iter()
            .any(|f| f.failure_context == Some(FailureContext::StatusSkippedRepoFilter))
    });
    let target = |dir: Option<&str>, wt: Option<&WorktreeReport>| {
        let no_checkout = wt.map_or(st.needs_worktree_override, |w| {
            matches!(
                w.inspection,
                WorktreeInspection::SkippedNoCheckout
                    | WorktreeInspection::SkippedUnreadableCheckout
            ) || (st.needs_worktree_override && w.inspection == WorktreeInspection::Unconfirmed)
        });
        // Commands with `--git-dir=.` must run inside the store's Git directory itself:
        // `git worktree list` drops a trailing `/.git` from `wt.path` when a symlinked
        // module's Git directory is named `.git`.
        let cmd_dir = if no_checkout { st.path.as_deref() } else { dir };
        Target {
            dir: cmd_dir.and_then(|d| shell_path(d, &path_ctx.home_dirs)),
            bare: wt.is_none_or(|wt| wt.bare),
            no_checkout,
            filtered,
            unborn: wt.is_some_and(|wt| matches!(wt.head, WorktreeHead::Unborn)),
            redacted: report.redacted,
        }
    };
    let repo_target = || match anchor {
        Some(wt) => target(wt.path.as_deref(), Some(wt)),
        None => target(st.path.as_deref(), None),
    };

    let mut title = if use_color {
        let color = match st.status {
            Severity::Unknown => 35,
            Severity::Review => 33,
            Severity::Ok => 32,
        };
        format!("\x1b[{color}m{}\x1b[0m", repo.name)
    } else {
        repo.name.clone()
    };
    match st.last_fetch_age_days {
        Some(0) => title.push_str(" · last fetch today"),
        Some(n) => {
            let _ = write!(
                title,
                " · last fetch {n} {} ago",
                plural(n as usize, "day", "days")
            );
        }
        None => {}
    }
    // Otherwise the main checkout's row says it.
    if st.base_status == BaseStoreStatus::NotPresent
        && anchor.is_none_or(|wt| wt.bare)
        && let Some(note) = base_not_present(report)
    {
        let _ = write!(title, " · {note}");
    }
    let _ = writeln!(out, "\n{title}");

    if !repo.repo_wide.facts.is_empty() {
        let details = row_details(report, st, &repo.repo_wide);
        let facts: Vec<&Fact> = repo.repo_wide.facts.iter().collect();
        let commands = inspection_commands(&repo_target(), &facts);
        for line in wrap_parts(&details, LINE_WIDTH - 2) {
            let _ = writeln!(out, "  {line}");
        }
        for command in commands {
            let _ = writeln!(out, "      {command}");
        }
    }

    let heads: Vec<String> = repo
        .worktrees
        .iter()
        .filter_map(|row| row.worktree.map(|wt| head_name(wt, report.redacted)))
        .collect();
    // Two rows can have one path: say which of them is the registration.
    let labels: Vec<String> = repo
        .worktrees
        .iter()
        .map(|row| {
            if folded_into(&repo.worktrees, row).is_some() {
                format!("{} (old registration)", row.label)
            } else if row.worktree.is_some_and(is_replaced) {
                format!("{} (stale registration)", row.label)
            } else {
                row.label.clone()
            }
        })
        .collect();
    // The suffix must not push a short name out of the column.
    let label_width = labels
        .iter()
        .zip(&repo.worktrees)
        .filter(|(label, row)| {
            let max = if **label == row.label { 32 } else { 40 };
            label.chars().count() <= max
        })
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    let head_width = column_width(heads.iter().map(String::as_str), 24);
    for ((row, label), head) in repo.worktrees.iter().zip(&labels).zip(&heads) {
        let own = match row.worktree {
            Some(wt)
                if matches!(
                    wt.inspection,
                    WorktreeInspection::SkippedNoCheckout
                        | WorktreeInspection::SkippedUnreadableCheckout
                ) || (st.needs_worktree_override
                    && wt.inspection == WorktreeInspection::Unconfirmed) =>
            {
                if anchor.is_some_and(|a| a.folder_confirmed()) {
                    repo_target()
                } else {
                    target(wt.path.as_deref(), Some(wt))
                }
            }
            // Missing, or Git there may answer for a different repository.
            Some(wt) if !wt.folder_confirmed() => repo_target(),
            Some(wt) => target(wt.path.as_deref(), Some(wt)),
            None => repo_target(),
        };
        // Ignored files are not work to look at, but the row counts them.
        let ignored = row
            .worktree
            .is_some_and(|wt| {
                wt.findings
                    .iter()
                    .any(|f| f.code == EvidenceCode::IgnoredUnclassifiedPresent)
            })
            .then(|| Fact::new(Severity::Ok, "", Some(Inspect::Ignored)));
        let facts: Vec<&Fact> = row.facts.iter().chain(&ignored).collect();
        write_detail_row(
            out,
            2,
            (label, label_width),
            Some((head, head_width)),
            &row_details(report, st, row),
            &inspection_commands(&own, &facts),
        );
    }

    if !repo.branches.is_empty() {
        let heading = if st.worktree_list_failed {
            "Branches"
        } else {
            "Branches not checked out"
        };
        let _ = writeln!(out, "  {heading}");
        let width = column_width(repo.branches.iter().map(|r| r.label.as_str()), 32);
        for row in &repo.branches {
            let facts: Vec<&Fact> = row.facts.iter().collect();
            write_detail_row(
                out,
                4,
                (&row.label, width),
                None,
                &row_details(report, st, row),
                &inspection_commands(&repo_target(), &facts),
            );
        }
    }
}

fn render_verbose_human_report(report: &Report, use_color: bool) -> String {
    let path_ctx = PathDisplayContext::from_report(report);
    let overview = overview(report, &path_ctx);
    let groups = group_rows(&overview);
    let mut out = String::new();
    write_header(&mut out, report, &groups, &path_ctx);

    let incomplete = |status| {
        if status == CollectorStatus::Incomplete {
            " (incomplete)"
        } else {
            ""
        }
    };
    let weight = report.collectors.weight;
    if weight != CollectorStatus::NotRequested {
        let _ = writeln!(
            out,
            "Caches: {} in known build/dependency folders{}",
            format_bytes(report.summary.reclaimable_cache_bytes),
            incomplete(weight)
        );
    }
    let processes = report.collectors.processes;
    if processes != CollectorStatus::NotRequested {
        let n = report.summary.live_processes;
        let _ = writeln!(
            out,
            "Processes: {n} found running in worktrees{}",
            incomplete(processes)
        );
    }

    if overview.repos.is_empty() && overview.scan.is_empty() {
        let _ = writeln!(out, "\nNo Git repositories found.");
    }
    let mut repos: Vec<&Repo> = overview.repos.iter().collect();
    repos.sort_by_key(|r| r.store.status);
    for repo in repos {
        write_repo(&mut out, report, repo, &path_ctx, use_color);
    }
    if !overview.scan.is_empty() {
        let _ = writeln!(out, "\nScan");
        for fact in &overview.scan {
            let _ = writeln!(out, "  {}", fact.full);
        }
    }

    write_footer(&mut out, report, &overview, &groups, true);
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::model::{
        BaseComparison, BaseStoreStatus, BranchMeta, BranchOverview, Certainty, EvidenceCode,
        FailureContext, Finding, OutsideCachedCount, Severity, StoreReport, TipTimestamp,
        WorktreeHead, WorktreeInspection, WorktreeReport,
    };

    use super::{
        ALL_EVIDENCE_CODES, ALL_FAILURE_CONTEXTS, EVIDENCE_PHRASES, FAILURE_CONTEXT_PHRASES,
        PathDisplayContext, evidence_base_phrase, failure_context_base_phrase, format_display_path,
        format_relative_age, format_short_missing_upstream, sanitize_table_cell, shell_path,
        short_store_name, short_worktree_name,
    };

    #[test]
    fn phrase_tables_are_exhaustive_and_forbid_unsafe_verdict_words() {
        assert_eq!(EVIDENCE_PHRASES.len(), ALL_EVIDENCE_CODES.len());
        for (code, &(table_code, table_phrase)) in
            ALL_EVIDENCE_CODES.iter().zip(EVIDENCE_PHRASES.iter())
        {
            assert_eq!(code.as_str(), table_code);
            assert_eq!(evidence_base_phrase(*code), table_phrase);
            assert!(!table_phrase.is_empty());
        }

        assert_eq!(FAILURE_CONTEXT_PHRASES.len(), ALL_FAILURE_CONTEXTS.len());
        for (ctx, &(table_ctx, table_phrase)) in ALL_FAILURE_CONTEXTS
            .iter()
            .zip(FAILURE_CONTEXT_PHRASES.iter())
        {
            assert_eq!(ctx.as_str(), table_ctx);
            assert_eq!(failure_context_base_phrase(*ctx), table_phrase);
            assert!(!table_phrase.is_empty());
        }

        let forbidden = [
            "safe",
            "unused",
            "scratch",
            "ready to delete",
            "inactive",
            "abandoned",
        ];
        for (key, phrase) in EVIDENCE_PHRASES
            .iter()
            .chain(FAILURE_CONTEXT_PHRASES.iter())
        {
            let lower = phrase.to_lowercase();
            for word in forbidden {
                assert!(
                    !lower.contains(word),
                    "phrase for {key} contains forbidden word {word:?}: {phrase:?}"
                );
            }
        }
    }

    #[test]
    fn format_relative_age_buckets_and_future_clock_skew() {
        let now = 1_800_000_000i64;
        assert_eq!(format_relative_age(now, now), "0 seconds ago");
        assert_eq!(format_relative_age(now - 45, now), "45 seconds ago");
        assert_eq!(format_relative_age(now - 60, now), "1 minute ago");
        assert_eq!(format_relative_age(now - 3599, now), "59 minutes ago");
        assert_eq!(format_relative_age(now - 3 * 3600, now), "3 hours ago");
        assert_eq!(format_relative_age(now - 14 * 86_400, now), "14 days ago");
        assert_eq!(
            format_relative_age(now - 2 * 365 * 86_400, now),
            "2 years ago"
        );
        assert_eq!(
            format_relative_age(now + 1, now),
            "in the future (clock skew?)"
        );
        assert_eq!(
            format_relative_age(now + 86_400, now),
            "in the future (clock skew?)"
        );
    }

    #[test]
    fn sanitize_table_cell_escapes_control_bidi_and_zero_width() {
        let clean = sanitize_table_cell("0 ahead, 1 behind (contained)");
        assert_eq!(clean, "0 ahead, 1 behind (contained)");
        let dirty = sanitize_table_cell("br-01\t\n\x1b[31m\u{202e}\u{200b}\u{feff}");
        assert!(!dirty.contains('\t'));
        assert!(!dirty.contains('\n'));
        assert!(!dirty.contains('\x1b'));
        assert!(!dirty.contains('\u{202e}'));
        assert!(!dirty.contains('\u{200b}'));
        assert!(!dirty.contains('\u{feff}'));
    }

    #[test]
    fn store_header_and_worktree_path_cells_sanitize_unsafe_terminal_chars() {
        let dirty_root = "/tmp/repo-\x1b[31m\u{202e}spoof\t\n";
        let dirty_nested = format!("{dirty_root}/.worktrees/wt-\x1b[31m\u{200b}");
        let st = StoreReport {
            store_id: "store-01".to_owned(),
            store_key: None,
            path: Some(format!("{dirty_root}/.git")),
            status: Severity::Review,
            last_fetch_age_days: None,
            stashes: Some(0),
            worktrees: Vec::new(),
            findings: Vec::new(),
            branches: Vec::new(),
            branch_list_failed: false,
            worktree_list_failed: false,
            base_status: BaseStoreStatus::NotRequested,
            may_have_cached_remote_refs: true,
            main_worktree_path: Some(PathBuf::from(dirty_root)),
            needs_worktree_override: false,
        };
        let wt = WorktreeReport {
            worktree_id: "wt-01".to_owned(),
            worktree_key: None,
            path: Some(dirty_nested.clone()),
            outside_scan_root: false,
            bare: false,
            detached: false,
            stale: false,
            reclaimable_cache_bytes: 0,
            live_process_count: 0,
            live_processes: Vec::new(),
            findings: Vec::new(),
            canon_path: Some(PathBuf::from(dirty_nested)),
            weight_incomplete: false,
            inspection: WorktreeInspection::Inspected,
            head: WorktreeHead::Unknown,
            outside_cached: OutsideCachedCount::NotApplicable,
            tip_committed: TipTimestamp::NotApplicable,
            vs_base: BaseComparison::NotRequested,
            moved_to: None,
            replaced: None,
            replaced_by: None,
            shares_registration_with: None,
            detached_commit_deduplicated: false,
            registered: None,
            linked: false,
            recorded_oid: None,
            recorded_branch: None,
        };

        let path_ctx = PathDisplayContext {
            roots: vec![PathBuf::from(dirty_root)],
            home_dirs: Vec::new(),
        };
        let hdr = short_store_name(&st, &path_ctx, false);
        let cell = short_worktree_name(&st, &wt, &path_ctx, false);
        for rendered in [&hdr, &cell] {
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains('\t'));
            assert!(!rendered.contains('\n'));
            assert!(!rendered.contains('\u{202e}'));
            assert!(!rendered.contains('\u{200b}'));
        }
        assert!(cell.starts_with(".worktrees/wt-"));
    }

    #[test]
    fn format_display_path_handles_single_root_multi_root_outside_and_home() {
        let root_a = PathBuf::from("/workspace/alpha");
        let root_b = PathBuf::from("/workspace/beta");
        let home = PathBuf::from("/Users/alice");

        // Single root: inside paths relative, root itself is "."
        assert_eq!(
            format_display_path(
                "/workspace/alpha/app/.git",
                false,
                std::slice::from_ref(&root_a),
                std::slice::from_ref(&home)
            ),
            "app/.git"
        );
        assert_eq!(
            format_display_path(
                "/workspace/alpha",
                false,
                std::slice::from_ref(&root_a),
                std::slice::from_ref(&home)
            ),
            "."
        );
        // Outside scan root under $HOME -> ~/...
        assert_eq!(
            format_display_path(
                "/Users/alice/.codex/worktrees/wt1",
                true,
                std::slice::from_ref(&root_a),
                std::slice::from_ref(&home)
            ),
            "~/.codex/worktrees/wt1"
        );
        // Prefix boundary: /Users/alice2 must NOT become ~2
        assert_eq!(
            format_display_path(
                "/Users/alice2/wt",
                true,
                std::slice::from_ref(&root_a),
                std::slice::from_ref(&home)
            ),
            "/Users/alice2/wt"
        );
        // Outside scan root outside $HOME -> absolute path
        assert_eq!(
            format_display_path(
                "/tmp/ext-wt",
                true,
                std::slice::from_ref(&root_a),
                std::slice::from_ref(&home)
            ),
            "/tmp/ext-wt"
        );
        // Even if path starts with root, outside_scan_root=true never renders relative
        assert_eq!(
            format_display_path(
                "/workspace/alpha/ext",
                true,
                std::slice::from_ref(&root_a),
                std::slice::from_ref(&home)
            ),
            "/workspace/alpha/ext"
        );
        // Multiple roots: [1]/... and [2]/..., root itself is [1] / [2]
        let multi = vec![root_a.clone(), root_b.clone()];
        assert_eq!(
            format_display_path(
                "/workspace/alpha/app/.git",
                false,
                &multi,
                std::slice::from_ref(&home)
            ),
            "[1]/app/.git"
        );
        assert_eq!(
            format_display_path(
                "/workspace/beta",
                false,
                &multi,
                std::slice::from_ref(&home)
            ),
            "[2]"
        );
        assert_eq!(
            format_display_path(
                "/Users/alice/.t3/wt",
                true,
                &multi,
                std::slice::from_ref(&home)
            ),
            "~/.t3/wt"
        );
    }

    #[test]
    fn shell_path_quotes_what_it_must_and_omits_what_it_cannot_print() {
        let home = [PathBuf::from("/home/a")];
        let shell = |raw| shell_path(raw, &home);
        assert_eq!(shell("/home/a").as_deref(), Some("~"));
        assert_eq!(shell("/home/a/repos/app").as_deref(), Some("~/repos/app"));
        assert_eq!(shell("/home/a/my repo").as_deref(), Some("~/'my repo'"));
        assert_eq!(shell("/home/ab/x").as_deref(), Some("/home/ab/x"));
        assert_eq!(shell("/srv/it's").as_deref(), Some(r"'/srv/it'\''s'"));
        assert_eq!(shell("/srv/$x`y`").as_deref(), Some("'/srv/$x`y`'"));
        for raw in ["/srv/a\nb", "/srv/a\tb", "/srv/\u{202e}b", "/srv/\u{FFFD}"] {
            assert_eq!(shell(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn zero_unpushed_is_claimed_only_after_a_usable_comparison() {
        let meta = BranchMeta {
            branch_id: "br-01".to_owned(),
            branch_key: None,
            label: None,
            worktree_id: None,
        };
        // Another branch was counted, so the store as a whole was compared.
        let other = BranchMeta {
            branch_id: "br-02".to_owned(),
            ..meta.clone()
        };
        let branch = |meta: &BranchMeta, outside_cached| BranchOverview {
            meta: meta.clone(),
            has_upstream: false,
            worktree_list_unknown: false,
            outside_cached,
            tip_committed: TipTimestamp::Unknown,
            vs_base: BaseComparison::NotRequested,
            ref_unreadable: false,
        };
        let store = |outside_cached, findings| StoreReport {
            store_id: "store-01".to_owned(),
            store_key: None,
            path: None,
            status: Severity::Review,
            last_fetch_age_days: None,
            stashes: None,
            worktrees: Vec::new(),
            findings,
            branches: vec![
                branch(&meta, outside_cached),
                branch(&other, OutsideCachedCount::Count(0)),
            ],
            branch_list_failed: false,
            worktree_list_failed: false,
            base_status: BaseStoreStatus::NotRequested,
            may_have_cached_remote_refs: true,
            main_worktree_path: None,
            needs_worktree_override: false,
        };
        let phrase = |st: &StoreReport| format_short_missing_upstream(st, &meta, true, false);
        let zero = "no upstream set, no unpushed commits";
        let unknown = "no upstream set, unpushed commits unknown";
        let finding = |code| Finding::simple(code, Severity::Unknown, Certainty::Unavailable);

        let compared = store(OutsideCachedCount::Count(0), Vec::new());
        assert_eq!(phrase(&compared), zero);
        let uncounted = store(OutsideCachedCount::Unknown, Vec::new());
        assert_eq!(phrase(&uncounted), unknown);

        for failure in [
            finding(EvidenceCode::MissingRemote),
            finding(EvidenceCode::MissingFetchRefspec),
            finding(EvidenceCode::GitCommandFailed).with_failure(FailureContext::RemoteListCheck),
            finding(EvidenceCode::GitCommandFailed).with_failure(FailureContext::FetchRefspecCheck),
        ] {
            let st = store(OutsideCachedCount::Count(0), vec![failure.clone()]);
            assert_eq!(phrase(&st), unknown, "{failure:?}");
        }
    }
}
