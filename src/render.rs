use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::model::{
    BaseAheadBehind, BaseComparison, BaseStoreStatus, BranchMeta, BranchOverview, CollectorStatus,
    DirtyBreakdown, EvidenceCode, FailureContext, Finding, OutsideCachedCount, ProcessInfo,
    Replacement, Report, Severity, StoreReport, TipTimestamp, WorktreeHead, WorktreeInspection,
    WorktreeReport,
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
pub const ALL_FAILURE_CONTEXTS: [FailureContext; 12] = [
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
        "other ignored files present",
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
        EvidenceCode::IgnoredUnclassifiedPresent => "other ignored files present",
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

const FOLDER_UNCONFIRMED: &str = "folder not confirmed as this worktree; changed files not checked";

fn status_not_run(wt: &WorktreeReport, f: &Finding) -> bool {
    wt.inspection == WorktreeInspection::Unconfirmed
        && f.failure_context == Some(FailureContext::StatusCheck)
}

fn effective_inspection(wt: &WorktreeReport) -> WorktreeInspection {
    if wt.bare {
        WorktreeInspection::SkippedBare
    } else if wt.stale {
        WorktreeInspection::SkippedStale
    } else {
        wt.inspection
    }
}

fn store_label(st: &StoreReport, path_ctx: &PathDisplayContext) -> String {
    match &st.path {
        Some(p) => format!("{} ({})", st.store_id, path_ctx.format_path(p, false)),
        None => st.store_id.clone(),
    }
}

fn worktree_label(wt: &WorktreeReport, path_ctx: &PathDisplayContext) -> String {
    match &wt.path {
        Some(p) => format!(
            "{} ({})",
            wt.worktree_id,
            path_ctx.format_path(p, wt.outside_scan_root)
        ),
        None => wt.worktree_id.clone(),
    }
}

fn worktree_tags(wt: &WorktreeReport) -> String {
    let mut tags = Vec::new();
    if wt.bare {
        tags.push("bare");
    }
    if wt.stale {
        tags.push("stale");
    }
    if wt.outside_scan_root {
        tags.push("outside scan root");
    }
    if wt.detached {
        tags.push("detached");
    }
    if tags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", tags.join(", "))
    }
}

fn count_store_findings(st: &StoreReport) -> (usize, usize) {
    let mut review = 0usize;
    let mut unknown = 0usize;
    for f in st
        .findings
        .iter()
        .chain(st.worktrees.iter().flat_map(|w| w.findings.iter()))
    {
        match f.severity {
            Severity::Review => review += 1,
            Severity::Unknown => unknown += 1,
            Severity::Ok => {}
        }
    }
    (review, unknown)
}

fn format_store_worktree_summary(st: &StoreReport) -> String {
    let total = st.worktrees.len();
    let outside = st.worktrees.iter().filter(|w| w.outside_scan_root).count();
    let detached = st.worktrees.iter().filter(|w| w.detached).count();
    let bare = st.worktrees.iter().filter(|w| w.bare).count();
    let stale = st.worktrees.iter().filter(|w| w.stale).count();

    let mut qualifiers = Vec::new();
    if outside > 0 {
        qualifiers.push(format!("{outside} outside scan root"));
    }
    if detached > 0 {
        qualifiers.push(format!("{detached} detached"));
    }
    if bare > 0 {
        qualifiers.push(format!("{bare} bare"));
    }
    if stale > 0 {
        qualifiers.push(format!("{stale} stale"));
    }
    if qualifiers.is_empty() {
        format!("{total} worktree(s)")
    } else {
        format!("{total} worktree(s) ({})", qualifiers.join(", "))
    }
}

fn format_branch_prefix(br: &BranchMeta) -> String {
    let label = match &br.label {
        Some(name) => format!("{} ({name})", br.branch_id),
        None => br.branch_id.clone(),
    };
    match &br.worktree_id {
        Some(wt_id) => format!("branch {label} [checked out in {wt_id}]"),
        None => format!("branch {label}"),
    }
}

fn format_dirty_breakdown(d: DirtyBreakdown, cert: &str) -> String {
    let mut tracked_parts = vec![
        format!("{} staged", d.staged),
        format!("{} unstaged", d.unstaged),
    ];
    if d.staged_and_unstaged > 0 {
        tracked_parts.push(format!("{} in both", d.staged_and_unstaged));
    }
    if d.conflicts > 0 {
        tracked_parts.push(format!(
            "{} unmerged {}",
            d.conflicts,
            plural(d.conflicts, "conflict", "conflicts")
        ));
    }

    let untracked_str = if d.untracked_dirs > 0 {
        format!(
            "{} untracked [{} {}, contents not expanded]",
            d.untracked,
            d.untracked_dirs,
            plural(d.untracked_dirs, "dir", "dirs")
        )
    } else {
        format!("{} untracked", d.untracked)
    };

    let tracked_str = if d.tracked == 0 {
        "0 tracked".to_string()
    } else {
        format!("{} tracked [{}]", d.tracked, tracked_parts.join(", "))
    };

    format!(
        "{} {}: {}, {}; {cert}",
        d.total,
        plural(d.total, "path", "paths"),
        tracked_str,
        untracked_str
    )
}

fn format_finding_detail(f: &Finding) -> String {
    let cert = f.certainty.as_str();
    match f.code {
        EvidenceCode::DirtyWorktree => match f.dirty_breakdown {
            Some(d) => format_dirty_breakdown(d, cert),
            None => match f.count {
                Some(n) => format!("{n} {}; {cert}", plural(n, "path", "paths")),
                None => cert.to_owned(),
            },
        },
        EvidenceCode::DetachedTipOutsideCachedRefs => match f.commit_count {
            Some(n) => format!(
                "{n} {} outside cached remotes; remote presence unverified; local cache only; may be squash-merged or stale fetch",
                plural(n, "commit", "commits")
            ),
            None => "commits outside cached remotes; remote presence unverified; local cache only; may be squash-merged or stale fetch".to_owned(),
        },
        EvidenceCode::BranchOutsideCachedRefs => match f.commit_count {
            Some(n) => format!(
                "{n} {} outside cached remotes; remote presence unverified; may be squash-merged or stale fetch",
                plural(n, "commit", "commits")
            ),
            None => "commits outside cached remotes; remote presence unverified; may be squash-merged or stale fetch".to_owned(),
        },
        EvidenceCode::BranchMissingUpstream => format!("no upstream configured; {cert}"),
        EvidenceCode::MissingFetchRefspec => {
            "confirmed: no remote fetch refspec configured; remote comparison unknown".to_owned()
        }
        EvidenceCode::MissingRemote => {
            "confirmed: no remote configured; remote comparison unknown".to_owned()
        }
        EvidenceCode::SharedStashPresent => match f.count {
            Some(n) => format!("{n} {}; {cert}", plural(n, "stash", "stashes")),
            None => cert.to_owned(),
        },
        EvidenceCode::IgnoredPossibleLocalConfig | EvidenceCode::IgnoredUnclassifiedPresent => {
            match f.count {
                Some(n) => format!("{n} {}; {cert}", plural(n, "path", "paths")),
                None => cert.to_owned(),
            }
        }
        EvidenceCode::LiveProcessInWorktree => match f.count {
            Some(n) => format!(
                "{n} {} matched by cwd; {cert}",
                plural(n, "process", "processes")
            ),
            None => cert.to_owned(),
        },
        EvidenceCode::StaleWorktreeRegistration => {
            format!("worktree checks skipped; {cert}")
        }
        EvidenceCode::GitCommandFailed => match f.failure_context {
            Some(FailureContext::StatusSkippedRepoFilter) => {
                format!("status skipped: configured git filter; {cert}")
            }
            Some(FailureContext::StatusCheck) => {
                format!("status check failed or unavailable; {cert}")
            }
            Some(FailureContext::DetachedCommitCheck) => {
                "detached commit check failed or unavailable; remote comparison unknown".to_owned()
            }
            Some(FailureContext::RemoteListCheck) => {
                "remote check failed or unavailable; remote comparison unknown".to_owned()
            }
            Some(FailureContext::FetchRefspecCheck) => {
                "fetch refspec check failed or unavailable; remote comparison unknown".to_owned()
            }
            Some(FailureContext::StashCheck) => {
                format!("stash check failed or unavailable; {cert}")
            }
            Some(FailureContext::WorktreeListCheck) => {
                format!("worktree list check failed or unavailable; {cert}")
            }
            Some(FailureContext::BranchListCheck) => {
                format!("branch list check failed or unavailable; {cert}")
            }
            Some(FailureContext::BranchCommitCheck) => {
                "branch commit check failed or unavailable; remote comparison unknown".to_owned()
            }
            Some(FailureContext::BaseComparison) => {
                format!("base comparison check failed or unavailable; {cert}")
            }
            Some(FailureContext::TipTimestampCheck) => {
                format!("tip commit timestamp check failed or unavailable; {cert}")
            }
            Some(FailureContext::CommonDirCheck) | None => cert.to_owned(),
        },
        _ => cert.to_owned(),
    }
}

fn format_store_next_check(st: &StoreReport, f: &Finding) -> String {
    let Some(hint) = f.next_check else {
        return String::new();
    };
    let active_wts: Vec<&WorktreeReport> = st
        .worktrees
        .iter()
        .filter(|w| !w.bare && w.folder_confirmed())
        .collect();

    match f.code {
        EvidenceCode::SharedStashPresent => match active_wts.as_slice() {
            [only] => format!(
                "  -> next [in {} ({})]: {hint}",
                only.worktree_id, st.store_id
            ),
            [] => format!(
                "  -> next [in {} (bare store)]: git rev-list --walk-reflogs --count refs/stash",
                st.store_id
            ),
            _ => format!(
                "  -> next [in any active checkout of {}]: {hint}",
                st.store_id
            ),
        },
        EvidenceCode::UnbornBranch => match active_wts.as_slice() {
            [only] => format!(
                "  -> next [in {} ({})]: {hint}",
                only.worktree_id, st.store_id
            ),
            [] => format!(
                "  -> next [in {} (bare store)]: git for-each-ref refs/heads",
                st.store_id
            ),
            _ => format!(
                "  -> next [in an active checkout of {}]: {hint}",
                st.store_id
            ),
        },
        _ => match active_wts.as_slice() {
            [only] => format!(
                "  -> next [in {} ({})]: {hint}",
                only.worktree_id, st.store_id
            ),
            [] => format!("  -> next [in {}]: {hint}", st.store_id),
            _ => format!("  -> next [in any checkout of {}]: {hint}", st.store_id),
        },
    }
}

fn format_worktree_next_check(st: &StoreReport, wt: &WorktreeReport, f: &Finding) -> String {
    let Some(hint) = f.next_check else {
        return String::new();
    };
    let active_wts: Vec<&WorktreeReport> = st
        .worktrees
        .iter()
        .filter(|w| !w.bare && w.folder_confirmed())
        .collect();

    match f.code {
        EvidenceCode::StaleWorktreeRegistration => match active_wts.as_slice() {
            [only] => format!(
                "  -> next [in {} ({})]: {hint}",
                only.worktree_id, st.store_id
            ),
            [] => format!("  -> next [in {}]: {hint}", st.store_id),
            _ => format!(
                "  -> next [in any existing checkout of {}]: {hint}",
                st.store_id
            ),
        },
        EvidenceCode::LiveProcessInWorktree => {
            format!("  -> next [for {} (matching cwd)]: {hint}", wt.worktree_id)
        }
        _ => format!("  -> next [in {}]: {hint}", wt.worktree_id),
    }
}

fn format_unscoped_next_check(f: &Finding) -> String {
    let Some(hint) = f.next_check else {
        return String::new();
    };
    match f.code {
        EvidenceCode::InaccessiblePath => format!("  -> next [under scan root]: {hint}"),
        _ => format!("  -> next [at scan root]: {hint}"),
    }
}

fn format_verbose_worktree_status(wt: &WorktreeReport) -> String {
    match effective_inspection(wt) {
        WorktreeInspection::SkippedBare => "skipped (bare)".to_owned(),
        WorktreeInspection::SkippedStale => "skipped (stale)".to_owned(),
        WorktreeInspection::SkippedRepoFilter => "skipped (repo filter)".to_owned(),
        WorktreeInspection::StatusFailed => "incomplete (status failed)".to_owned(),
        WorktreeInspection::Unconfirmed => "incomplete (folder not confirmed)".to_owned(),
        WorktreeInspection::Inspected => {
            let wt_review = wt
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Review)
                .count();
            let wt_unknown = wt
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Unknown)
                .count();
            if wt_unknown > 0 && wt_review > 0 {
                format!("incomplete ({wt_review} review, {wt_unknown} unknown)")
            } else if wt_unknown > 0 {
                format!("incomplete ({wt_unknown} unknown)")
            } else if wt_review > 0 {
                format!("findings ({wt_review} review)")
            } else {
                "clean (inspected)".to_owned()
            }
        }
    }
}

fn format_clean_worktree_summary(wt: &WorktreeReport) -> String {
    let detached_clean = wt
        .findings
        .iter()
        .any(|f| f.code == EvidenceCode::DetachedHeadCleanOnCachedRef);
    let unclassified_ignored: usize = wt
        .findings
        .iter()
        .filter(|f| f.code == EvidenceCode::IgnoredUnclassifiedPresent)
        .filter_map(|f| f.count)
        .sum();

    let mut notes = vec!["inspected, no worktree findings".to_owned()];
    if detached_clean {
        notes.push("detached HEAD on cached remote ref, local_cache_only".to_owned());
    }
    if unclassified_ignored > 0 {
        notes.push(format!(
            "{unclassified_ignored} unclassified ignored {}, heuristic",
            plural(unclassified_ignored, "path", "paths")
        ));
    }
    format!("clean ({})", notes.join("; "))
}

fn format_compact_ok_worktree(wt: &WorktreeReport, path_ctx: &PathDisplayContext) -> String {
    let label = worktree_label(wt, path_ctx);
    let tags = worktree_tags(wt);
    match effective_inspection(wt) {
        WorktreeInspection::SkippedBare => format!("{label}{tags} (skipped: bare)"),
        WorktreeInspection::SkippedStale => format!("{label}{tags} (skipped: stale)"),
        WorktreeInspection::SkippedRepoFilter => {
            format!("{label}{tags} (skipped: repo filter)")
        }
        WorktreeInspection::StatusFailed => format!("{label}{tags} (incomplete: status failed)"),
        WorktreeInspection::Unconfirmed => {
            format!("{label}{tags} (incomplete: folder not confirmed)")
        }
        WorktreeInspection::Inspected => {
            let detached_clean = wt
                .findings
                .iter()
                .any(|f| f.code == EvidenceCode::DetachedHeadCleanOnCachedRef);
            if detached_clean {
                format!(
                    "{label}{tags} (clean, inspected; detached HEAD on cached remote ref, local_cache_only)"
                )
            } else {
                format!("{label}{tags} (clean, inspected)")
            }
        }
    }
}

pub fn format_relative_age(committed_unix: i64, now_unix: i64) -> String {
    if committed_unix > now_unix {
        return "future (clock skew?)".to_owned();
    }
    let delta = (i128::from(now_unix) - i128::from(committed_unix)) as u64;
    const MINUTE: u64 = 60;
    const HOUR: u64 = 3_600;
    const DAY: u64 = 86_400;
    const YEAR: u64 = 86_400 * 365;
    if delta < MINUTE {
        format!("{delta}s")
    } else if delta < HOUR {
        format!("{}m", delta / MINUTE)
    } else if delta < DAY {
        format!("{}h", delta / HOUR)
    } else if delta < YEAR {
        format!("{}d", delta / DAY)
    } else {
        format!("{}y", delta / YEAR)
    }
}

fn sanitize_table_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let is_bad = c.is_control()
            || (c.is_whitespace() && c != ' ')
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            );
        if is_bad {
            out.push_str(&c.escape_default().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

fn render_ascii_table(out: &mut String, indent: &str, headers: &[&str], rows: &[Vec<String>]) {
    let col_count = headers.len();
    let sanitized_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| sanitize_table_cell(cell)).collect())
        .collect();

    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &sanitized_rows {
        for (i, cell) in row.iter().enumerate().take(col_count) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let write_row = |out: &mut String, cells: &[&str]| {
        out.push_str(indent);
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(cell);
            if i + 1 < col_count {
                let pad = widths[i].saturating_sub(cell.chars().count());
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
        out.push('\n');
    };

    write_row(out, headers);

    out.push_str(indent);
    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        for _ in 0..w {
            out.push('-');
        }
    }
    out.push('\n');

    for row in &sanitized_rows {
        let refs: Vec<&str> = row.iter().map(String::as_str).collect();
        write_row(out, &refs);
    }
}

fn format_overview_worktree_cell(wt: &WorktreeReport) -> String {
    let mut flags = Vec::new();
    if wt.outside_scan_root {
        flags.push("ext");
    }
    if wt.detached {
        flags.push("det");
    }
    if wt.stale {
        flags.push("stale");
    }
    if wt.bare {
        flags.push("bare");
    }
    if flags.is_empty() {
        wt.worktree_id.clone()
    } else {
        format!("{} [{}]", wt.worktree_id, flags.join(","))
    }
}

fn format_overview_path_cell(wt: &WorktreeReport, path_ctx: &PathDisplayContext) -> String {
    let Some(raw_path) = wt.path.as_deref() else {
        return "-".to_owned();
    };
    path_ctx.format_path(raw_path, wt.outside_scan_root)
}

fn format_overview_head_cell(wt: &WorktreeReport) -> String {
    match &wt.head {
        WorktreeHead::NotApplicable => "-".to_owned(),
        WorktreeHead::Detached => "detached".to_owned(),
        WorktreeHead::Unborn => "unborn".to_owned(),
        WorktreeHead::Unknown => "unknown".to_owned(),
        WorktreeHead::Branch(meta) => match &meta.label {
            Some(label) => format!("{} ({label})", meta.branch_id),
            None => meta.branch_id.clone(),
        },
    }
}

fn format_overview_state_cell(wt: &WorktreeReport) -> String {
    match effective_inspection(wt) {
        WorktreeInspection::SkippedBare => "bare".to_owned(),
        WorktreeInspection::SkippedStale => "stale".to_owned(),
        WorktreeInspection::SkippedRepoFilter => "skipped".to_owned(),
        WorktreeInspection::StatusFailed => "failed".to_owned(),
        WorktreeInspection::Unconfirmed => "unchecked".to_owned(),
        WorktreeInspection::Inspected => {
            let dirty_count = wt
                .findings
                .iter()
                .find(|f| f.code == EvidenceCode::DirtyWorktree)
                .and_then(|f| f.count);
            let partly_skipped = wt
                .findings
                .iter()
                .any(|f| f.failure_context == Some(FailureContext::StatusSkippedRepoFilter));
            match dirty_count {
                Some(n) => format!("dirty {n}"),
                None if partly_skipped => "skipped".to_owned(),
                None => "clean".to_owned(),
            }
        }
    }
}

fn format_outside_cached_cell(outside: OutsideCachedCount) -> String {
    match outside {
        OutsideCachedCount::NotApplicable => "-".to_owned(),
        OutsideCachedCount::Count(n) => n.to_string(),
        OutsideCachedCount::Unknown => "unknown".to_owned(),
    }
}

fn format_tip_committed_cell(tip: TipTimestamp, now_unix: i64) -> String {
    match tip {
        TipTimestamp::NotApplicable => "-".to_owned(),
        TipTimestamp::Unix(ts) => format_relative_age(ts, now_unix),
        TipTimestamp::Unknown => "unknown".to_owned(),
    }
}

fn format_vs_base_cell(cmp: BaseComparison) -> String {
    match cmp {
        BaseComparison::NotRequested
        | BaseComparison::NotApplicable
        | BaseComparison::BaseNotPresent => "-".to_owned(),
        BaseComparison::Failed => "unknown".to_owned(),
        BaseComparison::Compared(BaseAheadBehind { ahead, behind }) => {
            if ahead == 0 {
                format!("0 ahead, {behind} behind (contained)")
            } else {
                format!("{ahead} ahead, {behind} behind (not contained)")
            }
        }
    }
}

fn format_overview_cache_cell(wt: &WorktreeReport) -> String {
    if wt.bare || wt.stale {
        "-".to_owned()
    } else if wt.weight_incomplete {
        if wt.reclaimable_cache_bytes == 0 {
            "unknown".to_owned()
        } else {
            format!("{} (incomplete)", format_bytes(wt.reclaimable_cache_bytes))
        }
    } else {
        format_bytes(wt.reclaimable_cache_bytes)
    }
}

fn format_overview_live_cell(wt: &WorktreeReport, proc_status: CollectorStatus) -> String {
    if wt.bare || wt.stale {
        return "-".to_owned();
    }
    let ports: BTreeSet<u16> = wt
        .live_processes
        .iter()
        .flat_map(|p| p.ports.iter().copied())
        .collect();
    let ports_str = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    match proc_status {
        CollectorStatus::NotRequested => "-".to_owned(),
        CollectorStatus::Incomplete => {
            if wt.live_process_count == 0 {
                "unknown".to_owned()
            } else if ports_str.is_empty() {
                format!("{} (ports unknown)", wt.live_process_count)
            } else {
                format!(
                    "{} (ports {}; incomplete)",
                    wt.live_process_count, ports_str
                )
            }
        }
        CollectorStatus::Completed => {
            if wt.live_process_count == 0 {
                "0".to_owned()
            } else if ports_str.is_empty() {
                wt.live_process_count.to_string()
            } else {
                format!("{} (ports {})", wt.live_process_count, ports_str)
            }
        }
    }
}

fn format_overview_branch_cell(br: &BranchOverview) -> String {
    match &br.meta.label {
        Some(label) => format!("{} ({label})", br.meta.branch_id),
        None => br.meta.branch_id.clone(),
    }
}

fn render_store_overview(
    out: &mut String,
    report: &Report,
    st: &StoreReport,
    verbose: bool,
    path_ctx: &PathDisplayContext,
) {
    let now_unix = report.scan_now_unix;
    let include_path = !report.redacted;
    let include_base = report.base_label.is_some();
    let include_weight = report.collectors.weight != CollectorStatus::NotRequested;
    let include_processes = report.collectors.processes != CollectorStatus::NotRequested;

    if let Some(ref base_label) = report.base_label
        && st.base_status == BaseStoreStatus::NotPresent
    {
        let _ = writeln!(out, "  Base ({base_label}): base not present in this store");
    }

    if st.worktrees.is_empty() {
        if st.worktree_list_failed {
            let _ = writeln!(out, "  Worktrees: unknown (worktree list check failed)");
        } else {
            let _ = writeln!(out, "  Worktrees: none");
        }
    } else {
        let mut wt_headers = vec!["WORKTREE"];
        if include_path {
            wt_headers.push("PATH");
        }
        wt_headers.extend(["HEAD", "STATE", "OUTSIDE CACHED", "TIP COMMITTED"]);
        if include_base {
            wt_headers.push("VS BASE");
        }
        if include_weight {
            wt_headers.push("CACHE");
        }
        if include_processes {
            wt_headers.push("LIVE");
        }

        let mut wt_rows: Vec<Vec<String>> = Vec::with_capacity(st.worktrees.len());
        for wt in &st.worktrees {
            let mut row = vec![format_overview_worktree_cell(wt)];
            if include_path {
                row.push(format_overview_path_cell(wt, path_ctx));
            }
            row.extend([
                format_overview_head_cell(wt),
                format_overview_state_cell(wt),
                format_outside_cached_cell(wt.outside_cached),
                format_tip_committed_cell(wt.tip_committed, now_unix),
            ]);
            if include_base {
                row.push(format_vs_base_cell(wt.vs_base));
            }
            if include_weight {
                row.push(format_overview_cache_cell(wt));
            }
            if include_processes {
                row.push(format_overview_live_cell(wt, report.collectors.processes));
            }
            wt_rows.push(row);
        }

        let _ = writeln!(out, "  Worktrees:");
        render_ascii_table(out, "  ", &wt_headers, &wt_rows);
    }

    let _ = writeln!(out);
    if st.branch_list_failed {
        let _ = writeln!(out, "  Branches: unknown (branch list check failed)");
    } else if st.branches.is_empty() {
        let _ = writeln!(out, "  Branches: none (unborn)");
    } else {
        let branch_ids_with_findings: BTreeSet<&str> = st
            .findings
            .iter()
            .filter(|f| f.severity != Severity::Ok)
            .filter_map(|f| f.branch.as_ref().map(|b| b.branch_id.as_str()))
            .collect();

        let visible_branches: Vec<&BranchOverview> = if verbose {
            st.branches.iter().collect()
        } else {
            st.branches
                .iter()
                .filter(|br| {
                    branch_ids_with_findings.contains(br.meta.branch_id.as_str())
                        || br.meta.worktree_id.is_some()
                        || br.worktree_list_unknown
                        || (include_base
                            && matches!(
                                br.vs_base,
                                BaseComparison::Compared(BaseAheadBehind { ahead, .. }) if ahead > 0
                            ))
                })
                .collect()
        };
        let hidden_branches = st.branches.len().saturating_sub(visible_branches.len());

        let _ = writeln!(out, "  Branches:");
        if !visible_branches.is_empty() {
            let mut br_headers = vec![
                "BRANCH",
                "CHECKED OUT",
                "UPSTREAM",
                "OUTSIDE CACHED",
                "TIP COMMITTED",
            ];
            if include_base {
                br_headers.push("VS BASE");
            }
            let mut br_rows: Vec<Vec<String>> = Vec::with_capacity(visible_branches.len());
            for br in visible_branches {
                let checked_out = if br.worktree_list_unknown {
                    "unknown".to_owned()
                } else {
                    br.meta
                        .worktree_id
                        .clone()
                        .unwrap_or_else(|| "-".to_owned())
                };
                let upstream = if br.has_upstream { "yes" } else { "no" }.to_owned();
                let mut row = vec![
                    format_overview_branch_cell(br),
                    checked_out,
                    upstream,
                    format_outside_cached_cell(br.outside_cached),
                    format_tip_committed_cell(br.tip_committed, now_unix),
                ];
                if include_base {
                    row.push(format_vs_base_cell(br.vs_base));
                }
                br_rows.push(row);
            }

            render_ascii_table(out, "  ", &br_headers, &br_rows);
        }
        if hidden_branches > 0 {
            let _ = writeln!(
                out,
                "  {hidden_branches} more branch(es) without findings (use --verbose)"
            );
        }
    }

    let _ = writeln!(out);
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
        render_detailed_human_report(report, true, use_color)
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
        EvidenceCode::IgnoredPossibleLocalConfig => {
            if !redacted && !f.local_config_names.is_empty() {
                let sanitized: Vec<String> = f
                    .local_config_names
                    .iter()
                    .map(|name| sanitize_table_cell(name))
                    .collect();
                let total = f.count.unwrap_or(sanitized.len());
                if sanitized.len() == 1 && total == 1 {
                    format!("looks like local config: {} (ignored file)", sanitized[0])
                } else {
                    let shown: Vec<&str> = sanitized.iter().take(3).map(String::as_str).collect();
                    let extra = sanitized.len().saturating_sub(shown.len());
                    let names_str = if extra > 0 {
                        format!("{}, +{extra} more", shown.join(", "))
                    } else {
                        shown.join(", ")
                    };
                    format!(
                        "looks like local config: {names_str} ({total} ignored {})",
                        plural(total, "file", "files")
                    )
                }
            } else if let Some(n) = f.count {
                if n == 1 {
                    "1 ignored file looks like local config".to_owned()
                } else {
                    format!("{n} ignored files look like local config")
                }
            } else {
                evidence_base_phrase(f.code).to_owned()
            }
        }
        EvidenceCode::IgnoredUnclassifiedPresent => match f.count {
            Some(n) => format!("{n} other ignored {}", plural(n, "file", "files")),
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

/// What both views say about a registration whose folder no longer holds its checkout.
/// A branch's commits are counted where the branch is listed.
fn replaced_registration_phrase(wt: &WorktreeReport, redacted: bool) -> String {
    // Nothing shows that another repository's checkout ever took over: a copied repository
    // lists folders that never held its own.
    let (lead, holds) = match wt.replaced {
        Some(Replacement::OtherRepository) => (
            "this registration points to another repository's checkout",
            "it records",
        ),
        Some(Replacement::NotACheckout) => {
            ("this folder is no longer a checkout", "the old one had")
        }
        _ => (
            "another checkout now sits in this folder",
            "the old one had",
        ),
    };
    let unpushed = wt
        .findings
        .iter()
        .find(|f| f.code == EvidenceCode::DetachedTipOutsideCachedRefs)
        .and_then(|f| f.commit_count);
    match (unpushed, &wt.head) {
        (Some(n), _) => format!(
            "{lead}; {holds} {n} {} not on any remote (detached, stale registration)",
            plural(n, "commit", "commits")
        ),
        (None, WorktreeHead::Branch(br)) => {
            let was = if wt.replaced == Some(Replacement::OtherRepository) {
                "it records"
            } else {
                "the old one was on"
            };
            format!(
                "{lead}; {was} branch {} (stale registration)",
                branch_display_name(br, redacted)
            )
        }
        _ => format!("{lead} (stale registration)"),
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
            "no upstream set, 0 commits not on any remote".to_owned()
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

fn format_short_processes(procs: &[ProcessInfo], proc_status: CollectorStatus) -> String {
    let mut parts = Vec::new();
    for proc in procs.iter().take(3) {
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
    let extra = procs.len().saturating_sub(3);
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
    if let Some(ref main_path) = st.main_worktree_path
        && let Some(idx) = st
            .worktrees
            .iter()
            .position(|w| !w.stale && w.canon_path.as_ref().is_some_and(|cp| cp == main_path))
    {
        return Some(idx);
    }
    if let Some(idx) = st.worktrees.iter().position(|w| w.bare) {
        return Some(idx);
    }
    st.worktrees.iter().position(|w| !w.stale)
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

fn render_short_human_report(report: &Report, use_color: bool) -> String {
    let path_ctx = PathDisplayContext::from_report(report);
    let mut out = String::new();

    let repo_word = plural(report.summary.stores_scanned, "repo", "repos");
    let wt_word = plural(report.summary.worktrees_scanned, "worktree", "worktrees");

    if !report.redacted && path_ctx.roots.len() == 1 {
        let root_str = path_ctx.roots[0].to_string_lossy();
        let root_display = format_display_path(&root_str, true, &[], &path_ctx.home_dirs);
        let _ = writeln!(
            out,
            "Straytree · {root_display} · {} {repo_word}, {} {wt_word}",
            report.summary.stores_scanned, report.summary.worktrees_scanned
        );
    } else {
        let _ = writeln!(
            out,
            "Straytree · {} {repo_word}, {} {wt_word}",
            report.summary.stores_scanned, report.summary.worktrees_scanned
        );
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

    let mut needs_look: Vec<(String, String)> = Vec::new();
    let mut couldnt_check: Vec<(String, String)> = Vec::new();
    let mut nothing_found: Vec<(String, String)> = Vec::new();
    let mut nothing_found_has_collector_facts = false;

    let compared_with_remotes = report.stores.iter().any(used_cached_refs);
    let mut has_skipped_files = false;
    let mut has_unpushed_finding = false;
    let mut has_process_unavailable = false;

    for st in &report.stores {
        let anchor_idx = store_anchor_worktree_index(st);
        let wt_id_to_idx: BTreeMap<&str, usize> = st
            .worktrees
            .iter()
            .enumerate()
            .map(|(i, w)| (w.worktree_id.as_str(), i))
            .collect();

        let mut wt_review: Vec<Vec<String>> = vec![Vec::new(); st.worktrees.len()];
        let mut wt_unknown: Vec<Vec<String>> = vec![Vec::new(); st.worktrees.len()];
        let mut wt_has_detached_phrase: Vec<bool> = vec![false; st.worktrees.len()];
        let mut wt_has_inaccessible: Vec<bool> = vec![false; st.worktrees.len()];

        let mut store_only_review: Vec<String> = Vec::new();
        let mut store_only_unknown: Vec<String> = Vec::new();

        // Non-checked-out branches keyed by branch_id (preserving deterministic br-NN order).
        struct UncheckedBranchEntry {
            label: String,
            review: Vec<String>,
            unknown: Vec<String>,
            vs_base: BaseComparison,
        }
        let branch_vs_base: BTreeMap<&str, BaseComparison> = st
            .branches
            .iter()
            .map(|b| (b.meta.branch_id.as_str(), b.vs_base))
            .collect();
        let mut unchecked_branches: BTreeMap<String, UncheckedBranchEntry> = BTreeMap::new();

        // 1. Worktree-scoped findings
        for (idx, wt) in st.worktrees.iter().enumerate() {
            for f in &wt.findings {
                if f.severity == Severity::Ok {
                    continue;
                }
                if f.code == EvidenceCode::DetachedTipOutsideCachedRefs {
                    has_unpushed_finding |= st.may_have_cached_remote_refs;
                    wt_has_detached_phrase[idx] = true;
                }
                if f.code == EvidenceCode::InaccessiblePath {
                    wt_has_inaccessible[idx] = true;
                }
                if f.code == EvidenceCode::ProcessInspectionUnavailable {
                    has_process_unavailable = true;
                }
                let phrase = if f.code == EvidenceCode::LiveProcessInWorktree
                    && !wt.live_processes.is_empty()
                {
                    format_short_processes(&wt.live_processes, report.collectors.processes)
                } else if status_not_run(wt, f) {
                    FOLDER_UNCONFIRMED.to_owned()
                } else if f.failure_context == Some(FailureContext::StatusSkippedRepoFilter) {
                    has_skipped_files = true;
                    // The repository's own filter skips the whole check; a submodule's does not.
                    if wt.inspection == WorktreeInspection::SkippedRepoFilter {
                        format_finding_plain(f, report.redacted, true, false)
                    } else {
                        SUBMODULE_FILES_SKIPPED.to_owned()
                    }
                } else {
                    format_finding_plain(f, report.redacted, true, false)
                };
                match f.severity {
                    Severity::Review => wt_review[idx].push(phrase),
                    Severity::Unknown => wt_unknown[idx].push(phrase),
                    Severity::Ok => {}
                }
            }
            if wt.weight_incomplete && !wt.bare && !wt.stale {
                if wt.reclaimable_cache_bytes > 0 {
                    wt_unknown[idx].push(format!(
                        "{} cache (incomplete)",
                        format_bytes(wt.reclaimable_cache_bytes)
                    ));
                } else if !wt_has_inaccessible[idx] {
                    wt_unknown[idx].push("cache size incomplete".to_owned());
                }
            }
        }

        // 2. Store-scoped findings (branch-scoped and repo-wide)
        let repo_short = short_store_name(st, &path_ctx, report.redacted);
        for f in &st.findings {
            if f.severity == Severity::Ok {
                continue;
            }
            if f.code == EvidenceCode::BranchOutsideCachedRefs {
                has_unpushed_finding |= st.may_have_cached_remote_refs;
                // The missing-upstream phrase for this branch already gives the count.
                let id = f.branch.as_ref().map(|b| &b.branch_id);
                if st.findings.iter().any(|other| {
                    other.code == EvidenceCode::BranchMissingUpstream
                        && other.branch.as_ref().map(|b| &b.branch_id) == id
                }) {
                    continue;
                }
            }
            if f.code == EvidenceCode::ProcessInspectionUnavailable {
                has_process_unavailable = true;
            }

            if let Some(ref br) = f.branch {
                if let Some(wt_id) = br.worktree_id.as_deref()
                    && let Some(&idx) = wt_id_to_idx.get(wt_id)
                {
                    let phrase = if f.code == EvidenceCode::BranchMissingUpstream {
                        format_short_missing_upstream(st, br, report.redacted, true)
                    } else {
                        format_finding_plain(f, report.redacted, true, false)
                    };
                    match f.severity {
                        Severity::Review => wt_review[idx].push(phrase),
                        Severity::Unknown => wt_unknown[idx].push(phrase),
                        Severity::Ok => {}
                    }
                } else {
                    let br_name = branch_display_name(br, report.redacted);
                    let entry = unchecked_branches
                        .entry(br.branch_id.clone())
                        .or_insert_with(|| UncheckedBranchEntry {
                            label: format!("{repo_short} · branch {br_name}"),
                            review: Vec::new(),
                            unknown: Vec::new(),
                            vs_base: branch_vs_base
                                .get(br.branch_id.as_str())
                                .copied()
                                .unwrap_or(BaseComparison::NotRequested),
                        });
                    let phrase = if f.code == EvidenceCode::BranchMissingUpstream {
                        format_short_missing_upstream(st, br, report.redacted, false)
                    } else {
                        format_finding_plain(f, report.redacted, false, false)
                    };
                    match f.severity {
                        Severity::Review => entry.review.push(phrase),
                        Severity::Unknown => entry.unknown.push(phrase),
                        Severity::Ok => {}
                    }
                }
            } else if let Some(idx) = anchor_idx {
                let phrase = format_finding_plain(f, report.redacted, false, true);
                match f.severity {
                    Severity::Review => wt_review[idx].push(phrase),
                    Severity::Unknown => wt_unknown[idx].push(phrase),
                    Severity::Ok => {}
                }
            } else {
                let phrase = format_finding_plain(f, report.redacted, false, false);
                match f.severity {
                    Severity::Review => store_only_review.push(phrase),
                    Severity::Unknown => store_only_unknown.push(phrase),
                    Severity::Ok => {}
                }
            }
        }

        // A moved folder is one worktree: show it once, at its new path, and name the
        // old one there.
        for (old, wt) in st.worktrees.iter().enumerate() {
            if let Some(&new) = wt.moved_to.as_deref().and_then(|id| wt_id_to_idx.get(id)) {
                let from = short_worktree_name(st, wt, &path_ctx, report.redacted);
                wt_review[old].clear();
                wt_review[new].insert(
                    0,
                    format!("folder moved here from {from} (stale registration)"),
                );
            }
        }

        // A replaced registration says so, in the row of its folder's checkout where this
        // store has one. One that was moved rather than lost was dealt with above.
        for (old, wt) in st.worktrees.iter().enumerate() {
            if wt.replaced.is_none() || wt.moved_to.is_some() {
                continue;
            }
            let now = wt
                .replaced_by
                .as_deref()
                .and_then(|id| wt_id_to_idx.get(id))
                .map_or(old, |&now| now);
            wt_review[old].clear();
            wt_review[now].push(replaced_registration_phrase(wt, report.redacted));
            wt_has_detached_phrase[now] |= wt_has_detached_phrase[old];
            let which = if wt.replaced == Some(Replacement::OtherRepository) {
                "stale"
            } else {
                "old"
            };
            for phrase in std::mem::take(&mut wt_unknown[old]) {
                wt_unknown[now].push(format!("{which} registration: {phrase}"));
            }
        }

        // 3. Emit worktree rows into the appropriate groups
        let include_weight = report.collectors.weight != CollectorStatus::NotRequested;
        let include_base = report.collectors.base != CollectorStatus::NotRequested;

        for (idx, wt) in st.worktrees.iter().enumerate() {
            if (wt.moved_to.is_some() || wt.replaced_by.is_some())
                && wt_review[idx].is_empty()
                && wt_unknown[idx].is_empty()
            {
                continue;
            }
            let label = short_worktree_name(st, wt, &path_ctx, report.redacted);
            let mut extra_tags: Vec<String> = Vec::new();
            if wt.bare {
                extra_tags.push("bare repo".to_owned());
            }
            if wt.outside_scan_root {
                extra_tags.push("outside scan root".to_owned());
            }
            if wt.detached && !wt_has_detached_phrase[idx] {
                extra_tags.push("detached".to_owned());
            }

            let mut collector_facts: Vec<String> = Vec::new();
            if include_weight
                && !wt.bare
                && !wt.stale
                && !wt.weight_incomplete
                && wt.reclaimable_cache_bytes > 0
            {
                collector_facts.push(format!(
                    "{} cache",
                    format_bytes(wt.reclaimable_cache_bytes)
                ));
            }
            if include_base && !wt.bare && !wt.stale {
                if let Some(vs) =
                    format_short_vs_base(wt.vs_base, report.base_label.as_deref(), report.redacted)
                {
                    collector_facts.push(vs);
                } else if anchor_idx == Some(idx) && st.base_status == BaseStoreStatus::NotPresent {
                    if report.redacted {
                        collector_facts.push("caller-supplied base not present".to_owned());
                    } else if let Some(ref b) = report.base_label {
                        collector_facts
                            .push(format!("base {} not present", sanitize_table_cell(b)));
                    }
                }
            }

            let has_rev = !wt_review[idx].is_empty();
            let has_unk = !wt_unknown[idx].is_empty();

            if has_rev {
                let mut parts = wt_review[idx].clone();
                parts.extend(extra_tags.iter().cloned());
                parts.extend(collector_facts.iter().cloned());
                needs_look.push((label.clone(), parts.join(" · ")));
            }
            if has_unk {
                let mut parts = wt_unknown[idx].clone();
                if !has_rev {
                    parts.extend(extra_tags.iter().cloned());
                    parts.extend(collector_facts.iter().cloned());
                }
                couldnt_check.push((label.clone(), parts.join(" · ")));
            }
            if !has_rev && !has_unk {
                if !collector_facts.is_empty() {
                    nothing_found_has_collector_facts = true;
                }
                let mut parts = extra_tags;
                parts.extend(collector_facts);
                nothing_found.push((label, parts.join(" · ")));
            }
        }

        // 4. Emit store-only rows (when store had no anchor worktree)
        if !store_only_review.is_empty() {
            needs_look.push((repo_short.clone(), store_only_review.join(" · ")));
        }
        if !store_only_unknown.is_empty() {
            couldnt_check.push((repo_short.clone(), store_only_unknown.join(" · ")));
        }

        // 5. Emit unchecked-out branches that have review or unknown findings
        for entry in unchecked_branches.into_values() {
            let base_fact = if include_base {
                format_short_vs_base(entry.vs_base, report.base_label.as_deref(), report.redacted)
            } else {
                None
            };
            if !entry.review.is_empty() {
                let mut parts = entry.review;
                if let Some(ref bf) = base_fact {
                    parts.push(bf.clone());
                }
                needs_look.push((entry.label.clone(), parts.join(" · ")));
            }
            if !entry.unknown.is_empty() {
                let mut parts = entry.unknown;
                if let Some(ref bf) = base_fact {
                    parts.push(bf.clone());
                }
                couldnt_check.push((entry.label, parts.join(" · ")));
            }
        }
    }

    // 6. Unscoped errors
    for err in &report.unscoped_errors {
        if err.severity == Severity::Ok {
            continue;
        }
        if err.code == EvidenceCode::ProcessInspectionUnavailable {
            has_process_unavailable = true;
        }
        let phrase = format_finding_plain(err, report.redacted, false, false);
        match err.severity {
            Severity::Review => needs_look.push(("scan root".to_owned(), phrase)),
            Severity::Unknown => couldnt_check.push(("scan root".to_owned(), phrase)),
            Severity::Ok => {}
        }
    }

    if report.collectors.processes == CollectorStatus::Incomplete && !has_process_unavailable {
        couldnt_check.push((
            "scan root".to_owned(),
            "process check incomplete".to_owned(),
        ));
    }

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
        render_aligned_rows(&mut out, &needs_look);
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
        render_aligned_rows(&mut out, &couldnt_check);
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
            if nothing_found_has_collector_facts || nothing_found.len() <= 5 {
                render_aligned_rows(&mut out, &nothing_found);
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

    // Footer: relevant caveats once, sessions caveat always, summary line, More hint
    let _ = writeln!(out);
    if compared_with_remotes {
        let squash = if has_unpushed_finding {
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
    if has_skipped_files {
        let _ = writeln!(
            out,
            "Straytree doesn't run programs a repository names for Git. If you trust a skipped repository and its submodules, run git status there."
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
    let _ = writeln!(
        out,
        "{} {} · {} couldn't check · {} nothing found (exit {})",
        needs_look.len(),
        plural(needs_look.len(), "needs a look", "need a look"),
        couldnt_check.len(),
        nothing_found.len(),
        report.exit_code
    );
    let _ = writeln!(
        out,
        "More: --verbose for details and commands, --json for tools, --help for other options."
    );

    out
}

fn render_detailed_human_report(report: &Report, verbose: bool, use_color: bool) -> String {
    let path_ctx = PathDisplayContext::from_report(report);
    let mut out = String::new();
    let _ = writeln!(out, "Straytree (read-only, local cache only)");
    if !report.redacted && !path_ctx.roots.is_empty() {
        if path_ctx.roots.len() == 1 {
            let _ = writeln!(
                out,
                "Root: {}",
                sanitize_table_cell(&path_ctx.roots[0].to_string_lossy())
            );
        } else {
            for (idx, root) in path_ctx.roots.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "Root [{}]: {}",
                    idx + 1,
                    sanitize_table_cell(&root.to_string_lossy())
                );
            }
        }
    }

    let detached_total = report
        .stores
        .iter()
        .flat_map(|s| &s.worktrees)
        .filter(|w| w.detached)
        .count();

    let weight_hdr = match report.collectors.weight {
        CollectorStatus::NotRequested => "not checked".to_owned(),
        CollectorStatus::Completed => format_bytes(report.summary.reclaimable_cache_bytes),
        CollectorStatus::Incomplete => {
            format!(
                "{} (incomplete)",
                format_bytes(report.summary.reclaimable_cache_bytes)
            )
        }
    };
    let proc_hdr = match report.collectors.processes {
        CollectorStatus::NotRequested => "not checked".to_owned(),
        CollectorStatus::Completed => {
            format!("{} matched by cwd", report.summary.live_processes)
        }
        CollectorStatus::Incomplete => {
            format!(
                "incomplete ({} matched by cwd)",
                report.summary.live_processes
            )
        }
    };

    if let Some(ref base_label) = report.base_label {
        let _ = writeln!(
            out,
            "Stores: {} | Worktrees: {} ({} outside scan root, {} detached) | Cache dirs: {weight_hdr} | Processes/ports: {proc_hdr}",
            report.summary.stores_scanned,
            report.summary.worktrees_scanned,
            report.summary.worktrees_outside_root,
            detached_total
        );
        let _ = writeln!(
            out,
            "Base comparison: {base_label} (informational, cached refs only)\n"
        );
    } else {
        let _ = writeln!(
            out,
            "Stores: {} | Worktrees: {} ({} outside scan root, {} detached) | Cache dirs: {weight_hdr} | Processes/ports: {proc_hdr}\n",
            report.summary.stores_scanned,
            report.summary.worktrees_scanned,
            report.summary.worktrees_outside_root,
            detached_total
        );
    }

    let mut ordered = report.stores.clone();
    ordered.sort_by_key(|s| s.status);

    let expand_ok_stores = verbose;
    let mut printed_store_block = false;
    let mut ok_stores: Vec<&StoreReport> = Vec::new();

    for st in &ordered {
        if !expand_ok_stores && st.status == Severity::Ok {
            ok_stores.push(st);
            continue;
        }
        if printed_store_block {
            let _ = writeln!(out);
        }
        printed_store_block = true;
        let label = store_label(st, &path_ctx);
        let fetch_str = st
            .last_fetch_age_days
            .map(|d| format!(", last fetch {d}d ago"))
            .unwrap_or_default();
        let stash_str = match st.stashes {
            Some(n) => format!("{n} stash(es)"),
            None => "stashes unknown".to_owned(),
        };
        let wt_summary = format_store_worktree_summary(st);
        let (st_review, st_unknown) = count_store_findings(st);
        let _ = writeln!(
            out,
            "{} {} — {wt_summary}, {stash_str}{fetch_str} | findings: {st_review} review, {st_unknown} unknown",
            color_badge(st.status, use_color),
            label,
        );
        render_store_overview(&mut out, report, st, verbose, &path_ctx);
        for f in &st.findings {
            if !verbose && f.severity == Severity::Ok {
                continue;
            }
            let detail = format_finding_detail(f);
            let hint = format_store_next_check(st, f);
            let scope = match &f.branch {
                Some(br) => format_branch_prefix(br),
                None => "store".to_owned(),
            };
            let _ = writeln!(out, "  - {scope}: {} ({detail}){hint}", f.code.as_str());
        }
        for wt in &st.worktrees {
            let wt_label = worktree_label(wt, &path_ctx);
            let tags = worktree_tags(wt);
            let inspection = effective_inspection(wt);
            if verbose {
                let cache_val = match report.collectors.weight {
                    CollectorStatus::NotRequested => "not checked".to_owned(),
                    CollectorStatus::Completed | CollectorStatus::Incomplete => {
                        if wt.bare || wt.stale {
                            "n/a".to_owned()
                        } else if wt.weight_incomplete {
                            format!("{} (incomplete)", format_bytes(wt.reclaimable_cache_bytes))
                        } else {
                            format_bytes(wt.reclaimable_cache_bytes)
                        }
                    }
                };
                let proc_val = match report.collectors.processes {
                    CollectorStatus::NotRequested => "not checked".to_owned(),
                    CollectorStatus::Completed => {
                        if wt.bare || wt.stale {
                            "n/a".to_owned()
                        } else {
                            wt.live_process_count.to_string()
                        }
                    }
                    CollectorStatus::Incomplete => {
                        if wt.bare || wt.stale {
                            "n/a".to_owned()
                        } else {
                            format!("{} (incomplete)", wt.live_process_count)
                        }
                    }
                };
                let wt_status = format_verbose_worktree_status(wt);
                let _ = writeln!(
                    out,
                    "  * {wt_label}{tags} | status={wt_status} | outside={} | cache_dirs={cache_val} | cwd_processes={proc_val}",
                    wt.outside_scan_root
                );
            }

            let mut printed_wt_finding = false;
            for f in &wt.findings {
                if !verbose && f.severity == Severity::Ok {
                    continue;
                }
                printed_wt_finding = true;
                let mut detail = format_finding_detail(f);
                if status_not_run(wt, f) {
                    detail = format!("{FOLDER_UNCONFIRMED}; {}", f.certainty.as_str());
                }
                if f.code == EvidenceCode::StaleWorktreeRegistration
                    && let Some(new) = st
                        .worktrees
                        .iter()
                        .find(|w| wt.moved_to.as_deref() == Some(w.worktree_id.as_str()))
                {
                    detail = format!(
                        "folder moved to {}; {detail}",
                        worktree_label(new, &path_ctx)
                    );
                }
                if f.code == EvidenceCode::StaleWorktreeRegistration
                    && wt.replaced.is_some()
                    && wt.moved_to.is_none()
                {
                    let now = st
                        .worktrees
                        .iter()
                        .find(|w| wt.replaced_by.as_deref() == Some(w.worktree_id.as_str()))
                        .map(|now| {
                            format!("; the folder is now {}", worktree_label(now, &path_ctx))
                        })
                        .unwrap_or_default();
                    detail = format!(
                        "{}{now}; {detail}",
                        replaced_registration_phrase(wt, report.redacted)
                    );
                }
                let hint = format_worktree_next_check(st, wt, f);
                let _ = writeln!(
                    out,
                    "  - {wt_label}{tags}: {} ({detail}){hint}",
                    f.code.as_str()
                );
                if f.code == EvidenceCode::LiveProcessInWorktree {
                    for proc in &wt.live_processes {
                        let cmd = if proc.command.is_empty() {
                            "unknown"
                        } else {
                            proc.command.as_str()
                        };
                        if !proc.ports.is_empty() {
                            let ports = proc
                                .ports
                                .iter()
                                .map(u16::to_string)
                                .collect::<Vec<_>>()
                                .join(", ");
                            let _ = writeln!(
                                out,
                                "      cwd match: {cmd} (pid {}, ports: {ports})",
                                proc.pid
                            );
                        } else if report.collectors.processes == CollectorStatus::Incomplete {
                            let _ = writeln!(
                                out,
                                "      cwd match: {cmd} (pid {}, ports: unknown)",
                                proc.pid
                            );
                        } else {
                            let _ = writeln!(out, "      cwd match: {cmd} (pid {})", proc.pid);
                        }
                    }
                }
            }

            if !verbose && !printed_wt_finding {
                match inspection {
                    WorktreeInspection::SkippedBare => {
                        let _ = writeln!(
                            out,
                            "  - {wt_label}{tags}: skipped (bare repository, no working tree)"
                        );
                    }
                    WorktreeInspection::SkippedStale => {
                        let _ = writeln!(
                            out,
                            "  - {wt_label}{tags}: skipped (stale worktree registration)"
                        );
                    }
                    WorktreeInspection::SkippedRepoFilter => {
                        let _ =
                            writeln!(out, "  - {wt_label}{tags}: skipped (configured git filter)");
                    }
                    WorktreeInspection::StatusFailed => {
                        let _ = writeln!(out, "  - {wt_label}{tags}: incomplete (status failed)");
                    }
                    WorktreeInspection::Unconfirmed => {
                        let _ = writeln!(
                            out,
                            "  - {wt_label}{tags}: incomplete (folder not confirmed)"
                        );
                    }
                    WorktreeInspection::Inspected => {
                        let summary = format_clean_worktree_summary(wt);
                        let _ = writeln!(out, "  - {wt_label}{tags}: {summary}");
                    }
                }
            }
        }
    }

    if !expand_ok_stores && !ok_stores.is_empty() {
        if printed_store_block {
            let _ = writeln!(out);
        }
        let _ = writeln!(
            out,
            "{} {} clean store(s) inspected with no review/unknown findings (use --verbose for full details):",
            color_badge(Severity::Ok, use_color),
            ok_stores.len()
        );
        for st in ok_stores {
            let st_label = store_label(st, &path_ctx);
            if st.worktrees.is_empty() {
                let _ = writeln!(out, "  - {st_label}: 0 worktrees");
            } else {
                let entries = st
                    .worktrees
                    .iter()
                    .map(|wt| format_compact_ok_worktree(wt, &path_ctx))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "  - {st_label}: {entries}");
            }
        }
    }

    if !report.unscoped_errors.is_empty() {
        let _ = writeln!(
            out,
            "\n{} {} unscoped error(s)",
            color_badge(Severity::Unknown, use_color),
            report.unscoped_errors.len()
        );
        for err in &report.unscoped_errors {
            let detail = format_finding_detail(err);
            let hint = format_unscoped_next_check(err);
            let _ = writeln!(out, "  - scan: {} ({detail}){hint}", err.code.as_str());
        }
    }

    let mut total_review_findings = 0usize;
    let mut review_in_unknown_stores = 0usize;
    let mut unknown_stores_with_review = 0usize;
    let mut total_unknown_findings = 0usize;
    let mut unscoped_unknown = 0usize;

    for st in &report.stores {
        let (st_review, st_unknown) = count_store_findings(st);
        total_review_findings += st_review;
        total_unknown_findings += st_unknown;
        if st.status == Severity::Unknown && st_review > 0 {
            review_in_unknown_stores += st_review;
            unknown_stores_with_review += 1;
        }
    }
    for err in &report.unscoped_errors {
        match err.severity {
            Severity::Review => total_review_findings += 1,
            Severity::Unknown => {
                total_unknown_findings += 1;
                unscoped_unknown += 1;
            }
            Severity::Ok => {}
        }
    }

    let review_summary = if review_in_unknown_stores > 0 {
        format!(
            "{total_review_findings} review ({review_in_unknown_stores} within {unknown_stores_with_review} incomplete {})",
            plural(unknown_stores_with_review, "store", "stores")
        )
    } else {
        format!("{total_review_findings} review")
    };
    let unknown_summary = if unscoped_unknown > 0 {
        format!("{total_unknown_findings} unknown ({unscoped_unknown} unscoped)")
    } else {
        format!("{total_unknown_findings} unknown")
    };

    let _ = writeln!(out, "\nSummary (exit {}):", report.exit_code);
    let _ = writeln!(
        out,
        "  Store statuses: {} ok, {} review, {} incomplete (unknown)",
        report.summary.ok, report.summary.review, report.summary.unknown
    );
    let _ = writeln!(out, "  Findings: {review_summary}, {unknown_summary}");

    if report.redacted && !report.stores.is_empty() {
        let _ = writeln!(
            out,
            "IDs (store-NN, wt-NN, br-NN) are positional for this scan only and renumber when repositories, worktrees or branches are added or removed."
        );
        let _ = writeln!(
            out,
            "To map them, run the same command locally without --redact: {}",
            reconstruct_unredacted_command(report, verbose.then_some("--verbose"))
        );
    }

    let _ = writeln!(
        out,
        "Agent sessions: not checked — Straytree has no session evidence; a clean row does not show a worktree is unused."
    );
    let _ = writeln!(
        out,
        "Tip committed: committer date of the tip commit from local Git metadata, not activity evidence."
    );
    if report.base_label.is_some() {
        let _ = writeln!(
            out,
            "VS BASE uses cached refs only; 'not contained' may still be squash-merged or a stale fetch."
        );
    }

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
        format_overview_path_cell, format_relative_age, format_short_missing_upstream,
        sanitize_table_cell, store_label,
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
        assert_eq!(format_relative_age(now, now), "0s");
        assert_eq!(format_relative_age(now - 45, now), "45s");
        assert_eq!(format_relative_age(now - 60, now), "1m");
        assert_eq!(format_relative_age(now - 3599, now), "59m");
        assert_eq!(format_relative_age(now - 3 * 3600, now), "3h");
        assert_eq!(format_relative_age(now - 14 * 86_400, now), "14d");
        assert_eq!(format_relative_age(now - 2 * 365 * 86_400, now), "2y");
        assert_eq!(format_relative_age(now + 1, now), "future (clock skew?)");
        assert_eq!(
            format_relative_age(now + 86_400, now),
            "future (clock skew?)"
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
        };

        let path_ctx = PathDisplayContext {
            roots: vec![PathBuf::from(dirty_root)],
            home_dirs: Vec::new(),
        };
        let hdr = store_label(&st, &path_ctx);
        let cell = format_overview_path_cell(&wt, &path_ctx);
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
        };
        let phrase = |st: &StoreReport| format_short_missing_upstream(st, &meta, true, false);
        let zero = "no upstream set, 0 commits not on any remote";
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
