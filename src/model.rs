use serde::{Serialize, Serializer};

pub const SCHEMA_VERSION: &str = "0.3";
pub const GENERATOR_NAME: &str = "straytree";
pub const GENERATOR_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GeneratorInfo {
    pub name: &'static str,
    pub version: &'static str,
}

impl Default for GeneratorInfo {
    fn default() -> Self {
        Self {
            name: GENERATOR_NAME,
            version: GENERATOR_VERSION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentityInfo {
    pub algorithm: &'static str,
    pub key_check: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanScope {
    pub root_count: usize,
    pub roots: Option<Vec<String>>,
    pub root_keys: Option<Vec<String>>,
    pub config_digest: Option<String>,
    pub digest_kind: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorStatus {
    NotRequested,
    Completed,
    Incomplete,
}

impl CollectorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CollectorStatus::NotRequested => "not_requested",
            CollectorStatus::Completed => "completed",
            CollectorStatus::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CollectorSummary {
    pub git: CollectorStatus,
    pub weight: CollectorStatus,
    pub processes: CollectorStatus,
    pub base: CollectorStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Unknown,
    Review,
    Ok,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Unknown => "unknown",
            Severity::Review => "review",
            Severity::Ok => "ok",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Certainty {
    Confirmed,
    LocalCacheOnly,
    UncertainMayBeSquashMergedOrStaleFetch,
    Heuristic,
    Unavailable,
}

impl Certainty {
    pub fn as_str(self) -> &'static str {
        match self {
            Certainty::Confirmed => "confirmed",
            Certainty::LocalCacheOnly => "local_cache_only",
            Certainty::UncertainMayBeSquashMergedOrStaleFetch => {
                "uncertain_may_be_squash_merged_or_stale_fetch"
            }
            Certainty::Heuristic => "heuristic",
            Certainty::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCode {
    DirtyWorktree,
    DetachedTipOutsideCachedRefs,
    DetachedHeadCleanOnCachedRef,
    BranchOutsideCachedRefs,
    BranchMissingUpstream,
    UnbornBranch,
    StaleWorktreeRegistration,
    SharedStashPresent,
    IgnoredPossibleLocalConfig,
    IgnoredUnclassifiedPresent,
    LiveProcessInWorktree,
    MissingRemote,
    MissingFetchRefspec,
    InaccessiblePath,
    GitCommandFailed,
    ProcessInspectionUnavailable,
}

impl EvidenceCode {
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceCode::DirtyWorktree => "dirty_worktree",
            EvidenceCode::DetachedTipOutsideCachedRefs => "detached_tip_outside_cached_refs",
            EvidenceCode::DetachedHeadCleanOnCachedRef => "detached_head_clean_on_cached_ref",
            EvidenceCode::BranchOutsideCachedRefs => "branch_outside_cached_refs",
            EvidenceCode::BranchMissingUpstream => "branch_missing_upstream",
            EvidenceCode::UnbornBranch => "unborn_branch",
            EvidenceCode::StaleWorktreeRegistration => "stale_worktree_registration",
            EvidenceCode::SharedStashPresent => "shared_stash_present",
            EvidenceCode::IgnoredPossibleLocalConfig => "ignored_possible_local_config",
            EvidenceCode::IgnoredUnclassifiedPresent => "ignored_unclassified_present",
            EvidenceCode::LiveProcessInWorktree => "live_process_in_worktree",
            EvidenceCode::MissingRemote => "missing_remote",
            EvidenceCode::MissingFetchRefspec => "missing_fetch_refspec",
            EvidenceCode::InaccessiblePath => "inaccessible_path",
            EvidenceCode::GitCommandFailed => "git_command_failed",
            EvidenceCode::ProcessInspectionUnavailable => "process_inspection_unavailable",
        }
    }

    /// Strictly read-only, generic next inspection hint (never authorizes deletion
    /// and never embeds repo paths or branch names).
    pub fn next_check_hint(self) -> Option<&'static str> {
        match self {
            EvidenceCode::DirtyWorktree => Some("git status --short"),
            EvidenceCode::DetachedTipOutsideCachedRefs => {
                Some("git log --oneline -5 HEAD --not --remotes")
            }
            EvidenceCode::BranchOutsideCachedRefs => {
                Some("git log --oneline --branches --not --remotes")
            }
            EvidenceCode::BranchMissingUpstream => Some("git branch -vv"),
            EvidenceCode::UnbornBranch => Some("git status"),
            EvidenceCode::StaleWorktreeRegistration => Some("git worktree list --verbose"),
            EvidenceCode::SharedStashPresent => Some("git stash list"),
            EvidenceCode::IgnoredPossibleLocalConfig => Some("git status --ignored --short"),
            EvidenceCode::LiveProcessInWorktree => Some("lsof -a -d cwd"),
            EvidenceCode::MissingRemote => Some("git remote -v"),
            EvidenceCode::MissingFetchRefspec => {
                Some("git config --get-regexp '^remote\\..*\\.fetch$'")
            }
            EvidenceCode::InaccessiblePath => Some("ls -ld <path>"),
            EvidenceCode::DetachedHeadCleanOnCachedRef
            | EvidenceCode::IgnoredUnclassifiedPresent
            | EvidenceCode::GitCommandFailed
            | EvidenceCode::ProcessInspectionUnavailable => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DirtyBreakdown {
    pub total: usize,
    pub tracked: usize,
    pub staged: usize,
    pub unstaged: usize,
    pub staged_and_unstaged: usize,
    pub conflicts: usize,
    pub untracked: usize,
    pub untracked_dirs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchMeta {
    pub branch_id: String,
    pub branch_key: Option<String>,
    pub label: Option<String>,
    pub worktree_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureContext {
    CommonDirCheck,
    RemoteListCheck,
    FetchRefspecCheck,
    StashCheck,
    WorktreeListCheck,
    BranchListCheck,
    BranchCommitCheck,
    StatusSkippedRepoFilter,
    StatusCheck,
    DetachedCommitCheck,
    BaseComparison,
    TipTimestampCheck,
    WorktreeRecordCheck,
}

impl FailureContext {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureContext::CommonDirCheck => "common_dir_check",
            FailureContext::RemoteListCheck => "remote_list_check",
            FailureContext::FetchRefspecCheck => "fetch_refspec_check",
            FailureContext::StashCheck => "stash_check",
            FailureContext::WorktreeListCheck => "worktree_list_check",
            FailureContext::BranchListCheck => "branch_list_check",
            FailureContext::BranchCommitCheck => "branch_commit_check",
            FailureContext::StatusSkippedRepoFilter => "status_skipped_repo_filter",
            FailureContext::StatusCheck => "status_check",
            FailureContext::DetachedCommitCheck => "detached_commit_check",
            FailureContext::BaseComparison => "base_comparison",
            FailureContext::TipTimestampCheck => "tip_timestamp_check",
            FailureContext::WorktreeRecordCheck => "worktree_record_check",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseAheadBehind {
    pub ahead: usize,
    pub behind: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BaseComparison {
    #[default]
    NotRequested,
    NotApplicable,
    BaseNotPresent,
    Compared(BaseAheadBehind),
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BaseStoreStatus {
    #[default]
    NotRequested,
    Resolved,
    NotPresent,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TipTimestamp {
    #[default]
    NotApplicable,
    Unix(i64),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WorktreeHead {
    #[default]
    Unknown,
    NotApplicable,
    Detached,
    Unborn,
    Branch(BranchMeta),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutsideCachedCount {
    #[default]
    NotApplicable,
    Count(usize),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchOverview {
    pub meta: BranchMeta,
    pub has_upstream: bool,
    pub worktree_list_unknown: bool,
    pub outside_cached: OutsideCachedCount,
    pub tip_committed: TipTimestamp,
    pub vs_base: BaseComparison,
    /// True when the branch ref file itself could not be read. Never serialised.
    pub ref_unreadable: bool,
}

/// Why a `BranchListCheck` finding was raised for `<common_dir>/packed-refs`. Never serialised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackedRefsIssue {
    Empty { path: Option<String> },
    DanglingSymlink { path: Option<String> },
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub code: EvidenceCode,
    pub severity: Severity,
    pub certainty: Certainty,
    pub count: Option<usize>,
    pub commit_count: Option<usize>,
    pub next_check: Option<&'static str>,
    pub dirty_breakdown: Option<DirtyBreakdown>,
    pub branch: Option<BranchMeta>,
    pub failure_context: Option<FailureContext>,
    pub worktree_record: Option<String>,
    pub local_config_names: Vec<String>,
    /// True on `BranchCommitCheck` when the branch ref itself could not be read. Never serialised.
    pub ref_unreadable: bool,
    /// Unredacted path of an unreadable branch directory on `BranchListCheck`. Never serialised.
    pub unreadable_branch_dir: Option<String>,
    /// Details for an empty or dangling-symlink `packed-refs` on `BranchListCheck`. Never serialised.
    pub packed_refs_issue: Option<PackedRefsIssue>,
}

impl Finding {
    pub fn simple(code: EvidenceCode, severity: Severity, certainty: Certainty) -> Self {
        Self {
            code,
            severity,
            certainty,
            count: None,
            commit_count: None,
            next_check: code.next_check_hint(),
            dirty_breakdown: None,
            branch: None,
            failure_context: None,
            worktree_record: None,
            local_config_names: Vec::new(),
            ref_unreadable: false,
            unreadable_branch_dir: None,
            packed_refs_issue: None,
        }
    }

    pub fn with_count(
        code: EvidenceCode,
        severity: Severity,
        certainty: Certainty,
        count: usize,
    ) -> Self {
        Self {
            code,
            severity,
            certainty,
            count: Some(count),
            commit_count: None,
            next_check: code.next_check_hint(),
            dirty_breakdown: None,
            branch: None,
            failure_context: None,
            worktree_record: None,
            local_config_names: Vec::new(),
            ref_unreadable: false,
            unreadable_branch_dir: None,
            packed_refs_issue: None,
        }
    }

    pub fn with_commits(
        code: EvidenceCode,
        severity: Severity,
        certainty: Certainty,
        commit_count: usize,
    ) -> Self {
        Self {
            code,
            severity,
            certainty,
            count: None,
            commit_count: Some(commit_count),
            next_check: code.next_check_hint(),
            dirty_breakdown: None,
            branch: None,
            failure_context: None,
            worktree_record: None,
            local_config_names: Vec::new(),
            ref_unreadable: false,
            unreadable_branch_dir: None,
            packed_refs_issue: None,
        }
    }

    pub fn with_dirty_breakdown(mut self, breakdown: DirtyBreakdown) -> Self {
        self.dirty_breakdown = Some(breakdown);
        self
    }

    pub fn with_branch(mut self, branch: BranchMeta) -> Self {
        self.branch = Some(branch);
        self
    }

    pub fn with_failure(mut self, context: FailureContext) -> Self {
        self.failure_context = Some(context);
        self
    }

    /// The finding for a Git command that failed, with the check that was running.
    pub fn git_failed(context: FailureContext) -> Self {
        Self::simple(
            EvidenceCode::GitCommandFailed,
            Severity::Unknown,
            Certainty::Unavailable,
        )
        .with_failure(context)
    }

    pub fn with_worktree_record(mut self, path: String) -> Self {
        self.worktree_record = Some(path);
        self
    }

    pub fn with_local_config_names(mut self, names: Vec<String>) -> Self {
        self.local_config_names = names;
        self
    }

    pub fn with_ref_unreadable(mut self) -> Self {
        self.ref_unreadable = true;
        self
    }

    pub fn with_unreadable_branch_dir(mut self, path: String) -> Self {
        self.unreadable_branch_dir = Some(path);
        self
    }

    pub fn with_packed_refs_issue(mut self, issue: PackedRefsIssue) -> Self {
        self.packed_refs_issue = Some(issue);
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub command: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorktreeInspection {
    #[default]
    Inspected,
    SkippedBare,
    SkippedNoCheckout,
    SkippedUnreadableCheckout,
    SkippedStale,
    SkippedRepoFilter,
    StatusFailed,
    /// The folder is not confirmed as this registration's checkout, so Git was not run in it.
    Unconfirmed,
}

/// Why an existing folder no longer holds the checkout of the registration that lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// Another checkout of this repository is there.
    SameRepository,
    OtherRepository,
    NotACheckout,
}

#[derive(Debug, Clone, Default)]
pub struct WorktreeReport {
    pub worktree_id: String,
    pub worktree_key: Option<String>,
    pub path: Option<String>,
    pub outside_scan_root: bool,
    pub bare: bool,
    pub detached: bool,
    pub stale: bool,
    pub reclaimable_cache_bytes: u64,
    pub live_process_count: usize,
    pub live_processes: Vec<ProcessInfo>,
    pub findings: Vec<Finding>,
    pub canon_path: Option<std::path::PathBuf>,
    pub weight_incomplete: bool,
    pub inspection: WorktreeInspection,
    pub head: WorktreeHead,
    pub outside_cached: OutsideCachedCount,
    pub tip_committed: TipTimestamp,
    pub vs_base: BaseComparison,
    /// `worktree_id` in the same store that this missing registration's folder moved to.
    pub moved_to: Option<String>,
    pub replaced: Option<Replacement>,
    /// `worktree_id` in the same store of the checkout now in this registration's folder.
    pub replaced_by: Option<String>,
    /// `worktree_id` in the same store that stands for the same Git directory / registration.
    pub shares_registration_with: Option<String>,
    /// Whether `detached_tip_outside_cached_refs` was dropped from this entry because
    /// `shares_registration_with` carries it for the same commit ID. Never serialised.
    pub detached_commit_deduplicated: bool,
    /// The path the linked registration this entry stands for records, before any link in it
    /// is followed. Never serialised.
    pub registered: Option<std::path::PathBuf>,
    /// `path` is the registered one, which leads to a folder at some other path. Never
    /// serialised.
    pub linked: bool,
    /// The commit Git lists for this entry. Human output names it in commands where the
    /// folder is not confirmed, so `HEAD` there cannot be used. Never serialised.
    pub recorded_oid: Option<String>,
    /// The full name of the branch Git lists for this entry, where it is known. Never
    /// serialised.
    pub recorded_branch: Option<String>,
}

impl WorktreeReport {
    /// Whether this is known to be the registration's own checkout. Without that, nothing
    /// reported for it may come from running Git in the folder.
    pub fn folder_confirmed(&self) -> bool {
        !self.stale
            && !matches!(
                self.inspection,
                WorktreeInspection::Unconfirmed
                    | WorktreeInspection::SkippedNoCheckout
                    | WorktreeInspection::SkippedUnreadableCheckout
            )
    }
}

#[derive(Debug, Clone)]
pub struct StoreReport {
    pub store_id: String,
    pub store_key: Option<String>,
    pub path: Option<String>,
    pub status: Severity,
    pub last_fetch_age_days: Option<u64>,
    pub stashes: Option<usize>,
    pub worktrees: Vec<WorktreeReport>,
    pub findings: Vec<Finding>,
    pub branches: Vec<BranchOverview>,
    pub branch_list_failed: bool,
    pub worktree_list_failed: bool,
    pub base_status: BaseStoreStatus,
    /// Whether comparisons may have used cached remote refs. Refs can outlive their remote.
    pub may_have_cached_remote_refs: bool,
    pub main_worktree_path: Option<std::path::PathBuf>,
    /// True for a submodule Git directory without a checkout, whose `core.worktree` may point
    /// to a missing folder so `--verbose` commands must override `--git-dir` and `--work-tree`.
    pub needs_worktree_override: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub ok: usize,
    pub review: usize,
    pub unknown: usize,
    pub stores_scanned: usize,
    pub worktrees_scanned: usize,
    pub worktrees_outside_root: usize,
    pub reclaimable_cache_bytes: u64,
    pub live_processes: usize,
    pub unscoped_errors: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsupportedGitVersion {
    pub installed: String,
    pub minimum_required: &'static str,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub schema_version: &'static str,
    pub generator: GeneratorInfo,
    pub identity: Option<IdentityInfo>,
    pub scan_scope: ScanScope,
    pub mode: &'static str,
    pub redacted: bool,
    pub exit_code: i32,
    pub collectors: CollectorSummary,
    pub unsupported_git_version: Option<UnsupportedGitVersion>,
    pub summary: Summary,
    pub stores: Vec<StoreReport>,
    pub unscoped_errors: Vec<Finding>,
    pub base_label: Option<String>,
    pub base_ref_key: Option<String>,
    pub scan_now_unix: i64,
    pub has_config: bool,
    /// `--timeout` as given, for the command that reproduces this scan.
    pub timeout_secs: Option<u64>,
}

#[derive(Serialize)]
struct SerializedBaseSummary<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ref_key: Option<&'a str>,
    present_in_stores: usize,
    absent_in_stores: usize,
}

#[derive(Serialize)]
struct SerializedScanScope<'a> {
    root_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    roots: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_keys: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest_kind: Option<&'a str>,
}

#[derive(Serialize)]
struct SerializedVsBase {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ahead: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    behind: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    contained: Option<bool>,
}

#[derive(Serialize)]
struct SerializedWorktreeHead<'a> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_id: Option<&'a str>,
}

#[derive(Serialize)]
struct SerializedBranchMeta<'a> {
    branch_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree_id: Option<&'a str>,
}

#[derive(Serialize)]
struct SerializedFinding<'a> {
    code: EvidenceCode,
    severity: Severity,
    certainty: Certainty,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_check: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<SerializedBranchMeta<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dirty_breakdown: Option<DirtyBreakdown>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_context: Option<FailureContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree_record: Option<&'a str>,
}

#[derive(Serialize)]
struct SerializedBranch<'a> {
    branch_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree_id: Option<&'a str>,
    has_upstream: bool,
    outside_cached_count: Option<usize>,
    tip_committed_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vs_base: Option<SerializedVsBase>,
}

#[derive(Serialize)]
struct SerializedWorktree<'a> {
    worktree_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    outside_scan_root: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    bare: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    detached: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    moved_to: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replaced_by: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shares_registration_with: Option<&'a str>,
    reclaimable_cache_bytes: u64,
    live_process_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    live_processes: &'a Vec<ProcessInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<SerializedWorktreeHead<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tip_committed_unix: Option<Option<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vs_base: Option<SerializedVsBase>,
    findings: Vec<SerializedFinding<'a>>,
}

#[derive(Serialize)]
struct SerializedStore<'a> {
    store_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    store_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    status: Severity,
    last_fetch_age_days: Option<u64>,
    stashes: Option<usize>,
    worktrees: Vec<SerializedWorktree<'a>>,
    branches: Vec<SerializedBranch<'a>>,
    findings: Vec<SerializedFinding<'a>>,
}

#[derive(Serialize)]
struct SerializedReport<'a> {
    schema_version: &'static str,
    generator: GeneratorInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<&'a IdentityInfo>,
    scan_scope: SerializedScanScope<'a>,
    mode: &'static str,
    redacted: bool,
    exit_code: i32,
    collectors: CollectorSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsupported_git_version: Option<&'a UnsupportedGitVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base: Option<SerializedBaseSummary<'a>>,
    summary: &'a Summary,
    stores: Vec<SerializedStore<'a>>,
    unscoped_errors: Vec<SerializedFinding<'a>>,
}

fn serialize_vs_base(cmp: BaseComparison) -> Option<SerializedVsBase> {
    match cmp {
        BaseComparison::NotRequested | BaseComparison::NotApplicable => None,
        BaseComparison::BaseNotPresent => Some(SerializedVsBase {
            status: "base_not_present",
            ahead: None,
            behind: None,
            contained: None,
        }),
        BaseComparison::Failed => Some(SerializedVsBase {
            status: "failed",
            ahead: None,
            behind: None,
            contained: None,
        }),
        BaseComparison::Compared(BaseAheadBehind { ahead, behind }) => Some(SerializedVsBase {
            status: "compared",
            ahead: Some(ahead),
            behind: Some(behind),
            contained: Some(ahead == 0),
        }),
    }
}

fn serialize_worktree_head(head: &WorktreeHead) -> Option<SerializedWorktreeHead<'_>> {
    match head {
        WorktreeHead::NotApplicable | WorktreeHead::Unknown => None,
        WorktreeHead::Detached => Some(SerializedWorktreeHead {
            kind: "detached",
            branch_id: None,
        }),
        WorktreeHead::Unborn => Some(SerializedWorktreeHead {
            kind: "unborn",
            branch_id: None,
        }),
        WorktreeHead::Branch(meta) => Some(SerializedWorktreeHead {
            kind: "branch",
            branch_id: Some(meta.branch_id.as_str()),
        }),
    }
}

fn serialize_worktree_tip(wt: &WorktreeReport) -> Option<Option<i64>> {
    if wt.bare {
        return None;
    }
    match wt.tip_committed {
        TipTimestamp::NotApplicable => None,
        TipTimestamp::Unix(ts) => Some(Some(ts)),
        TipTimestamp::Unknown => Some(None),
    }
}

fn serialize_branch_meta(meta: &BranchMeta, redacted: bool) -> SerializedBranchMeta<'_> {
    SerializedBranchMeta {
        branch_id: meta.branch_id.as_str(),
        branch_key: meta.branch_key.as_deref(),
        label: (!redacted).then_some(meta.label.as_deref()).flatten(),
        worktree_id: meta.worktree_id.as_deref(),
    }
}

fn serialize_finding(f: &Finding, redacted: bool) -> SerializedFinding<'_> {
    SerializedFinding {
        code: f.code,
        severity: f.severity,
        certainty: f.certainty,
        count: f.count,
        commit_count: f.commit_count,
        next_check: f.next_check,
        branch: f
            .branch
            .as_ref()
            .map(|b| serialize_branch_meta(b, redacted)),
        dirty_breakdown: f.dirty_breakdown,
        failure_context: f.failure_context,
        worktree_record: (!redacted)
            .then_some(f.worktree_record.as_deref())
            .flatten(),
    }
}

fn serialize_branch(br: &BranchOverview, redacted: bool) -> SerializedBranch<'_> {
    let outside_cached_count = match br.outside_cached {
        OutsideCachedCount::Count(n) => Some(n),
        OutsideCachedCount::Unknown | OutsideCachedCount::NotApplicable => None,
    };
    let tip_committed_unix = match br.tip_committed {
        TipTimestamp::Unix(ts) => Some(ts),
        TipTimestamp::Unknown | TipTimestamp::NotApplicable => None,
    };
    SerializedBranch {
        branch_id: br.meta.branch_id.as_str(),
        branch_key: br.meta.branch_key.as_deref(),
        label: (!redacted).then_some(br.meta.label.as_deref()).flatten(),
        worktree_id: br.meta.worktree_id.as_deref(),
        has_upstream: br.has_upstream,
        outside_cached_count,
        tip_committed_unix,
        vs_base: serialize_vs_base(br.vs_base),
    }
}

fn serialize_worktree(wt: &WorktreeReport, redacted: bool) -> SerializedWorktree<'_> {
    SerializedWorktree {
        worktree_id: wt.worktree_id.as_str(),
        worktree_key: wt.worktree_key.as_deref(),
        path: (!redacted).then_some(wt.path.as_deref()).flatten(),
        outside_scan_root: wt.outside_scan_root,
        bare: wt.bare,
        detached: wt.detached,
        stale: wt.stale,
        moved_to: wt.moved_to.as_deref(),
        replaced_by: wt.replaced_by.as_deref(),
        shares_registration_with: wt.shares_registration_with.as_deref(),
        reclaimable_cache_bytes: wt.reclaimable_cache_bytes,
        live_process_count: wt.live_process_count,
        live_processes: &wt.live_processes,
        head: serialize_worktree_head(&wt.head),
        tip_committed_unix: serialize_worktree_tip(wt),
        vs_base: if wt.bare || wt.stale {
            None
        } else {
            serialize_vs_base(wt.vs_base)
        },
        findings: wt
            .findings
            .iter()
            .map(|f| serialize_finding(f, redacted))
            .collect(),
    }
}

fn serialize_store(st: &StoreReport, redacted: bool) -> SerializedStore<'_> {
    SerializedStore {
        store_id: st.store_id.as_str(),
        store_key: st.store_key.as_deref(),
        path: (!redacted).then_some(st.path.as_deref()).flatten(),
        status: st.status,
        last_fetch_age_days: st.last_fetch_age_days,
        stashes: st.stashes,
        worktrees: st
            .worktrees
            .iter()
            .map(|wt| serialize_worktree(wt, redacted))
            .collect(),
        branches: st
            .branches
            .iter()
            .map(|br| serialize_branch(br, redacted))
            .collect(),
        findings: st
            .findings
            .iter()
            .map(|f| serialize_finding(f, redacted))
            .collect(),
    }
}

impl Serialize for Report {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let base = if self.collectors.base == CollectorStatus::NotRequested {
            None
        } else {
            let mut present_in_stores = 0usize;
            let mut absent_in_stores = 0usize;
            for st in &self.stores {
                match st.base_status {
                    BaseStoreStatus::Resolved => present_in_stores += 1,
                    BaseStoreStatus::NotPresent => absent_in_stores += 1,
                    BaseStoreStatus::NotRequested | BaseStoreStatus::Failed => {}
                }
            }
            let label = if self.redacted {
                None
            } else {
                self.base_label.as_deref()
            };
            Some(SerializedBaseSummary {
                label,
                ref_key: self.base_ref_key.as_deref(),
                present_in_stores,
                absent_in_stores,
            })
        };
        let expose_config_digest = !self.redacted || self.scan_scope.digest_kind == Some("hmac");
        let scan_scope = SerializedScanScope {
            root_count: self.scan_scope.root_count,
            roots: (!self.redacted)
                .then_some(self.scan_scope.roots.as_deref())
                .flatten(),
            root_keys: self.scan_scope.root_keys.as_deref(),
            config_digest: expose_config_digest
                .then_some(self.scan_scope.config_digest.as_deref())
                .flatten(),
            digest_kind: expose_config_digest
                .then_some(self.scan_scope.digest_kind)
                .flatten(),
        };
        let payload = SerializedReport {
            schema_version: self.schema_version,
            generator: self.generator,
            identity: self.identity.as_ref(),
            scan_scope,
            mode: self.mode,
            redacted: self.redacted,
            exit_code: self.exit_code,
            collectors: self.collectors,
            unsupported_git_version: self.unsupported_git_version.as_ref(),
            base,
            summary: &self.summary,
            stores: self
                .stores
                .iter()
                .map(|st| serialize_store(st, self.redacted))
                .collect(),
            unscoped_errors: self
                .unscoped_errors
                .iter()
                .map(|f| serialize_finding(f, self.redacted))
                .collect(),
        };
        payload.serialize(serializer)
    }
}
