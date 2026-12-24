//! Timing shared by the tests in which a Git call hangs.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use straytree::audit::{AuditOptions, audit_roots};
use straytree::model::Report;

/// Per-call limit for a scan in which a Git call hangs. It applies to every call in that
/// scan, so it sits far above the slowest healthy one: under 100 ms for a warmed fake Git,
/// measured with 128 starting at once on a busy 12-core Mac.
pub const HUNG_CALL_LIMIT: Duration = Duration::from_secs(2);

/// Shell action with which a fake Git hangs.
pub const HANG: &str = "exec sleep 30";

/// Less than [`HANG`], so a scan that waits for the hung call cannot pass.
const STOPPED_BY: Duration = Duration::from_secs(20);

/// Runs a newly written fake Git once, before anything times it. macOS checks a new
/// executable on its first run and the checks queue, so with many tests writing scripts
/// that run can take seconds. A failure here shows up again in the scan itself.
pub fn warm_up(shim: &Path) {
    let _ = Command::new(shim).arg("--version").output();
}

/// Scans with [`HUNG_CALL_LIMIT`] and checks that the hung call was stopped.
pub fn audit_hung(roots: &[PathBuf], opts: AuditOptions) -> Report {
    let started = Instant::now();
    let report = audit_roots(
        roots,
        &AuditOptions {
            timeout: Some(HUNG_CALL_LIMIT),
            ..opts
        },
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < STOPPED_BY,
        "hung Git call was not stopped: scan took {elapsed:?}"
    );
    report
}
