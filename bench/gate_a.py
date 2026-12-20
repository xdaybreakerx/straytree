"""Independent Straytree acceptance checks. Run after building Rust in release mode."""
import argparse
import json
import shutil
import os
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from fixtures import RUST_BIN
from fixtures import PLANTED_SECRETS, build_14_fixtures, snapshot_tree

BRANCH = "branch_outside_cached_refs"
NO_UP = "branch_missing_upstream"
DETACHED = "detached_tip_outside_cached_refs"
LIVE = "live_process_in_worktree"
BLOCKED = "process_inspection_unavailable"

# Acceptance scenarios in fixture path order. 12b is a separate store, 13b an unscoped error.
EXPECTED = {
    "01": ("ok", 1, []),
    "02": ("ok", 1, ["detached_head_clean_on_cached_ref"]),
    "03": ("review", 3, [NO_UP, "dirty_worktree"]),
    "04": ("review", 2, [DETACHED]),
    "05": ("unknown", 2, ["missing_fetch_refspec", NO_UP, BRANCH, NO_UP, BRANCH]),
    "06": ("review", 2, ["stale_worktree_registration", NO_UP, BRANCH]),
    "07": ("review", 1, [NO_UP, BRANCH]),
    "08": ("review", 1, [NO_UP, BRANCH] * 2),
    "09": ("review", 1, [NO_UP, BRANCH]),
    "10": ("review", 2, ["shared_stash_present"]),
    "11": ("review", 1, ["ignored_possible_local_config"]),
    "12": ("review", 2, [DETACHED]),
    "12b": ("unknown", 1, ["unborn_branch", "missing_remote"]),
    "13": ("ok", 1, []),
    "14": ("review", 1, [LIVE]),
}
CERTAINTY = {
    BRANCH: "uncertain_may_be_squash_merged_or_stale_fetch",
    DETACHED: "local_cache_only",
    "detached_head_clean_on_cached_ref": "local_cache_only",
    "ignored_possible_local_config": "heuristic",
    **{code: "unavailable" for code in (
        "missing_fetch_refspec", "missing_remote", "inaccessible_path", BLOCKED
    )},
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def check_report(report):
    require(report["redacted"] and report["schema_version"] == "0.3", "report contract")
    stores = report["stores"]
    require(len(stores) == len(EXPECTED), "store count")
    errors = report["unscoped_errors"]
    require([e["code"] for e in errors].count("inaccessible_path") == 1, "13b locked path")
    require(all(e["code"] in ("inaccessible_path", BLOCKED) and e["severity"] == "unknown"
                and e["certainty"] == "unavailable" for e in errors), "unscoped errors")
    blocked = any(e["code"] == BLOCKED for e in errors)
    for key, store in zip(EXPECTED, stores):
        status, count, codes = EXPECTED[key]
        trees = store["worktrees"]
        require(len(trees) == count, key + " worktree count")
        findings = store["findings"] + [f for t in trees for f in t["findings"]]
        actual = Counter(f["code"] for f in findings)
        if actual[BLOCKED]:
            status = "unknown"
            codes = [*codes, BLOCKED]
            blocked = True
        if key == "14" and blocked and not actual[LIVE]:
            codes = [c for c in codes if c != LIVE]
            status = "unknown" if actual[BLOCKED] else "ok"
        require(store["status"] == status, key + " status")
        require(actual == Counter(codes), key + " evidence codes or multiplicity")
        for f in findings:
            certainty = CERTAINTY.get(f["code"], "confirmed")
            severity = "unknown" if certainty == "unavailable" else "review"
            if f["code"] == "detached_head_clean_on_cached_ref":
                severity = "ok"
            require((f["certainty"], f["severity"]) == (certainty, severity), key + " certainty/severity")
            if f["code"] == DETACHED:
                require(f["commit_count"] == 1, key + " detached count")
        if actual[BRANCH]:
            expected = {"05": [1, 2], "08": [1, 1], "09": [2]}.get(key, [1])
            require(sorted(f["commit_count"] for f in findings if f["code"] == BRANCH) == expected,
                    key + " branch counts")
        require(store["stashes"] == int(key == "10"), key + " shared stash")
        outside = [t for t in trees if t["outside_scan_root"]]
        require(len(outside) == int(key == "12"), key + " outside root")
        if outside:
            require(any(f["code"] == DETACHED for f in outside[0]["findings"]), "12 external tip")
        if key == "11":
            require(trees[0]["reclaimable_cache_bytes"] == 65536, "11 cache weight")
    summary = report["summary"]
    require(summary["stores_scanned"] == 15 and summary["worktrees_scanned"] == 22
            and summary["worktrees_outside_root"] == 1, "summary counts")
    for status in ("ok", "review", "unknown"):
        require(summary[status] == sum(s["status"] == status for s in stores), status + " total")
    return blocked


def check_exit_precedence(workspace):
    """Check the CLI separately so the locked directory cannot mask a bad exit."""
    clean = workspace / "01-clean-control"
    review = workspace / "04-detached-agent"
    unknown = workspace / "12b-unborn-no-remote"
    for expected, roots in [(0, [clean]), (1, [clean, review]), (2, [review, unknown])]:
        for mode in ("--json", "--color=never"):
            result = subprocess.run([RUST_BIN, "--redact", mode, *roots],
                                    capture_output=True, timeout=15)
            require(result.returncode == expected, f"{mode} expected exit {expected}")
            if mode == "--json":
                report = json.loads(result.stdout)
                require(report["summary"]["review"] == int(expected > 0), "review retention")
                require(report["summary"]["unknown"] == int(expected == 2), "unknown precedence")


def check_network(workspace):
    """Linux-only observation of the scanner and its descendants, excluding fixture setup."""
    require(shutil.which("strace"), "network check requires Linux strace")
    with tempfile.TemporaryDirectory(prefix="straytree-trace-") as tmp:
        trace = Path(tmp) / "sockets"
        result = subprocess.run(
            ["strace", "-f", "-qq", "-e", "trace=socket,connect,sendto,sendmsg,sendmmsg",
             "-o", trace, RUST_BIN, "--json", "--redact", "--processes", "--weight", workspace],
            capture_output=True, timeout=60)
        require(result.returncode == 2, "traced scan did not complete as expected")
        check_report(json.loads(result.stdout))
        calls = trace.read_bytes()
        require(b"AF_INET" not in calls, "IPv4 or IPv6 socket activity during scan")
        print("No IPv4 or IPv6 socket activity observed by strace.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace-network", action="store_true", help="require Linux strace")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="straytree-accept-") as tmp:
        root = Path(tmp)
        workspace, canary, locked, child = build_14_fixtures(root)
        try:
            before = snapshot_tree(root)
            check_exit_precedence(workspace)
            baseline = None
            for jobs in (1, 8):
                for mode in ("--json", "--json", "--color=never"):
                    result = subprocess.run(
                        [RUST_BIN, mode, "--redact", "--processes", "--weight",
                         f"--jobs={jobs}", workspace], capture_output=True, timeout=25)
                    require(result.returncode == 2, "expected incomplete scan")
                    require(not any(s.encode() in result.stdout + result.stderr for s in PLANTED_SECRETS),
                            "planted identifier leaked")
                    require(not canary.exists() and snapshot_tree(root) == before, "scan side effect")
                    if mode == "--json":
                        blocked = check_report(json.loads(result.stdout))
                        require(baseline is None or baseline == result.stdout, "unstable JSON")
                        baseline = result.stdout
            if args.trace_network:
                check_network(workspace)
                require(not canary.exists() and snapshot_tree(root) == before, "traced scan side effect")
            else:
                print("Network activity unverified. Use --trace-network on Linux.")
            require(child.poll() is None, "live fixture expired")
            print("14 fixtures passed. Process visibility:", "restricted" if blocked else "available")
        finally:
            child.terminate()
            child.wait(timeout=5)
            os.chmod(locked, 0o700)


if __name__ == "__main__":
    main()
