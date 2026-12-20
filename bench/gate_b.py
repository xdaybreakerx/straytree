"""Local orchestration trial. Consume synthetic CLI output without acting on it."""
import json
from pathlib import Path
import subprocess
import tempfile

from fixtures import RUST_BIN
from fixtures import git_setup, init_origin_and_clone, snapshot_tree
from gate_a import require

STATES = ("ok", "review", "unknown")


def handoff(payload, exit_code):
    """Preserve evidence at its original scope, including reviews in unknown stores."""
    report = json.loads(payload)
    require(report["schema_version"] == "0.3" and report["mode"] == "read_only_local"
            and report["redacted"] is True, "unsupported handoff")
    require(report["generator"]["name"] == "straytree", "generator")
    require(exit_code in range(3) and exit_code == report["exit_code"], "exit mismatch")
    evidence = {"review": [], "unknown": []}

    def collect(scope, findings):
        for finding in findings:
            severity = finding["severity"]
            require(severity in STATES, "unsupported severity")
            if severity != "ok":
                evidence[severity].append({
                    "scope": scope, "code": finding["code"], "certainty": finding["certainty"]
                })

    collect("scan", report["unscoped_errors"])
    for store in report["stores"]:
        collect(store["store_id"], store["findings"])
        for tree in store["worktrees"]:
            collect(store["store_id"] + "/" + tree["worktree_id"], tree["findings"])
    expected = 2 if evidence["unknown"] else 1 if evidence["review"] else 0
    require(exit_code == expected, "exit disagrees with evidence")
    # Pre-release: schema 0.3 is the only version and always reports coverage.
    coverage = report["collectors"]
    for key in ("git", "weight", "processes", "base"):
        valid = ("completed", "incomplete") if key == "git" else (
            "completed", "incomplete", "not_requested")
        require(coverage[key] in valid, "unknown collector state")
        require(coverage[key] != "incomplete" or exit_code == 2, "inconsistent coverage")
    return {"state": STATES[exit_code], "collectors": coverage, **evidence}


def trial(root):
    workspace = root / "workspace"
    workspace.mkdir()
    _, main = init_origin_and_clone(root, "fictional-project")
    sibling = workspace / "sibling"
    outside = root / "external"
    for tree in (sibling, outside):
        git_setup(main, "worktree", "add", "--detach", str(tree), "main")

    def scan(expected):
        before = snapshot_tree(root)
        result = subprocess.run([RUST_BIN, "--json", "--redact", workspace],
                                capture_output=True, timeout=20)
        require(snapshot_tree(root) == before, "scanner modified fixture")
        require(result.returncode == expected, "unexpected scan exit")
        require(all(s not in result.stdout + result.stderr for s in
                    (bytes(root), b"fictional-project", b"private-draft")), "identifier leak")
        report = json.loads(result.stdout)
        summary = report["summary"]
        require((summary["stores_scanned"], summary["worktrees_scanned"],
                 summary["worktrees_outside_root"]) == (1, 3, 1), "wrong discovery scope")
        view = handoff(result.stdout, result.returncode)
        require(view["collectors"] == {
            "git": "incomplete" if expected == 2 else "completed",
            "weight": "not_requested", "processes": "not_requested", "base": "not_requested",
        }, "handoff incorrectly describes collector coverage")
        print(json.dumps(view))
        return view, report

    scan(0)
    (main / "README.md").write_text("pending change\n")
    git_setup(main, "stash", "push", "-m", "private-draft")
    (sibling / "private-draft").write_text("unfinished\n")
    (outside / "README.md").write_text("interrupted task\n")
    git_setup(outside, "commit", "-am", "private-draft")
    review, report = scan(1)
    require(sorted(f["code"] for f in review["review"]) == [
        "detached_tip_outside_cached_refs", "dirty_worktree", "shared_stash_present"
    ], "missing or duplicated evidence")
    external = next(t for t in report["stores"][0]["worktrees"] if t["outside_scan_root"])
    require(any(f["code"] == "detached_tip_outside_cached_refs" for f in external["findings"]),
            "detached commit attributed to wrong worktree")

    # Only change synthetic config. Cached remote refs stay intact.
    git_setup(main, "config", "--unset-all", "remote.origin.fetch")
    partial, report = scan(2)
    require(report["summary"]["review"] == 0 and report["summary"]["unknown"] == 1,
            "expected one incomplete store")
    # Without a fetch mapping Git may also stop resolving the upstream.
    for item in review["review"]:
        require(partial["review"].count(item) == 1, "lost or duplicated evidence on incomplete scan")
    require([f["code"] for f in partial["unknown"]] == ["missing_fetch_refspec"],
            "missing uncertainty")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="straytree-handoff-") as tmp:
        trial(Path(tmp))
