"""Gate B.4/B.6 black-box checks for the single JSON schema 0.3.

Synthetic data only. Run from the repository root after building the Rust
release binary.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from fixtures import git_setup, snapshot_tree
from gate_b import RUST_BIN, handoff, require
from gate_b2 import BASE, BRANCHES, build, shim

PAST_UNIX, FUTURE_UNIX = 978307200, 4070908800


def main():
    with tempfile.TemporaryDirectory(prefix="schema-two-") as tmp:
        root = Path(tmp)
        workspace = build(root)
        sibling = workspace / "sibling"
        readme = sibling / "README.md"
        readme.write_text("staged\n")
        git_setup(sibling, "add", "README.md")
        readme.write_text("unstaged\n")
        (sibling / "note.txt").write_text("untracked\n")

        def run(*flags, expected=None, fault=None):
            env = os.environ.copy()
            if fault:
                env["FIXTURE_GIT"] = shutil.which("git")
                env["PATH"] = str(shim(root, fault)) + os.pathsep + env["PATH"]
            before = snapshot_tree(root)
            result = subprocess.run([RUST_BIN, "--color=never", *flags, workspace],
                                    capture_output=True, text=True, timeout=30, env=env)
            require(before == snapshot_tree(root), "scan changed the fixture")
            if expected is not None:
                require(result.returncode == expected,
                        f"exit {result.returncode} != {expected} for {flags}: {result.stderr[-300:]}")
            if "--redact" in flags:
                for token in [str(root), BASE, "private diagnostic", *BRANCHES]:
                    require(token not in result.stdout + result.stderr, "redaction leak: " + token)
            return result

        for flags in (["--json", "--schema", "0.2"], ["--schema", "0.3"],
                      ["--json", "--overview"], ["--overview"]):
            result = run(*flags, expected=64)
            require(result.stdout == "", f"usage error emitted a report: {flags}")
            require(result.stderr.rstrip().splitlines()[-1] == "straytree: usage error; no scan was performed (exit 64)", "usage stderr line")

        new = json.loads(run("--json", expected=1).stdout)
        require(new["schema_version"] == "0.3", "schema_version")
        require(new["generator"]["name"] == "straytree" and new["generator"]["version"], "generator")
        require(new["collectors"]["base"] == "not_requested", "base coverage")

        store, = new["stores"]
        by_label = {b.get("label"): b for b in store["branches"]}
        require(set(BRANCHES) <= set(by_label), "branch labels")
        ids = [b["branch_id"] for b in store["branches"]]
        require(ids == [f"br-{i:02d}" for i in range(1, len(ids) + 1)], "branch id order")
        ahead = by_label["fixture/ahead"]
        require(ahead["outside_cached_count"] == 2 and ahead.get("worktree_id"), "ahead branch")
        require(ahead["tip_committed_unix"] == PAST_UNIX, "past tip timestamp")
        require(by_label["fixture/future"]["tip_committed_unix"] == FUTURE_UNIX, "future tip")
        require(by_label["fixture/old"]["outside_cached_count"] == 0, "old branch")
        tagged = [f for f in store["findings"] if f["code"] == "branch_outside_cached_refs"]
        require(tagged and all(f.get("branch", {}).get("branch_id") in ids for f in tagged),
                "branch findings carry identity")
        dirty = [f for t in store["worktrees"] for f in t["findings"] if f["code"] == "dirty_worktree"]
        require(len(dirty) == 1, "one dirty worktree")
        d = dirty[0]["dirty_breakdown"]
        require(d["total"] == dirty[0]["count"] == 2 and d["tracked"] == 1 and d["untracked"] == 1
                and d["staged_and_unstaged"] == 1, f"dirty breakdown {d}")
        heads = {t["head"]["kind"] for t in store["worktrees"] if "head" in t}
        require({"branch", "detached"} <= heads, "worktree heads")

        based = json.loads(run("--json", "--base", BASE, expected=1).stdout)
        require(based["collectors"]["base"] == "completed" and based["base"].get("label") == BASE,
                "base block")
        vs = {b["label"]: b["vs_base"] for b in based["stores"][0]["branches"]}
        require(vs["fixture/ahead"] == {"status": "compared", "ahead": 2, "behind": 0,
                                        "contained": False}, f"ahead vs base {vs['fixture/ahead']}")
        require(vs["fixture/old"] == {"status": "compared", "ahead": 0, "behind": 1,
                                      "contained": True}, f"old vs base {vs['fixture/old']}")
        absent = json.loads(run("--json", "--base", "origin/develop",
                                expected=1).stdout)
        require(absent["base"]["absent_in_stores"] == 1, "absent base count")
        require(all(b["vs_base"]["status"] == "base_not_present"
                    for b in absent["stores"][0]["branches"]), "absent base status")

        failed_out = run("--json", "--redact", "--base", BASE,
                         expected=2, fault=BASE + "^{commit}").stdout
        failed = json.loads(failed_out)
        view = handoff(failed_out, 2)
        require(view["collectors"]["base"] == "incomplete", "failed base coverage")
        require({"dirty_worktree", "branch_outside_cached_refs"} <= {f["code"] for f in view["review"]},
                "fault must keep review findings")
        contexts = {f.get("failure_context") for f in failed["stores"][0]["findings"]
                    if f["code"] == "git_command_failed"}
        require("base_comparison" in contexts, f"failure context {contexts}")
        require(all("label" not in b for b in failed["stores"][0]["branches"]), "redacted labels")
        require("label" not in failed.get("base", {}), "redacted base label")

        tips = json.loads(run("--json", expected=2, fault="%ct").stdout)
        require(any(f.get("failure_context") == "tip_timestamp_check"
                    for s in tips["stores"] for t in [s, *s["worktrees"]] for f in t["findings"]),
                "tip failure context")

        redacted = run("--json", "--redact", "--base", BASE).stdout
        require(redacted == run("--json", "--redact", "--base", BASE,
                                "--jobs=1").stdout
                == run("--json", "--redact", "--base", BASE, "--jobs=8").stdout,
                "unstable 0.2 report")
    print("Gate B.4/B.6 schema 0.3 metadata, base, faults, redaction and stability passed.")


if __name__ == "__main__":
    main()
