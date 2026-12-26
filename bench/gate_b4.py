"""Gate B.4/B.6 black-box check that a failed base comparison keeps the other findings.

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
    print("Gate B.4/B.6 failed base comparison and redaction passed.")


if __name__ == "__main__":
    main()
