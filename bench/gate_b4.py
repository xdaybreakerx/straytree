"""Gate B.4/B.6 black-box check that a failed base comparison keeps the other findings.

Synthetic data only. Run from the repository root after building the Rust
release binary.
"""
import json
from pathlib import Path
import tempfile

from fixtures import git_setup
from gate_b import handoff, require
from gate_b2 import BASE, build, runner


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

        run = runner(root, workspace)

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
