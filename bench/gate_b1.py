"""Gate B.1 black-box checks on synthetic data, using the Rust release CLI."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from fixtures import git_setup, init_origin_and_clone, snapshot_tree
from gate_b import RUST_BIN, handoff, require


def trial(root):
    workspace = root / "workspace"
    workspace.mkdir()
    _, main = init_origin_and_clone(root, "fixture-project")
    branch = "fixture/private-topic"
    sibling = workspace / "sibling"
    git_setup(main, "worktree", "add", "-b", branch, str(sibling), "main")
    (main / "README.md").write_text("pending change\n")
    git_setup(main, "stash", "push", "-m", "private subject")
    readme = sibling / "README.md"
    readme.write_text("committed\n")
    git_setup(sibling, "commit", "-am", "private subject")
    readme.write_text("staged\n")
    git_setup(sibling, "add", "README.md")
    readme.write_text("unstaged\n")
    (sibling / "private-note").write_text("unfinished\n")
    (sibling / "node_modules").mkdir()
    (sibling / "node_modules" / "ignored").write_text("cache\n")

    # Intercept only the fetch mapping lookup. Other operations still use Git.
    shim = root / "bin" / "git"
    shim.parent.mkdir()
    shim.write_text("""#!/bin/sh
case " $* " in
    *" config --get-all remote.origin.fetch "*) echo "private diagnostic" >&2; exit 128 ;;
esac
exec "$FIXTURE_GIT" "$@"
""")
    shim.chmod(0o700)

    def run(*flags, blocked=False, expected=1):
        env = os.environ.copy()
        if blocked:
            env["FIXTURE_GIT"] = shutil.which("git")
            env["PATH"] = str(shim.parent) + os.pathsep + env["PATH"]
        before = snapshot_tree(root)
        result = subprocess.run([RUST_BIN, "--color=never", *flags, workspace],
                                capture_output=True, text=True, timeout=20, env=env)
        require(before == snapshot_tree(root), "scan changed the fixture")
        require(result.returncode == expected, "unexpected exit")
        if "--redact" in flags:
            for token in [str(root), branch, "private-note", "private subject", "private diagnostic"]:
                require(token not in result.stdout + result.stderr, "redaction failure")
        return result.stdout

    def check_json(expected, blocked=False):
        payload = run("--json", "--redact", blocked=blocked, expected=expected)
        report = json.loads(payload)
        view = handoff(payload, expected)
        store, = report["stores"]
        codes = sorted(f["code"] for f in view["review"])
        # Without a mapping, Git can also stop resolving main's upstream.
        if expected == 2 and not blocked and codes.count("branch_missing_upstream") == 2:
            codes.remove("branch_missing_upstream")
        require(codes == sorted(["branch_missing_upstream", "branch_outside_cached_refs",
                                 "dirty_worktree", "shared_stash_present"]), "review evidence")
        require(store["stashes"] == 1, "shared stash count")
        counts = [f["count"] for tree in store["worktrees"] for f in tree["findings"]
                  if f["code"] == "dirty_worktree"]
        require(counts == [2], "staged and unstaged edits must count once")
        return [f["code"] for f in view["unknown"]]

    require(check_json(1) == [], "control")
    local = run()
    redacted = run("--redact")
    require(redacted == run("--redact", "--jobs=1"), "unstable redacted report")
    require(check_json(2, blocked=True) == ["git_command_failed"], "failed lookup")
    failed = run("--redact", blocked=True, expected=2)
    # Drop the fixture mapping only after testing the valid and failing reads.
    git_setup(main, "config", "--unset-all", "remote.origin.fetch")
    require(check_json(2) == ["missing_fetch_refspec"], "absent mapping")
    absent = run("--redact", expected=2)
    require(failed != absent, "failed and absent lookups rendered identically")
    require(branch in local, "missing local branch identity")
    for label in ("staged", "unstaged", "untracked"):
        require(label in redacted.lower(), "missing " + label + " detail")
    print("Gate B.1 mixed changes, lookup failures, stash scope and redaction passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="handoff-detail-") as tmp:
        trial(Path(tmp))
