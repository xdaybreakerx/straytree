"""Gate B.2/B.6 black-box checks for --base, tip age and the default overview.

Synthetic data only. Uses the Rust release CLI. Run from the repository root
after `cargo build --offline --release` at the repository root.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from fixtures import git_setup, init_origin_and_clone, snapshot_tree
from gate_b import RUST_BIN, require

PAST = "2001-01-01T00:00:00Z"
FUTURE = "2099-01-01T00:00:00Z"
BASE = "origin/main"
BRANCHES = ("fixture/old", "fixture/ahead", "fixture/future")


def commit(cwd, message, date=PAST):
    previous = os.environ.get("GIT_COMMITTER_DATE")
    os.environ["GIT_COMMITTER_DATE"] = date
    try:
        git_setup(cwd, "commit", "--allow-empty", "-m", message)
    finally:
        if previous is None:
            del os.environ["GIT_COMMITTER_DATE"]
        else:
            os.environ["GIT_COMMITTER_DATE"] = previous


def build(root):
    # Pin every commit date so relative tip ages are stable across runs.
    os.environ["GIT_COMMITTER_DATE"] = PAST
    try:
        return _build(root)
    finally:
        del os.environ["GIT_COMMITTER_DATE"]


def _build(root):
    (root / "workspace").mkdir()
    _, main = init_origin_and_clone(root, "fixture-project")
    workspace = root / "workspace"
    git_setup(main, "branch", "fixture/old")
    commit(main, "advance main")
    git_setup(main, "push", "origin", "main")
    sibling = workspace / "sibling"
    git_setup(main, "worktree", "add", "-b", "fixture/ahead", str(sibling), "main")
    commit(sibling, "ahead one")
    commit(sibling, "ahead two")
    external = root / "external"
    git_setup(main, "worktree", "add", "--detach", str(external), "main")
    commit(external, "detached one")
    git_setup(main, "branch", "fixture/future", "main")
    future = root / "future-wt"
    git_setup(main, "worktree", "add", str(future), "fixture/future")
    commit(future, "skewed clock", date=FUTURE)
    git_setup(main, "worktree", "remove", str(future))
    return workspace


def shim(root, needle):
    path = root / "bin" / "git"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"""#!/bin/sh
case " $* " in
    *"{needle}"*) echo "private diagnostic" >&2; exit 128 ;;
esac
exec "$FIXTURE_GIT" "$@"
""")
    path.chmod(0o700)
    return path.parent


def main():
    with tempfile.TemporaryDirectory(prefix="handoff-base-") as tmp:
        root = Path(tmp)
        workspace = build(root)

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
                leaks = [str(root), BASE, "private diagnostic", *BRANCHES]
                for token in leaks:
                    require(token not in result.stdout + result.stderr, "redaction leak: " + token)
            return result

        # Contract: new flags never reach JSON and reject invalid base values.
        for flags in (["--overview"], ["--schema", "0.2"]):
            result = run(*flags, expected=64)
            require(result.stdout == "", "usage error must not emit a report")
            require(result.stderr.rstrip().splitlines()[-1] == "straytree: usage error; no scan was performed (exit 64)", "usage stderr line")
        for bad in ("", "-x", "a b", "a\x1bb", "a\u202eb", "x" * 256):
            result = run("--base", bad, expected=64)
            require(result.stdout == "", "invalid base accepted: " + repr(bad))

        default = run(expected=1).stdout
        require("Needs a look" in default and "TIP COMMITTED" not in default, "short default report")
        require("Straytree can't tell whether an agent or person is still using a worktree." in default,
                "short default session caveat")
        require("sibling" in default, "unredacted relative path in short default")

        verbose_plain = run("--verbose", expected=1).stdout
        require("TIP COMMITTED" in verbose_plain and "VS BASE" not in verbose_plain, "verbose overview")
        require("Agent sessions: not checked" in verbose_plain, "verbose session caveat")
        require(re.search(r"\bPATH\b", verbose_plain) and "sibling" in verbose_plain, "unredacted PATH column")
        guide = run("--redact", "--base", BASE, expected=1).stdout
        require("renumber" in guide and "<same paths>" in guide and "--base" in guide,
                "redacted ID guidance")

        local = run("--verbose", "--base", BASE, expected=1).stdout
        expect = {"fixture/old": (0, 1), "fixture/ahead": (2, 0)}
        for label, (ahead, behind) in expect.items():
            rows = [line for line in local.splitlines()
                    if label in line and re.search(r"\d+ ahead, \d+ behind", line)]
            require(rows, "no base comparison for " + label)
            found = re.search(r"(\d+) ahead, (\d+) behind", rows[0])
            require(found and (int(found[1]), int(found[2])) == (ahead, behind),
                    f"{label}: {rows[0]}")
        require("(contained)" in local and "(not contained)" in local, "containment cells")
        require("squash" in local and "cached refs only" in local, "caveat wording")
        detached = [line for line in local.splitlines()
                    if "detached" in line and re.search(r"\d+ ahead, \d+ behind", line)]
        require(any("1 ahead, 0 behind" in line for line in detached), "detached comparison")
        for word in ("safe to", "removable", "abandoned"):
            require(word not in local.lower(), "forbidden wording: " + word)

        absent = run("--verbose", "--base", "origin/develop", expected=1).stdout
        require("not present" in absent, "absent base must be explicit")
        for needle in (BASE + "^{commit}", "--left-right"):
            failed = run("--verbose", "--redact", "--base", BASE, expected=2, fault=needle).stdout
            require("[UNKNOWN]" in failed and "branch_outside_cached_refs" in failed,
                    "fault must keep review findings: " + needle)

        overview = run("--verbose", "--base", BASE, expected=1).stdout
        for heading in ("WORKTREE", "BRANCH", "TIP COMMITTED", "VS BASE"):
            require(heading in overview, "missing column " + heading)
        for heading in ("CACHE", "LIVE"):
            require(not re.search(rf"\b{heading}\b", overview), "unrequested column " + heading)
        require("Agent sessions: not checked" in overview, "session caveat")
        require("committer date" in overview.lower(), "committer date caveat")
        require(re.search(r"\b\d+y\b", overview), "past tip age bucket")
        require("future" in overview, "clock skew")
        require(re.search(r"\bCACHE\b", run("--verbose", "--weight", expected=1).stdout), "weight column")
        require("VS BASE" not in verbose_plain, "base column without --base")

        redacted = run("--verbose", "--redact", "--base", BASE, expected=1).stdout
        require("caller-supplied" in redacted, "redacted base label")
        require(redacted == run("--verbose", "--redact", "--base", BASE, "--jobs=1").stdout
                == run("--verbose", "--redact", "--base", BASE, "--jobs=8").stdout,
                "unstable overview")

    print("Gate B.2/B.6 base comparison, tip age, default overview, faults and redaction passed.")


if __name__ == "__main__":
    main()
