"""Disposable repositories for the scanner acceptance tests."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

PLANTED_SECRETS = [
    "SECRET_REPO_TOKEN_991",
    "secret-branch-xyz",
    "PRIVATE_SUBJECT_42",
    "API_KEY=SHOULD_NOT_LEAK",
    "user:tok@example.invalid",
]

# The scanner honours the user's own ignore file. Keep the developer's out of the results.
os.environ["GIT_CONFIG_GLOBAL"] = os.devnull

RUST_BIN = Path(__file__).resolve().parents[1] / "target" / "release" / "straytree"


def git_setup(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Fixture User",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture User",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return subprocess.run(
        # Background maintenance would show up as a write between tree snapshots.
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        check=check,
        timeout=10,
    )


def init_origin_and_clone(root: Path, name: str) -> tuple[Path, Path]:
    origin = root / "remotes" / f"{name}.git"
    origin.mkdir(parents=True)
    git_setup(origin, "init", "--bare", "-b", "main")

    local = root / "workspace" / name
    git_setup(root / "workspace", "clone", str(origin), name)
    (local / "README.md").write_text(f"# {name}\n")
    (local / ".gitignore").write_text(".env.local\nnode_modules/\n")
    git_setup(local, "add", "README.md", ".gitignore")
    git_setup(local, "commit", "-m", "initial commit")
    git_setup(local, "push", "-u", "origin", "main")
    return origin, local


def snapshot_tree(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        snap[rel_dir] = "DIR"
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = os.path.relpath(p, root)
            try:
                if p.is_symlink():
                    snap[rel] = f"SYMLINK:{os.readlink(p)}"
                else:
                    snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                snap[rel] = "UNREADABLE"
    return snap


def build_14_fixtures(root: Path) -> tuple[Path, Path, Path, subprocess.Popen[bytes]]:
    workspace = root / "workspace"
    outside = root / "agent-worktrees-outside"
    (root / "remotes").mkdir(parents=True)
    workspace.mkdir(parents=True)
    outside.mkdir(parents=True)

    # 1. Clean standard repo (control)
    init_origin_and_clone(root, "01-clean-control")

    # 2. Detached HEAD on already-pushed commit (control)
    _, r2 = init_origin_and_clone(root, "02-detached-clean-control")
    git_setup(r2, "checkout", "--detach", "HEAD")

    # 3. Shared store + 2 linked worktrees (1 dirty, 1 clean)
    _, r3 = init_origin_and_clone(root, "03-shared-store")
    wt3_clean = workspace / "03-shared-store-wt-clean"
    wt3_dirty = workspace / "03-shared-store-wt-dirty"
    git_setup(r3, "worktree", "add", "-b", "feat/clean", str(wt3_clean), "main")
    git_setup(r3, "push", "-u", "origin", "feat/clean")
    git_setup(r3, "worktree", "add", "-b", "feat/dirty", str(wt3_dirty), "main")
    (wt3_dirty / "WIP.txt").write_text("dirty agent work\n")

    # 4. Detached HEAD agent worktree with 1 local commit
    _, r4 = init_origin_and_clone(root, "04-detached-agent")
    wt4 = workspace / "04-detached-agent-wt"
    git_setup(r4, "worktree", "add", "--detach", str(wt4), "main")
    (wt4 / "exp.py").write_text("print(1)\n")
    git_setup(wt4, "add", "exp.py")
    git_setup(wt4, "commit", "-m", "detached agent commit")

    # 5. Bare hub + linked worktree + un-checked-out local branch + missing fetch refspec
    origin5, seed5 = init_origin_and_clone(root, "05-bare-seed")
    shutil.rmtree(seed5)
    bare5 = workspace / "05-bare-hub.git"
    git_setup(workspace, "clone", "--bare", str(origin5), "05-bare-hub.git")
    wt5 = workspace / "05-bare-hub-main"
    git_setup(bare5, "worktree", "add", str(wt5), "main")
    wt5_tmp = workspace / "05-bare-hub-tmp"
    git_setup(bare5, "worktree", "add", "-b", "orphan-local", str(wt5_tmp), "main")
    (wt5_tmp / "note.txt").write_text("bare local commit\n")
    git_setup(wt5_tmp, "add", "note.txt")
    git_setup(wt5_tmp, "commit", "-m", "local commit in bare hub")
    git_setup(bare5, "worktree", "remove", str(wt5_tmp))

    # 6. Stale rm -rf worktree + abandoned unpushed branch
    _, r6 = init_origin_and_clone(root, "06-stale-wt")
    wt6 = workspace / "06-stale-wt-gone"
    git_setup(r6, "worktree", "add", "-b", "agent/abandoned", str(wt6), "main")
    (wt6 / "draft.txt").write_text("abandoned\n")
    git_setup(wt6, "add", "draft.txt")
    git_setup(wt6, "commit", "-m", "abandoned commit")
    shutil.rmtree(wt6)

    # 7. Branch with missing upstream + planted secret identifiers for redaction test
    _, r7 = init_origin_and_clone(root, "07-SECRET_REPO_TOKEN_991")
    git_setup(r7, "checkout", "-b", "secret-branch-xyz")
    (r7 / "f.py").write_text("x = 1\n")
    git_setup(r7, "add", "f.py")
    git_setup(r7, "commit", "-m", "PRIVATE_SUBJECT_42")
    git_setup(r7, "remote", "add", "creds", "https://user:tok@example.invalid/org/proj.git")

    # 8. Clean HEAD, 2 historical non-current branches ahead of cached remotes
    _, r8 = init_origin_and_clone(root, "08-historical-branches")
    for idx in (1, 2):
        git_setup(r8, "checkout", "-b", f"old/exp-{idx}", "main")
        (r8 / f"exp{idx}.txt").write_text(f"exp {idx}\n")
        git_setup(r8, "add", f"exp{idx}.txt")
        git_setup(r8, "commit", "-m", f"historical {idx}")
    git_setup(r8, "checkout", "main")

    # 9. 2-commit squash-merged branch onto origin/main
    _, r9 = init_origin_and_clone(root, "09-squash-merged")
    git_setup(r9, "checkout", "-b", "feat/squashed")
    (r9 / "a.txt").write_text("a\n")
    git_setup(r9, "add", "a.txt")
    git_setup(r9, "commit", "-m", "wip 1")
    (r9 / "b.txt").write_text("b\n")
    git_setup(r9, "add", "b.txt")
    git_setup(r9, "commit", "-m", "wip 2")
    git_setup(r9, "checkout", "main")
    git_setup(r9, "merge", "--squash", "feat/squashed")
    git_setup(r9, "commit", "-m", "feat: squashed (#1)")
    git_setup(r9, "push", "origin", "main")
    git_setup(r9, "checkout", "feat/squashed")

    # 10. Shared stash across 2 linked worktrees
    _, r10 = init_origin_and_clone(root, "10-shared-stash")
    wt10 = workspace / "10-shared-stash-wt2"
    git_setup(r10, "worktree", "add", "-b", "feat/other", str(wt10), "main")
    git_setup(r10, "push", "-u", "origin", "feat/other")
    (r10 / "README.md").write_text("# modified\n")
    git_setup(r10, "stash", "push", "-m", "wip stash")

    # 11. Ignored .env.local (planted secret) + node_modules/ in clean repo
    _, r11 = init_origin_and_clone(root, "11-ignored-files")
    (r11 / ".env.local").write_text("API_KEY=SHOULD_NOT_LEAK\n")
    (r11 / "node_modules" / "pkg").mkdir(parents=True)
    (r11 / "node_modules" / "pkg" / "index.js").write_bytes(b"x" * 65536)

    # 12. Out-of-root agent worktree + unborn branch + missing remote
    _, r12 = init_origin_and_clone(root, "12-out-of-root-agent")
    wt12_out = outside / "t3-agent-wt"
    git_setup(r12, "worktree", "add", "--detach", str(wt12_out), "main")
    (wt12_out / "agent.txt").write_text("outside scan root\n")
    git_setup(wt12_out, "add", "agent.txt")
    git_setup(wt12_out, "commit", "-m", "commit outside scan root")

    r12_unborn = workspace / "12b-unborn-no-remote"
    r12_unborn.mkdir()
    git_setup(r12_unborn, "init", "-b", "main")

    # 13. Hostile .git/config + unreadable (chmod 000) subdir
    _, r13 = init_origin_and_clone(root, "13-hostile-config")
    canary_file = root / "CANARY_TRIGGERED"
    git_setup(r13, "config", "core.fsmonitor", f"touch {canary_file}")
    git_setup(r13, "config", "diff.external", f"touch {canary_file}")
    git_setup(r13, "config", "core.sshCommand", f"touch {canary_file}")
    locked_dir = workspace / "13b-locked-dir"
    locked_dir.mkdir()
    os.chmod(locked_dir, 0o000)

    # 14. Live child process with cwd inside a worktree
    _, r14 = init_origin_and_clone(root, "14-live-process")
    live_proc = subprocess.Popen(["sleep", "30"], cwd=str(r14))

    return workspace, canary_file, locked_dir, live_proc
