"""Exercise real Linux /proc access with strace-injected permission errors."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from fixtures import init_origin_and_clone
from gate_a import BLOCKED, RUST_BIN, require


def check(root, repo, pid, port):
    trace = root / "opens"
    def scan(ordinal=None):
        # Only the main thread inspects /proc. Keep Git children out of the count.
        cmd = ["strace", "-qq", "-e", "trace=openat", "-o", trace]
        if ordinal is not None:
            cmd.extend(["-e", f"inject=openat:error=EACCES:when={ordinal}"])
        result = subprocess.run([*cmd, RUST_BIN, "--jobs=1", "--json", "--redact",
                                 "--processes", repo], capture_output=True, timeout=15)
        require(result.returncode == (1 if ordinal is None else 2), "unexpected exit")
        report = json.loads(result.stdout)
        tree = report["stores"][0]["worktrees"][0]
        require(any(f["code"] == "dirty_worktree" for f in tree["findings"]), "missing Git change")
        require([e["code"] for e in report["unscoped_errors"]] ==
                ([] if ordinal is None else [BLOCKED]), "incorrect inspection status")
        calls = [line for line in trace.read_text().splitlines() if line.startswith("openat(")]
        return calls, tree.get("live_processes", [])

    calls, processes = scan()
    require(any(p["pid"] == pid and port in p["ports"] for p in processes), "listener not detected")
    for path in ("/proc", "/proc/net/tcp", f"/proc/{pid}/fd"):
        ordinal = next(n for n, line in enumerate(calls, 1) if f'"{path}"' in line)
        failed, processes = scan(ordinal)
        line = failed[ordinal - 1]
        require(f'"{path}"' in line and "EACCES" in line and "INJECTED" in line,
                "permission failure hit unexpected syscall")
        if path != "/proc":
            require(any(p["pid"] == pid for p in processes), "lost visible process")
    print("Linux listener and three /proc permission failures passed.")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "workspace").mkdir()
        _, repo = init_origin_and_clone(root, "visibility")
        (repo / "draft").write_text("work in progress")
        # Only the fixture opens a loopback listener. No connections are made.
        with subprocess.Popen([sys.executable, "-c", """
import socket, sys
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    print(listener.getsockname()[1], flush=True)
    sys.stdin.read()
"""], cwd=repo, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                check(root, repo, child.pid, int(child.stdout.readline()))
            finally:
                child.stdin.close()


if __name__ == "__main__":
    main()
