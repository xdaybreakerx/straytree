"""Candidate CLI checks on disposable input. Does not package or publish."""
import json
import re
import subprocess
import tempfile
from pathlib import Path

from fixtures import init_origin_and_clone, snapshot_tree
from gate_b import RUST_BIN, handoff, require


def check(root):
    (root / "workspace").mkdir()
    _, repo = init_origin_and_clone(root, "fictional")
    secret = "synthetic-private-marker"
    config = root / secret

    def run(*args, code=0):
        before = snapshot_tree(root)
        result = subprocess.run([RUST_BIN, *args], cwd=repo, capture_output=True, timeout=20)
        require(snapshot_tree(root) == before, "unexpected write")
        require(result.returncode == code, "unexpected CLI exit")
        require(secret.encode() not in result.stdout + result.stderr, "redacted config leak")
        return result.stdout

    flags = set(re.findall(rb"--[a-z-]+", run("--help")))
    require(flags == set(b"--json --redact --weight --processes --verbose --timeout --jobs "
                         b"--config --color --base --identity-key --version --help".split()), "review CLI changes")
    require(b"\x1b" not in run("--color=never", "--verbose"), "ANSI in plain text")
    for invalid in (None, '{"default_jobs":"' + secret + '"}'):
        if invalid:
            config.write_text(invalid)
        require(not run("--redact", "--json", "--config", config, code=78), "invalid config report")
    config.write_text('{"default_jobs":1}')
    payload = run("--json", "--redact", "--config", config, "--jobs=2", "--timeout=10")
    report = json.loads(payload)
    require(handoff(payload, 0)["state"] == "ok", "default root")
    require(report["generator"] == {"name": "straytree", "version": report["generator"]["version"]},
            "generator")
    unversioned = report.copy()
    del unversioned["collectors"]
    for changes in ({"redacted": False}, {"schema_version": "9"}, {"schema_version": "0.1"},
                    {"exit_code": 1}, {"generator": {"name": "other"}},
                    {"collectors": dict(report["collectors"], weight="incomplete")}):
        try:
            handoff(json.dumps(report | changes), 0)
        except AssertionError:
            continue
        raise AssertionError("invalid handoff accepted")
    try:
        handoff(json.dumps(unversioned), 0)
        raise AssertionError("report without coverage accepted")
    except (AssertionError, KeyError) as err:
        require("accepted" not in str(err), "report without coverage accepted")
    print("CLI, config redaction, default root and schema 0.3 contract passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
