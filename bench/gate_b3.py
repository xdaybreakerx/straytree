"""Gate B.3 checks that the companion skill stays consistent with the CLI.

Run from the repository root after building the Rust release binary.
"""
import json
from pathlib import Path
import re
import subprocess

from gate_b import RUST_BIN, handoff, require

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skill" / "straytree-handoff"


def main():
    text = (SKILL / "SKILL.md").read_text()
    front = re.match(r"---\nname: (\S+)\ndescription: (.+?)\n---\n", text, re.S)
    require(front and front[1] == "straytree-handoff", "skill frontmatter")
    require(len(text.splitlines()) <= 250, "SKILL.md too long")

    files = [p for p in SKILL.rglob("*") if p.is_file()]
    for path in files:
        body = path.read_text()
        for marker in ("/Users/", "/home/", "/var/folders/", "/private/tmp"):
            require(marker not in body, f"local path in {path.name}")

    sample = (SKILL / "examples" / "sample-report-redacted.json").read_text()
    report = json.loads(sample)
    require(report["redacted"] is True, "sample must be redacted")
    view = handoff(sample, report["exit_code"])
    require(report["exit_code"] != 2 or view["review"], "sample should show review on exit 2")

    walkthrough = (SKILL / "examples" / "handoff-walkthrough.md").read_text()
    lead = walkthrough.split("### Worktree details", 1)[0]
    require(re.findall(r"^### (.+)$", lead, re.M) ==
            ["Needs a look", "Couldn't check", "Nothing found"], "walkthrough summary groups")
    worktrees = [wt["worktree_id"] for store in report["stores"] for wt in store["worktrees"]]
    require(re.findall(r"^\| `(wt-\d+)`", walkthrough, re.M) == worktrees,
            "walkthrough worktrees differ from sample")
    for finding in view["review"] + view["unknown"]:
        require(f"`{finding['code']}`" in walkthrough, "walkthrough omits " + finding["code"])

    help_text = subprocess.run([RUST_BIN, "--help"], capture_output=True, text=True,
                               timeout=10, check=True).stdout
    # Only Straytree's own invocation guidance; anti-patterns quote git/gh flags.
    usage = text.split("## 2.", 1)[1].split("## 3.", 1)[0] + text.split("## 7.", 1)[1]
    for flag in sorted(set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", usage))):
        require(flag in help_text, "SKILL.md names an unknown flag: " + flag)

    model = (ROOT / "src" / "model.rs").read_text()
    contract = (SKILL / "references" / "json-contract.md").read_text()
    codes = set(re.findall(r"`([a-z]+(?:_[a-z]+)+)`", contract))
    enum_body = re.search(r"pub enum EvidenceCode \{(.*?)\n\}", model, re.S).group(1)
    variants = {re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower()
                for name in re.findall(r"^\s+([A-Z][A-Za-z]+),", enum_body, re.M)}
    missing = variants - codes
    require(not missing, f"contract does not list evidence codes: {sorted(missing)}")
    print(f"Gate B.3 skill frontmatter, paths, sample handoff, flags and {len(variants)} codes passed.")


if __name__ == "__main__":
    main()
