<p align="center">
  <img src="assets/straytree-mascot.png" width="240" alt="A brown tabby kitten in a teal scarf clinging to a forked branch">
</p>

# Straytree

Find the work left behind after parallel coding sessions.

Straytree is a local, read-only Git workspace auditor. Start with a project directory and it follows registered worktrees, including checkouts outside that directory. It reports dirty files, detached commits, stale registrations and shared stashes. Optional checks show cache sizes and processes whose working directories match a checkout.

## Try the Rust prototype

With Git and a Rust toolchain supporting edition 2024, build from the repository root.

```sh
cargo build --release --locked
target/release/straytree --help
```

Replace the example directory with a trusted workspace. Default output is a short grouped summary for humans; pass `--verbose` for full per-repo tables, finding codes and inspection commands, or `--json` (schema `0.3`) for tools.

```sh
target/release/straytree ~/repos
target/release/straytree --verbose ~/repos
target/release/straytree --weight --processes --json --redact ~/repos
```

Example default output:

```text
Straytree · ~/repos · 2 repos, 4 worktrees

Needs a look (3)
  app          1 commit not on any remote (main)
  app-hotfix   2 commits not on any remote (detached)
  lib          1 untracked file

Nothing found (1)
  app-feature

Compared with your last fetch only. Nothing was fetched, and unpushed commits may already be squash-merged or rebased.
Straytree can't tell whether an agent or person is still using a worktree.
3 need a look · 0 couldn't check · 1 nothing found (exit 1)
More: --verbose for details and commands, --json for tools.
```

| Exit | Meaning |
|---|---|
| 0 | Requested checks completed with no review findings in scope. |
| 1 | Inspect the reported work. |
| 2 | Evidence is incomplete. Keep any confirmed findings. A report is always written, unless the output itself fails. Stderr then says why. |
| 64 | Usage error. No scan was performed and stdout is empty. |
| 78 | Configuration or key-file error, including an unknown key in the config file. No scan was performed and stdout is empty. |

Remote comparisons use cached refs. A squash merge or rebase can leave a commit outside those refs. A clean scan cannot establish backup coverage or deletion safety. A process match shows location, not which agent started it.

Redaction hides paths and branch names. Review output before sharing it, especially process names, PIDs and ports. Positional IDs such as `store-01` apply to one scan; pass `--identity-key FILE` for keys that stay stable across scans.

## What a scan covers

A scan finds every checkout under the directories you name, including clones and submodules inside other checkouts, then follows registered worktrees elsewhere. If you start inside a repository's subfolder, it reports that repository. A worktree folder moved by hand is inspected where it is now, and its old registration is listed as missing.

A scan does not look for repositories in:

- dependency and cache folders such as `node_modules` and `.venv`, or `build`, `dist` and `target` inside a checkout
- folders named by `exclude_dirs` in your config file
- bare repositories stored inside a checkout, because their config can arrive with a clone
- worktrees outside the directories you name, beyond the worktree itself

A folder that cannot be read gives exit 2.

Files matched by your global Git ignore file count as ignored, not as untracked work. Nothing else is read from your own Git config.

Scans block the hooks, filters, signature verifiers and similar programs that repository config can name. If a repository or one of its submodules configures a Git filter, the affected file check is skipped and reported as incomplete.

## Project status

Private and unreleased, under the [MIT licence](LICENSE). The scanner has been tested on macOS and Linux ARM64.
Read the [JSON contract](skill/straytree-handoff/references/json-contract.md) and
[handoff skill](skill/straytree-handoff/SKILL.md) for integration guidance.
See [contributing](CONTRIBUTING.md) for local checks and [security](SECURITY.md) for reporting issues.
