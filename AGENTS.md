# Straytree

## Start here

Read [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md) first. Open the real `straytree` folder directly in T3. The old `macdoc` symlink can prevent the sandbox from starting. Confirm that `Cargo.toml`, `src/` and `tests/` are at the repository root. Check `git status -sb` and recent commits before editing. Preserve existing work. A cached tracking branch alone cannot confirm live GitHub sync.

## Repository split completed 20 December 2026

- **`straytree`** is the private product repository and the only active Rust implementation. Build from this root. Preserve the personalised [mascot](assets/straytree-mascot.png) and its README reference.
- **`straytree-dev`** is the separate private archive. It retains the original history, Go baseline, research, comparison benchmarks, trial packets, design studies and offline Python snapshot diff. Its earlier migration and checkpoint instructions are historical. Do not repeat the split or mirror routine product changes there.
- Keep private research, personal paths, real reports and key material out of the product repository.

## Scanner and handoff contract

Keep scans local, read-only and unprivileged. Never fetch, push, prune or remove work as part of a scan. Cached refs cannot establish remote presence or deletion safety. A process location cannot establish agent ownership. Straytree reads no agent sessions. Never run a program named in repository config; `GitRunner` blocks filters, hooks and signature verifiers, including those of submodules. The only setting it reads from the user's own Git config is `core.excludesFile`. The [companion skill](skill/straytree-handoff/SKILL.md) uses context supplied by the caller.

Preserve the grouped human summary, detailed `--verbose` output and [JSON schema 0.3](skill/straytree-handoff/references/json-contract.md). Cache sizes, processes and base comparisons are opt-in. Positional IDs apply to one scan. Stable keyed comparisons require the same caller-held `--identity-key` across scans. Review redacted output for process metadata before sharing.

Exits 0, 1 and 2 produce reports. On 2, retain confirmed findings alongside incomplete checks. Usage errors (64) and configuration or key errors (78) leave stdout empty.

## Verification and next decisions · 24 December 2026

The split was verified at product `52e2880` and archive `032d047`. Both private main branches passed macOS and Linux CI. A fresh product clone passed formatting, Clippy, 84 Rust tests and the scanner acceptance suite. These are historical results. Recheck the current revision before claiming it passes.

Use synthetic repositories only. Follow the [local checks](CONTRIBUTING.md) in order because [the acceptance suite](bench/check.sh) runs the release binary. Preserve fixture isolation for Git maintenance, commit timestamps and Linux process visibility. Keep the test home separate from temporary repositories.

The human developer trial remains **on hold**, confirmed by the owner on 24 December 2026. If the owner resumes it, use the B.8 packet in the archive and follow its neutral instructions. A native snapshot diff remains deferred.

The owner chose the MIT licence and delegated the release gate on 24 December 2026. **The gate is closed.** Open it only when CI passes on the release revision for macOS and Linux, and these known defects are fixed with regression tests:

- the global `core.excludesFile` is ignored, so globally ignored files are reported as untracked
- a `.bare` directory with a `.git` pointer file always fails the stash check and exits 2
- a closed output pipe panics with undocumented exit 101
- unknown keys in the config file are accepted silently
- the documented Rust requirement is too low; the code needs 1.88

Making the repository public or publishing a package is a separate step. Ask the owner first.
