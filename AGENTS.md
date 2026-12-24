# Straytree

## Start here

Read [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md) first. Check `git status -sb` and recent commits before editing. Preserve existing work. A cached tracking branch alone cannot confirm live GitHub sync.

Keep private research, personal paths, real reports and key material out of the repository. Preserve the [mascot](assets/straytree-mascot.png) and its README reference.

## Scanner and handoff contract

Keep scans local, read-only and unprivileged. Never fetch, push, prune or remove work as part of a scan. Cached refs cannot establish remote presence or deletion safety. A process location cannot establish agent ownership. Straytree reads no agent sessions. Never run a program named in repository config; `GitRunner` blocks filters, hooks and signature verifiers, including those of submodules. The only setting it reads from the user's own Git config is `core.excludesFile`. The [companion skill](skill/straytree-handoff/SKILL.md) uses context supplied by the caller.

Preserve the grouped human summary, the grouped `--verbose` view for people and [JSON schema 0.3](skill/straytree-handoff/references/json-contract.md). Cache sizes, processes and base comparisons are opt-in. Positional IDs apply to one scan. Stable keyed comparisons require the same caller-held `--identity-key` across scans. Review redacted output for process metadata before sharing.

Exits 0, 1 and 2 produce reports. On 2, retain confirmed findings alongside incomplete checks. Usage errors (64) and configuration or key errors (78) leave stdout empty.

## Testing and releases

Use synthetic repositories only. Follow the [local checks](CONTRIBUTING.md) in order because [the acceptance suite](bench/check.sh) runs the release binary. Preserve fixture isolation for Git maintenance, commit timestamps and Linux process visibility. Keep the test home separate from temporary repositories.

Do not claim that a revision passes without checking it. Before releasing a revision, confirm that CI passes on it. Do not release while a release-blocking defect is open. Publishing a package is a separate step: ask the owner first. `publish = false` in `Cargo.toml` blocks an accidental upload.

A native snapshot diff is deferred. Ask the owner before building one.
