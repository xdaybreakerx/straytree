---
name: straytree-handoff
description: Run the Straytree CLI (`straytree`) locally at handoff, end of session, or before deleting worktrees or resetting a machine, then join its read-only Git/weight/process JSON with the orchestrator's own session knowledge without reading transcripts or mutating repos. Do not use for general disk cleanup, PR/CI status, or tasks requiring network access.
---

# Straytree Handoff

Use the Straytree CLI to inspect local Git stores and linked worktrees (including out-of-root agent worktrees), interpret its read-only evidence, and join each worktree path with session state known only to the orchestrator. Straytree collects no session data. Never read conversation transcripts by default.

> **CLI binary:** The Straytree CLI is built as `straytree` (`target/release/straytree`). In the commands below, set `STRAYTREE_CLI=straytree` (or the absolute path to the built binary).

## 1. When to use

- **Use when:** taking over parallel agent work across tools, ending a session that spawned worktrees, or auditing before deleting worktrees or resetting a machine.
- **Do not use for:** general disk cleanup, PR/CI status, remote branch synchronization, or anything requiring network access.

## 2. Run the audit

Run locally and **unredacted** so worktree paths can be joined with orchestrator records:

```sh
"$STRAYTREE_CLI" --json [--weight] [--processes] <roots...>
```

- Pass `--weight` only when cache sizes matter and `--processes` only when live processes/ports matter.
- Add `--redact` **only** when the JSON output will leave the machine (sharing, filing an issue, or passing to an external consumer).
- **Strictly read-only:** never run `git fetch`, `git worktree prune`, `git worktree remove`, `git stash drop`, `kill`, or any cleanup/mutation command during an audit.
- **JSON is schema `0.3`:** it includes branch IDs and labels, the dirty breakdown, failure context, tip timestamps and `generator` (see [references/json-contract.md](references/json-contract.md)). Add `--base <ref>` when an integration-branch comparison helps. For humans running the CLI directly, the default output is a short grouped summary (`Needs a look`, `Couldn't check`, `Nothing found`); `--verbose` shows every checkout and branch grouped by repository, in the same plain words, with inspection commands for a person to run in repositories they trust (the commands follow each repository's own Git settings). It has no finding codes or positional IDs unless redacted, so agents read `--json`. Unknown flags exit 64 with empty stdout.

## 3. Interpret the JSON report

Full field reference and compatibility rules: [references/json-contract.md](references/json-contract.md).

### Exit codes & validation (matching `bench/gate_b.py` `handoff()`)

1. **Exit `64` (usage error) or `78` (config error)** means no scan was performed: stdout is empty and stderr ends with `…; no scan was performed (exit 64|78)`. Fix the invocation and rerun; never treat it as clean. Exit `0`/`1`/`2` always comes with a report. Treat exit `2` with empty or non-JSON stdout as a broken run (older builds also used `2` for usage errors), never as clean.
2. Parse stdout JSON and enforce compatibility:
   - Require `schema_version == "0.3"` (refuse any other version rather than guessing) and `mode == "read_only_local"`.
   - Confirm `redacted` matches how you ran the CLI (`false` for local path-joining; `true` for redacted handoff payloads).
   - Require process exit code `∈ {0, 1, 2}` and `exit_code == report.exit_code`.
3. **Collect findings across all three scopes** (do not drop `review` findings when overall exit is `2` or a store's `status` is `unknown`):
   - `scan` scope: `report.unscoped_errors`
   - `store` scope: `store.findings` (keyed by `store_id`)
   - `worktree` scope: `worktree.findings` (keyed by `store_id/worktree_id`)
   - Validate every finding's `severity ∈ {"ok", "review", "unknown"}`. Ignore `ok` informational items when building action sets; keep `review` and `unknown` lists separate.
4. **Cross-check consistency:**
   - `expected_exit = 2 if unknown else (1 if review else 0)` must equal `exit_code`.
   - `summary.review` counts *stores* whose highest status is `review`; it can be `0` even when confirmed `review` findings live inside `unknown` stores. Never gate reporting on `summary.review > 0`.
5. **Check `collectors` coverage** (`git`, `weight`, `processes`, `base`):
   - Valid states: `git ∈ {completed, incomplete}`; `weight`, `processes`, `base ∈ {completed, incomplete, not_requested}`. Refuse a report without `collectors`.
   - Any `incomplete` collector requires `exit_code == 2`; counts then reflect only observations gathered so far.
   - `not_requested` is **not** evidence of absence: `reclaimable_cache_bytes: 0` and `live_process_count: 0` are placeholders when those collectors were omitted.

### Certainty labels

Always carry certainty caveats into the handoff summary:

- `confirmed`: directly observed local state (dirty files, shared stash, live process, stale registration, missing upstream, unborn branch).
- `local_cache_only`: compared only against local cached `refs/remotes/*` (no network fetch; e.g., `detached_tip_outside_cached_refs`).
- `uncertain_may_be_squash_merged_or_stale_fetch`: branch commits outside cached remotes may already be squash-merged/rebased or masked by a stale fetch (`last_fetch_age_days`).
- `heuristic`: filename pattern match without reading file contents (e.g., `ignored_possible_local_config` for `.env*`).
- `unavailable`: requested check could not establish a conclusion (`unknown`).

A `stale` entry can be a folder that was moved by hand. When it has `moved_to`, it and the entry with that `worktree_id` in the same store are one worktree: report them once, at the new path, and hold any pruning, which would delete the Git data the moved folder still needs. Do not match entries by branch or commit to decide that a folder moved. When `moved_to` is absent but a match still looks possible (another entry with the same branch as the missing entry's `head`, copies of the folder, a session record naming another path, or parent folders that were not scanned), say it is unconfirmed and hold pruning too.

An entry with `shares_registration_with` shares one Git directory or worktree registration with the named `worktree_id` in the same store (for example a copied worktree folder, or a missing or replaced registration claimed by multiple copies). Uncommitted changes, ignored files, cache size, and live processes remain on each folder's own entry, while duplicate unpushed detached commits are reported once on the named entry. Do not treat an entry with `shares_registration_with` as clean without checking the named entry, and hold pruning.

A `stale` entry whose path exists is a registration whose folder no longer holds its checkout: something else is there. `replaced_by` names that checkout when it belongs to the same repository; otherwise it may have an entry in another store, with the same path. The `stale` entry keeps its registered path instead where that folder is itself a symlink, or leads to a folder that another entry of the same repository stands for. Another repository's checkout there does not show that it replaced anything: a copied repository lists the original's folders. Join sessions for the folder to the entry that is not `stale`. Report what the old registration records (`head`, `tip_committed_unix`, `detached_tip_outside_cached_refs`), and hold pruning: the registration may be all that still points at those commits.

A `git_command_failed` with `status_check` means the changed files are unknown, because `git status` failed or the folder could not be confirmed as that worktree. Do not run Git in that folder to fill the gap: it may answer for a checkout around it.

A `git_command_failed` with `worktree_record_check` means a linked worktree record (`HEAD`, `gitdir`, or the `worktrees` directory) could not be read, so its commits may be missing from the report; hold pruning and do not treat the worktree or store as clean.

## 4. Join with orchestrator session evidence

Canonicalize paths (resolve symlinks, expand `~`, normalize macOS `/private/var` vs `/var`) before matching orchestrator records to each `worktree.path` (including `outside_scan_root: true` entries).

For every discovered worktree, assign one session state from what the orchestrator **actually knows** from its own live/registry state, paired with its explicit **source**:

| Session state | Meaning | Example source |
| :--- | :--- | :--- |
| `active` | Currently running thread, turn, or live subagent in this orchestrator | `active subagent task #7` |
| `pinned` | Explicitly pinned or marked keep-open by the user in this orchestrator | `orchestrator pinned thread list` |
| `recent` | Known thread in this orchestrator active recently, now idle | `orchestrator thread registry (idle)` |
| `ended` | Known task/thread explicitly completed or closed in this orchestrator | `orchestrator subagent run #42 completed` |
| `unknown` | Not tracked by this orchestrator, or session state unavailable | `none — unlisted sibling worktree` |

Rules:
- **Never read conversation transcripts by default** to guess activity.
- Background subagents and other tools (T3 Code, Codex, Claude Code, Cursor, manual `git worktree`) often use sibling or external worktrees absent from the current conversation. Treat unlisted worktrees as `unknown`, never `ended` or `inactive`.
- Missing session evidence is always `unknown`, never `inactive`.
- A clean Straytree row plus `unknown` session state means **"no Git evidence of unsaved work; usage unknown"**—never "safe", "unused", or "ready to delete".

## 5. Present the handoff report

See [examples/handoff-walkthrough.md](examples/handoff-walkthrough.md) for a full worked example.

Lead with a short, plain-language summary matching Straytree's default style — grouped by **Needs a look**, **Couldn't check**, and **Nothing found** with one concise line per worktree (plain evidence phrases, no raw snake_case codes, and never the words "safe", "unused", "scratch", "ready to delete", "inactive", or "abandoned") — followed by details only when helpful:

1. **Per-worktree summary:** worktree path (or redacted ID + `outside scan root` / `detached` / `stale` / `bare` flags), plain Straytree evidence (with certainty caveats, plus cache/process facts **only** for requested collectors), Session state + source, and a read-only inspection command from Straytree's `next_check` when the user wants next steps.
2. **Store-level findings & scan errors:** list `store.findings` (shared stashes counted once per store, branches outside cached refs / missing upstream, missing remotes or fetch refspecs) and `unscoped_errors`. Join branch findings to `store.branches[]` by `branch.branch_id`, and use `dirty_breakdown` for staged, unstaged and untracked detail.
3. **What could not be checked:** explicitly list omitted collectors (`not_requested`), incomplete collectors, all `unknown` findings, `last_fetch_age_days` (`null` or stale), and every worktree with `unknown` session state.
4. **Safety posture:** treat untracked files as work, never as scratch. Hold every destructive step (`git worktree remove`, `rm -rf`, `git stash drop`, `git branch -D`, `kill`) for an explicit, per-item human decision.

## 6. Anti-patterns (do not do these)

Avoid these assumptions when interpreting a handoff.

- **Treating untracked-only trees as disposable/scratch:** labelling untracked files `scratch` risks dropping new drafts, specs, or generated deliverables not yet staged.
- **Inferring safety from PR existence:** any PR (including a closed unmerged PR) does not prove commits landed, and `--author @me` queries miss teammate or bot PRs.
- **Suppressing command errors:** redirecting `git status` failures to `/dev/null` turns permission errors, corrupt metadata, or filter blocks into false `clean` results; preserve exit `2` (`unknown`).
- **Fetching during an audit:** `git fetch` mutates refs/objects, requires network/credentials, and breaks the local read-only contract.
- **Relying on transcript mtime as activity:** Transcript mtimes miss pinned chats, other harnesses, and background subagents, and reading transcripts risks exposing private context.
- **Fixed inactivity thresholds:** arbitrary cutoffs (e.g., 4 days) cannot prove abandonment; paused work, pinned threads, or skewed commit timestamps still represent wanted work.

## 7. Handoff self-check

- [ ] Ran Straytree locally read-only with `--json` (unredacted for path joining; `--redact` only if output leaves the machine); added `--base <ref>` only when a base comparison was needed.
- [ ] Verified `schema_version == "0.3"`, `mode == "read_only_local"`, exit-code consistency, and all three finding scopes (`scan`, `store`, `worktree`).
- [ ] Preserved every `review` finding even when `exit_code == 2` or `summary.review == 0`.
- [ ] Reported `not_requested` / `incomplete` collectors and certainty caveats explicitly instead of treating `0` as absence.
- [ ] Joined paths via canonicalized paths; marked missing/unlisted worktrees `unknown` with source; never read transcripts by default.
- [ ] Never labelled any worktree "safe", "unused", or "scratch"; held all destructive actions for explicit per-item human approval.
