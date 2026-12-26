# Straytree JSON Contract (`schema_version: "0.3"`)

0.3 is the only supported schema, and it may change before 1.0.

Every field below was verified against the Straytree Rust release binary (`target/release/straytree`) run on synthetic temporary repositories and cross-checked against `src/model.rs`, `bench/gate_b.py`, and `bench/gate_c.py`.

## Compatibility & validation rules

1. **Refuse unknown `schema_version`:** accept only `"0.3"`. If `schema_version` is missing or any other value, abort and report an incompatible schema rather than guessing field meanings.
2. **Require read-only mode:** assert `mode == "read_only_local"`.
3. **Distinguish invocation errors from `unknown` scans:** exit `64` is a usage error (unknown or invalid flag, removed flags such as `--schema` or `--overview`) and `78` is a configuration or identity key error. Both leave stdout empty and end stderr with a no-scan line. Exit `0`/`1`/`2` always comes with a JSON report. If exit `2` arrives with empty or invalid stdout (the report could not be written), treat the run as failed. Never treat empty output as clean.
4. **Match exit status:** require process exit code `∈ {0, 1, 2}` and `process_exit == report.exit_code`.
5. **Check redaction mode:** verify `redacted` matches intent (`false` for local orchestrator path-joining; `true` when consuming or emitting a redacted handoff).
6. **Validate scopes & findings:** read findings from all three scopes:
   - `scan`: `report.unscoped_errors`
   - `store`: `store.findings` (for each store in `report.stores`)
   - `worktree`: `worktree.findings` (for each worktree in `store.worktrees`)
   Every finding's `severity` must be in `{"ok", "review", "unknown"}`. Require `exit_code == (2 if any unknown else 1 if any review else 0)`.
7. **Validate `collectors`:** require it, with:
   - `collectors.git ∈ {"completed", "incomplete"}`
   - `collectors.weight ∈ {"completed", "incomplete", "not_requested"}`
   - `collectors.processes ∈ {"completed", "incomplete", "not_requested"}`
   - `collectors.base ∈ {"completed", "incomplete", "not_requested"}`
   - If any collector is `"incomplete"`, require `exit_code == 2`.

## Top-level object (`Report`)

| Field | Type | Always present | Notes |
| :--- | :--- | :---: | :--- |
| `schema_version` | string | yes | `"0.3"` |
| `generator` | object | yes | `{name: "straytree", version}` |
| `scan_scope` | object | yes | `{root_count, roots?, root_keys?, config_digest?, digest_kind?}`; see Snapshot identity |
| `identity` | object | no | `{algorithm, key_check}`, only with `--identity-key` |
| `mode` | string | yes | Always `"read_only_local"` |
| `redacted` | bool | yes | `true` when invoked with `--redact`, else `false` |
| `exit_code` | int | yes | `0` (`ok`), `1` (`review`), or `2` (`unknown`); matches process exit code |
| `collectors` | object | yes | `{ git, weight, processes, base }` |
| `unsupported_git_version` | object | no | `{installed, minimum_required}`, present only when a Git check failed in a way an older Git explains and the installed Git is older than `2.36` |
| `base` | object | no | Comparison summary when `--base` is requested |
| `summary` | object | yes | Aggregate counters across the scan |
| `stores` | array | yes | Deduplicated Git stores (`StoreReport[]`), deterministically sorted by canonical path |
| `unscoped_errors` | array | yes | Scan-level `Finding[]` not tied to a store (e.g., unreadable `chmod 000` dir) |

## Stores and nested repositories

Clones and submodules inside a checkout are separate `stores[]` entries. A submodule with uncommitted changes appears in its own store and as a changed path in its parent. A submodule whose checkout folder was removed (kept under `<common_dir>/modules` or `<common_dir>/worktrees/*/modules`) also appears as its own store at its Git directory, reporting its branches, detached commits and stashes without `stale` or file findings; a clean leftover submodule stays `"ok"`. The README lists the folders discovery does not enter. Absence from `stores[]` is not evidence that no repository exists there.

## `summary` object (`Summary`)

`ok`, `review` and `unknown` count repositories (`stores[]`). The totals that end the human output count worktrees instead, so the two differ. The human header also counts a replaced or moved registration that it shows with another row as an old registration, not a worktree; `worktrees_scanned` counts every entry.

| Field | Type | Notes |
| :--- | :--- | :--- |
| `ok` | int | Count of **stores** with `status == "ok"` |
| `review` | int | Count of **stores** with `status == "review"`. **Can be `0` while `review` findings exist inside `unknown` stores.** |
| `unknown` | int | Count of **stores** with `status == "unknown"` |
| `stores_scanned` | int | Total deduplicated stores (`ok + review + unknown`) |
| `worktrees_scanned` | int | Total `worktrees[]` entries across all stores: registered worktrees plus checkouts found where no registration points. A folder whose registration was replaced by another checkout has two entries, in one store or two |
| `worktrees_outside_root` | int | Registered worktrees whose canonical path lies outside the scan root(s) |
| `reclaimable_cache_bytes` | int | Sum of known rebuildable cache bytes; **`0` placeholder when `collectors.weight == "not_requested"`** |
| `live_processes` | int | Total matched live processes; **`0` placeholder when `collectors.processes == "not_requested"`** |
| `unscoped_errors` | int | Count of items in top-level `unscoped_errors` |

## `stores[]` item (`StoreReport`)

| Field | Type | Always present | Notes |
| :--- | :--- | :---: | :--- |
| `store_id` | string | yes | Positional opaque ID (`store-01`, `store-02`, ...); can shift when discovery changes |
| `path` | string | unredacted only | Canonical Git common dir (e.g., `.../.git` or `.../repo.git`); **omitted when `redacted: true`** |
| `status` | string | yes | `"ok"`, `"review"`, or `"unknown"` (`unknown` outranks `review`) |
| `last_fetch_age_days` | int \| null | yes | Whole days since the newest modification time of a non-empty regular `FETCH_HEAD` in `<common_dir>` or `<common_dir>/worktrees/*`, or `null` if the age is unknown. This local timestamp cannot confirm a successful fetch or that cached refs are current. |
| `stashes` | int \| null | yes | Count of `refs/stash` entries (counted once per store); `null` if stash inspection failed (`git_command_failed`) |
| `worktrees` | array | yes | `WorktreeReport[]`, deterministically sorted |
| `findings` | array | yes | Store-scoped `Finding[]` (stashes, branches, remotes, fetch refspecs, store-level failures) |

## `worktrees[]` item (`WorktreeReport`)

| Field | Type | Always present | Notes |
| :--- | :--- | :---: | :--- |
| `worktree_id` | string | yes | Positional opaque ID within its store (`wt-01`, `wt-02`, ...) |
| `path` | string | unredacted only | Canonical worktree path; **omitted when `redacted: true`**. Canonicalize orchestrator paths before joining. Not unique: a replaced registration usually has the same path as the entry for the checkout now there, which may be in another store. It keeps its registered path instead, so do not follow links in it when joining, in two cases only: the registered folder is itself a symlink (links above it are still resolved), or it leads to a folder that another entry of this repository stands for. Otherwise the path is canonical, also where a parent folder has become a symlink |
| `outside_scan_root` | bool | yes | `true` if the registered worktree sits outside every scanned root |
| `bare` | bool | when `true` | Omitted when `false` |
| `detached` | bool | when `true` | Omitted when `false` |
| `stale` | bool | when `true` | Omitted when `false`; path is missing or marked `prunable`, or the folder no longer holds this registration's checkout. A folder moved by hand has a second entry at its current path when that path was scanned. A linked worktree's folder is **replaced** when it has no `.git`, or its `.git` leads to a Git directory that is not this registration's: another worktree, a clone, a submodule or a new repository. A checkout there counts only if Git opens it. An unreadable or odd `.git`, one that leads nowhere (as after a repository is moved), or a repository Git refuses is not proof: it gives a `git_command_failed` finding instead, and leaves the folder unconfirmed (see below). Another checkout of the same repository there has an entry of its own, with the `head` its `.git` leads to; another repository's is in that repository's store, which is audited even when the folder is outside the scanned paths. In that case the registration only points there: a copied repository lists folders that never held its own checkouts, so do not infer that anything was moved or removed |
| `moved_to` | string | on some `stale` entries | `worktree_id`, in the same store, of the entry this missing folder moved to. Set only when the old folder is gone or replaced, and exactly one folder's `.git` still points at this registration, counting every folder the scan looked into, for any store, including outside the scanned paths. Where several registrations share one recorded path (such as relative registrations resolved through symlinks), registrations whose `HEAD` differs from the claimant's or live folders using a different registration directory are excluded; if exactly one remains, it is linked. Branch and commit only reject a match, never make one: nothing is linked where the two entries are known to differ in either. `.git` is read as Git reads it, including folders Git could not resolve; if one cannot be read safely (permissions, or not a regular file), nothing in the store is linked. Matching covers only the folders that were inspected with Git: a copy inside a skipped cache folder is not counted, even when `--weight` measures it. A `.git` file over Git's 1 MiB limit claims nothing. Omitted otherwise, which does not show the folder was deleted: it may be outside the scanned paths, several copies may claim it, or two registrations with matching `HEAD`s may be listed at the same path |
| `replaced_by` | string | on some `stale` entries | `worktree_id`, in the same store, of the checkout now in this replaced registration's folder. This entry records what the old registration still holds, and follows the entry it names. The two have the same `path` unless this entry keeps its registered one (see `path`). Omitted when the folder holds no checkout of this repository, so it does not mark every replaced registration. Nothing in the folder is evidence about a replaced registration. With `moved_to` as well, its own folder was found elsewhere |
| `shares_registration_with` | string | on some entries | `worktree_id`, in the same store, of the entry that stands for the same Git directory or worktree registration (for example when a worktree folder was copied, or when a missing or replaced registration is claimed by multiple copies). Uncommitted changes, ignored files, cache size, and live processes stay on each folder's own entry. `detached_tip_outside_cached_refs` is dropped from this entry only when the named entry reports the same finding for the same commit ID; do not treat an entry with `shares_registration_with` as clean without checking the named entry. Never sets `moved_to`. Omitted when no other entry shares this registration |
| `reclaimable_cache_bytes` | int | yes | Rebuildable cache bytes in this worktree, excluding checkouts nested inside it; `0` when `--weight` was not requested |
| `live_process_count` | int | yes | Matched processes with `cwd` inside this worktree, counted for the innermost checkout only; `0` when `--processes` was not requested |
| `live_processes` | array | when non-empty | `ProcessInfo[]`: `{ pid: int, command: string, ports?: int[] }` (`ports` omitted when empty; CLI args are never emitted) |
| `findings` | array | yes | Worktree-scoped `Finding[]` |

## `findings[]` item (`Finding`)

| Field | Type | Always present | Notes |
| :--- | :--- | :---: | :--- |
| `code` | string | yes | Closed set of 16 snake_case `EvidenceCode` values (table below) |
| `severity` | string | yes | `"ok"`, `"review"`, or `"unknown"` |
| `certainty` | string | yes | `"confirmed"`, `"local_cache_only"`, `"uncertain_may_be_squash_merged_or_stale_fetch"`, `"heuristic"`, or `"unavailable"` |
| `count` | int | optional | Item count (e.g., dirty entries, stashes, ignored files, live processes); omitted when not applicable |
| `commit_count` | int | optional | Commit count (e.g., commits outside cached remotes); omitted when not applicable |
| `next_check` | string | optional | Strictly read-only, generic inspection command; never embeds paths, branch names, or deletion steps; omitted when `null`. Never run one in a `stale` or unconfirmed folder |

### Closed set of `EvidenceCode` values (16)

| `code` | Scope | `severity` | `certainty` | `next_check` |
| :--- | :--- | :--- | :--- | :--- |
| `dirty_worktree` | worktree | `review` | `confirmed` | `git status --short` |
| `detached_tip_outside_cached_refs` | worktree | `review` | `local_cache_only` | `git log --oneline -5 HEAD --not --remotes`; omitted on a `stale` entry, which has no checkout to run it in |
| `detached_head_clean_on_cached_ref` | worktree | `ok` | `local_cache_only` | *(omitted)* |
| `branch_outside_cached_refs` | store | `review` | `uncertain_may_be_squash_merged_or_stale_fetch` | `git log --oneline --branches --not --remotes` |
| `branch_missing_upstream` | store | `review` | `confirmed` | `git branch -vv` |
| `unborn_branch` | store | `review` | `confirmed` | `git status` |
| `stale_worktree_registration` | worktree | `review` | `confirmed` | `git worktree list --verbose` |
| `shared_stash_present` | store | `review` | `confirmed` | `git stash list` |
| `ignored_possible_local_config` | worktree | `review` | `heuristic` | `git status --ignored --short` |
| `ignored_unclassified_present` | worktree | `ok` | `heuristic` | *(omitted)* |
| `live_process_in_worktree` | worktree | `review` | `confirmed` | `lsof -a -d cwd` |
| `missing_remote` | store | `unknown` | `unavailable` | `git remote -v` |
| `missing_fetch_refspec` | store | `unknown` | `unavailable` | `git config --get-regexp '^remote\..*\.fetch$'` |
| `inaccessible_path` | scan / store / worktree | `unknown` | `unavailable` | `ls -ld <path>` |
| `git_command_failed` | scan / store / worktree | `unknown` | `unavailable` | *(omitted)* |
| `process_inspection_unavailable` | scan | `unknown` | `unavailable` | *(omitted)* |

An unreadable submodule checkout can produce `inaccessible_path` at store scope if Git cannot list the worktrees. A failed common directory check can produce `git_command_failed` in `unscoped_errors`.

## Snapshot identity (`--identity-key FILE`)

`scan_scope: {root_count, roots?, root_keys?, config_digest?, digest_kind?}` is always present. `roots` appear only unredacted. With a caller-held key file, the report adds `identity: {algorithm: "hmac-sha256-128", key_check}`, `store_key`, `worktree_key`, `branch_key` (on `branches[]` and `findings[].branch`) and `base.ref_key`. These are 32-hex HMAC values that survive renumbering and redaction. `worktree_key` follows the path, except that an entry with `replaced_by` has a different key from the entry now at its path, and when several entries in a store still share the same path and role (for example multiple relative registrations resolving to one folder), each colliding entry's key also incorporates its registration identity so every entry in the store has a distinct, stable key. Positional IDs do not. Compare keyed reports only when their keys and coverage match. Missing observations never establish deletion. Never generate, store or pass the key file yourself unless the user provides one.

### Effective scan settings

`scan_scope.config_digest` identifies the effective scan settings even when no config file was supplied. Changing `--weight` alone changes the digest. It covers these normalized inputs.

- `exclude_dirs`, `extra_rebuildable_dirs` and `extra_local_config_patterns`, each sorted with duplicates and empty strings removed
- the effective Git timeout in milliseconds (`--timeout`, then a positive `default_timeout_secs`, otherwise 10 seconds)
- whether `--weight` and `--processes` were requested, and the raw `--base` ref or `null`

Roots are recorded separately. Parallelism (`--jobs` or `default_jobs`), presentation options, the config file path and the global Git ignore file are excluded. Changes to global ignores can move files between `dirty_worktree` and `ignored_*` even when digests match.

| Invocation | `digest_kind` | `config_digest` |
| :--- | :--- | :--- |
| With `--identity-key`, including redacted output | `hmac` | HMAC-SHA256-128, 32 lowercase hex characters |
| Without a key, unredacted | `sha256` | SHA-256, 64 lowercase hex characters |
| Without a key, redacted | omitted | omitted |

## Redaction

- **Under `--redact`:** `store.path` and `worktree.path` are omitted; raw remote URLs, commit subjects, raw stderr, process CLI arguments, and file contents are never emitted. Executable basenames (`command`), counts, byte sizes, `outside_scan_root`, `last_fetch_age_days`, `code`, `severity`, `certainty`, and generic `next_check` strings are retained.
## Branch, dirty, failure, tip and base fields

The Rust tests check these against the real CLI, and `bench/gate_b4.py` checks a failed base comparison.

| Location | Key | Meaning |
| :--- | :--- | :--- |
| top level | `base` | Present with `--base`: `{label?, present_in_stores, absent_in_stores}`. `label` is omitted under `--redact` |
| `stores[]` | `branches[]` | One per local branch in `br-NN` order: `{branch_id, label?, worktree_id?, has_upstream, outside_cached_count, tip_committed_unix, vs_base?}` |
| `worktrees[]` | `head` | `{kind: branch\|detached\|unborn, branch_id?}`. On a `stale` entry, as recorded by the registration. Omitted when the folder's `HEAD` or checked-out branch could not be confirmed, with a `git_command_failed` finding. `unborn` when the recorded branch has no commits, including a branch since deleted; omitted when a detached commit no longer exists |
| `worktrees[]` | `tip_committed_unix`, `vs_base?` | Committer timestamp of HEAD (not activity evidence). Base comparison when `--base` is given. A `stale` entry has no `vs_base`; its `tip_committed_unix` is omitted when the recorded commit or branch no longer exists, and `null` with a `tip_timestamp_check` finding when the check failed |
| `findings[]` | `branch` | `{branch_id, label?, worktree_id?}` on branch-scoped findings. Join to `store.branches[]` by `branch_id` |
| `findings[]` | `dirty_breakdown` | `{total, tracked, staged, unstaged, staged_and_unstaged, conflicts, untracked, untracked_dirs}`; `total == count` |
| `findings[]` | `failure_context` | Stable snake_case reason on every `git_command_failed`, such as `stash_check`, `fetch_refspec_check`, `base_comparison`, `tip_timestamp_check`, or `worktree_record_check` |
| `findings[]` | `worktree_record` | Canonical path of the affected worktree record file or `worktrees` directory on `worktree_record_check`; **omitted when `redacted: true`** |

- `worktree_record_check` means a linked worktree record under `<common_dir>/worktrees` (such as `HEAD` or `gitdir`) or the `worktrees` directory itself could not be read, so commits in that worktree may be missing from the report. On the main checkout it means that `<common_dir>/HEAD` could not be read. Do not treat the scan as complete or prune the record. A damaged or unreadable local branch file appears in `branches[]` with `null` `outside_cached_count` and `tip_committed_unix` (its `has_upstream` is `false` without having been checked) alongside a store-scoped `branch_commit_check` finding naming that branch (and on a worktree entry only if its record is intact and names an unreadable ref that could not be placed in `branches[]`). An unreadable branch folder or `refs/heads`, or an empty or dangling-symlink `packed-refs`, produces `branch_list_check`, and an unreadable or damaged `refs/stash`, a resolving `refs/stash` with no listed stash entries, or a non-empty or unreadable stash log without a resolvable `refs/stash` produces `stash_check` with `stashes: null`.

- `vs_base` is `{status: compared|base_not_present|failed, ahead?, behind?, contained?}`. `contained` uses cached refs only, and `false` may still mean squash-merged or a stale fetch. `base_not_present` is informational. `failed` comes with a `git_command_failed` finding and exit 2.
- `null` (`outside_cached_count`, `tip_committed_unix`) means the value could not be established, and a matching `git_command_failed` exists. Never read `null` as zero.
- A folder is **unconfirmed** when the scan cannot tell that it holds the registration's own checkout. The checkout checks are skipped, since Git there may answer for a checkout around the folder. The entry is not `stale`: it has `git_command_failed` with `status_check` and no file findings or branch (except an unconfirmed submodule audited from its Git directory, which reports the branch recorded by its Git directory's `HEAD`). A detached commit and `vs_base` come from the recorded commit, read in the repository itself, and `detached_tip_outside_cached_refs` has no `next_check`.
- `status_skipped_repo_filter` means file changes were not checked because a Git filter is configured. When only a submodule configures one, the parent worktree keeps its own `dirty_worktree` finding alongside it.
- `label` values are sanitized branch names, present only in unredacted output. `branch_id`, `worktree_id` and `store_id` are positional within one scan; don't compare them across scans.
- Redaction keeps IDs, counts, booleans, statuses and timestamps. Treat timestamps as low-risk metadata, not as anonymous.
