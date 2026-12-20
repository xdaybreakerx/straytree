# Fictional Handoff Walkthrough

This walkthrough demonstrates how an orchestrating agent runs the Straytree CLI (`straytree`), validates schema `0.3`, joins local paths with its own session records, and presents a decision-ready handoff without mutating any repository or reading transcripts.

## 1. Fictional scenario & CLI invocation

Fictional developer workspace: `~/workspaces/atlas`, containing two Git stores (`atlas-api` and `atlas-web`) plus one registered out-of-root agent worktree (`~/.agent-wt/atlas-retry`).

1. **Local run for path-joining** (unredacted):
   ```sh
   "$STRAYTREE_CLI" --json --weight --processes ~/workspaces/atlas
   ```
2. **Redacted snapshot for sharing** (generated from a synthetic temp repo by the real `straytree` release binary): see [sample-report-redacted.json](sample-report-redacted.json).

### Validation summary (`bench/gate_b.py` rules)

- `schema_version`: `"0.3"`, `mode`: `"read_only_local"`, `exit_code`: `2` (matches process exit `2`).
- `collectors`: `git: "incomplete"`, `weight: "completed"`, `processes: "completed"`, `base: "not_requested"`.
- `summary.review` is **`0`**, `summary.unknown` is **`1`**, `summary.ok` is **`1`** — yet **10 `review` findings** exist inside `store-01` (`status: "unknown"`): 5 at worktree scope and 5 at store scope, plus 1 `unknown` finding (`missing_fetch_refspec`). `unscoped_errors` is empty (`0`).
- Fictional local-path to redacted-ID map (from the local unredacted run):
  - `store-01` → `~/workspaces/atlas/atlas-api/.git`
    - `wt-01` → `~/.agent-wt/atlas-retry` (`outside_scan_root: true`, `detached: true`)
    - `wt-02` → `~/workspaces/atlas/atlas-api`
    - `wt-03` → `~/workspaces/atlas/atlas-api-drafts`
    - `wt-04` → `~/workspaces/atlas/atlas-api-old` (`detached: true`, `stale: true`)
  - `store-02` → `~/workspaces/atlas/atlas-web/.git`
    - `wt-01` → `~/workspaces/atlas/atlas-web`
    - `wt-02` → `~/workspaces/atlas/atlas-web-exp` (`detached: true`)

---

## 2. Joined handoff report presented by the orchestrator

> **Scan status:** `unknown` (exit `2`) · **Stores:** 2 (`1 ok`, `0 review`, `1 unknown`) · **Worktrees:** 6 (`1` outside scan root) · **Collectors:** `git=incomplete`, `weight=completed` (`24,576 B`), `processes=completed` (`1` live).
> **Note:** `summary.review` is `0` because `atlas-api` is classified `unknown`, not because it is clean; all 10 `review` findings inside `atlas-api` are preserved below. No repositories were modified, fetched, or cleaned up.

### Per-worktree table

| Worktree | Straytree evidence (Git, weight, processes) | Session state & source | Read-only inspection (`next_check`) |
| :--- | :--- | :--- | :--- |
| `~/.agent-wt/atlas-retry` (`store-01/wt-01`, **outside scan root**, `detached`) | `detached_tip_outside_cached_refs`: 1 commit (`local_cache_only`) · cache `0 B` · `0` live procs | `ended` *(fictional orchestrator subagent registry: run `sub-14` exited)* | `git -C ~/.agent-wt/atlas-retry log --oneline -5 HEAD --not --remotes` |
| `~/workspaces/atlas/atlas-api` (`store-01/wt-02`) | `live_process_in_worktree`: 1 proc (`sleep`, pid `48024`, `confirmed`) · cache `8,192 B` | `active` *(fictional orchestrator workspace: current thread `thr-09`)* | `lsof -a -d cwd` |
| `~/workspaces/atlas/atlas-api-drafts` (`store-01/wt-03`) | `dirty_worktree`: 1 entry (`confirmed` — untracked files are work, not scratch); `ignored_possible_local_config`: 1 file (`heuristic`) · cache `16,384 B` · `0` live procs | `unknown` *(none — unlisted sibling worktree; could belong to a background subagent or another tool)* | `git -C ~/workspaces/atlas/atlas-api-drafts status --short` and `git -C ~/workspaces/atlas/atlas-api-drafts status --ignored --short` |
| `~/workspaces/atlas/atlas-api-old` (`store-01/wt-04`, `detached`, `stale`) | `stale_worktree_registration` (`confirmed`, path missing) · cache `0 B` · `0` live procs | `ended` *(fictional orchestrator log: directory removed in earlier manual step)* | `git -C ~/workspaces/atlas/atlas-api worktree list --verbose` |
| `~/workspaces/atlas/atlas-web` (`store-02/wt-01`) | No Git findings (`ok`) · cache `0 B` · `0` live procs | `pinned` *(fictional orchestrator pinned threads: `thr-02`)* | *(none suggested — keep while pinned)* |
| `~/workspaces/atlas/atlas-web-exp` (`store-02/wt-02`, `detached`) | `detached_head_clean_on_cached_ref` (`ok`, `local_cache_only`) · cache `0 B` · `0` live procs · **No Git evidence of unsaved work; usage unknown** (not marked safe or unused) | `unknown` *(none — not tracked by this orchestrator)* | *(confirm whether another harness or user owns this checkout before touching it)* |

### Store-level findings & scan errors

- **`atlas-api` (`store-01`, status `unknown`, `last_fetch_age_days: 0`):**
  - `missing_fetch_refspec` (`unknown`, `unavailable`): remote lacks a `remote.<name>.fetch` mapping, so remote tracking completeness could not be verified — inspect with `git -C ~/workspaces/atlas/atlas-api config --get-regexp '^remote\..*\.fetch$'`.
  - `shared_stash_present` (`review`, `confirmed`): `1` stash entry (counted once for the store) — inspect with `git -C ~/workspaces/atlas/atlas-api stash list`.
  - `branch_outside_cached_refs` (`review`, `uncertain_may_be_squash_merged_or_stale_fetch`): 1 local branch with `1` commit outside cached remotes (may already be squash-merged/rebased or affected by fetch state) — inspect with `git -C ~/workspaces/atlas/atlas-api log --oneline --branches --not --remotes`.
  - `branch_missing_upstream` (`review`, `confirmed`, 3 entries; each carries `branch.branch_id`, so join to `store.branches[]` for labels; unsetting the fetch refspec can also drop upstream resolution) — inspect with `git -C ~/workspaces/atlas/atlas-api branch -vv`.
- **`atlas-web` (`store-02`, status `ok`, `last_fetch_age_days: 0`):** no store-level findings.
- **Scan-level `unscoped_errors`:** none (`0`).

### What could not be checked

- **Incomplete Git remote comparison on `atlas-api` (`collectors.git == "incomplete"`):** `missing_fetch_refspec` prevents verifying whether local commits are mirrored on the remote; cached-ref checks reflect only existing local refs (`local_cache_only` / `uncertain_may_be_squash_merged_or_stale_fetch`).
- **Unknown session ownership on 2 worktrees:** `~/workspaces/atlas/atlas-api-drafts` and `~/workspaces/atlas/atlas-web-exp` are absent from this orchestrator's registry (`unknown`, not `inactive`). Conversation transcripts were not read.
- **No network / PR / CI state:** remote branches, PR merges, and off-machine backups were not queried.
- **No destructive actions taken:** reply with per-worktree decisions if you want to inspect diffs, keep, archive, or remove any item.
