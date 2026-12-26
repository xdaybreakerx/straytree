# Fictional handoff walkthrough

## 1. Read and validate the scan

This example uses [sample-report-redacted.json](sample-report-redacted.json), a synthetic report from a scan like this one.

```sh
"$STRAYTREE_CLI" --json --redact --weight --processes ~/workspaces/atlas
```

The report uses schema `0.3`, mode `read_only_local` and `redacted: true`. Check that the process exit matches the reported exit of `2`. The one store has status `unknown`, so `summary.unknown` is 1 and both `summary.ok` and `summary.review` are 0. Read all three finding scopes to recover the four review findings (two worktree, two store) alongside the incomplete check.

For this example the caller supplies fictional session information for this scan's IDs. Straytree reads no session records. For a local path join, use canonical paths from an unredacted report and the caller's own records. Never match positional IDs across runs.

## 2. Handoff for the caller

### Needs a look

- **wt-01** · This checkout is outside the scan root. One detached commit is missing from cached remote refs.
- **wt-03** · One untracked file needs review even though the detached commit appears on a cached remote ref.
- **store-01** · The repository has one shared stash. The branch checked out in wt-02 has no upstream.

### Couldn't check

- **store-01** · A remote has no fetch mapping, so the cached refs may be incomplete. Nothing was fetched.

### Nothing found

- **wt-02** · No changes found in the checkout. The caller reports an active session here.

### Worktree details

The scan covered three worktrees, one outside the root. Cache and process checks completed with 0 bytes of known caches and no matching processes in each worktree. Process counts cannot establish ownership.

| Worktree | Git evidence | Session and source | Optional inspection in a trusted checkout |
| :--- | :--- | :--- | :--- |
| `wt-01` (outside root, detached) | `detached_tip_outside_cached_refs` · 1 commit, cached refs only | Ended according to the caller's run log | `git log --oneline -5 HEAD --not --remotes` |
| `wt-02` | No worktree findings | Active according to the caller's current thread | See branch check below |
| `wt-03` (detached) | `dirty_worktree` · 1 untracked file, 0 tracked changes. `detached_head_clean_on_cached_ref` describes only the commit. | Unknown, absent from the caller's registry | `git status --short` |

### Repository and scan details

- `shared_stash_present` counts one stash for the whole repository. Inspect with `git stash list`.
- `branch_missing_upstream` names `br-01`. Its entry in `branches[]` points to `wt-02` and reports zero commits outside cached refs. Inspect with `git branch -vv`.
- `missing_fetch_refspec` left the Git check incomplete (exit 2). Inspect with `git config --get-regexp '^remote\..*\.fetch$'`. Fetch age is unknown (`last_fetch_age_days: null`). The scan cannot establish what is on the remote.
- There were no scan-level errors. No base comparison was requested. The caller doesn't know who is using `wt-03`.

Keep the untracked file, stash and commits pending review. Any destructive step requires an explicit decision for that item.
