<p align="center">
  <img src="assets/straytree-mascot.png" width="240" alt="A brown tabby kitten in a teal scarf clinging to a forked branch">
</p>

# Straytree

Find the work left behind after parallel coding sessions.

Straytree is a command-line tool that looks through your Git repositories and worktrees and lists:

- commits that are not on any remote, as of your last fetch
- uncommitted and untracked files
- detached commits
- stale worktree registrations
- stashes, which all worktrees of a repository share

It runs locally and is read-only. It follows registered worktrees, including checkouts outside the directory you name. It can also show cache sizes and the processes running in each checkout.

## Install

You need Git 2.36 or newer and Rust 1.88 or newer. Straytree is built from source. It is not on crates.io, and there are no ready-made binaries.

```sh
cargo install --git https://github.com/xdaybreakerx/straytree --tag v0.1.1 --locked
```

Or, from a local checkout of this repository:

```sh
cargo install --path . --locked
```

To build without installing, run `cargo build --release --locked` and use `target/release/straytree`. `straytree --version` prints the version you have.

## Platforms

macOS and Linux are supported and tested in CI (Linux on x86-64).

Windows is not supported. The program compiles for Windows, but it has never been run or tested there. The test suite does not build there, `--processes` has no Windows version, and the protections against programs named in repository settings are untested there. The Linux version inside WSL is the likely way to use Straytree on Windows, and that is untested too.

## Check your work

Name one or more directories that you trust. With none, Straytree scans the current directory.

```sh
straytree ~/repos
```

The default output is a short summary, grouped by what needs a look:

```text
Straytree · ~/repos · 2 repos, 4 worktrees

Needs a look (4)
  app                  looks like local config: .env (ignored file) · 1 commit not on any remote (main)
  app-hotfix           2 commits not on any remote (detached)
  app · branch spike   1 commit not on any remote, no upstream set
  lib                  1 untracked file

Nothing found (1)
  app-feature

Compared with your last fetch only. Nothing was fetched, and unpushed commits may already be squash-merged or rebased.
Straytree can't tell whether an agent or person is still using a worktree.
Not in the totals below, which count worktrees: 1 entry for a branch, repository or scan.
3 need a look · 0 couldn't check · 1 nothing found (exit 1)
More: --verbose for details and commands, --json for tools, --help for other options.
```

The three totals count worktrees and add up to the number in the first line. A line above them names anything listed that is not a worktree, such as a branch that is not checked out. A replaced or moved registration shown with another row is counted separately, as an old registration.

## See more detail

`--verbose` lists the same work by repository, including checkouts and branches with nothing to report:

```text
app · last fetch 3 days ago
  app          main      looks like local config: .env (ignored file) · 1 commit not on any remote
                         upstream set · last commit 2 days ago
                         git -C ~/repos/app --no-optional-locks status --short --untracked-files=normal --ignored=matching
                         git -C ~/repos/app log --oneline HEAD --not --remotes --
  app-feature  feature   nothing found · upstream set · last commit 9 days ago
  app-hotfix   detached  2 commits not on any remote · last commit 6 days ago
                         git -C ~/repos/app-hotfix log --oneline HEAD --not --remotes --
  Branches not checked out
    spike  1 commit not on any remote, no upstream set · last commit 2 days ago
           git -C ~/repos/app log --oneline refs/heads/spike --not --remotes --
```

The commands are Git's and the system's reading commands, and work from any folder. They do follow each repository's own Git settings, which can start other programs such as a pager, fsmonitor or signature checker, so run them only in repositories you trust. Straytree leaves one out when it cannot print the path exactly, and prints no `git status` command for a repository where a Git filter kept files from being checked. Where a folder is missing, replaced or not confirmed as that worktree, no command runs in it: the recorded commit is listed from the repository by its ID. If a worktree's folder now holds something else, what Git still records for that worktree gets its own row, unless the scan found the worktree somewhere else. The row is marked `(old registration)` when another worktree of the same repository is in the folder, and `(stale registration)` when not. With `--redact`, IDs replace paths and names and there are no commands.

Add options before or after the directories.

```sh
straytree --verbose --base origin/main ~/repos
straytree --weight --processes ~/repos
```

| Option | What it does |
|---|---|
| **More information** | |
| `--verbose` | Shows every checkout and branch, grouped by repository, with commands to inspect them. |
| `--base <REF>` | Shows how far branches and checkouts are ahead of or behind a local ref, such as `origin/main`. Informational only. |
| `--weight` | Shows the size of known dependency and build cache folders in each worktree. Actual disk savings may vary. |
| `--processes` | Shows processes whose working directory is in a worktree, and their listening ports. |
| **Sharing and scripts** | |
| `--redact` | Hides paths, branch names and base refs. |
| `--json` | Writes the report as JSON. |
| `--identity-key <FILE>` | Adds keys to the JSON that stay the same across scans. |
| **Settings** | |
| `--config <FILE>` | Reads a [config file](#config-file). |
| `--timeout <SECONDS>` | Limits each Git command. Default 10. A check that times out is reported as incomplete. |
| `--jobs <N>` | Sets how many repositories are checked at once. Default: your CPU count, up to 8. |
| `--color <WHEN>` | `auto` (default), `always` or `never`. |

Run `straytree --help` for the full list.

### Config file

Straytree reads a config file only when you pass it with `--config`. It never loads one by itself. The file is a JSON object, and every key is optional.

```json
{
  "exclude_dirs": ["vendor"],
  "extra_rebuildable_dirs": [".cache"],
  "extra_local_config_patterns": ["*.secret"],
  "default_timeout_secs": 30,
  "default_jobs": 4
}
```

```sh
straytree --config straytree.json ~/repos
```

| Key | What it does | Default |
|---|---|---|
| `exclude_dirs` | Folder names, not paths, to skip when looking for repositories. | none |
| `extra_rebuildable_dirs` | More folder names to treat as caches, like `node_modules`. The search skips them unless they are checkouts, and `--weight` counts them. | none |
| `extra_local_config_patterns` | More names of ignored files or folders to report as possible local config. A `*` works at the start or end of a pattern. Names such as `.env*`, `*.pem` and `*.key` are already reported. | none |
| `default_timeout_secs` | Same as `--timeout`, which overrides it. `0` means the default. | 10 |
| `default_jobs` | Same as `--jobs`, which overrides it. `0` means the default. | CPU count, up to 8 |

Straytree rejects unknown or repeated keys so a setting cannot be silently ignored.

## Use it from agents and scripts

```sh
straytree --json ~/repos
straytree --weight --processes --json --redact ~/repos
```

`--json` writes the report to stdout using schema `0.3`. Read the [JSON contract](skill/straytree-handoff/references/json-contract.md) before you parse it. The [handoff skill](skill/straytree-handoff/SKILL.md) shows an agent how to use it.

| Exit | Meaning |
|---|---|
| 0 | Requested checks completed with no review findings in scope. |
| 1 | Inspect the reported work. |
| 2 | Evidence is incomplete. Keep any confirmed findings. A report is always written, unless the output itself fails. Stderr then says why. |
| 64 | Usage error. No scan was performed and stdout is empty. |
| 78 | Configuration or key-file error, including an unknown key in the config file. No scan was performed and stdout is empty. |

`--redact` hides paths and branch names. Review output before sharing it, especially process names, PIDs and ports.

IDs such as `store-01` apply to one scan. To compare scans, pass the same `--identity-key` file each time. It must hold at least 16 bytes. Keep it private and apart from your reports.

## What a report cannot tell you

- Remote comparisons use cached refs. Nothing is fetched. A squash merge or rebase can leave a commit outside those refs.
- A clean scan does not prove that work is backed up or safe to delete.
- A process match shows where a process is running, not which agent or person started it.

## What a scan covers

A scan finds every checkout under the directories you name, including clones and submodules inside other checkouts, then follows registered worktrees elsewhere and their initialised submodules. It also checks submodule repositories kept under `<git-dir>/modules` and `<git-dir>/worktrees/*/modules` when their checkout folder is gone, reporting their branches, detached commits and stashes without checking working-tree files. If you start inside a repository's subfolder, it reports that repository. The exception is a subfolder that holds other repositories but no file tracked by the one around it: then only the repositories inside are reported, so that a dotfiles repository in your home folder does not join every scan. An untracked draft in that subfolder is not mentioned, and the scan can exit 0. Scan the repository's top folder to include it. A worktree folder moved by hand is inspected where it is now, and reported as moved from its old path, where Git still has it registered. If a registered folder does not hold that worktree's checkout, but another worktree, another repository or no checkout at all, the scan also reports what the old registration records, including detached commits that are not on any remote.

A scan does not look for repositories in:

- dependency and cache folders such as `node_modules` and `.venv`, or `build`, `dist` and `target` inside a checkout
- folders named by `exclude_dirs` in your [config file](#config-file)
- bare repositories stored inside a checkout, because their config can arrive with a clone. A scan that starts below the checkout's top folder still skips the ones with tracked files, but can open untracked ones. A worktree that you made from such a repository is still followed
- worktrees outside the directories you name, beyond the worktree itself and its initialised submodules (submodules that keep their own `.git` directory instead of a `.git` file, and unrelated clones there, are not searched)

A folder that cannot be read gives exit 2.

Files matched by your global Git ignore file count as ignored, not as untracked work. Nothing else is read from your own Git config.

Scans block the hooks, filters, signature verifiers and similar programs that repository config can name. If a repository or one of its submodules configures a Git filter, the affected file check is skipped and reported as incomplete.

If a repository uses Git's split index, Git updates the timestamp of the shared index file when it reads it, but not its contents.

## Project status

v0.1.1 is the latest release. The JSON schema is 0.3. Both are still before 1.0, so flags and output may change between versions. [MIT licence](LICENSE).

Report bugs and ask questions in GitHub issues. See [security](SECURITY.md) before reporting a security problem, and [contributing](CONTRIBUTING.md) for local checks.
