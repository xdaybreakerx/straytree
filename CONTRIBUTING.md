# Working on Straytree

Use Rust 1.88 or newer, Git 2.36 or newer and Python 3.10 or newer. CI also checks that the code builds with 1.88, the `rust-version` in `Cargo.toml`.
On Linux, the acceptance suite also needs strace and a process namespace where the test user can inspect its own processes.

Run these checks from the repository root.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
sh bench/check.sh
```

Use disposable repositories and fictional identifiers for new tests. Cover incomplete checks as well as successful ones. Preserve confirmed findings when another collector fails. Keep JSON changes consistent with the [contract](skill/straytree-handoff/references/json-contract.md) and [skill](skill/straytree-handoff/SKILL.md).

The Python scripts in `bench/` exercise the compiled CLI. The scanner runs independently of Python.

## Optional local secret-scanning hook

CI runs redacted Gitleaks checks on pushes and pull requests. To also scan staged changes locally before each commit (opt-in, requires `gitleaks`):

```sh
git config core.hooksPath .githooks
```

To disable the hook later:

```sh
git config --unset core.hooksPath
```
