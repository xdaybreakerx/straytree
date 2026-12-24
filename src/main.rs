use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{ArgAction, Parser, ValueEnum};
use straytree::audit::{AuditOptions, audit_roots, validate_base_ref};
use straytree::config::UserConfig;
use straytree::identity::IdentityKey;
use straytree::render::render_human_report;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

const BIN_NAME: &str = "straytree";
const EXIT_USAGE: u8 = 64;
const EXIT_CONFIG: u8 = 78;
const AFTER_HELP: &str = "Exit codes: 0 ok, 1 review, 2 incomplete (report produced), 64 usage error, 78 config error (no scan performed)";

#[derive(Debug, Parser)]
#[command(
    name = BIN_NAME,
    version,
    disable_version_flag = true,
    about = "Read-only local Git worktree auditor (short summary by default; --verbose for details and commands; --json for tools)",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Emit versioned JSON (schema 0.3) to stdout for tools and orchestrators
    #[arg(long)]
    json: bool,

    /// Replace paths, labels, and base refs with opaque IDs
    #[arg(long)]
    redact: bool,

    /// Include known dependency/build cache directory sizes per worktree
    #[arg(long)]
    weight: bool,

    /// Include live processes and listening ports mapped to worktrees
    #[arg(long)]
    processes: bool,

    /// Show every checkout and branch by repository, with commands to inspect them
    #[arg(long)]
    verbose: bool,

    /// Compare branch tips and active worktree HEADs against a local base ref
    #[arg(
        long,
        value_name = "REF",
        value_parser = validate_base_ref
    )]
    base: Option<String>,

    /// Per-git-command timeout in seconds (default 10)
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    timeout: Option<u64>,

    /// Bounded concurrent store workers (default min(CPU, 8))
    #[arg(long)]
    jobs: Option<usize>,

    /// Path to user-level JSON config file (never loaded from scanned repos)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Path to local key file (>= 16 bytes) for stable HMAC-SHA256 JSON identity keys
    #[arg(long, value_name = "FILE")]
    identity_key: Option<PathBuf>,

    /// Color output: auto, always, or never
    #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
    color: ColorMode,

    /// Print the name and version
    #[arg(long, action = ArgAction::Version)]
    version: Option<bool>,

    /// One or more scan roots (defaults to current directory)
    paths: Vec<PathBuf>,
}

fn should_use_color(mode: ColorMode) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
        }
    }
}

fn exit_usage_error(err: clap::Error) -> ExitCode {
    let _ = err.print();
    eprintln!("{BIN_NAME}: usage error; no scan was performed (exit {EXIT_USAGE})");
    ExitCode::from(EXIT_USAGE)
}

fn write_report(report: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(report.as_bytes())?;
    out.flush()
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            _ => return exit_usage_error(err),
        },
    };
    let has_config = cli.config.is_some();
    let config = match UserConfig::load(cli.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            if cli.redact {
                eprintln!("config error: unable to read or parse configuration");
            } else {
                eprintln!("config error: {e}");
            }
            eprintln!("{BIN_NAME}: config error; no scan was performed (exit {EXIT_CONFIG})");
            return ExitCode::from(EXIT_CONFIG);
        }
    };

    let identity_key = match cli.identity_key.as_deref() {
        None => None,
        Some(path) => match IdentityKey::load_from_path(path) {
            Ok(loaded) => {
                if loaded.permissive_permissions {
                    if cli.redact {
                        eprintln!(
                            "warning: identity key file is group- or world-readable; consider restricting permissions (chmod 600)"
                        );
                    } else {
                        eprintln!(
                            "warning: identity key file {} is group- or world-readable; consider restricting permissions (chmod 600)",
                            path.display()
                        );
                    }
                }
                Some(loaded.key)
            }
            Err(e) => {
                if cli.redact {
                    eprintln!("config error: {}", e.redacted_message());
                } else {
                    eprintln!("config error: {e}");
                }
                eprintln!("{BIN_NAME}: config error; no scan was performed (exit {EXIT_CONFIG})");
                return ExitCode::from(EXIT_CONFIG);
            }
        },
    };

    let report = audit_roots(
        &cli.paths,
        &AuditOptions {
            redact: cli.redact,
            weight: cli.weight,
            processes: cli.processes,
            timeout: cli.timeout.map(Duration::from_secs),
            jobs: cli.jobs,
            config,
            has_config,
            user_excludes: true,
            git_bin: None,
            proc_root: None,
            base_ref: cli.base,
            identity_key,
            now_unix: None,
        },
    );

    let output = if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => json + "\n",
            Err(e) => {
                eprintln!("encode error: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        render_human_report(&report, cli.verbose, should_use_color(cli.color))
    };
    match write_report(&output) {
        // The reader, such as `head`, stopped early. The scan result still stands.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
        Err(e) => {
            eprintln!("{BIN_NAME}: could not write the report: {e}");
            return ExitCode::from(2);
        }
        Ok(()) => {}
    }
    ExitCode::from(report.exit_code as u8)
}
