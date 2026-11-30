#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "vexa",
    bin_name = "vexa",
    version = env!("CARGO_PKG_VERSION"),
    about = "Vexa Security Platform CLI — Software Composition Analysis (SCA), AST Reachability, and Agentic Runtime Control (Arc)",
    long_about = "Vexa unifies supply-chain security (`vexa sca`) and pre-execution AI agent runtime control (`vexa arc`) under a single zero-dependency Rust binary."
)]
struct Cli {
    /// Override local advisory/registry cache directory (defaults to OS user cache dir)
    #[arg(long, global = true, env = "VEXA_CACHE_DIR")]
    cache_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Software Composition Analysis: dependency scanning, AST reachability, SBOM, licenses, and remediation
    Sca {
        #[command(subcommand)]
        command: vexa_sca::cli::Commands,
    },

    /// Agentic Runtime Control: AI/MCP discovery, pre-execution hooks, DLP, policy enforcement, and session telemetry
    Arc {
        #[command(subcommand)]
        command: arc_cli::Commands,
    },

    /// Authenticate with Vexa Cloud (shared ~/.vexa/credentials.json token store)
    Auth {
        #[command(subcommand)]
        action: arc_cli::AuthAction,
    },

    /// Launch unified Model Context Protocol (MCP) stdio server exposing SCA and Arc security tools
    Mcp {
        /// Default project directory for workspace tools (defaults to current directory)
        #[arg(short, long, default_value = ".")]
        path: PathBuf,
    },

    /// Diagnose installation, runtime adapters, policy, storage, and protection status
    Doctor {
        /// Output diagnostics as structured JSON
        #[arg(long)]
        json: bool,

        /// Include local performance and storage metrics
        #[arg(long)]
        metrics: bool,
    },

    /// Display scan volume quota and Vexa Cloud plan usage details
    Usage {
        /// Output usage report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage and verify offline advisory database bundles (.vexadb)
    Db {
        #[command(subcommand)]
        command: vexa_sca::cli::DbCommands,
    },

    /// Display unified Vexa platform version and operational status
    Version,
}

fn run_sca_async(command: vexa_sca::cli::Commands, cache_dir: Option<PathBuf>) {
    // Run async SCA dispatch on a dedicated thread with a generous stack
    // so debug builds on Windows (1 MB default) never overflow.
    let handle = std::thread::Builder::new()
        .name("vexa-sca-main".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build tokio runtime")
                .block_on(vexa_sca::cli::execute(command, cache_dir));
        })
        .expect("failed to spawn vexa-sca worker thread");

    if handle.join().is_err() {
        std::process::exit(101);
    }
}

fn normalize_args(raw_args: Vec<String>) -> Vec<String> {
    // Backward-compatible normalization for `vexa sca scan create ...` -> `vexa sca scan ...`
    if raw_args.len() >= 4
        && raw_args[1] == "sca"
        && raw_args[2] == "scan"
        && raw_args[3] == "create"
    {
        let mut out = Vec::with_capacity(raw_args.len() - 1);
        out.extend_from_slice(&raw_args[..3]);
        out.extend_from_slice(&raw_args[4..]);
        out
    } else {
        raw_args
    }
}

fn main() {
    let args = normalize_args(std::env::args().collect());
    let cli = Cli::parse_from(args);
    let cache_dir = cli.cache_dir;

    match cli.command {
        Commands::Sca { command } => run_sca_async(command, cache_dir),
        Commands::Arc { command } => arc_cli::execute(command, cache_dir),
        Commands::Auth { action } => {
            arc_cli::execute(arc_cli::Commands::Auth { action }, cache_dir);
        }
        Commands::Mcp { path } => {
            arc_cli::execute(arc_cli::Commands::McpServer { path }, cache_dir);
        }
        Commands::Doctor { json, metrics } => {
            arc_cli::execute(arc_cli::Commands::Doctor { json, metrics }, cache_dir);
        }
        Commands::Usage { json } => {
            run_sca_async(vexa_sca::cli::Commands::Usage { json }, cache_dir);
        }
        Commands::Db { command } => {
            run_sca_async(vexa_sca::cli::Commands::Db { command }, cache_dir);
        }
        Commands::Version => {
            println!(
                "vexa {} ({}-{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!("  sca: {}", env!("CARGO_PKG_VERSION"));
            println!("  arc: {}", env!("CARGO_PKG_VERSION"));
        }
    }
}
