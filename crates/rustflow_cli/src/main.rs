use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use log::{info, warn};
use rustflow_collect::CollectArgs;
use rustflow_generate::GenerateArgs;

#[derive(Parser)]
#[command(name = "rustflow", version)]
#[command(about = "High-performance NetFlow, IPFIX and sFlow tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Collect flows from the network or a pcap file and write them out
    Collect(Box<CollectArgs>),

    /// Generate synthetic IPFIX traffic for testing a collector
    Generate(Box<GenerateArgs>),

    /// Capture packets on an interface and export them as IPFIX
    Export(Box<rustflow_export::ExportArgs>),
}

/// Sets the returned flag on Ctrl-C or SIGTERM, so that the command can
/// finish what it holds. A second signal exits at once.
fn stop_on_signal() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    let requested = Arc::clone(&stop);
    ctrlc::set_handler(move || {
        if requested.swap(true, Ordering::SeqCst) {
            warn!("Forced exit");
            std::process::exit(1);
        }
        info!("Shutting down");
    })
    .context("Failed to set the shutdown handler")?;
    Ok(stop)
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format(|buf, record| {
            let style = buf.default_level_style(record.level());
            writeln!(
                buf,
                "{} {style}{:<5}{style:#} {}",
                buf.timestamp(),
                record.level(),
                record.args()
            )
        })
        .init();

    let command = Cli::parse().command;
    let stop = stop_on_signal()?;
    match command {
        Command::Collect(args) => rustflow_collect::run(*args, stop),
        Command::Generate(args) => rustflow_generate::run(*args, stop),
        Command::Export(args) => rustflow_export::run(*args, stop),
    }
}
