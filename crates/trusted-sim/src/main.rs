//! `trusted-sim` binary entry point.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "trusted-sim",
    version,
    about = "Simulator of the trusted signer: review screens, a console for local approval, and a card surface over TCP"
)]
struct Cli {
    /// Port of the card surface, on 127.0.0.1 only.
    #[arg(long, default_value_t = trusted_sim::CARD_PORT_DEFAULT)]
    card_port: u16,
    /// Directory for the CA the simulator creates on start.
    #[arg(long, default_value = "trusted-fixtures")]
    fixtures: PathBuf,
    /// File for the device audit log.
    #[arg(long, default_value = "trusted-audit.jsonl")]
    audit: PathBuf,
    /// Device-owned Nostr policy, as JSON.
    #[arg(long, value_name = "FILE")]
    nostr_policy: Option<PathBuf>,
    /// Approve every request without the console. For unattended tests only.
    #[arg(long)]
    auto_approve: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let policy = match cli.nostr_policy {
        None => trusted_nostr::NostrPolicy::default(),
        Some(path) => {
            let bytes = std::fs::read(&path).unwrap_or_else(|e| {
                eprintln!(
                    "trusted-sim: cannot read Nostr policy {}: {e}",
                    path.display()
                );
                std::process::exit(2);
            });
            trusted_nostr::NostrPolicy::from_json(&bytes).unwrap_or_else(|e| {
                eprintln!("trusted-sim: invalid Nostr policy {}: {e}", path.display());
                std::process::exit(2);
            })
        }
    };
    match trusted_sim::run_with_options(
        cli.card_port,
        &cli.fixtures.to_string_lossy(),
        &cli.audit.to_string_lossy(),
        policy,
        cli.auto_approve,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trusted-sim: {e}");
            ExitCode::FAILURE
        }
    }
}
