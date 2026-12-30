//! `trusted-sim` binary entry point.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use trusted_sim::FaultyGenerator;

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
    /// A generator that fails the checks on the key, to see the device
    /// refuse to make one: `repeating` repeats a word, `faulting` faults on
    /// every word. For tests only; the default is the operating system's.
    #[arg(long, value_enum, default_value_t = RngChoice::Os)]
    rng: RngChoice,
}

/// Which generator the simulator makes its key from.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum RngChoice {
    /// The operating system's generator.
    Os,
    /// The same word every time: the continuous test refuses the second.
    Repeating,
    /// A fault on every word: past the bound of resets, refused.
    Faulting,
}

impl From<RngChoice> for Option<FaultyGenerator> {
    fn from(choice: RngChoice) -> Self {
        match choice {
            RngChoice::Os => None,
            RngChoice::Repeating => Some(FaultyGenerator::Repeating),
            RngChoice::Faulting => Some(FaultyGenerator::Faulting),
        }
    }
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
    match trusted_sim::run_with_generator(
        cli.card_port,
        &cli.fixtures.to_string_lossy(),
        &cli.audit.to_string_lossy(),
        policy,
        cli.auto_approve,
        cli.rng.into(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trusted-sim: {e}");
            ExitCode::FAILURE
        }
    }
}
