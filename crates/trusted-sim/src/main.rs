//! trusted-sim binary entry point.

fn main() {
    let mut card_port = trusted_sim::CARD_PORT_DEFAULT.to_string();
    let mut fixtures = String::from("trusted-fixtures");
    let mut audit = String::from("trusted-audit.jsonl");
    let mut nostr_policy = trusted_nostr::NostrPolicy::default();
    let mut auto_approve = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--card-port" => card_port = args.next().unwrap_or(card_port),
            "--fixtures" => fixtures = args.next().unwrap_or(fixtures),
            "--audit" => audit = args.next().unwrap_or(audit),
            "--auto-approve" => auto_approve = true,
            "--nostr-policy" => {
                let path = args.next().unwrap_or_default();
                let bytes = std::fs::read(&path).unwrap_or_else(|e| {
                    eprintln!("trusted-sim: cannot read Nostr policy {path}: {e}");
                    std::process::exit(2);
                });
                nostr_policy = trusted_nostr::NostrPolicy::from_json(&bytes).unwrap_or_else(|e| {
                    eprintln!("trusted-sim: invalid Nostr policy {path}: {e}");
                    std::process::exit(2);
                });
            }
            other => {
                eprintln!("usage: trusted-sim [--card-port N] [--fixtures DIR] [--audit FILE] [--nostr-policy FILE] [--auto-approve]");
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }
    let port: u16 = card_port.parse().unwrap_or(trusted_sim::CARD_PORT_DEFAULT);
    if let Err(e) =
        trusted_sim::run_with_options(port, &fixtures, &audit, nostr_policy, auto_approve)
    {
        eprintln!("trusted-sim: {e}");
        std::process::exit(1);
    }
}
