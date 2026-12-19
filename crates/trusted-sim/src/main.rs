//! trusted-sim binary entry point.

fn main() {
    let mut card_port = trusted_sim::CARD_PORT_DEFAULT.to_string();
    let mut fixtures = String::from("trusted-fixtures");
    let mut audit = String::from("trusted-audit.jsonl");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--card-port" => card_port = args.next().unwrap_or(card_port),
            "--fixtures" => fixtures = args.next().unwrap_or(fixtures),
            "--audit" => audit = args.next().unwrap_or(audit),
            other => {
                eprintln!("usage: trusted-sim [--card-port N] [--fixtures DIR] [--audit FILE]");
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }
    let port: u16 = card_port.parse().unwrap_or(trusted_sim::CARD_PORT_DEFAULT);
    if let Err(e) = trusted_sim::run(port, &fixtures, &audit) {
        eprintln!("trusted-sim: {e}");
        std::process::exit(1);
    }
}
