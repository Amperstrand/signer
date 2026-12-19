//! `signer-cli`: act as the untrusted host against `trusted-sim`.
//!
//! The simulator console is the stand-in for the device's trusted UI. The
//! CLI prints the review fields, then sends the local `approve` command; on
//! hardware that approval would be a touch/LCD event, not a host command.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use secp256k1::schnorr::{self, Signature};
use secp256k1::XOnlyPublicKey;
use serde_json::{json, Value};
use trusted_client::{SimChild, SIM_PIN};
use trusted_nostr::event::NostrEvent;

#[derive(Parser)]
#[command(name = "signer-cli", about = "Trusted signer host CLI (simulator)")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Nostr operations.
    Nostr {
        #[command(subcommand)]
        cmd: NostrCmd,
    },
    /// Certificate-authority operations.
    Ca {
        #[command(subcommand)]
        cmd: CaCmd,
    },
    /// Sign a 32-byte digest with the HSM key.
    Digest {
        /// Hex-encoded 32-byte digest.
        #[arg(long)]
        hash: String,
        #[arg(long, default_value = "target/debug/trusted-sim")]
        sim_bin: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List the simulator's backend keys.
    Keys {
        #[arg(long, default_value = "target/debug/trusted-sim")]
        sim_bin: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Start the simulator and print its status.
    Status {
        #[arg(long, default_value = "target/debug/trusted-sim")]
        sim_bin: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CaCmd {
    /// Issue a certificate for a PKCS#10 CSR.
    Issue {
        /// Path to the DER CSR.
        #[arg(long)]
        csr: PathBuf,
        /// Path to write the DER certificate.
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "target/debug/trusted-sim")]
        sim_bin: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum NostrCmd {
    /// Print the simulator's x-only Nostr public key.
    Pubkey {
        #[arg(long, default_value = "target/debug/trusted-sim")]
        sim_bin: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify a signed NIP-01 event's id and BIP340 signature.
    Verify {
        /// Path to the signed event JSON.
        #[arg(long)]
        event: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Sign an unsigned NIP-01 event and print the signed event.
    Sign {
        /// Path to the unsigned event JSON (no `id` or `sig`).
        #[arg(long)]
        event: PathBuf,
        /// Replace the event pubkey with the simulator's key.
        #[arg(long)]
        set_pubkey: bool,
        #[arg(long, default_value = "target/debug/trusted-sim")]
        sim_bin: PathBuf,
        /// Optional device-owned Nostr policy JSON for the simulator.
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn repo_relative(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn sim_path(explicit: PathBuf) -> PathBuf {
    if explicit.is_absolute() || explicit.exists() {
        explicit
    } else {
        repo_relative(&explicit.to_string_lossy())
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("hex string has odd length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bech32_encode(hrp: &str, data: &[u8]) -> Result<String, String> {
    let hrp = bech32::Hrp::parse(hrp).map_err(|e| format!("bech32 hrp: {e}"))?;
    bech32::encode::<bech32::Bech32>(hrp, data).map_err(|e| format!("bech32 encode: {e}"))
}

type ReviewFields = (u8, [u8; 32], Vec<(String, String)>);

fn parse_review(resp: &[u8]) -> Result<ReviewFields, String> {
    if resp.len() < 33 {
        return Err("review response too short".into());
    }
    let pages = resp[0];
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&resp[1..33]);
    let mut fields = Vec::new();
    let mut p = 33;
    while p < resp.len() {
        let n = *resp.get(p).ok_or("review name length")? as usize;
        p += 1;
        let name = resp.get(p..p + n).ok_or("review name truncated")?.to_vec();
        p += n;
        let v = *resp.get(p).ok_or("review value length")? as usize;
        p += 1;
        let value = resp.get(p..p + v).ok_or("review value truncated")?.to_vec();
        p += v;
        fields.push((
            String::from_utf8_lossy(&name).into_owned(),
            String::from_utf8_lossy(&value).into_owned(),
        ));
    }
    Ok((pages, fp, fields))
}

fn start_sim(sim_bin: PathBuf, policy: Option<PathBuf>) -> Result<SimChild, String> {
    let sim_bin = sim_path(sim_bin);
    let policy = policy.map(sim_path);
    SimChild::start(&sim_bin, policy.as_deref())
}

fn prepare_event(
    path: &Path,
    set_pubkey: bool,
    pubkey: &str,
) -> Result<(Value, NostrEvent), String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut value: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let obj = value
        .as_object_mut()
        .ok_or_else(|| "event is not a JSON object".to_string())?;
    if obj.contains_key("id") || obj.contains_key("sig") {
        return Err("event must be unsigned: remove id and sig".into());
    }
    if set_pubkey {
        obj.insert("pubkey".into(), Value::String(pubkey.to_string()));
    }
    let event_bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    let event = trusted_nostr::event::parse_unsigned(&event_bytes)
        .map_err(|e| format!("invalid event: {e}"))?;
    if event.pubkey_hex != pubkey {
        return Err(format!(
            "event pubkey {} does not match device key {pubkey}; use --set-pubkey",
            event.pubkey_hex
        ));
    }
    Ok((value, event))
}

fn nostr_sign(
    event_path: PathBuf,
    set_pubkey: bool,
    sim_bin: PathBuf,
    policy: Option<PathBuf>,
    json_out: bool,
) -> Result<(), String> {
    let mut sim = start_sim(sim_bin, policy)?;
    let pubkey = sim.nostr_pubkey()?;
    let (mut value, event) = prepare_event(&event_path, set_pubkey, &pubkey)?;
    let event_bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;

    let mut card = sim.card()?;
    let (_, sw) = card.select().map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("select failed {sw:#06x}"));
    }
    let (_, sw) = card.verify(SIM_PIN).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("PIN verify failed {sw:#06x}"));
    }
    let (_, sw) = card
        .begin(0x17, 0x03, event_bytes.len())
        .map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("begin failed {sw:#06x}"));
    }
    for chunk in event_bytes.chunks(255) {
        let (_, sw) = card.chunk(chunk).map_err(|e| e.to_string())?;
        if sw != 0x9000 {
            return Err(format!("chunk failed {sw:#06x}"));
        }
    }
    let (review, sw) = card.review(0).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("review failed {sw:#06x}"));
    }
    let (pages, fingerprint, fields) = parse_review(&review)?;
    if !json_out {
        println!(
            "Review (page 1/{pages}), payload {}…",
            hex_encode(&fingerprint[..8])
        );
        for (name, value) in &fields {
            println!("  {name}: {value}");
        }
    }

    let approved = sim.console("approve")?;
    if approved.get("event").and_then(Value::as_str) != Some("approved") {
        return Err(format!("approval failed: {approved}"));
    }
    let (_, sw) = card.commit().map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("commit failed {sw:#06x}"));
    }
    let signature = card
        .fetch_result()
        .map_err(|e| e.to_string())?
        .ok_or("no result after commit")?;
    if signature.len() != 64 {
        return Err(format!("unexpected signature length {}", signature.len()));
    }

    let pk = XOnlyPublicKey::from_byte_array(event.pubkey)
        .map_err(|_| "device pubkey is not a valid x-only key".to_string())?;
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&signature);
    let sig = Signature::from_byte_array(raw);
    schnorr::verify(&sig, &event.event_id, &pk)
        .map_err(|_| "signature did not verify".to_string())?;

    let id_hex = hex_encode(&event.event_id);
    let sig_hex = hex_encode(&signature);
    let npub = bech32_encode("npub", &event.pubkey)?;
    let note = bech32_encode("note", &event.event_id)?;
    let obj = value.as_object_mut().ok_or("event object")?;
    obj.insert("id".into(), Value::String(id_hex.clone()));
    obj.insert("sig".into(), Value::String(sig_hex.clone()));

    if json_out {
        let out = json!({
            "event": value,
            "event_id": id_hex,
            "pubkey": pubkey,
            "npub": npub,
            "note": note,
            "signature": sig_hex,
            "verified": true,
            "review": fields.into_iter().map(|(name, value)| json!({"name": name, "value": value})).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
        eprintln!("verified BIP340 signature over event id {id_hex}");
        eprintln!("npub: {npub}");
        eprintln!("note: {note}");
    }
    sim.stop();
    Ok(())
}

fn nostr_verify(event_path: PathBuf, json_out: bool) -> Result<(), String> {
    let bytes = fs::read(&event_path).map_err(|e| format!("read {}: {e}", event_path.display()))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse {}: {e}", event_path.display()))?;
    let mut value = if let Some(event) = value.get("event").and_then(Value::as_object) {
        Value::Object(event.clone())
    } else {
        value
    };
    let obj = value
        .as_object_mut()
        .ok_or_else(|| "event is not a JSON object".to_string())?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or("event has no id")?
        .to_string();
    let sig_hex = obj
        .get("sig")
        .and_then(Value::as_str)
        .ok_or("event has no sig")?
        .to_string();
    obj.remove("id");
    obj.remove("sig");
    let unsigned = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    let event = trusted_nostr::event::parse_unsigned(&unsigned)
        .map_err(|e| format!("invalid event: {e}"))?;
    if hex_encode(&event.event_id) != id {
        return Err("event id does not match the unsigned fields".into());
    }
    let sig = hex_decode(&sig_hex)?;
    if sig.len() != 64 {
        return Err("signature must be 64 bytes".into());
    }
    let pk = XOnlyPublicKey::from_byte_array(event.pubkey)
        .map_err(|_| "pubkey is not a valid x-only key".to_string())?;
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&sig);
    let signature = Signature::from_byte_array(raw);
    schnorr::verify(&signature, &event.event_id, &pk)
        .map_err(|_| "signature did not verify".to_string())?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "event_id": id,
                "pubkey": event.pubkey_hex,
                "verified": true,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        eprintln!("verified event {id}");
    }
    Ok(())
}

fn ca_issue(
    csr_path: PathBuf,
    out_path: PathBuf,
    sim_bin: PathBuf,
    json_out: bool,
) -> Result<(), String> {
    let csr = fs::read(&csr_path).map_err(|e| format!("read {}: {e}", csr_path.display()))?;
    let mut sim = start_sim(sim_bin, None)?;
    let mut card = sim.card()?;
    let (_, sw) = card.select().map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("select failed {sw:#06x}"));
    }
    let (_, sw) = card.verify(SIM_PIN).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("PIN verify failed {sw:#06x}"));
    }
    let (_, sw) = card
        .begin(0x01, 0x01, csr.len())
        .map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("begin failed {sw:#06x}"));
    }
    for chunk in csr.chunks(255) {
        let (_, sw) = card.chunk(chunk).map_err(|e| e.to_string())?;
        if sw != 0x9000 {
            return Err(format!("chunk failed {sw:#06x}"));
        }
    }
    let (review, sw) = card.review(0).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("review failed {sw:#06x}"));
    }
    let (pages, fingerprint, mut fields) = parse_review(&review)?;
    for page in 1..pages {
        let (review, sw) = card.review(page).map_err(|e| e.to_string())?;
        if sw != 0x9000 {
            return Err(format!("review page {} failed {sw:#06x}", page + 1));
        }
        let (_, _, more) = parse_review(&review)?;
        fields.extend(more);
    }
    if !json_out {
        println!(
            "Review ({pages} page(s)), payload {}…",
            hex_encode(&fingerprint[..8])
        );
        for (name, value) in &fields {
            println!("  {name}: {value}");
        }
    }
    let approved = sim.console("approve")?;
    if approved.get("event").and_then(Value::as_str) != Some("approved") {
        return Err(format!("approval failed: {approved}"));
    }
    let (_, sw) = card.commit().map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("commit failed {sw:#06x}"));
    }
    let cert = card
        .fetch_result()
        .map_err(|e| e.to_string())?
        .ok_or("no certificate after commit")?;
    fs::write(&out_path, &cert).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    let ca_root_path = sim.fixtures_dir.join("ca_root.pem");
    let ca_root_pem = fs::read_to_string(&ca_root_path)
        .map_err(|e| format!("read {}: {e}", ca_root_path.display()))?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "certificate_der": out_path,
                "certificate_len": cert.len(),
                "ca_root": ca_root_pem,
                "review": fields.into_iter().map(|(name, value)| json!({"name": name, "value": value})).collect::<Vec<_>>(),
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("wrote {} ({} bytes)", out_path.display(), cert.len());
        println!("CA root: {}", ca_root_path.display());
    }
    sim.stop();
    Ok(())
}

fn digest_sign(hash_hex: String, sim_bin: PathBuf, json_out: bool) -> Result<(), String> {
    let digest = hex_decode(&hash_hex)?;
    if digest.len() != 32 {
        return Err("digest must be 32 bytes".into());
    }
    let mut sim = start_sim(sim_bin, None)?;
    let mut card = sim.card()?;
    let (_, sw) = card.select().map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("select failed {sw:#06x}"));
    }
    let (_, sw) = card.verify(SIM_PIN).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("PIN verify failed {sw:#06x}"));
    }
    let (_, sw) = card.begin(0x02, 0x02, 32).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("begin failed {sw:#06x}"));
    }
    let (_, sw) = card.chunk(&digest).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("chunk failed {sw:#06x}"));
    }
    let (review, sw) = card.review(0).map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("review failed {sw:#06x}"));
    }
    let (_, _, fields) = parse_review(&review)?;
    if !json_out {
        for (name, value) in &fields {
            println!("  {name}: {value}");
        }
    }
    let approved = sim.console("approve")?;
    if approved.get("event").and_then(Value::as_str) != Some("approved") {
        return Err(format!("approval failed: {approved}"));
    }
    let (_, sw) = card.commit().map_err(|e| e.to_string())?;
    if sw != 0x9000 {
        return Err(format!("commit failed {sw:#06x}"));
    }
    let sig = card
        .fetch_result()
        .map_err(|e| e.to_string())?
        .ok_or("no result after commit")?;
    if sig.len() != 64 {
        return Err(format!("unexpected signature length {}", sig.len()));
    }
    // The simulator's digest key is P-256; verify the raw r||s signature
    // against the CA public key exposed by the console.
    let ca_pubkey_hex = sim
        .console("ca-pubkey")?
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or("no ca-pubkey in console response")?
        .to_string();
    let ca_pubkey = hex_decode(&ca_pubkey_hex)?;
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&ca_pubkey)
        .map_err(|e| format!("P-256 verify key: {e}"))?;
    let signature =
        p256::ecdsa::Signature::from_slice(&sig).map_err(|e| format!("P-256 signature: {e}"))?;
    verifying
        .verify_prehash(&digest, &signature)
        .map_err(|_| "P-256 digest signature did not verify".to_string())?;
    let sig_hex = hex_encode(&sig);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "hash": hash_hex,
                "signature": sig_hex,
                "signature_len": sig.len(),
                "ca_pubkey": ca_pubkey_hex,
                "verified": true,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("{sig_hex}");
    }
    sim.stop();
    Ok(())
}

fn keys(sim_bin: PathBuf, json_out: bool) -> Result<(), String> {
    let mut sim = start_sim(sim_bin, None)?;
    let value = sim.console("keys")?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
    }
    sim.stop();
    Ok(())
}

fn status(sim_bin: PathBuf, json_out: bool) -> Result<(), String> {
    let mut sim = start_sim(sim_bin, None)?;
    let console = sim.console("status")?;
    let mut card = sim.card()?;
    let (card_status, sw) = card.status().map_err(|e| e.to_string())?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "console": console,
                "card_status": card_status,
                "card_sw": format!("{sw:#06x}"),
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("console: {console}");
        println!("card status: {card_status:?} sw={sw:#06x}");
    }
    sim.stop();
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Cmd::Nostr { cmd } => match cmd {
            NostrCmd::Pubkey { sim_bin, json } => {
                let out = start_sim(sim_bin, None).and_then(|mut sim| {
                    let pk = sim.nostr_pubkey()?;
                    let bytes = hex_decode(&pk)?;
                    let npub = bech32_encode("npub", &bytes)?;
                    sim.stop();
                    Ok((pk, npub))
                });
                match out {
                    Ok((pk, npub)) => {
                        if json {
                            println!("{}", json!({"pubkey": pk, "npub": npub}));
                        } else {
                            println!("{pk}");
                            eprintln!("{npub}");
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            NostrCmd::Verify { event, json } => nostr_verify(event, json),
            NostrCmd::Sign {
                event,
                set_pubkey,
                sim_bin,
                policy,
                json,
            } => nostr_sign(event, set_pubkey, sim_bin, policy, json),
        },
        Cmd::Ca { cmd } => match cmd {
            CaCmd::Issue {
                csr,
                out,
                sim_bin,
                json,
            } => ca_issue(csr, out, sim_bin, json),
        },
        Cmd::Digest {
            hash,
            sim_bin,
            json,
        } => digest_sign(hash, sim_bin, json),
        Cmd::Keys { sim_bin, json } => keys(sim_bin, json),
        Cmd::Status { sim_bin, json } => status(sim_bin, json),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("signer-cli: {e}");
            ExitCode::FAILURE
        }
    }
}
