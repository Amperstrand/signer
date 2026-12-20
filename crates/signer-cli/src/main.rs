//! `signer-cli`: act as the untrusted host against `trusted-sim`.
//!
//! The simulator console is the stand-in for the device's trusted UI. The
//! CLI prints the review fields, then sends the local `approve` command; on
//! hardware that approval would be a touch/LCD event, not a host command.
//!
//! Every command starts its own simulator, so each run gets a fresh device
//! key. `--evidence-dir` keeps what a run leaves behind, the device audit log
//! and the simulator's CA material, before the simulator is stopped.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use secp256k1::schnorr::{self, Signature};
use secp256k1::XOnlyPublicKey;
use serde_json::{json, Value};
use trusted_client::{
    Review, SimChild, APP_CA_ISSUANCE, APP_NOSTR_EVENT, MECH_ECDSA_SHA256, MECH_SCHNORR_BIP340,
    SIM_PIN,
};
use trusted_core::audit::{ChainBreak, GENESIS_TAG};
use trusted_nostr::event::NostrEvent;

#[derive(Parser)]
#[command(
    name = "signer-cli",
    version,
    about = "Trusted signer host CLI (simulator)"
)]
struct Cli {
    /// Directory to copy the run's evidence to before the simulator stops:
    /// the device audit log and the simulator's CA certificate and key.
    #[arg(long, global = true, value_name = "DIR")]
    evidence_dir: Option<PathBuf>,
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
    /// Check a device audit log offline. No simulator is started.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Check an audit log's hash chain: each record carries the tag of the
    /// one before it. Prints the head tag, or the first line that does not
    /// follow from the one before it.
    Verify {
        /// The audit log: one record per line, as the device wrote them
        /// (the `audit.jsonl` of an evidence directory).
        #[arg(value_name = "FILE")]
        log: PathBuf,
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

/// The review as JSON: an array of `{ name, value }` in display order.
fn review_json(review: &Review) -> Value {
    review
        .fields
        .iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect()
}

/// Start a simulator, run one operation against it, optionally keep its
/// evidence, and stop it.
fn with_sim<T>(
    sim_bin: PathBuf,
    policy: Option<PathBuf>,
    evidence_dir: Option<&Path>,
    operation: impl FnOnce(&mut SimChild) -> Result<T, String>,
) -> Result<T, String> {
    let sim_bin = sim_path(sim_bin);
    let policy = policy.map(sim_path);
    let mut sim = SimChild::start(&sim_bin, policy.as_deref())?;
    let result = operation(&mut sim);
    if let Some(dir) = evidence_dir {
        // Evidence is best effort: it must not hide the operation's outcome.
        if let Err(e) = keep_evidence(&sim, dir) {
            eprintln!("signer-cli: evidence not kept: {e}");
        }
    }
    sim.stop();
    result
}

/// Copy what the simulator holds for this run into `dir`: the device audit
/// log and the CA material. The simulator's private key is never written.
fn keep_evidence(sim: &SimChild, dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    // The audit log appears with the first record; a run that stopped before
    // reaching the device leaves an empty one, which says the same thing.
    if sim.audit_path.exists() {
        fs::copy(&sim.audit_path, dir.join("audit.jsonl"))
            .map_err(|e| format!("copy audit log: {e}"))?;
    } else {
        fs::write(dir.join("audit.jsonl"), "").map_err(|e| format!("write audit log: {e}"))?;
    }
    let fixtures = fs::read_dir(&sim.fixtures_dir)
        .map_err(|e| format!("read {}: {e}", sim.fixtures_dir.display()))?;
    for entry in fixtures {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_file() {
            fs::copy(&path, dir.join(path.file_name().unwrap_or_default()))
                .map_err(|e| format!("copy {}: {e}", path.display()))?;
        }
    }
    Ok(())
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
    evidence_dir: Option<PathBuf>,
    json_out: bool,
) -> Result<(), String> {
    with_sim(sim_bin, policy, evidence_dir.as_deref(), |sim| {
        let mut card = sim.card()?;
        // The event names the device's key, which the host reads off the
        // card as it would from any token.
        let pubkey = hex_encode(&card.device_public_key(2).map_err(|e| e.to_string())?.point);
        let (mut value, event) = prepare_event(&event_path, set_pubkey, &pubkey)?;
        let event_bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;

        card.open_session(SIM_PIN).map_err(|e| e.to_string())?;
        card.submit(APP_NOSTR_EVENT, MECH_SCHNORR_BIP340, &event_bytes)
            .map_err(|e| e.to_string())?;
        let review = card.review_all().map_err(|e| e.to_string())?;
        if !json_out {
            println!(
                "Review on the device ({} page(s)), payload {}…",
                review.pages,
                hex_encode(&review.fingerprint[..8])
            );
            println!("{}", review.text());
        }

        let approved = sim.console("approve")?;
        if approved.get("event").and_then(Value::as_str) != Some("approved") {
            return Err(format!("approval failed: {approved}"));
        }
        let signature = card.commit_fetch().map_err(|e| e.to_string())?;
        if signature.len() != 64 {
            return Err(format!("unexpected signature length {}", signature.len()));
        }

        // Independent of the device: libsecp256k1 checks the BIP340 signature.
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
            let mut out = json!({
                "event": value,
                "event_id": id_hex,
                "pubkey": pubkey,
                "npub": npub,
                "note": note,
                "signature": sig_hex,
                "verified": true,
                "review": review_json(&review),
            });
            if let Some(dir) = evidence_dir.as_ref() {
                out["evidence_dir"] = json!(dir);
            }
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
        Ok(())
    })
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
    evidence_dir: Option<PathBuf>,
    json_out: bool,
) -> Result<(), String> {
    let csr = fs::read(&csr_path).map_err(|e| format!("read {}: {e}", csr_path.display()))?;
    with_sim(sim_bin, None, evidence_dir.as_deref(), |sim| {
        let mut card = sim.card()?;
        card.open_session(SIM_PIN).map_err(|e| e.to_string())?;
        card.submit(APP_CA_ISSUANCE, MECH_ECDSA_SHA256, &csr)
            .map_err(|e| e.to_string())?;
        let review = card.review_all().map_err(|e| e.to_string())?;
        if !json_out {
            println!(
                "Review on the device ({} page(s)), payload {}…",
                review.pages,
                hex_encode(&review.fingerprint[..8])
            );
            println!("{}", review.text());
        }

        let approved = sim.console("approve")?;
        if approved.get("event").and_then(Value::as_str) != Some("approved") {
            return Err(format!("approval failed: {approved}"));
        }
        let certificate = card.commit_fetch().map_err(|e| e.to_string())?;
        fs::write(&out_path, &certificate)
            .map_err(|e| format!("write {}: {e}", out_path.display()))?;
        let ca_root_path = sim.fixtures_dir.join("ca_root.pem");
        let ca_root_pem = fs::read_to_string(&ca_root_path)
            .map_err(|e| format!("read {}: {e}", ca_root_path.display()))?;
        if json_out {
            let mut out = json!({
                "certificate_der": out_path,
                "certificate_len": certificate.len(),
                "ca_root": ca_root_pem,
                "review": review_json(&review),
            });
            if let Some(dir) = evidence_dir.as_ref() {
                out["evidence_dir"] = json!(dir);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
        } else {
            println!("wrote {} ({} bytes)", out_path.display(), certificate.len());
            match evidence_dir.as_ref() {
                // The simulator's own directory disappears when it stops;
                // the copy in the evidence directory stays.
                Some(dir) => println!("CA root: {}", dir.join("ca_root.pem").display()),
                None => println!("CA root: pass --evidence-dir DIR to keep ca_root.pem"),
            }
        }
        Ok(())
    })
}

fn digest_sign(
    hash_hex: String,
    sim_bin: PathBuf,
    evidence_dir: Option<PathBuf>,
    json_out: bool,
) -> Result<(), String> {
    let digest: [u8; 32] = hex_decode(&hash_hex)?
        .try_into()
        .map_err(|_| "digest must be 32 bytes".to_string())?;
    with_sim(sim_bin, None, evidence_dir.as_deref(), |sim| {
        let mut card = sim.card()?;
        card.open_session(SIM_PIN).map_err(|e| e.to_string())?;
        let review = card.digest_review(&digest).map_err(|e| e.to_string())?;
        if !json_out {
            println!("{}", review.text());
        }

        let approved = sim.console("approve")?;
        if approved.get("event").and_then(Value::as_str) != Some("approved") {
            return Err(format!("approval failed: {approved}"));
        }
        let sig = card.commit_fetch().map_err(|e| e.to_string())?;
        if sig.len() != 64 {
            return Err(format!("unexpected signature length {}", sig.len()));
        }
        // The device's digest key is its P-256 CA key; verify the raw
        // r || s signature against the public key read off the card.
        let ca_pubkey_hex = hex_encode(&card.read_public_key(1).map_err(|e| e.to_string())?.point);
        let ca_pubkey = hex_decode(&ca_pubkey_hex)?;
        let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&ca_pubkey)
            .map_err(|e| format!("P-256 verify key: {e}"))?;
        let signature = p256::ecdsa::Signature::from_slice(&sig)
            .map_err(|e| format!("P-256 signature: {e}"))?;
        verifying
            .verify_prehash(&digest, &signature)
            .map_err(|_| "P-256 digest signature did not verify".to_string())?;
        let sig_hex = hex_encode(&sig);
        if json_out {
            let mut out = json!({
                "hash": hash_hex,
                "signature": sig_hex,
                "signature_len": sig.len(),
                "ca_pubkey": ca_pubkey_hex,
                "verified": true,
                "review": review_json(&review),
            });
            if let Some(dir) = evidence_dir.as_ref() {
                out["evidence_dir"] = json!(dir);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
        } else {
            println!("{sig_hex}");
        }
        Ok(())
    })
}

fn keys(sim_bin: PathBuf, evidence_dir: Option<PathBuf>, json_out: bool) -> Result<(), String> {
    with_sim(sim_bin, None, evidence_dir.as_deref(), |sim| {
        let value = sim.console("keys")?;
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
        let _ = json_out;
        Ok(())
    })
}

fn status(sim_bin: PathBuf, evidence_dir: Option<PathBuf>, json_out: bool) -> Result<(), String> {
    with_sim(sim_bin, None, evidence_dir.as_deref(), |sim| {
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
        Ok(())
    })
}

/// `audit verify`: check an audit log without the device.
///
/// Each record says the tag of the record before it, and its own tag is
/// the hash of that and of its whole line. A record changed, removed or
/// reordered among those kept no longer follows from the one before it,
/// and the first such line is named. The chain does not see a log cut
/// short at its end, nor one rewritten from its first line: both verify,
/// to another head. The head tag is printed for an auditor to keep, and to
/// hold the next export to.
fn audit_verify(log: &Path, json_out: bool) -> Result<(), String> {
    let text =
        fs::read_to_string(log).map_err(|e| format!("cannot read {}: {e}", log.display()))?;
    // As the device wrote them, without the line breaks. Nothing else is
    // dropped: a line that is not a record is found, not skipped.
    let lines: Vec<&str> = text.lines().collect();
    let file = log.display();
    let total = lines.len();
    match trusted_core::audit::verify_chain(&lines) {
        Ok(head) => {
            let head_tag = hex_encode(&head);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "verified": true,
                        "records": total,
                        "head_tag": head_tag,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("audit chain OK ({total} records)");
                println!("head tag: {head_tag}");
                if head == GENESIS_TAG {
                    eprintln!("signer-cli: the log holds no record, so its head tag is zero");
                }
            }
            Ok(())
        }
        Err(ChainBreak::NotARecord(i)) => Err(format!(
            "{file}: line {} of {total} is not an audit record",
            i + 1
        )),
        Err(ChainBreak::Link(0)) => Err(format!(
            "{file}: line 1 of {total} does not start the chain: {}",
            concat!(
                "the first record must say zero before it, ",
                "so records are missing before it or it was rewritten"
            )
        )),
        Err(ChainBreak::Link(i)) => Err(format!(
            "{file}: line {} of {total} does not follow from line {i}: {}",
            i + 1,
            concat!(
                "a record was changed, removed or reordered ",
                "there or before it"
            )
        )),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let evidence_dir = cli.evidence_dir;
    let result = match cli.command {
        Cmd::Nostr { cmd } => match cmd {
            NostrCmd::Pubkey { sim_bin, json } => {
                let out = with_sim(sim_bin, None, evidence_dir.as_deref(), |sim| {
                    let mut card = sim.card()?;
                    let pk =
                        hex_encode(&card.device_public_key(2).map_err(|e| e.to_string())?.point);
                    let npub = bech32_encode("npub", &hex_decode(&pk)?)?;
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
            } => nostr_sign(event, set_pubkey, sim_bin, policy, evidence_dir, json),
        },
        Cmd::Ca { cmd } => match cmd {
            CaCmd::Issue {
                csr,
                out,
                sim_bin,
                json,
            } => ca_issue(csr, out, sim_bin, evidence_dir, json),
        },
        Cmd::Digest {
            hash,
            sim_bin,
            json,
        } => digest_sign(hash, sim_bin, evidence_dir, json),
        Cmd::Keys { sim_bin, json } => keys(sim_bin, evidence_dir, json),
        Cmd::Status { sim_bin, json } => status(sim_bin, evidence_dir, json),
        Cmd::Audit { cmd } => match cmd {
            AuditCmd::Verify { log, json } => audit_verify(&log, json),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("signer-cli: {e}");
            ExitCode::FAILURE
        }
    }
}
