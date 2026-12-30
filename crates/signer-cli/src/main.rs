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
    /// the device audit log with its head tag, and the simulator's CA
    /// certificate and key.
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
    /// follow from the one before it. With --expect-head, also holds the
    /// log's head tag to one an auditor kept.
    Verify {
        /// The audit log: one record per line, as the device wrote them
        /// (the `audit.jsonl` of an evidence directory).
        #[arg(value_name = "FILE")]
        log: PathBuf,
        /// The head tag an auditor kept when the log was taken, as
        /// `audit verify` printed it or `audit export` wrote it: 64 hex
        /// digits. The command fails when the log's head tag is another
        /// one, which is what a log cut short at its end looks like.
        #[arg(long, value_name = "TAG")]
        expect_head: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Copy a log that verifies, and its head tag, into a directory: what an
    /// auditor takes. No simulator is started.
    Export {
        /// The audit log: one record per line, as the device wrote them.
        #[arg(value_name = "FILE")]
        log: PathBuf,
        /// The directory to write the log to, as `audit.jsonl`, with its
        /// head tag beside it in `audit.head`. Neither may be there already.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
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

/// Hexadecimal as the command line gives it: pairs of digits, read as
/// bytes. Text that is not hexadecimal is refused whole, whatever its
/// bytes: a pair that is not text is refused before it is read as digits.
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err("hex string has odd length".into());
    }
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair)
                .map_err(|_| "hex string is not hexadecimal".to_string())?;
            u8::from_str_radix(digits, 16).map_err(|e| e.to_string())
        })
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
/// log with its head tag, and the CA material. The simulator's private key
/// is never written.
fn keep_evidence(sim: &SimChild, dir: &Path) -> Result<(), String> {
    keep_audit(&sim.audit_path, dir)?;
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

/// The two files an export holds, in any evidence directory: the log as the
/// device wrote it, and the head tag of exactly those lines.
const AUDIT_LOG: &str = "audit.jsonl";
const AUDIT_HEAD: &str = "audit.head";

/// Write the head tag to `dir` as [`AUDIT_HEAD`]: the tag and a line break.
fn write_head(dir: &Path, head: &[u8; 32]) -> Result<(), String> {
    let path = dir.join(AUDIT_HEAD);
    fs::write(&path, format!("{}\n", hex_encode(head)))
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Keep the audit log at `from` in the evidence directory `dir`, with its
/// head tag beside it in [`AUDIT_HEAD`], for `audit verify --expect-head`.
///
/// The log appears with the first record; a run that stopped before reaching
/// the device leaves no file, which is kept as an empty log, whose head tag
/// is zero. A log the chain does not verify is kept as it is, to be looked
/// at: no head tag is written for it, since the chain does not say what its
/// head is, and the note says so on the way out.
fn keep_audit(from: &Path, dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let text = if from.exists() {
        fs::read_to_string(from).map_err(|e| format!("read {}: {e}", from.display()))?
    } else {
        String::new()
    };
    let log = dir.join(AUDIT_LOG);
    fs::write(&log, text.as_bytes()).map_err(|e| format!("write {}: {e}", log.display()))?;
    match check_log(Path::new(AUDIT_LOG), &text, None) {
        Ok(whole) => write_head(dir, &whole.head),
        Err(e) => {
            eprintln!("signer-cli: {AUDIT_HEAD} not written: {e}");
            Ok(())
        }
    }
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

/// A head tag as `--expect-head` takes it: thirty-two bytes in hexadecimal,
/// in either case, and nothing else.
fn parse_head_tag(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "--expect-head takes a head tag, 64 hexadecimal digits; {text:?} is not one"
        ));
    }
    let mut tag = [0u8; 32];
    for (i, byte) in tag.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).expect("checked hexadecimal");
    }
    Ok(tag)
}

/// A log whose chain is whole, and that is the one an auditor kept when it
/// was taken, if a head tag was expected.
#[derive(Debug)]
struct WholeLog {
    records: usize,
    head: [u8; 32],
    /// The head tag `--expect-head` named.
    expected: Option<[u8; 32]>,
}

/// Check an audit log, without the device: its chain, and then its head tag
/// against one an auditor kept.
///
/// Each record says the tag of the record before it, and its own tag is
/// the hash of that and of its whole line. A record changed, removed or
/// reordered among those kept no longer follows from the one before it,
/// and the first such line is named. The chain does not see a log cut
/// short at its end, nor one rewritten from its first line: both verify,
/// to another head. That is what a head tag expected is for: an auditor
/// keeps it when a log is taken, and a log that verifies to another head
/// is refused. The lines are the records as the device wrote them, without
/// the line breaks; nothing else is dropped, so a line that is not a
/// record is found, not skipped.
///
/// An error about the log names `log` first, as the command prints it.
fn check_log(log: &Path, text: &str, expect_head: Option<&str>) -> Result<WholeLog, String> {
    let expected = expect_head.map(parse_head_tag).transpose()?;
    let lines: Vec<&str> = text.lines().collect();
    let file = log.display();
    let total = lines.len();
    let head = trusted_core::audit::verify_chain(&lines).map_err(|break_| match break_ {
        ChainBreak::NotARecord(i) => {
            format!("{file}: line {} of {total} is not an audit record", i + 1)
        }
        ChainBreak::Link(0) => format!(
            "{file}: line 1 of {total} does not start the chain: {}",
            concat!(
                "the first record must say zero before it, ",
                "so records are missing before it or it was rewritten"
            )
        ),
        ChainBreak::Link(i) => format!(
            "{file}: line {} of {total} does not follow from line {i}: {}",
            i + 1,
            concat!(
                "a record was changed, removed or reordered ",
                "there or before it"
            )
        ),
    })?;
    if let Some(expected) = expected {
        if head != expected {
            let expected_tag = hex_encode(&expected);
            return Err(if total == 0 {
                format!(
                    "{file}: the log holds no record, so its head tag is zero, not the one \
                     expected: the log is cut short at its end\n  head tag: {}\n  expected: \
                     {expected_tag}",
                    hex_encode(&GENESIS_TAG)
                )
            } else {
                format!(
                    "{file}: {total} records verify among themselves, but to another head tag \
                     than the one expected: the log is cut short at its end, its last record \
                     was changed, or it was rewritten from its first line\n  head tag: {}\n  \
                     expected: {expected_tag}",
                    hex_encode(&head)
                )
            });
        }
    }
    Ok(WholeLog {
        records: total,
        head,
        expected,
    })
}

/// Export a log into the directory `dir`: [`AUDIT_LOG`], the text byte for
/// byte as it was read, and [`AUDIT_HEAD`], the head tag of exactly those
/// lines. The log is written as it was, never from its lines again, so that
/// `audit verify --expect-head` on the export holds the same bytes to the
/// tag.
///
/// A log that does not verify is not exported, and nothing is written. The
/// head tag is a file beside the log, not a last line of it: whatever could
/// cut the log could rewrite a line in it, and the tag is what tells.
///
/// With `replace`, an evidence directory a run keeps writes over its own
/// files, as the run is what the directory is evidence of. Without it, an
/// export does not replace an earlier one: evidence is not silently lost.
fn export_log(dir: &Path, log: &Path, text: &str, replace: bool) -> Result<WholeLog, String> {
    let whole = check_log(log, text, None)?;
    let target = dir.join(AUDIT_LOG);
    let head = dir.join(AUDIT_HEAD);
    if !replace {
        for path in [&target, &head] {
            if path.exists() {
                return Err(format!(
                    "{} already exists: an export does not replace an earlier one; \
                     name another directory with --out",
                    path.display()
                ));
            }
        }
    }
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    fs::write(&target, text.as_bytes()).map_err(|e| format!("write {}: {e}", target.display()))?;
    write_head(dir, &whole.head)?;
    Ok(whole)
}

/// `audit verify`: check an audit log without the device, and hold its head
/// tag to one an auditor kept when [`export_log`] wrote it.
fn audit_verify(log: &Path, expect_head: Option<&str>, json_out: bool) -> Result<(), String> {
    let text =
        fs::read_to_string(log).map_err(|e| format!("cannot read {}: {e}", log.display()))?;
    let whole = check_log(log, &text, expect_head)?;
    let head_tag = hex_encode(&whole.head);
    if json_out {
        let mut out = json!({
            "verified": true,
            "records": whole.records,
            "head_tag": head_tag,
        });
        if let Some(expected) = whole.expected {
            out["expected_head"] = json!(hex_encode(&expected));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!("audit chain OK ({} records)", whole.records);
        println!("head tag: {head_tag}");
        if whole.expected.is_some() {
            println!("head tag is the one expected");
        }
        if whole.head == GENESIS_TAG {
            eprintln!("signer-cli: the log holds no record, so its head tag is zero");
        }
    }
    Ok(())
}

/// `audit export`: take a log that verifies, with its head tag, into a
/// directory of an auditor's.
fn audit_export(log: &Path, out: &Path, json_out: bool) -> Result<(), String> {
    let text =
        fs::read_to_string(log).map_err(|e| format!("cannot read {}: {e}", log.display()))?;
    let whole = export_log(out, log, &text, false)?;
    let head_tag = hex_encode(&whole.head);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": true,
                "records": whole.records,
                "head_tag": head_tag,
                "log": out.join(AUDIT_LOG),
                "head": out.join(AUDIT_HEAD),
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("audit chain OK ({} records)", whole.records);
        println!("head tag: {head_tag}");
        println!("exported to {}: {AUDIT_LOG}, {AUDIT_HEAD}", out.display());
        if whole.head == GENESIS_TAG {
            eprintln!("signer-cli: the log holds no record, so its head tag is zero");
        }
    }
    Ok(())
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
            AuditCmd::Verify {
                log,
                expect_head,
                json,
            } => audit_verify(&log, expect_head.as_deref(), json),
            AuditCmd::Export { log, out, json } => audit_export(&log, &out, json),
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

#[cfg(test)]
mod tests {
    use super::*;
    use trusted_core::audit::{chain_tag, AuditEvent, OpKind, GENESIS_TAG};

    /// A scratch directory, removed when the test ends, passed or panicked.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let dir = std::env::temp_dir()
                .join(format!("signer-cli-{name}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create the scratch directory");
            Scratch(dir)
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.0.join(name))
                .unwrap_or_else(|e| panic!("read {}: {e}", self.0.join(name).display()))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A record as the device writes one, saying the tag of the one before it.
    fn record(seq: u64, op: OpKind, prev_tag: [u8; 32]) -> AuditEvent {
        AuditEvent {
            seq,
            op,
            app: None,
            key_id: Some(1),
            session: Some(1),
            op_id: Some(1),
            content_fp: None,
            decision: Some("approved"),
            signing: None,
            ts_ms: seq,
            ts_provenance: "test-clock",
            generator: None,
            prev_tag,
        }
    }

    /// A chain of `n` records as a device's log holds them, one per line,
    /// each ended by a line break: the file's text, and its head tag.
    fn chain(n: usize) -> (String, [u8; 32]) {
        let mut tag = GENESIS_TAG;
        let mut text = String::new();
        for seq in 1..=n {
            let op = match seq % 3 {
                1 => OpKind::Auth,
                2 => OpKind::Approve,
                _ => OpKind::Sign,
            };
            let line = record(seq as u64, op, tag).to_json_line();
            tag = chain_tag(&tag, &line);
            text.push_str(&line);
            text.push('\n');
        }
        (text, tag)
    }

    /// The text with one line taken out, the rest as they were.
    fn without_line(text: &str, index: usize) -> String {
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(index);
        lines.join("\n") + "\n"
    }

    /// The head tag the text's lines verify to.
    fn head_of(text: &str) -> String {
        let lines: Vec<&str> = text.lines().collect();
        hex_encode(&trusted_core::audit::verify_chain(&lines).expect("a whole chain"))
    }

    const LOG: &str = "audit.jsonl";
    const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const OTHER_HEAD: &str = concat!(
        "records verify among themselves, but to another head tag than the one expected: ",
        "the log is cut short at its end, its last record was changed, ",
        "or it was rewritten from its first line\n",
        "  head tag: "
    );

    #[test]
    fn a_log_cut_short_at_its_end_is_refused_by_the_head_tag_expected() {
        let (text, head) = chain(6);
        let expected = hex_encode(&head);
        // Whole, the log is the one the tag was kept from.
        let whole =
            check_log(Path::new(LOG), &text, Some(&expected)).expect("the whole log verifies");
        assert_eq!(
            (whole.records, whole.head, whole.expected),
            (6, head, Some(head))
        );
        // Cut short, it verifies on its own: nothing after the last record
        // says its tag.
        let cut = without_line(&text, 5);
        assert!(check_log(Path::new(LOG), &cut, None).is_ok());
        // Held to the tag kept from the whole log, it is refused, and the
        // message says what that means and shows both tags.
        let error = check_log(Path::new(LOG), &cut, Some(&expected)).unwrap_err();
        assert_eq!(
            error,
            format!(
                "{LOG}: 5 {OTHER_HEAD}{}\n  expected: {expected}",
                head_of(&cut)
            )
        );
    }

    #[test]
    fn a_log_cut_to_nothing_is_refused_by_the_head_tag_expected() {
        let (_, head) = chain(3);
        let expected = hex_encode(&head);
        let error = check_log(Path::new(LOG), "", Some(&expected)).unwrap_err();
        assert_eq!(
            error,
            format!(
                "{LOG}: the log holds no record, so its head tag is zero, not the one expected: \
                 the log is cut short at its end\n  head tag: {ZERO}\n  expected: {expected}"
            )
        );
        // Zero is the head of a log that holds no record, and of nothing else.
        assert!(check_log(Path::new(LOG), "", Some(ZERO)).is_ok());
        let (text, _) = chain(1);
        assert!(check_log(Path::new(LOG), &text, Some(ZERO)).is_err());
    }

    #[test]
    fn a_log_whose_last_record_changed_is_refused_by_the_head_tag_expected() {
        let (text, head) = chain(6);
        let expected = hex_encode(&head);
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let last = lines.len() - 1;
        lines[last] = lines[last].replace("\"decision\":\"approved\"", "\"decision\":\"forged\"");
        let forged = lines.join("\n") + "\n";
        // The chain alone does not see it: no record after the last says its tag.
        let other = check_log(Path::new(LOG), &forged, None).expect("verifies on its own");
        assert_ne!(other.head, head);
        let error = check_log(Path::new(LOG), &forged, Some(&expected)).unwrap_err();
        assert_eq!(
            error,
            format!(
                "{LOG}: 6 {OTHER_HEAD}{}\n  expected: {expected}",
                head_of(&forged)
            )
        );
    }

    #[test]
    fn the_head_tag_expected_is_read_as_bytes_and_must_be_a_tag() {
        let (text, head) = chain(4);
        let expected = hex_encode(&head);
        // The same thirty-two bytes in upper case are the same tag.
        assert!(check_log(Path::new(LOG), &text, Some(&expected.to_uppercase())).is_ok());
        // Anything that is not sixty-four hexadecimal digits is refused, before
        // the log is looked at: a tag almost right must not pass or fail by accident.
        let short: String = expected[..63].to_string();
        let spaced = format!("{expected} ");
        let prefixed = format!("0x{expected}");
        let wrong = "0".repeat(63) + "g";
        for bad in ["", "abc", &short, &spaced, &prefixed, &wrong] {
            let error = check_log(Path::new(LOG), &text, Some(bad)).unwrap_err();
            assert_eq!(
                error,
                format!(
                    "--expect-head takes a head tag, 64 hexadecimal digits; {bad:?} is not one"
                )
            );
        }
        // So is a tag that is not the log's head, when the log is whole.
        assert!(check_log(Path::new(LOG), &text, Some(ZERO)).is_err());
    }

    #[test]
    fn a_broken_chain_is_named_as_before_whatever_head_is_expected() {
        let (text, head) = chain(6);
        let expected = hex_encode(&head);
        let removed = without_line(&text, 3);
        let with = check_log(Path::new(LOG), &removed, Some(&expected)).unwrap_err();
        let without = check_log(Path::new(LOG), &removed, None).unwrap_err();
        // The break is the finding; there is no head to hold to the tag.
        assert_eq!(with, without);
        assert!(
            with.contains("line 4 of 5 does not follow from line 3"),
            "{with}"
        );
        // A line that is not a record, too.
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        lines[1] = "not a record".into();
        let garbled = lines.join("\n") + "\n";
        assert_eq!(
            check_log(Path::new(LOG), &garbled, Some(&expected)).unwrap_err(),
            format!("{LOG}: line 2 of 6 is not an audit record")
        );
    }

    #[test]
    fn an_export_holds_the_log_byte_for_byte_and_its_head_tag() {
        let scratch = Scratch::new("export");
        let (text, head) = chain(6);
        let taken = scratch.0.join("taken");
        let whole = export_log(&taken, Path::new(LOG), &text, false).expect("the log verifies");
        assert_eq!((whole.records, whole.head), (6, head));
        assert_eq!(
            std::fs::read(taken.join(AUDIT_LOG)).unwrap(),
            text.as_bytes()
        );
        assert_eq!(
            scratch.read("taken/audit.head"),
            format!("{}\n", hex_encode(&head))
        );
        // The export verifies to the tag written beside it, as an auditor
        // reads it off that file.
        let (exported, noted) = (
            scratch.read("taken/audit.jsonl"),
            scratch.read("taken/audit.head"),
        );
        assert!(check_log(Path::new(LOG), &exported, Some(noted.trim())).is_ok());
        // The log is copied, not written again from its lines: one whose last
        // line has no line break is exported the same way, to the same head.
        let no_break = text.trim_end();
        let whole =
            export_log(&scratch.0.join("no-break"), Path::new(LOG), no_break, false).unwrap();
        assert_eq!(whole.head, head);
        assert_eq!(
            std::fs::read(scratch.0.join("no-break").join(AUDIT_LOG)).unwrap(),
            no_break.as_bytes()
        );
        // A log that holds no record is exported as empty, with the zero head.
        let whole = export_log(&scratch.0.join("empty"), Path::new(LOG), "", false).unwrap();
        assert_eq!((whole.records, whole.head), (0, GENESIS_TAG));
        assert_eq!(scratch.read("empty/audit.head"), format!("{ZERO}\n"));
    }

    #[test]
    fn an_export_refuses_a_log_that_does_not_verify_and_writes_nothing() {
        let scratch = Scratch::new("export-broken");
        let (text, _) = chain(6);
        let out = scratch.0.join("broken");
        let error = export_log(
            &out,
            Path::new("broken.jsonl"),
            &without_line(&text, 0),
            false,
        )
        .unwrap_err();
        assert!(
            error.starts_with("broken.jsonl: line 1 of 5 does not start the chain"),
            "{error}"
        );
        assert!(
            !out.exists(),
            "nothing is written for a log that does not verify"
        );
    }

    #[test]
    fn an_export_does_not_replace_an_earlier_one() {
        let scratch = Scratch::new("export-twice");
        let (text, head) = chain(2);
        let (later, later_head) = chain(3);
        let out = scratch.0.join("taken");
        export_log(&out, Path::new(LOG), &text, false).unwrap();
        let error = export_log(&out, Path::new("later.jsonl"), &later, false).unwrap_err();
        assert_eq!(
            error,
            format!(
                "{} already exists: an export does not replace an earlier one; name another directory with --out",
                out.join(AUDIT_LOG).display()
            )
        );
        // The earlier export is as it was.
        assert_eq!(scratch.read("taken/audit.jsonl"), text);
        assert_eq!(
            scratch.read("taken/audit.head"),
            format!("{}\n", hex_encode(&head))
        );
        // A head tag without its log is an earlier export too.
        let only_head = scratch.0.join("only-head");
        std::fs::create_dir_all(&only_head).unwrap();
        std::fs::write(only_head.join(AUDIT_HEAD), "something\n").unwrap();
        let error = export_log(&only_head, Path::new(LOG), &later, false).unwrap_err();
        assert!(
            error.starts_with(&format!(
                "{} already exists",
                only_head.join(AUDIT_HEAD).display()
            )),
            "{error}"
        );
        // An evidence directory a run keeps writes over its own files, as it
        // always did: the run is what the directory is evidence of.
        export_log(&out, Path::new(LOG), &later, true).unwrap();
        assert_eq!(scratch.read("taken/audit.jsonl"), later);
        assert_eq!(
            scratch.read("taken/audit.head"),
            format!("{}\n", hex_encode(&later_head))
        );
    }

    #[test]
    fn an_evidence_directory_keeps_the_head_tag_beside_the_log() {
        let scratch = Scratch::new("evidence");
        // A run that reached the device: the log and its head tag.
        let (text, head) = chain(4);
        std::fs::write(scratch.0.join("sim.jsonl"), &text).unwrap();
        keep_audit(&scratch.0.join("sim.jsonl"), &scratch.0.join("kept")).unwrap();
        assert_eq!(scratch.read("kept/audit.jsonl"), text);
        assert_eq!(
            scratch.read("kept/audit.head"),
            format!("{}\n", hex_encode(&head))
        );
        // A run that stopped before the device: an empty log, whose head is zero.
        keep_audit(
            &scratch.0.join("never-written.jsonl"),
            &scratch.0.join("early"),
        )
        .unwrap();
        assert_eq!(scratch.read("early/audit.jsonl"), "");
        assert_eq!(scratch.read("early/audit.head"), format!("{ZERO}\n"));
        // A log the device should never write is kept as it is, for it to be
        // looked at: no head tag is written for it.
        let (text, _) = chain(4);
        std::fs::write(scratch.0.join("broken.jsonl"), without_line(&text, 1)).unwrap();
        keep_audit(&scratch.0.join("broken.jsonl"), &scratch.0.join("odd")).unwrap();
        assert_eq!(scratch.read("odd/audit.jsonl"), without_line(&text, 1));
        assert!(!scratch.0.join("odd").join(AUDIT_HEAD).exists());
    }

    /// Hexadecimal as the command line takes it: `--hash`, and the `sig`
    /// of an event. Read as bytes, in pairs, or refused: text that is not
    /// hexadecimal is refused whole, whatever its bytes. It used to be cut
    /// two bytes at a time as a string, which panics where a cut falls
    /// inside a character of more than one byte: `--hash aéa` did.
    #[test]
    fn hexadecimal_on_the_command_line_is_read_as_bytes_or_refused() {
        assert_eq!(hex_decode(""), Ok(Vec::<u8>::new()));
        assert_eq!(hex_decode("00aAFF10"), Ok(vec![0x00, 0xAA, 0xFF, 0x10]));
        assert_eq!(hex_decode(&"ab".repeat(10_000)), Ok(vec![0xAB; 10_000]));
        let odd = "hex string has odd length";
        let refused = "text that is not hexadecimal";
        for (text, bytes, why) in [
            ("0", 1, odd),
            ("000", 3, odd),
            ("aé", 3, odd),
            ("éa", 3, odd),
            ("a世a", 5, odd),
            ("0é0", 4, refused),
            ("aéa", 4, refused),
            ("é", 2, refused),
            ("éé", 4, refused),
            ("a世", 4, refused),
            ("世a", 4, refused),
            ("世世", 6, refused),
            ("\u{FF}\u{FF}", 4, refused),
            ("0g", 2, refused),
            ("g0", 2, refused),
            (" 00", 3, odd),
            ("00 ", 3, odd),
            ("0 0", 3, odd),
            ("0x00", 4, refused),
            ("-1", 2, refused),
            ("00\n", 3, odd),
            ("\0\0", 2, refused),
        ] {
            assert_eq!(text.len(), bytes, "{text:?}");
            let answer = hex_decode(text);
            assert!(answer.is_err(), "{text:?}: {answer:?}");
            if why == odd {
                assert_eq!(answer.unwrap_err(), odd, "{text:?}");
            }
        }
        // Every two-byte cut of a text of three-byte characters falls
        // inside one: none of them is read as a byte.
        for count in 1..=8 {
            let text = "\u{4e16}".repeat(count);
            let answer = hex_decode(&text);
            if text.len() % 2 == 1 {
                assert_eq!(answer.unwrap_err(), odd);
            } else {
                assert!(answer.is_err(), "{} bytes", text.len());
            }
        }
    }
}
