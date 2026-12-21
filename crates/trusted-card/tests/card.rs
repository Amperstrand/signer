//! The card without the simulator. Every APDU goes through the one
//! dispatcher that the firmware uses too, and the local actions are called
//! the way a touch panel would call them. The harness is in `common`.

mod common;

use common::*;
use trusted_nostr::event::parse_unsigned;
use trusted_ui::Screen;

#[test]
fn digest_signing_is_bound_to_approval_and_session() {
    let mut h = Harness::new();
    let (raw, digest) = digest_flow(&mut h);
    assert!(h.card.terminal.backend().verify(1, &digest, &raw).unwrap());
    // A reset ends the session, and the result with it.
    h.card.reset();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert!(!h.card.card_selected);
    assert!(matches!(h.card.ui, Screen::Idle { .. }));
}

#[test]
fn firmware_manifest_flow_returns_der_signature() {
    let mut h = Harness::new();
    h.open();
    let manifest = firmware_manifest();
    assert_eq!(
        h.begin(0x16, 0x01, manifest.len()).unwrap()[4..],
        [0x90, 0x00]
    );
    for chunk in manifest.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let sig = h.fetch_result().unwrap();
    assert!(sig.len() > 64);
    assert_eq!(sig[0], 0x30); // DER SEQUENCE
    h.card.reset();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn ca_flow_issues_certificate_and_rejects_early_commit() {
    let mut h = Harness::new();
    h.open();
    assert_eq!(h.begin(0x01, 0x01, CSR.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in CSR.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(review[review.len() - 2], 0x90);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let cert = h.fetch_result().unwrap();
    assert!(cert.len() > 100);
    assert_eq!(cert[0], 0x30); // Certificate SEQUENCE
                               // A new session cannot read the old result.
    h.verify().unwrap();
    h.begin(0x02, 0x02, 32).unwrap();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn nostr_flow_signs_the_event_id() {
    let mut h = Harness::new();
    h.open();
    let event = nostr_event(&h.nostr_pubkey, 1);
    assert_eq!(h.begin(0x17, 0x03, event.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in event.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let sig = h.fetch_result().unwrap();
    assert_eq!(sig.len(), 64);
    let parsed = parse_unsigned(&event).unwrap();
    assert!(h
        .card
        .terminal
        .backend()
        .verify_schnorr(2, &parsed.event_id, &sig)
        .unwrap());

    // Policy rejects a kind the device is not configured to sign.
    let bad = nostr_event(&h.nostr_pubkey, 2);
    assert_eq!(h.begin(0x17, 0x03, bad.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in bad.chunks(255) {
        h.chunk(chunk).unwrap();
    }
    assert_eq!(h.review().unwrap_err(), 0x6985);
}

#[test]
fn wrong_pin_reports_remaining_tries_then_locks() {
    let mut h = Harness::new();
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    let wrong = [
        0x80u8, 0x20, 0x00, 0x00, 0x08, b'0', b'0', b'0', b'0', b'0', b'0', 0xFF, 0xFF,
    ];
    assert_eq!(h.send(&wrong).unwrap_err(), 0x63C2);
    assert_eq!(h.send(&wrong).unwrap_err(), 0x63C1);
    assert_eq!(h.send(&wrong).unwrap_err(), 0x6983);
}

#[test]
fn no_instruction_from_a_host_approves_or_mangles_input() {
    let mut h = Harness::new();
    // No APPROVE APDU exists in the profile.
    assert_eq!(h.send(&[0x80, 0x54, 0x00, 0x00]).unwrap_err(), 0x6D00);
    // Malformed Lc and wrong CLA are rejected, not silently truncated.
    assert_eq!(
        h.send(&[0x80, 0x51, 0x00, 0x00, 0xFF, 0x01]).unwrap_err(),
        0x6700
    );
    assert_eq!(h.send(&[0x00, 0x51, 0x00, 0x00, 0x00]).unwrap_err(), 0x6E00);
    // Too short to be an APDU at all.
    assert_eq!(h.send(&[0x80, 0x50]).unwrap_err(), 0x6E00);
}

#[test]
fn a_local_rejection_or_cancellation_never_signs() {
    let mut h = Harness::new();
    h.open();
    let digest = [9u8; 32];
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&digest).unwrap();
    h.review().unwrap();
    h.card.reject().unwrap();
    assert!(matches!(h.card.ui, Screen::Rejected { .. }));
    assert_eq!(h.commit().unwrap_err(), 0x6985);
    // A rejected request cannot be approved afterwards.
    assert!(h.card.approve().is_err());

    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&digest).unwrap();
    h.review().unwrap();
    h.card.cancel().unwrap();
    assert!(matches!(h.card.ui, Screen::Cancelled));
    assert_eq!(h.commit().unwrap_err(), 0x6985);
    assert!(h.card.approve().is_err());

    // The log holds no signing operation for any of it.
    assert!(
        h.log
            .lines()
            .iter()
            .all(|line| !line.contains("\"op\":\"sign\"")),
        "{:?}",
        h.log.lines()
    );
}

#[test]
fn public_keys_are_read_without_the_pin() {
    let mut h = Harness::new();
    // Before SELECT the profile is not active.
    assert_eq!(h.send(&[0x80, 0x5B, 0x01, 0x00]).unwrap_err(), 0x6982);
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    // Key 1 is the P-256 CA key: algorithm 01 and its 65-byte point, with
    // no PIN ever sent.
    let r = h.send(&[0x80, 0x5B, 0x01, 0x00]).unwrap();
    assert_eq!(r[0], 0x01);
    assert_eq!(r.len(), 1 + 65 + 2);
    assert_eq!(r[r.len() - 2..], [0x90, 0x00]);
    let pk = h.card.terminal.backend().public_key(1).unwrap();
    assert_eq!(r[1], 0x04);
    assert_eq!(r[1..1 + 65], pk.point[..]);
    // Key 2 is the Nostr key: algorithm 02 and its 32-byte x-only
    // coordinate.
    let r = h.send(&[0x80, 0x5B, 0x02, 0x00]).unwrap();
    assert_eq!(r[0], 0x02);
    assert_eq!(r.len(), 1 + 32 + 2);
    assert_eq!(r[1..33], h.nostr_pubkey[..]);
    // An unknown key, data, or any other P2 is refused.
    assert_eq!(h.send(&[0x80, 0x5B, 0x09, 0x00]).unwrap_err(), 0x6A86);
    assert_eq!(h.send(&[0x80, 0x5B, 0x01, 0x01]).unwrap_err(), 0x6A80);
    assert_eq!(
        h.send(&[0x80, 0x5B, 0x01, 0x00, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    // A public key signs nothing: with no PIN a request is still refused.
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
}

#[test]
fn deauth_ends_the_result_the_session_and_the_pin() {
    let mut h = Harness::new();
    let (raw, _) = digest_flow(&mut h);
    assert_eq!(raw.len(), 64);
    assert!(matches!(h.card.ui, Screen::Completed { .. }));
    // TT_DEAUTH is a host instruction that only closes.
    assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
    assert!(matches!(h.card.ui, Screen::Idle { .. }));
    // The log shows when the PIN stopped being valid.
    assert!(h
        .log
        .lines()
        .iter()
        .any(|line| line.contains(r#""op":"auth""#)
            && line.contains(r#""decision":"deauthenticated""#)));
    // The host can log in again.
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    // From a review in progress it leaves nothing that could be approved.
    assert_eq!(h.chunk(&[7u8; 32]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1);
    assert!(h.card.ui.is_review());
    h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap();
    assert!(!h.card.ui.is_review());
    assert!(h.card.approve().is_err());
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    // It takes no data and no parameters, and needs the profile selected.
    assert_eq!(h.send(&[0x80, 0x5C, 0x01, 0x00]).unwrap_err(), 0x6A80);
    assert_eq!(
        h.send(&[0x80, 0x5C, 0x00, 0x00, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    h.card.card_selected = false;
    assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap_err(), 0x6982);
}

#[test]
fn the_audit_log_is_valid_json_on_every_line() {
    let mut h = Harness::new();
    digest_flow(&mut h);
    let lines = h.log.lines();
    assert!(lines.len() >= 6, "a signing session leaves a trail");
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid audit line {line:?}: {e}"));
        assert!(v.get("seq").is_some());
        assert_eq!(v["ts_provenance"], "test-clock");
    }
    // The first record was written before any session: its session fields
    // are null, where a session record has numbers.
    let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(first["op"], "auth");
    assert_eq!(first["app"], serde_json::Value::Null);
    assert_eq!(first["key_id"], serde_json::Value::Null);
    assert_eq!(first["session"], serde_json::Value::Null);
    let last: serde_json::Value = serde_json::from_str(&lines[lines.len() - 1]).unwrap();
    assert_eq!(last["op"], "complete");
    assert_eq!(last["key_id"], 1);
}

#[test]
fn the_audit_log_forms_one_chain_through_a_signature_a_refusal_and_a_logout() {
    let mut h = Harness::new();
    digest_flow(&mut h);
    // A second request, refused on the device, then the host's logout.
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(h.chunk(&[0xCD; 32]).unwrap(), vec![0x90, 0x00]);
    h.review().unwrap();
    h.card.reject().unwrap();
    assert_eq!(h.commit().unwrap_err(), 0x6985);
    assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap(), vec![0x90, 0x00]);

    let lines = h.log.lines();
    let ops: Vec<String> = lines
        .iter()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            value["op"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(
        ops,
        [
            "auth", "begin", "review", "approve", "sign", "complete",
            // The request before was still open: the new one ends it, and
            // says so.
            "cancel", "begin", "review", "reject", "cleanup", "auth"
        ],
        "{lines:?}"
    );
    // The refusal and the logout are links like the rest: the whole of it
    // is one chain, verifying to the head the terminal holds.
    let refs = lines.iter().map(String::as_str).collect::<Vec<_>>();
    let head = trusted_core::audit::verify_chain(&refs).expect("one chain");
    assert_eq!(head, h.card.terminal.audit_head());
    // A record removed leaves the next not following from the one before.
    let mut removed = refs.clone();
    removed.remove(2);
    assert_eq!(
        trusted_core::audit::verify_chain(&removed),
        Err(trusted_core::audit::ChainBreak::Link(2))
    );
}

#[test]
fn automatic_approval_exists_only_when_it_is_built_in() {
    let mut h = Harness::new();
    // This crate is built with the feature for the simulator's sake, and the
    // switch is off until it is set.
    h.card.set_auto_approve(false);
    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&[1u8; 32]).unwrap();
    h.review().unwrap();
    assert_eq!(h.commit().unwrap_err(), 0x6982, "approved by default");

    h.card.set_auto_approve(true);
    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&[2u8; 32]).unwrap();
    h.review().unwrap();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
}

#[test]
fn the_display_opens_on_its_first_page_and_does_not_follow_the_host() {
    let mut h = Harness::new();
    h.open();
    // Enough fields for the host to read two pages, and for the display to
    // need more than one: eight tags, the most the default policy allows.
    let mut tags: Vec<serde_json::Value> = Vec::new();
    for i in 0..8 {
        tags.push(serde_json::json!(["e", &format!("{i:060x}")]));
    }
    let event = serde_json::to_vec(&serde_json::json!({
        "pubkey": h.nostr_pubkey.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "created_at": NOW_MS / 1000,
        "kind": 1,
        "tags": tags,
        "content": "Turning the pages is the user's to do."
    }))
    .unwrap();
    h.begin(0x17, 0x03, event.len()).unwrap();
    for chunk in event.chunks(255) {
        h.chunk(chunk).unwrap();
    }
    let first = h.review().unwrap();
    assert_eq!(first[0], 2, "the host reads two pages");
    assert_eq!(h.card.ui.page(), 0, "a review opens on its first page");

    // The user turns to the next page.
    let pages = trusted_display::layout(&h.card.ui).len();
    assert!(pages >= 2, "{pages} display pages");
    h.card.next_page(pages);
    assert_eq!(h.card.ui.page(), 1);

    // The host reads the first page again: the user stays where they are.
    h.send(&[0x80, 0x52, 0x00, 0x00]).unwrap();
    assert_eq!(h.card.ui.page(), 1);
    // Nor does the host's last page pull the user to the end.
    h.send(&[0x80, 0x52, 0x01, 0x00]).unwrap();
    assert_eq!(h.card.ui.page(), 1);

    // A new request opens on its first page again.
    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&[5u8; 32]).unwrap();
    h.review().unwrap();
    assert_eq!(h.card.ui.page(), 0);
}
