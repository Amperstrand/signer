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
fn a_certificate_whose_serial_number_the_generator_refused_is_not_issued() {
    // A generator that refused: nothing is drawn from it again.
    struct Refusing;
    impl trusted_core::app::SerialSource for Refusing {
        fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
            Err(trusted_core::rng::Refusal::RepeatedWord)
        }
    }
    let mut h = Harness::with_serial(Box::new(Refusing));
    h.open();
    assert_eq!(h.begin(0x01, 0x01, CSR.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in CSR.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    // The request is well formed and within policy, and the device cannot
    // act on it: its own refusal, on the wire, on the display and in the log.
    assert_eq!(h.review().unwrap_err(), 0x6985);
    assert!(matches!(
        &h.card.ui,
        Screen::Failed { code, .. } if code == "generator-refused"
    ));
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    let last = h.log.lines().pop().unwrap();
    assert!(last.contains(r#""op":"fail""#), "{last}");
    assert!(last.contains(r#""decision":"reject:generator""#), "{last}");
    // A digest needs no serial number: the device still signs one.
    h.card.reset();
    let (raw, digest) = digest_flow(&mut h);
    assert!(h.card.terminal.backend().verify(1, &digest, &raw).unwrap());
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

/// An APDU that is taken whole, whatever its Lc says: `TT_STATUS` answers
/// the idle state whatever data it carries, and needs nothing selected.
fn status_request(lc: u8, len: usize) -> Vec<u8> {
    let mut request = vec![0x80, 0x5A, 0x00, 0x00];
    if len >= 5 {
        request.push(lc);
    }
    request.resize(len, 0x00);
    request
}

#[test]
fn an_apdu_is_read_only_within_the_bytes_its_lc_names() {
    let mut h = Harness::new();
    // Less than a header.
    for len in 0..4 {
        assert_eq!(h.send(&vec![0x80; len]).unwrap_err(), 0x6E00, "{len} bytes");
    }
    // A header alone, with every Lc and every length round it: taken only
    // when the bytes after the header are exactly the data Lc names, with
    // or without one byte of Le after it; any other length is 6700.
    let idle = vec![0x00, 0x90, 0x00];
    for lc in 0u8..=255 {
        let data = 5 + lc as usize;
        for len in 4..=data + 3 {
            let answer = h.send(&status_request(lc, len));
            if len == 4 || len == data || len == data + 1 {
                assert_eq!(answer, Ok(idle.clone()), "Lc {lc}, {len} bytes");
            } else {
                assert_eq!(answer, Err(0x6700), "Lc {lc}, {len} bytes");
            }
        }
    }
    // Still answering.
    assert_eq!(h.send(&[0x80, 0x5A, 0x00, 0x00]).unwrap(), idle);
}

#[test]
fn every_offset_and_length_of_a_result_is_answered_within_it() {
    let mut h = Harness::new();
    let (raw, _) = digest_flow(&mut h);
    let len = raw.len();
    for off in (0..=len + 2).chain([0xFFFF, 0xFF00]) {
        let (p1, p2) = ((off >> 8) as u8, (off & 0xFF) as u8);
        // No Le: the whole of what is left. Lc of no data, alone and with
        // each length of answer.
        let mut requests = vec![vec![0x80, 0x59, p1, p2], vec![0x80, 0x59, p1, p2, 0x00]];
        for le in [0x00u8, 0x01, 0x20, 0xFF] {
            requests.push(vec![0x80, 0x59, p1, p2, 0x00, le]);
        }
        for request in requests {
            let take = match request.last() {
                Some(&le) if request.len() == 6 && le != 0 => le as usize,
                _ => 256,
            };
            let answer = h.send(&request);
            if off >= len {
                assert_eq!(answer.unwrap_err(), 0x6A86, "{request:02x?}");
            } else {
                let end = (off + take).min(len);
                let mut expected = raw[off..end].to_vec();
                expected.extend_from_slice(&[0x90, 0x00]);
                assert_eq!(answer.unwrap(), expected, "{request:02x?}");
            }
        }
    }
    // The result is still whole after all that reading.
    assert_eq!(h.fetch_result().unwrap(), raw);
}

#[test]
fn every_page_of_a_review_is_answered_within_its_pages() {
    let mut h = Harness::new();
    h.open();
    let digest = [9u8; 32];
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&digest).unwrap();
    // A digest review is one page. The first read reviews it; any page
    // number, with any P2, is either that page or 6A86.
    let mut pages_read = 0;
    for p2 in [0x00u8, 0x7F, 0xFF] {
        for page in 0u8..=255 {
            let answer = h.send(&[0x80, 0x52, page, p2]);
            if page == 0 {
                assert_eq!(answer.unwrap()[0], 1, "p2 {p2}");
                pages_read += 1;
            } else {
                assert_eq!(answer.unwrap_err(), 0x6A86, "page {page}, p2 {p2}");
            }
        }
    }
    assert_eq!(pages_read, 3);
    // A request declared of every size round the bound, and of no bytes at
    // all, is begun or refused by name, never by a length read past its end.
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    for total in [0usize, 1, trusted_core::authz::MAX_CONTENT] {
        assert_eq!(
            h.begin(0x02, 0x02, total).unwrap()[4..],
            [0x90, 0x00],
            "total {total}"
        );
    }
    for total in [trusted_core::authz::MAX_CONTENT + 1, u32::MAX as usize] {
        assert_eq!(
            h.begin(0x02, 0x02, total).unwrap_err(),
            0x6A80,
            "total {total}"
        );
    }
    // A request declared with fewer or more than four bytes of length.
    for n in [0usize, 1, 2, 3, 5, 8, 255] {
        let mut request = vec![0x80, 0x50, 0x02, 0x02, n as u8];
        request.resize(5 + n, 0x00);
        assert_eq!(h.send(&request).unwrap_err(), 0x6A80, "{n} bytes of length");
    }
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

#[test]
fn a_session_left_open_past_its_bound_ends_before_the_card_answers() {
    let mut h = Harness::new();
    let (raw, _) = digest_flow(&mut h);
    assert_eq!(raw.len(), 64);

    // To the last moment of the session's bound, the result is still there.
    h.time_passes(trusted_core::authz::SESSION_TIMEOUT_MS);
    assert_eq!(h.result_len().unwrap()[1..], [0, 0, 0, 64, 0x90, 0x00]);

    // Beyond it: the next APDU finds the session ended and the PIN gone, as
    // a tick of the firmware leaves it, whether or not anything ticked. One
    // record says why, and nothing was signed by the end of it.
    h.time_passes(1);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert!(matches!(
        &h.card.ui,
        Screen::Failed { code, .. } if code == "timeout"
    ));
    assert!(!h.card.pin_verified);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
    let last = h.log.lines().pop().unwrap();
    assert!(last.contains(r#""op":"expire""#), "{last}");
    assert!(last.contains(r#""decision":"timeout""#), "{last}");
    assert_eq!(
        h.log
            .lines()
            .iter()
            .filter(|l| l.contains(r#""op":"sign""#))
            .count(),
        1
    );

    // The PIN given again opens a new login, and nothing of the old session
    // is left to fetch.
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn a_login_left_idle_past_the_bound_ends_and_the_pin_is_needed_again() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;
    let mut h = Harness::new();

    // To the last moment of the bound the login holds.
    h.open();
    h.time_passes(IDLE_TIMEOUT_MS);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    h.card.reset();

    // Beyond it, with nothing heard from the host and nothing ticked: the
    // next request finds the login over, and is refused as before any PIN.
    h.open();
    h.time_passes(IDLE_TIMEOUT_MS + 1);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
    assert!(!h.card.pin_verified);
    assert!(matches!(
        &h.card.ui,
        Screen::Failed { code, detail, .. } if code == "idle-timeout" && !detail.is_empty()
    ));
    // The applet stays selected: the PIN alone opens a new login.
    assert!(h.card.card_selected);
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);

    // One typed record says why, with nothing of a session in it, and
    // nothing was signed.
    let lines = h.log.lines();
    let idle: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains(r#""decision":"idle""#))
        .collect();
    assert_eq!(idle.len(), 1, "{lines:?}");
    assert!(idle[0].contains(r#""op":"expire""#), "{}", idle[0]);
    assert!(idle[0].contains(r#""session":null,"op_id":null,"content_fp":null"#));
    assert!(
        lines.iter().all(|line| !line.contains(r#""op":"sign""#)),
        "{lines:?}"
    );
}

#[test]
fn anything_the_host_sends_keeps_a_login_open_to_the_bound() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;
    let half = IDLE_TIMEOUT_MS / 2;

    // A status request halfway through the bound counts again from there.
    let mut h = Harness::new();
    h.open();
    h.time_passes(half);
    assert_eq!(
        h.send(&[0x80, 0x5A, 0x00, 0x00]).unwrap(),
        vec![0x00, 0x90, 0x00]
    );
    h.time_passes(half);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    // So does a public key, which needs no PIN and changes nothing else.
    h.card.reset();
    h.open();
    h.time_passes(half);
    assert_eq!(h.send(&[0x80, 0x5B, 0x01, 0x00]).unwrap().len(), 65 + 3);
    h.time_passes(half);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    // And so do bytes that are not an APDU at all: the host is there.
    h.card.reset();
    h.open();
    h.time_passes(half);
    assert_eq!(h.send(&[0x01]).unwrap_err(), 0x6E00);
    assert_eq!(h.send(&[0x80, 0x5D, 0x00, 0x00]).unwrap_err(), 0x6D00);
    h.time_passes(half);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    // But a tick of the device alone is not the host: past the bound from
    // the last byte the host sent, and with no session open, the login is
    // over.
    h.card.reset();
    h.open();
    h.time_passes(IDLE_TIMEOUT_MS);
    assert!(!h.card.check_idle());
    h.time_passes(1);
    assert!(h.card.check_idle());
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
}

#[test]
fn a_tick_of_the_device_ends_an_idle_login_before_the_host_asks() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;
    let mut h = Harness::new();
    h.open();
    h.time_passes(IDLE_TIMEOUT_MS);
    assert!(!h.card.check_idle(), "to the last moment of the bound");
    h.time_passes(1);
    assert!(h.card.check_idle());
    assert!(!h.card.pin_verified);
    assert!(matches!(
        &h.card.ui,
        Screen::Failed { code, .. } if code == "idle-timeout"
    ));
    // Once: the display and the log say it once, whatever ticks follow.
    assert!(!h.card.check_idle());
    let lines = h.log.lines();
    assert_eq!(
        lines.len(),
        2,
        "the PIN's record and the bound's: {lines:?}"
    );
    assert!(lines[1].contains(r#""op":"expire""#));
    assert!(lines[1].contains(r#""decision":"idle""#));
    // The host's next request is refused, until the PIN is given again.
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
}

#[test]
fn a_review_waiting_is_its_session_s_to_end_not_the_idle_bound_s() {
    use trusted_core::authz::{IDLE_TIMEOUT_MS, SESSION_TIMEOUT_MS};
    let half = IDLE_TIMEOUT_MS / 2;
    let mut h = Harness::new();
    h.open();
    // The login is half way through its bound when the host asks.
    h.time_passes(half);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(h.chunk(&[9u8; 32]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1);
    let before = h.log.lines().len();

    // The login is as old as its bound, but the session on it is not: the
    // idle check leaves the review alone, and it is approved and signed
    // under the session's own bound.
    h.time_passes(half);
    assert!(!h.card.check_idle());
    assert!(h.card.ui.is_review());
    assert_eq!(h.log.lines().len(), before, "nothing was written");
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.fetch_result().unwrap().len(), 64);

    // Past the session's bound, with the review still waiting: the idle
    // check still does nothing; the session's bound ends it, without a
    // signature and with nothing left to approve or fetch.
    h.card.reset();
    h.open();
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(h.chunk(&[9u8; 32]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1);
    h.time_passes(SESSION_TIMEOUT_MS + 1);
    assert!(!h.card.check_idle());
    assert!(h.card.ui.is_review(), "the idle check touched the review");
    assert!(h.card.check_timeout());
    assert!(h.card.approve().is_err());
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert!(!h.card.check_idle(), "the login went with the session");
    let lines = h.log.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains(r#""op":"sign""#))
            .count(),
        1,
        "only the first review was signed: {lines:?}"
    );
}
