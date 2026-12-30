//! What the simulator adds to the card: the console that stands in for the
//! touch panel, the screenshots, and the audit file. The protocol itself is
//! tested with the card, in `trusted-card`.

use trusted_sim::{apdu, console_command, Sim, CARD_PORT_DEFAULT, PROFILE_AID};

struct Harness {
    sim: Sim,
    dir: std::path::PathBuf,
}

impl Harness {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("signer-sim-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fixtures = dir.join("fixtures");
        let audit = dir.join("audit.jsonl");
        let sim = Sim::new(fixtures.to_str().unwrap(), audit.to_str().unwrap()).unwrap();
        Self { sim, dir }
    }

    fn console(&mut self, cmd: &str) -> String {
        console_command(&mut self.sim, cmd)
    }

    fn open(&mut self) {
        let mut select = vec![0x00, 0xA4, 0x04, 0x00, 0x05];
        select.extend_from_slice(&PROFILE_AID);
        assert_eq!(apdu(&mut self.sim, &select).unwrap(), vec![0x90, 0x00]);
        let verify = [
            0x80u8, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF,
        ];
        assert_eq!(apdu(&mut self.sim, &verify).unwrap(), vec![0x90, 0x00]);
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_console_drives_the_local_actions_and_keeps_screens() {
    let mut h = Harness::new("console");
    let status = h.console(r#"{"cmd":"status"}"#);
    let v: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert_eq!(v["event"], "state");
    assert_eq!(v["data"]["screen"], "idle");

    // An unknown command and bad JSON are answered, not ignored.
    let v: serde_json::Value =
        serde_json::from_str(&h.console(r#"{"cmd":"no such thing"}"#)).unwrap();
    assert_eq!(v["event"], "error");
    assert!(h.console("not json").contains(r#""event":"error""#));
    // Nothing can be approved when nothing was asked for.
    assert!(h
        .console(r#"{"cmd":"approve"}"#)
        .starts_with(r#"{"event":"error""#));

    // A screenshot is a PNG of the display.
    let path = h.dir.join("idle.png");
    let shot = h.console(&format!(
        r#"{{"cmd":"screenshot","path":"{}"}}"#,
        path.display()
    ));
    assert!(shot.contains(r#""event":"screenshot""#), "{shot}");
    let png = std::fs::read(&path).unwrap();
    assert_eq!(&png[1..4], b"PNG", "not a PNG");

    // The console names the device's keys, which a host reads off the card.
    let keys: serde_json::Value = serde_json::from_str(&h.console(r#"{"cmd":"keys"}"#)).unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 2);
    let shown: serde_json::Value =
        serde_json::from_str(&h.console(r#"{"cmd":"nostr-pubkey"}"#)).unwrap();
    assert_eq!(
        shown["pubkey"].as_str().unwrap(),
        h.sim
            .nostr_pubkey()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}

#[test]
fn the_audit_file_holds_the_lines_of_the_card() {
    let mut h = Harness::new("auditfile");
    h.open();
    assert_eq!(
        apdu(
            &mut h.sim,
            &[0x80, 0x50, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x20]
        )
        .unwrap()[4..],
        [0x90, 0x00]
    );
    let mut chunk = vec![0x80, 0x51, 0x00, 0x00, 0x20];
    chunk.extend_from_slice(&[3u8; 32]);
    assert_eq!(apdu(&mut h.sim, &chunk).unwrap(), vec![0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &[0x80, 0x52, 0x00, 0x00]).unwrap()[0], 1);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x57, 0x00, 0x00]).unwrap(),
        vec![0x90, 0x00]
    );

    let text = std::fs::read_to_string(h.dir.join("audit.jsonl")).unwrap();
    assert!(text.ends_with('\n'));
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("every audit line is JSON"))
        .collect();
    let is = |op: &str| lines.iter().filter(|v| v["op"] == op).count();
    assert_eq!(is("auth"), 1, "{text}");
    assert_eq!(is("begin"), 1, "{text}");
    assert_eq!(is("approve"), 1, "{text}");
    assert_eq!(is("sign"), 1, "{text}");
    assert_eq!(is("complete"), 1, "{text}");
    assert!(
        lines.iter().all(|v| v["ts_provenance"] == "host-sim-wall"),
        "{text}"
    );
}

#[test]
fn the_audit_file_a_simulator_writes_verifies_and_a_forgery_is_found() {
    use trusted_core::audit::{verify_chain, ChainBreak, GENESIS_TAG};

    // A signature, then a request the device refuses: both leave records.
    let mut h = Harness::new("chain");
    h.open();
    let begin = [0x80u8, 0x50, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x20];
    let mut chunk = vec![0x80u8, 0x51, 0x00, 0x00, 0x20];
    chunk.extend_from_slice(&[3u8; 32]);
    assert_eq!(apdu(&mut h.sim, &begin).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &chunk).unwrap(), vec![0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &[0x80, 0x52, 0x00, 0x00]).unwrap()[0], 1);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x57, 0x00, 0x00]).unwrap(),
        vec![0x90, 0x00]
    );
    assert_eq!(apdu(&mut h.sim, &begin).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &chunk).unwrap(), vec![0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &[0x80, 0x52, 0x00, 0x00]).unwrap()[0], 1);
    assert_eq!(h.console(r#"{"cmd":"reject"}"#), r#"{"event":"rejected"}"#);

    // The file, as the simulator wrote it, is one chain: it verifies to
    // the head the device holds, which is not where a chain starts.
    let text = std::fs::read_to_string(h.dir.join("audit.jsonl")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let head = verify_chain(&lines).expect("the file the simulator wrote verifies");
    assert_ne!(head, GENESIS_TAG);
    assert_eq!(head, h.sim.terminal.audit_head());

    // The approval, read afterwards as a refusal: found at the line after
    // it. The check needs nothing from the device: it is made on the file.
    let at = lines
        .iter()
        .position(|line| line.contains(r#""op":"approve""#))
        .expect("an approval was recorded");
    let mut forged: Vec<String> = lines.iter().map(|line| (*line).to_string()).collect();
    forged[at] = forged[at].replace(r#""approved""#, r#""overruled""#);
    assert_ne!(forged[at], lines[at]);
    let forged = forged.iter().map(String::as_str).collect::<Vec<_>>();
    assert_eq!(verify_chain(&forged), Err(ChainBreak::Link(at + 1)));
}

#[test]
fn the_first_record_of_the_audit_file_says_how_the_key_was_made() {
    use trusted_core::audit::{verify_chain, GENESIS_TAG};

    // A device that has signed once and refused once.
    let mut h = Harness::new("keygen");
    h.open();
    let begin = [0x80u8, 0x50, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x20];
    let mut chunk = vec![0x80, 0x51, 0x00, 0x00, 0x20];
    chunk.extend_from_slice(&[3u8; 32]);
    assert_eq!(apdu(&mut h.sim, &begin).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &chunk).unwrap(), vec![0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &[0x80, 0x52, 0x00, 0x00]).unwrap()[0], 1);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    apdu(&mut h.sim, &[0x80, 0x57, 0x00, 0x00]).unwrap();

    let text = std::fs::read_to_string(h.dir.join("audit.jsonl")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    // The first record is the key's, and says the operating system's
    // generator, reset no times, with every word different from the last.
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["seq"], 1, "{text}");
    assert_eq!(first["op"], "keygen");
    assert_eq!(first["key_id"], 1);
    assert_eq!(first["rng_source"], "host-os");
    assert_eq!(first["rng_resets"], 0);
    assert_eq!(first["rng_test"], "passed");
    assert_eq!(first["prev_tag"], "0".repeat(64));
    // Nothing of the key is in it, and no record after it speaks of a generator.
    assert_eq!(first["content_fp"], serde_json::Value::Null);
    for line in &lines[1..] {
        assert!(
            line.contains(r#""rng_source":null,"rng_resets":null,"rng_test":null"#),
            "{line}"
        );
    }
    // The file is one chain from that record, to the head the device holds.
    let head = verify_chain(&lines).expect("the file the simulator wrote verifies");
    assert_ne!(head, GENESIS_TAG);
    assert_eq!(head, h.sim.terminal.audit_head());
    assert_eq!(
        verify_chain(&lines[1..]),
        Err(trusted_core::audit::ChainBreak::Link(0)),
        "without the key's record it is not a chain from its start"
    );
}

#[test]
fn a_generator_that_fails_the_checks_makes_no_key_and_writes_nothing() {
    use trusted_sim::FaultyGenerator;

    let dir = std::env::temp_dir().join(format!("signer-sim-faulty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let refused = |faulty: FaultyGenerator| {
        let fixtures = dir.join(format!("{faulty:?}/fixtures"));
        let audit = dir.join(format!("{faulty:?}/audit.jsonl"));
        let refused = Sim::with_generator(
            fixtures.to_str().unwrap(),
            audit.to_str().unwrap(),
            trusted_nostr::NostrPolicy::default(),
            false,
            Box::new(faulty),
        )
        .err()
        .expect("a faulty generator makes no simulator");
        // No key, so no root and no record: nothing was written.
        assert!(!fixtures.join("ca_root.pem").exists(), "{refused}");
        assert!(!audit.exists(), "{refused}");
        refused
    };
    assert_eq!(
        refused(FaultyGenerator::Repeating),
        "the random generator refused: a word repeated the one before it"
    );
    assert_eq!(
        refused(FaultyGenerator::Faulting),
        "the random generator refused: it reported a fault after being reset more times than allowed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_does_not_append_its_chain_to_a_log_that_already_holds_records() {
    let mut h = Harness::new("append");
    h.open();
    let log = h.dir.join("audit.jsonl");
    assert!(
        std::fs::metadata(&log).unwrap().len() > 0,
        "the first run wrote"
    );
    // A second device on the same path: refused, with the reason, and the
    // first device's log untouched.
    let before = std::fs::read(&log).unwrap();
    let fixtures = h.dir.join("fixtures");
    let again = Sim::new(fixtures.to_str().unwrap(), log.to_str().unwrap());
    let refused = again.err().expect("a log that holds records is refused");
    assert!(refused.contains("already holds records"), "{refused}");
    assert_eq!(std::fs::read(&log).unwrap(), before);
    // An empty file holds no record: a run takes it.
    let empty = h.dir.join("empty.jsonl");
    std::fs::write(&empty, "").unwrap();
    assert!(Sim::new(fixtures.to_str().unwrap(), empty.to_str().unwrap()).is_ok());
}

/// Every line the console cannot read is answered with an error, and the
/// console reads on.
#[test]
fn every_line_the_console_cannot_read_is_answered_and_it_reads_on() {
    let mut h = Harness::new("console-lines");
    let error = |h: &mut Harness, line: &str| {
        let reply = h.console(line);
        assert!(reply.contains(r#""event":"error""#), "{line:?}: {reply}");
    };
    // Nothing, text that is not JSON, a value of another kind.
    for line in [
        "",
        " ",
        "{",
        "{\"cmd\":",
        "{\"cmd\":\"status",
        "[",
        "[]",
        "null",
        "1",
        "\"status\"",
        "{}",
        "{\"cmd\":null}",
        "{\"cmd\":1}",
        "{\"cmd\":[\"status\"]}",
        "{\"cmd\":{}}",
        "{\"cmd\":\"\"}",
        "{\"cmd\":\"Status\"}",
        "{\"cmd\":\"status\",\"path\":",
    ] {
        error(&mut h, line);
    }
    // Every truncation of a command, at each byte.
    let status = r#"{"cmd":"status"}"#;
    for cut in 0..status.len() {
        error(&mut h, &status[..cut]);
    }
    // Nested without end, where a value goes and where nothing may: the
    // reader stops at its own depth limit.
    let open = "[".repeat(100_000);
    let close = "]".repeat(100_000);
    for line in [
        format!("{{\"cmd\":{open}{close}}}"),
        format!("{{\"cmd\":{open}"),
        format!("{{\"cmd\":\"status\",\"x\":{open}{close}}}"),
        open.clone(),
    ] {
        error(&mut h, &line);
    }
    // A command that is known, with an argument that cannot be used: a
    // screenshot to a directory that is not there, and to one that is a
    // directory already.
    let nowhere = format!(
        r#"{{"cmd":"screenshot","path":"{}/no/such/dir/screen.png"}}"#,
        h.dir.display()
    );
    error(&mut h, &nowhere);
    let a_directory = format!(r#"{{"cmd":"screenshot","path":"{}"}}"#, h.dir.display());
    error(&mut h, &a_directory);
    // The console reads on, and the card is where it was.
    let state: serde_json::Value = serde_json::from_str(&h.console(r#"{"cmd":"status"}"#)).unwrap();
    assert_eq!(state["event"], "state");
    assert_eq!(state["data"]["screen"], "idle");
}

#[test]
fn the_card_surface_port_is_the_documented_default() {
    assert_eq!(CARD_PORT_DEFAULT, 7432);
    assert_eq!(trusted_sim::SIM_PIN, "123456");
}

#[test]
fn the_console_lets_time_pass_and_an_idle_login_ends() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;

    fn said(h: &mut Harness, ms: u64) -> serde_json::Value {
        let reply = h.console(&format!(r#"{{"cmd":"advance-time","ms":{ms}}}"#));
        serde_json::from_str(&reply).unwrap_or_else(|e| panic!("{reply}: {e}"))
    }

    let mut h = Harness::new("idle");
    h.open();
    let began = h.sim.now_ms();

    // Time passes as the console says it does, and never back: the answer
    // says how far the clock stands and what the device is now.
    let half = said(&mut h, IDLE_TIMEOUT_MS / 2);
    assert_eq!(half["event"], "time");
    assert_eq!(half["advanced_ms"], IDLE_TIMEOUT_MS / 2);
    assert_eq!(half["pin"], true);
    assert_eq!(half["screen"], "idle");
    assert!(half["now_ms"].as_u64().unwrap() - began >= IDLE_TIMEOUT_MS / 2);

    // To the last moment of the idle bound the login holds, and a status
    // says so.
    assert_eq!(said(&mut h, IDLE_TIMEOUT_MS / 2)["pin"], true);
    let status = h.console(r#"{"cmd":"status"}"#);
    assert!(status.contains(r#""pin":true"#), "{status}");

    // One tick past it: the login is over, though the host asked nothing.
    let past = said(&mut h, 1);
    assert_eq!(past["pin"], false);
    assert_eq!(past["screen"], "failed");
    let status = h.console(r#"{"cmd":"status"}"#);
    assert!(status.contains(r#""pin":false"#), "{status}");

    // The host's next request is refused, until the PIN is given again.
    let mut begin = vec![0x80u8, 0x50, 0x02, 0x02, 0x04];
    begin.extend_from_slice(&32u32.to_be_bytes());
    assert_eq!(apdu(&mut h.sim, &begin).unwrap_err(), 0x6982);
    let verify = [
        0x80u8, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF,
    ];
    assert_eq!(apdu(&mut h.sim, &verify).unwrap(), vec![0x90, 0x00]);
    assert_eq!(apdu(&mut h.sim, &begin).unwrap()[4..], [0x90, 0x00]);

    // The log holds one record of why, and no signature.
    let text = std::fs::read_to_string(h.dir.join("audit.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("every audit line is JSON"))
        .collect();
    let idle: Vec<_> = lines.iter().filter(|v| v["decision"] == "idle").collect();
    assert_eq!(idle.len(), 1, "{text}");
    assert_eq!(idle[0]["op"], "expire");
    assert!(lines.iter().all(|v| v["op"] != "sign"), "{text}");
    assert!(
        lines.iter().all(|v| v["ts_provenance"] == "host-sim-wall"),
        "{text}"
    );

    // Time is asked for in whole milliseconds; anything else moves nothing.
    let before = h.sim.now_ms();
    assert!(h
        .console(r#"{"cmd":"advance-time"}"#)
        .contains(r#""event":"error""#));
    assert!(h
        .console(r#"{"cmd":"advance-time","ms":-1}"#)
        .contains(r#""event":"error""#));
    assert!(h
        .console(r#"{"cmd":"advance-time","ms":"1"}"#)
        .contains(r#""event":"error""#));
    assert!(h.sim.now_ms() - before < 1_000, "nothing was let pass");
}
