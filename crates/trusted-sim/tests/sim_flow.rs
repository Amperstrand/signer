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
fn the_card_surface_port_is_the_documented_default() {
    assert_eq!(CARD_PORT_DEFAULT, 7432);
    assert_eq!(trusted_sim::SIM_PIN, "123456");
}
