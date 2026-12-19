//! Minimal structured audit interface (task §11).
//!
//! Records: operation id, application, key id, content fingerprint, policy
//! decision, approval outcome, signing outcome, timestamp + provenance, and a
//! monotonic sequence number. Never records keys, PINs or request content —
//! the schema has no free-text field fed from request bytes.
//!
//! The in-simulator sink is a plain JSON file: it is NOT tamper-resistant and
//! must not be claimed as such. The physical follow-up (hash-chained records
//! in the reserved flash sector) is described in docs/threat-model.md §7.
//!
//! [`AuditEvent::to_json_line`] writes a record as JSON. The simulator's audit
//! file and the firmware's console use it, so both carry the same line.

/// Audit operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Begin,
    Review,
    Approve,
    Reject,
    Cancel,
    Sign,
    Complete,
    Fail,
    Expire,
    Cleanup,
    Auth,
}

impl OpKind {
    pub fn name(&self) -> &'static str {
        match self {
            OpKind::Begin => "begin",
            OpKind::Review => "review",
            OpKind::Approve => "approve",
            OpKind::Reject => "reject",
            OpKind::Cancel => "cancel",
            OpKind::Sign => "sign",
            OpKind::Complete => "complete",
            OpKind::Fail => "fail",
            OpKind::Expire => "expire",
            OpKind::Cleanup => "cleanup",
            OpKind::Auth => "auth",
        }
    }
}

/// One structured audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Monotonic sequence number (session-scoped counter, this prototype).
    pub seq: u64,
    pub op: OpKind,
    pub app: Option<crate::content::AppId>,
    pub key_id: Option<u8>,
    pub session: Option<u32>,
    /// Operation identifier for correlation.
    pub op_id: Option<u64>,
    /// SHA-256 content fingerprint (never the content itself).
    pub content_fp: Option<[u8; 32]>,
    /// Policy decision / short machine reason ('static so it cannot smuggle
    /// untrusted bytes into the log).
    pub decision: Option<&'static str>,
    /// Signing outcome ("ok" / "failed" / None).
    pub signing: Option<&'static str>,
    /// Trusted-clock timestamp.
    pub ts_ms: u64,
    /// Provenance of the timestamp.
    pub ts_provenance: &'static str,
}

impl AuditEvent {
    /// The record as one line of JSON, without the line break.
    ///
    /// Every field is written, in a fixed order. A field that does not apply
    /// is `null`, never an empty string or a word standing for "none", so a
    /// reader parses every line of a log the same way. Nothing in a line comes
    /// from a request: the text fields are the `'static` strings the terminal
    /// and its applications were compiled with.
    pub fn to_json_line(&self) -> alloc::string::String {
        let mut line = Line(alloc::string::String::with_capacity(192));
        line.0.push('{');
        line.number("seq", Some(self.seq));
        line.text("op", Some(self.op.name()));
        line.text("app", self.app.map(|app| app.name()));
        line.number("key_id", self.key_id.map(u64::from));
        line.number("session", self.session.map(u64::from));
        line.number("op_id", self.op_id);
        // The first eight bytes of the fingerprint, in hexadecimal.
        line.text(
            "content_fp",
            self.content_fp
                .map(|fp| {
                    let mut text = alloc::string::String::with_capacity(16);
                    use core::fmt::Write as _;
                    for byte in &fp[..8] {
                        let _ = write!(text, "{byte:02x}");
                    }
                    text
                })
                .as_deref(),
        );
        line.text("decision", self.decision);
        line.text("signing", self.signing);
        line.number("ts_ms", Some(self.ts_ms));
        line.text("ts_provenance", Some(self.ts_provenance));
        line.0.push('}');
        line.0
    }
}

/// One JSON object being written, field by field.
struct Line(alloc::string::String);

impl Line {
    fn start_field(&mut self, name: &str) {
        if !self.0.ends_with('{') {
            self.0.push(',');
        }
        self.0.push('"');
        self.0.push_str(name);
        self.0.push_str("\":");
    }

    fn text(&mut self, name: &str, value: Option<&str>) {
        self.start_field(name);
        match value {
            Some(value) => write_json_string(&mut self.0, value),
            None => self.0.push_str("null"),
        }
    }

    fn number(&mut self, name: &str, value: Option<u64>) {
        self.start_field(name);
        match value {
            Some(value) => {
                use core::fmt::Write as _;
                // Writing to a `String` cannot fail.
                let _ = write!(self.0, "{value}");
            }
            None => self.0.push_str("null"),
        }
    }
}

/// Write `text` as a JSON string. The terminal's strings are plain ASCII
/// today; this keeps the line valid JSON if one ever is not.
fn write_json_string(out: &mut alloc::string::String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Sink contract; the simulator writes JSON lines, tests collect in memory.
pub trait AuditSink {
    fn record(&mut self, event: &AuditEvent);
}

/// Bounded in-memory ring (no_std use; e.g. the firmware log ring).
pub struct RingAudit {
    events: alloc::vec::Vec<AuditEvent>,
    capacity: usize,
}

impl RingAudit {
    pub fn new(capacity: usize) -> Self {
        RingAudit {
            events: alloc::vec::Vec::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }
}

impl AuditSink for RingAudit {
    fn record(&mut self, event: &AuditEvent) {
        if self.events.len() >= self.capacity {
            self.events.remove(0);
        }
        self.events.push(event.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::AppId;

    const OPS: [OpKind; 11] = [
        OpKind::Begin,
        OpKind::Review,
        OpKind::Approve,
        OpKind::Reject,
        OpKind::Cancel,
        OpKind::Sign,
        OpKind::Complete,
        OpKind::Fail,
        OpKind::Expire,
        OpKind::Cleanup,
        OpKind::Auth,
    ];

    /// A record of `op` with every optional field empty, or all of them set.
    fn event(op: OpKind, full: bool) -> AuditEvent {
        AuditEvent {
            seq: if full { 7 } else { 0 },
            op,
            app: full.then_some(AppId::CaIssuance),
            key_id: full.then_some(1),
            session: full.then_some(3),
            op_id: full.then_some(9),
            content_fp: full.then_some([0xAB; 32]),
            decision: full.then_some("accepted"),
            signing: full.then_some("ok"),
            ts_ms: if full { 1_700_000_000_000 } else { 0 },
            ts_provenance: "test-clock",
        }
    }

    #[test]
    fn every_record_parses_as_json() {
        for op in OPS {
            for full in [false, true] {
                let event = event(op, full);
                let line = event.to_json_line();
                let value: serde_json::Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("{line:?} does not parse: {e}"));
                // The record as a reader sees it: a field that does not apply
                // is null, not an empty string or a word standing for "none".
                let expected = serde_json::json!({
                    "seq": event.seq,
                    "op": op.name(),
                    "app": event.app.map(|app| app.name()),
                    "key_id": event.key_id,
                    "session": event.session,
                    "op_id": event.op_id,
                    "content_fp": full.then_some("abababababababab"),
                    "decision": event.decision,
                    "signing": event.signing,
                    "ts_ms": event.ts_ms,
                    "ts_provenance": "test-clock",
                });
                assert_eq!(value, expected, "{line}");
                assert_eq!(
                    value.as_object().unwrap().len(),
                    11,
                    "the field set is fixed"
                );
            }
        }
    }

    #[test]
    fn the_field_order_is_fixed() {
        let line = event(OpKind::Sign, true).to_json_line();
        assert!(line.starts_with(
            "{\"seq\":7,\"op\":\"sign\",\"app\":\"X.509 certificate issuance (PKCS#10)\",\"key_id\":1,"
        ));
        assert!(line.ends_with(
            "\"decision\":\"accepted\",\"signing\":\"ok\",\"ts_ms\":1700000000000,\"ts_provenance\":\"test-clock\"}"
        ));
    }

    #[test]
    fn text_that_would_break_the_line_is_escaped() {
        let text = "a \"quoted\" word, a back\\slash, a\nline and a\ttab";
        let line = AuditEvent {
            seq: 1,
            op: OpKind::Fail,
            app: Some(AppId::Unknown(0xFE)),
            key_id: None,
            session: None,
            op_id: None,
            content_fp: None,
            decision: Some(text),
            signing: None,
            ts_ms: 0,
            ts_provenance: "p\u{7f}",
        }
        .to_json_line();
        let value: serde_json::Value = serde_json::from_str(&line).expect("one JSON line");
        assert_eq!(value["decision"], text);
        assert_eq!(value["app"], "unknown application");
        assert_eq!(value["ts_provenance"], "p\u{7f}");
    }
}
