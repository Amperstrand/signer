//! Minimal structured audit interface (task §11).
//!
//! Records: operation id, application, key id, content fingerprint, policy
//! decision, approval outcome, signing outcome, timestamp + provenance, a
//! monotonic sequence number, and the tag of the record before it. Never
//! records keys, PINs or request content: the schema has no free-text
//! field fed from request bytes.
//!
//! One kind of record says how a key was made: a [`OpKind::KeyGen`] record
//! carries, in its three generator fields, which generator the key came
//! from, how many times that generator had been reset, and that every word
//! differed from the one before it ([`crate::rng::GeneratorReport`]). On
//! every other record the three are `null`. Nothing of the key is in it.
//!
//! The records form a hash chain. Each carries [`AuditEvent::prev_tag`],
//! and the tag of a record is [`chain_tag`] over the tag before it and the
//! record's own line. A record changed, removed or reordered among those
//! kept is found by [`verify_chain`], offline, without the device.
//!
//! What the chain is not: a signature, or a store. Nothing holds the head
//! of the chain anywhere but the log, so a log cut short at its end, or
//! one rewritten whole, verifies; and a record is authenticated by nobody.
//! The simulator's sink is a plain file, and the firmware's queue is read
//! off its console and then gone. What remains of the hardening backlog in
//! docs/threat-model.md §6 is what would make the chain answerable: a
//! record ring in a reserved flash sector, and an anchor for the head.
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
    /// A key was made, and the record says from which generator. The first
    /// record a device writes, before it answers anything.
    KeyGen,
}

/// Every kind of record the device writes.
pub const OP_KINDS: [OpKind; 12] = [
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
    OpKind::KeyGen,
];

impl OpKind {
    pub const fn name(&self) -> &'static str {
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
            OpKind::KeyGen => "keygen",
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
    /// The generator a key was made from, how often it had been reset, and
    /// that every word differed from the one before it: on a
    /// [`OpKind::KeyGen`] record, and `None` on every other. Nothing of
    /// the key is in it.
    pub generator: Option<crate::rng::GeneratorReport>,
    /// The tag of the record before this one in the chain, thirty-two
    /// bytes in hexadecimal; [`GENESIS_TAG`] for the first record a
    /// terminal writes. The record's own tag is not in it: it is
    /// [`chain_tag`] over this and the whole line, and the next record
    /// carries it.
    pub prev_tag: [u8; 32],
}

impl AuditEvent {
    /// The record as one line of JSON, without the line break.
    ///
    /// Every field is written, in a fixed order. A field that does not apply
    /// is `null`, never an empty string or a word standing for "none", so a
    /// reader parses every line of a log the same way. Nothing in a line comes
    /// from a request: the text fields are the `'static` strings the terminal
    /// and its applications were compiled with.
    ///
    /// The three generator fields are `rng_source`, `rng_resets` and
    /// `rng_test`, in that order, and the test is `passed` wherever they are
    /// set: a key is made only when every word differed from the one before
    /// it, and a generator that failed is refused before there is a device
    /// to write a record.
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
        line.text("rng_source", self.generator.map(|g| g.source));
        line.number("rng_resets", self.generator.map(|g| u64::from(g.resets)));
        line.text("rng_test", self.generator.map(|_| "passed"));
        line.tag("prev_tag", &self.prev_tag);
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

    /// A field of thirty-two bytes in hexadecimal, between quotes.
    fn tag(&mut self, name: &str, value: &[u8; 32]) {
        self.start_field(name);
        self.0.push('"');
        use core::fmt::Write as _;
        // Writing to a `String` cannot fail.
        for byte in value {
            let _ = write!(self.0, "{byte:02x}");
        }
        self.0.push('"');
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

/// The tag before the first record of a chain: thirty-two zero bytes.
pub const GENESIS_TAG: [u8; 32] = [0; 32];

/// The tag of a record: the SHA-256 of the tag before it and of the
/// record's line, exactly as [`AuditEvent::to_json_line`] writes it.
pub fn chain_tag(prev_tag: &[u8; 32], record_line: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(prev_tag);
    hash.update(record_line.as_bytes());
    hash.finalize().into()
}

/// The fields of a record, in the order [`AuditEvent::to_json_line`]
/// writes them, each with its colon.
const FIELDS: [&str; 15] = [
    "\"seq\":",
    "\"op\":",
    "\"app\":",
    "\"key_id\":",
    "\"session\":",
    "\"op_id\":",
    "\"content_fp\":",
    "\"decision\":",
    "\"signing\":",
    "\"ts_ms\":",
    "\"ts_provenance\":",
    "\"rng_source\":",
    "\"rng_resets\":",
    "\"rng_test\":",
    "\"prev_tag\":",
];

/// Whether `bytes[at..]` begins with `text`: if so, where `text` ends.
fn literal(bytes: &[u8], at: usize, text: &[u8]) -> Option<usize> {
    bytes
        .get(at..at + text.len())
        .filter(|found| *found == text)
        .map(|_| at + text.len())
}

/// A number as the device writes one: digits, at least one. Where it ends.
fn number(bytes: &[u8], at: usize) -> Option<usize> {
    let digits = bytes
        .get(at..)?
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    (digits > 0).then_some(at + digits)
}

/// A string as the device writes one, from its opening quote: where the
/// quote that closes it is, past the escapes.
fn string_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at + 1;
    loop {
        match bytes.get(i)? {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
}

/// A value as the device writes one: `null`, a number, or a string. Where
/// it ends.
fn value(bytes: &[u8], at: usize) -> Option<usize> {
    match bytes.get(at)? {
        b'n' => literal(bytes, at, b"null"),
        b'0'..=b'9' => number(bytes, at),
        b'"' => string_end(bytes, at).map(|end| end + 1),
        _ => None,
    }
}

/// A tag as the device writes one, from its opening quote: thirty-two bytes
/// in hexadecimal between quotes. Returns it, and where it ends.
fn tag(bytes: &[u8], at: usize) -> Option<([u8; 32], usize)> {
    const DIGITS: usize = 64;
    let digits = bytes.get(at + 1..at + 1 + DIGITS)?;
    if bytes.get(at) != Some(&b'"') || bytes.get(at + 1 + DIGITS) != Some(&b'"') {
        return None;
    }
    let mut tag = [0u8; 32];
    for (i, byte) in tag.iter_mut().enumerate() {
        let high = (digits[i * 2] as char).to_digit(16)?;
        let low = (digits[i * 2 + 1] as char).to_digit(16)?;
        *byte = (high << 4 | low) as u8;
    }
    Some((tag, at + DIGITS + 2))
}

/// Read a line as a record, and return the tag it says comes before it.
///
/// The terminal has no JSON parser, and a log is checked without one: the
/// line is read strictly, from its bytes, as exactly what
/// [`AuditEvent::to_json_line`] writes. An object of the fifteen fields, in
/// their order. Each with a value that is a number, a string or `null`.
/// `seq` a number, and `op` one of the names the device writes. Last, the
/// tag: thirty-two bytes in hexadecimal. Nothing after the closing brace.
/// A value cannot counterfeit a field: inside a string a quote is written
/// `\"`, so a field's name, between unescaped quotes, is a key wherever it
/// appears.
///
/// Anything else is not a record: a line that ends as one and begins as
/// something else, one with a field missing or out of order, or with a
/// value of another kind. In particular a single line that carries a
/// well-formed zero tag is not, on the strength of that, a one-record log.
fn record_tag_of(line: &str) -> Option<[u8; 32]> {
    let bytes = line.as_bytes();
    let mut at = literal(bytes, 0, b"{")?;
    let (last, before) = FIELDS.split_last()?;
    for field in before {
        at = literal(bytes, at, field.as_bytes())?;
        at = match *field {
            "\"seq\":" => number(bytes, at)?,
            "\"op\":" => {
                let end = string_end(bytes, at)?;
                let name = bytes.get(at + 1..end)?;
                if !OP_KINDS.iter().any(|op| name == op.name().as_bytes()) {
                    return None;
                }
                end + 1
            }
            _ => value(bytes, at)?,
        };
        at = literal(bytes, at, b",")?;
    }
    at = literal(bytes, at, last.as_bytes())?;
    let (tag, at) = tag(bytes, at)?;
    literal(bytes, at, b"}").filter(|end| *end == bytes.len())?;
    Some(tag)
}

/// Why an audit log does not verify, and the line, counted from zero, where
/// it stops verifying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainBreak {
    /// The line is not a record as the device writes one: no `prev_tag`
    /// field, or two, or not the last field, or not sixty-four
    /// hexadecimal digits.
    NotARecord(usize),
    /// The line's `prev_tag` is not the tag of the line before it, or, for
    /// the first line, not zero. A record changed, removed or reordered is
    /// found at the line after it.
    Link(usize),
}

/// Check a log: every line a record whose `prev_tag` is the tag of the
/// line before it, the first line's being zero. Returns the head tag, that
/// of the last line, for an auditor to keep and to hold a later export to.
///
/// The lines are the records as the device wrote them, without their line
/// breaks; one written differently does not verify, as its tag was taken
/// over other bytes. An empty log verifies to [`GENESIS_TAG`].
///
/// This finds a record changed, removed or reordered among the lines it is
/// given. It does not find lines missing from the end, nor a log rewritten
/// from its first line: for those, compare the head tag with one kept
/// when the log was taken.
pub fn verify_chain(lines: &[&str]) -> Result<[u8; 32], ChainBreak> {
    verify_chain_from(&GENESIS_TAG, lines)
}

/// [`verify_chain`] for a log that continues one checked before: the
/// first line must say `head`, the head tag that check returned. What is
/// between the two is not seen: records dropped from the end of the first
/// log, or from the start of this one, leave the two still joining.
pub fn verify_chain_from(head: &[u8; 32], lines: &[&str]) -> Result<[u8; 32], ChainBreak> {
    let mut tag = *head;
    for (i, line) in lines.iter().enumerate() {
        let prev_tag = record_tag_of(line).ok_or(ChainBreak::NotARecord(i))?;
        if prev_tag != tag {
            return Err(ChainBreak::Link(i));
        }
        tag = chain_tag(&tag, line);
    }
    Ok(tag)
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
    use alloc::format;
    use alloc::string::String;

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
            generator: full.then_some(crate::rng::GeneratorReport {
                source: "test-words",
                resets: 2,
            }),
            prev_tag: if full { [0xCD; 32] } else { GENESIS_TAG },
        }
    }

    #[test]
    fn every_record_parses_as_json() {
        for op in OP_KINDS {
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
                    "rng_source": event.generator.map(|g| g.source),
                    "rng_resets": event.generator.map(|g| g.resets),
                    "rng_test": event.generator.map(|_| "passed"),
                    "prev_tag": hex(&event.prev_tag),
                });
                assert_eq!(value, expected, "{line}");
                assert_eq!(
                    value.as_object().unwrap().len(),
                    15,
                    "the field set is fixed"
                );
            }
        }
    }

    #[test]
    fn the_field_order_is_fixed_and_the_tag_is_last() {
        let line = event(OpKind::Sign, true).to_json_line();
        assert!(line.starts_with(
            "{\"seq\":7,\"op\":\"sign\",\"app\":\"X.509 certificate issuance (PKCS#10)\",\"key_id\":1,"
        ));
        assert!(line.ends_with(&format!(
            "\"decision\":\"accepted\",\"signing\":\"ok\",\"ts_ms\":1700000000000,\
             \"ts_provenance\":\"test-clock\",\"rng_source\":\"test-words\",\"rng_resets\":2,\
             \"rng_test\":\"passed\",\"prev_tag\":\"{}\"}}",
            "cd".repeat(32)
        )));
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
            generator: None,
            prev_tag: GENESIS_TAG,
        }
        .to_json_line();
        let value: serde_json::Value = serde_json::from_str(&line).expect("one JSON line");
        assert_eq!(value["decision"], text);
        assert_eq!(value["app"], "unknown application");
        assert_eq!(value["ts_provenance"], "p\u{7f}");
    }

    /// A tag as the line writes it.
    fn hex(tag: &[u8; 32]) -> String {
        tag.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use crate::content::AppId;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    fn record(seq: u64, prev_tag: [u8; 32], decision: &'static str) -> AuditEvent {
        AuditEvent {
            seq,
            op: OpKind::Sign,
            app: None,
            key_id: None,
            session: None,
            op_id: None,
            content_fp: None,
            decision: Some(decision),
            signing: Some("ok"),
            ts_ms: 1,
            ts_provenance: "test-clock",
            generator: None,
            prev_tag,
        }
    }

    fn hex32(tag: &[u8; 32]) -> String {
        tag.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// A chain of `n` records, each saying the tag of the one before it:
    /// its lines, and its head tag.
    fn chain(n: usize) -> (Vec<String>, [u8; 32]) {
        let mut tag = GENESIS_TAG;
        let mut lines = Vec::new();
        for seq in 0..n {
            let line = record(seq as u64, tag, "approved").to_json_line();
            tag = chain_tag(&tag, &line);
            lines.push(line);
        }
        (lines, tag)
    }

    fn as_strs(lines: &[String]) -> Vec<&str> {
        lines.iter().map(String::as_str).collect()
    }

    #[test]
    fn a_chain_verifies_to_its_head_tag() {
        let (lines, head) = chain(5);
        assert_eq!(verify_chain(&as_strs(&lines)), Ok(head));
        // The head is the tag of the last line, over the tag of the one
        // before it, which is what the line says.
        let last = lines.len() - 1;
        assert_eq!(
            head,
            chain_tag(&record_tag_of(&lines[last]).unwrap(), &lines[last])
        );
    }

    #[test]
    fn an_empty_log_verifies_to_zero() {
        assert_eq!(verify_chain(&[]), Ok(GENESIS_TAG));
    }

    #[test]
    fn the_tag_is_over_the_tag_before_and_the_whole_line() {
        let line = record(1, GENESIS_TAG, "approved").to_json_line();
        let tag = chain_tag(&GENESIS_TAG, &line);
        // Another tag before it...
        assert_ne!(tag, chain_tag(&[1; 32], &line));
        // ...or one byte of the line changed, gives another tag.
        let changed = line.replace("\"approved\"", "\"refused\"");
        assert_ne!(tag, chain_tag(&GENESIS_TAG, &changed));
    }

    #[test]
    fn a_record_changed_is_found_at_the_line_after_it() {
        let (mut lines, _) = chain(4);
        lines[1] = lines[1].replace("\"approved\"", "\"forged\"");
        // Line 1 still says the tag of line 0. Its own tag changed, so
        // line 2 no longer follows from it.
        assert_eq!(verify_chain(&as_strs(&lines)), Err(ChainBreak::Link(2)));
    }

    #[test]
    fn the_last_record_changed_is_found_only_by_a_head_tag_kept_elsewhere() {
        let (mut lines, head) = chain(4);
        let last = lines.len() - 1;
        lines[last] = lines[last].replace("\"approved\"", "\"forged\"");
        // The last line still says the tag of the line before it, and
        // nothing after it says its tag: the chain alone cannot see the
        // change. The head tag it hashes to is another one, and a head
        // tag kept when the log was taken is what tells.
        assert_ne!(verify_chain(&as_strs(&lines)), Ok(head));
    }

    #[test]
    fn a_record_removed_is_found_at_its_place() {
        let (mut lines, _) = chain(4);
        lines.remove(1);
        assert_eq!(verify_chain(&as_strs(&lines)), Err(ChainBreak::Link(1)));
        // The last one removed: the chain does not see it, as above.
        let (mut lines, head) = chain(4);
        lines.pop();
        assert_ne!(verify_chain(&as_strs(&lines)), Ok(head));
    }

    #[test]
    fn records_reordered_are_found() {
        let (mut lines, _) = chain(3);
        lines.swap(0, 1);
        assert_eq!(verify_chain(&as_strs(&lines)), Err(ChainBreak::Link(0)));
        let (mut lines, _) = chain(5);
        lines.swap(2, 3);
        assert_eq!(verify_chain(&as_strs(&lines)), Err(ChainBreak::Link(2)));
    }

    #[test]
    fn the_first_record_must_say_zero_before_it() {
        let (lines, _) = chain(3);
        // A log that begins in the middle of a chain.
        assert_eq!(
            verify_chain(&as_strs(&lines[1..])),
            Err(ChainBreak::Link(0))
        );
    }

    #[test]
    fn a_line_that_is_not_a_record_is_found() {
        let (lines, _) = chain(2);
        let good = lines[0].clone();
        let zero = hex32(&GENESIS_TAG);
        assert_eq!(record_tag_of(&good), Some(GENESIS_TAG));
        let not_records = [
            "".to_string(),
            "not a record".to_string(),
            // Ending as a record, and beginning as something else: a
            // well-formed tag does not make a line a record.
            format!("not a record {good}"),
            // The field missing (renamed), or null.
            good.replace(",\"prev_tag\":\"", ",\"other\":\""),
            good.replace(&format!("\"prev_tag\":\"{zero}\""), "\"prev_tag\":null"),
            // Not the last field, or the field twice.
            format!("{} }}", good.replace('}', "")),
            good.replace('}', &format!(",\"prev_tag\":\"{zero}\"}}")),
            // Not sixty-four digits, or not hexadecimal.
            good.replace(&zero, "00"),
            good.replace(&zero, &"zz".repeat(32)),
            // Another field missing, or two out of order.
            good.replace("\"app\":null,", ""),
            good.replace(
                "\"key_id\":null,\"session\":null",
                "\"session\":null,\"key_id\":null",
            ),
            // A generator field missing, out of order, or not the last
            // three before the tag.
            good.replace("\"rng_resets\":null,", ""),
            good.replace(
                "\"rng_source\":null,\"rng_resets\":null",
                "\"rng_resets\":null,\"rng_source\":null",
            ),
            good.replace("\"rng_test\":null,", ""),
            good.replace(
                "\"rng_test\":null,\"prev_tag\":",
                "\"prev_tag\":\"rng_test\":null,",
            ),
            // A sequence that is not a number, or an operation the device
            // does not write.
            good.replace("\"seq\":0,", "\"seq\":true,"),
            good.replace("\"op\":\"sign\"", "\"op\":\"forged\""),
            // A value of another kind than the device writes.
            good.replace("\"signing\":\"ok\"", "\"signing\":[]"),
            good.replace("\"decision\":\"approved\"", "\"decision\":{\"a\":1}"),
            // Something after the record.
            format!("{good} "),
        ];
        for (i, bad) in not_records.iter().enumerate() {
            // Alone, it is not a one-record log...
            assert_eq!(
                verify_chain(&[bad.as_str()]),
                Err(ChainBreak::NotARecord(0)),
                "fixture {i}: {bad:?}"
            );
            // ...and it is found where it stands in an otherwise whole log.
            assert_eq!(
                verify_chain(&[good.as_str(), bad.as_str()]),
                Err(ChainBreak::NotARecord(1)),
                "fixture {i}: {bad:?}"
            );
        }
    }

    /// The tag a line says where the device writes it, its last sixty-six
    /// bytes: read from there directly, to compare with the reader's answer.
    fn written_tag(line: &str) -> Option<[u8; 32]> {
        let bytes = line.as_bytes();
        // The closing quote of the tag, then the opening one before its
        // sixty-four digits.
        let end = bytes.len().checked_sub(2)?;
        let digits = bytes.get(end.checked_sub(65)?..end)?;
        let mut tag = [0u8; 32];
        for (i, byte) in tag.iter_mut().enumerate() {
            let high = (digits[1 + i * 2] as char).to_digit(16)?;
            let low = (digits[2 + i * 2] as char).to_digit(16)?;
            *byte = (high << 4 | low) as u8;
        }
        (digits[0] == b'"' && bytes.last() == Some(&b'}')).then_some(tag)
    }

    /// The reader's answer to `line`: not a record, or a record whose tag
    /// is the one written where the device writes it, never another.
    fn read(line: &str) -> Option<[u8; 32]> {
        let tag = record_tag_of(line);
        if let Some(tag) = tag {
            assert_eq!(Some(tag), written_tag(line), "{line}");
        }
        tag
    }

    #[test]
    fn a_record_is_read_only_within_its_bytes() {
        let (lines, _) = chain(2);
        let good = lines[0].as_str();
        let len = good.len();
        assert_eq!(read(good), Some(GENESIS_TAG));
        // Every truncation is not a record.
        for cut in 0..len {
            assert_eq!(read(&good[..cut]), None, "cut at {cut}");
        }
        // One byte removed: a record still, when it was inside the text of
        // a field (the text is the device's to write, and the tag read is
        // the record's own); not a record when it was anywhere else, the
        // operation's name included.
        for cut in 0..len {
            let mut removed = good.to_string();
            removed.remove(cut);
            read(&removed);
        }
        for (inside, stays) in [
            ("decision\":\"", true),
            ("signing\":\"", true),
            ("provenance\":\"", true),
            ("op\":\"", false),
        ] {
            let mut removed = good.to_string();
            removed.remove(good.find(inside).unwrap() + inside.len());
            assert_eq!(read(&removed).is_some(), stays, "{removed}");
        }
        // Every byte replaced by any other ASCII byte: the line is either
        // not a record, or a record whose tag is the one written where the
        // device writes it. Nothing else can be read as the tag, and no
        // replacement is read past the end of the line.
        for at in 0..len {
            for byte in 0u8..=0x7F {
                let mut changed = good.as_bytes().to_vec();
                changed[at] = byte;
                let changed = String::from_utf8(changed).unwrap();
                read(&changed);
            }
        }
        // Bytes that are not ASCII inside a string are walked as the bytes
        // they are: the string ends at its quote, and the tag is the tag.
        let wide = good.replace("\"approved\"", "\"\u{e9}\u{4e16}\"");
        assert_eq!(record_tag_of(&wide), Some(GENESIS_TAG));
        assert_eq!(record_tag_of(&format!("{wide}x")), None);
    }

    #[test]
    fn a_record_with_fields_as_long_as_a_line_is_read_by_what_remains() {
        let (lines, _) = chain(1);
        let good = lines[0].as_str();
        let zero = hex32(&GENESIS_TAG);
        // A number of ten thousand digits: read to its last digit, and
        // nothing after the record.
        let long_number = "9".repeat(10_000);
        let wide_number = good.replace("\"seq\":0,", &format!("\"seq\":{long_number},"));
        assert_eq!(record_tag_of(&wide_number), Some(GENESIS_TAG));
        assert_eq!(record_tag_of(&format!("{wide_number}0")), None);
        // A string of four thousand escapes, then a character of three
        // bytes: read to its quote. Cut inside an escape, at the backslash,
        // it is not a record: the escaped quote it would have closed the
        // string on is not there to skip.
        let long_text = format!("{}\u{4e16}", r#"a \"quote\" and a \\ "#.repeat(2_000));
        let wide_text = good.replace("\"approved\"", &format!("\"{long_text}\""));
        assert_eq!(record_tag_of(&wide_text), Some(GENESIS_TAG));
        let backslash = wide_text.find('\\').unwrap();
        assert_eq!(record_tag_of(&wide_text[..backslash + 1]), None);
        assert_eq!(record_tag_of(&wide_text[..backslash + 2]), None);
        assert_eq!(record_tag_of(&wide_text[..wide_text.len() - 1]), None);
        // Every truncation of it, at each character's boundary.
        for (cut, _) in wide_text.char_indices() {
            assert_eq!(record_tag_of(&wide_text[..cut]), None, "cut at {cut}");
        }
        // A tag of sixty-three or sixty-five digits, one with a digit that
        // is not hexadecimal, an empty one, and null: not a record.
        let field = format!("\"prev_tag\":\"{zero}\"");
        for tag in [
            format!("\"{}\"", &zero[..63]),
            format!("\"{}0\"", zero),
            format!("\"{}z\"", &zero[..63]),
            "\"\"".to_string(),
            "null".to_string(),
        ] {
            let bad = good.replace(&field, &format!("\"prev_tag\":{tag}"));
            assert_eq!(record_tag_of(&bad), None, "{tag}");
        }
        // Every operation name is a record. Nothing else is an operation:
        // not a longer word that begins as one, nor a shorter.
        for op in OP_KINDS {
            let name = format!("\"op\":\"{}\"", op.name());
            assert_eq!(
                record_tag_of(&good.replace("\"op\":\"sign\"", &name)),
                Some(GENESIS_TAG)
            );
            assert_eq!(
                record_tag_of(&good.replace("\"op\":\"sign\"", &format!("{name}x\""))),
                None
            );
            assert_eq!(
                record_tag_of(&good.replace("\"op\":\"sign\"", "\"op\":\"sig\"")),
                None
            );
        }
    }

    #[test]
    fn a_keygen_record_says_which_generator_and_holds_nothing_of_the_key() {
        let line = AuditEvent {
            seq: 1,
            op: OpKind::KeyGen,
            app: None,
            key_id: Some(1),
            session: None,
            op_id: None,
            content_fp: None,
            decision: Some("made"),
            signing: None,
            ts_ms: 12,
            ts_provenance: "test-clock",
            generator: Some(crate::rng::GeneratorReport {
                source: "test-words",
                resets: 1,
            }),
            prev_tag: GENESIS_TAG,
        }
        .to_json_line();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["op"], "keygen");
        assert_eq!(value["key_id"], 1);
        assert_eq!(value["decision"], "made");
        assert_eq!(value["rng_source"], "test-words");
        assert_eq!(value["rng_resets"], 1);
        assert_eq!(value["rng_test"], "passed");
        // Nothing of the key: no fingerprint of anything, and the fifteen
        // fields and no more.
        assert_eq!(value["content_fp"], serde_json::Value::Null);
        assert_eq!(value.as_object().unwrap().len(), 15);
        // It is a record as the device writes one, and it starts a chain.
        assert_eq!(record_tag_of(&line), Some(GENESIS_TAG));
        assert_eq!(
            verify_chain(&[line.as_str()]),
            Ok(chain_tag(&GENESIS_TAG, &line))
        );
    }

    #[test]
    fn every_field_is_read_in_the_order_it_is_written() {
        // The reader's list of fields is the writer's: a record of every
        // kind, with every optional field set, is read as a record.
        for op in OP_KINDS {
            let line = AuditEvent {
                seq: 7,
                op,
                app: Some(AppId::CaIssuance),
                key_id: Some(1),
                session: Some(3),
                op_id: Some(9),
                content_fp: Some([0xAB; 32]),
                decision: Some("accepted \"as written\": {ok}"),
                signing: Some("ok"),
                ts_ms: 1,
                ts_provenance: "test-clock",
                generator: Some(crate::rng::GeneratorReport {
                    source: "test-words",
                    resets: 0,
                }),
                prev_tag: [0xCD; 32],
            }
            .to_json_line();
            assert_eq!(record_tag_of(&line), Some([0xCD; 32]), "{line}");
        }
    }

    #[test]
    fn a_value_cannot_counterfeit_the_field() {
        // A decision text holding the field's name and a tag, as a forger
        // might write one. In the line its quotes are escaped, so it is
        // not a key; the tag read is the record's own.
        let forged_look =
            Box::leak(format!("\"prev_tag\":\"{}\"", hex32(&[9; 32])).into_boxed_str());
        let line = record(1, GENESIS_TAG, forged_look).to_json_line();
        assert!(
            line.contains(r#"\"prev_tag\":\"0909"#),
            "escaped in the line"
        );
        assert_eq!(record_tag_of(&line), Some(GENESIS_TAG));
        assert_eq!(
            verify_chain(&[line.as_str()]),
            Ok(chain_tag(&GENESIS_TAG, &line))
        );
    }

    #[test]
    fn a_log_written_again_by_another_tool_is_not_the_devices_log() {
        // A JSON tool that reads a record and prints it back puts its own
        // whitespace between the fields. The tag was taken over the bytes
        // the device wrote, so this is not the device's record.
        let (lines, _) = chain(2);
        let value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        let rewritten = serde_json::to_string_pretty(&value).unwrap();
        assert_ne!(rewritten, lines[0]);
        assert_eq!(
            verify_chain(&[rewritten.as_str()]),
            Err(ChainBreak::NotARecord(0))
        );
    }

    #[test]
    fn a_log_that_continues_another_joins_it_by_its_head_tag() {
        let (_, head) = chain(5);
        // A second log, made to follow the first: its records say the
        // first's head tag, and continue from there.
        let mut tag = head;
        let mut continued = Vec::new();
        for seq in 0..4 {
            let line = record(seq, tag, "approved").to_json_line();
            tag = chain_tag(&tag, &line);
            continued.push(line);
        }
        assert_eq!(verify_chain_from(&head, &as_strs(&continued)), Ok(tag));
        // Read as a log of its own, its first line does not say zero.
        assert_eq!(verify_chain(&as_strs(&continued)), Err(ChainBreak::Link(0)));
        // And behind another head, the same lines do not join: what joins
        // two logs is the head tag the auditor kept.
        let (_, other_head) = chain(9);
        assert_eq!(
            verify_chain_from(&other_head, &as_strs(&continued)),
            Err(ChainBreak::Link(0))
        );
    }

    #[test]
    fn the_limit_a_log_cut_short_or_rewritten_whole_verifies() {
        // What the chain cannot find, said as a test: lines missing from
        // the end, and a log forged from its first line. For the first, a
        // head tag kept when the log was whole is what tells; for the
        // second, nothing in the log does.
        let (lines, head) = chain(5);
        let short = verify_chain(&as_strs(&lines[..3])).unwrap();
        assert_ne!(short, head);
        let mut tag = GENESIS_TAG;
        let mut forged = Vec::new();
        for seq in 0..5 {
            let line = record(seq, tag, "forged").to_json_line();
            tag = chain_tag(&tag, &line);
            forged.push(line);
        }
        assert_eq!(verify_chain(&as_strs(&forged)), Ok(tag));
    }
}
