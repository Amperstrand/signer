//! The firmware's console: the lines a host sends and the lines the device
//! answers, around a [`Card`]. There is no hardware in this module, so it is
//! tested on the host like the card is.
//!
//! The console stands in for the card transport that is still to come (USB
//! CCID). It carries the card protocol of `docs/apdu.md`, one APDU to a
//! line, and it reports what the device does. It approves nothing: the only
//! local actions are in [`Console::local`], which the touch panel calls.
//!
//! | the host sends | the device answers |
//! |---|---|
//! | `A <hex>` | `R <sw>`, or `R <sw> <hex>` when there is data |
//! | `S` | `{"event":"status",...}` |
//! | `B` | the line said at boot, again |
//! | anything else | `E unknown line` |
//!
//! The card ends every answer with its status word. An answer that did not
//! carry one, which the card does not make, would be `E card answer without
//! a status word`: said so, not read past its end.
//!
//! A build with the `test-touch` feature also takes `T <x> <y>`, a finger
//! down at a point of the panel, and `T`, the finger lifted. The finger stays
//! where it was put until it is lifted, and the device reads it on every
//! tick, as it reads the touch controller: a tap is still a finger that is
//! down for several ticks, not three lines in a row. It is for machines that
//! have no panel, Renode. An image for a board must never have it: a host
//! could tap.
//!
//! After any of these the device says what it has to say: one line per audit
//! record, in the card's own JSON, and `{"event":"screen",...}` whenever
//! what the display should show changes.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use spin::mutex::SpinMutex;

use trusted_card::{apdu, Card};
use trusted_core::audit::{AuditEvent, AuditSink};
use trusted_display::{layout, Action, Page, Pointer};
use trusted_ui::Screen;

/// The longest line the device takes from the host. An APDU is at most 261
/// bytes, 522 characters in hexadecimal; there is room for a mistake.
pub const MAX_LINE: usize = 1024;

/// Audit records the card wrote, waiting to go out on the console.
///
/// The terminal insists that its sink can be sent to where it runs, and
/// there is no mutex in a bare-metal `alloc`, so the queue sits behind the
/// smallest lock there is. It is never contended: the terminal and the
/// console run on the same thread, and each takes it for a moment.
/// At most [`QUEUE`] lines are kept: a host that stops reading must not make
/// the device run out of memory.
#[derive(Clone, Default)]
pub struct AuditTap(Arc<SpinMutex<VecDeque<String>>>);

const QUEUE: usize = 64;

#[cfg(test)]
impl AuditTap {
    /// The records it holds, in the order they were written: what the
    /// console will say, and has not yet.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.0.lock().iter().cloned().collect()
    }
}

impl AuditSink for AuditTap {
    fn record(&mut self, event: &AuditEvent) {
        let mut queue = self.0.lock();
        if queue.len() < QUEUE {
            queue.push_back(event.to_json_line());
        }
    }
}

/// The device's side of the console.
pub struct Console {
    card: Card,
    audit: AuditTap,
    /// The line the device said at boot, to say again when asked (`B`): a
    /// console opened after the device booted, as on a board, would
    /// otherwise never learn what it is.
    boot: String,
    /// The screen the display was last told to show.
    shown: Option<Screen>,
    dirty: bool,
    pointer: Pointer,
    /// Where a test put a finger down (`test-touch`).
    held: Option<(u16, u16)>,
}

impl Console {
    /// `said_at_boot` is the line the device said on its console as it
    /// came up.
    pub fn new(card: Card, audit: AuditTap, said_at_boot: &str) -> Self {
        // The display has not been drawn yet, and what it will show first is
        // the screen the card starts on.
        Self {
            shown: Some(card.ui.clone()),
            card,
            audit,
            boot: said_at_boot.trim_end_matches(['\r', '\n']).into(),
            dirty: true,
            pointer: Pointer::new(),
            held: None,
        }
    }

    /// The touch sample of a tick: where the hardware says a finger is,
    /// unless a test put one down (`test-touch`).
    pub fn sample(&self, hardware: Option<(u16, u16)>) -> Option<(u16, u16)> {
        self.held.or(hardware)
    }

    pub fn card(&self) -> &Card {
        &self.card
    }

    pub fn card_mut(&mut self) -> &mut Card {
        &mut self.card
    }

    /// One line from the host. What to send back, lines and all.
    pub fn host(&mut self, line: &str) -> String {
        let mut out = String::new();
        let line = line.trim_end_matches(['\r', '\n']);
        if line.len() > MAX_LINE {
            return String::from("E line too long\n");
        }
        if let Some(text) = line.strip_prefix("A ") {
            self.exchange(text, &mut out);
        } else if line == "S" {
            out.push_str(&self.status());
            out.push('\n');
        } else if line == "B" {
            // The line said at boot, again. It says what the device is and
            // whether it has a PIN; nothing that changes.
            out.push_str(&self.boot);
            out.push('\n');
        } else if let Some(finger) = test_touch(line) {
            self.held = finger;
        } else if !line.is_empty() {
            out.push_str("E unknown line\n");
        }
        self.report(&mut out);
        out
    }

    /// A touch sample, as the controller gives them: `Some((x, y))` while a
    /// finger is down, `None` while none is, about every 20 ms. When a tap
    /// completes on a button, the action is made. What to send back.
    ///
    /// The tap is recognised against the page on the display.
    pub fn touch(&mut self, point: Option<(u16, u16)>) -> String {
        let page = self.card.ui.page();
        let action = layout(&self.card.ui)
            .get(page)
            .and_then(|page| self.pointer.sample(point, page));
        match action {
            Some(action) => self.local(action),
            None => String::new(),
        }
    }

    /// A local action, made on the device. What to send back.
    pub fn local(&mut self, action: Action) -> String {
        let mut out = String::new();
        match action {
            Action::Approve => {
                let _ = self.card.approve();
            }
            Action::Reject => {
                let _ = self.card.reject();
            }
            Action::NextPage => {
                let pages = layout(&self.card.ui).len();
                self.card.next_page(pages);
            }
            Action::PrevPage => self.card.prev_page(),
        }
        self.report(&mut out);
        out
    }

    /// A tick of the device, about every 20 ms: the touch sample the
    /// controller gives (`hardware`, see [`Self::sample`]), then the clock:
    /// a session that has been open too long ends, and a login that has
    /// heard nothing from the host for too long ends with it. What to send
    /// back.
    pub fn tick(&mut self, hardware: Option<(u16, u16)>) -> String {
        let mut out = self.touch(self.sample(hardware));
        let ended = self.card.check_timeout();
        let idle = self.card.check_idle();
        if ended || idle {
            self.report(&mut out);
        }
        out
    }

    /// The pages of what the display should show, when that changed since
    /// the last call.
    pub fn redraw(&mut self) -> Option<Vec<Page>> {
        if !core::mem::take(&mut self.dirty) {
            return None;
        }
        Some(layout(&self.card.ui))
    }

    fn exchange(&mut self, text: &str, out: &mut String) {
        let Ok(request) = unhex(text) else {
            out.push_str("E not hexadecimal\n");
            return;
        };
        match apdu(&mut self.card, &request) {
            Ok(response) => out.push_str(&said(&response)),
            Err(word) => {
                let _ = writeln!(out, "R {word:04X}");
            }
        }
    }

    fn status(&self) -> String {
        format!(
            "{{\"event\":\"status\",\"screen\":\"{}\",\"page\":{},\"selected\":{},\"pin\":{}}}",
            self.card.ui.name(),
            self.card.ui.page() + 1,
            self.card.card_selected,
            self.card.pin_verified
        )
    }

    /// Say what there is to say: the audit records, and a screen that changed.
    fn report(&mut self, out: &mut String) {
        while let Some(line) = self.audit.0.lock().pop_front() {
            out.push_str(&line);
            out.push('\n');
        }
        if self.shown.as_ref() != Some(&self.card.ui) {
            self.shown = Some(self.card.ui.clone());
            self.dirty = true;
            let pages = layout(&self.card.ui).len();
            if self.card.ui.is_review() {
                let _ = writeln!(
                    out,
                    "{{\"event\":\"screen\",\"screen\":\"review\",\"page\":{},\"pages\":{pages}}}",
                    self.card.ui.page() + 1
                );
            } else {
                let _ = writeln!(
                    out,
                    "{{\"event\":\"screen\",\"screen\":\"{}\"}}",
                    self.card.ui.name()
                );
            }
        }
    }
}

/// The `T` lines of a build with the `test-touch` feature: where the finger
/// is, `None` once it is lifted.
#[cfg(feature = "test-touch")]
fn test_touch(line: &str) -> Option<Option<(u16, u16)>> {
    match line.strip_prefix("T ") {
        Some(at) => {
            let (x, y) = at.split_once(' ')?;
            Some(Some((x.parse().ok()?, y.parse().ok()?)))
        }
        None if line == "T" => Some(None),
        None => None,
    }
}

#[cfg(not(feature = "test-touch"))]
fn test_touch(_line: &str) -> Option<Option<(u16, u16)>> {
    None
}

/// Turns the bytes of a serial line into lines for [`Console::host`].
///
/// A line ends at a newline; a carriage return before it is dropped. A line
/// longer than [`MAX_LINE`] is not passed on: the rest of it is dropped, and
/// the host is told.
pub struct Lines {
    buffer: [u8; MAX_LINE],
    len: usize,
    too_long: bool,
}

impl Lines {
    pub const fn new() -> Self {
        Self {
            buffer: [0; MAX_LINE],
            len: 0,
            too_long: false,
        }
    }

    /// Feed what arrived. What to send back.
    pub fn feed(&mut self, bytes: &[u8], console: &mut Console) -> String {
        let mut out = String::new();
        for &byte in bytes {
            if byte == b'\n' {
                if core::mem::take(&mut self.too_long) {
                    out.push_str("E line too long\n");
                } else {
                    match core::str::from_utf8(&self.buffer[..self.len]) {
                        Ok(line) => out.push_str(&console.host(line)),
                        Err(_) => out.push_str("E not text\n"),
                    }
                }
                self.len = 0;
            } else if self.too_long {
                // Drop the rest of a line that was too long.
            } else if byte == b'\r' {
                // Dropped: a line ends at the newline alone.
            } else if self.len == MAX_LINE {
                self.too_long = true;
                self.len = 0;
            } else {
                self.buffer[self.len] = byte;
                self.len += 1;
            }
        }
        out
    }
}

impl Default for Lines {
    fn default() -> Self {
        Self::new()
    }
}

fn value(c: u8) -> Result<u8, ()> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(()),
    }
}

fn unhex(text: &str) -> Result<Vec<u8>, ()> {
    if !text.len().is_multiple_of(2) {
        return Err(());
    }
    let bytes = text.as_bytes();
    (0..bytes.len())
        .step_by(2)
        .map(|i| Ok((value(bytes[i])? << 4) | value(bytes[i + 1])?))
        .collect()
}

/// What the device says for a response of the card: its status word, and
/// its data when there is any.
///
/// The card ends every response with the word. The two bytes are found by
/// what remains, never by a subtraction that could run past the start: an
/// answer that carried no word would be said so, not read past its end.
fn said(response: &[u8]) -> String {
    let Some((data, word)) = response
        .len()
        .checked_sub(2)
        .and_then(|at| response.split_at_checked(at))
    else {
        return String::from("E card answer without a status word\n");
    };
    let word = u16::from_be_bytes([word[0], word[1]]);
    if data.is_empty() {
        format!("R {word:04X}\n")
    } else {
        format!("R {word:04X} {}\n", hex(data))
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use trusted_core::clock::TrustedClock;
    use trusted_core::rng::{Checked, WordSource};

    /// A clock the test sets.
    #[derive(Clone, Default)]
    struct Clock(Arc<AtomicU64>);

    impl TrustedClock for Clock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
        fn source(&self) -> &'static str {
            "test-clock"
        }
    }

    /// A generator whose words differ: one, two, three... Its first
    /// eight make the key, and the console tests do not care which.
    struct Counting(u32);

    impl WordSource for Counting {
        fn next_word(&mut self) -> Result<u32, trusted_core::rng::Fault> {
            self.0 += 1;
            Ok(self.0)
        }
        fn recover(&mut self) {}
        fn source(&self) -> &'static str {
            "test-words"
        }
    }

    /// A console over the device's card as the firmware makes it (crate
    /// `device`): the key from a generator through the checked read, the
    /// record of that waiting to be said, no Nostr key, on a clock the test
    /// sets.
    fn console_with_key_record() -> (Console, AuditTap, Clock) {
        let audit = AuditTap::default();
        let clock = Clock::default();
        let card = crate::device::device_card(
            Checked::new(Box::new(Counting(0))),
            "123456",
            Box::new(clock.clone()),
            audit.clone(),
        )
        .unwrap();
        (Console::new(card, audit.clone(), BOOT), audit, clock)
    }

    /// The same console, with the key's record already said: most of these
    /// tests are about the lines after it.
    fn console() -> (Console, AuditTap, Clock) {
        let (console, audit, clock) = console_with_key_record();
        audit.0.lock().clear();
        (console, audit, clock)
    }

    /// Select the applet and verify the PIN.
    fn open(console: &mut Console) {
        assert_eq!(console.host("A 00A4040005F054545001"), "R 9000\n");
        assert_eq!(
            console.host("A 8020000008313233343536FFFF").lines().next(),
            Some("R 9000")
        );
    }

    /// Submit a digest for review, with the PIN verified.
    fn digest(console: &mut Console, byte: u8) {
        open(console);
        console.host("A 805002020400000020");
        let mut request = String::from("A 8051000020");
        request.push_str(&alloc::format!("{byte:02x}").repeat(32));
        console.host(&request);
        console.host("A 80520000");
    }

    /// The JSON lines in what the device said: its audit records and events,
    /// without its replies to the host.
    fn records(out: &str) -> Vec<serde_json::Value> {
        out.lines()
            .filter(|line| line.starts_with('{'))
            .map(|line| serde_json::from_str(line).expect("the device speaks JSON lines"))
            .collect()
    }

    /// The line the device says at boot, as the test's device does.
    const BOOT: &str =
        "{\"event\":\"boot\",\"board\":\"test\",\"heap\":true,\"panel\":false,\"pin\":true}";

    /// The record the device writes first, how its key was made, with the
    /// clock standing at zero. It says zero before it.
    const KEY_MADE: &str = "{\"seq\":1,\"op\":\"keygen\",\"app\":null,\"key_id\":1,\"session\":null,\"op_id\":null,\"content_fp\":null,\"decision\":\"made\",\"signing\":null,\"ts_ms\":0,\"ts_provenance\":\"test-clock\",\"rng_source\":\"test-words\",\"rng_resets\":0,\"rng_test\":\"passed\",\"prev_tag\":\"0000000000000000000000000000000000000000000000000000000000000000\"}";

    /// The record of the PIN, the second the device writes: it says the
    /// tag of the key's record, over that whole line.
    fn pin_ok() -> String {
        let tag = trusted_core::audit::chain_tag(&trusted_core::audit::GENESIS_TAG, KEY_MADE);
        let tag: String = tag
            .iter()
            .map(|byte| alloc::format!("{byte:02x}"))
            .collect();
        alloc::format!(
            "{{\"seq\":2,\"op\":\"auth\",\"app\":null,\"key_id\":null,\"session\":null,\"op_id\":null,\"content_fp\":null,\"decision\":\"pin-ok\",\"signing\":null,\"ts_ms\":0,\"ts_provenance\":\"test-clock\",\"rng_source\":null,\"rng_resets\":null,\"rng_test\":null,\"prev_tag\":\"{tag}\"}}"
        )
    }

    #[test]
    fn the_key_record_is_said_first_then_once() {
        let (mut console, audit, _) = console_with_key_record();
        // The first line the host sends, whatever it is, is answered, and
        // then the record of how the key was made is said.
        let out = console.host("B");
        assert_eq!(
            out,
            format!("{BOOT}\n{KEY_MADE}\n"),
            "the boot line, then the record that was waiting"
        );
        assert!(audit.0.lock().is_empty(), "said once");
        // And never again: the boot line is the boot line.
        assert_eq!(console.host("B"), format!("{BOOT}\n"));
    }

    #[test]
    fn hexadecimal_round_trips_and_refuses_the_rest() {
        assert_eq!(hex(&[0x00, 0x9f, 0xff]), "009fff");
        assert_eq!(unhex("009fff").unwrap(), [0x00, 0x9f, 0xff]);
        assert_eq!(unhex("00A4Ff").unwrap(), [0x00, 0xa4, 0xff]);
        assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
        assert_eq!(unhex("0"), Err(()));
        assert_eq!(unhex("0g"), Err(()));
        assert_eq!(unhex(" 00"), Err(()));
    }

    #[test]
    fn an_answer_is_read_backwards_from_its_status_word() {
        assert_eq!(said(&[0x90, 0x00]), "R 9000\n");
        assert_eq!(said(&[0x6A, 0x80]), "R 6A80\n");
        assert_eq!(said(&[0x01, 0x02, 0x6A, 0x80]), "R 6A80 0102\n");
        // Without a status word, whole or at all: said so, not read past
        // the end of the answer.
        assert_eq!(said(&[]), "E card answer without a status word\n");
        assert_eq!(said(&[0x90]), "E card answer without a status word\n");
    }

    #[test]
    fn hexadecimal_takes_only_whole_bytes_of_it() {
        // Every byte value, as both characters of a byte.
        for byte in 0u8..=255 {
            let c = byte as char;
            let expected = value(byte).map(|v| vec![(v << 4) | v]);
            assert_eq!(unhex(&format!("{c}{c}")), expected, "byte {byte:#04x}");
            // Not a whole byte.
            assert_eq!(unhex(&format!("{c}")), Err(()), "byte {byte:#04x}");
        }
        // As many as a line holds, and one pair more.
        let full = format!("A {}", "ab".repeat((MAX_LINE - 2) / 2));
        let mut lines = Lines::new();
        let (mut console, _, _) = console();
        assert!(lines.feed(full.as_bytes(), &mut console).is_empty());
        let out = lines.feed(b"\n", &mut console);
        assert!(out.starts_with("R "), "{} chars: {out}", full.len());
        let over = format!("A {}", "ab".repeat((MAX_LINE - 2) / 2 + 1));
        assert!(lines.feed(over.as_bytes(), &mut console).is_empty());
        assert_eq!(lines.feed(b"\n", &mut console), "E line too long\n");
    }

    #[test]
    fn every_byte_makes_a_line_that_is_answered_or_dropped() {
        let (mut console, _, _) = console();
        let mut lines = Lines::new();
        for byte in 0u8..=255 {
            // Alone on its line: answered, or nothing to answer.
            let out = lines.feed(&[byte, b'\n'], &mut console);
            assert!(
                out.is_empty()
                    || out.starts_with("E ")
                    || out.starts_with("R ")
                    || out.starts_with('{'),
                "byte {byte:#04x}: {out:?}"
            );
            // In an APDU, as both characters of a byte: an answer from the
            // card, or a line the device refuses.
            let out = lines.feed(&[b'A', b' ', byte, byte, b'\n'], &mut console);
            assert!(
                out.starts_with("R ") || out.starts_with("E "),
                "byte {byte:#04x}: {out:?}"
            );
        }
        // Still answering.
        assert!(lines
            .feed(b"A 00A4040005F054545001\n", &mut console)
            .starts_with("R 9000\n"));
    }

    #[test]
    fn every_truncation_of_a_line_is_answered() {
        let line = "A 00A4040005F054545001";
        {
            let (mut console, _, _) = console();
            for cut in 0..line.len() {
                let out = console.host(&line[..cut]);
                assert!(
                    out.is_empty() || out.starts_with("R ") || out.starts_with("E "),
                    "cut at {cut}: {out:?}"
                );
            }
            assert_eq!(console.host(line), "R 9000\n");
        }
        // A line fed one byte at a time is the same line.
        let (mut piecewise, _, _) = console();
        let mut lines = Lines::new();
        let mut said = String::new();
        for &byte in line.as_bytes() {
            said.push_str(&lines.feed(&[byte], &mut piecewise));
        }
        assert_eq!(said, "");
        assert_eq!(lines.feed(b"\n", &mut piecewise), "R 9000\n");
    }

    #[test]
    #[cfg(feature = "test-touch")]
    fn a_finger_line_is_read_whole_or_refused() {
        let (mut console, _, _) = console();
        // Every truncation: a finger at the point the digits so far name,
        // or an unknown line. Nothing else is said.
        let line = "T 350 740";
        for cut in 0..line.len() {
            let out = console.host(&line[..cut]);
            assert!(
                out.is_empty() || out == "E unknown line\n",
                "cut at {cut}: {out:?}"
            );
        }
        // The coordinates at the edge of a u16 and past it, and lines that
        // are nearly one: read as a finger or refused, never panicked on.
        for text in [
            "T 0 0",
            "T 65535 65535",
            "T 65536 0",
            "T 0 65536",
            "T -1 0",
            "T 1 1 1",
            "T  1 1",
            "T 1  1",
            "T 1",
            "T ",
            "T x y",
            "T 1e3 0",
            "T 0x10 0",
            "T 1.0 0",
            "T 4294967296 0",
            "T 350 740\r",
        ] {
            let out = console.host(text);
            assert!(
                out.is_empty() || out == "E unknown line\n",
                "{text:?}: {out:?}"
            );
        }
        console.host("T 350 740");
        assert_eq!(console.sample(None), Some((350, 740)));
        assert_eq!(console.host("T"), "");
        assert_eq!(console.sample(None), None);
    }

    #[test]
    fn a_serial_line_becomes_a_line() {
        let (mut console, _, _) = console();
        let mut lines = Lines::new();
        // A line split over two reads, with a carriage return.
        assert_eq!(lines.feed(b"A 00A4040", &mut console), "");
        let out = lines.feed(b"005F054545001\r\n", &mut console);
        assert!(out.starts_with("R 9000\n"), "{out}");
        // Two lines in one read.
        let out = lines.feed(
            b"A 00A4040005F054545001\nA 00A4040005F054545001\n",
            &mut console,
        );
        assert_eq!(
            out.lines().filter(|line| *line == "R 9000").count(),
            2,
            "{out}"
        );
        // Not text, nothing, and something else.
        assert!(lines
            .feed(b"\xff\n", &mut console)
            .starts_with("E not text\n"));
        assert_eq!(lines.feed(b"\n", &mut console), "");
        assert!(lines
            .feed(b"hello\n", &mut console)
            .starts_with("E unknown line\n"));
    }

    #[test]
    fn a_line_that_is_too_long_is_refused_whole() {
        let (mut console, _, _) = console();
        let mut lines = Lines::new();
        let mut bytes = vec![b'A', b' '];
        bytes.extend(std::iter::repeat_n(b'0', MAX_LINE + 100));
        assert_eq!(lines.feed(&bytes, &mut console), "");
        assert_eq!(
            lines
                .feed(b"\nA 00A4040005F054545001\n", &mut console)
                .lines()
                .collect::<Vec<_>>(),
            ["E line too long", "R 9000"]
        );
        // A line of exactly the limit is taken, as the nonsense it is.
        let mut bytes = vec![b'A', b' '];
        bytes.extend(std::iter::repeat_n(b'0', MAX_LINE - 2));
        bytes.push(b'\n');
        assert!(lines.feed(&bytes, &mut console).starts_with("R 6700\n"));
    }

    #[test]
    fn the_device_says_what_it_does() {
        let (mut console, audit, _) = console();
        // On start-up the display has not been drawn.
        let pages = console.redraw().expect("the idle screen is drawn first");
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].title, "Trusted terminal");
        assert!(console.redraw().is_none(), "nothing changed");

        let out = console.host("A 00A4040005F054545001");
        assert_eq!(out, "R 9000\n");
        assert!(console.redraw().is_none(), "selecting changes no screen");

        let out = console.host("A 8020000008313233343536FFFF");
        assert_eq!(out, format!("R 9000\n{}\n", pin_ok()));
        // The audit tap is drained as it goes.
        assert!(audit.0.lock().is_empty());

        assert_eq!(
            console.host("S"),
            "{\"event\":\"status\",\"screen\":\"idle\",\"page\":1,\"selected\":true,\"pin\":true}\n"
        );

        // A digest request: the screen changes, and the display is told.
        let out = console.host("A 805002020400000020");
        assert_eq!(
            out.lines().next(),
            Some("R 9000 00000001"),
            "the session id"
        );
        assert_eq!(records(&out)[0]["op"], "begin", "{out}");
        let mut request = String::from("A 8051000020");
        request.push_str(&"ab".repeat(32));
        assert_eq!(console.host(&request), "R 9000\n");
        let out = console.host("A 80520000");
        assert!(out.starts_with("R 9000 01"), "{out}");
        assert!(
            out.ends_with("{\"event\":\"screen\",\"screen\":\"review\",\"page\":1,\"pages\":1}\n"),
            "{out}"
        );
        let pages = console.redraw().expect("a review is on the display");
        assert_eq!(pages.len(), 1);
        let texts: Vec<&str> = pages[0]
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        assert_eq!(texts[0], "Signing key");
        assert_eq!(texts[3], "Sign a 32-byte digest (digest approval)");
        assert_eq!(
            console.host("S"),
            "{\"event\":\"status\",\"screen\":\"review\",\"page\":1,\"selected\":true,\"pin\":true}\n"
        );

        // Nothing from the host approves it.
        let out = console.host("A 80570000");
        assert_eq!(out, "R 6982\n");
        assert!(console.redraw().is_none());

        // A tap on approve does, and the display says so.
        let out = console.local(Action::Approve);
        assert!(
            out.ends_with("{\"event\":\"screen\",\"screen\":\"approved\"}\n"),
            "{out}"
        );
        assert_eq!(console.redraw().unwrap()[0].title, "Approved");

        let out = console.host("A 80570000");
        assert_eq!(out.lines().next(), Some("R 9000"));
        assert!(console.redraw().is_some(), "the result is on the display");
        let out = console.host("A 80580000");
        assert!(out.starts_with("R 9000 0100000040"), "{out}");

        // The card has no Nostr key, so there is nothing to ask about one.
        let out = console.host("A 805B0200");
        assert_eq!(out, "R 6A86\n");
        open(&mut console);
        let out = console.host("A 805017030400000010");
        assert_eq!(out.lines().next(), Some("R 6A86"), "{out}");
        // Asking superseded the session that was open, as any request does,
        // and the log says so.
        assert_eq!(records(&out)[0]["op"], "cancel");
        assert_eq!(records(&out)[0]["decision"], "superseded-by-new-session");

        // Mistakes.
        assert_eq!(console.host("A zz"), "E not hexadecimal\n");
        assert_eq!(console.host("A 0"), "E not hexadecimal\n");
        assert_eq!(console.host("A 0g"), "E not hexadecimal\n");
        assert_eq!(console.host("A   "), "E not hexadecimal\n");
        assert_eq!(console.host("?"), "E unknown line\n");
        assert_eq!(console.host(""), "");
    }

    #[test]
    fn the_device_says_its_boot_line_again_when_asked() {
        let (mut console, audit, _) = console();
        console.redraw();
        // As a console opened after the boot asks: nothing came before.
        let out = console.host("B");
        assert_eq!(
            out,
            "{\"event\":\"boot\",\"board\":\"test\",\"heap\":true,\"panel\":false,\"pin\":true}\n"
        );
        // Asking changes nothing: no screen, no record, any number of times.
        assert_eq!(console.host("B"), out);
        assert!(console.redraw().is_none());
        open(&mut console);
        digest(&mut console, 0xab);
        assert_eq!(console.host("B"), out);
        assert_eq!(console.host("A 80570000"), "R 6982\n");
        assert!(audit.0.lock().is_empty());
        // It is a whole line of its own.
        assert_eq!(console.host("B "), "E unknown line\n");
        assert_eq!(console.host("b"), "E unknown line\n");
    }

    #[test]
    fn a_finger_changes_nothing_when_there_is_no_review() {
        let (mut console, _, _) = console();
        // The idle screen is drawn, and only once.
        assert!(console.redraw().is_some());
        assert!(console.redraw().is_none());
        for action in [
            Action::Approve,
            Action::Reject,
            Action::NextPage,
            Action::PrevPage,
        ] {
            assert_eq!(console.local(action), "", "{action:?}");
        }
        assert!(console.redraw().is_none());
        assert_eq!(
            console.host("S"),
            "{\"event\":\"status\",\"screen\":\"idle\",\"page\":1,\"selected\":false,\"pin\":false}\n"
        );
    }

    #[test]
    fn a_rejected_review_cannot_be_approved_and_its_pages_stop_turning() {
        let (mut console, _, _) = console();
        digest(&mut console, 0xab);
        console.redraw();
        assert!(console
            .local(Action::Reject)
            .ends_with("{\"event\":\"screen\",\"screen\":\"rejected\"}\n"));
        assert_eq!(console.redraw().unwrap()[0].title, "Rejected");
        assert_eq!(console.local(Action::Approve), "");
        assert!(console.redraw().is_none());
        assert_eq!(console.host("A 80570000"), "R 6985\n");
    }

    #[test]
    fn a_session_that_is_left_open_too_long_ends() {
        let (mut console, _, clock) = console();
        digest(&mut console, 0xab);
        assert!(console.redraw().is_some(), "the review is on the display");

        // To the last moment of the bound: nothing happens.
        clock
            .0
            .store(trusted_core::authz::SESSION_TIMEOUT_MS, Ordering::Relaxed);
        assert_eq!(console.tick(None), "");
        assert!(console.redraw().is_none());

        // Beyond it: the session ends, and the display says so.
        clock.0.store(
            trusted_core::authz::SESSION_TIMEOUT_MS + 1,
            Ordering::Relaxed,
        );
        let out = console.tick(None);
        let records = records(&out);
        assert_eq!(records[0]["op"], "expire", "{out}");
        assert_eq!(records[0]["decision"], "timeout");
        assert_eq!(records[1]["event"], "screen");
        assert_eq!(records[1]["screen"], "failed");
        assert_eq!(console.redraw().unwrap()[0].band, "timeout");
        assert_eq!(console.tick(None), "", "it ends once");

        // Nothing is left to approve or to fetch, and the PIN went with it.
        assert_eq!(console.local(Action::Approve), "");
        assert_eq!(console.host("A 80580000"), "R 6985\n");
        assert_eq!(console.host("A 805002020400000020"), "R 6982\n");
    }

    #[test]
    fn a_login_that_hears_nothing_for_too_long_ends() {
        let (mut console, _, clock) = console();
        open(&mut console);
        assert!(console.redraw().is_some(), "the idle screen is drawn first");

        // Half way through the bound the host asks the console, not the
        // card, how things stand: that is no APDU, and the bound runs on.
        clock
            .0
            .store(trusted_core::authz::IDLE_TIMEOUT_MS / 2, Ordering::Relaxed);
        assert_eq!(
            console.host("S"),
            "{\"event\":\"status\",\"screen\":\"idle\",\"page\":1,\"selected\":true,\"pin\":true}\n"
        );

        // To the last moment of the bound: nothing happens.
        clock
            .0
            .store(trusted_core::authz::IDLE_TIMEOUT_MS, Ordering::Relaxed);
        assert_eq!(console.tick(None), "");
        assert!(console.redraw().is_none());

        // Beyond it: the tick ends the login, the record says why, and the
        // display says so.
        clock
            .0
            .store(trusted_core::authz::IDLE_TIMEOUT_MS + 1, Ordering::Relaxed);
        let out = console.tick(None);
        let records = records(&out);
        assert_eq!(records.len(), 2, "{out}");
        assert_eq!(records[0]["op"], "expire", "{out}");
        assert_eq!(records[0]["decision"], "idle");
        assert_eq!(records[0]["session"], serde_json::Value::Null);
        assert_eq!(records[1]["event"], "screen");
        assert_eq!(records[1]["screen"], "failed");
        assert_eq!(console.redraw().unwrap()[0].band, "idle-timeout");
        assert_eq!(console.tick(None), "", "it ends once");

        // The next request is refused, until the PIN is given again; and
        // nothing was signed by the end of it.
        assert_eq!(console.host("A 805002020400000020"), "R 6982\n");
        assert_eq!(
            console.host("S"),
            "{\"event\":\"status\",\"screen\":\"failed\",\"page\":1,\"selected\":true,\"pin\":false}\n"
        );
        assert!(console
            .host("A 8020000008313233343536FFFF")
            .starts_with("R 9000"));
        assert!(console.host("A 805002020400000020").starts_with("R 9000"));
    }

    /// Put a finger down at a point for a number of the device's ticks,
    /// then lift it. What the device said.
    #[cfg(feature = "test-touch")]
    fn tap(console: &mut Console, at: &str, ticks: usize) -> String {
        console.host(&alloc::format!("T {at}"));
        let mut out = String::new();
        for _ in 0..ticks {
            out.push_str(&console.tick(None));
        }
        console.host("T");
        out.push_str(&console.tick(None));
        out
    }

    #[test]
    #[cfg(feature = "test-touch")]
    fn a_finger_through_the_console_is_a_finger() {
        let (mut console, _, _) = console();
        digest(&mut console, 0xab);
        console.redraw();
        // The finger is where the test put it, on every tick, until lifted.
        console.host("T 350 740");
        assert_eq!(console.sample(None), Some((350, 740)));
        assert_eq!(console.sample(Some((1, 1))), Some((350, 740)));
        console.host("T");
        assert_eq!(console.sample(None), None);
        assert_eq!(console.sample(Some((1, 1))), Some((1, 1)));

        // Down for one tick is not a tap.
        tap(&mut console, "350 740", 1);
        assert_eq!(console.host("A 80570000"), "R 6982\n");
        // Nor is a finger that slides off the button.
        console.host("T 350 740");
        for _ in 0..5 {
            console.tick(None);
        }
        console.host("T 100 740");
        console.tick(None);
        console.host("T");
        assert_eq!(console.tick(None), "");
        assert_eq!(console.host("A 80570000"), "R 6982\n");
        // Nor the edges of the panel, the gap between the buttons, or the
        // pixel above approve.
        for at in ["0 767", "479 767", "239 740", "255 700", "350 699", "0 0"] {
            assert_eq!(tap(&mut console, at, 6), "", "{at}");
        }
        assert_eq!(console.host("A 80570000"), "R 6982\n");

        // Down for three ticks on approve, then lifted: a tap, as the finger
        // comes up.
        assert_eq!(tap(&mut console, "350 740", 2), "");
        assert_eq!(console.host("A 80570000"), "R 6982\n");
        console.host("T 350 740");
        for _ in 0..3 {
            assert_eq!(console.tick(None), "", "nothing while the finger is down");
        }
        console.host("T");
        let out = console.tick(None);
        assert!(
            out.ends_with("{\"event\":\"screen\",\"screen\":\"approved\"}\n"),
            "{out}"
        );
        assert_eq!(console.redraw().unwrap()[0].title, "Approved");
        // Malformed lines are refused.
        assert_eq!(console.host("T x y"), "E unknown line\n");
        assert_eq!(console.host("T 350"), "E unknown line\n");
    }

    #[test]
    #[cfg(feature = "test-touch")]
    fn a_finger_that_went_down_before_the_review_is_not_a_tap_on_it() {
        let (mut console, _, _) = console();
        open(&mut console);
        // The finger rests where approve will be while the idle screen is up.
        console.host("T 350 740");
        for _ in 0..5 {
            assert_eq!(console.tick(None), "");
        }
        // The request arrives under it. The finger stays, then lifts:
        // nothing.
        console.host("A 805002020400000020");
        let mut request = String::from("A 8051000020");
        request.push_str(&"ab".repeat(32));
        console.host(&request);
        assert!(console.host("A 80520000").starts_with("R 9000 01"));
        assert_eq!(console.redraw().unwrap()[0].title, "Digest signing request");
        for _ in 0..10 {
            assert_eq!(console.tick(None), "");
        }
        console.host("T");
        assert_eq!(console.tick(None), "");
        assert_eq!(console.host("A 80570000"), "R 6982\n");
        assert!(console.redraw().is_none(), "the review is still shown");

        // Lifted once: a tap made on the review approves it.
        let out = tap(&mut console, "350 740", 3);
        assert!(out.ends_with("\"screen\":\"approved\"}\n"), "{out:?}");
    }

    #[test]
    #[cfg(feature = "test-touch")]
    fn a_review_that_changes_under_a_finger_is_not_approved_by_its_release() {
        let (mut console, _, _) = console();
        digest(&mut console, 0xab);
        console.redraw();
        // The finger comes down on approve...
        console.host("T 350 740");
        for _ in 0..3 {
            assert_eq!(console.tick(None), "");
        }
        // ...and while it is down the host replaces the request.
        console.host("A 805002020400000020");
        let mut request = String::from("A 8051000020");
        request.push_str(&"cd".repeat(32));
        console.host(&request);
        assert!(console.host("A 80520000").starts_with("R 9000 01"));
        let pages = console
            .redraw()
            .expect("the other review is on the display");
        assert!(pages[0].lines.iter().any(|line| line.text.contains("cdcd")));

        // The finger stays, then lifts: the other request is not approved.
        for _ in 0..10 {
            assert_eq!(console.tick(None), "");
        }
        console.host("T");
        assert_eq!(console.tick(None), "");
        assert_eq!(console.host("A 80570000"), "R 6982\n");
        // A tap made on it is.
        let out = tap(&mut console, "350 740", 3);
        assert!(out.ends_with("\"screen\":\"approved\"}\n"), "{out:?}");
    }

    #[test]
    #[cfg(not(feature = "test-touch"))]
    fn without_the_feature_the_console_takes_no_touch() {
        let (mut console, _, _) = console();
        digest(&mut console, 0xab);
        console.redraw();
        for _ in 0..5 {
            assert_eq!(console.host("T 350 740"), "E unknown line\n");
        }
        assert_eq!(console.host("T"), "E unknown line\n");
        assert_eq!(console.sample(None), None);
        assert_eq!(console.tick(None), "");
        assert_eq!(console.host("A 80570000"), "R 6982\n");
    }

    /// Say a line to the device, keeping what it says.
    fn say(said: &mut String, console: &mut Console, line: &str) {
        said.push_str(&console.host(line));
    }

    /// The audit records in what the device said, as the lines it said.
    fn audit_lines(out: &str) -> Vec<&str> {
        out.lines()
            .filter(|line| line.starts_with("{\"seq\":"))
            .collect()
    }

    #[test]
    fn the_audit_records_the_console_says_form_one_chain() {
        // A session over the console, with every line the device said kept:
        // the record of the key, its answers to what the host sent, and
        // what it said on its own when it was approved.
        let (mut console, _, _) = console_with_key_record();
        let mut said = String::new();
        say(&mut said, &mut console, "A 00A4040005F054545001");
        say(&mut said, &mut console, "A 8020000008313233343536FFFF");
        say(&mut said, &mut console, "A 805002020400000020");
        let mut request = String::from("A 8051000020");
        request.push_str(&"ab".repeat(32));
        say(&mut said, &mut console, &request);
        say(&mut said, &mut console, "A 80520000");
        said.push_str(&console.local(Action::Approve));
        say(&mut said, &mut console, "A 80570000");
        say(&mut said, &mut console, "A 80580000");
        say(&mut said, &mut console, "A 80590000");
        say(&mut said, &mut console, "A 805C0000");

        let lines = audit_lines(&said);
        let ops: Vec<&str> = lines
            .iter()
            .map(|line| line.split("\"op\":\"").nth(1).unwrap())
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        assert_eq!(
            ops,
            [
                // How the key was made comes first, and everything the
                // device does follows from it.
                "keygen", "auth", "begin", "review", "approve", "sign", "complete",
                // A logout is a cleanup, then the record that says it was one.
                "cleanup", "auth",
            ],
            "{said}"
        );
        // Every record the device said follows from the one before it,
        // from a first that says zero before it: the key's record.
        assert_eq!(lines[0], KEY_MADE);
        let head = trusted_core::audit::verify_chain(&lines).expect("one chain");
        assert_ne!(head, trusted_core::audit::GENESIS_TAG);
        // A record changed on its way to the auditor is found, at the line
        // after it.
        let mut changed: Vec<String> = lines.iter().map(|line| (*line).to_string()).collect();
        changed[3] = changed[3].replace("\"policy-allow\"", "\"forged\"");
        let changed = changed.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(
            trusted_core::audit::verify_chain(&changed),
            Err(trusted_core::audit::ChainBreak::Link(4))
        );
    }

    #[test]
    fn the_audit_queue_is_bounded() {
        let tap = AuditTap::default();
        let mut sink = tap.clone();
        for seq in 0..(QUEUE as u64 + 20) {
            sink.record(&AuditEvent {
                seq,
                op: trusted_core::audit::OpKind::Begin,
                app: None,
                key_id: None,
                session: None,
                op_id: None,
                content_fp: None,
                decision: None,
                signing: None,
                ts_ms: 0,
                ts_provenance: "test",
                generator: None,
                prev_tag: trusted_core::audit::GENESIS_TAG,
            });
        }
        let lines: Vec<String> = tap.0.lock().iter().cloned().collect();
        assert_eq!(lines.len(), QUEUE);
        assert!(lines[0].starts_with("{\"seq\":0,"));
        assert!(lines[QUEUE - 1].starts_with("{\"seq\":63,"));
    }
}
