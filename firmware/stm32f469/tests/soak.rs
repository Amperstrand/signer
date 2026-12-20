//! The firmware's console over time: many sessions through the lines a host
//! sends and the ticks a panel gives, with the live heap counted.
//!
//! The console is where the device allocates hardest: it lays the display
//! out again on every tick, it keeps a copy of what the display was last
//! told, and the tap recognition keeps the page a finger went down on. The
//! Renode soak (`tests/hardware/renode/soak.py`) runs this code on an
//! emulated chip and cannot see its heap, as the device reports none; this
//! runs it on the host in a process of its own, where the allocator can
//! count. It needs the touch seam (`test-touch`), as a panel is what makes
//! the taps here.
//!
//! The allocator is the system's, wrapped as the documentation of
//! `GlobalAlloc` shows, counting what passes through: one number to assert
//! on, where `dhat`, the heap profiler the ecosystem uses, would be for
//! investigating.

#![cfg(feature = "test-touch")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use sha2::{Digest, Sha256};
use signer_firmware::protocol::{AuditTap, Console, Lines};
use trusted_backend::SoftwareBackend;
use trusted_ca::{build_name, CaIdentity, OID_O};
use trusted_card::{standard_terminal, Card};
use trusted_core::app::SerialSource;
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_ui::Screen;

/// The system allocator, counting the bytes live.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = System.alloc(layout);
        if !pointer.is_null() {
            LIVE.fetch_add(layout.size(), Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        System.dealloc(pointer, layout)
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = System.realloc(pointer, layout, new_size);
        if !moved.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
            LIVE.fetch_add(new_size, Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live() -> usize {
    LIVE.load(Relaxed)
}

const BOOT: &str =
    "{\"event\":\"boot\",\"board\":\"test\",\"heap\":true,\"panel\":false,\"pin\":true}";
/// `123456`, padded as the card takes a PIN.
const PIN: &str = "313233343536ffff";
const CSR: &[u8] = include_bytes!("../../../crates/trusted-ca/fixtures/csr_good.der");
/// Where the buttons are on the panel.
const APPROVE: &str = "350 740";
const NEXT: &str = "412 648";

/// A clock that stands still, so that no session times out.
struct Clock;

impl TrustedClock for Clock {
    fn now_ms(&self) -> u64 {
        0
    }
    fn source(&self) -> &'static str {
        "test-clock"
    }
}

struct Serial;

impl SerialSource for Serial {
    fn random_64bit(&mut self) -> u64 {
        7
    }
}

/// A console over a card with the device's key and applications, as the
/// firmware builds it: without a Nostr key.
fn console() -> Console {
    let p256 = SoftwareBackend::import_key(1, "device-ca", &[7u8; 32]).unwrap();
    let mut ski = [0u8; 32];
    ski.copy_from_slice(&Sha256::digest(p256.public_key(1).unwrap().point));
    let audit = AuditTap::default();
    let terminal = standard_terminal(
        Box::new(p256),
        CaIdentity {
            name_der: build_name(&[
                (OID_O, "Trusted Terminal Device CA"),
                ("2.5.4.3", "Trusted Terminal Device CA"),
            ]),
            display: "Device CA (software key)".into(),
            key_id: 1,
            ski,
        },
        None,
        Box::new(Clock),
        Box::new(Serial),
        Box::new(audit.clone()),
    );
    let card = Card::new(terminal, "Device CA (software key)").unwrap();
    Console::new(card, audit, BOOT)
}

/// One line from the host, and the first line the device answered. As in
/// the firmware's loop, the display is redrawn when what it should show
/// changed: the pages are laid out and let go.
fn host(console: &mut Console, lines: &mut Lines, text: String) -> String {
    let said = lines.feed(format!("{text}\n").as_bytes(), console);
    console.redraw();
    said.lines().next().unwrap_or_default().to_string()
}

/// One tick of the device with nothing on the panel, and the redraw after.
fn tick(console: &mut Console) -> String {
    let said = console.tick(None);
    console.redraw();
    said
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A request that needs a review, and the review's pages read.
fn request(console: &mut Console, lines: &mut Lines, app: u8, mech: u8, payload: &[u8]) {
    assert!(host(
        console,
        lines,
        format!("A 8050{app:02x}{mech:02x}04{:08x}", payload.len())
    )
    .starts_with("R 9000"));
    for chunk in payload.chunks(255) {
        assert_eq!(
            host(
                console,
                lines,
                format!("A 80510000{:02x}{}", chunk.len(), hex(chunk))
            ),
            "R 9000"
        );
    }
    // The first page of the review begins with how many there are.
    let said = host(console, lines, "A 80520000".into());
    assert!(said.starts_with("R 9000 0") && &said[8..9] >= "1", "{said}");
}

/// A finger put down, left for some ticks, and lifted: what the device said
/// on the tick the lift was read.
fn tap(console: &mut Console, lines: &mut Lines, at: &str) -> String {
    assert_eq!(host(console, lines, format!("T {at}")), "");
    for _ in 0..6 {
        assert_eq!(tick(console), "", "nothing while the finger is down");
    }
    assert_eq!(host(console, lines, "T".into()), "");
    tick(console)
}

/// Commit, then fetch the result: how many bytes it was.
fn commit_and_fetch(console: &mut Console, lines: &mut Lines) -> usize {
    assert_eq!(host(console, lines, "A 80570000".into()), "R 9000");
    let said = host(console, lines, "A 80580000".into());
    let data = said.strip_prefix("R 9000 ").expect(&said);
    let length = u32::from_str_radix(&data[2..10], 16).unwrap();
    let mut got = 0;
    while got < length as usize {
        let said = host(
            console,
            lines,
            format!("A 8059{:02x}{:02x}", got >> 8, got & 0xff),
        );
        let data = said.strip_prefix("R 9000 ").expect(&said);
        got += data.len() / 2;
    }
    assert_eq!(got, length as usize);
    length as usize
}

#[test]
fn five_hundred_sessions_through_the_console_leave_its_heap_as_it_began() {
    let mut console = console();
    let mut lines = Lines::new();
    // Room for every round's count, made before the first.
    let mut heap = Vec::with_capacity(500);
    let mut manifest = b"SGNFW1".to_vec();
    manifest.extend_from_slice(&1u16.to_be_bytes());
    manifest.push(9);
    manifest.extend_from_slice(b"stm32f469");
    manifest.push(10);
    manifest.extend_from_slice(b"2026.12.19");
    manifest.extend_from_slice(&1024u64.to_be_bytes());
    manifest.extend_from_slice(&[0xCD; 32]);
    manifest.extend_from_slice(&7u64.to_be_bytes());

    assert!(console.redraw().is_some());
    for round in 0..500u32 {
        // The device is left alone for a while: the display is laid out on
        // every tick, and nothing may come of it.
        for _ in 0..20 {
            assert_eq!(tick(&mut console), "");
        }
        assert_eq!(host(&mut console, &mut lines, "B".into()), BOOT);
        assert!(host(&mut console, &mut lines, "S".into()).starts_with("{\"event\":\"status\""));
        assert_eq!(
            host(&mut console, &mut lines, "A 00A4040005F054545001".into()),
            "R 9000"
        );
        assert!(host(&mut console, &mut lines, format!("A 8020000008{PIN}")).starts_with("R 9000"));

        // A digest, refused until a tap approves it. What the device said
        // is let go at once: it is the test's, and its length grows with
        // the counters the audit names.
        let digest: [u8; 32] = Sha256::digest(round.to_be_bytes()).into();
        request(&mut console, &mut lines, 0x02, 0x02, &digest);
        assert_eq!(
            host(&mut console, &mut lines, "A 80570000".into()),
            "R 6982"
        );
        let out = tap(&mut console, &mut lines, APPROVE);
        assert!(
            out.ends_with("\"screen\":\"approved\"}\n"),
            "round {round}: {out}"
        );
        drop(out);
        assert_eq!(commit_and_fetch(&mut console, &mut lines), 64);

        // Every other round, a certificate: two pages, turned with a tap
        // and approved from the second. Then a manifest.
        if round % 2 == 0 {
            request(&mut console, &mut lines, 0x01, 0x01, CSR);
            assert!(host(&mut console, &mut lines, "A 80520100".into()).starts_with("R 9000"));
            assert!(
                tap(&mut console, &mut lines, NEXT).contains("\"page\":2"),
                "the page turned"
            );
            assert!(tap(&mut console, &mut lines, APPROVE).ends_with("\"screen\":\"approved\"}\n"));
            assert!(commit_and_fetch(&mut console, &mut lines) > 100);
            request(&mut console, &mut lines, 0x16, 0x01, &manifest);
            assert!(tap(&mut console, &mut lines, APPROVE).ends_with("\"screen\":\"approved\"}\n"));
            assert!(commit_and_fetch(&mut console, &mut lines) > 64);
        }

        // Leave as a host must, and come back.
        assert_eq!(
            host(&mut console, &mut lines, "A 805C0000".into()),
            "R 9000"
        );
        assert!(
            host(&mut console, &mut lines, "A 805002020400000020".into()).starts_with("R 6982")
        );
        assert!(host(&mut console, &mut lines, format!("A 8020000008{PIN}")).starts_with("R 9000"));
        assert!(matches!(console.card().ui, Screen::Idle { .. }));
        assert!(
            console.redraw().is_none(),
            "the idle screen was redrawn on the way"
        );

        heap.push(live());
    }

    // After the rounds in which whatever is made lazily is made, the same
    // number of bytes is live at the same point of every round.
    let settled = heap[2];
    if let Some(at) = heap[3..].iter().position(|&bytes| bytes != settled) {
        panic!(
            "after round {} the live bytes are {}, not {settled} as after round 2",
            at + 3,
            heap[at + 3]
        );
    }
}
