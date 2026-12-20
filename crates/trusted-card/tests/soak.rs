//! The card over time: a thousand rounds of signing on one card, with the
//! live heap counted.
//!
//! `tests/hardware/renode/soak.py` does the same under Renode, where 150
//! rounds take a quarter of an hour and a leak shows only once it has
//! exhausted the heap. Here the rounds take a moment, and the allocator
//! counts what is live: a leak of a few bytes per session, which would
//! take some two thousand signatures to kill a device with a 192 KiB heap,
//! is seen after a handful of rounds. This file runs as a process of its
//! own, so what is counted is the card's and this test's, and nothing else.
//!
//! The allocator below wraps the system allocator, as the example in the
//! documentation of `GlobalAlloc` does, and counts what passes through. It
//! is here rather than `dhat`, the heap profiler the ecosystem uses,
//! because this test needs one number to assert on, and nothing to
//! investigate with.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use common::*;
use sha2::{Digest, Sha256};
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

#[test]
fn a_thousand_rounds_leave_the_card_and_its_heap_as_they_began() {
    let mut h = Harness::new();
    let manifest = firmware_manifest();
    h.open();
    // Room for every round's count, made before the first: a vector that
    // grew would be counted, and it is not the card's.
    let mut heap = Vec::with_capacity(1000);
    let (mut signs, mut approvals) = (0, 0);

    for round in 0..1000u32 {
        // A digest, verified with the backend's own verifier.
        let digest: [u8; 32] = Sha256::digest(round.to_be_bytes()).into();
        assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
        assert_eq!(h.chunk(&digest).unwrap(), vec![0x90, 0x00]);
        assert_eq!(h.review().unwrap()[0], 1);
        assert_eq!(h.commit().unwrap_err(), 0x6982);
        h.approve();
        assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
        let raw = h.fetch_result().unwrap();
        assert_eq!(raw.len(), 64, "round {round}");
        assert!(
            h.card.terminal.backend().verify(1, &digest, &raw).unwrap(),
            "round {round}"
        );
        drop(raw);

        // Every third round, a certificate and a manifest.
        if round % 3 == 0 {
            for (app, mech, payload, at_least) in
                [(0x01, 0x01, CSR, 100), (0x16, 0x01, &manifest[..], 65)]
            {
                assert_eq!(
                    h.begin(app, mech, payload.len()).unwrap()[4..],
                    [0x90, 0x00]
                );
                for chunk in payload.chunks(255) {
                    assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
                }
                assert_eq!(*h.review().unwrap().last().unwrap(), 0x00);
                assert_eq!(h.commit().unwrap_err(), 0x6982);
                h.approve();
                assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
                let result = h.fetch_result().unwrap();
                assert!(result.len() >= at_least, "round {round}, app {app:02x}");
            }
        }

        // Leave as a host must: the logout ends the result, the session
        // and the login, and the PIN is needed again.
        assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap(), vec![0x90, 0x00]);
        assert_eq!(h.result_len().unwrap_err(), 0x6985);
        assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
        assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);

        // Count the audit, and let it go: the log is the test's, and it
        // must not be what grows.
        let lines = h.log.take();
        signs += lines
            .iter()
            .filter(|line| line.contains(r#""op":"sign""#))
            .count();
        approvals += lines
            .iter()
            .filter(|line| line.contains(r#""op":"approve""#))
            .count();
        drop(lines);
        heap.push(live());
    }

    // As it began: idle and logged in, with nothing left to fetch.
    assert!(matches!(h.card.ui, Screen::Idle { .. }));
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap(), vec![0x90, 0x00]);

    // One approval for every signature, and a signature for every request
    // that was approved.
    assert_eq!(signs, 1000 + 334 * 2);
    assert_eq!(approvals, signs);

    // The heap, read at the same point of every round: after the first two
    // rounds, in which whatever is made lazily is made, the same number of
    // bytes is live each time. (This found one thing: the card emptied its
    // last result with `Vec::clear`, which keeps the allocation, and held
    // a buffer whose size followed the last result.)
    let settled = heap[2];
    if let Some(at) = heap[3..].iter().position(|&bytes| bytes != settled) {
        panic!(
            "after round {} the live bytes are {}, not {settled} as after round 2",
            at + 3,
            heap[at + 3]
        );
    }
    assert_eq!(heap.len(), 1000);
}
