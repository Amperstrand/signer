//! The counting allocator the soaks share, written once.
//!
//! The trusted-card soak and the firmware soak both count the bytes live
//! in a process of their own, and the allocator they do it with is this
//! file, included by `#[path]` from both: it wraps the system allocator
//! as the documentation of `GlobalAlloc` shows, and keeps one number to
//! assert on. It is here rather than `dhat`, the heap profiler the
//! ecosystem uses, for the reason both soaks recorded when they were
//! written: a soak needs one number to assert on, and nothing to
//! investigate with. A leak of a few bytes per session is seen after a
//! handful of rounds here; under a profiler it is a report to read.
//!
//! Each soak runs as a process of its own, so what is counted is the
//! device code's allocations and that test's, and nothing else.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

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

/// The bytes live right now, under the counting allocator.
pub fn live() -> usize {
    LIVE.load(Relaxed)
}
