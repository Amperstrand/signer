//! The heap, in the on-chip SRAM.
//!
//! The terminal reserves a request's buffer when the request begins, so a
//! request of the largest size the card takes (64 KiB) holds that and one
//! copy of it while it is interpreted, and the policies admit nothing larger
//! than that. 192 KiB covers it with room. Key material stays in the chip:
//! the SDRAM behind the panel is only the frame buffer.

use linked_list_allocator::LockedHeap;

pub const HEAP_SIZE: usize = 192 * 1024;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

/// Zeroed by the start-up code, like the rest of `.bss`.
static mut REGION: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// # Safety
///
/// Call it once, before anything allocates.
pub unsafe fn init() -> bool {
    let start = &raw mut REGION as *mut u8;
    unsafe {
        ALLOCATOR.lock().init(start, HEAP_SIZE);
        // Make sure the allocator hands out memory it keeps: a pattern
        // written through it has to read back.
        let mut probe = alloc::vec![0u8; HEAP_SIZE / 2];
        for (index, byte) in probe.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        probe
            .iter()
            .enumerate()
            .all(|(index, &byte)| byte == (index % 251) as u8)
    }
}
