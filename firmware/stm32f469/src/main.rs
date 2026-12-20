//! The trusted signer on the STM32F469I-DISCO. The device's side of its
//! console is in the library and tested on the host; this adds the board.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

/// Host builds only type-check the crate; there is no board to run.
#[cfg(not(target_os = "none"))]
fn main() {}

#[cfg(target_os = "none")]
extern crate alloc;

#[cfg(target_os = "none")]
mod board;
#[cfg(target_os = "none")]
mod heap;
