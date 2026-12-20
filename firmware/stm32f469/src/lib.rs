//! The trusted signer's firmware.
//!
//! [`protocol`] is the device's side of its serial console around a
//! `trusted_card::Card`. It has no hardware in it and is tested on the host.
//! The binary adds the board: the console UART, the panel, the touch
//! controller and the hardware RNG of the STM32F469I-DISCO.
#![cfg_attr(target_os = "none", no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod protocol;
