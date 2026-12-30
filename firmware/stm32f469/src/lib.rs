//! The trusted signer's firmware.
//!
//! [`protocol`] is the device's side of its serial console around a
//! `trusted_card::Card`, and [`device`] makes that card: its key from the
//! device's generator, read through the checks the chip's manual leaves to
//! software, and the audit record of that. Neither has hardware in it;
//! both are tested on the host. The binary adds the board: the console
//! UART, the panel, the touch controller and the registers of the RNG of
//! the STM32F469I-DISCO.
#![cfg_attr(target_os = "none", no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod device;
pub mod protocol;
