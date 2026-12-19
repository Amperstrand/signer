//! STM32F469I-DISCO bring-up smoke test.
//!
//! This binary only blinks LD1 (PG6). It proves the toolchain, the HAL
//! dependency, and the board link script. It does **not** yet wire the
//! trusted terminal, USB/CCID, the LCD, or key storage; see
//! `docs/board-bringup.md` and `docs/roadmap.md`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
use cortex_m::peripheral::Peripherals;
#[cfg(target_os = "none")]
use cortex_m_rt::entry;
#[cfg(target_os = "none")]
use panic_halt as _;
#[cfg(target_os = "none")]
use stm32f4xx_hal::{pac, prelude::*, rcc};

#[cfg(target_os = "none")]
#[entry]
fn main() -> ! {
    let dp = pac::Peripherals::take().unwrap();
    let cp = Peripherals::take().unwrap();

    let mut rcc = dp.RCC.freeze(rcc::Config::hse(8.MHz()).sysclk(180.MHz()));
    let mut delay = cp.SYST.delay(&rcc.clocks);

    let gpiog = dp.GPIOG.split(&mut rcc);
    let mut led = gpiog.pg6.into_push_pull_output();

    loop {
        led.set_high();
        delay.delay_ms(500);
        led.set_low();
        delay.delay_ms(500);
    }
}

/// Host builds only type-check the firmware crate; there is no board to run.
#[cfg(not(target_os = "none"))]
fn main() {}
