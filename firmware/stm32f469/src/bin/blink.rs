//! The bring-up binary: LD1 (PG6) blinks. It is the Renode boot-smoke lane's
//! image, and it keeps the toolchain, the link and the HAL exercised on a
//! program that touches none of the display hardware, which Renode does not
//! model.
//!
//! It says so on the console, the ST-LINK virtual COM port (USART3: PB10
//! sends, PB11 receives, 115200 8N1), and again every two seconds: a machine
//! without the LED can then tell that it came up, and that time passes for
//! it. A program counter inside the flash proves neither: a wait loop that
//! never ends has one too.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

/// Host builds only type-check the crate; there is no board to run.
#[cfg(not(target_os = "none"))]
fn main() {}

#[cfg(target_os = "none")]
extern crate alloc;

#[cfg(target_os = "none")]
#[path = "../heap.rs"]
mod heap;

#[cfg(target_os = "none")]
mod board {
    use alloc::format;
    use embassy_executor::Spawner;
    use embassy_stm32::gpio::{Level, Output, Speed};
    use embassy_stm32::usart::{self, Uart};
    use embassy_time::{Duration, Timer};
    use embedded_io::Write as _;
    use panic_halt as _;

    #[embassy_executor::main]
    async fn main(_spawner: Spawner) {
        // The timer's queue allocates.
        unsafe { crate::heap::init() };
        let p = embassy_stm32::init(embassy_stm32::Config::default());
        let mut console = Uart::new_blocking(p.USART3, p.PB11, p.PB10, usart::Config::default())
            .expect("the console UART");
        // The LED is on when low.
        let mut led = Output::new(p.PG6, Level::High, Speed::Low);
        let _ = console.write_all(b"signer-blink: up; LD1 (PG6) blinks every 500 ms\n");
        let mut alive = 1u32;
        loop {
            for _ in 0..4 {
                led.toggle();
                Timer::after(Duration::from_millis(500)).await;
            }
            let _ = console.write_all(format!("signer-blink: alive {alive}\n").as_bytes());
            alive += 1;
        }
    }
}
