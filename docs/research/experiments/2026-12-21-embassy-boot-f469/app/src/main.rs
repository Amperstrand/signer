// The application, built twice. v1 asks for the image in the DFU slot to be
// swapped in; v2 is that image, on trial. v2 does not confirm itself, so the
// bootloader swaps v1 back; v1 then confirms itself and stays.
#![no_std]
#![no_main]

use core::cell::RefCell;
use cortex_m_rt::entry;
use embassy_boot_stm32::*;
use embassy_stm32::flash::{Flash, WRITE_SIZE};
use embassy_sync::blocking_mutex::Mutex;

type Tx = embassy_stm32::usart::UartTx<'static, embassy_stm32::mode::Blocking>;

fn say(tx: &mut Tx, text: &str) {
    let _ = tx.blocking_write(text.as_bytes());
    let _ = tx.blocking_flush();
}

/// Start again from the bootloader. On the chip this would be
/// `SCB::sys_reset()`, which fetches the vector table through the boot
/// alias at address 0; Renode's F4 platform has nothing at 0, so a software
/// reset halts the emulated CPU. Jumping to the bootloader's vector table is
/// the same boot path minus the reset.
fn reboot() -> ! {
    // Let the last character leave the wire.
    for _ in 0..400_000 {
        cortex_m::asm::nop();
    }
    const BOOTLOADER: u32 = 0x0800_0000;
    let p = unsafe { cortex_m::Peripherals::steal() };
    unsafe { p.SCB.vtor.write(BOOTLOADER) };
    unsafe { cortex_m::asm::bootload(BOOTLOADER as *const u32) }
}

#[entry]
fn main() -> ! {
    let p = embassy_stm32::init(Default::default());
    let mut tx =
        embassy_stm32::usart::UartTx::new_blocking(p.USART3, p.PB10, Default::default()).unwrap();
    let layout = Flash::new_blocking(p.FLASH).into_blocking_regions();
    let flash = Mutex::new(RefCell::new(layout.bank1_region3));
    // What the bootloader decided, read from the state partition.
    // The buffers must be exactly the flash's write size, and aligned: this
    // is asserted, and a wrong size is a panic at run time.
    let mut state_buf = AlignedBuffer([0u8; WRITE_SIZE]);
    let config = FirmwareUpdaterConfig::from_linkerfile_blocking(&flash, &flash);
    let mut state = BlockingFirmwareState::from_config(config, state_buf.as_mut());
    let seen = state.get_state().unwrap();

    #[cfg(not(feature = "v2"))]
    {
        // The state tells v1 why it is running: `Swap` when it is the new image
        // on trial (never, for v1), `Revert` when the trial of the other image
        // was not confirmed and the bootloader swapped v1 back, and anything
        // else on an ordinary boot.
        match seen {
            State::Revert => {
                say(
                    &mut tx,
                    "APPLICATION v1: I am back: the trial was not confirmed and the bootloader reverted to me\n",
                );
                state.mark_booted().unwrap();
                say(
                    &mut tx,
                    "APPLICATION v1: I confirm myself; nothing more to do\n",
                );
                loop {}
            }
            _ => {
                say(
                    &mut tx,
                    "APPLICATION v1: running for the first time; marking the DFU slot as an update and starting again from the bootloader\n",
                );
                let mut updater_buf = AlignedBuffer([0u8; WRITE_SIZE]);
                let updater_config =
                    FirmwareUpdaterConfig::from_linkerfile_blocking(&flash, &flash);
                let mut updater =
                    BlockingFirmwareUpdater::new(updater_config, updater_buf.as_mut());
                updater.mark_updated().unwrap();
                reboot()
            }
        }
    }

    #[cfg(feature = "v2")]
    {
        match seen {
            State::Swap => say(
                &mut tx,
                "APPLICATION v2: TRIAL boot, after the swap; I do not confirm myself, and start again from the bootloader\n",
            ),
            _ => say(&mut tx, "APPLICATION v2: running\n"),
        }
        reboot()
    }
}

/// A panic leaves its line number where the emulator can read it: a word of
/// SRAM above the 128 KiB the linker scripts give the programs, so that no
/// stack or data ever lands on it; 0xDEAD in the high half marks it.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let line = info.location().map_or(0, |at| at.line());
    unsafe { core::ptr::write_volatile(0x2002_FF00 as *mut u32, 0xDEAD_0000 | line) };
    loop {}
}
