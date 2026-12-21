// The bootloader: embassy's own STM32 bootloader example, with the chip changed,
// the swap confined to the chip's 128 KiB erase region, and three lines added to
// say what it decided.
#![no_std]
#![no_main]

use core::cell::RefCell;
use cortex_m_rt::{entry, exception};
use embassy_boot_stm32::*;
use embassy_stm32::flash::{Flash, FlashBank, get_flash_regions};
use embassy_sync::blocking_mutex::Mutex;

/// The erase size of the region the swap lives in.
const PAGE: u32 = 128 * 1024;

fn say(tx: &mut embassy_stm32::usart::UartTx<'static, embassy_stm32::mode::Blocking>, text: &str) {
    let _ = tx.blocking_write(text.as_bytes());
}

#[entry]
fn main() -> ! {
    let p = embassy_stm32::init(Default::default());
    let mut tx =
        embassy_stm32::usart::UartTx::new_blocking(p.USART3, p.PB10, Default::default()).unwrap();
    let layout = Flash::new_blocking(p.FLASH).into_blocking_regions();
    let flash = Mutex::new(RefCell::new(layout.bank1_region3));
    let config = BootLoaderConfig::from_linkerfile_blocking(&flash, &flash, &flash);
    let active_offset = config.active.offset();
    let bl = match BootLoader::try_prepare::<_, _, _, 2048>(config) {
        Ok(bl) => bl,
        Err(_) => {
            say(
                &mut tx,
                "BOOTLOADER: cannot prepare the swap (flash error or bad state)\n",
            );
            let _ = tx.blocking_flush();
            loop {}
        }
    };
    // `prepare_boot` reports the state it found, which is `Swap` both when it
    // swapped an update in and when it swapped the old application back; the
    // application tells the two apart from the state partition afterwards.
    say(
        &mut tx,
        match bl.state {
            State::Boot => "BOOTLOADER: nothing to do, booting the application\n",
            State::Swap => {
                "BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one\n"
            }
            State::Revert => "BOOTLOADER: a revert is pending, booting the application\n",
            State::DfuDetach => "BOOTLOADER: asked to stay in the bootloader for an update\n",
        },
    );
    let _ = tx.blocking_flush();
    // The application starts at the active partition, inside the swap region.
    let region = get_flash_regions()
        .iter()
        .find(|r| r.bank == FlashBank::Bank1 && r.erase_size == PAGE)
        .expect("bank 1 has a 128 KiB region");
    unsafe { bl.load(region.base() + active_offset) }
}

#[unsafe(no_mangle)]
#[cfg_attr(target_os = "none", unsafe(link_section = ".HardFault.user"))]
unsafe extern "C" fn HardFault() {
    cortex_m::peripheral::SCB::sys_reset();
}

#[exception]
unsafe fn DefaultHandler(_: i16) -> ! {
    cortex_m::peripheral::SCB::sys_reset();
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
