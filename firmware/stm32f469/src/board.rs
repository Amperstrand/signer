//! The board: what the signer needs from the STM32F469I-DISCO.
//!
//! - The console, on the ST-LINK virtual COM port (USART3: PB10 sends, PB11
//!   receives, 115200 8N1). It comes up first, so that every step after it
//!   can report, a panic included. It is where a host's lines come from and
//!   where what the device says goes ([`signer_firmware::protocol`]).
//! - The hardware RNG: the device's key is made from it at every boot, and
//!   it feeds the serial numbers.
//! - With the `panel` feature, the display (480×800 over DSI, scanned from
//!   SDRAM) and the FT6X06 touch controller. The display is drawn by
//!   `trusted-display`, and the touch samples go to its tap recognition. The
//!   order of bring-up and the parts' settings follow specte-rs, which runs
//!   on this board with the same board support package. If the SDRAM fails
//!   its test, the device says so on the console and offers no card: there
//!   is nothing to approve on. If the display or the touch controller does
//!   not answer, the package's own error is reported the same way.
//!
//! The device has no wall clock: its clock counts from boot, and what it
//! writes says so. It has no PIN unless the image was built with one
//! (`SIGNER_PIN`); without one it refuses everything, and says why.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use core::cell::RefCell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_executor::Spawner;
use embassy_futures::select::{select, Either};
use embassy_stm32::gpio::{Level, Output, Speed};
use embassy_stm32::rng::Rng;
use embassy_stm32::usart::{self, BufferedUart};
use embassy_stm32::{bind_interrupts, peripherals};
use embassy_time::{Duration, Instant, Ticker};
use embedded_io_async::{Read as _, Write as _};
use sha2::{Digest, Sha256};
use signer_firmware::protocol::{AuditTap, Console, Lines};
use static_cell::StaticCell;
use trusted_backend::SoftwareBackend;
use trusted_ca::{build_name, CaIdentity, OID_O};
use trusted_card::{standard_terminal, Card};
use trusted_core::app::SerialSource;
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
#[cfg(feature = "panel")]
use trusted_display::Page;
use zeroize::Zeroizing;

bind_interrupts!(struct Irqs {
    USART3 => usart::BufferedInterruptHandler<peripherals::USART3>;
    HASH_RNG => embassy_stm32::rng::InterruptHandler<peripherals::RNG>;
});

/// Set once the console is configured, so a panic does not wait on a
/// peripheral that was never started.
static CONSOLE_UP: AtomicBool = AtomicBool::new(false);

/// The device's PIN, fixed when the image was built. A device without one
/// refuses everything.
const PIN: Option<&str> = option_env!("SIGNER_PIN");

/// What the review and the idle screen call the CA.
const CA: &str = "Device CA (software key, new at every boot)";

/// How often the touch controller is read, and so how long a sample lasts
/// for [`Pointer`].
const POLL: Duration = Duration::from_millis(20);

type ConsoleTx = embassy_stm32::usart::BufferedUartTx<'static>;
type ConsoleRx = embassy_stm32::usart::BufferedUartRx<'static>;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    if CONSOLE_UP.load(Ordering::Relaxed) {
        // A fixed buffer: a panic has no heap to use.
        let mut line = Line([0; 192]);
        let _ = write!(line, "[signer-firmware] panic: {info}");
        // The console's own interrupt handler must not touch the UART while
        // this does.
        cortex_m::interrupt::free(|_| put_raw(line.bytes()));
    }
    loop {
        cortex_m::asm::wfi()
    }
}

/// A line being written, in a fixed buffer. Text beyond the buffer is lost,
/// as a whole: better than a panic in the panic handler.
struct Line([u8; 192]);

impl Line {
    fn bytes(&self) -> &[u8] {
        let end = self.0.iter().position(|&b| b == 0).unwrap_or(self.0.len());
        &self.0[..end]
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.0.iter().position(|&b| b == 0).unwrap_or(self.0.len());
        let room = self.0.len() - end;
        let take = s.len().min(room);
        self.0[end..end + take].copy_from_slice(&s.as_bytes()[..take]);
        Ok(())
    }
}

/// Write bytes by polling the console's registers, ending the line. No
/// driver and no interrupt, so it is the one way to speak after a panic.
/// Each wait is bounded: a console that is not there must not hang this.
fn put_raw(bytes: &[u8]) {
    let uart = stm32_metapac::USART3;
    for &byte in bytes.iter().chain(b"\r\n") {
        for _ in 0..200_000 {
            if uart.sr().read().txe() {
                break;
            }
        }
        uart.dr().write(|w| w.set_dr(byte as u16));
    }
    for _ in 0..200_000 {
        if uart.sr().read().tc() {
            break;
        }
    }
}

/// The device's clock: the time since it was started. It is no wall clock,
/// and every audit record it stamps says so.
struct Uptime {
    since: Instant,
}

impl TrustedClock for Uptime {
    fn now_ms(&self) -> u64 {
        Instant::now().duration_since(self.since).as_millis()
    }
    fn source(&self) -> &'static str {
        "firmware-uptime-no-rtc"
    }
}

/// Serial numbers from the chip's random generator.
struct Serial(RefCell<Rng<'static, peripherals::RNG>>);

impl SerialSource for Serial {
    fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
        let mut bytes = [0u8; 8];
        self.0.borrow_mut().fill_bytes(&mut bytes);
        Ok(u64::from_be_bytes(bytes))
    }
}

/// Make the device's card: a P-256 key from the hardware RNG, protected by
/// `pin`, and the applications that need no Nostr key.
fn device(
    mut rng: Rng<'static, peripherals::RNG>,
    pin: &str,
    audit: AuditTap,
) -> Result<Card, &'static str> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut seed[..]);
    let backend = SoftwareBackend::import_key_with_pin(1, "device-ca", &seed, pin)
        .map_err(|_| "the device key could not be made")?;
    let public = backend
        .public_key(1)
        .map_err(|_| "the device key has no public half")?;
    let mut ski = [0u8; 32];
    ski.copy_from_slice(&Sha256::digest(&public.point));
    let identity = CaIdentity {
        name_der: build_name(&[
            (OID_O, "Trusted Terminal Device CA"),
            ("2.5.4.3", "Trusted Terminal Device CA"),
        ]),
        display: CA.into(),
        key_id: 1,
        ski,
    };
    let terminal = standard_terminal(
        Box::new(backend),
        identity,
        None,
        Box::new(Uptime {
            since: Instant::now(),
        }),
        Box::new(Serial(RefCell::new(rng))),
        Box::new(audit),
    );
    Card::new(terminal, CA).map_err(|_| "the device's keys could not be listed")
}

/// Write text to the console in pieces that fit its buffer, each one waited
/// for before the next: a piece the buffer cannot take is refused, and
/// nothing would ever wake a writer that waits for room.
async fn say(tx: &mut ConsoleTx, text: &str) -> Result<(), ()> {
    for piece in text.as_bytes().chunks(256) {
        let sent = match tx.write_all(piece).await {
            Ok(()) => tx.flush().await,
            Err(e) => Err(e),
        };
        if sent.is_err() {
            return Err(());
        }
    }
    Ok(())
}

/// Report why the device cannot offer its card, then stay up, blinking: a
/// device with nothing to sign must still be visibly alive. It goes on
/// answering anything it is sent with the same line, so that a console
/// opened after it booted learns why there is no card.
async fn refuse(tx: &mut ConsoleTx, rx: &mut ConsoleRx, led: &mut Output<'static>, why: &str) -> ! {
    let line = format!("{{\"event\":\"fatal\",\"why\":\"{why}\"}}\n");
    let _ = say(tx, &line).await;
    let mut ticker = Ticker::every(Duration::from_millis(1000));
    let mut chunk = [0u8; 16];
    loop {
        match select(rx.read(&mut chunk), ticker.next()).await {
            // One answer per line, whatever the line: the console is a line
            // protocol, and how a line arrives in pieces is not its business.
            Either::First(Ok(n)) => {
                for _ in chunk[..n].iter().filter(|&&byte| byte == b'\n') {
                    let _ = say(tx, &line).await;
                }
            }
            Either::First(Err(_)) | Either::Second(()) => led.toggle(),
        }
    }
}

/// With the `panel` feature: the display and the touch controller.
#[cfg(feature = "panel")]
struct Panel {
    display: embassy_stm32f469i_disco::DisplayCtrl<'static>,
    touch: embassy_stm32f469i_disco::TouchCtrl,
}

#[cfg(feature = "panel")]
impl Panel {
    /// Where a finger is, if one is down. The controller's filter has
    /// already dropped the phantom touches at the edges of the screen.
    fn touch(&mut self) -> Option<(u16, u16)> {
        self.touch.get_touch().ok().flatten().map(|p| (p.x, p.y))
    }

    /// Draw a page on the panel.
    fn draw(&mut self, page: &Page) {
        let mut frame = self.display.fb();
        trusted_display::draw(page, &mut frame);
    }
}

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    // Before anything allocates.
    let heap_ok = unsafe { crate::heap::init() };

    // The panel needs the clocks its preset sets up; without it the chip
    // runs on its internal oscillator.
    #[cfg(feature = "panel")]
    let p = embassy_stm32::init(embassy_stm32f469i_disco::config_180());
    #[cfg(not(feature = "panel"))]
    let p = embassy_stm32::init(embassy_stm32::Config::default());

    // The console comes first: every step after it can report.
    static TX: StaticCell<[u8; 1024]> = StaticCell::new();
    static RX: StaticCell<[u8; 1024]> = StaticCell::new();
    let mut config = usart::Config::default();
    config.baudrate = 115_200;
    let uart = BufferedUart::new(
        p.USART3,
        p.PB11,
        p.PB10,
        TX.init([0; 1024]),
        RX.init([0; 1024]),
        Irqs,
        config,
    )
    .expect("the console UART");
    CONSOLE_UP.store(true, Ordering::Relaxed);
    let (mut tx, mut rx) = uart.split();
    // The green LED (PG6) is on when low; it blinks while the firmware runs.
    let mut led = Output::new(p.PG6, Level::High, Speed::Low);

    // The panel: SDRAM first (the display scans it), then the display, then
    // the touch controller, which is powered from the display module. If
    // the SDRAM fails its test there is no trusted display to approve on,
    // and the device says so before it builds anything on that memory.
    #[cfg(feature = "panel")]
    let (mut panel, touch) = {
        use embassy_stm32f469i_disco::{
            sdram_init, BoardHint, DisplayCtrl, EdgeFilter, TouchCtrl, FB_HEIGHT, FB_WIDTH,
        };
        let mut sdram = sdram_init!(p);
        if !sdram.test_quick() {
            refuse(
                &mut tx,
                &mut rx,
                &mut led,
                "the SDRAM behind the display failed its test",
            )
            .await;
        }
        let bytes = sdram.into_bytes();
        const FRAME: usize = FB_WIDTH as usize * FB_HEIGHT as usize * 4;
        let (frame, _behind) = bytes.split_at_mut(FRAME);
        let display = DisplayCtrl::try_new(
            frame,
            p.LTDC,
            p.DSIHOST,
            p.PJ2,
            p.PH7,
            BoardHint::ForceNt35510,
        )
        .expect("display init");
        let i2c = embassy_stm32::i2c::I2c::new_blocking(
            p.I2C1,
            p.PB8,
            p.PB9,
            embassy_stm32::i2c::Config::default(),
        );
        let mut touch = TouchCtrl::new(i2c).with_filter(EdgeFilter::default_ft6x06());
        // The FT62XX family answers 0x11 to the vendor register; the chip
        // models are the FT6206, the FT6236 and the FT6336U.
        let answered = matches!(
            (touch.read_vendor_id(), touch.read_chip_model()),
            (Ok(0x11), Ok(0x06 | 0x36 | 0x64))
        );
        (Panel { display, touch }, answered)
    };

    // The device's PIN is fixed when the image is built. Without one there
    // is no card to offer.
    let audit = AuditTap::default();
    let pin = match PIN {
        Some(pin) if (4..=8).contains(&pin.len()) && pin.bytes().all(|b| b != 0 && b != 0xFF) => {
            Ok(pin)
        }
        Some(_) => Err("SIGNER_PIN must be 4 to 8 bytes, none of them 00 or FF"),
        None => Err("built without SIGNER_PIN, so the device has no PIN"),
    };
    let made = pin.and_then(|pin| device(Rng::new(p.RNG, Irqs), pin, audit.clone()));
    let mut boot = format!(
        "{{\"event\":\"boot\",\"board\":\"STM32F469I-DISCO\",\"version\":\"{}\",\"profile\":\"{}\",\"heap\":{},\"panel\":{},\"pin\":{}",
        env!("CARGO_PKG_VERSION"),
        if cfg!(debug_assertions) { "debug" } else { "release" },
        heap_ok,
        cfg!(feature = "panel"),
        made.is_ok(),
    );
    #[cfg(feature = "panel")]
    let _ = write!(boot, ",\"touch\":{touch}");
    boot.push('}');
    boot.push('\n');
    let _ = say(&mut tx, &boot).await;

    let mut console = match made {
        Ok(card) => Console::new(card, audit, &boot),
        Err(why) => refuse(&mut tx, &mut rx, &mut led, why).await,
    };

    let mut lines = Lines::new();
    let mut ticker = Ticker::every(POLL);
    let mut chunk = [0u8; 64];
    let mut ticks: u32 = 0;
    loop {
        let out = match select(rx.read(&mut chunk), ticker.next()).await {
            Either::First(Ok(n)) => lines.feed(&chunk[..n], &mut console),
            Either::First(Err(_)) => String::from("E console\n"),
            Either::Second(()) => {
                ticks = ticks.wrapping_add(1);
                if ticks.is_multiple_of(25) {
                    led.toggle();
                }
                #[cfg(feature = "panel")]
                let hardware = panel.touch();
                #[cfg(not(feature = "panel"))]
                let hardware: Option<(u16, u16)> = None;
                console.tick(hardware)
            }
        };
        // What the display should show changed: draw it, on the page the
        // user is on. Without a panel there is nothing to draw; the change
        // is still taken, so that it is not reported twice.
        #[cfg(feature = "panel")]
        if let Some(pages) = console.redraw() {
            let index = console.card().ui.page().min(pages.len() - 1);
            panel.draw(&pages[index]);
        }
        #[cfg(not(feature = "panel"))]
        let _ = console.redraw();

        if !out.is_empty() {
            let _ = say(&mut tx, &out).await;
        }
    }
}
