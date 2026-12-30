//! The TCP card surface serves several connections at once. A host that
//! keeps a session open (a PKCS#11 module holds one per login) must not block
//! another; all connections still talk to the same card.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use trusted_sim::{spawn_card_surface, Sim, PROFILE_AID, SIM_PIN};

/// A directory for a test's fixtures and audit log, removed on the way out
/// whether the test passed or panicked. It is what `tempfile` does, in a
/// few lines: two tests need it, and nothing more of it.
struct Work(std::path::PathBuf);

impl Work {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("signer-surface-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn exchange(stream: &mut TcpStream, apdu: &[u8]) -> u16 {
    // One write, as a host should send a card message: see
    // `an_apdu_is_answered_at_once`.
    let mut msg = Vec::with_capacity(3 + apdu.len());
    msg.extend_from_slice(&((1 + apdu.len()) as u16).to_be_bytes());
    msg.push(0x01);
    msg.extend_from_slice(apdu);
    stream.write_all(&msg).unwrap();
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).unwrap();
    let mut body = vec![0u8; u16::from_be_bytes(header) as usize];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(body.pop(), Some(0x81), "response marker");
    u16::from_be_bytes([body[body.len() - 2], body[body.len() - 1]])
}

fn select() -> Vec<u8> {
    let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, PROFILE_AID.len() as u8];
    apdu.extend_from_slice(&PROFILE_AID);
    apdu
}

fn verify(pin: &str) -> Vec<u8> {
    let mut data = pin.as_bytes().to_vec();
    data.resize(8, 0xFF);
    let mut apdu = vec![0x80, 0x20, 0x00, 0x00, 8];
    apdu.extend_from_slice(&data);
    apdu
}

/// An answer used to go out as two writes, the length and then the body,
/// and the second waited on Nagle's algorithm for the client's delayed
/// acknowledgement of the first: about 40 ms for every APDU, two hundred
/// times longer than the answer took to make. Fifty round trips must take
/// far less than the two seconds that cost.
#[test]
fn an_apdu_is_answered_at_once() {
    let dir = Work::new("prompt");
    let sim = Arc::new(Mutex::new(
        Sim::new(
            dir.0.join("fixtures").to_str().unwrap(),
            dir.0.join("audit.jsonl").to_str().unwrap(),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn_card_surface(listener, sim);

    let mut host = connect(port);
    let started = std::time::Instant::now();
    for _ in 0..50 {
        assert_eq!(exchange(&mut host, &select()), 0x9000);
    }
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(500),
        "fifty APDUs took {took:?}"
    );
}

#[test]
fn an_idle_connection_does_not_block_another() {
    let dir = Work::new("idle");
    let sim = Arc::new(Mutex::new(
        Sim::new(
            dir.0.join("fixtures").to_str().unwrap(),
            dir.0.join("audit.jsonl").to_str().unwrap(),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn_card_surface(listener, sim);

    // Opened first and then left alone, as a logged-in PKCS#11 session is.
    let mut idle = connect(port);
    let mut active = connect(port);

    assert_eq!(exchange(&mut active, &select()), 0x9000);
    assert_eq!(exchange(&mut active, &verify(SIM_PIN)), 0x9000);

    // Both connections reach the same card: the PIN verified on one counts
    // for the other.
    assert_eq!(exchange(&mut idle, &select()), 0x9000);
    let begin = [0x80, 0x50, 0x02, 0x02, 0x04, 0x00, 0x00, 0x00, 0x20];
    assert_eq!(exchange(&mut idle, &begin), 0x9000);

    drop(active);
    drop(idle);
}

/// A simulator of the test's own, on a port it is told.
fn simulator(name: &str) -> (Work, u16) {
    let dir = Work::new(name);
    let sim = Arc::new(Mutex::new(
        Sim::new(
            dir.0.join("fixtures").to_str().unwrap(),
            dir.0.join("audit.jsonl").to_str().unwrap(),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn_card_surface(listener, sim);
    (dir, port)
}

/// Read one whole answer off the stream: its length, then its body.
fn answer(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).unwrap();
    let mut body = vec![0u8; u16::from_be_bytes(header) as usize];
    stream.read_exact(&mut body).unwrap();
    body
}

/// The surface reads a frame only as the simulator writes one: a two-byte
/// length, then that many bytes. A frame it cannot read whole ends its
/// connection, with nothing answered, and nothing else: the next connection
/// finds the card as it was.
#[test]
fn a_frame_that_cannot_be_read_whole_ends_its_connection_and_nothing_else() {
    let (_dir, port) = simulator("frames");
    // Each message a host can send that ends before its length says, or
    // says nothing: closed by the simulator, with no answer on the way out.
    let closed = |name: &str, send: &[u8]| {
        let mut host = connect(port);
        host.write_all(send).unwrap();
        host.shutdown(Shutdown::Write).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(host.read(&mut byte).unwrap(), 0, "{name}: {send:02x?}");
    };
    closed("the largest length, then nothing", &[0xFF, 0xFF]);
    closed("a length of no bytes", &[0x00, 0x00]);
    closed("half a length", &[0x00]);
    closed("five named, one sent", &[0x00, 0x05, 0x01]);
    closed("one named, none sent", &[0x00, 0x01]);
    closed(
        "the kind of a message, cut from its APDU",
        &[0x00, 0x06, 0x01, 0x80, 0x5A],
    );
    // Messages that are read whole and answered: a kind the surface does
    // not know, a reset, an APDU of no bytes, and the largest frame a
    // length can name, carrying an APDU longer than its Lc says.
    let said = |send: &[u8], expected: &[u8]| {
        let mut host = connect(port);
        host.write_all(send).unwrap();
        assert_eq!(
            answer(&mut host),
            expected,
            "{:02x?}",
            &send[..send.len().min(8)]
        );
    };
    said(&[0x00, 0x01, 0x03], &[0x81]);
    said(&[0x00, 0x01, 0x02], &[0x81]);
    said(&[0x00, 0x01, 0x01], &[0x6E, 0x00, 0x81]);
    let mut largest = vec![0xFF, 0xFF, 0x01, 0x80, 0x5A, 0x00, 0x00, 0x00];
    largest.resize(2 + 65_535, 0x00);
    said(&largest, &[0x67, 0x00, 0x81]);
    // The card is where it was: not selected, and answering.
    let mut host = connect(port);
    assert_eq!(exchange(&mut host, &select()), 0x9000);
}
