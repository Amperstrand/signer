//! Host client for `trusted-sim`.
//!
//! The simulator exposes two surfaces: a TCP card surface (VPCD-shaped
//! framing plus a prototype `0x81` marker) and a JSON console on stdin/stdout
//! that stands in for the trusted local UI. This crate drives both so a CLI
//! or test can act as the untrusted host while approval remains a local
//! console event.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

pub const PROFILE_AID: [u8; 5] = [0xF0, 0x54, 0x54, 0x50, 0x01];
pub const SIM_PIN: &str = "123456";

pub const INS_BEGIN: u8 = 0x50;
pub const INS_CHUNK: u8 = 0x51;
pub const INS_REVIEW: u8 = 0x52;
pub const INS_COMMIT: u8 = 0x57;
pub const INS_RESULT_LEN: u8 = 0x58;
pub const INS_RESULT_CHUNK: u8 = 0x59;
pub const INS_STATUS: u8 = 0x5A;
pub const INS_PUBKEY: u8 = 0x5B;
pub const INS_DEAUTH: u8 = 0x5C;
pub const INS_VERIFY: u8 = 0x20;
pub const INS_SELECT: u8 = 0xA4;

/// Status word of a completed command.
pub const SW_OK: u16 = 0x9000;

/// Profile application and mechanism codes, exactly as the device defines
/// them (`trusted_core::content::AppId` and `trusted_core::backend::Mechanism`).
/// A session is addressed by one of each.
pub const APP_CA_ISSUANCE: u8 = 0x01;
pub const MECH_ECDSA_SHA256: u8 = 0x01;
pub const APP_RAW_DIGEST: u8 = 0x02;
pub const MECH_ECDSA_PREHASHED: u8 = 0x02;
pub const MECH_SCHNORR_BIP340: u8 = 0x03;
pub const APP_FIRMWARE_MANIFEST: u8 = 0x16;
pub const APP_NOSTR_EVENT: u8 = 0x17;

pub fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![cla, ins, p1, p2, data.len() as u8];
    out.extend_from_slice(data);
    out
}

/// A client for the simulator's TCP card surface.
pub struct CardClient {
    stream: TcpStream,
}

impl CardClient {
    pub fn connect(addr: &str) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        // A request goes out as it is written: the card's answer must not
        // wait on an acknowledgement of a request's last bytes.
        stream.set_nodelay(true)?;
        Ok(Self { stream })
    }

    pub fn connect_with_retries(
        addr: &str,
        attempts: usize,
        delay: Duration,
    ) -> std::io::Result<Self> {
        let mut last = None;
        for _ in 0..attempts {
            match Self::connect(addr) {
                Ok(client) => return Ok(client),
                Err(e) => {
                    last = Some(e);
                    std::thread::sleep(delay);
                }
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("no attempts")))
    }

    fn read_exact(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        let mut out = vec![0u8; n];
        self.stream.read_exact(&mut out)?;
        Ok(out)
    }

    /// Send one APDU and return `(data, SW)`. The simulator appends a `0x81`
    /// marker after the response; this client strips it.
    pub fn xch(&mut self, apdu: &[u8]) -> std::io::Result<(Vec<u8>, u16)> {
        // One write: as two, the length and then the body, the second
        // could wait on Nagle's algorithm for the card's acknowledgement
        // of the first.
        let mut msg = Vec::with_capacity(3 + apdu.len());
        msg.extend_from_slice(&((1 + apdu.len()) as u16).to_be_bytes());
        msg.push(0x01);
        msg.extend_from_slice(apdu);
        self.stream.write_all(&msg)?;

        let hdr = self.read_exact(2)?;
        let n = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
        let body = self.read_exact(n)?;
        if body.len() < 3 || body[body.len() - 1] != 0x81 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "card response missing 0x81 marker",
            ));
        }
        let payload = &body[..body.len() - 1];
        let sw = u16::from_be_bytes([payload[payload.len() - 2], payload[payload.len() - 1]]);
        Ok((payload[..payload.len() - 2].to_vec(), sw))
    }

    pub fn select(&mut self) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x00, INS_SELECT, 0x04, 0x00, &PROFILE_AID))
    }

    pub fn verify(&mut self, pin: &str) -> std::io::Result<(Vec<u8>, u16)> {
        let mut data = pin.as_bytes().to_vec();
        data.resize(8, 0xFF);
        self.xch(&apdu(0x80, INS_VERIFY, 0x00, 0x00, &data))
    }

    pub fn begin(&mut self, app: u8, mech: u8, total: usize) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(
            0x80,
            INS_BEGIN,
            app,
            mech,
            &(total as u32).to_be_bytes(),
        ))
    }

    pub fn chunk(&mut self, data: &[u8]) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_CHUNK, 0x00, 0x00, data))
    }

    pub fn review(&mut self, page: u8) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_REVIEW, page, 0x00, &[]))
    }

    pub fn commit(&mut self) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_COMMIT, 0x00, 0x00, &[]))
    }

    pub fn result_len(&mut self) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_RESULT_LEN, 0x00, 0x00, &[]))
    }

    pub fn result_chunk(&mut self, off: usize) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(
            0x80,
            INS_RESULT_CHUNK,
            (off >> 8) as u8,
            (off & 0xff) as u8,
            &[],
        ))
    }

    /// Fetch the completed result, or `None` if the status word is not 9000.
    pub fn fetch_result(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let (resp, sw) = self.result_len()?;
        if sw != 0x9000 || resp.len() < 5 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]) as usize;
        // The length is the card's word. At most [`RESULT_RESERVE`] is set
        // aside for it before any of it arrives: the result is read in
        // chunks into a buffer that grows if there is more.
        let mut out = Vec::with_capacity(len.min(RESULT_RESERVE));
        while out.len() < len {
            let (chunk, sw) = self.result_chunk(out.len())?;
            if sw != 0x9000 || chunk.is_empty() {
                return Ok(None);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(if out.len() == len { Some(out) } else { None })
    }

    pub fn status(&mut self) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_STATUS, 0x00, 0x00, &[]))
    }

    /// Read a device public key (`TT_PUBKEY`), before any PIN is verified:
    /// its algorithm code and point.
    pub fn public_key(&mut self, key_id: u8) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_PUBKEY, key_id, 0x00, &[]))
    }

    /// End the login on the device (`TT_DEAUTH`): the PIN has to be verified
    /// again before another request.
    pub fn deauthenticate(&mut self) -> std::io::Result<(Vec<u8>, u16)> {
        self.xch(&apdu(0x80, INS_DEAUTH, 0x00, 0x00, &[]))
    }

    /// Read a public key and check that it has the shape its algorithm
    /// code promises.
    pub fn read_public_key(&mut self, key_id: u8) -> CardResult<PublicKey> {
        let (resp, sw) = self.public_key(key_id)?;
        if sw != SW_OK {
            return Err(CardError::Refused(sw));
        }
        let Some((&algorithm, point)) = resp.split_first() else {
            return Err(CardError::Protocol("public key without algorithm"));
        };
        let bytes = match algorithm {
            1 => 65,
            2 => 32,
            _ => return Err(CardError::Protocol("unknown public key algorithm")),
        };
        if point.len() != bytes {
            return Err(CardError::Protocol("public key of unexpected length"));
        }
        Ok(PublicKey {
            algorithm,
            point: point.to_vec(),
        })
    }

    /// Select the applet, then read a public key off the device.
    pub fn device_public_key(&mut self, key_id: u8) -> CardResult<PublicKey> {
        let (_, sw) = self.select()?;
        if sw != SW_OK {
            return Err(CardError::Refused(sw));
        }
        self.read_public_key(key_id)
    }

    /// End the login on the device.
    pub fn end_login(&mut self) -> CardResult<()> {
        let step = self.deauthenticate();
        self.expect_ok(step)
    }

    fn expect_ok(&mut self, step: std::io::Result<(Vec<u8>, u16)>) -> CardResult<()> {
        let (_, sw) = step?;
        if sw == SW_OK {
            Ok(())
        } else {
            Err(CardError::Refused(sw))
        }
    }

    /// Select the signer applet and verify the PIN. Every signing session
    /// must be opened this way: the device refuses `INS_BEGIN` otherwise.
    pub fn open_session(&mut self, pin: &str) -> CardResult<()> {
        let (_, sw) = self.select()?;
        if sw != SW_OK {
            return Err(CardError::Refused(sw));
        }
        let (_, sw) = self.verify(pin)?;
        if sw == SW_OK {
            Ok(())
        } else {
            Err(CardError::Refused(sw))
        }
    }

    /// Submit a payload for review with `INS_BEGIN` and `INS_CHUNK`.
    ///
    /// What the device makes of it depends on the application: a
    /// content-aware interpreter, or the digest application, which labels
    /// the operation DIGEST ONLY and never claims content awareness.
    pub fn submit(&mut self, app: u8, mech: u8, payload: &[u8]) -> CardResult<()> {
        let begin = self.begin(app, mech, payload.len());
        self.expect_ok(begin)?;
        for chunk in payload.chunks(CHUNK_BYTES as usize) {
            let sent = self.chunk(chunk);
            self.expect_ok(sent)?;
        }
        Ok(())
    }

    /// Read every page of the review.
    pub fn review_all(&mut self) -> CardResult<Review> {
        let (page, sw) = self.review(0)?;
        if sw != SW_OK {
            return Err(CardError::Refused(sw));
        }
        let mut review = Review::parse(&page)?;
        for index in 1..review.pages {
            let (page, sw) = self.review(index)?;
            if sw != SW_OK {
                return Err(CardError::Refused(sw));
            }
            review.extend(index, &page)?;
        }
        Ok(review)
    }

    /// Step one of a digest-only signing session: submit a 32-byte digest
    /// and return its review. The device labels it DIGEST ONLY.
    pub fn digest_review(&mut self, digest: &[u8; 32]) -> CardResult<Review> {
        self.submit(APP_RAW_DIGEST, MECH_ECDSA_PREHASHED, digest)?;
        self.review_all()
    }

    /// Commit the reviewed session and fetch the result: the raw `r || s`
    /// signature (64 bytes) for P-256, 64 bytes for BIP340 Schnorr, or the
    /// DER certificate for an issuance.
    pub fn commit_fetch(&mut self) -> CardResult<Vec<u8>> {
        let commit = self.commit();
        self.expect_ok(commit)?;
        self.fetch_result()?.ok_or(CardError::NoResult)
    }
}

/// Largest payload of one `INS_CHUNK`.
pub const CHUNK_BYTES: u8 = 255;

/// Most of a result that is set aside before it is read: more than a
/// certificate of this profile, which is the longest result the device
/// makes. The length a card reports for its result is the card's word; a
/// card that reports four gigabytes is not believed to the last byte
/// before any of it arrives.
const RESULT_RESERVE: usize = 4096;

/// A device public key as `TT_PUBKEY` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Algorithm code: `1` is P-256, `2` is secp256k1.
    pub algorithm: u8,
    /// The 65-byte uncompressed point, or the 32-byte x-only coordinate.
    pub point: Vec<u8>,
}

/// A review as the device presents it: what the user sees before approving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// Number of pages the device split the review into.
    pub pages: u8,
    /// Fingerprint of the payload the review describes.
    pub fingerprint: [u8; 32],
    /// Fields in display order, one page after another.
    pub fields: Vec<(String, String)>,
}

impl Review {
    /// Parse page 0. Every page starts with the page count and the payload
    /// fingerprint; the remaining bytes are name/value fields, each with a
    /// one-byte length.
    pub fn parse(resp: &[u8]) -> CardResult<Self> {
        let (pages, fingerprint) = page_header(resp)?;
        let fields = parse_fields(&resp[33..])?;
        Ok(Self {
            pages,
            fingerprint,
            fields,
        })
    }

    /// Append the fields of the following page. The device repeats the
    /// header on every page, so it must still describe the same review.
    pub fn extend(&mut self, page: u8, resp: &[u8]) -> CardResult<()> {
        if page >= self.pages {
            return Err(CardError::Protocol("more review pages than announced"));
        }
        let (pages, fingerprint) = page_header(resp)?;
        if pages != self.pages || fingerprint != self.fingerprint {
            return Err(CardError::Protocol("review page describes another payload"));
        }
        self.fields.extend(parse_fields(&resp[33..])?);
        Ok(())
    }

    /// The review as lines of `name: value`.
    pub fn text(&self) -> String {
        self.fields
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Value of the first field with this name.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }
}

/// The header every review page starts with: the page count and the payload
/// fingerprint.
fn page_header(resp: &[u8]) -> CardResult<(u8, [u8; 32])> {
    let mut fingerprint = [0u8; 32];
    let header = resp
        .get(..33)
        .ok_or(CardError::Protocol("review page too short"))?;
    fingerprint.copy_from_slice(&header[1..]);
    Ok((header[0], fingerprint))
}

fn parse_fields(bytes: &[u8]) -> CardResult<Vec<(String, String)>> {
    fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> CardResult<&'a [u8]> {
        let before = *at;
        *at += n;
        bytes
            .get(before..*at)
            .ok_or(CardError::Protocol("truncated review field"))
    }
    fn take_byte(bytes: &[u8], at: &mut usize) -> CardResult<u8> {
        Ok(take(bytes, at, 1)?[0])
    }
    let mut fields = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let name_len = take_byte(bytes, &mut at)? as usize;
        let name = take(bytes, &mut at, name_len)?;
        let value_len = take_byte(bytes, &mut at)? as usize;
        let value = take(bytes, &mut at, value_len)?;
        fields.push((
            String::from_utf8_lossy(name).into_owned(),
            String::from_utf8_lossy(value).into_owned(),
        ));
    }
    Ok(fields)
}

/// Failure of a card step: the transport failed, or the device refused.
#[derive(Debug)]
pub enum CardError {
    Io(std::io::Error),
    /// The device answered with a status word other than 9000.
    Refused(u16),
    /// The command completed but left no result to fetch.
    NoResult,
    /// The device answered with something that does not match the protocol.
    Protocol(&'static str),
}

impl std::fmt::Display for CardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "card transport: {e}"),
            Self::Refused(sw) => write!(f, "card refused with SW {sw:#06x}"),
            Self::NoResult => write!(f, "card completed without a result"),
            Self::Protocol(what) => write!(f, "malformed card response: {what}"),
        }
    }
}

impl std::error::Error for CardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CardError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Result of a card step that the device may refuse.
pub type CardResult<T> = Result<T, CardError>;

/// A running `trusted-sim` child process with its console and card surface.
pub struct SimChild {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pub port: u16,
    pub fixtures_dir: PathBuf,
    pub audit_path: PathBuf,
    stopped: bool,
}

impl SimChild {
    pub fn start(sim_bin: &Path, nostr_policy: Option<&Path>) -> Result<Self, String> {
        Self::start_with_auto_approve(sim_bin, nostr_policy, false)
    }

    pub fn start_with_auto_approve(
        sim_bin: &Path,
        nostr_policy: Option<&Path>,
        auto_approve: bool,
    ) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "signer-sim-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let fixtures_dir = dir.join("fixtures");
        let audit_path = dir.join("audit.jsonl");
        let port = find_free_port().ok_or("no free TCP port")?;

        let mut cmd = Command::new(sim_bin);
        cmd.arg("--card-port")
            .arg(port.to_string())
            .arg("--fixtures")
            .arg(&fixtures_dir)
            .arg("--audit")
            .arg(&audit_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(policy) = nostr_policy {
            cmd.arg("--nostr-policy").arg(policy);
        }
        if auto_approve {
            cmd.arg("--auto-approve");
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("start {}: {e}", sim_bin.display()))?;
        let stdin = child.stdin.take().ok_or("sim stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("sim stdout")?);
        let sim = Self {
            child,
            stdin,
            stdout,
            port,
            fixtures_dir,
            audit_path,
            stopped: false,
        };
        // Wait for the TCP surface.
        let addr = format!("127.0.0.1:{port}");
        CardClient::connect_with_retries(&addr, 50, Duration::from_millis(50))
            .map_err(|e| format!("sim card surface {addr}: {e}"))?;
        Ok(sim)
    }

    pub fn console_json(&mut self, value: Value) -> Result<Value, String> {
        let line = serde_json::to_string(&value).map_err(|e| e.to_string())?;
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("sim console write: {e}"))?;
        let mut out = String::new();
        self.stdout
            .read_line(&mut out)
            .map_err(|e| format!("sim console read: {e}"))?;
        if out.trim().is_empty() {
            return Err("sim console closed".into());
        }
        serde_json::from_str(out.trim()).map_err(|e| format!("sim console JSON: {e}"))
    }

    pub fn console(&mut self, cmd: &str) -> Result<Value, String> {
        self.console_json(serde_json::json!({ "cmd": cmd }))
    }

    pub fn card(&self) -> Result<CardClient, String> {
        CardClient::connect(&format!("127.0.0.1:{}", self.port))
            .map_err(|e| format!("connect card: {e}"))
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(self.fixtures_dir.parent().unwrap_or(&self.fixtures_dir));
    }
}

impl Drop for SimChild {
    fn drop(&mut self) {
        self.stop();
    }
}

fn find_free_port() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    listener.local_addr().ok()?.port().into()
}

/// Wait until `deadline` for a condition; used by tests and callers.
pub fn wait_until(deadline: Instant, mut f: impl FnMut() -> bool) -> bool {
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::io::ErrorKind;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use trusted_core::backend::Mechanism;
    use trusted_core::content::AppId;

    /// The system allocator, remembering the largest request it was asked.
    struct Asking;

    static LARGEST: AtomicUsize = AtomicUsize::new(0);

    unsafe impl GlobalAlloc for Asking {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            LARGEST.fetch_max(layout.size(), Relaxed);
            System.alloc(layout)
        }

        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            System.dealloc(pointer, layout)
        }

        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            LARGEST.fetch_max(new_size, Relaxed);
            System.realloc(pointer, layout, new_size)
        }
    }

    #[global_allocator]
    static ALLOCATOR: Asking = Asking;

    /// A client connected to a card that says what `talk` tells it to, on
    /// a thread of its own: `talk` is given the connection.
    fn card_with(talk: impl FnOnce(TcpStream) + Send + 'static) -> CardClient {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || talk(listener.accept().unwrap().0));
        CardClient::connect(&format!("127.0.0.1:{port}")).unwrap()
    }

    /// Read one APDU off the connection, as the simulator reads one.
    fn take_request(stream: &mut TcpStream) {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).unwrap();
        let mut request = vec![0u8; u16::from_be_bytes(header) as usize];
        stream.read_exact(&mut request).unwrap();
    }

    /// A card that answers each APDU with the next frame of `frames`, a
    /// frame being what the simulator puts in a message: the answer, then
    /// the `0x81` marker.
    fn fake_card(frames: Vec<Vec<u8>>) -> CardClient {
        card_with(move |mut stream| {
            for frame in frames {
                take_request(&mut stream);
                stream
                    .write_all(&(frame.len() as u16).to_be_bytes())
                    .unwrap();
                stream.write_all(&frame).unwrap();
            }
            // Answered everything it has: wait for the client to go away.
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
        })
    }

    fn io_error(answer: std::io::Result<(Vec<u8>, u16)>, kind: ErrorKind) {
        assert!(matches!(&answer, Err(e) if e.kind() == kind), "{answer:?}");
    }

    #[test]
    fn a_frame_is_read_only_as_the_simulator_writes_one() {
        // Empty, or too short for a marker and a status word.
        io_error(fake_card(vec![vec![]]).xch(&[]), ErrorKind::InvalidData);
        io_error(fake_card(vec![vec![0x81]]).xch(&[]), ErrorKind::InvalidData);
        // The marker not last.
        io_error(
            fake_card(vec![vec![0x81, 0x90, 0x00]]).xch(&[]),
            ErrorKind::InvalidData,
        );
        // A status word alone, and with data before it.
        assert_eq!(
            fake_card(vec![vec![0x90, 0x00, 0x81]]).xch(&[]).unwrap(),
            (vec![], 0x9000)
        );
        assert_eq!(
            fake_card(vec![vec![0x01, 0x02, 0x90, 0x00, 0x81]])
                .xch(&[])
                .unwrap(),
            (vec![0x01, 0x02], 0x9000)
        );
        // The largest frame a header can name: 65,535 bytes, the status
        // word and the marker among them.
        let mut full = vec![0xAA; 65_532];
        full.extend_from_slice(&[0x90, 0x00, 0x81]);
        let (data, sw) = fake_card(vec![full]).xch(&[]).unwrap();
        assert_eq!((data.len(), sw), (65_532, 0x9000));
        // A header that names more than the card sends, which then closes.
        io_error(
            card_with(|mut stream| {
                take_request(&mut stream);
                stream.write_all(&[0x00, 0x0A, 0x01, 0x02, 0x03]).unwrap();
            })
            .xch(&[]),
            ErrorKind::UnexpectedEof,
        );
        // A card that closes before it says anything.
        io_error(
            card_with(|mut stream| take_request(&mut stream)).xch(&[]),
            ErrorKind::UnexpectedEof,
        );
    }

    #[test]
    fn a_result_length_from_the_card_is_not_reserved_before_it_is_read() {
        // A card that claims four gigabytes of result, then sends nothing.
        let mut card = fake_card(vec![
            vec![0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x90, 0x00, 0x81],
            vec![0x90, 0x00, 0x81],
        ]);
        let before = LARGEST.load(Relaxed);
        assert_eq!(card.fetch_result().unwrap(), None);
        let largest = LARGEST.load(Relaxed);
        assert!(
            largest < 1 << 20,
            "a request for {largest} bytes, the largest before being {before}"
        );
    }

    #[test]
    fn a_result_is_read_whole_or_not_at_all() {
        // The length the card sends is shorter than the answer's shape, or
        // not a success.
        assert_eq!(
            fake_card(vec![vec![0x01, 0x00, 0x90, 0x00, 0x81]])
                .fetch_result()
                .unwrap(),
            None
        );
        assert_eq!(
            fake_card(vec![vec![0x01, 0x00, 0x00, 0x00, 0x04, 0x6A, 0x80, 0x81]])
                .fetch_result()
                .unwrap(),
            None
        );
        // In two chunks: read whole.
        assert_eq!(
            fake_card(vec![
                vec![0x01, 0x00, 0x00, 0x00, 0x04, 0x90, 0x00, 0x81],
                vec![0xAA, 0xBB, 0x90, 0x00, 0x81],
                vec![0xCC, 0xDD, 0x90, 0x00, 0x81],
            ])
            .fetch_result()
            .unwrap(),
            Some(vec![0xAA, 0xBB, 0xCC, 0xDD])
        );
        // A chunk refused, or one that ends the result early, or more bytes
        // than the length said.
        let length = vec![0x01, 0x00, 0x00, 0x00, 0x04, 0x90, 0x00, 0x81];
        assert_eq!(
            fake_card(vec![length.clone(), vec![0x90, 0x00, 0x81]])
                .fetch_result()
                .unwrap(),
            None
        );
        assert_eq!(
            fake_card(vec![length.clone(), vec![0xAA, 0x6A, 0x80, 0x81]])
                .fetch_result()
                .unwrap(),
            None
        );
        assert_eq!(
            fake_card(vec![
                length,
                vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x90, 0x00, 0x81],
            ])
            .fetch_result()
            .unwrap(),
            None
        );
        // A length of no bytes is read as that: an empty result. The device
        // makes none; a caller that expects bytes checks their number.
        assert_eq!(
            fake_card(vec![vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x90, 0x00, 0x81]])
                .fetch_result()
                .unwrap(),
            Some(Vec::new())
        );
    }

    /// The answer is the protocol error `what`.
    fn protocol<T>(answer: CardResult<T>, what: &'static str) {
        match answer {
            Err(CardError::Protocol(w)) => assert_eq!(w, what),
            Err(e) => panic!("expected the protocol error {what}, got {e}"),
            Ok(_) => panic!("expected the protocol error {what}, got an answer"),
        }
    }

    #[test]
    fn a_public_key_is_read_only_in_the_shape_its_algorithm_code_names() {
        let key = |resp: Vec<u8>| fake_card(vec![resp]).read_public_key(1);
        let short = "public key of unexpected length";
        protocol(key(vec![0x01, 0x04, 0x11, 0x90, 0x00, 0x81]), short);
        protocol(key(vec![0x01, 0x90, 0x00, 0x81]), short);
        protocol(key(vec![0x02, 0x22, 0x90, 0x00, 0x81]), short);
        protocol(
            key(vec![0x03, 0x90, 0x00, 0x81]),
            "unknown public key algorithm",
        );
        protocol(key(vec![0x90, 0x00, 0x81]), "public key without algorithm");
        // Not a success: refused, and nothing is read as a key.
        assert!(matches!(
            key(vec![0x6A, 0x86, 0x81]),
            Err(CardError::Refused(0x6A86))
        ));

        let mut point = vec![0x01, 0x04];
        point.extend_from_slice(&[0x11; 64]);
        point.extend_from_slice(&[0x90, 0x00, 0x81]);
        let mut expected = vec![0x04];
        expected.extend_from_slice(&[0x11; 64]);
        assert_eq!(
            key(point).unwrap(),
            PublicKey {
                algorithm: 1,
                point: expected,
            }
        );
        // The secp256k1 key: its x-only coordinate.
        let mut xonly = vec![0x02];
        xonly.extend_from_slice(&[0x22; 32]);
        xonly.extend_from_slice(&[0x90, 0x00, 0x81]);
        assert_eq!(
            key(xonly).unwrap(),
            PublicKey {
                algorithm: 2,
                point: vec![0x22; 32],
            }
        );
    }

    #[test]
    fn a_review_page_is_read_only_within_its_bytes() {
        let mut page = vec![2];
        page.extend_from_slice(&[7u8; 32]);
        page.extend_from_slice(&[3, b'A', b'B', b'C', 2, b'x', b'y', 1, b'k', 0]);
        // A page ends where a field ends. Cut anywhere else, inside the
        // header or inside a field, it is refused.
        let ends = [33, 33 + 7, page.len()];
        for cut in 0..=page.len() {
            match Review::parse(&page[..cut]) {
                Ok(review) => assert_eq!(
                    ends.iter().position(|end| *end == cut),
                    Some(review.fields.len()),
                    "cut at {cut}"
                ),
                Err(CardError::Protocol(_)) => assert!(!ends.contains(&cut), "cut at {cut}"),
                Err(other) => panic!("cut at {cut}: {other}"),
            }
        }
        let page_of = |fields: &[u8]| -> Vec<u8> {
            let mut page = vec![1];
            page.extend_from_slice(&[7u8; 32]);
            page.extend_from_slice(fields);
            page
        };
        // A length that names more than the page holds: for a name, for a
        // value, and the length byte of a value that is not there.
        for fields in [
            vec![4, b'a'],
            vec![1, b'a', 5, b'b'],
            vec![255],
            vec![1, b'a'],
        ] {
            assert!(
                matches!(
                    Review::parse(&page_of(&fields)),
                    Err(CardError::Protocol(_))
                ),
                "{fields:?}"
            );
        }
        // Zero lengths are a field: an empty name and an empty value.
        assert_eq!(
            Review::parse(&page_of(&[0, 0])).unwrap().fields,
            [(String::new(), String::new())]
        );
        // The longest name and value a length byte can name.
        let mut fields = vec![255];
        fields.extend_from_slice(&[b'n'; 255]);
        fields.push(255);
        fields.extend_from_slice(&[b'v'; 255]);
        assert_eq!(
            Review::parse(&page_of(&fields)).unwrap().fields,
            [("n".repeat(255), "v".repeat(255))]
        );
        // Bytes that are not text are shown as they are, lossily.
        assert_eq!(
            Review::parse(&page_of(&[1, 0xFF, 0])).unwrap().fields,
            [("\u{FFFD}".to_string(), String::new())]
        );
    }

    /// The digest-signing session must address the application and mechanism
    /// the device defines, not numbers of the client's own.
    #[test]
    fn session_codes_match_the_device() {
        assert_eq!(APP_CA_ISSUANCE, AppId::CaIssuance.code());
        assert_eq!(APP_RAW_DIGEST, AppId::RawDigest.code());
        assert_eq!(APP_FIRMWARE_MANIFEST, AppId::FirmwareManifest.code());
        assert_eq!(APP_NOSTR_EVENT, AppId::NostrEvent.code());
        assert_eq!(MECH_ECDSA_SHA256, Mechanism::EcdsaP256Sha256.code());
        assert_eq!(MECH_ECDSA_PREHASHED, Mechanism::EcdsaP256Prehashed.code());
        assert_eq!(
            MECH_SCHNORR_BIP340,
            Mechanism::SchnorrSecp256k1Sha256.code()
        );
    }

    #[test]
    fn review_pages_parse_into_fields() {
        let page = |fields: &[u8]| -> Vec<u8> {
            let mut page = vec![2];
            page.extend_from_slice(&[7u8; 32]);
            page.extend_from_slice(fields);
            page
        };
        let mut review = Review::parse(&page(&[3, b'A', b'B', b'C', 2, b'x', b'y'])).unwrap();
        assert_eq!(review.pages, 2);
        assert_eq!(review.fingerprint, [7u8; 32]);
        review.extend(1, &page(&[1, b'k', 0])).unwrap();
        assert_eq!(
            review.fields,
            [("ABC".into(), "xy".into()), ("k".into(), String::new())]
        );
        assert_eq!(review.text(), "ABC: xy\nk: ");
        assert_eq!(review.value("k"), Some(""));
        assert_eq!(review.value("missing"), None);

        // Each page must repeat the header of the review it belongs to.
        let other = {
            let mut page = vec![2];
            page.extend_from_slice(&[8u8; 32]);
            page
        };
        assert!(matches!(
            review.extend(1, &other),
            Err(CardError::Protocol(_))
        ));
        let mut three = page(&[]);
        three[0] = 3;
        let mut review = Review::parse(&three).unwrap();
        assert!(matches!(
            review.extend(3, &three),
            Err(CardError::Protocol(_))
        ));
        assert!(matches!(
            Review::parse(&[2, 0, 0]),
            Err(CardError::Protocol(_))
        ));
        assert!(matches!(
            Review::parse(&page(&[9, b'a'])),
            Err(CardError::Protocol(_))
        ));
    }
}
