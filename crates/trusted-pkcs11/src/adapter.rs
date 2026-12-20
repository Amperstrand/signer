//! Token-level state of the signer module.
//!
//! The PKCS#11 state machine (sessions, object search, attributes, sign
//! contexts) belongs to `native-pkcs11`. This module owns what is specific to
//! the signer: how to reach the simulator, the objects the token exposes, the
//! PIN-verified card connection that stands for "logged in", and the rule that
//! the device signs once per PKCS#11 operation.
//!
//! Nothing here logs or returns PINs, digests, or signatures; errors carry a
//! static step name and, when the device refused, its status word.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Length in octets of the P-256 base point order.
const P256_NLEN: usize = 32;

use trusted_client::{CardClient, CardError, SimChild, SW_OK};
use x509_cert::der::Decode;
use x509_cert::Certificate;

/// PIN length limits reported in `CK_TOKEN_INFO`.
pub const PIN_MIN_LEN: usize = 4;
pub const PIN_MAX_LEN: usize = 8;
/// Longest PIN this module reads before answering `CKR_PIN_LEN_RANGE`.
pub const PIN_SCAN_LIMIT: usize = 256;

/// Objects the token exposes: the root certificate from the simulator's
/// fixtures, and the public key read from the device itself.
pub struct TokenObjects {
    /// DER `Certificate` of the simulator's root CA.
    pub cert_der: Vec<u8>,
    /// Uncompressed P-256 point of the CA key.
    pub public_point: [u8; 65],
}

struct Adapter {
    /// Simulator child in self-contained mode; external mode has none.
    sim: Option<SimChild>,
    port: u16,
    objects: Arc<TokenObjects>,
    /// The card connection whose PIN the device accepted.
    login: Option<CardClient>,
    open_sessions: usize,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // Stop a self-contained simulator now, rather than whenever the
        // child's own drop would run.
        if let Some(sim) = self.sim.as_mut() {
            sim.stop();
        }
    }
}

static ADAPTER: Mutex<Option<Adapter>> = Mutex::new(None);
/// Digest and signature of the PKCS#11 signing operation in progress.
static OPERATION: Mutex<Option<([u8; 32], Vec<u8>)>> = Mutex::new(None);

/// The process that initialized the module; 0 when none has.
static OWNER: AtomicU32 = AtomicU32::new(0);

/// Whether this is a child forked after the module was initialized. It
/// inherited the module's state, and the state is its parent's: the
/// simulator it names, and the socket to it, belong to the parent.
fn forked() -> bool {
    let owner = OWNER.load(Ordering::Relaxed);
    owner != 0 && owner != std::process::id()
}

/// Take the module back for a forked child: forget what it inherited,
/// without touching it, and return to the state of a module just loaded.
///
/// Returns whether the module may be used as it is. Dropping the inherited
/// adapter would stop the parent's simulator, so it is forgotten instead.
fn reclaim(guard: &mut MutexGuard<'static, Option<Adapter>>) -> bool {
    if !forked() {
        return true;
    }
    if let Some(inherited) = guard.take() {
        core::mem::forget(inherited);
    }
    *OPERATION.lock().unwrap() = None;
    OWNER.store(0, Ordering::Relaxed);
    // The framework's state was inherited too. Its C_Finalize takes a
    // reserved null pointer and only touches that state.
    native_pkcs11::C_Finalize(std::ptr::null_mut());
    false
}

fn lock() -> MutexGuard<'static, Option<Adapter>> {
    ADAPTER.lock().unwrap()
}

/// Why a device signature could not be produced.
#[derive(Debug)]
pub enum SignError {
    NotInitialized,
    NotLoggedIn,
    /// The device refused or failed a step. The status word is not secret.
    Device {
        step: &'static str,
        sw: Option<u16>,
    },
    /// The device returned something that is not a 64-byte `r || s` pair.
    Malformed,
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the token is not initialized"),
            Self::NotLoggedIn => f.write_str("the user is not logged in"),
            Self::Device { step, sw: Some(sw) } => {
                write!(f, "the device refused {step} with SW {sw:#06x}")
            }
            Self::Device { step, sw: None } => write!(f, "the device failed at {step}"),
            Self::Malformed => f.write_str("the device did not return 64 bytes of r || s"),
        }
    }
}

impl std::error::Error for SignError {}

impl SignError {
    /// Whether the verified session can no longer be trusted.
    fn is_device_failure(&self) -> bool {
        !matches!(self, Self::NotInitialized | Self::NotLoggedIn)
    }
}

/// Why a PIN was not accepted as a login.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    NotInitialized,
    AlreadyLoggedIn,
    BadPin,
    WrongPin,
    PinLocked,
    Device,
}

/// Take the module back if this is a forked child, before anything asks
/// the framework: its "initialized" flag was inherited too.
pub fn reclaim_forked() {
    reclaim(&mut lock());
}

/// Start the token: attach to a running simulator (`SIGNER_SIM_PORT` and
/// `SIGNER_SIM_FIXTURES`) or start one (`SIGNER_SIM_BIN`) with automatic
/// approval, because PKCS#11 has no interactive approval step.
pub fn initialize() -> Result<(), String> {
    let adapter = match std::env::var("SIGNER_SIM_PORT") {
        Ok(port) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| "SIGNER_SIM_PORT is not a port".to_string())?;
            let fixtures =
                PathBuf::from(std::env::var("SIGNER_SIM_FIXTURES").map_err(|_| {
                    "SIGNER_SIM_FIXTURES is required with SIGNER_SIM_PORT".to_string()
                })?);
            Adapter {
                sim: None,
                port,
                objects: Arc::new(load_objects(&fixtures, port)?),
                login: None,
                open_sessions: 0,
            }
        }
        Err(_) => {
            let sim_bin = std::env::var("SIGNER_SIM_BIN")
                .unwrap_or_else(|_| "target/debug/trusted-sim".to_string());
            let sim = SimChild::start_with_auto_approve(Path::new(&sim_bin), None, true)?;
            let port = sim.port;
            let objects = Arc::new(load_objects(&sim.fixtures_dir, port)?);
            Adapter {
                sim: Some(sim),
                port,
                objects,
                login: None,
                open_sessions: 0,
            }
        }
    };
    *lock() = Some(adapter);
    OWNER.store(std::process::id(), Ordering::Relaxed);
    Ok(())
}

/// Stop the token and end its login on the device.
pub fn finalize() {
    let mut guard = lock();
    if forked() {
        // A child's finalize must not reach the parent's simulator.
        reclaim(&mut guard);
        return;
    }
    if let Some(adapter) = guard.as_mut() {
        end_login(adapter);
    }
    *guard = None;
    *OPERATION.lock().unwrap() = None;
}

/// Load the token objects and check that they describe one key: the public
/// key the device gives must be the one of the root certificate.
fn load_objects(fixtures: &Path, port: u16) -> Result<TokenObjects, String> {
    let cert_der =
        std::fs::read(fixtures.join("ca_root.der")).map_err(|e| format!("ca_root.der: {e}"))?;
    let cert = Certificate::from_der(&cert_der).map_err(|_| "ca_root.der is not a certificate")?;
    let from_certificate = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let mut card = CardClient::connect(&format!("127.0.0.1:{port}"))
        .map_err(|e| format!("card surface: {e}"))?;
    let (_, sw) = card.select().map_err(|e| format!("select: {e}"))?;
    if sw != SW_OK {
        return Err(format!("select was refused with SW {sw:#06x}"));
    }
    let key = card
        .read_public_key(1)
        .map_err(|e| format!("public key: {e}"))?;
    if key.algorithm != 1 || key.point != from_certificate {
        return Err("the device's public key is not the one of the root certificate".into());
    }
    let public_point: [u8; 65] = key
        .point
        .try_into()
        .map_err(|_| "the device's public key is not a P-256 point")?;
    Ok(TokenObjects {
        cert_der,
        public_point,
    })
}

pub fn is_initialized() -> bool {
    let mut guard = lock();
    reclaim(&mut guard) && guard.is_some()
}

pub fn objects() -> Result<Arc<TokenObjects>, SignError> {
    let mut guard = lock();
    if !reclaim(&mut guard) {
        return Err(SignError::NotInitialized);
    }
    guard
        .as_ref()
        .map(|a| Arc::clone(&a.objects))
        .ok_or(SignError::NotInitialized)
}

/// Reduce a PKCS#11 PIN to the text the device expects: NUL or `0xFF`
/// padding is stripped, then the length must match the reported limits.
fn pin_text(pin: &[u8]) -> Result<&str, LoginError> {
    if pin.is_empty() || pin.len() > PIN_SCAN_LIMIT {
        return Err(LoginError::BadPin);
    }
    let end = pin
        .iter()
        .rposition(|b| *b != 0 && *b != 0xFF)
        .map_or(0, |i| i + 1);
    let text = std::str::from_utf8(&pin[..end]).map_err(|_| LoginError::BadPin)?;
    match text.len() {
        PIN_MIN_LEN..=PIN_MAX_LEN if !text.contains('\0') => Ok(text),
        _ => Err(LoginError::BadPin),
    }
}

/// Verify the PIN on the device and keep the verified connection as the
/// token-wide login state. The PIN itself is not retained.
pub fn login(pin: &[u8]) -> Result<(), LoginError> {
    let pin = pin_text(pin)?;
    let mut guard = lock();
    if !reclaim(&mut guard) {
        return Err(LoginError::NotInitialized);
    }
    let Some(adapter) = guard.as_mut() else {
        return Err(LoginError::NotInitialized);
    };
    if adapter.login.is_some() {
        return Err(LoginError::AlreadyLoggedIn);
    }
    let mut card = CardClient::connect(&format!("127.0.0.1:{}", adapter.port))
        .map_err(|_| LoginError::Device)?;
    let (_, sw) = card.select().map_err(|_| LoginError::Device)?;
    if sw != SW_OK {
        return Err(LoginError::Device);
    }
    let (_, sw) = card.verify(pin).map_err(|_| LoginError::Device)?;
    match sw {
        SW_OK => {}
        // 63 Cn: wrong PIN, n tries left. 63 C0 means the next failure locks.
        0x63C0..=0x63CF => return Err(LoginError::WrongPin),
        0x6983 => return Err(LoginError::PinLocked),
        _ => return Err(LoginError::Device),
    }
    adapter.login = Some(card);
    Ok(())
}

/// End the login, on the device too. Returns whether the user was logged in.
pub fn logout() -> bool {
    let mut guard = lock();
    if !reclaim(&mut guard) {
        return false;
    }
    let Some(adapter) = guard.as_mut() else {
        return false;
    };
    let was_logged_in = adapter.login.is_some();
    end_login(adapter);
    was_logged_in
}

/// Drop the verified connection after telling the device so: a login that
/// only this module forgot would leave the device unlocked.
fn end_login(adapter: &mut Adapter) {
    if let Some(mut card) = adapter.login.take() {
        let _ = card.end_login();
    }
}

pub fn is_logged_in() -> bool {
    let mut guard = lock();
    reclaim(&mut guard) && guard.as_ref().is_some_and(|a| a.login.is_some())
}

pub fn session_opened() {
    let mut guard = lock();
    if reclaim(&mut guard) {
        if let Some(adapter) = guard.as_mut() {
            adapter.open_sessions += 1;
        }
    }
}

/// Closing the last session logs the token out, as PKCS#11 specifies.
pub fn session_closed() {
    let mut guard = lock();
    if !reclaim(&mut guard) {
        return;
    }
    if let Some(adapter) = guard.as_mut() {
        adapter.open_sessions = adapter.open_sessions.saturating_sub(1);
        if adapter.open_sessions == 0 {
            end_login(adapter);
        }
    }
}

pub fn all_sessions_closed() {
    let mut guard = lock();
    if !reclaim(&mut guard) {
        return;
    }
    if let Some(adapter) = guard.as_mut() {
        adapter.open_sessions = 0;
        end_login(adapter);
    }
}

/// Start a PKCS#11 signing operation: forget the signature of the previous
/// one, so the device is asked again.
pub fn begin_sign_operation() {
    *OPERATION.lock().unwrap() = None;
}

/// Sign a digest on the device and return the raw `r || s` signature.
///
/// `native-pkcs11` calls `PrivateKey::sign` once to learn the signature
/// length and again to fetch it. The device must sign once per operation, so
/// the second call is answered from the first result.
pub fn sign_digest(digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
    // The signature in progress was inherited too, and so was the login.
    if !reclaim(&mut lock()) {
        return Err(SignError::NotInitialized);
    }
    let mut operation = OPERATION.lock().unwrap();
    if let Some((seen, signature)) = operation.as_ref() {
        if seen == digest {
            return Ok(signature.clone());
        }
    }
    let signature = {
        let mut guard = lock();
        let Some(adapter) = guard.as_mut() else {
            return Err(SignError::NotInitialized);
        };
        match adapter.sign_on_device(digest) {
            Ok(signature) => signature,
            Err(e) => {
                if e.is_device_failure() {
                    tracing::warn!(error = ?e, "digest signing failed; logging out");
                    end_login(adapter);
                }
                return Err(e);
            }
        }
    };
    *operation = Some((*digest, signature.clone()));
    Ok(signature)
}

impl Adapter {
    fn sign_on_device(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        let Some(card) = self.login.as_mut() else {
            return Err(SignError::NotLoggedIn);
        };
        card.digest_review(digest)
            .map_err(|e| refused("review", e))?;
        let signature = card.commit_fetch().map_err(|e| refused("commit", e))?;
        // PKCS#11 v2.40 section 2.3.1: a token's ECDSA signature is the raw
        // `r || s` concatenation, always 2 * nLen octets. The device already
        // returns exactly that; clients convert it to DER where needed.
        if signature.len() != 2 * P256_NLEN {
            return Err(SignError::Malformed);
        }
        Ok(signature)
    }
}

fn refused(step: &'static str, e: CardError) -> SignError {
    SignError::Device {
        step,
        sw: match e {
            CardError::Refused(sw) => Some(sw),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_text_accepts_the_device_pin_and_its_apdu_padding() {
        assert_eq!(pin_text(b"123456").unwrap(), "123456");
        assert_eq!(pin_text(b"123456\0\0").unwrap(), "123456");
        assert_eq!(pin_text(b"123456\xFF\xFF").unwrap(), "123456");
        assert_eq!(pin_text(b"1234").unwrap(), "1234");
    }

    #[test]
    fn pin_text_rejects_everything_else() {
        assert_eq!(pin_text(b""), Err(LoginError::BadPin));
        assert_eq!(pin_text(b"123"), Err(LoginError::BadPin));
        assert_eq!(pin_text(b"123456789"), Err(LoginError::BadPin));
        // NUL inside the PIN must not be mistaken for padding.
        assert_eq!(pin_text(b"12\x00456"), Err(LoginError::BadPin));
        assert_eq!(pin_text(b"1234\xFF56"), Err(LoginError::BadPin));
        assert_eq!(pin_text(&[0xFF; 8]), Err(LoginError::BadPin));
        assert_eq!(
            pin_text(&[0xFF; PIN_SCAN_LIMIT + 1]),
            Err(LoginError::BadPin)
        );
        assert_eq!(pin_text(b"\0"), Err(LoginError::BadPin));
    }

    #[test]
    fn only_device_failures_end_the_login() {
        assert!(SignError::Malformed.is_device_failure());
        assert!(SignError::Device {
            step: "review",
            sw: Some(0x6982)
        }
        .is_device_failure());
        assert!(!SignError::NotLoggedIn.is_device_failure());
        assert!(!SignError::NotInitialized.is_device_failure());
    }
}
