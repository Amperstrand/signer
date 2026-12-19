//! Minimal read-only PKCS#11 2.40 provider for the trusted signer.
//!
//! This is the "poor man's HSM" compatibility surface: a standard PKCS#11
//! module that exposes the simulator's P-256 CA key and certificate, and
//! forwards `C_Sign` to the same profile APDU session used by `signer-cli`.
//! It is **not** a production HSM. It exists so common ecosystem tooling
//! (`pkcs11-tool`, `p11-kit`, OpenSSL's PKCS#11 provider/engine, and
//! Thales-Luna-style workflows) can be learned and tested without hardware.
//!
//! The module starts `trusted-sim` with `--auto-approve` because PKCS#11 has
//! no interactive approval step. This is a **simulator-only test mode**; a
//! real deployment must not auto-approve signing operations.
//!
//! Environment:
//! - `SIGNER_SIM_BIN`: path to `trusted-sim` (default
//!   `target/debug/trusted-sim`).

#![allow(non_snake_case, non_camel_case_types, clippy::missing_safety_doc)]

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use cryptoki_sys::*;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use trusted_client::{CardClient, SimChild};

const SLOT_ID: CK_SLOT_ID = 1;
const SESSION_HANDLE: CK_SESSION_HANDLE = 1;
const PRIVATE_KEY_HANDLE: CK_OBJECT_HANDLE = 1;
const CERT_HANDLE: CK_OBJECT_HANDLE = 2;
const PUBLIC_KEY_HANDLE: CK_OBJECT_HANDLE = 3;
const CK_UNAVAILABLE: CK_ULONG = CK_ULONG::MAX;

// P-256 OID and uncompressed point wrapper.
const EC_PARAMS: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

struct State {
    initialized: bool,
    sim: Option<SimChild>,
    card: Option<CardClient>,
    session_open: bool,
    logged_in: bool,
    sign_mech: Option<CK_MECHANISM_TYPE>,
    find: Vec<CK_OBJECT_HANDLE>,
    find_pos: usize,
    cert: Vec<u8>,
    public_point: Vec<u8>,
    port: u16,
}

impl State {
    const fn new() -> Self {
        Self {
            initialized: false,
            sim: None,
            card: None,
            session_open: false,
            logged_in: false,
            sign_mech: None,
            find: Vec::new(),
            find_pos: 0,
            cert: Vec::new(),
            public_point: Vec::new(),
            port: 0,
        }
    }
}

static STATE: Mutex<State> = Mutex::new(State::new());

fn fill_bytes(dst: &mut [u8], src: &[u8]) {
    dst.fill(b' ');
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
}

fn object_class(h: CK_OBJECT_HANDLE) -> Option<CK_OBJECT_CLASS> {
    match h {
        PRIVATE_KEY_HANDLE => Some(CKO_PRIVATE_KEY),
        CERT_HANDLE => Some(CKO_CERTIFICATE),
        PUBLIC_KEY_HANDLE => Some(CKO_PUBLIC_KEY),
        _ => None,
    }
}

fn object_label(h: CK_OBJECT_HANDLE) -> &'static [u8] {
    match h {
        PRIVATE_KEY_HANDLE => b"ca-root",
        CERT_HANDLE => b"ca-root-cert",
        PUBLIC_KEY_HANDLE => b"ca-root-public",
        _ => b"",
    }
}

fn attr_bytes(h: CK_OBJECT_HANDLE, ty: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
    match (h, ty) {
        (_, CKA_CLASS) => object_class(h).map(|c| (c as CK_ULONG).to_ne_bytes().to_vec()),
        (_, CKA_TOKEN) => Some(vec![1]),
        (PRIVATE_KEY_HANDLE, CKA_PRIVATE) => Some(vec![1]),
        (PRIVATE_KEY_HANDLE, CKA_SIGN) => Some(vec![1]),
        (PRIVATE_KEY_HANDLE, CKA_SENSITIVE) => Some(vec![1]),
        (PRIVATE_KEY_HANDLE, CKA_EXTRACTABLE) => Some(vec![0]),
        (PRIVATE_KEY_HANDLE, CKA_ALWAYS_AUTHENTICATE) => Some(vec![0]),
        (PUBLIC_KEY_HANDLE, CKA_VERIFY) => Some(vec![1]),
        (PUBLIC_KEY_HANDLE, CKA_PRIVATE) => Some(vec![0]),
        (CERT_HANDLE, CKA_PRIVATE) => Some(vec![0]),
        (_, CKA_LABEL) => Some(object_label(h).to_vec()),
        (_, CKA_ID) => Some(vec![1]),
        (_, CKA_KEY_TYPE) if h != CERT_HANDLE => Some((CKK_EC as CK_ULONG).to_ne_bytes().to_vec()),
        (CERT_HANDLE, CKA_CERTIFICATE_TYPE) => Some((CKC_X_509 as CK_ULONG).to_ne_bytes().to_vec()),
        (CERT_HANDLE, CKA_VALUE) => None, // filled from state
        (_, CKA_EC_PARAMS) if h != CERT_HANDLE => Some(EC_PARAMS.to_vec()),
        (_, CKA_EC_POINT) if h != CERT_HANDLE => None, // filled from state
        _ => None,
    }
}

fn get_attribute(state: &State, h: CK_OBJECT_HANDLE, ty: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
    match (h, ty) {
        (CERT_HANDLE, CKA_VALUE) => Some(state.cert.clone()),
        (_, CKA_EC_POINT) if h != CERT_HANDLE => {
            let point = &state.public_point;
            let mut out = vec![0x04, point.len() as u8];
            out.extend_from_slice(point);
            Some(out)
        }
        _ => attr_bytes(h, ty),
    }
}

fn sign_digest(state: &mut State, digest: &[u8; 32]) -> Result<Vec<u8>, CK_RV> {
    let card = state.card.as_mut().ok_or(CKR_USER_NOT_LOGGED_IN)?;
    let (_, sw) = card.begin(0x02, 0x02, 32).map_err(|_| CKR_DEVICE_ERROR)?;
    if sw != 0x9000 {
        return Err(CKR_FUNCTION_FAILED);
    }
    let (_, sw) = card.chunk(digest).map_err(|_| CKR_DEVICE_ERROR)?;
    if sw != 0x9000 {
        return Err(CKR_FUNCTION_FAILED);
    }
    let (_, sw) = card.review(0).map_err(|_| CKR_DEVICE_ERROR)?;
    if sw != 0x9000 {
        return Err(CKR_FUNCTION_FAILED);
    }
    let (_, sw) = card.commit().map_err(|_| CKR_DEVICE_ERROR)?;
    if sw != 0x9000 {
        return Err(CKR_FUNCTION_FAILED);
    }
    let sig = card.fetch_result().map_err(|_| CKR_DEVICE_ERROR)?;
    match sig {
        Some(s) if s.len() == 64 => Ok(s),
        _ => Err(CKR_SIGNATURE_INVALID),
    }
}

unsafe fn write_attr(attr: *mut CK_ATTRIBUTE, value: Option<Vec<u8>>) -> CK_RV {
    if attr.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let a = &mut *attr;
    match value {
        None => {
            // Standard PKCS#11 behaviour for an attribute an object does not
            // have: report it unavailable, but do not fail the whole call.
            a.ulValueLen = CK_UNAVAILABLE;
            CKR_OK
        }
        Some(v) => {
            if a.pValue.is_null() {
                a.ulValueLen = v.len() as CK_ULONG;
                return CKR_OK;
            }
            if a.ulValueLen < v.len() as CK_ULONG {
                a.ulValueLen = v.len() as CK_ULONG;
                return CKR_BUFFER_TOO_SMALL;
            }
            std::ptr::copy_nonoverlapping(v.as_ptr(), a.pValue as *mut u8, v.len());
            a.ulValueLen = v.len() as CK_ULONG;
            CKR_OK
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_Initialize(_args: *mut std::os::raw::c_void) -> CK_RV {
    let mut state = STATE.lock().unwrap();
    if state.initialized {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    // External daemon mode: multiple PKCS#11 processes (e.g. one
    // `pkcs11-tool --sign` and a later `--verify`) share one simulator and
    // therefore one token identity. This is the normal test/e2e mode.
    if let Ok(port) = std::env::var("SIGNER_SIM_PORT") {
        let Ok(port) = port.parse::<u16>() else {
            return CKR_DEVICE_ERROR;
        };
        let fixtures = match std::env::var("SIGNER_SIM_FIXTURES") {
            Ok(f) => f,
            Err(_) => return CKR_DEVICE_ERROR,
        };
        let cert = match std::fs::read(Path::new(&fixtures).join("ca_root.der")) {
            Ok(c) => c,
            Err(_) => return CKR_DEVICE_ERROR,
        };
        let pubkey_hex = match std::fs::read_to_string(Path::new(&fixtures).join("ca_pubkey.hex")) {
            Ok(h) => h.trim().to_string(),
            Err(_) => return CKR_DEVICE_ERROR,
        };
        let public_point = match (pubkey_hex.len(), hex_decode(&pubkey_hex)) {
            (130, Some(p)) if p.len() == 65 => p,
            _ => return CKR_DEVICE_ERROR,
        };
        state.port = port;
        state.cert = cert;
        state.public_point = public_point;
        state.sim = None;
        state.initialized = true;
        return CKR_OK;
    }

    let sim_bin =
        std::env::var("SIGNER_SIM_BIN").unwrap_or_else(|_| "target/debug/trusted-sim".to_string());
    let mut sim = match SimChild::start_with_auto_approve(Path::new(&sim_bin), None, true) {
        Ok(sim) => sim,
        Err(_) => return CKR_DEVICE_ERROR,
    };
    let cert = match std::fs::read(sim.fixtures_dir.join("ca_root.der")) {
        Ok(c) => c,
        Err(_) => {
            drop(sim);
            return CKR_DEVICE_ERROR;
        }
    };
    let pubkey_hex = match sim.console("ca-pubkey") {
        Ok(v) => v
            .get("pubkey")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        Err(_) => {
            drop(sim);
            return CKR_DEVICE_ERROR;
        }
    };
    let public_point = match (pubkey_hex.len(), hex_decode(&pubkey_hex)) {
        (130, Some(p)) if p.len() == 65 => p,
        _ => {
            drop(sim);
            return CKR_DEVICE_ERROR;
        }
    };
    state.port = sim.port;
    state.cert = cert;
    state.public_point = public_point;
    state.sim = Some(sim);
    state.initialized = true;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Finalize(_reserved: *mut std::os::raw::c_void) -> CK_RV {
    let mut state = STATE.lock().unwrap();
    if let Some(mut sim) = state.sim.take() {
        sim.stop();
    }
    state.card = None;
    state.session_open = false;
    state.logged_in = false;
    state.sign_mech = None;
    state.find.clear();
    state.find_pos = 0;
    state.initialized = false;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    let info = &mut *info;
    *info = CK_INFO::default();
    info.cryptokiVersion = CK_VERSION {
        major: 2,
        minor: 40,
    };
    fill_bytes(&mut info.manufacturerID, b"Amperstrand");
    info.libraryDescription = [0; 32];
    fill_bytes(
        &mut info.libraryDescription,
        b"trusted-signer PKCS#11 simulator",
    );
    info.libraryVersion = CK_VERSION { major: 0, minor: 1 };
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    static FUNCTION_LIST: OnceLock<CK_FUNCTION_LIST> = OnceLock::new();
    let list_ref = FUNCTION_LIST.get_or_init(|| {
        let mut l: CK_FUNCTION_LIST = unsafe { std::mem::zeroed() };
        l.version = CK_VERSION {
            major: 2,
            minor: 40,
        };
        l.C_Initialize = Some(C_Initialize);
        l.C_Finalize = Some(C_Finalize);
        l.C_GetInfo = Some(C_GetInfo);
        l.C_GetFunctionList = Some(C_GetFunctionList);
        l.C_GetSlotList = Some(C_GetSlotList);
        l.C_GetSlotInfo = Some(C_GetSlotInfo);
        l.C_GetTokenInfo = Some(C_GetTokenInfo);
        l.C_GetMechanismList = Some(C_GetMechanismList);
        l.C_GetMechanismInfo = Some(C_GetMechanismInfo);
        l.C_OpenSession = Some(C_OpenSession);
        l.C_CloseSession = Some(C_CloseSession);
        l.C_CloseAllSessions = Some(C_CloseAllSessions);
        l.C_GetSessionInfo = Some(C_GetSessionInfo);
        l.C_Login = Some(C_Login);
        l.C_Logout = Some(C_Logout);
        l.C_GetAttributeValue = Some(C_GetAttributeValue);
        l.C_FindObjectsInit = Some(C_FindObjectsInit);
        l.C_FindObjects = Some(C_FindObjects);
        l.C_FindObjectsFinal = Some(C_FindObjectsFinal);
        l.C_SignInit = Some(C_SignInit);
        l.C_Sign = Some(C_Sign);
        l.C_VerifyInit = Some(C_VerifyInit);
        l.C_Verify = Some(C_Verify);
        l
    });
    if list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *list = list_ref as *const CK_FUNCTION_LIST as *mut CK_FUNCTION_LIST;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    slot_list: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    let state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let _ = token_present; // one token-bearing slot is always present
    if slot_list.is_null() {
        *count = 1;
        return CKR_OK;
    }
    if *count < 1 {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    *slot_list = SLOT_ID;
    *count = 1;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotInfo(slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    if slot != SLOT_ID || info.is_null() {
        return CKR_SLOT_ID_INVALID;
    }
    let state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    let info = &mut *info;
    *info = CK_SLOT_INFO::default();
    fill_bytes(&mut info.slotDescription, b"trusted-signer simulator");
    fill_bytes(&mut info.manufacturerID, b"Amperstrand");
    info.flags = CKF_TOKEN_PRESENT;
    info.hardwareVersion = CK_VERSION { major: 0, minor: 1 };
    info.firmwareVersion = CK_VERSION { major: 0, minor: 1 };
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetTokenInfo(slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    if slot != SLOT_ID || info.is_null() {
        return CKR_SLOT_ID_INVALID;
    }
    let state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    let info = &mut *info;
    *info = CK_TOKEN_INFO::default();
    fill_bytes(&mut info.label, b"trusted-signer-sim");
    fill_bytes(&mut info.manufacturerID, b"Amperstrand");
    fill_bytes(&mut info.model, b"trusted-sim");
    fill_bytes(&mut info.serialNumber, b"SIM1");
    info.flags = CKF_TOKEN_INITIALIZED | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED;
    info.ulMaxSessionCount = 1;
    info.ulSessionCount = if state.session_open { 1 } else { 0 };
    info.ulMaxRwSessionCount = 1;
    info.ulRwSessionCount = if state.session_open { 1 } else { 0 };
    info.ulMaxPinLen = 8;
    info.ulMinPinLen = 4;
    info.hardwareVersion = CK_VERSION { major: 0, minor: 1 };
    info.firmwareVersion = CK_VERSION { major: 0, minor: 1 };
    CKR_OK
}

const MECHANISMS: [CK_MECHANISM_TYPE; 2] = [CKM_ECDSA, CKM_ECDSA_SHA256];

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismList(
    slot: CK_SLOT_ID,
    list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    if slot != SLOT_ID || count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if list.is_null() {
        *count = MECHANISMS.len() as CK_ULONG;
        return CKR_OK;
    }
    if *count < MECHANISMS.len() as CK_ULONG {
        *count = MECHANISMS.len() as CK_ULONG;
        return CKR_BUFFER_TOO_SMALL;
    }
    for (i, m) in MECHANISMS.iter().enumerate() {
        *list.add(i) = *m;
    }
    *count = MECHANISMS.len() as CK_ULONG;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slot: CK_SLOT_ID,
    mechanism: CK_MECHANISM_TYPE,
    info: *mut CK_MECHANISM_INFO,
) -> CK_RV {
    if slot != SLOT_ID || info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !MECHANISMS.contains(&mechanism) {
        return CKR_MECHANISM_INVALID;
    }
    let state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    *info = CK_MECHANISM_INFO {
        ulMinKeySize: 256,
        ulMaxKeySize: 256,
        flags: CKF_SIGN | CKF_VERIFY,
    };
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_OpenSession(
    slot: CK_SLOT_ID,
    flags: CK_FLAGS,
    _app: *mut std::os::raw::c_void,
    _notify: CK_NOTIFY,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    if slot != SLOT_ID || session.is_null() || flags & CKF_SERIAL_SESSION == 0 {
        return CKR_ARGUMENTS_BAD;
    }
    let mut state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if state.session_open {
        return CKR_SESSION_COUNT;
    }
    state.session_open = true;
    state.logged_in = false;
    *session = SESSION_HANDLE;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    if session != SESSION_HANDLE {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    state.session_open = false;
    state.logged_in = false;
    state.card = None;
    state.sign_mech = None;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseAllSessions(slot: CK_SLOT_ID) -> CK_RV {
    if slot != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    state.session_open = false;
    state.logged_in = false;
    state.card = None;
    state.sign_mech = None;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
    if session != SESSION_HANDLE || info.is_null() {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    *info = CK_SESSION_INFO {
        slotID: SLOT_ID,
        state: if state.logged_in {
            CKS_RW_USER_FUNCTIONS
        } else {
            CKS_RO_PUBLIC_SESSION
        },
        flags: CKF_SERIAL_SESSION,
        ulDeviceError: 0,
    };
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Login(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
) -> CK_RV {
    if session != SESSION_HANDLE {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if user_type != CKU_USER {
        return CKR_USER_TYPE_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    if !state.initialized {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if state.logged_in {
        return CKR_USER_ALREADY_LOGGED_IN;
    }
    if pin.is_null() || pin_len == 0 {
        return CKR_PIN_INVALID;
    }
    let pin_bytes = std::slice::from_raw_parts(pin, pin_len as usize);
    let addr = format!("127.0.0.1:{}", state.port);
    if std::env::var_os("SIGNER_PKCS11_DEBUG").is_some() {
        eprintln!("trusted-pkcs11: login addr={addr} pin_len={pin_len}");
    }
    let mut card = match CardClient::connect(&addr) {
        Ok(c) => c,
        Err(e) => {
            if std::env::var_os("SIGNER_PKCS11_DEBUG").is_some() {
                eprintln!("trusted-pkcs11: connect error: {e}");
            }
            return CKR_DEVICE_ERROR;
        }
    };
    let (_, sw) = match card.select() {
        Ok(r) => r,
        Err(_) => return CKR_DEVICE_ERROR,
    };
    if sw != 0x9000 {
        return CKR_DEVICE_ERROR;
    }
    let pin_str = match std::str::from_utf8(pin_bytes) {
        Ok(s) => s.trim_matches(|c| c == '\0' || c == '\u{ff}').to_string(),
        Err(_) => return CKR_PIN_INVALID,
    };
    let (_, sw) = match card.verify(&pin_str) {
        Ok(r) => r,
        Err(_) => return CKR_DEVICE_ERROR,
    };
    match sw {
        0x9000 => {}
        0x63C0..=0x63CF => return CKR_PIN_INCORRECT,
        0x6983 => return CKR_PIN_LOCKED,
        _ => return CKR_DEVICE_ERROR,
    }
    state.card = Some(card);
    state.logged_in = true;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    if session != SESSION_HANDLE {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    state.logged_in = false;
    state.card = None;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if session != SESSION_HANDLE {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut matches = Vec::new();
    for h in [PRIVATE_KEY_HANDLE, CERT_HANDLE, PUBLIC_KEY_HANDLE] {
        let mut ok = true;
        for i in 0..count as usize {
            let a = &*template.add(i);
            let Some(want) = get_attribute(&state, h, a.type_) else {
                ok = false;
                break;
            };
            if a.pValue.is_null() {
                continue;
            }
            let got = std::slice::from_raw_parts(a.pValue as *const u8, a.ulValueLen as usize);
            if got != want.as_slice() {
                ok = false;
                break;
            }
        }
        if ok {
            matches.push(h);
        }
    }
    drop(state);
    let mut state = STATE.lock().unwrap();
    state.find = matches;
    state.find_pos = 0;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjects(
    session: CK_SESSION_HANDLE,
    objects: *mut CK_OBJECT_HANDLE,
    max_count: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
    if session != SESSION_HANDLE || objects.is_null() || count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mut state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if state.find_pos >= state.find.len() {
        *count = 0;
        return CKR_OK;
    }
    let n = max_count.min((state.find.len() - state.find_pos) as CK_ULONG);
    for i in 0..n as usize {
        *objects.add(i) = state.find[state.find_pos + i];
    }
    state.find_pos += n as usize;
    *count = n;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
    if session != SESSION_HANDLE {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    state.find.clear();
    state.find_pos = 0;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if session != SESSION_HANDLE {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if object_class(object).is_none() {
        return CKR_OBJECT_HANDLE_INVALID;
    }
    let mut rv = CKR_OK;
    for i in 0..count as usize {
        let a = template.add(i);
        let value = get_attribute(&state, object, (*a).type_);
        let r = write_attr(a, value);
        if r != CKR_OK && rv == CKR_OK {
            rv = r;
        }
    }
    rv
}

#[no_mangle]
pub unsafe extern "C" fn C_SignInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    if session != SESSION_HANDLE || mechanism.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let m = (*mechanism).mechanism;
    if !MECHANISMS.contains(&m) {
        return CKR_MECHANISM_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if !state.logged_in {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if key != PRIVATE_KEY_HANDLE {
        return CKR_KEY_HANDLE_INVALID;
    }
    state.sign_mech = Some(m);
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Sign(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> CK_RV {
    if session != SESSION_HANDLE || data.is_null() || signature_len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mut state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if !state.logged_in {
        return CKR_USER_NOT_LOGGED_IN;
    }
    let Some(mech) = state.sign_mech else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let input = std::slice::from_raw_parts(data, data_len as usize);
    let digest: [u8; 32] = match mech {
        CKM_ECDSA => {
            if input.len() != 32 {
                return CKR_DATA_LEN_RANGE;
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(input);
            d
        }
        CKM_ECDSA_SHA256 => Sha256::digest(input).into(),
        _ => return CKR_MECHANISM_INVALID,
    };
    if signature.is_null() {
        *signature_len = 64;
        return CKR_OK;
    }
    if *signature_len < 64 {
        *signature_len = 64;
        return CKR_BUFFER_TOO_SMALL;
    }
    if std::env::var_os("SIGNER_PKCS11_DEBUG").is_some() {
        eprintln!(
            "trusted-pkcs11: sign mech={mech:#x} input_len={} digest={:02x?}",
            input.len(),
            digest
        );
    }
    let sig = match sign_digest(&mut state, &digest) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if std::env::var_os("SIGNER_PKCS11_DEBUG").is_some() {
        eprintln!("trusted-pkcs11: signature={:02x?}", sig);
    }
    std::ptr::copy_nonoverlapping(sig.as_ptr(), signature, 64);
    *signature_len = 64;
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifyInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    if session != SESSION_HANDLE || mechanism.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !MECHANISMS.contains(&(*mechanism).mechanism) {
        return CKR_MECHANISM_INVALID;
    }
    if key != PUBLIC_KEY_HANDLE && key != PRIVATE_KEY_HANDLE {
        return CKR_KEY_HANDLE_INVALID;
    }
    let mut state = STATE.lock().unwrap();
    if !state.session_open {
        return CKR_SESSION_HANDLE_INVALID;
    }
    state.sign_mech = Some((*mechanism).mechanism);
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Verify(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    signature_len: CK_ULONG,
) -> CK_RV {
    if session != SESSION_HANDLE || data.is_null() || signature.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let state = STATE.lock().unwrap();
    let Some(mech) = state.sign_mech else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let input = std::slice::from_raw_parts(data, data_len as usize);
    let digest: [u8; 32] = match mech {
        CKM_ECDSA => {
            if input.len() != 32 {
                return CKR_DATA_LEN_RANGE;
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(input);
            d
        }
        CKM_ECDSA_SHA256 => Sha256::digest(input).into(),
        _ => return CKR_MECHANISM_INVALID,
    };
    if signature_len != 64 {
        return CKR_SIGNATURE_LEN_RANGE;
    }
    let raw = std::slice::from_raw_parts(signature, 64);
    let sig = match Signature::from_slice(raw) {
        Ok(s) => s,
        Err(_) => return CKR_SIGNATURE_INVALID,
    };
    let vk = match VerifyingKey::from_sec1_bytes(&state.public_point) {
        Ok(v) => v,
        Err(_) => return CKR_KEY_HANDLE_INVALID,
    };
    if vk.verify_prehash(&digest, &sig).is_ok() {
        CKR_OK
    } else {
        CKR_SIGNATURE_INVALID
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
