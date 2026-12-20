//! PKCS#11 entry points of the signer module.
//!
//! `native-pkcs11` provides every `C_*` function and a complete function
//! list. Through its `custom-function-list` feature this crate supplies
//! `C_GetFunctionList`, registers the signer backend, and replaces the
//! entries that must describe the signer rather than a platform key store:
//! the 2.40 version and identity strings, the device PIN at `C_Login`, token
//! flags, an EC-only mechanism list, and the login check at `C_SignInit`.
//!
//! Each replacement (`signer_C_*`) first delegates to the framework's
//! function of the same name, so initialization and session-handle checks
//! stay in one place. They are wired into the list instead of sharing the
//! framework's symbol names, which would be duplicate definitions.

use std::sync::Mutex;

use native_pkcs11::{CKR_OK, CK_FUNCTION_LIST_PTR_PTR, CK_RV, FUNC_LIST};
use native_pkcs11_traits::register_backend;
use pkcs11_sys::*;

use crate::adapter;
use crate::adapter::{LoginError, PIN_MAX_LEN, PIN_MIN_LEN};
use crate::backend::SignerBackend;

const SLOT_ID: CK_SLOT_ID = 1;
/// `((CK_ULONG)-1)`: no limit, or no information. `pkcs11-sys` defines
/// `CK_EFFECTIVELY_INFINITE` as 0, so both sentinels are defined here.
const CK_UNAVAILABLE_INFORMATION: CK_ULONG = CK_ULONG::MAX;
const CK_EFFECTIVELY_INFINITE: CK_ULONG = CK_ULONG::MAX;
const CRYPTOKI_VERSION: CK_VERSION = CK_VERSION {
    major: 2,
    minor: 40,
};
const LIBRARY_VERSION: CK_VERSION = CK_VERSION { major: 0, minor: 1 };
const MANUFACTURER: &[u8] = b"Amperstrand";
const LIBRARY_DESCRIPTION: &[u8] = b"trusted-signer PKCS#11 simulator";
const SLOT_DESCRIPTION: &[u8] = b"trusted-signer simulator";
const TOKEN_LABEL: &[u8] = b"trusted-signer-sim";
const TOKEN_MODEL: &[u8] = b"trusted-sim";
const TOKEN_SERIAL: &[u8] = b"SIM1";
/// The token signs 32-byte digests with its P-256 key. `C_Verify` is not
/// implemented by the framework, so `CKF_VERIFY` is not advertised.
const MECHANISMS: [CK_MECHANISM_TYPE; 1] = [CKM_ECDSA];
const MECHANISM_FLAGS: CK_FLAGS = CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS;

/// Space-padded, fixed-width PKCS#11 string.
fn padded<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut out = [b' '; N];
    let n = N.min(text.len());
    out[..n].copy_from_slice(&text[..n]);
    out
}

#[no_mangle]
pub extern "C" fn C_GetFunctionList(list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    register_backend(Box::new(SignerBackend));
    // SAFETY: `FUNC_LIST` is the plain static the framework hands out as is.
    // Each store replaces one entry with a function of the same signature,
    // and repeating the stores is harmless.
    unsafe {
        let list_ptr = std::ptr::addr_of_mut!(FUNC_LIST);
        (*list_ptr).version = CRYPTOKI_VERSION;
        (*list_ptr).C_GetFunctionList = Some(C_GetFunctionList);
        (*list_ptr).C_Initialize = Some(signer_C_Initialize);
        (*list_ptr).C_Finalize = Some(signer_C_Finalize);
        (*list_ptr).C_GetInfo = Some(signer_C_GetInfo);
        (*list_ptr).C_GetSlotInfo = Some(signer_C_GetSlotInfo);
        (*list_ptr).C_GetTokenInfo = Some(signer_C_GetTokenInfo);
        (*list_ptr).C_GetMechanismList = Some(signer_C_GetMechanismList);
        (*list_ptr).C_GetMechanismInfo = Some(signer_C_GetMechanismInfo);
        (*list_ptr).C_OpenSession = Some(signer_C_OpenSession);
        (*list_ptr).C_CloseSession = Some(signer_C_CloseSession);
        (*list_ptr).C_CloseAllSessions = Some(signer_C_CloseAllSessions);
        (*list_ptr).C_FindObjectsInit = Some(signer_C_FindObjectsInit);
        (*list_ptr).C_FindObjects = Some(signer_C_FindObjects);
        (*list_ptr).C_FindObjectsFinal = Some(signer_C_FindObjectsFinal);
        (*list_ptr).C_GetSessionInfo = Some(signer_C_GetSessionInfo);
        (*list_ptr).C_Login = Some(signer_C_Login);
        (*list_ptr).C_Logout = Some(signer_C_Logout);
        (*list_ptr).C_SignInit = Some(signer_C_SignInit);
        *list = list_ptr;
    }
    CKR_OK
}

/// Start the token after the framework accepted the initialization.
pub unsafe extern "C" fn signer_C_Initialize(p_init_args: CK_VOID_PTR) -> CK_RV {
    // A forked child starts over, and the framework's own flag was
    // inherited: take the module back before the framework is asked.
    adapter::reclaim_forked();
    // The framework installs a `tracing` subscriber whose registry keeps
    // per-thread state. glibc destroys that state, for the main thread,
    // before running `atexit` handlers, and hosts such as OpenSSL call back
    // into the module from one (`OPENSSL_cleanup` closes sessions). A span
    // created then panics. The module is therefore silent unless tracing is
    // explicitly requested; installing a no-op first makes the framework skip
    // its own subscriber.
    if std::env::var_os("SIGNER_PKCS11_TRACE").is_none() {
        let _ =
            tracing::subscriber::set_global_default(tracing::subscriber::NoSubscriber::default());
    }
    let rv = native_pkcs11::C_Initialize(p_init_args);
    if rv != CKR_OK {
        return rv;
    }
    match adapter::initialize() {
        Ok(()) => CKR_OK,
        Err(e) => {
            tracing::error!(error = %e, "trusted-signer simulator is unavailable");
            native_pkcs11::C_Finalize(std::ptr::null_mut());
            CKR_DEVICE_ERROR
        }
    }
}

pub unsafe extern "C" fn signer_C_Finalize(p_reserved: CK_VOID_PTR) -> CK_RV {
    let rv = native_pkcs11::C_Finalize(p_reserved);
    if rv == CKR_OK {
        FIND.lock().unwrap().clear();
        adapter::finalize();
    }
    rv
}

pub unsafe extern "C" fn signer_C_GetInfo(p_info: CK_INFO_PTR) -> CK_RV {
    if !adapter::is_initialized() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *p_info = CK_INFO {
        cryptokiVersion: CRYPTOKI_VERSION,
        manufacturerID: padded(MANUFACTURER),
        flags: 0,
        libraryDescription: padded(LIBRARY_DESCRIPTION),
        libraryVersion: LIBRARY_VERSION,
    };
    CKR_OK
}

pub unsafe extern "C" fn signer_C_GetSlotInfo(
    slot_id: CK_SLOT_ID,
    p_info: CK_SLOT_INFO_PTR,
) -> CK_RV {
    if !adapter::is_initialized() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *p_info = CK_SLOT_INFO {
        slotDescription: padded(SLOT_DESCRIPTION),
        manufacturerID: padded(MANUFACTURER),
        flags: CKF_TOKEN_PRESENT,
        hardwareVersion: LIBRARY_VERSION,
        firmwareVersion: LIBRARY_VERSION,
    };
    CKR_OK
}

pub unsafe extern "C" fn signer_C_GetTokenInfo(
    slot_id: CK_SLOT_ID,
    p_info: CK_TOKEN_INFO_PTR,
) -> CK_RV {
    if !adapter::is_initialized() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *p_info = CK_TOKEN_INFO {
        label: padded(TOKEN_LABEL),
        manufacturerID: padded(MANUFACTURER),
        model: padded(TOKEN_MODEL),
        serialNumber: padded(TOKEN_SERIAL),
        flags: CKF_TOKEN_INITIALIZED
            | CKF_LOGIN_REQUIRED
            | CKF_USER_PIN_INITIALIZED
            | CKF_WRITE_PROTECTED,
        ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
        ulSessionCount: CK_UNAVAILABLE_INFORMATION,
        ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
        ulRwSessionCount: CK_UNAVAILABLE_INFORMATION,
        ulMaxPinLen: PIN_MAX_LEN as CK_ULONG,
        ulMinPinLen: PIN_MIN_LEN as CK_ULONG,
        ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
        ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
        ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
        ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
        hardwareVersion: LIBRARY_VERSION,
        firmwareVersion: LIBRARY_VERSION,
        ..Default::default()
    };
    CKR_OK
}

pub unsafe extern "C" fn signer_C_GetMechanismList(
    slot_id: CK_SLOT_ID,
    p_mechanism_list: CK_MECHANISM_TYPE_PTR,
    p_count: CK_ULONG_PTR,
) -> CK_RV {
    if !adapter::is_initialized() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if p_count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !p_mechanism_list.is_null() {
        if (*p_count as usize) < MECHANISMS.len() {
            *p_count = MECHANISMS.len() as CK_ULONG;
            return CKR_BUFFER_TOO_SMALL;
        }
        (*p_mechanism_list) = MECHANISMS[0];
    }
    *p_count = MECHANISMS.len() as CK_ULONG;
    CKR_OK
}

pub unsafe extern "C" fn signer_C_GetMechanismInfo(
    slot_id: CK_SLOT_ID,
    mechanism: CK_MECHANISM_TYPE,
    p_info: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    if !adapter::is_initialized() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if !MECHANISMS.contains(&mechanism) {
        return CKR_MECHANISM_INVALID;
    }
    if p_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *p_info = CK_MECHANISM_INFO {
        ulMinKeySize: 256,
        ulMaxKeySize: 256,
        flags: MECHANISM_FLAGS,
    };
    CKR_OK
}

pub unsafe extern "C" fn signer_C_OpenSession(
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
    p_application: CK_VOID_PTR,
    notify: CK_NOTIFY,
    p_session: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    let rv = native_pkcs11::C_OpenSession(slot_id, flags, p_application, notify, p_session);
    if rv == CKR_OK {
        adapter::session_opened();
    }
    rv
}

pub unsafe extern "C" fn signer_C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    let rv = native_pkcs11::C_CloseSession(session);
    if rv == CKR_OK {
        forget_find(session);
        adapter::session_closed();
    }
    rv
}

pub unsafe extern "C" fn signer_C_CloseAllSessions(slot_id: CK_SLOT_ID) -> CK_RV {
    let rv = native_pkcs11::C_CloseAllSessions(slot_id);
    if rv == CKR_OK {
        FIND.lock().unwrap().clear();
        adapter::all_sessions_closed();
    }
    rv
}

/// Report whether the token is really logged in. The framework models a
/// protected authentication path and reports every session as logged in;
/// clients use this state to decide whether to send the PIN at all.
pub unsafe extern "C" fn signer_C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    p_info: CK_SESSION_INFO_PTR,
) -> CK_RV {
    let rv = native_pkcs11::C_GetSessionInfo(session, p_info);
    if rv != CKR_OK {
        return rv;
    }
    let read_write = (*p_info).flags & CKF_RW_SESSION != 0;
    (*p_info).state = match (adapter::is_logged_in(), read_write) {
        (true, false) => CKS_RO_USER_FUNCTIONS,
        (true, true) => CKS_RW_USER_FUNCTIONS,
        (false, false) => CKS_RO_PUBLIC_SESSION,
        (false, true) => CKS_RW_PUBLIC_SESSION,
    };
    CKR_OK
}

/// Matches of the search in progress, per session: the framework's object
/// store is a hash map, so its order changes from run to run. Handles are
/// assigned in the order objects are discovered, so serving them in handle
/// order makes a listing stable (profile, certificate, public key, private
/// key), which people diffing `pkcs11-tool` output rely on.
type Find = (CK_SESSION_HANDLE, Vec<CK_OBJECT_HANDLE>, usize);
static FIND: Mutex<Vec<Find>> = Mutex::new(Vec::new());

fn forget_find(session: CK_SESSION_HANDLE) {
    forget_find_in(&mut FIND.lock().unwrap(), session);
}

fn forget_find_in(find: &mut Vec<Find>, session: CK_SESSION_HANDLE) {
    find.retain(|(owner, _, _)| *owner != session);
}

/// Start a search: run the framework's, collect every match at once, and
/// order it.
pub unsafe extern "C" fn signer_C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> CK_RV {
    let rv = native_pkcs11::C_FindObjectsInit(session, template, count);
    if rv != CKR_OK {
        return rv;
    }
    let mut matches = Vec::new();
    let mut batch = [0 as CK_OBJECT_HANDLE; 16];
    loop {
        let mut found: CK_ULONG = 0;
        let rv = native_pkcs11::C_FindObjects(
            session,
            batch.as_mut_ptr(),
            batch.len() as CK_ULONG,
            &mut found,
        );
        if rv != CKR_OK {
            return rv;
        }
        matches.extend_from_slice(&batch[..found as usize]);
        if found == 0 {
            break;
        }
    }
    matches.sort_unstable();
    let mut find = FIND.lock().unwrap();
    forget_find_in(&mut find, session);
    find.push((session, matches, 0));
    CKR_OK
}

pub unsafe extern "C" fn signer_C_FindObjects(
    session: CK_SESSION_HANDLE,
    objects: CK_OBJECT_HANDLE_PTR,
    max_count: CK_ULONG,
    count: CK_ULONG_PTR,
) -> CK_RV {
    let mut info: CK_SESSION_INFO = std::mem::zeroed();
    let rv = native_pkcs11::C_GetSessionInfo(session, &mut info);
    if rv != CKR_OK {
        return rv;
    }
    let mut find = FIND.lock().unwrap();
    let Some((_, matches, position)) = find.iter_mut().find(|(owner, _, _)| *owner == session)
    else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let remaining = matches.len() - *position;
    let n = max_count.min(remaining as CK_ULONG) as usize;
    matches[*position..*position + n]
        .iter()
        .enumerate()
        .for_each(|(slot, handle)| *objects.add(slot) = *handle);
    *position += n;
    *count = n as CK_ULONG;
    CKR_OK
}

pub unsafe extern "C" fn signer_C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
    let mut info: CK_SESSION_INFO = std::mem::zeroed();
    let rv = native_pkcs11::C_GetSessionInfo(session, &mut info);
    if rv != CKR_OK {
        return rv;
    }
    forget_find(session);
    // The framework validates the session and discards its own cursor.
    native_pkcs11::C_FindObjectsFinal(session)
}

/// Log in with the device PIN. PKCS#11 logs a token in, not a session, so
/// the verified connection is kept for every session.
pub unsafe extern "C" fn signer_C_Login(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    p_pin: CK_UTF8CHAR_PTR,
    pin_len: CK_ULONG,
) -> CK_RV {
    let rv = native_pkcs11::C_Login(session, user_type, p_pin, pin_len);
    if rv != CKR_OK {
        return rv;
    }
    if user_type != CKU_USER {
        return CKR_USER_TYPE_INVALID;
    }
    if p_pin.is_null() || pin_len == 0 {
        return CKR_ARGUMENTS_BAD;
    }
    if pin_len as usize > adapter::PIN_SCAN_LIMIT {
        return CKR_PIN_LEN_RANGE;
    }
    let pin = std::slice::from_raw_parts(p_pin, pin_len as usize);
    match adapter::login(pin) {
        Ok(()) => CKR_OK,
        Err(e) => login_rv(e),
    }
}

fn login_rv(e: LoginError) -> CK_RV {
    match e {
        LoginError::NotInitialized => CKR_CRYPTOKI_NOT_INITIALIZED,
        LoginError::AlreadyLoggedIn => CKR_USER_ALREADY_LOGGED_IN,
        LoginError::BadPin => CKR_PIN_LEN_RANGE,
        LoginError::WrongPin => CKR_PIN_INCORRECT,
        LoginError::PinLocked => CKR_PIN_LOCKED,
        LoginError::Device => CKR_DEVICE_ERROR,
    }
}

pub unsafe extern "C" fn signer_C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    let rv = native_pkcs11::C_Logout(session);
    if rv != CKR_OK {
        return rv;
    }
    if adapter::logout() {
        CKR_OK
    } else {
        CKR_USER_NOT_LOGGED_IN
    }
}

/// Require a login before the framework creates a signing context for the
/// private key, and start a new device operation.
pub unsafe extern "C" fn signer_C_SignInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    if p_mechanism.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    // Validate initialization and the session without side effects.
    let mut info: CK_SESSION_INFO = std::mem::zeroed();
    let rv = native_pkcs11::C_GetSessionInfo(session, &mut info);
    if rv != CKR_OK {
        return rv;
    }
    if !adapter::is_logged_in() {
        return CKR_USER_NOT_LOGGED_IN;
    }
    let rv = native_pkcs11::C_SignInit(session, p_mechanism, key);
    if rv == CKR_OK {
        adapter::begin_sign_operation();
    }
    rv
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function_list() -> &'static CK_FUNCTION_LIST {
        // SAFETY: the only pointer argument addresses a valid local.
        unsafe {
            let mut list: CK_FUNCTION_LIST_PTR = std::ptr::null_mut();
            assert_eq!(C_GetFunctionList(&mut list), CKR_OK);
            &*list
        }
    }

    #[test]
    fn function_list_is_complete_and_reports_2_40() {
        let list = function_list();
        assert_eq!(list.version.major, 2);
        assert_eq!(list.version.minor, 40);
        // `CK_FUNCTION_LIST` is #[repr(C)]: the version header padded to one
        // word, then one function pointer per entry. None may be NULL:
        // clients such as OpenSSL's pkcs11-provider call through the list
        // unchecked.
        let word = std::mem::size_of::<usize>();
        let size = std::mem::size_of::<CK_FUNCTION_LIST>();
        assert_eq!(size % word, 0);
        let words = unsafe {
            std::slice::from_raw_parts(list as *const CK_FUNCTION_LIST as *const usize, size / word)
        };
        // 2.40 defines 68 functions.
        assert_eq!(words.len(), 1 + 68);
        for (i, w) in words[1..].iter().enumerate() {
            assert_ne!(*w, 0, "function list entry {i} is NULL");
        }
    }

    #[test]
    fn signer_replacements_are_wired_into_the_list() {
        let list = function_list();
        let wired = [
            (
                "C_Initialize",
                list.C_Initialize.map(|f| f as usize),
                signer_C_Initialize as *const () as usize,
            ),
            (
                "C_Finalize",
                list.C_Finalize.map(|f| f as usize),
                signer_C_Finalize as *const () as usize,
            ),
            (
                "C_GetInfo",
                list.C_GetInfo.map(|f| f as usize),
                signer_C_GetInfo as *const () as usize,
            ),
            (
                "C_GetSlotInfo",
                list.C_GetSlotInfo.map(|f| f as usize),
                signer_C_GetSlotInfo as *const () as usize,
            ),
            (
                "C_GetTokenInfo",
                list.C_GetTokenInfo.map(|f| f as usize),
                signer_C_GetTokenInfo as *const () as usize,
            ),
            (
                "C_GetMechanismList",
                list.C_GetMechanismList.map(|f| f as usize),
                signer_C_GetMechanismList as *const () as usize,
            ),
            (
                "C_GetMechanismInfo",
                list.C_GetMechanismInfo.map(|f| f as usize),
                signer_C_GetMechanismInfo as *const () as usize,
            ),
            (
                "C_OpenSession",
                list.C_OpenSession.map(|f| f as usize),
                signer_C_OpenSession as *const () as usize,
            ),
            (
                "C_CloseSession",
                list.C_CloseSession.map(|f| f as usize),
                signer_C_CloseSession as *const () as usize,
            ),
            (
                "C_CloseAllSessions",
                list.C_CloseAllSessions.map(|f| f as usize),
                signer_C_CloseAllSessions as *const () as usize,
            ),
            (
                "C_FindObjectsInit",
                list.C_FindObjectsInit.map(|f| f as usize),
                signer_C_FindObjectsInit as *const () as usize,
            ),
            (
                "C_FindObjects",
                list.C_FindObjects.map(|f| f as usize),
                signer_C_FindObjects as *const () as usize,
            ),
            (
                "C_FindObjectsFinal",
                list.C_FindObjectsFinal.map(|f| f as usize),
                signer_C_FindObjectsFinal as *const () as usize,
            ),
            (
                "C_GetSessionInfo",
                list.C_GetSessionInfo.map(|f| f as usize),
                signer_C_GetSessionInfo as *const () as usize,
            ),
            (
                "C_Login",
                list.C_Login.map(|f| f as usize),
                signer_C_Login as *const () as usize,
            ),
            (
                "C_Logout",
                list.C_Logout.map(|f| f as usize),
                signer_C_Logout as *const () as usize,
            ),
            (
                "C_SignInit",
                list.C_SignInit.map(|f| f as usize),
                signer_C_SignInit as *const () as usize,
            ),
        ];
        for (name, function, replacement) in wired {
            assert_eq!(function, Some(replacement), "{name}");
        }
    }

    #[test]
    fn fixed_width_strings_are_space_padded() {
        assert_eq!(padded::<4>(b"ab"), *b"ab  ");
        assert_eq!(padded::<2>(b"abcd"), *b"ab");
    }

    #[test]
    fn login_failures_map_to_their_return_values() {
        assert_eq!(login_rv(LoginError::WrongPin), CKR_PIN_INCORRECT);
        assert_eq!(login_rv(LoginError::PinLocked), CKR_PIN_LOCKED);
        assert_eq!(login_rv(LoginError::BadPin), CKR_PIN_LEN_RANGE);
        assert_eq!(
            login_rv(LoginError::AlreadyLoggedIn),
            CKR_USER_ALREADY_LOGGED_IN
        );
        assert_eq!(
            login_rv(LoginError::NotInitialized),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );
        assert_eq!(login_rv(LoginError::Device), CKR_DEVICE_ERROR);
    }
}
