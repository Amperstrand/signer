//! Exercises the module through `cryptoki`, the standard Rust PKCS#11 client.
//!
//! There is one test, because the module's state is process-wide. It needs the
//! built module and simulator (`cargo build -p trusted-pkcs11 -p trusted-sim`)
//! and starts its own simulator with automatic approval.

mod common;

use common::{built, in_a_forked_child};
use std::path::Path;

use cryptoki::context::CInitializeArgs;
use cryptoki::context::CInitializeFlags;
use cryptoki::context::Pkcs11;
use cryptoki::error::Error;
use cryptoki::error::RvError;
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::MechanismType;
use cryptoki::object::Attribute;
use cryptoki::object::AttributeType;
use cryptoki::object::ObjectClass;
use cryptoki::session::SessionState;
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::Signature;
use p256::ecdsa::VerifyingKey;
use sha2::Digest;
use sha2::Sha256;
use sha2::Sha512;
use trusted_client::CardClient;
use trusted_client::SimChild;
use trusted_client::APP_RAW_DIGEST;
use trusted_client::MECH_ECDSA_PREHASHED;
use trusted_client::SW_OK;
use x509_cert::der::Decode;
use x509_cert::Certificate;

const KEY_ID: [u8; 1] = [0x01];
const PIN: &str = "123456";

/// Count of signatures the device produced so far.
fn device_signatures(audit: &Path) -> usize {
    std::fs::read_to_string(audit)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("\"op\":\"sign\""))
        .count()
}

fn pkcs11_error(error: &Error, expected: RvError) -> bool {
    matches!(error, Error::Pkcs11(rv, _) if *rv == expected)
}

fn attribute(attributes: &[Attribute], wanted: AttributeType) -> &Attribute {
    attributes
        .iter()
        .find(|a| a.attribute_type() == wanted)
        .unwrap_or_else(|| panic!("{wanted:?} is missing"))
}

#[test]
fn module_signs_with_the_device_key() {
    let module = built("debug/libtrusted_pkcs11.so");
    let sim = SimChild::start_with_auto_approve(&built("debug/trusted-sim"), None, true)
        .expect("start the simulator");
    // SAFETY-free in this edition, but still process-wide: the test is the
    // only user of the environment and sets it before loading the module.
    std::env::set_var("SIGNER_SIM_PORT", sim.port.to_string());
    std::env::set_var("SIGNER_SIM_FIXTURES", sim.fixtures_dir.clone());

    let pkcs11 = Pkcs11::new(&module).expect("load the module");

    // The public key comes from the device, not from a file on the host: a
    // fixture with another key in it does not stop the module.
    std::fs::write(sim.fixtures_dir.join("ca_pubkey.hex"), "0000").unwrap();

    // A certificate that does not belong to the device's key is refused, and
    // the module can be initialized again once the right one is back.
    {
        let root = sim.fixtures_dir.join("ca_root.der");
        let good = std::fs::read(&root).unwrap();
        let certificate = Certificate::from_der(&good).expect("the root certificate");
        let point = certificate
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes();
        let at = good
            .windows(point.len())
            .position(|window| window == point)
            .expect("the certificate holds the point");
        let mut of_another_key = good.clone();
        of_another_key[at + point.len() - 1] ^= 1;
        std::fs::write(&root, &of_another_key).unwrap();
        let refused = pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
            .expect_err("initialized with a certificate of another key");
        assert!(pkcs11_error(&refused, RvError::DeviceError), "{refused}");
        std::fs::write(&root, &good).unwrap();
    }
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
        .expect("initialize");

    let info = pkcs11.get_library_info().expect("library info");
    assert_eq!(info.cryptoki_version().major(), 2);
    assert_eq!(info.cryptoki_version().minor(), 40);
    assert!(info.manufacturer_id().contains("Amperstrand"));

    let slots = pkcs11.get_slots_with_initialized_token().expect("slots");
    assert_eq!(slots.len(), 1);
    let slot = slots[0];
    let token = pkcs11.get_token_info(slot).expect("token info");
    assert!(token.login_required());
    assert!(token.user_pin_initialized());
    assert!(token.write_protected());
    assert_eq!(
        pkcs11.get_mechanism_list(slot).expect("mechanisms"),
        vec![MechanismType::ECDSA]
    );

    // A listing is stable: the framework's object store is a hash map, so
    // the module orders the handles itself. The profile object comes first;
    // it has no label.
    {
        let probe = pkcs11.open_ro_session(slot).expect("session");
        let labels = || -> Vec<Option<String>> {
            probe
                .find_objects(&[])
                .expect("list the token")
                .iter()
                .map(
                    |object| match probe.get_attributes(*object, &[AttributeType::Label]) {
                        Ok(attrs) => match attrs.first() {
                            Some(Attribute::Label(label)) => {
                                Some(String::from_utf8_lossy(label).into_owned())
                            }
                            _ => None,
                        },
                        Err(_) => None,
                    },
                )
                .collect()
        };
        let listed = labels();
        assert_eq!(
            listed,
            [
                None,
                Some("ca-root-cert".to_string()),
                Some("ca-root-public".to_string()),
                Some("ca-root".to_string())
            ]
        );
        assert_eq!(listed, labels(), "a second listing differs");
    }

    let session = pkcs11.open_ro_session(slot).expect("session");
    assert_eq!(
        session
            .get_session_info()
            .expect("session info")
            .session_state(),
        SessionState::RoPublic
    );

    // The objects are visible before login, but the private key does not sign.
    let keys = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(KEY_ID.to_vec()),
        ])
        .expect("find the private key");
    assert_eq!(keys.len(), 1);
    let key = keys[0];
    let digest: [u8; 32] = Sha256::digest(b"signed through cryptoki").into();
    match session.sign(&Mechanism::Ecdsa, key, &digest) {
        Err(e) => assert!(pkcs11_error(&e, RvError::UserNotLoggedIn), "{e}"),
        Ok(signature) => panic!("signed without a login: {signature:?}"),
    }

    // A wrong PIN is the device's verdict; a NUL-padded PIN is accepted.
    match session.login(UserType::User, Some(&AuthPin::new("wrongpin".into()))) {
        Err(e) => assert!(pkcs11_error(&e, RvError::PinIncorrect), "{e}"),
        Ok(()) => panic!("a wrong PIN logged in"),
    }
    let padded = format!("{PIN}\0\0");
    session
        .login(UserType::User, Some(&AuthPin::new(padded.into())))
        .expect("login");
    assert_eq!(
        session
            .get_session_info()
            .expect("session info")
            .session_state(),
        SessionState::RoUser
    );
    match session.login(UserType::User, Some(&AuthPin::new(PIN.into()))) {
        Err(e) => assert!(pkcs11_error(&e, RvError::UserAlreadyLoggedIn), "{e}"),
        Ok(()) => panic!("logged in twice"),
    }

    // Login belongs to the token: another session can sign.
    let other = pkcs11.open_ro_session(slot).expect("second session");
    assert_eq!(
        other
            .get_session_info()
            .expect("session info")
            .session_state(),
        SessionState::RoUser
    );
    let signature = other
        .sign(&Mechanism::Ecdsa, key, &digest)
        .expect("sign on the second session");
    assert_eq!(signature.len(), 64, "raw r || s, 2 * nLen");
    // The client may ask for the signature length before fetching it; the
    // device still signs exactly once per operation.
    assert_eq!(device_signatures(&sim.audit_path), 1);

    // The private key is what it claims to be.
    let attributes = session
        .get_attributes(
            key,
            &[
                AttributeType::Token,
                AttributeType::Private,
                AttributeType::Sensitive,
                AttributeType::AlwaysSensitive,
                AttributeType::Extractable,
                AttributeType::NeverExtractable,
                AttributeType::Sign,
                AttributeType::Label,
            ],
        )
        .expect("key attributes");
    assert_eq!(
        attribute(&attributes, AttributeType::Sensitive),
        &Attribute::Sensitive(true)
    );
    assert_eq!(
        attribute(&attributes, AttributeType::NeverExtractable),
        &Attribute::NeverExtractable(true)
    );
    assert_eq!(
        attribute(&attributes, AttributeType::Sign),
        &Attribute::Sign(true)
    );
    assert_eq!(
        attribute(&attributes, AttributeType::Extractable),
        &Attribute::Extractable(false)
    );

    // The certificate with the same CKA_ID holds the verifying key.
    let certificates = session
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::Id(KEY_ID.to_vec()),
        ])
        .expect("find the certificate");
    assert_eq!(certificates.len(), 1);
    let certificate_attributes = session
        .get_attributes(certificates[0], &[AttributeType::Value])
        .expect("certificate attributes");
    let value = attribute(&certificate_attributes, AttributeType::Value);
    let Attribute::Value(der) = value else {
        panic!("CKA_VALUE is not a byte string");
    };
    let certificate = Certificate::from_der(der).expect("CKA_VALUE is a certificate");
    let point = certificate
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let verifying = VerifyingKey::from_sec1_bytes(point).expect("a P-256 point");
    verifying
        .verify_prehash(&digest, &Signature::from_slice(&signature).expect("r || s"))
        .expect("the certificate's key verifies the device signature");

    // A hash of another length is taken, as on any other token: PKCS#11 has
    // the token reduce it to the order of the curve. A 20-byte hash is
    // padded on the left; a 64-byte one keeps its leftmost 32 bytes.
    let shorter: Vec<u8> = Sha256::digest(b"a shorter hash")[..20].to_vec();
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(&shorter);
    let longer = Sha512::digest(b"a longer hash");
    let leftmost: [u8; 32] = longer[..32].try_into().unwrap();
    for (input, digest) in [(shorter, padded), (longer.to_vec(), leftmost)] {
        let signature = other
            .sign(&Mechanism::Ecdsa, key, &input)
            .expect("sign a hash of another length");
        verifying
            .verify_prehash(&digest, &Signature::from_slice(&signature).expect("r || s"))
            .expect("the signature is over the reduced hash");
    }
    assert_eq!(device_signatures(&sim.audit_path), 3);

    // Signing off returns the token to the public state.
    session.logout().expect("logout");
    assert_eq!(
        other
            .get_session_info()
            .expect("session info")
            .session_state(),
        SessionState::RoPublic
    );
    match other.sign(&Mechanism::Ecdsa, key, &digest) {
        Err(e) => assert!(pkcs11_error(&e, RvError::UserNotLoggedIn), "{e}"),
        Ok(signature) => panic!("signed after logout: {signature:?}"),
    }
    assert_eq!(device_signatures(&sim.audit_path), 3);

    // The logout reached the device, not only this process: on another
    // connection to the same card, a request now needs the PIN again.
    {
        let mut card = CardClient::connect(&format!("127.0.0.1:{}", sim.port))
            .expect("the card surface of the same simulator");
        let (_, sw) = card.select().expect("select");
        assert_eq!(sw, SW_OK);
        let (_, sw) = card
            .begin(APP_RAW_DIGEST, MECH_ECDSA_PREHASHED, 32)
            .expect("the card surface answers");
        assert_eq!(sw, 0x6982, "the card still took a request after logout");
    }
    let audit = std::fs::read_to_string(&sim.audit_path).unwrap_or_default();
    assert!(
        audit
            .lines()
            .any(|line| line.contains("\"decision\":\"deauthenticated\"")),
        "the audit log does not show the logout: {audit}"
    );

    let before = device_signatures(&sim.audit_path);
    // A forked child starts over: its C_Initialize works, as on a module
    // just loaded.
    in_a_forked_child(|| {
        let child = Pkcs11::new(&module).expect("the child loads the module");
        child
            .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
            .expect("the child initializes the module for itself");
    });
    // What a child does must not reach the parent. A child's finalize would
    // have stopped the parent's simulator.
    in_a_forked_child(|| {
        let child = Pkcs11::new(&module).expect("the child loads the module");
        child
            .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
            .expect("the child initializes the module for itself");
        child.finalize().expect("the child finalizes");
    });
    // The parent's simulator is still there, and the parent still signs.
    other
        .login(UserType::User, Some(&AuthPin::new(PIN.into())))
        .expect("the parent's simulator answers");
    let signature = other
        .sign(&Mechanism::Ecdsa, key, &digest)
        .expect("the parent signs");
    assert_eq!(signature.len(), 64);
    assert_eq!(
        device_signatures(&sim.audit_path),
        before + 1,
        "one signature, for the parent's call, and none for a child"
    );
    other.logout().expect("logout");

    // Closing the last session ends the login; a fresh session logs in again.
    other
        .login(UserType::User, Some(&AuthPin::new(PIN.into())))
        .expect("login again");
    drop(other);
    drop(session);
    let fresh = pkcs11.open_ro_session(slot).expect("fresh session");
    fresh
        .login(UserType::User, Some(&AuthPin::new(PIN.into())))
        .expect("login on a fresh session");
    fresh.logout().expect("logout");
    pkcs11.finalize().expect("finalize");
}
