//! The module loaded, used, and unloaded again and again by one process,
//! as a long-lived CA or a test runner might do. Each cycle starts a
//! simulator of its own and must end it: none may be left behind, and none
//! may be left running from the cycle before. This is a process of its
//! own, because the mode is decided by the environment when the module is
//! initialized.

mod common;

use common::built;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use x509_cert::der::Decode;
use x509_cert::Certificate;

const PIN: &str = "123456";
const CYCLES: usize = 30;

/// The children this process has, by the kernel's account: a simulator
/// that was started and not ended is one.
fn children() -> Vec<String> {
    let me = std::process::id().to_string();
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // `pid (comm) state ppid ...`: the name may hold spaces.
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let (Some(_state), Some(ppid)) = (fields.next(), fields.next()) else {
            continue;
        };
        if ppid == me {
            let Ok(command) = std::fs::read_to_string(entry.path().join("cmdline")) else {
                continue;
            };
            found.push(command.replace('\0', " "));
        }
    }
    found
}

#[test]
fn thirty_cycles_of_loading_and_unloading_leave_no_simulator_behind() {
    // Self-contained: no simulator to attach to, so the module starts one.
    std::env::remove_var("SIGNER_SIM_PORT");
    std::env::set_var("SIGNER_SIM_BIN", built("debug/trusted-sim"));
    let module = built("debug/libtrusted_pkcs11.so");
    assert!(
        children().is_empty(),
        "already has children: {:?}",
        children()
    );

    for cycle in 0..CYCLES {
        let pkcs11 = Pkcs11::new(&module).expect("load the module");
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
            .expect("initialize: starts a simulator");
        let running = children();
        assert!(
            running.len() == 1 && running[0].contains("trusted-sim"),
            "cycle {cycle}: {running:?}"
        );

        let slots = pkcs11.get_slots_with_initialized_token().unwrap();
        assert_eq!(slots.len(), 1, "cycle {cycle}");
        let session = pkcs11.open_ro_session(slots[0]).unwrap();
        session
            .login(UserType::User, Some(&AuthPin::new(PIN.into())))
            .unwrap();
        let key = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Id(vec![0x01]),
            ])
            .unwrap();
        assert_eq!(key.len(), 1, "cycle {cycle}");

        // The certificate with the same CKA_ID holds the verifying key.
        let certificates = session
            .find_objects(&[
                Attribute::Class(ObjectClass::CERTIFICATE),
                Attribute::Id(vec![0x01]),
            ])
            .unwrap();
        let attributes = session
            .get_attributes(certificates[0], &[AttributeType::Value])
            .unwrap();
        let Attribute::Value(der) = &attributes[0] else {
            panic!("CKA_VALUE is not a byte string");
        };
        let certificate = Certificate::from_der(der).expect("CKA_VALUE is a certificate");
        let point = certificate
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes();
        let verifying = VerifyingKey::from_sec1_bytes(point).expect("a P-256 point");

        // A few signatures per cycle, each verified with the device's key.
        for i in 0..3u8 {
            let digest: [u8; 32] = Sha256::digest([cycle as u8, i]).into();
            let signature = session
                .sign(&Mechanism::Ecdsa, key[0], &digest)
                .expect("the device signs");
            verifying
                .verify_prehash(&digest, &Signature::from_slice(&signature).unwrap())
                .expect("the certificate's key verifies the device signature");
        }
        session.logout().unwrap();
        drop(session);

        pkcs11.finalize().expect("finalize: ends the simulator");
        let running = children();
        assert!(running.is_empty(), "cycle {cycle} left {running:?}");
    }
}
