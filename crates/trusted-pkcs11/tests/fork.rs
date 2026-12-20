//! The module in the mode where it started its own simulator, and a child
//! forked from the process that initialized it. What the child inherited is
//! its parent's: the simulator, its files, and the socket to it. This is a
//! process of its own, because the mode is decided by the environment when
//! the module is initialized.

mod common;

use common::{built, in_a_forked_child};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use sha2::{Digest, Sha256};

const PIN: &str = "123456";

#[test]
fn a_forked_child_leaves_its_parents_simulator_alone() {
    // Self-contained: no simulator to attach to, so the module starts one.
    std::env::remove_var("SIGNER_SIM_PORT");
    std::env::set_var("SIGNER_SIM_BIN", built("debug/trusted-sim"));
    let module = built("debug/libtrusted_pkcs11.so");

    let pkcs11 = Pkcs11::new(&module).expect("load the module");
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
        .expect("initialize: starts a simulator");
    let slots = pkcs11.get_slots_with_initialized_token().unwrap();
    let session = pkcs11.open_ro_session(slots[0]).unwrap();
    session
        .login(UserType::User, Some(&AuthPin::new(PIN.into())))
        .unwrap();
    let keys = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(vec![0x01]),
        ])
        .unwrap();
    let key = keys[0];
    let signs = |text: &[u8]| {
        let digest: [u8; 32] = Sha256::digest(text).into();
        session
            .sign(&Mechanism::Ecdsa, key, &digest)
            .expect("the parent signs")
    };
    assert_eq!(signs(b"by the parent").len(), 64);

    // A child that only finalizes. Finalizing what it inherited would stop
    // the parent's simulator, delete its files, and end its login.
    in_a_forked_child(|| {
        let child = Pkcs11::new(&module).expect("the child loads the module");
        child.finalize().expect("the child finalizes");
    });
    assert_eq!(signs(b"still by the parent").len(), 64);

    // A child that signs with the session it inherited. That would write to
    // the parent's socket, in the middle of whatever the parent is doing.
    in_a_forked_child(|| {
        let digest: [u8; 32] = Sha256::digest(b"by the child").into();
        assert!(
            session.sign(&Mechanism::Ecdsa, key, &digest).is_err(),
            "a child must not sign with what it inherited"
        );
    });
    assert_eq!(signs(b"and again by the parent").len(), 64);

    // A child that initializes the module for itself gets a module of its
    // own, and may finalize that.
    in_a_forked_child(|| {
        let child = Pkcs11::new(&module).expect("the child loads the module");
        child
            .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
            .expect("the child initializes the module for itself");
        child.finalize().expect("the child finalizes its own");
    });
    assert_eq!(signs(b"and once more by the parent").len(), 64);

    session.logout().unwrap();
    pkcs11.finalize().expect("finalize");
}
