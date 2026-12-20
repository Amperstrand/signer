use std::env;

fn main() {
    // Let the linker find memory.x when the crate is built from the
    // workspace root rather than from this directory.
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search={dir}");
    println!("cargo:rerun-if-changed=memory.x");
    // The PIN is read when the image is built (`option_env!("SIGNER_PIN")`,
    // `board.rs`), and an image built without one has no card in it. Cargo
    // is told here, in so many words, that the variable is an input of the
    // build: rustc records the dependency as well, but a rebuild that rests
    // on nothing said is how two other firmware projects on this chip came
    // to flash images with the previous build's knobs. A knob added to the
    // crate is added here too.
    println!("cargo:rerun-if-env-changed=SIGNER_PIN");
}
