use std::env;

fn main() {
    // Let the linker find memory.x when the crate is built from the
    // workspace root rather than from this directory.
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search={dir}");
    println!("cargo:rerun-if-changed=memory.x");
}
