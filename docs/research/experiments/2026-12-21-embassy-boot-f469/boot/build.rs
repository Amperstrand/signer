//! Puts this crate's `memory.x` where the linker finds it, and links the
//! Cortex-M runtime's script — unless the cargo configuration already does,
//! as the repository's own does for this target from its root: a second
//! script would define every memory region twice.
use std::{env, fs::File, io::Write, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    File::create(out.join("memory.x"))
        .unwrap()
        .write_all(include_bytes!("memory.x"))
        .unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");
    println!("cargo:rustc-link-arg-bins=--nmagic");

    let linked_elsewhere = env::var("CARGO_ENCODED_RUSTFLAGS")
        .is_ok_and(|flags| flags.split('\x1f').any(|flag| flag.ends_with("link.x")));
    if !linked_elsewhere {
        println!("cargo:rustc-link-arg-bins=-Tlink.x");
    }
}
