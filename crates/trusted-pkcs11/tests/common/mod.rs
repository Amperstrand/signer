//! Helpers of the module's tests: they need the built module and simulator
//! (`cargo build -p trusted-pkcs11 -p trusted-sim`).
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// Candidate target directories: `CARGO_TARGET_DIR` (absolute, or relative to
/// the working directory or the workspace root), then the workspace default.
fn target_directories() -> Vec<PathBuf> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut directories = Vec::new();
    if let Some(target) = std::env::var_os("CARGO_TARGET_DIR") {
        let target = PathBuf::from(target);
        if target.is_absolute() {
            directories.push(target);
        } else {
            directories.push(target.clone());
            directories.push(workspace.join(target));
        }
    }
    directories.push(workspace.join("target"));
    directories
}

/// A built artifact, or a panic that says how to build it.
///
/// The module is loaded by these tests, not linked into them, so cargo
/// does not rebuild it for them: an old one would be tested without a word
/// after a change to its sources. The module must therefore be newer than
/// every one of its sources.
pub fn built(relative: &str) -> PathBuf {
    let path = target_directories()
        .into_iter()
        .map(|directory| directory.join(relative))
        .find(|path| path.exists())
        .unwrap_or_else(|| {
            panic!("{relative} is missing; run `cargo build -p trusted-pkcs11 -p trusted-sim`")
        });
    if relative.ends_with("libtrusted_pkcs11.so") {
        let modified = |file: &Path| {
            file.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
        };
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sources = [crate_dir.join("src"), crate_dir.join("Cargo.toml")]
            .into_iter()
            .flat_map(|root| walk(&root).into_iter().filter(|file| file.is_file()))
            .collect::<Vec<_>>();
        let stale = sources
            .iter()
            .filter(|source| modified(source) > modified(&path))
            .map(|source| {
                source
                    .strip_prefix(crate_dir)
                    .unwrap()
                    .display()
                    .to_string()
            })
            .collect::<Vec<_>>();
        assert!(
            stale.is_empty(),
            "{} is older than its sources ({}); run `cargo build -p trusted-pkcs11`",
            path.display(),
            stale.join(", ")
        );
    }
    path
}

/// A path and everything below it.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = vec![root.to_path_buf()];
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            found.extend(walk(&entry.path()));
        }
    }
    found
}

/// Run `act` in a child forked from this process, and wait for it. The
/// child exits at once afterwards, without running the test harness.
pub fn in_a_forked_child(act: impl FnOnce()) {
    // A panic in the child is caught by the child's copy of the test
    // harness, which then ends the process with success. So a panic is
    // caught here, and ends the child with the failure it is.
    // SAFETY: the child does one thing and exits with `_exit`; the parent
    // only waits for it.
    let child = unsafe { libc::fork() };
    match child {
        0 => {
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(act)).is_err();
            unsafe { libc::_exit(i32::from(u8::from(failed)) * 101) };
        }
        -1 => panic!("fork: {}", std::io::Error::last_os_error()),
        child => {
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "the child did not end cleanly: {}",
                if libc::WIFSIGNALED(status) {
                    format!("killed by signal {}", libc::WTERMSIG(status))
                } else {
                    format!("wait status {status:#x}")
                }
            );
        }
    }
}
