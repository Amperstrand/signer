//! User stories for the trusted signer.
//!
//! Each file in `features/` is a story written in Gherkin: who wants what
//! from the signer, and why. Its steps run the real tools, `signer-cli`,
//! `pkcs11-tool`, OpenSSL and the card protocol itself, against a simulator
//! of their own, and record what they did and what they checked. A run then
//! renders one walkthrough page per feature into `docs/stories/`, which
//! `scripts/story-docs.sh` refreshes and CI verifies is up to date.
//!
//! ```text
//! cargo test -p signer-stories                     # run the stories
//! scripts/story-docs.sh                            # run them and refresh docs/stories
//! cargo test -p signer-stories -- --tags @nostr    # only some stories
//! ```

#![allow(clippy::needless_pass_by_value)]

pub mod steps;
pub mod transcript;
pub mod world;

pub use world::Story;
