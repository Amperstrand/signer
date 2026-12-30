//! Application trait: the per-application logic plugged into the terminal.
//!
//! The first implementation lives in `trusted-ca` (PKCS#10 → X.509 issuance).
//! The built-in `DigestApplication` implements explicit digest-only signing
//! and exists precisely so that digest operations are never confused with
//! content-aware ones.

use alloc::vec::Vec;
use sha2::Digest;

use crate::authz::Review;
use crate::backend::Mechanism;
use crate::clock::TrustedClock;
use crate::content::AppId;
use crate::error::TerminalError;

/// Source of randomness for per-issuance uniqueness (serial numbers).
/// On device this is the STM32 hardware RNG; the simulator uses the OS RNG;
/// tests inject a deterministic source. Both read their generator through
/// [`crate::rng::Checked`], which is why a serial number can be refused:
/// a generator that failed one of its checks gives nothing more.
pub trait SerialSource {
    /// A serial number, or the generator's refusal: the certificate is
    /// then not built, rather than built on a number nothing vouches for.
    fn random_64bit(&mut self) -> Result<u64, crate::rng::Refusal>;
}

pub trait Application {
    fn app_id(&self) -> AppId;

    /// The mechanism this application authorizes.
    fn required_mechanism(&self) -> Mechanism;

    /// Interpret the received content, apply policy, and build the
    /// authoritative payload to be signed.
    ///
    /// Must be total: content is either fully accepted (review returned) or
    /// explicitly rejected with a precise error. No silent simplification.
    fn review(
        &self,
        content: &[u8],
        key_id: u8,
        clock: &dyn TrustedClock,
        serial: &mut dyn SerialSource,
    ) -> Result<Review, TerminalError>;

    /// Compose the final result object (e.g. the full certificate) from the
    /// payload produced in review() and the raw r||s signature.
    fn finalize(&self, review: &Review, signature: &[u8]) -> Result<Vec<u8>, TerminalError>;
}

/// Built-in explicit digest-only application.
///
/// Coverage is declared [`Coverage::DigestOnly`]: the approval covers a
/// 32-byte digest value with no content semantics. This is the honest shape
/// of a standard PKCS#11 `CKM_ECDSA` operation.
pub struct DigestApplication;

impl Application for DigestApplication {
    fn app_id(&self) -> AppId {
        AppId::RawDigest
    }

    fn required_mechanism(&self) -> Mechanism {
        Mechanism::EcdsaP256Prehashed
    }

    fn review(
        &self,
        content: &[u8],
        _key_id: u8,
        _clock: &dyn TrustedClock,
        _serial: &mut dyn SerialSource,
    ) -> Result<Review, TerminalError> {
        if content.len() != 32 {
            return Err(TerminalError::MalformedContent(
                "digest application requires exactly 32 bytes",
            ));
        }
        let fields = alloc::vec![
            crate::content::Field::new("Operation", "Sign a 32-byte digest (digest approval)",),
            crate::content::Field::new("Digest (hex)", &hex_lower(content)),
            crate::content::Field::new(
                "Coverage",
                "DIGEST ONLY - the terminal has NOT seen any content",
            ),
        ];
        let view = crate::content::ContentView {
            title: "Digest signing request".into(),
            fields,
            coverage: crate::content::Coverage::DigestOnly,
            assumptions: alloc::vec![
                "No content semantics: the host supplied a pre-computed digest".into(),
                "The terminal cannot tell what document this digest covers".into(),
            ],
            content_fingerprint: sha2::Sha256::digest(content).into(),
        };
        Ok(Review {
            view,
            payload: content.to_vec(),
        })
    }

    fn finalize(&self, _review: &Review, signature: &[u8]) -> Result<Vec<u8>, TerminalError> {
        Ok(signature.to_vec())
    }
}

/// Lowercase hex encoding for display fields.
pub(crate) fn hex_lower(bytes: &[u8]) -> alloc::string::String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
