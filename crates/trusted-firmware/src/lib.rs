//! Firmware-release manifest application.
//!
//! The host sends a canonical manifest, not the firmware image. The device
//! parses it strictly, displays the release metadata, applies policy, and
//! signs SHA-256(manifest) after local approval. The bootloader must still
//! verify the image SHA-256 and enforce the anti-rollback counter.
//!
//! Manifest v1 (all integers big-endian):
//!
//! ```text
//! magic          6 bytes   "SGNFW1"
//! format_version u16       = 1
//! target_len     u8        1..=32
//! target         ASCII
//! release_len    u8        1..=64
//! release        ASCII
//! image_len      u64       1..=policy max
//! image_sha256   32 bytes
//! counter        u64       >= policy floor
//! ```
//!
//! Coverage is [`Coverage::Semantic`]: the device has seen the manifest but
//! not the image. The review says so explicitly.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use trusted_core::app::{Application, SerialSource};
use trusted_core::authz::Review;
use trusted_core::backend::Mechanism;
use trusted_core::clock::TrustedClock;
use trusted_core::content::{AppId, ContentView, Coverage, Field};
use trusted_core::error::TerminalError;

pub const MAGIC: &[u8; 6] = b"SGNFW1";
pub const FORMAT_VERSION: u16 = 1;
const MAX_TARGET_LEN: usize = 32;
const MAX_RELEASE_LEN: usize = 64;

/// Device-side release policy. `allowed_targets` and `max_image_len` are
/// configured on the device; the host cannot widen them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwarePolicy {
    pub allowed_targets: Vec<String>,
    pub max_image_len: u64,
    /// Minimum acceptable anti-rollback counter. On hardware this must come
    /// from protected monotonic storage, not from a compile-time constant.
    pub min_counter: u64,
}

impl Default for FirmwarePolicy {
    fn default() -> Self {
        FirmwarePolicy {
            allowed_targets: alloc::vec!["stm32f469".to_string()],
            max_image_len: 16 * 1024 * 1024,
            min_counter: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareManifest {
    pub target: String,
    pub release: String,
    pub image_len: u64,
    pub image_sha256: [u8; 32],
    pub counter: u64,
}

fn take<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    n: usize,
    why: &'static str,
) -> Result<&'a [u8], TerminalError> {
    if buf.len().saturating_sub(*pos) < n {
        return Err(TerminalError::MalformedContent(why));
    }
    let out = &buf[*pos..*pos + n];
    *pos += n;
    Ok(out)
}

fn printable_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn read_u16(buf: &[u8], pos: &mut usize, why: &'static str) -> Result<u16, TerminalError> {
    let b = take(buf, pos, 2, why)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u64(buf: &[u8], pos: &mut usize, why: &'static str) -> Result<u64, TerminalError> {
    let b = take(buf, pos, 8, why)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Ok(u64::from_be_bytes(a))
}

/// Parse and validate a manifest against the policy.
pub fn parse_manifest(
    content: &[u8],
    policy: &FirmwarePolicy,
) -> Result<FirmwareManifest, TerminalError> {
    let mut pos = 0usize;
    if take(content, &mut pos, MAGIC.len(), "manifest too short")? != MAGIC {
        return Err(TerminalError::MalformedContent("manifest magic mismatch"));
    }
    let version = read_u16(content, &mut pos, "manifest version truncated")?;
    if version != FORMAT_VERSION {
        return Err(TerminalError::Unsupported("manifest version not supported"));
    }

    let target_len = take(content, &mut pos, 1, "manifest target length truncated")?[0] as usize;
    if target_len == 0 || target_len > MAX_TARGET_LEN {
        return Err(TerminalError::MalformedContent("manifest target length"));
    }
    let target_bytes = take(content, &mut pos, target_len, "manifest target truncated")?;
    let target = core::str::from_utf8(target_bytes)
        .map_err(|_| TerminalError::MalformedContent("manifest target not UTF-8"))?;
    if !printable_ascii(target) {
        return Err(TerminalError::MalformedContent(
            "manifest target not printable ASCII",
        ));
    }

    let release_len = take(content, &mut pos, 1, "manifest release length truncated")?[0] as usize;
    if release_len == 0 || release_len > MAX_RELEASE_LEN {
        return Err(TerminalError::MalformedContent("manifest release length"));
    }
    let release_bytes = take(content, &mut pos, release_len, "manifest release truncated")?;
    let release = core::str::from_utf8(release_bytes)
        .map_err(|_| TerminalError::MalformedContent("manifest release not UTF-8"))?;
    if !printable_ascii(release) {
        return Err(TerminalError::MalformedContent(
            "manifest release not printable ASCII",
        ));
    }

    let image_len = read_u64(content, &mut pos, "manifest image length truncated")?;
    let image_sha256_bytes = take(content, &mut pos, 32, "manifest image hash truncated")?;
    let mut image_sha256 = [0u8; 32];
    image_sha256.copy_from_slice(image_sha256_bytes);
    let counter = read_u64(content, &mut pos, "manifest counter truncated")?;
    if pos != content.len() {
        return Err(TerminalError::MalformedContent("manifest trailing bytes"));
    }

    if !policy.allowed_targets.iter().any(|t| t == target) {
        return Err(TerminalError::PolicyRejected("manifest target not allowed"));
    }
    if image_len == 0 || image_len > policy.max_image_len {
        return Err(TerminalError::PolicyRejected(
            "manifest image length outside policy",
        ));
    }
    if counter < policy.min_counter {
        return Err(TerminalError::PolicyRejected(
            "manifest counter below policy floor",
        ));
    }

    Ok(FirmwareManifest {
        target: target.to_string(),
        release: release.to_string(),
        image_len,
        image_sha256,
        counter,
    })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Firmware-release application.
pub struct FirmwareManifestApplication {
    pub policy: FirmwarePolicy,
}

impl FirmwareManifestApplication {
    pub fn new(policy: FirmwarePolicy) -> Self {
        Self { policy }
    }
}

impl Application for FirmwareManifestApplication {
    fn app_id(&self) -> AppId {
        AppId::FirmwareManifest
    }

    fn required_mechanism(&self) -> Mechanism {
        Mechanism::EcdsaP256Sha256
    }

    fn review(
        &self,
        content: &[u8],
        _key_id: u8,
        _clock: &dyn TrustedClock,
        _serial: &mut dyn SerialSource,
    ) -> Result<Review, TerminalError> {
        let m = parse_manifest(content, &self.policy)?;
        let fields = vec![
            Field::new("Target", &m.target),
            Field::new("Release", &m.release),
            Field::new("Image size", &alloc::format!("{} bytes", m.image_len)),
            Field::new("Image SHA-256", &hex(&m.image_sha256)),
            Field::new("Counter", &m.counter.to_string()),
            Field::new(
                "Coverage",
                "SEMANTIC - manifest only; the image was NOT seen",
            ),
        ];
        let view = ContentView {
            title: "Firmware release signing".into(),
            fields,
            coverage: Coverage::Semantic,
            assumptions: vec![
                "The device parsed the manifest but has not seen the firmware image".into(),
                "The image SHA-256 is a claim in the manifest; the bootloader must verify it".into(),
                "The signature covers exactly the manifest bytes".into(),
                "The counter is only anti-rollback if the bootloader enforces it in protected storage".into(),
            ],
            content_fingerprint: Sha256::digest(content).into(),
        };
        Ok(Review {
            view,
            payload: content.to_vec(),
        })
    }

    fn finalize(&self, _review: &Review, signature: &[u8]) -> Result<Vec<u8>, TerminalError> {
        // DER ECDSA signature over SHA-256(manifest). The release verifier
        // pairs this with the manifest; it is not a certificate.
        trusted_core::sig::raw64_to_der(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
    use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
    use trusted_core::clock::FixedClock;

    struct Seq(u64);
    impl SerialSource for Seq {
        fn random_64bit(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
    }

    fn manifest(target: &str, release: &str, image_len: u64, counter: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        out.push(target.len() as u8);
        out.extend_from_slice(target.as_bytes());
        out.push(release.len() as u8);
        out.extend_from_slice(release.as_bytes());
        out.extend_from_slice(&image_len.to_be_bytes());
        out.extend_from_slice(&[0xABu8; 32]);
        out.extend_from_slice(&counter.to_be_bytes());
        out
    }

    fn app() -> FirmwareManifestApplication {
        FirmwareManifestApplication::new(FirmwarePolicy::default())
    }

    #[test]
    fn good_manifest_reviews_and_signs() {
        let m = manifest("stm32f469", "2026.12.19", 1024 * 1024, 7);
        let a = app();
        let mut seq = Seq(0);
        let review = a.review(&m, 1, &FixedClock::new(0), &mut seq).unwrap();
        assert_eq!(review.view.coverage, Coverage::Semantic);
        assert_eq!(review.payload, m);
        assert!(review
            .view
            .fields
            .iter()
            .any(|f| f.name == "Target" && f.value == "stm32f469"));

        let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let digest: [u8; 32] = Sha256::digest(&review.payload).into();
        let sig: Signature = key.sign_prehash(&digest).unwrap();
        let der = a.finalize(&review, sig.to_bytes().as_slice()).unwrap();
        let parsed = Signature::from_der(&der).unwrap();
        VerifyingKey::from(&key)
            .verify_prehash(&digest, &parsed)
            .unwrap();
    }

    #[test]
    fn policy_rejects_bad_target_size_and_counter() {
        let a = app();
        let mut seq = Seq(0);
        let bad_target = manifest("stm32f746", "1.0", 1, 0);
        assert!(matches!(
            a.review(&bad_target, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::PolicyRejected(_))
        ));
        let too_big = manifest("stm32f469", "1.0", 17 * 1024 * 1024, 0);
        assert!(matches!(
            a.review(&too_big, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::PolicyRejected(_))
        ));
        let p = FirmwarePolicy {
            min_counter: 10,
            ..FirmwarePolicy::default()
        };
        let low = manifest("stm32f469", "1.0", 1, 9);
        assert!(matches!(
            FirmwareManifestApplication::new(p).review(&low, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::PolicyRejected(_))
        ));
    }

    #[test]
    fn parser_rejects_malformed_manifests() {
        let good = manifest("stm32f469", "1.0", 1, 0);
        let mut seq = Seq(0);
        let a = app();

        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            a.review(&bad_magic, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::MalformedContent(_))
        ));

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(
            a.review(&trailing, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::MalformedContent(_))
        ));

        assert!(matches!(
            a.review(&good[..good.len() - 1], 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::MalformedContent(_))
        ));

        let mut bad_version = good.clone();
        bad_version[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            a.review(&bad_version, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::Unsupported(_))
        ));

        let non_printable = manifest("stm32f469\n", "1.0", 1, 0);
        assert!(matches!(
            a.review(&non_printable, 1, &FixedClock::new(0), &mut seq),
            Err(TerminalError::MalformedContent(_))
        ));
    }
}
