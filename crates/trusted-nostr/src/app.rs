//! Nostr `Application`: parse, apply policy, review, and sign the event ID.

use alloc::format;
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

use crate::event::{parse_unsigned, NostrEvent};
use crate::policy::NostrPolicy;

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Split a string into display chunks at character boundaries.
fn chunks(s: &str, max: usize) -> Vec<String> {
    if s.is_empty() {
        return alloc::vec![String::new()];
    }
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in s.chars() {
        if current.len() + ch.len_utf8() > max && !current.is_empty() {
            out.push(core::mem::take(&mut current));
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

pub struct NostrApplication {
    pub policy: NostrPolicy,
    /// The x-only Nostr public key of the device. The event's `pubkey` must
    /// equal this, so a host cannot ask the device to sign as another key.
    pub expected_pubkey: [u8; 32],
}

impl NostrApplication {
    pub fn new(policy: NostrPolicy, expected_pubkey: [u8; 32]) -> Self {
        Self {
            policy,
            expected_pubkey,
        }
    }
}

impl Application for NostrApplication {
    fn app_id(&self) -> AppId {
        AppId::NostrEvent
    }

    fn required_mechanism(&self) -> Mechanism {
        Mechanism::SchnorrSecp256k1Sha256
    }

    fn review(
        &self,
        content: &[u8],
        _key_id: u8,
        clock: &dyn TrustedClock,
        _serial: &mut dyn SerialSource,
    ) -> Result<Review, TerminalError> {
        let event: NostrEvent = parse_unsigned(content)?;
        if event.pubkey != self.expected_pubkey {
            return Err(TerminalError::PolicyRejected(
                "nostr event pubkey is not the device key",
            ));
        }
        self.policy.check(&event, clock.now_ms() / 1000)?;

        let mut fields = vec![
            Field::new("Kind", &event.kind.to_string()),
            Field::new("Author", &event.pubkey_hex),
            Field::new("Created", &event.created_at.to_string()),
            Field::new("Tag count", &event.tags.len().to_string()),
        ];
        for (i, tag) in event.tags.iter().enumerate() {
            let name = tag.first().map(String::as_str).unwrap_or("");
            let rest = tag.iter().skip(1).cloned().collect::<Vec<_>>().join(", ");
            fields.push(Field::new(
                &format!("Tag {}", i + 1),
                &if rest.is_empty() {
                    name.to_string()
                } else {
                    format!("{name}: {rest}")
                },
            ));
        }
        let content_chunks = chunks(&event.content, 64);
        let content_total = content_chunks.len();
        for (i, chunk) in content_chunks.into_iter().enumerate() {
            let value = if chunk.is_empty() {
                "(empty)".to_string()
            } else {
                chunk
            };
            fields.push(Field::new(
                &format!("Content {}/{}", i + 1, content_total),
                &value,
            ));
        }
        fields.push(Field::new("Event ID", &hex(&event.event_id)));
        fields.push(Field::new("Policy", &self.policy.name));

        let view = ContentView {
            title: "Nostr event signing".into(),
            fields,
            coverage: Coverage::FullContent,
            assumptions: vec![
                "Event ID computed on the device from the unsigned event".into(),
                "Signature is BIP340 Schnorr over the 32-byte event ID".into(),
                "Relay selection and broadcast are outside this review".into(),
            ],
            content_fingerprint: Sha256::digest(content).into(),
        };
        Ok(Review {
            view,
            payload: event.event_id.to_vec(),
        })
    }

    fn finalize(&self, _review: &Review, signature: &[u8]) -> Result<Vec<u8>, TerminalError> {
        if signature.len() != 64 {
            return Err(TerminalError::Backend(
                "unexpected schnorr signature length",
            ));
        }
        Ok(signature.to_vec())
    }
}

#[cfg(all(test, feature = "software-backend"))]
mod tests {
    use super::*;
    use crate::software::NostrSoftwareBackend;
    use trusted_core::backend::SignBackend;
    use trusted_core::clock::FixedClock;

    const EVENT_JSON: &str = r#"{"pubkey":"3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d","created_at":1734567890,"kind":1,"tags":[["t","signer"],["client","signer-demo"]],"content":"Hello from the trusted signer"}"#;

    struct Seq(u64);
    impl SerialSource for Seq {
        fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
            self.0 += 1;
            Ok(self.0)
        }
    }

    #[test]
    fn review_builds_event_id_and_signs_with_schnorr() {
        let mut backend = NostrSoftwareBackend::from_secret(2, &[7u8; 32], "123456").unwrap();
        let public = backend.public_xonly();
        let app = NostrApplication::new(NostrPolicy::default(), public);
        // The sample event's pubkey is not this backend's key; replace it.
        let json = EVENT_JSON.replace(
            "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
            &{
                let mut s = String::new();
                for b in public {
                    s.push_str(&alloc::format!("{b:02x}"));
                }
                s
            },
        );
        let review = app
            .review(
                json.as_bytes(),
                2,
                &FixedClock::new(1_734_567_890_000),
                &mut Seq(0),
            )
            .unwrap();
        assert_eq!(review.view.coverage, Coverage::FullContent);
        assert_eq!(review.payload.len(), 32);
        assert!(review
            .view
            .fields
            .iter()
            .any(|f| f.name.starts_with("Content ")));

        backend.verify_pin(2, b"123456").unwrap();
        let sig = backend.sign_schnorr(2, &review.payload).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(backend.verify_schnorr(2, &review.payload, &sig).unwrap());
        assert_eq!(app.finalize(&review, &sig).unwrap(), sig);
    }

    #[test]
    fn rejects_a_pubkey_that_is_not_the_device_key() {
        let app = NostrApplication::new(NostrPolicy::default(), [9u8; 32]);
        let err = app
            .review(
                EVENT_JSON.as_bytes(),
                2,
                &FixedClock::new(1_734_567_890_000),
                &mut Seq(0),
            )
            .unwrap_err();
        assert_eq!(err.code(), "policy-rejected");
    }
}
