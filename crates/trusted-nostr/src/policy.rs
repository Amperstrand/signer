//! Configurable Nostr signing policy.
//!
//! The policy is device configuration. It is not supplied by the host and it
//! cannot be widened over the APDU surface in this prototype. A policy change
//! is a firmware/configuration change.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::event::NostrEvent;
use trusted_core::error::TerminalError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NostrPolicy {
    /// Display name for the review screen and audit.
    pub name: String,
    /// Event kinds this policy will sign. Empty means sign nothing.
    pub allowed_kinds: Vec<u16>,
    /// Tag names allowed in the event. Empty means no tags are allowed.
    pub allowed_tags: Vec<String>,
    /// Maximum content length in bytes.
    pub max_content_bytes: usize,
    /// Maximum number of tags.
    pub max_tags: usize,
    /// Maximum total bytes across all strings of one tag.
    pub max_tag_bytes: usize,
    /// How far `created_at` may be from the trusted clock, in seconds.
    pub created_at_skew_secs: u64,
    /// Require a `client` tag, which names the composing application.
    pub require_client_tag: bool,
    /// Refuse NIP-26 delegation tags unless explicitly allowed.
    pub deny_delegation: bool,
}

impl Default for NostrPolicy {
    fn default() -> Self {
        NostrPolicy {
            name: "default".to_string(),
            allowed_kinds: alloc::vec![1],
            allowed_tags: alloc::vec!["e".into(), "p".into(), "t".into(), "client".into()],
            max_content_bytes: 512,
            max_tags: 8,
            max_tag_bytes: 64,
            created_at_skew_secs: 300,
            require_client_tag: false,
            deny_delegation: true,
        }
    }
}

impl NostrPolicy {
    /// Parse a device-owned policy document. This is loaded at boot from
    /// device configuration (flash/build), never from an untrusted host
    /// APDU. Unknown fields are rejected.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TerminalError> {
        serde_json::from_slice(bytes)
            .map_err(|_| TerminalError::MalformedContent("nostr policy is not valid JSON"))
    }

    /// Serialize the policy for a config file or audit.
    pub fn to_json(&self) -> Result<String, TerminalError> {
        serde_json::to_string(self)
            .map_err(|_| TerminalError::Internal("nostr policy cannot be serialized"))
    }

    /// Apply the policy. `now_secs` must come from the trusted clock.
    pub fn check(&self, event: &NostrEvent, now_secs: u64) -> Result<(), TerminalError> {
        if !self.allowed_kinds.contains(&event.kind) {
            return Err(TerminalError::PolicyRejected("nostr kind not allowed"));
        }
        if event.content.len() > self.max_content_bytes {
            return Err(TerminalError::PolicyRejected("nostr content too long"));
        }
        if event.tags.len() > self.max_tags {
            return Err(TerminalError::PolicyRejected(
                "nostr event has too many tags",
            ));
        }

        if event.created_at > now_secs {
            if event.created_at - now_secs > self.created_at_skew_secs {
                return Err(TerminalError::PolicyRejected(
                    "nostr created_at is too far in the future",
                ));
            }
        } else if now_secs - event.created_at > self.created_at_skew_secs {
            return Err(TerminalError::PolicyRejected("nostr created_at is too old"));
        }

        let mut has_client = false;
        for tag in &event.tags {
            let name = tag
                .first()
                .ok_or(TerminalError::PolicyRejected("nostr tag is empty"))?;
            if !self.allowed_tags.iter().any(|t| t == name) {
                return Err(TerminalError::PolicyRejected("nostr tag not allowed"));
            }
            if self.deny_delegation && name == "delegation" {
                return Err(TerminalError::PolicyRejected("nostr delegation tag denied"));
            }
            if name == "client" {
                has_client = true;
            }
            let bytes = tag.iter().map(|s| s.len()).sum::<usize>();
            if bytes > self.max_tag_bytes {
                return Err(TerminalError::PolicyRejected("nostr tag too long"));
            }
        }
        if self.require_client_tag && !has_client {
            return Err(TerminalError::PolicyRejected("nostr client tag required"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::parse_unsigned;
    use alloc::format;

    const EVENT_JSON: &str = r#"{"pubkey":"3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d","created_at":1734567890,"kind":1,"tags":[["t","signer"],["client","signer-demo"]],"content":"Hello"}"#;

    fn event() -> NostrEvent {
        parse_unsigned(EVENT_JSON.as_bytes()).unwrap()
    }

    #[test]
    fn default_policy_allows_the_test_event() {
        let e = event();
        NostrPolicy::default().check(&e, e.created_at).unwrap();
    }

    #[test]
    fn rejects_kind_tag_content_and_time() {
        let mut e = event();
        e.kind = 2;
        assert!(NostrPolicy::default().check(&e, e.created_at).is_err());

        let mut e = event();
        e.tags = alloc::vec![alloc::vec!["delegation".to_string()]];
        assert!(NostrPolicy::default().check(&e, e.created_at).is_err());

        let mut e = event();
        e.content = "x".repeat(513);
        assert!(NostrPolicy::default().check(&e, e.created_at).is_err());

        let e = event();
        assert!(NostrPolicy::default()
            .check(&e, e.created_at + 301)
            .is_err());
    }

    #[test]
    fn policy_json_roundtrip_and_unknown_field_rejection() {
        let p = NostrPolicy::default();
        let json = p.to_json().unwrap();
        assert_eq!(NostrPolicy::from_json(json.as_bytes()).unwrap(), p);
        let bad = json.replace('}', r#","unknown":1}"#);
        assert!(NostrPolicy::from_json(bad.as_bytes()).is_err());
    }

    #[test]
    fn example_config_matches_default() {
        let policy =
            NostrPolicy::from_json(include_bytes!("../../../config/nostr-policy.json")).unwrap();
        assert_eq!(policy, NostrPolicy::default());
    }

    #[test]
    fn a_policy_is_read_whole_or_refused() {
        // The policy is the device's own configuration, read once at start;
        // a document cut at any byte is refused, never half applied.
        let json = NostrPolicy::default().to_json().unwrap();
        assert_eq!(
            NostrPolicy::from_json(json.as_bytes()).unwrap(),
            NostrPolicy::default()
        );
        for cut in 0..json.len() {
            assert!(
                NostrPolicy::from_json(&json.as_bytes()[..cut]).is_err(),
                "cut at {cut}"
            );
        }
        // Nested without end, where a list goes and where no field may;
        // bytes that are not text.
        let open = "[".repeat(100_000);
        let close = "]".repeat(100_000);
        for text in [
            format!("{{\"allowed_kinds\":{open}{close}}}"),
            format!("{{\"allowed_kinds\":{open}"),
            format!("{{\"x\":{open}{close}}}"),
            open.clone(),
        ] {
            assert_eq!(
                NostrPolicy::from_json(text.as_bytes()).err(),
                Some(TerminalError::MalformedContent(
                    "nostr policy is not valid JSON"
                )),
                "{} bytes",
                text.len()
            );
        }
        assert!(NostrPolicy::from_json(&[0xFF, 0xFE]).is_err());
        // Each field of another kind, and one missing.
        for text in [
            json.replace("\"max_tags\":8", "\"max_tags\":\"8\""),
            json.replace("\"require_client_tag\":false", "\"require_client_tag\":0"),
            json.replace("\"name\":\"default\",", ""),
        ] {
            assert!(NostrPolicy::from_json(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn require_client_tag_is_enforced() {
        let p = NostrPolicy {
            require_client_tag: true,
            ..NostrPolicy::default()
        };
        let mut e = event();
        e.tags = alloc::vec![alloc::vec!["t".to_string(), "x".to_string()]];
        assert!(p.check(&e, e.created_at).is_err());
    }
}
