//! Strict NIP-01 unsigned event parsing and event-ID computation.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use trusted_core::error::TerminalError;

/// Parser bounds. Policy applies tighter limits.
pub const MAX_TAGS: usize = 64;
pub const MAX_TAG_ITEMS: usize = 16;
pub const MAX_TAG_BYTES: usize = 256;
pub const MAX_CONTENT_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrEvent {
    pub pubkey: [u8; 32],
    pub pubkey_hex: String,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub event_id: [u8; 32],
}

fn decode_xonly(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in hex.as_bytes().chunks(2).enumerate() {
        let hi = (b[0] as char).to_digit(16)?;
        let lo = (b[1] as char).to_digit(16)?;
        // NIP-01 requires lowercase hex; uppercase is not canonical.
        if !(b[0].is_ascii_digit() || (b'a'..=b'f').contains(&b[0]))
            || !(b[1].is_ascii_digit() || (b'a'..=b'f').contains(&b[1]))
        {
            return None;
        }
        out[i] = (hi as u8) << 4 | lo as u8;
    }
    Some(out)
}

fn malformed(why: &'static str) -> TerminalError {
    TerminalError::MalformedContent(why)
}

/// Reject characters that would make the review screen lie: C0/C1 controls
/// (except tab, newline, carriage return) and Unicode bidi controls.
fn safe_display_string(s: &str) -> bool {
    s.chars().all(|c| match c {
        '\t' | '\n' | '\r' => true,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => false,
        _ if c.is_control() => false,
        _ => true,
    })
}

/// Parse an unsigned event and compute its NIP-01 event ID.
pub fn parse_unsigned(content: &[u8]) -> Result<NostrEvent, TerminalError> {
    let value: Value =
        serde_json::from_slice(content).map_err(|_| malformed("nostr event is not JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| malformed("nostr event is not a JSON object"))?;

    for key in ["id", "sig"] {
        if object.contains_key(key) {
            return Err(malformed("unsigned nostr event must not contain id or sig"));
        }
    }
    if object.len() != 5 {
        return Err(malformed("nostr event must have exactly five fields"));
    }
    for key in ["pubkey", "created_at", "kind", "tags", "content"] {
        if !object.contains_key(key) {
            return Err(malformed("nostr event is missing a required field"));
        }
    }

    let pubkey_hex = object
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("nostr pubkey is not a string"))?
        .to_string();
    let pubkey = decode_xonly(&pubkey_hex)
        .ok_or_else(|| malformed("nostr pubkey is not 32 bytes of lowercase hex"))?;

    let created_at = object
        .get("created_at")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("nostr created_at is not a u64"))?;

    let kind_u64 = object
        .get("kind")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("nostr kind is not a u64"))?;
    let kind = u16::try_from(kind_u64).map_err(|_| malformed("nostr kind is too large"))?;

    let tag_values = object
        .get("tags")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("nostr tags is not an array"))?;
    if tag_values.len() > MAX_TAGS {
        return Err(malformed("nostr event has too many tags"));
    }
    let mut tags = Vec::with_capacity(tag_values.len());
    for tag_value in tag_values {
        let items = tag_value
            .as_array()
            .ok_or_else(|| malformed("nostr tag is not an array"))?;
        if items.is_empty() || items.len() > MAX_TAG_ITEMS {
            return Err(malformed("nostr tag has an invalid item count"));
        }
        let mut tag = Vec::with_capacity(items.len());
        let mut bytes = 0usize;
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| malformed("nostr tag item is not a string"))?;
            if !safe_display_string(s) {
                return Err(malformed("nostr tag contains an unsafe display character"));
            }
            bytes = bytes.saturating_add(s.len());
            if bytes > MAX_TAG_BYTES {
                return Err(malformed("nostr tag is too long"));
            }
            tag.push(s.to_string());
        }
        tags.push(tag);
    }

    let content = object
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("nostr content is not a string"))?
        .to_string();
    if content.len() > MAX_CONTENT_BYTES {
        return Err(malformed("nostr content is too long"));
    }
    if !safe_display_string(&content) {
        return Err(malformed(
            "nostr content contains an unsafe display character",
        ));
    }

    // NIP-01: id = SHA256(JSON.serialize([0, pubkey, created_at, kind,
    // tags, content])) with no whitespace. serde_json's compact serializer
    // produces the same escaping rules for strings.
    let canonical = serde_json::to_string(&json!([0, pubkey_hex, created_at, kind, tags, content]))
        .map_err(|_| malformed("nostr event cannot be serialized"))?;
    let event_id: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();

    Ok(NostrEvent {
        pubkey,
        pubkey_hex,
        created_at,
        kind,
        tags,
        content,
        event_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const PUBKEY_HEX: &str = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
    pub const EVENT_JSON: &str = r#"{"pubkey":"3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d","created_at":1734567890,"kind":1,"tags":[["t","signer"],["client","signer-demo"]],"content":"Hello from the trusted signer"}"#;
    pub const EVENT_ID_HEX: &str =
        "94c8089beb08db273c9878de6ed5aeba635db95f797e1de0dd3e4f329937d139";

    #[test]
    fn parses_and_computes_the_nip01_id() {
        let e = parse_unsigned(EVENT_JSON.as_bytes()).unwrap();
        assert_eq!(e.pubkey_hex, PUBKEY_HEX);
        assert_eq!(e.kind, 1);
        assert_eq!(e.created_at, 1_734_567_890);
        assert_eq!(e.tags.len(), 2);
        assert_eq!(e.content, "Hello from the trusted signer");
        let mut id = String::new();
        for b in e.event_id {
            id.push_str(&alloc::format!("{b:02x}"));
        }
        assert_eq!(id, EVENT_ID_HEX);
    }

    #[test]
    fn rejects_id_sig_and_unknown_fields() {
        let with_id = EVENT_JSON.replace('}', ",\"id\":\"00\"}");
        assert!(parse_unsigned(with_id.as_bytes()).is_err());
        let with_sig = EVENT_JSON.replace('}', ",\"sig\":\"00\"}");
        assert!(parse_unsigned(with_sig.as_bytes()).is_err());
        let extra = EVENT_JSON.replace('}', ",\"foo\":1}");
        assert!(parse_unsigned(extra.as_bytes()).is_err());
    }

    #[test]
    fn rejects_control_and_bidi_characters() {
        let nul = EVENT_JSON.replace("trusted signer", "trusted\u{0000}signer");
        assert!(parse_unsigned(nul.as_bytes()).is_err());
        let bidi = EVENT_JSON.replace("trusted signer", "trusted\u{202E}signer");
        assert!(parse_unsigned(bidi.as_bytes()).is_err());
    }

    #[test]
    fn rejects_uppercase_pubkey_and_non_string_tags() {
        let upper = EVENT_JSON.replace("3bf0c63f", "3BF0C63F");
        assert!(parse_unsigned(upper.as_bytes()).is_err());
        let bad_tag = EVENT_JSON.replace(
            r#"[["t","signer"],["client","signer-demo"]]"#,
            r#"[["t",1]]"#,
        );
        assert!(parse_unsigned(bad_tag.as_bytes()).is_err());
    }
}
