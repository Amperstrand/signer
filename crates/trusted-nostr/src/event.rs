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
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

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

    fn refused(why: &'static str) -> TerminalError {
        TerminalError::MalformedContent(why)
    }

    /// The event as JSON, with `field` set to `value`.
    fn event_with(field: &str, value: Value) -> Vec<u8> {
        let mut event = json!({
            "pubkey": PUBKEY_HEX,
            "created_at": 1_734_567_890u64,
            "kind": 1,
            "tags": [["t", "signer"]],
            "content": "Hello",
        });
        event[field] = value;
        serde_json::to_vec(&event).unwrap()
    }

    /// The event as JSON text, with `field` written as `text`, whatever
    /// that is: a number too large for JSON's integers, or not a value.
    fn event_text(field: &str, text: &str) -> Vec<u8> {
        let mut fields: Vec<(&str, String)> = vec![
            ("pubkey", format!("\"{PUBKEY_HEX}\"")),
            ("created_at", "1734567890".to_string()),
            ("kind", "1".to_string()),
            ("tags", "[[\"t\",\"signer\"]]".to_string()),
            ("content", "\"Hello\"".to_string()),
        ];
        fields
            .iter_mut()
            .find(|(name, _)| *name == field)
            .unwrap()
            .1 = text.to_string();
        let fields: Vec<String> = fields
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", fields.join(",")).into_bytes()
    }

    /// Why `parse_unsigned` refuses `bytes`, which it must.
    fn malformed(bytes: &[u8]) -> TerminalError {
        parse_unsigned(bytes).expect_err("the event is refused")
    }

    #[test]
    fn every_truncation_of_an_event_is_refused() {
        // At each byte, the event is no longer JSON.
        for cut in 0..EVENT_JSON.len() {
            assert_eq!(
                malformed(&EVENT_JSON.as_bytes()[..cut]),
                refused("nostr event is not JSON"),
                "cut at {cut}"
            );
        }
        // Nothing, text that is not JSON, a value of another kind, and bytes
        // that are not text.
        let not_json = refused("nostr event is not JSON");
        let not_object = refused("nostr event is not a JSON object");
        let five = refused("nostr event must have exactly five fields");
        for (bytes, expected) in [
            (Vec::new(), not_json.clone()),
            (b" ".to_vec(), not_json.clone()),
            (b"\n".to_vec(), not_json.clone()),
            (b"nul".to_vec(), not_json.clone()),
            (b"null".to_vec(), not_object.clone()),
            (b"[]".to_vec(), not_object.clone()),
            (b"[1,".to_vec(), not_json.clone()),
            (b"\"text\"".to_vec(), not_object.clone()),
            (b"\"".to_vec(), not_json.clone()),
            (b"1".to_vec(), not_object.clone()),
            (b"1e".to_vec(), not_json.clone()),
            (b"true".to_vec(), not_object.clone()),
            (b"{}".to_vec(), five.clone()),
            (b"{,}".to_vec(), not_json.clone()),
            (b"{\"pubkey\":}".to_vec(), not_json.clone()),
            (b"{\"pubkey\" \"x\"}".to_vec(), not_json.clone()),
            (vec![0xFF, 0xFE], not_json.clone()),
            (vec![b'{', 0xC3, b'}'], not_json.clone()),
            (
                vec![b'{', b'"', 0xED, 0xA0, 0x80, b'"', b'}'],
                not_json.clone(),
            ),
        ] {
            assert_eq!(malformed(&bytes), expected, "{bytes:?}");
        }
        // An object with a field missing, with an extra field, and with a
        // field of another kind.
        let head = format!("{{\"pubkey\":\"{PUBKEY_HEX}\",\"created_at\":1,\"kind\":1");
        for (tail, why) in [
            (
                "}".to_string(),
                refused("nostr event must have exactly five fields"),
            ),
            (
                ",\"tags\":[],\"content\":\"\",\"extra\":1}".to_string(),
                refused("nostr event must have exactly five fields"),
            ),
            (
                ",\"extra\":[],\"content\":\"\"}".to_string(),
                refused("nostr event is missing a required field"),
            ),
            (
                ",\"tags\":null,\"content\":\"\"}".to_string(),
                refused("nostr tags is not an array"),
            ),
            (
                ",\"tags\":[],\"content\":null}".to_string(),
                refused("nostr content is not a string"),
            ),
            (
                ",\"tags\":[],\"content\":[]}".to_string(),
                refused("nostr content is not a string"),
            ),
            (
                ",\"tags\":[],\"content\":{}}".to_string(),
                refused("nostr content is not a string"),
            ),
        ] {
            let text = format!("{head}{tail}");
            assert_eq!(malformed(text.as_bytes()), why, "{text}");
        }
        // Every field, at every truncation of its value.
        for (field, value) in [
            ("pubkey", format!("\"{PUBKEY_HEX}\"")),
            ("created_at", "1734567890".to_string()),
            ("kind", "1".to_string()),
            ("tags", "[[\"t\",\"signer\"]]".to_string()),
            ("content", "\"Hello\"".to_string()),
        ] {
            for cut in 0..value.len() {
                let bytes = event_text(field, &value[..cut]);
                match parse_unsigned(&bytes) {
                    Err(_) => {}
                    Ok(event) => {
                        // Only a number cut to fewer of its digits is still
                        // an event: one with that number.
                        assert!(
                            cut > 0 && matches!(field, "created_at" | "kind"),
                            "{field} cut at {cut}"
                        );
                        let number: u64 = value[..cut].parse().unwrap();
                        let read = match field {
                            "created_at" => event.created_at,
                            _ => u64::from(event.kind),
                        };
                        assert_eq!(read, number, "{field} cut at {cut}");
                    }
                }
            }
        }
    }

    #[test]
    fn an_event_is_read_only_within_its_bounds() {
        let parsed = |bytes: &[u8]| parse_unsigned(bytes);
        assert!(parsed(EVENT_JSON.as_bytes()).is_ok());
        let not_hex = refused("nostr pubkey is not 32 bytes of lowercase hex");
        let wide = format!("a{}a", "\u{e9}".repeat(31));
        assert_eq!(wide.len(), 64, "sixty-four bytes, thirty-three characters");
        // The pubkey: thirty-two bytes of lowercase hexadecimal, and only
        // that.
        for (value, expected) in [
            (json!(PUBKEY_HEX), None),
            (json!(&PUBKEY_HEX[..63]), Some(not_hex.clone())),
            (json!(format!("{PUBKEY_HEX}0")), Some(not_hex.clone())),
            (json!(PUBKEY_HEX.to_uppercase()), Some(not_hex.clone())),
            (
                json!(PUBKEY_HEX.replacen("3b", "3B", 1)),
                Some(not_hex.clone()),
            ),
            (
                json!(PUBKEY_HEX.replacen("3b", "3g", 1)),
                Some(not_hex.clone()),
            ),
            (
                json!(PUBKEY_HEX.replacen("3b", " 3", 1)),
                Some(not_hex.clone()),
            ),
            (json!(wide), Some(not_hex.clone())),
            (json!(""), Some(not_hex.clone())),
            (json!(1), Some(refused("nostr pubkey is not a string"))),
            (json!(null), Some(refused("nostr pubkey is not a string"))),
            (
                json!([PUBKEY_HEX]),
                Some(refused("nostr pubkey is not a string")),
            ),
        ] {
            let answer = parsed(&event_with("pubkey", value));
            assert_eq!(answer.as_ref().err(), expected.as_ref(), "{answer:?}");
            if let Ok(event) = answer {
                assert_eq!(event.pubkey_hex, PUBKEY_HEX);
            }
        }
        // The integers: a u64 and nothing else, the kind within a u16.
        for (field, text, expected) in [
            ("created_at", "0", None),
            ("created_at", "18446744073709551615", None),
            (
                "created_at",
                "18446744073709551616",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "-1",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "1.5",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "1e9",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "\"1\"",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "null",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "true",
                Some(refused("nostr created_at is not a u64")),
            ),
            (
                "created_at",
                "0x10",
                Some(refused("nostr event is not JSON")),
            ),
            ("created_at", "+1", Some(refused("nostr event is not JSON"))),
            ("kind", "65535", None),
            ("kind", "65536", Some(refused("nostr kind is too large"))),
            (
                "kind",
                "18446744073709551615",
                Some(refused("nostr kind is too large")),
            ),
            ("kind", "-1", Some(refused("nostr kind is not a u64"))),
            ("kind", "1.0", Some(refused("nostr kind is not a u64"))),
            ("kind", "null", Some(refused("nostr kind is not a u64"))),
            (
                "kind",
                "18446744073709551616",
                Some(refused("nostr kind is not a u64")),
            ),
        ] {
            let answer = parsed(&event_text(field, text));
            assert_eq!(answer.as_ref().err(), expected.as_ref(), "{field}: {text}");
            if let Ok(event) = answer {
                match field {
                    "created_at" => assert_eq!(event.created_at.to_string(), text),
                    _ => assert_eq!(event.kind.to_string(), text),
                }
            }
        }
        // The tags: at most 64, each an array of 1 to 16 strings, 256 bytes
        // at most among them.
        let tags = |count: usize, tag: Value| vec![tag; count];
        for (value, expected) in [
            (json!([]), None),
            (json!(tags(64, json!(["t", "a"]))), None),
            (
                json!(tags(65, json!(["t", "a"]))),
                Some(refused("nostr event has too many tags")),
            ),
            (json!({}), Some(refused("nostr tags is not an array"))),
            (json!("x"), Some(refused("nostr tags is not an array"))),
            (json!(null), Some(refused("nostr tags is not an array"))),
            (
                json!([[]]),
                Some(refused("nostr tag has an invalid item count")),
            ),
            (json!([vec!["a"; 16]]), None),
            (
                json!([vec!["a"; 17]]),
                Some(refused("nostr tag has an invalid item count")),
            ),
            (
                json!([["a", 1]]),
                Some(refused("nostr tag item is not a string")),
            ),
            (
                json!([[["a"]]]),
                Some(refused("nostr tag item is not a string")),
            ),
            (
                json!([[null]]),
                Some(refused("nostr tag item is not a string")),
            ),
            (
                json!([["a"], "x"]),
                Some(refused("nostr tag is not an array")),
            ),
            (json!([["x".repeat(256)]]), None),
            (
                json!([["x".repeat(257)]]),
                Some(refused("nostr tag is too long")),
            ),
            (json!([["x".repeat(128), "x".repeat(128)]]), None),
            (
                json!([["x".repeat(128), "x".repeat(129)]]),
                Some(refused("nostr tag is too long")),
            ),
            (json!([["\u{4e16}".repeat(85)]]), None),
            (
                json!([["\u{4e16}".repeat(86)]]),
                Some(refused("nostr tag is too long")),
            ),
        ] {
            let answer = parsed(&event_with("tags", value.clone()));
            assert_eq!(answer.as_ref().err(), expected.as_ref(), "{value}");
        }
        // The content: a string of at most 4096 bytes.
        for (value, expected) in [
            (json!(""), None),
            (json!("a".repeat(MAX_CONTENT_BYTES)), None),
            (
                json!("a".repeat(MAX_CONTENT_BYTES + 1)),
                Some(refused("nostr content is too long")),
            ),
            // A character of four bytes: 1024 of them are 4096 bytes.
            (json!("\u{10000}".repeat(MAX_CONTENT_BYTES / 4)), None),
            (
                json!("\u{10000}".repeat(MAX_CONTENT_BYTES / 4 + 1)),
                Some(refused("nostr content is too long")),
            ),
            (json!(1), Some(refused("nostr content is not a string"))),
            (json!(null), Some(refused("nostr content is not a string"))),
            (json!([]), Some(refused("nostr content is not a string"))),
            (json!({}), Some(refused("nostr content is not a string"))),
        ] {
            let answer = parsed(&event_with("content", value.clone()));
            assert_eq!(
                answer.as_ref().err(),
                expected.as_ref(),
                "{} bytes of content",
                value.to_string().len()
            );
        }
        // The limits the parser applies are these.
        assert_eq!(
            (MAX_TAGS, MAX_TAG_ITEMS, MAX_TAG_BYTES, MAX_CONTENT_BYTES),
            (64, 16, 256, 4096)
        );
    }

    #[test]
    fn an_event_nested_without_end_is_refused_not_the_stack() {
        // Arrays nested a hundred thousand deep, where the tags go and
        // where no field may be; and objects, nested as deep. The JSON
        // reader stops at its own depth limit: an error, never the stack.
        let depth = 100_000;
        let open = "[".repeat(depth);
        let close = "]".repeat(depth);
        for text in [
            format!("{{\"pubkey\":\"{PUBKEY_HEX}\",\"created_at\":1,\"kind\":1,\"tags\":{open}{close},\"content\":\"\"}}"),
            format!("{{\"pubkey\":\"{PUBKEY_HEX}\",\"created_at\":1,\"kind\":1,\"tags\":{open}"),
            format!("{{\"tags\":{open}{close}}}"),
            format!("{{\"x\":{open}{close}}}"),
            format!("{open}{close}"),
            open.clone(),
        ] {
            assert_eq!(
                malformed(text.as_bytes()),
                refused("nostr event is not JSON"),
                "{} bytes",
                text.len()
            );
        }
        let open = "{\"a\":".repeat(depth);
        let close = "}".repeat(depth);
        for text in [
            format!("{open}{close}"),
            open.clone(),
            format!("{{\"x\":{open}{close}}}"),
        ] {
            assert_eq!(
                malformed(text.as_bytes()),
                refused("nostr event is not JSON")
            );
        }
        // Within the reader's limit, an array of arrays is refused by the
        // event's own rule: the first tag's first item is not a string.
        let arrays = format!("{}{}", "[".repeat(100), "]".repeat(100));
        let nested = format!("{{\"pubkey\":\"{PUBKEY_HEX}\",\"created_at\":1,\"kind\":1,\"tags\":{arrays},\"content\":\"\"}}");
        assert_eq!(
            malformed(nested.as_bytes()),
            refused("nostr tag item is not a string")
        );
    }
}
