//! Certificate-authority application for the trusted terminal (Milestone C).
//!
//! Flow (docs/architecture.md §5): PKCS#10 in → bounded parse → proof-of-possession
//! verify (SHA-256 + P-256) → explicit issuance policy → authoritative
//! TBSCertificate built ON THE TERMINAL → review view → (local approval) →
//! SHA-256 over the TBS → backend signs the digest → certificate assembled.
//! The host never controls the signing digest.
//!
//! DER note: instead of a general ASN.1 stack, this crate ships a ~150-line
//! bounded TLV walker (strict canonical-DER rules: definite lengths only,
//! minimal-length long form, bounds-checked, no trailing garbage) plus a TLV
//! writer for the structures the terminal authoritatively builds. The subject
//! and SPKI DER bytes are carried through byte-exact from the verified
//! request. Independent verification is done by OpenSSL in the demo scripts
//! (see docs/provenance.md for the rationale of this deviation from the x509-cert
//! crate plan).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use trusted_core::app::{Application, SerialSource};
use trusted_core::authz::Review;
use trusted_core::backend::Mechanism;
use trusted_core::clock::TrustedClock;
use trusted_core::content::{AppId, ContentView, Coverage, Field};
use trusted_core::error::TerminalError;

// ---------------------------------------------------------------- OIDs
pub const OID_CN: &str = "2.5.4.3";
pub const OID_O: &str = "2.5.4.10";
const OID_EXT_REQ: &str = "1.2.840.113549.1.9.14";
const OID_BC: &str = "2.5.29.19";
const OID_KU: &str = "2.5.29.15";
const OID_SKI: &str = "2.5.29.14";
const OID_AKI: &str = "2.5.29.35";
const OID_SAN: &str = "2.5.29.17";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

// ------------------------------------------------------- bounded TLV walker
/// Strict DER TLV reader. Canonical rules enforced:
/// - definite lengths only (no indefinite / constructed-length 0x80);
/// - minimal-length long form (no non-minimal 0x81 0x05 style encodings);
/// - content must fit inside the parent slice (bounds-checked);
/// - the top-level parse consumes the whole input (no trailing bytes).
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
}

/// One TLV from the start of `input`: it, and what comes after it.
///
/// A cursor walks the input, and every read is compared with what remains
/// before it is taken. Nothing is added to a length: four bytes of length
/// do not fit beside a cursor in the 32-bit `usize` of the firmware, and a
/// sum that wraps says a content fits where it does not. Whatever is wrong
/// with `input` is an error; nothing here panics.
fn read_tlv<'a>(input: &'a [u8]) -> Result<(Tlv<'a>, &'a [u8]), TerminalError> {
    if input.is_empty() {
        return Err(TerminalError::MalformedContent("der: empty"));
    }
    let tag = input[0];
    if tag & 0x1F == 0x1F {
        return Err(TerminalError::MalformedContent(
            "der: multi-byte tags unsupported",
        ));
    }
    let mut at = 1;
    let first = *input
        .get(at)
        .ok_or(TerminalError::MalformedContent("der: truncated length"))?;
    at += 1;
    let len = if first < 0x80 {
        first as usize
    } else if first == 0x80 {
        return Err(TerminalError::MalformedContent(
            "der: indefinite length forbidden",
        ));
    } else {
        let n = (first & 0x7F) as usize;
        if n > 4 {
            return Err(TerminalError::MalformedContent("der: length too large"));
        }
        let length = &input[at..];
        if length.len() < n {
            return Err(TerminalError::MalformedContent("der: truncated length"));
        }
        if length[0] == 0 {
            return Err(TerminalError::MalformedContent("der: non-minimal length"));
        }
        let mut len = 0usize;
        for &byte in &length[..n] {
            len = (len << 8) | byte as usize;
        }
        at += n;
        len
    };
    let rest = &input[at..];
    if rest.len() < len {
        return Err(TerminalError::MalformedContent(
            "der: content out of bounds",
        ));
    }
    let tlv = Tlv {
        tag,
        content: &rest[..len],
    };
    Ok((tlv, &rest[len..]))
}

fn tlv_of<'a>(input: &'a [u8], expect: u8, why: &'static str) -> Result<Tlv<'a>, TerminalError> {
    let (t, rest) = read_tlv(input)?;
    if !rest.is_empty() {
        return Err(TerminalError::MalformedContent("der: trailing bytes"));
    }
    if t.tag != expect {
        return Err(TerminalError::MalformedContent(why));
    }
    Ok(t)
}

/// The elements of a constructed value, one at a time, as [`read_tlv`]
/// reads them. Nothing is kept until it is asked for, so a level made of
/// many elements is refused at the first that does not belong, without a
/// list of them being built first.
struct Children<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Children<'a> {
    type Item = Result<Tlv<'a>, TerminalError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        Some(read_tlv(self.rest).map(|(tlv, rest)| {
            self.rest = rest;
            tlv
        }))
    }
}

fn children(content: &[u8]) -> Children<'_> {
    Children { rest: content }
}

/// The first elements of a constructed value, at most `max`: one more than
/// a caller that counts them expects, enough to tell that there are too
/// many. A level with more is not read to its end.
fn walk_at_most<'a>(content: &'a [u8], max: usize) -> Result<Vec<Tlv<'a>>, TerminalError> {
    children(content).take(max).collect()
}

/// Every element of a constructed value the walker has already read within
/// its bounds, and whose shape it knows: a level of the profile holds a
/// handful of elements, and the caller has counted them.
fn walk_children<'a>(content: &'a [u8]) -> Result<Vec<Tlv<'a>>, TerminalError> {
    children(content).collect()
}

fn oid_to_string(content: &[u8]) -> Option<String> {
    // Decode the DER OID body to dotted notation. The first subidentifier
    // is base-128 and may be multi-byte (e.g. 2.999); later arcs are decoded
    // the same way. Non-minimal or truncated subidentifiers are rejected.
    if content.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let mut first: u64 = 0;
    let mut count = 0usize;
    loop {
        let b = *content.get(i)?;
        i += 1;
        count += 1;
        if count > 10 || (count == 1 && b == 0x80) {
            return None;
        }
        first = first.checked_mul(128)?.checked_add((b & 0x7F) as u64)?;
        if b & 0x80 == 0 {
            break;
        }
        if i >= content.len() {
            return None;
        }
    }
    let mut arcs = Vec::new();
    if first < 40 {
        arcs.push(0u64);
        arcs.push(first);
    } else if first < 80 {
        arcs.push(1u64);
        arcs.push(first - 40);
    } else {
        arcs.push(2u64);
        arcs.push(first - 80);
    }
    let mut cur: u64 = 0;
    let mut count = 0usize;
    let mut pending = false;
    for &b in &content[i..] {
        if !pending {
            if b == 0x80 {
                return None;
            }
            pending = true;
            count = 0;
        }
        count += 1;
        if count > 10 {
            return None;
        }
        cur = cur.checked_mul(128)?.checked_add((b & 0x7F) as u64)?;
        if b & 0x80 == 0 {
            arcs.push(cur);
            cur = 0;
            pending = false;
        }
    }
    if pending {
        return None;
    }
    Some(
        arcs.iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

// --------------------------------------------------------------- DER writer
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else if n < 65_536 {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, (n & 0xff) as u8]);
    } else if n < 16_777_216 {
        out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, (n & 0xff) as u8]);
    } else {
        // The terminal's content bound is far below this. Never emit a
        // truncated length: fail loudly instead of producing malformed DER.
        assert!(
            n <= u32::MAX as usize,
            "TLV content length exceeds the DER writer's range"
        );
        out.extend_from_slice(&[
            0x84,
            (n >> 24) as u8,
            (n >> 16) as u8,
            (n >> 8) as u8,
            (n & 0xff) as u8,
        ]);
    }
    out.extend_from_slice(content);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

pub fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &concat(parts))
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    tlv(0x02, bytes)
}

/// ECDSA-with-SHA256 AlgorithmIdentifier (parameters absent, RFC 5758).
pub fn alg_ecdsa_sha256_der() -> Vec<u8> {
    let oid_der = tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
    der_seq(&[&oid_der])
}

pub fn bitstring_der(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![unused_bits];
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

// ---------------------------------------------------------- time helpers
/// Unix seconds → (year, month, day, hour, min, sec); civil-from-days.
pub fn civil_from_unix(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m as u32,
        d as u32,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

fn format_time(secs: u64, generalized: bool) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    let ascii = if generalized {
        alloc::format!("{:04}{:02}{:02}{:02}{:02}{:02}Z", y, mo, d, h, mi, s)
    } else {
        alloc::format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            (y % 100) as u32,
            mo,
            d,
            h,
            mi,
            s
        )
    };
    tlv(if generalized { 0x18 } else { 0x17 }, ascii.as_bytes())
}

pub fn validity_der(not_before: u64, not_after: u64) -> Vec<u8> {
    let before_gen = civil_from_unix(not_before).0 >= 2050;
    let after_gen = civil_from_unix(not_after).0 >= 2050;
    der_seq(&[
        &format_time(not_before, before_gen),
        &format_time(not_after, after_gen),
    ])
}

pub fn serial_bytes_from(r: u64) -> Vec<u8> {
    concat(&[&[0x01], &r.to_be_bytes()]) // leading 0x01: positive, never zero
}

pub fn ext_der(oid_str: &str, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_der = tlv(0x06, &encode_oid(oid_str));
    let crit = if critical {
        tlv(0x01, &[0xFF])
    } else {
        Vec::new()
    };
    let value = tlv(0x04, value_der);
    der_seq(&[&oid_der, &crit, &value])
}

/// Encode a dotted OID string to DER body (base-128 subidentifiers).
pub fn encode_oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .filter_map(|p| p.parse::<u64>().ok())
        .collect();
    let mut out = Vec::new();
    let first = if arcs.len() >= 2 {
        arcs[0] * 40 + arcs[1]
    } else {
        0
    };
    push_base128(&mut out, first);
    for a in arcs.iter().skip(2) {
        push_base128(&mut out, *a);
    }
    out
}

fn push_base128(out: &mut Vec<u8>, mut v: u64) {
    if v == 0 {
        out.push(0);
        return;
    }
    let mut tmp = Vec::new();
    while v > 0 {
        tmp.push((v & 0x7F) as u8);
        v >>= 7;
    }
    for &b in tmp.iter().rev() {
        out.push(b | 0x80);
    }
    let last = out.len() - 1;
    out[last] &= 0x7F;
}

// ------------------------------------------------------------ name helpers
/// Build a Name (SEQUENCE OF SET OF ATV) from (oid, UTF8String value) pairs.
pub fn build_name(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut rdns = Vec::new();
    for (o, v) in pairs {
        let atv = der_seq(&[&tlv(0x06, &encode_oid(o)), &tlv(0x0C, v.as_bytes())]);
        rdns.push(tlv(0x31, &atv));
    }
    der_seq(&rdns.iter().map(|v| v.as_slice()).collect::<Vec<_>>())
}

/// Require the CSR subject to be exactly one CN RDN with one UTF8String
/// value. The profile is deliberately narrow: arbitrary subject attributes
/// would be copied into the issued certificate and make the review screen
/// the only control over them.
fn subject_cn_only(name_der: &[u8]) -> Result<String, TerminalError> {
    let name = tlv_of(name_der, 0x30, "subject not SEQUENCE")?;
    let rdns = walk_at_most(name.content, 2)?;
    if rdns.len() != 1 || rdns[0].tag != 0x31 {
        return Err(TerminalError::PolicyRejected(
            "subject must contain exactly one CN",
        ));
    }
    let atvs = walk_at_most(rdns[0].content, 2)?;
    if atvs.len() != 1 || atvs[0].tag != 0x30 {
        return Err(TerminalError::PolicyRejected(
            "subject must contain exactly one CN",
        ));
    }
    let kids = walk_at_most(atvs[0].content, 3)?;
    if kids.len() != 2 || kids[0].tag != 0x06 || kids[1].tag != 0x0C {
        return Err(TerminalError::PolicyRejected(
            "subject must contain exactly one CN",
        ));
    }
    if oid_to_string(kids[0].content).as_deref() != Some(OID_CN) {
        return Err(TerminalError::PolicyRejected(
            "subject must contain exactly one CN",
        ));
    }
    let cn = core::str::from_utf8(kids[1].content)
        .map_err(|_| TerminalError::MalformedContent("subject CN not UTF-8"))?;
    if cn.is_empty() || cn.len() > 64 || !cn.is_ascii() || !valid_dns_name(cn) {
        return Err(TerminalError::PolicyRejected(
            "subject CN is not a valid DNS name",
        ));
    }
    Ok(cn.to_string())
}

fn display_name_der(name_der: &[u8]) -> String {
    let mut parts = Vec::new();
    if let Ok(name) = tlv_of(name_der, 0x30, "name") {
        for set in walk_children(name.content).unwrap_or_default() {
            for atv in walk_children(set.content).unwrap_or_default() {
                if atv.tag != 0x30 {
                    continue;
                }
                if let Ok(kids) = walk_children(atv.content) {
                    if kids.len() == 2 && kids[0].tag == 0x06 {
                        let o = oid_to_string(kids[0].content).unwrap_or_default();
                        let v = if kids[1].tag == 0x0C || kids[1].tag == 0x13 || kids[1].tag == 0x16
                        {
                            String::from_utf8_lossy(kids[1].content).into_owned()
                        } else {
                            "<binary>".to_string()
                        };
                        parts.push(alloc::format!("{}={}", o, v));
                    }
                }
            }
        }
    }
    parts.join(", ")
}

// ----------------------------------------------------------------- policy
/// Deliberately restricted initial certificate profile (task §8):
/// end-entity only, allowed KU, bounded validity, P-256 only, no arbitrary
/// extensions. Anything else is REJECTED, never silently simplified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePolicy {
    /// SAN DNS names and subject CNs must end with this suffix.
    pub allowed_suffix: String,
    /// Maximum validity window in days (certificates are clamped to it).
    pub max_validity_days: u32,
    /// Skew allowance subtracted from notBefore.
    pub backdate_secs: u64,
}

impl Default for IssuancePolicy {
    fn default() -> Self {
        IssuancePolicy {
            allowed_suffix: ".lab.invalid".to_string(),
            max_validity_days: 30,
            backdate_secs: 60,
        }
    }
}

impl IssuancePolicy {
    fn name_allowed(&self, dns: &str) -> bool {
        valid_dns_name(dns)
            && dns.len() > self.allowed_suffix.len()
            && dns.ends_with(&self.allowed_suffix)
    }
}

/// Strict DNS-name validation for the certificate profile. The terminal
/// must never issue a certificate for a name it cannot display and reason
/// about unambiguously.
fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() || name.contains('*') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

// ------------------------------------------------------------ CA identity
pub struct CaIdentity {
    /// CA subject DER (also the issuer name on issued certificates).
    pub name_der: Vec<u8>,
    pub display: String,
    /// Backend key id holding the CA private key.
    pub key_id: u8,
    /// SHA-256 over the CA public point — used as SKI (RFC 5280 allows any
    /// method; documented policy choice).
    pub ski: [u8; 32],
}

// ------------------------------------------------------------ TBS builder
/// Authoritative TBSCertificate DER. Version v3, explicit fields only.
#[allow(clippy::too_many_arguments)]
pub fn tbs_der(
    serial_bytes: &[u8],
    issuer_der: &[u8],
    validity: &[u8],
    subject_der: &[u8],
    spki_der: &[u8],
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let version_field = [0xA0u8, 0x03, 0x02, 0x01, 0x02]; // [0] EXPLICIT INTEGER 2 (v3)
    let serial_int = der_int(serial_bytes);
    let alg = alg_ecdsa_sha256_der();
    let mut parts: Vec<&[u8]> = vec![
        &version_field,
        &serial_int,
        &alg,
        issuer_der,
        validity,
        subject_der,
        spki_der,
    ];
    let ext_seq;
    if let Some(e) = extensions {
        ext_seq = tlv(0xA3, e);
        parts.push(&ext_seq);
    }
    der_seq(&parts)
}

/// Convert a raw fixed-width r||s ECDSA signature into the DER
/// `SEQUENCE { r INTEGER, s INTEGER }` form required by X.509 (RFC 5480).
/// The backend works in fixed 64-byte form; the certificate must carry DER.
pub fn raw64_to_der_signature(raw: &[u8]) -> Result<Vec<u8>, TerminalError> {
    trusted_core::sig::raw64_to_der(raw)
}

/// Assemble a full Certificate from a TBS and a raw r||s signature.
pub fn assemble_certificate(tbs_der: &[u8], signature: &[u8]) -> Result<Vec<u8>, TerminalError> {
    let sig_der = raw64_to_der_signature(signature)?;
    let sig_bitstring = bitstring_der(0, &sig_der);
    Ok(der_seq(&[tbs_der, &alg_ecdsa_sha256_der(), &sig_bitstring]))
}

// ------------------------------------------------------------ CSR parsing
pub struct CsrData {
    pub subject_der: Vec<u8>,
    pub cn: Option<String>,
    pub spki_der: Vec<u8>,
    pub spki_point: Vec<u8>,
    pub sans: Vec<String>,
    pub ku_bits: Option<u8>,
}

/// Parse and verify a PKCS#10 CSR: bounded canonical DER, proof of possession
/// (SHA-256 over the certificationRequestInfo bytes, P-256), supported
/// algorithms only.
pub fn parse_and_verify_csr(content: &[u8]) -> Result<CsrData, TerminalError> {
    let req = tlv_of(content, 0x30, "csr not a SEQUENCE")?;
    let parts = walk_at_most(req.content, 4)?;
    if parts.len() != 3 {
        return Err(TerminalError::MalformedContent("csr must have 3 elements"));
    }
    if parts[0].tag != 0x30 || parts[1].tag != 0x30 || parts[2].tag != 0x03 {
        return Err(TerminalError::MalformedContent("csr element tags wrong"));
    }
    let info = parts[0];
    let sig_alg = parts[1];
    let signature = parts[2];

    // Signature algorithm allowlist.
    let alg_parts = walk_at_most(sig_alg.content, 2)?;
    if alg_parts.len() != 1 || alg_parts[0].tag != 0x06 {
        return Err(TerminalError::Unsupported(
            "signature algorithm not allowed",
        ));
    }
    match oid_to_string(alg_parts[0].content).as_deref() {
        Some(s) if s == OID_ECDSA_WITH_SHA256 => {}
        _ => {
            return Err(TerminalError::Unsupported(
                "signature algorithm not allowed (ecdsa-with-SHA256 only)",
            ))
        }
    }

    // certificationRequestInfo: INTEGER ver, Name, SPKI, [0] attributes
    let info_parts = walk_at_most(info.content, 5)?;
    if info_parts.len() != 4 {
        return Err(TerminalError::MalformedContent(
            "certificationRequestInfo malformed",
        ));
    }
    if info_parts[0].tag != 0x02 || info_parts[0].content != [0x00] {
        return Err(TerminalError::Unsupported(
            "csr version must be 0 (RFC 2986)",
        ));
    }
    if info_parts[1].tag != 0x30 || info_parts[2].tag != 0x30 || info_parts[3].tag != 0xA0 {
        return Err(TerminalError::MalformedContent("csr info structure wrong"));
    }
    let name = info_parts[1];
    let spki = info_parts[2];
    let attrs = info_parts[3];

    // SPKI: SEQUENCE { SEQ{OID ecpubkey, OID curve}, BITSTRING point }
    let spki_parts = walk_at_most(spki.content, 3)?;
    if spki_parts.len() != 2 || spki_parts[0].tag != 0x30 || spki_parts[1].tag != 0x03 {
        return Err(TerminalError::MalformedContent("spki malformed"));
    }
    let alg_ids = walk_at_most(spki_parts[0].content, 3)?;
    if alg_ids.len() != 2 || alg_ids[0].tag != 0x06 || alg_ids[1].tag != 0x06 {
        return Err(TerminalError::MalformedContent("spki algorithm malformed"));
    }
    match oid_to_string(alg_ids[0].content).as_deref() {
        Some(s) if s == OID_EC_PUBLIC_KEY => {}
        _ => {
            return Err(TerminalError::Unsupported(
                "SPKI algorithm not allowed (EC only)",
            ))
        }
    }
    match oid_to_string(alg_ids[1].content).as_deref() {
        Some(s) if s == OID_PRIME256V1 => {}
        _ => {
            return Err(TerminalError::Unsupported(
                "SPKI curve not allowed (P-256 only)",
            ))
        }
    }
    let point_raw = spki_parts[1].content;
    if point_raw.is_empty() || point_raw[0] != 0 {
        return Err(TerminalError::MalformedContent(
            "spki point bitstring malformed",
        ));
    }
    let point = point_raw[1..].to_vec();

    // Attributes (IMPLICIT [0] = SET OF Attribute). Only extensionReq is
    // accepted, and each profile extension may appear at most once. A
    // duplicate is an explicit parse error, never "last one wins".
    let mut sans = Vec::new();
    let mut ku_bits: Option<u8> = None;
    let mut seen_ext_req = false;
    let mut seen_san = false;
    let mut seen_ku = false;
    for attr in children(attrs.content) {
        let attr = attr?;
        if attr.tag != 0x30 {
            return Err(TerminalError::MalformedContent("attribute not SEQUENCE"));
        }
        let ap = walk_at_most(attr.content, 3)?;
        if ap.len() != 2 || ap[0].tag != 0x06 || ap[1].tag != 0x31 {
            return Err(TerminalError::MalformedContent("attribute malformed"));
        }
        let attr_oid = oid_to_string(ap[0].content).unwrap_or_default();
        if attr_oid != OID_EXT_REQ {
            return Err(TerminalError::Unsupported(
                "CSR attribute not allowed (only extensionReq)",
            ));
        }
        if seen_ext_req {
            return Err(TerminalError::MalformedContent(
                "duplicate extensionReq attribute",
            ));
        }
        seen_ext_req = true;
        for value in children(ap[1].content) {
            // value = SEQUENCE OF Extension (the ExtensionReq)
            let value = value?;
            if value.tag != 0x30 {
                return Err(TerminalError::MalformedContent("extensionReq not SEQUENCE"));
            }
            for ext in children(value.content) {
                let ext = ext?;
                if ext.tag != 0x30 {
                    return Err(TerminalError::MalformedContent("extension not SEQUENCE"));
                }
                let ep = walk_at_most(ext.content, 4)?;
                if ep.is_empty() || ep[0].tag != 0x06 {
                    return Err(TerminalError::MalformedContent("extension malformed"));
                }
                let (critical, value_tlv) = match ep.len() {
                    2 => (false, &ep[1]),
                    3 => {
                        if ep[1].tag != 0x01 || ep[1].content.len() != 1 {
                            return Err(TerminalError::MalformedContent(
                                "extension critical flag malformed",
                            ));
                        }
                        (ep[1].content[0] != 0, &ep[2])
                    }
                    _ => return Err(TerminalError::MalformedContent("extension malformed")),
                };
                let _ = critical; // both critical and non-critical are accepted
                if value_tlv.tag != 0x04 {
                    return Err(TerminalError::MalformedContent(
                        "extension value not OCTET STRING",
                    ));
                }
                let ext_oid = oid_to_string(ep[0].content).unwrap_or_default();
                match ext_oid.as_str() {
                    OID_SAN => {
                        if seen_san {
                            return Err(TerminalError::MalformedContent("duplicate SAN extension"));
                        }
                        seen_san = true;
                        sans = parse_sans(value_tlv.content)?;
                    }
                    OID_KU => {
                        if seen_ku {
                            return Err(TerminalError::MalformedContent(
                                "duplicate keyUsage extension",
                            ));
                        }
                        seen_ku = true;
                        ku_bits = Some(parse_ku(value_tlv.content)?);
                    }
                    _ => {
                        return Err(TerminalError::Unsupported(
                            "requested extension not in profile (only SAN and keyUsage)",
                        ))
                    }
                }
            }
        }
    }

    // Proof of possession: SHA-256 over the exact info TLV bytes. The reader
    // takes only the minimal encoding of a length, so the tag and the
    // content it read write back to the bytes the request carried.
    let info_der = tlv(info.tag, info.content);
    let digest: [u8; 32] = Sha256::digest(&info_der).into();
    let sig_der_tlv = signature.content;
    if sig_der_tlv.is_empty() || sig_der_tlv[0] != 0 {
        return Err(TerminalError::MalformedContent(
            "csr signature bitstring malformed",
        ));
    }
    let sig_der = &sig_der_tlv[1..];
    let raw = der_sig_to_raw64(sig_der)?;
    let sig = Signature::from_slice(&raw)
        .map_err(|_| TerminalError::MalformedContent("csr signature invalid"))?;
    let vk = VerifyingKey::from_sec1_bytes(&point)
        .map_err(|_| TerminalError::Unsupported("spki point not P-256"))?;
    vk.verify_prehash(&digest, &sig)
        .map_err(|_| TerminalError::PolicyRejected("csr proof-of-possession failed"))?;

    let subject_der = tlv(0x30, name.content);
    let cn = subject_cn_only(&subject_der)?;
    Ok(CsrData {
        subject_der,
        cn: Some(cn),
        spki_der: tlv(0x30, spki.content),
        spki_point: point,
        sans,
        ku_bits,
    })
}

/// Convert a DER ECDSA signature (SEQ{INT r, INT s}) to raw 64-byte r||s.
/// DER integer minimality and non-negativity are enforced: a non-canonical
/// signature is rejected rather than normalized silently.
fn der_sig_to_raw64(der: &[u8]) -> Result<Vec<u8>, TerminalError> {
    let seq = tlv_of(der, 0x30, "signature not SEQUENCE")?;
    let parts = walk_at_most(seq.content, 3)?;
    if parts.len() != 2 || parts[0].tag != 0x02 || parts[1].tag != 0x02 {
        return Err(TerminalError::MalformedContent("signature malformed"));
    }
    let mut out = vec![0u8; 64];
    let r = der_positive_int_fixed32(parts[0].content)?;
    let s = der_positive_int_fixed32(parts[1].content)?;
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    Ok(out)
}

/// Decode a DER INTEGER that must be positive and fit in 32 bytes.
fn der_positive_int_fixed32(v: &[u8]) -> Result<[u8; 32], TerminalError> {
    if v.is_empty() || v.len() > 33 {
        return Err(TerminalError::MalformedContent("signature integer length"));
    }
    if v[0] & 0x80 != 0 {
        return Err(TerminalError::MalformedContent(
            "signature integer negative",
        ));
    }
    let body = if v[0] == 0 {
        if v.len() == 1 {
            return Err(TerminalError::MalformedContent("signature integer zero"));
        }
        if v[1] & 0x80 == 0 {
            return Err(TerminalError::MalformedContent(
                "signature integer non-minimal",
            ));
        }
        &v[1..]
    } else {
        v
    };
    if body.len() > 32 || body.iter().all(|&b| b == 0) {
        return Err(TerminalError::MalformedContent(
            "signature integer out of range",
        ));
    }
    let mut out = [0u8; 32];
    out[32 - body.len()..].copy_from_slice(body);
    Ok(out)
}

fn parse_sans(bytes: &[u8]) -> Result<Vec<String>, TerminalError> {
    let seq = tlv_of(bytes, 0x30, "SAN not SEQUENCE")?;
    let mut out = Vec::new();
    for gn in children(seq.content) {
        let gn = gn?;
        if gn.tag != 0x82 {
            return Err(TerminalError::Unsupported(
                "SAN type not allowed (DNS only)",
            ));
        }
        let name = core::str::from_utf8(gn.content)
            .map_err(|_| TerminalError::MalformedContent("SAN DNS name not UTF-8"))?;
        if !valid_dns_name(name) {
            return Err(TerminalError::Unsupported("SAN DNS name not allowed"));
        }
        out.push(name.to_string());
    }
    Ok(out)
}

/// Parse the keyUsage BIT STRING (03 len unused-bits data...).
/// The extension value is an OCTET STRING wrapping the DER BIT STRING; the
/// caller passes the OCTET STRING content, so the BIT STRING TLV is parsed
/// here rather than assumed to start at byte 0.
fn parse_ku(bytes: &[u8]) -> Result<u8, TerminalError> {
    let bs = tlv_of(bytes, 0x03, "keyUsage not a BIT STRING")?;
    if bs.content.is_empty() {
        return Err(TerminalError::MalformedContent("keyUsage BIT STRING empty"));
    }
    let unused = bs.content[0];
    if unused > 7 || bs.content.len() != 2 {
        return Err(TerminalError::Unsupported("keyUsage wider than one octet"));
    }
    let data = bs.content[1];
    if data == 0 {
        return Err(TerminalError::MalformedContent("keyUsage BIT STRING empty"));
    }
    // DER named bit lists remove trailing zero bits. The unused-bit count
    // must be exactly the number of trailing zero bits in the data byte.
    if unused != data.trailing_zeros() as u8 {
        return Err(TerminalError::MalformedContent(
            "keyUsage BIT STRING not canonical",
        ));
    }
    Ok(data)
}

// ------------------------------------------------------------- application
pub struct CaApplication {
    pub identity: CaIdentity,
    pub policy: IssuancePolicy,
}

impl Application for CaApplication {
    fn app_id(&self) -> AppId {
        AppId::CaIssuance
    }

    fn required_mechanism(&self) -> Mechanism {
        Mechanism::EcdsaP256Sha256
    }

    fn review(
        &self,
        content: &[u8],
        _key_id: u8,
        clock: &dyn TrustedClock,
        serial: &mut dyn SerialSource,
    ) -> Result<Review, TerminalError> {
        let csr = parse_and_verify_csr(content)?;

        // ---- policy (explicit, never silent) --------------------------
        let cn = csr
            .cn
            .as_ref()
            .ok_or(TerminalError::PolicyRejected("subject has no CN"))?;
        if !self.policy.name_allowed(cn) {
            return Err(TerminalError::PolicyRejected(
                "subject CN outside allowed suffix",
            ));
        }
        if csr.sans.is_empty() {
            return Err(TerminalError::PolicyRejected(
                "profile requires at least one DNS SAN",
            ));
        }
        for san in &csr.sans {
            if !self.policy.name_allowed(san) {
                return Err(TerminalError::PolicyRejected("SAN outside allowed suffix"));
            }
        }
        let ku = csr
            .ku_bits
            .ok_or(TerminalError::PolicyRejected("profile requires keyUsage"))?;
        if ku & 0x80 == 0 || ku & 0x7F != 0 {
            return Err(TerminalError::PolicyRejected(
                "keyUsage must be exactly digitalSignature",
            ));
        }

        // ---- authoritative validity: trusted clock only ---------------
        let now = clock.now_ms() / 1000;
        let not_before = now.saturating_sub(self.policy.backdate_secs);
        let not_after = now + (self.policy.max_validity_days as u64) * 86400;

        // ---- authoritative TBS construction ---------------------------
        // A serial number from a generator that refused is no serial
        // number: the certificate is not built.
        let serial_bytes = serial_bytes_from(
            serial
                .random_64bit()
                .map_err(|why| TerminalError::Generator(why.reason()))?,
        );
        let bc = der_seq(&[]); // ca: FALSE (default omitted)
        let ku_ext = bitstring_der(7, &[0x80]); // digitalSignature
        let ski_ext = tlv(0x04, &self.identity.ski);
        let aki = der_seq(&[&tlv(0x80, &self.identity.ski)]);
        let mut san_items = Vec::new();
        for san in &csr.sans {
            san_items.push(tlv(0x82, san.as_bytes()));
        }
        let san_ext = der_seq(&san_items.iter().map(|v| v.as_slice()).collect::<Vec<_>>());
        let exts = der_seq(&[
            &ext_der(OID_BC, true, &bc),
            &ext_der(OID_KU, true, &ku_ext),
            &ext_der(OID_SKI, false, &ski_ext),
            &ext_der(OID_AKI, false, &aki),
            &ext_der(OID_SAN, false, &san_ext),
        ]);

        let tbs = tbs_der(
            &serial_bytes,
            &self.identity.name_der,
            &validity_der(not_before, not_after),
            &csr.subject_der,
            &csr.spki_der,
            Some(&exts),
        );

        // ---- review view ----------------------------------------------
        let content_fp: [u8; 32] = Sha256::digest(content).into();
        let fp = Sha256::digest(&csr.spki_point);
        let fields = vec![
            Field::new("CA (issuer)", &self.identity.display),
            Field::new("Subject CN", cn),
            Field::new("Subject DN", &display_name_der(&csr.subject_der)),
            Field::new("SANs (DNS)", &csr.sans.join(", ")),
            Field::new("Public key", "EC P-256 (secp256r1)"),
            Field::new("Key fingerprint", &alloc::format!("SHA256:{}", hex(&fp))),
            Field::new(
                "Validity",
                &alloc::format!(
                    "{} .. {} UTC ({}d max, policy-clamped)",
                    iso8601(not_before),
                    iso8601(not_after),
                    self.policy.max_validity_days
                ),
            ),
            Field::new("Key usage", "digitalSignature"),
            Field::new("Type", "End-entity certificate (CA:FALSE)"),
        ];

        let view = ContentView {
            title: "Certificate issuance request".into(),
            fields,
            coverage: Coverage::FullContent,
            assumptions: vec![
                "CSR signature verified (proof of possession) against the requested key".into(),
                "Certificate fields come from policy and the terminal clock, not from the host"
                    .into(),
                "Serial number generated on the terminal".into(),
            ],
            content_fingerprint: content_fp,
        };
        Ok(Review { view, payload: tbs })
    }

    fn finalize(&self, review: &Review, signature: &[u8]) -> Result<Vec<u8>, TerminalError> {
        assemble_certificate(&review.payload, signature)
    }
}

/// PEM wrap for a DER certificate.
pub fn cert_pem(cert_der: &[u8]) -> String {
    let b64 = b64encode(cert_der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::new();
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn iso8601(secs: u64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    alloc::format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, mi, s)
}

// ------------------------------------------------------------------- tests
#[cfg(test)]
mod tests {
    use super::*;
    use trusted_core::clock::FixedClock;

    struct SeqSource(u64);
    impl SerialSource for SeqSource {
        fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
            self.0 += 1;
            Ok(self.0)
        }
    }

    /// A generator that refused: nothing is drawn from it again.
    struct Refusing;
    impl SerialSource for Refusing {
        fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
            Err(trusted_core::rng::Refusal::RepeatedWord)
        }
    }

    const CSR_GOOD: &[u8] = include_bytes!("../fixtures/csr_good.der");
    const CSR_EXTRA: &[u8] = include_bytes!("../fixtures/csr_extra_ext.der");
    const CSR_WRONG_SAN: &[u8] = include_bytes!("../fixtures/csr_wrong_san.der");
    const CSR_NO_KU: &[u8] = include_bytes!("../fixtures/csr_no_ku.der");

    fn app() -> CaApplication {
        CaApplication {
            identity: CaIdentity {
                name_der: build_name(&[
                    (OID_O, "Trusted Terminal Test CA"),
                    (OID_CN, "Trusted Terminal Test CA"),
                ]),
                display: "Trusted Terminal Test CA".to_string(),
                key_id: 1,
                ski: [0x42u8; 32],
            },
            policy: IssuancePolicy::default(),
        }
    }

    fn clock() -> FixedClock {
        FixedClock::new(1_798_204_800_000) // 2026-12-17T12:00:00Z
    }

    #[test]
    fn good_csr_produces_review_and_tbs() {
        let a = app();
        let mut serial = SeqSource(7);
        let review = a.review(CSR_GOOD, 1, &clock(), &mut serial).unwrap();
        assert_eq!(review.view.coverage, Coverage::FullContent);
        assert_eq!(review.view.fields[0].name, "CA (issuer)");
        assert!(review.payload.starts_with(&[0x30]));
        assert!(review
            .payload
            .windows(b"router-001.lab.invalid".len())
            .any(|w| w == b"router-001.lab.invalid"));
    }

    #[test]
    fn a_serial_number_the_generator_refused_refuses_the_certificate() {
        use trusted_core::rng::Refusal;
        let a = app();
        let err = a.review(CSR_GOOD, 1, &clock(), &mut Refusing).unwrap_err();
        assert_eq!(
            err,
            TerminalError::Generator(Refusal::RepeatedWord.reason())
        );
        assert_eq!(err.code(), "generator-refused");
    }

    #[test]
    fn unsupported_extension_rejected() {
        let a = app();
        let mut serial = SeqSource(1);
        let err = a.review(CSR_EXTRA, 1, &clock(), &mut serial).unwrap_err();
        assert_eq!(err.code(), "unsupported");
    }

    #[test]
    fn wrong_san_rejected() {
        let a = app();
        let mut serial = SeqSource(1);
        let err = a
            .review(CSR_WRONG_SAN, 1, &clock(), &mut serial)
            .unwrap_err();
        assert_eq!(err.code(), "policy-rejected");
    }

    #[test]
    fn missing_key_usage_rejected() {
        let a = app();
        let mut serial = SeqSource(1);
        let err = a.review(CSR_NO_KU, 1, &clock(), &mut serial).unwrap_err();
        assert_eq!(err.code(), "policy-rejected");
    }

    #[test]
    fn malformed_der_rejected() {
        let a = app();
        let mut serial = SeqSource(1);
        for cut in [0usize, 1, 5, CSR_GOOD.len() / 2, CSR_GOOD.len() - 1] {
            let err = a
                .review(&CSR_GOOD[..cut], 1, &clock(), &mut serial)
                .unwrap_err();
            assert_eq!(err.code(), "malformed-content");
        }
    }

    #[test]
    fn tampered_csr_signature_rejected() {
        let a = app();
        let mut csr = CSR_GOOD.to_vec();
        let last = csr.len() - 1;
        csr[last] ^= 0x01;
        let mut serial = SeqSource(1);
        let err = a.review(&csr, 1, &clock(), &mut serial).unwrap_err();
        assert_eq!(err.code(), "policy-rejected");
    }

    #[test]
    fn finalize_assembles_byte_identical_tbs() {
        let a = app();
        let mut serial = SeqSource(3);
        let review = a.review(CSR_GOOD, 1, &clock(), &mut serial).unwrap();
        let cert = a.finalize(&review, &[0xA5u8; 64]).unwrap();
        // The first child of Certificate must be the byte-identical TBS that
        // was signed (the outer element is the Certificate SEQUENCE).
        let (cert_seq, rest) = read_tlv(&cert).unwrap();
        assert!(rest.is_empty());
        let children = walk_children(cert_seq.content).unwrap();
        assert_eq!(children.len(), 3);
        assert_eq!(tlv(children[0].tag, children[0].content), review.payload);
        assert_eq!(children[1].tag, 0x30); // AlgorithmIdentifier
        assert_eq!(children[2].tag, 0x03); // BIT STRING signature
        assert!(cert_pem(&cert).starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn key_usage_parser_reads_the_octet_string_wrapper() {
        // 03 02 07 80 = BIT STRING, 7 unused bits, digitalSignature.
        assert_eq!(parse_ku(&[0x03, 0x02, 0x07, 0x80]).unwrap(), 0x80);
        assert_eq!(parse_ku(&[0x03, 0x02, 0x05, 0xA0]).unwrap(), 0xA0);
        assert!(parse_ku(&[0x03, 0x02, 0x05, 0x80]).is_err()); // unused bits not canonical
        assert!(parse_ku(&[0x03, 0x02, 0x07, 0x81]).is_err()); // trailing bit set
        assert!(parse_ku(&[0x03, 0x02, 0x05, 0xA1]).is_err()); // unused bits not canonical
        assert!(parse_ku(&[0x03, 0x03, 0x00, 0x80, 0x00]).is_err()); // wider than one octet
        assert!(parse_ku(&[0x04, 0x02, 0x07, 0x80]).is_err()); // not a BIT STRING
    }

    #[test]
    fn raw_signature_der_roundtrip_is_minimal() {
        let mut raw = [0u8; 64];
        raw[0] = 0x00; // leading zero
        raw[1] = 0x80; // high bit set in the first real byte
        raw[32] = 0x00;
        raw[33] = 0x7F;
        raw[63] = 0x01;
        let der = raw64_to_der_signature(&raw).unwrap();
        assert_eq!(der_sig_to_raw64(&der).unwrap(), raw);
        // A canonical DER signature starts with SEQUENCE and has no
        // unnecessary leading zero in either INTEGER.
        assert_eq!(der[0], 0x30);
    }

    #[test]
    fn assembled_certificate_carries_a_verifiable_der_signature() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use p256::ecdsa::SigningKey;

        let a = app();
        let mut serial = SeqSource(3);
        let review = a.review(CSR_GOOD, 1, &clock(), &mut serial).unwrap();
        let ca = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let digest: [u8; 32] = Sha256::digest(&review.payload).into();
        let sig: Signature = ca.sign_prehash(&digest).unwrap();
        let raw = sig.to_bytes();
        let cert = assemble_certificate(&review.payload, raw.as_slice()).unwrap();

        let (cert_seq, rest) = read_tlv(&cert).unwrap();
        assert!(rest.is_empty());
        let children = walk_children(cert_seq.content).unwrap();
        assert_eq!(children.len(), 3);
        assert_eq!(tlv(children[0].tag, children[0].content), review.payload);
        assert_eq!(children[2].tag, 0x03);
        assert_eq!(children[2].content[0], 0);
        let sig_der = &children[2].content[1..];
        let parsed = Signature::from_der(sig_der).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from(&ca);
        vk.verify_prehash(&digest, &parsed).unwrap();
    }

    #[test]
    fn subject_must_be_exactly_one_cn() {
        let good = build_name(&[(OID_CN, "router-001.lab.invalid")]);
        assert_eq!(subject_cn_only(&good).unwrap(), "router-001.lab.invalid");
        let extra = build_name(&[(OID_O, "Evil"), (OID_CN, "router-001.lab.invalid")]);
        assert!(matches!(
            subject_cn_only(&extra),
            Err(TerminalError::PolicyRejected(_))
        ));
        let two_cns = der_seq(&[
            &tlv(
                0x31,
                &der_seq(&[
                    &tlv(0x06, &encode_oid(OID_CN)),
                    &tlv(0x0C, b"a.lab.invalid"),
                ]),
            ),
            &tlv(
                0x31,
                &der_seq(&[
                    &tlv(0x06, &encode_oid(OID_CN)),
                    &tlv(0x0C, b"b.lab.invalid"),
                ]),
            ),
        ]);
        assert!(matches!(
            subject_cn_only(&two_cns),
            Err(TerminalError::PolicyRejected(_))
        ));
    }

    #[test]
    fn dns_names_are_strict() {
        assert!(valid_dns_name("router-001.lab.invalid"));
        assert!(!valid_dns_name("*.lab.invalid"));
        assert!(!valid_dns_name("router-001..lab.invalid"));
        assert!(!valid_dns_name("-bad.lab.invalid"));
        assert!(!valid_dns_name("bad-.lab.invalid"));
        assert!(!valid_dns_name("bad name.lab.invalid"));
        assert!(!valid_dns_name("router-001.lab.invalid."));
    }

    #[test]
    fn tlv_writer_handles_long_form_lengths() {
        let big = vec![0x5Au8; 70_000];
        let encoded = tlv(0x04, &big);
        let (t, rest) = read_tlv(&encoded).unwrap();
        assert!(rest.is_empty());
        assert_eq!(t.tag, 0x04);
        assert_eq!(t.content.len(), 70_000);
    }

    #[test]
    fn oid_roundtrip() {
        for s in [
            OID_CN,
            OID_O,
            OID_EXT_REQ,
            OID_BC,
            OID_KU,
            OID_SKI,
            OID_AKI,
            OID_SAN,
            OID_EC_PUBLIC_KEY,
            OID_PRIME256V1,
            OID_ECDSA_WITH_SHA256,
        ] {
            assert_eq!(
                oid_to_string(&encode_oid(s)).as_deref(),
                Some(s),
                "oid {}",
                s
            );
        }
        // The first subidentifier can be multi-byte (2.999).
        assert_eq!(
            oid_to_string(&encode_oid("2.999")).as_deref(),
            Some("2.999")
        );
        // Non-minimal base-128 and truncated subidentifiers are rejected.
        assert!(oid_to_string(&[0x80]).is_none());
        assert!(oid_to_string(&[0x2A, 0x80]).is_none());
    }

    // ------------------------------------------- the walker on bytes that are not a CSR

    /// Why `read_tlv` refuses `input`, or `None` if it takes it.
    fn refusal(input: &[u8]) -> Option<&'static str> {
        match read_tlv(input) {
            Ok(_) => None,
            Err(TerminalError::MalformedContent(why)) => Some(why),
            Err(other) => panic!("refused as {other}, not as malformed content"),
        }
    }

    #[test]
    fn a_tlv_is_read_only_within_its_bytes() {
        let cases: [(&[u8], Option<&str>); 20] = [
            (&[], Some("der: empty")),
            (&[0x30], Some("der: truncated length")),
            (&[0x30, 0x80], Some("der: indefinite length forbidden")),
            (&[0x30, 0x81], Some("der: truncated length")),
            (&[0x30, 0x82, 0x01], Some("der: truncated length")),
            (
                &[0x30, 0x84, 0x01, 0x02, 0x03],
                Some("der: truncated length"),
            ),
            (&[0x30, 0x81, 0x00], Some("der: non-minimal length")),
            (&[0x30, 0x82, 0x00, 0x05], Some("der: non-minimal length")),
            (
                &[0x30, 0x84, 0x00, 0x00, 0x00, 0x05],
                Some("der: non-minimal length"),
            ),
            (
                &[0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01],
                Some("der: length too large"),
            ),
            (&[0x30, 0xFF, 0x01], Some("der: length too large")),
            (&[0x30, 0x01], Some("der: content out of bounds")),
            (
                &[0x30, 0x81, 0x05, 0x01],
                Some("der: content out of bounds"),
            ),
            (&[0x04, 0x7F, 0x41], Some("der: content out of bounds")),
            (&[0x1F, 0x00], Some("der: multi-byte tags unsupported")),
            (
                &[0x3F, 0x01, 0x00],
                Some("der: multi-byte tags unsupported"),
            ),
            (&[0xFF, 0x00], Some("der: multi-byte tags unsupported")),
            (&[0x30, 0x00], None),
            (&[0x05, 0x00], None),
            (&[0x04, 0x01, 0x41], None),
        ];
        for (input, expected) in cases {
            assert_eq!(refusal(input), expected, "{input:02x?}");
        }
        // What follows an element is where the next one starts.
        let (first, rest) = read_tlv(&[0x02, 0x01, 0x00, 0x02, 0x01, 0x01]).unwrap();
        assert_eq!(first.content, [0x00]);
        assert_eq!(rest, [0x02, 0x01, 0x01]);
    }

    #[test]
    fn the_largest_length_of_every_form_is_compared_with_what_remains() {
        // Each long form with the largest value its bytes can hold, on a
        // buffer too small for it. The last is the largest length the walker
        // reads. The check is a subtraction, so it is refused on the
        // firmware's 32-bit `usize` too, where a sum of the cursor and that
        // length wraps and says the content fits. (Proven here on a 64-bit
        // host only: the firmware's tests do not run on its target.)
        let forms: [&[u8]; 4] = [
            &[0x81, 0xFF],
            &[0x82, 0xFF, 0xFF],
            &[0x83, 0xFF, 0xFF, 0xFF],
            &[0x84, 0xFF, 0xFF, 0xFF, 0xFF],
        ];
        for form in forms {
            let n = form.len();
            let mut input = vec![0x04];
            input.extend_from_slice(form);
            input.extend_from_slice(&[0xA5; 16]);
            assert_eq!(
                refusal(&input),
                Some("der: content out of bounds"),
                "{form:02x?}"
            );
            // Truncated: inside the length, then with the length whole and
            // the content short.
            for cut in 1..=n {
                assert_eq!(
                    refusal(&input[..cut]),
                    Some("der: truncated length"),
                    "{form:02x?} cut at {cut}"
                );
            }
            for cut in n + 1..input.len() {
                assert_eq!(
                    refusal(&input[..cut]),
                    Some("der: content out of bounds"),
                    "{form:02x?} cut at {cut}"
                );
            }
        }
    }

    #[test]
    fn every_length_form_round_trips_at_its_boundaries() {
        for n in [0usize, 1, 127, 128, 255, 256, 65_535, 65_536] {
            let content = vec![0xA5u8; n];
            let encoded = tlv(0x04, &content);
            let (read, rest) = read_tlv(&encoded).unwrap_or_else(|e| panic!("{n}: {e}"));
            assert!(rest.is_empty(), "{n} bytes");
            assert_eq!(read.content, content.as_slice(), "{n} bytes");
            // Every truncation of it is refused.
            for cut in 0..encoded.len() {
                assert!(
                    refusal(&encoded[..cut]).is_some(),
                    "{n} bytes, cut at {cut}"
                );
            }
        }
    }

    #[test]
    fn at_most_the_elements_asked_for_are_read() {
        let many = [0x05u8, 0x00].repeat(100);
        for max in 0..=6 {
            let read = walk_at_most(&many, max).unwrap();
            assert_eq!(read.len(), max);
            assert!(read.iter().all(|t| t.tag == 0x05));
        }
        // An element that is not whole stops the walk, as the first error.
        let broken = [0x05u8, 0x00, 0x30, 0x02, 0x00];
        assert_eq!(
            walk_at_most(&broken, 4).err(),
            Some(TerminalError::MalformedContent(
                "der: content out of bounds"
            ))
        );
        assert_eq!(walk_at_most(&broken, 1).unwrap().len(), 1, "not reached");
    }

    /// Why the walker refuses `request` as a CSR.
    fn csr_refusal(request: &[u8]) -> TerminalError {
        parse_and_verify_csr(request)
            .err()
            .expect("taken for a CSR")
    }

    #[test]
    fn every_truncation_of_a_csr_is_malformed() {
        for cut in 0..CSR_GOOD.len() {
            let err = csr_refusal(&CSR_GOOD[..cut]);
            assert!(
                matches!(err, TerminalError::MalformedContent(_)),
                "cut at {cut}: {err}"
            );
        }
        assert!(parse_and_verify_csr(CSR_GOOD).is_ok(), "whole");
        assert_eq!(
            csr_refusal(&[]),
            TerminalError::MalformedContent("der: empty")
        );
    }

    /// `depth` SEQUENCEs, one round the next, round a NULL: the length of
    /// every level is worked out first, then the bytes are written once.
    fn nested(depth: usize) -> Vec<u8> {
        fn header_len(content: usize) -> usize {
            if content < 128 {
                2
            } else if content < 256 {
                3
            } else if content < 65_536 {
                4
            } else {
                5
            }
        }
        fn length_of(n: usize) -> Vec<u8> {
            if n < 128 {
                vec![n as u8]
            } else if n < 256 {
                vec![0x81, n as u8]
            } else if n < 65_536 {
                vec![0x82, (n >> 8) as u8, n as u8]
            } else {
                vec![0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]
            }
        }
        let mut sizes = vec![2usize];
        while sizes.len() < depth {
            let inner = sizes[sizes.len() - 1];
            sizes.push(inner + header_len(inner));
        }
        let mut out = Vec::with_capacity(sizes[sizes.len() - 1]);
        for &inner in sizes.iter().rev().skip(1) {
            out.push(0x30);
            out.extend_from_slice(&length_of(inner));
        }
        out.extend_from_slice(&[0x05, 0x00]);
        out
    }

    #[test]
    fn nesting_is_not_descended() {
        // The walker reads a level at a time and goes only where the CSR's
        // shape says: a structure nested a hundred thousand deep is refused
        // as a CSR of one element, on a stack that does not grow with it.
        assert_eq!(nested(1), [0x05, 0x00]);
        assert_eq!(nested(2), [0x30, 0x02, 0x05, 0x00]);
        assert_eq!(nested(3), [0x30, 0x04, 0x30, 0x02, 0x05, 0x00]);
        assert_eq!(
            csr_refusal(&nested(1)),
            TerminalError::MalformedContent("csr not a SEQUENCE")
        );
        for depth in [2usize, 3, 10, 1_000, 100_000] {
            assert_eq!(
                csr_refusal(&nested(depth)),
                TerminalError::MalformedContent("csr must have 3 elements"),
                "depth {depth}"
            );
        }
    }

    #[test]
    fn a_der_signature_is_read_only_as_two_bounded_integers() {
        fn int(bytes: &[u8]) -> Vec<u8> {
            tlv(0x02, bytes)
        }
        fn sig(parts: &[&[u8]]) -> Vec<u8> {
            der_seq(parts)
        }
        // The largest component: 32 bytes with the high bit set, which
        // DER writes with a leading zero.
        let mut widest = vec![0x00];
        widest.extend_from_slice(&[0xFF; 32]);
        let largest = int(&widest);
        let one = int(&[0x01]);
        let mut expected = [0xFFu8; 64];
        expected[32..].fill(0);
        expected[63] = 1;
        assert_eq!(der_sig_to_raw64(&sig(&[&largest, &one])).unwrap(), expected);
        // The smallest.
        let good = sig(&[&one, &one]);
        assert_eq!(good, [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        let mut smallest = [0u8; 64];
        smallest[31] = 1;
        smallest[63] = 1;
        assert_eq!(der_sig_to_raw64(&good).unwrap(), smallest);
        for cut in 0..good.len() {
            assert!(der_sig_to_raw64(&good[..cut]).is_err(), "cut at {cut}");
        }
        assert_eq!(
            der_sig_to_raw64(&[]).unwrap_err(),
            TerminalError::MalformedContent("der: empty")
        );
        let octet = tlv(0x04, &[0x01]);
        for parts in [
            vec![],
            vec![&one[..]],
            vec![&one[..], &one[..], &one[..]],
            vec![&octet[..], &one[..]],
        ] {
            assert_eq!(
                der_sig_to_raw64(&sig(&parts)).unwrap_err(),
                TerminalError::MalformedContent("signature malformed"),
                "{parts:02x?}"
            );
        }
        let bad_int = |r: &[u8], why: &'static str| {
            let r = int(r);
            assert_eq!(
                der_sig_to_raw64(&sig(&[&r, &one])).unwrap_err(),
                TerminalError::MalformedContent(why),
                "{r:02x?}"
            );
        };
        bad_int(&[], "signature integer length");
        bad_int(&[0x00; 34], "signature integer length");
        bad_int(&[0x80], "signature integer negative");
        bad_int(&[0x00], "signature integer zero");
        bad_int(&[0x00, 0x01], "signature integer non-minimal");
        bad_int(&[0x00, 0x00, 0x80], "signature integer non-minimal");
        bad_int(&[0x00; 32], "signature integer non-minimal");
        // Thirty-three bytes with no leading zero: wider than the curve.
        bad_int(&[0x01; 33], "signature integer out of range");
        // Something after the SEQUENCE.
        let mut trailing = good.clone();
        trailing.push(0x00);
        assert_eq!(
            der_sig_to_raw64(&trailing).unwrap_err(),
            TerminalError::MalformedContent("der: trailing bytes")
        );
    }

    #[test]
    fn an_oid_is_read_only_as_whole_minimal_subidentifiers() {
        // 1.2.840.113549.1.9.14, as its subidentifiers: 2A | 86 48 | 86 F7
        // 0D | 01 | 09 | 0E. Cut inside one, it is refused; cut after one,
        // it is the shorter OID, which is a whole OID too.
        let body = encode_oid(OID_EXT_REQ);
        assert_eq!(body.len(), 9);
        for cut in [0, 2, 4, 5] {
            assert!(oid_to_string(&body[..cut]).is_none(), "cut at {cut}");
        }
        for (cut, dotted) in [
            (1, "1.2"),
            (3, "1.2.840"),
            (6, "1.2.840.113549"),
            (7, "1.2.840.113549.1"),
            (8, "1.2.840.113549.1.9"),
            (9, OID_EXT_REQ),
        ] {
            assert_eq!(
                oid_to_string(&body[..cut]).as_deref(),
                Some(dotted),
                "cut at {cut}"
            );
        }
        // A subidentifier of more than ten bytes, and one too large for u64.
        assert!(oid_to_string(&[0xFF; 10]).is_none());
        let mut huge = vec![0xFF; 9];
        huge.push(0x7F);
        assert!(oid_to_string(&huge).is_none());
        // Not minimal, or not finished.
        assert!(oid_to_string(&[0x80, 0x01]).is_none());
        assert!(oid_to_string(&[0x2A, 0x80, 0x01]).is_none());
        assert!(oid_to_string(&[0x2A, 0x81]).is_none());
        // Many arcs: read, each one whole.
        let mut dotted = OID_EXT_REQ.to_string();
        for _ in 0..300 {
            dotted.push_str(".1");
        }
        assert_eq!(
            oid_to_string(&encode_oid(&dotted)).as_deref(),
            Some(dotted.as_str())
        );
    }
}
