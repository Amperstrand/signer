//! ECDSA signature encoding helpers.
//!
//! Backends produce a fixed-width `r||s` signature (64 bytes for P-256).
//! X.509 and other standards carry the DER `SEQUENCE { r INTEGER, s INTEGER }`
//! form. The conversion is deliberately strict: a component must be
//! non-zero, positive, and at most 32 bytes.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::TerminalError;

fn der_int(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02, body.len() as u8];
    out.extend_from_slice(body);
    out
}

/// Convert a fixed-width `r||s` ECDSA signature to DER.
pub fn raw64_to_der(raw: &[u8]) -> Result<Vec<u8>, TerminalError> {
    if raw.len() != 64 {
        return Err(TerminalError::Backend("unexpected signature length"));
    }
    if raw[..32].iter().all(|&b| b == 0) || raw[32..].iter().all(|&b| b == 0) {
        return Err(TerminalError::Backend("signature component is zero"));
    }
    let int = |v: &[u8]| -> Vec<u8> {
        // DER INTEGER: minimal two's-complement, non-negative, so strip
        // leading zero bytes and add one only when the high bit is set.
        let mut i = 0;
        while i + 1 < v.len() && v[i] == 0 {
            i += 1;
        }
        let body = &v[i..];
        if body[0] & 0x80 != 0 {
            let mut out = alloc::vec![0u8];
            out.extend_from_slice(body);
            out
        } else {
            body.to_vec()
        }
    };
    let r = der_int(&int(&raw[..32]));
    let s = der_int(&int(&raw[32..]));
    let mut out = vec![0x30, (r.len() + s.len()) as u8];
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_lengths_and_zero_components() {
        assert!(raw64_to_der(&[0u8; 63]).is_err());
        assert!(raw64_to_der(&[0u8; 64]).is_err());
        let mut raw = [1u8; 64];
        raw[..32].fill(0);
        assert!(raw64_to_der(&raw).is_err());
    }

    #[test]
    fn emits_der_sequence() {
        let mut raw = [0u8; 64];
        raw[0] = 0x00;
        raw[1] = 0x80;
        raw[32] = 0x00;
        raw[33] = 0x7F;
        raw[63] = 0x01;
        let der = raw64_to_der(&raw).unwrap();
        assert_eq!(der[0], 0x30);
        // r INTEGER is positive and has a leading 0x00 because the high bit
        // of its first body byte is set.
        assert_eq!(der[2], 0x02);
        assert!(der.len() >= 8);
    }
}
