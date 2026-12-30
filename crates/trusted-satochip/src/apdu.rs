//! Satochip Nostr APDUs.
//!
//! CLA is `0xB0` for CardEdge/Satochip commands. The secure channel wraps
//! these APDUs; this module builds the plaintext command inside the channel.

use std::vec::Vec;

use trusted_core::error::BackendError;

pub const INS_SIGN_SCHNORR_HASH: u8 = 0x7B;
pub const INS_TAPROOT_TWEAK: u8 = 0x7C;
pub const P2_BYPASS_TWEAK: u8 = 0x01;

/// `TaprootTweakPrivateKey` with P2=1 (Nostr bypass): stage the untweaked
/// key. `key_id` is a key slot or `0xFF` for the last BIP32-derived key.
pub fn bypass_tweak_apdu(key_id: u8) -> Vec<u8> {
    vec![0xB0, INS_TAPROOT_TWEAK, key_id, P2_BYPASS_TWEAK, 0x00]
}

/// `SignSchnorrHash`: sign the 32-byte hash with the staged key.
pub fn sign_schnorr_apdu(hash: &[u8; 32]) -> Vec<u8> {
    let mut apdu = vec![0xB0, INS_SIGN_SCHNORR_HASH, 0x00, 0x00, 0x20];
    apdu.extend_from_slice(hash);
    apdu
}

/// Parse the bypass response: `[pubkey_size u16][uncompressed pubkey 65]
/// [sig_size u16][authentikey signature]`. Return the x-only coordinate.
pub fn parse_bypass_response(data: &[u8]) -> Result<[u8; 32], BackendError> {
    if data.len() < 4 {
        return Err(BackendError::OperationFailed("bypass response too short"));
    }
    let pubkey_size = u16::from_be_bytes([data[0], data[1]]) as usize;
    if pubkey_size != 65 || data.len() < 2 + pubkey_size {
        return Err(BackendError::OperationFailed("bypass pubkey length"));
    }
    let pubkey = &data[2..2 + pubkey_size];
    if pubkey[0] != 0x04 {
        return Err(BackendError::OperationFailed(
            "bypass pubkey not uncompressed",
        ));
    }
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&pubkey[1..33]);
    Ok(xonly)
}

/// Parse a 64-byte BIP340 signature.
pub fn parse_schnorr_signature(data: &[u8]) -> Result<[u8; 64], BackendError> {
    if data.len() != 64 {
        return Err(BackendError::OperationFailed("schnorr signature length"));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(data);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apdu_shapes() {
        assert_eq!(bypass_tweak_apdu(0xFF), vec![0xB0, 0x7C, 0xFF, 0x01, 0x00]);
        let hash = [0xABu8; 32];
        let mut expected = std::vec![0xB0, 0x7B, 0x00, 0x00, 0x20];
        expected.extend_from_slice(&hash);
        assert_eq!(sign_schnorr_apdu(&hash), expected);
    }

    #[test]
    fn parses_bypass_pubkey_and_rejects_bad_shapes() {
        let mut resp = std::vec![0x00, 0x41, 0x04];
        resp.extend_from_slice(&[0x11; 64]);
        resp.extend_from_slice(&[0x00, 0x02, 0x30, 0x31]);
        let x = parse_bypass_response(&resp).unwrap();
        assert_eq!(x, [0x11; 32]);
        assert!(parse_bypass_response(&resp[..3]).is_err());
        let mut bad = resp.clone();
        bad[2] = 0x02;
        assert!(parse_bypass_response(&bad).is_err());
    }

    #[test]
    fn a_bypass_response_is_read_only_within_its_bytes() {
        let short = BackendError::OperationFailed("bypass response too short");
        let length = BackendError::OperationFailed("bypass pubkey length");
        let bare = BackendError::OperationFailed("bypass pubkey not uncompressed");
        let mut resp = std::vec![0x00, 0x41, 0x04];
        resp.extend_from_slice(&[0x11; 64]);
        resp.extend_from_slice(&[0x00, 0x02, 0x30, 0x31]);
        assert_eq!(parse_bypass_response(&resp), Ok([0x11; 32]));
        // The public key alone, with no signature after it: read. Fewer
        // bytes than that: refused, at every length, by what remains.
        assert_eq!(parse_bypass_response(&resp[..67]), Ok([0x11; 32]));
        for cut in 0..67 {
            let expected = if cut < 4 {
                short.clone()
            } else {
                length.clone()
            };
            assert_eq!(
                parse_bypass_response(&resp[..cut]),
                Err(expected),
                "cut at {cut}"
            );
        }
        // The size the card names: anything but 65 is refused before a
        // byte of the key is read, to the largest a u16 can hold.
        for size in [0u16, 1, 2, 32, 33, 64, 66, 0x0100, 0x7FFF, 0x8000, 0xFFFF] {
            let mut other = resp.clone();
            other[0..2].copy_from_slice(&size.to_be_bytes());
            assert_eq!(
                parse_bypass_response(&other),
                Err(length.clone()),
                "size {size}"
            );
        }
        // The point not uncompressed: every first byte but 0x04.
        for first in 0u8..=255 {
            let mut other = resp.clone();
            other[2] = first;
            let answer = parse_bypass_response(&other);
            if first == 0x04 {
                assert_eq!(answer, Ok([0x11; 32]));
            } else {
                assert_eq!(answer, Err(bare.clone()), "first byte {first:#04x}");
            }
        }
        // Anything after the key is not looked at: more, or nothing.
        let mut longer = resp.clone();
        longer.extend_from_slice(&[0xEE; 1000]);
        assert_eq!(parse_bypass_response(&longer), Ok([0x11; 32]));
        // A signature: 64 bytes, and only 64.
        let signature = [0x33u8; 64];
        assert_eq!(parse_schnorr_signature(&signature), Ok(signature));
        for len in [0usize, 1, 63, 65, 1000] {
            assert_eq!(
                parse_schnorr_signature(&[0x33u8; 1000][..len]).err(),
                Some(BackendError::OperationFailed("schnorr signature length")),
                "{len} bytes"
            );
        }
    }
}
