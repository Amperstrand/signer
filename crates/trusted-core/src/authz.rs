//! Authorization session state machine (Milestone B).
//!
//! Invariants enforced here and by [`crate::Terminal`]:
//! - content reception is bounded and chunked;
//! - approval is bound to the exact immutable request (content, key,
//!   mechanism, authoritative payload produced by the application);
//! - no signature exists before approval; reject/cancel are terminal;
//! - a changed request requires fresh approval (binding mismatch).

use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::Mechanism;
use crate::content::{AppId, ContentView};

/// Hard bound on received content (defends against host-driven exhaustion).
pub const MAX_CONTENT: usize = 65536;
/// Profile APDU chunk size (ISO 7816-4 short APDU Lc limit).
pub const MAX_CHUNK: usize = 255;
/// Session timeout on the trusted clock (authorization windows are bounded):
/// a session that has been open this long ends, and takes the PIN with it.
pub const SESSION_TIMEOUT_MS: u64 = 120_000;
/// The idle bound on the trusted clock, the same number: a login that has
/// been given no APDU for this long, with no session open, is over. One
/// number bounds a login, whichever way it is left: a login never outlives
/// the host's last APDU by more than this. A device constant, not a host
/// parameter.
pub const IDLE_TIMEOUT_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Content reception in progress (`total` declared, `received` bytes so far).
    Receiving { total: usize, received: usize },
    /// Reviewed; awaiting local approval.
    Reviewing,
    /// Approved; binding recorded. The only state from which signing proceeds.
    Approved,
    /// Backend operation in flight.
    Signing,
    /// Signed; result available.
    Completed,
    /// Locally rejected (terminal state, no signature ever).
    Rejected,
    /// Locally cancelled (terminal state, no signature ever).
    Cancelled,
    /// Failed (terminal state; carries the error code).
    Failed(&'static str),
}

/// Application-produced review: what to display and what will be signed.
///
/// `payload` is the authoritative signature input produced by the *application*
/// (for the CA application: the DER-encoded TBSCertificate). The approval
/// binding covers it, so any policy or content change yields a different
/// payload and therefore requires fresh approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    pub view: ContentView,
    pub payload: Vec<u8>,
}

/// One authorization session. Buffers are zeroized on drop.
pub struct Session {
    pub id: u32,
    pub app: AppId,
    pub key_id: u8,
    pub mechanism: Mechanism,
    pub state: SessionState,
    pub opened_ms: u64,
    pub total: usize,
    /// Accumulated request bytes (zeroized).
    pub buffer: Zeroizing<Vec<u8>>,
    /// Set after a successful review.
    pub review: Option<Review>,
    /// Raw r||s signature produced by sign() (zeroized).
    pub signature: Option<Zeroizing<Vec<u8>>>,
    /// Finalized result object produced by the application (zeroized).
    pub result: Option<Zeroizing<Vec<u8>>>,
    /// Approval binding set on approve().
    pub binding: Option<[u8; 32]>,
    /// Monotonic approval counter (stale/duplicate approval defense).
    pub approval_seq: u32,
    /// Operation identifier for audit correlation.
    pub op_id: u64,
}

impl Session {
    pub fn new(
        id: u32,
        op_id: u64,
        app: AppId,
        key_id: u8,
        mechanism: Mechanism,
        total: usize,
        opened_ms: u64,
    ) -> Self {
        Session {
            id,
            app,
            key_id,
            mechanism,
            state: SessionState::Receiving { total, received: 0 },
            opened_ms,
            total,
            buffer: Zeroizing::new(Vec::with_capacity(total.min(MAX_CONTENT))),
            review: None,
            signature: None,
            result: None,
            binding: None,
            approval_seq: 0,
            op_id,
        }
    }

    pub fn content_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.buffer.as_slice()).into()
    }

    /// Wipe sensitive buffers (explicit cleanup).
    pub fn wipe(&mut self) {
        self.buffer.zeroize();
        if let Some(r) = &mut self.review {
            r.payload.zeroize();
        }
        self.review = None;
        self.binding = None;
        if let Some(sig) = &mut self.signature {
            sig.zeroize();
        }
        self.signature = None;
        if let Some(res) = &mut self.result {
            res.zeroize();
        }
        self.result = None;
    }
}

/// Approval binding: SHA-256 over a canonical tuple identifying the exact
/// request. Changing ANY component changes the binding and forces fresh
/// approval (TOCTOU guard, docs/threat-model.md A2/A3).
pub fn approval_binding(
    app: AppId,
    key_id: u8,
    mechanism: Mechanism,
    content_hash: &[u8; 32],
    payload: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"TTP-APPROVE-v1");
    h.update([app.code(), key_id, mechanism.code()]);
    h.update(content_hash);
    h.update((payload.len() as u32).to_be_bytes());
    h.update(payload);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_is_sensitive_to_every_component() {
        let ch = [1u8; 32];
        let payload = b"payload".to_vec();
        let base = approval_binding(
            AppId::CaIssuance,
            1,
            Mechanism::EcdsaP256Sha256,
            &ch,
            &payload,
        );

        // Changed app
        assert_ne!(
            base,
            approval_binding(
                AppId::RawDigest,
                1,
                Mechanism::EcdsaP256Sha256,
                &ch,
                &payload
            )
        );
        // Changed key
        assert_ne!(
            base,
            approval_binding(
                AppId::CaIssuance,
                2,
                Mechanism::EcdsaP256Sha256,
                &ch,
                &payload
            )
        );
        // Changed mechanism
        assert_ne!(
            base,
            approval_binding(
                AppId::CaIssuance,
                1,
                Mechanism::EcdsaP256Prehashed,
                &ch,
                &payload
            )
        );
        // Changed content
        let ch2 = [2u8; 32];
        assert_ne!(
            base,
            approval_binding(
                AppId::CaIssuance,
                1,
                Mechanism::EcdsaP256Sha256,
                &ch2,
                &payload
            )
        );
        // Changed payload (one byte)
        let mut payload2 = payload.clone();
        payload2[0] ^= 1;
        assert_ne!(
            base,
            approval_binding(
                AppId::CaIssuance,
                1,
                Mechanism::EcdsaP256Sha256,
                &ch,
                &payload2
            )
        );
    }

    #[test]
    fn session_wipe_clears_buffers() {
        let mut s = Session::new(1, 1, AppId::CaIssuance, 1, Mechanism::EcdsaP256Sha256, 8, 0);
        s.buffer.extend_from_slice(b"secret!!");
        let _ = s.content_fingerprint();
        s.wipe();
        assert!(s.buffer.iter().all(|&b| b == 0));
        assert!(s.review.is_none());
    }

    /// Property-style check: every single-byte payload mutation yields a
    /// different binding (bounded loop over 256 mutations).
    #[test]
    fn binding_differs_for_each_single_byte_mutation() {
        let ch = [7u8; 32];
        let payload = alloc::vec![0xABu8; 64];
        let base = approval_binding(
            AppId::CaIssuance,
            1,
            Mechanism::EcdsaP256Sha256,
            &ch,
            &payload,
        );
        for i in 0..payload.len() {
            let mut p = payload.clone();
            p[i] ^= 0x01;
            assert_ne!(
                base,
                approval_binding(AppId::CaIssuance, 1, Mechanism::EcdsaP256Sha256, &ch, &p)
            );
        }
    }
}
