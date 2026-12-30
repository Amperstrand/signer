//! Trusted terminal core: application dispatcher, authorization state
//! machine, audit and clock seams. no_std + alloc.
//!
//! The Terminal is the single authority for signing. It holds the bounded
//! request buffer, drives the application (interpretation + policy), renders
//! review, binds approvals to the exact request, and only then performs the
//! backend signing operation. See docs/architecture.md §4.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod audit;
pub mod authz;
pub mod backend;
pub mod clock;
pub mod content;
pub mod error;
pub mod rng;
pub mod sig;

use alloc::boxed::Box;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::app::{Application, SerialSource};
use crate::audit::{AuditEvent, AuditSink, OpKind};
use crate::authz::{
    approval_binding, Session, SessionState, IDLE_TIMEOUT_MS, MAX_CHUNK, MAX_CONTENT,
    SESSION_TIMEOUT_MS,
};
use crate::backend::{AuthState, Mechanism, SignBackend};
use crate::clock::TrustedClock;
use crate::content::{AppId, Field};
use crate::error::{BackendError, TerminalError};
use crate::rng::GeneratorReport;

/// The trusted terminal. One active session at a time; the whole path is
/// strictly sequential by construction (mirrors the firmware's single-slot
/// `cmd_busy` gating).
pub struct Terminal {
    apps: Vec<Box<dyn Application + Send>>,
    backend: Box<dyn SignBackend + Send>,
    clock: Box<dyn TrustedClock + Send>,
    serial: Box<dyn SerialSource + Send>,
    audit: Box<dyn AuditSink + Send>,
    session: Option<Session>,
    seq: u64,
    session_ctr: u32,
    op_ctr: u64,
    /// The tag of the last audit record: the head of the chain that
    /// [`Terminal::audit`] extends.
    chain_tag: [u8; 32],
    /// When the PIN was verified, or when the host last sent an APDU since:
    /// where the idle bound counts from. `None` while no PIN is verified.
    idle_since_ms: Option<u64>,
}

impl Terminal {
    pub fn new(
        apps: Vec<Box<dyn Application + Send>>,
        backend: Box<dyn SignBackend + Send>,
        clock: Box<dyn TrustedClock + Send>,
        serial: Box<dyn SerialSource + Send>,
        audit: Box<dyn AuditSink + Send>,
    ) -> Self {
        Terminal {
            apps,
            backend,
            clock,
            serial,
            audit,
            session: None,
            seq: 0,
            session_ctr: 0,
            op_ctr: 0,
            chain_tag: audit::GENESIS_TAG,
            idle_since_ms: None,
        }
    }

    /// The tag of the last audit record the terminal wrote; zero until it
    /// has written one. It is the head of the chain in its records: a log
    /// taken from the terminal verifies, with [`audit::verify_chain`], to
    /// this.
    pub fn audit_head(&self) -> [u8; 32] {
        self.chain_tag
    }

    /// Write one audit record of the session, after the last one in the
    /// chain.
    fn audit(&mut self, op: OpKind, decision: Option<&'static str>, signing: Option<&'static str>) {
        let (app, key_id, session, op_id, content_fp) = match &self.session {
            Some(s) => (
                Some(s.app),
                Some(s.key_id),
                Some(s.id),
                Some(s.op_id),
                Some(s.content_fingerprint()),
            ),
            None => (None, None, None, None, None),
        };
        self.write(AuditEvent {
            seq: 0,
            op,
            app,
            key_id,
            session,
            op_id,
            content_fp,
            decision,
            signing,
            ts_ms: 0,
            ts_provenance: "",
            generator: None,
            prev_tag: audit::GENESIS_TAG,
        });
    }

    /// Write the record of a key's creation: the key, the generator it was
    /// made from, how many times that generator had been reset, and that
    /// every word of it differed from the one before it. Nothing of the key
    /// is in the record.
    ///
    /// A device calls it once, for each key it makes before it answers
    /// anything, so that the record is the first of its chain and every
    /// other record follows from it. The report exists only for a generator
    /// that passed its checks ([`crate::rng::Checked::report`]): a device
    /// whose generator refused has no key to write about.
    pub fn record_key_generation(&mut self, key_id: u8, generator: GeneratorReport) {
        self.write(AuditEvent {
            seq: 0,
            op: OpKind::KeyGen,
            app: None,
            key_id: Some(key_id),
            session: None,
            op_id: None,
            content_fp: None,
            decision: Some("made"),
            signing: None,
            ts_ms: 0,
            ts_provenance: "",
            generator: Some(generator),
            prev_tag: audit::GENESIS_TAG,
        });
    }

    /// Write one audit record, after the last one in the chain: it says the
    /// tag of the one before it, and the head becomes the tag of this one,
    /// taken over the exact line the sink is given. The sequence number and
    /// the clock are the terminal's.
    fn write(&mut self, mut ev: AuditEvent) {
        self.seq += 1;
        ev.seq = self.seq;
        ev.ts_ms = self.clock.now_ms();
        ev.ts_provenance = self.clock.source();
        ev.prev_tag = self.chain_tag;
        self.chain_tag = audit::chain_tag(&self.chain_tag, &ev.to_json_line());
        self.audit.record(&ev);
    }

    /// Currently active session id, if any.
    pub fn active_session(&self) -> Option<u32> {
        self.session.as_ref().map(|s| s.id)
    }

    pub fn session_state(&self) -> Option<SessionState> {
        self.session.as_ref().map(|s| s.state)
    }

    /// The review view of the active session (for the trusted display).
    pub fn review_view(&self) -> Option<&crate::authz::Review> {
        self.session.as_ref().and_then(|s| s.review.as_ref())
    }

    /// Begin a new signing request. Replaces (explicitly cancels) any active
    /// session; the cancellation is audited.
    pub fn begin(
        &mut self,
        app_code: u8,
        key_id: u8,
        mech_code: u8,
        total: usize,
    ) -> Result<u32, TerminalError> {
        if let Some(mut old) = self.session.take() {
            old.wipe();
            self.audit(OpKind::Cancel, Some("superseded-by-new-session"), None);
        }
        let app_id = AppId::from_code(app_code);
        let app = self
            .apps
            .iter()
            .find(|a| a.app_id() == app_id)
            .ok_or(TerminalError::Unsupported("unknown application id"))?;
        let mechanism = Mechanism::from_code(mech_code)
            .ok_or(TerminalError::Unsupported("unknown mechanism"))?;
        if mechanism != app.required_mechanism() {
            return Err(TerminalError::Unsupported(
                "mechanism not authorized for this application",
            ));
        }
        if total > MAX_CONTENT {
            self.audit(OpKind::Begin, Some("reject:too-large"), None);
            return Err(TerminalError::TooLarge {
                total,
                max: MAX_CONTENT,
            });
        }
        // The key must exist and be capable; discovery happens now so the
        // review screen can display the key fingerprint.
        let desc = self
            .backend
            .discover()
            .map_err(|_| TerminalError::Backend("discovery failed"))?
            .into_iter()
            .find(|d| d.key_id == key_id)
            .ok_or(TerminalError::Backend("unknown key"))?;
        if desc.capabilities & crate::backend::capability::SIGN == 0 {
            return Err(TerminalError::Backend("key not capable of signing"));
        }

        self.op_ctr += 1;
        self.session_ctr += 1;
        let session = Session::new(
            self.session_ctr,
            self.op_ctr,
            app_id,
            key_id,
            mechanism,
            total,
            self.clock.now_ms(),
        );
        let id = session.id;
        self.session = Some(session);
        self.audit(OpKind::Begin, Some("accepted"), None);
        Ok(id)
    }

    /// Receive one bounded chunk of content.
    pub fn chunk(&mut self, data: &[u8]) -> Result<(), TerminalError> {
        let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
        match s.state {
            SessionState::Receiving { received, .. } => {
                if data.len() > MAX_CHUNK {
                    return Err(TerminalError::TooLarge {
                        total: data.len(),
                        max: MAX_CHUNK,
                    });
                }
                if received + data.len() > s.total {
                    return Err(TerminalError::TooLarge {
                        total: s.total,
                        max: s.total,
                    });
                }
                s.buffer.extend_from_slice(data);
                s.state = SessionState::Receiving {
                    total: s.total,
                    received: received + data.len(),
                };
                Ok(())
            }
            _ => Err(TerminalError::ChunkOutsideReceiving),
        }
    }

    /// Interpret the complete content and produce the review.
    pub fn review(&mut self) -> Result<(), TerminalError> {
        // Explicit timeout gate on the trusted clock.
        self.check_timeout()?;
        let (content, app_id, key_id) = {
            let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
            match s.state {
                SessionState::Receiving { total, received } => {
                    if received != total {
                        return Err(TerminalError::BadState("content incomplete"));
                    }
                }
                _ => return Err(TerminalError::BadState("not receiving")),
            }
            (s.buffer.clone(), s.app, s.key_id)
        };
        let app = self
            .apps
            .iter()
            .find(|a| a.app_id() == app_id)
            .ok_or(TerminalError::Internal("app vanished"))?;
        let result = app.review(&content, key_id, self.clock.as_ref(), self.serial.as_mut());
        drop(content);
        match result {
            Ok(mut rev) => {
                // Prepend the key field (display): backend is the authority
                // for key identity; the application cannot fake it. If the
                // backend cannot produce the public key, fail closed rather
                // than showing "unknown" and letting the user approve.
                let key_field = match self.backend.public_key(key_id) {
                    Ok(pk) => Field::new(
                        "Signing key",
                        // Printable ASCII only: that is what the device's
                        // display can draw, and anything else is shown as `?`.
                        &alloc::format!(
                            "id {key_id}, sha256 {} (8 of 32 bytes)",
                            crate::app::hex_lower(&pk.fingerprint_sha256[..8])
                        ),
                    ),
                    Err(_) => {
                        if let Some(s) = self.session.as_mut() {
                            s.state = SessionState::Failed("public-key-unavailable");
                        }
                        self.audit(OpKind::Fail, Some("public-key-unavailable"), Some("failed"));
                        return Err(TerminalError::Backend("public key unavailable"));
                    }
                };
                rev.view.fields.insert(0, key_field);
                let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
                s.state = SessionState::Reviewing;
                s.review = Some(rev);
                self.audit(OpKind::Review, Some("policy-allow"), None);
                Ok(())
            }
            Err(e) => {
                let decision = match e {
                    TerminalError::MalformedContent(_) => "reject:malformed",
                    TerminalError::Unsupported(_) => "reject:unsupported",
                    TerminalError::PolicyRejected(_) => "reject:policy",
                    TerminalError::TooLarge { .. } => "reject:too-large",
                    TerminalError::Generator(_) => "reject:generator",
                    _ => "reject:interpretation",
                };
                if let Some(s) = self.session.as_mut() {
                    s.state = SessionState::Failed(e.code());
                }
                self.audit(OpKind::Fail, Some(decision), None);
                Err(e)
            }
        }
    }

    /// PIN gate (delegates to the backend; never records the PIN).
    ///
    /// PIN verification is a device-level operation, not a session
    /// operation: the host may verify before it begins a session. When a
    /// session exists its key id is used; otherwise the first discoverable
    /// key identifies the PIN domain. Backends in this prototype treat the
    /// PIN as device-wide, so the key id only selects which key's auth
    /// state is checked.
    pub fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TerminalError> {
        let key_id = match self.session.as_ref() {
            Some(s) => s.key_id,
            None => self
                .backend
                .discover()
                .map_err(|_| TerminalError::Backend("discovery failed"))?
                .first()
                .map(|k| k.key_id)
                .ok_or(TerminalError::Backend("no keys"))?,
        };
        let r = self.backend.verify_pin(key_id, pin);
        match &r {
            Ok(()) => {
                self.idle_since_ms = Some(self.clock.now_ms());
                self.audit(OpKind::Auth, Some("pin-ok"), None)
            }
            Err(BackendError::PinWrong { .. }) => self.audit(OpKind::Auth, Some("pin-wrong"), None),
            Err(BackendError::PinLocked) => self.audit(OpKind::Auth, Some("pin-locked"), None),
            Err(_) => self.audit(OpKind::Auth, Some("auth-error"), None),
        }
        r.map_err(|e| match e {
            BackendError::PinWrong { tries_left } => TerminalError::PinWrong { tries_left },
            BackendError::PinLocked => TerminalError::PinLocked,
            _ => TerminalError::PinRequired,
        })
    }

    /// Local approval. Binds the approval to the exact request (content, key,
    /// mechanism, authoritative payload). Requires PIN-verified auth.
    pub fn approve(&mut self) -> Result<(), TerminalError> {
        self.check_timeout()?;
        let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
        if s.state != SessionState::Reviewing {
            return Err(TerminalError::BadState("not in review"));
        }
        let auth = self
            .backend
            .auth_state(s.key_id)
            .map_err(|_| TerminalError::Backend("auth state unavailable"))?;
        if auth != AuthState::Verified {
            return Err(if auth == AuthState::Locked {
                TerminalError::PinLocked
            } else {
                TerminalError::PinRequired
            });
        }
        let review = s
            .review
            .as_ref()
            .ok_or(TerminalError::Internal("review missing"))?;
        let binding = approval_binding(
            s.app,
            s.key_id,
            s.mechanism,
            &s.content_fingerprint(),
            &review.payload,
        );
        s.binding = Some(binding);
        s.approval_seq += 1;
        s.state = SessionState::Approved;
        self.audit(OpKind::Approve, Some("approved"), None);
        Ok(())
    }

    /// Local rejection (terminal state; no signature ever).
    pub fn reject(&mut self, reason: &'static str) -> Result<(), TerminalError> {
        let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
        match s.state {
            SessionState::Receiving { .. } | SessionState::Reviewing | SessionState::Approved => {
                s.state = SessionState::Rejected;
                self.audit(OpKind::Reject, Some(reason), None);
                Ok(())
            }
            _ => Err(TerminalError::BadState("not rejectable")),
        }
    }

    /// Explicit cancellation (terminal state; no signature ever).
    pub fn cancel(&mut self) -> Result<(), TerminalError> {
        let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
        match s.state {
            SessionState::Receiving { .. } | SessionState::Reviewing | SessionState::Approved => {
                s.state = SessionState::Cancelled;
                self.audit(OpKind::Cancel, Some("user-cancel"), None);
                Ok(())
            }
            _ => Err(TerminalError::BadState("not cancellable")),
        }
    }

    /// Perform the signing operation. Only reachable from `Approved`; the
    /// approval binding is recomputed and must match exactly.
    ///
    /// Returns the authoritative digest alongside the raw r||s signature.
    /// Use [`Terminal::sign_and_result`] / [`Terminal::result`] for the
    /// application-finalized result object (e.g. the full certificate).
    pub fn sign(&mut self) -> Result<([u8; 32], Vec<u8>), TerminalError> {
        self.check_timeout()?;
        // Recompute the binding — the request must be exactly what was
        // approved (TOCTOU guard).
        let (app_id, key_id, mechanism, binding, content_hash, payload) = {
            let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
            if s.state != SessionState::Approved {
                return Err(TerminalError::NotApproved);
            }
            let stored = s
                .binding
                .ok_or(TerminalError::Internal("binding missing"))?;
            let review = s
                .review
                .as_ref()
                .ok_or(TerminalError::Internal("review missing"))?;
            s.state = SessionState::Signing;
            (
                s.app,
                s.key_id,
                s.mechanism,
                stored,
                s.content_fingerprint(),
                review.payload.clone(),
            )
        };
        let recomputed = approval_binding(app_id, key_id, mechanism, &content_hash, &payload);
        if recomputed != binding {
            if let Some(s) = self.session.as_mut() {
                s.state = SessionState::Failed("approval-mismatch");
            }
            self.audit(OpKind::Fail, Some("reject:approval-mismatch"), None);
            return Err(TerminalError::ApprovalMismatch);
        }
        // Authoritative digest. The content-aware mechanism hashes the
        // terminal-built payload; the prehashed mechanism requires the
        // application to have supplied exactly 32 bytes (a digest), and
        // signs that digest directly. In neither case can the host choose
        // the signed bytes.
        let digest: [u8; 32] = match mechanism {
            Mechanism::EcdsaP256Sha256 => Sha256::digest(&payload).into(),
            Mechanism::EcdsaP256Prehashed | Mechanism::SchnorrSecp256k1Sha256 => {
                let mut d = [0u8; 32];
                if payload.len() != 32 {
                    if let Some(s) = self.session.as_mut() {
                        s.state = SessionState::Failed("prehashed-payload-length");
                    }
                    self.audit(
                        OpKind::Fail,
                        Some("prehashed-payload-length"),
                        Some("failed"),
                    );
                    return Err(TerminalError::Internal(
                        "prehashed payload must be 32 bytes",
                    ));
                }
                d.copy_from_slice(&payload);
                d
            }
        };
        let sig = match mechanism {
            Mechanism::EcdsaP256Sha256 | Mechanism::EcdsaP256Prehashed => {
                self.backend.sign(key_id, &digest)
            }
            Mechanism::SchnorrSecp256k1Sha256 => self.backend.sign_schnorr(key_id, &digest),
        }
        .map_err(|e| {
            if let Some(s) = self.session.as_mut() {
                s.state = SessionState::Failed("backend-error");
            }
            self.audit(OpKind::Fail, Some("backend-failure"), Some("failed"));
            TerminalError::Backend(e.as_static())
        })?;
        // Defense in depth: the terminal verifies its own signature before
        // completing the operation.
        let ok = match match mechanism {
            Mechanism::EcdsaP256Sha256 | Mechanism::EcdsaP256Prehashed => {
                self.backend.verify(key_id, &digest, &sig)
            }
            Mechanism::SchnorrSecp256k1Sha256 => self.backend.verify_schnorr(key_id, &digest, &sig),
        } {
            Ok(ok) => ok,
            Err(_) => {
                if let Some(s) = self.session.as_mut() {
                    s.state = SessionState::Failed("self-verify-error");
                }
                self.audit(OpKind::Fail, Some("self-verify-error"), Some("failed"));
                return Err(TerminalError::Backend("self-verify-error"));
            }
        };
        if !ok {
            if let Some(s) = self.session.as_mut() {
                s.state = SessionState::Failed("self-verify-failed");
            }
            self.audit(OpKind::Fail, Some("self-verify-failed"), Some("failed"));
            return Err(TerminalError::Backend("self-verify-failed"));
        }
        if let Some(s) = self.session.as_mut() {
            s.signature = Some(Zeroizing::new(sig.clone()));
            s.state = SessionState::Completed;
        }
        self.audit(OpKind::Sign, Some("approved"), Some("ok"));
        Ok((digest, sig))
    }

    /// Retrieve the final result object, finalizing with the stored
    /// signature if needed (idempotent once completed).
    pub fn result(&mut self) -> Result<Vec<u8>, TerminalError> {
        let s = self.session.as_mut().ok_or(TerminalError::NoSession)?;
        if s.state != SessionState::Completed {
            return Err(TerminalError::BadState("no completed signing operation"));
        }
        if let Some(r) = &s.result {
            return Ok(r.as_slice().to_vec());
        }
        let sig = s
            .signature
            .as_ref()
            .ok_or(TerminalError::Internal("signature missing"))?
            .clone();
        let review = s
            .review
            .as_ref()
            .ok_or(TerminalError::Internal("review missing"))?
            .clone();
        let app = self
            .apps
            .iter()
            .find(|a| a.app_id() == s.app)
            .ok_or(TerminalError::Internal("app vanished"))?;
        let out = match app.finalize(&review, &sig) {
            Ok(out) => out,
            Err(e) => {
                if let Some(s) = self.session.as_mut() {
                    s.state = SessionState::Failed("finalize-error");
                }
                self.audit(OpKind::Fail, Some("finalize-error"), Some("failed"));
                return Err(e);
            }
        };
        let s = self
            .session
            .as_mut()
            .ok_or(TerminalError::Internal("session vanished"))?;
        s.result = Some(Zeroizing::new(out.clone()));
        Ok(out)
    }

    /// Convenience: sign then finalize the result object in one call.
    pub fn sign_and_result(&mut self) -> Result<Vec<u8>, TerminalError> {
        self.sign()?;
        let out = self.result()?;
        self.audit(OpKind::Complete, Some("signed"), Some("ok"));
        Ok(out)
    }

    /// Timeout check on the trusted clock. Expired sessions fail and clean up.
    pub fn check_timeout(&mut self) -> Result<(), TerminalError> {
        let now = self.clock.now_ms();
        let expired = self
            .session
            .as_ref()
            .map(|s| now.saturating_sub(s.opened_ms) > SESSION_TIMEOUT_MS)
            .unwrap_or(false);
        if expired {
            if let Some(s) = self.session.as_mut() {
                s.wipe();
            }
            self.backend.deauthenticate();
            self.idle_since_ms = None;
            self.audit(OpKind::Expire, Some("timeout"), None);
            self.session = None;
            return Err(TerminalError::Timeout);
        }
        Ok(())
    }

    /// Explicit session cleanup: wipes buffers and drops the session.
    pub fn cleanup(&mut self) {
        if let Some(mut s) = self.session.take() {
            s.wipe();
            self.audit(OpKind::Cleanup, Some("session-closed"), None);
        }
        // A completed (or abandoned) session never leaves the PIN usable
        // for the next request. The host must verify again.
        self.backend.deauthenticate();
        self.idle_since_ms = None;
    }

    /// The host ends its own login. The same as [`Self::cleanup`], and it is
    /// recorded, so that a log shows when the PIN stopped being valid. It
    /// cannot approve or sign anything: it only makes the terminal more
    /// closed.
    pub fn deauthenticate(&mut self) {
        self.cleanup();
        self.audit(OpKind::Auth, Some("deauthenticated"), None);
    }

    /// The idle bound on the trusted clock. A login (the PIN verified, no
    /// session open) that has heard nothing from the host for longer than
    /// [`IDLE_TIMEOUT_MS`] is over: the PIN is gone, one record says why,
    /// and the next request is answered as one without a verified PIN is.
    /// Returns whether a login was ended.
    ///
    /// A session that is open is not idle, whatever the host does: it is
    /// [`Self::check_timeout`]'s, and ends there without a signature. So
    /// nothing in flight is touched here, and nothing can be approved or
    /// signed by it.
    pub fn check_idle(&mut self) -> bool {
        let Some(since) = self.idle_since_ms else {
            return false;
        };
        if self.session.is_some() {
            return false;
        }
        if self.clock.now_ms().saturating_sub(since) <= IDLE_TIMEOUT_MS {
            return false;
        }
        self.backend.deauthenticate();
        self.idle_since_ms = None;
        self.audit(OpKind::Expire, Some("idle"), None);
        true
    }

    /// The host sent the card an APDU: for a login that is still verified,
    /// the idle bound counts again from now. The card's dispatcher calls it
    /// for every APDU it is given, well formed or not.
    pub fn host_activity(&mut self) {
        if self.idle_since_ms.is_some() {
            self.idle_since_ms = Some(self.clock.now_ms());
        }
    }

    /// SHA-256 of the authoritative payload of the active session (used by
    /// the UI footer and tests; not an API to inject content).
    pub fn payload_digest(&self) -> Option<[u8; 32]> {
        self.session
            .as_ref()
            .and_then(|s| s.review.as_ref())
            .map(|r| Sha256::digest(&r.payload).into())
    }

    /// Access the backend for read-only operations (e.g. key listing for UI).
    pub fn backend(&self) -> &dyn SignBackend {
        self.backend.as_ref()
    }

    /// Access the backend mutably (PIN verification lives there).
    pub fn backend_mut(&mut self) -> &mut dyn SignBackend {
        self.backend.as_mut()
    }
}

impl BackendError {
    fn as_static(&self) -> &'static str {
        match self {
            BackendError::UnknownKey(_) => "unknown key",
            BackendError::UnsupportedAlgorithm => "unsupported algorithm",
            BackendError::NotCapable(_) => "not capable",
            BackendError::AuthRequired => "auth required",
            BackendError::PinWrong { .. } => "pin wrong",
            BackendError::PinLocked => "pin locked",
            BackendError::OperationFailed(_) => "operation failed",
            BackendError::Cancelled => "cancelled",
        }
    }
}
