//! The card side of the profile: its state, its APDU dispatcher and its
//! local actions.
//!
//! The simulator and the firmware both put a [`Card`] behind their
//! transport. A host reaches it only through [`apdu`], which is the contract
//! in `docs/apdu.md`, and nothing on that path can approve. Approval,
//! rejection and cancellation are local actions ([`Card::approve`] and its
//! siblings): the simulator's console calls them, and the device's touch
//! panel does. The same code answers in both, so what the stories and the
//! tests prove about the card is true of the firmware's card too.
//!
//! Automatic approval exists only in a build with the `test-auto-approve`
//! feature, which the simulator turns on for unattended tests. A firmware
//! build must never enable it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use trusted_core::app::{Application, DigestApplication, SerialSource};
use trusted_core::audit::AuditSink;
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_core::content::AppId;
use trusted_core::error::TerminalError;
use trusted_core::Terminal;
use trusted_ui::Screen;

pub const PROFILE_AID: [u8; 5] = [0xF0, 0x54, 0x54, 0x50, 0x01];

/// The applications the device offers: certificate issuance, digest
/// signing and firmware-release manifests, and Nostr events when it holds a
/// Nostr key (its policy and the public key the events must name).
#[allow(clippy::too_many_arguments)]
pub fn standard_terminal(
    backend: Box<dyn SignBackend + Send>,
    identity: trusted_ca::CaIdentity,
    nostr: Option<(trusted_nostr::NostrPolicy, [u8; 32])>,
    clock: Box<dyn TrustedClock + Send>,
    serial: Box<dyn SerialSource + Send>,
    audit: Box<dyn AuditSink + Send>,
) -> Terminal {
    let ca = trusted_ca::CaApplication {
        identity,
        policy: trusted_ca::IssuancePolicy::default(),
    };
    let firmware = trusted_firmware::FirmwareManifestApplication::new(
        trusted_firmware::FirmwarePolicy::default(),
    );
    let mut apps: Vec<Box<dyn Application + Send>> = vec![
        Box::new(ca),
        Box::new(DigestApplication),
        Box::new(firmware),
    ];
    // Without a Nostr key there is no Nostr application to ask: a request
    // for one is unsupported, not rejected for a reason a user must read.
    if let Some((policy, public_key)) = nostr {
        apps.push(Box::new(trusted_nostr::NostrApplication::new(
            policy, public_key,
        )));
    }
    Terminal::new(apps, backend, clock, serial, audit)
}

/// One card: the terminal, what its display shows, and what the host has
/// been told so far.
pub struct Card {
    pub terminal: Terminal,
    pub ui: Screen,
    pub card_selected: bool,
    pub pin_verified: bool,
    /// Finalized result of the last completed session. It is only readable
    /// while that exact session is still active and completed.
    pub result: Vec<u8>,
    result_session: Option<u32>,
    /// What the idle screen calls the CA.
    ca_display: String,
    /// Approve every request when it is reviewed (`test-auto-approve`).
    #[cfg(feature = "test-auto-approve")]
    auto_approve: bool,
    /// Last terminal error the APDU surface saw (diagnostics only).
    last_error: Option<TerminalError>,
}

impl Card {
    /// Wrap a terminal, starting idle. Fails if the backend's keys cannot be
    /// listed.
    pub fn new(terminal: Terminal, ca_display: &str) -> Result<Self, String> {
        let ui = Screen::Idle {
            ca: ca_display.into(),
            keys: key_lines(&terminal)?,
        };
        Ok(Self {
            terminal,
            ui,
            card_selected: false,
            pin_verified: false,
            result: Vec::new(),
            result_session: None,
            ca_display: ca_display.into(),
            #[cfg(feature = "test-auto-approve")]
            auto_approve: false,
            last_error: None,
        })
    }

    /// Approve every request when it is reviewed. Only exists in a build
    /// with the `test-auto-approve` feature.
    #[cfg(feature = "test-auto-approve")]
    pub fn set_auto_approve(&mut self, auto_approve: bool) {
        self.auto_approve = auto_approve;
    }

    /// Last terminal error the APDU surface saw.
    pub fn last_error(&self) -> Option<&TerminalError> {
        self.last_error.as_ref()
    }

    /// End the result: nothing of it is left, neither its bytes nor the
    /// room they took. (`Vec::clear` would keep the allocation, and with
    /// it the bytes, for as long as the card lives; a commit replaces the
    /// buffer anyway, so the room was never reused.)
    fn clear_result(&mut self) {
        self.result = Vec::new();
        self.result_session = None;
    }

    fn result_available(&self) -> bool {
        self.result_session.is_some()
            && self.result_session == self.terminal.active_session()
            && matches!(
                self.terminal.session_state(),
                Some(trusted_core::authz::SessionState::Completed)
            )
    }

    fn idle(&mut self) {
        match key_lines(&self.terminal) {
            Ok(keys) => {
                self.ui = Screen::Idle {
                    ca: self.ca_display.clone(),
                    keys,
                }
            }
            Err(_) => {
                self.ui = Screen::Idle {
                    ca: self.ca_display.clone(),
                    keys: Vec::new(),
                }
            }
        }
    }

    // ------------------------------------------------------ local actions

    /// Local approval. The only way a request is ever approved.
    pub fn approve(&mut self) -> Result<(), TerminalError> {
        self.terminal.approve()?;
        self.ui = Screen::Approved {
            title: "Request approved".into(),
        };
        Ok(())
    }

    /// Local rejection: terminal, and no signature is ever produced.
    pub fn reject(&mut self) -> Result<(), TerminalError> {
        self.terminal.reject("local-reject")?;
        self.clear_result();
        self.ui = Screen::Rejected {
            reason: "rejected locally".into(),
        };
        Ok(())
    }

    /// Local cancellation: terminal, and no signature is ever produced.
    pub fn cancel(&mut self) -> Result<(), TerminalError> {
        self.terminal.cancel()?;
        self.clear_result();
        self.ui = Screen::Cancelled;
        Ok(())
    }

    /// End a session that has been open too long, as the terminal's clock
    /// counts it. Returns whether one was ended; the PIN has to be verified
    /// again, and the display says what happened.
    pub fn check_timeout(&mut self) -> bool {
        if self.terminal.check_timeout().is_ok() {
            return false;
        }
        self.clear_result();
        self.pin_verified = false;
        self.ui = Screen::Failed {
            code: "timeout".into(),
            detail: "session timed out".into(),
        };
        true
    }

    /// End a login that has heard nothing from the host for longer than
    /// the idle bound, as the terminal's clock counts it. Returns whether
    /// one was ended; the PIN has to be verified again, and the display
    /// says what happened. It touches no session: one that is open is
    /// [`Self::check_timeout`]'s.
    pub fn check_idle(&mut self) -> bool {
        if !self.terminal.check_idle() {
            return false;
        }
        self.clear_result();
        self.pin_verified = false;
        self.ui = Screen::Failed {
            code: "idle-timeout".into(),
            detail: alloc::format!(
                "no APDU for over {} s; verify the PIN again",
                trusted_core::authz::IDLE_TIMEOUT_MS / 1000
            ),
        };
        true
    }

    /// Turn the display to the next page of the review. `pages` is how many
    /// the layout made of it.
    pub fn next_page(&mut self, pages: usize) {
        self.ui.next_page(pages);
    }

    /// Show the previous page of the review on the display, if there is one.
    pub fn prev_page(&mut self) {
        self.ui.prev_page();
    }

    /// End the session, forget the result and the PIN, and show the idle
    /// screen. What the device does when it is reset or the user walks away;
    /// unlike `TT_DEAUTH` it is not a host instruction.
    pub fn reset(&mut self) {
        self.terminal.cleanup();
        self.clear_result();
        self.card_selected = false;
        self.pin_verified = false;
        self.idle();
    }
}

fn key_lines(terminal: &Terminal) -> Result<Vec<String>, String> {
    Ok(terminal
        .backend()
        .discover()
        .map_err(|e| alloc::format!("{e:?}"))?
        .iter()
        .map(|d| {
            alloc::format!(
                "id {}: {} ({})",
                d.key_id,
                d.label,
                if d.origin == trusted_core::backend::KeyOrigin::Generated {
                    "generated"
                } else {
                    "software"
                }
            )
        })
        .collect())
}

// ------------------------------------------------------------ APDU layer
/// Process one profile APDU; returns response bytes (data + SW) and changes
/// the card exactly as the firmware does.
///
/// The clock comes first: a session that has been open too long has ended,
/// and so has a login that has heard nothing for longer than the idle
/// bound, before the card answers, as each has on the firmware, whose every
/// tick ends them. So the simulator's card and the firmware's agree on what
/// an APDU finds, without a tick of their own. Then the host is heard: for
/// a login still verified the idle bound counts again from now, whatever
/// the APDU is, well formed or not.
pub fn apdu(card: &mut Card, apdu: &[u8]) -> Result<Vec<u8>, u16> {
    card.check_timeout();
    card.check_idle();
    card.terminal.host_activity();
    if apdu.len() < 4 {
        return Err(0x6E00);
    }
    let cla = apdu[0];
    let ins = apdu[1];
    let p1 = apdu[2];
    let p2 = apdu[3];
    // ISO 7816-4 short APDU: [CLA INS P1 P2 [Lc data [Le]]]. Accept the
    // case-1 (4 byte) form and at most one trailing Le byte. A short or
    // over-long Lc is a malformed APDU, never silently truncated.
    let (data, le) = if apdu.len() == 4 {
        (&apdu[4..4], 0usize)
    } else {
        let lc = apdu[4] as usize;
        if apdu.len() < 5 + lc || apdu.len() > 5 + lc + 1 {
            return Err(0x6700);
        }
        let le = if apdu.len() == 5 + lc + 1 {
            apdu[5 + lc] as usize
        } else {
            0
        };
        (&apdu[5..5 + lc], le)
    };
    if (ins == 0xA4 && cla != 0x00) || (ins != 0xA4 && cla != 0x80) {
        return Err(0x6E00);
    }

    match ins {
        // SELECT AID
        0xA4 => {
            if data == PROFILE_AID {
                card.card_selected = true;
                Ok(vec![0x90, 0x00])
            } else {
                Err(0x6A82)
            }
        }
        // VERIFY (PIN)
        0x20 => {
            if !card.card_selected {
                return Err(0x6A86);
            }
            let pin = data
                .iter()
                .take_while(|&&b| b != 0xFF && b != 0x00)
                .cloned()
                .collect::<Vec<_>>();
            match card.terminal.verify_pin(&pin) {
                Ok(()) => {
                    card.pin_verified = true;
                    Ok(vec![0x90, 0x00])
                }
                Err(e) => {
                    card.last_error = Some(e.clone());
                    Err(match e {
                        TerminalError::PinWrong { tries_left } => 0x63C0 | tries_left as u16,
                        TerminalError::PinLocked => 0x6983,
                        _ => 0x6982,
                    })
                }
            }
        }
        // TT_BEGIN: P1 = application id, P2 = mechanism (0 defaults to the
        // application's content-aware mechanism). Returns the session id.
        0x50 => {
            if !card.card_selected || !card.pin_verified {
                return Err(0x6982);
            }
            if data.len() != 4 {
                return Err(0x6A80);
            }
            let total = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
            let mechanism = if p2 == 0 { 0x01 } else { p2 };
            // Key selection is device policy, not a host parameter: the
            // Nostr application uses key 2; the other applications use key 1.
            let key_id = if p1 == AppId::NostrEvent.code() { 2 } else { 1 };
            match card.terminal.begin(p1, key_id, mechanism, total) {
                Ok(session_id) => {
                    card.clear_result();
                    Ok(session_id
                        .to_be_bytes()
                        .into_iter()
                        .chain([0x90, 0x00])
                        .collect())
                }
                Err(e) => {
                    card.last_error = Some(e.clone());
                    Err(begin_err(&e))
                }
            }
        }
        // TT_CHUNK
        0x51 => {
            card.terminal.chunk(data).map_err(|e| -> u16 {
                card.last_error = Some(e.clone());
                chunk_err(&e)
            })?;
            Ok(vec![0x90, 0x00])
        }
        // TT_REVIEW
        0x52 => {
            // A review is interpreted once. Later pages are served from the
            // stored review view; calling review() again would be a state
            // error (Reviewing -> Reviewing) and must not lose the view.
            let mut fresh = false;
            if card.terminal.session_state() != Some(trusted_core::authz::SessionState::Reviewing) {
                fresh = true;
                card.terminal.review().map_err(|e| -> u16 {
                    card.last_error = Some(e.clone());
                    card.ui = Screen::Failed {
                        code: e.code().into(),
                        detail: e.detail().into(),
                    };
                    review_err(&e)
                })?;
            }
            let review = card.terminal.review_view().ok_or(0x6A80_u16)?.clone();
            let fp = card.terminal.payload_digest().unwrap_or([0; 32]);
            // A new review opens on the first page of the display. Which
            // page the host reads below moves nothing: what the user is
            // looking at is the user's to turn.
            if fresh {
                card.ui = Screen::review(
                    review.view.title.clone(),
                    review.view.coverage.label(),
                    review.view.fields.clone(),
                    hex(&fp[..8]),
                );
            }
            // Test-only, for unattended tests of the simulator: no one is at
            // the display to approve. Never enabled in a firmware build.
            #[cfg(feature = "test-auto-approve")]
            if card.auto_approve {
                let _ = card.terminal.approve();
            }
            let page = p1 as usize;
            let fields = &review.view.fields;
            let per = trusted_ui::FIELDS_PER_PAGE;
            let pages = fields.len().div_ceil(per).max(1);
            if page >= pages {
                return Err(0x6A86);
            }
            let mut out = vec![pages as u8];
            out.extend_from_slice(&fp);
            for f in fields.iter().skip(page * per).take(per) {
                out.push(f.name.len() as u8);
                out.extend_from_slice(f.name.as_bytes());
                let mut vlen = f.value.len().min(200);
                while vlen > 0 && !f.value.is_char_boundary(vlen) {
                    vlen -= 1;
                }
                let mut value = String::from(&f.value[..vlen]);
                if vlen < f.value.len() {
                    value.push('…');
                }
                out.push(value.len() as u8);
                out.extend_from_slice(value.as_bytes());
            }
            Ok(out.into_iter().chain([0x90, 0x00]).collect())
        }
        // TT_COMMIT (sign + finalize). Fails without local approval (6985).
        0x57 => {
            match card.terminal.session_state() {
                Some(trusted_core::authz::SessionState::Approved) => {}
                Some(trusted_core::authz::SessionState::Rejected) => return Err(0x6985),
                Some(trusted_core::authz::SessionState::Cancelled) => return Err(0x6985),
                _ => return Err(0x6982), // not approved
            }
            match card.terminal.sign_and_result() {
                Ok(out) => {
                    card.result = out;
                    card.result_session = card.terminal.active_session();
                    card.ui = Screen::Completed {
                        summary: alloc::format!(
                            "{} signed, {} bytes",
                            "request",
                            card.result.len()
                        ),
                    };
                    Ok(vec![0x90, 0x00])
                }
                Err(e) => {
                    card.last_error = Some(e.clone());
                    card.clear_result();
                    card.ui = Screen::Failed {
                        code: e.code().into(),
                        detail: e.detail().into(),
                    };
                    Err(0x6A80)
                }
            }
        }
        // TT_RESULT_LEN
        0x58 => {
            if !card.result_available() {
                return Err(0x6985);
            }
            let mut out = vec![0x01u8];
            out.extend_from_slice(&(card.result.len() as u32).to_be_bytes());
            Ok(out.into_iter().chain([0x90, 0x00]).collect())
        }
        // TT_RESULT_CHUNK (P1P2 = offset BE)
        0x59 => {
            if !card.result_available() {
                return Err(0x6985);
            }
            let off = ((p1 as usize) << 8) | p2 as usize;
            let le = if le == 0 { 256 } else { le };
            if off >= card.result.len() {
                return Err(0x6A86);
            }
            let end = (off + le).min(card.result.len());
            Ok(card.result[off..end]
                .iter()
                .copied()
                .chain([0x90, 0x00])
                .collect())
        }
        // TT_STATUS
        0x5A => {
            let st = match card.terminal.session_state() {
                None => 0x00,
                Some(trusted_core::authz::SessionState::Receiving { .. }) => 0x01,
                Some(trusted_core::authz::SessionState::Reviewing) => 0x02,
                Some(trusted_core::authz::SessionState::Approved) => 0x03,
                Some(trusted_core::authz::SessionState::Signing) => 0x04,
                Some(trusted_core::authz::SessionState::Completed) => 0x05,
                Some(trusted_core::authz::SessionState::Rejected) => 0x06,
                Some(trusted_core::authz::SessionState::Cancelled) => 0x07,
                Some(trusted_core::authz::SessionState::Failed(_)) => 0x08,
            };
            Ok(vec![st, 0x90, 0x00])
        }
        // TT_REJECT (host may only say NO)
        0x55 => {
            card.terminal
                .reject("host-reject")
                .map_err(|_| 0x6A86_u16)?;
            card.clear_result();
            card.ui = Screen::Rejected {
                reason: "rejected by host (host can only say no)".into(),
            };
            Ok(vec![0x90, 0x00])
        }
        // TT_CANCEL
        0x56 => {
            card.terminal.cancel().map_err(|_| 0x6A86_u16)?;
            card.clear_result();
            card.ui = Screen::Cancelled;
            Ok(vec![0x90, 0x00])
        }
        // TT_PUBKEY: P1 = key id, no data. A public key is public: it is in
        // every certificate and every event the device signs, and a host
        // needs it to build a request. SELECT is required; the PIN is not.
        // Response: algorithm ‖ point ‖ 9000. 01 is P-256 with its 65-byte
        // uncompressed point, 02 is secp256k1 with its 32-byte x-only
        // coordinate. An unknown key is 6A86.
        0x5B => {
            if !card.card_selected {
                return Err(0x6982);
            }
            if !data.is_empty() || p2 != 0 {
                return Err(0x6A80);
            }
            let key = card
                .terminal
                .backend()
                .public_key(p1)
                .map_err(|_| 0x6A86_u16)?;
            let algorithm = match key.algorithm {
                trusted_core::backend::KeyAlg::EcP256 => 0x01u8,
                trusted_core::backend::KeyAlg::Secp256k1 => 0x02,
            };
            let mut out = vec![algorithm];
            out.extend_from_slice(&key.point);
            Ok(out.into_iter().chain([0x90, 0x00]).collect())
        }
        // TT_DEAUTH: no data. The host ends its own login, as a PKCS#11
        // module does at C_Logout. It can only make the terminal more
        // closed: the session, any result and the PIN state are gone, and
        // the display leaves the review.
        0x5C => {
            if !card.card_selected {
                return Err(0x6982);
            }
            if !data.is_empty() || p1 != 0 || p2 != 0 {
                return Err(0x6A80);
            }
            card.terminal.deauthenticate();
            card.clear_result();
            card.pin_verified = false;
            card.idle();
            Ok(vec![0x90, 0x00])
        }
        _ => Err(0x6D00),
    }
}

fn begin_err(e: &TerminalError) -> u16 {
    match e {
        TerminalError::TooLarge { .. } => 0x6A80,
        TerminalError::Unsupported(_) => 0x6A86,
        _ => 0x6A80,
    }
}

fn chunk_err(e: &TerminalError) -> u16 {
    match e {
        TerminalError::ChunkOutsideReceiving => 0x6982,
        TerminalError::TooLarge { .. } => 0x6700,
        _ => 0x6A80,
    }
}

fn review_err(e: &TerminalError) -> u16 {
    match e {
        TerminalError::MalformedContent(_) => 0x6A80,
        TerminalError::Unsupported(_) => 0x6A86,
        // A refusal of the device's own, like a policy rejection: the
        // request was well formed, and the device cannot act on it.
        TerminalError::PolicyRejected(_) | TerminalError::Generator(_) => 0x6985,
        _ => 0x6A80,
    }
}

/// Lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
