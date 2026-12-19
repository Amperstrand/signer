//! Content interpretation interface (modular, extensible).
//!
//! An interpreter turns opaque request bytes into a [`ContentView`]: what was
//! independently parsed, what will be displayed, what is cryptographically
//! covered, and which assumptions apply. Interpreters are the extension point
//! for future applications (plain text, raw digest, binary artifacts, firmware
//! manifests, JSON, CBOR, OpenPGP, PSBT — see docs/provenance.md for what shipped).

/// Application identifiers (profile APDU P1 byte of TT_BEGIN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppId {
    /// X.509 certificate issuance from a PKCS#10 request (trusted-ca crate).
    CaIssuance,
    /// Explicit digest-only signing. NEVER presented as content-aware.
    RawDigest,
    /// Reserved codes for future interpreters.
    PlainText,
    BinaryArtifact,
    /// Firmware-release manifest (trusted-firmware crate).
    FirmwareManifest,
    /// Nostr event (trusted-nostr crate).
    NostrEvent,
    Json,
    Cbor,
    OpenPgp,
    Psbt,
    Unknown(u8),
}

impl AppId {
    pub fn code(&self) -> u8 {
        match self {
            AppId::CaIssuance => 0x01,
            AppId::RawDigest => 0x02,
            AppId::PlainText => 0x10,
            AppId::BinaryArtifact => 0x11,
            AppId::FirmwareManifest => 0x16,
            AppId::NostrEvent => 0x17,
            AppId::Json => 0x12,
            AppId::Cbor => 0x13,
            AppId::OpenPgp => 0x14,
            AppId::Psbt => 0x15,
            AppId::Unknown(c) => *c,
        }
    }

    pub fn from_code(c: u8) -> Self {
        match c {
            0x01 => AppId::CaIssuance,
            0x02 => AppId::RawDigest,
            0x10 => AppId::PlainText,
            0x11 => AppId::BinaryArtifact,
            0x16 => AppId::FirmwareManifest,
            0x17 => AppId::NostrEvent,
            0x12 => AppId::Json,
            0x13 => AppId::Cbor,
            0x14 => AppId::OpenPgp,
            0x15 => AppId::Psbt,
            other => AppId::Unknown(other),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            AppId::CaIssuance => "X.509 certificate issuance (PKCS#10)",
            AppId::RawDigest => "raw digest signing",
            AppId::PlainText => "plain text",
            AppId::BinaryArtifact => "binary artifact",
            AppId::FirmwareManifest => "firmware release manifest",
            AppId::NostrEvent => "Nostr event",
            AppId::Json => "JSON",
            AppId::Cbor => "CBOR",
            AppId::OpenPgp => "OpenPGP content",
            AppId::Psbt => "Bitcoin PSBT",
            AppId::Unknown(_) => "unknown application",
        }
    }
}

/// What the approval actually covers. This distinction is load-bearing:
/// a digest-only operation must never be presented as content-aware signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// The terminal parsed the complete content; the approval covers the
    /// independently-parsed semantics.
    FullContent,
    /// The terminal received a digest only. Approval covers the digest value;
    /// no content semantics are claimed.
    DigestOnly,
    /// The terminal parsed a subset (e.g. headers) and displays what was
    /// parsed; assumptions list the limits.
    Semantic,
}

impl Coverage {
    pub fn label(&self) -> &'static str {
        match self {
            Coverage::FullContent => "Content approval",
            Coverage::DigestOnly => "Digest approval",
            Coverage::Semantic => "Semantic approval (partial)",
        }
    }
}

/// One displayable review field (ordered).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: alloc::string::String,
    pub value: alloc::string::String,
}

impl Field {
    pub fn new(name: &str, value: &str) -> Self {
        Field {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Result of interpreting a request: what the review screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentView {
    /// Short screen title (application context).
    pub title: alloc::string::String,
    /// Ordered fields to display (name/value pairs).
    pub fields: alloc::vec::Vec<Field>,
    /// Explicit coverage declaration.
    pub coverage: Coverage,
    /// Assumptions / limitations that apply to this interpretation.
    pub assumptions: alloc::vec::Vec<alloc::string::String>,
    /// SHA-256 over the exact received content bytes.
    pub content_fingerprint: [u8; 32],
}

/// The interpreter contract. Implementations must be total: any input either
/// produces a view or an error — never a partial silent simplification.
pub trait Interpreter {
    fn interpret(&self, content: &[u8]) -> Result<ContentView, crate::error::TerminalError>;
}

/// Content types the profile knows about (for audit + future dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Pkcs10Csr,
    RawDigest,
    Unknown,
}
