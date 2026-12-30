//! Shared error types for the trusted terminal profile.
//!
//! All errors are plain data (no alloc-heavy formatting) so they can be
//! surfaced over the profile APDU surface as status words.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalError {
    /// APDU valid but state machine not in the required state.
    BadState(&'static str),
    /// Declared or effective content size exceeds the terminal bound.
    TooLarge {
        total: usize,
        max: usize,
    },
    /// Content chunk received while not in the receiving state.
    ChunkOutsideReceiving,
    /// Content did not parse (bounded, canonical-DER enforced).
    MalformedContent(&'static str),
    /// Content parsed but uses something the profile does not support.
    Unsupported(&'static str),
    /// Content parsed but policy rejects it (explicit, never silent).
    PolicyRejected(&'static str),
    /// Signing attempted before (valid) approval.
    NotApproved,
    /// Approval does not match the current request (TOCTOU guard).
    ApprovalMismatch,
    /// PIN required / wrong / locked.
    PinRequired,
    PinWrong {
        tries_left: u8,
    },
    PinLocked,
    /// Backend refused or failed.
    Backend(&'static str),
    /// The random generator refused: the reason. Nothing is drawn from it
    /// again until the device is reset.
    Generator(&'static str),
    /// No active session / unknown session id.
    NoSession,
    /// Session timed out on the trusted clock.
    Timeout,
    /// Internal invariant violated (should be unreachable).
    Internal(&'static str),
}

impl TerminalError {
    /// Short machine-readable code, stable across releases.
    pub fn code(&self) -> &'static str {
        match self {
            TerminalError::BadState(_) => "bad-state",
            TerminalError::TooLarge { .. } => "too-large",
            TerminalError::ChunkOutsideReceiving => "chunk-outside-receiving",
            TerminalError::MalformedContent(_) => "malformed-content",
            TerminalError::Unsupported(_) => "unsupported",
            TerminalError::PolicyRejected(_) => "policy-rejected",
            TerminalError::NotApproved => "not-approved",
            TerminalError::ApprovalMismatch => "approval-mismatch",
            TerminalError::PinRequired => "pin-required",
            TerminalError::PinWrong { .. } => "pin-wrong",
            TerminalError::PinLocked => "pin-locked",
            TerminalError::Backend(_) => "backend-error",
            TerminalError::Generator(_) => "generator-refused",
            TerminalError::NoSession => "no-session",
            TerminalError::Timeout => "timeout",
            TerminalError::Internal(_) => "internal",
        }
    }

    pub fn detail(&self) -> &'static str {
        match self {
            TerminalError::BadState(s)
            | TerminalError::MalformedContent(s)
            | TerminalError::Unsupported(s)
            | TerminalError::PolicyRejected(s)
            | TerminalError::Backend(s)
            | TerminalError::Generator(s)
            | TerminalError::Internal(s) => s,
            TerminalError::TooLarge { .. } => "content exceeds terminal bound",
            TerminalError::ChunkOutsideReceiving => "chunk outside receiving state",
            TerminalError::NotApproved => "signing before approval",
            TerminalError::ApprovalMismatch => "approval does not match request",
            TerminalError::PinRequired => "PIN required",
            TerminalError::PinWrong { .. } => "PIN incorrect",
            TerminalError::PinLocked => "PIN locked",
            TerminalError::NoSession => "no active session",
            TerminalError::Timeout => "session timed out",
        }
    }
}

/// Errors returned by cryptographic backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    UnknownKey(u8),
    UnsupportedAlgorithm,
    NotCapable(&'static str),
    AuthRequired,
    PinWrong { tries_left: u8 },
    PinLocked,
    OperationFailed(&'static str),
    Cancelled,
}

impl core::fmt::Display for TerminalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(TerminalError::ApprovalMismatch.code(), "approval-mismatch");
        assert_eq!(
            TerminalError::TooLarge { total: 0, max: 1 }.code(),
            "too-large"
        );
    }
}
