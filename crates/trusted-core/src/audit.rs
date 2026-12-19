//! Minimal structured audit interface (task §11).
//!
//! Records: operation id, application, key id, content fingerprint, policy
//! decision, approval outcome, signing outcome, timestamp + provenance, and a
//! monotonic sequence number. Never records keys, PINs or request content —
//! the schema has no free-text field fed from request bytes.
//!
//! The in-simulator sink is a plain JSON file: it is NOT tamper-resistant and
//! must not be claimed as such. The physical follow-up (hash-chained records
//! in the reserved flash sector) is described in docs/threat-model.md §7.

/// Audit operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Begin,
    Review,
    Approve,
    Reject,
    Cancel,
    Sign,
    Complete,
    Fail,
    Expire,
    Cleanup,
    Auth,
}

impl OpKind {
    pub fn name(&self) -> &'static str {
        match self {
            OpKind::Begin => "begin",
            OpKind::Review => "review",
            OpKind::Approve => "approve",
            OpKind::Reject => "reject",
            OpKind::Cancel => "cancel",
            OpKind::Sign => "sign",
            OpKind::Complete => "complete",
            OpKind::Fail => "fail",
            OpKind::Expire => "expire",
            OpKind::Cleanup => "cleanup",
            OpKind::Auth => "auth",
        }
    }
}

/// One structured audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Monotonic sequence number (session-scoped counter, this prototype).
    pub seq: u64,
    pub op: OpKind,
    pub app: Option<crate::content::AppId>,
    pub key_id: Option<u8>,
    pub session: Option<u32>,
    /// Operation identifier for correlation.
    pub op_id: Option<u64>,
    /// SHA-256 content fingerprint (never the content itself).
    pub content_fp: Option<[u8; 32]>,
    /// Policy decision / short machine reason ('static so it cannot smuggle
    /// untrusted bytes into the log).
    pub decision: Option<&'static str>,
    /// Signing outcome ("ok" / "failed" / None).
    pub signing: Option<&'static str>,
    /// Trusted-clock timestamp.
    pub ts_ms: u64,
    /// Provenance of the timestamp.
    pub ts_provenance: &'static str,
}

/// Sink contract; the simulator writes JSON lines, tests collect in memory.
pub trait AuditSink {
    fn record(&mut self, event: &AuditEvent);
}

/// Bounded in-memory ring (no_std use; e.g. the firmware log ring).
pub struct RingAudit {
    events: alloc::vec::Vec<AuditEvent>,
    capacity: usize,
}

impl RingAudit {
    pub fn new(capacity: usize) -> Self {
        RingAudit {
            events: alloc::vec::Vec::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }
}

impl AuditSink for RingAudit {
    fn record(&mut self, event: &AuditEvent) {
        if self.events.len() >= self.capacity {
            self.events.remove(0);
        }
        self.events.push(event.clone());
    }
}
