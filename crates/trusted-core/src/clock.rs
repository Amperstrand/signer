//! Trusted clock abstraction.
//!
//! The terminal NEVER accepts a host-provided timestamp as authoritative.
//! Certificate validity windows are computed from this clock only, and every
//! audit record carries the clock's declared provenance so downstream review
//! can distinguish a bench clock from a device RTC.

pub trait TrustedClock {
    /// Milliseconds since an arbitrary epoch (monotonic within one power-on).
    fn now_ms(&self) -> u64;
    /// Where this time comes from (audit provenance), e.g.
    /// "host-sim-monotonic", "stm32-rtc", "test-fixed".
    fn source(&self) -> &'static str;
}

/// Fixed clock for tests and deterministic evidence.
pub struct FixedClock {
    ms: u64,
    source: &'static str,
}

impl FixedClock {
    pub fn new(ms: u64) -> Self {
        Self {
            ms,
            source: "test-fixed",
        }
    }

    pub fn set_ms(&mut self, ms: u64) {
        self.ms = ms;
    }
}

impl TrustedClock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.ms
    }

    fn source(&self) -> &'static str {
        self.source
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_provenance() {
        let c = FixedClock::new(1234);
        assert_eq!(c.now_ms(), 1234);
        assert_eq!(c.source(), "test-fixed");
    }
}
