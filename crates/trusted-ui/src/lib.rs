//! Trusted review UI view model (renderer-agnostic, no_std).
//!
//! Pure logic: screens, paging, action selection. The renderer (simulator
//! canvas today, BSP LCD on hardware) only draws this state; approval is a
//! UI event bound to the reviewed session. Hit-testing stays with the
//! renderer so the same view model works for touch and for the console.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use trusted_core::content::Field;

/// Fields per review page (device screen budget).
pub const FIELDS_PER_PAGE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    /// Terminal idle; shows CA identity + available keys.
    Idle { ca: String, keys: Vec<String> },
    /// Reviewing a request: fields (paged) + three actions.
    Review {
        title: String,
        coverage: &'static str,
        page: usize,
        pages: usize,
        fields: Vec<Field>,
        /// 0 = Approve, 1 = Reject, 2 = Cancel
        selected: usize,
        payload_fp_hex: String,
    },
    /// Approved; waiting for the host commit / signing.
    Approved { title: String },
    /// Signing completed; result available.
    Completed { summary: String },
    /// Rejected locally (or by policy).
    Rejected { reason: String },
    /// Cancelled locally.
    Cancelled,
    /// Session failed.
    Failed { code: String, detail: String },
}

impl Screen {
    pub fn is_review(&self) -> bool {
        matches!(self, Screen::Review { .. })
    }

    /// Build a Review screen from a view model, paging fields.
    pub fn review(
        title: String,
        coverage: &'static str,
        fields: Vec<Field>,
        payload_fp_hex: String,
    ) -> Screen {
        let pages = fields.len().div_ceil(FIELDS_PER_PAGE).max(1);
        Screen::Review {
            title,
            coverage,
            page: 0,
            pages,
            fields,
            selected: 0,
            payload_fp_hex,
        }
    }

    pub fn next_action(&mut self) {
        if let Screen::Review { selected, .. } = self {
            *selected = (*selected + 1) % 3;
        }
    }

    pub fn prev_action(&mut self) {
        if let Screen::Review { selected, .. } = self {
            *selected = (*selected + 2) % 3;
        }
    }

    pub fn next_page(&mut self) {
        if let Screen::Review { page, pages, .. } = self {
            *page = (*page + 1).min(*pages - 1);
        }
    }

    pub fn prev_page(&mut self) {
        if let Screen::Review { page, .. } = self {
            *page = page.saturating_sub(1);
        }
    }

    pub fn selected_action(&self) -> &'static str {
        match self {
            Screen::Review { selected: 0, .. } => "approve",
            Screen::Review { selected: 1, .. } => "reject",
            _ => "cancel",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(n: usize) -> Vec<Field> {
        (0..n)
            .map(|i| Field::new(&alloc::format!("f{i}"), "v"))
            .collect()
    }

    #[test]
    fn paging_and_selection() {
        let mut s = Screen::review("t".into(), "Content approval", fields(20), "aa".into());
        assert!(matches!(&s, Screen::Review { pages: 3, .. }));
        s.next_page();
        assert!(matches!(&s, Screen::Review { page: 1, .. }));
        for _ in 0..5 {
            s.next_page();
        }
        assert!(matches!(&s, Screen::Review { page: 2, .. }));
        s.prev_page();
        s.prev_page();
        s.prev_page();
        assert!(matches!(&s, Screen::Review { page: 0, .. }));
        s.next_action();
        s.next_action();
        assert_eq!(s.selected_action(), "cancel");
        s.next_action();
        assert_eq!(s.selected_action(), "approve");
    }
}
