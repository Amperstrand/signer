//! Trusted review UI view model (renderer-agnostic, no_std).
//!
//! Pure logic: what screen the device shows. The renderer (`trusted-display`)
//! only draws this state and maps touch to actions; approval is a local
//! event bound to the reviewed session.
//!
//! A review has two kinds of pages, and they are not the same. The host
//! reads the review over `TT_REVIEW` in pages of [`FIELDS_PER_PAGE`] fields.
//! The display lays the same fields out for the panel, wrapped and in as
//! many pages as they take ([`crate::Screen::page`]), and only a local
//! action turns them: a host cannot change what the user is looking at.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use trusted_core::content::Field;

/// Fields per page of the review as the host reads it with `TT_REVIEW`.
/// The display does not use this: it pages by what fits on the panel.
pub const FIELDS_PER_PAGE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    /// Terminal idle; shows CA identity + available keys.
    Idle { ca: String, keys: Vec<String> },
    /// Reviewing a request: the fields, and the display page the user is on.
    Review {
        title: String,
        coverage: &'static str,
        /// Display page, from zero. How many there are is for the layout to
        /// say (`trusted-display`); the screen only turns them.
        page: usize,
        fields: Vec<Field>,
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

    /// The name of the screen, for logs and consoles.
    pub fn name(&self) -> &'static str {
        match self {
            Screen::Idle { .. } => "idle",
            Screen::Review { .. } => "review",
            Screen::Approved { .. } => "approved",
            Screen::Completed { .. } => "completed",
            Screen::Rejected { .. } => "rejected",
            Screen::Cancelled => "cancelled",
            Screen::Failed { .. } => "failed",
        }
    }

    /// Build a Review screen from a view model. It opens on the first page.
    pub fn review(
        title: String,
        coverage: &'static str,
        fields: Vec<Field>,
        payload_fp_hex: String,
    ) -> Screen {
        Screen::Review {
            title,
            coverage,
            page: 0,
            fields,
            payload_fp_hex,
        }
    }

    /// The page of the review the display is on. Zero for other screens.
    pub fn page(&self) -> usize {
        match self {
            Screen::Review { page, .. } => *page,
            _ => 0,
        }
    }

    /// Turn to the next display page, if the review has a next one. It
    /// needs to know how many pages the layout made.
    pub fn next_page(&mut self, pages: usize) {
        if let Screen::Review { page, .. } = self {
            *page = if pages == 0 {
                *page
            } else {
                (*page + 1).min(pages - 1)
            };
        }
    }

    /// Turn to the previous display page, if there is one.
    pub fn prev_page(&mut self) {
        if let Screen::Review { page, .. } = self {
            *page = page.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_display_turns_its_pages_and_no_further() {
        let mut s = Screen::review("t".into(), "Content approval", Vec::new(), "aa".into());
        assert_eq!(s.page(), 0);
        s.next_page(3);
        assert_eq!(s.page(), 1);
        s.prev_page();
        assert_eq!(s.page(), 0);
        s.prev_page();
        assert_eq!(s.page(), 0, "there is no page before the first");
        for _ in 0..5 {
            s.next_page(3);
        }
        assert_eq!(s.page(), 2, "there is no page after the last");
        // Without a layout there is nowhere to turn to.
        s.next_page(0);
        assert_eq!(s.page(), 2);
    }
}
