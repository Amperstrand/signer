//! The trusted display: lays a screen out for a 480 by 800 panel, draws it
//! with `embedded-graphics` onto any RGB888 target, and maps touch to
//! actions. The simulator's screenshots and the device's panel both go
//! through it, so what the stories show is what the panel is told to draw.
//!
//! # Nothing is left out
//!
//! A review is everything a user is asked to approve, so every field of it
//! reaches the panel. A value wraps at the edge of the text area, and the
//! review takes as many pages as it needs: no value is cut off at the edge
//! of the screen and no field is dropped because a page filled up. Joining
//! the value lines of a field gives back its value, with one exception: a
//! character the panel cannot draw is a `?` ([`shown`]). A value with
//! characters outside printable ASCII therefore looks wrong on purpose, and
//! the user can refuse it.
//!
//! # Only the buttons take a touch
//!
//! Approve and reject are buttons well inside the edges of the panel, and
//! so are the page buttons. A touch anywhere else does nothing. A tap is a
//! finger that comes down and goes up on the same button without crossing
//! the panel, and that stayed down for a few samples: the FT6X06 controller
//! of the board reports phantom touches at the edges of the screen, and a
//! single spurious sample must not approve anything. And a tap is made on
//! one page: the finger goes down on the page it comes up on. The host can
//! change what the display shows at any moment, so a finger that went down
//! on another page approves nothing, even if it comes up on approve.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;

use embedded_graphics::mono_font::ascii::{FONT_10X20, FONT_9X18, FONT_9X18_BOLD};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::Rgb888;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Baseline, Text};
use trusted_ui::Screen;

/// The panel, in pixels: 480 wide, 800 tall, portrait.
pub const WIDTH: i32 = 480;
pub const HEIGHT: i32 = 800;

const PAPER: Rgb888 = Rgb888::new(0xF8, 0xF6, 0xF0);
const INK: Rgb888 = Rgb888::new(0x1B, 0x1F, 0x24);
const HEADER: Rgb888 = Rgb888::new(0x14, 0x3C, 0x78);
const WHITE: Rgb888 = Rgb888::CSS_WHITE;
const AMBER: Rgb888 = Rgb888::new(0xE6, 0xA7, 0x19);
const GREEN: Rgb888 = Rgb888::new(0x18, 0xA3, 0x43);
const RED: Rgb888 = Rgb888::new(0xC8, 0x3A, 0x2B);
const GREY: Rgb888 = Rgb888::new(0x60, 0x66, 0x6C);

const MARGIN: i32 = 16;
const HEADER_H: i32 = 56;
const BAND_H: i32 = 40;
/// First line of the body; the last one ends above the status line.
const BODY_TOP: i32 = HEADER_H + BAND_H + 16;
const STATUS_Y: i32 = 600;
/// Height of the body.
const BODY_H: i32 = STATUS_Y - 8 - BODY_TOP;
const LINE_H: i32 = 22;
/// Room above a field's name, to set one field apart from the last.
const FIELD_GAP: i32 = 4;
/// Characters in a line of the body, of the title and of the band.
const CELLS: i32 = (WIDTH - 2 * MARGIN) / FONT_9X18.character_size.width as i32;
#[cfg(test)]
const TITLE_CELLS: i32 = (WIDTH - 2 * MARGIN) / FONT_10X20.character_size.width as i32;

/// A rectangle on the panel. `w` by `h` pixels from (`x`, `y`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }

    fn corners(&self) -> (Point, Point) {
        (
            Point::new(self.x, self.y),
            Point::new(self.x + self.w - 1, self.y + self.h - 1),
        )
    }

    fn area(&self) -> Rectangle {
        let (top_left, bottom_right) = self.corners();
        Rectangle::with_corners(top_left, bottom_right)
    }
}

/// The reject button of a review: `16..224` across, `700..776` down.
pub const REJECT: Rect = Rect {
    x: MARGIN,
    y: 700,
    w: 208,
    h: 76,
};
/// The approve button of a review: `256..464` across, `700..776` down.
pub const APPROVE: Rect = Rect {
    x: 256,
    y: 700,
    w: 208,
    h: 76,
};
/// The page buttons, above them.
pub const PREV: Rect = Rect {
    x: MARGIN,
    y: 630,
    w: 104,
    h: 36,
};
pub const NEXT: Rect = Rect {
    x: WIDTH - MARGIN - 104,
    y: 630,
    w: 104,
    h: 36,
};

/// How many samples a finger must be down for, at least, before its release
/// can be a tap. At one sample every 20 ms this is 60 ms; a person's tap
/// lasts longer than that.
pub const MIN_SAMPLES: u32 = 3;
/// How far a finger may travel, in pixels, and still be pressing where it
/// came down.
pub const MOVE_PX: i32 = 16;

/// What the panel shows for a character: itself when it is printable ASCII,
/// a line break for a newline, and `?` for anything else.
pub fn shown(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' || (' '..='~').contains(&c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The lines `text` takes at `cells` characters each.
///
/// A line ends at a newline or when the next character would not fit. At
/// the edge, text with spaces breaks after the last space that fits, when
/// that is past the middle of the line; a line without one, such as a key
/// in hexadecimal, breaks between any two characters. Nothing is dropped:
/// the lines joined are the text without its newlines.
fn wrap(text: &str, cells: i32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for c in text.chars() {
        if c == '\n' {
            lines.push(core::mem::take(&mut line));
            used = 0;
            continue;
        }
        if used == cells {
            let after_space = line
                .rfind(' ')
                .filter(|&at| at + 1 >= (cells / 2) as usize)
                .map(|at| at + 1);
            match after_space {
                Some(at) => {
                    let rest = line.split_off(at);
                    lines.push(core::mem::take(&mut line));
                    line = rest;
                    used = line.chars().count() as i32;
                }
                None => {
                    lines.push(core::mem::take(&mut line));
                    used = 0;
                }
            }
        }
        line.push(c);
        used += 1;
    }
    lines.push(line);
    lines
}

/// What a line of the body is: the name of a field, or part of its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Field,
    Value,
}

/// One line of the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub kind: Kind,
    pub text: String,
}

impl Line {
    fn field(text: impl Into<String>) -> Self {
        Self {
            kind: Kind::Field,
            text: text.into(),
        }
    }

    fn value(text: impl Into<String>) -> Self {
        Self {
            kind: Kind::Value,
            text: text.into(),
        }
    }
}

/// The colour of the band under the title.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mood {
    Plain,
    Caution,
    Good,
    Bad,
}

/// Whether a screen has buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actions {
    None,
    Review,
}

/// What the panel shows of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Approve,
    Reject,
    NextPage,
    PrevPage,
}

/// One page of a screen, laid out for the panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub title: String,
    /// One line under the title: the coverage of a review, or a status.
    pub band: String,
    pub mood: Mood,
    pub lines: Vec<Line>,
    /// The fingerprint of the payload under review, shown on every page.
    pub payload: Option<String>,
    /// `Some((page, pages))`, counted from one, when there is more than one.
    pub pager: Option<(usize, usize)>,
    pub actions: Actions,
}

/// Lay a screen out: one page per page the panel needs.
pub fn layout(screen: &Screen) -> Vec<Page> {
    let mut head = Head {
        title: String::new(),
        band: String::new(),
        mood: Mood::Plain,
        payload: None,
        actions: Actions::None,
    };
    let mut items: Vec<Line> = Vec::new();
    match screen {
        Screen::Idle { ca, keys } => {
            head.title = "Trusted terminal".into();
            head.band = "Ready".into();
            items.push(Line::field("CA"));
            items.extend(wrap(&shown(ca), CELLS).into_iter().map(Line::value));
            for key in keys {
                items.push(Line::field("Key"));
                items.extend(wrap(&shown(key), CELLS).into_iter().map(Line::value));
            }
        }
        Screen::Review {
            title,
            coverage,
            fields,
            payload_fp_hex,
            ..
        } => {
            head.title = title.clone();
            head.band = (*coverage).into();
            head.mood = Mood::Caution;
            head.payload = Some(payload_fp_hex.clone());
            head.actions = Actions::Review;
            for field in fields {
                items.push(Line::field(shown(&field.name)));
                for line in wrap(&shown(&field.value), CELLS) {
                    items.push(Line::value(line));
                }
            }
        }
        Screen::Approved { title } => {
            head.title = "Approved".into();
            head.band = "Waiting for the host to commit".into();
            head.mood = Mood::Good;
            items.extend(wrap(&shown(title), CELLS).into_iter().map(Line::value));
        }
        Screen::Completed { summary } => {
            head.title = "Result".into();
            head.band = "Signed".into();
            head.mood = Mood::Good;
            items.extend(wrap(&shown(summary), CELLS).into_iter().map(Line::value));
        }
        Screen::Rejected { reason } => {
            head.title = "Rejected".into();
            head.band = "No signature was produced".into();
            head.mood = Mood::Bad;
            items.extend(wrap(&shown(reason), CELLS).into_iter().map(Line::value));
        }
        Screen::Cancelled => {
            head.title = "Cancelled".into();
            head.band = "No signature was produced".into();
        }
        Screen::Failed { code, detail } => {
            head.title = "Failed".into();
            head.band = shown(code);
            head.mood = Mood::Bad;
            items.extend(wrap(&shown(detail), CELLS).into_iter().map(Line::value));
        }
    }
    let bodies = paginate(&items);
    let pages = bodies.len();
    bodies
        .into_iter()
        .enumerate()
        .map(|(index, lines)| Page {
            title: head.title.clone(),
            band: head.band.clone(),
            mood: head.mood,
            lines,
            payload: head.payload.clone(),
            pager: (pages > 1).then_some((index + 1, pages)),
            actions: head.actions,
        })
        .collect()
}

struct Head {
    title: String,
    band: String,
    mood: Mood,
    payload: Option<String>,
    actions: Actions,
}

/// The height a line takes: a line, and above a field's name the room that
/// sets it apart, unless it is the first on its page.
fn height(line: &Line, first: bool) -> i32 {
    LINE_H
        + if line.kind == Kind::Field && !first {
            FIELD_GAP
        } else {
            0
        }
}

/// The height of the body of a page.
#[cfg(test)]
fn body_height(lines: &[Line]) -> i32 {
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| height(line, index == 0))
        .sum()
}

/// Split lines into pages that fit the body. A field's name is never the
/// last line of a page: the start of its value stays under it.
fn paginate(items: &[Line]) -> Vec<Vec<Line>> {
    let mut pages = Vec::new();
    let mut page: Vec<Line> = Vec::new();
    let mut used = 0;
    for item in items {
        let h = height(item, page.is_empty());
        // A name needs room for itself and for a first line of its value.
        let needs = if item.kind == Kind::Field {
            h + LINE_H
        } else {
            h
        };
        if used + needs > BODY_H {
            pages.push(core::mem::take(&mut page));
            used = 0;
        }
        used += height(item, page.is_empty());
        page.push(item.clone());
    }
    pages.push(page);
    pages
}

/// The action under a touch point, if a button is there.
pub fn hit(page: &Page, x: u16, y: u16) -> Option<Action> {
    let (x, y) = (i32::from(x), i32::from(y));
    if page.actions == Actions::Review {
        if APPROVE.contains(x, y) {
            return Some(Action::Approve);
        }
        if REJECT.contains(x, y) {
            return Some(Action::Reject);
        }
    }
    if let Some((at, of)) = page.pager {
        if at > 1 && PREV.contains(x, y) {
            return Some(Action::PrevPage);
        }
        if at < of && NEXT.contains(x, y) {
            return Some(Action::NextPage);
        }
    }
    None
}

/// Turns touch samples into taps.
///
/// Feed it each sample, `Some((x, y))` while a finger is down and `None`
/// while none is, about every 20 ms. It answers when a tap completes.
///
/// A tap is made on one page: the finger goes down on a button of the page
/// shown, stays on it for [`MIN_SAMPLES`] samples, and comes up on it while
/// that page is still shown. A finger that went down on another page taps
/// nothing, however long it stays or wherever it comes up, and it has to be
/// lifted before it can tap at all: the host can change what the display
/// shows at any moment, and a tap must be an answer to what is on it.
#[derive(Debug)]
pub struct Pointer {
    press: Option<Press>,
    /// Cleared when the display changed under a finger: nothing counts
    /// until it is lifted.
    lifted: bool,
}

#[derive(Debug, Clone)]
struct Press {
    down: (i32, i32),
    last: (i32, i32),
    samples: u32,
    /// The page the finger went down on.
    page: Page,
}

impl Default for Pointer {
    fn default() -> Self {
        Self::new()
    }
}

impl Pointer {
    pub const fn new() -> Self {
        Self {
            press: None,
            lifted: true,
        }
    }

    /// One touch sample. The action of the tap that completed with it, if
    /// a tap did.
    pub fn sample(&mut self, point: Option<(u16, u16)>, page: &Page) -> Option<Action> {
        let Some((x, y)) = point else {
            self.lifted = true;
            let press = self.press.take()?;
            if page != &press.page {
                return None;
            }
            let far = |a: (i32, i32), b: (i32, i32)| {
                (a.0 - b.0).abs() > MOVE_PX || (a.1 - b.1).abs() > MOVE_PX
            };
            if press.samples < MIN_SAMPLES || far(press.down, press.last) {
                return None;
            }
            let action = hit(
                page,
                u16::try_from(press.down.0).ok()?,
                u16::try_from(press.down.1).ok()?,
            )?;
            return (hit(
                page,
                u16::try_from(press.last.0).ok()?,
                u16::try_from(press.last.1).ok()?,
            ) == Some(action))
            .then_some(action);
        };
        if !self.lifted {
            return None;
        }
        let at = (i32::from(x), i32::from(y));
        match &mut self.press {
            Some(press) if press.page == *page => {
                press.last = at;
                press.samples += 1;
            }
            Some(_) => {
                // The display changed under the finger: what is shown now
                // was not pressed.
                self.press = None;
                self.lifted = false;
            }
            None => {
                self.press = Some(Press {
                    down: at,
                    last: at,
                    samples: 1,
                    page: page.clone(),
                })
            }
        }
        None
    }
}

// ------------------------------------------------------------- drawing

fn filled<D>(target: &mut D, rect: Rect, color: Rgb888)
where
    D: DrawTarget<Color = Rgb888>,
{
    let _ = rect
        .area()
        .into_styled(PrimitiveStyle::with_fill(color))
        .draw(target);
}

fn text<D>(target: &mut D, x: i32, y: i32, s: &str, style: MonoTextStyle<'_, Rgb888>)
where
    D: DrawTarget<Color = Rgb888>,
{
    let _ = Text::with_baseline(s, Point::new(x, y), style, Baseline::Top).draw(target);
}

fn button<D>(target: &mut D, rect: Rect, label: &str, fill: Rgb888, ink: Rgb888)
where
    D: DrawTarget<Color = Rgb888>,
{
    filled(target, rect, fill);
    let width = label.chars().count() as i32 * FONT_10X20.character_size.width as i32;
    text(
        target,
        rect.x + (rect.w - width) / 2,
        rect.y + (rect.h - FONT_10X20.character_size.height as i32) / 2,
        label,
        MonoTextStyle::new(&FONT_10X20, ink),
    );
}

/// Draw a page: the title, the band, the body, and the buttons a review has.
pub fn draw<D>(page: &Page, target: &mut D)
where
    D: DrawTarget<Color = Rgb888>,
{
    let _ = target.clear(PAPER);

    // The title and the band are drawn through a window the size of their
    // band, so a long one can never run into the body.
    filled(
        target,
        Rect {
            x: 0,
            y: 0,
            w: WIDTH,
            h: HEADER_H,
        },
        HEADER,
    );
    {
        let mut window = target.cropped(
            &Rect {
                x: MARGIN,
                y: 0,
                w: WIDTH - 2 * MARGIN,
                h: HEADER_H,
            }
            .area(),
        );
        text(
            &mut window,
            0,
            (HEADER_H - FONT_10X20.character_size.height as i32) / 2,
            &page.title,
            MonoTextStyle::new(&FONT_10X20, WHITE),
        );
    }
    let (band_fill, band_ink) = match page.mood {
        Mood::Plain => (GREY, WHITE),
        Mood::Caution => (AMBER, INK),
        Mood::Good => (GREEN, WHITE),
        Mood::Bad => (RED, WHITE),
    };
    filled(
        target,
        Rect {
            x: 0,
            y: HEADER_H,
            w: WIDTH,
            h: BAND_H,
        },
        band_fill,
    );
    {
        let mut window = target.cropped(
            &Rect {
                x: MARGIN,
                y: HEADER_H,
                w: WIDTH - 2 * MARGIN,
                h: BAND_H,
            }
            .area(),
        );
        text(
            &mut window,
            0,
            (BAND_H - FONT_9X18.character_size.height as i32) / 2,
            &page.band,
            MonoTextStyle::new(&FONT_9X18_BOLD, band_ink),
        );
    }

    let mut y = BODY_TOP;
    for (index, line) in page.lines.iter().enumerate() {
        y += height(line, index == 0);
        let font = match line.kind {
            Kind::Field => &FONT_9X18_BOLD,
            Kind::Value => &FONT_9X18,
        };
        text(
            target,
            MARGIN,
            y - LINE_H,
            &line.text,
            MonoTextStyle::new(font, INK),
        );
    }

    // What is under review, and where in it the user is.
    let status = match (&page.payload, page.pager) {
        (Some(payload), Some((at, of))) => alloc::format!("page {at}/{of}   payload {payload}"),
        (Some(payload), None) => alloc::format!("payload {payload}"),
        (None, Some((at, of))) => alloc::format!("page {at}/{of}"),
        (None, None) => String::new(),
    };
    text(
        target,
        MARGIN,
        STATUS_Y,
        &status,
        MonoTextStyle::new(&FONT_9X18, INK),
    );

    if let Some((at, of)) = page.pager {
        let enabled = |on: bool| if on { INK } else { PAPER };
        button(
            target,
            PREV,
            "PREV",
            enabled(at > 1),
            if at > 1 { WHITE } else { GREY },
        );
        button(
            target,
            NEXT,
            "NEXT",
            enabled(at < of),
            if at < of { WHITE } else { GREY },
        );
    }
    if page.actions == Actions::Review {
        button(target, REJECT, "REJECT", RED, WHITE);
        button(target, APPROVE, "APPROVE", GREEN, WHITE);
    }
}

/// One frame of the panel in memory, for rendering away from the device:
/// the simulator's screenshots, and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pixels: Vec<Rgb888>,
}

impl Frame {
    pub fn new() -> Self {
        Self {
            pixels: vec![PAPER; (WIDTH * HEIGHT) as usize],
        }
    }

    /// The colour of a pixel.
    pub fn pixel(&self, x: i32, y: i32) -> Rgb888 {
        self.pixels[(y * WIDTH + x) as usize]
    }

    /// The frame as RGB bytes, eight bits per channel, rows from the top.
    pub fn rgb(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.pixels.len() * 3);
        for color in &self.pixels {
            bytes.extend_from_slice(&[color.r(), color.g(), color.b()]);
        }
        bytes
    }
}

impl Default for Frame {
    fn default() -> Self {
        Self::new()
    }
}

impl DrawTarget for Frame {
    type Color = Rgb888;
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(Point { x, y }, color) in pixels {
            if (0..WIDTH).contains(&x) && (0..HEIGHT).contains(&y) {
                self.pixels[(y * WIDTH + x) as usize] = color;
            }
        }
        Ok(())
    }
}

impl OriginDimensions for Frame {
    fn size(&self) -> Size {
        Size::new(WIDTH as u32, HEIGHT as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use trusted_core::content::{Coverage, Field};
    use trusted_core::error::TerminalError;

    fn center(rect: Rect) -> (u16, u16) {
        ((rect.x + rect.w / 2) as u16, (rect.y + rect.h / 2) as u16)
    }

    fn hit_at(page: &Page, rect: Rect) -> Option<Action> {
        let (x, y) = center(rect);
        hit(page, x, y)
    }

    fn review(fields: Vec<Field>) -> Screen {
        Screen::review(
            "Certificate issuance request".into(),
            Coverage::FullContent.label(),
            fields,
            "aabbccddeeff0011".into(),
        )
    }

    fn fields(n: usize) -> Vec<Field> {
        (0..n)
            .map(|i| Field::new(&format!("Field {i}"), "value"))
            .collect()
    }

    /// The lines of all pages, in order.
    fn lines(pages: &[Page]) -> Vec<&Line> {
        pages.iter().flat_map(|page| page.lines.iter()).collect()
    }

    #[test]
    fn a_review_shows_every_field_in_full() {
        let long = "x".repeat(600);
        let hosts = (1..=12)
            .map(|i| format!("host-{i:03}.lab.invalid"))
            .collect::<Vec<_>>()
            .join(", ");
        let given = vec![
            Field::new("Subject CN", "router-001.lab.invalid"),
            Field::new("SANs (DNS)", &hosts),
            Field::new("Key fingerprint", &format!("SHA256:{}", "ab".repeat(32))),
            Field::new("Empty", ""),
            Field::new("Lines", "first\nsecond\n"),
            Field::new("Other script", "Zürich ☺ 日本\tx"),
            Field::new("Long", &long),
        ];
        let pages = layout(&review(given.clone()));
        assert!(pages.len() >= 2, "{} pages", pages.len());

        for page in &pages {
            assert!(body_height(&page.lines) <= BODY_H);
            assert_eq!(page.actions, Actions::Review);
            assert_eq!(page.payload.as_deref(), Some("aabbccddeeff0011"));
            assert_eq!(page.band, Coverage::FullContent.label());
            for line in &page.lines {
                assert!(line.text.chars().count() as i32 <= CELLS);
            }
        }
        // Every page but the last ends with a value, never with a field's
        // name: the start of the value stays under its name.
        for page in &pages[..pages.len() - 1] {
            assert_ne!(page.lines.last().unwrap().kind, Kind::Field);
        }
        for (index, page) in pages.iter().enumerate() {
            assert_eq!(page.pager, Some((index + 1, pages.len())));
        }

        // Walk the lines: each field's name, then the lines of its value.
        let all = lines(&pages);
        let mut at = 0;
        for field in &given {
            assert_eq!(all[at].kind, Kind::Field);
            assert_eq!(all[at].text, shown(&field.name));
            at += 1;
            let mut value = String::new();
            while at < all.len() && all[at].kind == Kind::Value {
                value.push_str(&all[at].text);
                at += 1;
            }
            assert_eq!(
                value,
                shown(&field.value).replace('\n', ""),
                "{}",
                field.name
            );
        }
        assert_eq!(at, all.len());
    }

    #[test]
    fn what_the_panel_cannot_draw_is_a_question_mark() {
        assert_eq!(shown("router-001.lab.invalid"), "router-001.lab.invalid");
        assert_eq!(shown("Zürich ☺ 日本\tx"), "Z?rich ? ???x");
        assert_eq!(shown("a\u{00a0}b\u{00ad}c"), "a?b?c");
        // One question mark for each character, so nothing collapses.
        assert_eq!(shown("日本").chars().count(), "日本".chars().count());
        // A newline stays a line break.
        assert_eq!(wrap(&shown("a\nb"), 40), ["a", "b"]);
    }

    #[test]
    fn a_wrap_drops_nothing() {
        // Text with spaces breaks after a space, and keeps it.
        assert_eq!(
            wrap("the terminal has NOT seen any content", 20),
            ["the terminal has ", "NOT seen any content"]
        );
        // A space in the first half of the line is not worth breaking at.
        assert_eq!(
            wrap("a bb ccccccccccccccccdddd", 20),
            ["a bb ccccccccccccccc", "cdddd"]
        );
        for width in [8, 13, 20, 49, 60] {
            let text =
                "Sign a 32-byte digest (digest approval), and more words to wrap. ".repeat(3);
            assert_eq!(wrap(&text, width).concat(), text, "width {width}");
            for line in wrap(&text, width) {
                assert!(line.chars().count() as i32 <= width, "{line:?}");
            }
        }
        assert_eq!(wrap("abcdef", 3), ["abc", "def"]);
        assert_eq!(wrap("abcdefg", 3), ["abc", "def", "g"]);
        assert_eq!(wrap("", 3), [""]);
        assert_eq!(wrap("ab", 5), ["ab"]);
        assert_eq!(wrap("a\n\nb", 5), ["a", "", "b"]);
        assert_eq!(wrap("ab\n", 5), ["ab", ""]);
        let text = "0123456789".repeat(30);
        let joined = wrap(&text, CELLS).concat();
        assert_eq!(joined, text);
    }

    #[test]
    fn titles_and_bands_take_one_line() {
        let screens = vec![
            review(fields(1)),
            Screen::Idle {
                ca: "Trusted Terminal Test CA".into(),
                keys: Vec::new(),
            },
            Screen::Approved {
                title: "Request approved".into(),
            },
            Screen::Completed {
                summary: "request signed, 64 bytes".into(),
            },
            Screen::Rejected {
                reason: "rejected locally".into(),
            },
            Screen::Cancelled,
            Screen::Failed {
                code: "malformed-content".into(),
                detail: "unsupported extension".into(),
            },
            // A failure that is the device's own, not an error's: the idle
            // bound ended the login.
            Screen::Failed {
                code: "idle-timeout".into(),
                detail: "no APDU for over 120 s; verify the PIN again".into(),
            },
        ];
        for screen in &screens {
            for page in layout(screen) {
                assert_eq!(wrap(&page.title, TITLE_CELLS).len(), 1, "{}", page.title);
                assert_eq!(wrap(&page.band, CELLS).len(), 1, "{}", page.band);
            }
        }
        // Every code a failure can show.
        let errors = [
            TerminalError::BadState(""),
            TerminalError::TooLarge { total: 1, max: 0 },
            TerminalError::ChunkOutsideReceiving,
            TerminalError::MalformedContent(""),
            TerminalError::Unsupported(""),
            TerminalError::PolicyRejected(""),
            TerminalError::NotApproved,
            TerminalError::ApprovalMismatch,
            TerminalError::PinRequired,
            TerminalError::PinWrong { tries_left: 1 },
            TerminalError::PinLocked,
            TerminalError::Backend(""),
            TerminalError::Generator(""),
            TerminalError::NoSession,
            TerminalError::Timeout,
            TerminalError::Internal(""),
        ];
        for error in errors {
            let failed = Screen::Failed {
                code: error.code().into(),
                detail: error.detail().into(),
            };
            for page in layout(&failed) {
                assert_eq!(wrap(&page.band, CELLS).len(), 1, "{}", page.band);
            }
        }
    }

    #[test]
    fn only_the_buttons_take_a_touch() {
        let pages = layout(&review(fields(30)));
        let (first, last) = (&pages[0], &pages[pages.len() - 1]);
        assert!(pages.len() >= 2);
        assert_eq!(hit_at(first, APPROVE), Some(Action::Approve));
        assert_eq!(hit_at(first, REJECT), Some(Action::Reject));
        assert_eq!(hit_at(first, NEXT), Some(Action::NextPage));
        assert_eq!(hit_at(first, PREV), None, "no page before the first");
        assert_eq!(hit_at(last, PREV), Some(Action::PrevPage));
        assert_eq!(hit_at(last, NEXT), None, "no page after the last");

        // Every corner of the approve button is in it, and a pixel outside
        // is not.
        for (x, y) in [(256, 700), (463, 700), (256, 775), (463, 775)] {
            assert_eq!(hit(first, x, y), Some(Action::Approve), "({x}, {y})");
        }
        for (x, y) in [
            (255, 700),
            (464, 700),
            (256, 699),
            (256, 776),
            (255, 775),
            (464, 775),
        ] {
            assert_eq!(hit(first, x, y), None, "({x}, {y})");
        }

        // The edges of the panel, where the board's touch controller is
        // known to report touches nobody made; the gap between the
        // buttons; and the text.
        for (x, y) in [
            (0, 0),
            (479, 0),
            (0, 799),
            (479, 799),
            (0, 767),
            (479, 767),
            (0, 445),
            (479, 445),
            (239, 740),
            (240, 740),
            (240, 690),
            (240, 600),
            (240, 300),
            (239, 640),
            (240, 640),
        ] {
            assert_eq!(hit(first, x, y), None, "({x}, {y})");
        }

        // A screen that is not a review has no buttons at all.
        let idle = layout(&Screen::Idle {
            ca: "ca".into(),
            keys: Vec::new(),
        });
        for button in [APPROVE, REJECT, NEXT, PREV] {
            assert_eq!(hit_at(&idle[0], button), None);
        }
    }

    #[test]
    fn a_tap_is_a_finger_that_stays_on_one_button() {
        let pages = layout(&review(fields(30)));
        let page = &pages[0];
        let on = Some(center(APPROVE));

        // One or two samples are not a tap.
        let mut pointer = Pointer::new();
        assert_eq!(pointer.sample(on, page), None);
        assert_eq!(pointer.sample(None, page), None);
        assert_eq!(pointer.sample(on, page), None);
        assert_eq!(pointer.sample(on, page), None);
        assert_eq!(pointer.sample(None, page), None);

        // Three samples, then release: a tap.
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, page), None);
        }
        assert_eq!(pointer.sample(None, page), Some(Action::Approve));

        // A finger that never leaves approves nothing.
        for _ in 0..200 {
            assert_eq!(pointer.sample(on, page), None);
        }
        assert_eq!(pointer.sample(None, page), Some(Action::Approve));

        // Down on reject and up on approve is not an approval.
        for _ in 0..10 {
            assert_eq!(pointer.sample(Some(center(REJECT)), page), None);
        }
        assert_eq!(pointer.sample(on, page), None);
        assert_eq!(pointer.sample(None, page), None);

        // Down outside the buttons and up on approve is not an approval.
        assert_eq!(pointer.sample(Some((240, 300)), page), None);
        assert_eq!(pointer.sample(on, page), None);
        assert_eq!(pointer.sample(None, page), None);

        // Moving a little inside the button is still a tap on it.
        assert_eq!(pointer.sample(Some((300, 720)), page), None);
        assert_eq!(pointer.sample(Some((310, 725)), page), None);
        assert_eq!(pointer.sample(Some((305, 722)), page), None);
        assert_eq!(pointer.sample(None, page), Some(Action::Approve));

        // Crossing the panel is not.
        assert_eq!(pointer.sample(Some((300, 720)), page), None);
        assert_eq!(pointer.sample(Some((100, 720)), page), None);
        assert_eq!(pointer.sample(None, page), None);

        // The page buttons turn pages.
        assert_eq!(pointer.sample(Some(center(NEXT)), page), None);
        assert_eq!(pointer.sample(Some(center(NEXT)), page), None);
        assert_eq!(pointer.sample(Some(center(NEXT)), page), None);
        assert_eq!(pointer.sample(None, page), Some(Action::NextPage));
        assert_eq!(pointer.sample(Some(center(PREV)), page), None);
        assert_eq!(pointer.sample(Some(center(PREV)), page), None);
        assert_eq!(pointer.sample(Some(center(PREV)), page), None);
        assert_eq!(pointer.sample(None, page), None, "no page before the first");
    }

    #[test]
    fn a_tap_is_made_on_the_page_the_finger_went_down_on() {
        let mut pointer = Pointer::new();
        let idle = layout(&Screen::Idle {
            ca: "Trusted Terminal Test CA".into(),
            keys: vec![],
        });
        let first = layout(&review(vec![Field::new(
            "Subject CN",
            "router-001.lab.invalid",
        )]));
        let other = layout(&review(vec![Field::new("Subject CN", "attacker.example")]));
        let on = Some(center(APPROVE));

        // A finger resting on the idle screen, where approve will be, is
        // no tap on the review that appears under it, however long it stays.
        for _ in 0..4 {
            assert_eq!(pointer.sample(on, &idle[0]), None);
        }
        for _ in 0..20 {
            assert_eq!(pointer.sample(on, &first[0]), None);
        }
        assert_eq!(pointer.sample(None, &first[0]), None);

        // Lifted, then put down on the review: a tap.
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, &first[0]), None);
        }
        assert_eq!(pointer.sample(None, &first[0]), Some(Action::Approve));

        // Down on one review and up on another approves the other one not,
        // whether the finger was seen on it or not.
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, &first[0]), None);
        }
        for _ in 0..20 {
            assert_eq!(pointer.sample(on, &other[0]), None);
        }
        assert_eq!(pointer.sample(None, &other[0]), None);
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, &first[0]), None);
        }
        assert_eq!(pointer.sample(None, &other[0]), None);

        // Nor does it come up as a tap on the page it went down on, if the
        // display goes there and back while the finger stays down.
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, &first[0]), None);
        }
        assert_eq!(pointer.sample(on, &other[0]), None);
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, &first[0]), None);
        }
        assert_eq!(pointer.sample(None, &first[0]), None);

        // A page is turned by a tap made on it, and the finger being up
        // between two taps is what makes the second one count.
        let many = layout(&review(fields(30)));
        for page in &many {
            assert_eq!(pointer.sample(Some(center(NEXT)), page), None);
            for _ in 0..MIN_SAMPLES {
                assert_eq!(pointer.sample(Some(center(NEXT)), page), None);
            }
            if let Some(action) = pointer.sample(None, page) {
                assert_eq!(action, Action::NextPage);
            }
        }
        assert_eq!(pointer.sample(None, &many[many.len() - 1]), None);
    }

    #[test]
    fn a_default_pointer_is_a_new_one() {
        let pages = layout(&review(fields(3)));
        let page = &pages[0];
        let on = Some(center(APPROVE));
        let mut pointer = Pointer::default();
        assert_eq!(format!("{:?}", pointer), format!("{:?}", Pointer::new()));
        // So the first press it sees can be a tap.
        for _ in 0..MIN_SAMPLES {
            assert_eq!(pointer.sample(on, page), None);
        }
        assert_eq!(pointer.sample(None, page), Some(Action::Approve));
    }

    #[test]
    fn one_page_has_no_page_buttons() {
        let pages = layout(&review(fields(3)));
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].pager, None);
        assert_eq!(hit_at(&pages[0], NEXT), None);
        assert_eq!(hit_at(&pages[0], PREV), None);
    }

    #[test]
    fn the_idle_screen_shows_the_ca_and_every_key() {
        let screen = Screen::Idle {
            ca: "Trusted Terminal Test CA".into(),
            keys: vec![
                "id 1: ca-root (software)".into(),
                "id 2: nostr (software)".into(),
            ],
        };
        let pages = layout(&screen);
        assert_eq!(pages.len(), 1);
        let texts: Vec<&str> = lines(&pages)
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        assert_eq!(
            texts,
            [
                "CA",
                "Trusted Terminal Test CA",
                "Key",
                "id 1: ca-root (software)",
                "Key",
                "id 2: nostr (software)"
            ]
        );
        assert_eq!(pages[0].actions, Actions::None);
    }

    #[test]
    fn ink_lands_where_the_layout_says() {
        let pages = layout(&review(vec![
            Field::new("Subject CN", "router-001.lab.invalid"),
            Field::new("Kind", "value"),
        ]));
        let mut frame = Frame::new();
        draw(&pages[0], &mut frame);
        let (x, y) = center(APPROVE);
        assert_eq!(frame.pixel(x as i32, y as i32 - 10), GREEN);
        let (x, y) = center(REJECT);
        assert_eq!(frame.pixel(x as i32, y as i32 - 10), RED);
        assert_eq!(frame.pixel(240, 28), HEADER);
        assert_eq!(frame.pixel(240, 60), AMBER);

        // The first line is a field's name: ink in its row, in the text
        // area and nowhere in the margins.
        let mut ink = 0;
        for y in BODY_TOP..BODY_TOP + 18 {
            for x in 0..WIDTH {
                if frame.pixel(x, y) != PAPER {
                    ink += 1;
                    assert!((MARGIN..WIDTH - MARGIN).contains(&x), "ink at x = {x}");
                }
            }
        }
        assert!(ink > 20, "the name was not drawn");
        // Below the last line, above the status line: blank.
        let below = BODY_TOP + body_height(&pages[0].lines);
        for y in below..STATUS_Y {
            for x in 0..WIDTH {
                assert_eq!(frame.pixel(x, y), PAPER, "ink at ({x}, {y})");
            }
        }
        // The margins of the panel stay clear.
        for (x, y) in [
            (0, 0),
            (479, 0),
            (0, 799),
            (479, 799),
            (240, 740),
            (8, 400),
            (471, 400),
        ] {
            assert_ne!(frame.pixel(x, y), INK, "({x}, {y})");
        }
        assert_eq!(frame.pixel(0, 0), HEADER);
        assert_eq!(frame.pixel(479, 799), PAPER);

        // A screen without buttons leaves their places blank.
        let idle = layout(&Screen::Idle {
            ca: "ca".into(),
            keys: Vec::new(),
        });
        draw(&idle[0], &mut frame);
        let (x, y) = center(APPROVE);
        assert_eq!(frame.pixel(x as i32, y as i32), PAPER);
        let (x, y) = center(REJECT);
        assert_eq!(frame.pixel(x as i32, y as i32), PAPER);

        // The frame is the panel: RGB, eight bits a channel.
        assert_eq!(frame.rgb().len(), (WIDTH * HEIGHT * 3) as usize);
    }
}
