//! Render a few screens to PNG, to look at the layout away from the device.

use std::path::Path;

use trusted_core::content::{Coverage, Field};
use trusted_display::{draw, layout, Frame};
use trusted_ui::Screen;

fn save(frame: &Frame, path: &Path) {
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, 480, 800);
        encoder.set_color(png::ColorType::Rgb);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&frame.rgb())
            .unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap_or("preview".into()));
    std::fs::create_dir_all(&out).unwrap();
    let certificate = vec![
        Field::new("CA (issuer)", "Trusted Terminal Test CA"),
        Field::new("Subject CN", "router-001.lab.invalid"),
        Field::new(
            "Subject DN",
            "CN=router-001.lab.invalid, O=Amperstrand Lab, C=NO",
        ),
        Field::new(
            "SANs (DNS)",
            "router-001.lab.invalid, router-001.amperstrand.example, www.lab.invalid",
        ),
        Field::new("Public key", "EC P-256 (secp256r1)"),
        Field::new(
            "Key fingerprint",
            &format!("SHA256:{}", "3f9a07c1d2e45b68".repeat(4)),
        ),
        Field::new(
            "Validity",
            "2026-12-20T00:00:00Z .. 2027-01-19T00:00:00Z UTC (30d max, policy-clamped)",
        ),
        Field::new("Key usage", "digitalSignature"),
        Field::new("Type", "End-entity certificate (CA:FALSE)"),
    ];
    let screens: Vec<(&str, Screen)> = vec![
        (
            "idle",
            Screen::Idle {
                ca: "Trusted Terminal Test CA".into(),
                keys: vec![
                    "id 1: ca-root (software)".into(),
                    "id 2: nostr (software)".into(),
                ],
            },
        ),
        (
            "certificate",
            Screen::review(
                "Certificate issuance request".into(),
                Coverage::FullContent.label(),
                certificate,
                "3f9a07c1d2e45b68".into(),
            ),
        ),
        (
            "digest",
            Screen::review(
                "Digest signing request".into(),
                Coverage::DigestOnly.label(),
                vec![
                    Field::new("Operation", "Sign a 32-byte digest (digest approval)"),
                    Field::new("Digest (hex)", &"0123456789abcdef".repeat(4)),
                    Field::new(
                        "Coverage",
                        "DIGEST ONLY - the terminal has NOT seen any content",
                    ),
                ],
                "5c1e90aa33bd07f4".into(),
            ),
        ),
        (
            "nostr",
            Screen::review(
                "Nostr event signing".into(),
                Coverage::FullContent.label(),
                vec![
                    Field::new("Kind", "1"),
                    Field::new("Author", &"7c2a".repeat(16)),
                    Field::new("Created", "1798000000"),
                    Field::new("Tag count", "2"),
                    Field::new("Tag 1", "t: signer"),
                    Field::new("Tag 2", "client: card"),
                    Field::new("Content 1/2", "Hello from the card. This note is long enough to need more than one line on the panel, so that the wrapping can be seen."),
                    Field::new("Content 2/2", "Zürich ☺ 日本"),
                    Field::new("Event ID", &"be51".repeat(16)),
                    Field::new("Policy", "default"),
                ],
                "9d0b41c7e2a35f18".into(),
            ),
        ),
        (
            "rejected",
            Screen::Rejected {
                reason: "rejected locally".into(),
            },
        ),
    ];
    for (name, screen) in screens {
        for (index, page) in layout(&screen).iter().enumerate() {
            let mut frame = Frame::new();
            draw(page, &mut frame);
            save(&frame, &out.join(format!("{name}-{index}.png")));
        }
    }
}
