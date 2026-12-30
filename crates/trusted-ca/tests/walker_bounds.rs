//! The DER walker takes from a request, at each level, at most the elements
//! a CSR can hold there, and reads the rest one at a time: a level made of
//! thousands of elements is refused at the first that does not belong,
//! without a list of them being built first. This is the proof, as a number.
//!
//! It used to be otherwise. The walker collected every element of a level
//! into a `Vec` before the caller looked at any, so a request of 64 KiB, the
//! most the card takes, made of two-byte elements, asked for a list of
//! nearly 400 KiB: twice the firmware's heap. An allocation that fails there
//! is an abort, from bytes a host sent. The unit tests name the errors each
//! level is refused with; this one holds the bound.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use trusted_ca::{encode_oid, parse_and_verify_csr, tlv};
use trusted_core::error::TerminalError;

/// The system allocator, counting the bytes asked of it.
struct Asking;

static ASKED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Asking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ASKED.fetch_add(layout.size(), Relaxed);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        System.dealloc(pointer, layout)
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ASKED.fetch_add(new_size, Relaxed);
        System.realloc(pointer, layout, new_size)
    }
}

#[global_allocator]
static ALLOCATOR: Asking = Asking;

/// Far less than the list the walker used to build from these requests
/// (16,000 elements are 384 KiB on this host), and more than it asks for to
/// refuse any of them.
const LIMIT: usize = 16 * 1024;

const OID_EXT_REQ: &str = "1.2.840.113549.1.9.14";
const OID_SAN: &str = "2.5.29.17";

/// `count` empty elements of `tag`: two bytes each, the most the walker can
/// be given in a request.
fn empties(tag: u8, count: usize) -> Vec<u8> {
    core::iter::repeat_n([tag, 0x00], count).flatten().collect()
}

/// A SEQUENCE round the elements.
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// An SPKI the profile takes: P-256, a 65-byte uncompressed point.
fn spki() -> Vec<u8> {
    let algorithm = seq(&[
        tlv(0x06, &encode_oid("1.2.840.10045.2.1")),
        tlv(0x06, &encode_oid("1.2.840.10045.3.1.7")),
    ]);
    let mut point = vec![0x00, 0x04];
    point.extend(core::iter::repeat_n(0x11u8, 64));
    seq(&[algorithm, tlv(0x03, &point)])
}

/// A CSR whose certificationRequestInfo is `info`: the algorithm and the
/// signature are shaped right, so the walker goes as far as `info` lets it.
fn csr(info: Vec<u8>) -> Vec<u8> {
    let algorithm = seq(&[tlv(0x06, &encode_oid("1.2.840.10045.4.3.2"))]);
    // A BIT STRING round an empty SEQUENCE: never read, as every request
    // here is refused before the proof of possession.
    let signature = tlv(0x03, &[0x00, 0x30, 0x00]);
    seq(&[info, algorithm, signature])
}

/// The four fields of a certificationRequestInfo, the attributes being
/// `attrs`: a version 0 and a Name that are never looked into.
fn info(attrs: Vec<u8>) -> Vec<u8> {
    seq(&[tlv(0x02, &[0x00]), seq(&[]), spki(), tlv(0xA0, &attrs)])
}

/// Read `request`: what the walker asked for on the way, and the error it
/// answered with (`None` if it took the request for a CSR).
fn walk(request: &[u8]) -> (usize, Option<TerminalError>) {
    let before = ASKED.load(Relaxed);
    let answer = parse_and_verify_csr(request).err();
    (ASKED.load(Relaxed) - before, answer)
}

fn refused_with(asked: usize, answer: Option<TerminalError>, expected: TerminalError) {
    assert!(
        asked < LIMIT,
        "{expected:?}: the walker asked for {asked} bytes"
    );
    assert_eq!(answer, Some(expected));
}

#[test]
fn a_level_of_thousands_of_elements_is_refused_without_a_list_of_them() {
    use TerminalError::{MalformedContent, Unsupported};
    // The whole request: three elements expected, 32,767 given.
    let (asked, answer) = walk(&seq(&[empties(0x05, 32_767)]));
    refused_with(asked, answer, MalformedContent("csr must have 3 elements"));
    // The certificationRequestInfo: four expected.
    let (asked, answer) = walk(&csr(seq(&[empties(0x30, 16_000)])));
    refused_with(
        asked,
        answer,
        MalformedContent("certificationRequestInfo malformed"),
    );
    // The attributes: the first is a SEQUENCE with no OID and SET in it.
    let (asked, answer) = walk(&csr(info(empties(0x30, 16_000))));
    refused_with(asked, answer, MalformedContent("attribute malformed"));
    // The values of the extension request: the first is no SEQUENCE of
    // extensions.
    let values = tlv(0x31, &empties(0x05, 16_000));
    let attribute = seq(&[tlv(0x06, &encode_oid(OID_EXT_REQ)), values]);
    let (asked, answer) = walk(&csr(info(attribute)));
    refused_with(asked, answer, MalformedContent("extensionReq not SEQUENCE"));
    // The extensions of a value: the first has no OID.
    let values = tlv(0x31, &seq(&[empties(0x05, 16_000)]));
    let attribute = seq(&[tlv(0x06, &encode_oid(OID_EXT_REQ)), values]);
    let (asked, answer) = walk(&csr(info(attribute)));
    refused_with(asked, answer, MalformedContent("extension not SEQUENCE"));
    // The names of a SAN extension: the first is empty.
    let names = tlv(0x04, &seq(&[empties(0x82, 16_000)]));
    let extension = seq(&[tlv(0x06, &encode_oid(OID_SAN)), names]);
    let attribute = seq(&[
        tlv(0x06, &encode_oid(OID_EXT_REQ)),
        tlv(0x31, &seq(&[extension])),
    ]);
    let (asked, answer) = walk(&csr(info(attribute)));
    refused_with(asked, answer, Unsupported("SAN DNS name not allowed"));
}
