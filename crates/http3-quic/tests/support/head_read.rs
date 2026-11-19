//! The input of the fuzz target `head_read`, the rules that its run is held to, and the writer of
//! field sections that its seeds come from (ADR-369).
//!
//! The input is a field section of QPACK, the payload of a HEADERS frame. The target reads it as
//! the head of a request, through `http3_quic::head`, and takes the same octets as a string in the
//! Huffman code of RFC 7541.

#![allow(dead_code)]

use http3_quic::head::{huffman_decode, huffman_encode, malformed_request};

/// A QUIC varint of `value`, in the fewest octets.
fn varint(value: usize) -> Vec<u8> {
    let value = value as u64;
    match value {
        0..=63 => vec![value as u8],
        64..=16_383 => ((0x4000 | value) as u16).to_be_bytes().to_vec(),
        16_384..=1_073_741_823 => ((0x8000_0000 | value) as u32).to_be_bytes().to_vec(),
        _ => (0xc000_0000_0000_0000 | value).to_be_bytes().to_vec(),
    }
}

/// The HEADERS frame of `section`.
pub fn frame(section: &[u8]) -> Vec<u8> {
    [&[0x01][..], &varint(section.len()), section].concat()
}

/// Hold the reader to its rules on `data`. It never panics. A whole HEADERS frame is always read,
/// to a verdict; the same frame cut short of its length is never read. A string that the Huffman
/// code takes encodes back to the same octets, and any octets encode to a string that decodes back
/// to them.
pub fn check(data: &[u8]) -> Result<(), String> {
    let whole = frame(data);
    if malformed_request(&whole).is_none() {
        return Err(String::from("a whole HEADERS frame was not read"));
    }
    if let Some((_, cut)) = whole.split_last()
        && !data.is_empty()
        && malformed_request(cut).is_some()
    {
        return Err(String::from("a frame cut short was read"));
    }
    if let Some(text) = huffman_decode(data)
        && huffman_encode(&text) != data
    {
        return Err(format!(
            "{data:02x?} decodes to {text:02x?}, which encodes otherwise"
        ));
    }
    if huffman_decode(&huffman_encode(data)).as_deref() != Some(data) {
        return Err(format!("{data:02x?} does not come back from the code"));
    }
    Ok(())
}

/// One field line of a section.
pub enum Line<'a> {
    /// An indexed field line of the static table.
    Indexed(u8),
    /// A literal with a name of the static table, and its value.
    Named(u8, &'a str),
    /// A literal with a literal name, in the Huffman code or not, and its value.
    Literal(&'a str, &'a str, bool),
    /// A reference to the dynamic table, which the reader leaves to `h3`.
    Dynamic,
}

/// An integer with a prefix of `bits` bits after the bits of `first` (RFC 7541 section 5.1).
fn prefixed(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let most = (1_usize << bits) - 1;
    if value < most {
        out.push(first | value as u8);
        return;
    }
    out.push(first | most as u8);
    let mut rest = value - most;
    while rest >= 128 {
        out.push((rest % 128) as u8 | 0x80);
        rest /= 128;
    }
    out.push(rest as u8);
}

/// A string with a length prefix of `bits` bits, its bit of Huffman above it.
fn string(out: &mut Vec<u8>, bits: u32, text: &str, huffman: bool) {
    let octets = match huffman {
        true => huffman_encode(text.as_bytes()),
        false => text.as_bytes().to_vec(),
    };
    let flag = if huffman { 1 << bits } else { 0 };
    prefixed(out, flag, bits, octets.len());
    out.extend(octets);
}

/// The field section of `lines`, with no dynamic table (RFC 9204 section 4.5).
pub fn section(lines: &[Line<'_>]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for line in lines {
        match line {
            Line::Indexed(index) => prefixed(&mut out, 0xc0, 6, usize::from(*index)),
            Line::Named(index, value) => {
                prefixed(&mut out, 0x50, 4, usize::from(*index));
                string(&mut out, 7, value, false);
            }
            Line::Literal(name, value, huffman) => {
                let octets = match huffman {
                    true => huffman_encode(name.as_bytes()),
                    false => name.as_bytes().to_vec(),
                };
                let flag = if *huffman { 0x28 } else { 0x20 };
                prefixed(&mut out, flag, 3, octets.len());
                out.extend(octets);
                string(&mut out, 7, value, *huffman);
            }
            Line::Dynamic => out.push(0x80),
        }
    }
    out
}

/// The seeds, by name, and whether the head of each is malformed.
pub fn seeds() -> Vec<(&'static str, Vec<u8>, bool)> {
    use Line::{Dynamic, Indexed, Literal, Named};
    /// A GET by the static table, `:method GET` (17), `:scheme https` (23), `:path /` (1) and
    /// `:authority` (0), then `more`.
    fn with(more: Vec<Line<'_>>) -> Vec<u8> {
        let mut lines = vec![
            Indexed(17),
            Indexed(23),
            Indexed(1),
            Named(0, "console.example.test"),
        ];
        lines.extend(more);
        section(&lines)
    }
    let long = "n".repeat(300);
    vec![
        ("get", with(vec![]), false),
        (
            "get-regular",
            with(vec![
                Named(31, "text/html"),
                Literal("x-csrf-token", "t", true),
            ]),
            false,
        ),
        (
            "path-twice",
            with(vec![Literal(":path", "/b", false)]),
            true,
        ),
        (
            "path-twice-huffman",
            with(vec![Literal(":path", "/b", true)]),
            true,
        ),
        ("method-twice", with(vec![Indexed(20)]), true),
        (
            "pseudo-after-regular",
            section(&[Indexed(17), Literal("x-a", "1", false), Indexed(1)]),
            true,
        ),
        ("status", with(vec![Indexed(25)]), true),
        ("status-second-range", with(vec![Indexed(63)]), true),
        ("status-named", with(vec![Named(71, "500")]), true),
        ("undefined", with(vec![Literal(":foo", "1", true)]), true),
        ("dynamic", with(vec![Dynamic]), false),
        (
            "cut",
            with(vec![])
                .split_last()
                .map(|(_, rest)| rest.to_vec())
                .unwrap_or_default(),
            false,
        ),
        ("long-name", with(vec![Literal(&long, "v", true)]), false),
    ]
}
