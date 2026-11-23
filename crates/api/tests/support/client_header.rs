//! The oracle of the fuzz target `client_header`: what `api::guard::named_client` must give for any
//! fields of the client header, read here again with a second reader of an address. The target and
//! `tests/regressions/client_header.rs` share this file, so a replay under `cargo test` checks what
//! the fuzzer checks.
//!
//! The header that a proxy of `api_trust` sets names the client. The client is the last entry of
//! the last field of the header, an entry being what follows the last comma of the field, with the
//! blanks at its two ends cut off. The field must be visible ASCII, so a field that holds another
//! octet names nobody. The entry must be one address alone: four decimal octets without a leading
//! zero, or an address of eight groups of hex digits with at most one `::` and an IPv4 tail in the
//! last two groups. A port, a name, brackets, a zone and a blank inside the entry name nobody. The
//! IPv4-compatible form, `::192.0.2.1`, names nobody either, where `::` and `::1` name
//! themselves. A field of another header never counts, whatever it holds.
//!
//! The second reader is written here and uses no address parser of `std`: it reads the address into
//! octets, and compares them with the address that `named_client` gave.

use std::net::IpAddr;

use api::guard::named_client;
use axum::http::{HeaderMap, HeaderName, HeaderValue};

/// The names of the header that the node can set as `api_client_header`, and a decoy.
const NAMES: [&str; 4] = ["x-forwarded-for", "x-real-ip", "forwarded", "x-client"];

/// The input of the target: the header of the node, the fields of its requests, and the fields of
/// a decoy header that sit after them.
pub struct Input {
    /// The name that the node reads.
    pub name: &'static str,
    /// The fields of that header, in order, those that a header map can hold.
    pub fields: Vec<Vec<u8>>,
    /// The fields of a header of another name.
    pub decoys: Vec<Vec<u8>>,
}

/// The input of a byte string: bits 0 and 1 of the first octet pick the header, bit 2 adds decoys
/// that hold a good address, and the rest is the fields, cut at each line feed. A field that a
/// header map cannot hold is not a field of the request, so it is not one here either.
pub fn decode(data: &[u8]) -> Option<Input> {
    let (&control, rest) = data.split_first()?;
    let name = NAMES[usize::from(control & 3)];
    let fields = rest
        .split(|octet| *octet == b'\n')
        .filter(|field| HeaderValue::from_bytes(field).is_ok())
        .map(<[u8]>::to_vec)
        .collect();
    let decoys = if control & 4 != 0 {
        vec![b"192.0.2.99".to_vec(), b"2001:db8::99".to_vec()]
    } else {
        Vec::new()
    };
    Some(Input {
        name,
        fields,
        decoys,
    })
}

/// The map of the request: the fields of the header, then the decoys under another name.
pub fn map(input: &Input) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let name = HeaderName::from_static(input.name);
    for field in &input.fields {
        headers.append(
            name.clone(),
            HeaderValue::from_bytes(field).expect("a field that the decode kept"),
        );
    }
    let decoy = HeaderName::from_static("x-decoy");
    for field in &input.decoys {
        headers.append(
            decoy.clone(),
            HeaderValue::from_bytes(field).expect("a decoy field"),
        );
    }
    headers
}

/// The octets of a decimal IPv4 address of four parts, or `None`.
fn four(text: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (octet, part) in octets.iter_mut().zip(parts) {
        let digits = part.bytes().all(|byte| byte.is_ascii_digit());
        let spelled =
            !part.is_empty() && part.len() <= 3 && (part == "0" || !part.starts_with('0'));
        if !digits || !spelled {
            return None;
        }
        let value: u32 = part
            .bytes()
            .fold(0, |sum, byte| sum * 10 + u32::from(byte - b'0'));
        *octet = u8::try_from(value).ok()?;
    }
    Some(octets)
}

/// The groups of one side of an IPv6 address, as 16-bit values. The IPv4 tail counts as two
/// groups, and only on the right side of the address, at its end.
fn groups(text: &str, tail_allowed: bool) -> Option<Vec<u16>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = text.split(':').collect();
    let mut out = Vec::new();
    for (at, part) in parts.iter().enumerate() {
        if part.contains('.') {
            if !(tail_allowed && at + 1 == parts.len()) {
                return None;
            }
            let [a, b, c, d] = four(part)?;
            out.push(u16::from_be_bytes([a, b]));
            out.push(u16::from_be_bytes([c, d]));
            continue;
        }
        if part.is_empty() || part.len() > 4 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        out.push(u16::from_str_radix(part, 16).ok()?);
    }
    Some(out)
}

/// The sixteen octets of an IPv6 address, or `None`.
fn six(text: &str) -> Option<[u8; 16]> {
    let all: Vec<u16> = match text.split_once("::") {
        None => {
            let all = groups(text, true)?;
            if all.len() != 8 {
                return None;
            }
            all
        }
        Some((left, right)) => {
            // A second `::`, or a third colon in a row, is no address.
            if right.contains("::") || right.starts_with(':') || left.ends_with(':') {
                return None;
            }
            let left = groups(left, false)?;
            let right = groups(right, true)?;
            if left.len() + right.len() > 7 {
                return None;
            }
            let mut all = left;
            all.resize(8 - right.len(), 0);
            all.extend(right);
            all
        }
    };
    let mut octets = [0u8; 16];
    for (at, group) in all.iter().enumerate() {
        octets[at * 2..at * 2 + 2].copy_from_slice(&group.to_be_bytes());
    }
    Some(octets)
}

/// The client that the fields name, by the second reader.
pub fn expected(input: &Input) -> Option<IpAddr> {
    let field = input.fields.last()?;
    // `to_str` of a header value: visible ASCII and the tab, nothing above.
    if field
        .iter()
        .any(|byte| !(*byte == b'\t' || (0x20..0x7f).contains(byte)))
    {
        return None;
    }
    let text = std::str::from_utf8(field).ok()?;
    let entry = text.rsplit(',').next()?.trim_matches([' ', '\t']);
    if entry.contains(':') {
        let octets = six(entry)?;
        // `::` and `::1` mean themselves. The rest of the first 96 bits zero is IPv4-compatible.
        let head_zero = octets[..12].iter().all(|byte| *byte == 0);
        let own = octets[12..] == [0, 0, 0, 0] || octets[12..] == [0, 0, 0, 1];
        if head_zero && !own {
            return None;
        }
        return Some(IpAddr::from(octets));
    }
    four(entry).map(IpAddr::from)
}

/// `named_client` on the fields against [`expected`]. An error names the case and the fields.
pub fn check(data: &[u8]) -> Result<(), String> {
    let Some(input) = decode(data) else {
        return Ok(());
    };
    let headers = map(&input);
    let got = named_client(&headers, input.name);
    let wanted = expected(&input);
    if got == wanted {
        return Ok(());
    }
    Err(format!(
        "the client of {:?} is {got:?}, and the second reader says {wanted:?}",
        input
            .fields
            .iter()
            .map(|field| String::from_utf8_lossy(field).into_owned())
            .collect::<Vec<_>>()
    ))
}
