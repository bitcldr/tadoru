//! The pseudo-header fields of the head of a request, read from its field section before `h3`
//! folds them (RFC 9114 section 4.3, review H3-X-202).
//!
//! `h3` 0.0.8 keeps the last of two equal pseudo-header fields, takes one that comes after a
//! regular field, and drops `:status` from a request, so its caller cannot see any of them. RFC
//! 9114 section 4.3 makes each such request malformed, as it does a pseudo-header field that it
//! does not define. This reader walks the field lines of a section of QPACK (RFC 9204 section 4.5)
//! and reads their names alone, so the caller can refuse the request with `H3_MESSAGE_ERROR`.
//!
//! It knows no dynamic table, as the server of the glue offers none. A section that it cannot
//! read, such as one that names the dynamic table or ends inside a field line, it leaves to `h3`,
//! which refuses it.

/// The type of a HEADERS frame.
const HEADERS: u64 = 0x1;

/// The highest index of the static table of QPACK (RFC 9204 appendix A).
const STATIC_LAST: u64 = 98;

/// A pseudo-header field of a request, as a bit of the set of those seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pseudo {
    Authority = 1,
    Method = 2,
    Path = 4,
    Protocol = 8,
    Scheme = 16,
}

/// What the name of one field line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    /// A pseudo-header field of a request.
    Request(Pseudo),
    /// `:status`, or a pseudo-header field that RFC 9114 does not define.
    Refused,
    /// A regular field.
    Regular,
}

/// The name of entry `index` of the static table, or `None` past its end.
const fn static_name(index: u64) -> Option<Name> {
    Some(match index {
        0 => Name::Request(Pseudo::Authority),
        1 => Name::Request(Pseudo::Path),
        15..=21 => Name::Request(Pseudo::Method),
        22 | 23 => Name::Request(Pseudo::Scheme),
        // `:status` is at 24 to 28 and at 63 to 71 (review H3-Y-201).
        24..=28 | 63..=71 => Name::Refused,
        2..=14 | 29..=62 | 72..=STATIC_LAST => Name::Regular,
        _ => return None,
    })
}

/// The kind of a name written as a literal.
fn literal_name(name: &[u8]) -> Name {
    match name {
        b":authority" => Name::Request(Pseudo::Authority),
        b":method" => Name::Request(Pseudo::Method),
        b":path" => Name::Request(Pseudo::Path),
        b":protocol" => Name::Request(Pseudo::Protocol),
        b":scheme" => Name::Request(Pseudo::Scheme),
        [b':', ..] => Name::Refused,
        _ => Name::Regular,
    }
}

/// Whether `frame`, a whole frame of a request stream with its head, is a HEADERS frame whose
/// pseudo-header fields are malformed: one twice, one after a regular field, `:status`, or one
/// that RFC 9114 does not define. `None` for a frame that is not a whole HEADERS frame, and
/// `Some(false)` for a section that this reader cannot read.
#[must_use]
pub fn malformed_request(frame: &[u8]) -> Option<bool> {
    let mut at = Cursor(frame);
    let (Some(HEADERS), Some(length)) = (at.varint(), at.varint()) else {
        return None;
    };
    if u64::try_from(at.0.len()).ok() != Some(length) {
        return None;
    }
    Some(read(at).unwrap_or(false))
}

/// Walk the field lines of `section`: `Some(true)` for a malformed set of pseudo-header fields,
/// `Some(false)` for a set that is not, and `None` for a section that this reader cannot read.
fn read(mut section: Cursor<'_>) -> Option<bool> {
    // The Required Insert Count: anything but 0 names the dynamic table.
    if section.integer(8)? != 0 {
        return None;
    }
    let _base = section.integer(7)?;
    let mut seen = 0_u8;
    let mut regular = false;
    while let Some(&first) = section.0.first() {
        let name = if first & 0x80 != 0 {
            // An indexed field line: `1T` and an index of 6 bits.
            if first & 0x40 == 0 {
                return None;
            }
            static_name(section.integer(6)?)?
        } else if first & 0x40 != 0 {
            // A literal with a reference to a name: `01NT` and an index of 4 bits, then the value.
            if first & 0x10 == 0 {
                return None;
            }
            let name = static_name(section.integer(4)?)?;
            section.string(7)?;
            name
        } else if first & 0x20 != 0 {
            // A literal with a literal name: `001NH` and a length of 3 bits, then the value.
            let huffman = first & 0x08 != 0;
            let octets = section.string(3)?;
            let name = match huffman {
                true => literal_name(&huffman_decode(octets)?),
                false => literal_name(octets),
            };
            section.string(7)?;
            name
        } else {
            // The forms after the base name the dynamic table.
            return None;
        };
        match name {
            Name::Regular => regular = true,
            Name::Refused => return Some(true),
            Name::Request(pseudo) => {
                let bit = pseudo as u8;
                if regular || seen & bit != 0 {
                    return Some(true);
                }
                seen |= bit;
            }
        }
    }
    Some(false)
}

/// The octets of a section not read yet.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    /// A QUIC varint (RFC 9000 section 16).
    fn varint(&mut self) -> Option<u64> {
        let (&first, _) = self.0.split_first()?;
        let size = 1_usize << (first >> 6);
        let octets = self.0.get(..size)?;
        self.0 = &self.0[size..];
        let mut value = u64::from(first & 0x3f);
        for octet in &octets[1..] {
            value = (value << 8) | u64::from(*octet);
        }
        Some(value)
    }

    /// An integer with a prefix of `bits` bits in its first octet (RFC 7541 section 5.1), at most
    /// 62 bits.
    fn integer(&mut self, bits: u32) -> Option<u64> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        let most = (1_u64 << bits) - 1;
        let mut value = u64::from(first) & most;
        if value < most {
            return Some(value);
        }
        let mut shift = 0_u32;
        loop {
            let (&octet, rest) = self.0.split_first()?;
            self.0 = rest;
            if shift > 55 {
                return None;
            }
            value = value.checked_add(u64::from(octet & 0x7f) << shift)?;
            shift += 7;
            if octet & 0x80 == 0 {
                return Some(value);
            }
        }
    }

    /// A string whose length has a prefix of `bits` bits, after its bit of Huffman, and its octets
    /// as they are written.
    fn string(&mut self, bits: u32) -> Option<&'a [u8]> {
        let length = usize::try_from(self.integer(bits)?).ok()?;
        let octets = self.0.get(..length)?;
        self.0 = &self.0[length..];
        Some(octets)
    }
}

/// Decode `octets` from the Huffman code of RFC 7541 appendix B. `None` for a code that is not
/// one, the end of the string inside it, or padding that is longer than 7 bits or not all ones
/// (RFC 7541 section 5.2).
#[must_use]
pub fn huffman_decode(octets: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(octets.len() * 8 / 5);
    let (mut code, mut length) = (0_u32, 0_usize);
    for octet in octets {
        for bit in (0..8).rev() {
            code = (code << 1) | u32::from((octet >> bit) & 1);
            length += 1;
            let (first, count, start) = *BY_LENGTH.get(length)?;
            if let Some(offset) = code.checked_sub(first)
                && offset < count
            {
                out.push(SYMBOLS[start + usize::try_from(offset).ok()?]);
                (code, length) = (0, 0);
            }
        }
    }
    (length <= 7 && code == (1 << length) - 1).then_some(out)
}

/// Encode `text` in the Huffman code of RFC 7541 appendix B, padded with ones: the one encoding
/// that [`huffman_decode`] takes back. For the fuzz target `head_read` and the tests, which write
/// their inputs with it.
#[must_use]
pub fn huffman_encode(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let (mut bits, mut held) = (0_u64, 0_u32);
    for &octet in text {
        let (code, length) = huffman_code(octet);
        bits = (bits << length) | u64::from(code);
        held += length;
        while held >= 8 {
            held -= 8;
            out.push(((bits >> held) & 0xff) as u8);
        }
        bits &= (1 << held) - 1;
    }
    if held > 0 {
        let pad = 8 - held;
        out.push((((bits << pad) | ((1 << pad) - 1)) & 0xff) as u8);
    }
    out
}

/// The code of `octet` and its length in bits, from its place in [`SYMBOLS`].
fn huffman_code(octet: u8) -> (u32, u32) {
    let at = SYMBOLS
        .iter()
        .position(|symbol| *symbol == octet)
        .unwrap_or(0);
    for (length, &(first, count, start)) in BY_LENGTH.iter().enumerate() {
        let count = usize::try_from(count).unwrap_or(0);
        if (start..start + count).contains(&at) {
            let offset = u32::try_from(at - start).unwrap_or(0);
            return (first + offset, u32::try_from(length).unwrap_or(0));
        }
    }
    (0, 0)
}

/// The symbols of the Huffman code of RFC 7541 appendix B, sorted by the length of their code and
/// then by their code, as a canonical code orders them.
const SYMBOLS: [u8; 256] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57,
    61, 65, 95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71,
    72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118, 119,
    120, 121, 122, 38, 42, 44, 59, 88, 90, 33, 34, 40, 41, 63, 39, 43, 124, 35, 62, 0, 36, 64, 91,
    93, 126, 94, 125, 60, 96, 123, 92, 195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161,
    167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156,
    160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233, 1,
    135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174,
    175, 180, 182, 183, 188, 191, 197, 231, 239, 9, 142, 144, 145, 148, 159, 171, 206, 215, 225,
    236, 237, 199, 207, 234, 235, 192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242,
    243, 255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252,
    253, 254, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 127, 220, 249, 10, 13, 22,
];

/// For each length of a code, 0 to 30 bits: its first code, how many symbols have one of that
/// length, and where they start in [`SYMBOLS`]. The end of the string, 30 ones, is none of them.
const BY_LENGTH: [(u32, u32, usize); 31] = [
    (0, 0, 0),
    (0, 0, 0),
    (0, 0, 0),
    (0, 0, 0),
    (0, 0, 0),
    (0x0, 10, 0),
    (0x14, 26, 10),
    (0x5c, 32, 36),
    (0xf8, 6, 68),
    (0, 0, 0),
    (0x3f8, 5, 74),
    (0x7fa, 3, 79),
    (0xffa, 2, 82),
    (0x1ff8, 6, 84),
    (0x3ffc, 2, 90),
    (0x7ffc, 3, 92),
    (0, 0, 0),
    (0, 0, 0),
    (0, 0, 0),
    (0x7fff0, 3, 95),
    (0xfffe6, 8, 98),
    (0x1fffdc, 13, 106),
    (0x3fffd2, 26, 119),
    (0x7fffd8, 29, 145),
    (0xffffea, 12, 174),
    (0x1ffffec, 4, 186),
    (0x3ffffe0, 15, 190),
    (0x7ffffde, 19, 205),
    (0xfffffe2, 29, 224),
    (0, 0, 0),
    (0x3ffffffc, 3, 253),
];

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The examples of RFC 7541 appendix C.4, and a name of a pseudo-header field.
    #[test]
    fn the_huffman_code_decodes_the_examples_of_the_rfc() {
        for (hex, text) in [
            ("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"),
            ("a8eb10649cbf", "no-cache"),
            ("25a849e95ba97d7f", "custom-key"),
            ("25a849e95bb8e8b4bf", "custom-value"),
            ("b958d33f", ":path"),
        ] {
            let octets: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect();
            assert_eq!(huffman_decode(&octets).unwrap(), text.as_bytes(), "{hex}");
        }
        // Padding of 8 bits, padding that is not all ones, and the end of the string inside it.
        for bad in [
            &[0xb9, 0x58, 0xd3, 0x3f, 0xff][..],
            &[0xb9, 0x58, 0xd3, 0x3e],
            &[0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(huffman_decode(bad), None, "{bad:02x?}");
        }
    }

    /// Every octet goes through the encoder and back, alone and in a string.
    #[test]
    fn the_huffman_code_goes_both_ways() {
        let all: Vec<u8> = (0..=255).collect();
        for octet in &all {
            let one = [*octet];
            assert_eq!(
                huffman_decode(&huffman_encode(&one)).unwrap(),
                one,
                "{octet}"
            );
        }
        assert_eq!(huffman_decode(&huffman_encode(&all)).unwrap(), all);
        assert_eq!(
            huffman_encode(b"www.example.com"),
            [
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
    }

    /// A HEADERS frame of `section`.
    fn frame(section: &[u8]) -> Vec<u8> {
        let mut out = vec![0x01, u8::try_from(section.len()).unwrap()];
        out.extend_from_slice(section);
        out
    }

    /// A literal field line with a literal name, neither in Huffman.
    fn literal(name: &str, value: &str) -> Vec<u8> {
        let mut out = vec![0x20 | u8::try_from(name.len().min(7)).unwrap()];
        if name.len() >= 7 {
            out.push(u8::try_from(name.len() - 7).unwrap());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(u8::try_from(value.len()).unwrap());
        out.extend_from_slice(value.as_bytes());
        out
    }

    /// The pseudo-header fields of a GET of `/` by the static table: `:method GET` (17), `:scheme
    /// https` (23), `:path /` (1) and `:authority` (0) with a value.
    fn get() -> Vec<u8> {
        vec![0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a']
    }

    /// Each malformed set is seen, in each form of a name, and each control is not.
    #[test]
    fn the_malformed_pseudo_headers_of_a_request_are_seen() {
        let section = |lines: &[&[u8]]| {
            let mut out = vec![0x00, 0x00];
            for line in lines {
                out.extend_from_slice(line);
            }
            frame(&out)
        };
        let huffman_path = [0x28 | 4, 0xb9, 0x58, 0xd3, 0x3f, 0x01, b'/'];
        let regular = literal("x-a", "1");
        for (lines, malformed) in [
            (vec![get()], false),
            (
                vec![get(), regular.clone(), vec![0x5f, 0x1d, 0x01, b'1']],
                false,
            ),
            (vec![get(), literal(":path", "/b")], true),
            (vec![get(), vec![0xd1]], true),
            (vec![get(), huffman_path.to_vec()], true),
            (
                vec![get(), regular.clone(), literal(":protocol", "x")],
                true,
            ),
            (vec![get(), regular.clone(), vec![0xd7]], true),
            (vec![get(), vec![0xd9]], true),
            (vec![get(), literal(":status", "200")], true),
            (vec![get(), literal(":foo", "1")], true),
            (vec![get(), literal(":PATH", "/")], true),
            (vec![get(), literal(":protocol", "websocket")], false),
        ] {
            let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            assert_eq!(
                malformed_request(&section(&lines)),
                Some(malformed),
                "{lines:02x?}"
            );
        }
        // Every entry of `:status` in the static table, indexed and as a name with a value, and
        // the entries beside each range, which are regular (review H3-Y-201).
        let indexed = |index: u8| match index {
            0..=62 => vec![0xc0 | index],
            _ => vec![0xff, index - 63],
        };
        let named = |index: u8| match index {
            0..=14 => vec![0x50 | index, 0x01, b'1'],
            _ => vec![0x5f, index - 15, 0x01, b'1'],
        };
        for (index, refused) in (23..=29).chain(62..=72).map(|index| {
            (
                index,
                (24..=28).contains(&index) || (63..=71).contains(&index),
            )
        }) {
            // 23 is `:scheme`, which the GET holds already: a field twice.
            let refused = refused || index == 23;
            for line in [indexed(index), named(index)] {
                assert_eq!(
                    malformed_request(&section(&[&get(), &line])),
                    Some(refused),
                    "{index} {line:02x?}"
                );
            }
        }
        // A frame that is not HEADERS, and one cut short, are not read.
        assert_eq!(malformed_request(&[0x00, 0x01, 0x00]), None);
        assert_eq!(malformed_request(&[0x01, 0x05, 0x00, 0x00]), None);
        // The dynamic table, and a line cut short, are left to `h3`.
        for unread in [
            &[0x01, 0x00, 0xd1, 0xd1][..],
            &[0x00, 0x00, 0xd1, 0x80],
            &[0x00, 0x00, 0x51],
        ] {
            assert_eq!(
                malformed_request(&frame(unread)),
                Some(false),
                "{unread:02x?}"
            );
        }
    }

    /// Any octets at all end the read without a panic, cut at every length. A small generator of
    /// its own, so the run is the same each time.
    #[test]
    fn any_section_reads_without_a_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let length = usize::try_from(state % 40).unwrap();
            let octets: Vec<u8> = (0..length)
                .map(|at| {
                    u8::try_from((state >> (at % 8 * 8)) & 0xff).unwrap()
                        ^ u8::try_from(at).unwrap()
                })
                .collect();
            for cut in 0..=octets.len() {
                let _ = malformed_request(&frame(&octets[..cut]));
                let _ = huffman_decode(&octets[..cut]);
            }
        }
    }
}
