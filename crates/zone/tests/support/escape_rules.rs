//! The oracle of a backslash right before a line end and at the very end of a zone file (ADR-173,
//! ADR-174), shared by the fuzz targets `zone_read`, `zone_rewrite` and `stub_learn` and by the
//! replay of the regressions, so each holds the zone crate to the same rule. It reads a text in a
//! pass of its own, written apart from the scans of the zone crate, and the targets compare the
//! two (review REC-002). Each includes this file by its path, and no crate exports it.

/// What the oracle finds in one text.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Escapes {
    /// Each backslash right before a CRLF line end, which escapes the CR: its line, and its byte.
    pub crlf: Vec<(usize, usize)>,
    /// The first line that ends in a backslash right before its line end, a CRLF or an LF, which the
    /// check of a new text refuses first.
    pub line_end: Option<usize>,
    /// The line of a backslash at the very end of the text, which escapes nothing.
    pub end: Option<usize>,
}

/// How one line ends, to the oracle.
#[derive(Clone, Copy)]
enum Ending {
    /// In anything but a backslash that escapes the end.
    Plain,
    /// In a backslash and a CR, the backslash outside a quoted string and a comment.
    BeforeCr,
    /// In a backslash with no byte after it, outside a quoted string and a comment.
    Bare,
}

/// Read `text` as the reader of a zone file cuts it, byte by byte, line by line. A `;` outside a
/// quoted string starts a comment to the end of the line. A `"` opens or closes a quoted string,
/// inside a word or not. A backslash takes the byte after it, in a quoted string too, so `\;`,
/// `\"`, `\(` and `\\` mean nothing more. A `(` and a `)` outside a quoted string count, and no
/// count goes below zero. No quoted string, comment or escape runs past an LF, so only the count
/// carries from line to line. A line that opens with the mark `;off ` after spaces, tabs and CRs,
/// where the count is zero, holds a record after the mark, whose parentheses count on its own line
/// alone. The last line has no LF after it: there a backslash with no byte after it is the end of
/// the text, which escapes nothing.
pub fn escapes_of(text: &str) -> Escapes {
    let mut found = Escapes::default();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut lines = text.split('\n').enumerate().peekable();
    while let Some((index, line)) = lines.next() {
        let last = lines.peek().is_none();
        let bytes = line.as_bytes();
        let blanks = bytes
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\r'))
            .count();
        let off = depth == 0 && bytes[blanks..].starts_with(b";off ");
        let mut count = if off { 0 } else { depth };
        let mut quoted = false;
        let mut ending = Ending::Plain;
        let mut at = if off { blanks + ";off ".len() } else { 0 };
        while at < bytes.len() {
            match bytes[at] {
                b'\\' => {
                    match bytes.get(at + 1) {
                        None if !quoted => ending = Ending::Bare,
                        Some(b'\r') if at + 2 == bytes.len() && !quoted => {
                            ending = Ending::BeforeCr;
                        }
                        _ => {}
                    }
                    at += 2;
                    continue;
                }
                b';' if !quoted => break,
                b'"' => quoted = !quoted,
                b'(' if !quoted => count += 1,
                b')' if !quoted => count = count.saturating_sub(1),
                _ => {}
            }
            at += 1;
        }
        if !off {
            depth = count;
        }
        let number = index + 1;
        match (last, ending) {
            (false, Ending::BeforeCr) => {
                found.crlf.push((number, start + bytes.len() - 2));
                found.line_end.get_or_insert(number);
            }
            (false, Ending::Bare) => {
                found.line_end.get_or_insert(number);
            }
            (true, Ending::Bare) => found.end = Some(number),
            _ => {}
        }
        start += bytes.len() + 1;
    }
    found
}

/// Hold `escapes`, the places that the scan of the zone crate names in `text` (the line and the
/// byte of each backslash right before a CRLF line end), to the oracle: the same places, in the
/// same order.
pub fn places_hold(text: &str, escapes: &[(usize, usize)]) {
    assert_eq!(
        escapes,
        escapes_of(text).crlf,
        "the scan and the oracle disagree: {text:?}"
    );
}

/// `text` with the backslash at each place of `escapes` written as `\013`, as `Document::apply`
/// writes it (ADR-174 point 5): the CR stays as the blank of the line end, and the word keeps byte
/// 13.
pub fn with_decimal_escapes(text: &str, escapes: &[(usize, usize)]) -> String {
    let mut out = String::with_capacity(text.len() + 3 * escapes.len());
    let mut from = 0;
    for &(_, at) in escapes {
        out.push_str(&text[from..at]);
        out.push_str("\\013");
        from = at + 1;
    }
    out.push_str(&text[from..]);
    out
}
