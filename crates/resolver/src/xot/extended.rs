//! The Extended DNS Error of a refusal over TLS or QUIC (RFC 8914), which a client of XoT reads
//! into the detail of its try (RFC 9103 section 7.8).
//!
//! The text is the peer's. So it is cut, and each octet outside printable ASCII is escaped, before
//! it reaches a word of this server: a log line, a detail of a try, or an answer of the API.

use std::fmt;

use dns_proto::{InfoCode, Message};

/// The most characters of the escaped text that a detail keeps.
const TEXT_MOST: usize = 128;

/// The first Extended DNS Error of a refusal: its code, with its name where the registry names it,
/// and its text, escaped and cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extended {
    code: InfoCode,
    text: String,
}

impl Extended {
    /// The first Extended DNS Error of `reply` that reads, where it has one.
    pub(crate) fn of(reply: &Message<'_>) -> Option<Self> {
        let error = reply
            .edns
            .as_ref()?
            .extended_errors()
            .find_map(Result::ok)?;
        Some(Self {
            code: error.code(),
            text: escaped(error.text()),
        })
    }

    /// The error of `code` with `text`, escaped and cut, for a test.
    #[cfg(test)]
    pub(crate) fn of_parts_for_tests(code: u16, text: &str) -> Self {
        Self {
            code: InfoCode::new(code),
            text: escaped(text),
        }
    }

    /// The code.
    pub fn code(&self) -> InfoCode {
        self.code
    }

    /// The text, escaped and cut.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Extended {
    /// `the Extended DNS Error 18 (Prohibited): text`, or with no text where it has none.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.text.is_empty() {
            true => write!(formatter, "the Extended DNS Error {}", self.code),
            false => write!(
                formatter,
                "the Extended DNS Error {}: {}",
                self.code, self.text
            ),
        }
    }
}

/// `text` with each character outside printable ASCII, and each backslash, as `\xNN` of each of
/// its octets, cut to [`TEXT_MOST`] characters, with `...` where it was cut.
fn escaped(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        let mut piece = String::new();
        match character {
            ' '..='~' if character != '\\' => piece.push(character),
            _ => {
                let mut octets = [0u8; 4];
                for octet in character.encode_utf8(&mut octets).bytes() {
                    piece.push_str(&format!("\\x{octet:02x}"));
                }
            }
        }
        if out.len() + piece.len() > TEXT_MOST {
            out.push_str("...");
            return out;
        }
        out.push_str(&piece);
    }
    out
}
