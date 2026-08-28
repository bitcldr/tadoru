//! DNS operation codes (RFC 1035 section 4.1.1).

use core::fmt;

/// The kind of operation a message requests.
///
/// A newtype over the wire value rather than an enum: unassigned opcodes must
/// round-trip unchanged so the server can answer NOTIMP without the parser
/// rejecting the message first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Opcode(pub(crate) u8);

impl Opcode {
    /// Standard query (RFC 1035).
    pub const QUERY: Self = Self(0);
    /// Inverse query. Obsolete (RFC 3425); we answer NOTIMP.
    pub const IQUERY: Self = Self(1);
    /// Server status request (RFC 1035). Rarely used.
    pub const STATUS: Self = Self(2);
    /// Zone change notification (RFC 1996). Phase 10.
    pub const NOTIFY: Self = Self(4);
    /// Dynamic update (RFC 2136). Phase 09.
    pub const UPDATE: Self = Self(5);

    /// The largest value the four-bit wire field can hold.
    pub(crate) const MAX: u8 = 0xF;
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::QUERY => "QUERY",
            Self::IQUERY => "IQUERY",
            Self::STATUS => "STATUS",
            Self::NOTIFY => "NOTIFY",
            Self::UPDATE => "UPDATE",
            Self(other) => return write!(f, "OPCODE{other}"),
        };
        f.write_str(name)
    }
}
