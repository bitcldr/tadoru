//! The sixteen-bit flags word of a DNS header (RFC 1035 section 4.1.1).

use crate::Opcode;

/// The wire layout of the flags word: where each field lives.
///
/// Every position is named once here. The tests assert these against
/// hand-written literals, so a wrong constant cannot hide behind a symmetric
/// round trip.
///
/// These are private implementation details, not values of `Flags`. That is why
/// they are a module of integers and not associated constants. See
/// `docs/00-project/06-rust-style.md`.
mod wire {
    /// Query or response.
    pub const QR: u16 = 0b1000_0000_0000_0000;
    /// Four-bit operation code.
    pub const OPCODE: u16 = 0b0111_1000_0000_0000;
    /// Authoritative answer.
    pub const AA: u16 = 0b0000_0100_0000_0000;
    /// Truncated.
    pub const TC: u16 = 0b0000_0010_0000_0000;
    /// Recursion desired.
    pub const RD: u16 = 0b0000_0001_0000_0000;
    /// Recursion available.
    pub const RA: u16 = 0b0000_0000_1000_0000;
    /// Reserved. Must be zero on send, ignored on receive.
    pub const Z: u16 = 0b0000_0000_0100_0000;
    /// Authentic data (RFC 4035).
    pub const AD: u16 = 0b0000_0000_0010_0000;
    /// Checking disabled (RFC 4035).
    pub const CD: u16 = 0b0000_0000_0001_0000;
    /// The four response-code bits carried by the header.
    // Read by `Message` once it lands; the tests below assert its value.
    #[allow(dead_code)]
    pub const RCODE_LOW4: u16 = 0b0000_0000_0000_1111;

    /// Bit position where the opcode field starts.
    pub const OPCODE_SHIFT: u32 = 11;
}

/// The fields a response can inherit from its query: the operation being
/// answered, and the two bits the client legitimately controls.
///
/// Everything else (AA, TC, RA, AD, and the response code) must be set
/// deliberately by the server, so untrusted client bits cannot be reflected.
const RESPONSE_INHERITED: u16 = wire::OPCODE | wire::RD | wire::CD;

/// Whether a message is a query or a response.
///
/// The QR bit as a type, so it cannot be mistaken for any other boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    Query,
    Response,
}

/// The flags word, stored in wire form.
///
/// Invariant: the reserved Z bit is always zero. It is cleared at every
/// construction point, so any `Flags` value that exists is safe to transmit
/// without a caller remembering to sanitize it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flags(u16);

impl Flags {
    /// Interpret a wire value, clearing the reserved bit.
    pub(crate) const fn from_wire(raw: u16) -> Self {
        Self(raw & !wire::Z)
    }

    /// The wire value, ready to serialize.
    pub(crate) const fn to_wire(self) -> u16 {
        self.0
    }

    /// Whether the reserved Z bit is set in the wire value `raw`. [`Flags::from_wire`] clears it,
    /// so a reader that must refuse a message with it set, as the readers of NOTIFY do (RFC 1996
    /// sections 3.2 and 4.7), asks here, with the word from the octets.
    pub(crate) const fn reserved_on_wire(raw: u16) -> bool {
        raw & wire::Z != 0
    }

    /// Flags for a new query: the given operation, nothing else set.
    pub fn query(opcode: Opcode) -> Self {
        Self(0).with_opcode(opcode)
    }

    /// Flags for a response to `query`, inheriting only the operation code,
    /// recursion-desired, and checking-disabled. All server-controlled fields
    /// start cleared.
    pub fn response_to(query: Self) -> Self {
        Self(query.0 & RESPONSE_INHERITED).with_kind(MessageKind::Response)
    }

    // ---- reads ----

    pub const fn kind(self) -> MessageKind {
        if self.0 & wire::QR == 0 {
            MessageKind::Query
        } else {
            MessageKind::Response
        }
    }

    /// Unassigned opcodes are preserved rather than rejected; the server
    /// answers NOTIMP.
    pub const fn opcode(self) -> Opcode {
        Opcode::from_bits(((self.0 & wire::OPCODE) >> wire::OPCODE_SHIFT) as u8)
    }

    pub const fn authoritative(self) -> bool {
        self.0 & wire::AA != 0
    }

    pub const fn truncated(self) -> bool {
        self.0 & wire::TC != 0
    }

    pub const fn recursion_desired(self) -> bool {
        self.0 & wire::RD != 0
    }

    pub const fn recursion_available(self) -> bool {
        self.0 & wire::RA != 0
    }

    pub const fn authentic_data(self) -> bool {
        self.0 & wire::AD != 0
    }

    pub const fn checking_disabled(self) -> bool {
        self.0 & wire::CD != 0
    }

    /// Only the header's four response-code bits. The full twelve-bit value is
    /// owned by `Message`, which joins this with the OPT record, so this stays
    /// crate-private (see `Rcode`).
    // Used by `Message` once it lands (docs/01-wire-format-and-transports/04-edns.md).
    #[allow(dead_code)]
    pub(crate) const fn rcode_low4(self) -> u8 {
        (self.0 & wire::RCODE_LOW4) as u8
    }

    // ---- writes ----

    pub fn with_kind(self, kind: MessageKind) -> Self {
        self.set(wire::QR, matches!(kind, MessageKind::Response))
    }

    /// `Opcode` cannot hold a value wider than four bits, so this cannot
    /// truncate and needs no runtime check.
    pub fn with_opcode(self, opcode: Opcode) -> Self {
        let bits = (opcode.value() as u16) << wire::OPCODE_SHIFT;
        Self((self.0 & !wire::OPCODE) | bits)
    }

    pub fn with_authoritative(self, yes: bool) -> Self {
        self.set(wire::AA, yes)
    }

    pub fn with_truncated(self, yes: bool) -> Self {
        self.set(wire::TC, yes)
    }

    pub fn with_recursion_desired(self, yes: bool) -> Self {
        self.set(wire::RD, yes)
    }

    pub fn with_recursion_available(self, yes: bool) -> Self {
        self.set(wire::RA, yes)
    }

    pub fn with_authentic_data(self, yes: bool) -> Self {
        self.set(wire::AD, yes)
    }

    pub fn with_checking_disabled(self, yes: bool) -> Self {
        self.set(wire::CD, yes)
    }

    /// Set the header's four response-code bits. Crate-private for the same
    /// reason as `rcode_low4`.
    // Used by `Message` once it lands (docs/01-wire-format-and-transports/04-edns.md).
    #[allow(dead_code)]
    pub(crate) fn with_rcode_low4(self, low4: u8) -> Self {
        Self((self.0 & !wire::RCODE_LOW4) | (low4 as u16 & wire::RCODE_LOW4))
    }

    const fn set(self, bit: u16, yes: bool) -> Self {
        Self(if yes { self.0 | bit } else { self.0 & !bit })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Hand-written from RFC 1035 section 4.1.1 and RFC 4035. Deliberately not
    /// derived from `wire`, so this catches a mistyped constant that a round-trip
    /// test misses.
    #[test]
    fn masks_match_the_rfc() {
        assert_eq!(wire::QR, 0x8000);
        assert_eq!(wire::OPCODE, 0x7800);
        assert_eq!(wire::AA, 0x0400);
        assert_eq!(wire::TC, 0x0200);
        assert_eq!(wire::RD, 0x0100);
        assert_eq!(wire::RA, 0x0080);
        assert_eq!(wire::Z, 0x0040);
        assert_eq!(wire::AD, 0x0020);
        assert_eq!(wire::CD, 0x0010);
        assert_eq!(wire::RCODE_LOW4, 0x000F);
    }

    #[test]
    fn standard_recursive_query_decodes() {
        let flags = Flags::from_wire(0x0100);
        assert_eq!(flags.kind(), MessageKind::Query);
        assert_eq!(flags.opcode(), Opcode::QUERY);
        assert!(flags.recursion_desired());
        assert!(!flags.authoritative());
        assert!(!flags.truncated());
        assert_eq!(flags.rcode_low4(), 0);
    }

    #[test]
    fn authoritative_nxdomain_response_decodes() {
        let flags = Flags::from_wire(0x8583);
        assert_eq!(flags.kind(), MessageKind::Response);
        assert_eq!(flags.opcode(), Opcode::QUERY);
        assert!(flags.authoritative());
        assert!(flags.recursion_desired());
        assert!(flags.recursion_available());
        assert!(!flags.truncated());
        assert_eq!(flags.rcode_low4(), 3);
    }

    #[test]
    fn every_opcode_round_trips_including_unassigned() {
        for raw in 0..=Opcode::MAX {
            let opcode = Opcode::new(raw).expect("four-bit value");
            let flags = Flags::query(opcode);
            assert_eq!(flags.opcode(), opcode);
            assert_eq!(Flags::from_wire(flags.to_wire()).opcode(), opcode);
        }
    }

    /// The opcode sits in bits 11 to 14. Anchored by hand rather than derived
    /// from `wire::OPCODE_SHIFT`, so a wrong shift cannot pass.
    #[test]
    fn opcode_occupies_the_documented_bits() {
        assert_eq!(Flags::query(Opcode::UPDATE).to_wire(), 0x2800);
        assert_eq!(Flags::from_wire(0x2800).opcode(), Opcode::UPDATE);
        assert_eq!(Flags::query(Opcode::NOTIFY).to_wire(), 0x2000);
        assert_eq!(
            Flags::query(Opcode::new(Opcode::MAX).expect("four-bit value")).to_wire(),
            0x7800
        );
    }

    /// The reserved bit is read from the wire value, at its place alone.
    #[test]
    fn the_reserved_bit_reads_from_the_wire_value() {
        assert!(Flags::reserved_on_wire(0x0040));
        assert!(Flags::reserved_on_wire(0xFFFF));
        assert!(!Flags::reserved_on_wire(0xFFBF));
        assert!(!Flags::reserved_on_wire(0));
    }

    #[test]
    fn z_bit_never_survives_construction() {
        assert_eq!(Flags::from_wire(wire::Z).to_wire(), 0);
        assert_eq!(Flags::from_wire(0x8543).to_wire(), 0x8503);
    }

    /// The whole input space is only 65536 values, so test all of it rather
    /// than sampling.
    #[test]
    fn wire_round_trip_is_exhaustive() {
        for raw in 0..=u16::MAX {
            let expected = raw & !wire::Z;
            assert_eq!(Flags::from_wire(raw).to_wire(), expected, "raw {raw:#06x}");
        }
    }

    /// A bit mask paired with the setter and getter that own it.
    type BitCase = (u16, fn(Flags, bool) -> Flags, fn(Flags) -> bool);

    /// A setter must change its own bit and nothing else, from every possible
    /// starting state.
    #[test]
    fn setters_are_local() {
        let cases: [BitCase; 6] = [
            (wire::AA, Flags::with_authoritative, Flags::authoritative),
            (wire::TC, Flags::with_truncated, Flags::truncated),
            (
                wire::RD,
                Flags::with_recursion_desired,
                Flags::recursion_desired,
            ),
            (
                wire::RA,
                Flags::with_recursion_available,
                Flags::recursion_available,
            ),
            (wire::AD, Flags::with_authentic_data, Flags::authentic_data),
            (
                wire::CD,
                Flags::with_checking_disabled,
                Flags::checking_disabled,
            ),
        ];

        for raw in 0..=u16::MAX {
            let before = Flags::from_wire(raw);
            for (bit, setter, getter) in cases {
                for value in [true, false] {
                    let after = setter(before, value);
                    assert_eq!(getter(after), value, "raw {raw:#06x} bit {bit:#06x}");
                    assert_eq!(
                        after.to_wire() & !bit,
                        before.to_wire() & !bit,
                        "setter touched another bit: raw {raw:#06x} bit {bit:#06x}"
                    );
                }
            }
        }
    }

    #[test]
    fn response_template_does_not_reflect_client_bits() {
        // A client sets flags it has no business setting: AA, TC, RA, AD, and a
        // nonzero response code. The nonzero code matters. With RCODE 0 this test
        // passes even if `response_to` copies the query's code.
        let query = Flags::from_wire(0x07B9);
        assert!(query.authoritative() && query.truncated());
        assert!(query.recursion_available() && query.authentic_data());
        assert_eq!(query.rcode_low4(), 9);

        let response = Flags::response_to(query);

        assert_eq!(response.kind(), MessageKind::Response);
        assert!(!response.authoritative());
        assert!(!response.truncated());
        assert!(!response.recursion_available());
        assert!(!response.authentic_data());
        assert_eq!(response.rcode_low4(), 0, "the server sets its own code");

        // Inherited: the operation and the two client-controlled bits.
        assert_eq!(response.opcode(), query.opcode());
        assert!(response.recursion_desired());
        assert!(response.checking_disabled());
    }

    /// The exact output for every possible input, against a hand-written mask
    /// rather than the implementation's constant.
    #[test]
    fn response_template_is_exhaustively_exact() {
        const INHERITED: u16 = 0x7800 | 0x0100 | 0x0010; // opcode, RD, CD
        for raw in 0..=u16::MAX {
            let response = Flags::response_to(Flags::from_wire(raw));
            assert_eq!(
                response.to_wire(),
                (raw & INHERITED) | 0x8000,
                "raw {raw:#06x}"
            );
        }
    }

    /// `with_kind` owns the QR bit and must leave the other fifteen alone,
    /// from every starting state.
    #[test]
    fn with_kind_is_local() {
        for raw in 0..=u16::MAX {
            let before = Flags::from_wire(raw);
            for kind in [MessageKind::Query, MessageKind::Response] {
                let after = before.with_kind(kind);
                assert_eq!(after.kind(), kind, "raw {raw:#06x}");
                assert_eq!(
                    after.to_wire() & !wire::QR,
                    before.to_wire() & !wire::QR,
                    "with_kind touched another bit: raw {raw:#06x}"
                );
            }
        }
    }

    /// `with_opcode` owns bits 11 to 14 only. The test starts from every state,
    /// not just zero, so a cleared unrelated bit is caught.
    #[test]
    fn with_opcode_is_local() {
        for raw in 0..=u16::MAX {
            let before = Flags::from_wire(raw);
            for value in 0..=Opcode::MAX {
                let opcode = Opcode::new(value).expect("four-bit value");
                let after = before.with_opcode(opcode);
                assert_eq!(after.opcode(), opcode, "raw {raw:#06x}");
                assert_eq!(
                    after.to_wire() & !wire::OPCODE,
                    before.to_wire() & !wire::OPCODE,
                    "with_opcode touched another bit: raw {raw:#06x}"
                );
            }
        }
    }

    /// `with_rcode_low4` owns the low nibble only.
    #[test]
    fn with_rcode_low4_is_local() {
        for raw in 0..=u16::MAX {
            let before = Flags::from_wire(raw);
            for low4 in 0..=0xFu8 {
                let after = before.with_rcode_low4(low4);
                assert_eq!(after.rcode_low4(), low4, "raw {raw:#06x}");
                assert_eq!(
                    after.to_wire() & !wire::RCODE_LOW4,
                    before.to_wire() & !wire::RCODE_LOW4,
                    "with_rcode_low4 touched another bit: raw {raw:#06x}"
                );
            }
        }
    }

    #[test]
    fn response_inherits_the_opcode_it_answers() {
        for raw in 0..=Opcode::MAX {
            let opcode = Opcode::new(raw).expect("four-bit value");
            assert_eq!(Flags::response_to(Flags::query(opcode)).opcode(), opcode);
        }
    }

    #[test]
    fn response_to_never_leaks_a_reserved_bit() {
        for raw in 0..=u16::MAX {
            let response = Flags::response_to(Flags::from_wire(raw));
            assert_eq!(response.to_wire() & wire::Z, 0, "raw {raw:#06x}");
        }
    }
}
