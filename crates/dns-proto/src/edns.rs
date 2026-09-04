//! EDNS: Extension Mechanisms for DNS
//! ([RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)).
//!
//! EDNS is carried by a single OPT pseudo-record in the additional section. It is
//! a record only in the sense that it occupies a record's shape on the wire;
//! every field means something else:
//!
//! | Record field | What OPT puts there |
//! |---|---|
//! | NAME | must be the root, and carries no meaning |
//! | TYPE | 41 |
//! | CLASS | the sender's maximum UDP payload size |
//! | TTL | extended response code, EDNS version, and the DO flag |
//! | RDATA | a sequence of options, each a code, a length, and bytes |
//!
//! Because none of that is a resource record, [`Edns`] is lifted out of the
//! additional section by [`crate::Message`] and kept beside it rather than
//! inside it. That is what lets [`crate::Record`] hold a plain `Ttl`.

use crate::{ProtoError, RecordType, Section};

/// Bit layout of the 32-bit word that sits where a TTL sits
/// (RFC 6891 section 6.1.3).
mod wire {
    /// Upper eight bits of the twelve-bit response code.
    pub const EXTENDED_RCODE_SHIFT: u32 = 24;
    /// EDNS version. Zero is the only version defined.
    pub const VERSION_SHIFT: u32 = 16;
    /// DNSSEC OK (RFC 3225).
    pub const DNSSEC_OK: u32 = 0x0000_8000;
}

/// Bytes of an option header: code and length.
const OPTION_HEADER_LEN: usize = 4;

/// The EDNS state of one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns<'a> {
    /// The largest UDP response the sender will accept, carried in the CLASS
    /// field. This is what decides when a response must be truncated.
    pub payload_size: u16,
    /// EDNS version. Only zero is defined; anything else earns BADVERS.
    pub version: u8,
    /// The requester wants DNSSEC records (RFC 3225).
    pub dnssec_ok: bool,
    /// Options as they arrived, validated to tile exactly.
    options: &'a [u8],
}

impl<'a> Edns<'a> {
    /// The payload size to advertise unless told otherwise.
    ///
    /// 1232 is the [DNS Flag Day 2020](http://www.dnsflagday.net/2020/) value:
    /// large enough for most DNSSEC answers, small enough to avoid IP
    /// fragmentation on a path with a 1280-byte minimum MTU.
    pub const DEFAULT_PAYLOAD_SIZE: u16 = 1232;

    /// Smallest payload size a requester may advertise (RFC 6891 section 6.2.3).
    pub const MIN_PAYLOAD_SIZE: u16 = 512;

    /// The highest EDNS version this implementation understands. Zero is the
    /// only version ever defined; a query asking for more earns BADVERS and is
    /// told this number (RFC 6891 section 6.1.3).
    pub const SUPPORTED_VERSION: u8 = 0;

    /// A fresh EDNS record advertising `payload_size`, version 0, DO clear.
    pub fn new(payload_size: u16) -> Self {
        Self {
            payload_size,
            version: 0,
            dnssec_ok: false,
            options: &[],
        }
    }

    /// Read the OPT record starting at `start`.
    ///
    /// Returns the EDNS state and the offset just past the record.
    /// Read the OPT record at `start`.
    ///
    /// Returns the EDNS state, the upper eight bits of the response code (which
    /// belong to `Message`, not here), and the offset just past the record.
    pub(crate) fn parse(message: &'a [u8], start: usize) -> Result<(Self, u8, usize), ProtoError> {
        // RFC 6891 section 6.1.2: NAME MUST be 0, the root as a single byte.
        // Checking the byte rather than the parsed name matters: a compression
        // pointer that resolves to some earlier root byte is semantically the
        // root but is not the encoding the spec allows.
        if message.get(start) != Some(&0) {
            return Err(ProtoError::OptOwnerNameNotRoot { offset: start });
        }
        let after_name = start + 1;

        // TYPE, CLASS, TTL, RDLENGTH.
        let fields = message
            .get(after_name..after_name + 10)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: after_name,
                needed: 10,
                available: message.len().saturating_sub(after_name),
            })?;

        let payload_size = u16::from_be_bytes([fields[2], fields[3]]);
        let metadata = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
        let rdlength = u16::from_be_bytes([fields[8], fields[9]]) as usize;

        let options_start = after_name + 10;
        let options_end = options_start + rdlength;
        let options = message
            .get(options_start..options_end)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: options_start,
                needed: rdlength,
                available: message.len().saturating_sub(options_start),
            })?;
        validate_options(options, options_start)?;

        let edns = Self {
            payload_size,
            version: (metadata >> wire::VERSION_SHIFT) as u8,
            dnssec_ok: metadata & wire::DNSSEC_OK != 0,
            options,
        };
        let extended_rcode = (metadata >> wire::EXTENDED_RCODE_SHIFT) as u8;

        Ok((edns, extended_rcode, options_end))
    }

    /// Append this as an OPT record.
    /// Bytes this record occupies on the wire.
    ///
    /// The writer reserves this before it drops anything, because an OPT record
    /// is never dropped: it carries the payload size and the DO bit, which the
    /// peer needs to read a truncated answer and to retry.
    pub(crate) fn wire_len(&self) -> usize {
        // Root owner name, TYPE, CLASS, the metadata word, RDLENGTH, options.
        1 + 2 + 2 + 4 + 2 + self.options.len()
    }

    /// Write the OPT record, carrying `extended_rcode` in the metadata word.
    ///
    /// The bits are a parameter rather than a field because the response code is
    /// one twelve-bit value owned by `Message` (ADR-016); keeping a copy here
    /// would be a second place for it to disagree with itself.
    pub(crate) fn write_with_extended_rcode(
        &self,
        out: &mut Vec<u8>,
        extended_rcode: u8,
    ) -> Result<(), ProtoError> {
        out.push(0); // root owner name
        out.extend_from_slice(&RecordType::OPT.value().to_be_bytes());
        out.extend_from_slice(&self.payload_size.to_be_bytes());
        out.extend_from_slice(&self.metadata(extended_rcode).to_be_bytes());

        let rdlength =
            u16::try_from(self.options.len()).map_err(|_| ProtoError::SectionTooLong {
                section: Section::Additional,
                len: self.options.len(),
            })?;
        out.extend_from_slice(&rdlength.to_be_bytes());
        out.extend_from_slice(self.options);
        Ok(())
    }

    /// The 32-bit word that goes where a TTL goes. The reserved bits are always
    /// written as zero.
    fn metadata(&self, extended_rcode: u8) -> u32 {
        ((extended_rcode as u32) << wire::EXTENDED_RCODE_SHIFT)
            | ((self.version as u32) << wire::VERSION_SHIFT)
            | if self.dnssec_ok { wire::DNSSEC_OK } else { 0 }
    }

    /// Upper eight bits of the response code. Crate-private: `Message` owns the
    /// whole value.
    /// The largest UDP response we may actually send this peer: the smaller of
    /// what it advertised and what we are configured to send, never below the
    /// floor RFC 6891 sets.
    ///
    /// Both bounds are needed. A peer advertising less than 512 is raised to 512
    /// rather than rejected, because refusing would break a resolver over a
    /// detail that costs nothing to tolerate. A peer advertising 65535 is capped
    /// by `server_limit`, because its willingness to receive a large datagram
    /// says nothing about whether the path will carry one without fragmenting.
    pub fn effective_payload_size(&self, server_limit: u16) -> u16 {
        self.payload_size
            .min(server_limit)
            .max(Self::MIN_PAYLOAD_SIZE)
    }

    /// The options, in order, as code and value pairs.
    ///
    /// An option code we do not recognize is yielded unchanged rather than
    /// skipped or rejected (RFC 6891 section 6.1.2).
    pub fn options(&self) -> EdnsOptions<'a> {
        EdnsOptions {
            bytes: self.options,
            pos: 0,
        }
    }
}

/// Iterator over an OPT record's options.
pub struct EdnsOptions<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for EdnsOptions<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        // Validated on construction, so the lengths tile the payload exactly.
        let header = self.bytes.get(self.pos..self.pos + OPTION_HEADER_LEN)?;
        let code = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;

        let start = self.pos + OPTION_HEADER_LEN;
        let value = self.bytes.get(start..start + len)?;
        self.pos = start + len;
        Some((code, value))
    }
}

/// Options must tile the RDATA exactly, so the iterator above never has to
/// re-check.
fn validate_options(options: &[u8], start: usize) -> Result<(), ProtoError> {
    let mut pos = 0usize;
    while pos < options.len() {
        let header =
            options
                .get(pos..pos + OPTION_HEADER_LEN)
                .ok_or(ProtoError::MalformedEdnsOption {
                    offset: start + pos,
                })?;
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        pos = pos + OPTION_HEADER_LEN + len;
        if pos > options.len() {
            return Err(ProtoError::MalformedEdnsOption {
                offset: start + pos - len - OPTION_HEADER_LEN,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A real OPT record as `dig` sends it: root name, type 41, payload size
    /// 4096, no flags, no options. Every byte written by hand.
    const OPT: &[u8] = &[
        0x00, // root name
        0x00, 0x29, // TYPE 41
        0x10, 0x00, // CLASS: payload size 4096
        0x00, 0x00, 0x00, 0x00, // extended rcode 0, version 0, DO clear
        0x00, 0x00, // RDLENGTH 0
    ];

    #[test]
    fn the_type_number_is_forty_one() {
        assert_eq!(RecordType::OPT.value(), 41);
        assert_eq!(&OPT[1..3], &[0x00, 0x29]);
    }

    #[test]
    fn parses_a_real_opt_record() {
        let (edns, extended_rcode, end) = Edns::parse(OPT, 0).unwrap();
        assert_eq!(edns.payload_size, 4096);
        assert_eq!(edns.version, 0);
        assert!(!edns.dnssec_ok);
        assert_eq!(extended_rcode, 0);
        assert_eq!(edns.options().count(), 0);
        assert_eq!(end, OPT.len());
    }

    #[test]
    fn write_reproduces_the_input_bytes() {
        let (edns, extended_rcode, _) = Edns::parse(OPT, 0).unwrap();
        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(out, OPT);
    }

    /// The metadata word packs three fields plus reserved bits. Anchored by hand
    /// so a wrong shift cannot pass.
    #[test]
    fn the_metadata_word_packs_the_documented_bits() {
        let mut bytes = OPT.to_vec();
        // extended rcode 0xAB, version 0x01, DO set.
        bytes[5] = 0xAB;
        bytes[6] = 0x01;
        bytes[7] = 0x80;
        bytes[8] = 0x00;

        let (edns, extended_rcode, _) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(extended_rcode, 0xAB);
        assert_eq!(edns.version, 1);
        assert!(edns.dnssec_ok);

        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(&out[5..9], &[0xAB, 0x01, 0x80, 0x00]);
    }

    #[test]
    fn reserved_bits_are_written_as_zero() {
        let mut bytes = OPT.to_vec();
        bytes[7] = 0xFF; // DO plus reserved
        bytes[8] = 0xFF; // all reserved

        let (edns, extended_rcode, _) = Edns::parse(&bytes, 0).unwrap();
        assert!(edns.dnssec_ok);

        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(&out[7..9], &[0x80, 0x00], "only DO survives");
    }

    #[test]
    fn parses_options() {
        let mut bytes = OPT.to_vec();
        let options: &[u8] = &[
            0x00, 0x0A, 0x00, 0x02, 0xAA, 0xBB, // COOKIE, 2 bytes
            0x00, 0x0C, 0x00, 0x00, // PADDING, empty
        ];
        bytes[9] = 0x00;
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        let (edns, _, end) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(end, bytes.len());
        assert_eq!(
            edns.options().collect::<Vec<_>>(),
            vec![(10u16, &[0xAA, 0xBB][..]), (12u16, &[][..])]
        );
    }

    #[test]
    fn an_unknown_option_code_is_kept_rather_than_rejected() {
        let mut bytes = OPT.to_vec();
        let options: &[u8] = &[0xFF, 0xFE, 0x00, 0x01, 0x42];
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        let (edns, extended_rcode, _) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(
            edns.options().collect::<Vec<_>>(),
            vec![(0xFFFEu16, &[0x42][..])]
        );

        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(out, bytes, "an unknown option round-trips byte for byte");
    }

    #[test]
    fn rejects_an_option_that_overruns_its_rdata() {
        let mut bytes = OPT.to_vec();
        // Claims 10 bytes of value but supplies 1.
        let options: &[u8] = &[0x00, 0x0A, 0x00, 0x0A, 0x42];
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        assert!(matches!(
            Edns::parse(&bytes, 0).unwrap_err(),
            ProtoError::MalformedEdnsOption { .. }
        ));
    }

    #[test]
    fn rejects_a_truncated_option_header() {
        let mut bytes = OPT.to_vec();
        let options: &[u8] = &[0x00, 0x0A, 0x00]; // three bytes, needs four
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        assert!(matches!(
            Edns::parse(&bytes, 0).unwrap_err(),
            ProtoError::MalformedEdnsOption { .. }
        ));
    }

    /// RFC 6891 section 6.1.2: the owner name of an OPT record is the root and
    /// nothing else.
    #[test]
    fn rejects_an_owner_name_that_is_not_the_root() {
        let mut bytes = b"\x03com\x00".to_vec();
        bytes.extend_from_slice(&OPT[1..]);

        assert_eq!(
            Edns::parse(&bytes, 0).unwrap_err(),
            ProtoError::OptOwnerNameNotRoot { offset: 0 }
        );
    }

    #[test]
    fn rejects_a_truncated_record() {
        for len in 0..OPT.len() {
            assert!(Edns::parse(&OPT[..len], 0).is_err(), "length {len}");
        }
    }

    #[test]
    fn a_new_record_advertises_the_flag_day_default() {
        let edns = Edns::new(Edns::DEFAULT_PAYLOAD_SIZE);
        assert_eq!(edns.payload_size, 1232);
        assert_eq!(edns.version, 0);
        assert!(!edns.dnssec_ok);
        assert_eq!(edns.options().count(), 0);
    }

    /// A peer advertising less than the floor is treated as advertising the
    /// floor. Refusing would break resolution over a harmless detail.
    /// The size we may send is bounded on both sides: never below the RFC floor,
    /// never above what we are configured to emit.
    #[test]
    fn the_effective_size_is_bounded_at_both_ends() {
        const LIMIT: u16 = 1232;

        // Below the floor is raised, not rejected.
        assert_eq!(Edns::new(0).effective_payload_size(LIMIT), 512);
        assert_eq!(Edns::new(511).effective_payload_size(LIMIT), 512);

        // In range, the peer's number wins.
        assert_eq!(Edns::new(512).effective_payload_size(LIMIT), 512);
        assert_eq!(Edns::new(1000).effective_payload_size(LIMIT), 1000);

        // Above our configured limit, ours wins: a peer's willingness to receive
        // a large datagram says nothing about the path carrying one.
        assert_eq!(Edns::new(4096).effective_payload_size(LIMIT), LIMIT);
        assert_eq!(Edns::new(u16::MAX).effective_payload_size(LIMIT), LIMIT);

        // A server limit below the floor still cannot push us under it.
        assert_eq!(Edns::new(4096).effective_payload_size(0), 512);
    }

    /// RFC 6891 section 6.1.2 says NAME MUST be 0: the root written as a single
    /// zero byte. A compression pointer aimed at some earlier root byte is
    /// semantically the root, so a check that parsed the name and asked
    /// `is_root()` accepted it. The byte itself is what the spec constrains.
    #[test]
    fn rejects_a_compressed_owner_name_even_when_it_resolves_to_the_root() {
        // A root byte at offset 0 for the pointer to aim at, then an OPT record
        // whose owner name is that pointer rather than a literal zero.
        let mut bytes = vec![0x00];
        let opt_at = bytes.len();
        bytes.extend_from_slice(&[0xC0, 0x00]); // pointer to offset 0
        bytes.extend_from_slice(&RecordType::OPT.value().to_be_bytes());
        bytes.extend_from_slice(&1232u16.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());

        assert_eq!(
            Edns::parse(&bytes, opt_at).unwrap_err(),
            ProtoError::OptOwnerNameNotRoot { offset: opt_at }
        );
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let corpus: &[&[u8]] = &[
            b"",
            b"\x00",
            OPT,
            &[
                0x00, 0x00, 0x29, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            ],
            &[0xFF; 32],
        ];
        for bytes in corpus {
            for start in 0..=bytes.len() {
                let _ = Edns::parse(bytes, start);
            }
        }
    }
}
