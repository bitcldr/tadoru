//! The EDNS EXPIRE option ([RFC 7314](https://datatracker.ietf.org/doc/html/rfc7314)).
//!
//! It tells a secondary how long the copy of its source has left, so a chain of secondaries does
//! not serve a copy longer than the primary allows. A query carries it with no data. An answer of
//! a server that is authoritative for the zone carries it with four octets: a number of seconds.

/// The option code (RFC 7314 section 2).
pub const EXPIRE: u16 = 9;

/// One EDNS EXPIRE option, by the length of its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Expire {
    /// No data: a query asks for the expire timer (RFC 7314 section 2).
    Asked,
    /// Four octets in network byte order: the seconds that the copy of the sender has left
    /// (RFC 7314 section 3).
    Seconds(u32),
    /// A value of any other length, which the RFC does not define. The field is that length. Each
    /// caller ignores it: in a query it is no ask, and in an answer the timer follows the SOA. The
    /// writer never writes one, because it has no bytes to write.
    Other(u16),
}

impl Expire {
    /// Read the value of an option of code [`EXPIRE`]. Every length reads: a length that is
    /// neither 0 nor 4 is [`Expire::Other`].
    pub(crate) fn from_value(value: &[u8]) -> Self {
        match *value {
            [] => Self::Asked,
            [a, b, c, d] => Self::Seconds(u32::from_be_bytes([a, b, c, d])),
            // A value inside an OPT record is at most what its length field of 16 bits holds,
            // so the bound is never reached from the wire.
            _ => Self::Other(u16::try_from(value.len()).unwrap_or(u16::MAX)),
        }
    }

    /// The value of the option on the wire, or `None` for [`Expire::Other`], which is never
    /// written.
    pub(crate) fn to_value(self) -> Option<Vec<u8>> {
        match self {
            Self::Asked => Some(Vec::new()),
            Self::Seconds(seconds) => Some(seconds.to_be_bytes().to_vec()),
            Self::Other(_) => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{ClientSubnet, Edns, ExtendedError, InfoCode, Message};

    /// An OPT record with payload size 1232, no flags, and `options` as its RDATA. Every fixed
    /// byte written by hand.
    fn opt_with(options: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            0x00, // root name
            0x00, 0x29, // TYPE 41
            0x04, 0xd0, // CLASS: payload size 1232
            0x00, 0x00, 0x00, 0x00, // extended rcode 0, version 0, DO clear
        ];
        bytes.extend_from_slice(&u16::try_from(options.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(options);
        bytes
    }

    /// The options of `edns` on the wire, as the writer puts them in RDATA.
    fn option_bytes(edns: &Edns<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, 0).unwrap();
        out.split_off(11)
    }

    /// What the reader of the OPT record makes of `options`.
    fn read(options: &[u8]) -> Option<Expire> {
        let bytes = opt_with(options);
        let (edns, _, end) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(end, bytes.len());
        edns.expire()
    }

    /// Every byte by hand (RFC 7314 section 2): code 9, the length, and no data or four octets in
    /// network byte order.
    #[test]
    fn the_two_forms_are_written_as_the_rfc_draws_them() {
        let asked = Edns::new(1232).with_expire(Some(Expire::Asked));
        assert_eq!(option_bytes(&asked), [0x00, 0x09, 0x00, 0x00]);

        let seconds = Edns::new(1232).with_expire(Some(Expire::Seconds(0x0102_0304)));
        assert_eq!(
            option_bytes(&seconds),
            [0x00, 0x09, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04]
        );

        let mut whole = Vec::new();
        seconds.write_with_extended_rcode(&mut whole, 0).unwrap();
        assert_eq!(
            whole,
            [
                0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00,
                0x00, // root, OPT, 1232, flags
                0x00, 0x08, // RDLENGTH 8
                0x00, 0x09, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04,
            ]
        );
    }

    /// The reader takes the four octets in network byte order, so a high bit and a low bit land
    /// where they belong.
    #[test]
    fn the_seconds_are_read_in_network_byte_order() {
        assert_eq!(
            read(&[0x00, 0x09, 0x00, 0x04, 0x80, 0x00, 0x00, 0x01]),
            Some(Expire::Seconds(2_147_483_649))
        );
        assert_eq!(
            read(&[0x00, 0x09, 0x00, 0x04, 0x00, 0x09, 0x3a, 0x80]),
            Some(Expire::Seconds(604_800))
        );
        assert_eq!(read(&[0x00, 0x09, 0x00, 0x00]), Some(Expire::Asked));
    }

    /// Both forms survive the writer and the reader of the OPT record, at the bounds of a `u32`.
    #[test]
    fn both_forms_round_trip_through_the_opt_record() {
        for expire in [
            Expire::Asked,
            Expire::Seconds(0),
            Expire::Seconds(1),
            Expire::Seconds(604_800),
            Expire::Seconds(u32::MAX),
        ] {
            let edns = Edns::new(1232).with_expire(Some(expire));
            let mut bytes = Vec::new();
            edns.write_with_extended_rcode(&mut bytes, 0).unwrap();
            let (read, _, _) = Edns::parse(&bytes, 0).unwrap();
            assert_eq!(read.expire(), Some(expire));
            assert_eq!(read, edns, "{expire:?}");
        }
    }

    /// Both forms survive a whole message too: a query that asks, and the answer that says.
    #[test]
    fn both_forms_round_trip_through_a_message() {
        for (seed, expire) in [
            (QUERY_SOA_ASKED, Expire::Asked),
            (ANSWER_SOA_SECONDS, Expire::Seconds(604_800)),
        ] {
            let message = Message::parse(seed).unwrap();
            assert_eq!(message.edns.as_ref().unwrap().expire(), Some(expire));
            let mut written = Vec::new();
            message.write(&mut written).unwrap();
            assert_eq!(written, seed, "{expire:?}");
        }
    }

    /// Every length of a value, 0 to 65535: 0 is an ask, 4 is seconds, and each other length is
    /// `Other` with that length.
    #[test]
    fn each_other_length_reads_as_other() {
        let zeros = vec![0u8; usize::from(u16::MAX)];
        for len in 0..=usize::from(u16::MAX) {
            let expected = match len {
                0 => Expire::Asked,
                4 => Expire::Seconds(0),
                other => Expire::Other(u16::try_from(other).unwrap()),
            };
            assert_eq!(Expire::from_value(&zeros[..len]), expected, "length {len}");
        }
        // A value longer than an option holds cannot come from the wire, and reads as the bound.
        assert_eq!(
            Expire::from_value(&vec![0u8; 70_000]),
            Expire::Other(u16::MAX)
        );
    }

    /// The same lengths inside an OPT record: the ones beside 0 and 4, and the longest value that
    /// fits in RDATA beside its header.
    #[test]
    fn the_reader_of_the_opt_record_reads_each_other_length() {
        for len in [1u16, 2, 3, 5, 8, 65_531] {
            let mut options = vec![0x00, 0x09];
            options.extend_from_slice(&len.to_be_bytes());
            options.resize(4 + usize::from(len), 0xab);
            assert_eq!(read(&options), Some(Expire::Other(len)), "length {len}");
        }
    }

    /// A value that claims more octets than its RDATA holds is the error of every option, and the
    /// record does not read.
    #[test]
    fn an_option_past_its_rdata_does_not_read() {
        let bytes = opt_with(&[0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x01]);
        assert!(matches!(
            Edns::parse(&bytes, 0).unwrap_err(),
            crate::ProtoError::MalformedEdnsOption { offset: 11 }
        ));
    }

    /// A record with no option of code 9 has no EXPIRE, even beside options of other codes.
    #[test]
    fn a_record_with_no_option_of_code_nine_has_none() {
        assert_eq!(read(&[]), None);
        assert_eq!(
            read(&[
                0x00, 0x08, 0x00, 0x00, // code 8, empty
                0x00, 0x0a, 0x00, 0x04, 0x00, 0x09, 0x00,
                0x00, // COOKIE whose bytes look like it
            ]),
            None
        );
    }

    /// An `Other` writes no option, as `None` does, and removes one that was there. So a caller
    /// that hands back what it read never writes a length the RFC does not define.
    #[test]
    fn an_other_length_is_never_written() {
        let asked = Edns::new(1232).with_expire(Some(Expire::Asked));
        for other in [0u16, 3, 4, 5] {
            let written = asked.clone().with_expire(Some(Expire::Other(other)));
            assert_eq!(option_bytes(&written), [] as [u8; 0], "length {other}");
        }
        let bytes = opt_with(&[0x00, 0x09, 0x00, 0x03, 0x01, 0x02, 0x03]);
        let (edns, _, _) = Edns::parse(&bytes, 0).unwrap();
        let kept = edns.expire();
        assert_eq!(kept, Some(Expire::Other(3)));
        assert_eq!(option_bytes(&edns.with_expire(kept)), [] as [u8; 0]);
    }

    /// The option beside the others: it reads among them, a new one replaces it and goes last,
    /// `None` removes it, and each other option keeps its bytes and its order. The setters of the
    /// other options leave it in its place.
    #[test]
    fn the_option_sits_beside_the_other_options() {
        let bytes = opt_with(&[
            0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
            0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x0e, 0x10, // EXPIRE 3600
            0x00, 0x0f, 0x00, 0x02, 0x00, 0x03, // EDE 3
            0x00, 0x0c, 0x00, 0x00, // PADDING
        ]);
        let (edns, _, _) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(edns.expire(), Some(Expire::Seconds(3600)));
        assert_eq!(edns.extended_errors().count(), 1);

        let replaced = edns.clone().with_expire(Some(Expire::Asked));
        assert_eq!(
            option_bytes(&replaced),
            [
                0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
                0x00, 0x0f, 0x00, 0x02, 0x00, 0x03, // EDE 3
                0x00, 0x0c, 0x00, 0x00, // PADDING
                0x00, 0x09, 0x00, 0x00, // EXPIRE, asked
            ]
        );
        assert_eq!(
            option_bytes(&edns.clone().with_expire(None)),
            [
                0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
                0x00, 0x0f, 0x00, 0x02, 0x00, 0x03, // EDE 3
                0x00, 0x0c, 0x00, 0x00, // PADDING
            ]
        );

        let subnet = ClientSubnet::new("192.0.2.77".parse().unwrap(), 24);
        let others = edns
            .with_client_subnet(Some(&subnet))
            .with_extended_errors(&[ExtendedError::new(InfoCode::new(18))])
            .with_padding(2);
        assert_eq!(others.expire(), Some(Expire::Seconds(3600)));
        assert_eq!(
            option_bytes(&others),
            [
                0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
                0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x0e, 0x10, // EXPIRE 3600
                0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 0x18, 0x00, 0xc0, 0x00, 0x02, // ECS
                0x00, 0x0f, 0x00, 0x02, 0x00, 0x12, // EDE 18
                0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, // PADDING
            ]
        );
    }

    /// Two options of code 9: the first is the one that counts, and a new one replaces both.
    #[test]
    fn the_first_option_of_the_code_counts() {
        let bytes = opt_with(&[
            0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 0x3c, // EXPIRE 60
            0x00, 0x09, 0x00, 0x00, // EXPIRE, asked
        ]);
        let (edns, _, _) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(edns.expire(), Some(Expire::Seconds(60)));
        assert_eq!(
            option_bytes(&edns.with_expire(Some(Expire::Seconds(7)))),
            [0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 0x07]
        );
    }

    /// A query of `example.com. SOA`, ID 0x1234, RD clear, with an OPT record of payload size 1232
    /// that asks for EXPIRE.
    const QUERY_SOA_ASKED: &[u8] = &[
        0x12, 0x34, 0x00, 0x00, // ID, a query with RD clear
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // one question, one additional
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, // name
        0x00, 0x06, 0x00, 0x01, // SOA, IN
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, // OPT, RDLENGTH 4
        0x00, 0x09, 0x00, 0x00, // EXPIRE, asked
    ];

    /// The answer to it with AA set: the SOA of `example.com.`, whose names point at the question,
    /// and EXPIRE of 604800 seconds.
    const ANSWER_SOA_SECONDS: &[u8] = &[
        0x12, 0x34, 0x84, 0x00, // ID, a response with AA
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x01, // one question, one answer, one additional
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, // name
        0x00, 0x06, 0x00, 0x01, // SOA, IN
        0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01, // the question name, SOA, IN
        0x00, 0x00, 0x0e, 0x10, 0x00, 0x20, // TTL 3600, RDLENGTH 32
        0x02, b'n', b's', 0xc0, 0x0c, // MNAME ns.example.com.
        0x04, b'h', b'o', b's', b't', 0xc0, 0x0c, // RNAME host.example.com.
        0x00, 0x00, 0x00, 0x2a, // SERIAL 42
        0x00, 0x00, 0x0e, 0x10, // REFRESH 3600
        0x00, 0x00, 0x03, 0x84, // RETRY 900
        0x00, 0x09, 0x3a, 0x80, // EXPIRE 604800
        0x00, 0x00, 0x01, 0x2c, // MINIMUM 300
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, // OPT, RDLENGTH 8
        0x00, 0x09, 0x00, 0x04, 0x00, 0x09, 0x3a, 0x80, // EXPIRE 604800
    ];

    /// A query of `example.com. SOA` whose OPT record holds a COOKIE, an EXPIRE of three octets, an
    /// EDNS Client Subnet and a padding option.
    const QUERY_OTHER_BESIDE: &[u8] = &[
        0x56, 0x78, 0x00, 0x00, // ID, a query with RD clear
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // one question, one additional
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, // name
        0x00, 0x06, 0x00, 0x01, // SOA, IN
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, // OPT, RDLENGTH 34
        0x00, 0x0a, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, // COOKIE, client part
        0x00, 0x09, 0x00, 0x03, 0x00, 0x00, 0x01, // EXPIRE of three octets
        0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 0x18, 0x00, 0xc0, 0x00, 0x02, // ECS 192.0.2.0/24
        0x00, 0x0c, 0x00, 0x00, // PADDING
    ];

    /// The seeds of EDNS EXPIRE for the fuzz target `message_parse`, which reads every OPT record
    /// of the wire. Each one reads as its comment says. Written by
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
    #[test]
    fn seeds_for_the_message_parse_target() {
        let seeds = [
            ("expire_query_asked", QUERY_SOA_ASKED, Expire::Asked),
            (
                "expire_answer_seconds",
                ANSWER_SOA_SECONDS,
                Expire::Seconds(604_800),
            ),
            ("expire_other_beside", QUERY_OTHER_BESIDE, Expire::Other(3)),
        ];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/message_parse");
        for (label, bytes, expire) in seeds {
            let message = Message::parse(bytes).expect(label);
            assert_eq!(
                message.edns.as_ref().unwrap().expire(),
                Some(expire),
                "{label}"
            );
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::write(dir.join(label), bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
            );
        }
    }
}
