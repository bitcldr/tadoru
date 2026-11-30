#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// A message of one DNAME record at the root owner, with `payload` as its data, and the range of
/// that data.
fn dname_message(payload: &[u8]) -> (Vec<u8>, Range<usize>) {
    let mut bytes = vec![0];
    bytes.extend_from_slice(&RecordType::DNAME.value().to_be_bytes());
    bytes.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
    let length = u16::try_from(payload.len()).unwrap();
    bytes.extend_from_slice(&length.to_be_bytes());
    let start = bytes.len();
    bytes.extend_from_slice(payload);
    let end = bytes.len();
    (bytes, start..end)
}

/// A payload that does not read as its type stays opaque data of that type, byte for byte, and
/// the strict reader of the generic form refuses it.
fn assert_opaque(rtype: RecordType, payload: &[u8]) {
    let parsed = RData::parse(payload, rtype, 0..payload.len()).unwrap();
    let RData::Unknown(unknown) = &parsed else {
        panic!("{rtype} {payload:?} read as {parsed:?}");
    };
    assert_eq!((unknown.record_type(), unknown.data()), (rtype, payload));
    assert!(RData::parse_as_type(payload, rtype, 0..payload.len()).is_err());
    let mut out = Vec::new();
    parsed.write(&mut out);
    assert_eq!(out, payload, "{rtype} goes back out as it came");
}

/// A HINFO is two character strings that fill the payload. A byte past them, or a string cut
/// short, stays opaque.
#[test]
fn a_hinfo_is_two_strings_that_fill_the_payload() {
    let payload = b"\x03ARM\x05Linux";
    let parsed = RData::parse(payload, RecordType::HINFO, 0..payload.len()).unwrap();
    let RData::Hinfo(hinfo) = &parsed else {
        panic!("{parsed:?}");
    };
    assert_eq!((hinfo.cpu(), hinfo.os()), (&b"ARM"[..], &b"Linux"[..]));
    let mut out = Vec::new();
    parsed.write(&mut out);
    assert_eq!(out, payload);

    assert_opaque(RecordType::HINFO, b"\x03ARM\x05Linux\x00");
    assert_opaque(RecordType::HINFO, b"\x03ARM");
}

/// An RP whose second name is a pointer to the first reads, and goes out with both names in
/// full (RFC 3597 section 4).
#[test]
fn a_compressed_rp_reads_and_goes_out_in_full() {
    // `admin.example.` at offset 0, then the RP payload: `x` and a pointer to `example.`.
    let mut message = b"\x05admin\x07example\x00".to_vec();
    let start = message.len();
    message.extend_from_slice(b"\x01x\xC0\x06\xC0\x00");
    let parsed = RData::parse(&message, RecordType::RP, start..message.len()).unwrap();
    let name = |text: &str| Name::from_text(text).unwrap();
    assert_eq!(
        parsed,
        RData::Rp(Rp {
            mailbox: name("x.example"),
            text: name("admin.example"),
        })
    );
    let mut out = Vec::new();
    parsed.write(&mut out);
    assert_eq!(out, b"\x01x\x07example\x00\x05admin\x07example\x00");
}

/// An APL reads item by item, and an item from upstream that breaks a rule of its type still
/// reads and goes back out as it came. A length past the payload stays opaque.
#[test]
fn an_apl_reads_item_by_item() {
    let payload = [
        0, 1, 21, 3, 192, 168, 32, 0, 1, 28, 0x84, 192, 168, 38, 0, 0, 3, 8, 1, 1,
    ];
    let parsed = RData::parse(&payload, RecordType::APL, 0..payload.len()).unwrap();
    let RData::Apl(apl) = &parsed else {
        panic!("{parsed:?}");
    };
    assert_eq!(apl.items().len(), 3);
    assert!(apl.items()[1].negated());
    assert_eq!(apl.items()[2].family(), 3);
    let mut out = Vec::new();
    parsed.write(&mut out);
    assert_eq!(out, payload);

    assert_opaque(RecordType::APL, &[0, 1, 21, 3, 192, 168]);
    assert_eq!(
        RData::parse(&[], RecordType::APL, 0..0).unwrap(),
        RData::Apl(Apl::default())
    );
}

/// A CAA, a TLSA, an SSHFP and a URI cut short stay opaque, and so does a CAA whose tag runs
/// past the payload.
#[test]
fn a_catalog_payload_out_of_shape_stays_opaque() {
    assert_opaque(RecordType::CAA, b"\x00");
    assert_opaque(RecordType::CAA, b"\x00\x09issue");
    assert_opaque(RecordType::TLSA, b"\x03\x01");
    assert_opaque(RecordType::SSHFP, b"\x04");
    assert_opaque(RecordType::URI, b"\x00\x0a\x00");
    assert_opaque(RecordType::HINFO, b"");
}

/// A range outside the message is no payload, so it is an error for a type that falls back to
/// opaque data as for any other.
#[test]
fn a_range_outside_the_message_is_refused_for_every_type() {
    let message = b"\x03\x01\x01";
    for rtype in [RecordType::TLSA, RecordType::A, RecordType::DNAME] {
        assert!(
            RData::parse(message, rtype, 1..9).is_err(),
            "{rtype} past the end"
        );
    }
}

/// The types that kept a layout before they had a variant are refused when out of shape, as
/// they were then, because a name in them can hold a pointer.
#[test]
fn an_rp_or_a_naptr_out_of_shape_is_refused() {
    let rp = b"\x01x\x00\x01";
    assert!(RData::parse(rp, RecordType::RP, 0..rp.len()).is_err());
    let naptr = b"\x00\x0a\x00\x0a\x01S";
    assert!(RData::parse(naptr, RecordType::NAPTR, 0..naptr.len()).is_err());
}

/// A DHCID of any length is a DHCID, the empty one included, because a DNS server treats the
/// data as opaque (RFC 4701 section 3.1). The bytes go back out as they came.
#[test]
fn a_dhcid_of_any_length_is_typed() {
    for payload in [&[0x00, 0x02, 0x01, 0xAB][..], &[0x00, 0x02][..], &[][..]] {
        let parsed = RData::parse(payload, RecordType::DHCID, 0..payload.len()).unwrap();
        assert_eq!(parsed, RData::Dhcid(Dhcid::new(payload)));
        let mut out = Vec::new();
        parsed.write(&mut out);
        assert_eq!(out, payload);
    }
}

#[test]
fn a_dname_of_one_name_in_full_is_typed() {
    let (message, range) = dname_message(b"\x07example\x03net\x00");
    let rdata = RData::parse(&message, RecordType::DNAME, range).unwrap();
    assert_eq!(
        rdata,
        RData::Dname(Name::from_text("example.net.").unwrap())
    );
    assert_eq!(rdata.record_type(), RecordType::DNAME);
    let mut out = Vec::new();
    rdata.write(&mut out);
    assert_eq!(out, b"\x07example\x03net\x00");
}

#[test]
fn a_dname_that_is_not_one_name_stays_opaque() {
    // A byte after the name, and a label that runs past the payload.
    for payload in [&b"\x03net\x00\x00"[..], b"\x05net\x00"] {
        let (message, range) = dname_message(payload);
        let rdata = RData::parse(&message, RecordType::DNAME, range).unwrap();
        let RData::Unknown(unknown) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(unknown.record_type(), RecordType::DNAME);
        assert_eq!(unknown.data(), payload);
    }
}

/// RFC 6672 section 2.5 forbids a compressed target, but one is read all the same, as for SRV.
/// Kept as bytes, the pointer would aim at another name in the message that carries it on.
#[test]
fn a_compressed_dname_target_is_read_and_written_in_full() {
    let mut message = b"\x07example\x03com\x00".to_vec();
    message.extend_from_slice(&RecordType::DNAME.value().to_be_bytes());
    message.extend_from_slice(&[0, 1, 0, 0, 1, 44, 0, 6]);
    let start = message.len();
    message.extend_from_slice(b"\x03sub\xC0\x00");
    let rdata = RData::parse(&message, RecordType::DNAME, start..message.len()).unwrap();
    assert_eq!(
        rdata,
        RData::Dname(Name::from_text("sub.example.com.").unwrap())
    );
    let mut out = Vec::new();
    rdata.write(&mut out);
    assert_eq!(out, b"\x03sub\x07example\x03com\x00");
}

/// A pointer that does not read is refused, as in any name. Kept as bytes, it reads as a name
/// in another message, and the record changes what it means on the way. Found by the fuzz
/// target `write_within`.
#[test]
fn a_dname_whose_pointer_does_not_read_is_refused() {
    // A pointer that aims at itself, a label before a pointer that does, and a pointer that
    // reads, with a byte after it.
    for payload in [&b"\xC0\x0B"[..], b"\x01a\xC0\x0B", b"\xC0\x00\xFF"] {
        let (message, range) = dname_message(payload);
        assert!(
            RData::parse(&message, RecordType::DNAME, range).is_err(),
            "{payload:?}"
        );
    }
}

#[test]
fn a_dname_cannot_be_built_as_opaque_data() {
    assert!(UnknownRdata::new(RecordType::DNAME, b"\x03net\x00").is_none());
}

/// Wraps a payload in a buffer and parses it, mimicking a record whose
/// RDATA starts at `offset`.
fn parse_at(
    message: &[u8],
    rtype: RecordType,
    start: usize,
    len: usize,
) -> Result<RData<'_>, ProtoError> {
    RData::parse(message, rtype, start..start + len)
}

fn parse(rtype: RecordType, payload: &[u8]) -> Result<RData<'_>, ProtoError> {
    RData::parse(payload, rtype, 0..payload.len())
}

// ---- addresses ----

#[test]
fn parses_an_a_record() {
    let rdata = parse(RecordType::A, &[93, 184, 216, 34]).unwrap();
    assert_eq!(rdata, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
    assert_eq!(rdata.record_type(), RecordType::A);
}

#[test]
fn parses_an_aaaa_record() {
    // 2606:2800:220:1:248:1893:25c8:1946
    let payload = [
        0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19,
        0x46,
    ];
    let rdata = parse(RecordType::AAAA, &payload).unwrap();
    assert_eq!(
        rdata,
        RData::Aaaa("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())
    );
}

#[test]
fn rejects_an_a_record_of_the_wrong_size() {
    // Three bytes: too short.
    assert_eq!(
        parse(RecordType::A, &[1, 2, 3]).unwrap_err(),
        ProtoError::UnexpectedEnd {
            offset: 0,
            needed: 4,
            available: 3,
        }
    );

    // Five bytes: the address parses, then a byte is left over.
    assert_eq!(
        parse(RecordType::A, &[1, 2, 3, 4, 5]).unwrap_err(),
        ProtoError::RdataLengthMismatch {
            offset: 0,
            declared: 5,
            used: 4,
        }
    );
}

// ---- names in RDATA ----

#[test]
fn parses_a_cname_record() {
    let rdata = parse(RecordType::CNAME, b"\x07example\x03com\x00").unwrap();
    match rdata {
        RData::Cname(name) => assert_eq!(name.to_string(), "example.com."),
        other => panic!("expected CNAME, got {other:?}"),
    }
}

/// The case the two-bound design exists for: a name inside RDATA whose
/// pointer aims at the question section, outside the payload.
#[test]
fn follows_a_compression_pointer_out_of_the_payload() {
    // Offsets mirror a real response: a 12-byte header, the QNAME at 12,
    // then a record whose RDATA is a pointer back to it.
    let mut message = vec![0u8; 12];
    message.extend_from_slice(b"\x07example\x03com\x00"); // 12..25
    let rdata_start = message.len(); // 25
    message.extend_from_slice(b"\x04mail\xC0\x0C"); // 25..32

    let rdata = parse_at(&message, RecordType::NS, rdata_start, 7).unwrap();
    match rdata {
        RData::Ns(name) => assert_eq!(name.to_string(), "mail.example.com."),
        other => panic!("expected NS, got {other:?}"),
    }
}

#[test]
fn rejects_a_name_that_overruns_its_payload() {
    // The name needs 13 bytes but RDLENGTH claims 5. The bytes exist in the
    // message, so only the payload bound catches this. The error names the
    // offending label rather than the whole name, because reading stops at
    // the boundary instead of running past it and failing later.
    let message = b"\x07example\x03com\x00".to_vec();
    assert_eq!(
        parse_at(&message, RecordType::CNAME, 0, 5).unwrap_err(),
        ProtoError::UnexpectedEnd {
            offset: 0,
            needed: 8,
            available: 5,
        }
    );
}

/// A lying length byte must not consume the following record's bytes. Here
/// the next record begins with a reserved label type. A name parser that read
/// past the payload lets those bytes decide the error, not the boundary.
#[test]
fn a_name_cannot_read_into_the_next_record() {
    let mut message = Vec::new();
    message.extend_from_slice(b"\x09toolong"); // claims 9, supplies 7
    let declared = message.len();
    message.extend_from_slice(b"\x40\x00\x00"); // next record: reserved type byte

    let error = RData::parse(&message, RecordType::PTR, 0..declared).unwrap_err();
    assert_eq!(
        error,
        ProtoError::UnexpectedEnd {
            offset: 0,
            needed: 10,
            available: declared,
        },
        "the payload bound must decide the error, not the next record"
    );
}

/// Fixed-size fields must stop at the declared end even when more bytes
/// follow in the message.
#[test]
fn a_fixed_field_stops_at_the_declared_end() {
    let message = [93, 184, 216, 34, 0xFF, 0xFF, 0xFF, 0xFF];
    let rdata = parse_at(&message, RecordType::A, 0, 4).unwrap();
    assert_eq!(rdata, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
}

#[test]
fn parses_an_mx_record_with_a_compressed_exchange() {
    let mut message = vec![0u8; 12];
    message.extend_from_slice(b"\x07example\x03com\x00"); // 12..25
    let rdata_start = message.len();
    message.extend_from_slice(b"\x00\x0A\x04mail\xC0\x0C"); // preference 10 + name

    let rdata = parse_at(&message, RecordType::MX, rdata_start, 9).unwrap();
    match rdata {
        RData::Mx {
            preference,
            exchange,
        } => {
            assert_eq!(preference, 10);
            assert_eq!(exchange.to_string(), "mail.example.com.");
        }
        other => panic!("expected MX, got {other:?}"),
    }
}

#[test]
fn parses_an_soa_record() {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"\x03ns1\x07example\x03com\x00");
    payload.extend_from_slice(b"\x05admin\x07example\x03com\x00");
    for field in [2026082801u32, 7200, 3600, 1209600, 300] {
        payload.extend_from_slice(&field.to_be_bytes());
    }

    let rdata = parse(RecordType::SOA, &payload).unwrap();
    match rdata {
        RData::Soa(soa) => {
            assert_eq!(soa.mname.to_string(), "ns1.example.com.");
            assert_eq!(soa.rname.to_string(), "admin.example.com.");
            assert_eq!(soa.serial, 2026082801);
            assert_eq!(soa.refresh, 7200);
            assert_eq!(soa.retry, 3600);
            assert_eq!(soa.expire, 1209600);
            assert_eq!(soa.minimum, 300);
        }
        other => panic!("expected SOA, got {other:?}"),
    }
}

#[test]
fn parses_an_srv_record() {
    // priority 10, weight 60, port 5201, target sip.example.com
    let mut payload = vec![0x00, 0x0A, 0x00, 0x3C, 0x14, 0x51];
    payload.extend_from_slice(b"\x03sip\x07example\x03com\x00");

    let rdata = parse(RecordType::SRV, &payload).unwrap();
    match rdata {
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            assert_eq!(priority, 10);
            assert_eq!(weight, 60);
            assert_eq!(port, 5201);
            assert_eq!(target.to_string(), "sip.example.com.");
        }
        other => panic!("expected SRV, got {other:?}"),
    }
}

// ---- text ----

#[test]
fn parses_a_txt_record_with_one_string() {
    let rdata = parse(RecordType::TXT, b"\x0Bhello world").unwrap();
    match rdata {
        RData::Txt(txt) => {
            assert_eq!(
                txt.strings().collect::<Vec<_>>(),
                vec![b"hello world".as_slice()]
            );
        }
        other => panic!("expected TXT, got {other:?}"),
    }
}

#[test]
fn parses_a_txt_record_with_several_strings() {
    // Long TXT values arrive split into 255-byte pieces, so several strings
    // in one record is normal, not exotic.
    let rdata = parse(RecordType::TXT, b"\x03one\x03two\x00\x05three").unwrap();
    match rdata {
        RData::Txt(txt) => assert_eq!(
            txt.strings().collect::<Vec<_>>(),
            vec![
                b"one".as_slice(),
                b"two".as_slice(),
                b"".as_slice(),
                b"three".as_slice()
            ]
        ),
        other => panic!("expected TXT, got {other:?}"),
    }
}

#[test]
fn rejects_an_empty_txt_record() {
    // RFC 1035 section 3.3.14 requires at least one string. A single zero
    // byte is an empty string and is legal; no bytes at all is not.
    assert!(parse(RecordType::TXT, b"").is_err());
    assert!(parse(RecordType::TXT, b"\x00").is_ok());
}

#[test]
fn rejects_a_txt_string_that_overruns_the_payload() {
    // Claims 10 bytes, supplies 3.
    assert_eq!(
        parse(RecordType::TXT, b"\x0Aabc").unwrap_err(),
        ProtoError::UnexpectedEnd {
            offset: 1,
            needed: 10,
            available: 3,
        }
    );
}

// ---- unknown types (RFC 3597) ----

/// The reason these obsolete types are parsed at all. Their names must be
/// decompressed on read, so that moving the record on write cannot carry a
/// stale pointer with it (RFC 3597 section 4).
#[test]
fn legacy_mail_names_are_decompressed_rather_than_copied() {
    for rtype in [
        RecordType::MD,
        RecordType::MF,
        RecordType::MB,
        RecordType::MG,
        RecordType::MR,
    ] {
        let mut message = vec![0u8; 12];
        message.extend_from_slice(b"\x07example\x03com\x00"); // 12..25
        let start = message.len();
        message.extend_from_slice(b"\x04mail\xC0\x0C");

        let rdata = parse_at(&message, rtype, start, 7)
            .unwrap_or_else(|error| panic!("{rtype} failed: {error}"));

        match &rdata {
            RData::MailName(mail) => {
                assert_eq!(mail.record_type(), rtype);
                assert_eq!(mail.name().to_string(), "mail.example.com.");
            }
            other => panic!("expected MailName for {rtype}, got {other:?}"),
        }

        // Writing expands it, so no pointer travels to the new offset.
        let mut out = Vec::new();
        rdata.write(&mut out);
        assert_eq!(out, b"\x04mail\x07example\x03com\x00");
    }
}

#[test]
fn minfo_carries_two_names() {
    let payload = b"\x05admin\x03com\x00\x06errors\x03com\x00";
    let rdata = parse(RecordType::MINFO, payload).unwrap();

    match &rdata {
        RData::Minfo { rmailbx, emailbx } => {
            assert_eq!(rmailbx.to_string(), "admin.com.");
            assert_eq!(emailbx.to_string(), "errors.com.");
        }
        other => panic!("expected MINFO, got {other:?}"),
    }
    assert_eq!(rdata.record_type(), RecordType::MINFO);

    let mut out = Vec::new();
    rdata.write(&mut out);
    assert_eq!(out, payload);
}

#[test]
fn mail_name_refuses_types_that_are_not_single_name_mail_records() {
    assert!(MailName::new(RecordType::MD, Name::root()).is_some());
    assert!(MailName::new(RecordType::MR, Name::root()).is_some());
    // MINFO has two names, so it is not one of these.
    assert!(MailName::new(RecordType::MINFO, Name::root()).is_none());
    assert!(MailName::new(RecordType::A, Name::root()).is_none());
    assert!(MailName::new(RecordType::new(64000), Name::root()).is_none());
}

/// These types now have typed variants, so they must not be wrappable as
/// opaque payloads any more.
#[test]
fn unknown_refuses_the_legacy_mail_types() {
    for rtype in [
        RecordType::MD,
        RecordType::MF,
        RecordType::MB,
        RecordType::MG,
        RecordType::MR,
        RecordType::MINFO,
    ] {
        assert!(UnknownRdata::new(rtype, b"").is_none(), "{rtype}");
    }
}

#[test]
fn preserves_an_unknown_type_verbatim() {
    let payload = b"\xDE\xAD\xBE\xEF";
    let rtype = RecordType::new(64000);
    let rdata = parse(rtype, payload).unwrap();

    match &rdata {
        RData::Unknown(unknown) => {
            assert_eq!(unknown.record_type(), rtype);
            assert_eq!(unknown.data(), payload.as_slice());
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    assert_eq!(rdata.record_type(), rtype);

    let mut out = Vec::new();
    rdata.write(&mut out);
    assert_eq!(
        out, payload,
        "an unknown type must round-trip byte for byte"
    );
}

/// `Unknown` must not carry a payload for a type we parse. Left constructible,
/// it lets outside code build an `Unknown` that claims to be an A record with
/// one byte of data, and `write` emits it.
#[test]
fn unknown_refuses_types_that_have_a_typed_variant() {
    for rtype in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::NS,
        RecordType::CNAME,
        RecordType::PTR,
        RecordType::SOA,
        RecordType::MX,
        RecordType::TXT,
        RecordType::SRV,
    ] {
        assert!(
            UnknownRdata::new(rtype, b"\x01").is_none(),
            "{rtype} has a typed variant and must not be wrappable as Unknown"
        );
    }

    assert!(UnknownRdata::new(RecordType::new(64000), b"").is_some());
}

#[test]
fn unknown_refuses_question_only_types() {
    for rtype in [RecordType::AXFR, RecordType::IXFR, RecordType::ANY] {
        assert!(
            UnknownRdata::new(rtype, b"").is_none(),
            "{rtype} may only appear in a question"
        );
    }
}

/// A question-only type as a record's type is malformed, not merely unknown.
/// Preserving it lets a peer inject data that we later treat as zone or cache
/// content.
#[test]
fn rejects_question_only_types_as_records() {
    for rtype in [
        RecordType::IXFR,
        RecordType::AXFR,
        RecordType::new(253), // MAILB
        RecordType::new(254), // MAILA
        RecordType::ANY,
    ] {
        assert_eq!(
            parse(rtype, b"").unwrap_err(),
            ProtoError::QuestionOnlyRecordType { offset: 0, rtype },
            "{rtype} must be rejected"
        );
    }
}

/// `TxtData` and `UnknownRdata` hold a `Cow` so a payload can outlive the
/// packet. The common case must still borrow: a parse that allocated for
/// every payload would pay `into_owned`'s cost on every query, including
/// the ones that never need it.
#[test]
fn a_parsed_payload_borrows_the_packet() {
    let message = b"\x05hello";
    match RData::parse(message, RecordType::TXT, 0..message.len()).unwrap() {
        RData::Txt(txt) => assert!(matches!(txt.bytes, Cow::Borrowed(_))),
        other => panic!("expected TXT, got {other:?}"),
    }

    let opaque = b"\xAA\xBB\xCC";
    match RData::parse(opaque, RecordType::new(64000), 0..opaque.len()).unwrap() {
        RData::Unknown(unknown) => assert!(matches!(unknown.data, Cow::Borrowed(_))),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

/// A payload with no pointer is left exactly as it arrived.
#[test]
fn a_legacy_payload_without_pointers_is_left_alone() {
    const RT: u16 = 21;
    let payload = b"\x00\x0a\x04host\x03com\x00";
    let mut message = vec![0u8; 4];
    message.extend_from_slice(payload);

    let rdata =
        RData::parse(&message, RecordType::new(RT), 4..message.len()).expect("a valid RT payload");
    match rdata {
        RData::Unknown(unknown) => assert_eq!(unknown.data(), payload),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

/// The public constructor holds the same line as the parser. A payload built
/// here has no message around it, so a pointer in it points at nothing.
#[test]
fn the_constructor_refuses_a_legacy_payload_it_cannot_read() {
    const PX: u16 = 26;
    let px = RecordType::new(PX);

    assert!(
        UnknownRdata::new(px, b"\x00\x0a\x00\x00").is_some(),
        "a preference and two root names are a valid PX payload"
    );
    assert!(
        UnknownRdata::new(px, b"").is_none(),
        "a PX payload needs a preference and two names"
    );
    assert!(
        UnknownRdata::new(px, b"\x00\x0a\x00\xc0\x00").is_none(),
        "a pointer here points at nothing"
    );
    assert!(
        UnknownRdata::new(px, b"\x00\x0a\x00\x00\xff").is_none(),
        "bytes left over mean we read it wrong"
    );

    // A type with no layout keeps taking anything.
    assert!(UnknownRdata::new(RecordType::new(64000), b"\xc0\x00").is_some());
}

/// A payload that does not match its layout is malformed, not opaque.
/// Keeping bytes we could not read would keep any pointer among them, and
/// that pointer means one thing here and something else in the message we
/// write.
#[test]
fn a_legacy_payload_that_does_not_match_its_layout_is_refused() {
    const RT: u16 = 21;
    // RT is a preference and one name. This has bytes left over after the
    // name, so the layout does not hold.
    let payload = b"\x00\x0a\x04host\x03com\x00\xff\xff";
    let mut message = vec![0u8; 4];
    message.extend_from_slice(payload);

    assert!(RData::parse(&message, RecordType::new(RT), 4..message.len()).is_err());
}

/// A type outside the RFC 3597 section 4 list keeps its bytes whatever they
/// hold. We cannot know where a name sits in it, so there is nothing to
/// read wrongly.
#[test]
fn an_unlisted_type_is_still_opaque() {
    let payload = b"\xc0\x00\xff\xff";
    let mut message = vec![0u8; 4];
    message.extend_from_slice(payload);

    let rdata = RData::parse(&message, RecordType::new(64000), 4..message.len())
        .expect("an opaque payload is always valid");
    match rdata {
        RData::Unknown(unknown) => assert_eq!(unknown.data(), payload),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

/// NAPTR puts three character strings between its numbers and its name, so
/// the name is not at a fixed offset. A compressed replacement reads, and goes
/// out in full.
#[test]
fn a_naptr_replacement_is_decompressed() {
    const NAPTR: u16 = 35;
    let mut message = b"\x00\x00\x03sip\x07example\x03com\x00".to_vec();
    let name_at = 2u8;

    let rdata_at = message.len();
    message.extend_from_slice(&[0, 10, 0, 20]); // order, preference
    message.extend_from_slice(b"\x01u\x07E2U+sip\x00"); // flags, services, regexp
    message.extend_from_slice(&[0xC0, name_at]);
    let end = message.len();

    let rdata = RData::parse(&message, RecordType::new(NAPTR), rdata_at..end)
        .expect("a valid NAPTR payload");
    let RData::Naptr(naptr) = &rdata else {
        panic!("expected NAPTR, got {rdata:?}");
    };
    assert_eq!((naptr.order(), naptr.preference()), (10, 20));
    assert_eq!(naptr.flags(), b"u");
    assert_eq!(naptr.services(), b"E2U+sip");
    assert_eq!(naptr.regexp(), b"");
    let mut written = Vec::new();
    rdata.write(&mut written);
    let mut expected = vec![0, 10, 0, 20];
    expected.extend_from_slice(b"\x01u\x07E2U+sip\x00");
    expected.extend_from_slice(b"\x03sip\x07example\x03com\x00");
    assert_eq!(written, expected);
}

#[test]
fn does_not_decompress_inside_an_unknown_payload() {
    // These bytes are a compression pointer in a known type. In an
    // unrecognized one we cannot know that, so they stay as data.
    let mut message = vec![0u8; 12];
    message.extend_from_slice(b"\x07example\x03com\x00");
    let start = message.len();
    message.extend_from_slice(b"\xC0\x0C");

    let rdata = parse_at(&message, RecordType::new(9999), start, 2).unwrap();
    match rdata {
        RData::Unknown(unknown) => assert_eq!(unknown.data(), b"\xC0\x0C"),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

/// OPT is not record data. Its payload is a list of EDNS options that
/// `Edns` owns, so it can be neither parsed nor constructed here.
#[test]
fn refuses_the_opt_pseudo_record() {
    let payload = b"\x00\x0A\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    assert_eq!(
        parse(RecordType::OPT, payload).unwrap_err(),
        ProtoError::MisplacedOptRecord { offset: 0 }
    );
    assert!(UnknownRdata::new(RecordType::OPT, payload).is_none());
}

#[test]
fn an_unknown_payload_may_be_empty() {
    let rdata = parse(RecordType::new(7777), b"").unwrap();
    match rdata {
        RData::Unknown(unknown) => assert!(unknown.data().is_empty()),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

// ---- ranges and round trips ----

#[test]
fn rejects_a_payload_range_outside_the_message() {
    let message = b"\x01\x02";
    assert!(RData::parse(message, RecordType::A, 0..99).is_err());
    assert!(RData::parse(message, RecordType::A, 5..6).is_err());
}

#[test]
fn write_round_trips_every_known_type() {
    let soa_payload = {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"\x03ns1\x03com\x00");
        payload.extend_from_slice(b"\x05admin\x03com\x00");
        for field in [1u32, 2, 3, 4, 5] {
            payload.extend_from_slice(&field.to_be_bytes());
        }
        payload
    };

    // The third element says whether the type must land in `Unknown`. Without
    // it, a deleted match arm still passes this test, because the bytes
    // round-trip through `Unknown` unchanged.
    let cases: Vec<(RecordType, Vec<u8>, bool)> = vec![
        (RecordType::A, vec![1, 2, 3, 4], false),
        (RecordType::AAAA, vec![0x20; 16], false),
        (RecordType::NS, b"\x03ns1\x03com\x00".to_vec(), false),
        (RecordType::CNAME, b"\x03www\x03com\x00".to_vec(), false),
        (RecordType::PTR, b"\x04host\x03com\x00".to_vec(), false),
        (RecordType::SOA, soa_payload, false),
        (
            RecordType::MX,
            b"\x00\x0A\x04mail\x03com\x00".to_vec(),
            false,
        ),
        (RecordType::TXT, b"\x03one\x03two".to_vec(), false),
        (
            RecordType::SRV,
            b"\x00\x01\x00\x02\x00\x03\x03sip\x03com\x00".to_vec(),
            false,
        ),
        (RecordType::new(64000), vec![0xAA, 0xBB], true),
    ];

    for (rtype, payload, expect_unknown) in cases {
        let rdata = RData::parse(&payload, rtype, 0..payload.len())
            .unwrap_or_else(|error| panic!("{rtype} failed to parse: {error}"));

        assert_eq!(
            matches!(rdata, RData::Unknown(_)),
            expect_unknown,
            "{rtype} landed in the wrong variant"
        );
        assert_eq!(rdata.record_type(), rtype, "{rtype} reported another type");

        let mut out = Vec::new();
        rdata.write(&mut out);
        assert_eq!(out, payload, "{rtype} did not round-trip");

        // And the rewritten bytes parse to an equal value.
        let reparsed = RData::parse(&out, rtype, 0..out.len()).unwrap();
        assert_eq!(reparsed, rdata, "{rtype} reparsed differently");
    }
}

/// Every type with a typed variant must produce that variant. Each one is
/// asserted separately, so a deleted match arm fails loudly instead of
/// falling through to `Unknown`.
#[test]
fn each_known_type_produces_its_own_variant() {
    assert!(matches!(
        parse(RecordType::A, &[1, 2, 3, 4]).unwrap(),
        RData::A(_)
    ));
    assert!(matches!(
        parse(RecordType::AAAA, &[0u8; 16]).unwrap(),
        RData::Aaaa(_)
    ));
    assert!(matches!(
        parse(RecordType::NS, b"\x03ns1\x00").unwrap(),
        RData::Ns(_)
    ));
    assert!(matches!(
        parse(RecordType::CNAME, b"\x03www\x00").unwrap(),
        RData::Cname(_)
    ));
    assert!(matches!(
        parse(RecordType::PTR, b"\x04host\x00").unwrap(),
        RData::Ptr(_)
    ));
    assert!(matches!(
        parse(RecordType::MX, b"\x00\x0A\x04mail\x00").unwrap(),
        RData::Mx { .. }
    ));
    assert!(matches!(
        parse(RecordType::TXT, b"\x02hi").unwrap(),
        RData::Txt(_)
    ));
    assert!(matches!(
        parse(RecordType::SRV, b"\x00\x01\x00\x02\x00\x03\x03sip\x00").unwrap(),
        RData::Srv { .. }
    ));

    let mut soa = Vec::from(b"\x03ns1\x00\x05admin\x00".as_slice());
    soa.extend_from_slice(&[0u8; 20]);
    assert!(matches!(
        parse(RecordType::SOA, &soa).unwrap(),
        RData::Soa(_)
    ));
}

/// RFC 2782 says an SRV target must not be compressed. A receiver that
/// refuses one breaks resolution against senders that compress it anyway.
/// RFC 3597 section 4 also expects well-known types to be decompressed on
/// read. We accept it deliberately, and refuse only to *write* compression.
#[test]
fn accepts_a_compressed_srv_target_although_the_rfc_forbids_writing_one() {
    let mut message = vec![0u8; 12];
    message.extend_from_slice(b"\x07example\x03com\x00"); // 12..25
    let start = message.len();
    message.extend_from_slice(b"\x00\x01\x00\x02\x00\x03\x03sip\xC0\x0C");

    let rdata = parse_at(&message, RecordType::SRV, start, 12).unwrap();
    match rdata {
        RData::Srv { target, .. } => assert_eq!(target.to_string(), "sip.example.com."),
        other => panic!("expected SRV, got {other:?}"),
    }
}

#[test]
fn txt_can_be_built_from_encoded_bytes() {
    assert!(TxtData::new(b"\x03one\x03two").is_some());
    assert!(TxtData::new(b"\x00").is_some(), "one empty string is legal");
    assert!(TxtData::new(b"").is_none(), "zero strings is not");
    assert!(TxtData::new(b"\x0Aabc").is_none(), "length overruns");
    assert!(TxtData::new(b"\x03one\x05tw").is_none(), "second overruns");

    let txt = TxtData::new(b"\x03one\x03two").expect("valid");
    assert_eq!(
        txt.strings().collect::<Vec<_>>(),
        vec![b"one".as_slice(), b"two".as_slice()]
    );
    assert_eq!(txt.as_bytes(), b"\x03one\x03two");
}

/// A compressed name expands when written, so the output is longer than the
/// input. That is expected: the caller computes RDLENGTH from what was
/// written, never from what was read.
#[test]
fn writing_expands_a_compressed_name() {
    let mut message = vec![0u8; 12];
    message.extend_from_slice(b"\x07example\x03com\x00");
    let start = message.len();
    message.extend_from_slice(b"\x04mail\xC0\x0C");

    let rdata = parse_at(&message, RecordType::CNAME, start, 7).unwrap();
    let mut out = Vec::new();
    rdata.write(&mut out);

    assert_eq!(out, b"\x04mail\x07example\x03com\x00");
    assert_eq!(out.len(), 18, "7 bytes compressed, 18 expanded");
}

#[test]
fn never_panics_on_arbitrary_payloads() {
    let types = [
        RecordType::A,
        RecordType::AAAA,
        RecordType::NS,
        RecordType::CNAME,
        RecordType::PTR,
        RecordType::SOA,
        RecordType::MX,
        RecordType::TXT,
        RecordType::SRV,
        RecordType::new(64000),
    ];
    let corpus: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\xC0\x00",
        b"\xFF",
        b"\xFF\xFF\xFF\xFF",
        b"\x07example\x03com\x00",
        b"\x3F",
        &[0xC0, 0x02, 0xC0, 0x00],
    ];

    for rtype in types {
        for payload in corpus {
            for len in 0..=payload.len() {
                let _ = RData::parse(payload, rtype, 0..len);
            }
        }
    }
}

/// Which variant `rdata` is, as an index into the list of every variant.
///
/// The match has no wildcard arm. A variant added to `RData` without a case in the test below
/// fails to compile here, so the writer of every type stays held to a text.
fn variant(rdata: &RData<'_>) -> usize {
    match rdata {
        RData::A(_) => 0,
        RData::Aaaa(_) => 1,
        RData::Ns(_) => 2,
        RData::Cname(_) => 3,
        RData::Ptr(_) => 4,
        RData::Soa(_) => 5,
        RData::Mx { .. } => 6,
        RData::Txt(_) => 7,
        RData::MailName(_) => 8,
        RData::Minfo { .. } => 9,
        RData::Srv { .. } => 10,
        RData::Dnskey(_) => 11,
        RData::Rrsig(_) => 12,
        RData::Ds(_) => 13,
        RData::Nsec(_) => 14,
        RData::Nsec3(_) => 15,
        RData::Nsec3Param(_) => 16,
        RData::Dname(_) => 17,
        RData::Dhcid(_) => 18,
        RData::Hinfo(_) => 19,
        RData::Rp(_) => 20,
        RData::Naptr(_) => 21,
        RData::Apl(_) => 22,
        RData::Caa(_) => 23,
        RData::Tlsa(_) => 24,
        RData::Sshfp(_) => 25,
        RData::Svcb(_) => 26,
        RData::Https(_) => 27,
        RData::Uri(_) => 28,
        RData::Zonemd(_) => 29,
        RData::Unknown(_) => 30,
    }
}

/// How many variants `variant` names.
const VARIANTS: usize = 31;

/// Each typed payload writes its master file form, and a type this crate does not parse
/// writes the generic form of RFC 3597 section 5. Every variant of `RData` has a case, which
/// [`variant`] holds.
#[test]
fn each_payload_writes_its_master_file_form() {
    let name = |text: &str| Name::from_text(text).unwrap();
    let second: &[u8] = b"a \"b\" \\c\x01";
    let mut txt = vec![5];
    txt.extend_from_slice(b"hello");
    txt.push(u8::try_from(second.len()).unwrap());
    txt.extend_from_slice(second);
    let cases: Vec<(RData<'static>, &str)> = vec![
        (RData::A(Ipv4Addr::new(192, 0, 2, 1)), "192.0.2.1"),
        (RData::Aaaa("2001:db8::1".parse().unwrap()), "2001:db8::1"),
        (RData::Ns(name("ns.example.com")), "ns.example.com."),
        (RData::Cname(name("a.example")), "a.example."),
        (RData::Ptr(name("host.example")), "host.example."),
        (
            RData::Soa(Soa {
                mname: name("ns.example"),
                rname: name("admin.example"),
                serial: crate::Serial::new(7),
                refresh: 3600,
                retry: 900,
                expire: 604_800,
                minimum: 300,
            }),
            "ns.example. admin.example. 7 3600 900 604800 300",
        ),
        (
            RData::Mx {
                preference: 10,
                exchange: name("mail.example"),
            },
            "10 mail.example.",
        ),
        (
            RData::Srv {
                priority: 0,
                weight: 5,
                port: 443,
                target: name("svc.example"),
            },
            "0 5 443 svc.example.",
        ),
        (
            RData::Minfo {
                rmailbx: name("r.example"),
                emailbx: name("e.example"),
            },
            "r.example. e.example.",
        ),
        (
            RData::MailName(MailName::new(RecordType::MB, name("mb.example")).unwrap()),
            "mb.example.",
        ),
        (
            RData::Txt(TxtData::new(&txt).unwrap().into_owned()),
            r#""hello" "a \"b\" \\c\001""#,
        ),
        (
            RData::Unknown(
                UnknownRdata::new(RecordType::new(65280), &[0x0a, 0, 0, 1])
                    .unwrap()
                    .into_owned(),
            ),
            r"\# 4 0A000001",
        ),
        (
            RData::Unknown(
                UnknownRdata::new(RecordType::new(65280), &[])
                    .unwrap()
                    .into_owned(),
            ),
            r"\# 0",
        ),
        (RData::Dname(name("target.example")), "target.example."),
        (RData::Dhcid(Dhcid::new(vec![0, 2, 1, 0xFF])), "AAIB/w=="),
        (RData::Dhcid(Dhcid::new(Vec::new())), r"\# 0"),
        (
            RData::Hinfo(Hinfo::new(b"ARM".to_vec(), b"Linux 6.1".to_vec()).unwrap()),
            r#""ARM" "Linux 6.1""#,
        ),
        (
            RData::Rp(Rp {
                mailbox: name("admin.example"),
                text: Name::root(),
            }),
            "admin.example. .",
        ),
        (
            RData::Naptr(
                Naptr::new(
                    100,
                    10,
                    b"S".to_vec(),
                    b"SIP+D2U".to_vec(),
                    Vec::new(),
                    name("_sip._udp.example"),
                )
                .unwrap(),
            ),
            r#"100 10 "S" "SIP+D2U" "" _sip._udp.example."#,
        ),
        (
            RData::Apl(Apl::new(vec![
                AplItem::new(1, 21, false, vec![192, 168, 32]).unwrap(),
                AplItem::new(2, 8, true, vec![0xFF]).unwrap(),
            ])),
            "1:192.168.32.0/21 !2:ff00::/8",
        ),
        (
            RData::Caa(Caa::new(0, b"issue".to_vec(), b"ca.example.net".to_vec()).unwrap()),
            r#"0 issue "ca.example.net""#,
        ),
        (
            RData::Tlsa(Tlsa::new(3, 1, 1, vec![0xAB; 32])),
            "3 1 1 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB",
        ),
        (
            RData::Svcb(
                ServiceBinding::new(
                    1,
                    Name::from_text("svc.example.com").unwrap(),
                    vec![crate::SvcParam::Port(8443)],
                )
                .unwrap(),
            ),
            "1 svc.example.com. port=8443",
        ),
        (
            RData::Https(
                ServiceBinding::new(0, Name::from_text("www.example.net").unwrap(), Vec::new())
                    .unwrap(),
            ),
            "0 www.example.net.",
        ),
        (
            RData::Uri(Uri::new(10, 1, b"ftp://ftp1.example.com/public".to_vec())),
            r#"10 1 "ftp://ftp1.example.com/public""#,
        ),
        // The digest as one word of small letters, so the record takes one line.
        (
            RData::Zonemd(Zonemd::new(
                Serial::new(2_018_031_500),
                1,
                1,
                vec![0xAB; 12],
            )),
            "2018031500 1 1 abababababababababababab",
        ),
        // A digest of fewer than 12 octets has no text form that reads back, so the generic form.
        (
            RData::Zonemd(Zonemd::new(
                Serial::new(2_018_031_500),
                1,
                1,
                vec![0xAB; 11],
            )),
            r"\# 17 7848B78C0101ABABABABABABABABABABAB",
        ),
        (
            RData::Sshfp(Sshfp::new(4, 2, vec![0x0F; 32])),
            "4 2 0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F",
        ),
        // A tag that the text form cannot hold, so the generic form.
        (
            RData::Caa(Caa::new(0, b"a b".to_vec(), b"x".to_vec()).unwrap()),
            r"\# 6 000361206278",
        ),
        // A tag with a capital, which the text form reads back in lower case, so the generic
        // form, which keeps its octets.
        (
            RData::Caa(Caa::new(0, b"Issue".to_vec(), b"ca".to_vec()).unwrap()),
            r"\# 9 000549737375656361",
        ),
        (
            RData::Caa(Caa::new(128, b"tbs0".to_vec(), b"x".to_vec()).unwrap()),
            r#"128 tbs0 "x""#,
        ),
        // An item that breaks a rule of its type has no text form, so the generic form.
        (
            RData::Apl(Apl::new(vec![AplItem::new(3, 8, false, vec![1]).unwrap()])),
            r"\# 5 0003080101",
        ),
        (
            RData::Ds(Ds::new(
                12345,
                Algorithm::ECDSAP256SHA256,
                DigestType::SHA256,
                vec![0xAB; 32],
            )),
            "12345 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB",
        ),
        (
            RData::Dnskey(Dnskey::new(
                DnskeyFlags::new(257),
                3,
                Algorithm::ECDSAP256SHA256,
                vec![1, 2, 3],
            )),
            "257 3 13 AQID",
        ),
        (
            // The times are 2026-01-01 and 2025-12-01, midnight UTC (RFC 4034 section 3.2).
            RData::Rrsig(Rrsig::new(
                RecordType::A,
                Algorithm::ECDSAP256SHA256,
                2,
                300,
                1_767_225_600,
                1_764_547_200,
                12345,
                name("example"),
                vec![1, 2, 3],
            )),
            "A 13 2 300 20260101000000 20251201000000 12345 example. AQID",
        ),
        (
            RData::Nsec(Nsec {
                next_domain_name: name("b.example"),
                type_bit_maps: TypeBitmap::from_types(&[
                    RecordType::A,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ]),
            }),
            "b.example. A RRSIG NSEC",
        ),
        (
            RData::Nsec3(
                Nsec3::new(
                    Nsec3Hash::SHA1,
                    1,
                    12,
                    vec![0xAA, 0xBB],
                    vec![0; 20],
                    TypeBitmap::from_types(&[RecordType::A]),
                )
                .unwrap(),
            ),
            "1 1 12 AABB 00000000000000000000000000000000 A",
        ),
        (
            RData::Nsec3Param(Nsec3Param::new(Nsec3Hash::SHA1, 0, 10, vec![0xAB]).unwrap()),
            "1 0 10 AB",
        ),
        // An empty key or signature has no text form, so the record writes the generic form,
        // which carries it. A DS record with no digest writes its three numbers.
        (
            RData::Dnskey(Dnskey::new(
                DnskeyFlags::new(257),
                3,
                Algorithm::ECDSAP256SHA256,
                Vec::new(),
            )),
            r"\# 4 0101030D",
        ),
        (
            RData::Ds(Ds::new(
                12345,
                Algorithm::ECDSAP256SHA256,
                DigestType::SHA256,
                Vec::new(),
            )),
            "12345 13 2",
        ),
        (
            RData::Rrsig(Rrsig::new(
                RecordType::A,
                Algorithm::ECDSAP256SHA256,
                2,
                300,
                1_767_225_600,
                1_764_547_200,
                12345,
                name("example"),
                Vec::new(),
            )),
            r"\# 27 00010D020000012C6955B900692CDA803039076578616D706C6500",
        ),
    ];
    let mut seen = [false; VARIANTS];
    for (rdata, text) in cases {
        assert_eq!(rdata.to_string(), text, "{rdata:?}");
        seen[variant(&rdata)] = true;
    }
    assert!(seen.iter().all(|&seen| seen), "a variant without a case");
}

/// The data of the ZONEMD record of RFC 8976 section 2.4, from its wire form: the serial
/// 2018031500, the scheme SIMPLE, the algorithm SHA-384, and the digest of 48 octets.
const ZONEMD_EXAMPLE: [u8; 54] = [
    0x78, 0x48, 0xB7, 0x8C, 0x01, 0x01, 0xFE, 0xBE, 0x3D, 0x4C, 0xE2, 0xEC, 0x2F, 0xFA, 0x4B, 0xA9,
    0x9D, 0x46, 0xCD, 0x69, 0xD6, 0xD2, 0x97, 0x11, 0xE5, 0x52, 0x17, 0x05, 0x7B, 0xEE, 0x7E, 0xB1,
    0xA7, 0xB6, 0x41, 0xA4, 0x7B, 0xA7, 0xFE, 0xD2, 0xDD, 0x5B, 0x97, 0xAE, 0x49, 0x9F, 0xAF, 0xA4,
    0xF2, 0x2C, 0x6B, 0xD6, 0x47, 0xDE,
];

/// The example of RFC 8976 section 2.4 reads into its four fields, and goes back out as it came.
/// The fields are written here from the text of the RFC, not from the octets above.
#[test]
fn the_zonemd_of_rfc_8976_reads_from_its_wire_form() {
    let parsed = RData::parse(&ZONEMD_EXAMPLE, RecordType::ZONEMD, 0..54).unwrap();
    let RData::Zonemd(zonemd) = &parsed else {
        panic!("{parsed:?}");
    };
    assert_eq!(zonemd.serial(), Serial::new(2_018_031_500));
    assert_eq!((zonemd.scheme(), zonemd.algorithm()), (1, 1));
    let digest = "FEBE3D4CE2EC2FFA4BA99D46CD69D6D29711E55217057BEE\
                  7EB1A7B641A47BA7FED2DD5B97AE499FAFA4F22C6BD647DE";
    let written: String = zonemd
        .digest()
        .iter()
        .map(|octet| format!("{octet:02X}"))
        .collect();
    assert_eq!(written, digest);
    assert_eq!(parsed.record_type(), RecordType::ZONEMD);
    assert_eq!(RecordType::ZONEMD.value(), 63);

    let mut out = Vec::new();
    parsed.write(&mut out);
    assert_eq!(out, ZONEMD_EXAMPLE);
    assert_eq!(parsed.wire_len(), 54);
    assert_eq!(parsed.heap_size(), 48);
    let owned = parsed.clone().into_owned();
    assert_eq!(owned, parsed);
    assert!(owned.heap_bound() >= 48, "the owned digest is on the heap");
    assert_eq!(parsed.heap_bound(), 0, "the borrowed digest is not");
}

/// Data of fewer than 6 octets has no three fields, so it stays opaque data of type 63, as it was
/// before the type had a variant. From 6 octets on it reads, a digest of 11 octets and an empty one
/// included, because the length rules of RFC 8976 belong to a verifier.
#[test]
fn a_zonemd_under_six_octets_stays_opaque_and_a_short_digest_reads() {
    for length in 0..Zonemd::FIELDS {
        assert_opaque(RecordType::ZONEMD, &ZONEMD_EXAMPLE[..length]);
    }
    for length in [6, 7, 17, 18, 53, 54] {
        let payload = &ZONEMD_EXAMPLE[..length];
        let parsed = RData::parse(payload, RecordType::ZONEMD, 0..length).unwrap();
        let RData::Zonemd(zonemd) = &parsed else {
            panic!("{length}: {parsed:?}");
        };
        assert_eq!(zonemd.digest(), &ZONEMD_EXAMPLE[6..length], "{length}");
        assert_eq!(
            RData::parse_as_type(payload, RecordType::ZONEMD, 0..length).unwrap(),
            parsed
        );
    }
    // The control of the opaque case: the same five octets of another type with no variant stay
    // as they came too, and the type with a variant refuses to be built opaque.
    assert!(UnknownRdata::new(RecordType::ZONEMD, &ZONEMD_EXAMPLE[..5]).is_none());
    assert!(UnknownRdata::new(RecordType::new(62), &ZONEMD_EXAMPLE[..5]).is_some());
}

/// Each field of a ZONEMD goes out and back as itself, at its edges, for every scheme and
/// algorithm, and the canonical form is the wire form, because the data holds no name.
#[test]
fn each_field_of_a_zonemd_round_trips_and_the_canonical_form_is_the_wire_form() {
    let mut cases = Vec::new();
    for serial in [0, 1, 2_018_031_500, 0x8000_0000, u32::MAX] {
        cases.push(Zonemd::new(Serial::new(serial), 1, 1, vec![0xAB; 48]));
    }
    for value in 0..=u8::MAX {
        cases.push(Zonemd::new(Serial::new(7), value, 1, vec![0x5A; 48]));
        cases.push(Zonemd::new(Serial::new(7), 1, value, vec![0x5A; 64]));
    }
    for length in [
        0,
        1,
        11,
        12,
        47,
        48,
        49,
        64,
        RData::MAX_LEN - Zonemd::FIELDS,
    ] {
        let digest: Vec<u8> = (0..length).map(|at| (at % 251) as u8).collect();
        cases.push(Zonemd::new(Serial::new(9), 1, 2, digest));
    }
    for zonemd in cases {
        let rdata = RData::Zonemd(zonemd.clone());
        let mut wire = Vec::new();
        rdata.write(&mut wire);
        assert_eq!(wire.len(), rdata.wire_len());
        assert_eq!(&wire[..4], &zonemd.serial().value().to_be_bytes());
        assert_eq!(&wire[4..6], &[zonemd.scheme(), zonemd.algorithm()]);
        assert_eq!(&wire[6..], zonemd.digest());
        let parsed = RData::parse(&wire, RecordType::ZONEMD, 0..wire.len()).unwrap();
        assert_eq!(parsed, rdata);
        let mut canonical = Vec::new();
        rdata.write_canonical(&mut canonical).unwrap();
        assert_eq!(canonical, wire);
    }
}

/// A ZONEMD inside a message reads as part of it, and in a class other than IN it stays as the
/// octets it came as, as every type of that reader does.
#[test]
fn a_zonemd_reads_inside_a_message_and_stays_opaque_outside_class_in() {
    // A response with one answer: the ID 1, QR and AA set, and the four counts.
    let mut message = b"\x00\x01\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00".to_vec();
    message.extend_from_slice(b"\x07example\x03com\x00\x00\x3f\x00\x01\x00\x01\x51\x80\x00\x36");
    message.extend_from_slice(&ZONEMD_EXAMPLE);
    let parsed = crate::Message::parse(&message).unwrap();
    let record = &parsed.answers[0];
    assert!(matches!(&record.rdata, RData::Zonemd(zonemd) if zonemd.digest().len() == 48));

    // The class field sits before the lifetime, the length and the data: CH in place of IN.
    let mut chaos = message.clone();
    let class_at = message.len() - 54 - 2 - 4 - 2;
    chaos[class_at..class_at + 2].copy_from_slice(&[0, 3]);
    let kept = crate::Message::parse_keeping_classes(&chaos).unwrap();
    let record = &kept.answers[0];
    assert_eq!(record.class, crate::Class::CH);
    assert!(matches!(&record.rdata, RData::Unknown(unknown) if unknown.data() == ZONEMD_EXAMPLE));
    let typed = crate::Message::parse_keeping_classes(&message).unwrap();
    assert!(
        matches!(&typed.answers[0].rdata, RData::Zonemd(_)),
        "the control in class IN"
    );
}

/// The seeds of `rdata_parse` for ZONEMD: the example of RFC 8976 section 2.4, a digest of 11
/// octets, and data of 5 octets, which stays opaque. `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p
/// dns-proto seeds` writes them, and the plain test holds the files to them.
#[test]
fn seeds_for_the_rdata_parse_target_of_zonemd() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/rdata_parse");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    for (label, length) in [
        ("zonemd", 54),
        ("zonemd_short_digest", 17),
        ("zonemd_opaque", 5),
    ] {
        // Two octets of type, a range from 0 over the whole data, then the data.
        let mut seed = RecordType::ZONEMD.value().to_be_bytes().to_vec();
        seed.extend([0, u8::try_from(length).unwrap()]);
        seed.extend(&ZONEMD_EXAMPLE[..length]);
        let path = root.join(label);
        if write {
            std::fs::write(&path, &seed).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).unwrap_or_default(),
            seed,
            "{} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds",
            path.display()
        );
    }
}
