//! The conversion of a reply, on replies that the tests write octet by octet. Every expected value
//! is written by hand from RFC 1035, RFC 3597, RFC 6891 and RFC 8914, and from the design text.

use serde_json::json;

use super::*;
use crate::dns_client::NotAddableReason;

/// The flags of a reply with QR, RD and RA set and the response code 0.
const ANSWER: u16 = 0x8180;

/// `text`, an absolute name, in its wire form.
fn name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in text
        .trim_end_matches('.')
        .split('.')
        .filter(|label| !label.is_empty())
    {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// A pointer to `offset` (RFC 1035 section 4.1.4).
fn pointer(offset: u16) -> Vec<u8> {
    (0xc000 | offset).to_be_bytes().to_vec()
}

fn question(owner: &[u8], qtype: u16, qclass: u16) -> Vec<u8> {
    [owner, &qtype.to_be_bytes(), &qclass.to_be_bytes()].concat()
}

fn record(owner: &[u8], rtype: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).unwrap();
    [
        owner,
        &rtype.to_be_bytes(),
        &class.to_be_bytes(),
        &ttl.to_be_bytes(),
        &length.to_be_bytes(),
        data,
    ]
    .concat()
}

/// An OPT record (RFC 6891 section 6.1.2) with these options, each a code and a value.
fn opt(payload: u16, extended: u8, dnssec_ok: bool, options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    for (code, value) in options {
        data.extend_from_slice(&code.to_be_bytes());
        data.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        data.extend_from_slice(value);
    }
    let ttl = u32::from(extended) << 24 | if dnssec_ok { 0x8000 } else { 0 };
    record(&[0], 41, payload, ttl, &data)
}

/// A reply of ID 0x1234 with these flags and sections.
fn reply(flags: u16, sections: [&[Vec<u8>]; 4]) -> Vec<u8> {
    let mut out = vec![0x12, 0x34];
    out.extend_from_slice(&flags.to_be_bytes());
    for section in sections {
        out.extend_from_slice(&u16::try_from(section.len()).unwrap().to_be_bytes());
    }
    for section in sections {
        for entry in section {
            out.extend_from_slice(entry);
        }
    }
    out
}

fn always() -> impl FnMut() -> bool {
    || true
}

fn whole(converted: Converted) -> DnsClientMessage {
    match converted {
        Converted::Message(message) => *message,
        other => panic!("not a message: {other:?}"),
    }
}

/// The question `www.example. A IN` at offset 12, and `example.` at offset 16.
fn www() -> Vec<u8> {
    question(&name("www.example."), 1, 1)
}

#[test]
fn a_reply_with_each_section_an_opt_record_and_an_unknown_type_converts_whole() {
    let octets = reply(
        ANSWER,
        [
            &[www()],
            &[
                record(&pointer(12), 1, 1, 300, &[192, 0, 2, 1]),
                record(&pointer(12), 65280, 1, 60, &[0xab, 0xcd]),
            ],
            &[record(&pointer(16), 2, 1, 3600, &name("ns.example."))],
            &[opt(
                1232,
                0,
                true,
                &[
                    (15, b"\x00\x06bad sig"),
                    (15, b"\x00\x16"),
                    (12, b"\x00\x00\x00"),
                ],
            )],
        ],
    );
    let message = whole(convert(&octets, always()));
    assert_eq!(
        serde_json::to_value(&message).unwrap(),
        json!({
            "id": 4660,
            "opcode": "QUERY",
            "rcode": "NOERROR",
            "flags": {"qr": true, "aa": false, "tc": false, "rd": true, "ra": true, "ad": false, "cd": false},
            "question": [{"name": "www.example.", "type": "A", "class": "IN"}],
            "answer": [
                {"owner": "www.example.", "ttl": 300, "class": "IN", "type": "A", "data": "192.0.2.1",
                 "zone_line": "www.example. 300 IN A 192.0.2.1"},
                {"owner": "www.example.", "ttl": 60, "class": "IN", "type": "TYPE65280",
                 "data": r"\# 2 ABCD", "zone_line": r"www.example. 60 IN TYPE65280 \# 2 ABCD"},
            ],
            "authority": [
                {"owner": "example.", "ttl": 3600, "class": "IN", "type": "NS", "data": "ns.example.",
                 "zone_line": "example. 3600 IN NS ns.example."},
            ],
            "additional": [],
            "edns": {
                "version": 0, "payload_size": 1232, "dnssec_ok": true,
                "extended_errors": [
                    {"code": 6, "name": "DNSSEC Bogus", "text": "bad sig"},
                    {"code": 22, "name": "No Reachable Authority", "text": ""},
                ],
                "options": [{"code": 12, "length": 3}],
            },
            "counts": {"question": 1, "answer": 2, "authority": 1, "additional": 1},
        })
    );
}

/// RFC 6891 section 6.1.3: the upper eight bits of the code are in the OPT record.
#[test]
fn the_extended_code_of_the_opt_record_is_joined_into_rcode() {
    for (low, extended, rcode) in [
        (0, Some(1), "BADVERS"),
        (0, Some(2), "RCODE32"),
        (3, Some(0), "NXDOMAIN"),
        (0, None, "NOERROR"),
        (3, None, "NXDOMAIN"),
    ] {
        let additional: Vec<Vec<u8>> = extended
            .map(|extended| opt(512, extended, false, &[]))
            .into_iter()
            .collect();
        let octets = reply(ANSWER | low, [&[www()], &[], &[], &additional]);
        assert_eq!(
            whole(convert(&octets, always())).rcode,
            rcode,
            "{low} {extended:?}"
        );
    }
}

/// Representative records against the lines of the export of a zone, written by hand
/// (`09-authoritative-zones/04-zone-files.md`, review CR-P-005).
#[test]
fn representative_records_have_the_lines_of_the_export() {
    // The preference 10, then `mail` and a pointer to `example.`.
    let mx = [&[0, 10, 4][..], b"mail", &pointer(16)].concat();
    let octets = reply(
        ANSWER,
        [
            &[www()],
            &[
                record(&pointer(12), 15, 1, 300, &mx),
                record(&pointer(12), 16, 1, 300, b"\x05a \"b;\x02\xff\x00"),
                record(&pointer(12), 257, 1, 300, b"\x00\x05Issueca"),
                record(&pointer(12), 1, 3, 300, &[1, b'a', 0, 0, 1]),
            ],
            &[],
            &[],
        ],
    );
    let message = whole(convert(&octets, always()));
    let lines: Vec<(&str, Option<&str>, Option<NotAddableReason>)> = message
        .answer
        .iter()
        .map(|record| {
            (
                record.data.as_str(),
                record.zone_line.as_deref(),
                record.not_addable,
            )
        })
        .collect();
    assert_eq!(
        lines,
        [
            (
                "10 mail.example.",
                Some("www.example. 300 IN MX 10 mail.example."),
                None
            ),
            (
                r#""a \"b;" "\255\000""#,
                Some(r#"www.example. 300 IN TXT "a \"b;" "\255\000""#),
                None
            ),
            (
                r"\# 9 000549737375656361",
                Some(r"www.example. 300 IN CAA \# 9 000549737375656361"),
                None
            ),
            (r"\# 5 0161000001", None, Some(NotAddableReason::Class)),
        ]
    );
}

/// Each reason of a record that a zone cannot hold.
#[test]
fn a_record_that_a_zone_cannot_hold_says_why() {
    let soa = [
        name("ns.example."),
        name("admin.example."),
        [
            0, 0, 0, 7, 0, 0, 14, 16, 0, 0, 2, 88, 0, 9, 58, 128, 0, 0, 1, 44,
        ]
        .to_vec(),
    ]
    .concat();
    let nsec = [name("z.example."), vec![0, 1, 0x40]].concat();
    let octets = reply(
        ANSWER,
        [
            &[www()],
            &[
                record(&pointer(12), 1, 1, 300, &[192, 0, 2, 1]),
                record(&pointer(12), 1, 3, 300, &[192, 0, 2, 1]),
                record(&pointer(16), 6, 1, 300, &soa),
                record(&pointer(12), 47, 1, 300, &nsec),
                record(&pointer(12), 200, 1, 300, &[1]),
                record(&pointer(12), 13, 1, 300, b"\x03ARM"),
            ],
            &[],
            &[],
        ],
    );
    let reasons: Vec<Option<NotAddableReason>> = whole(convert(&octets, always()))
        .answer
        .iter()
        .map(|record| record.not_addable)
        .collect();
    assert_eq!(
        reasons,
        [
            None,
            Some(NotAddableReason::Class),
            Some(NotAddableReason::Soa),
            Some(NotAddableReason::SignerType),
            Some(NotAddableReason::NotData),
            Some(NotAddableReason::Data),
        ]
    );
}

/// The name of 255 octets of the wire: three labels of 63 and one of 61. Its text has 254
/// characters.
fn longest() -> Vec<u8> {
    let mut out = Vec::new();
    for (length, letter) in [(63, b'a'), (63, b'b'), (63, b'c'), (61, b'd')] {
        out.push(length);
        out.extend(std::iter::repeat_n(letter, usize::from(length)));
    }
    out.push(0);
    out
}

/// `count` CNAME records whose owner and data point to the question name of 255 octets. Each
/// writes 254 + 254 + 522 = 1,030 octets of text, and the question 254.
fn long_names(count: usize, additional: &[Vec<u8>]) -> Vec<u8> {
    let records = vec![record(&pointer(12), 5, 1, 300, &pointer(12)); count];
    reply(
        ANSWER,
        [&[question(&longest(), 5, 1)], &records, &[], additional],
    )
}

/// 4,660 records of 14 octets, a question of 259 and an OPT record of 24 make 65,535 octets:
/// past the bound of the entries.
#[test]
fn a_reply_of_65535_octets_of_compressed_names_of_255_octets_is_too_large() {
    let octets = long_names(4660, &[opt(512, 1, false, &[(65001, &[0; 9])])]);
    assert_eq!(octets.len(), 65535);
    let Converted::TooLarge { message, bound } = convert(&octets, always()) else {
        panic!("not too large");
    };
    assert_eq!(bound, Bound::Entries);
    assert_eq!(
        serde_json::to_value(&message).unwrap(),
        json!({
            "id": 4660, "opcode": "QUERY", "rcode": "BADVERS",
            "flags": {"qr": true, "aa": false, "tc": false, "rd": true, "ra": true, "ad": false, "cd": false},
            "question": [], "answer": [], "authority": [], "additional": [],
            "counts": {"question": 1, "answer": 4660, "authority": 0, "additional": 1},
        })
    );
}

/// 1,018 records pass 1 MiB of text: 254 + 1,018 * 1,030 = 1,048,794. 1,017 do not.
#[test]
fn the_text_of_long_names_passes_its_bound_at_the_record_that_passes_it() {
    let Converted::TooLarge { message, bound } = convert(&long_names(1018, &[]), always()) else {
        panic!("not too large");
    };
    assert_eq!((bound, message.answer.len()), (Bound::Text, 0));
    let message = whole(convert(&long_names(1017, &[]), always()));
    assert_eq!(message.answer.len(), 1017);
    assert_eq!(message.answer[0].owner.len(), 254);
}

/// A root name of one octet makes an A record of 15 octets, so 4,096 entries fit.
fn many(records: usize) -> Vec<u8> {
    let records = vec![record(&[0], 1, 1, 300, &[192, 0, 2, 1]); records];
    reply(ANSWER, [&[question(&[0], 1, 1)], &records, &[], &[]])
}

#[test]
fn a_question_and_its_records_count_toward_4096_entries() {
    assert_eq!(whole(convert(&many(4095), always())).answer.len(), 4095);
    let Converted::TooLarge { bound, .. } = convert(&many(4096), always()) else {
        panic!("not too large");
    };
    assert_eq!(bound, Bound::Entries);
}

#[test]
fn the_options_of_the_opt_record_have_a_bound_of_their_own() {
    let message = whole(convert(&options(4096), always()));
    assert_eq!(message.edns.map(|edns| edns.options.len()), Some(4096));
    let Converted::TooLarge { bound, .. } = convert(&options(4097), always()) else {
        panic!("not too large");
    };
    assert_eq!(bound, Bound::Options);
}

/// The texts of the reply of `small` are 2 for the question, 2 for the owner, 9 for the data and 21
/// for the line, with the text of the error last.
fn small(text: &[u8]) -> Vec<u8> {
    let error = [b"\x00\x00", text].concat();
    reply(
        ANSWER,
        [
            &[question(&name("a."), 1, 1)],
            &[record(&pointer(12), 1, 1, 300, &[192, 0, 2, 1])],
            &[],
            &[opt(512, 0, false, &[(15, &error)])],
        ],
    )
}

/// The text of an Extended DNS Error is spent from the budget too, as JSON writes it (CR-P-003).
#[test]
fn an_extended_error_that_passes_the_text_bound_makes_the_reply_too_large() {
    // 34 and "xyz".
    let at = |most| convert_within(&small(b"xyz"), most, always());
    assert_eq!(whole(at(37)).edns.unwrap().extended_errors[0].text, "xyz");
    assert!(matches!(
        at(36),
        Converted::TooLarge {
            bound: Bound::Text,
            ..
        }
    ));
    // A quote takes 2 octets of JSON and the control character 1 takes 6: 34 + 1 + 2 + 6.
    let at = |most| convert_within(&small(b"x\"\x01"), most, always());
    assert_eq!(
        whole(at(43)).edns.unwrap().extended_errors[0].text,
        "x\"\u{1}"
    );
    assert!(matches!(
        at(42),
        Converted::TooLarge {
            bound: Bound::Text,
            ..
        }
    ));
}

/// An option of code 15 that does not read is an option like any other.
#[test]
fn an_extended_error_that_does_not_read_is_kept_as_an_option() {
    let octets = reply(
        ANSWER,
        [
            &[www()],
            &[],
            &[],
            &[opt(512, 0, false, &[(15, b"\x00"), (15, b"\x00\x01\xff")])],
        ],
    );
    let edns = whole(convert(&octets, always())).edns.unwrap();
    assert!(edns.extended_errors.is_empty());
    assert_eq!(
        edns.options,
        [
            DnsClientOption {
                code: 15,
                length: 1
            },
            DnsClientOption {
                code: 15,
                length: 3
            },
        ]
    );
}

/// A clock that says yes `yes` times and then no, and counts its calls.
fn clock(yes: usize, calls: &mut usize) -> impl FnMut() -> bool + '_ {
    move || {
        *calls += 1;
        *calls <= yes
    }
}

/// One question and 599 records: the clock before and after the parse, at 256 and at 512 entries,
/// and before the end.
#[test]
fn the_clock_is_read_after_each_256_entries_and_stops_the_conversion() {
    let octets = many(599);
    let mut calls = 0;
    assert_eq!(
        whole(convert(&octets, clock(usize::MAX, &mut calls)))
            .answer
            .len(),
        599
    );
    assert_eq!(calls, 5);
    for (yes, stopped_at) in [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)] {
        let mut calls = 0;
        assert_eq!(
            convert(&octets, clock(yes, &mut calls)),
            Converted::Late,
            "{yes}"
        );
        assert_eq!(calls, stopped_at);
    }
}

/// A record of 1,024 octets of data reads the clock before and after itself, and one of 1,023
/// does not.
#[test]
fn a_large_record_reads_the_clock_around_itself() {
    for (length, reads) in [(1023, 3), (1024, 5)] {
        let data = vec![0xab; length];
        let octets = reply(
            ANSWER,
            [
                &[www()],
                &[record(&pointer(12), 65280, 1, 300, &data)],
                &[],
                &[],
            ],
        );
        let mut calls = 0;
        whole(convert(&octets, clock(usize::MAX, &mut calls)));
        assert_eq!(calls, reads, "{length}");
    }
}

/// A reply to `www.example.` whose OPT record holds `count` empty options.
fn options(count: usize) -> Vec<u8> {
    let options = vec![(65001, &[][..]); count];
    reply(
        ANSWER,
        [&[www()], &[], &[], &[opt(512, 0, false, &options)]],
    )
}

/// 300 options: the clock at 256 of them as they are counted and again as they are written,
/// beside the three reads of any reply.
#[test]
fn the_clock_is_read_after_each_256_options() {
    let octets = options(300);
    let mut calls = 0;
    whole(convert(&octets, clock(usize::MAX, &mut calls)));
    assert_eq!(calls, 5);
    for (yes, stopped_at) in [(2, 3), (3, 4)] {
        let mut calls = 0;
        assert_eq!(
            convert(&octets, clock(yes, &mut calls)),
            Converted::Late,
            "{yes}"
        );
        assert_eq!(calls, stopped_at);
    }
}

/// The count of the options stops at the one past the bound, and reads the clock as it goes: 8,000
/// options are counted to 4,097, which reads the clock 16 times after the two reads of the parse
/// (review CR-003).
#[test]
fn the_count_of_the_options_stops_past_the_bound_and_reads_the_clock() {
    let octets = options(8000);
    let mut calls = 0;
    let Converted::TooLarge { bound, .. } = convert(&octets, clock(usize::MAX, &mut calls)) else {
        panic!("not too large");
    };
    assert_eq!((bound, calls), (Bound::Options, 18));
    let mut calls = 0;
    assert_eq!(convert(&octets, clock(2, &mut calls)), Converted::Late);
    assert_eq!(calls, 3, "the count stops at its first read of the clock");
}

/// A parse that fails reads the clock after itself too, so a late one gives no error (CR-002).
#[test]
fn a_parse_that_fails_late_is_late() {
    let mut octets = reply(ANSWER, [&[www()], &[], &[], &[]]);
    octets.push(0);
    let mut calls = 0;
    assert_eq!(convert(&octets, clock(1, &mut calls)), Converted::Late);
    assert_eq!(calls, 2);
    let mut calls = 0;
    assert!(matches!(
        convert(&octets, clock(usize::MAX, &mut calls)),
        Converted::Unread(Unread::Proto(_))
    ));
    assert_eq!(calls, 2);
}

/// RFC 2181 section 8: a TTL with its top bit set reads as 0. The record shows the 0, its zone
/// line holds the 0, and `wire_ttl` holds the value of the wire (review CR-A-002). A TTL of 0
/// and one of 2^31 - 1 have no `wire_ttl`.
#[test]
fn a_ttl_with_its_top_bit_set_shows_the_value_of_the_wire() {
    let octets = reply(
        ANSWER,
        [
            &[www()],
            &[
                record(&pointer(12), 1, 1, 0x8000_0001, &[192, 0, 2, 1]),
                record(&pointer(12), 1, 1, 0, &[192, 0, 2, 2]),
                record(&pointer(12), 1, 1, 0x7fff_ffff, &[192, 0, 2, 3]),
            ],
            &[],
            &[opt(512, 0, false, &[])],
        ],
    );
    let shown: Vec<(u32, Option<u32>, Option<String>)> = whole(convert(&octets, always()))
        .answer
        .into_iter()
        .map(|record| (record.ttl, record.wire_ttl, record.zone_line))
        .collect();
    assert_eq!(
        shown,
        [
            (
                0,
                Some(2_147_483_649),
                Some("www.example. 0 IN A 192.0.2.1".to_owned())
            ),
            (0, None, Some("www.example. 0 IN A 192.0.2.2".to_owned())),
            (
                2_147_483_647,
                None,
                Some("www.example. 2147483647 IN A 192.0.2.3".to_owned())
            ),
        ]
    );
}

#[test]
fn octets_that_do_not_read_are_unread_and_a_long_slice_is_not_parsed() {
    let mut calls = 0;
    assert_eq!(
        convert(&vec![0; 65536], clock(usize::MAX, &mut calls)),
        Converted::Unread(Unread::TooLong { length: 65536 })
    );
    assert_eq!(calls, 0, "refused before the clock and the parse");
    let mut octets = reply(ANSWER, [&[www()], &[], &[], &[]]);
    octets.push(0);
    assert_eq!(
        convert(&octets, always()),
        Converted::Unread(Unread::Proto(ProtoError::TrailingBytes {
            offset: 29,
            len: 1
        }))
    );
    assert_eq!(
        Unread::TooLong { length: 65536 }.to_string(),
        "the reply has 65536 octets, past the 65535 of a message"
    );
}

/// The escapes of `serde_json`, which the bound of the text counts.
#[test]
fn the_length_of_a_text_is_the_length_that_json_writes() {
    for text in [
        "",
        "a",
        "é",
        "\"\\",
        "\u{8}\u{c}\n\r\t",
        "\0\u{1f}\u{7f}",
        "a\u{2028}b",
    ] {
        let written = serde_json::to_string(text).unwrap();
        assert_eq!(json_len(text), written.len() - 2, "{text:?}");
    }
}
