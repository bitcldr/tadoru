//! The seeds of the fuzz target `dns_client_reply`, written and replayed here, the replay of its
//! regressions, and the breaks that the oracle must find (11.03 task 12, review CR-P-005).
//!
//! Each seed is a whole reply, written octet by octet from a header, the questions and the records
//! with hand-written hex data. The data of the types of `HELD` is that of the tests of
//! `zone::record_line`.

use std::path::PathBuf;

use api::dns_client::{Converted, MOST_TEXT, NotAddableReason, convert, convert_within};

#[path = "../support/dns_client_reply.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("dns_client_reply")
}

/// The flags of a reply with QR, RD and RA set and the response code 0.
const ANSWER: u16 = 0x8180;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16).expect("hex"))
        .collect()
}

/// The labels of a name, each as octets, in its wire form.
fn labels(labels: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for label in labels {
        out.push(u8::try_from(label.len()).expect("a label"));
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

fn name(text: &str) -> Vec<u8> {
    let parts: Vec<&[u8]> = text
        .split('.')
        .filter(|label| !label.is_empty())
        .map(str::as_bytes)
        .collect();
    labels(&parts)
}

fn pointer(offset: u16) -> Vec<u8> {
    (0xc000 | offset).to_be_bytes().to_vec()
}

fn question(owner: &[u8], qtype: u16, qclass: u16) -> Vec<u8> {
    [owner, &qtype.to_be_bytes(), &qclass.to_be_bytes()].concat()
}

fn record(owner: &[u8], rtype: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).expect("data");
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

fn opt(extended: u8, options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    for (code, value) in options {
        data.extend_from_slice(&code.to_be_bytes());
        data.extend_from_slice(&u16::try_from(value.len()).expect("option").to_be_bytes());
        data.extend_from_slice(value);
    }
    record(&[0], 41, 1232, u32::from(extended) << 24 | 0x8000, &data)
}

fn reply(flags: u16, sections: [&[Vec<u8>]; 4]) -> Vec<u8> {
    let mut out = vec![0x12, 0x34];
    out.extend_from_slice(&flags.to_be_bytes());
    for section in sections {
        out.extend_from_slice(&u16::try_from(section.len()).expect("count").to_be_bytes());
    }
    for entry in sections.iter().flat_map(|section| section.iter()) {
        out.extend_from_slice(entry);
    }
    out
}

/// A reply to `x.example. A IN` (the question at offset 12) whose answer holds a record of each
/// type and data, each owned by the question name.
fn answers(records: &[(u16, u16, &str)]) -> Vec<u8> {
    let records: Vec<Vec<u8>> = records
        .iter()
        .map(|(rtype, class, data)| record(&pointer(12), *rtype, *class, 300, &hex(data)))
        .collect();
    reply(
        ANSWER,
        [&[question(&name("x.example."), 1, 1)], &records, &[], &[]],
    )
}

/// The data of each type of `HELD`, from the tests of `zone::record_line`.
const HELD: [(u16, u16, &str); 22] = [
    (
        6,
        1,
        "026E73076578616D706C65000561646D696E076578616D706C65000000000700000E100000025800093A800000012C",
    ),
    (2, 1, "026E73076578616D706C6500"),
    (
        43,
        1,
        "30390D023E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566",
    ),
    (1, 1, "C0000201"),
    (28, 1, "20010DB8000000000000000000000001"),
    (5, 1, "03577777074578616D706C6500"),
    (39, 1, "076578616D706C65036E657400"),
    (12, 1, "0141014200"),
    (16, 1, "05612062225C03FF0001"),
    (15, 1, "000A046D61696C076578616D706C6500"),
    (33, 1, "0000000513C403736970076578616D706C6500"),
    (13, 1, "0341524D054C696E7578"),
    (
        17,
        1,
        "0561646D696E076578616D706C650003747874076578616D706C6500",
    ),
    (
        35,
        1,
        "0064000A0153075349502B44325500045F736970045F756470076578616D706C6500",
    ),
    (42, 1, "00011002C0A800011883C0A801"),
    (257, 1, "000569737375656C657473656E63727970742E6F7267"),
    (
        52,
        1,
        "0301012BB183AF0718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F904A3C",
    ),
    (
        44,
        1,
        "04029D3E11F6A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293AB2E1",
    ),
    (
        64,
        1,
        "000103737663076578616D706C6500000100030268320003000220FB",
    ),
    (65, 1, "0001000001000602683302683200040004C0000201"),
    (
        256,
        1,
        "000A00016674703A2F2F667470312E6578616D706C652E636F6D2F7075626C6963",
    ),
    (
        49,
        1,
        "000201636FC0B8271C82825BB1AC5C41CF5351AA69B4FEBD94E8F17CDB95000DA48C40",
    ),
];

/// The types of DNSSEC, which a signer makes or a child publishes: DNSKEY, RRSIG, NSEC, NSEC3,
/// NSEC3PARAM, CDS and CDNSKEY.
const DNSSEC: [(u16, u16, &str); 7] = [
    (48, 1, "0101030DAABBCCDD"),
    (
        46,
        1,
        "00010D020000012C6553F10065299A003039076578616D706C6500AABBCCDD",
    ),
    (47, 1, "0178076578616D706C6500000140"),
    (50, 1, "010000000004AABBCCDD000140"),
    (51, 1, "0100000000"),
    (
        59,
        1,
        "30390D023E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566",
    ),
    (60, 1, "0101030DAABBCCDD"),
];

/// The types of RFC 1035 outside `HELD`: MINFO, MB, MG, MR and NULL.
const RARE: [(u16, u16, &str); 5] = [
    (14, 1, "0162016100016300"),
    (7, 1, "0162016100"),
    (8, 1, "0162016100"),
    (9, 1, "0162016100"),
    (10, 1, "AB"),
];

/// Data that stays opaque or breaks a rule of its type, and a CAA whose tag has a capital: a HINFO
/// of one string, a TLSA of SHA-256 with 31 octets, and `Issue`.
const ODD: [(u16, u16, &str); 3] = [
    (13, 1, "0341524D"),
    (
        52,
        1,
        "030101BB183AF0718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F904A3C",
    ),
    (257, 1, "00054973737565636161"),
];

/// Unknown types, type 200 and type 0, and the classes CH, HS and CLASS300.
const OTHER: [(u16, u16, &str); 9] = [
    (65280, 1, "ABCDEF"),
    (65534, 1, ""),
    (200, 1, "01"),
    (0, 1, "02"),
    (1, 3, "0161000001"),
    (16, 3, "0474616F6B"),
    (2, 3, "C00C"),
    (1, 4, "C0000201"),
    (1, 300, "C0000201"),
];

/// The name of 255 octets, so that a pointer to it writes 254 characters.
fn longest() -> Vec<u8> {
    labels(&[&[b'a'; 63], &[b'b'; 63], &[b'c'; 63], &[b'd'; 61]])
}

/// CNAME records whose owner and data point to the name of 255 octets.
fn long_names(count: usize, additional: &[Vec<u8>]) -> Vec<u8> {
    let records = vec![record(&pointer(12), 5, 1, 300, &pointer(12)); count];
    reply(
        ANSWER,
        [&[question(&longest(), 5, 1)], &records, &[], additional],
    )
}

/// A question and `count` A records of the root, of 15 octets each.
fn many(count: usize) -> Vec<u8> {
    let records = vec![record(&[0], 1, 1, 300, &hex("C0000201")); count];
    reply(ANSWER, [&[question(&[0], 1, 1)], &records, &[], &[]])
}

/// What a seed must give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gives {
    Message,
    TooLarge,
    Unread,
}

fn gives(converted: &Converted) -> Gives {
    match converted {
        Converted::Message(_) => Gives::Message,
        Converted::TooLarge { .. } => Gives::TooLarge,
        Converted::Unread(_) => Gives::Unread,
        Converted::Late => panic!("a clock that never stops gave Late"),
    }
}

fn seeds() -> Vec<(&'static str, Vec<u8>, Gives)> {
    let www = || question(&name("www.example."), 1, 1);
    // A name in the data that points into the question, and an owner that points to that name.
    let compressed = reply(
        ANSWER,
        [
            &[www()],
            &[
                record(
                    &pointer(12),
                    5,
                    1,
                    300,
                    &[&[1, b'a'][..], &pointer(12)].concat(),
                ),
                record(&pointer(41), 1, 1, 300, &hex("C0000201")),
            ],
            &[],
            &[],
        ],
    );
    let odd = labels(&[b"a.b", b"c\\d", b"e\"f", b"g;h i", &[0x80, 0xff, 0x00]]);
    let escapes = reply(
        ANSWER,
        [
            &[question(&odd, 16, 1)],
            &[record(&pointer(12), 16, 1, 300, &hex("0322285C02097F"))],
            &[],
            &[],
        ],
    );
    let edns = reply(
        ANSWER,
        [
            &[www()],
            &[],
            &[],
            &[opt(
                1,
                &[
                    (15, b"\x00\x06signature expired\x1b[0m"),
                    (15, b"\x00\x16"),
                    (15, b"\x00"),
                    (12, &[0; 8]),
                    (10, &[1, 2, 3, 4, 5, 6, 7, 8]),
                ],
            )],
        ],
    );
    let no_question = reply(
        ANSWER | 1,
        [&[], &[record(&[0], 1, 1, 0, &hex("C0000201"))], &[], &[]],
    );
    let mut trailing = answers(&[(1, 1, "C0000201")]);
    trailing.push(0);
    let any_record = answers(&[(255, 1, "")]);
    // TTLs with the top bit set, 0 and 2^31 - 1, with an OPT record between them.
    let wire_ttl = reply(
        ANSWER,
        [
            &[www()],
            &[
                record(&pointer(12), 1, 1, 0x8000_0001, &hex("C0000201")),
                record(&pointer(12), 1, 1, 0, &hex("C0000202")),
            ],
            &[],
            &[
                opt(0, &[]),
                record(&pointer(12), 1, 1, 0xffff_ffff, &hex("C0000203")),
                record(&pointer(12), 1, 1, 0x7fff_ffff, &hex("C0000204")),
            ],
        ],
    );
    let options = |count| {
        reply(
            ANSWER,
            [
                &[www()],
                &[],
                &[],
                &[opt(0, &vec![(65001, &[][..]); count])],
            ],
        )
    };
    vec![
        ("each-held", answers(&HELD), Gives::Message),
        ("dnssec", answers(&DNSSEC), Gives::Message),
        ("rare", answers(&RARE), Gives::Message),
        ("odd-data", answers(&ODD), Gives::Message),
        ("other-types-and-classes", answers(&OTHER), Gives::Message),
        ("compressed", compressed, Gives::Message),
        ("escapes", escapes, Gives::Message),
        ("edns", edns, Gives::Message),
        ("no-question", no_question, Gives::Message),
        ("wire-ttl", wire_ttl, Gives::Message),
        ("entries-4096", many(4095), Gives::Message),
        ("entries-4097", many(4096), Gives::TooLarge),
        ("options-4097", options(4097), Gives::TooLarge),
        ("text-1017", long_names(1017, &[]), Gives::Message),
        ("text-1018", long_names(1018, &[]), Gives::TooLarge),
        (
            "largest",
            long_names(4660, &[opt(1, &[(65001, &[0; 9])])]),
            Gives::TooLarge,
        ),
        ("trailing", trailing, Gives::Unread),
        ("record-of-a-question-type", any_record, Gives::Unread),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files. Each holds the oracle and gives what it was written for.
#[test]
fn dns_client_reply_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    let seeds = seeds();
    assert_eq!(
        seeds
            .iter()
            .find(|(name, ..)| *name == "largest")
            .map(|(_, octets, _)| octets.len()),
        Some(65535)
    );
    for (name, octets, expected) in seeds {
        let converted = convert(&octets, || true);
        assert_eq!(gives(&converted), expected, "{name}: {converted:?}");
        if let Err(error) = oracle::holds(&octets, &converted).and_then(|()| oracle::check(&octets))
        {
            panic!("{name}: {error}");
        }
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &octets).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(octets),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds"
        );
    }
}

/// The seeds that carry each reason, and the records that have a line, so the seeds reach every
/// branch of the oracle.
#[test]
fn the_seeds_reach_each_reason_and_a_line() {
    let mut reasons = Vec::new();
    let mut lines = 0;
    for (_, octets, _) in seeds() {
        if let Converted::Message(message) = convert(&octets, || true) {
            for record in message.answer.iter().chain(&message.authority) {
                match (&record.zone_line, record.not_addable) {
                    (Some(_), _) => lines += 1,
                    (None, Some(reason)) if !reasons.contains(&reason) => reasons.push(reason),
                    _ => {}
                }
            }
        }
    }
    reasons.sort_by_key(|reason| format!("{reason:?}"));
    assert_eq!(
        reasons,
        [
            NotAddableReason::Class,
            NotAddableReason::Data,
            NotAddableReason::NotData,
            NotAddableReason::SignerType,
            NotAddableReason::Soa,
        ]
    );
    assert!(lines > 4096, "{lines}");
}

/// Every file under `regressions/dns_client_reply/` holds the oracle. The target has found no crash,
/// so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_dns_client_reply_regression_holds() {
    let dir = fuzz_dir("regressions");
    assert!(
        super::inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, octets) in super::inputs(&dir) {
        if let Err(error) = oracle::check(&octets) {
            panic!("{name}: {error}");
        }
    }
}

/// One way to break a converted message.
type Break = dyn Fn(&mut api::dns_client::DnsClientMessage);

/// The oracle finds a conversion that is broken on purpose, in each way (review CR-P-005).
#[test]
fn the_oracle_finds_a_broken_conversion() {
    let octets = reply(
        ANSWER,
        [
            &[question(&name("www.example."), 1, 1)],
            &[
                record(&pointer(12), 1, 1, 300, &hex("C0000201")),
                record(&pointer(12), 1, 3, 300, &hex("C0000201")),
            ],
            &[],
            &[opt(0, &[(15, b"\x00\x06bad")])],
        ],
    );
    let converted = convert(&octets, || true);
    oracle::holds(&octets, &converted).expect("the conversion holds");
    let Converted::Message(whole) = converted else {
        panic!("a message");
    };
    let broken = |change: &Break| {
        let mut message = whole.clone();
        change(&mut message);
        oracle::holds(&octets, &Converted::Message(message)).expect_err("the oracle finds it")
    };
    let cases: [(&str, &Break); 7] = [
        ("does not read back", &|message| {
            message.answer[0].zone_line = Some("www.example. 301 IN A 192.0.2.1".to_owned());
        }),
        ("a zone cannot hold", &|message| {
            message.answer[1].zone_line = Some("www.example. 300 IN A 192.0.2.1".to_owned());
            message.answer[1].not_addable = None;
        }),
        ("the generic line reads back", &|message| {
            message.answer[0].zone_line = None;
            message.answer[0].not_addable = Some(NotAddableReason::Data);
        }),
        ("the answer section holds 1 records", &|message| {
            message.answer.pop();
        }),
        ("the extended errors", &|message| {
            if let Some(edns) = message.edns.as_mut() {
                edns.extended_errors.clear();
            }
        }),
        ("the header part", &|message| {
            message.rcode = "SERVFAIL".to_owned();
        }),
        ("not Class", &|message| {
            message.answer[1].not_addable = Some(NotAddableReason::Data);
        }),
    ];
    for (named, change) in cases {
        let error = broken(change);
        assert!(error.contains(named), "{named}: {error}");
    }
    // A record whose TTL had its top bit set, shown without the value of the wire.
    let (_, octets, _) = seeds()
        .into_iter()
        .find(|(name, ..)| *name == "wire-ttl")
        .expect("the seed");
    let Converted::Message(mut message) = convert(&octets, || true) else {
        panic!("a message");
    };
    message.answer[0].wire_ttl = None;
    let error =
        oracle::holds(&octets, &Converted::Message(message)).expect_err("the oracle finds it");
    assert!(error.contains("the wire TTL None"), "{error}");
    // A conversion that leaves a text out of its count gives a message past the bound.
    let octets = long_names(1018, &[]);
    let error = oracle::holds(&octets, &convert_within(&octets, 2 * MOST_TEXT, || true))
        .expect_err("past the bound");
    assert!(error.contains("past the bound Some(Text)"), "{error}");
}
