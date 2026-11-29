//! The tests of [`Copy::whole`]: the lifetime of a set, the refusal of a signed copy, each rule of a
//! zone that refuses a copy, each that warns, and the bounds, each beside its control. Then those
//! of [`Copy::apply`]: each fault of the strict apply, the case of a name and a lifetime that
//! differs, and the rules of a copy after it.

use dns_proto::transfer::Difference;
use dns_proto::{Class, RData, Record, RecordType, Serial, Ttl};

use super::*;
use crate::{MAX_NAMES, MAX_RECORDS, master};

const HOME: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\n";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

fn apex() -> Name<'static> {
    name("home.arpa")
}

/// The records of `text` as a master file reads them, before any rule of a zone: two lifetimes in
/// one set, and one record twice, read.
fn read(text: &str) -> Vec<Record<'static>> {
    master::read(text, &apex()).unwrap().records
}

/// The records of the home zone with `lines` after its SOA, its NS and the address of `ns`.
fn records(lines: &str) -> Vec<Record<'static>> {
    read(&format!("{HOME}{lines}"))
}

fn whole(lines: &str) -> Result<Copy, CopyError> {
    Copy::whole(id(), apex(), records(lines))
}

/// The zone file of the same lines, which the control of a rule reads.
fn file(lines: &str) -> Result<Zone, ZoneError> {
    Zone::read(id(), apex(), &format!("{HOME}{lines}"))
}

/// The records of `rtype` at `owner` in the copy, each as its owner as held, its data and its
/// lifetime, sorted.
fn set(copy: &Copy, owner: &str, rtype: RecordType) -> Vec<(String, String, u32)> {
    let owner = name(owner);
    let mut found: Vec<(String, String, u32)> = copy
        .zone()
        .holds()
        .filter(|record| record.name == owner && record.record_type() == rtype)
        .map(|record| {
            (
                record.name.to_string(),
                record.rdata.to_string(),
                record.ttl.seconds(),
            )
        })
        .collect();
    found.sort();
    found
}

/// One record of class IN from its wire form: the owner, the type, the lifetime field as the wire
/// carries it, and the data.
fn wire(owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Record<'static> {
    let mut bytes = Vec::new();
    name(owner).write(&mut bytes);
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(data);
    let (record, _) = Record::parse(&bytes, 0).unwrap();
    record.into_owned()
}

/// The two records of the RFC that a primary sends with two lifetimes in one set read back as one
/// set at the lower one. The same lines are refused as a zone file, and a set of one lifetime, and
/// a set of another type at the same owner, keep theirs.
#[test]
fn the_records_of_one_set_take_the_lowest_lifetime_of_the_set() {
    let lines = "www 300 IN A 192.0.2.1\nwww 60 IN A 192.0.2.2\nwww 300 IN TXT \"t\"\n\
                 one 300 IN A 192.0.2.3\none 300 IN A 192.0.2.4\n";
    assert!(
        matches!(file(lines), Err(ZoneError::MixedTtl { .. })),
        "{:?}",
        file(lines)
    );
    let copy = whole(lines).unwrap();
    let www = String::from("www.home.arpa.");
    assert_eq!(
        set(&copy, "www.home.arpa", RecordType::A),
        [
            (www.clone(), String::from("192.0.2.1"), 60),
            (www.clone(), String::from("192.0.2.2"), 60),
        ]
    );
    assert_eq!(
        set(&copy, "www.home.arpa", RecordType::TXT),
        [(www, String::from("\"t\""), 300)]
    );
    let one = String::from("one.home.arpa.");
    assert_eq!(
        set(&copy, "one.home.arpa", RecordType::A),
        [
            (one.clone(), String::from("192.0.2.3"), 300),
            (one, String::from("192.0.2.4"), 300),
        ]
    );
}

/// An owner in another case is the same set, so its lifetime counts for the set.
#[test]
fn an_owner_in_another_case_is_one_set() {
    let copy = whole("www 300 IN A 192.0.2.1\nWWW 30 IN A 192.0.2.2\n").unwrap();
    let mut held: Vec<(String, u32)> = set(&copy, "www.home.arpa", RecordType::A)
        .into_iter()
        .map(|(_, data, ttl)| (data, ttl))
        .collect();
    held.sort();
    assert_eq!(
        held,
        [
            (String::from("192.0.2.1"), 30),
            (String::from("192.0.2.2"), 30)
        ]
    );
}

/// A record twice by its identity, the owner in another case and the name of its data in another
/// case, is held once: the first copy, in its case, at the lowest lifetime of the two. A zone file
/// refuses the same lines.
#[test]
fn a_record_twice_is_held_once_at_the_lowest_lifetime() {
    let lines = "www 300 IN MX 10 Mail\nWWW 60 IN MX 10 mail\n";
    let even = "www 300 IN MX 10 Mail\nWWW 300 IN MX 10 mail\n";
    assert!(
        matches!(file(even), Err(ZoneError::Duplicate { .. })),
        "{:?}",
        file(even)
    );
    let copy = whole(lines).unwrap();
    assert_eq!(
        set(&copy, "www.home.arpa", RecordType::MX),
        [(
            String::from("www.home.arpa."),
            String::from("10 Mail.home.arpa."),
            60
        )]
    );
}

/// A lifetime with the top bit set reads as 0 (RFC 2181 section 8), and its set takes it as its
/// lowest. The control is the same field without the top bit.
#[test]
fn a_lifetime_with_the_top_bit_set_reads_as_zero() {
    let top = wire("www.home.arpa", 1, 0x8000_012c, &[192, 0, 2, 2]);
    assert_eq!(top.ttl.seconds(), 0);
    let mut held = records("www 300 IN A 192.0.2.1\n");
    held.push(top);
    let copy = Copy::whole(id(), apex(), held).unwrap();
    let lifetimes: Vec<u32> = set(&copy, "www.home.arpa", RecordType::A)
        .into_iter()
        .map(|(.., ttl)| ttl)
        .collect();
    assert_eq!(lifetimes, [0, 0]);

    let plain = wire("www.home.arpa", 1, 0x0000_012c, &[192, 0, 2, 2]);
    assert_eq!(plain.ttl.seconds(), 300);
    let mut held = records("www 600 IN A 192.0.2.1\n");
    held.push(plain);
    let copy = Copy::whole(id(), apex(), held).unwrap();
    let lifetimes: Vec<u32> = set(&copy, "www.home.arpa", RecordType::A)
        .into_iter()
        .map(|(.., ttl)| ttl)
        .collect();
    assert_eq!(lifetimes, [300, 300]);
}

/// The data of one record of each type that a signer makes, in its wire form.
fn signed() -> Vec<(RecordType, Vec<u8>)> {
    let signer = [4, b'h', b'o', b'm', b'e', 4, b'a', b'r', b'p', b'a', 0];
    let mut rrsig = vec![
        0, 1, 8, 2, 0, 0, 1, 44, 0x6a, 0, 0, 0, 0x69, 0, 0, 0, 0x30, 0x39,
    ];
    rrsig.extend_from_slice(&signer);
    rrsig.extend_from_slice(&[0xab; 32]);
    let mut nsec = vec![3, b'w', b'w', b'w'];
    nsec.extend_from_slice(&signer);
    nsec.extend_from_slice(&[0, 1, 0x40]);
    let mut nsec3 = vec![1, 0, 0, 0, 0, 20];
    nsec3.extend_from_slice(&[0x11; 20]);
    nsec3.extend_from_slice(&[0, 1, 0x40]);
    let mut dnskey = vec![1, 0, 3, 8];
    dnskey.extend_from_slice(&[0x03, 0x01, 0x00, 0x01]);
    dnskey.extend_from_slice(&[0x5a; 64]);
    vec![
        (RecordType::RRSIG, rrsig),
        (RecordType::NSEC, nsec),
        (RecordType::NSEC3, nsec3),
        (RecordType::DNSKEY, dnskey),
        (RecordType::NSEC3PARAM, vec![1, 0, 0, 0, 0]),
    ]
}

/// A copy with a record of each type that a signer makes is refused whole, and names it. The
/// control is the same copy without it.
#[test]
fn a_copy_with_a_record_that_a_signer_makes_is_refused() {
    let lines = "www IN A 192.0.2.1\n";
    assert!(whole(lines).is_ok());
    for (rtype, data) in signed() {
        let record = wire("www.home.arpa", rtype.value(), 300, &data);
        assert_eq!(record.record_type(), rtype, "{rtype} reads as itself");
        let mut held = records(lines);
        held.push(record);
        assert_eq!(
            Copy::whole(id(), apex(), held),
            Err(CopyError::Signed {
                id: id(),
                name: name("www.home.arpa"),
                rtype,
            }),
            "{rtype}"
        );
    }
}

/// Of two records that a signer makes, the refusal names the first in canonical order, however
/// the transfer ordered them.
#[test]
fn the_refusal_of_a_signed_copy_names_its_first_record() {
    let (_, nsec) = signed().swap_remove(1);
    let later = wire("b.home.arpa", RecordType::NSEC.value(), 300, &nsec);
    let first = wire("a.home.arpa", RecordType::NSEC.value(), 300, &nsec);
    for order in [[later.clone(), first.clone()], [first, later]] {
        let mut held = records("");
        held.extend(order);
        assert!(
            matches!(
                Copy::whole(id(), apex(), held),
                Err(CopyError::Signed { name: found, .. }) if found == name("a.home.arpa")
            ),
            "the first in canonical order"
        );
    }
}

/// Each rule of a zone that decides what an answer holds refuses the copy, and names the record
/// that breaks it. The control of each is the copy without the line that breaks it.
#[test]
fn each_rule_that_decides_an_answer_refuses_the_copy() {
    let at = |owner: &str| name(&format!("{owner}.home.arpa"));
    let cases: Vec<(&str, &str, &str, ZoneError)> = vec![
        (
            "a second SOA",
            "",
            "@ IN SOA ns admin 2 3600 600 604800 300\n",
            ZoneError::TwoSoa { id: id(), found: 2 },
        ),
        (
            "two CNAME records",
            "c IN CNAME a\n",
            "c IN CNAME b\n",
            ZoneError::TwoAliases {
                id: id(),
                name: at("c"),
            },
        ),
        (
            "a CNAME beside data",
            "c IN CNAME a\n",
            "c IN TXT \"t\"\n",
            ZoneError::DataAtAlias {
                id: id(),
                name: at("c"),
                rtype: RecordType::TXT,
            },
        ),
        (
            "data at a cut",
            "sub IN NS ns.example.net.\n",
            "sub IN TXT \"t\"\n",
            ZoneError::DataAtCut {
                id: id(),
                name: at("sub"),
                rtype: RecordType::TXT,
            },
        ),
        (
            "data below a cut",
            "sub IN NS ns.example.net.\n",
            "host.sub IN A 192.0.2.9\n",
            ZoneError::BelowCut {
                id: id(),
                name: at("host.sub"),
                cut: at("sub"),
                rtype: RecordType::A,
            },
        ),
        (
            "data below a DNAME",
            "old IN DNAME example.org.\n",
            "x.old IN A 192.0.2.9\n",
            ZoneError::BelowDname {
                id: id(),
                name: at("x.old"),
                dname: at("old"),
            },
        ),
        (
            "a DNAME beside a CNAME",
            "d IN DNAME example.org.\n",
            "d IN CNAME a\n",
            ZoneError::DnameAtAlias {
                id: id(),
                name: at("d"),
            },
        ),
    ];
    for (label, control, breaking, refusal) in cases {
        assert!(whole(control).is_ok(), "{label}: the control");
        assert_eq!(
            whole(&format!("{control}{breaking}")),
            Err(CopyError::Zone(refusal)),
            "{label}"
        );
    }
    let glue = "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n";
    assert!(
        whole(glue).is_ok(),
        "the address of a server that a cut names"
    );
}

/// A copy with no SOA, and one with no NS at its apex, are refused. The control is the whole copy.
#[test]
fn a_copy_without_its_soa_or_its_apex_ns_is_refused() {
    let all = records("www IN A 192.0.2.1\n");
    assert!(Copy::whole(id(), apex(), all.clone()).is_ok());
    let without = |rtype: RecordType| -> Vec<Record<'static>> {
        all.iter()
            .filter(|record| record.record_type() != rtype)
            .cloned()
            .collect()
    };
    assert_eq!(
        Copy::whole(id(), apex(), without(RecordType::SOA)),
        Err(CopyError::Zone(ZoneError::NoSoa {
            id: id(),
            apex: apex()
        }))
    );
    assert_eq!(
        Copy::whole(id(), apex(), without(RecordType::NS)),
        Err(CopyError::Zone(ZoneError::NoApexNs {
            id: id(),
            apex: apex()
        }))
    );
}

/// Of two records that break one rule, the refusal names the same one in either order of the
/// transfer.
#[test]
fn a_refusal_names_the_same_first_record_in_any_order() {
    let mut held = records("c1 IN CNAME a\nc1 IN TXT \"t\"\nc2 IN CNAME a\nc2 IN TXT \"t\"\n");
    let forward = whole("c1 IN CNAME a\nc1 IN TXT \"t\"\nc2 IN CNAME a\nc2 IN TXT \"t\"\n");
    held.reverse();
    let backward = Copy::whole(id(), apex(), held);
    assert_eq!(forward, backward);
    assert!(
        matches!(&forward, Err(CopyError::Zone(ZoneError::DataAtAlias { name: found, .. }))
            if *found == name("c1.home.arpa")),
        "{forward:?}"
    );
}

/// A cut with no server that a resolver can reach is refused as a zone file, and loads as a copy
/// with a warning that names it. The cut serves.
#[test]
fn a_cut_with_no_glue_loads_with_a_warning() {
    let lines = "sub IN NS ns.sub\n";
    assert_eq!(
        file(lines),
        Err(ZoneError::NoGlue {
            id: id(),
            cut: name("sub.home.arpa")
        })
    );
    let copy = whole(lines).unwrap();
    assert_eq!(
        copy.zone().warnings(),
        [
            ZoneWarning::NoGlue {
                id: id(),
                cut: name("sub.home.arpa")
            },
            ZoneWarning::Unreachable {
                id: id(),
                cut: name("sub.home.arpa"),
                server: name("ns.sub.home.arpa"),
            },
        ]
    );
    assert!(copy.zone().cut_at(&name("sub.home.arpa")).is_some());
    let glued = whole("sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n").unwrap();
    assert_eq!(glued.zone().warnings(), []);
}

/// An MX target that is an alias of the copy, and one below its DNAME, which the check of the
/// targets of a zone file refuses, load as a copy with a warning each. Each such target warns, not
/// only the first, in the order of the keys of their owners. The control holds the host itself.
#[test]
fn a_target_that_is_an_alias_loads_with_a_warning() {
    let at = |owner: &str| name(&format!("{owner}.home.arpa"));
    let lines = "@ IN MX 10 mail\n@ IN MX 20 x.old\nmail IN CNAME host\nhost IN A 192.0.2.7\n\
                 old IN DNAME example.org.\nsrv IN SRV 0 0 25 mail\n";
    assert!(matches!(
        file(lines).unwrap().check_targets(),
        Err(ZoneError::TargetIsAlias { .. })
    ));
    let copy = whole(lines).unwrap();
    assert_eq!(
        copy.zone().warnings(),
        [
            ZoneWarning::TargetIsAlias {
                id: id(),
                name: at("srv"),
                rtype: RecordType::SRV,
                target: at("mail"),
            },
            ZoneWarning::TargetIsAlias {
                id: id(),
                name: apex(),
                rtype: RecordType::MX,
                target: at("mail"),
            },
            ZoneWarning::TargetBelowDname {
                id: id(),
                name: apex(),
                rtype: RecordType::MX,
                target: at("x.old"),
                dname: at("old"),
            },
        ]
    );
    let control = whole("@ IN MX 10 host\nhost IN A 192.0.2.7\n").unwrap();
    assert_eq!(control.zone().warnings(), []);
}

/// The warnings of a zone file about its records stay warnings of a copy: a server inside a cut
/// with no address beside one that a resolver reaches, and an SVCB record in AliasMode with keys.
#[test]
fn each_warning_of_a_zone_file_stays_a_warning_of_a_copy() {
    let lines = "sub IN NS ns.sub\nsub IN NS ns.example.net.\n\
                 www IN HTTPS 0 cdn.example.net. alpn=h2\n";
    let read = file(lines).unwrap();
    let copy = whole(lines).unwrap();
    assert_eq!(copy.zone().warnings(), read.warnings());
    assert_eq!(
        copy.zone().warnings(),
        [
            ZoneWarning::Unreachable {
                id: id(),
                cut: name("sub.home.arpa"),
                server: name("ns.sub.home.arpa"),
            },
            ZoneWarning::AliasKeys {
                id: id(),
                owner: name("www.home.arpa"),
                rtype: RecordType::HTTPS,
            },
        ]
    );
}

/// A copy past the records of one zone is refused. The control is the copy at the bound.
#[test]
fn a_copy_past_the_records_of_a_zone_is_refused() {
    let base = records("");
    let host = |n: usize| {
        Record::new(
            name(&format!("h{n}.home.arpa")),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([10, 0, 0, 1].into()),
        )
    };
    let at = |count: usize| -> Vec<Record<'static>> {
        let mut held = base.clone();
        held.extend((0..count - base.len()).map(host));
        held
    };
    assert!(Copy::whole(id(), apex(), at(MAX_RECORDS)).is_ok());
    assert_eq!(
        Copy::whole(id(), apex(), at(MAX_RECORDS + 1)),
        Err(CopyError::Zone(ZoneError::TooManyRecords {
            id: id(),
            records: MAX_RECORDS + 1,
            limit: MAX_RECORDS,
        }))
    );
}

/// A copy past the names of one zone, inside the bound of its records, is refused. Each record
/// below names ten names. The control holds one record fewer than the bound needs.
#[test]
fn a_copy_past_the_names_of_a_zone_is_refused() {
    let deep = |n: usize| {
        Record::new(
            name(&format!("a.b.c.d.e.f.g.h.i.host{n}.home.arpa")),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([10, 0, 0, 1].into()),
        )
    };
    let with = |count: usize| -> Vec<Record<'static>> {
        let mut held = records("");
        held.extend((0..count).map(deep));
        held
    };
    // The apex and `ns` are two names, and each record names ten.
    let fits = (MAX_NAMES - 2) / 10;
    assert!(Copy::whole(id(), apex(), with(fits)).is_ok());
    let refused = Copy::whole(id(), apex(), with(fits + 1));
    assert!(
        matches!(
            refused,
            Err(CopyError::Zone(ZoneError::TooManyNames {
                limit: MAX_NAMES,
                ..
            }))
        ),
        "{refused:?}"
    );
}

/// A null MX beside another MX, a record in AliasMode beside another of its type, and a DS digest
/// of the wrong length each refuse a zone file, and load as a copy with a warning that names them.
#[test]
fn the_rules_that_only_help_a_writer_warn_for_a_copy() {
    let at = |owner: &str| name(&format!("{owner}.home.arpa"));
    let cases: Vec<(&str, &str, ZoneError, ZoneWarning)> = vec![
        (
            "a null MX beside another MX",
            "mail IN A 192.0.2.25\n@ IN MX 0 .\n@ IN MX 10 mail\n",
            ZoneError::NullMxBeside {
                id: id(),
                name: apex(),
            },
            ZoneWarning::NullMxBeside {
                id: id(),
                name: apex(),
            },
        ),
        (
            "a record in AliasMode beside another",
            "www IN HTTPS 0 cdn.example.net.\nwww IN HTTPS 1 . alpn=h2\n",
            ZoneError::AliasModeBeside {
                id: id(),
                name: at("www"),
                rtype: RecordType::HTTPS,
            },
            ZoneWarning::AliasModeBeside {
                id: id(),
                name: at("www"),
                rtype: RecordType::HTTPS,
            },
        ),
        (
            "a DS digest of the wrong length",
            "sub IN NS ns.example.net.\nsub IN DS 12345 13 2 0011223344\n",
            ZoneError::DsDigestLength {
                id: id(),
                name: at("sub"),
                digest_type: dns_proto::DigestType::SHA256,
                bytes: 5,
                expected: 32,
            },
            ZoneWarning::DsDigestLength {
                id: id(),
                name: at("sub"),
                digest_type: dns_proto::DigestType::SHA256,
                bytes: 5,
                expected: 32,
            },
        ),
    ];
    for (label, lines, refusal, warning) in cases {
        assert_eq!(file(lines), Err(refusal), "{label}: the zone file");
        let copy = whole(lines).unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(copy.zone().warnings(), [warning], "{label}");
    }
}

/// Two DNAME records at one name stay a refusal of a copy, as they are of a zone file: they give
/// two answers to where the names below go. The control holds one.
#[test]
fn two_dname_records_at_one_name_refuse_a_copy() {
    assert!(whole("d IN DNAME a.example.\n").is_ok());
    assert_eq!(
        whole("d IN DNAME a.example.\nd IN DNAME b.example.\n"),
        Err(CopyError::Zone(ZoneError::TwoDnames {
            id: id(),
            name: name("d.home.arpa"),
        }))
    );
}

/// Two SOA records below the apex: the refusal names the first in canonical order, in every order
/// of the transfer. `aa` comes before `b` in canonical order, and after it where a label is read
/// with its length first.
#[test]
fn a_misplaced_soa_is_named_the_same_in_any_order() {
    let soa_at = |owner: &str| {
        let mut soa = soa(2);
        soa.name = name(&format!("{owner}.home.arpa"));
        soa
    };
    let base = records("");
    for misplaced in [[soa_at("b"), soa_at("aa")], [soa_at("aa"), soa_at("b")]] {
        for front in [true, false] {
            let held: Vec<Record<'static>> = match front {
                true => misplaced.iter().cloned().chain(base.clone()).collect(),
                false => base.iter().cloned().chain(misplaced.clone()).collect(),
            };
            assert_eq!(
                Copy::whole(id(), apex(), held),
                Err(CopyError::Zone(ZoneError::SoaPlace {
                    id: id(),
                    apex: apex(),
                    name: name("aa.home.arpa"),
                }))
            );
        }
    }
}

/// Two DS digests of the wrong length at one cut, and one at another: the warnings come in the
/// same order whatever the order of the transfer.
#[test]
fn the_warnings_of_a_copy_come_in_one_order_in_any_order() {
    let lines = "a IN NS ns.example.net.\na IN DS 1 13 2 00\nb IN NS ns.example.net.\n\
                 b IN DS 2 13 2 0011\nb IN DS 3 13 2 001122\n";
    let forward = whole(lines).unwrap();
    let mut held = records(lines);
    held.reverse();
    let backward = Copy::whole(id(), apex(), held).unwrap();
    assert_eq!(forward.zone().warnings().len(), 3);
    assert_eq!(forward.zone().warnings(), backward.zone().warnings());
    let bytes: Vec<usize> = forward
        .zone()
        .warnings()
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::DsDigestLength { bytes, .. } => Some(*bytes),
            _ => None,
        })
        .collect();
    assert_eq!(bytes, [1, 2, 3]);
}

/// A copy with more warnings than [`Copy::MAX_WARNINGS`] keeps the first ones and counts the rest
/// in one more, and its charge of memory holds no more than those. Each cut below gives two
/// warnings. The control is a copy at the bound.
#[test]
fn the_warnings_of_a_copy_are_bounded() {
    let cuts = |count: usize| -> String {
        (0..count)
            .map(|n| format!("s{n} IN NS ns.s{n}\n"))
            .collect()
    };
    let at_bound = whole(&cuts(Copy::MAX_WARNINGS / 2)).unwrap();
    assert_eq!(at_bound.zone().warnings().len(), Copy::MAX_WARNINGS);
    assert!(
        !at_bound
            .zone()
            .warnings()
            .iter()
            .any(|warning| matches!(warning, ZoneWarning::More { .. }))
    );
    let mut many = whole(&cuts(1_000)).unwrap().into_zone();
    let warnings = many.warnings();
    assert_eq!(warnings.len(), Copy::MAX_WARNINGS + 1);
    assert_eq!(
        warnings.last(),
        Some(&ZoneWarning::More {
            id: id(),
            count: 2_000 - Copy::MAX_WARNINGS,
        })
    );
    assert!(many.warnings.capacity() <= Copy::MAX_WARNINGS + 1);
    let charged = many.footprint();
    std::mem::take(&mut many.warnings);
    let spent = charged - many.footprint();
    let each = size_of::<ZoneWarning>() + 2 * 64;
    assert!(
        spent <= (Copy::MAX_WARNINGS + 1) * each,
        "the warnings charge {spent}"
    );
    assert!(
        spent > Copy::MAX_WARNINGS * size_of::<ZoneWarning>(),
        "{spent}"
    );
}

/// A record of another class than IN, and one of a type that holds no data of a zone, are refused
/// and named. The control is the same record in class IN, of a type of data.
#[test]
fn a_record_of_another_class_or_of_no_data_is_refused() {
    let record = |class: Class, rtype: u16| {
        let mut bytes = Vec::new();
        name("www.home.arpa").write(&mut bytes);
        bytes.extend_from_slice(&rtype.to_be_bytes());
        bytes.extend_from_slice(&class.value().to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
        Record::parse(&bytes, 0).unwrap().0.into_owned()
    };
    let with = |extra: Record<'static>| {
        let mut held = records("");
        held.push(extra);
        Copy::whole(id(), apex(), held)
    };
    assert!(with(record(Class::IN, 1)).is_ok());
    assert_eq!(
        with(record(Class::CH, 1)),
        Err(CopyError::Class {
            id: id(),
            name: name("www.home.arpa"),
            rtype: RecordType::A,
            class: Class::CH,
        })
    );
    assert_eq!(
        with(record(Class::IN, 200)),
        Err(CopyError::NotData {
            id: id(),
            name: name("www.home.arpa"),
            rtype: RecordType::new(200),
        })
    );
}

/// The words that an operator reads, each held by a literal.
#[test]
fn the_words_of_a_refusal_and_of_each_warning() {
    let at = |owner: &str| name(&format!("{owner}.home.arpa"));
    assert_eq!(
        CopyError::Signed {
            id: id(),
            name: at("www"),
            rtype: RecordType::RRSIG,
        }
        .to_string(),
        "zone home-arpa: the copy holds a RRSIG record at www.home.arpa., which a signer makes, \
         and this server serves no signed zone yet"
    );
    assert_eq!(
        CopyError::Zone(ZoneError::NoSoa {
            id: id(),
            apex: apex()
        })
        .to_string(),
        "zone home-arpa holds no SOA record for home.arpa."
    );
    assert_eq!(
        ZoneWarning::NoGlue {
            id: id(),
            cut: at("sub"),
        }
        .to_string(),
        "zone home-arpa delegates sub.home.arpa. to servers below its cuts, and none has an \
         address. A resolver cannot reach them, and the copy loads because its primary serves it so"
    );
    assert_eq!(
        ZoneWarning::TargetIsAlias {
            id: id(),
            name: apex(),
            rtype: RecordType::MX,
            target: at("mail"),
        }
        .to_string(),
        "zone home-arpa holds a MX record at home.arpa. whose target mail.home.arpa. is an alias, \
         and the copy loads because its primary serves it so"
    );
    assert_eq!(
        ZoneWarning::TargetBelowDname {
            id: id(),
            name: apex(),
            rtype: RecordType::MX,
            target: at("x.old"),
            dname: at("old"),
        }
        .to_string(),
        "zone home-arpa holds a MX record at home.arpa. whose target x.old.home.arpa. is below the \
         DNAME at old.home.arpa., and the copy loads because its primary serves it so"
    );
    assert_eq!(
        CopyError::Class {
            id: id(),
            name: at("www"),
            rtype: RecordType::A,
            class: Class::CH,
        }
        .to_string(),
        "zone home-arpa: the copy holds a A record at www.home.arpa. of the class CH, and a zone \
         holds class IN alone"
    );
    assert_eq!(
        CopyError::NotData {
            id: id(),
            name: at("www"),
            rtype: RecordType::new(200),
        }
        .to_string(),
        "zone home-arpa: the copy holds a record of the type TYPE200 at www.home.arpa., which \
         holds no data of a zone"
    );
    assert_eq!(
        ZoneWarning::NullMxBeside {
            id: id(),
            name: apex(),
        }
        .to_string(),
        "zone home-arpa holds a null MX at home.arpa. beside another MX, and the copy loads \
         because its primary serves it so"
    );
    assert_eq!(
        ZoneWarning::AliasModeBeside {
            id: id(),
            name: at("www"),
            rtype: RecordType::HTTPS,
        }
        .to_string(),
        "zone home-arpa holds a HTTPS record in AliasMode at www.home.arpa. beside another HTTPS \
         record, and the copy loads because its primary serves it so"
    );
    assert_eq!(
        ZoneWarning::DsDigestLength {
            id: id(),
            name: at("sub"),
            digest_type: dns_proto::DigestType::SHA256,
            bytes: 5,
            expected: 32,
        }
        .to_string(),
        "zone home-arpa holds a DS record at sub.home.arpa. with a SHA-256 digest of 5 bytes, and \
         that digest is 32 bytes. The copy loads because its primary serves it so"
    );
    assert_eq!(
        ZoneWarning::More { id: id(), count: 7 }.to_string(),
        "zone home-arpa holds 7 more warnings, and the copy keeps only the first ones"
    );
}

/// The SOA record of the home zone at `serial`.
fn soa(serial: u32) -> Record<'static> {
    read(&format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n"
    ))
    .remove(0)
}

/// The one record of `line`, in the home zone.
fn one(line: &str) -> Record<'static> {
    read(&format!("$TTL 300\n{line}\n")).remove(0)
}

/// The difference from `older` to `newer` that deletes the records of `deleted` and adds those of
/// `added`, each a line.
fn change(older: u32, newer: u32, deleted: &[&str], added: &[&str]) -> Difference {
    Difference::new(
        soa(older),
        soa(newer),
        deleted.iter().map(|line| one(line)).collect(),
        added.iter().map(|line| one(line)).collect(),
    )
    .unwrap()
}

/// The records that the copy serves, each as its line, sorted.
fn lines(copy: &Copy) -> Vec<String> {
    let mut lines: Vec<String> = copy.zone().holds().map(ToString::to_string).collect();
    lines.sort();
    lines
}

/// A chain of two differences applies in its order: the records after it are the records of a
/// whole copy of the zone after, and the copy before stays as it was.
#[test]
fn a_chain_of_differences_applies_in_its_order() {
    let copy = whole("www IN A 192.0.2.1\nold IN TXT \"gone\"\n").unwrap();
    let first = change(1, 2, &["old IN TXT \"gone\""], &["new IN A 192.0.2.2"]);
    let second = change(2, 3, &["www IN A 192.0.2.1"], &["www IN A 192.0.2.3"]);
    let applied = copy.apply([&first, &second]).unwrap();
    let after = Copy::whole(
        id(),
        apex(),
        read(&HOME.replace("admin 1", "admin 3").replace(
            "ns IN A 192.0.2.1\n",
            "ns IN A 192.0.2.1\nwww IN A 192.0.2.3\nnew IN A 192.0.2.2\n",
        )),
    )
    .unwrap();
    assert_eq!(applied, after);
    assert_eq!(applied.zone().soa().serial, Serial::new(3));
    assert_eq!(
        copy,
        whole("www IN A 192.0.2.1\nold IN TXT \"gone\"\n").unwrap()
    );
    assert_eq!(
        copy.apply([]),
        Ok(copy.clone()),
        "no difference changes nothing"
    );
}

/// A first difference that does not start at the serial of the copy is refused, with both
/// serials. The control starts at it.
#[test]
fn a_first_difference_that_starts_elsewhere_is_refused() {
    let copy = whole("").unwrap();
    assert_eq!(
        copy.apply([&change(2, 3, &[], &[])]),
        Err(CopyApplyError::Start {
            serial: Serial::new(1),
            starts: Serial::new(2),
        })
    );
    assert!(copy.apply([&change(1, 3, &[], &[])]).is_ok());
}

/// A difference that does not start where the one before it ended is refused at its place, with
/// both serials. The control closes the gap.
#[test]
fn a_gap_between_two_differences_is_refused() {
    let copy = whole("").unwrap();
    let first = change(1, 2, &[], &["a IN A 192.0.2.1"]);
    assert_eq!(
        copy.apply([&first, &change(3, 4, &[], &[])]),
        Err(CopyApplyError::Gap {
            at: 1,
            ended: Serial::new(2),
            starts: Serial::new(3),
        })
    );
    assert!(copy.apply([&first, &change(2, 4, &[], &[])]).is_ok());
}

/// A deletion of a record that the copy does not hold is refused, and names it. So is an older SOA
/// at the serial of the copy with other fields. The control deletes a record that the copy holds.
#[test]
fn a_deletion_of_a_record_that_is_not_there_is_refused() {
    let copy = whole("www IN A 192.0.2.1\n").unwrap();
    assert_eq!(
        copy.apply([&change(1, 2, &["www IN A 192.0.2.9"], &[])]),
        Err(CopyApplyError::Missing {
            at: 0,
            record: Box::new(one("www IN A 192.0.2.9")),
        })
    );
    let other = Difference::new(
        one("@ IN SOA ns admin 1 7200 600 604800 300"),
        soa(2),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        copy.apply([&other]),
        Err(CopyApplyError::Missing {
            at: 0,
            record: Box::new(one("@ IN SOA ns admin 1 7200 600 604800 300")),
        })
    );
    assert!(
        copy.apply([&change(1, 2, &["www IN A 192.0.2.1"], &[])])
            .is_ok()
    );
}

/// An addition of a record that the copy holds is refused, and names it, at any lifetime and in any
/// case of its owner. The control deletes it in the same difference first, which a change of its
/// lifetime or its case is.
#[test]
fn an_addition_of_a_record_that_is_there_is_refused() {
    let copy = whole("www IN A 192.0.2.1\n").unwrap();
    for line in ["www IN A 192.0.2.1", "WWW 60 IN A 192.0.2.1"] {
        assert_eq!(
            copy.apply([&change(1, 2, &[], &[line])]),
            Err(CopyApplyError::Present {
                at: 0,
                record: Box::new(one(line)),
            }),
            "{line}"
        );
        assert!(
            copy.apply([&change(1, 2, &["www IN A 192.0.2.1"], &[line])])
                .is_ok(),
            "{line}"
        );
    }
}

/// A deletion takes a record in another case of its owner, or of a name in its data, and at
/// another lifetime: records compare in canonical form, and the lifetime is no part of one. An
/// added record keeps its case.
#[test]
fn a_deletion_takes_a_record_in_any_case_and_at_any_lifetime() {
    let copy = whole("www IN MX 10 Mail\n").unwrap();
    let applied = copy
        .apply([&change(
            1,
            2,
            &["WWW 60 IN MX 10 mail"],
            &["Www IN MX 20 mail"],
        )])
        .unwrap();
    assert_eq!(
        set(&applied, "www.home.arpa", RecordType::MX),
        [(
            String::from("Www.home.arpa."),
            String::from("20 mail.home.arpa."),
            300
        )]
    );
}

/// A record added at another lifetime than the rest of its set takes the set to the lower one, as
/// a whole copy does. The control adds it at the lifetime of the set.
#[test]
fn an_added_record_at_another_lifetime_lowers_its_set() {
    let copy = whole("www IN A 192.0.2.1\n").unwrap();
    let lifetimes = |copy: &Copy| -> Vec<u32> {
        set(copy, "www.home.arpa", RecordType::A)
            .into_iter()
            .map(|(.., ttl)| ttl)
            .collect()
    };
    let lower = copy
        .apply([&change(1, 2, &[], &["www 60 IN A 192.0.2.2"])])
        .unwrap();
    assert_eq!(lifetimes(&lower), [60, 60]);
    let same = copy
        .apply([&change(1, 2, &[], &["www 300 IN A 192.0.2.2"])])
        .unwrap();
    assert_eq!(lifetimes(&same), [300, 300]);
}

/// The records after the differences meet the rules of a whole copy: data below a cut, and a record
/// that a signer makes, are refused with the refusal of a whole copy. The control adds the glue of
/// the cut.
#[test]
fn the_records_after_an_apply_meet_the_rules_of_a_copy() {
    let copy = whole("sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n").unwrap();
    assert_eq!(
        copy.apply([&change(1, 2, &[], &["host.sub IN A 192.0.2.9"])]),
        Err(CopyApplyError::Refused(CopyError::Zone(
            ZoneError::BelowCut {
                id: id(),
                name: name("host.sub.home.arpa"),
                cut: name("sub.home.arpa"),
                rtype: RecordType::A,
            }
        )))
    );
    let (_, rrsig) = signed().remove(0);
    let signature = wire("www.home.arpa", RecordType::RRSIG.value(), 300, &rrsig);
    let signing = Difference::new(soa(1), soa(2), Vec::new(), vec![signature]).unwrap();
    assert_eq!(
        copy.apply([&signing]),
        Err(CopyApplyError::Refused(CopyError::Signed {
            id: id(),
            name: name("www.home.arpa"),
            rtype: RecordType::RRSIG,
        }))
    );
    assert!(
        copy.apply([&change(1, 2, &[], &["ns.sub IN AAAA 2001:db8::53"])])
            .is_ok()
    );
}

/// The data and the lifetime of each record of a set.
type Lifetimes = Vec<(String, u32)>;

/// The data and the lifetime of each A record at `owner` that the copy holds as the
/// primary sent it, and of each that its zone serves, each sorted.
fn lifetimes(copy: &Copy, owner: &str) -> (Lifetimes, Lifetimes) {
    let owner = name(owner);
    let of = |records: Vec<&Record<'static>>| {
        let mut found: Vec<(String, u32)> = records
            .into_iter()
            .filter(|record| record.name == owner && record.record_type() == RecordType::A)
            .map(|record| (record.rdata.to_string(), record.ttl.seconds()))
            .collect();
        found.sort();
        found
    };
    (
        of(copy.received().collect()),
        of(copy.zone().holds().collect()),
    )
}

fn pairs(list: &[(&str, u32)]) -> Lifetimes {
    list.iter()
        .map(|(data, ttl)| (String::from(*data), *ttl))
        .collect()
}

/// A whole transfer of two records of one set at 300 and 60, then a difference that deletes the
/// one at 60: the copy is the whole copy of the one at 300, and serves it at 300. The copy keeps
/// each record at the lifetime that the primary sent, and its zone serves the set at the lowest.
#[test]
fn a_difference_applies_to_the_lifetimes_that_the_primary_sent() {
    let copy = whole("www 300 IN A 192.0.2.1\nwww 60 IN A 192.0.2.2\n").unwrap();
    assert_eq!(
        lifetimes(&copy, "www.home.arpa"),
        (
            pairs(&[("192.0.2.1", 300), ("192.0.2.2", 60)]),
            pairs(&[("192.0.2.1", 60), ("192.0.2.2", 60)]),
        )
    );
    let applied = copy
        .apply([&change(1, 2, &["www 60 IN A 192.0.2.2"], &[])])
        .unwrap();
    let after = Copy::whole(
        id(),
        apex(),
        read(&format!(
            "{}www 300 IN A 192.0.2.1\n",
            HOME.replace("admin 1", "admin 2")
        )),
    )
    .unwrap();
    assert_eq!(applied, after);
    assert_eq!(
        lifetimes(&applied, "www.home.arpa"),
        (pairs(&[("192.0.2.1", 300)]), pairs(&[("192.0.2.1", 300)]))
    );
}

/// Two applies one after the other give the copy that one apply of both gives, the lifetimes
/// that the primary sent included.
#[test]
fn two_applies_give_the_copy_of_one() {
    let copy = whole("www 300 IN A 192.0.2.1\nwww 60 IN A 192.0.2.2\n").unwrap();
    let first = change(1, 2, &[], &["www 30 IN A 192.0.2.3"]);
    let second = change(
        2,
        3,
        &["www 30 IN A 192.0.2.3", "www 60 IN A 192.0.2.2"],
        &["www 3600 IN A 192.0.2.4"],
    );
    let stepped = copy.apply([&first]).unwrap().apply([&second]).unwrap();
    let once = copy.apply([&first, &second]).unwrap();
    assert_eq!(stepped, once);
    assert_eq!(
        lifetimes(&once, "www.home.arpa"),
        (
            pairs(&[("192.0.2.1", 300), ("192.0.2.4", 3600)]),
            pairs(&[("192.0.2.1", 300), ("192.0.2.4", 300)]),
        )
    );
}

/// The first fault ends the apply: a later difference that would fail otherwise is not reached,
/// and the fault names the place of the first.
#[test]
fn the_first_fault_ends_the_apply() {
    let copy = whole("").unwrap();
    let missing = change(1, 2, &["a IN A 192.0.2.1"], &[]);
    let present = change(2, 3, &[], &["ns IN A 192.0.2.1"]);
    assert_eq!(
        copy.apply([&missing, &present]),
        Err(CopyApplyError::Missing {
            at: 0,
            record: Box::new(one("a IN A 192.0.2.1")),
        })
    );
    assert_eq!(
        lines(&copy),
        lines(&whole("").unwrap()),
        "the copy before stays"
    );
}

/// The words of each fault, held by a literal.
#[test]
fn the_words_of_each_fault_of_an_apply() {
    let texts = [
        (
            CopyApplyError::Start {
                serial: Serial::new(1),
                starts: Serial::new(2),
            },
            "the first difference starts at the serial 2, and the copy is at 1",
        ),
        (
            CopyApplyError::Gap {
                at: 1,
                ended: Serial::new(2),
                starts: Serial::new(3),
            },
            "difference 1 starts at the serial 3, and the difference before it ended at 2",
        ),
        (
            CopyApplyError::Missing {
                at: 0,
                record: Box::new(one("www IN A 192.0.2.9")),
            },
            "difference 0 deletes www.home.arpa. 300 IN A 192.0.2.9, which the copy does not hold",
        ),
        (
            CopyApplyError::Present {
                at: 2,
                record: Box::new(one("www IN A 192.0.2.9")),
            },
            "difference 2 adds www.home.arpa. 300 IN A 192.0.2.9, which the copy holds",
        ),
    ];
    for (fault, words) in texts {
        assert_eq!(fault.to_string(), words);
    }
}

/// The seeds of the fuzz target `copy_apply`, in the bytes that it reads: a pick of a zone, then
/// the differences, each a byte of its older SOA, its steps, and its deleted and added records.
/// A record added, a chain, a first serial elsewhere, a gap, an older SOA with other fields, a
/// deletion and an addition that are faults, a change of a lifetime, a record that a signer makes,
/// data below a cut, a serial that wraps, and a deletion of the record at 60 of a set at two
/// lifetimes, after which the set serves at 300. Written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_copy_apply_target() {
    // A drawn record: the place of its owner, of its lifetime, its kind and its value.
    let new_address = [13, 2, 0, 7];
    let below_dname = [9, 2, 0, 9];
    let below_cut = [7, 2, 0, 9];
    let rrsig = [1, 2, 7, 0];
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("add", [&[0, 2, 0, 0, 1, 0][..], &new_address].concat()),
        (
            "chain",
            [&[0, 2, 0, 0, 1, 0][..], &new_address, &[3, 0, 1, 2, 3, 0]].concat(),
        ),
        ("start", vec![0, 0, 4, 0, 0, 0]),
        ("gap", vec![0, 2, 0, 0, 0, 7, 1, 0, 0, 0]),
        ("soa", vec![0, 1, 0, 0, 0]),
        (
            "missing",
            [&[0, 2, 0, 1, 1, 0][..], &below_dname, &[0]].concat(),
        ),
        ("present", vec![0, 2, 0, 0, 1, 1, 2]),
        ("lifetime", vec![0, 2, 0, 1, 0, 5, 1, 2, 3]),
        ("signed", [&[0, 2, 0, 0, 1, 0][..], &rrsig].concat()),
        ("below-cut", [&[0, 2, 0, 0, 1, 0][..], &below_cut].concat()),
        ("wrap", vec![1, 0x82, 255, 0, 0, 2, 255, 0, 0]),
        ("received", vec![0, 2, 0, 1, 2, 8, 0]),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/copy_apply");
    for (label, bytes) in seeds {
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
