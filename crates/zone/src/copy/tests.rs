//! The tests of [`Copy::whole`]: the lifetime of a set, the refusal of a signed copy, each rule of a
//! zone that refuses a copy, each that warns, and the bounds, each beside its control.

use dns_proto::{Class, RData, Record, RecordType, Ttl};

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
}
