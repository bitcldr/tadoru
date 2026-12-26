use super::*;
use crate::heap::heap_block;
use crate::{Algorithm, DigestType, Ds, Soa, Ttl, TxtData};
use std::net::Ipv4Addr;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(600).unwrap(), rdata)
}

/// The SOA of version `serial` of the zone of RFC 1995 section 7.
fn soa_at(owner: &str, serial: u32) -> Record<'static> {
    record(
        owner,
        RData::Soa(Soa {
            mname: name("ns.jain.ad.jp."),
            rname: name("mohta.jain.ad.jp."),
            serial: crate::Serial::new(serial),
            refresh: 600,
            retry: 600,
            expire: 3_600_000,
            minimum: 604_800,
        }),
    )
}

fn soa(serial: u32) -> Record<'static> {
    soa_at("jain.ad.jp.", serial)
}

fn a(owner: &str, address: [u8; 4]) -> Record<'static> {
    record(owner, RData::A(Ipv4Addr::from(address)))
}

fn txt(owner: &str, text: &[u8]) -> Record<'static> {
    let mut wire = vec![u8::try_from(text.len()).unwrap()];
    wire.extend_from_slice(text);
    record(owner, RData::Txt(TxtData::new(&wire).unwrap().into_owned()))
}

/// The first change of the example: NEZU is removed and JAIN-BB is added.
fn first() -> Difference {
    Difference::new(
        soa(1),
        soa(2),
        vec![a("NEZU.JAIN.AD.JP.", [133, 69, 136, 5])],
        vec![
            a("JAIN-BB.JAIN.AD.JP.", [133, 69, 136, 4]),
            a("JAIN-BB.JAIN.AD.JP.", [192, 41, 197, 2]),
        ],
    )
    .unwrap()
}

/// The records come in the order of RFC 1995 section 4, and their octets are counted by hand: an
/// SOA is 75 (owner 12, the fixed 10, data 15 + 18 + 20), NEZU 31 (17 + 10 + 4), JAIN-BB 34
/// (20 + 10 + 4). The control is the second change of the example, 2 to 3, of 75 + 34 + 75 + 34.
#[test]
fn records_come_in_the_order_of_rfc_1995() {
    let difference = first();
    let expected = vec![
        soa(1),
        a("NEZU.JAIN.AD.JP.", [133, 69, 136, 5]),
        soa(2),
        a("JAIN-BB.JAIN.AD.JP.", [133, 69, 136, 4]),
        a("JAIN-BB.JAIN.AD.JP.", [192, 41, 197, 2]),
    ];
    assert_eq!(difference.records().cloned().collect::<Vec<_>>(), expected);
    assert_eq!(difference.wire_len(), 249);
    assert_eq!(
        (
            difference.older_serial().value(),
            difference.newer_serial().value()
        ),
        (1, 2)
    );
    let second = Difference::new(
        soa(2),
        soa(3),
        vec![a("JAIN-BB.JAIN.AD.JP.", [133, 69, 136, 4])],
        vec![a("JAIN-BB.JAIN.AD.JP.", [133, 69, 136, 3])],
    )
    .unwrap();
    assert_eq!(second.wire_len(), 218);
    assert_eq!(second.records().nth(2), Some(&soa(3)));
}

/// Each refusal of `new` beside its control, which differs in the one fault and is taken.
#[test]
fn each_refusal_of_new_has_its_control() {
    let apex_a = || a("jain.ad.jp.", [192, 0, 2, 1]);
    let other_class = || {
        let mut soa = soa(2);
        soa.class = Class::CH;
        soa
    };
    let mut copy = a("www.jain.ad.jp.", [192, 0, 2, 1]);
    copy.name = name("WWW.JAIN.AD.JP.");
    copy.ttl = Ttl::new(60).unwrap();
    type Parts = (
        Record<'static>,
        Record<'static>,
        Vec<Record<'static>>,
        Vec<Record<'static>>,
    );
    let www = || a("www.jain.ad.jp.", [192, 0, 2, 1]);
    let cases: Vec<(&str, Parts, Parts, SequenceError)> = vec![
        (
            "an A record as the older SOA",
            (apex_a(), soa(2), vec![], vec![]),
            (soa(1), soa(2), vec![], vec![]),
            SequenceError::NotSoa,
        ),
        (
            "an A record as the newer SOA",
            (soa(1), apex_a(), vec![], vec![]),
            (soa(1), soa(2), vec![], vec![]),
            SequenceError::NotSoa,
        ),
        (
            "an SOA of class CH",
            (soa(1), other_class(), vec![], vec![]),
            (soa(1), soa(2), vec![], vec![]),
            SequenceError::Class(Class::CH),
        ),
        (
            "two owners, the control the apex in capitals",
            (soa(1), soa_at("sub.jain.ad.jp.", 2), vec![], vec![]),
            (soa(1), soa_at("JAIN.AD.JP.", 2), vec![], vec![]),
            SequenceError::TwoOwners,
        ),
        (
            "the same serial",
            (soa(1), soa(1), vec![], vec![]),
            (soa(1), soa(2), vec![], vec![]),
            SequenceError::NotAhead,
        ),
        (
            "a serial behind",
            (soa(2), soa(1), vec![], vec![]),
            (soa(u32::MAX), soa(0), vec![], vec![]),
            SequenceError::NotAhead,
        ),
        (
            "2^31 ahead, the control 2^31 - 1",
            (soa(1), soa(1 + (1 << 31)), vec![], vec![]),
            (soa(1), soa(1 << 31), vec![], vec![]),
            SequenceError::NotAhead,
        ),
        (
            "an added record of class CH",
            (soa(1), soa(2), vec![], vec![other_class()]),
            (soa(1), soa(2), vec![], vec![www()]),
            SequenceError::Class(Class::CH),
        ),
        (
            "a deleted record outside the zone, the control at the apex",
            (
                soa(1),
                soa(2),
                vec![a("example.com.", [192, 0, 2, 1])],
                vec![],
            ),
            (soa(1), soa(2), vec![apex_a()], vec![]),
            SequenceError::OutOfZone(name("example.com.")),
        ),
        (
            "an SOA among the deleted records",
            (soa(1), soa(2), vec![soa(1)], vec![]),
            (soa(1), soa(2), vec![www()], vec![]),
            SequenceError::SoaInList,
        ),
        (
            "an SOA among the added records",
            (soa(1), soa(2), vec![], vec![soa(2)]),
            (soa(1), soa(2), vec![], vec![www()]),
            SequenceError::SoaInList,
        ),
        (
            "a copy in another case with another TTL, the control in both lists",
            (soa(1), soa(2), vec![www(), copy.clone()], vec![]),
            (soa(1), soa(2), vec![www()], vec![copy]),
            SequenceError::Twice,
        ),
        (
            "a copy, the control other data",
            (soa(1), soa(2), vec![], vec![www(), www()]),
            (
                soa(1),
                soa(2),
                vec![],
                vec![www(), a("www.jain.ad.jp.", [192, 0, 2, 2])],
            ),
            SequenceError::Twice,
        ),
    ];
    for (case, fault, control, error) in cases {
        let (older, newer, deleted, added) = fault;
        assert_eq!(
            Difference::new(older, newer, deleted, added),
            Err(error),
            "{case}"
        );
        let (older, newer, deleted, added) = control;
        let made = Difference::new(older, newer, deleted, added);
        assert!(made.is_ok(), "{case}: the control gave {made:?}");
    }
}

/// Of two faults, the earlier check of `new` wins.
#[test]
fn the_earlier_check_of_new_wins() {
    let www = || a("www.jain.ad.jp.", [192, 0, 2, 1]);
    let pairs = [
        (soa(2), soa(1), vec![soa(1)], SequenceError::NotAhead),
        (
            soa(1),
            soa_at("sub.jain.ad.jp.", 0),
            vec![],
            SequenceError::TwoOwners,
        ),
        (
            soa(1),
            soa(2),
            vec![a("example.com.", [192, 0, 2, 1]), www(), www()],
            SequenceError::OutOfZone(name("example.com.")),
        ),
    ];
    for (older, newer, deleted, error) in pairs {
        assert_eq!(
            Difference::new(older, newer, deleted, Vec::new()),
            Err(error.clone()),
            "{error}"
        );
    }
}

/// The cuts are the owners below the apex of the NS and DS records of both lists, each once in the
/// case of its first record. An NS at the apex and an A record below it are not cuts. The control
/// without the records at `sub` has none.
#[test]
fn cuts_are_the_owners_below_the_apex_of_ns_and_ds() {
    let ns = |owner: &str| record(owner, RData::Ns(name("ns.example.net.")));
    let ds = record(
        "SUB.jain.ad.jp.",
        RData::Ds(Ds::new(
            1,
            Algorithm::new(13),
            DigestType::SHA256,
            vec![7; 32],
        )),
    );
    let made = Difference::new(
        soa(1),
        soa(2),
        vec![ns("jain.ad.jp."), ns("sub.jain.ad.jp.")],
        vec![a("sub.jain.ad.jp.", [192, 0, 2, 1]), ds],
    )
    .unwrap();
    assert_eq!(made.cuts(), &[name("sub.jain.ad.jp.")]);
    assert_eq!(made.cuts()[0].wire(), name("sub.jain.ad.jp.").wire());
    let control = Difference::new(
        soa(1),
        soa(2),
        vec![ns("jain.ad.jp.")],
        vec![a("www.jain.ad.jp.", [192, 0, 2, 1])],
    )
    .unwrap();
    assert!(control.cuts().is_empty());
}

/// `heap_size` grows by the octets of a longer name and of longer data, and by the slots of a
/// list at its capacity. The control is a difference of the same lengths, which is the same size.
#[test]
fn heap_size_grows_with_a_longer_name_and_longer_data() {
    let with = |deleted: Vec<Record<'static>>| {
        Difference::new(soa(1), soa(2), deleted, Vec::new())
            .unwrap()
            .heap_size()
    };
    let base = with(vec![txt("abc.jain.ad.jp.", b"0123456789")]);
    assert_eq!(with(vec![txt("xyz.jain.ad.jp.", b"9876543210")]), base);
    assert_eq!(
        with(vec![txt("abcdef.jain.ad.jp.", b"0123456789")]),
        base + 3
    );
    assert_eq!(
        with(vec![txt("abc.jain.ad.jp.", b"0123456789abcdefghij")]),
        base + 10
    );
    let mut roomy = Vec::with_capacity(8);
    roomy.push(txt("abc.jain.ad.jp.", b"0123456789"));
    let spare = roomy.capacity() - 1;
    assert_eq!(with(roomy), base + spare * size_of::<Record<'static>>());
}

/// A copy has no spare room in its lists, and says so: its kept size is that of a new walk, and of
/// the difference with no spare room. Break: copy the kept size.
#[test]
fn a_copy_counts_its_memory_again() {
    let with = |room: usize| {
        let mut list = Vec::with_capacity(room);
        list.push(txt("abc.jain.ad.jp.", b"0123456789"));
        Difference::new(soa(1), soa(2), list.clone(), list).unwrap()
    };
    let (roomy, exact) = (with(100), with(1));
    let copy = roomy.clone();
    assert_eq!(copy, roomy);
    assert!(roomy.heap_size() > exact.heap_size());
    assert_eq!(copy.heap_size(), copy.held());
    assert_eq!(copy.heap_size(), exact.heap_size());
    assert_eq!(copy.wire_len(), roomy.wire_len());
}

/// A record read from its wire form owns a block of exactly its length.
fn read_back(record: &Record<'_>) -> Record<'static> {
    let mut wire = Vec::new();
    record.write(&mut wire).unwrap();
    Record::parse(&wire, 0).unwrap().0.into_owned()
}

/// `heap_bound` counts each block at its capacity, as an allocator rounds it. An owner of 15
/// octets takes a block of 32, and one of 60 a block of 80, so the bound grows by 48, written by
/// hand. The control is another owner of 15 octets.
#[test]
fn heap_bound_counts_each_block_at_its_capacity() {
    let with = |owner: &str| {
        let deleted = vec![read_back(&a(owner, [192, 0, 2, 1]))];
        Difference::new(read_back(&soa(1)), read_back(&soa(2)), deleted, Vec::new())
            .unwrap()
            .heap_bound()
    };
    let short = "abc.jain.ad.jp.";
    let long = format!("{}.jain.ad.jp.", "x".repeat(47));
    assert_eq!(name(short).wire_len(), 16);
    assert_eq!(name(&long).wire_len(), 60);
    assert_eq!(heap_block(16), 32);
    assert_eq!(with("xyz.jain.ad.jp."), with(short));
    assert_eq!(with(&long), with(short) + 48);
}

/// A record of the type `value` at `owner`, with no data, read from its wire form as a record of
/// the network is.
fn typed(owner: &str, value: u16) -> Record<'static> {
    let mut wire = Vec::new();
    name(owner).write(&mut wire);
    wire.extend_from_slice(&value.to_be_bytes());
    wire.extend_from_slice(&[0, 1, 0, 0, 0x02, 0x58, 0, 0]);
    Record::parse(&wire, 0).unwrap().0.into_owned()
}

/// A type that holds no data of a zone is refused as the reader refuses it: TSIG (250) and the
/// reserved 65535, in either list. It comes after `OutOfZone` and before `Twice`. The control is
/// 127, the type next to the edge of 128, which holds data, and an A record.
#[test]
fn a_type_that_holds_no_data_is_refused() {
    let www = || a("www.jain.ad.jp.", [192, 0, 2, 1]);
    for value in [250, 65_535] {
        let fault = typed("www.jain.ad.jp.", value);
        let refused = Err(SequenceError::NotData(RecordType::new(value)));
        assert_eq!(
            Difference::new(soa(1), soa(2), vec![fault.clone()], Vec::new()),
            refused,
            "{value} deleted"
        );
        assert_eq!(
            Difference::new(soa(1), soa(2), Vec::new(), vec![www(), fault.clone()]),
            refused,
            "{value} added"
        );
        let outside = typed("example.com.", value);
        assert_eq!(
            Difference::new(soa(1), soa(2), vec![outside], Vec::new()),
            Err(SequenceError::OutOfZone(name("example.com."))),
            "{value} outside"
        );
        assert_eq!(
            Difference::new(soa(1), soa(2), vec![fault.clone(), fault], Vec::new()),
            refused,
            "{value} twice"
        );
    }
    let control = Difference::new(
        soa(1),
        soa(2),
        vec![typed("www.jain.ad.jp.", 127)],
        vec![www()],
    );
    assert!(control.is_ok(), "{control:?}");
}
