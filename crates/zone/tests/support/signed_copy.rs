//! The rules of a signed copy over drawn transfers. The property of `tests/signed_copies.rs` and the
//! fuzz target `signed_copy` share it.
//!
//! Two versions of one zone are drawn, each with its chains and with some faults, and the second one
//! comes as a whole transfer and as differences. What must hold:
//!
//! - A transfer with no fault loads. Its proofs come from the first NSEC3 chain that an NSEC3PARAM
//!   record names, else from the NSEC chain.
//! - A copy that loads holds the records of the transfer, octet for octet, each once by its identity. It
//!   has a proof for each drawn question, with a signature over each record of it, and all of one chain. A
//!   denial, a wildcard answer and a referral with no DS set have one record of denial at least.
//! - The text of a copy reads back into the same copy, and writes again as the same text.
//! - The differences give what the whole transfer of their end gives, the same copy or the same refusal.
//! - The path for a copy with no signer refuses each record of a signer, and takes a transfer with none
//!   as the other path does.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use dns_proto::text::Word;
use dns_proto::transfer::Difference;
use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};
use zone::copy::{Copy, CopyApplyError, CopyError, CopyMark};
use zone::fixtures::{CopyChain, signed_copy};
use zone::{Found, ZoneId};

/// The questions of one version at most.
pub const QUESTIONS: u64 = 8;

/// The sets of a drawn zone beside its apex, each taken or left out. A name below `*.e` makes an empty
/// wildcard, which no NSEC chain takes.
const SETS: [&[(&str, &str, &str)]; 11] = [
    &[("www", "A", "192.0.2.10"), ("WWW", "A", "192.0.2.11")],
    &[("www", "MX", "10 ns")],
    &[("deep.b.a", "A", "192.0.2.12")],
    &[("*.w", "TXT", "wild")],
    &[("cut", "NS", "ns.cut"), ("ns.cut", "A", "192.0.2.53")],
    &[
        ("safe", "NS", "ns.safe"),
        ("ns.safe", "A", "192.0.2.54"),
        (
            "safe",
            "DS",
            "4711 13 2 7777777777777777777777777777777777777777777777777777777777777777",
        ),
    ],
    &[("alias", "CNAME", "www")],
    &[("*.alias", "CNAME", "www")],
    &[("moved", "DNAME", "b.a")],
    &[("under.*.e", "A", "192.0.2.13")],
    &[("@", "TXT", "apex")],
];

/// The owners of a drawn question and of a drawn record.
const OWNERS: [&str; 18] = [
    "@",
    "www",
    "WwW",
    "a",
    "b.a",
    "deep.b.a",
    "x.w",
    "*.w",
    "w",
    "cut",
    "x.cut",
    "safe",
    "alias",
    "x.alias",
    "x.moved",
    "under.*.e",
    "none",
    "zz.none",
];

/// The types of a drawn question.
const ASKED: [u16; 12] = [1, 2, 5, 6, 15, 16, 43, 47, 48, 51, 255, 999];

/// The types of a drawn record: some of the source, those of a signer, and one that no build knows.
const TYPES: [u16; 9] = [1, 16, 43, 46, 47, 48, 50, 51, 999];

/// What a drawn transfer gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Took {
    Nsec,
    Nsec3,
    Plain,
    NoChain,
    Unsigned,
    OffApex,
    /// A fault that a copy with no signer has too.
    Refused,
}

type Draw<'d> = &'d mut dyn FnMut(u64) -> u64;

/// The numbers of [`hold_drawn_transfers`] from `octets`, one octet for each, and zero after the last.
pub fn draws(octets: &[u8]) -> impl FnMut(u64) -> u64 + '_ {
    let mut octets = octets.iter();
    move |below| octets.next().map_or(0, |octet| u64::from(*octet)) % below
}

fn pick<T: Clone>(draw: Draw<'_>, from: &[T]) -> Option<T> {
    let count = u64::try_from(from.len()).unwrap_or(u64::MAX);
    let at = usize::try_from(draw(count.max(1))).unwrap_or_default();
    from.get(at).cloned()
}

fn apex() -> Name<'static> {
    Name::from_text("example.test").expect("the apex")
}

fn id() -> ZoneId {
    ZoneId::new("example-test").expect("an id")
}

fn owner(relative: &str) -> Name<'static> {
    match relative {
        "@" => apex(),
        _ => Name::from_text(&format!("{relative}.example.test")).expect("an owner"),
    }
}

fn read(relative: &str, rtype: &str, data: &str) -> Record<'static> {
    let words: Vec<Word> = data.split(' ').map(|word| Word::new(word, false)).collect();
    let rtype = RecordType::parse(rtype).expect("a type");
    let rdata = RData::from_text(rtype, &words, &apex()).expect("the data");
    let ttl = Ttl::new(300).expect("a lifetime");
    Record::new(owner(relative), Class::IN, ttl, rdata)
}

/// The octets of `record`, and the same record from other data, or `None` where they do not parse.
fn with_data(record: &Record<'static>, data: &[u8]) -> Option<Record<'static>> {
    let rdata = RData::parse(data, record.record_type(), 0..data.len()).ok()?;
    let (name, ttl) = (record.name.clone(), record.ttl);
    Some(Record::new(name, Class::IN, ttl, rdata.into_owned()))
}

fn data_of(record: &Record<'_>) -> Vec<u8> {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    data
}

/// The identity of a record: the owner and the data in canonical form, and the type.
fn identity(record: &Record<'_>) -> Vec<u8> {
    let mut key = Vec::new();
    record.name.write_canonical(&mut key);
    key.extend_from_slice(&record.record_type().value().to_be_bytes());
    let mut data = Vec::new();
    match record.rdata.write_canonical(&mut data) {
        Ok(()) => key.extend(data),
        Err(_) => key.extend(data_of(record)),
    }
    key
}

fn exact(record: &Record<'_>) -> Vec<u8> {
    let mut octets = Vec::new();
    record.write(&mut octets).expect("a record that fits");
    octets
}

fn is_soa(record: &Record<'_>) -> bool {
    record.record_type() == RecordType::SOA
}

/// Whether the record is one that a signer makes.
fn of_a_signer(record: &Record<'_>) -> bool {
    [46, 47, 48, 50, 51].contains(&record.record_type().value())
}

/// A chain with a drawn salt, a drawn count of iterations and mostly an NSEC3PARAM record.
fn drawn_chain(draw: Draw<'_>) -> CopyChain {
    CopyChain::Nsec3 {
        salt: vec![7; usize::try_from(draw(4)).unwrap_or_default()],
        iterations: u16::try_from(draw(3)).unwrap_or_default(),
        named: draw(4) != 3,
    }
}

/// A record of a drawn owner and type, whose data are drawn octets or the data of a record of
/// `records`.
fn drawn_record(draw: Draw<'_>, records: &[Record<'static>]) -> Option<Record<'static>> {
    let name = owner(pick(draw, &OWNERS)?);
    let rtype = RecordType::new(pick(draw, &TYPES)?);
    let same: Vec<_> = records
        .iter()
        .filter(|record| record.record_type() == rtype)
        .collect();
    let data = match pick(draw, &same) {
        Some(record) => data_of(record),
        None => (0..draw(24))
            .map(|_| u8::try_from(draw(256)).unwrap_or_default())
            .collect(),
    };
    let rdata = RData::parse(&data, rtype, 0..data.len()).ok()?;
    let ttl = Ttl::new(300)?;
    Some(Record::new(name, Class::IN, ttl, rdata.into_owned()))
}

/// Put one drawn fault into `records`. The SOA record stays as it is, because a transfer holds it by
/// its serial.
fn fault(draw: Draw<'_>, records: &mut Vec<Record<'static>>) {
    let count = u64::try_from(records.len()).unwrap_or(u64::MAX);
    let kind = draw(6);
    // Two octets of the input, so that each record of the largest zone can come.
    let at = usize::try_from((draw(256) << 8 | draw(256)) % count.max(1)).unwrap_or_default();
    let Some(record) = records.get(at).filter(|record| !is_soa(record)).cloned() else {
        return;
    };
    match kind {
        0 => drop(records.remove(at)),
        1 => {
            // The same record in another form, which the copy takes once at the lower lifetime.
            let mut other = record;
            other.name =
                Name::from_text(&other.name.to_string().to_uppercase()).expect("the same name");
            other.ttl = Ttl::new(60).expect("a lifetime");
            records.push(other);
        }
        2 => {
            let mut data = data_of(&record);
            let place = usize::try_from(draw(256)).unwrap_or_default() % data.len().max(1);
            if let Some(octet) = data.get_mut(place) {
                *octet ^= 1 << draw(8);
            }
            records.splice(at..=at, with_data(&record, &data));
        }
        3 => {
            let short = data_of(&record);
            let short = short.get(..short.len().saturating_sub(64)).unwrap_or(&[]);
            if let Some(other) = with_data(&record, short) {
                records.splice(at..=at, [other]);
            }
        }
        4 => records.extend(drawn_record(draw, records)),
        _ => {
            if let Some(record) = records.get_mut(at) {
                record.ttl = Ttl::new(900).expect("a lifetime");
            }
        }
    }
}

/// The transfer of a drawn version of the zone at `serial`, and what it must give where no fault went
/// into it.
fn transfer(draw: Draw<'_>, serial: u32) -> (Vec<Record<'static>>, Option<Took>) {
    let mut source = vec![
        read(
            "@",
            "SOA",
            &format!("ns admin {serial} 3600 600 604800 300"),
        ),
        read("@", "NS", "ns"),
        read("ns", "A", "192.0.2.1"),
    ];
    let mut has_empty_wildcard = false;
    for (at, set) in SETS.iter().enumerate() {
        if draw(3) == 2 {
            has_empty_wildcard |= at == 9;
            source.extend(
                set.iter()
                    .map(|(name, rtype, data)| read(name, rtype, data)),
            );
        }
    }
    let zone = Copy::whole(id(), apex(), source.clone()).expect("a source is a copy");
    let mut chains = Vec::new();
    let kind = draw(8);
    if !(3..6).contains(&kind) {
        chains.push(CopyChain::Nsec);
    }
    if (3..7).contains(&kind) {
        chains.push(drawn_chain(draw));
    }
    let mut records = match kind {
        7 => source,
        _ => signed_copy(zone.zone(), &chains, 1),
    };
    let named = |chain: &CopyChain| matches!(chain, CopyChain::Nsec3 { named: true, .. });
    let gives = match kind {
        7 => Took::Plain,
        _ if chains.iter().any(named) => Took::Nsec3,
        _ if chains.contains(&CopyChain::Nsec) && !has_empty_wildcard => Took::Nsec,
        _ => Took::NoChain,
    };
    let faults = draw(4);
    for _ in 0..faults {
        fault(draw, &mut records);
    }
    (records, (faults == 0).then_some(gives))
}

/// The records of a copy of `records`: each once by its identity, in the form of the first one at the
/// lowest lifetime.
fn held(records: &[Record<'static>]) -> BTreeMap<Vec<u8>, Record<'static>> {
    let mut held: BTreeMap<Vec<u8>, Record<'static>> = BTreeMap::new();
    for record in records {
        held.entry(identity(record))
            .and_modify(|kept| kept.ttl = kept.ttl.min(record.ttl))
            .or_insert_with(|| record.clone());
    }
    held
}

/// The differences from `before` to `after`, through a version that no rule holds for.
fn differences(
    draw: Draw<'_>,
    before: &BTreeMap<Vec<u8>, Record<'static>>,
    after: &BTreeMap<Vec<u8>, Record<'static>>,
) -> Vec<Difference> {
    let missing = |from: &BTreeMap<Vec<u8>, Record<'static>>,
                   of: &BTreeMap<Vec<u8>, Record<'static>>| {
        let records = of
            .iter()
            .filter(|(key, record)| from.get(*key).map(exact) != Some(exact(record)));
        records
            .map(|(_, record)| record.clone())
            .filter(|record| !is_soa(record))
            .collect::<Vec<_>>()
    };
    let soa = |of: &BTreeMap<Vec<u8>, Record<'static>>| {
        let soa = of.values().find(|record| is_soa(record));
        soa.expect("a transfer holds its SOA").clone()
    };
    let (deleted, added) = (missing(after, before), missing(before, after));
    let mut middle = soa(before);
    if let RData::Soa(fields) = &mut middle.rdata {
        fields.serial = Serial::new(5);
    }
    // A record that comes back in another form goes first, so no difference adds one that is there.
    let count = u64::try_from(added.len()).unwrap_or(u64::MAX);
    let cut = usize::try_from(draw(count.saturating_add(1))).unwrap_or_default();
    let (first, last) = added.split_at(cut);
    let difference = |older, newer, deleted: &[Record<'static>], added: &[Record<'static>]| {
        Difference::new(older, newer, deleted.to_vec(), added.to_vec()).expect("a difference")
    };
    vec![
        difference(soa(before), middle.clone(), &deleted, first),
        difference(middle, soa(after), &[], last),
    ]
}

/// What `whole` gave, with the rules of a copy that loads.
fn judged(draw: Draw<'_>, records: &[Record<'static>], whole: &Result<Copy, CopyError>) -> Took {
    let plain = Copy::whole(id(), apex(), records.to_vec());
    let signed = records.iter().any(of_a_signer);
    match &plain {
        Ok(_) => assert!(!signed, "a copy with no signer took {records:?}"),
        Err(CopyError::Signed { .. }) => assert!(signed),
        Err(_) => {}
    }
    if !signed {
        assert_eq!(&plain, whole);
    }
    let copy = match whole {
        Ok(copy) => copy,
        Err(CopyError::NoChain { .. }) => return Took::NoChain,
        Err(CopyError::Unsigned { .. }) => return Took::Unsigned,
        Err(CopyError::OffApex { .. }) => return Took::OffApex,
        Err(_) => return Took::Refused,
    };
    let mut kept: Vec<_> = copy.received().map(exact).collect();
    let mut came: Vec<_> = held(records).values().map(exact).collect();
    kept.sort_unstable();
    came.sort_unstable();
    assert_eq!(kept, came);

    let from = SocketAddr::from(([192, 0, 2, 1], 53));
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_000_000);
    let text = copy.to_text(from, at, at, CopyMark::Absent);
    let (_, back) = Copy::read_signed(id(), apex(), &text).expect("the text of a copy reads");
    assert_eq!(&back, copy);
    assert_eq!(back.to_text(from, at, at, CopyMark::Absent), text);

    let zone = copy.zone();
    if !signed {
        assert!(zone.signed().is_none());
        return Took::Plain;
    }
    let mut kinds = Vec::new();
    let mut hold = |name: &Name<'static>, found: &Found<'_>| {
        let proof = zone.proof(name, found);
        let proof = proof.unwrap_or_else(|error| panic!("{name} {found:?}: {error}"));
        for proven in proof.records() {
            let signs = |record: &Record<'_>| match &record.rdata {
                RData::Rrsig(rrsig) => !rrsig.signature().is_empty(),
                _ => false,
            };
            assert!(proven.signatures.iter().any(signs), "{name} {found:?}");
            kinds.push(proven.record.record_type());
        }
        let needs = match found {
            Found::NoData | Found::Missing | Found::Made(_) | Found::MadeAlias(_) => true,
            Found::Referral(cut) => cut.ds().is_empty(),
            _ => false,
        };
        assert_eq!(proof.records().next().is_some(), needs, "{name} {found:?}");
    };
    // No name of a drawn zone has this one, or a wildcard above it.
    let none = owner("none");
    let missing = zone.look_up(&none, RecordType::A);
    if missing == Found::Missing {
        hold(&none, &missing);
    }
    for _ in 0..draw(QUESTIONS + 1) {
        let name = owner(pick(draw, &OWNERS).expect("an owner"));
        let rtype = RecordType::new(pick(draw, &ASKED).expect("a type"));
        hold(&name, &zone.look_up(&name, rtype));
    }
    let kind = kinds.first().copied();
    assert!(kinds.iter().all(|other| Some(*other) == kind), "{kinds:?}");
    match kind {
        Some(RecordType::NSEC3) => Took::Nsec3,
        _ => Took::Nsec,
    }
}

/// Hold two drawn versions of a zone to the rules, and give what each gave.
pub fn hold_drawn_transfers(draw: Draw<'_>) -> [Took; 2] {
    let (first, first_gives) = transfer(draw, 1);
    let (second, second_gives) = transfer(draw, 9);
    let before = Copy::whole_signed(id(), apex(), first.clone());
    let after = Copy::whole_signed(id(), apex(), second.clone());
    let took = [judged(draw, &first, &before), judged(draw, &second, &after)];
    for (gives, took) in [first_gives, second_gives].into_iter().zip(took) {
        assert!(
            gives.is_none_or(|gives| gives == took),
            "{gives:?} {took:?}"
        );
    }
    if let Ok(before) = before {
        let differences = differences(draw, &held(&first), &held(&second));
        match (before.apply_signed(&differences), after) {
            (Ok(applied), Ok(after)) => assert_eq!(applied, after),
            (Err(CopyApplyError::Refused(error)), Err(refused)) => assert_eq!(error, refused),
            (applied, after) => panic!("the differences gave {applied:?}, and the whole {after:?}"),
        }
    }
    took
}
