//! Fuzz the strict apply of the differences of an incremental transfer to the copy of a zone: a
//! seeded zone and a run of drawn differences in, and never a panic.
//!
//! A secondary applies the differences of an IXFR answer to the copy that it holds
//! (`zone::copy::Copy::apply`), and its strict rules are its one guard against a primary that sent the
//! wrong ones. So the target holds the apply to a model of its rules: a map of the records of the
//! copy by their identity (the owner in any case, the type and the data in canonical form, RFC 4034
//! section 6.2, without the lifetime), and the serial of the copy.
//!
//! The input is bytes that the target reads one at a time, and an input that runs out ends there.
//! The first byte picks one of the zones of `ZONES`, whose records the target reads from their
//! lines itself, so the copy and the model start from the records that a primary sent, one set at
//! two lifetimes among them. Then up to six differences follow, each:
//!
//! - a byte of the older SOA: 0 mod 7 moves its serial past the serial of the copy by 1 and the
//!   next byte, 1 mod 7 changes its refresh field, else it is the SOA of the copy. Bit 0x80 gives
//!   it the lifetime 60, which is no part of its identity.
//! - a byte of the steps of the serial to the newer SOA, less one. Bit 0x40 of the byte of the
//!   older SOA changes the refresh field of the newer one.
//! - a byte of the count of deleted records, mod 6, and each record: a byte of its kind and a byte
//!   of a place in the records of the copy. 0 mod 3 is the record of the copy at that place in
//!   another case and at another lifetime, 1 mod 3 a drawn record, else the record of the copy at
//!   that place as it is held.
//! - a byte of the count of added records, mod 6, and each record: a byte of its kind, 0 mod 3 a
//!   drawn record, 1 mod 3 the record of the copy at the place of the next byte, else the deleted
//!   record of the difference at the place of the next byte, at another lifetime.
//!
//! A pick of the SOA record of the copy goes out of the lists, which hold no SOA record.
//!
//! A drawn record takes an owner of `OWNERS`, a lifetime, a type of A, AAAA, TXT, CNAME, NS, MX,
//! DNAME and RRSIG, and its data, each from a byte. A difference that `Difference::new` refuses
//! ends the run before it.
//!
//! What this target holds:
//!
//! - Where the model refuses a difference, `Copy::apply` refuses it with the same fault, at the
//!   same place: a first serial that is not the copy, a gap, a deleted record that the copy does
//!   not hold, or an added record that it holds, the record by its identity.
//! - Where the model takes every difference, `Copy::apply` gives what `Copy::whole` gives for the
//!   records of the model: the same refusal, or the same copy. That copy holds the records of the
//!   model as it received them, octet for octet, and its zone holds them with each set at the
//!   lowest lifetime of its records.
//! - Where the model takes every difference and each added record is an A, AAAA or TXT record at
//!   an owner of `PLAIN`, and no deleted record is an NS record of the apex, the apply takes them.
//! - Each difference applied in its own call gives the copy that one apply of all of them gives,
//!   where each call takes its difference. Where one apply takes them all, a call can only fail
//!   for a rule of a copy, which the records between two differences can break.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use std::collections::{BTreeMap, HashMap};

use libfuzzer_sys::fuzz_target;

use dns_proto::text::Word;
use dns_proto::transfer::Difference;
use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};
use zone::ZoneId;
use zone::copy::{Copy, CopyApplyError};

/// The zones that the first byte picks.
const ZONES: [&str; 2] = [
    "@ 300 IN SOA ns admin 1 3600 600 604800 300\n@ 300 IN NS ns\nns 300 IN A 192.0.2.1\n\
     www 300 IN A 192.0.2.10\nwww 60 IN A 192.0.2.11\nh1 300 IN TXT \"one\"\n\
     c1 300 IN CNAME www\ns1 300 IN NS ns.s1\nns.s1 300 IN A 192.0.2.53\n\
     d1 300 IN DNAME example.net.\n@ 300 IN MX 10 mail\nmail 300 IN A 192.0.2.25\n\
     *.w1 300 IN TXT \"wild\"\n",
    "@ 60 IN SOA ns admin 4294967290 3600 600 604800 300\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n",
];

/// The owners where a drawn A, AAAA or TXT record breaks no rule of a zone: no alias, cut or
/// DNAME is at them or above them.
const PLAIN: [&str; 7] = ["home.arpa", "www", "WWW", "h1", "mail", "Mail", "new"];

/// The owners of a drawn record, below home.arpa: names of the zones, two in another case, a name
/// below a cut, one below a DNAME, a wildcard and a new name.
const OWNERS: [&str; 14] = [
    "home.arpa",
    "www",
    "WWW",
    "h1",
    "c1",
    "s1",
    "ns.s1",
    "x.s1",
    "d1",
    "x.d1",
    "*.w1",
    "mail",
    "Mail",
    "new",
];

/// The lifetimes of a drawn record, and of a record of the copy at another lifetime.
const LIFETIMES: [u32; 5] = [0, 60, 300, 3600, Ttl::MAX];

/// The data of an RRSIG record over A, signed by home.arpa, in the generic form of RFC 3597.
const RRSIG: &str = "000108020000012c6a000000690000003039\
                     04686f6d6504617270610000abababababababab";

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn next(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }
}

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").expect("the apex")
}

/// The identity of a record: the owner in canonical form, the type, and the data in canonical
/// form, or as written where it has none.
fn identity(record: &Record<'_>) -> Vec<u8> {
    let mut key = Vec::new();
    record.name.write_canonical(&mut key);
    key.extend_from_slice(&record.record_type().value().to_be_bytes());
    let at = key.len();
    if record.rdata.write_canonical(&mut key).is_err() {
        key.truncate(at);
        record.rdata.write(&mut key);
    }
    key
}

fn owner(text: &str) -> Name<'static> {
    match text {
        "home.arpa" | "@" => apex(),
        _ => Name::from_text(&format!("{text}.home.arpa")).expect("an owner"),
    }
}

/// The records of a seeded zone, read here from its lines of the owner, the lifetime, the class,
/// the type and the words of the data, and not by the reader of a master file.
fn seeded(text: &str) -> Vec<Record<'static>> {
    text.lines()
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let rtype = RecordType::parse(words[3]).expect("a type");
            let data: Vec<Word> = words[4..]
                .iter()
                .map(
                    |word| match word.strip_prefix('"').and_then(|w| w.strip_suffix('"')) {
                        Some(inner) => Word::new(inner, true),
                        None => Word::new(*word, false),
                    },
                )
                .collect();
            let rdata = RData::from_text(rtype, &data, &apex()).expect("the data of a seed");
            let ttl = Ttl::new(words[1].parse().expect("a lifetime")).expect("a lifetime");
            Record::new(owner(words[0]), Class::IN, ttl, rdata)
        })
        .collect()
}

/// Whether `record` is an A, AAAA or TXT record at an owner of `PLAIN`, which a copy always takes.
fn plain(record: &Record<'_>) -> bool {
    let simple = matches!(
        record.record_type(),
        RecordType::A | RecordType::AAAA | RecordType::TXT
    );
    simple && PLAIN.iter().any(|text| record.name == owner(text))
}

/// A drawn record, or `None` where the bytes run out.
fn drawn(bytes: &mut Bytes<'_>) -> Option<Record<'static>> {
    let name = owner(OWNERS[usize::from(bytes.next()?) % OWNERS.len()]);
    let ttl = LIFETIMES[usize::from(bytes.next()?) % LIFETIMES.len()];
    let kind = bytes.next()?;
    let value = bytes.next()?;
    let (rtype, words): (RecordType, Vec<String>) = match kind % 8 {
        0 => (RecordType::A, vec![format!("192.0.2.{value}")]),
        1 => (RecordType::AAAA, vec![format!("2001:db8::{value:x}")]),
        2 => (RecordType::TXT, vec![format!("t{}", value % 4)]),
        3 => (
            RecordType::CNAME,
            vec![String::from(
                ["www", "mail", "x.d1"][usize::from(value % 3)],
            )],
        ),
        4 => (
            RecordType::NS,
            vec![String::from(
                ["ns.s1", "ns.example.net."][usize::from(value % 2)],
            )],
        ),
        5 => (
            RecordType::MX,
            vec![(value % 3).to_string(), String::from("mail")],
        ),
        6 => (RecordType::DNAME, vec![String::from("example.org.")]),
        _ => (
            RecordType::RRSIG,
            vec![
                String::from("\\#"),
                (RRSIG.len() / 2).to_string(),
                String::from(RRSIG),
            ],
        ),
    };
    let words: Vec<Word> = words
        .into_iter()
        .map(|word| Word::new(word, false))
        .collect();
    let rdata = RData::from_text(rtype, &words, &apex()).ok()?;
    Some(Record::new(name, Class::IN, Ttl::new(ttl)?, rdata))
}

/// `record` with its owner in upper case and the lifetime that `byte` picks.
fn other_form(record: &Record<'static>, byte: u8) -> Record<'static> {
    let mut other = record.clone();
    other.name = Name::from_text(&record.name.to_string().to_uppercase()).expect("the same name");
    other.ttl = Ttl::new(LIFETIMES[usize::from(byte) % LIFETIMES.len()]).expect("a lifetime");
    other
}

/// The SOA record of `soa` with the serial `serial`, the refresh field moved where `refresh`, and
/// the lifetime 60 where `short`.
fn soa_at(soa: &Record<'static>, serial: u32, refresh: bool, short: bool) -> Record<'static> {
    let mut soa = soa.clone();
    if let RData::Soa(fields) = &mut soa.rdata {
        fields.serial = Serial::new(serial);
        if refresh {
            fields.refresh = fields.refresh.wrapping_add(1);
        }
    }
    if short {
        soa.ttl = Ttl::new(60).expect("a lifetime");
    }
    soa
}

fn serial_of(soa: &Record<'_>) -> u32 {
    match &soa.rdata {
        RData::Soa(fields) => fields.serial.value(),
        _ => 0,
    }
}

/// The model of a copy: its records by their identity, and its SOA record.
#[derive(Clone)]
struct Model {
    held: BTreeMap<Vec<u8>, Record<'static>>,
    soa: Record<'static>,
}

/// A fault of the model, as `Copy::apply` names it.
#[derive(Debug)]
enum Fault {
    Start {
        serial: Serial,
        starts: Serial,
    },
    Gap {
        at: usize,
        ended: Serial,
        starts: Serial,
    },
    Missing {
        at: usize,
        record: Vec<u8>,
    },
    Present {
        at: usize,
        record: Vec<u8>,
    },
}

impl Model {
    fn of(records: &[Record<'static>]) -> Self {
        let held = records
            .iter()
            .map(|record| (identity(record), record.clone()))
            .collect::<BTreeMap<_, _>>();
        let soa = records
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .expect("a seed holds its SOA")
            .clone();
        Self { held, soa }
    }

    fn records(&self) -> Vec<Record<'static>> {
        self.held.values().cloned().collect()
    }

    fn apply(&mut self, at: usize, difference: &Difference) -> Result<(), Fault> {
        let serial = Serial::new(serial_of(&self.soa));
        let starts = difference.older_serial();
        if starts != serial {
            return Err(match at {
                0 => Fault::Start { serial, starts },
                _ => Fault::Gap {
                    at,
                    ended: serial,
                    starts,
                },
            });
        }
        let going = std::iter::once(difference.older()).chain(difference.deleted());
        for record in going {
            if self.held.remove(&identity(record)).is_none() {
                return Err(Fault::Missing {
                    at,
                    record: identity(record),
                });
            }
        }
        let coming = std::iter::once(difference.newer()).chain(difference.added());
        for record in coming {
            if self.held.insert(identity(record), record.clone()).is_some() {
                return Err(Fault::Present {
                    at,
                    record: identity(record),
                });
            }
        }
        self.soa = difference.newer().clone();
        Ok(())
    }
}

/// Whether `error` is the fault of the model.
fn same(fault: &Fault, error: &CopyApplyError) -> bool {
    match (fault, error) {
        (
            Fault::Start { serial, starts },
            CopyApplyError::Start {
                serial: s,
                starts: t,
            },
        ) => serial == s && starts == t,
        (
            Fault::Gap { at, ended, starts },
            CopyApplyError::Gap {
                at: a,
                ended: e,
                starts: s,
            },
        ) => at == a && ended == e && starts == s,
        (Fault::Missing { at, record }, CopyApplyError::Missing { at: a, record: r })
        | (Fault::Present { at, record }, CopyApplyError::Present { at: a, record: r }) => {
            at == a && *record == identity(r)
        }
        _ => false,
    }
}

/// The exact forms of `records`, sorted, with each set at the lowest lifetime of its records.
fn lowered(records: &[Record<'static>]) -> Vec<Vec<u8>> {
    let set = |record: &Record<'_>| {
        let mut key = Vec::new();
        record.name.write_canonical(&mut key);
        (key, record.record_type())
    };
    let mut lowest: HashMap<(Vec<u8>, RecordType), Ttl> = HashMap::new();
    for record in records {
        let ttl = lowest.entry(set(record)).or_insert(record.ttl);
        *ttl = (*ttl).min(record.ttl);
    }
    let mut forms: Vec<Vec<u8>> = records
        .iter()
        .map(|record| {
            let mut record = record.clone();
            record.ttl = lowest[&set(&record)];
            let mut out = Vec::new();
            record.write(&mut out).expect("a record that fits");
            out
        })
        .collect();
    forms.sort_unstable();
    forms
}

/// The next difference over `model`, or `None` where the bytes run out or `Difference::new`
/// refuses its parts.
fn difference(bytes: &mut Bytes<'_>, model: &Model) -> Option<Difference> {
    let held = model.records();
    let mode = bytes.next()?;
    let serial = serial_of(&model.soa);
    let older = match mode % 7 {
        0 => {
            let past = u32::from(bytes.next()?) + 1;
            soa_at(
                &model.soa,
                serial.wrapping_add(past),
                false,
                mode & 0x80 != 0,
            )
        }
        1 => soa_at(&model.soa, serial, true, mode & 0x80 != 0),
        _ => soa_at(&model.soa, serial, false, mode & 0x80 != 0),
    };
    let steps = u32::from(bytes.next()?) + 1;
    let newer = soa_at(
        &older,
        serial_of(&older).wrapping_add(steps),
        mode & 0x40 != 0,
        false,
    );
    let pick = |byte: u8| held.get(usize::from(byte) % held.len().max(1)).cloned();
    let mut deleted = Vec::new();
    for _ in 0..bytes.next()? % 6 {
        let kind = bytes.next()?;
        let byte = bytes.next()?;
        let record = match kind % 3 {
            0 => pick(byte).map(|record| other_form(&record, kind)),
            1 => drawn(bytes),
            _ => pick(byte),
        };
        deleted.extend(record.filter(|record| record.record_type() != RecordType::SOA));
    }
    let mut added = Vec::new();
    for _ in 0..bytes.next()? % 6 {
        let kind = bytes.next()?;
        let record = match kind % 3 {
            0 => drawn(bytes),
            1 => pick(bytes.next()?),
            _ => {
                let byte = bytes.next()?;
                deleted
                    .get(usize::from(byte) % deleted.len().max(1))
                    .map(|record| other_form(record, byte))
            }
        };
        added.extend(record.filter(|record| record.record_type() != RecordType::SOA));
    }
    Difference::new(older, newer, deleted, added).ok()
}

/// The exact forms of `records`, sorted.
fn exact(records: impl Iterator<Item = Record<'static>>) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = records
        .map(|record| {
            let mut out = Vec::new();
            record.write(&mut out).expect("a record that fits");
            out
        })
        .collect();
    forms.sort_unstable();
    forms
}

fuzz_target!(|data: &[u8]| {
    let mut bytes = Bytes(data);
    let Some(pick) = bytes.next() else {
        return;
    };
    let id = ZoneId::new("home-arpa").expect("an id");
    let records = seeded(ZONES[usize::from(pick) % ZONES.len()]);
    let copy = Copy::whole(id.clone(), apex(), records.clone()).expect("a seeded zone is a copy");
    // The model after each difference that it takes, so that the next one is drawn over the copy
    // that the apply holds there. After its first fault it keeps the copy before that difference.
    let mut model = Model::of(&records);
    let mut fault = None;
    let mut differences = Vec::new();
    while differences.len() < 6 {
        let Some(next) = difference(&mut bytes, &model) else {
            break;
        };
        if fault.is_none() {
            let mut after = model.clone();
            match after.apply(differences.len(), &next) {
                Ok(()) => model = after,
                Err(found) => fault = Some(found),
            }
        }
        differences.push(next);
    }
    let applied = copy.apply(&differences);

    // Each difference in its own call gives the copy of all of them in one, where each step takes
    // it. Where one apply takes them all, a step can only fail for a rule of a copy, which the
    // records between two differences can break.
    let stepped = differences
        .iter()
        .try_fold(copy.clone(), |held, difference| held.apply([difference]));
    match (&stepped, &applied) {
        (Ok(stepped), applied) => assert_eq!(Some(stepped), applied.as_ref().ok()),
        (Err(CopyApplyError::Refused(_)), Ok(_)) | (Err(_), Err(_)) => {}
        (Err(error), Ok(_)) => panic!("one step failed with {error}, and the run applied"),
    }

    // A run of plain records, which deletes no NS record of the apex, always applies where the
    // model takes it.
    let plain_run = differences.iter().all(|difference| {
        difference.added().iter().all(plain)
            && !difference
                .deleted()
                .iter()
                .any(|record| record.record_type() == RecordType::NS && record.name == apex())
    });

    match (fault, applied) {
        (Some(fault), Err(error)) => assert!(same(&fault, &error), "{fault:?} against {error}"),
        (Some(fault), Ok(_)) => panic!("the apply took the fault {fault:?}"),
        (None, applied) => {
            let records = model.records();
            if plain_run {
                assert!(applied.is_ok(), "a plain run refused: {applied:?}");
            }
            match (Copy::whole(id, apex(), records.clone()), applied) {
                (Ok(whole), Ok(applied)) => {
                    assert_eq!(applied, whole);
                    assert_eq!(
                        exact(applied.received().cloned()),
                        exact(records.iter().cloned())
                    );
                    assert_eq!(applied.zone().transferable(), lowered(&records));
                }
                (Err(refused), Err(CopyApplyError::Refused(error))) => {
                    assert_eq!(refused, error);
                }
                (whole, applied) => panic!("the whole copy {whole:?} against {applied:?}"),
            }
        }
    }
});
