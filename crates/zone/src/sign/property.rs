//! Drawn zones through drawn steps: edits, lifetimes, cuts that come and go over an address that
//! stays, DS sets, keys that come, change what they sign and go, key tags that two keys share, time, and the days of a signature.
//!
//! After each step, a run that keeps old signatures serves what a run with none serves, but for the
//! times and the octets of the signatures, and each signature is right. The version is the same
//! exactly where the digest stays with the old SOA and the signatures of that SOA can stay.

use std::collections::{BTreeMap, BTreeSet};

use super::tests::{FREE, NOW, TestKey, at, base, check, days, draft};
use super::*;
use crate::ZoneId;
use crate::digest::wire_form;
use crate::testing::Draw;

const DAY: u64 = 86_400;

/// A zone as a model that the steps change.
#[derive(Clone)]
struct Model {
    serial: u32,
    minimum: u32,
    /// The lifetime and the data of each set.
    sets: BTreeMap<(String, &'static str), (u32, BTreeSet<String>)>,
    /// For each cut, the digit of the digest of its DS record, or `None` where it has none.
    cuts: BTreeMap<usize, Option<u8>>,
    /// The numbers whose `ns.cN` has an address: glue under a cut, and else data of the zone. Its
    /// data and its lifetime never change.
    hosts: BTreeSet<usize>,
}

impl Model {
    fn zone(&self) -> Arc<Zone> {
        let mut text = format!(
            "$TTL 300\n@ IN SOA ns admin {} 3600 600 604800 {}\n@ IN NS ns\nns IN A 192.0.2.1\n",
            self.serial, self.minimum
        );
        for ((owner, rtype), (ttl, data)) in &self.sets {
            for data in data {
                text += &format!("{owner} {ttl} IN {rtype} {data}\n");
            }
        }
        for (cut, ds) in &self.cuts {
            text += &format!("c{cut} IN NS ns.c{cut}\n");
            if let Some(digit) = ds {
                text += &format!("c{cut} IN DS 1 13 2 {}\n", digit.to_string().repeat(64));
            }
        }
        for host in &self.hosts {
            text += &format!("ns.c{host} IN A 192.0.2.{host}\n");
        }
        let apex = Name::from_text("home.arpa").unwrap();
        Arc::new(Zone::read(ZoneId::new("home-arpa").unwrap(), apex, &text).unwrap())
    }

    fn edit(&mut self, draw: &mut Draw) {
        self.serial += u32::try_from(draw.below(3)).unwrap();
        let owner = [String::from("H"), String::from("h"), String::from("*.g")][draw.below(3)]
            .clone()
            + &["", "1"][draw.below(2)].replace('1', if draw.below(2) == 0 { "" } else { ".x" });
        let (rtype, data) = match draw.below(3) {
            0 => ("A", format!("192.0.2.{}", draw.below(6))),
            1 => ("TXT", format!("\"{}\"", draw.below(4))),
            _ => (
                "HTTPS",
                ["1 t.example.net.", "1 T.example.net."][draw.below(2)].to_owned(),
            ),
        };
        // One owner has one spelling, because a set has one.
        let lower = owner.to_ascii_lowercase();
        self.sets
            .retain(|(held, _), _| *held == owner || held.to_ascii_lowercase() != lower);
        let set = self
            .sets
            .entry((owner, rtype))
            .or_insert((300, BTreeSet::new()));
        match draw.below(4) {
            0 => set.0 = [60, 300][draw.below(2)],
            1 => set.1.clear(),
            _ if rtype == "HTTPS" => set.1 = BTreeSet::from([data]),
            _ => {
                set.1.insert(data);
            }
        }
        match draw.below(6) {
            0 => self.minimum = [300, 60][draw.below(2)],
            1 => self.cross(draw),
            2 => {
                let cut = draw.below(3);
                self.cuts.remove(&cut);
                self.hosts.remove(&cut);
            }
            _ => {}
        }
    }

    /// Changes one cut and nothing else: it comes, it goes and leaves the address of its server, or
    /// it stays and only its DS set changes.
    fn cross(&mut self, draw: &mut Draw) {
        let cut = draw.below(3);
        let ds = [None, Some(0), Some(1)][draw.below(3)];
        self.hosts.insert(cut);
        if self.cuts.insert(cut, ds).is_some() && draw.below(2) == 0 {
            self.cuts.remove(&cut);
        }
    }
}

/// A list of keys that can sign: drawn from two pairs that share a tag each.
fn keys(draw: &mut Draw) -> Vec<TestKey> {
    loop {
        let mut keys = Vec::new();
        for key in [
            TestKey::csk(1),
            TestKey::twin(1),
            TestKey::csk(2),
            TestKey::twin(2),
        ] {
            let (signs_keys, signs_rest) = (draw.below(2) == 0, draw.below(2) == 0);
            if draw.below(3) > 0 {
                keys.push(key.answers(signs_keys, signs_rest));
            }
        }
        if uses(&keys).is_ok() {
            return keys;
        }
    }
}

/// What a zone serves, with no time and no signature, and with no serial.
fn stripped(zone: &Zone) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = zone
        .served_records()
        .cloned()
        .map(|mut record| {
            match &mut record.rdata {
                RData::Rrsig(rrsig) => {
                    *rrsig = Rrsig::new(
                        rrsig.type_covered(),
                        rrsig.algorithm(),
                        rrsig.labels(),
                        rrsig.original_ttl(),
                        0,
                        0,
                        rrsig.key_tag(),
                        rrsig.signer_name().clone(),
                        Vec::new(),
                    );
                }
                RData::Soa(soa) => soa.serial = Serial::new(0),
                _ => {}
            }
            wire_form(&record)
        })
        .collect();
    forms.sort();
    forms
}

/// The signature sets of the type `rtype` at `owner`.
fn signatures_at(zone: &Zone, owner: &str, rtype: RecordType) -> usize {
    let owner = Name::from_text(&format!("{owner}.home.arpa")).unwrap();
    let covers = |record: &Record<'_>| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype);
    overlay_at(Some(&zone.signed().unwrap().owners), &key_of(&owner))
        .iter()
        .filter(|record| covers(record))
        .count()
}

/// How often a cut moved an address that stayed, and how often only the DS set of a cut changed.
#[derive(Debug, Default)]
struct Crossed {
    to_glue: usize,
    to_data: usize,
    ds_alone: usize,
}

impl Crossed {
    /// Holds the signatures at each cut that changed from `old` to `new`, with `signers` keys that
    /// sign the sets of the zone, and as many as `signed` before.
    fn see(
        &mut self,
        (old, served, signed): (&Model, &Zone, usize),
        (new, zone, signers): (&Model, &Zone, usize),
    ) {
        for cut in 0..3 {
            let address = format!("ns.c{cut}");
            let count = |zone| signatures_at(zone, &address, RecordType::A);
            let ds = |zone| signatures_at(zone, &format!("c{cut}"), RecordType::DS);
            let stayed = old.hosts.contains(&cut) && new.hosts.contains(&cut);
            match (old.cuts.get(&cut), new.cuts.get(&cut)) {
                (None, Some(_)) if stayed => {
                    self.to_glue += 1;
                    assert_eq!((count(served), count(zone)), (signed, 0));
                }
                (Some(_), None) if stayed => {
                    self.to_data += 1;
                    assert_eq!((count(served), count(zone)), (0, signers));
                }
                (Some(before), Some(after)) if before != after => {
                    self.ds_alone += 1;
                    assert_eq!(ds(served), before.map_or(0, |_| signed));
                    assert_eq!(ds(zone), after.map_or(0, |_| signers));
                    assert_eq!((count(served), count(zone)), (0, 0));
                }
                _ => {}
            }
        }
    }
}

fn soa_signatures(zone: &Zone) -> Vec<Record<'static>> {
    let mut found: Vec<Record<'static>> = overlay(zone);
    found.retain(|record| is_soa_signature(record));
    found
}

fn is_soa_signature(record: &Record<'_>) -> bool {
    matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::SOA)
}

fn overlay(zone: &Zone) -> Vec<Record<'static>> {
    let owners = &zone.signed().unwrap().owners;
    owners.values().flatten().cloned().collect()
}

/// Whether `zone` with the SOA of `served` and its signatures has the digest of `served`.
fn digest_stays(zone: &Zone, served: &Zone) -> bool {
    let mut records = overlay(zone);
    records.retain(|record| !is_soa_signature(record));
    records.extend(soa_signatures(served));
    let soa = served.soa_record().unwrap().clone();
    zone.clone()
        .with_signed(soa, records)
        .is_ok_and(|hybrid| hybrid.digest() == served.digest())
}

fn full(source: &Arc<Zone>, keys: &[TestKey], now: u64) -> Zone {
    let judged = draft(source, Reuse::Nothing, keys, now).judge(Base::default(), keys, &FREE);
    match judged.unwrap() {
        Judged::Changed(changed) => changed
            .finish(Serial::new(1), keys, &FREE)
            .unwrap()
            .into_zone(),
        Judged::Same(_) => panic!("there was no version before"),
    }
}

#[test]
fn a_run_that_keeps_signatures_serves_what_a_full_run_serves() {
    let (mut sames, mut changes, mut kept, mut checked_soa) = (0, 0, 0, 0);
    let mut crossed = Crossed::default();
    let signers = |keys: &[TestKey]| keys.iter().filter(|key| key.signs(Covered::Rest)).count();
    for seed in 1..=150u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut model = Model {
            serial: 1,
            minimum: 300,
            sets: BTreeMap::new(),
            cuts: BTreeMap::new(),
            hosts: BTreeSet::from([0, 1, 2]),
        };
        let mut now = NOW;
        let mut list = keys(&mut draw);
        let mut served = Arc::new(full(&model.zone(), &list, now));
        let mut draft_before = draft(&model.zone(), Reuse::Nothing, &list, now);
        for _ in 0..12 {
            let before = (model.clone(), signers(&list));
            match draw.below(11) {
                0..=2 => model.edit(&mut draw),
                3 => list = keys(&mut draw),
                4 => now += u64::try_from(draw.below(9)).unwrap() * DAY,
                5 => model.serial += 1,
                6..=8 => model.cross(&mut draw),
                _ => {}
            }
            let last = days([14, 30][draw.below(2)]);
            let source = model.zone();
            let run = |reuse: Reuse<'_>| {
                Draft::of(source.clone(), reuse, last, &list, at(now), &FREE).unwrap()
            };
            let whole = full(&source, &list, now);

            // A draft that is one step behind gives the same sets.
            let from_draft = run(Reuse::Draft(&draft_before));
            let version = match from_draft.judge(Base::default(), &list, &FREE).unwrap() {
                Judged::Changed(changed) => changed.finish(Serial::new(1), &list, &FREE).unwrap(),
                Judged::Same(_) => panic!("there was no version before"),
            };
            assert_eq!(stripped(version.zone()), stripped(&whole), "seed {seed}");
            check(version.zone(), &list, now);

            let judged = run(Reuse::Signed(&served)).judge(base(&served), &list, &FREE);
            let zone = match judged.unwrap() {
                Judged::Same(version) => {
                    sames += 1;
                    kept += version.work().kept;
                    assert_eq!(version.zone().digest(), served.digest(), "seed {seed}");
                    assert_eq!(version.zone().soa(), source.soa());
                    version.into_zone()
                }
                Judged::Changed(changed) => {
                    changes += 1;
                    let n = served.served_soa().serial.plus(1);
                    let version = changed.finish(n, &list, &FREE).unwrap();
                    kept += version.work().kept;
                    if digest_stays(version.zone(), &served) {
                        // Then a signature of the SOA had to go: by its key, or by its time.
                        checked_soa += 1;
                        let old = soa_signatures(&served);
                        let due = old.iter().any(|record| match &record.rdata {
                            RData::Rrsig(rrsig) => {
                                let left =
                                    u64::from(rrsig.signature_expiration()).saturating_sub(now);
                                left <= u64::from(last_days(last)) * DAY / 2 + 3_600
                            }
                            _ => false,
                        });
                        assert!(due || old.len() != signers(&list), "seed {seed}");
                    }
                    version.into_zone()
                }
            };
            assert_eq!(stripped(&zone), stripped(&whole), "seed {seed}");
            check(&zone, &list, now);
            let (old, signed) = &before;
            crossed.see((old, &served, *signed), (&model, &zone, signers(&list)));
            served = Arc::new(zone);
            draft_before = run(Reuse::Nothing);
        }
    }
    assert!(
        sames > 100 && changes > 100 && kept > 1_000,
        "{sames} {changes} {kept} {checked_soa}"
    );
    assert!(
        crossed.to_glue > 40 && crossed.to_data > 40 && crossed.ds_alone > 40,
        "{crossed:?}"
    );
}

fn last_days(days: SignatureDays) -> u16 {
    (SignatureDays::MIN..=SignatureDays::MAX)
        .find(|count| SignatureDays::new(*count) == Some(days))
        .unwrap()
}
