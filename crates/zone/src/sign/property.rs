//! Drawn zones through drawn steps: edits, lifetimes, cuts that come and go over an address that
//! stays, DS sets, keys that come, change what they sign and go, key tags that two keys share, time, and the days of a signature.
//!
//! After each step, a run that keeps old signatures serves what a run with none serves, but for the
//! times and the octets of the signatures, and each signature is right. The kind of the chain is drawn
//! too. The chain is the one that the model says, and an NSEC chain proves each answer of the source
//! to a few names. The version is the same
//! exactly where the digest stays with the old SOA and the signatures of that SOA can stay.

use std::collections::{BTreeMap, BTreeSet};

use super::tests::{FREE, NOW, TestKey, at, base, check, days, rules_of};
use dns_proto::{HashedName, Nsec3};

use super::*;
use crate::digest::wire_form;
use crate::testing::Draw;
use crate::{Found, ZoneId};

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
    /// The one record of `o` and of `p.o`: `None`, or whether it is turned on.
    offs: [Option<bool>; 2],
    denial: Denial,
}

/// How often the source gave each kind of answer.
type Seen = BTreeMap<&'static str, usize>;

/// The labels of a name below the apex, from the right. Their order is the canonical one.
type Labels = Vec<Vec<u8>>;

fn labels(owner: &str) -> Labels {
    let labels = owner.split('.').filter(|label| !label.is_empty());
    labels
        .rev()
        .map(|label| label.to_ascii_lowercase().into_bytes())
        .collect()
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
        for (owner, on) in ["o", "p.o"].into_iter().zip(self.offs) {
            match on {
                Some(true) => text += &format!("{owner} IN A 192.0.2.7\n"),
                Some(false) => text += &format!(";off {owner} IN A 192.0.2.7\n"),
                None => {}
            }
        }
        let apex = Name::from_text("home.arpa").unwrap();
        Arc::new(Zone::read(ZoneId::new("home-arpa").unwrap(), apex, &text).unwrap())
    }

    /// The owners that need an NSEC record, each with the types that the record names.
    fn chain(&self) -> BTreeMap<Labels, BTreeSet<RecordType>> {
        use RecordType as T;
        let mut chain: BTreeMap<Labels, BTreeSet<T>> = BTreeMap::new();
        let mut add = |owner: &str, types: &[T]| {
            let held = chain.entry(labels(owner)).or_default();
            held.extend(types.iter().chain(&[T::RRSIG, T::NSEC]));
        };
        add("", &[T::SOA, T::NS, T::DNSKEY]);
        add("ns", &[T::A]);
        for ((owner, rtype), (_, data)) in &self.sets {
            if !data.is_empty() {
                let rtype = match *rtype {
                    "A" => T::A,
                    "TXT" => T::TXT,
                    "HTTPS" => T::HTTPS,
                    "DNAME" => T::DNAME,
                    other => panic!("{other}"),
                };
                add(owner, &[rtype]);
            }
        }
        for (cut, ds) in &self.cuts {
            add(&format!("c{cut}"), &[T::NS]);
            if ds.is_some() {
                add(&format!("c{cut}"), &[T::DS]);
            }
        }
        for host in self
            .hosts
            .iter()
            .filter(|host| !self.cuts.contains_key(host))
        {
            add(&format!("ns.c{host}"), &[T::A]);
        }
        for (owner, on) in ["o", "p.o"].into_iter().zip(self.offs) {
            if on == Some(true) {
                add(owner, &[T::A]);
            }
        }
        chain
    }

    /// Holds that the chain of `zone` is that of the model, and that it proves what the source
    /// answers to names that are there, that are not, below a cut, a DNAME or a wildcard.
    fn holds_chain(&self, source: &Zone, zone: &Zone, seen: &mut Seen) {
        let chain = self.chain();
        let owners: Vec<&Labels> = chain.keys().collect();
        let ttl = self.minimum.min(300);
        let mut found = BTreeMap::new();
        for record in zone.served_records() {
            if let RData::Nsec(nsec) = &record.rdata {
                assert_eq!(record.ttl.seconds(), ttl);
                let below = |name: &Name<'_>| {
                    let text = name.to_string();
                    labels(text.strip_suffix("home.arpa.").unwrap())
                };
                let next = below(&nsec.next_domain_name);
                let types: BTreeSet<RecordType> = nsec.type_bit_maps.types().collect();
                let twice = found.insert(below(&record.name), (next, types));
                assert!(twice.is_none(), "{}", record.name);
            }
        }
        let expected: BTreeMap<Labels, (Labels, BTreeSet<RecordType>)> = owners
            .iter()
            .enumerate()
            .map(|(at, owner)| {
                let next = owners[(at + 1) % owners.len()];
                ((*owner).clone(), (next.clone(), chain[*owner].clone()))
            })
            .collect();
        assert_eq!(found, expected);

        for asked in [
            "", "h", "q.h", "h.x", "x", "g", "a.g", "a.b.g", "*.g", "a.g.x", "c0", "ns.c0", "z.c1",
            "c2", "o", "p.o", "q.o", "ns", "t", "u.t", "zz",
        ] {
            let name = Name::from_text(format!("{asked}.home.arpa").trim_start_matches('.'));
            let (name, at) = (name.unwrap(), labels(asked));
            let below = |owner: &Labels| owner.len() > at.len() && owner.starts_with(&at);
            // The closest name above that is there, and the wildcard below it.
            let encloser = (0..=at.len())
                .rev()
                .map(|count| &at[..count])
                .find(|above| owners.iter().any(|owner| owner.starts_with(above)))
                .unwrap();
            let wildcard: Labels = [encloser, &[b"*".to_vec()]].concat();
            let there = encloser.len() == at.len();
            // The model alone says which cut or DNAME answers. No cut is below another one or below
            // the DNAME.
            let mut cuts = self.cuts.keys().map(|cut| labels(&format!("c{cut}")));
            let cut = cuts.find(|cut| at.starts_with(cut));
            let dname = self
                .sets
                .get(&(String::from("t"), "DNAME"))
                .filter(|(_, data)| !data.is_empty())
                .map(|_| labels("t"))
                .filter(|dname| at.starts_with(dname) && at != *dname);
            let owner = |name: &Name<'_>| {
                let text = name.to_string();
                Some(labels(text.strip_suffix("home.arpa.").unwrap()))
            };
            for rtype in [RecordType::A, RecordType::TXT, RecordType::DS] {
                let has = |owner: &Labels| chain.get(owner).map(|types| types.contains(&rtype));
                let found = source.look_up(&name, rtype);
                // The parent side has the DS set of a cut, so the cut itself answers for it.
                let referred = cut
                    .as_ref()
                    .filter(|cut| rtype != RecordType::DS || at != **cut);
                assert_eq!(
                    matches!(found, Found::Referral(_)),
                    referred.is_some(),
                    "{asked} {rtype}"
                );
                assert_eq!(
                    matches!(found, Found::Rewritten { .. }),
                    dname.is_some(),
                    "{asked} {rtype}"
                );
                let outcome = match found {
                    Found::Data(_) => {
                        assert_eq!(has(&at), Some(true), "{asked} {rtype}");
                        "data"
                    }
                    Found::NoData => {
                        let empty = there
                            && !chain.contains_key(&at)
                            && owners.iter().any(|owner| below(owner));
                        let proved = match there {
                            true => empty || has(&at) == Some(false),
                            false => has(&wildcard) == Some(false),
                        };
                        assert!(proved, "{asked} {rtype}");
                        match (there, empty) {
                            (true, true) => "no data at an empty name",
                            (true, false) => "no data at a name",
                            (false, _) => "no data at a wildcard",
                        }
                    }
                    Found::Missing => {
                        // One record covers the name, and no name of the zone can answer for it.
                        let before = owners.iter().rev().find(|owner| ***owner <= at).unwrap();
                        assert!(**before != at && !there, "{asked} {rtype}");
                        assert!(!owners.iter().any(|owner| below(owner)), "{asked}");
                        assert_eq!(has(&wildcard), None, "{asked} {rtype}");
                        "no name"
                    }
                    Found::Made(_) => {
                        assert!(!there && has(&wildcard) == Some(true), "{asked} {rtype}");
                        "made by a wildcard"
                    }
                    Found::Referral(cut) => {
                        let of = owner(&cut.name);
                        assert_eq!(of.as_ref(), referred, "{asked} {rtype}");
                        let types = &chain[&of.unwrap()];
                        assert!(types.contains(&RecordType::NS), "{asked}");
                        assert!(!types.contains(&RecordType::SOA), "{asked}");
                        "a referral"
                    }
                    Found::Rewritten { dname: record, .. } => {
                        let of = owner(&record.name);
                        assert_eq!(of, dname, "{asked} {rtype}");
                        assert!(chain[&of.unwrap()].contains(&RecordType::DNAME), "{asked}");
                        "a name below a DNAME"
                    }
                    other => panic!("{asked} {rtype}: {other:?}"),
                };
                *seen.entry(outcome).or_default() += 1;
            }
        }
    }

    /// Holds that `zone` has the NSEC3 record of each name of the model and of each empty name above
    /// one, with exactly its types and the next hash, and no other. Gives the count of the empty names.
    fn holds_hashes(&self, zone: &Zone) -> usize {
        use RecordType as T;
        let mut types = self.chain();
        for (owner, types) in &mut types {
            types.remove(&T::NSEC);
            if owner.is_empty() {
                types.insert(T::NSEC3PARAM);
            }
            if *types == BTreeSet::from([T::NS, T::RRSIG]) {
                types.remove(&T::RRSIG);
            }
        }
        let owners: Vec<Labels> = types.keys().cloned().collect();
        for owner in &owners {
            for count in 1..owner.len() {
                types.entry(owner[..count].to_vec()).or_default();
            }
        }
        let hashes: BTreeMap<HashedName, &BTreeSet<T>> = types
            .iter()
            .map(|(owner, types)| {
                let mut text = String::new();
                for label in owner.iter().rev() {
                    text += &format!("{}.", String::from_utf8_lossy(label));
                }
                let name = Name::from_text(&format!("{text}home.arpa")).unwrap();
                (nsec3::hash_of(&name), types)
            })
            .collect();
        assert_eq!(hashes.len(), types.len());
        let order: Vec<HashedName> = hashes.keys().copied().collect();
        let expected: BTreeMap<HashedName, (Vec<u8>, BTreeSet<T>)> = hashes
            .iter()
            .enumerate()
            .map(|(at, (hash, types))| {
                let next = order[(at + 1) % order.len()];
                (*hash, (next.to_vec(), (*types).clone()))
            })
            .collect();
        let mut found = BTreeMap::new();
        for record in zone.served_records() {
            if let RData::Nsec3(nsec3) = &record.rdata {
                assert_eq!(record.ttl.seconds(), self.minimum.min(300));
                let hash = Nsec3::hashed_owner(&record.name, zone.apex()).unwrap();
                let next = nsec3.next_hashed_owner_name().to_vec();
                let types = nsec3.type_bit_maps().types().collect();
                assert!(found.insert(hash, (next, types)).is_none());
            }
        }
        assert_eq!(found, expected);
        types.len() - owners.len()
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
        self.offs[draw.below(2)] = [None, Some(false), Some(true)][draw.below(3)];
        if draw.below(3) == 0 {
            let target = [None, Some("example.net."), Some("example.org.")][draw.below(3)];
            let data = target.map(str::to_owned).into_iter().collect();
            self.sets.insert(("t".into(), "DNAME"), (300, data));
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

/// A draft with no old signature.
fn draft(source: &Arc<Zone>, keys: &[TestKey], now: u64, denial: Denial) -> Draft {
    let rules = rules_of(30, denial);
    Draft::of(source.clone(), Reuse::Nothing, rules, keys, at(now), &FREE).unwrap()
}

fn full(source: &Arc<Zone>, keys: &[TestKey], now: u64, denial: Denial) -> Zone {
    let judged = draft(source, keys, now, denial).judge(Base::default(), keys, &FREE);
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
    let mut answers = Seen::new();
    let mut empties = 0;
    let signers = |keys: &[TestKey]| keys.iter().filter(|key| key.signs(Covered::Rest)).count();
    for seed in 1..=150u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut model = Model {
            serial: 1,
            minimum: 300,
            sets: BTreeMap::new(),
            cuts: BTreeMap::new(),
            hosts: BTreeSet::from([0, 1, 2]),
            offs: [None; 2],
            denial: [Denial::Nsec, Denial::Nsec3][draw.below(2)],
        };
        let mut now = NOW;
        let mut list = keys(&mut draw);
        let mut served = Arc::new(full(&model.zone(), &list, now, model.denial));
        let mut draft_before = draft(&model.zone(), &list, now, model.denial);
        for _ in 0..12 {
            let before = (model.clone(), signers(&list));
            match draw.below(11) {
                0..=2 => model.edit(&mut draw),
                3 => list = keys(&mut draw),
                4 => now += u64::try_from(draw.below(9)).unwrap() * DAY,
                5 => model.serial += 1,
                6..=8 => model.cross(&mut draw),
                9 => {
                    model.denial = match model.denial {
                        Denial::Nsec => Denial::Nsec3,
                        Denial::Nsec3 => Denial::Nsec,
                    };
                }
                _ => {}
            }
            let last = days([14, 30][draw.below(2)]);
            let source = model.zone();
            let run = |reuse: Reuse<'_>| {
                let rules = SigningRules {
                    days: last,
                    denial: model.denial,
                };
                Draft::of(source.clone(), reuse, rules, &list, at(now), &FREE).unwrap()
            };
            let whole = full(&source, &list, now, model.denial);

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
            match model.denial {
                Denial::Nsec => model.holds_chain(&source, &zone, &mut answers),
                Denial::Nsec3 => empties += model.holds_hashes(&zone),
            }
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
    assert!(empties > 500, "{empties}");
    assert_eq!(answers.len(), 8, "{answers:?}");
    assert!(answers.values().all(|count| *count > 300), "{answers:?}");
}

fn last_days(days: SignatureDays) -> u16 {
    (SignatureDays::MIN..=SignatureDays::MAX)
        .find(|count| SignatureDays::new(*count) == Some(days))
        .unwrap()
}
