//! A property test of [`Zone::difference`] over drawn changes of drawn zones: updates of RFC 2136
//! that add, delete, retime and rename records and make and remove cuts, and record changes of the
//! API that turn records off and on.
//!
//! For each change that moves the serial, the difference over the owners of the change is the
//! difference over every owner, octet for octet, and applied strictly to the copy of the zone
//! before, it gives the copy of the zone after, and so does `Copy::apply`, the apply of a secondary.
//! Its control is the difference that the flags of a frame would give, which counts the time of a
//! record that ages as an add: both applies must refuse it.

use std::time::SystemTime;

use dns_proto::{Class, RData, Record, Ttl, Update};

use super::*;
use crate::copy::{Copy, CopyApplyError};
use crate::digest::wire_form;
use crate::edit::{Edit, Edited, Item, Lists, Sent};
use crate::testing::{Draw, Secondary, StrictError, apply_strict};
use crate::{SerialScheme, ZoneId};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn at(owner: &str) -> Name<'static> {
    name(&format!("{owner}.home.arpa"))
}

/// A drawn zone: up to 60 drawn lines, records turned off among them, one cut at `c1` with its
/// glue, the address of the server of a cut that `c0` can become, and a record with a time.
fn drawn(draw: &mut Draw) -> Zone {
    let mut lines = std::collections::BTreeSet::new();
    for _ in 0..draw.below(61) {
        lines.insert(draw.line());
    }
    let text = lines.into_iter().fold(
        String::from(
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
             c1 IN NS ns.c1\nns.c1 IN A 192.0.2.61\nns.c0 IN A 192.0.2.60\n\
             m1 IN A 192.0.2.201 ;refreshed=2026-10-01T00:00:00Z\n",
        ),
        |text, line| text + &line + "\n",
    );
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap()
}

/// One record of the update section, as the wire carries it.
fn data(owner: &Name<'_>, class: Class, ttl: u32, rdata: RData<'static>) -> Vec<u8> {
    let mut out = Vec::new();
    Record::new(
        owner.clone().into_owned(),
        class,
        Ttl::new(ttl).unwrap(),
        rdata,
    )
    .write(&mut out)
    .unwrap();
    out
}

/// A deletion of the set of `rtype` at `owner`.
fn bare(owner: &Name<'_>, rtype: RecordType) -> Vec<u8> {
    let mut out = Vec::new();
    owner.write(&mut out);
    out.extend_from_slice(&rtype.value().to_be_bytes());
    out.extend_from_slice(&Class::ANY.value().to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out
}

/// An UPDATE of `home.arpa` with these records in its update section.
fn message(updates: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00];
    out.extend_from_slice(&u16::try_from(updates.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
    name("home.arpa").write(&mut out);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    updates
        .iter()
        .for_each(|record| out.extend_from_slice(record));
    out
}

/// The records of the update section of one drawn change of `zone`.
fn drawn_update(draw: &mut Draw, zone: &Zone) -> Vec<Vec<u8>> {
    let served: Vec<Record<'static>> = zone
        .holds()
        .filter(|record| {
            matches!(record.record_type(), RecordType::A | RecordType::TXT)
                && record
                    .name
                    .wire()
                    .get(1)
                    .is_some_and(|first| matches!(first, b'h' | b'g'))
        })
        .cloned()
        .collect();
    let pick =
        |draw: &mut Draw| (!served.is_empty()).then(|| served[draw.below(served.len())].clone());
    let mut updates = Vec::new();
    for _ in 0..=draw.below(3) {
        match draw.below(8) {
            0 => updates.push(data(
                &at(&format!("h{}", draw.below(12))),
                Class::IN,
                300,
                RData::A(std::net::Ipv4Addr::new(
                    192,
                    0,
                    2,
                    u8::try_from(draw.below(250)).unwrap(),
                )),
            )),
            1 => {
                if let Some(record) = pick(draw) {
                    let ttl = [60, 600][draw.below(2)];
                    updates.push(data(&record.name, Class::IN, ttl, record.rdata));
                }
            }
            2 => {
                if let Some(record) = pick(draw) {
                    updates.push(bare(&record.name, record.record_type()));
                }
            }
            3 => {
                if let Some(record) = pick(draw) {
                    updates.push(data(&record.name, Class::NONE, 0, record.rdata));
                }
            }
            4 => {
                if let Some(record) = pick(draw) {
                    let upper = name(&record.name.to_string().to_ascii_uppercase());
                    updates.push(data(&record.name, Class::NONE, 0, record.rdata.clone()));
                    updates.push(data(&upper, Class::IN, record.ttl.seconds(), record.rdata));
                }
            }
            5 => updates.push(data(&at("c0"), Class::IN, 300, RData::Ns(at("ns.c0")))),
            6 => updates.push(bare(&at("c1"), RecordType::NS)),
            _ => updates.push(data(&at("c1"), Class::IN, 300, RData::Ns(at("ns.c1")))),
        }
    }
    updates
}

/// A record change of the API that turns one record off, or one on.
fn drawn_edit(draw: &mut Draw, zone: &Zone) -> Option<Edit> {
    let mut lists = Lists::default();
    let off = zone.turned_off();
    let served: Vec<&Record<'static>> = zone
        .holds()
        .filter(|record| record.record_type() == RecordType::A)
        .filter(|record| record.name != at("ns") && record.name != at("m1"))
        .filter(|record| zone.cut_at_or_above(&record.name).is_none())
        .collect();
    let (pool, turn_on): (Vec<&Record<'static>>, bool) = match draw.below(2) {
        0 if !off.is_empty() => (off.iter().collect(), true),
        _ => (served, false),
    };
    let record = pool.get(draw.below(pool.len().max(1)))?;
    let item = Item::new(record.name.clone(), record.rdata.clone());
    let sent = Sent {
        item,
        text: String::from("line"),
    };
    match turn_on {
        true => lists.turn_on.push(sent),
        false => lists.turn_off.push(sent),
    }
    Edit::new(lists).ok()
}

fn forms(difference: &Difference) -> Vec<Vec<u8>> {
    difference.records().map(wire_form).collect()
}

/// For each drawn change that moves the serial: `Owners::Of` the owners of the change equals
/// `Owners::All`, and the strict apply of the difference to the copy before gives the copy after.
/// The control in each case adds the record whose time the zone holds and the change does not
/// touch, as the flags of a frame that ages it would: the strict apply refuses it. The run holds
/// that a cut was made and removed, and a record turned off and on, so no case is skipped by its
/// setup.
#[test]
fn the_difference_of_the_owners_of_a_change_is_the_whole_difference_and_applies() {
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_791_000_000);
    let (mut made, mut removed, mut off, mut on, mut cases) = (0, 0, 0, 0, 0);
    for seed in 1..=500u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut zone = drawn(&mut draw);
        for _ in 0..4 {
            let applied = match draw.below(3) {
                0 => match drawn_edit(&mut draw, &zone) {
                    Some(edit) => {
                        match zone.edit(
                            &edit,
                            SerialScheme::Increment,
                            crate::AddLifetimes::new(Ttl::new(300).unwrap()),
                            now,
                        ) {
                            Ok(Edited::Applied { applied, .. }) => *applied,
                            _ => continue,
                        }
                    }
                    None => continue,
                },
                _ => {
                    let bytes = message(&drawn_update(&mut draw, &zone));
                    let update = Update::parse(&bytes).unwrap();
                    match zone.update(&update, SerialScheme::Increment, now) {
                        Ok(applied) => applied,
                        Err(_) => continue,
                    }
                }
            };
            let after = &applied.zone;
            if after.soa().serial == zone.soa().serial {
                continue;
            }
            cases += 1;
            let names = applied.change.owners();
            let all = zone.difference(after, Owners::All, usize::MAX).unwrap();
            let of = zone
                .difference(after, Owners::Of(&names), usize::MAX)
                .unwrap();
            assert_eq!(forms(&of), forms(&all), "seed {seed}");
            let copy = Secondary::of(&zone);
            assert_eq!(
                apply_strict(&copy, [&all]),
                Ok(Secondary::of(after)),
                "seed {seed}"
            );
            // The secondary applies the same difference to its copy, and the copy after is the zone
            // after, record for record.
            let held = Copy::whole(
                zone.id().clone(),
                zone.apex().clone(),
                zone.holds().cloned().collect(),
            )
            .unwrap_or_else(|refusal| panic!("seed {seed}: {refusal}"));
            let copied = held
                .apply([&all])
                .unwrap_or_else(|refusal| panic!("seed {seed}: {refusal}"));
            assert_eq!(
                copied.zone().transferable(),
                after.transferable(),
                "seed {seed}"
            );
            let aged = after
                .holds()
                .find(|record| record.name == at("m1"))
                .unwrap()
                .clone();
            assert!(after.time_of(&aged).is_some(), "m1 holds a time");
            let mut added = all.added().to_vec();
            added.push(aged);
            let flags = Difference::new(
                all.older().clone(),
                all.newer().clone(),
                all.deleted().to_vec(),
                added,
            )
            .unwrap();
            assert!(
                matches!(
                    apply_strict(&copy, [&flags]),
                    Err(StrictError::Copy(CopyApplyError::Present { .. }))
                ),
                "seed {seed}"
            );
            assert!(
                matches!(held.apply([&flags]), Err(CopyApplyError::Present { .. })),
                "seed {seed}"
            );
            let cut = |zone: &Zone, owner| zone.cut_at(&at(owner)).is_some();
            made += usize::from(!cut(&zone, "c0") && cut(after, "c0"));
            removed += usize::from(cut(&zone, "c1") && !cut(after, "c1"));
            off += applied.change.off_added.len();
            on += applied.change.off_removed.len();
            zone = applied.zone;
        }
    }
    assert!(cases > 500, "{cases} cases");
    assert!(
        made > 0 && removed > 0,
        "cuts made {made}, removed {removed}"
    );
    assert!(off > 0 && on > 0, "turned off {off}, on {on}");
}
