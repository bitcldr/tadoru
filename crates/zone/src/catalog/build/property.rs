//! A property test of [`build`] over seeded random sets of members: each build reads back through
//! [`Catalog::read`] with the same members, labels, groups and `coo`, and so does a copy of its
//! records in any order. The same set in another order and in another case gives the same zone.
//! A weak hash of the tests makes labels meet often, so the salts come up.

use std::collections::BTreeSet;

use super::*;
use crate::catalog::Catalog;
use crate::copy::Copy;
use crate::testing::Draw;

/// A hash of 16 labels, so the labels of a few members meet often.
fn weak(zone: &Name<'_>, epoch: Epoch, salt: u8) -> Label {
    let first = label_of(zone, epoch, salt).as_bytes().first().copied();
    Label(format!("w{}", first.unwrap_or_default() % 16).into_bytes())
}

/// A name in a case of the draw.
fn cased(draw: &mut Draw, text: &str) -> Name<'static> {
    let text: String = text
        .chars()
        .map(|letter| {
            if draw.below(2) == 0 {
                letter.to_ascii_uppercase()
            } else {
                letter
            }
        })
        .collect();
    Name::from_text(&text).unwrap()
}

/// Up to 12 members of distinct names, in a drawn case, each with a drawn epoch, up to 8 groups
/// with some given twice, and a `coo` in one of three.
fn drawn(draw: &mut Draw) -> Vec<Listing> {
    let count = draw.below(13);
    let mut names = BTreeSet::new();
    while names.len() < count {
        let depth = draw.below(3);
        let name = match depth {
            0 => format!("z{}.example", draw.below(40)),
            1 => format!("a{}.z{}.example", draw.below(4), draw.below(40)),
            _ => format!("m{}.test", draw.below(40)),
        };
        names.insert(name);
    }
    names
        .into_iter()
        .map(|text| {
            let zone = cased(draw, &text);
            let epoch = match draw.below(4) {
                0 => 0,
                1 => 65535,
                _ => u16::try_from(draw.below(65536)).unwrap(),
            };
            let groups = (0..draw.below(10))
                .map(|_| {
                    let value = ["a", "bb", "c c", "operator-x-foo", "~", "Z9"][draw.below(6)];
                    GroupValue::new(format!("{value}{}", draw.below(3)).as_bytes()).unwrap()
                })
                .collect::<Vec<_>>();
            let distinct: BTreeSet<&str> = groups.iter().map(GroupValue::as_str).collect();
            let groups = if distinct.len() > MAX_GROUPS {
                Vec::new()
            } else {
                groups
            };
            let coo = match draw.below(6) {
                0 => Some(cased(draw, "c0.invalid")),
                1 => Some(cased(draw, "c1.example")),
                _ => None,
            };
            Listing::new(zone, Epoch::new(epoch))
                .with_groups(groups)
                .with_coo(coo)
        })
        .collect()
}

/// The records of `zone`, one line each, sorted.
fn lines(zone: &Zone) -> Vec<String> {
    let mut lines: Vec<String> = zone.holds().map(ToString::to_string).collect();
    lines.sort();
    lines
}

/// For each drawn set, by the hash of the build and by the weak hash: the build reads back with a
/// member for each listing, at the label of the salt rule, with its `coo` and its groups, each
/// once and in lower case. A copy of the records in a drawn order reads the same. The set reversed
/// and in another case gives the same records. The weak hash reaches the salts 1 and 2. The build
/// names each member with a salt above 0, its salt, and the member before it that its label at the
/// salt 0 meets, and no other.
/// Break: drop the salt rule, a `coo`, a group or the dedup, sort the members as text, write a
/// name as given, or name a member of the salt 0 as salted.
#[test]
fn a_build_reads_back_with_the_same_members_labels_groups_and_coo() {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let id = ZoneId::new("catalog").unwrap();
    let mut salts = BTreeSet::new();
    for seed in 1..=1500u64 {
        let mut draw = Draw(seed);
        let members = drawn(&mut draw);
        for weakly in [false, true] {
            let hash = |zone: &Name<'_>, epoch: Epoch, salt: u8| {
                if weakly {
                    weak(zone, epoch, salt)
                } else {
                    label_of(zone, epoch, salt)
                }
            };
            let serial = Serial::new(u32::try_from(seed).unwrap());
            let timers = Timers::new(60, 60);
            let (zone, salted) = build_by(id.clone(), apex.clone(), &members, serial, timers, hash)
                .unwrap_or_else(|error| panic!("seed {seed}: {error}"));
            let read = Catalog::read(&zone).unwrap_or_else(|why| panic!("seed {seed}: {why}"));
            assert_eq!(read.serial(), serial);
            assert_eq!(read.members().len(), members.len(), "seed {seed}");

            // The salt rule: in canonical order, each member takes the least salt whose label
            // meets no label of a member before it.
            let mut ordered: Vec<&Listing> = members.iter().collect();
            ordered.sort_by(|one, other| one.zone().canonical_cmp(other.zone()));
            let mut before: BTreeSet<Label> = BTreeSet::new();
            let mut owners: Vec<(Label, String)> = Vec::new();
            let mut expected = Vec::new();
            for listing in ordered {
                let member = read
                    .members()
                    .iter()
                    .find(|member| member.zone() == listing.zone())
                    .unwrap_or_else(|| panic!("seed {seed}: no {}", listing.zone()));
                let salt = (0..=u8::MAX)
                    .find(|&salt| !before.contains(&hash(listing.zone(), listing.epoch(), salt)))
                    .unwrap();
                assert_eq!(
                    member.label(),
                    &hash(listing.zone(), listing.epoch(), salt),
                    "seed {seed}"
                );
                if weakly {
                    salts.insert(salt.min(2));
                } else {
                    assert_eq!(salt, 0, "seed {seed}: two labels of the hash meet");
                }
                if salt > 0 {
                    let first = hash(listing.zone(), listing.epoch(), 0);
                    let (_, meets) = owners.iter().find(|(label, _)| *label == first).unwrap();
                    expected.push((member.zone().to_string(), salt, meets.clone()));
                }
                before.insert(member.label().clone());
                owners.push((member.label().clone(), member.zone().to_string()));

                assert_eq!(member.coo(), listing.coo(), "seed {seed}");
                let lower = |name: &Name<'_>| name.to_string() == name.to_string().to_lowercase();
                assert!(lower(member.zone()), "seed {seed}");
                assert!(member.coo().is_none_or(lower), "seed {seed}");
                let given: BTreeSet<&str> =
                    listing.groups().iter().map(GroupValue::as_str).collect();
                let kept: Vec<&str> = member.groups().iter().map(GroupValue::as_str).collect();
                assert_eq!(kept.len(), given.len(), "seed {seed}: a group twice");
                assert_eq!(
                    kept.into_iter().collect::<BTreeSet<_>>(),
                    given,
                    "seed {seed}"
                );
            }

            let named: Vec<(String, u8, String)> = salted
                .iter()
                .map(|one| (one.zone().to_string(), one.salt(), one.meets().to_string()))
                .collect();
            assert_eq!(named, expected, "seed {seed}");

            let mut shuffled: Vec<Record<'static>> = zone.holds().cloned().collect();
            for at in (1..shuffled.len()).rev() {
                shuffled.swap(at, draw.below(at + 1));
            }
            let copy = Copy::whole(id.clone(), apex.clone(), shuffled).unwrap();
            assert_eq!(Catalog::read(copy.zone()).unwrap(), read, "seed {seed}");

            let mut turned = members.clone();
            turned.reverse();
            let turned: Vec<Listing> = turned
                .into_iter()
                .map(|listing| {
                    let upper =
                        Name::from_text(&listing.zone().to_string().to_uppercase()).unwrap();
                    let mut groups = listing.groups().to_vec();
                    groups.reverse();
                    Listing::new(upper, listing.epoch())
                        .with_groups(groups)
                        .with_coo(listing.coo().cloned())
                })
                .collect();
            let (again, _) =
                build_by(id.clone(), apex.clone(), &turned, serial, timers, hash).unwrap();
            assert_eq!(lines(&again), lines(&zone), "seed {seed}");
        }
    }
    assert_eq!(salts, BTreeSet::from([0, 1, 2]));
}
