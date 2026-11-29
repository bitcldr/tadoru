//! A property test of [`Copy::whole`] over seeded random zones: a zone that the reader of a master
//! file takes builds to the same records through `Copy::whole`, in any order of the transfer, with
//! a copy of some records at a higher lifetime or with the owner in another case after them.

use super::*;
use crate::testing::Draw;

/// One line of a drawn zone at home.arpa: addresses, aliases, cuts with and without glue, MX
/// targets that can be aliases, a DNAME, a wildcard and a few lifetimes.
fn line(draw: &mut Draw) -> String {
    let (owner, other, last) = (draw.below(8), draw.below(8), draw.below(250));
    match draw.below(12) {
        0 | 1 => format!("h{owner} IN A 192.0.2.{last}"),
        2 => format!("h{owner} 60 IN AAAA 2001:db8::{last:x}"),
        3 => format!("c{owner} IN CNAME h{other}"),
        4 => format!("s{owner} IN NS ns.s{owner}"),
        5 => format!("s{owner} IN NS ns.example.net."),
        6 => format!("ns.s{owner} IN A 192.0.2.{last}"),
        7 => format!("@ IN MX {last} h{owner}"),
        8 => format!("@ IN MX {last} c{owner}"),
        9 => format!("d{owner} IN DNAME example.net."),
        10 => format!("*.w{owner} IN TXT \"t{last}\""),
        _ => format!("h{owner} IN TXT \"T{last}\""),
    }
}

/// The text of a drawn zone of up to 40 lines past its SOA, its NS and the address of `ns`.
fn drawn(draw: &mut Draw) -> String {
    let mut lines = std::collections::BTreeSet::new();
    for _ in 0..draw.below(41) {
        lines.insert(line(draw));
    }
    lines.into_iter().fold(
        String::from(
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
        |text, line| text + &line + "\n",
    )
}

/// The records of `zone`, in an order that `draw` picks, and after them a copy of some of them at a
/// higher lifetime, with the owner in upper case, which a transfer can send and the copy merges.
fn transferred(zone: &Zone, draw: &mut Draw) -> Vec<Record<'static>> {
    let mut records: Vec<Record<'static>> = zone.holds().cloned().collect();
    for at in (1..records.len()).rev() {
        records.swap(at, draw.below(at + 1));
    }
    let mut again = Vec::new();
    for record in &records {
        if draw.below(4) != 0 {
            continue;
        }
        let mut copy = record.clone();
        let more = u32::try_from(1 + draw.below(100)).unwrap();
        copy.ttl = Ttl::new(record.ttl.seconds() + more).unwrap();
        copy.name = Name::from_text(&record.name.to_string().to_uppercase()).unwrap();
        again.push(copy);
    }
    records.extend(again);
    records
}

/// For each seeded zone that the reader of a master file takes, the copy of its records holds the
/// records of the zone, octet for octet, as it received them and as it serves them, and the same
/// digest. Its warnings are those of the zone,
/// and one for each target that is an alias where the check of the targets refuses the zone.
#[test]
fn a_zone_that_a_file_takes_builds_to_the_same_records_as_a_copy() {
    let (mut taken, mut warned, mut refused) = (0, 0, 0);
    for seed in 1..=1500u64 {
        let mut draw = Draw(seed);
        let text = drawn(&mut draw);
        let id = ZoneId::new("home-arpa").unwrap();
        let apex = Name::from_text("home.arpa").unwrap();
        let Ok(zone) = Zone::read(id.clone(), apex.clone(), &text) else {
            refused += 1;
            continue;
        };
        taken += 1;
        let copy = Copy::whole(id, apex, transferred(&zone, &mut draw))
            .unwrap_or_else(|refusal| panic!("seed {seed}: {refusal}\n{text}"));
        assert_eq!(
            copy.zone().transferable(),
            zone.transferable(),
            "seed {seed}"
        );
        assert_eq!(copy.zone().digest(), zone.digest(), "seed {seed}");
        let mut received: Vec<Vec<u8>> = copy.received().map(crate::digest::wire_form).collect();
        received.sort_unstable();
        assert_eq!(received, zone.transferable(), "seed {seed}");
        let warnings = copy.zone().warnings();
        match zone.check_targets() {
            Ok(()) => assert_eq!(warnings, zone.warnings(), "seed {seed}"),
            Err(_) => {
                warned += 1;
                let (alias, rest): (Vec<&ZoneWarning>, Vec<&ZoneWarning>) =
                    warnings.iter().partition(|warning| {
                        matches!(
                            warning,
                            ZoneWarning::TargetIsAlias { .. }
                                | ZoneWarning::TargetBelowDname { .. }
                        )
                    });
                assert!(!alias.is_empty(), "seed {seed}");
                assert_eq!(
                    rest,
                    zone.warnings().iter().collect::<Vec<_>>(),
                    "seed {seed}"
                );
            }
        }
    }
    assert!(taken > 300, "{taken} zones taken");
    assert!(warned > 30, "{warned} zones with an alias target");
    assert!(refused > 30, "{refused} zones refused");
}
