//! A property test of [`Catalog::read`] over seeded random record sets at catalog.invalid: any zone
//! reads as a catalog or gives a [`Broken`], never panics, and gives what the rules of
//! `tests/support/catalog_rules.rs` give for its records. A copy of its records in any order, with
//! the owners in upper case, reads the same.

use super::*;
use crate::ZoneId;
use crate::copy::Copy;
use crate::testing::Draw;

/// The rules of a catalog zone, shared with the fuzz target `catalog_read`.
#[path = "../../tests/support/catalog_rules.rs"]
mod catalog_rules;

use catalog_rules::{Member as Plain, Outcome};

/// One drawn line of a catalog zone: versions, member nodes with a few targets, `coo`, groups of
/// each kind, and the names that the reader ignores. Few labels and few targets, so sets of two,
/// two nodes of one zone and a `coo` to the catalog itself all come up. A name in upper case goes
/// to the nodes `n0` to `n4`, and the `coo` to the catalog takes one case for each node, because a
/// zone file refuses one record twice in two cases.
fn line(draw: &mut Draw) -> String {
    let (node, other, value) = (draw.below(5), draw.below(4), draw.below(12));
    match draw.below(16) {
        0 => format!("version IN TXT \"{}\"", ["2", "1", "02"][draw.below(3)]),
        1 => String::from("version IN TXT \"2\" \"x\""),
        2..=5 => format!("m{node}.zones IN PTR z{other}.example."),
        6 => format!("n{node}.zones IN PTR Z{other}.EXAMPLE."),
        7 => format!("coo.m{node}.zones IN PTR c{other}.invalid."),
        8 => format!(
            "coo.m{node}.zones IN PTR {}",
            ["catalog.invalid.", "CATALOG.INVALID."][node % 2]
        ),
        9 | 10 => format!("group.m{node}.zones IN TXT \"g{value}\""),
        11 => format!(
            "group.m{node}.zones IN TXT {}",
            ["\"a\" \"b\"", "\"\"", "\"x\\007\"", "\"~ \""][other]
        ),
        12 => format!("ext.m{node}.zones IN PTR e{other}.example."),
        13 => format!("deep.m{node}.zones IN PTR d{other}.example."),
        14 => format!("m{node}.zones IN TXT \"t{value}\""),
        _ => format!("x{other}.ext IN PTR e{other}.example."),
    }
}

/// The text of a drawn catalog zone: its SOA and NS, mostly the version `"2"`, and up to 30 lines.
/// One zone in three also gives one member 12 group values: an empty string and a value of two
/// strings, which sort first and this server does not understand, and 10 values that it does.
/// With `upper`, every owner in upper case.
fn drawn(draw: &mut Draw) -> (String, String) {
    let mut lines = std::collections::BTreeSet::new();
    if draw.below(4) != 0 {
        lines.insert(String::from("version IN TXT \"2\""));
    }
    if draw.below(3) == 0 {
        let node = draw.below(5);
        lines.insert(format!("m{node}.zones IN PTR g{node}.example."));
        lines.insert(format!("group.m{node}.zones IN TXT \"\""));
        lines.insert(format!("group.m{node}.zones IN TXT \"a\" \"b\""));
        for value in 0..10 {
            lines.insert(format!("group.m{node}.zones IN TXT \"v{value}\""));
        }
    }
    for _ in 0..draw.below(31) {
        lines.insert(line(draw));
    }
    let head = "$TTL 0\n@ IN SOA invalid. invalid. 1 3600 600 2419200 0\n@ IN NS invalid.\n";
    let text = lines
        .iter()
        .fold(String::from(head), |text, line| text + line + "\n");
    let upper = lines.iter().fold(String::from(head), |text, line| {
        let (owner, rest) = line.split_once(' ').unwrap_or((line, ""));
        text + &owner.to_ascii_uppercase() + " " + rest + "\n"
    });
    (text, upper)
}

/// What the reader gave, in the plain data of the rules.
fn outcome(read: &Result<Catalog, Broken>) -> Outcome {
    match read {
        Ok(catalog) => Outcome::Read(
            catalog
                .members()
                .iter()
                .map(|member| Plain {
                    label: member.label().as_bytes().to_vec(),
                    zone: member.zone().wire().to_vec(),
                    coo: member.coo().map(|coo| coo.wire().to_vec()),
                    groups: member
                        .groups()
                        .iter()
                        .map(|value| value.to_string())
                        .collect(),
                })
                .collect(),
        ),
        Err(Broken::NoVersion { .. }) => Outcome::NoVersion,
        Err(Broken::Versions { count, .. }) => Outcome::Versions(*count),
        Err(Broken::Version { .. }) => Outcome::Version,
        Err(Broken::Targets { label, count, .. }) => Outcome::Targets {
            label: label.as_bytes().to_vec(),
            count: *count,
        },
        Err(Broken::SameZone {
            zone,
            first,
            second,
            ..
        }) => Outcome::SameZone {
            zone: zone.wire().to_vec(),
            first: first.as_bytes().to_vec(),
            second: second.as_bytes().to_vec(),
        },
        Err(Broken::Owners { label, count, .. }) => Outcome::Owners {
            label: label.as_bytes().to_vec(),
            count: *count,
        },
        Err(Broken::OwnSelf { label, .. }) => Outcome::OwnSelf {
            label: label.as_bytes().to_vec(),
        },
        // The reader of a catalog counts no records: the plan of a secondary holds that bound.
        Err(Broken::Records { .. }) => unreachable!("the reader of a catalog counts no records"),
        Err(Broken::Signed { .. }) => unreachable!("no zone here is a signed copy"),
    }
}

/// The name of an outcome, to count that the drawn zones reach each one. `capped` is a catalog
/// that reads, where a member has more values of `group` that this server understands than it
/// keeps, as `records` hold them.
fn kind(outcome: &Outcome, records: &[&Record<'static>]) -> &'static str {
    let understood = |label: &[u8]| {
        records
            .iter()
            .filter(|record| {
                let labels: Vec<&[u8]> = record.name.labels().collect();
                let place = labels.len() == 5
                    && labels[0].eq_ignore_ascii_case(b"group")
                    && labels[1].eq_ignore_ascii_case(label)
                    && labels[2].eq_ignore_ascii_case(b"zones");
                let one = match &record.rdata {
                    RData::Txt(text) => {
                        let value = text.as_bytes().get(1..).unwrap_or_default();
                        let printable = value.iter().all(|byte| (b' '..=b'~').contains(byte));
                        text.strings().count() == 1 && !value.is_empty() && printable
                    }
                    _ => false,
                };
                place && one
            })
            .count()
    };
    match outcome {
        Outcome::Read(members)
            if members
                .iter()
                .any(|member| understood(&member.label) > MAX_GROUPS) =>
        {
            "capped"
        }
        Outcome::Read(members) if members.is_empty() => "empty",
        Outcome::Read(_) => "read",
        Outcome::NoVersion => "no-version",
        Outcome::Versions(_) => "versions",
        Outcome::Version => "version",
        Outcome::Targets { .. } => "targets",
        Outcome::SameZone { .. } => "same-zone",
        Outcome::Owners { .. } => "owners",
        Outcome::OwnSelf { .. } => "own-self",
    }
}

/// For each drawn zone, the reader gives what the rules give for its records. The copy of those
/// records in a drawn order reads the same, and so does the zone with every owner in upper case.
/// The drawn zones reach every outcome, and a member with more groups than it keeps.
/// Break: drop any rule of the reader, or read the first record of a set of two.
#[test]
fn any_record_set_reads_or_gives_a_reason_by_the_rules() {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let id = ZoneId::new("catalog").unwrap();
    let mut reached = std::collections::BTreeMap::new();
    for seed in 1..=3000u64 {
        let mut draw = Draw(seed);
        let (text, upper) = drawn(&mut draw);
        let zone = Zone::read(id.clone(), apex.clone(), &text).unwrap();
        let read = Catalog::read(&zone);
        let records: Vec<&Record<'static>> = zone.holds().collect();
        let expected = catalog_rules::expected(&apex, &records);
        assert_eq!(outcome(&read), expected, "seed {seed}:\n{text}");
        *reached.entry(kind(&expected, &records)).or_insert(0) += 1;

        let mut shuffled: Vec<Record<'static>> = zone.holds().cloned().collect();
        for at in (1..shuffled.len()).rev() {
            shuffled.swap(at, draw.below(at + 1));
        }
        let copy = Copy::whole(id.clone(), apex.clone(), shuffled).unwrap();
        // Octet for octet, the case of each name included: a zone file holds each record in one
        // form, so the order of the copy cannot change it.
        assert_eq!(
            outcome(&Catalog::read(copy.zone())),
            outcome(&read),
            "seed {seed}"
        );

        let upper = Zone::read(id.clone(), apex.clone(), &upper).unwrap();
        let upper = outcome(&Catalog::read(&upper));
        assert_eq!(upper, outcome(&read), "seed {seed} in upper case");
    }
    let kinds: Vec<&str> = reached.keys().copied().collect();
    assert_eq!(
        kinds,
        [
            "capped",
            "empty",
            "no-version",
            "own-self",
            "owners",
            "read",
            "same-zone",
            "targets",
            "version",
            "versions"
        ],
        "{reached:?}"
    );
}
