//! Fuzz the reader of a catalog zone: any zone in, a catalog or the reason that it is broken out,
//! and never a panic.
//!
//! A catalog zone comes from a primary that another operator can run, so its records are input
//! from the network. The input is the text of a zone file at `catalog.invalid.`, which reaches
//! every name and record of a zone through the escapes of a master file. A text that does not read
//! as a zone ends there.
//!
//! What this target holds `zone::catalog::Catalog::read` to:
//!
//! - It gives what the rules of `tests/support/catalog_rules.rs` give for the records of the zone:
//!   the same members with their labels, targets, `coo` and groups, or the same reason with the
//!   same facts.
//! - The copy of those records in reverse order (`Copy::whole`) reads the same, octet for octet,
//!   so the reader depends on the records alone, and not on their order or on the rules of a zone
//!   file. A zone file holds each record in one form, so the case of a name cannot change.
//! - The words of a reason are at most 2,000 characters, for the apex of this target. A name
//!   writes at most four characters for each of its 255 octets, a reason names a zone and two
//!   labels below the apex at most, and a version shows 64 characters.
//! - A catalog that reads also plans, against a fixed standing of a primary, a stub, a forward, a
//!   member in force and another catalog, and the plan returns. Two plans of one input are the
//!   same, because a plan reads nothing but its inputs.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use libfuzzer_sys::fuzz_target;

use dns_proto::{Name, Record};
use zone::catalog::{
    Broken, Budget, Catalog, CatalogPlan, GroupValue, InForce, Inputs, Label, Other, Profile, Role,
    Scope, Standing,
};
use zone::copy::Copy;
use zone::{Zone, ZoneId};

/// The rules of a catalog zone, shared with the property test of the reader.
#[path = "../../tests/support/catalog_rules.rs"]
mod catalog_rules;

use catalog_rules::{Member as Plain, Outcome};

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

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).expect("an id")
}

/// The plan of `catalog` against the fixed standing of this target.
fn plan(catalog: &Catalog) -> CatalogPlan {
    let label = Label::new(b"m").expect("a label");
    let groups = vec![GroupValue::new(b"g").expect("a group")];
    let profiles = vec![Profile::new(groups[0].clone(), false)];
    let scope = Scope::new(
        id("catalog"),
        name("catalog.invalid"),
        vec![name(".")],
        20,
        profiles,
    );
    let member = Role::Member {
        catalog: id("catalog"),
        label,
        groups,
    };
    let zones = vec![
        InForce::new(id("primary"), name("example"), Role::Zone),
        InForce::new(id("stub"), name("corp.example"), Role::Stub),
        InForce::new(id("member"), name("m.example.net"), member),
    ];
    let standing = Standing::new(zones, vec![name("f.example.org")]);
    let x = id("x");
    let others = [Other::new(&x, Some(catalog), None)];
    let witnessed = |apex: &Name<'_>| apex.label_count() % 2 == 0;
    let inputs = Inputs {
        scope: &scope,
        catalog,
        standing: &standing,
        others: &others,
        budget: Budget::new(&witnessed, 190, 10_010),
        last_sync: None,
    };
    CatalogPlan::of(&inputs)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let apex = Name::from_text("catalog.invalid").expect("the apex");
    let id = ZoneId::new("catalog").expect("an id");
    let Ok(zone) = Zone::read(id.clone(), apex.clone(), text) else {
        return;
    };
    let read = Catalog::read(&zone);
    if let Ok(catalog) = &read {
        assert_eq!(plan(catalog), plan(catalog));
    }
    let records: Vec<&Record<'static>> = zone.holds().collect();
    assert_eq!(outcome(&read), catalog_rules::expected(&apex, &records));
    if let Err(broken) = &read {
        let words = broken.to_string();
        assert!(words.len() <= 2_000, "{} characters: {words}", words.len());
    }
    let mut reversed: Vec<Record<'static>> = zone.holds().cloned().collect();
    reversed.reverse();
    if let Ok(copy) = Copy::whole(id, apex, reversed) {
        assert_eq!(outcome(&Catalog::read(copy.zone())), outcome(&read));
    }
});
