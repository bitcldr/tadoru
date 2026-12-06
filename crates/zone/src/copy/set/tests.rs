//! The tests of a copy in a set: the alias rule of a target in its three cases, through
//! [`Zones::new`] and [`Zones::with_zone`], each beside its control, the bound of the warnings,
//! the charge of a copy, and the `Arc` of a zone that a set takes.

use dns_proto::{Name, RecordType};

use super::*;
use crate::{Served, Zone, master};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The records of `home.arpa` with `lines` after its SOA, its NS and the address of `ns`.
fn home(lines: &str) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n{lines}"
    )
}

/// The copy of `home.arpa` that holds `lines`.
fn copy(lines: &str) -> Copy {
    let apex = name("home.arpa");
    let records = master::read(&home(lines), &apex).unwrap().records;
    Copy::whole(ZoneId::new("home-arpa").unwrap(), apex, records).unwrap()
}

/// The zone file of `home.arpa` that holds `lines`, which the control of a copy reads.
fn home_file(lines: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        name("home.arpa"),
        &home(lines),
    )
    .unwrap()
}

/// The zone file of `other.test` that holds `lines`.
fn other(lines: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.2\n{lines}"
    );
    Zone::read(
        ZoneId::new("other-test").unwrap(),
        name("other.test"),
        &text,
    )
    .unwrap()
}

fn set(zones: Vec<Zone>) -> Result<Zones, ZoneError> {
    Zones::new(zones, Served::Upstream)
}

/// The id, the owner and the target of each alias warning of `warnings`.
fn aliases(warnings: &[ZoneWarning]) -> Vec<(String, String, String)> {
    warnings
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::TargetIsAlias {
                id, name, target, ..
            } => Some((id.to_string(), name.to_string(), target.to_string())),
            _ => None,
        })
        .collect()
}

/// Case two: an MX record of the copy whose target is an alias in another zone of the set warns,
/// and the set takes the copy, in `Zones::new` and in `Zones::with_zone`. The control: the same
/// records as a zone file refuse the set. Break: the clause of a copy taken out of
/// `check_records`, which then refuses the copy as it refuses the file.
#[test]
fn a_target_of_a_copy_that_is_an_alias_in_another_zone_warns() {
    let lines = "@ IN MX 10 mail.other.test.\n";
    let other = || other("mail IN CNAME ns\n");
    let warned = vec![(
        String::from("home-arpa"),
        String::from("home.arpa."),
        String::from("mail.other.test."),
    )];
    let zones = set(vec![copy(lines).into_zone(), other()]).expect("the set takes the copy");
    assert_eq!(
        aliases(&zones.copy_warnings(&copy(lines).zone().id)),
        warned
    );
    let before = set(vec![
        Zone::unloaded(ZoneId::new("home-arpa").unwrap(), name("home.arpa")),
        other(),
    ])
    .unwrap();
    let with = before
        .with_zone(copy(lines).into_zone())
        .expect("with_zone takes the copy");
    assert_eq!(aliases(&with.copy_warnings(&copy(lines).zone().id)), warned);

    let refused = set(vec![home_file(lines), other()]).unwrap_err();
    assert!(
        matches!(&refused, ZoneError::TargetIsAlias { id, .. } if id.as_str() == "home-arpa"),
        "{refused:?}"
    );
    assert!(matches!(
        before.with_zone(home_file(lines)),
        Err(ZoneError::TargetIsAlias { .. })
    ));
}

/// Case three: an MX record of a zone file of this server whose target is an alias in the copy
/// refuses the set, as the rule of a zone file holds it. The control: the copy with no alias at
/// that name, which the set takes. Break: the copy also passed over as the holder of a target.
#[test]
fn a_target_of_a_zone_file_that_is_an_alias_in_a_copy_refuses_the_set() {
    let other = || other("@ IN MX 10 alias.home.arpa.\n");
    let refused = set(vec![copy("alias IN CNAME ns\n").into_zone(), other()]).unwrap_err();
    assert!(
        matches!(&refused, ZoneError::TargetIsAlias { id, target, .. }
            if id.as_str() == "other-test" && target.to_string() == "alias.home.arpa."),
        "{refused:?}"
    );
    let before = set(vec![
        Zone::unloaded(ZoneId::new("home-arpa").unwrap(), name("home.arpa")),
        other(),
    ])
    .unwrap();
    assert!(matches!(
        before.with_zone(copy("alias IN CNAME ns\n").into_zone()),
        Err(ZoneError::TargetIsAlias { .. })
    ));

    let zones = set(vec![copy("alias IN A 192.0.2.9\n").into_zone(), other()]).unwrap();
    assert_eq!(zones.copy_warnings(&ZoneId::new("home-arpa").unwrap()), []);
}

/// Case one: a target of the copy that is an alias inside the copy is a warning of its build, and
/// the set does not give it again. The control: the warning of the build stands. Break: the clause
/// of a target inside the copy taken out of `copy_warnings`, which then gives it twice.
#[test]
fn a_target_of_a_copy_that_is_an_alias_in_the_copy_warns_once() {
    let lines = "@ IN MX 10 alias\nalias IN CNAME ns\n";
    let built = copy(lines);
    assert_eq!(
        aliases(built.zone().warnings()),
        [(
            String::from("home-arpa"),
            String::from("home.arpa."),
            String::from("alias.home.arpa."),
        )]
    );
    let zones = set(vec![built.into_zone(), other("")]).unwrap();
    assert_eq!(zones.copy_warnings(&ZoneId::new("home-arpa").unwrap()), []);
}

/// The set keeps the first `Copy::MAX_WARNINGS` warnings of a copy and counts the rest. The
/// control: a zone that is no copy gives none. Break: the bound taken out.
#[test]
fn the_warnings_of_a_copy_in_a_set_keep_their_bound() {
    let lines: String = (0..Copy::MAX_WARNINGS + 2)
        .map(|at| format!("host{at} IN MX 10 mail.other.test.\n"))
        .collect();
    let zones = set(vec![copy(&lines).into_zone(), other("mail IN CNAME ns\n")]).unwrap();
    let warnings = zones.copy_warnings(&ZoneId::new("home-arpa").unwrap());
    assert_eq!(warnings.len(), Copy::MAX_WARNINGS + 1);
    assert_eq!(
        warnings.last(),
        Some(&ZoneWarning::More {
            id: ZoneId::new("home-arpa").unwrap(),
            count: 2,
        })
    );
    assert_eq!(zones.copy_warnings(&ZoneId::new("other-test").unwrap()), []);
}

/// The charge of a copy counts the records as its primary sent them beside the zone that it
/// serves: each TXT record of 1,000 octets counts once in each. The control: a copy of fewer such
/// records charges less. Break: the records left out of `Copy::footprint`.
#[test]
fn the_charge_of_a_copy_counts_its_received_records() {
    let text = "x".repeat(250);
    let lines = |count: usize| -> String {
        (0..count)
            .map(|at| format!("host{at} IN TXT \"{text}\" \"{text}\" \"{text}\" \"{text}\"\n"))
            .collect()
    };
    let many = copy(&lines(50));
    let received = many.footprint() - many.zone().footprint();
    assert!(
        received >= 50 * 1_000,
        "the received records charge {received}"
    );
    let few = copy(&lines(10));
    assert!(few.footprint() < many.footprint());
    assert!(
        few.footprint() - few.zone().footprint() < received,
        "{} and {received}",
        few.footprint() - few.zone().footprint()
    );
    assert_eq!(
        many.zone()
            .holds()
            .filter(|record| record.record_type() == RecordType::TXT)
            .count(),
        50
    );
}

/// A set takes the zone of a copy by its `Arc`, so the set and the copy hold the very same zone.
/// The control: the same zone passed by value is equal and another object. Break: the set given a
/// clone of the zone behind the `Arc`.
#[test]
fn a_set_takes_the_zone_of_a_copy_by_its_arc() {
    let copy = copy("");
    let zones = set(vec![copy.clone().into_zone(), other("")]).unwrap();
    let held = |zones: &Zones| {
        zones
            .iter()
            .find(|zone| zone.id == copy.zone().id)
            .map(|zone| zone as *const Zone)
            .unwrap()
    };
    let shared = zones.with_zone(Arc::clone(copy.shared_zone())).unwrap();
    assert!(std::ptr::eq(held(&shared), copy.zone()));
    let by_value = zones.with_zone(copy.zone().clone()).unwrap();
    assert!(!std::ptr::eq(held(&by_value), copy.zone()));
    let found = by_value.iter().find(|zone| zone.id == copy.zone().id);
    assert_eq!(found, Some(copy.zone()));
}

/// The zone of a copy takes the values that a served zone carries from its `zone.toml`, and keeps
/// its records and its digest, while a copy that shares the zone before keeps the values before.
/// The control: the values that the zone holds already leave the copy the same, its zone the same
/// `Arc`. Break: a value left out of `Copy::with_values_of`, or the zone cloned where its values
/// are the same.
#[test]
fn the_zone_of_a_copy_takes_the_values_of_a_served_zone() {
    let copy = copy("www IN A 192.0.2.9\n");
    let served = copy
        .clone()
        .into_zone()
        .with_enabled(false)
        .with_overrides(crate::Overrides::new(Some(600), None, None));
    let taken = copy.clone().with_values_of(&served);
    assert!(!taken.zone().enabled());
    assert_eq!(taken.zone().overrides().default_ttl(), Some(600));
    assert_eq!(taken.zone().digest(), copy.zone().digest());
    assert!(taken.received().eq(copy.received()));
    assert!(copy.zone().enabled());
    assert_eq!(copy.zone().overrides().default_ttl(), None);
    let same = taken.clone().with_values_of(&served);
    assert!(Arc::ptr_eq(same.shared_zone(), taken.shared_zone()));
    let again = copy.clone().with_values_of(copy.zone());
    assert!(Arc::ptr_eq(again.shared_zone(), copy.shared_zone()));
}

/// The charge of a copy counts its zone once: a copy whose zone holds other values of `zone.toml`,
/// here 256 networks of `query_from`, and the same records differs in its charge by exactly the
/// charge of its zone. The control: the networks raise the charge of a clone of the zone. Break:
/// the zone counted twice in `Copy::footprint`.
#[test]
fn the_charge_of_a_copy_counts_its_zone_once() {
    let copy = copy("www IN A 192.0.2.9\n");
    let networks: Vec<dns_proto::IpNet> = (0..=255u8)
        .map(|at| dns_proto::IpNet::new(std::net::Ipv4Addr::new(10, at, 0, 0).into(), 16).unwrap())
        .collect();
    let served = copy
        .clone()
        .into_zone()
        .with_overrides(crate::Overrides::new(None, None, Some(networks)));
    let wide = copy.clone().with_values_of(&served);
    let grown = wide.zone().footprint() - Zone::clone(copy.zone()).footprint();
    let networks = 256 * size_of::<dns_proto::IpNet>();
    assert!(grown >= networks, "the values charge {grown}");
    assert_eq!(
        wide.footprint() + copy.zone().footprint(),
        copy.footprint() + wide.zone().footprint()
    );
}

/// A set built with the `Arc` of a zone holds that very `Arc`, checked or not, so the copy of a
/// secondary and the set that serves it hold one zone. The control: a zone that the set takes by
/// value is a zone of its own. Break: the zone of [`Zones::with_shared_zones`] put in a new `Arc`.
#[test]
fn a_set_holds_the_arc_that_it_takes() {
    let zone = |id: &str, lines: &str| {
        let text =
            format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n{lines}");
        let apex = name(&format!("{id}.test"));
        Zone::read(
            ZoneId::new(id).unwrap(),
            apex,
            &format!("{text}ns IN A 192.0.2.7\n"),
        )
        .unwrap()
    };
    let set = Zones::new(vec![zone("one", ""), zone("two", "")], Served::Locally).unwrap();
    let shared = Arc::new(zone("one", "www IN A 192.0.2.8\n"));
    let held = |set: &Zones| {
        set.iter()
            .find(|zone| zone.id().as_str() == "one")
            .map(|zone| std::ptr::eq(zone, Arc::as_ptr(&shared)))
    };
    let checked = set.with_shared_zones(vec![Arc::clone(&shared)]).unwrap();
    assert_eq!(held(&checked), Some(true));
    let unchecked = Zones::unchecked(vec![zone("one", ""), zone("two", "")], Served::Locally)
        .unwrap()
        .with_shared_zones(vec![Arc::clone(&shared)])
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(held(&unchecked), Some(true));
    // This test and each of the two sets hold the zone, and nothing copied it.
    assert_eq!(Arc::strong_count(&shared), 3);
    let owned = set.with_zones(vec![Zone::clone(&shared)]).unwrap();
    assert_eq!(held(&owned), Some(false));
}

/// A copy takes the cell of its deadline in its zone, which reads it back, and a clone of the zone
/// shares the cell. A copy given the cell that its zone holds keeps that zone, the same `Arc`, so a
/// set that shares it keeps it too. Another cell, of the same moment, is another deadline and
/// another zone. Break: no return for the same cell clones the zone of a shared copy.
#[test]
fn a_copy_given_the_cell_that_it_holds_keeps_its_zone() {
    let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
    let cell = CopyDeadline::new(at);
    let copy = copy("").with_deadline(&cell);
    assert_eq!(copy.zone().copy_deadline(), Some(&cell));
    let shared = Arc::clone(copy.shared_zone());
    let again = copy.with_deadline(&cell);
    assert!(
        Arc::ptr_eq(again.shared_zone(), &shared),
        "the same cell cloned the zone"
    );
    let other = CopyDeadline::new(at);
    assert_ne!(other, cell, "two cells are two deadlines");
    let moved = again.with_deadline(&other);
    assert!(!Arc::ptr_eq(moved.shared_zone(), &shared));
    assert_eq!(moved.zone().copy_deadline(), Some(&other));
    assert_eq!(
        shared.copy_deadline(),
        Some(&cell),
        "the zone before keeps its cell"
    );
    let cloned = Zone::clone(&shared);
    cell.set(at + std::time::Duration::from_secs(60));
    assert_eq!(
        cloned.copy_deadline().map(CopyDeadline::at),
        Some(at + std::time::Duration::from_secs(60))
    );
}
