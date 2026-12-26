//! A change of the kind of a zone with a secondary through the applier: each pair at its id, the
//! trace of a journal under either id, a secondary over a frozen journal, the same kind, a
//! secondary with no copy, a member of a catalog zone of this server, which keeps its catalog and
//! its label between a primary and a secondary and takes no convert into a stub, and `zonemd`,
//! which a secondary takes from `[zones]` and which no other kind holds. The promotion of a copy
//! is with the tests of the witness, whose helpers load copies.

use super::convert::{Was, convert_of, files_of, learned, made, rule_of, written};
use super::secondaries::SECONDARY;
use super::stub_patch::{Trace, create, empty, leave, running, submitted};
use super::*;
use crate::command::convert::{ConvertLists, Target, convert_lists};
use settings::error::Rule;

/// The target of a secondary that copies from 192.0.2.53.
fn secondary_target() -> Target {
    Target::Secondary {
        primaries: vec![String::from("192.0.2.53")],
    }
}

/// What `live` serves at `id`: a secondary with no copy, a primary, a stub, or nothing.
fn kind_served(live: &Live, id: &str) -> Option<&'static str> {
    let snapshot = live.load();
    if let Some(zone) = snapshot.zones.iter().find(|zone| zone.id().as_str() == id) {
        let secondary = snapshot.secondaries.iter().any(|held| held.as_str() == id);
        return Some(match secondary {
            true if zone.stopped() == Some(zone::Zone::UNLOADED) => "unloaded secondary",
            true => "secondary",
            false => "primary",
        });
    }
    snapshot
        .stubs
        .iter()
        .any(|stub| stub.id().as_str() == id)
        .then_some("stub")
}

/// A manager that serves `example-test` as `kind`, a secondary with no copy where `kind` is
/// `None`.
fn made_as(kind: Option<Was>) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    match kind {
        Some(kind) => made(kind),
        None => super::secondaries::secondary(),
    }
}

/// The convert of the secondary `example-test` into a primary, at the new id `to` where one is
/// named: no records, which the applier makes from the copy.
pub(super) fn promotion_of(manager: &ConfigManager, to: Option<&str>) -> Payload {
    match convert_of(manager, super::convert::primary(), to) {
        Payload::ConvertZone(convert) => {
            Payload::ConvertZone(crate::command::convert::ConvertZone {
                records: None,
                ..convert
            })
        }
        other => other,
    }
}

/// The `zone.toml` of `example-test` in the running revision, read.
fn meta_of(manager: &ConfigManager) -> toml::Table {
    files_of(manager, "example-test")["zone.toml"]
        .parse()
        .unwrap()
}

/// A case of a convert: what the zone is before it (a secondary where `None`), the target, and the
/// keys that the convert drops and carries.
type Case = (
    Option<Was>,
    Target,
    &'static [&'static str],
    &'static [&'static str],
);

/// Each pair with a secondary converts at its id where no journal left a trace: the new
/// `zone.toml` holds `kind`, the primaries of the request and the keys of the tables, and no other
/// key; `records.zone` is gone from a secondary and made for a static stub; the new kind serves;
/// the dry run gives the lists that the row keeps; a secondary made a static stub serves the stub
/// after a restart. Break: `kind` not written, so the zone stays
/// what it was and keeps its `records.zone`. Today's `written()` is no break here, because the
/// deletion of the files removes `records.zone` whatever it holds: the unit test
/// `a_promotion_names_its_records_among_the_files_that_it_writes` of the convert holds that
/// break.
#[test]
fn each_pair_with_a_secondary_converts_at_its_id() {
    let cases: [Case; 5] = [
        (
            Some(Was::Primary),
            secondary_target(),
            &["default_ttl"],
            &["transfer"],
        ),
        (Some(Was::Static), secondary_target(), &["dnssec"], &[]),
        (
            Some(Was::Learned),
            secondary_target(),
            &["dnssec"],
            &["primaries"],
        ),
        (None, Target::StaticStub, &["primaries"], &[]),
        (None, learned(), &[], &["primaries"]),
    ];
    for (kind, target, dropped, carried) in cases {
        let (dir, manager, live) = made_as(kind);
        let payload = convert_of(&manager, target.clone(), None);
        let lists = ConvertLists {
            carried: carried.iter().map(ToString::to_string).collect(),
            dropped: dropped.iter().map(ToString::to_string).collect(),
        };
        let checked = manager.check(
            &crate::command::tests::command("convert", payload.clone()),
            false,
            UnixSeconds::new(200),
        );
        let Ok(crate::CheckedChange::Passed { convert, .. }) = checked.outcome else {
            panic!("{kind:?} to {target:?}: {:?}", checked.outcome);
        };
        assert_eq!(convert, Some(lists.clone()), "{kind:?} to {target:?}");
        submitted(&manager, "convert", payload, 210).unwrap();
        let row = manager.control.get(&id("convert")).unwrap().unwrap();
        assert_eq!(convert_lists(&row), Some(lists), "{kind:?} to {target:?}");
        let files = files_of(&manager, "example-test");
        let meta = meta_of(&manager);
        let mut keys: Vec<&str> = meta.keys().map(String::as_str).collect();
        keys.sort_unstable();
        match &target {
            Target::Secondary { primaries } => {
                assert_eq!(meta["kind"].as_str(), Some("secondary"), "{kind:?}");
                let written: Vec<&str> = meta["primaries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .collect();
                assert_eq!(written, *primaries, "{kind:?}");
                assert!(!files.contains_key("records.zone"), "{kind:?}: {files:?}");
                assert_eq!(
                    kind_served(&live, "example-test"),
                    Some("unloaded secondary")
                );
                let mut want = vec!["kind", "name", "primaries"];
                want.extend(carried.iter().filter(|key| **key != "primaries"));
                want.sort_unstable();
                assert_eq!(keys, want, "{kind:?}");
            }
            Target::StaticStub => {
                assert_eq!(meta["kind"].as_str(), Some("stub"));
                assert_eq!(files["records.zone"], super::stub_patch::SERVERS);
                assert_eq!(kind_served(&live, "example-test"), Some("stub"));
                assert_eq!(keys, ["kind", "name"]);
            }
            Target::LearnedStub { .. } => {
                assert_eq!(meta["kind"].as_str(), Some("stub"));
                assert!(!files.contains_key("records.zone"), "{files:?}");
                assert_eq!(
                    meta["primaries"],
                    toml::Value::Array(vec!["192.0.2.53".into()])
                );
                assert_eq!(kind_served(&live, "example-test"), Some("stub"));
                assert_eq!(keys, ["kind", "name", "primaries"]);
            }
            Target::Primary { .. } => unreachable!("the promotion is a test of the witness"),
        }
        // A secondary made a static stub serves the stub after a restart too.
        if matches!(target, Target::StaticStub) {
            drop(manager);
            let (_manager, live, _) = super::restarted(&dir);
            assert_eq!(kind_served(&live, "example-test"), Some("stub"));
        }
    }
}

/// Each pair with a secondary meets the trace of a journal under the id: with no new id the
/// convert is `zone-journal` with the setting `id` and writes nothing; with a new id it passes,
/// the new zone serves at the new id, and the trace stays under the old id. The row of the apex
/// after a move under a trace is a test of the witness. Break: the look for the trace skipped where
/// the zone leaves a secondary or becomes one.
#[test]
fn each_pair_with_a_secondary_meets_the_trace_of_a_journal() {
    let pairs = [
        (Some(Was::Primary), secondary_target()),
        (Some(Was::Static), secondary_target()),
        (Some(Was::Learned), secondary_target()),
        (None, Target::StaticStub),
        (None, learned()),
    ];
    for trace in [Trace::Ledger, Trace::File, Trace::Statement] {
        for (kind, target) in pairs.clone() {
            let (dir, manager, live) = made_as(kind);
            leave(trace, &dir, &manager);
            let before = written(&dir, &manager);
            let refused = submitted(
                &manager,
                "convert",
                convert_of(&manager, target.clone(), None),
                200,
            );
            assert_eq!(
                rule_of(&refused),
                (Some(Rule::ZoneJournal), Some("id".into())),
                "{trace:?} {kind:?} to {target:?}"
            );
            assert_eq!(written(&dir, &manager), before, "{trace:?} {kind:?}");
            submitted(
                &manager,
                "moved",
                convert_of(&manager, target.clone(), Some("example-two")),
                210,
            )
            .unwrap_or_else(|error| panic!("{trace:?} {kind:?} to {target:?}: {error}"));
            assert!(kind_served(&live, "example-two").is_some(), "{trace:?}");
            assert_eq!(kind_served(&live, "example-test"), None, "{trace:?}");
            assert!(
                manager.journal_trace(&example_test()).is_some(),
                "{trace:?} {kind:?}: the trace stays under the old id"
            );
        }
    }
}

/// The secondary `example-test` over a journal that ends in a freeze: the journal of a frozen
/// primary of another manager, put in the place of its journal, as a restore that keeps an old
/// state root leaves it, with the freeze held as the replay of a start notes it.
fn frozen_secondary() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = super::secondaries::secondary();
    let (_donor_dir, donor, _donor_live) = empty();
    generation(
        &donor,
        "primary",
        Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    donor
        .zones()
        .freeze(
            &example_test(),
            id("freeze"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(110),
        )
        .unwrap();
    let journal = manager.journal_path(&example_test());
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::copy(donor.journal_path(&example_test()), &journal).unwrap();
    // The process holds the freeze, as the replay of a start notes the freezes that it reads.
    let bytes = std::fs::read(&journal).unwrap();
    let freeze = crate::command::journal::updates::freeze_in(&example_test(), &bytes)
        .unwrap()
        .expect("the journal of the donor ends in a freeze");
    manager
        .frozen
        .lock()
        .unwrap()
        .insert(example_test(), freeze);
    manager
        .frozen_read
        .store(true, std::sync::atomic::Ordering::Release);
    let held = manager.files_held(&example_test());
    assert!(
        matches!(held, crate::command::zone_files::freeze::Held::Frozen(_)),
        "{held:?} {} {}",
        donor.journal_path(&example_test()).display(),
        journal.display()
    );
    (dir, manager, live)
}

/// A secondary over a journal that ends in a freeze converts with a new id and names no thaw:
/// with no new id the convert is `zone-journal`, with a new id it passes, and the journal stays
/// under the old id. Break: the arm of a secondary taken out of the rule of the zone that a
/// convert leaves, so the check of a freeze answers that the zone is frozen and names a thaw.
#[test]
fn a_secondary_over_a_frozen_trace_converts_with_a_new_id_and_names_no_thaw() {
    let (dir, manager, live) = frozen_secondary();
    let before = written(&dir, &manager);
    let refused = submitted(
        &manager,
        "at-id",
        convert_of(&manager, learned(), None),
        200,
    );
    let words = format!("{refused:?}");
    assert_eq!(
        rule_of(&refused),
        (Some(Rule::ZoneJournal), Some("id".into()))
    );
    assert!(!words.contains("thaw"), "{words}");
    assert_eq!(written(&dir, &manager), before);
    let moved = submitted(
        &manager,
        "moved",
        convert_of(&manager, learned(), Some("example-two")),
        210,
    );
    assert!(moved.is_ok(), "{moved:?}");
    assert_eq!(kind_served(&live, "example-two"), Some("stub"));
    assert!(manager.journal_path(&example_test()).exists());
}

/// A batch that writes a primary over a secondary that sits over a journal that ends in a freeze
/// meets the freeze as today: the arm of a secondary is the convert's alone. The test holds the
/// refusal of today first. Break: the rule of the zone that a convert leaves gives every payload
/// over a secondary a pass, so the batch passes the check of a freeze.
#[test]
fn a_batch_that_makes_a_secondary_a_primary_meets_the_rules_of_today() {
    let (dir, manager, _live) = frozen_secondary();
    let before = written(&dir, &manager);
    let batch = Payload::Batch(vec![
        super::stub_patch::replace("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    match submitted(&manager, "by-hand", batch, 200) {
        Err(CommandError::Frozen(error)) => {
            let words = error.to_string();
            assert!(words.contains("is frozen"), "{words}");
            assert!(words.contains("tadoru zone thaw example-test"), "{words}");
        }
        other => panic!("not the refusal of a freeze: {other:?}"),
    }
    assert_eq!(written(&dir, &manager), before);
}

/// A secondary converted to a secondary, with other primaries or a new id, is `same-kind` with the
/// setting `kind`, and writes nothing. Break: the arm of a secondary taken out of the check of the
/// same kind, which writes the new primaries.
#[test]
fn a_secondary_to_a_secondary_is_same_kind() {
    let (dir, manager, _live) = super::secondaries::secondary();
    let before = written(&dir, &manager);
    let other = Target::Secondary {
        primaries: vec![String::from("192.0.2.54")],
    };
    for (name, to) in [("same", None), ("same-moved", Some("example-two"))] {
        let refused = submitted(&manager, name, convert_of(&manager, other.clone(), to), 200);
        assert_eq!(
            rule_of(&refused),
            (Some(Rule::SameKind), Some("kind".into())),
            "{to:?}"
        );
        let words = refused.unwrap_err().to_string();
        assert!(words.contains("PATCH /api/zones/example-test"), "{words}");
        assert_eq!(written(&dir, &manager), before, "{to:?}");
    }
}

/// A secondary that holds no copy is not made a primary: the save and the dry run are the rule
/// `zone-unloaded` with no setting, and nothing is written. The control: the same zone converts to
/// a learned stub, which needs no copy. Break: the look at the copy taken out, so the revision
/// meets another refusal for a primary with no records.
#[test]
fn a_secondary_with_no_copy_is_not_promoted() {
    let (dir, manager, live) = super::secondaries::secondary();
    let before = written(&dir, &manager);
    let payload = promotion_of(&manager, None);
    let checked = manager.check(
        &crate::command::tests::command("check", payload.clone()),
        false,
        UnixSeconds::new(200),
    );
    let checked = checked.outcome.map(|_| Revision::new(0));
    assert_eq!(rule_of(&checked), (Some(Rule::ZoneUnloaded), None));
    let refused = submitted(&manager, "promote", payload, 200);
    assert_eq!(rule_of(&refused), (Some(Rule::ZoneUnloaded), None));
    let words = refused.unwrap_err().to_string();
    assert!(words.contains("holds no copy yet"), "{words}");
    assert_eq!(written(&dir, &manager), before);
    submitted(
        &manager,
        "learned",
        convert_of(&manager, learned(), None),
        210,
    )
    .unwrap();
    assert_eq!(kind_served(&live, "example-test"), Some("stub"));
}

/// The catalog zones `cat-test` and `old-cat`, and `example-test` with the `zone.toml` `meta`: a
/// primary with its records where `primary`, else a secondary with no copy.
fn member_made(meta: &str, primary: bool) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = empty();
    let catalog = |id: &str, name: &str| Payload::CreateFile {
        path: format!("zones/{id}/zone.toml").into(),
        content: format!("name = \"{name}\"\nkind = \"catalog\"\n"),
    };
    let mut files = vec![
        catalog("cat-test", "cat.test"),
        catalog("old-cat", "oldcat.test"),
        create("zone.toml", meta),
    ];
    if primary {
        files.push(create("records.zone", ZONE_RECORDS));
    }
    generation(&manager, "made", Payload::Batch(files), 100);
    (dir, manager, live)
}

/// The members of each catalog zone that `live` serves, by the id of the catalog: each label, name,
/// `coo` and groups.
fn listings(live: &Live) -> std::collections::BTreeMap<String, Vec<zone::catalog::Member>> {
    live.load()
        .catalog_members
        .iter()
        .map(|(id, catalog)| (id.as_str().to_owned(), catalog.members().to_vec()))
        .collect()
}

/// The apex of `example-test`.
fn example_apex() -> dns_proto::Name<'static> {
    dns_proto::Name::from_text("example.test").unwrap()
}

/// The sets of the keys of a member of a catalog zone that the tests of a convert hold, each with
/// its keys in the order of the file: `catalog` alone, with each other key, and all four.
const MEMBER_SETS: [(&str, &[&str]); 5] = [
    ("catalog = \"cat-test\"\n", &["catalog"]),
    (
        "catalog = \"cat-test\"\ncatalog_groups = [\"red\"]\n",
        &["catalog", "catalog_groups"],
    ),
    (
        "catalog = \"cat-test\"\ncatalog_leaving = \"old-cat\"\n",
        &["catalog", "catalog_leaving"],
    ),
    (
        "catalog = \"cat-test\"\ncatalog_epoch = 2\n",
        &["catalog", "catalog_epoch"],
    ),
    (
        "catalog = \"cat-test\"\ncatalog_groups = [\"red\"]\ncatalog_leaving = \"old-cat\"\n\
         catalog_epoch = 2\n",
        &[
            "catalog",
            "catalog_groups",
            "catalog_leaving",
            "catalog_epoch",
        ],
    ),
];

/// A primary that a catalog zone of this server lists, by each set of the keys of a member, is
/// made a secondary, at its id and at a new id: the dry run and the save pass with the keys in
/// `carried` in the order of the file, also in the row of the command; the new `zone.toml` holds
/// each line of the keys as it was; the zone serves as a secondary with no copy; and each catalog
/// lists the member as before, with the same label, groups and `coo`, also after a restart.
/// Breaks, each with the assert where it fails. The old refusal of the keys of a member with a
/// secondary back: the dry run is `zone-kind`. The keys taken out of `goes_over`, or `catalog`
/// alone kept: the dry run fails on `carried`. The reader of a secondary that lists the member at
/// a wrong epoch, which keeps `carried` right: the listing after the save fails on its label.
#[test]
fn a_member_of_a_produced_catalog_is_made_a_secondary_and_keeps_its_label() {
    for (keys, named) in MEMBER_SETS {
        for to in [None, Some("example-moved")] {
            let (dir, manager, live) =
                member_made(&format!("name = \"example.test\"\n{keys}"), true);
            let before = listings(&live);
            assert!(
                before["cat-test"]
                    .iter()
                    .any(|member| *member.zone() == example_apex()),
                "{before:?}"
            );
            let payload = convert_of(&manager, secondary_target(), to);
            let lists = ConvertLists {
                carried: named.iter().map(ToString::to_string).collect(),
                dropped: Vec::new(),
            };
            let checked = manager.check(
                &crate::command::tests::command("convert", payload.clone()),
                false,
                UnixSeconds::new(200),
            );
            let Ok(crate::CheckedChange::Passed { convert, .. }) = checked.outcome else {
                panic!("{keys} {to:?}: {:?}", checked.outcome);
            };
            assert_eq!(convert, Some(lists.clone()), "{keys} {to:?}");
            assert_eq!(listings(&live), before, "the dry run changes nothing");
            submitted(&manager, "convert", payload, 210).unwrap();
            let row = manager.control.get(&id("convert")).unwrap().unwrap();
            assert_eq!(convert_lists(&row), Some(lists), "{keys} {to:?}");
            let at = to.unwrap_or("example-test");
            let meta = &files_of(&manager, at)["zone.toml"];
            for line in keys.lines() {
                assert!(meta.lines().any(|kept| kept == line), "{line}\n{meta}");
            }
            assert_eq!(kind_served(&live, at), Some("unloaded secondary"));
            assert_eq!(listings(&live), before, "{keys} {to:?}");
            drop(manager);
            let (_manager, live, _) = super::restarted(&dir);
            assert_eq!(kind_served(&live, at), Some("unloaded secondary"));
            assert_eq!(listings(&live), before, "{keys} {to:?}: after a restart");
        }
    }
}

/// A secondary that a catalog zone of this server lists takes no convert into a stub, static or
/// learned: the dry run and the save are the rule `zone-kind` with the setting `kind`, naming the
/// key, nothing is written, and both catalogs still list the member. Break: the applier judges the
/// target as no stub, so the stub drops the keys and the member leaves its catalogs.
#[test]
fn a_member_of_a_produced_catalog_is_not_made_a_stub() {
    let (keys, _) = MEMBER_SETS[4];
    for target in [Target::StaticStub, learned()] {
        let (dir, manager, live) =
            member_made(&format!("{}{keys}", super::secondaries::SECONDARY), false);
        let before = listings(&live);
        assert_eq!(before.len(), 2, "{before:?}");
        let files = written(&dir, &manager);
        let payload = convert_of(&manager, target.clone(), None);
        let checked = manager.check(
            &crate::command::tests::command("check", payload.clone()),
            false,
            UnixSeconds::new(200),
        );
        let checked = checked.outcome.map(|_| Revision::new(0));
        assert_eq!(
            rule_of(&checked),
            (Some(Rule::ZoneKind), Some("kind".into())),
            "{target:?}"
        );
        let refused = submitted(&manager, "convert", payload, 200);
        assert_eq!(
            rule_of(&refused),
            (Some(Rule::ZoneKind), Some("kind".into())),
            "{target:?}"
        );
        let words = refused.unwrap_err().to_string();
        assert!(words.contains("holds catalog, "), "{words}");
        assert!(words.contains("a stub holds no such key"), "{words}");
        assert_eq!(written(&dir, &manager), files, "{target:?}");
        assert_eq!(listings(&live), before, "{target:?}");
    }
}

/// A primary made a secondary writes no `zonemd`: the secondary takes the value of `[zones]`, here
/// `require`. Break: the step writes the value of `[zones]` into the new `zone.toml`.
#[test]
fn a_primary_made_a_secondary_writes_no_zonemd_and_takes_zones() {
    let (_dir, manager, _live) = made(Was::Primary);
    generation(
        &manager,
        "zones",
        Payload::ReplaceFile {
            path: settings::server::FILE.into(),
            content: String::from("[zones]\nzonemd = \"require\"\n"),
        },
        150,
    );
    submitted(
        &manager,
        "convert",
        convert_of(&manager, secondary_target(), None),
        200,
    )
    .unwrap();
    let meta = meta_of(&manager);
    assert!(!meta.contains_key("zonemd"), "{meta:?}");
    let snapshot = manager
        .snapshot_of(Revision::new(running(&manager)))
        .unwrap();
    let held = settings::zones::secondaries_in_set(
        &manager.roots.config.path,
        &manager.files_of(Revision::new(running(&manager))).unwrap(),
        snapshot.server.zone_defaults(),
    )
    .unwrap();
    let secondary = held
        .iter()
        .find(|secondary| secondary.id() == &example_test())
        .expect("the secondary");
    assert_eq!(secondary.written_zonemd(), None);
    assert_eq!(secondary.zonemd(), settings::zones::ZonemdPolicy::Require);
}

/// A secondary that writes `zonemd` converts to each stub without it, and `dropped` names it.
/// Break: `zonemd` taken over, which the revision refuses on a stub.
#[test]
fn a_secondary_with_zonemd_converts_to_each_stub_without_it() {
    for target in [Target::StaticStub, learned()] {
        let (_dir, manager, live) = super::secondaries::taking();
        let meta = format!("{SECONDARY}zonemd = \"require\"\n");
        generation(&manager, "made", create("zone.toml", &meta), 100);
        let payload = convert_of(&manager, target.clone(), None);
        let checked = manager.check(
            &crate::command::tests::command("check", payload.clone()),
            false,
            UnixSeconds::new(200),
        );
        let Ok(crate::CheckedChange::Passed {
            convert: Some(lists),
            ..
        }) = checked.outcome
        else {
            panic!("{target:?}: {:?}", checked.outcome);
        };
        assert!(lists.dropped.contains(&String::from("zonemd")), "{lists:?}");
        submitted(&manager, "convert", payload, 210).unwrap();
        assert!(!meta_of(&manager).contains_key("zonemd"), "{target:?}");
        assert_eq!(kind_served(&live, "example-test"), Some("stub"));
    }
}
