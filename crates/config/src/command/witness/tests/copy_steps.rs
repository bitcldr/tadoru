//! The steps of the load of a copy: a crash after each with a start after it, a failure at each of
//! the writes, a rename that fails, a lock past the deadline of the try, a revision during the
//! load and one before its lock, an incremental load and its differences, the book of the copies
//! and the revisions that drop them, and the alias rule of a target between a copy and the zones
//! of the set.

use std::time::Instant;

use dns_proto::RecordType;

use super::copies::*;
use super::*;
use crate::command::copies::hooks::{self, Step};
use crate::command::copies::{CopyGone, CopyLoaded, CopyTransfer, Ended, LoadRefused};

/// A crash after the rename of the copy, after its check, and after its row each leaves the copy
/// before it serving until the crash, and the files that the step wrote. The deadline of the copy
/// on the disk is the one of its load. The start after it serves the new copy: ahead of its row
/// for a crash before the row, which the start writes before it serves, and at its row for the
/// crash after it. The next try of the same copy is then a check that worked. The control: the row
/// on the disk stays at the copy before for a crash before the row, and is at the new copy for the
/// crash after it. Break: the row written before the rename, or a start that serves a copy ahead of
/// its row with no row.
#[test]
fn a_crash_after_each_step_leaves_a_copy_that_the_next_try_loads() {
    for step in [Step::Source, Step::Check, Step::Row] {
        let (dir, manager, live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        hooks::crash_next_load_after(step);
        let ended = manager.load_copy_ended(
            load_from(
                &manager,
                copy_of(6, ""),
                primary(),
                CopyTransfer::Whole,
                NOW + 300,
            ),
            NOW + 300,
        );
        assert!(matches!(ended, Err(Ended::Crashed)), "{step:?}");
        let (zone, on_disk, check, _) = standing(&manager, &live);
        assert_eq!((zone, on_disk), (Some((5, None)), Some(6)), "{step:?}");
        let checked_six = check.is_some_and(|check| check.contains("serial = 6\n"));
        assert_eq!(checked_six, step != Step::Source, "{step:?}");
        let state_root = manager.roots.state.path.clone();
        drop(manager);
        let row = row_of_disk(&dir).unwrap();
        let expected = match step {
            Step::Row => 6,
            Step::Source | Step::Check => 5,
        };
        assert_eq!(row.serial.value(), expected, "{step:?}");
        let stored = zone_store::secondary_copies::read(
            &state_root,
            &copy_id(),
            &copy_apex(),
            zone::copy::Signer::Refused,
        )
        .unwrap()
        .unwrap();
        assert_eq!(stored.header().serial().value(), 6, "{step:?}");
        assert_eq!(
            stored.deadline(),
            at(NOW + 300 + i64::from(WEEK)),
            "{step:?}"
        );

        let (manager, live) = start(&dir, NOW + 400);
        assert_eq!(standing(&manager, &live).0, Some((6, None)), "{step:?}");
        let row = held_row(&manager).unwrap();
        assert_eq!((row.first.value(), row.serial.value()), (5, 6), "{step:?}");
        let loaded = load(&manager, copy_of(6, ""), NOW + 500).unwrap();
        assert!(matches!(loaded, CopyLoaded::Current { .. }), "{step:?}");
        assert_eq!(held_row(&manager).as_ref(), Some(&row), "{step:?}");
    }
}

/// A failure at the rename, at the check and at the row each ends the load there: the zone serves
/// the copy before it, the book holds that copy, and the row stays at it. The files hold what the
/// steps before wrote. A later try of the same copy loads. The control: the same load with no
/// failure moves the zone, the book and the row. Break: a failure of a step that goes on to the
/// publish. The failure of the row goes through the seam of the store, which a build with debug
/// assertions alone holds.
#[test]
fn a_failure_at_each_write_keeps_the_copy_before() {
    let mut steps = vec![Step::Source, Step::Check];
    if cfg!(debug_assertions) {
        steps.push(Step::Row);
    }
    for step in steps {
        let (_dir, manager, live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        match step {
            Step::Source | Step::Check => hooks::fail_next_load_at(step),
            Step::Row => fail_next_row(&manager),
        }
        let failed = load(&manager, copy_of(6, ""), NOW + 300);
        let matched = match step {
            Step::Source => matches!(failed, Err(LoadRefused::Source(_))),
            Step::Check => matches!(failed, Err(LoadRefused::Check(_))),
            Step::Row => matches!(failed, Err(LoadRefused::Row(_))),
        };
        assert!(matched, "{step:?}: {failed:?}");
        let (zone, on_disk, check, row) = standing(&manager, &live);
        assert_eq!(zone, Some((5, None)), "{step:?}");
        assert_eq!(row.map(|row| row.serial.value()), Some(5), "{step:?}");
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        assert_eq!(held.copy().zone().soa().serial.value(), 5, "{step:?}");
        let (disk, checked) = match step {
            Step::Source => (5, Some(5)),
            Step::Check => (6, None),
            Step::Row => (6, Some(6)),
        };
        assert_eq!(on_disk, Some(disk), "{step:?}");
        let check_serial = check.map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("serial = "))
                .unwrap()
                .parse::<u32>()
                .unwrap()
        });
        assert_eq!(check_serial, checked, "{step:?}");
        assert_eq!(temporaries(&manager), Vec::<String>::new(), "{step:?}");

        load(&manager, copy_of(6, ""), NOW + 400).unwrap();
        let (zone, on_disk, _, row) = standing(&manager, &live);
        assert_eq!((zone, on_disk), (Some((6, None)), Some(6)), "{step:?}");
        assert_eq!(row.map(|row| row.serial.value()), Some(6), "{step:?}");
    }
}

/// A load that takes the lock at or after the deadline of its try is late, and writes nothing:
/// the temporary file goes, and the zone, the files and the row stay. The control: the same load
/// before its deadline loads. Break: the check of the deadline taken out of step 1.
#[test]
fn a_load_that_takes_the_lock_past_its_deadline_is_late() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let before = standing(&manager, &live);
    let mut late = load_from(
        &manager,
        copy_of(6, ""),
        primary(),
        CopyTransfer::Whole,
        NOW + 300,
    );
    late.deadline = Instant::now();
    let refused = manager.zones().load_copy(late, UnixSeconds::new(NOW + 300));
    assert!(matches!(refused, Err(LoadRefused::Late)), "{refused:?}");
    assert_eq!(standing(&manager, &live), before);
    assert_eq!(temporaries(&manager), Vec::<String>::new());
    load(&manager, copy_of(6, ""), NOW + 400).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((6, None)));
}

/// A revision that changes the primaries of the zone drops a copy of a primary that left, and one
/// that removes the zone drops every copy and the copy that the book held. Neither writes a file
/// or a row. The control: a copy of a primary that the revision names loads. Break: the check of
/// the primaries, or of the zone, taken out of step 1.
#[test]
fn a_revision_during_a_load_drops_a_copy_that_it_no_longer_asks_for() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let meta = std::path::PathBuf::from("zones/copy-test/zone.toml");
    generation(
        &manager,
        "primaries",
        Payload::ReplaceFile {
            path: meta.clone(),
            content: String::from(
                "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.54\"]\n",
            ),
        },
        NOW + 250,
    );
    let (_, disk, check, row) = standing(&manager, &live);
    let left = load(&manager, copy_of(6, ""), NOW + 300);
    assert!(
        matches!(&left, Err(LoadRefused::Gone(CopyGone::Primary { from, .. })) if *from == primary()),
        "{left:?}"
    );
    assert_eq!(copy_on_disk(&manager), disk);
    assert_eq!((check_on_disk(&manager), held_row(&manager)), (check, row));
    assert_eq!(temporaries(&manager), Vec::<String>::new());
    let named = "192.0.2.54:53".parse().unwrap();
    let load_named = load_from(
        &manager,
        copy_of(6, ""),
        named,
        CopyTransfer::Whole,
        NOW + 350,
    );
    manager
        .zones()
        .load_copy(load_named, UnixSeconds::new(NOW + 350))
        .unwrap();
    assert_eq!(standing(&manager, &live).0, Some((6, None)));

    generation(
        &manager,
        "gone",
        Payload::DeleteFile { path: meta },
        NOW + 400,
    );
    let row = held_row(&manager);
    let gone = manager.zones().load_copy(
        load_from(
            &manager,
            copy_of(7, ""),
            named,
            CopyTransfer::Whole,
            NOW + 500,
        ),
        UnixSeconds::new(NOW + 500),
    );
    assert!(
        matches!(&gone, Err(LoadRefused::Gone(CopyGone::Zone(id))) if *id == copy_id()),
        "{gone:?}"
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert_eq!(copy_on_disk(&manager), Some(6));
    assert_eq!(held_row(&manager), row);
    assert_eq!(temporaries(&manager), Vec::<String>::new());
}

/// The owners that this thread built for a publish since its start.
fn owners_built() -> usize {
    crate::command::witness::hooks::OWNERS_BUILT.with(std::cell::Cell::get)
}

/// An incremental load publishes the differences of its transfer, so a secondary of this server
/// can take them by IXFR. The transfer deletes a record at one owner and adds one at another, and
/// the publish walks those owners, as a journal publish walks the owners of its change: the list
/// of the zone runs from the serial before to the serial of the copy, with the deletion and the
/// addition. The control: the first, whole load of a zone that served nothing walks no owner and
/// starts the list empty. Break: the publish of a copy taken as a generation, which walks every
/// owner and builds none; or as a fresh one, which starts its list empty.
#[test]
fn an_incremental_load_gives_the_differences_of_its_transfer_out() {
    let (_dir, manager, live) = secondary();
    // Hosts enough that a difference of two records fits the octets of a whole answer, which a
    // list holds it to.
    let hosts = |skip: usize| -> String {
        (0..20)
            .filter(|at| *at != skip)
            .map(|at| format!("h{at}.copy.test. 300 IN A 192.0.2.{}\n", 100 + at))
            .collect()
    };
    let built = owners_built();
    load(&manager, copy_of(5, &hosts(99)), NOW + 200).unwrap();
    assert_eq!(owners_built(), built);
    let list = || {
        let snapshot = live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &copy_id())
            .unwrap();
        snapshot.zones.differences(zone).map(|list| {
            let run = list.since(Serial::new(5)).map(<[_]>::to_vec);
            (list.len(), list.started(), run)
        })
    };
    assert_eq!(list(), Some((0, zone::Emptied::ServedNothing, None)));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let soa = |copy: &zone::copy::Copy| {
        copy.received()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap()
            .clone()
    };
    let record_at = |copy: &zone::copy::Copy, owner: &str| {
        copy.received()
            .find(|record| record.name.to_string() == owner)
            .unwrap()
            .clone()
    };
    let deleted = record_at(held.copy(), "h3.copy.test.");
    let after = copy_of(
        6,
        &format!("{}new.copy.test. 300 IN A 192.0.2.10\n", hosts(3)),
    );
    let added = record_at(&after, "new.copy.test.");
    let difference = dns_proto::transfer::Difference::new(
        soa(held.copy()),
        soa(&after),
        vec![deleted.clone()],
        vec![added.clone()],
    )
    .unwrap();
    let next = held.copy().apply([&difference]).unwrap();
    assert_eq!(next.zone().digest(), after.zone().digest());
    let transfer = CopyTransfer::incremental([&difference]);
    let load = load_from(&manager, next, primary(), transfer, NOW + 300);
    manager
        .zones()
        .load_copy(load, UnixSeconds::new(NOW + 300))
        .unwrap();
    assert_eq!(owners_built(), built + 1);
    let (len, _, run) = list().unwrap();
    assert_eq!(len, 1);
    let run = run.unwrap();
    assert_eq!(run.len(), 1);
    assert_eq!(
        (run[0].older_serial().value(), run[0].newer_serial().value()),
        (5, 6)
    );
    assert_eq!(run[0].deleted(), [deleted]);
    assert_eq!(run[0].added(), [added]);
}

/// A rename that fails at step 4, here over a directory that stands where `secondary.zone`
/// belongs, ends the load there: the zone and the book keep the copy before it, the row stays,
/// the check of that copy is gone, as the install deletes it before its rename, and no temporary
/// file stays. The control: the copy before loaded through the same steps. Break: a failure of the
/// rename that goes on to the publish.
#[test]
fn a_rename_that_fails_keeps_the_copy_before() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert!(check_on_disk(&manager).is_some());
    let path = zone_store::secondary_copies::path(&manager.roots.state.path, &copy_id());
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("kept"), "a directory that is not empty").unwrap();
    let failed = load(&manager, copy_of(6, ""), NOW + 300);
    assert!(matches!(failed, Err(LoadRefused::Source(_))), "{failed:?}");
    let (zone, _, check, row) = standing(&manager, &live);
    assert_eq!(zone, Some((5, None)));
    assert_eq!(check, None);
    assert_eq!(row.map(|row| row.serial.value()), Some(5));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.copy().zone().soa().serial.value(), 5);
    assert_eq!(temporaries(&manager), Vec::<String>::new());
    assert!(path.join("kept").is_file());
}

/// A copy that the zone in force serves already, whose install fails, still writes the check of
/// its try, as the file that stands holds the same serial and digest: the install deletes the
/// check before its rename. The load fails, the zone and the book keep the copy, and no temporary
/// file stays. Both a failure that the test asks for before the install, and a rename over a
/// directory that stands at `secondary.zone`, after the deletion of the check. The last check of
/// the stamp stays. The control: the check before the load. Break: the check written only where
/// the install worked, or the last check moved before the writes.
#[test]
fn a_current_copy_whose_install_fails_keeps_a_check() {
    for real in [false, true] {
        let (_dir, manager, live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        let before = check_on_disk(&manager);
        assert!(before.is_some(), "{real}");
        let last_check = manager
            .zones()
            .held_copy(&copy_id())
            .unwrap()
            .stamp()
            .checked();
        let path = zone_store::secondary_copies::path(&manager.roots.state.path, &copy_id());
        if real {
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("kept"), "a directory that is not empty").unwrap();
        } else {
            hooks::fail_next_load_at(Step::Source);
        }
        let failed = load(&manager, copy_of(5, ""), NOW + 300);
        assert!(
            matches!(failed, Err(LoadRefused::Source(_))),
            "{real}: {failed:?}"
        );
        let (zone, on_disk, check, row) = standing(&manager, &live);
        assert_eq!(zone, Some((5, None)), "{real}");
        assert_eq!(on_disk, if real { None } else { Some(5) }, "{real}");
        assert!(
            check
                .as_ref()
                .is_some_and(|text| text.contains("serial = 5\n")),
            "{real}"
        );
        assert_ne!(check, before, "{real}");
        assert_eq!(row.map(|row| row.serial.value()), Some(5), "{real}");
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        assert_eq!(held.copy().zone().soa().serial.value(), 5, "{real}");
        assert_eq!(held.stamp().checked(), last_check, "{real}");
        assert_eq!(temporaries(&manager), Vec::<String>::new(), "{real}");
    }
}

/// The book holds the copy that loaded last, and its charge counts the records as the primary
/// sent them beside the zone that the copy serves. The control: before any load the book holds
/// nothing and charges nothing. Break: the book charged with the zone of the copy alone.
#[test]
fn the_book_holds_the_copy_and_charges_its_received_records() {
    let (_dir, manager, _live) = secondary();
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert_eq!(manager.zones().copies_footprint(), 0);
    let text = "x".repeat(100);
    let lines: String = (0..20)
        .map(|at| format!("t{at}.copy.test. 300 IN TXT \"{text}\"\n"))
        .collect();
    load(&manager, copy_of(5, &lines), NOW + 200).unwrap();
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.copy().received().count(), 23);
    assert_eq!(held.from(), primary());
    let charged = manager.zones().copies_footprint();
    assert_eq!(charged, held.copy().footprint());
    assert!(
        charged >= held.copy().zone().footprint() + 20 * 100,
        "the book charges {charged}"
    );
}

/// The alias rule of a target between a copy and the zones of the set, in its three cases. A
/// record of the copy whose target is an alias in the copy, and one whose target is an alias in
/// another zone of the set, each load with a warning. A record of a zone file of this server whose
/// target is an alias in the copy refuses the load, naming that record, and the zone serves the
/// copy that it had. The control: the copy with an address at that name loads. Break: a copy
/// held to the rule of a zone file in the set, or a zone file let through.
#[test]
fn the_alias_rule_of_a_target_warns_for_a_copy_and_refuses_for_a_zone_file() {
    let (_dir, manager, live) = secondary();
    primary_zone(&manager, "other", "mail IN CNAME ns\n", NOW + 110);
    primary_zone(&manager, "third", "@ IN MX 10 host.copy.test.\n", NOW + 120);
    let targets = |loaded: CopyLoaded| match loaded {
        CopyLoaded::Served { warnings, .. } => warnings
            .iter()
            .filter_map(|warning| match warning {
                zone::ZoneWarning::TargetIsAlias { target, .. } => Some(target.to_string()),
                _ => None,
            })
            .collect::<Vec<_>>(),
        CopyLoaded::Current { .. } => panic!("the copy did not load"),
    };
    let other = load(
        &manager,
        copy_of(5, "copy.test. 300 IN MX 10 mail.other.test.\n"),
        NOW + 200,
    )
    .unwrap();
    assert_eq!(targets(other), ["mail.other.test."]);
    let inside = load(
        &manager,
        copy_of(
            6,
            "copy.test. 300 IN MX 10 alias.copy.test.\nalias.copy.test. 300 IN CNAME ns.copy.test.\n",
        ),
        NOW + 300,
    )
    .unwrap();
    assert_eq!(targets(inside), ["alias.copy.test."]);
    let before = standing(&manager, &live);
    let refused = load(
        &manager,
        copy_of(7, "host.copy.test. 300 IN CNAME ns.copy.test.\n"),
        NOW + 400,
    );
    let said = match &refused {
        Err(refused @ LoadRefused::Set(zone::ZoneError::TargetIsAlias { id, .. }))
            if id.as_str() == "third-test" =>
        {
            refused.to_string()
        }
        other => panic!("not the refusal of the zone file: {other:?}"),
    };
    assert!(
        said.contains("zone third-test holds a MX record at third.test."),
        "{said}"
    );
    assert_eq!(standing(&manager, &live), before);
    load(
        &manager,
        copy_of(7, "host.copy.test. 300 IN A 192.0.2.11\n"),
        NOW + 500,
    )
    .unwrap();
    assert_eq!(standing(&manager, &live).0, Some((7, None)));
}

/// A revision that takes a secondary away drops its copy from the book, and so does one that moves
/// it to another apex: the book holds nothing and charges nothing, and a zone made again at the id
/// holds no copy. The control: a revision that keeps the
/// secondary at its apex keeps the copy. Break: the drop of the copies taken out of the publish of
/// a revision.
#[test]
fn a_revision_that_takes_a_secondary_away_drops_its_copy() {
    let (_dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    generation(
        &manager,
        "kept",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\", \"192.0.2.54\"]\n"),
        NOW + 210,
    );
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    assert!(manager.zones().copies_footprint() > 0);
    let meta = std::path::PathBuf::from("zones/copy-test/zone.toml");
    generation(
        &manager,
        "gone",
        Payload::DeleteFile { path: meta.clone() },
        NOW + 220,
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert_eq!(manager.zones().copies_footprint(), 0);
    generation(&manager, "again", copy_meta(&["192.0.2.53"]), NOW + 230);
    assert!(manager.zones().held_copy(&copy_id()).is_none());

    load(&manager, copy_of(5, ""), NOW + 300).unwrap();
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    generation(
        &manager,
        "moved",
        meta_with("name = \"other-copy.test\"\nprimaries = [\"192.0.2.53\"]\n"),
        NOW + 310,
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
}

/// A revision that lands between the read of the set before the lock of a load and the lock gives
/// its values of `zone.toml` to the copy that loads: the zone turned off by it is published off,
/// at the serial of the copy. The control: the copy before served with the zone on. Break: the
/// values of the zone in force not set again under the lock.
#[test]
fn a_revision_before_the_lock_of_a_load_gives_its_values_to_the_copy() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let enabled = |live: &Live| {
        live.snapshot()
            .zones
            .iter()
            .find(|zone| zone.id() == &copy_id())
            .map(|zone| {
                (
                    zone.held_soa().map(|soa| soa.serial.value()),
                    zone.enabled(),
                )
            })
    };
    assert_eq!(enabled(&live), Some((Some(5), true)));
    hooks::before_next_lock(|manager| {
        generation(
            manager,
            "off",
            meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nenabled = false\n"),
            NOW + 250,
        );
    });
    load(&manager, copy_of(6, ""), NOW + 300).unwrap();
    assert_eq!(enabled(&live), Some((Some(6), false)));
}

/// Step 1 drops the copy of the book only where the set in force no longer holds it: a copy of
/// another apex for the same zone is refused and leaves the copy of the book, and a set published
/// by hand with no secondary at the id drops it at the next load. The control: the copy of the
/// book before both. Break: the drop of step 1 made for every refusal of the apex, or taken out.
#[test]
fn a_load_drops_the_copy_of_the_book_only_where_the_set_no_longer_holds_it() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    let text = ";tadoru secondary copy, form 1\n;serial=6\n;from=192.0.2.53:53\n\
                ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
                other.test. 300 IN SOA ns.other.test. admin.other.test. 6 3600 600 604800 300\n\
                other.test. 300 IN NS ns.other.test.\nns.other.test. 300 IN A 192.0.2.5\n";
    let apex = dns_proto::Name::from_text("other.test").unwrap();
    let other = zone::copy::Copy::read(copy_id(), apex, text).unwrap().1;
    let refused = load(&manager, other, NOW + 300);
    assert!(
        matches!(&refused, Err(LoadRefused::Gone(CopyGone::Apex { .. }))),
        "{refused:?}"
    );
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    let mut snapshot = (*live.snapshot()).clone();
    snapshot.secondaries = Arc::new(std::collections::HashSet::new());
    live.publish(snapshot);
    let gone = load(&manager, copy_of(6, ""), NOW + 400);
    assert!(
        matches!(&gone, Err(LoadRefused::Gone(CopyGone::Zone(_)))),
        "{gone:?}"
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
}

/// The owners of an incremental transfer are each once whatever their case, in the order of the
/// lowercased wire form: `Mx` and `mx`, with `Na` between them in the order of the octets, are one
/// owner. Break: the owners sorted by their wire form as it is.
#[test]
fn the_owners_of_an_incremental_transfer_are_each_once_in_any_case() {
    let before = copy_of(5, "");
    let after = copy_of(
        6,
        "Mx.copy.test. 300 IN A 192.0.2.1\nNa.copy.test. 300 IN A 192.0.2.2\n\
         mx.copy.test. 300 IN A 192.0.2.3\n",
    );
    let soa = |copy: &zone::copy::Copy| {
        copy.received()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap()
            .clone()
    };
    let added: Vec<_> = after
        .received()
        .filter(|record| {
            record.record_type() == RecordType::A && record.name.to_string() != "ns.copy.test."
        })
        .cloned()
        .collect();
    assert_eq!(added.len(), 3);
    let difference =
        dns_proto::transfer::Difference::new(soa(&before), soa(&after), Vec::new(), added).unwrap();
    let CopyTransfer::Incremental { owners } = CopyTransfer::incremental([&difference]) else {
        panic!("not an incremental transfer");
    };
    let mut names: Vec<String> = owners
        .iter()
        .map(|owner| owner.to_string().to_ascii_lowercase())
        .collect();
    names.sort();
    assert_eq!(names, ["copy.test.", "mx.copy.test.", "na.copy.test."]);
}

/// A load reads the digest of the zone in force before the lock, and under the lock takes it where
/// the set in force holds the very same zone: a copy that the zone serves already is a check that
/// worked, with no digest under the lock. Where a set published between holds other records at the
/// serial, the load computes their digest under the lock and refuses them. Break: the digest
/// computed under the lock each time, or the one read before the lock taken whatever the set holds.
#[test]
fn a_load_reads_the_digest_of_the_zone_in_force_before_the_lock() {
    let (_dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let before = hooks::digests_under_lock();
    let current = load(&manager, copy_of(5, ""), NOW + 300).unwrap();
    assert!(matches!(current, CopyLoaded::Current { .. }), "{current:?}");
    assert_eq!(hooks::digests_under_lock(), before);
    hooks::before_next_lock(|manager| {
        let live = manager.live.as_ref().unwrap();
        let published = live.snapshot();
        let other = copy_of(5, "other.copy.test. 300 IN A 192.0.2.12\n").into_zone();
        live.publish_zones(Arc::new(published.zones.with_zone(other).unwrap()), |_| {});
    });
    let refused = load(&manager, copy_of(5, ""), NOW + 400);
    assert!(
        matches!(refused, Err(LoadRefused::SameSerial { serial }) if serial.value() == 5),
        "{refused:?}"
    );
    assert_eq!(hooks::digests_under_lock(), before + 1);
}

/// Whether the set that `live` serves holds the very zone of the copy that the book holds for
/// `copy.test`, and the set holds one zone at the id.
pub(super) fn one_zone(manager: &ConfigManager, live: &Live) -> bool {
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let snapshot = live.snapshot();
    let mut at_id = snapshot.zones.iter().filter(|zone| zone.id() == &copy_id());
    let served = at_id.next().unwrap();
    at_id.next().is_none() && std::ptr::eq(held.copy().zone(), served)
}

/// After a load, after a load of the copy that the zone serves already, and after a load that a
/// revision before its lock gives other values, the set and the book hold the very same zone. The
/// control: a copy of the same records built apart is another object. Break: the set given a
/// clone of the zone of the copy, or the book given the copy of the load where the set serves the
/// copy before it.
#[test]
fn the_set_and_the_book_hold_one_zone_after_a_load() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert!(one_zone(&manager, &live));
    let first = live.snapshot();
    let apart = copy_of(5, "");
    assert!(!std::ptr::eq(
        apart.zone(),
        first
            .zones
            .iter()
            .find(|zone| zone.id() == &copy_id())
            .unwrap()
    ));
    let current = load(&manager, apart, NOW + 300).unwrap();
    assert!(matches!(current, CopyLoaded::Current { .. }), "{current:?}");
    assert!(one_zone(&manager, &live));
    hooks::before_next_lock(|manager| {
        generation(
            manager,
            "query-from",
            meta_with(
                "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\n\
                 query_from = [\"192.0.2.0/24\"]\n",
            ),
            NOW + 350,
        );
    });
    load(&manager, copy_of(6, ""), NOW + 400).unwrap();
    assert!(one_zone(&manager, &live));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let query_from: Vec<String> = held
        .copy()
        .zone()
        .overrides()
        .query_from()
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(query_from, ["192.0.2.0/24"]);
}

/// The digest of the zone in force read before the lock holds under the lock where a set
/// published between holds the very same zone, now the zone of the copy that the book holds too:
/// the reuse follows the zone, and not the set. Break: the reuse taken only where the set in force
/// is the set read before the lock.
#[test]
fn a_load_reads_no_digest_under_the_lock_where_a_new_set_holds_the_same_zone() {
    let (_dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let before = hooks::digests_under_lock();
    hooks::before_next_lock(|manager| {
        let live = manager.live.as_ref().unwrap();
        let published = live.snapshot();
        let shared = published.zones.with_frozen(&[]);
        live.publish_zones(Arc::new(shared), |_| {});
    });
    let current = load(&manager, copy_of(5, ""), NOW + 300).unwrap();
    assert!(matches!(current, CopyLoaded::Current { .. }), "{current:?}");
    assert_eq!(hooks::digests_under_lock(), before);
}
