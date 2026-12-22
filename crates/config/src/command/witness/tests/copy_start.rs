//! The start of a secondary zone, and a revision that keeps its copy: the copy on the disk read
//! and served through the serve gate, a start with nothing changed that writes no row, the rows of
//! step 2 of a load at a start, `witness-behind`, a stop of the witness, `expired`, a copy that does
//! not read, the copies of zones that left, the deadline of a load across a restart, the lifetimes
//! as received across a restart, and the one zone that the set and the book hold.

use super::copies::*;
use super::copy_steps::one_zone;
use super::*;
use crate::command::copies::{CheckDone, CopyExpired, CopyLoaded, CopyTransfer, STOP_EXPIRED};
use tadoru_core::Revision;
use zone_store::secondary_copies::{Checked, checked_path, damaged_path, path};

/// Stop the server of `manager`, and start it again over `dir` at `now`.
fn restart(
    dir: &tempfile::TempDir,
    manager: ConfigManager,
    now: i64,
) -> (ConfigManager, Arc<Live>) {
    drop(manager);
    start(dir, now)
}

/// The row of `copy.test` on the disk of `dir` changed by `change`, written as it is, with the
/// server stopped.
#[cfg(debug_assertions)]
fn change_row(dir: &tempfile::TempDir, change: impl FnOnce(WitnessRow) -> WitnessRow) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let rows = store.read_all().unwrap();
    let row = row(&rows, "copy.test").unwrap().clone();
    store.write_row_as_is(&change(row)).unwrap();
}

/// The lifetimes at which the set of `live` serves the A records of `owner` in `copy.test`, in
/// order.
fn lifetimes(live: &Live, owner: &str) -> Vec<u32> {
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    let mut ttls: Vec<u32> = zone
        .holds()
        .filter(|record| {
            record.name.to_string() == owner && record.record_type() == dns_proto::RecordType::A
        })
        .map(|record| record.ttl.seconds())
        .collect();
    ttls.sort_unstable();
    ttls
}

/// A check of serial `serial` that worked at `now`, with the deadline of a week.
fn check_at(serial: u32, now: i64) -> Checked {
    Checked::new(
        Serial::new(serial),
        at(now),
        at(now + i64::from(WEEK)),
        primary(),
    )
}

/// A start reads the copy on the disk and serves it, at the deadline of its load, from the primary
/// that gave it, and the row on the disk stays the row of the load. The control: the first start
/// of the secondary, with no copy on the disk, serves the zone with no copy and holds none. Break:
/// the start that reads no copy, which serves the zone unloaded.
#[test]
fn a_start_serves_the_copy_on_the_disk() {
    let (dir, manager, live) = secondary();
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    load(
        &manager,
        copy_of(5, "www.copy.test. 300 IN A 192.0.2.9\n"),
        NOW + 200,
    )
    .unwrap();
    drop(manager);
    let row = row_of_disk(&dir).unwrap();
    let (manager, live) = start(&dir, NOW + 5_000);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 200 + i64::from(WEEK)));
    assert_eq!(held.from(), primary());
    assert_eq!(held.digest(), held.copy().zone().digest());
    assert_eq!(lifetimes(&live, "www.copy.test."), [300]);
    drop(manager);
    assert_eq!(row_of_disk(&dir), Some(row));
}

/// A start with nothing changed writes no row: the next write of the witness fails before the
/// start, and the start serves the copy all the same, so it wrote nothing. The failure is still
/// armed after it, and the next load meets it. The control: the load that consumes the failure
/// fails at its row. Break: `Same` judged as a serve at a start, which writes the row again.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_nothing_changed_writes_no_row() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    let (manager, live) = start_with(&dir, NOW + 300, fail_next_row);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let next = load(&manager, copy_of(6, ""), NOW + 400);
    assert!(
        matches!(next, Err(crate::command::copies::LoadRefused::Row(_))),
        "{next:?}"
    );
}

/// The set and the book hold one zone after a start that reads the copy, after a revision that
/// changes no value of `zone.toml`, which keeps that very zone, and after a revision that changes
/// one, which gives the set and the book the zone with the new value. Break: the set of a start or
/// of a revision given a clone of the zone of the copy, or the book left with the zone before.
#[test]
fn the_set_and_the_book_hold_one_zone_after_a_start_and_a_revision() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert!(one_zone(&manager, &live));
    let started = manager.zones().held_copy(&copy_id()).unwrap();
    generation(
        &manager,
        "a-comment",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\n# the domain controller\n"),
        NOW + 310,
    );
    assert!(one_zone(&manager, &live));
    let kept = manager.zones().held_copy(&copy_id()).unwrap();
    assert!(Arc::ptr_eq(
        kept.copy().shared_zone(),
        started.copy().shared_zone()
    ));
    generation(
        &manager,
        "query-from",
        meta_with(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nquery_from = [\"192.0.2.0/24\"]\n",
        ),
        NOW + 320,
    );
    assert!(one_zone(&manager, &live));
    let renewed = manager.zones().held_copy(&copy_id()).unwrap();
    assert!(!Arc::ptr_eq(
        renewed.copy().shared_zone(),
        started.copy().shared_zone()
    ));
}

/// A revision that keeps a secondary at its apex keeps its copy: the zone serves it on with the
/// values of the new `zone.toml`, a revision that changes the primaries included, and the copy
/// keeps the cell of its deadline, which the task shares. The control: the zone served no
/// `query_from` before. Break: the revision that publishes the secondary unloaded again, or a new
/// cell of the deadline for the copy that it keeps.
#[test]
fn a_revision_that_keeps_the_copy_serves_it_with_the_new_values() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let query_from = |live: &Live| -> Option<Vec<String>> {
        let snapshot = live.snapshot();
        let served = snapshot.zones.iter().find(|zone| zone.id() == &copy_id())?;
        let nets = served.overrides().query_from()?;
        Some(nets.iter().map(ToString::to_string).collect())
    };
    assert_eq!(query_from(&live), None);
    let cell = manager.zones().held_copy(&copy_id()).unwrap();
    generation(
        &manager,
        "values",
        meta_with(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.54\"]\nquery_from = [\"192.0.2.0/24\"]\n",
        ),
        NOW + 250,
    );
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert_eq!(query_from(&live), Some(vec![String::from("192.0.2.0/24")]));
    cell.deadline().set(at(NOW + 9_000));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 9_000));
}

/// A revision keeps a copy that is stopped stopped, with its reason, and with the values of the
/// new `zone.toml`: an `expired` copy stays `expired` and holds its SOA, and a check that works
/// serves it again with the new value. The control: the copy served before its expiry. Break: the
/// revision that serves a stopped copy, or that takes its SOA away.
#[test]
fn a_revision_keeps_a_stopped_copy_stopped() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    generation(
        &manager,
        "query-from",
        meta_with(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nquery_from = [\"192.0.2.0/24\"]\n",
        ),
        NOW + 250,
    );
    assert_eq!(
        standing(&manager, &live).0,
        Some((5, Some(String::from(STOP_EXPIRED))))
    );
    let again = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 300),
        UnixSeconds::new(NOW + 300),
    );
    assert!(matches!(again, Ok(CheckDone::ServesAgain)), "{again:?}");
    let snapshot = live.snapshot();
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    assert!(served.stopped().is_none());
    assert!(served.overrides().query_from().is_some());
    assert!(one_zone(&manager, &live));
}

/// A copy past its deadline at a start is stopped `expired`, the book holds it, and a check that
/// works serves it again. The control: a start before the deadline serves the copy. Break: the
/// deadline of the copy not read at a start, which serves the copy past it.
#[test]
fn a_copy_past_its_deadline_starts_expired() {
    let (dir, manager, _live) = secondary();
    load_soon(&manager, copy_of(5, ""), NOW + 200);
    let (manager, live) = restart(&dir, manager, NOW + 1_100);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let (manager, live) = restart(&dir, manager, NOW + 1_300);
    assert_eq!(
        standing(&manager, &live).0,
        Some((5, Some(String::from(STOP_EXPIRED))))
    );
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 1_200));
    let again = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 1_400),
        UnixSeconds::new(NOW + 1_400),
    );
    assert!(matches!(again, Ok(CheckDone::ServesAgain)), "{again:?}");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
}

/// A restart keeps the deadline that a load set from a value of EDNS EXPIRE below the expire of
/// the SOA, and then the deadline of a later check that worked. The control: the expire of the SOA
/// is a week, far past both. Break: the deadline of a start worked out from the SOA.
#[test]
fn a_restart_keeps_the_deadline_of_a_load_that_took_edns_expire() {
    let (dir, manager, _live) = secondary();
    let staged = load_until(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyTransfer::Whole,
        (NOW + 200, NOW + 3_800),
    );
    manager
        .zones()
        .load_copy(staged, UnixSeconds::new(NOW + 200))
        .unwrap();
    let (manager, _live) = restart(&dir, manager, NOW + 300);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 3_800));
    let check = Checked::new(Serial::new(5), at(NOW + 400), at(NOW + 5_000), primary());
    let checked = manager
        .zones()
        .checked(&copy_id(), &check, UnixSeconds::new(NOW + 400));
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    let (manager, _live) = restart(&dir, manager, NOW + 500);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 5_000));
}

/// An AXFR with two lifetimes in one set, a restart, then an IXFR that deletes the record at the
/// low lifetime: the set serves the record left at the high one, because `secondary.zone` holds the
/// records as the primary sent them. The control: the set serves both at the low lifetime before.
/// Break: the copy of a start built from the zone that it serves, at one lifetime for the set.
#[test]
fn an_ixfr_after_a_restart_applies_to_the_lifetimes_as_received() {
    let (dir, manager, _live) = secondary();
    let lines = "a.copy.test. 300 IN A 192.0.2.1\na.copy.test. 600 IN A 192.0.2.2\n";
    load(&manager, copy_of(5, lines), NOW + 200).unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert_eq!(lifetimes(&live, "a.copy.test."), [300, 300]);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let soa = |copy: &zone::copy::Copy| {
        copy.received()
            .find(|record| record.record_type() == dns_proto::RecordType::SOA)
            .unwrap()
            .clone()
    };
    let low = held
        .copy()
        .received()
        .find(|record| record.ttl.seconds() == 300 && record.name.to_string() == "a.copy.test.")
        .unwrap()
        .clone();
    let after = copy_of(6, "a.copy.test. 600 IN A 192.0.2.2\n");
    let difference =
        dns_proto::transfer::Difference::new(soa(held.copy()), soa(&after), vec![low], vec![])
            .unwrap();
    let next = held.copy().apply([&difference]).unwrap();
    let transfer = CopyTransfer::incremental([&difference]);
    let staged = load_from(&manager, next, primary(), transfer, NOW + 400);
    let loaded = manager
        .zones()
        .load_copy(staged, UnixSeconds::new(NOW + 400))
        .unwrap();
    assert!(matches!(loaded, CopyLoaded::Served { .. }), "{loaded:?}");
    assert_eq!(lifetimes(&live, "a.copy.test."), [600]);
}

/// A copy that does not read goes aside to `secondary.zone.damaged`, and the zone starts with no
/// copy. A place that fails otherwise, here a link at `secondary.zone`, stays where it is. The
/// control: the copy that read before the damage served. Break: the move aside taken out, which
/// leaves the damaged copy in place.
#[cfg(unix)]
#[test]
fn a_copy_that_does_not_read_goes_aside_and_the_zone_starts_unloaded() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let state_root = manager.roots.state.path.clone();
    let path = path(&state_root, &copy_id());
    let damaged = damaged_path(&state_root, &copy_id());
    let good = std::fs::read_to_string(&path).unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    std::fs::write(&path, ";tadoru secondary copy, form 9\n").unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 400);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert!(!path.exists());
    assert_eq!(
        std::fs::read_to_string(&damaged).unwrap(),
        ";tadoru secondary copy, form 9\n"
    );
    let elsewhere = dir.path().join("elsewhere.zone");
    std::fs::write(&elsewhere, good).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 500);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert!(path.symlink_metadata().unwrap().file_type().is_symlink());
}

/// A start deletes the copy and the check of a zone that is not a secondary of its revision, and
/// each temporary file that a crash left beside the copy of a secondary. The control: the copy of
/// the secondary stays and serves. Break: the deletion of the copies of zones that left, or of the
/// temporary files, taken out of the start.
#[test]
fn a_start_deletes_the_copies_of_zones_that_left_and_the_temporary_files() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let state_root = manager.roots.state.path.clone();
    let left = zone::ZoneId::new("left-test").unwrap();
    copy_left(&state_root, &left, &copy_of(3, ""), (NOW, true));
    assert!(checked_path(&state_root, &left).exists());
    let stray = state_root
        .join(crate::ZONES_DIR)
        .join("copy-test")
        .join(".secondary.zone.1.2.tmp");
    std::fs::write(&stray, "cut short").unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert!(!path(&state_root, &left).exists());
    assert!(!checked_path(&state_root, &left).exists());
    assert!(!stray.exists());
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
}

/// A revision that adds a secondary reads no copy on the disk: the zone starts with no copy, and
/// the copy that was left at its id stays for the task to delete. The control: a start of the same
/// revision would read it. Break: the copies of a revision read from the disk.
#[test]
fn a_revision_that_adds_a_secondary_reads_no_copy_on_the_disk() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live) = start(&dir, NOW + 100);
    let state_root = manager.roots.state.path.clone();
    copy_left(&state_root, &copy_id(), &copy_of(5, ""), (NOW, false));
    generation(&manager, "secondary", copy_meta(&["192.0.2.53"]), NOW + 110);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert!(path(&state_root, &copy_id()).exists());
}

/// A revision whose zone file names as a target a name that is an alias in a copy that the
/// revision keeps is refused, as a load of that copy would be: the record is the operator's, so
/// the rule of a zone file holds for it, and the copy serves on. The control: the same zone file
/// that names an address of the copy is taken. Break: the copies left out of the set that the
/// check of a revision reads.
#[test]
fn a_revision_whose_zone_file_names_an_alias_of_a_kept_copy_is_refused() {
    let (_dir, manager, live) = secondary();
    let alias = "host.copy.test. 300 IN CNAME ns.copy.test.\n";
    load(&manager, copy_of(5, alias), NOW + 200).unwrap();
    let third = |exchange: &str| {
        let files = |name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/third-test/{name}")),
            content,
        };
        Payload::Batch(vec![
            files(
                "zone.toml",
                String::from("name = \"third.test\"\nkind = \"primary\"\n"),
            ),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.third.test. admin.third.test. (1 3600 600 604800 300)\n\
                     @ IN NS ns.third.test.\nns IN A 192.0.2.7\n@ IN MX 10 {exchange}\n"
                ),
            ),
        ])
    };
    let refused = manager.submit(
        crate::command::tests::command("alias", third("host.copy.test.")),
        UnixSeconds::new(NOW + 210),
    );
    let said = refused.unwrap_err().to_string();
    assert!(said.contains("host.copy.test"), "{said}");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    generation(&manager, "address", third("ns.copy.test."), NOW + 220);
    assert!(stop_in(&live, "third-test").is_some_and(|stop| stop.is_none()));
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
}

/// A copy that breaks a rule of the set at a start starts with no copy, and the start serves the
/// rest. The copy holds an alias that a zone file names as its MX exchange, which a revision added
/// while the copy was stopped `expired`, so the set took the zone file. The control: the start
/// before that zone file served the copy. Break: the checks of the set taken out of the start,
/// which serves the alias that the zone file names.
#[test]
fn a_copy_that_breaks_a_rule_of_the_set_at_a_start_starts_unloaded() {
    let (dir, manager, _live) = secondary();
    load(
        &manager,
        copy_of(5, "host.copy.test. 300 IN CNAME ns.copy.test.\n"),
        NOW + 200,
    )
    .unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    primary_zone(&manager, "third", "@ IN MX 10 host.copy.test.\n", NOW + 310);
    let (manager, live) = restart(&dir, manager, NOW + 400);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert!(stop_in(&live, "third-test").is_some_and(|stop| stop.is_none()));
    assert_eq!(copy_on_disk(&manager), Some(5));
}

/// A copy on the disk at a served serial with other records, and one behind the row, each stop
/// the zone `witness-behind` at a start: the book holds the copy, no move of the serial waits, and
/// the row stays. A revision keeps the stop, and a copy ahead of the row loads and serves. The
/// control: the copy at its row served at the start before. Break: the verdict of a copy left out
/// of the start, which serves the copy; or the judgment of a zone file there, which waits for a
/// move.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_the_witness_refuses_at_a_start_stops_witness_behind() {
    for case in ["other-records", "behind"] {
        let (dir, manager, _live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        let (manager, live) = restart(&dir, manager, NOW + 300);
        assert_eq!(standing(&manager, &live).0, Some((5, None)), "{case}");
        drop(manager);
        change_row(&dir, |row| match case {
            "behind" => WitnessRow {
                serial: Serial::new(7),
                ..row
            },
            _ => WitnessRow {
                digest: Some([9; 32]),
                ..row
            },
        });
        let row = row_of_disk(&dir).unwrap();
        let (manager, live) = start(&dir, NOW + 400);
        let (zone, ..) = standing(&manager, &live);
        let (serial, stop) = zone.unwrap();
        assert_eq!(serial, 5, "{case}");
        let stop = stop.unwrap();
        assert!(
            stop.starts_with(&format!(
                "{}: the copy holds serial 5",
                crate::command::copies::STOP_WITNESS_BEHIND
            )),
            "{case}: {stop}"
        );
        assert!(manager.zones().held_copy(&copy_id()).is_some(), "{case}");
        assert!(manager.witness_wait_of(&copy_id()).is_none(), "{case}");
        generation(
            &manager,
            "more-primaries",
            meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\", \"192.0.2.54\"]\n"),
            NOW + 410,
        );
        assert_eq!(standing(&manager, &live).0, Some((5, Some(stop))), "{case}");
        load(&manager, copy_of(8, ""), NOW + 500).unwrap();
        assert_eq!(standing(&manager, &live).0, Some((8, None)), "{case}");
        drop(manager);
        let after = row_of_disk(&dir).unwrap();
        assert_eq!(
            (after.first, after.serial.value()),
            (row.first, 8),
            "{case}"
        );
    }
}

/// A copy on the disk ahead of its row, as a crash between its rename and its row leaves it, and a
/// copy at the serial of a row that cannot compare a digest, each serve at a start, and the start
/// writes the row of each before it publishes: a serve at the serial of the copy, and the digest of
/// the copy into the row at its serial. The control: the row on the disk before the start. Break:
/// the row of a copy at a start not written, or written as a serve where it takes the digest.
#[cfg(debug_assertions)]
#[test]
fn a_start_writes_the_row_that_a_copy_on_the_disk_needs() {
    for case in ["ahead", "no-digest", "other-version"] {
        let (dir, manager, _live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        load(&manager, copy_of(6, ""), NOW + 250).unwrap();
        drop(manager);
        change_row(&dir, |row| match case {
            "ahead" => WitnessRow {
                serial: Serial::new(5),
                digest: Some(copy_of(5, "").zone().digest().octets()),
                ..row
            },
            "no-digest" => WitnessRow {
                digest: None,
                ..row
            },
            _ => WitnessRow {
                digest_version: zone::ContentDigest::VERSION + 1,
                ..row
            },
        });
        let (manager, live) = start(&dir, NOW + 300);
        assert_eq!(standing(&manager, &live).0, Some((6, None)), "{case}");
        drop(manager);
        let row = row_of_disk(&dir).unwrap();
        assert_eq!((row.first.value(), row.serial.value()), (5, 6), "{case}");
        assert_eq!(
            (row.digest, row.digest_version),
            (
                Some(copy_of(6, "").zone().digest().octets()),
                zone::ContentDigest::VERSION
            ),
            "{case}"
        );
    }
}

/// A stop of the witness at the apex of a copy stops its zone at a start with the reason of the
/// stop, and the book holds the copy: here a fenced row. The control: the row served before.
/// Break: the stops of the witness left out of the judgment of a copy at a start.
#[cfg(debug_assertions)]
#[test]
fn a_stop_of_the_witness_stops_a_copy_at_a_start() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    change_row(&dir, |row| WitnessRow {
        state: WitnessState::Fenced,
        ..row
    });
    let (manager, live) = start(&dir, NOW + 300);
    let stop = stop_in(&live, "copy-test").unwrap().unwrap();
    assert!(
        stop.starts_with(crate::command::witness::STOP_FENCED),
        "{stop}"
    );
    assert!(manager.zones().held_copy(&copy_id()).is_some());
}

/// A revision that turns a secondary on again does not judge its copy as a zone file: a copy at
/// the serial of a row with no digest serves, rather than wait for a move of its serial. The
/// control: the zone served before it was turned off. Break: the secondaries judged by the serve
/// gate of a revision, which judges a zone that it turns on.
#[cfg(debug_assertions)]
#[test]
fn a_revision_does_not_judge_a_copy_as_a_zone_file() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let row = WitnessRow {
            digest: None,
            ..held.rows[&wire("copy.test")].clone()
        };
        held.store.write_row_as_is(&row).unwrap();
        held.reload().unwrap();
    }
    let meta = |enabled: bool| {
        meta_with(&format!(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nenabled = {enabled}\n"
        ))
    };
    generation(&manager, "off", meta(false), NOW + 250);
    generation(&manager, "on", meta(true), NOW + 260);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert!(manager.witness_wait_of(&copy_id()).is_none());
}

/// A copy at its row whose expire after the clamps passes the largest EXPIRE of the row raises the
/// row at a start, before the publish, as a load raises it, and keeps its serial, its digest and
/// its time. The control: a start with nothing changed writes no row
/// (`a_start_with_nothing_changed_writes_no_row`). Break: the row of `Same` dropped at a start.
#[cfg(debug_assertions)]
#[test]
fn a_start_raises_the_expire_of_the_row_of_a_copy() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    let before = row_of_disk(&dir).unwrap();
    assert_eq!(before.max_expire, Some(WEEK));
    change_row(&dir, |row| WitnessRow {
        max_expire: Some(100),
        ..row
    });
    let (manager, live) = start(&dir, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    drop(manager);
    let raised = row_of_disk(&dir).unwrap();
    assert_eq!(raised.max_expire, Some(WEEK));
    assert_eq!(
        (raised.first, raised.serial, raised.digest, raised.served_at),
        (before.first, before.serial, before.digest, before.served_at)
    );
}

/// A copy that loads again at its row with larger clamps, into a zone that does not serve it, and
/// a crash after its rename: the row on the disk keeps the expire of the load before, and the start
/// raises it to the expire after the clamps of the revision. The control: the row before the
/// start. Break: the row of `Same` dropped at a start.
#[test]
fn a_start_after_a_crash_raises_the_row_to_the_clamps_of_the_revision() {
    use crate::command::copies::Ended;
    use crate::command::copies::hooks::{self, Step};
    let (dir, manager, _live) = secondary();
    load_soon(&manager, copy_expiring(5, 4_200, ""), NOW + 200);
    generation(
        &manager,
        "bounds",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nmin_refresh = 7200\n"),
        NOW + 250,
    );
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    hooks::crash_next_load_after(Step::Source);
    let again = load_until(
        &manager,
        copy_expiring(5, 4_200, ""),
        primary(),
        CopyTransfer::Whole,
        (NOW + 300, NOW + 1_300),
    );
    let ended = manager.load_copy_ended(again, NOW + 300);
    assert!(matches!(ended, Err(Ended::Crashed)));
    drop(manager);
    assert_eq!(row_of_disk(&dir).unwrap().max_expire, Some(4_200));
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    drop(manager);
    assert_eq!(row_of_disk(&dir).unwrap().max_expire, Some(7_800));
}

/// A stop of the start that holds every zone, as the recovery gives where it cannot tell which
/// zone a row can change, holds the copy too: the zone is stopped with that reason, and the book
/// holds the copy. A check that works keeps the stop, and moves the deadline alone. The control:
/// the start before served the copy. Break: the stops of the start passed over for a copy, which
/// serves it; or a check that serves again a zone that another stop than `expired` holds.
#[test]
fn a_stop_of_the_start_holds_the_copy() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    drop(manager);
    let (manager, live) = start_with(&dir, NOW + 400, |manager| {
        manager
            .locked_for_tests(|locked| locked.stop_every_zone_at_start("a test stops every zone"));
    });
    assert_eq!(
        standing(&manager, &live).0,
        Some((5, Some(String::from("a test stops every zone"))))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    let checked = manager.zones().checked(
        &copy_id(),
        &check_at(5, NOW + 500),
        UnixSeconds::new(NOW + 500),
    );
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    assert_eq!(
        standing(&manager, &live).0,
        Some((5, Some(String::from("a test stops every zone"))))
    );
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 500 + i64::from(WEEK)));
}

/// A lasting stop of the witness is never hidden by another stop at a start: a fenced row with a
/// copy past its deadline stops the zone with the words of the fence, and with a stop of the start
/// the reason names both, the stop of the start first. The control: the fenced row alone stops the
/// zone fenced. Break: the expiry or the stop of the start judged before the stop of the witness.
#[cfg(debug_assertions)]
#[test]
fn a_lasting_stop_of_the_witness_comes_before_an_expiry_and_a_stop_of_the_start() {
    use crate::command::witness::STOP_FENCED;
    for case in ["expired", "every"] {
        let (dir, manager, _live) = secondary();
        load_soon(&manager, copy_of(5, ""), NOW + 200);
        drop(manager);
        change_row(&dir, |row| WitnessRow {
            state: WitnessState::Fenced,
            ..row
        });
        let (manager, live) = match case {
            "expired" => start(&dir, NOW + 1_300),
            _ => start_with(&dir, NOW + 300, |manager| {
                manager.locked_for_tests(|locked| {
                    locked.stop_every_zone_at_start("a test stops every zone")
                });
            }),
        };
        let stop = stop_in(&live, "copy-test").unwrap().unwrap();
        match case {
            "expired" => assert!(stop.starts_with(STOP_FENCED), "{stop}"),
            _ => assert!(
                stop.starts_with("a test stops every zone") && stop.contains(STOP_FENCED),
                "{stop}"
            ),
        }
        assert!(manager.zones().held_copy(&copy_id()).is_some(), "{case}");
    }
}

/// The copy of the second secondary `copy-two` at `two.test`, at `serial`.
fn copy_of_two(serial: u32) -> zone::copy::Copy {
    copy_at("copy-two", "two.test", serial, "")
}

/// The copy of the secondary `id` at `apex`, at `serial`, with `lines` after its SOA, its NS and
/// the address of `ns`.
fn copy_at(id: &str, apex: &str, serial: u32, lines: &str) -> zone::copy::Copy {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         {apex}. 300 IN SOA ns.{apex}. admin.{apex}. {serial} 3600 600 604800 300\n\
         {apex}. 300 IN NS ns.{apex}.\nns.{apex}. 300 IN A 192.0.2.6\n{lines}"
    );
    let id = zone::ZoneId::new(id).unwrap();
    zone::copy::Copy::read(id, dns_proto::Name::from_text(apex).unwrap(), &text)
        .unwrap()
        .1
}

/// Where the set with every copy of a start is refused, the copy that the refusal names is left
/// out and the others serve as one set: `copy.test` holds an alias that a zone file names as its
/// MX exchange, and `two.test` serves its copy and writes its first row. The copy left out is
/// ahead of its row, and the row stays at the copy before. The control: the start before the
/// alias served `copy.test`. Break: a refusal that leaves every copy out, or the row of a copy that
/// the set left out written.
#[test]
fn a_copy_that_the_set_refuses_is_left_out_and_the_others_serve() {
    good_and_bad(false);
}

/// The copies go in one at a time where a refusal of the set names no copy: the copy that the set
/// refuses is left out, and the other copy serves. A test makes each refusal name no copy, as a
/// rule of the whole set does. The control: the same copies where the refusal names its copy.
/// Break: a refusal that names no copy leaving every copy out.
#[test]
fn the_copies_go_in_one_at_a_time_where_a_refusal_names_no_copy() {
    good_and_bad(true);
}

/// The good copy `two.test` and the copy `copy.test` that the set refuses, at a start, where the
/// refusals of the set name no copy with `names_nothing`.
fn good_and_bad(names_nothing: bool) {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    generation(
        &manager,
        "second",
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/copy-two/zone.toml"),
            content: String::from(
                "name = \"two.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        },
        NOW + 210,
    );
    primary_zone(&manager, "third", "@ IN MX 10 host.copy.test.\n", NOW + 220);
    let state_root = manager.roots.state.path.clone();
    drop(manager);
    let two = zone::ZoneId::new("copy-two").unwrap();
    copy_left(&state_root, &two, &copy_of_two(3), (NOW + 230, false));
    let alias = copy_of(6, "host.copy.test. 300 IN CNAME ns.copy.test.\n");
    copy_left(&state_root, &copy_id(), &alias, (NOW + 230, false));
    crate::command::copies::hooks::refusals_name_nothing(names_nothing);
    let (manager, live) = start(&dir, NOW + 300);
    crate::command::copies::hooks::refusals_name_nothing(false);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
    assert_eq!(stop_in(&live, "copy-two"), Some(None));
    assert!(manager.zones().held_copy(&two).is_some());
    drop(manager);
    let rows = rows_of(&dir);
    assert_eq!(row(&rows, "copy.test").unwrap().serial.value(), 5);
    assert_eq!(row(&rows, "two.test").unwrap().serial.value(), 3);
}

/// A copy whose history is close to the end of its serial space gets the warning of the arc at a
/// start, as a zone file does. The control: the same start with the row at the start of its history
/// says no such line for the copy. Break: the warning read from the set before the copies are in
/// it.
#[cfg(debug_assertions)]
#[test]
fn a_copy_close_to_the_end_of_its_history_gets_the_warning_at_a_start() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    let line = "a zone has used most of its serial space";
    let calm = crate::testing::logged(|| drop(start(&dir, NOW + 300)));
    assert!(!calm.contains(line), "{calm}");
    change_row(&dir, |row| WitnessRow {
        first: Serial::new(5_u32.wrapping_sub((1 << 31) - 1_000)),
        ..row
    });
    let logs = crate::testing::logged(|| drop(start(&dir, NOW + 400)));
    let lines: Vec<&str> = logs.lines().filter(|text| text.contains(line)).collect();
    assert!(
        lines.iter().any(|text| text.contains("copy-test")),
        "{logs}"
    );
}

/// A copy on the disk ahead of its row, at 2^31 from the first serial of the row, stops its zone
/// at a start with the words of the bound, as a load of it is refused: the book holds the copy,
/// and the row stays. The control: the row before the change served the copy. Break: the verdict
/// of the bound taken as a copy that serves.
#[cfg(debug_assertions)]
#[test]
fn a_copy_past_the_bound_stops_its_zone_at_a_start() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let (manager, live) = restart(&dir, manager, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    drop(manager);
    change_row(&dir, |row| WitnessRow {
        first: Serial::new(5_u32.wrapping_sub(1 << 31)),
        serial: Serial::new(4),
        ..row
    });
    let row = row_of_disk(&dir).unwrap();
    let (manager, live) = start(&dir, NOW + 400);
    let stop = stop_in(&live, "copy-test").unwrap().unwrap();
    assert!(
        stop.starts_with(crate::command::witness::STOP_BOUND),
        "{stop}"
    );
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    drop(manager);
    assert_eq!(row_of_disk(&dir), Some(row));
}

/// Where a refused record names a target in two nested copies, the copy that serves the target is
/// the one with the longest apex, as the lookup of a set covers a name: only the child is left
/// out, though the id of the parent sorts first. The control: the parent served before the alias
/// of the child. Break: the first copy in the order of the ids whose apex holds the target, which
/// leaves out the parent too.
#[test]
fn a_refused_target_leaves_out_the_copy_that_serves_it() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    generation(
        &manager,
        "child",
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/sub-copy/zone.toml"),
            content: String::from(
                "name = \"sub.copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        },
        NOW + 210,
    );
    primary_zone(
        &manager,
        "third",
        "@ IN MX 10 host.sub.copy.test.\n",
        NOW + 220,
    );
    let state_root = manager.roots.state.path.clone();
    drop(manager);
    let child = zone::ZoneId::new("sub-copy").unwrap();
    let alias = "host.sub.copy.test. 300 IN CNAME ns.sub.copy.test.\n";
    copy_left(
        &state_root,
        &child,
        &copy_at("sub-copy", "sub.copy.test", 3, alias),
        (NOW + 230, false),
    );
    let (manager, live) = start(&dir, NOW + 300);
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    assert_eq!(
        stop_in(&live, "sub-copy"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&child).is_none());
}

/// The stored `zone.toml` of `copy.test` in the generation of `revision`.
fn stored_meta(manager: &ConfigManager, revision: u64) -> std::path::PathBuf {
    manager
        .generations
        .directory(Revision::new(revision))
        .join("zones/copy-test/zone.toml")
}

/// Settings of a secondary that do not read at a start, after the snapshot of the revision was
/// built, keep its copy stopped `settings-unread`, rather than serve it with no clamp under the
/// largest EXPIRE of the row: the book holds the copy, and the row stays. Two reads that fail: the
/// stored `zone.toml` of the revision changed on the disk, which a read refuses (`Err`), and a
/// snapshot of a revision that holds no definition of the secondary, the revision before it was
/// added (`Ok(None)`). After the first, the file mended, a check that works serves the copy again.
/// The control: the start before served the copy. Break: settings that do not read taken as an
/// expire of 0, which serves the copy; a revision with no definition taken the same way; or a
/// check that keeps the stop of the settings.
#[test]
fn a_copy_whose_settings_do_not_read_at_a_start_stays_stopped() {
    for case in ["changed", "no-definition"] {
        let (dir, manager, _live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        let (manager, live) = restart(&dir, manager, NOW + 300);
        assert_eq!(standing(&manager, &live).0, Some((5, None)), "{case}");
        drop(manager);
        let row = row_of_disk(&dir).unwrap();
        let mut kept = None;
        let (manager, live) = start_between(&dir, NOW + 400, |manager, snapshot| match case {
            "changed" => {
                let path = stored_meta(manager, snapshot.revision.value());
                kept = Some((path.clone(), std::fs::read(&path).unwrap()));
                std::fs::write(&path, "name = \"copy.test\"\nkind = \"secondary\"\n").unwrap();
            }
            _ => snapshot.revision = Revision::new(1),
        });
        let stop = stop_in(&live, "copy-test").unwrap().unwrap();
        assert!(
            stop.starts_with(&format!(
                "{}: ",
                crate::command::copies::STOP_SETTINGS_UNREAD
            )),
            "{case}: {stop}"
        );
        match case {
            "changed" => assert!(stop.contains("does not match"), "{stop}"),
            _ => assert!(stop.contains("no definition"), "{stop}"),
        }
        assert!(manager.zones().held_copy(&copy_id()).is_some(), "{case}");
        assert_eq!(held_row(&manager), Some(row), "{case}");
        if let Some((path, bytes)) = kept {
            std::fs::write(path, bytes).unwrap();
            let again = manager.zones().checked(
                &copy_id(),
                &check_at(5, NOW + 500),
                UnixSeconds::new(NOW + 500),
            );
            assert!(matches!(again, Ok(CheckDone::ServesAgain)), "{again:?}");
            assert_eq!(standing(&manager, &live).0, Some((5, None)));
        }
    }
}

/// A copy whose row holds the mark of a spent history gets the line of the bound at a start, as a
/// zone file does, and its zone is stopped. The control: the start before the mark says no such
/// line. Break: the line read from the set before the copies are in it.
#[cfg(debug_assertions)]
#[test]
fn a_copy_with_a_spent_history_gets_the_line_of_the_bound_at_a_start() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    let calm = crate::testing::logged(|| drop(start(&dir, NOW + 300)));
    assert!(bound_lines(&calm).is_empty(), "{calm}");
    change_row(&dir, |row| WitnessRow {
        spent_at: Some(UnixSeconds::new(NOW + 310)),
        ..row
    });
    let mut stop = None;
    let logs = crate::testing::logged(|| {
        let (_manager, live) = start(&dir, NOW + 400);
        stop = stop_in(&live, "copy-test");
    });
    assert!(
        bound_lines(&logs)
            .iter()
            .any(|line| line.contains("copy-test")),
        "{logs}"
    );
    assert!(stop.is_some_and(|stop| stop.is_some()));
}
