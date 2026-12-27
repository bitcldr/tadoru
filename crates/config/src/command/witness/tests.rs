use std::sync::Arc;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::{AuditState, ControlStore, WitnessCommandKind, WitnessRow, WitnessState};
#[cfg(debug_assertions)]
use state::{IntendedRow, IntentVersion, WitnessContent, WitnessIntent};

use super::*;
use crate::command::journal::updates::tests::{add, command, generation, journal, serving};
use crate::command::tests::{ZONE_RECORDS, roots_of};
use crate::command::{Payload, Replayed};
use settings::live::Live;

pub(in crate::command) const NOW: i64 = 1_791_374_400;

/// A restore with a fixed id that puts the ledger of the archive in place and no key file.
#[cfg(debug_assertions)]
pub(in crate::command) const RESTORE: state::RestoreSigning<'static> = state::RestoreSigning {
    id: state::RestoreId::new([0xa7; 16]),
    keeps_ledger: false,
    word: &|_, _| state::HoldWord::None,
    unproved: &[],
    ran: state::RanBefore {
        node: state::RanPointer::Unknown,
        archive: state::RanPointer::Unknown,
    },
};

/// The message of the line of a stop at the bound.
const BOUND_LINE: &str =
    "a zone serves nothing: its serial reaches half the serial space past its first serial";

/// The lines of `logs` that hold the line of a stop at the bound, with the colours of the
/// terminal taken out, so a test reads its fields as `name=value`.
fn bound_lines(logs: &str) -> Vec<String> {
    logs.lines()
        .map(|line| {
            let mut plain = String::new();
            let mut chars = line.chars();
            while let Some(char) = chars.next() {
                match char {
                    '\u{1b}' => {
                        for end in chars.by_ref() {
                            if end == 'm' {
                                break;
                            }
                        }
                    }
                    other => plain.push(other),
                }
            }
            plain
        })
        .filter(|line| line.contains(BOUND_LINE))
        .collect()
}

/// Assert that `line` holds each of `fields`, as `name=value` and whole.
fn holds_fields(line: &str, fields: &[&str]) {
    for field in fields {
        let held = match field.contains(' ') {
            true => line.contains(&format!(" {field}")),
            false => line.split(' ').any(|word| word == *field),
        };
        assert!(held, "{field} in {line}");
    }
}

/// The state root of `dir`.
pub(in crate::command) fn state_root(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("state")
}

/// What a start gives a test: the manager, where it publishes, what the witness found, and the
/// replay.
pub(in crate::command) type Started = (
    ConfigManager,
    Arc<Live>,
    WitnessStarted,
    Result<Replayed, CommandError>,
);

/// A start over `dir` at `now` in the order of the binary: the witness, the recovery, `before`
/// as the reconcile of the start, then the replay and its publish into `live`.
pub(in crate::command) fn started(
    dir: &tempfile::TempDir,
    now: i64,
    before: impl FnOnce(&ConfigManager),
) -> Started {
    started_with(dir, now, |manager| manager, before)
}

/// [`started`] of the server that `with` gives.
pub(in crate::command) fn started_with(
    dir: &tempfile::TempDir,
    now: i64,
    with: impl FnOnce(ConfigManager) -> ConfigManager,
    before: impl FnOnce(&ConfigManager),
) -> Started {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let manager = with(manager.with_live(Arc::clone(&live)));
    let witness = manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    before(&manager);
    let replayed = replay(&manager, &live, true);
    (manager, live, witness, replayed)
}

/// A generation that a process with no witness writes over `dir` at `now`, as a command of the
/// command line with the server stopped. The generation path judges there only a zone that the
/// generation lists as unmarked, so the next start meets every other zone as `write` left it, and
/// its serve gate judges it.
pub(in crate::command) fn offline(
    dir: &tempfile::TempDir,
    now: i64,
    write: impl FnOnce(&ConfigManager),
) {
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    write(&manager);
}

/// The replay of the start on the running revision, with a publish into `live` that lands where
/// `lands`, and fails as a crash before the publish where it does not.
pub(in crate::command) fn replay(
    manager: &ConfigManager,
    live: &Arc<Live>,
    lands: bool,
) -> Result<Replayed, CommandError> {
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| match lands {
            true => {
                live.publish(snapshot);
                Ok(())
            }
            false => Err(CommandError::Storage(state::StoreError::Refused {
                problem: String::from("the test stops the start before its publish"),
            })),
        })
}

/// Add the zone `label.test` at serial `serial` through a generation, as an edit of the
/// configuration root does.
pub(in crate::command) fn add_zone(manager: &ConfigManager, label: &str, serial: u32, now: i64) {
    let files = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
        content,
    };
    generation(
        manager,
        &format!("add-{label}-{now}"),
        Payload::Batch(vec![
            files(
                "zone.toml",
                format!("name = \"{label}.test\"\nkind = \"primary\"\n"),
            ),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.{label}.test. admin.{label}.test. \
                     ({serial} 3600 600 604800 300)\n@ IN NS ns.{label}.test.\n\
                     ns IN A 192.0.2.7\n"
                ),
            ),
        ]),
        now,
    );
}

/// The lowercased wire form of `text`.
pub(in crate::command) fn wire(text: &str) -> Vec<u8> {
    dns_proto::Name::from_text(text)
        .unwrap()
        .wire()
        .to_ascii_lowercase()
}

/// The rows of the witness of `dir`, with the server stopped.
fn rows_of(dir: &tempfile::TempDir) -> state::WitnessRows {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    store.read_all().unwrap()
}

/// The row of `apex` in `rows`.
fn row<'a>(rows: &'a state::WitnessRows, apex: &str) -> Option<&'a WitnessRow> {
    rows.rows.iter().find(|row| row.apex == wire(apex))
}

/// Serve `apex` signed in the witness of the node `dir`, by a decision that is settled, and leave
/// the decision `open` of its signing owed.
pub(in crate::command) fn signed_with_an_open_decision(
    dir: &tempfile::TempDir,
    apex: &str,
    open: &str,
) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let stands = row(&store.read_all().unwrap(), apex).unwrap().clone();
    let base = |serial, digest| {
        Some(state::BaseRow {
            serial,
            digest,
            digest_version: stands.digest_version,
        })
    };
    let next = Serial::new(stands.serial.value() + 1);
    let signed = state::SigningTarget {
        apex: stands.apex.clone(),
        zone_id: Some(String::from("example-test")),
        base: base(stands.serial, stands.digest),
        row: state::TargetRow::Signed(state::NewRow {
            serial: next,
            digest: [9; 32],
            digest_version: stands.digest_version,
            expire: 3_600,
        }),
        fact: state::SignedFact::Set,
        ends_hold: None,
        source: Some([1; 32]),
        key_before: None,
        key_after: Some([2; 32]),
        frames: None,
        permission: None,
        end: None,
        key_note: None,
        rollover: None,
        retired_name: None,
    };
    let goes = state::SigningTarget {
        base: base(next, Some([9; 32])),
        row: state::TargetRow::Stays,
        fact: state::SignedFact::End,
        source: None,
        key_before: Some([2; 32]),
        key_after: None,
        permission: Some(state::Permission::asked([3; 16])),
        ..signed.clone()
    };
    // The revision that the generation replaces.
    let before = state::SigningBasis {
        active: Some(1),
        ..state::SigningBasis::default()
    };
    let decide = |command: &str, kind, target| {
        let command = tadoru_core::CommandId::new(command).unwrap();
        let new = state::NewDecision {
            command: command.clone(),
            kind,
            targets: vec![target],
        };
        store.decide(&new, &before, UnixSeconds::new(NOW)).unwrap();
        command
    };
    let done = decide("signs", state::DecisionKind::Keys, signed);
    let settled = store
        .settle(
            &done,
            std::slice::from_ref(&stands.apex),
            &before,
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert!(settled.is_ended());
    let kind = state::DecisionKind::Generation {
        revision: 2,
        before: Some(1),
    };
    decide(open, kind, goes);
}

/// The stop of the zone `id` as `live` serves it: `None` where it is not in the set, and
/// `Some(None)` where it serves.
pub(in crate::command) fn stop_in(live: &Live, id: &str) -> Option<Option<String>> {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .map(|zone| zone.stopped().map(str::to_owned))
}

/// The serial and the digest of the zone `id` as `live` serves it.
fn served(live: &Live, id: &str) -> (u32, [u8; 32]) {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .map(|zone| (zone.soa().serial.value(), zone.digest().octets()))
        .expect("the zone is in the set")
}

/// The mark `witness_since` of `dir`.
fn mark_of(dir: &tempfile::TempDir) -> Option<i64> {
    ControlStore::open(&state_root(dir))
        .unwrap()
        .witness_since()
        .unwrap()
        .map(UnixSeconds::value)
}

/// The first start of this build seeds a row for each zone that serves, from its serial and its
/// digest, and writes the mark. A zone turned off serves nothing, and gets no row. The next start
/// finds the store marked and writes nothing: each row keeps its time.
#[test]
fn the_first_start_seeds_each_zone_that_serves_and_writes_the_mark() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 7, 110);
    let off = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/off-test/{name}")),
        content,
    };
    generation(
        &manager,
        "off",
        Payload::Batch(vec![
            off(
                "zone.toml",
                String::from("name = \"off.test\"\nkind = \"primary\"\nenabled = false\n"),
            ),
            off(
                "records.zone",
                ZONE_RECORDS.replace("example.test", "off.test"),
            ),
        ]),
        111,
    );
    drop(manager);
    let (manager, live, witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    // A release build keeps the serials part, which a build with debug assertions drops through the
    // hook `witness_dropped`, so only the debug build reads the first start; a release build reads
    // the unmarked state.
    let found = if cfg!(debug_assertions) {
        WitnessFound::First
    } else {
        WitnessFound::Unmarked
    };
    assert_eq!(witness.found, found);
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    let (_, digest) = served(&live, "other-test");
    drop(manager);
    let rows = rows_of(&dir);
    assert_eq!(rows.rows.len(), 2, "{rows:?}");
    let other = row(&rows, "other.test").expect("a row of other.test");
    assert_eq!(
        (other.first, other.serial, other.digest, other.state),
        (
            Serial::new(7),
            Serial::new(7),
            Some(digest),
            WitnessState::Served
        )
    );
    assert_eq!(other.zone_id.as_deref(), Some("other-test"));
    assert_eq!(other.served_at, UnixSeconds::new(NOW));
    assert_eq!(
        row(&rows, "example.test").map(|row| row.serial),
        Some(Serial::new(1))
    );
    assert!(row(&rows, "off.test").is_none());
    assert_eq!(mark_of(&dir), Some(NOW));

    let (manager, _live, witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(witness.found, WitnessFound::Marked);
    drop(manager);
    assert_eq!(rows_of(&dir), rows);
    assert_eq!(mark_of(&dir), Some(NOW));
}

/// The seed takes the serial that the zone serves after the replay of its journal, and not the
/// serial of its files. A zone that the replay stops gets no row.
#[test]
fn the_seed_takes_the_serial_of_the_replayed_journal() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let (head, _) = served(&live, "example-test");
    assert_ne!(head, 1, "the update moved the serial");
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "example.test").map(|row| row.serial),
        Some(Serial::new(head))
    );

    // A damaged journal stops its zone, which gets no row.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    assert_eq!(replayed.unwrap().stopped.len(), 1);
    assert!(matches!(stop_in(&live, "example-test"), Some(Some(_))));
    drop(manager);
    assert!(row(&rows_of(&dir), "example.test").is_none());
    assert_eq!(mark_of(&dir), Some(NOW));
}

/// A frozen zone serves, frozen, so the first start seeds its row at the serial that it serves.
#[test]
fn a_frozen_zone_gets_its_row_at_the_serial_that_it_serves() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .freeze(
            &zone::ZoneId::new("example-test").unwrap(),
            crate::command::tests::id("freeze-1"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(150),
        )
        .unwrap();
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    let frozen = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .map(|zone| zone.frozen().is_some());
    assert_eq!(frozen, Some(true), "the zone serves frozen");
    let (serial, digest) = served(&live, "example-test");
    drop(manager);
    let rows = rows_of(&dir);
    let seeded = row(&rows, "example.test").expect("a row of the frozen zone");
    assert_eq!(
        (seeded.first, seeded.serial, seeded.digest),
        (Serial::new(serial), Serial::new(serial), Some(digest))
    );
}

/// The seed and both gates write the zones of a whole set, so each takes the long slot of the
/// write queue: each calls `record_long`, and never `record`. The hook that counts the calls is
/// not in a build without debug assertions, so neither is this test.
#[cfg(debug_assertions)]
#[test]
fn the_seed_and_both_gates_write_as_long_writes() {
    let long = state::witness::whole_set_writes_for_tests;
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 7, 110);
    drop(manager);

    let before = long();
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(long() - before, 2, "the seed, one batch for each zone");

    let before = long();
    add_zone(&manager, "third", 3, NOW + 1);
    assert_eq!(long() - before, 1, "the gate of a generation");
    drop(manager);

    offline(&dir, NOW + 2, |manager| {
        add_zone(manager, "fourth", 4, NOW + 2);
    });
    let before = long();
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 3, |_| {});
    replayed.unwrap();
    assert_eq!(long() - before, 1, "the gate of a start");
    drop(manager);
    let rows = rows_of(&dir);
    assert!(row(&rows, "third.test").is_some(), "{rows:?}");
    assert!(row(&rows, "fourth.test").is_some(), "{rows:?}");
}

/// Where a first start stops, in the order of its steps. The seam of a failed write is not in a
/// build without debug assertions, so neither is this test.
#[cfg(debug_assertions)]
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// After the open of the witness, before the replay.
    AfterTheOpen,
    /// The write of the seed fails.
    SeedFails,
    /// The second batch of the seed fails, after the first, the row of `lab.test`, landed.
    LaterSeedBatchFails,
    /// After the seed, before the mark.
    BeforeTheMark,
    /// After the mark, before the publish.
    BeforeThePublish,
}

/// A fault at each step of the first start. The next start reconciles the store: it keeps each
/// row that the faulted start wrote, though a hand edit now serves the zone at a serial behind it
/// with other records, so no row goes back. It seeds the row of a zone that has none, with its
/// entry of `uncovered`, and writes the mark. A fault before the mark leaves no mark, and the
/// replay publishes nothing. Breaks: read a first file as a lost one, which holds the mark before
/// its seed, and leave a seed out of `uncovered`.
#[cfg(debug_assertions)]
#[test]
fn a_fault_at_each_step_of_the_first_start_leaves_a_store_that_the_next_start_reconciles() {
    for fault in [
        Fault::AfterTheOpen,
        Fault::SeedFails,
        Fault::LaterSeedBatchFails,
        Fault::BeforeTheMark,
        Fault::BeforeThePublish,
    ] {
        let (dir, manager, _live) = serving();
        add_zone(&manager, "lab", 1, 110);
        drop(manager);
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager
            .witness()
            .open_witness(UnixSeconds::new(NOW))
            .unwrap();
        manager.recover(UnixSeconds::new(NOW)).unwrap();
        match fault {
            Fault::AfterTheOpen => {}
            Fault::SeedFails => {
                manager
                    .witness_lock()
                    .as_ref()
                    .unwrap()
                    .store
                    .fail_next_write();
                assert!(replay(&manager, &live, true).is_err(), "{fault:?}");
            }
            Fault::LaterSeedBatchFails => {
                manager
                    .witness_lock()
                    .as_mut()
                    .unwrap()
                    .hooks
                    .fail_seed_batch = Some(1);
                assert!(replay(&manager, &live, true).is_err(), "{fault:?}");
            }
            Fault::BeforeTheMark => {
                manager
                    .witness_lock()
                    .as_mut()
                    .unwrap()
                    .hooks
                    .crash_before_mark = true;
                assert!(replay(&manager, &live, true).is_err(), "{fault:?}");
            }
            Fault::BeforeThePublish => {
                assert!(replay(&manager, &live, false).is_err(), "{fault:?}");
            }
        }
        assert_eq!(live.revision(), Live::NOTHING_PUBLISHED, "{fault:?}");
        drop(manager);
        let before = rows_of(&dir);
        let wrote = row(&before, "lab.test").cloned();
        if let Fault::LaterSeedBatchFails = fault {
            assert!(
                row(&before, "example.test").is_none(),
                "the batch that failed wrote nothing: {before:?}"
            );
        }
        let (rows, mark) = match fault {
            Fault::AfterTheOpen | Fault::SeedFails => (false, None),
            Fault::LaterSeedBatchFails | Fault::BeforeTheMark => (true, None),
            Fault::BeforeThePublish => (true, Some(NOW)),
        };
        assert_eq!(wrote.is_some(), rows, "{fault:?}");
        assert_eq!(mark_of(&dir), mark, "{fault:?}");

        // A hand edit serves the zone at serial 0, behind its row, with another record. A second
        // zone has no row.
        let (manager, live, witness, replayed) = started(&dir, NOW + 100, |manager| {
            let edited = "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. (0 3600 600 604800 300)\n\
                          @ IN NS ns.lab.test.\nns IN A 192.0.2.7\nwww IN A 192.0.2.80\n";
            generation(
                manager,
                "edit",
                Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/lab-test/records.zone"),
                    content: edited.to_string(),
                },
                NOW + 100,
            );
            add_zone(manager, "other", 9, NOW + 100);
        });
        replayed.unwrap();
        let expected = match fault {
            Fault::BeforeThePublish => WitnessFound::Marked,
            _ => WitnessFound::Unmarked,
        };
        assert_eq!(witness.found, expected, "{fault:?}");
        assert_eq!(stop_in(&live, "other-test"), Some(None), "{fault:?}");
        // A kept row moves the zone that the edit puts behind it: the generation of the edit moves
        // its serial in its text to serial 2, the next of the row, before it serves. A zone with no
        // row is seeded, and serves at 0.
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{fault:?}");
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 100)),
            [],
            "{fault:?}"
        );
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{fault:?}");
        let (serial, digest) = served(&live, "lab-test");
        drop(manager);
        let after = rows_of(&dir);
        let now = row(&after, "lab.test").unwrap();
        match &wrote {
            Some(wrote) => {
                assert_eq!(serial, 2, "{fault:?}");
                assert_eq!(
                    (now.first, now.serial, now.digest),
                    (Serial::new(1), Serial::new(2), Some(digest)),
                    "{fault:?}: the row moves ahead with the zone"
                );
                assert_ne!(wrote.digest, Some(digest), "{fault:?}");
            }
            None => {
                assert_eq!(serial, 0, "{fault:?}");
                assert_eq!(
                    (now.first, now.serial, now.digest),
                    (Serial::new(0), Serial::new(0), Some(digest)),
                    "{fault:?}"
                );
            }
        }
        // A marked store takes no seed: the serve gate writes that row, as the seed does.
        assert_eq!(
            row(&after, "other.test").map(|row| (row.first, row.serial)),
            Some((Serial::new(9), Serial::new(9))),
            "{fault:?}"
        );
        // Each row that the next start seeds stands in `uncovered`: its zone served before it.
        if !matches!(fault, Fault::BeforeThePublish) {
            for seeded in after
                .rows
                .iter()
                .filter(|now| !before.rows.iter().any(|was| was.apex == now.apex))
            {
                assert!(
                    after.uncovered.contains(&seeded.apex),
                    "{fault:?}: {:?}",
                    after.uncovered
                );
            }
        }
        let mark = match fault {
            Fault::BeforeThePublish => NOW,
            _ => NOW + 100,
        };
        assert_eq!(mark_of(&dir), Some(mark), "{fault:?}");
    }
}

/// A generation that the start publishes before its replay, as the reconcile of the start does,
/// publishes each zone whose row the start has yet to seed stopped, as it waits. The replay seeds
/// and publishes the zones serving. The wait does not outlive the start: the next generation
/// serves them too. Its control is a start that finds the store marked, which holds no zone back.
#[test]
fn a_generation_before_the_seed_publishes_each_zone_waiting_for_its_row() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let mut waiting = None;
    let (manager, live, _witness, replayed) = started(&dir, NOW, |manager| {
        add_zone(manager, "other", 9, NOW);
        let live = manager.live.as_ref().unwrap();
        waiting = Some([stop_in(live, "example-test"), stop_in(live, "other-test")]);
    });
    replayed.unwrap();
    for stop in waiting.unwrap() {
        let reason = stop.flatten().expect("the zone waits for its row");
        assert!(reason.starts_with("witness: "), "{reason}");
    }
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    assert_eq!(stop_in(&live, "other-test"), Some(None));
    add_zone(&manager, "third", 3, NOW + 1);
    assert_eq!(stop_in(&live, "other-test"), Some(None));
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    drop(manager);
    let rows = rows_of(&dir);
    assert!(row(&rows, "example.test").is_some() && row(&rows, "other.test").is_some());

    let mut held_back = None;
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 10, |manager| {
        add_zone(manager, "fourth", 4, NOW + 10);
        let live = manager.live.as_ref().unwrap();
        held_back = Some([stop_in(live, "example-test"), stop_in(live, "fourth-test")]);
    });
    replayed.unwrap();
    assert_eq!(held_back.unwrap(), [Some(None), Some(None)]);
    drop(manager);
}

/// A witness whose part is dropped from the state file, or whose part does not read, stops every
/// zone of the operator with `witness-history-lost`, a zone that a generation of the process makes
/// too, and the start logs the loss. The file moves aside in both cases: the part is lost beside
/// the mark `witness_since` of the ledger, which the salvage keeps. Its control is the same start
/// with the part in place.
#[cfg(debug_assertions)]
#[test]
fn a_lost_witness_stops_every_zone() {
    for loss in ["dropped", "damaged", "none"] {
        let (dir, manager, _live) = serving();
        add_zone(&manager, "other", 7, 110);
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let path = state_root(&dir).join(state::STATE_FILE);
        match loss {
            "dropped" => state::testing::witness_dropped(&state_root(&dir)).unwrap(),
            "damaged" => rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch("DELETE FROM store")
                .unwrap(),
            _ => {}
        }
        let mut outcome = None;
        let logged = crate::testing::logged(|| {
            outcome = Some(started(&dir, NOW + 100, |manager| {
                add_zone(manager, "third", 3, NOW + 100);
            }));
        });
        let (manager, live, witness, replayed) = outcome.unwrap();
        let replayed = replayed.unwrap();
        let lost = loss != "none";
        assert_eq!(witness.history_lost, lost, "{loss}");
        assert_eq!(
            logged.contains("the serial witness is lost, and every zone with no row stops"),
            lost,
            "{loss}: {logged}"
        );
        for id in ["example-test", "other-test", "third-test"] {
            let stop = stop_in(&live, id).unwrap();
            match lost {
                true => {
                    let reason = stop.unwrap_or_else(|| panic!("{loss}: {id} serves"));
                    assert!(reason.starts_with("witness-history-lost: "), "{reason}");
                    assert!(reason.contains("tadoru zone witness raise"), "{reason}");
                }
                false => assert_eq!(stop, None, "{loss}: {id}"),
            }
        }
        assert_eq!(replayed.stopped.len(), if lost { 3 } else { 0 }, "{loss}");
        // A generation of this process keeps them stopped, and stops the zone that it makes.
        add_zone(&manager, "fourth", 4, NOW + 101);
        for id in ["example-test", "fourth-test"] {
            assert_eq!(
                stop_in(&live, id).unwrap().is_some(),
                lost,
                "{loss}: {id} after a generation"
            );
        }
        drop(manager);
        let aside = state_root(&dir).join(format!("{}.damaged", state::STATE_FILE));
        assert_eq!(aside.exists(), loss != "none", "{loss}");
        if loss == "damaged" {
            assert!(matches!(witness.found, WitnessFound::Damaged { .. }));
        }
        // No start seeds a row in a store whose history is lost.
        assert_eq!(rows_of(&dir).rows.is_empty(), lost, "{loss}");
    }
}

/// A row past the bound stops the zone of its apex alone, with `witness-bound` and the way out.
/// The other zone serves. The hook of a hand edit is not in a build without debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_row_past_the_bound_stops_its_zone_alone() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 7, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut past = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    past.serial = past.first.plus(1 << 31);
    store.write_row_as_is(&past).unwrap();
    drop(store);
    let (manager, live, witness, replayed) = started(&dir, NOW + 100, |_| {});
    let replayed = replayed.unwrap();
    assert_eq!(witness.past_bound, 1);
    let reason = stop_in(&live, "example-test")
        .flatten()
        .expect("the zone is stopped");
    assert!(reason.starts_with("witness-bound: "), "{reason}");
    assert!(
        reason.contains(&format!("serial {}", past.serial)),
        "{reason}"
    );
    assert!(
        reason.contains("tadoru zone witness reset example.test"),
        "{reason}"
    );
    assert_eq!(stop_in(&live, "other-test"), Some(None));
    assert_eq!(replayed.stopped.len(), 1);
    drop(manager);
}

/// A fenced row stops the zone of its apex with `witness-fenced` and its way out, at the start and
/// through a later generation. The zone of another apex serves. The hook of a hand edit is not in
/// a build without debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_fenced_row_stops_its_zone_through_each_generation() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 7, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let fenced = WitnessRow {
        state: WitnessState::Fenced,
        ..row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone()
    };
    store.write_row_as_is(&fenced).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    assert_eq!(replayed.unwrap().stopped.len(), 1);
    for when in ["the start", "a generation"] {
        let reason = stop_in(&live, "example-test")
            .flatten()
            .unwrap_or_else(|| panic!("{when}: the zone serves"));
        assert!(reason.starts_with("witness-fenced: "), "{when}: {reason}");
        assert!(
            reason.contains("tadoru zone witness accept"),
            "{when}: {reason}"
        );
        assert_eq!(stop_in(&live, "other-test"), Some(None), "{when}");
        if when == "the start" {
            add_zone(&manager, "third", 3, NOW + 101);
        }
    }
    drop(manager);
}

/// A crash after step 1 of an `accept` leaves its audit row at `received`. Where the witness is
/// then lost, the start settles the row `unknown`, with its log line that names the command. Its
/// control, with the same file, settles `failed`.
#[cfg(debug_assertions)]
#[test]
fn a_crash_after_step_1_of_an_accept_then_a_lost_witness_settles_unknown() {
    for lose in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let command = [0x42; 16];
        {
            let control = ControlStore::open(&state_root(&dir)).unwrap();
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let read = store.read_all().unwrap();
            let old = row(&read, "example.test").unwrap();
            let content = WitnessContent {
                first: old.first,
                serial: old.serial,
                digest: old.digest,
                digest_version: old.digest_version,
                state: WitnessState::Served,
            };
            let intent = WitnessIntent {
                kind: WitnessCommandKind::Accept,
                rows: vec![IntendedRow {
                    apex: wire("example.test"),
                    old: Some(content),
                    new: Some(content),
                    stated: None,
                    quarantine: None,
                    stated_old: None,
                }],
                version: IntentVersion::Two,
            };
            control
                .record_witness_command(
                    command,
                    &intent,
                    "uid:0",
                    &store.file().unwrap(),
                    UnixSeconds::new(NOW + 1),
                )
                .unwrap();
        }
        if lose {
            state::testing::witness_dropped(&state_root(&dir)).unwrap();
        }
        let mut outcome = None;
        let logged = crate::testing::logged(|| {
            outcome = Some(started(&dir, NOW + 100, |_| {}));
        });
        let (manager, _live, witness, replayed) = outcome.unwrap();
        replayed.unwrap();
        let state = match lose {
            true => AuditState::Unknown,
            false => AuditState::Failed,
        };
        assert_eq!(
            witness
                .settled
                .iter()
                .map(|settled| (settled.command, settled.state))
                .collect::<Vec<_>>(),
            [(command, state)],
            "lose {lose}"
        );
        let line = match lose {
            true => "the start settled a command of the serial witness as unknown",
            false => "it did not land, so run it again",
        };
        let id = "42".repeat(16);
        assert!(
            logged
                .lines()
                .any(|logged| logged.contains(line) && logged.contains(&id)),
            "lose {lose}: {logged}"
        );
        drop(manager);
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        assert_eq!(
            control
                .witness_command(command)
                .unwrap()
                .map(|audit| audit.state),
            Some(state)
        );
    }
}

/// Write the rows of the audited `raise` of `example.test` to W `serial`, with the id `command`,
/// at `at`: step 1 into `control`, and step 2 into the witness of `dir`. It settles both where
/// `settle`, as step 3 does.
fn raised(
    dir: &tempfile::TempDir,
    control: &ControlStore,
    command: [u8; 16],
    serial: u32,
    at: i64,
    settle: bool,
) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let old = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    let writes = [state::WitnessWrite::Raise {
        row: WitnessRow {
            serial: Serial::new(serial),
            digest: None,
            ..old
        },
        head: state::FreezeHead::NotFrozen,
        stated_expire: None,
        stated_old: None,
    }];
    let intent = store
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(at))
        .unwrap();
    let audit = control
        .record_witness_command(
            command,
            &intent,
            "uid:0",
            &store.file().unwrap(),
            UnixSeconds::new(at),
        )
        .unwrap();
    store
        .record_command(&audit.applied_command(), &writes, UnixSeconds::new(at))
        .unwrap();
    if settle {
        control
            .settle_witness_command(command, AuditState::Applied, UnixSeconds::new(at))
            .unwrap();
        store
            .settle_applied(command, state::AppliedState::Applied, UnixSeconds::new(at))
            .unwrap();
    }
}

/// The start prunes each entry of `applied` that settled 30 days ago or more, and keeps a younger
/// one.
#[test]
fn the_start_prunes_the_entries_that_settled_long_ago() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let day = 86_400;
    {
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        raised(&dir, &control, [0x31; 16], 5, NOW - 31 * day, true);
        raised(&dir, &control, [0x29; 16], 6, NOW - 29 * day, true);
    }
    let (manager, _live, witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(witness.pruned, 1);
    assert!(witness.settled.is_empty());
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    assert!(store.applied([0x31; 16]).unwrap().is_none());
    assert!(store.applied([0x29; 16]).unwrap().is_some());
}

/// The start prunes each quarantine row whose deadline passed and whose apex has no witness row,
/// beside the prune of `applied`, so no such row holds a place of the quarantine. A raise writes
/// the row with the EXPIRE of the zone, 604,800 seconds. A row whose witness row stands stays past
/// its deadline; with that witness row deleted by hand, the next start prunes it. The control: a
/// row whose deadline is still ahead stays either way.
#[test]
fn the_start_prunes_the_quarantine_rows_whose_deadline_passed() {
    let day = 86_400;
    for (raised_at, pruned) in [(NOW - 8 * day, 1), (NOW - 6 * day, 0)] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        {
            let control = ControlStore::open(&state_root(&dir)).unwrap();
            raised(&dir, &control, [0x41; 16], 5, raised_at, true);
        }
        assert_eq!(rows_of(&dir).quarantine.len(), 1);
        let (manager, _live, witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        assert_eq!(
            witness.pruned_quarantine, 0,
            "a witness row stands: {raised_at}"
        );
        drop(manager);
        assert_eq!(rows_of(&dir).quarantine.len(), 1);
        rusqlite::Connection::open(state_root(&dir).join("state.sqlite"))
            .unwrap()
            .execute("DELETE FROM witness", [])
            .unwrap();
        let (manager, _live, witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        assert_eq!(witness.pruned_quarantine, pruned, "{raised_at}");
        drop(manager);
        assert_eq!(rows_of(&dir).quarantine.len(), 1 - pruned);
    }
}

/// An entry of `applied` left open, whose audit row is gone with its ledger, settles
/// `unknown` at the start with a line of its own: nothing says which rows its command intended.
/// Its control is an entry whose audit row stands, which settles `applied` with the line that
/// names its rows.
#[test]
fn an_open_entry_with_no_audit_row_settles_unknown_with_its_own_line() {
    for kept in [false, true] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let elsewhere = tempfile::tempdir().unwrap();
        let control = match kept {
            true => ControlStore::open(&state_root(&dir)).unwrap(),
            false => state::testing::control(elsewhere.path()).unwrap(),
        };
        raised(&dir, &control, [0x55; 16], 5, NOW + 1, false);
        drop(control);
        let mut outcome = None;
        let logged = crate::testing::logged(|| {
            outcome = Some(started(&dir, NOW + 100, |_| {}));
        });
        let (manager, _live, witness, replayed) = outcome.unwrap();
        replayed.unwrap();
        let state = match kept {
            true => AuditState::Applied,
            false => AuditState::Unknown,
        };
        assert_eq!(
            witness
                .settled
                .iter()
                .map(|settled| (settled.command, settled.state, settled.summary.is_some()))
                .collect::<Vec<_>>(),
            [([0x55; 16], state, kept)],
            "kept {kept}"
        );
        assert_eq!(
            logged.contains("its audit row is gone, so nothing says which rows"),
            !kept,
            "kept {kept}: {logged}"
        );
        drop(manager);
    }
}

/// A settle at a start that fails after another settle stood says so: the error names each
/// settle written before the failure, and the log line of each stands. The next start settles the
/// rest. The seam of a failed settle is not in a build without debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_settle_that_fails_halfway_names_the_settles_that_stand() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    {
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        // A crash after step 2: the audit row at received, and its entry open.
        raised(&dir, &control, [0x66; 16], 5, NOW + 1, false);
    }
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    // The audit row settles, and the settle of its entry fails.
    state::witness::fail_next_settle_for_tests();
    let error = manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 100))
        .unwrap_err();
    let WitnessStartError::Settle { settled, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(
        settled
            .iter()
            .map(|settled| (settled.command, settled.state))
            .collect::<Vec<_>>(),
        [([0x66; 16], AuditState::Applied)]
    );
    assert!(
        error
            .to_string()
            .contains("It settled 1 before the failure"),
        "{error}"
    );
    drop(manager);
    let control = ControlStore::open(&state_root(&dir)).unwrap();
    assert_eq!(
        control
            .witness_command([0x66; 16])
            .unwrap()
            .map(|audit| audit.state),
        Some(AuditState::Applied)
    );
    drop(control);
    let (manager, _live, witness, replayed) = started(&dir, NOW + 200, |_| {});
    replayed.unwrap();
    assert_eq!(
        witness
            .settled
            .iter()
            .map(|settled| (settled.command, settled.state))
            .collect::<Vec<_>>(),
        [([0x66; 16], AuditState::Applied)]
    );
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    assert_eq!(
        store
            .applied([0x66; 16])
            .unwrap()
            .map(|entry| entry.settled),
        Some(state::AppliedState::Applied)
    );
}

mod aside;
#[cfg(debug_assertions)]
mod commands;
mod converts;
mod copies;
mod copy_cells;
mod copy_channel;
mod copy_channel_asked;
mod copy_checks;
#[cfg(debug_assertions)]
mod copy_commands;
mod copy_committed;
mod copy_converts;
#[cfg(debug_assertions)]
mod copy_encrypted;
mod copy_journals;
#[cfg(debug_assertions)]
mod copy_lists;
mod copy_notifiers;
mod copy_over;
mod copy_rekey;
mod copy_reserve;
mod copy_stamps;
mod copy_start;
mod copy_steps;
mod copy_zonemd;
// The measure reads the peak of a child process from `/proc`, as the measures of a start do.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod copy_zonemd_measure;
mod cost;
mod crashes;
// The dry run reaches the seams of a crashed command, which build with debug assertions.
#[cfg(debug_assertions)]
mod dry_runs;
mod freeze;
mod gate;
pub(in crate::command) mod generation;
mod held_edits;
#[cfg(debug_assertions)]
mod lines;
// The lists apply strictly through `zone::testing`, which builds with debug assertions.
#[cfg(debug_assertions)]
mod move_lists;
mod moves;
mod open_change;
mod operator;
#[cfg(debug_assertions)]
mod raised;
mod restore_frozen;
// The tests of a restore reach the seams of a hand-written row and of a crashed command, which
// build with debug assertions.
#[cfg(debug_assertions)]
mod restored;
#[cfg(debug_assertions)]
pub(in crate::command) mod restores;
// The rows that a test of a rollback sets go through a seam that builds with debug assertions.
#[cfg(debug_assertions)]
mod offline;
#[cfg(debug_assertions)]
mod rollback_edges;
mod rollback_makes;
mod rollbacks;
// The commands of the witness at the root use the fixtures of `commands` and a seam of the witness,
// which build with debug assertions.
#[cfg(debug_assertions)]
mod root_commands;
mod root_loads;
mod root_revisions;
mod root_starts;
#[cfg(debug_assertions)]
mod signed;
#[cfg(debug_assertions)]
mod signed_statements;
#[cfg(debug_assertions)]
mod spent;
mod start;
mod stated;
mod statement_crashes;
mod statement_journals;
mod statement_lines;
mod statement_places;
mod statement_records;
mod statement_steps;
mod statements;
pub(in crate::command) mod sweeps;
#[cfg(debug_assertions)]
mod thaw_way_out;
mod thaws;
pub(in crate::command) mod waits;
mod writers;

/// The rows that the manager holds keep the mark of a spent history where W stays, as the store
/// keeps it, and drop it where W moves. The control: the row without a mark takes none.
#[test]
fn a_held_row_keeps_its_mark_where_its_serial_stays() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    let apex = wire("example.test");
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let written = held.rows.get(&apex).unwrap().clone();
    held.take_written([&written]);
    assert_eq!(held.rows.get(&apex).unwrap().spent_at, None);
    held.rows.get_mut(&apex).unwrap().spent_at = Some(UnixSeconds::new(NOW));
    held.take_written([&written]);
    assert_eq!(
        held.rows.get(&apex).unwrap().spent_at,
        Some(UnixSeconds::new(NOW))
    );
    let moved = WitnessRow {
        serial: written.serial.plus(1),
        ..written
    };
    held.take_written([&moved]);
    assert_eq!(held.rows.get(&apex).unwrap().spent_at, None);
}
