//! A renewal with a real key, from its first read to what a start finds after it.

use std::time::{Duration, SystemTime};

use signer::{KeyFile, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, StoredKey};
use tadoru_core::{Clock, CommandId, CommandState};
use zone::signed_file::Change;

use super::*;
use crate::command::ConfigManager;
use crate::command::journal::record_recovery::tests::{applied_change, crashed_after_its_frame};
use crate::command::signing::guard::tests::{at as answers, id, word};
use crate::command::signing::lost::tests::Keys;
use crate::command::signing::start::hooks::UNREAD;
use crate::command::signing::start::tests::{Fixture, state_of};
use crate::command::witness::tests::NOW;
use crate::command::witness::tests::sweeps::{clock_that, clock_with};
use crate::generation::pointer_sync::fail_pointer_sync_for_tests;

mod looks;
mod open;
mod updates;

const APEX: &str = "example.test";
const DAY: u64 = 24 * 60 * 60;
const T0: u64 = NOW as u64 + 60;

/// The octets of a key file of `example.test` with one new key.
fn key_octets(revision: u64) -> Vec<u8> {
    let key = StoredKey::generate(
        NewKeyAlgorithm::EcdsaP256Sha256,
        KeyRole::Csk,
        RolloverState::Active,
    )
    .unwrap();
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256.into();
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    let file = KeyFile::new(revision, &apex, algorithm, KeyMode::Csk, vec![key]).unwrap();
    let held = tempfile::NamedTempFile::new().unwrap();
    file.write_to(held.as_file()).unwrap();
    std::fs::read(held.path()).unwrap()
}

/// A server that runs on `fixture`, with its key file.
struct Run {
    manager: ConfigManager,
    live: Arc<Live>,
}

impl Run {
    fn of(fixture: &Fixture, keys: Option<&Vec<u8>>) -> Self {
        let (manager, live) = fixture.start().unwrap();
        let files = Keys::default();
        let files = match keys {
            Some(octets) => files.loading(&id(), octets.clone()),
            None => files,
        };
        Self {
            manager: files.given(manager),
            live,
        }
    }

    fn renew(&self, wall: u64) -> Renewed {
        self.renew_by(wall, Clock::Synchronized)
    }

    fn renew_by(&self, wall: u64, gate: Clock) -> Renewed {
        let (_dir, clock) = clock_with(wall, gate);
        self.manager.zones().renew_signatures(&id(), &clock)
    }

    /// Try what an earlier renewal left open, and give the zones that lost a file.
    fn settle(&self) -> Vec<ZoneId> {
        self.manager.zones().settle_signed_versions()
    }

    /// The serial of the version that serves, or the first word of a stop.
    fn serves(&self) -> Result<u32, String> {
        let says = answers(&self.live, APEX);
        match says == "serves" {
            true => Ok(self.zone().served_soa().serial.value()),
            false => Err(String::from(word(&says))),
        }
    }

    fn zone(&self) -> Zone {
        let zones = self.live.snapshot().zones.clone();
        zones
            .iter()
            .find(|zone| *zone.id() == id())
            .unwrap()
            .clone()
    }

    fn store(&self, call: impl FnOnce(&state::SerialWitness)) {
        let held = self.manager.witness_lock();
        let done = held.as_ref().unwrap().on_signing(None, |store, _| {
            call(store);
            Ok(())
        });
        done.unwrap();
    }
}

fn moved(renewed: &Renewed) -> u32 {
    match renewed {
        Renewed::Moved { serial } => serial.value(),
        other => panic!("{other:?}"),
    }
}

/// The first renewal signs the zone: the row, the file and the answer name one version. A second
/// one writes nothing, and the version serves after a restart. Once half of the days are gone, each
/// signature is a new one, and the serial moves by one.
/// Breaks: the row does not move. The version is not published. The hook of a publication does not
/// run. A renewal that finds nothing due
/// makes a version.
#[test]
fn a_renewal_signs_a_zone_and_then_only_what_is_due() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let mut run = Run::of(&fixture, Some(&keys));
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tells = Arc::clone(&told);
    run.manager = run
        .manager
        .with_zones_commit(Box::new(move |zones: &Arc<Zones>| {
            let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
            tells.lock().unwrap().push(zone.served_soa().serial.value());
        }));
    assert_eq!(run.serves(), Err(String::from(Zone::WAITS_FOR_SIGNATURE)));
    let before = fixture.serial();
    let first = moved(&run.renew(T0));
    assert_eq!(first, before + 1);
    assert_eq!(*told.lock().unwrap(), [first]);
    assert_eq!(run.serves(), Ok(first));
    assert_eq!(fixture.serial(), first);
    assert_eq!(fixture.files(), (true, false));
    assert_eq!(run.zone().source_digest(), fixture.zone.source_digest());

    let (octets, row) = (fixture.octets(), fixture.row());
    let again = run.renew(T0 + DAY);
    assert!(matches!(again, Renewed::Same), "{again:?}");
    assert!(fixture.octets() == octets);
    assert_eq!(fixture.row(), row);
    drop(run);

    let run = Run::of(&fixture, Some(&keys));
    assert_eq!(run.serves(), Ok(first));
    let later = T0 + 20 * DAY;
    assert_eq!(moved(&run.renew(later)), first + 1);
    assert_eq!(run.serves(), Ok(first + 1));
    assert_eq!(fixture.files(), (true, false));
    // Each signature ends the most days from now, so none of the old ones is left.
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(later);
    let times = run.zone().signature_times(at).unwrap();
    assert_eq!(times.earliest_end, at + Duration::from_secs(30 * DAY));
}

/// Each refusal leaves the files, the row and the answer as they were.
/// Breaks: the key is not compared. The gate of the clock is not asked. The room is not asked before
/// the first signature. The zone with a stop goes on.
#[test]
fn a_renewal_that_is_refused_writes_nothing() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = moved(&run.renew(T0));
    drop(run);
    let later = T0 + 20 * DAY;
    let (octets, row) = (fixture.octets(), fixture.row());
    let other = key_octets(2);
    for case in ["key", "no key", "clock", "back", "pointer", "room"] {
        let keys = match case {
            "key" => Some(&other),
            "no key" => None,
            _ => Some(&keys),
        };
        let run = Run::of(&fixture, keys);
        let renewed = match case {
            "clock" => run.renew_by(later, Clock::Wrong),
            "back" => run.renew_by(T0 - DAY, Clock::Unconfirmed),
            "room" => {
                let served = run.zone().served_count();
                let reserve = run.live.record_reserve();
                reserve.set(zone::MAX_SET_RECORDS - served + 1);
                run.renew(later)
            }
            "pointer" => {
                fail_pointer_sync_for_tests(true);
                let renewed = run.renew(later);
                fail_pointer_sync_for_tests(false);
                renewed
            }
            _ => run.renew(later),
        };
        let is_right = match case {
            "key" => matches!(renewed, Renewed::Refused(NotRenewed::KeyChanged)),
            "no key" => matches!(renewed, Renewed::Refused(NotRenewed::NoKeys)),
            "pointer" => matches!(renewed, Renewed::Waits(_)),
            "room" => matches!(renewed, Renewed::Refused(NotRenewed::NoRoom(_))),
            _ => matches!(renewed, Renewed::Refused(NotRenewed::Clock(_))),
        };
        assert!(is_right, "{case}: {renewed:?}");
        assert_eq!(run.serves(), Ok(serial), "{case}");
        assert!(fixture.octets() == octets, "{case}");
        assert_eq!(fixture.row(), row, "{case}");
    }

    // The start could not read a prepared version, so the zone stopped. Only a restart ends that.
    fixture.prepare(4, Change::Renewal);
    let octets = fixture.octets();
    UNREAD.with(|unread| unread.set(Some(Which::Next)));
    let run = Run::of(&fixture, Some(&keys));
    UNREAD.with(|unread| unread.set(None));
    let renewed = run.renew(later);
    let Renewed::Refused(NotRenewed::Stopped(why)) = &renewed else {
        panic!("{renewed:?}");
    };
    assert!(why.ends_with("then restart the server"), "{why}");
    assert!(run.serves().is_err());
    assert!(fixture.octets() == octets);
    assert_eq!(fixture.row(), row);
    drop(run);
    let run = Run::of(&fixture, Some(&keys));
    assert_eq!(moved(&run.renew(later)), serial + 1);
}

/// The clock steps between the run and the look at the write of the row. A large step refuses
/// by itself, back and forward. A small one back refuses where a signature that the version keeps
/// then begins later than now. Nothing is written, and the file of the call goes.
/// Breaks: the time of the run does not go to the last look. The times of the signatures are
/// not compared at the last look.
#[test]
fn a_clock_that_steps_in_a_run_writes_nothing() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = moved(&run.renew(T0));
    let row = fixture.row();
    // With no committed file each run makes a version, and it keeps each signature that is not due.
    // They begin an hour before `T0`, so one minute before this time.
    std::fs::remove_file(fixture.path(Which::Committed)).unwrap();
    let (due, kept) = (T0 + 20 * DAY, T0 - 60 * 60 + 60);
    for (case, wall, then) in [
        ("back", due, due - 600),
        ("forward", due, due + 600),
        ("a little back", kept, kept - 120),
    ] {
        let looks = std::sync::atomic::AtomicUsize::new(0);
        // Each look takes two samples: the one of the first turn, of the run, of the second turn and
        // of the write.
        let reads = move |wall| match looks.fetch_add(1, Ordering::SeqCst) < 6 {
            true => wall,
            false => then,
        };
        let (_dir, clock) = clock_that(Clock::Synchronized, wall, reads);
        let renewed = run.manager.zones().renew_signatures(&id(), &clock);
        let is_right = match (&renewed, case) {
            (Renewed::Refused(NotRenewed::Clock(NoSigning::Held(_))), "back")
            | (Renewed::Refused(NotRenewed::Clock(NoSigning::Moved(_))), "forward") => true,
            (Renewed::Refused(NotRenewed::NotMade(NotMade::Times)), case) => {
                case == "a little back"
            }
            _ => false,
        };
        assert!(is_right, "{case}: {renewed:?}");
        assert_eq!(run.serves(), Ok(serial), "{case}");
        assert_eq!(fixture.files(), (false, false), "{case}");
        assert_eq!(fixture.row(), row, "{case}");
        assert_eq!(run.live.record_reserve().pending(), 0, "{case}");
    }
    assert_eq!(moved(&run.renew(kept)), serial + 1);
    assert_eq!(fixture.files(), (true, false));
}

/// A write of the row that failed can be on the disk or not. The zone serves what it served, and
/// the next call asks the disk: a row that moved publishes the version, and one that did not lets
/// the file go. A stop of the server between the two gives the same.
/// Breaks: the version is published at once. What was not proven goes. A failed write counts as
/// one that wrote nothing.
#[test]
fn a_row_with_no_known_end_is_proven_first() {
    for landed in [true, false] {
        for by in ["renewal", "settle", "restart"] {
            let fixture = Fixture::new();
            let keys = key_octets(1);
            let run = Run::of(&fixture, Some(&keys));
            let serial = moved(&run.renew(T0));
            let later = T0 + 20 * DAY;
            run.store(|store| match landed {
                true => store.fail_next_write_after_commit(),
                false => store.fail_next_write(),
            });
            let renewed = run.renew(later);
            assert!(
                matches!(renewed, Renewed::Waits(_)),
                "{landed}, {by}: {renewed:?}"
            );
            assert_eq!(run.serves(), Ok(serial), "{landed}, {by}");
            assert_eq!(fixture.files(), (true, true), "{landed}, {by}");

            let run = match by {
                "renewal" => {
                    let next = run.renew(later);
                    match landed {
                        true => assert!(matches!(next, Renewed::Same), "{by}: {next:?}"),
                        false => assert_eq!(moved(&next), serial + 1, "{by}"),
                    }
                    run
                }
                "settle" => {
                    assert!(run.settle().is_empty());
                    run
                }
                _ => {
                    drop(run);
                    Run::of(&fixture, Some(&keys))
                }
            };
            let after = match landed || by == "renewal" {
                true => serial + 1,
                false => serial,
            };
            assert_eq!(run.serves(), Ok(after), "{landed}, {by}");
            assert_eq!(fixture.serial(), after, "{landed}, {by}");
            assert_eq!(fixture.files(), (true, false), "{landed}, {by}");
        }
    }
}

/// A version that waits for its row counts in the memory until it serves or goes. Once it serves, the
/// zone before it counts.
/// Breaks: the share goes back with the renewal. The zone before is not counted.
#[test]
fn a_version_that_waits_for_its_row_is_counted() {
    for landed in [true, false] {
        let fixture = Fixture::new();
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        moved(&run.renew(T0));
        // The zone with no signature counts while it is kept, and nobody reads it after that.
        let kept = run.manager.admission.used();
        let zone = run.zone();
        let denial = zone.overrides().signing().unwrap().denial();
        let shape = KeyFile::read_from(zone.apex(), &mut &keys[..])
            .unwrap()
            .shape();
        let nothing = zone::sign::Holding {
            records: 0,
            parts: 0,
        };
        let charge = zone.signed_size(&shape, denial).room(nothing).keeps as u128;
        assert!(charge > 0);
        run.store(|store| match landed {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        });
        let renewed = run.renew(T0 + 20 * DAY);
        assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
        let waits = run.manager.admission.used();
        assert!(waits > kept, "{landed}");
        assert!(run.settle().is_empty());
        let after = run.manager.admission.used();
        match landed {
            // The room of the version was for more: its signatures, and what it adds to the memory.
            true => assert_eq!(after - kept, charge),
            false => assert_eq!(after, kept),
        }
    }
}

/// Where the row names a version that this server did not write, the zone stops with both serials
/// and the way out, and the prepared file stays. A later renewal does not go on.
/// Break: the row counts as the one from before.
#[test]
fn a_row_that_another_writer_moved_stops_the_zone() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = moved(&run.renew(T0));
    let row = fixture.row();
    run.store(state::SerialWitness::fail_next_write);
    assert!(matches!(run.renew(T0 + 20 * DAY), Renewed::Waits(_)));
    let octets = fixture.octets();
    let foreign = Serial::new(serial + 7);
    let revision = run.manager.generations.current().unwrap().unwrap().value();
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    let read = KeyFile::read_from(&apex, &mut &keys[..]).unwrap();
    let key = *read.identity().octets();
    let write = SignedServe {
        apex: row.apex.clone(),
        zone_id: String::from(id().as_str()),
        base: Some(state::BaseRow {
            serial: row.serial,
            digest: row.digest,
            digest_version: row.digest_version,
        }),
        row: state::NewRow {
            serial: foreign,
            digest: [7; 32],
            digest_version: row.digest_version,
            expire: 604_800,
        },
        key,
        judged_in: Some(revision),
    };
    let held = run.manager.witness_lock();
    let done = held
        .as_ref()
        .unwrap()
        .on_signing(Some(revision), |store, basis| {
            store.serve_signed(&[write], basis, UnixSeconds::new(NOW + 60))
        });
    drop(held);
    done.unwrap();

    let renewed = run.renew(T0 + 20 * DAY);
    let Renewed::Refused(NotRenewed::Stopped(why)) = &renewed else {
        panic!("{renewed:?}");
    };
    assert!(why.contains(&foreign.to_string()), "{why}");
    assert!(
        why.contains(&format!("wrote {} over {serial}", serial + 1)),
        "{why}"
    );
    assert!(why.ends_with("then restart the server"), "{why}");
    let stop = String::from(crate::command::signing::start::STOP_FILES);
    assert_eq!(run.serves(), Err(stop.clone()));
    let again = run.renew(T0 + 20 * DAY);
    assert!(
        matches!(again, Renewed::Refused(NotRenewed::Stopped(_))),
        "{again:?}"
    );
    assert_eq!(run.serves(), Err(stop));
    assert!(fixture.octets() == octets);
}

/// A version that cannot get its name serves, and the name follows once the way is free, also after
/// a restart: a file that the row names never goes. A generation that ran while the row waited
/// changes the zone in memory and not the version.
/// Breaks: the version waits for its name. The version of the older source is published. A renewal
/// deletes the file that the row names.
#[test]
fn a_version_serves_while_its_name_waits() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    run.store(state::SerialWitness::fail_next_write_after_commit);
    assert!(matches!(run.renew(T0), Renewed::Waits(_)));
    let path = fixture.path(Which::Committed);
    std::fs::create_dir(&path).unwrap();
    let edit = crate::command::Payload::Batch(
        [
            ("zone.toml", "name = \"other.test\"\nkind = \"primary\"\n"),
            (
                "records.zone",
                "$TTL 300\n@ IN SOA ns admin 9 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.9\n",
            ),
        ]
        .map(|(file, content)| crate::command::Payload::CreateFile {
            path: format!("zones/other-test/{file}").into(),
            content: String::from(content),
        })
        .to_vec(),
    );
    let edit = crate::command::tests::command("edit", edit);
    let made = run.manager.submit(edit, UnixSeconds::new(NOW + 90));
    made.unwrap();
    // The zone is built again with another rule for its transfers.
    let key = dns_proto::Name::from_text("key.test").unwrap();
    let rules = zone::TransferRule::with_keys(Vec::new(), vec![key]);
    let rules = zone::TransferRules::new(vec![rules.unwrap()]);
    let zone = run.zone();
    let overrides = zone.overrides().clone().with_transfer(rules.clone());
    let set = run
        .live
        .snapshot()
        .zones
        .with_zone(zone.with_overrides(overrides));
    run.live.publish_zones(Arc::new(set.unwrap()), |_| {});

    assert!(run.settle().is_empty());
    assert_eq!(run.serves(), Ok(fixture.serial()));
    assert_eq!(run.zone().overrides().transfer(), rules.as_ref());
    assert_eq!(fixture.files(), (true, true));
    let renewed = run.renew(T0);
    assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
    drop(run);
    let run = Run::of(&fixture, Some(&keys));
    let named = std::fs::read(fixture.path(Which::Next)).unwrap();
    for wall in [T0, T0 + 20 * DAY] {
        assert_eq!(run.serves(), Ok(fixture.serial()));
        let renewed = run.renew(wall);
        assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
        assert!(std::fs::read(fixture.path(Which::Next)).unwrap() == named);
    }
    std::fs::remove_dir(&path).unwrap();
    assert!(matches!(run.renew(T0), Renewed::Same));
    assert_eq!(fixture.files(), (true, false));
}

/// What stands at `signed.next`: a renewal that no row names goes, and so does the version of the
/// last frame, which the new version has. A damaged file goes aside. One of another zone, of a later
/// build or of another change stays, with the zone as it was. So does one that did not read, and a
/// renewal whose row has no proof, until the next call.
/// Breaks: each case taken as the first one. The file goes before the proof of the row.
#[test]
fn a_file_that_stands_is_judged_first() {
    for case in [
        "renewal",
        "damaged",
        "decision",
        "frame",
        "older frame",
        "foreign",
        "later build",
        "unread",
        "unproven",
    ] {
        let fixture = Fixture::new();
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        let serial = moved(&run.renew(T0));
        let change = match case {
            "decision" => Change::Decision {
                command: String::from("signs"),
            },
            "frame" => fixture.frame.clone(),
            "older frame" => match fixture.frame.clone() {
                Change::Journal {
                    journal,
                    sequence,
                    checksum,
                    command,
                } => Change::Journal {
                    journal,
                    sequence: sequence - 1,
                    checksum,
                    command,
                },
                other => other,
            },
            _ => Change::Renewal,
        };
        fixture.prepare(4, change);
        let next = fixture.path(Which::Next);
        let mut octets = std::fs::read(&next).unwrap();
        match case {
            "damaged" => octets.truncate(20),
            // The form of the file comes after its eight octets of magic.
            "later build" => octets[9] += 1,
            "foreign" => {
                std::fs::remove_file(&next).unwrap();
                let header = fixture.prepare_of_another(Change::Renewal);
                octets = std::fs::read(&next).unwrap();
                assert_ne!(header.apex(), run.zone().apex());
            }
            _ => {}
        }
        std::fs::write(&next, &octets).unwrap();
        match case {
            "unread" => UNREAD.with(|unread| unread.set(Some(Which::Next))),
            "unproven" => run.store(state::SerialWitness::fail_next_write),
            _ => {}
        }
        let renewed = run.renew(T0 + 20 * DAY);
        UNREAD.with(|unread| unread.set(None));
        let goes = matches!(case, "renewal" | "damaged" | "frame");
        match case {
            "renewal" | "damaged" | "frame" => assert_eq!(moved(&renewed), serial + 1, "{case}"),
            "foreign" | "later build" => assert!(
                matches!(renewed, Renewed::Refused(NotRenewed::File(_))),
                "{renewed:?}"
            ),
            _ => assert!(matches!(renewed, Renewed::Waits(_)), "{case}: {renewed:?}"),
        }
        assert_eq!(run.serves(), Ok(serial + u32::from(goes)), "{case}");
        assert_eq!(fixture.files(), (true, !goes), "{case}");
        assert_eq!(fixture.aside(), usize::from(case == "damaged"), "{case}");
        if !goes {
            assert!(std::fs::read(&next).unwrap() == octets, "{case}");
        }
        if matches!(case, "unread" | "unproven") {
            assert_eq!(moved(&run.renew(T0 + 20 * DAY)), serial + 1, "{case}");
            assert_eq!(fixture.files(), (true, false), "{case}");
        }
    }
}

/// A command and a change of records whose frame waits for a signature end with the version that has
/// it, and not at the start before.
/// Breaks: the renewal ends nothing. The start gives the change up for the next one.
#[test]
fn a_renewal_ends_what_waited_for_its_version() {
    let (fixture, (key, change)) =
        Fixture::left_by(|manager| crashed_after_its_frame(manager, "k1"));
    let command = tadoru_core::CommandId::new("u1").unwrap();
    fixture.leave_received(&command);
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let states = |run: &Run| [&command, &change].map(|id| state_of(&run.manager, id));
    assert_eq!(states(&run), [CommandState::Received; 2]);
    let (_, why) = run.manager.owed_barrier(&id()).unwrap();
    assert!(
        why.contains("for a signed zone with its next signed version"),
        "{why}"
    );
    moved(&run.renew(T0));
    assert_eq!(states(&run), [CommandState::Activated; 2]);
    assert!(run.manager.owed_barrier(&id()).is_none());
    let row = run
        .manager
        .control
        .stored_record_change(&key, UnixSeconds::new(NOW))
        .unwrap()
        .unwrap();
    let is_pending = matches!(row.result(), state::RecordResult::Pending { .. });
    assert!(!is_pending, "{row:?}");
}

/// A change of records that is settled, with its command at `received`, waits as long as the zone
/// does. The version that has it ends the command, and so does a start that serves the zone.
/// Breaks: the start holds it for the next one. It ends while the zone waits.
#[test]
fn a_settled_change_ends_with_the_version_of_its_zone() {
    let (fixture, command) = Fixture::left_by(|manager| applied_change(manager, "k1"));
    fixture.leave_received(&command);
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    assert_eq!(state_of(&run.manager, &command), CommandState::Received);
    assert!(run.manager.owed_barrier(&id()).is_some());
    moved(&run.renew(T0));
    assert_eq!(state_of(&run.manager, &command), CommandState::Activated);
    assert!(run.manager.owed_barrier(&id()).is_none());
    drop(run);

    fixture.leave_received(&command);
    let run = Run::of(&fixture, Some(&keys));
    assert!(run.serves().is_ok());
    assert_eq!(state_of(&run.manager, &command), CommandState::Activated);
    assert!(run.manager.owed_barrier(&id()).is_none());
}

/// While a row waits, each set leaves the room of its version: a generation that needs that room is
/// refused, and the version then serves.
/// Breaks: nothing is left free. Only one version counts. The version needs its own room twice.
#[test]
fn a_version_that_waits_for_its_row_keeps_its_room() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let before = run.zone().served_count();
    run.store(state::SerialWitness::fail_next_write_after_commit);
    assert!(matches!(run.renew(T0), Renewed::Waits(_)));
    let reserve = run.live.record_reserve();
    let pending = reserve.pending();
    assert!(pending > 0);
    {
        // Each version that waits counts, and only so many wait at one time.
        let applying = run.manager.hold_for(Purpose::Write).unwrap();
        let unsettled = applying.locked().unsettled();
        let work = unsettled.of(&id()).unwrap();
        let other = |at: usize| ZoneId::new(&format!("other-{at}")).unwrap();
        unsettled.put(&other(1), Some(work.clone()));
        assert_eq!(unsettled.records_but(None), 2 * pending);
        assert_eq!(unsettled.records_but(Some(&id())), pending);
        for at in 2..crate::command::signing::unsettled::MOST_ROWS {
            assert!(unsettled.takes_a_row(), "{at}");
            unsettled.put(&other(at), Some(work.clone()));
        }
        assert!(!unsettled.takes_a_row());
        for at in 1..crate::command::signing::unsettled::MOST_ROWS {
            unsettled.put(&other(at), None);
        }
    }
    // The set and the version then fill the most records of a set, to the last one.
    reserve.set(zone::MAX_SET_RECORDS - before - pending);
    let create = |file: &str, content: &str| crate::command::Payload::CreateFile {
        path: format!("zones/other-test/{file}").into(),
        content: String::from(content),
    };
    let records =
        "$TTL 300\n@ IN SOA ns admin 9 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.9\n";
    let batch = vec![
        create("zone.toml", "name = \"other.test\"\nkind = \"primary\"\n"),
        create("records.zone", records),
    ];
    let edit = |name| {
        let payload = crate::command::Payload::Batch(batch.clone());
        let edit = crate::command::tests::command(name, payload);
        run.manager.submit(edit, UnixSeconds::new(NOW + 90))
    };
    // The save proves the row first, and the store does not answer yet.
    run.store(state::SerialWitness::fail_next_write);
    let refused = edit("edit").unwrap_err().to_string();
    assert!(refused.contains("waits for the write"), "{refused}");
    assert!(run.settle().is_empty());
    assert_eq!(run.serves(), Ok(fixture.serial()));
    assert_eq!(run.zone().served_count(), before + pending);
    assert_eq!(reserve.pending(), 0);
    reserve.set(0);
    edit("again").unwrap();
}

/// A version whose row did not move goes, and nothing has its serial then. The next one has a serial
/// past each one that the row and the last frame had.
/// Break: the serial counts from the records of the zone and not from the row.
#[test]
fn a_serial_after_a_version_that_went_is_past_the_row() {
    let keys = key_octets(1);
    for has_frame in [false, true] {
        let fixture = match has_frame {
            true => Fixture::left_by(|manager| crashed_after_its_frame(manager, "k1")).0,
            false => Fixture::new(),
        };
        let run = Run::of(&fixture, Some(&keys));
        let source = run.zone().soa().serial.value();
        assert!(source <= fixture.serial());
        let mut wall = T0;
        if !has_frame {
            // Each of these moves the row away from the serial of the records.
            for _ in 0..3 {
                moved(&run.renew(wall));
                wall += 20 * DAY;
            }
        }
        let before = fixture.serial();
        for _ in 0..2 {
            run.store(state::SerialWitness::fail_next_write);
            assert!(matches!(run.renew(wall), Renewed::Waits(_)));
            assert!(run.settle().is_empty());
            assert_eq!(fixture.serial(), before);
            assert!(!fixture.files().1);
        }
        let serial = moved(&run.renew(wall));
        assert_eq!(serial, before + 1, "{has_frame}");
        assert_eq!(fixture.serial(), serial);
        assert_eq!(moved(&run.renew(wall + 20 * DAY)), serial + 1);
    }
}

/// Random steps: renewals at later times, writes of the row that fail before or after their commit,
/// a pointer that does not sync, a try of what waits, and restarts. After each one, no serial goes
/// back, one serial has one content, and the zone serves the version of its row or, while the row
/// waits, the one before. A last restart serves the version of the row.
/// Breaks: a version whose write failed is served at once, or its serial is used for another one
/// after the row moved.
#[test]
fn no_order_of_faults_takes_a_serial_back() {
    let keys = key_octets(1);
    let mut faults = [0_usize; 3];
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
        let mut draw = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let fixture = Fixture::new();
        let mut run = Run::of(&fixture, Some(&keys));
        let mut wall = T0;
        let mut contents = std::collections::BTreeMap::new();
        let (mut last_row, mut last_served) = (fixture.serial(), 0);
        let mut steps = Vec::new();
        for _ in 0..14 {
            let step = draw(6);
            steps.push(step);
            match step {
                0 | 1 => {
                    wall += draw(20) * DAY;
                    if let Renewed::Moved { serial } = run.renew(wall) {
                        assert!(serial.value() > last_row, "{seed}, {steps:?}");
                    }
                }
                2 => {
                    wall += 20 * DAY;
                    run.store(state::SerialWitness::fail_next_write);
                    faults[0] += usize::from(matches!(run.renew(wall), Renewed::Waits(_)));
                }
                3 => {
                    wall += 20 * DAY;
                    run.store(state::SerialWitness::fail_next_write_after_commit);
                    faults[1] += usize::from(matches!(run.renew(wall), Renewed::Waits(_)));
                }
                4 => {
                    fail_pointer_sync_for_tests(true);
                    faults[2] += usize::from(matches!(run.renew(wall), Renewed::Waits(_)));
                    fail_pointer_sync_for_tests(false);
                    assert!(run.settle().is_empty());
                }
                _ => {
                    drop(run);
                    run = Run::of(&fixture, Some(&keys));
                }
            }
            let row = fixture.serial();
            assert!(row >= last_row, "{seed}, {steps:?}");
            last_row = row;
            match run.serves() {
                Ok(serial) => {
                    let is_in_order = (last_served..=row).contains(&serial);
                    assert!(is_in_order, "{seed}, {steps:?}: {serial}");
                    let digest = run.zone().digest();
                    let first = *contents.entry(serial).or_insert(digest);
                    assert_eq!(first, digest, "{seed}, {steps:?}");
                    last_served = serial;
                }
                Err(_) => assert_eq!(last_served, 0, "{seed}, {steps:?}"),
            }
        }
        drop(run);
        let run = Run::of(&fixture, Some(&keys));
        if last_served > 0 {
            assert_eq!(run.serves(), Ok(fixture.serial()), "{seed}, {steps:?}");
        }
        moved(&run.renew(wall + 40 * DAY));
        assert_eq!(run.serves(), Ok(fixture.serial()), "{seed}, {steps:?}");
    }
    assert!(faults.iter().all(|count| *count > 0), "{faults:?}");
}
