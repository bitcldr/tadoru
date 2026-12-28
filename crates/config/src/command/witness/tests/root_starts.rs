//! The start of a local root: the copy on the disk read by the rules of a root with the records of
//! its signer, verified as `require`, judged by the serial witness and counted with the set that
//! the start serves, the generation and the token that the start sets, the sweep, and the move
//! aside that the walk asks for.

use dns_proto::{Name, RData};
use zone::copy::{CopyMark, RootRecords};
#[cfg(debug_assertions)]
use zone_store::secondary_copies::AsideStep;
use zone_store::secondary_copies::{Checked, damaged_path, path};

use super::copies::*;
use super::root_loads::*;
use super::*;
use crate::command::CommandError;
use crate::command::copies::root::RootAside;
use crate::command::copies::{LoadRefused, hooks};
use settings::local_root_state::RootUse;

/// The mark of a copy that a load verified.
pub(super) const VERIFIED: CopyMark = CopyMark::Verified {
    scheme: zone::zonemd::Scheme::Simple,
    algorithm: zone::zonemd::HashAlgorithm::Sha384,
};

/// The records of a signer at the root, in the generic form: its key, the signature over its SOA
/// and its NSEC.
const SIGNER: &str = ". 172800 IN DNSKEY \\# 8 0101030803010001\n\
    . 86400 IN RRSIG \\# 23 00060800000151806A00000069000000303900ABABABAB\n\
    . 86400 IN NSEC \\# 14 03434F4D00000722000000000380\n";

/// The copy of the root at `serial` with `lines` and the records of a signer, and a ZONEMD record
/// whose digest holds.
pub(super) fn verified_root(serial: u32, lines: &str) -> RootRecords {
    let unsigned = root_of(serial, &format!("{SIGNER}{lines}"));
    let digest = zone::zonemd::simple_digest(
        &Name::root(),
        unsigned.received(),
        zone::zonemd::HashAlgorithm::Sha384,
    );
    let hex: String = digest.iter().map(|octet| format!("{octet:02X}")).collect();
    root_of(
        serial,
        &format!("{SIGNER}{lines}. 86400 IN ZONEMD {serial} 1 1 {hex}\n"),
    )
}

/// [`verified_root`] with a digest of its ZONEMD record that does not hold.
pub(super) fn broken_root(serial: u32) -> RootRecords {
    let wrong = "3C".repeat(48);
    root_of(
        serial,
        &format!("{SIGNER}. 86400 IN ZONEMD {serial} 1 1 {wrong}\n"),
    )
}

/// `copy` put in place for the local root by hand under `state_root`, transferred at `now` with
/// the deadline `expires`, marked `mark`, as a run before left it.
pub(super) fn root_left(
    state_root: &std::path::Path,
    copy: &RootRecords,
    (now, expires): (i64, i64),
    mark: CopyMark,
) {
    zone_store::secondary_copies::stage(
        state_root,
        copy.id(),
        copy,
        source(),
        at(now),
        at(expires),
        mark,
    )
    .unwrap()
    .install()
    .unwrap();
}

/// A revision `name` at `now` that a process with no witness and the kind of a local root writes
/// over `dir`, with the server stopped.
pub(super) fn root_offline(dir: &tempfile::TempDir, name: &str, payload: Payload, now: i64) {
    let writer = ConfigManager::open(&roots_of(dir)).unwrap();
    writer.recover(UnixSeconds::new(now)).unwrap();
    crate::command::hand_edit::uncheck_hand_edits();
    generation(&writer, name, payload, now);
}

/// The primary `example.test` and the local root `root` from 192.0.2.53 under a `server.toml`
/// that walks from the root, written with the server stopped. No start ran yet.
pub(super) fn root_dir() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    drop(manager);
    let revision = Payload::Batch(vec![root_meta(&["192.0.2.53"], ""), server_toml(RECURSE)]);
    root_offline(&dir, "local-root", revision, NOW + 10);
    dir
}

/// A start over `dir` at `now` of a build that takes a local root, with its witness, and `before`
/// given the manager after its recovery.
pub(super) fn start_root_with(
    dir: &tempfile::TempDir,
    now: i64,
    before: impl FnOnce(&ConfigManager),
) -> (ConfigManager, Arc<Live>) {
    let (manager, live) = opened_with(dir, now, |manager| manager);
    before(&manager);
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

pub(super) fn start_root(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    start_root_with(dir, now, |_| {})
}

/// Stop the server of `manager`, and start it again over `dir` at `now`.
fn restart_root(
    dir: &tempfile::TempDir,
    manager: ConfigManager,
    now: i64,
) -> (ConfigManager, Arc<Live>) {
    drop(manager);
    start_root(dir, now)
}

/// The row of `.` on the disk of `dir` changed by `change`, written as it is, with the server
/// stopped.
#[cfg(debug_assertions)]
fn change_root_row(dir: &tempfile::TempDir, change: impl FnOnce(WitnessRow) -> WitnessRow) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let rows = store.read_all().unwrap();
    let row = row(&rows, ".").unwrap().clone();
    store.write_row_as_is(&change(row)).unwrap();
}

/// A start with a signed copy on the disk takes it into the book with every record of its signer
/// as the variant of its type, the deadline of `secondary.checked`, the next generation, the token
/// of the revision, the cell of its records, and the row that it needs. No zone of the set is at
/// the root. Break: the start reads the copy as the copy of a secondary, which refuses a signed
/// copy.
#[test]
fn a_start_with_a_copy_takes_it_with_its_signer_records() {
    let dir = root_dir();
    let copy = verified_root(5, &root_lines(1));
    let state_root = state_root(&dir);
    root_left(&state_root, &copy, (NOW, NOW + i64::from(WEEK)), VERIFIED);
    let later = at(NOW + 2 * i64::from(WEEK));
    let checked = Checked::new(copy.serial(), at(NOW + 50), later, source());
    zone_store::secondary_copies::write_checked(&state_root, &root_id(), &checked).unwrap();
    let (manager, live) = start_root(&dir, NOW + 100);
    let state = live.local_root();
    let held = state.copy().expect("the start took the copy");
    assert_eq!(**held.records(), copy);
    let data: Vec<&RData<'_>> = held
        .records()
        .received()
        .map(|record| &record.rdata)
        .collect();
    assert!(data.iter().any(|data| matches!(data, RData::Dnskey(_))));
    assert!(data.iter().any(|data| matches!(data, RData::Rrsig(_))));
    assert!(data.iter().any(|data| matches!(data, RData::Nsec(_))));
    assert_eq!(held.deadline().at(), later);
    // The copy of the local root holds no line of the transport, so it reads as over TCP.
    assert_eq!(
        held.stamp().over(),
        zone::copy::StoredOver::Known(zone::copy::CopyOver::Tcp)
    );
    assert!(held.start().is_some());
    assert_eq!(held.generation(), state.generation());
    assert_eq!(state.generation().value(), 1);
    assert_eq!(state.since(), live.snapshot().revision);
    assert_eq!(state.usage(), RootUse::Usable);
    assert_eq!(live.record_reserve().get(), copy.received_len());
    assert!(
        live.snapshot()
            .zones
            .iter()
            .all(|zone| !zone.apex().is_root())
    );
    assert_eq!(root_row(&manager).unwrap().serial, copy.serial());
}

/// A start adds one to the generation of the book: after a revision, a start again in the same
/// process gives a generation strictly above the one before. Break: the start sets the generation
/// to 1.
#[test]
fn a_start_adds_one_to_the_generation() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = start_root(&dir, NOW + 100);
    generation(
        &manager,
        "note",
        crate::command::journal::updates::tests::note(),
        NOW + 200,
    );
    let before = live.local_root().generation();
    replay(&manager, &live, true).unwrap();
    let after = live.local_root();
    assert!(
        after.generation() > before,
        "{before:?} {:?}",
        after.generation()
    );
    assert_eq!(after.copy().unwrap().generation(), after.generation());
}

/// A start books the copy of a local root that is off, and of one under a server that forwards,
/// with that use. A revision back to a usable local root moves the generation, and the copy stays.
/// Break: the start skips a local root that the walk cannot use.
#[test]
fn a_start_books_the_copy_of_a_zone_that_is_off_or_forwards() {
    for (case, payload) in [
        ("off", root_meta_now(&["192.0.2.53"], "enabled = false\n")),
        ("forward", server_toml("resolution = \"forward\"\n")),
    ] {
        let dir = root_dir();
        root_offline(&dir, case, payload, NOW + 20);
        root_left(
            &state_root(&dir),
            &verified_root(5, ""),
            (NOW, NOW + i64::from(WEEK)),
            VERIFIED,
        );
        let (manager, live) = start_root(&dir, NOW + 100);
        let state = live.local_root();
        let usage = match case {
            "off" => RootUse::Off,
            _ => RootUse::Forwarding,
        };
        assert_eq!(state.usage(), usage, "{case}");
        assert_eq!(
            state.copy().map(|held| held.serial().value()),
            Some(5),
            "{case}"
        );
        let back = Payload::Batch(vec![
            root_meta_now(&["192.0.2.53"], ""),
            server_toml(RECURSE),
        ]);
        crate::command::hand_edit::uncheck_hand_edits();
        generation(&manager, "usable", back, NOW + 200);
        let after = live.local_root();
        assert_eq!(after.usage(), RootUse::Usable, "{case}");
        assert_eq!(
            after.generation().value(),
            state.generation().value() + 1,
            "{case}"
        );
        assert_eq!(
            after.copy().map(|held| held.serial().value()),
            Some(5),
            "{case}"
        );
    }
}

/// What the start left of the copy of the local root: whether the book holds one, whether
/// `secondary.zone` and `secondary.zone.damaged` stand, and the cell of its records.
fn left(dir: &tempfile::TempDir, live: &Live) -> (bool, bool, bool, usize) {
    let state_root = state_root(dir);
    (
        live.local_root().copy().is_some(),
        path(&state_root, &root_id()).exists(),
        damaged_path(&state_root, &root_id()).exists(),
        live.record_reserve().get(),
    )
}

/// A start with a copy whose ZONEMD digest fails moves it to `secondary.zone.damaged` with a
/// warning, whatever its mark, and the book holds no copy: here a copy that no build marked
/// verified. Break: the verdict of a secondary, under which such a copy serves doubted.
#[test]
fn a_start_with_a_copy_whose_digest_fails_moves_it_aside() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &broken_root(5),
        (NOW, NOW + i64::from(WEEK)),
        CopyMark::Off,
    );
    let mut started = None;
    let logs = crate::testing::logged(|| started = Some(start_root(&dir, NOW + 100)));
    let (_manager, live) = started.unwrap();
    assert_eq!(left(&dir, &live), (false, false, true, 0));
    assert!(logs.contains("fails its ZONEMD verification"), "{logs}");
}

/// A start with a copy that holds no ZONEMD record moves it aside, because a local root always
/// requires one. Break: a copy with no ZONEMD record goes on.
#[test]
fn a_start_with_a_copy_with_no_zonemd_moves_it_aside() {
    let dir = root_dir();
    let bare = root_of(5, SIGNER);
    root_left(
        &state_root(&dir),
        &bare,
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (_manager, live) = start_root(&dir, NOW + 100);
    assert_eq!(left(&dir, &live), (false, false, true, 0));
}

/// A start whose move aside of a copy that fails its digest fails at the rename takes no copy,
/// and the start goes on with the copy where it stands. Break: the book takes the copy where the
/// move aside fails.
#[cfg(debug_assertions)]
#[test]
fn a_start_whose_move_aside_fails_takes_no_copy() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &broken_root(5),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (_manager, live) = start_root_with(&dir, NOW + 100, |_| {
        zone_store::secondary_copies::fail_next_set_aside_at(AsideStep::Rename);
    });
    assert_eq!(left(&dir, &live), (false, true, false, 0));
}

/// A start over the file of a secondary that stood at the id before, at the apex of that zone,
/// does not read it as a root: the file goes aside, and the book holds no copy. Break: the move
/// aside of a copy that does not read left out.
#[test]
fn a_start_over_the_file_of_an_earlier_secondary_moves_it_aside() {
    let dir = root_dir();
    copy_left_until(
        &state_root(&dir),
        &root_id(),
        &copy_of(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        CopyMark::Off,
    );
    let (_manager, live) = start_root(&dir, NOW + 100);
    assert_eq!(left(&dir, &live), (false, false, true, 0));
}

/// A start with a copy past its deadline takes it with its deadline in the past, so the walk does
/// not use it until a check that works. Break: the copy past its deadline left out.
#[test]
fn a_start_with_a_copy_past_its_deadline_takes_it_expired() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + 50),
        VERIFIED,
    );
    let (_manager, live) = start_root(&dir, NOW + 100);
    let state = live.local_root();
    let held = state.copy().expect("the start took the copy");
    assert_eq!(held.deadline().at(), at(NOW + 50));
    assert!(held.deadline().expired(at(NOW + 100)));
}

/// A start with a copy behind the row of `.` takes no copy and keeps the file, and the row stays.
/// Break: the witness not asked at the start.
#[test]
fn a_start_with_a_copy_behind_the_row_takes_no_copy_and_keeps_the_file() {
    let dir = root_dir();
    let state_root = state_root(&dir);
    root_left(
        &state_root,
        &verified_root(6, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, _live) = start_root(&dir, NOW + 100);
    let row = root_row(&manager).unwrap();
    root_left(
        &state_root,
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = restart_root(&dir, manager, NOW + 200);
    assert_eq!(left(&dir, &live), (false, true, false, 0));
    assert_eq!(root_on_disk(&manager), Some(5));
    assert_eq!(root_row(&manager), Some(row));
}

/// A start with a copy that a stop of the witness at the root refuses, here a fenced row, takes no
/// copy and keeps the file. So does a copy at the serial of the row with other records. Break: the
/// start takes the copy where the witness stops it.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_a_stopped_witness_or_same_serial_takes_no_copy() {
    let dir = root_dir();
    let state_root = state_root(&dir);
    root_left(
        &state_root,
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, _live) = start_root(&dir, NOW + 100);
    drop(manager);
    change_root_row(&dir, |row| WitnessRow {
        state: WitnessState::Fenced,
        ..row
    });
    let mut started = None;
    let logs = crate::testing::logged(|| started = Some(start_root(&dir, NOW + 200)));
    let (manager, live) = started.unwrap();
    assert_eq!(left(&dir, &live), (false, true, false, 0));
    assert!(logs.contains("the serial witness refuses it"), "{logs}");
    drop(manager);
    change_root_row(&dir, |row| WitnessRow {
        state: WitnessState::Served,
        ..row
    });
    let (manager, live) = start_root(&dir, NOW + 300);
    assert!(live.local_root().copy().is_some());
    let other = verified_root(5, &root_lines(1));
    root_left(&state_root, &other, (NOW, NOW + i64::from(WEEK)), VERIFIED);
    let (_manager, live) = restart_root(&dir, manager, NOW + 400);
    assert_eq!(left(&dir, &live), (false, true, false, 0));
}

/// A crash after the rename of a load leaves the new copy on the disk with the row of the copy
/// before. The next start takes the new copy and writes its row. Break: the row of a copy that the
/// start takes left out.
#[test]
fn a_start_after_a_crash_after_the_rename_takes_the_copy_and_writes_its_row() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = start_root(&dir, NOW + 100);
    hooks::crash_next_load_after(hooks::Step::Source);
    let crashed = load_root(&manager, &live, verified_root(6, ""), NOW + 200);
    assert!(matches!(crashed, Err(LoadRefused::Stopping)), "{crashed:?}");
    assert_eq!(root_row(&manager).unwrap().serial, Serial::new(5));
    let (manager, live) = restart_root(&dir, manager, NOW + 300);
    assert_eq!(live.local_root().copy().unwrap().serial(), Serial::new(6));
    assert_eq!(root_row(&manager).unwrap().serial, Serial::new(6));
}

/// A start with nothing changed writes no row: the next write of the witness fails before the
/// start, and the start takes the copy all the same, so it wrote nothing. The failure is still
/// armed after it, and the next load meets it. Break: `Same` with nothing to raise writes a row.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_nothing_changed_writes_no_row() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, _live) = start_root(&dir, NOW + 100);
    drop(manager);
    let (manager, live) = start_root_with(&dir, NOW + 200, fail_next_row);
    assert!(live.local_root().copy().is_some());
    let next = load_root(&manager, &live, verified_root(6, ""), NOW + 300);
    assert!(matches!(next, Err(LoadRefused::Row(_))), "{next:?}");
}

/// A start whose row of `.` holds a smaller largest EXPIRE than the copy needs raises it before
/// the publish, at the same serial and digest. Test 12 is its control. Break: `Same` with a row to
/// raise writes nothing.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_larger_clamps_raises_the_row() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, _live) = start_root(&dir, NOW + 100);
    let row = root_row(&manager).unwrap();
    drop(manager);
    change_root_row(&dir, |row| WitnessRow {
        max_expire: Some(100),
        ..row
    });
    let (manager, _live) = start_root(&dir, NOW + 200);
    let raised = root_row(&manager).unwrap();
    assert_eq!(raised.max_expire, Some(WEEK));
    assert_eq!((raised.serial, raised.digest), (row.serial, row.digest));
}

/// A zone `fill.test` of `hosts` addresses beside its SOA, its NS and the address of its server.
fn filler(hosts: usize) -> zone::Zone {
    let lines: String = (0..hosts)
        .map(|host| {
            format!(
                "h{host} IN A 10.{}.{}.{}\n",
                host >> 16,
                (host >> 8) & 255,
                host & 255
            )
        })
        .collect();
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n{lines}"
    );
    let id = zone::ZoneId::new("fill-test").unwrap();
    zone::Zone::read(id, Name::from_text("fill.test").unwrap(), &text).unwrap()
}

/// A start over `dir` at `now` of a build that takes a local root, with `between` given the
/// snapshot of the running revision once it is built, before the replay of the start reads it.
fn start_root_between(
    dir: &tempfile::TempDir,
    now: i64,
    between: impl FnOnce(&mut settings::Unserved),
) -> (ConfigManager, Arc<Live>) {
    let (manager, live) = opened_with(dir, now, |manager| manager);
    let running = manager.generations.current().unwrap().unwrap();
    let mut snapshot = manager.snapshot_of(running).unwrap();
    between(&mut snapshot);
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    (manager, live)
}

/// The room that the set of the revision leaves below the bound in the test of the budget.
const ROOM: usize = 40;

/// A start with a copy ahead of its row and past the budget of the set that the start serves, the
/// copy of a secondary in it, takes no copy, writes no row of `.`, and keeps the file. The set of
/// the revision has room for the copy of the root alone, so only a count over the set with the
/// copy of the secondary refuses it. Breaks: the row written before the count, and the count over
/// the set before the copies of the secondaries.
#[test]
fn a_start_past_the_combined_budget_takes_no_copy_and_keeps_the_witness() {
    let dir = root_dir();
    root_offline(&dir, "secondary", copy_meta(&["192.0.2.53"]), NOW + 20);
    let state_root = state_root(&dir);
    let lines: String = (0..8)
        .map(|at| format!("t{at}.copy.test. 300 IN TXT \"{at}\"\n"))
        .collect();
    copy_left_until(
        &state_root,
        &copy_id(),
        &copy_of(5, &lines),
        (NOW, NOW + i64::from(WEEK)),
        CopyMark::Off,
    );
    let (manager, live) = start_root_between(&dir, NOW + 100, |snapshot| {
        let mut zones: Vec<zone::Zone> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .cloned()
            .collect();
        zones.extend(big_zones().iter().take(9).cloned());
        let held: usize = zones.iter().map(|zone| zone.holds().count()).sum();
        zones.push(filler(zone::MAX_SET_RECORDS - held - ROOM - 3));
        snapshot.zones = zone::Zones::unchecked(zones, zone::Served::Locally).unwrap();
        let root = verified_root(5, &root_lines(ROOM - 8));
        assert_eq!(root.received_len(), ROOM);
        root_left(&state_root, &root, (NOW, NOW + i64::from(WEEK)), VERIFIED);
    });
    assert!(manager.zones().held_copy(&copy_id()).is_some());
    assert_eq!(left(&dir, &live), (false, true, false, 0));
    assert!(root_row(&manager).is_none());
}

/// A start whose row of `.` fails is refused, as for a row of a secondary. A first start with no
/// copy seeds the witness, so the failure meets the row of the copy and nothing else. Break: the
/// start passes over a failed row.
#[cfg(debug_assertions)]
#[test]
fn a_start_whose_row_fails_is_refused() {
    let dir = root_dir();
    drop(start_root(&dir, NOW + 50));
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = opened_with(&dir, NOW + 100, |manager| manager);
    fail_next_row(&manager);
    let refused = replay(&manager, &live, true);
    assert!(
        matches!(
            &refused,
            Err(CommandError::Storage(state::StoreError::Failed { operation, .. }))
                if *operation == "writing the serial witness of the copy of the local root at a start"
        ),
        "{refused:?}"
    );
    assert!(live.local_root().copy().is_none());
}

/// The sweep of a start keeps the files of the local root of the revision, and deletes them once
/// a revision deleted the local root: the control of a zone that left. Break: the id of the local
/// root left out of the files that the sweep keeps.
#[test]
fn the_sweep_of_a_start_keeps_the_files_of_the_local_root() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = start_root(&dir, NOW + 100);
    assert!(left(&dir, &live).1);
    drop(manager);
    root_offline(&dir, "root-gone", root_deleted(), NOW + 200);
    let (_manager, live) = start_root(&dir, NOW + 300);
    assert_eq!(left(&dir, &live), (false, false, false, 0));
}

/// The move aside that the walk asks for matches the copy that the start took at its serial and
/// its generation: the book drops it, the cell goes to 0, the generation stays, and the file goes
/// to `secondary.zone.damaged`. A call with another serial or another generation answers `NotHeld`
/// and keeps the copy, and so does a call for a copy that a load put in the book. Breaks: the
/// compare of the serial, of the generation, and of a copy of the start left out.
#[test]
fn set_aside_root_moves_the_copy_of_its_serial_and_generation_and_empties_the_book() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = start_root(&dir, NOW + 100);
    let generation = live.local_root().generation();
    let id = root_id();
    let five = Serial::new(5);
    let other = manager
        .zones()
        .set_aside_root(&id, Serial::new(6), generation);
    assert_eq!(other.unwrap(), RootAside::NotHeld);
    generation_after(&manager, &live, NOW + 150);
    let later = live.local_root().generation();
    assert_ne!(later, generation);
    let stale = manager.zones().set_aside_root(&id, five, later);
    assert_eq!(stale.unwrap(), RootAside::NotHeld);
    assert!(left(&dir, &live).0);
    let moved = manager.zones().set_aside_root(&id, five, generation);
    assert_eq!(moved.unwrap(), RootAside::Moved(true));
    assert_eq!(left(&dir, &live), (false, false, true, 0));
    assert_eq!(live.local_root().generation(), later);

    load_root(&manager, &live, verified_root(6, ""), NOW + 200).unwrap();
    let loaded = live.local_root().generation();
    let refused = manager.zones().set_aside_root(&id, Serial::new(6), loaded);
    assert_eq!(refused.unwrap(), RootAside::NotHeld);
    assert!(live.local_root().copy().is_some());
}

/// A full transfer of the copy that the start took is `Current`, and the book then holds it as a
/// copy that a load took: the move aside of a copy of the start at its serial and its new
/// generation answers `NotHeld`, and the files and the cell stay. Break: `Current` keeps the start
/// of the copy.
#[test]
fn a_current_load_of_the_copy_of_the_start_is_no_copy_of_the_start() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = start_root(&dir, NOW + 100);
    assert!(live.local_root().copy().unwrap().start().is_some());
    let loaded = load_root(&manager, &live, verified_root(5, ""), NOW + 200);
    assert_eq!(
        loaded.unwrap(),
        crate::command::copies::root::RootLoaded::Current {
            serial: Serial::new(5)
        }
    );
    let state = live.local_root();
    let held = state.copy().unwrap();
    assert!(held.start().is_none());
    let before = left(&dir, &live);
    assert_eq!((before.0, before.1, before.2), (true, true, false));
    let refused = manager
        .zones()
        .set_aside_root(&root_id(), Serial::new(5), held.generation());
    assert_eq!(refused.unwrap(), RootAside::NotHeld);
    assert_eq!(left(&dir, &live), before);
}

/// The move aside matches the copy that the start took, and moves the file only where its header
/// names that serial: a load cut short after its rename leaves the copy of another serial on the
/// disk, which stays, and the book drops its copy alone. Break: the move of whatever copy stands
/// on the disk.
#[test]
fn set_aside_root_keeps_the_copy_of_another_serial_on_the_disk() {
    let dir = root_dir();
    root_left(
        &state_root(&dir),
        &verified_root(5, ""),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let (manager, live) = start_root(&dir, NOW + 100);
    let generation = live.local_root().generation();
    hooks::fail_next_load_at(hooks::Step::Check);
    let failed = load_root(&manager, &live, verified_root(6, ""), NOW + 200);
    assert!(matches!(failed, Err(LoadRefused::Check(_))), "{failed:?}");
    assert_eq!(root_on_disk(&manager), Some(6));
    let moved = manager
        .zones()
        .set_aside_root(&root_id(), Serial::new(5), generation);
    assert_eq!(moved.unwrap(), RootAside::Moved(false));
    assert_eq!(left(&dir, &live), (false, true, false, 0));
    assert_eq!(root_on_disk(&manager), Some(6));
}

/// A revision that moves the generation of the local root and keeps its copy: one that names
/// other sources and then the source before.
fn generation_after(manager: &ConfigManager, live: &Live, now: i64) {
    let before = live.local_root().generation();
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        manager,
        "moved",
        root_meta_now(&["192.0.2.54", "192.0.2.53"], ""),
        now,
    );
    assert!(live.local_root().generation() > before);
}
