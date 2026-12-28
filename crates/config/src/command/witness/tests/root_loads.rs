//! The load of the copy of a local root (`ZonesHandle::load_root`): the files, the row and the
//! book that a load writes with no set of zones published, the refusals of the serial witness and
//! of the budget of the set, in that order, the held zones in the budget, and a failure at each
//! step that writes. The revisions, the checks and the watch are in `root_revisions.rs`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::copies::*;
use super::*;
use crate::command::copies::root::{RootLoad, RootLoaded};
use crate::command::copies::{AskHolds, CopyTransfer, LoadRefused, hooks};
use zone::copy::RootRecords;

pub(super) fn root_id() -> zone::ZoneId {
    zone::ZoneId::new("root").unwrap()
}

/// The source of the local root, as its `zone.toml` names it.
pub(super) fn source() -> SocketAddr {
    "192.0.2.53:53".parse().unwrap()
}

/// The mark of a copy of the root, which the caller verified.
const VERIFIED: zone::copy::CopyMark = zone::copy::CopyMark::Verified {
    scheme: zone::zonemd::Scheme::Simple,
    algorithm: zone::zonemd::HashAlgorithm::Sha384,
};

/// The `zone.toml` of the local root `root` that copies from `primaries`.
pub(super) fn root_meta(primaries: &[&str], lines: &str) -> Payload {
    let list: Vec<String> = primaries.iter().map(|text| format!("\"{text}\"")).collect();
    Payload::CreateFile {
        path: std::path::PathBuf::from("zones/root/zone.toml"),
        content: format!(
            "name = \".\"\nkind = \"local_root\"\nprimaries = [{}]\n{lines}",
            list.join(", ")
        ),
    }
}

/// The change of the `zone.toml` of the local root to `primaries` and `lines`.
pub(super) fn root_meta_now(primaries: &[&str], lines: &str) -> Payload {
    let Payload::CreateFile { path, content } = root_meta(primaries, lines) else {
        unreachable!("root_meta creates a file");
    };
    Payload::ReplaceFile { path, content }
}

/// The delete of the local root.
pub(super) fn root_deleted() -> Payload {
    Payload::DeleteFile {
        path: std::path::PathBuf::from("zones/root/zone.toml"),
    }
}

/// The `server.toml` of a server that walks from the root and validates.
pub(super) const RECURSE: &str = "resolution = \"recurse\"\n";

/// The change of `server.toml` to `content`.
pub(super) fn server_toml(content: &str) -> Payload {
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("server.toml"),
        content: content.to_owned(),
    }
}

/// The primary `example.test`, started at `NOW + 100` with the witness seeded by a build that takes
/// a local root, then a revision at `NOW + 110` that adds the local root `root` from 192.0.2.53, with a
/// `server.toml` that walks from the root.
pub(super) fn rooted() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    rooted_with(|manager| manager)
}

/// [`rooted`], with `takes` given the manager before its witness opens.
pub(super) fn rooted_with(
    takes: impl FnOnce(ConfigManager) -> ConfigManager,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live) = opened_with(&dir, NOW + 100, takes);
    replay(&manager, &live, true).unwrap();
    generation(
        &manager,
        "local-root",
        Payload::Batch(vec![root_meta(&["192.0.2.53"], ""), server_toml(RECURSE)]),
        NOW + 110,
    );
    assert_eq!(
        live.local_root().usage(),
        settings::local_root_state::RootUse::Usable
    );
    (dir, manager, live)
}

/// The copy of the root at `serial` that holds `lines` beside its SOA, its NS, the delegation of
/// `com.` and the address of its server. Each line names its owner in full.
pub(super) fn root_of(serial: u32, lines: &str) -> RootRecords {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         . 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. {serial} 1800 900 604800 86400\n\
         . 518400 IN NS a.root-servers.net.\ncom. 172800 IN NS ns.com.\n\
         ns.com. 172800 IN A 192.0.2.53\n{lines}"
    );
    RootRecords::read(root_id(), &text).unwrap().1
}

/// `count` records of `TXT` under `com.`.
pub(super) fn root_lines(count: usize) -> String {
    (0..count)
        .map(|at| format!("t{at}.com. 300 IN TXT \"{at}\"\n"))
        .collect()
}

/// The load of `copy` from `from`, transferred at `now`, with the token that `live` holds now.
pub(super) fn root_load_from(
    manager: &ConfigManager,
    live: &Live,
    copy: RootRecords,
    from: SocketAddr,
    now: i64,
) -> RootLoad {
    let digest = copy.digest();
    let staged = zone_store::secondary_copies::stage(
        &manager.roots.state.path,
        &copy.id().clone(),
        &copy,
        from,
        at(now),
        at(now + i64::from(WEEK)),
        VERIFIED,
    )
    .unwrap();
    RootLoad {
        id: copy.id().clone(),
        since: live.local_root().since(),
        records: copy,
        digest,
        staged,
        from,
        transferred: at(now),
        transfer: CopyTransfer::Whole,
        deadline: Instant::now() + Duration::from_secs(600),
        expire: None,
        holds: Box::new(|| AskHolds::Holds),
    }
}

/// Load the copy `copy` of the root from its source at `now`.
pub(super) fn load_root(
    manager: &ConfigManager,
    live: &Live,
    copy: RootRecords,
    now: i64,
) -> Result<RootLoaded, LoadRefused> {
    let load = root_load_from(manager, live, copy, source(), now);
    manager
        .zones()
        .load_root(load, UnixSeconds::new(now))
        .map(|committed| *committed.done())
}

/// The serial of the `secondary.zone` of the local root on the disk, or `None`.
pub(super) fn root_on_disk(manager: &ConfigManager) -> Option<u32> {
    let path = zone_store::secondary_copies::path(&manager.roots.state.path, &root_id());
    let text = std::fs::read_to_string(path).ok()?;
    Some(
        zone::copy::CopyHeader::read(&text)
            .unwrap()
            .serial()
            .value(),
    )
}

/// The text of the `secondary.checked` of the local root on the disk, or `None`.
pub(super) fn root_check_on_disk(manager: &ConfigManager) -> Option<String> {
    std::fs::read_to_string(zone_store::secondary_copies::checked_path(
        &manager.roots.state.path,
        &root_id(),
    ))
    .ok()
}

/// The row of `.` that the manager holds.
pub(super) fn root_row(manager: &ConfigManager) -> Option<WitnessRow> {
    manager
        .witness_lock()
        .as_ref()
        .and_then(|held| held.rows.get(&wire(".")).cloned())
}

/// What the local root stands at: the serial of the copy in the state of `Live`, the generation,
/// the serial of `secondary.zone`, the text of `secondary.checked`, the row of `.`, and the cell of
/// the records that the set leaves free.
pub(super) type RootStanding = (
    Option<u32>,
    u64,
    Option<u32>,
    Option<String>,
    Option<WitnessRow>,
    usize,
);

pub(super) fn root_standing(manager: &ConfigManager, live: &Live) -> RootStanding {
    let state = live.local_root();
    (
        state.copy().map(|held| held.serial().value()),
        state.generation().value(),
        root_on_disk(manager),
        root_check_on_disk(manager),
        root_row(manager),
        live.record_reserve().get(),
    )
}

/// A load writes `secondary.zone` and `secondary.checked` at the serial of the copy, and the row of
/// `.` at that serial with the digest of the load. The state of `Live` holds the copy with the next
/// generation, the cell holds the records of the copy, and the published set is the same `Arc`, so
/// no zone moved. No digest runs under the lock. Breaks: the zones published at step 7, the row
/// left out, the cell left out, and a digest taken under the lock.
#[test]
fn a_load_writes_the_two_files_and_the_row_and_the_zones_stay() {
    let (_dir, manager, live) = rooted();
    let zones = Arc::clone(&live.snapshot().zones);
    let generation = live.local_root().generation().value();
    let copy = root_of(5, &root_lines(2));
    let digest = copy.digest();
    let digests = hooks::digests_under_lock();
    let loaded = load_root(&manager, &live, copy, NOW + 200);
    assert_eq!(
        loaded.unwrap(),
        RootLoaded::Served {
            serial: Serial::new(5)
        }
    );
    assert_eq!(hooks::digests_under_lock(), digests);
    assert!(Arc::ptr_eq(&zones, &live.snapshot().zones));
    assert_eq!(root_on_disk(&manager), Some(5));
    assert!(root_check_on_disk(&manager).is_some());
    let row = root_row(&manager).expect("the row of the root");
    assert_eq!(row.serial, Serial::new(5));
    assert_eq!(row.digest, Some(digest.octets()));
    assert_eq!(row.zone_id.as_deref(), Some("root"));
    let state = live.local_root();
    let held = state.copy().expect("the book holds the copy");
    assert_eq!(held.serial(), Serial::new(5));
    assert_eq!(held.digest(), digest);
    // The walk asks the root servers over plain TCP alone.
    assert_eq!(
        held.stamp().over(),
        zone::copy::StoredOver::Known(zone::copy::CopyOver::Tcp)
    );
    assert_eq!(held.generation().value(), generation + 1);
    assert_eq!(state.generation().value(), generation + 1);
    assert_eq!(live.record_reserve().get(), 6);
    assert_eq!(live.snapshot().zones.reserve().get(), 6);
}

/// A load whose digest is not the digest of its records fails a test build before the lock, so a
/// caller that took the digest of other records is caught. Break: the check of the digest left
/// out.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "the digest of a load of the root is not the digest of its records")]
fn a_load_with_the_digest_of_other_records_fails_a_test_build() {
    let (_dir, manager, live) = rooted();
    let mut load = root_load_from(&manager, &live, root_of(5, ""), source(), NOW + 200);
    load.digest = root_of(5, &root_lines(1)).digest();
    let _refused = manager.zones().load_root(load, UnixSeconds::new(NOW + 200));
}

/// A copy behind the row of `.` is refused as `Behind`, and the files, the row, the book, the
/// generation and the cell stay. Break: the judgment of the witness left out.
#[test]
fn a_copy_behind_the_row_writes_nothing() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let before = root_standing(&manager, &live);
    let refused = load_root(&manager, &live, root_of(4, &root_lines(1)), NOW + 300);
    assert!(
        matches!(refused, Err(LoadRefused::Behind { .. })),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
}

/// A copy at the serial of the row with other records is refused as `SameSerial`, and writes
/// nothing: here the book holds no copy, since a revision deleted the local root and made it
/// again, and the row stays. So is a copy at the serial of the row and with its digest where the
/// book holds that serial with other records, as a row that another path wrote leaves it. Breaks:
/// the compare of the digest of the witness left out, and the compare with the book left out.
#[test]
fn a_copy_at_the_serial_of_the_row_with_other_records_writes_nothing() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    generation(&manager, "root-gone", root_deleted(), NOW + 210);
    let again = root_meta(&["192.0.2.53"], "");
    generation(&manager, "root-again", again, NOW + 220);
    assert!(live.local_root().copy().is_none());
    let before = root_standing(&manager, &live);
    let refused = load_root(&manager, &live, root_of(5, &root_lines(1)), NOW + 300);
    assert!(
        matches!(refused, Err(LoadRefused::SameSerial { .. })),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);

    load_root(&manager, &live, root_of(5, ""), NOW + 350).unwrap();
    let other = root_of(5, &root_lines(2));
    if let Some(held) = manager.witness_lock().as_mut() {
        let row = held.rows.get_mut(&wire(".")).unwrap();
        row.digest = Some(other.digest().octets());
    }
    let before = root_standing(&manager, &live);
    let refused = load_root(&manager, &live, other, NOW + 400);
    assert!(
        matches!(refused, Err(LoadRefused::SameSerial { .. })),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
}

/// A whole transfer of the copy in force is `Current`: the generation moves by one, the copy stays
/// the one before, and the check moves to the new transfer. Break: `Current` keeps the generation.
#[test]
fn a_full_transfer_of_the_copy_in_force_is_current_and_moves_the_generation() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let generation = live.local_root().generation().value();
    let check = root_check_on_disk(&manager);
    let loaded = load_root(&manager, &live, root_of(5, ""), NOW + 300);
    assert_eq!(
        loaded.unwrap(),
        RootLoaded::Current {
            serial: Serial::new(5)
        }
    );
    let state = live.local_root();
    assert_eq!(state.generation().value(), generation + 1);
    assert_eq!(state.copy().unwrap().generation().value(), generation + 1);
    assert_eq!(state.copy().unwrap().serial(), Serial::new(5));
    assert_ne!(root_check_on_disk(&manager), check);
    assert_eq!(root_on_disk(&manager), Some(5));
}

/// The published set of the zones of the revision and ten zones of 99,999 records, published by
/// hand with the cell of the process, and the room that it leaves below the bound.
fn crowded(live: &Live) -> usize {
    let published = live.snapshot();
    let mut zones: Vec<zone::Zone> = published
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .cloned()
        .collect();
    zones.extend(big_zones().iter().cloned());
    let held: usize = zones.iter().map(|zone| zone.holds().count()).sum();
    let room = zone::MAX_SET_RECORDS - held;
    assert!(room > 6 && room < 20, "room for {room}");
    let forged = zone::Zones::new(zones, zone::Served::Locally)
        .unwrap()
        .with_reserve(live.record_reserve());
    live.publish_zones(Arc::new(forged), |_| {});
    room
}

/// A copy of the root that takes the records of the set past the bound is refused for its set
/// with the words of the root, and the files, the row, the book, the generation and the cell stay.
/// The control: a copy that fills the set to the bound loads. Break: the count of step 3 left out.
#[test]
fn a_load_past_the_combined_budget_writes_nothing() {
    let (_dir, manager, live) = rooted();
    let room = crowded(&live);
    load_root(
        &manager,
        &live,
        root_of(5, &root_lines(room - 6)),
        NOW + 200,
    )
    .unwrap();
    let before = root_standing(&manager, &live);
    let refused = load_root(
        &manager,
        &live,
        root_of(6, &root_lines(room - 3)),
        NOW + 300,
    );
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(
                zone::ZoneError::TooManySetRecordsWithRoot { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
    load_root(
        &manager,
        &live,
        root_of(6, &root_lines(room - 4)),
        NOW + 400,
    )
    .unwrap();
}

/// A copy both behind its row and past the budget is refused as `Behind`: the witness judges
/// first. Break: the count runs before the witness.
#[test]
fn a_load_judges_the_witness_before_the_budget() {
    let (_dir, manager, live) = rooted();
    let room = crowded(&live);
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let before = root_standing(&manager, &live);
    let refused = load_root(&manager, &live, root_of(4, &root_lines(room)), NOW + 300);
    assert!(
        matches!(refused, Err(LoadRefused::Behind { .. })),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
}

/// The budget of a load counts the held zones as the next generation reads them: an update of
/// `example.test` whose replay the applier holds adds a record that the published set does not
/// hold. A copy of the root that fits beside the published set alone passes the bound with the
/// held zone, so it is refused and writes nothing. The published set holds `example.test` before
/// the update, as the copies of a secondary test it. With the head settled, the same copy loads.
/// Break: the count against the published set alone.
#[test]
fn a_load_counts_the_held_zones_with_the_root() {
    let (_dir, manager, live) = rooted();
    let mut zones: Vec<zone::Zone> = live
        .snapshot()
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .cloned()
        .collect();
    manager
        .zones()
        .submit_update(command("h1", add("h1", 9)), UnixSeconds::new(NOW + 160))
        .unwrap();
    let example = zone::ZoneId::new("example-test").unwrap();
    let held_at = manager.head(&example).unwrap();
    let crate::command::journal::updates::Head::At { place, .. } = held_at else {
        panic!("the update left no head at its journal: {held_at:?}");
    };
    zones.extend(big_zones().iter().cloned());
    let held: usize = zones.iter().map(|zone| zone.holds().count()).sum();
    let room = zone::MAX_SET_RECORDS - held;
    live.publish_zones(
        Arc::new(
            zone::Zones::new(zones, zone::Served::Locally)
                .unwrap()
                .with_reserve(live.record_reserve()),
        ),
        |_| {},
    );
    manager.set_head(
        &example,
        crate::command::journal::updates::Head::Unsettled { known: place },
    );
    let before = root_standing(&manager, &live);
    let refused = load_root(
        &manager,
        &live,
        root_of(5, &root_lines(room - 4)),
        NOW + 200,
    );
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(
                zone::ZoneError::TooManySetRecordsWithRoot { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
    manager.set_head(&example, held_at);
    load_root(
        &manager,
        &live,
        root_of(5, &root_lines(room - 4)),
        NOW + 300,
    )
    .unwrap();
}

/// The zones of an operator of the published set of `live`, with `example.test` at the records of
/// its files and `extra` hosts more, and `big`, the ten zones of 99,999 records.
fn crowd_of(live: &Live, extra: usize, big: &[zone::Zone]) -> Vec<zone::Zone> {
    let hosts: String = (0..extra)
        .map(|host| format!("x{host} IN A 192.0.2.{}\n", host % 250 + 1))
        .collect();
    let example = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test").unwrap(),
        &format!("{ZONE_RECORDS}{hosts}"),
    )
    .unwrap();
    let mut zones: Vec<zone::Zone> = live
        .snapshot()
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .map(|zone| match zone.id() == example.id() {
            true => example.clone(),
            false => (*zone).clone(),
        })
        .collect();
    zones.extend(big.iter().cloned());
    zones
}

/// The count of the records of `zones`.
fn records_of(zones: &[zone::Zone]) -> usize {
    zones.iter().map(|zone| zone.holds().count()).sum()
}

/// Publish `zones` by hand with the cell of the process.
fn publish_crowd(live: &Live, zones: Vec<zone::Zone>) {
    let zones = zone::Zones::new(zones, zone::Served::Locally)
        .unwrap()
        .with_reserve(live.record_reserve());
    live.publish_zones(Arc::new(zones), |_| {});
}

/// Hold `example.test` with the update that adds `h1` in its journal, as an update that a crash
/// left unsettled holds it.
fn hold_example(manager: &ConfigManager) {
    let example = zone::ZoneId::new("example-test").unwrap();
    let crate::command::journal::updates::Head::At { place, .. } = manager.head(&example).unwrap()
    else {
        panic!("the update left no head at its journal");
    };
    manager.set_head(
        &example,
        crate::command::journal::updates::Head::Unsettled { known: place },
    );
}

/// A held replay that removes records makes the set of the next generation smaller than the
/// published set, which the load leaves in force. A copy of the root that fits beside the held set
/// and passes the bound beside the published set is refused, and the files, the row, the book,
/// the generation and the cell stay. Break: the count against the held set alone.
#[test]
fn a_load_counts_the_published_set_where_a_held_replay_shrinks_it() {
    let (_dir, manager, live) = rooted();
    manager
        .zones()
        .submit_update(command("h1", add("h1", 9)), UnixSeconds::new(NOW + 160))
        .unwrap();
    let big = big_zones();
    let room = zone::MAX_SET_RECORDS - records_of(&crowd_of(&live, 0, big));
    assert!(room > 6, "room for {room}");
    // The published `example.test` holds `room` hosts more than its files, so the published set is
    // at the bound, and the replay of the held zone, at its files with `h1`, is `room - 1` smaller.
    publish_crowd(&live, crowd_of(&live, room, big));
    hold_example(&manager);
    let before = root_standing(&manager, &live);
    let refused = load_root(
        &manager,
        &live,
        root_of(5, &root_lines(room - 5)),
        NOW + 200,
    );
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(
                zone::ZoneError::TooManySetRecordsWithRoot { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
}

/// The copy that the book holds does not count in the set of the held zones, which the new copy
/// replaces: with the copy before and the held replay past the bound, and the new copy within it
/// beside the published set alone, the new copy is still counted beside the held set, so it is
/// refused, and the files, the row, the book, the generation and the cell stay. Break: the held
/// set takes the cell of the book.
#[test]
fn a_load_counts_the_held_set_without_the_copy_before() {
    let (_dir, manager, live) = rooted();
    let big = big_zones();
    let room = zone::MAX_SET_RECORDS - records_of(&crowd_of(&live, 0, big));
    assert!(room > 6, "room for {room}");
    load_root(
        &manager,
        &live,
        root_of(5, &root_lines(room - 4)),
        NOW + 150,
    )
    .unwrap();
    assert_eq!(live.record_reserve().get(), room);
    manager
        .zones()
        .submit_update(command("h1", add("h1", 9)), UnixSeconds::new(NOW + 160))
        .unwrap();
    publish_crowd(&live, crowd_of(&live, 0, big));
    hold_example(&manager);
    let before = root_standing(&manager, &live);
    let refused = load_root(
        &manager,
        &live,
        root_of(6, &root_lines(room - 4)),
        NOW + 200,
    );
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(
                zone::ZoneError::TooManySetRecordsWithRoot { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
}

/// A held replay that passes the bound on its own, with no copy of the root, is no refusal of the
/// copy: the next generation refuses that replay whatever the copy holds, so the published set,
/// which the load leaves in force, decides alone. A copy that fits beside it loads. Break: the
/// load refused where the held set does not build.
#[test]
fn a_load_beside_a_held_replay_past_the_bound_on_its_own_counts_the_published_set() {
    let (_dir, manager, live) = rooted();
    let big = big_zones();
    let room = zone::MAX_SET_RECORDS - records_of(&crowd_of(&live, 0, big));
    assert!(room > 6, "room for {room}");
    // `room + 1` updates, each of one record, so the replay of `example.test` at its files passes
    // the bound beside a published set at `room` below it.
    for (at, label) in (0..=room).map(|at| (at, format!("h{at}"))) {
        let last = u8::try_from(at % 250 + 1).unwrap();
        manager
            .zones()
            .submit_update(
                command(&label, add(&label, last)),
                UnixSeconds::new(NOW + 160),
            )
            .unwrap();
    }
    publish_crowd(&live, crowd_of(&live, 0, big));
    hold_example(&manager);
    let loaded = load_root(
        &manager,
        &live,
        root_of(5, &root_lines(room - 4)),
        NOW + 200,
    );
    assert_eq!(
        loaded.unwrap(),
        RootLoaded::Served {
            serial: Serial::new(5)
        }
    );
    assert_eq!(live.record_reserve().get(), room);
}

/// A failure at the rename, at `secondary.checked` and at the row each keeps the copy before in
/// the book, with its generation and the cell. A failure at the check or the row leaves the row
/// before too. A crash after the rename keeps the book and the row, and leaves the new file. Breaks:
/// the book takes the copy before step 4, and the row written before the check.
#[test]
fn a_failure_at_each_step_of_a_root_load_keeps_the_copy_before() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let kept = |live: &Live| {
        let state = live.local_root();
        (
            state.copy().map(|held| held.serial().value()),
            state.generation().value(),
            live.record_reserve().get(),
        )
    };
    let before = kept(&live);
    let row = root_row(&manager);
    for (step, now) in [
        (hooks::Step::Source, NOW + 300),
        (hooks::Step::Check, NOW + 400),
        (hooks::Step::Row, NOW + 500),
    ] {
        hooks::fail_next_load_at(step);
        let refused = load_root(&manager, &live, root_of(6, &root_lines(1)), now);
        assert!(
            matches!(
                (&refused, step),
                (Err(LoadRefused::Source(_)), hooks::Step::Source)
                    | (Err(LoadRefused::Check(_)), hooks::Step::Check)
                    | (Err(LoadRefused::Row(_)), hooks::Step::Row)
            ),
            "{step:?}: {refused:?}"
        );
        assert_eq!(kept(&live), before, "{step:?}");
        assert_eq!(root_row(&manager), row, "{step:?}");
    }
    hooks::crash_next_load_after(hooks::Step::Source);
    let crashed = load_root(&manager, &live, root_of(7, &root_lines(1)), NOW + 600);
    assert!(matches!(crashed, Err(LoadRefused::Stopping)), "{crashed:?}");
    assert_eq!(kept(&live), before);
    assert_eq!(root_row(&manager), row);
    assert_eq!(root_on_disk(&manager), Some(7));
}
