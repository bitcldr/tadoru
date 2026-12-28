//! The load of the copy of a secondary zone (`ZonesHandle::load_copy`), the denials first: a copy
//! behind the row, one at the serial of the row with another digest, one 2^31 away, a fenced row,
//! a set past its records and a DNAME over the apex of another zone. Each keeps the zone that
//! served and writes nothing, beside its control, which loads. Then the rows of `Same`, and the
//! rows that take the digest of a copy. The steps, the crashes and the rest are in `copy_steps.rs`.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};

use super::*;
use crate::command::copies::{CopyLoad, CopyLoaded, CopyTransfer, LoadRefused};
use crate::command::witness::lists::DifferenceLists;
use zone::copy::Copy;

/// A week, the EXPIRE of the SOA of each copy, and the expire after the clamps.
pub(super) const WEEK: u32 = 604_800;

pub(super) fn copy_id() -> zone::ZoneId {
    zone::ZoneId::new("copy-test").unwrap()
}

pub(super) fn copy_apex() -> dns_proto::Name<'static> {
    dns_proto::Name::from_text("copy.test").unwrap()
}

/// The primary of the secondary, as the copies give it.
pub(super) fn primary() -> SocketAddr {
    "192.0.2.53:53".parse().unwrap()
}

/// The moment `now` seconds after 1970.
pub(super) fn at(now: i64) -> SystemTime {
    system_time(now)
}

/// The `zone.toml` of the secondary `copy.test` that copies from `primaries`.
pub(super) fn copy_meta(primaries: &[&str]) -> Payload {
    let list: Vec<String> = primaries.iter().map(|text| format!("\"{text}\"")).collect();
    Payload::CreateFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [{}]\n",
            list.join(", ")
        ),
    }
}

/// The primary zone `label.test`, or `label` where it holds a dot, with `lines` after its SOA, its
/// NS and the address of `ns`, through a generation.
pub(super) fn primary_zone(manager: &ConfigManager, label: &str, lines: &str, now: i64) {
    let apex = match label.contains('.') {
        true => String::from(label),
        false => format!("{label}.test"),
    };
    let id = apex.replace('.', "-");
    let files = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content,
    };
    generation(
        manager,
        &format!("add-{id}-{now}"),
        Payload::Batch(vec![
            files(
                "zone.toml",
                format!("name = \"{apex}\"\nkind = \"primary\"\n"),
            ),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. (1 3600 600 604800 300)\n\
                     @ IN NS ns.{apex}.\nns IN A 192.0.2.7\n{lines}"
                ),
            ),
        ]),
        now,
    );
}

thread_local! {
    /// The wall clock of the start of this thread, which the deadline of a copy on the disk meets.
    static START_WALL: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

fn start_wall() -> i64 {
    START_WALL.with(std::cell::Cell::get)
}

/// A start over `dir` at `now` of a build that serves the kind secondary, with its witness, and
/// the lists of differences kept. Its wall clock reads `now`, so the start judges the deadline of
/// a copy on the disk at `now`.
pub(super) fn start(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    start_with(dir, now, |_| {})
}

/// [`start`], with `before` given the manager after its recovery and before the replay of the
/// start.
pub(super) fn start_with(
    dir: &tempfile::TempDir,
    now: i64,
    before: impl FnOnce(&ConfigManager),
) -> (ConfigManager, Arc<Live>) {
    let (manager, live) = opened(dir, now);
    before(&manager);
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

/// [`start`], with `between` given the manager and the snapshot of the running revision once the
/// snapshot is built, before the replay of the start reads it.
pub(super) fn start_between(
    dir: &tempfile::TempDir,
    now: i64,
    between: impl FnOnce(&ConfigManager, &mut settings::Unserved),
) -> (ConfigManager, Arc<Live>) {
    let (manager, live) = opened(dir, now);
    let running = manager.generations.current().unwrap().unwrap();
    let mut snapshot = manager.snapshot_of(running).unwrap();
    between(&manager, &mut snapshot);
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    (manager, live)
}

/// The manager of a start over `dir` at `now`, with its witness and its recovery, before the
/// replay of the start.
fn opened(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    opened_with(dir, now, |manager| manager)
}

/// [`opened`], with `takes` given the manager before its witness opens.
pub(super) fn opened_with(
    dir: &tempfile::TempDir,
    now: i64,
    takes: impl FnOnce(ConfigManager) -> ConfigManager,
) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = takes(
        ConfigManager::open(&roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live))
            .with_difference_lists(DifferenceLists::Kept),
    );
    START_WALL.with(|wall| wall.set(now));
    manager.set_wall_clock_for_tests(start_wall);
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    (manager, live)
}

/// The primary `example.test`, and the secondary `copy.test` that copies from 192.0.2.53 and holds
/// no copy, started at `NOW + 100` with the witness seeded.
pub(super) fn secondary() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    generation(&writer, "secondary", copy_meta(&["192.0.2.53"]), NOW + 10);
    drop(writer);
    let (manager, live) = start(&dir, NOW + 100);
    (dir, manager, live)
}

/// The copy of `copy.test` at `serial` that holds `lines` beside its SOA, its NS and the address
/// of `ns`, read as the text of a `secondary.zone`. Each line names its owner in full.
pub(super) fn copy_of(serial: u32, lines: &str) -> Copy {
    copy_expiring(serial, WEEK, lines)
}

/// [`copy_of`] with the EXPIRE `expire` in its SOA.
pub(super) fn copy_expiring(serial: u32, expire: u32, lines: &str) -> Copy {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         copy.test. 300 IN SOA ns.copy.test. admin.copy.test. {serial} 3600 600 {expire} 300\n\
         copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.5\n{lines}"
    );
    Copy::read(copy_id(), copy_apex(), &text).unwrap().1
}

/// The load of `copy` from `from`, transferred at `now`, with the deadline of a week, and the
/// deadline of its try `wait` from now.
pub(super) fn load_from(
    manager: &ConfigManager,
    copy: Copy,
    from: SocketAddr,
    transfer: CopyTransfer,
    now: i64,
) -> CopyLoad {
    load_until(manager, copy, from, transfer, (now, now + i64::from(WEEK)))
}

/// [`load_from`] with the deadline `expires` that the load sets, as `(now, expires)`.
pub(super) fn load_until(
    manager: &ConfigManager,
    copy: Copy,
    from: SocketAddr,
    transfer: CopyTransfer,
    (now, expires): (i64, i64),
) -> CopyLoad {
    let staged = zone_store::secondary_copies::stage(
        &manager.roots.state.path,
        &copy_id(),
        &copy,
        from,
        at(now),
        at(expires),
        zone::copy::CopyMark::Off,
    )
    .unwrap();
    CopyLoad {
        id: copy_id(),
        copy,
        staged,
        from,
        transferred: at(now),
        expires: at(expires),
        transfer,
        deadline: Instant::now() + Duration::from_secs(600),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    }
}

/// The copy `copy` put in place for zone `id` under `state_root` by hand, transferred at `now` with
/// the deadline of a week, and a file at `secondary.checked` where `checked`, as a run before left
/// them.
pub(super) fn copy_left(
    state_root: &std::path::Path,
    id: &zone::ZoneId,
    copy: &Copy,
    (now, checked): (i64, bool),
) {
    copy_left_marked(state_root, id, copy, now, zone::copy::CopyMark::Off);
    if checked {
        let path = zone_store::secondary_copies::checked_path(state_root, id);
        std::fs::write(path, "form = 1\n").unwrap();
    }
}

/// The copy `copy` put in place for zone `id` under `state_root` by hand with the mark `mark`,
/// transferred at `now` with the deadline of a week, as a run before left it.
pub(super) fn copy_left_marked(
    state_root: &std::path::Path,
    id: &zone::ZoneId,
    copy: &Copy,
    now: i64,
    mark: zone::copy::CopyMark,
) {
    copy_left_until(state_root, id, copy, (now, now + i64::from(WEEK)), mark);
}

/// [`copy_left_marked`] with the deadline `expires`, as `(now, expires)`.
pub(super) fn copy_left_until(
    state_root: &std::path::Path,
    id: &zone::ZoneId,
    copy: &Copy,
    (now, expires): (i64, i64),
    mark: zone::copy::CopyMark,
) {
    zone_store::secondary_copies::stage(
        state_root,
        id,
        copy,
        primary(),
        at(now),
        at(expires),
        mark,
    )
    .unwrap()
    .install()
    .unwrap();
}

/// Load the whole copy `copy` from the primary at `now`.
pub(super) fn load(
    manager: &ConfigManager,
    copy: Copy,
    now: i64,
) -> Result<CopyLoaded, LoadRefused> {
    let load = load_from(manager, copy, primary(), CopyTransfer::Whole, now);
    manager.zones().load_copy(load, UnixSeconds::new(now))
}

/// The serial of the `secondary.zone` on the disk, or `None`.
pub(super) fn copy_on_disk(manager: &ConfigManager) -> Option<u32> {
    let path = zone_store::secondary_copies::path(&manager.roots.state.path, &copy_id());
    let text = std::fs::read_to_string(path).ok()?;
    Some(
        zone::copy::CopyHeader::read(&text)
            .unwrap()
            .serial()
            .value(),
    )
}

/// The text of the `secondary.checked` on the disk, or `None`.
pub(super) fn check_on_disk(manager: &ConfigManager) -> Option<String> {
    std::fs::read_to_string(zone_store::secondary_copies::checked_path(
        &manager.roots.state.path,
        &copy_id(),
    ))
    .ok()
}

/// The temporary files left in the directory of the zone.
pub(super) fn temporaries(manager: &ConfigManager) -> Vec<String> {
    let directory = manager
        .roots
        .state
        .path
        .join(crate::ZONES_DIR)
        .join("copy-test");
    std::fs::read_dir(directory)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".tmp"))
                .collect()
        })
        .unwrap_or_default()
}

/// The row of `copy.test` that the manager holds.
pub(super) fn held_row(manager: &ConfigManager) -> Option<WitnessRow> {
    manager
        .witness_lock()
        .as_ref()
        .and_then(|held| held.rows.get(&wire("copy.test")).cloned())
}

/// What the zone, the files and the row of `copy.test` stand at: the serial and the stop that the
/// set serves, the serial of `secondary.zone`, the text of `secondary.checked`, and the row.
pub(super) type Standing = (
    Option<(u32, Option<String>)>,
    Option<u32>,
    Option<String>,
    Option<WitnessRow>,
);

pub(super) fn standing(manager: &ConfigManager, live: &Live) -> Standing {
    let zone = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .map(|zone| {
            (
                zone.held_soa().map_or(0, |soa| soa.serial.value()),
                zone.stopped().map(str::to_owned),
            )
        });
    (
        zone,
        copy_on_disk(manager),
        check_on_disk(manager),
        held_row(manager),
    )
}

/// A copy never answers at a name that this server served signed: neither the one that a start finds
/// on the disk, nor one that loads after it. Break: the copies ask no stop of the signing.
#[test]
fn a_copy_at_a_name_that_was_served_signed_answers_nothing() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    crate::command::signing::guard::tests::serve_signed(&dir, "copy.test");
    let (manager, live) = start(&dir, NOW + 300);
    let stopped = || {
        let reason = stop_in(&live, "copy-test").flatten().unwrap();
        assert!(reason.contains("signed-before"), "{reason}");
    };
    stopped();
    let loaded = load(&manager, copy_of(6, ""), NOW + 400);
    assert!(
        !matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
    stopped();
}

/// A copy goes on to answer while a key file does not say its apex, because this server signs a
/// primary alone. The primary beside it answers nothing. Break: the stop counts each kind.
#[test]
fn a_copy_answers_while_the_signed_names_are_not_known() {
    use crate::command::signing::lost::tests::{Keys, lose};
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    lose(&dir);
    let keys = Keys::default().damaged("old");
    let (manager, live) = opened_with(&dir, NOW + 300, |manager| keys.given(manager));
    replay(&manager, &live, true).unwrap();
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    let reason = stop_in(&live, "example-test").flatten().unwrap();
    assert!(reason.contains("signing-lost"), "{reason}");
    let loaded = load(&manager, copy_of(6, ""), NOW + 400);
    assert!(
        matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
}

/// The control of the denials: the first copy of a zone with no row loads. The row starts its
/// history at the serial of the copy, with its digest and the expire of the copy, the files hold
/// the copy and its check, the set serves it, and the book holds it.
#[test]
fn the_first_copy_loads_and_writes_its_files_and_its_row() {
    let (_dir, manager, live) = secondary();
    assert_eq!(standing(&manager, &live).3, None);
    let loaded = load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(
        loaded,
        CopyLoaded::Served {
            serial: Serial::new(5),
            warnings: Vec::new(),
        }
    );
    let (zone, on_disk, check, row) = standing(&manager, &live);
    assert_eq!(zone, Some((5, None)));
    assert_eq!(on_disk, Some(5));
    let check = check.unwrap();
    assert_eq!(
        check,
        "form = 1\nserial = 5\nchecked = 2026-10-07T12:03:20Z\n\
         expires = 2026-10-14T12:03:20Z\nfrom = \"192.0.2.53:53\"\n"
    );
    let row = row.unwrap();
    assert_eq!((row.first.value(), row.serial.value()), (5, 5));
    assert_eq!(row.digest, Some(copy_of(5, "").zone().digest().octets()));
    assert_eq!(row.max_expire, Some(WEEK));
    assert_eq!(temporaries(&manager), Vec::<String>::new());
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.copy().zone().soa().serial.value(), 5);
    assert_eq!(held.deadline().at(), at(NOW + 200 + i64::from(WEEK)));
    drop(manager);
    assert_eq!(row_of_disk(&_dir).map(|row| row.serial.value()), Some(5));
}

/// The row of `copy.test` on the disk, with the server stopped.
pub(super) fn row_of_disk(dir: &tempfile::TempDir) -> Option<WitnessRow> {
    row(&rows_of(dir), "copy.test").cloned()
}

/// A copy behind the row, one at the serial of the row with other records, and one exactly 2^31
/// from it are each refused, and the zone, the files and the row stay as the copy before left
/// them, with no temporary file. The control: a copy ahead loads. Break: the verdict of a serial
/// behind read as ahead, or another digest at an equal serial read as the same.
#[test]
fn a_copy_behind_the_row_or_with_other_records_at_its_serial_is_refused() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let before = standing(&manager, &live);
    let behind = load(&manager, copy_of(4, ""), NOW + 300);
    assert!(
        matches!(behind, Err(LoadRefused::Behind { serial, witness })
            if serial.value() == 4 && witness.value() == 5),
        "{behind:?}"
    );
    let other = load(
        &manager,
        copy_of(5, "more.copy.test. 300 IN A 192.0.2.9\n"),
        NOW + 300,
    );
    assert!(
        matches!(other, Err(LoadRefused::SameSerial { serial }) if serial.value() == 5),
        "{other:?}"
    );
    let away = load(&manager, copy_of(5 + (1 << 31), ""), NOW + 300);
    assert!(matches!(away, Err(LoadRefused::Behind { .. })), "{away:?}");
    assert_eq!(standing(&manager, &live), before);
    assert_eq!(temporaries(&manager), Vec::<String>::new());

    load(&manager, copy_of(6, ""), NOW + 400).unwrap();
    let (zone, on_disk, _, row) = standing(&manager, &live);
    assert_eq!((zone, on_disk), (Some((6, None)), Some(6)));
    assert_eq!(
        row.map(|row| (row.first.value(), row.serial.value())),
        Some((5, 6))
    );
}

/// A fenced row stops each copy of its apex, with the words of the fence, and nothing is written.
/// The control: the same copy loads once `accept` would lift the fence, here a row served by
/// hand. Break: the stops of the witness passed over in the judgment of a copy.
#[cfg(debug_assertions)]
#[test]
fn a_fenced_row_refuses_every_copy() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let set_state = |state: WitnessState| {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let row = WitnessRow {
            state,
            ..held.rows[&wire("copy.test")].clone()
        };
        held.store.write_row_as_is(&row).unwrap();
        held.reload().unwrap();
    };
    set_state(WitnessState::Fenced);
    let before = standing(&manager, &live);
    let refused = load(&manager, copy_of(6, ""), NOW + 300);
    assert!(
        matches!(&refused, Err(LoadRefused::Witness { reason }) if reason.starts_with(STOP_FENCED)),
        "{refused:?}"
    );
    assert_eq!(standing(&manager, &live), before);
    set_state(WitnessState::Served);
    load(&manager, copy_of(6, ""), NOW + 400).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((6, None)));
}

/// A copy that adds a DNAME over the apex of another zone of the set is refused as a rule of the
/// set, and nothing is written: no copy, no check and no row. The control: the copy with no DNAME
/// loads. Break: the check of the set taken out of step 3, where the rename and the row come
/// before the refusal.
#[test]
fn a_copy_with_a_dname_over_the_apex_of_another_zone_writes_nothing() {
    let (_dir, manager, live) = secondary();
    primary_zone(&manager, "deep.inner.copy.test", "", NOW + 150);
    let dname = "inner.copy.test. 300 IN DNAME elsewhere.example.\n";
    let refused = load(&manager, copy_of(5, dname), NOW + 200);
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(zone::ZoneError::BelowDname { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(
        standing(&manager, &live),
        (
            Some((0, Some(String::from(zone::Zone::UNLOADED)))),
            None,
            None,
            None
        )
    );
    assert_eq!(temporaries(&manager), Vec::<String>::new());
    load(&manager, copy_of(5, ""), NOW + 300).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
}

/// A copy that takes the records of the set past `zone::MAX_SET_RECORDS` is refused as a rule of
/// the set, and the copy before serves on, with its files and its row. The control: a copy that
/// fills the set to the bound loads. The set before is ten zones of 99,999 records, published by
/// hand beside the zones of the revision. Break: the budget of the set left out of `with_zone`.
#[test]
fn a_copy_past_the_records_of_the_set_writes_nothing() {
    let (_dir, manager, live) = secondary();
    let published = live.snapshot();
    let mut zones: Vec<zone::Zone> = published
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .cloned()
        .collect();
    // The one test of the bound that reads the million records.
    zones.extend(read_big_zones());
    let held: usize = zones.iter().map(|zone| zone.holds().count()).sum();
    let room = zone::MAX_SET_RECORDS - held;
    assert!(room > 4 && room < 20, "room for {room}");
    let forged = zone::Zones::new(zones, zone::Served::Locally).unwrap();
    live.publish_zones(Arc::new(forged), |_| {});
    let lines = |count: usize| -> String {
        (0..count)
            .map(|at| format!("t{at}.copy.test. 300 IN TXT \"{at}\"\n"))
            .collect()
    };
    load(&manager, copy_of(5, &lines(room - 3)), NOW + 200).unwrap();
    let before = standing(&manager, &live);
    assert_eq!(before.0, Some((5, None)));
    let refused = load(&manager, copy_of(6, &lines(room - 2)), NOW + 300);
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(zone::ZoneError::TooManySetRecords { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(standing(&manager, &live), before);
}

/// The rows of `Same` where the zone in force does not serve the copy: a zone whose copy a start
/// moved aside to `secondary.zone.damaged`, and one whose files a restore deleted. This build's
/// restore deletes no copy, so the test moves the copy aside and deletes the files by hand, as a
/// start that finds the copy damaged and a restore that knows a secondary leave them. Each loads
/// the copy at the serial and the digest of the row, and the row stays as it was, its time too.
/// The control: once the zone serves the copy, the same copy is a check that worked, which writes
/// `secondary.checked` alone and publishes nothing. Break: `Same` taken as a check whatever the
/// zone in force serves, which leaves each zone unloaded.
#[test]
fn a_copy_at_its_row_loads_where_the_zone_does_not_serve_it() {
    for case in ["damaged", "restore"] {
        let (dir, manager, _live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        let row = held_row(&manager).unwrap();
        let state_root = manager.roots.state.path.clone();
        drop(manager);
        match case {
            "damaged" => {
                assert!(zone_store::secondary_copies::set_aside(&state_root, &copy_id()).unwrap());
            }
            _ => {
                zone_store::secondary_copies::remove(&state_root, &copy_id()).unwrap();
            }
        }
        let (manager, live) = start(&dir, NOW + 300);
        assert_eq!(
            stop_in(&live, "copy-test"),
            Some(Some(String::from(zone::Zone::UNLOADED))),
            "{case}"
        );
        let loaded = load(&manager, copy_of(5, ""), NOW + 400).unwrap();
        assert!(
            matches!(loaded, CopyLoaded::Served { .. }),
            "{case}: {loaded:?}"
        );
        let (zone, on_disk, _, held) = standing(&manager, &live);
        assert_eq!((zone, on_disk), (Some((5, None)), Some(5)), "{case}");
        assert_eq!(held.as_ref(), Some(&row), "{case}");

        let published = live.snapshot();
        let current = load(&manager, copy_of(5, ""), NOW + 500).unwrap();
        assert_eq!(
            current,
            CopyLoaded::Current {
                serial: Serial::new(5)
            },
            "{case}"
        );
        assert!(
            Arc::ptr_eq(&published.zones, &live.snapshot().zones),
            "{case}"
        );
        let check = check_on_disk(&manager).unwrap();
        assert!(
            check.contains("checked = 2026-10-07T12:08:20Z\n"),
            "{case}: {check}"
        );
        assert_eq!(held_row(&manager).as_ref(), Some(&row), "{case}");
        assert_eq!(temporaries(&manager), Vec::<String>::new(), "{case}");
    }
}

/// The row of `Same` after a convert: a primary at the apex served the records of the copy at its
/// serial, and the revision that makes the apex a secondary keeps its row. The copy of the same
/// records at that serial loads and serves, and the row stays. The control: a copy of other
/// records at that serial is refused. Break: `Same` taken as a check whatever the zone in force
/// serves, which leaves the zone unloaded.
#[test]
fn a_copy_at_the_row_of_a_primary_before_a_convert_loads() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live) = start(&dir, NOW + 100);
    primary_zone(&manager, "copy.test", "", NOW + 110);
    drop(manager);
    let (manager, live) = start(&dir, NOW + 120);
    let row = held_row(&manager).unwrap();
    assert_eq!(row.serial.value(), 1);
    generation(
        &manager,
        "to-secondary",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/copy-test/records.zone"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
            },
            copy_meta(&["192.0.2.53"]),
        ]),
        NOW + 130,
    );
    let copy = |lines: &str| {
        let text = format!(
            ";tadoru secondary copy, form 1\n;serial=1\n;from=192.0.2.53:53\n\
             ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
             copy.test. 300 IN SOA ns.copy.test. admin.copy.test. 1 3600 600 604800 300\n\
             copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.7\n{lines}"
        );
        Copy::read(copy_id(), copy_apex(), &text).unwrap().1
    };
    let other = load(
        &manager,
        copy("x.copy.test. 300 IN A 192.0.2.8\n"),
        NOW + 200,
    );
    assert!(
        matches!(other, Err(LoadRefused::SameSerial { .. })),
        "{other:?}"
    );
    load(&manager, copy(""), NOW + 300).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((1, None)));
    assert_eq!(held_row(&manager).as_ref(), Some(&row));
}

/// At the serial of a row with a digest of another version, and of a row that `raise` wrote with
/// no digest, a copy loads where the zone in force serves no records at that serial, after a
/// restore that deleted the copy on the disk, and the row
/// takes its digest of this version, at the same first serial and serial. Where the zone in force
/// serves that serial with other records, the copy is refused: the row cannot compare them, and
/// one serial never names two contents. The control: a row of this version with another digest
/// refuses the copy, as above. Break: the arm of `adopt-digest` written as a serve, which the store
/// refuses; or the compare with the zone in force taken out.
#[cfg(debug_assertions)]
#[test]
fn a_row_that_cannot_compare_takes_the_digest_of_the_copy() {
    for raised in [false, true] {
        let (dir, manager, live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        load(&manager, copy_of(6, ""), NOW + 250).unwrap();
        {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let row = held.rows[&wire("copy.test")].clone();
            let row = match raised {
                true => WitnessRow {
                    digest: None,
                    ..row
                },
                false => WitnessRow {
                    digest_version: zone::ContentDigest::VERSION + 1,
                    ..row
                },
            };
            held.store.write_row_as_is(&row).unwrap();
            held.reload().unwrap();
        }
        let other = || copy_of(6, "new.copy.test. 300 IN A 192.0.2.10\n");
        let served = load(&manager, other(), NOW + 300);
        assert!(
            matches!(served, Err(LoadRefused::SameSerial { serial }) if serial.value() == 6),
            "{raised}: {served:?}"
        );
        assert_eq!(standing(&manager, &live).0, Some((6, None)), "{raised}");
        // The copy goes from the disk, as a restore deletes it, so the start serves no copy.
        let state_root = manager.roots.state.path.clone();
        drop(manager);
        zone_store::secondary_copies::remove(&state_root, &copy_id()).unwrap();
        let (manager, live) = start(&dir, NOW + 350);
        let digest = other().zone().digest().octets();
        load(&manager, other(), NOW + 400).unwrap();
        let row = held_row(&manager).unwrap();
        assert_eq!((row.first.value(), row.serial.value()), (5, 6), "{raised}");
        assert_eq!(
            (row.digest, row.digest_version),
            (Some(digest), zone::ContentDigest::VERSION),
            "{raised}"
        );
        assert_eq!(standing(&manager, &live).0, Some((6, None)), "{raised}");
        drop(manager);
        assert_eq!(row_of_disk(&dir).unwrap().digest, Some(digest), "{raised}");
    }
}

/// A held zone counts with its replay in the set of a load, as the next generation reads it.
/// `example.test` holds in its journal an MX record whose exchange is `host.copy.test`, which the
/// set published lacks, and its head is unsettled, so the zone is held. A copy that makes
/// `host.copy.test` an alias is refused, naming the record of the held zone, and writes nothing.
/// The copy expired, so its zone is stopped, as it often is where a copy loads. The control: the
/// same copy loads once the zone is not held. Break: step 3 built over the set published alone, or
/// the held zones passed over for a load into a stopped zone.
#[test]
fn a_held_zone_counts_with_its_replay_in_the_set_of_a_load() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    manager.zones().expire_copy(&copy_id(), deadline);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(crate::command::copies::STOP_EXPIRED)))
    );
    let before = Arc::clone(&live.snapshot().zones);
    let exchange = b"\x04host\x04copy\x04test\x00";
    let mut rest = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 18, 0, 10];
    rest.extend_from_slice(exchange);
    let mx = crate::command::journal::updates::tests::update(&rest, b"\x02mx");
    manager
        .zones()
        .submit_update(command("mx", mx), UnixSeconds::new(NOW + 210))
        .unwrap();
    let example = zone::ZoneId::new("example-test").unwrap();
    let at = manager.head(&example).unwrap();
    let crate::command::journal::updates::Head::At { place, .. } = at else {
        panic!("the update left no head at its journal: {at:?}");
    };
    live.publish_zones(before, |_| {});
    manager.set_head(
        &example,
        crate::command::journal::updates::Head::Unsettled { known: place },
    );
    let held = standing(&manager, &live);
    let alias = "host.copy.test. 300 IN CNAME ns.copy.test.\n";
    let refused = load(&manager, copy_of(6, alias), NOW + 300);
    assert!(
        matches!(&refused, Err(LoadRefused::Set(zone::ZoneError::TargetIsAlias { id, .. }))
            if id.as_str() == "example-test"),
        "{refused:?}"
    );
    assert_eq!(standing(&manager, &live), held);
    assert_eq!(temporaries(&manager), Vec::<String>::new());
    manager.set_head(&example, at);
    load(&manager, copy_of(6, alias), NOW + 400).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((6, None)));
}

/// The `zone.toml` of `copy.test` with `lines`, as the replacement of the file.
pub(super) fn meta_with(lines: &str) -> Payload {
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: format!("kind = \"secondary\"\n{lines}"),
    }
}

/// A copy at the serial and the digest of its row that the zone in force does not serve raises the
/// largest EXPIRE of the row to the expire of the copy after the clamps, where the bounds of the
/// zone raised it, and keeps the serial and the digest: this server tells its secondaries at most
/// that expire. The control: the first load wrote the expire of the SOA, 4,200 seconds, the
/// refresh and the retry of the SOA together. Break: the raise of `max_expire` taken out of the
/// judgment of `Same`.
#[test]
fn a_copy_at_its_row_raises_the_expire_of_the_row_to_its_clamp() {
    let (dir, manager, _live) = secondary();
    load_soon(&manager, copy_expiring(5, 4_200, ""), NOW + 200);
    let row = held_row(&manager).unwrap();
    assert_eq!(row.max_expire, Some(4_200));
    generation(
        &manager,
        "bounds",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nmin_refresh = 7200\n"),
        NOW + 250,
    );
    load_soon(&manager, copy_expiring(5, 4_200, ""), NOW + 300);
    let raised = held_row(&manager).unwrap();
    assert_eq!(raised.max_expire, Some(7_800));
    assert_eq!(
        (raised.first, raised.serial, raised.digest, raised.served_at),
        (row.first, row.serial, row.digest, row.served_at)
    );
    drop(manager);
    assert_eq!(row_of_disk(&dir).unwrap().max_expire, Some(7_800));
}

/// Set the largest EXPIRE of the row of `copy.test` to `expire` by hand.
#[cfg(debug_assertions)]
pub(super) fn lower_expire(manager: &ConfigManager, expire: u32) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let row = WitnessRow {
        max_expire: Some(expire),
        ..held.rows[&wire("copy.test")].clone()
    };
    held.store.write_row_as_is(&row).unwrap();
    held.reload().unwrap();
}

/// A copy that the zone in force serves already, loaded again, raises the largest EXPIRE of the
/// row to the expire of the copy where the row holds less, and moves no serial and no digest. The
/// control: the row lowered by hand reads back lowered before the load. Break: the raise taken out
/// of the path of `Current`.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_the_zone_serves_raises_the_expire_of_the_row() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let row = held_row(&manager).unwrap();
    lower_expire(&manager, 100);
    assert_eq!(held_row(&manager).unwrap().max_expire, Some(100));
    let current = load(&manager, copy_of(5, ""), NOW + 300).unwrap();
    assert_eq!(
        current,
        CopyLoaded::Current {
            serial: Serial::new(5)
        }
    );
    let raised = held_row(&manager).unwrap();
    assert_eq!(raised.max_expire, Some(WEEK));
    assert_eq!((raised.serial, raised.digest), (row.serial, row.digest));
    drop(manager);
    assert_eq!(row_of_disk(&dir).unwrap().max_expire, Some(WEEK));
}

/// The records of each zone of [`big_zones`] and [`read_big_zones`].
const BIG: usize = 99_999;

/// Ten zones that count 99,999 records each, `big0.test` to `big9.test`, which bring a set near
/// `zone::MAX_SET_RECORDS`. Each holds three records and states the others, because the read of a
/// million lines takes most of the time of a test, and the budget reads the count alone. A release build
/// has no such hook, so each zone holds every record there.
pub(super) fn big_zones() -> Vec<zone::Zone> {
    (0..10)
        .map(|at| counting(&format!("big{at}"), BIG))
        .collect()
}

/// A zone `label.test` that holds its SOA, its NS and the address of its server, and counts
/// `records` records.
#[cfg(debug_assertions)]
pub(super) fn counting(label: &str, records: usize) -> zone::Zone {
    let zone = small_zone(label, "");
    let held = zone.records();
    zone::testing::with_stated_records(zone, records - held)
}

/// The same in a build without the hook of `zone::testing`: every record is read.
#[cfg(not(debug_assertions))]
pub(super) fn counting(label: &str, records: usize) -> zone::Zone {
    small_zone(label, &hosts(records - 3))
}

/// The lines of `count` hosts, each with one address.
fn hosts(count: usize) -> String {
    (0..count)
        .map(|host| {
            format!(
                "h{host} IN A 10.{}.{}.{}\n",
                host >> 16,
                (host >> 8) & 255,
                host & 255
            )
        })
        .collect()
}

/// The zones of [`big_zones`] with every record read.
fn read_big_zones() -> Vec<zone::Zone> {
    let hosts = hosts(BIG - 3);
    (0..10)
        .map(|at| small_zone(&format!("big{at}"), &hosts))
        .collect()
}

/// A zone `label.test` with its SOA, its NS, the address of its server and `lines`.
fn small_zone(label: &str, lines: &str) -> zone::Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n{lines}"
    );
    let id = zone::ZoneId::new(&format!("{label}-test")).unwrap();
    let apex = dns_proto::Name::from_text(&format!("{label}.test")).unwrap();
    zone::Zone::read(id, apex, &text).unwrap()
}

/// Make the next write of the witness of `manager` fail before its commit.
#[cfg(debug_assertions)]
pub(super) fn fail_next_row(manager: &ConfigManager) {
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .fail_next_write();
}

/// The seam of the store is not in a build without debug assertions, and no step of a test
/// reaches this there.
#[cfg(not(debug_assertions))]
pub(super) fn fail_next_row(_manager: &ConfigManager) {
    panic!("the failure of the row needs the seam of a build with debug assertions");
}

/// A copy that the zone in force serves already, loaded again, writes the row that raises its
/// expire before its check: where the row fails, the check on the disk stays as it was. The
/// control: the same load with no failure writes both. Break: the check written before the row.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_the_zone_serves_writes_its_row_before_its_check() {
    let (_dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    lower_expire(&manager, 100);
    let text = check_on_disk(&manager);
    fail_next_row(&manager);
    let failed = load(&manager, copy_of(5, ""), NOW + 300);
    assert!(matches!(failed, Err(LoadRefused::Row(_))), "{failed:?}");
    assert_eq!(check_on_disk(&manager), text);
    assert_eq!(held_row(&manager).unwrap().max_expire, Some(100));
    load(&manager, copy_of(5, ""), NOW + 400).unwrap();
    assert_ne!(check_on_disk(&manager), text);
    assert_eq!(held_row(&manager).unwrap().max_expire, Some(WEEK));
}

/// The row of a load covers the deadline that the load sets as well as the expire of the copy
/// after the clamps: a deadline a week after the transfer of a copy whose SOA says 4,200 seconds
/// gives the row a week. The control: a deadline inside the expire of the copy leaves the expire of
/// the copy. Break: the deadline of the load left out of the expire of the row.
#[test]
fn the_row_of_a_load_covers_its_deadline() {
    let (_dir, manager, _live) = secondary();
    let soon = load_until(
        &manager,
        copy_expiring(5, 4_200, ""),
        primary(),
        CopyTransfer::Whole,
        (NOW + 200, NOW + 1_200),
    );
    manager
        .zones()
        .load_copy(soon, UnixSeconds::new(NOW + 200))
        .unwrap();
    assert_eq!(held_row(&manager).unwrap().max_expire, Some(4_200));
    let late = load_until(
        &manager,
        copy_expiring(6, 4_200, ""),
        primary(),
        CopyTransfer::Whole,
        (NOW + 300, NOW + 300 + i64::from(WEEK)),
    );
    manager
        .zones()
        .load_copy(late, UnixSeconds::new(NOW + 300))
        .unwrap();
    assert_eq!(held_row(&manager).unwrap().max_expire, Some(WEEK));
}

/// A copy at the serial and the digest of its row is refused where the zone in force serves that
/// serial with other records: one serial never names two contents. No path of this build publishes
/// such a zone, so the test publishes it by hand. The control: with the zone of the copy in force,
/// the same copy is a check that worked. Break: the arm of other records taken out of `Same`.
#[test]
fn a_copy_at_its_row_where_the_zone_serves_other_records_is_refused() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let published = live.snapshot();
    let other = copy_of(5, "other.copy.test. 300 IN A 192.0.2.12\n").into_zone();
    live.publish_zones(Arc::new(published.zones.with_zone(other).unwrap()), |_| {});
    let text = check_on_disk(&manager);
    let refused = load(&manager, copy_of(5, ""), NOW + 300);
    assert!(
        matches!(refused, Err(LoadRefused::SameSerial { serial }) if serial.value() == 5),
        "{refused:?}"
    );
    assert_eq!(check_on_disk(&manager), text);
    live.publish_zones(Arc::clone(&published.zones), |_| {});
    let current = load(&manager, copy_of(5, ""), NOW + 400).unwrap();
    assert_eq!(
        current,
        CopyLoaded::Current {
            serial: Serial::new(5)
        }
    );
}

/// A held zone counts with its replay for a secondary that is turned off too. The set of a zone
/// turned off reads no alias of it, and still counts its records: `example.test` holds in its
/// journal one record more than the set published, which ten zones of 99,999 records bring near
/// its bound, and its head is unsettled, so it is held. A copy that fills the set to the bound
/// without the replay is refused with it, and writes nothing. The control: the same copy loads
/// once the zone is not held, and its zone stays off. Break: the held zones passed over for a
/// zone turned off.
#[test]
fn a_held_zone_counts_with_its_replay_for_a_secondary_turned_off() {
    let (_dir, manager, live) = secondary();
    generation(
        &manager,
        "off",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nenabled = false\n"),
        NOW + 150,
    );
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
    let at = manager.head(&example).unwrap();
    let crate::command::journal::updates::Head::At { place, .. } = at else {
        panic!("the update left no head at its journal: {at:?}");
    };
    zones.extend(big_zones());
    let held: usize = zones.iter().map(zone::Zone::records).sum();
    let room = zone::MAX_SET_RECORDS - held;
    assert!(room > 4 && room < 20, "room for {room}");
    live.publish_zones(
        Arc::new(zone::Zones::new(zones, zone::Served::Locally).unwrap()),
        |_| {},
    );
    manager.set_head(
        &example,
        crate::command::journal::updates::Head::Unsettled { known: place },
    );
    let lines: String = (0..room - 3)
        .map(|at| format!("t{at}.copy.test. 300 IN TXT \"{at}\"\n"))
        .collect();
    let before = standing(&manager, &live);
    let refused = load(&manager, copy_of(5, &lines), NOW + 200);
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(zone::ZoneError::TooManySetRecords { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(standing(&manager, &live), before);
    manager.set_head(&example, at);
    load(&manager, copy_of(5, &lines), NOW + 300).unwrap();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    assert_eq!(zone.held_soa().map(|soa| soa.serial.value()), Some(5));
    assert!(!zone.enabled());
}

/// Load the whole copy `copy` from the primary at `now`, with a deadline 1,000 seconds after it,
/// inside the expire of every copy of these tests, so the row takes the expire of the copy alone.
pub(super) fn load_soon(manager: &ConfigManager, copy: Copy, now: i64) {
    let load = load_until(
        manager,
        copy,
        primary(),
        CopyTransfer::Whole,
        (now, now + 1_000),
    );
    manager
        .zones()
        .load_copy(load, UnixSeconds::new(now))
        .unwrap();
}

/// The secondary of one id reads its `zone.toml` alone: its primaries and the bounds in force,
/// here the defaults of `[zones]`. A primary of the same revision, and an id that the revision
/// does not hold, are `None`. Break: an accessor that gives the first secondary of the revision
/// whatever the id.
#[test]
fn the_secondary_of_one_id_gives_its_primaries_and_bounds() {
    let (_dir, manager, live) = secondary();
    primary_zone(&manager, "plain", "", NOW + 200);
    let snapshot = live.snapshot();
    let found = manager
        .zones()
        .secondary(&snapshot, &copy_id())
        .unwrap()
        .unwrap();
    assert_eq!(found.id(), &copy_id());
    let primaries: Vec<String> = found.primaries().iter().map(ToString::to_string).collect();
    assert_eq!(primaries, ["192.0.2.53:53"]);
    let bounds = found.bounds();
    assert_eq!(bounds.min_refresh(), Duration::from_secs(300));
    assert_eq!(bounds.max_refresh(), Duration::from_secs(86_400));
    assert_eq!(bounds.min_retry(), Duration::from_secs(60));
    assert_eq!(bounds.max_retry(), Duration::from_secs(3_600));
    let plain = zone::ZoneId::new("plain-test").unwrap();
    assert_eq!(manager.zones().secondary(&snapshot, &plain).unwrap(), None);
    let absent = zone::ZoneId::new("absent").unwrap();
    assert_eq!(manager.zones().secondary(&snapshot, &absent).unwrap(), None);
}
