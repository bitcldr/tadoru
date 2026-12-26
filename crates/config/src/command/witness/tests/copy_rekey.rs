//! The first whole copy under a `primary_key` that did not sign the copy before, a rekey. Behind
//! its row, or at its serial with other records, the serial witness moves to it once, the old
//! serials go to the quarantine in the batch of the row, and the apex is in its whole-zone time, so
//! an IXFR across the change gets the whole zone. Ahead of its row, the history goes on as for any
//! copy. A copy that the key signed names it on the disk, so it stays proven after a restart, and
//! the witness keeps its rules for it.

use super::copies::*;
use super::*;
use crate::command::copies::{
    AskHolds, CheckAsk, CheckRefused, CopyAsk, CopyLoaded, CopyTransfer, LoadRefused,
};
use tadoru_core::Revision;

const KEY: &str = "xfr.copy.test.";

fn name(text: &str) -> dns_proto::Name<'static> {
    dns_proto::Name::from_text(text).unwrap()
}

/// The revision that makes `copy.test` name `KEY`.
fn keyed(manager: &ConfigManager, now: i64) {
    let content = format!(
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\
         primary_key = \"{KEY}\"\n"
    );
    let payload = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content,
    };
    generation(manager, "key", payload, now);
}

/// The ask of a try that signed with `key`, for the generation and the key turn in force.
fn ask(manager: &ConfigManager, live: &Live, key: Option<&str>) -> CopyAsk {
    let book = manager
        .zones()
        .secondary_book(&live.snapshot(), &copy_id(), None)
        .unwrap();
    CopyAsk {
        parent: None,
        expire: None,
        generation: book.generation,
        holds: Box::new(|| AskHolds::Holds),
        key: key.map(name),
        key_turn: book.key_turn,
        channel_turn: book.channel_turn,
        catalog: false,
    }
}

/// The load of `copy` by `transfer` at `now`, as a try that signed with `key` asks it, staged
/// with the key in its header as the refresh task stages it.
fn load_keyed(
    manager: &ConfigManager,
    live: &Live,
    (copy, transfer): (zone::copy::Copy, CopyTransfer),
    key: Option<&str>,
    now: i64,
) -> Result<CopyLoaded, LoadRefused> {
    let mut load = load_from(manager, copy.clone(), primary(), transfer, now);
    load.staged = zone_store::secondary_copies::stage_keyed(
        &manager.roots.state.path,
        &copy_id(),
        &copy,
        primary(),
        at(now),
        load.expires,
        zone::copy::CopyMark::Off,
        key.map(name).as_ref(),
        zone::copy::CopyOver::Tcp,
    )
    .unwrap();
    let ask = ask(manager, live, key);
    manager
        .zones()
        .load_copy_asked(load, &ask, UnixSeconds::new(now))
        .map(|committed| committed.done().clone())
}

fn whole(serial: u32, lines: &str) -> (zone::copy::Copy, CopyTransfer) {
    (copy_of(serial, lines), CopyTransfer::Whole)
}

/// The quarantine row of `copy.test` on the disk: its arc of old serials and its deadline.
fn quarantine_of(dir: &tempfile::TempDir) -> Option<(u32, u32, i64)> {
    rusqlite::Connection::open(state_root(dir).join("state.sqlite"))
        .unwrap()
        .query_row(
            "SELECT old_first, old_last, until FROM quarantine WHERE apex = ?1",
            [copy_apex().wire().to_ascii_lowercase()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .ok()
}

/// Whether the published zone `copy-test` of `live` is in the whole-zone time of its apex, in
/// which every IXFR gets the whole zone, with its serial.
fn whole_zone_time(live: &Live) -> (u32, bool) {
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &copy_id())
        .unwrap();
    (
        zone.soa().serial.value(),
        snapshot.zones.in_whole_zone_time(zone),
    )
}

/// Unsigned copies at 5, then 12. The revision names a key. An unsigned copy is `KeyChanged`, and
/// signed differences are `Unproven`. The first signed whole copy, at 10, moves the row to 10 and
/// writes the quarantine row of 5 to 12, and its publish is in the whole-zone time already. The
/// signed copies 11, 12 and 13 load ahead of it, still inside it, so an IXFR from the old 12 gets
/// the whole zone. A second signed copy behind the row is refused: the pass is spent. Breaks: no
/// quarantine row in the batch of the rekey, and no whole-zone time before the publish.
#[test]
fn a_rekey_moves_the_witness_once_and_quarantines_the_old_serials() {
    let (dir, manager, live) = secondary();
    for (serial, now) in [(5, NOW + 200), (12, NOW + 210)] {
        load_keyed(&manager, &live, whole(serial, ""), None, now).unwrap();
    }
    keyed(&manager, NOW + 300);
    let unsigned = load_keyed(&manager, &live, whole(13, ""), None, NOW + 310);
    assert!(
        matches!(unsigned, Err(LoadRefused::KeyChanged { .. })),
        "{unsigned:?}"
    );
    let differences = CopyTransfer::Incremental {
        owners: vec![name("copy.test.")],
    };
    let ixfr = load_keyed(
        &manager,
        &live,
        (copy_of(13, ""), differences),
        Some(KEY),
        NOW + 320,
    );
    assert!(matches!(ixfr, Err(LoadRefused::Unproven)), "{ixfr:?}");
    assert_eq!(quarantine_of(&dir), None);

    let rekeyed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 400);
    assert!(
        matches!(rekeyed, Ok(CopyLoaded::Served { .. })),
        "{rekeyed:?}"
    );
    let row = row_of_disk(&dir).unwrap();
    assert_eq!((row.first.value(), row.serial.value()), (10, 10));
    assert_eq!(
        quarantine_of(&dir),
        Some((5, 12, NOW + 400 + i64::from(WEEK)))
    );
    assert_eq!(whole_zone_time(&live), (10, true));
    for (serial, now) in [(11, NOW + 410), (12, NOW + 420), (13, NOW + 430)] {
        let loaded = load_keyed(&manager, &live, whole(serial, ""), Some(KEY), now);
        assert!(
            matches!(loaded, Ok(CopyLoaded::Served { .. })),
            "{serial}: {loaded:?}"
        );
        assert_eq!(whole_zone_time(&live), (serial, true), "{serial}");
    }
    let behind = load_keyed(&manager, &live, whole(11, ""), Some(KEY), NOW + 440);
    assert!(
        matches!(behind, Err(LoadRefused::Behind { .. })),
        "{behind:?}"
    );
}

/// The first signed whole copy ahead of an unsigned row, and one at its serial and digest, are
/// judged as any copy: the history of the row goes on from its first serial, and no quarantine row
/// is written. Break: a rekey that moves the first serial of the row whatever the verdict.
#[test]
fn a_rekey_ahead_of_the_row_keeps_its_history() {
    for serial in [12, 13] {
        let (dir, manager, live) = secondary();
        for (at, now) in [(5, NOW + 200), (12, NOW + 210)] {
            load_keyed(&manager, &live, whole(at, ""), None, now).unwrap();
        }
        keyed(&manager, NOW + 300);
        let loaded = load_keyed(&manager, &live, whole(serial, ""), Some(KEY), NOW + 400);
        assert!(loaded.is_ok(), "{serial}: {loaded:?}");
        let row = row_of_disk(&dir).unwrap();
        assert_eq!((row.first.value(), row.serial.value()), (5, serial));
        assert_eq!(quarantine_of(&dir), None, "{serial}");
        assert!(!whole_zone_time(&live).1, "{serial}");
    }
}

/// A copy that the key signed names the key in its file. After a restart under the same key it
/// stays proven: a signed copy behind its row is refused as `Behind`, and a check moves its
/// deadline. Break: the start reads no key from the header of the copy.
#[test]
fn a_copy_that_the_key_signed_keeps_the_witness_rules_after_a_restart() {
    let (dir, manager, live) = secondary();
    load_keyed(&manager, &live, whole(5, ""), None, NOW + 200).unwrap();
    keyed(&manager, NOW + 300);
    load_keyed(&manager, &live, whole(12, ""), Some(KEY), NOW + 400).unwrap();
    drop((manager, live));
    let (manager, live) = start(&dir, NOW + 500);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.key(), Some(&name(KEY)));
    let behind = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 510);
    assert!(
        matches!(behind, Err(LoadRefused::Behind { .. })),
        "{behind:?}"
    );
    let check = CheckAsk {
        serial: Serial::new(12),
        from: primary(),
        at: at(NOW + 520),
        ask: ask(&manager, &live, Some(KEY)),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    manager
        .zones()
        .checked_asked(&copy_id(), &check, || UnixSeconds::new(NOW + 520))
        .unwrap();
    assert_eq!(
        manager
            .zones()
            .held_copy(&copy_id())
            .unwrap()
            .deadline()
            .at(),
        at(NOW + 520 + i64::from(WEEK))
    );
}

/// A check under the key of a copy that came unsigned is `Unproven`, and the deadline of the copy
/// stays. The control: the same check under no key, before the revision, moves it. Break: the
/// check asks no proof.
#[test]
fn a_check_of_an_unproven_copy_moves_no_deadline() {
    let (_dir, manager, live) = secondary();
    load_keyed(&manager, &live, whole(5, ""), None, NOW + 200).unwrap();
    let check = |manager: &ConfigManager, key: Option<&str>, now: i64| {
        let ask = CheckAsk {
            serial: Serial::new(5),
            from: primary(),
            at: at(now),
            ask: ask(manager, &live, key),
            zonemd: settings::zones::ZonemdPolicy::Verify,
        };
        manager
            .zones()
            .checked_asked(&copy_id(), &ask, || UnixSeconds::new(now))
    };
    check(&manager, None, NOW + 250).unwrap();
    let moved = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(moved, at(NOW + 250 + i64::from(WEEK)));
    keyed(&manager, NOW + 300);
    let refused = check(&manager, Some(KEY), NOW + 350);
    assert!(
        matches!(refused, Err(CheckRefused::Refused(LoadRefused::Unproven))),
        "{refused:?}"
    );
    assert_eq!(
        manager
            .zones()
            .held_copy(&copy_id())
            .unwrap()
            .deadline()
            .at(),
        moved
    );
}

/// The whole-zone time that the manager holds for `copy.test`, as its arc of old serials, with
/// whether that arc holds every serial.
fn held_time(manager: &ConfigManager) -> Option<state::OldSerials> {
    let apex = copy_apex().wire().to_ascii_lowercase();
    let applying = manager.hold_applying().unwrap();
    applying
        .locked()
        .witness_book()
        .with_whole_zone_times(|times| times.get(&apex).map(|row| row.old))
}

/// Unsigned copies at 5 and 12, then the revision that names the key.
fn keyed_after_unsigned_copies() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = secondary();
    for (serial, now) in [(5, NOW + 200), (12, NOW + 210)] {
        load_keyed(&manager, &live, whole(serial, ""), None, now).unwrap();
    }
    keyed(&manager, NOW + 300);
    (dir, manager, live)
}

/// A crash in the rekey to 10 after the copy is in place, before the batch of its row: the file
/// on the disk holds 10 under the key, and the row still says 12. The start stops that copy as
/// behind its row. The load marked the apex before the copy went in place, so the start holds the
/// copy with no key. So the next signed whole copy at 10 is a rekey: it loads and writes the
/// quarantine row of 5 to 12. Breaks: the start reads no mark, and the load writes none.
#[test]
fn a_crash_after_the_copy_of_a_rekey_leaves_the_next_copy_a_rekey() {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    crate::command::copies::hooks::crash_next_load_after(
        crate::command::copies::hooks::Step::Source,
    );
    let crashed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 400);
    assert!(crashed.is_err(), "{crashed:?}");
    assert_eq!(copy_on_disk(&manager), Some(10));
    assert_eq!(row_of_disk(&dir).unwrap().serial.value(), 12);
    drop((manager, live));
    let (manager, live) = start(&dir, NOW + 500);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(
        held.key(),
        None,
        "a copy that the witness stops proves nothing"
    );
    let rekeyed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 510);
    assert!(
        matches!(rekeyed, Ok(CopyLoaded::Served { .. })),
        "{rekeyed:?}"
    );
    assert_eq!(
        quarantine_of(&dir),
        Some((5, 12, NOW + 510 + i64::from(WEEK)))
    );
    assert_eq!(whole_zone_time(&live), (10, true));
}

/// A crash in the rekey to 10 after the batch of its row: the row and the quarantine row of 5 to
/// 12 are on the disk. The start serves the copy at 10 under the key, and reads the quarantine
/// row, so the zone is in its whole-zone time. The control of the break above: this copy keeps
/// its key.
#[test]
fn a_crash_after_the_row_of_a_rekey_keeps_its_quarantine() {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    crate::command::copies::hooks::crash_next_load_after(crate::command::copies::hooks::Step::Row);
    let crashed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 400);
    assert!(crashed.is_err(), "{crashed:?}");
    assert_eq!(
        quarantine_of(&dir).map(|(first, last, _)| (first, last)),
        Some((5, 12))
    );
    drop((manager, live));
    let (manager, live) = start(&dir, NOW + 500);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.key(), Some(&name(KEY)));
    assert_eq!(whole_zone_time(&live), (10, true));
    assert_eq!(
        held_time(&manager),
        Some(state::OldSerials::new(Serial::new(5), Serial::new(12)))
    );
}

/// A write of the row of a rekey that fails before its commit, one that fails after it, and a
/// quarantine row that does not read back each leave the apex in a whole-zone time over every
/// serial, since the row of the store is not known: each IXFR gets the whole zone until the next
/// start. The apex holds the mark of a rekey already, so the load writes no mark, and the fault
/// meets the write of the row. A mark that fails to write stops the load before its copy goes in
/// place. Break: the manager keeps the arc that the load computed.
// The seams of a failed write and read build with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_quarantine_row_that_is_not_known_covers_every_serial() {
    for fault in ["before", "after", "read", "mark"] {
        let (_dir, manager, live) = keyed_after_unsigned_copies();
        {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            if fault != "mark" {
                let apex = copy_apex().wire().to_ascii_lowercase();
                held.store
                    .record(&[state::WitnessWrite::RekeyPending { apex: apex.clone() }])
                    .unwrap();
                held.rekey_pending.insert(apex);
            }
            match fault {
                "before" | "mark" => held.store.fail_next_write(),
                "after" => held.store.fail_next_write_after_commit(),
                _ => held.store.fail_next_read(),
            }
        }
        let loaded = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 400);
        assert_eq!(loaded.is_ok(), fault == "read", "{fault}: {loaded:?}");
        match fault {
            "mark" => assert_eq!(copy_on_disk(&manager), Some(12), "the copy stays"),
            _ => assert_eq!(
                held_time(&manager),
                Some(state::OldSerials::EVERY),
                "{fault}"
            ),
        }
    }
}

/// A line of the key that reads well but names another key than the one in force, as a hand edit
/// of the file can write: the copy is unproven after the start, so its check moves no deadline.
/// The file of the copy is state of this server, as its records are, so the line is taken as it
/// stands, and only a key other than the one in force counts.
#[test]
fn a_line_of_another_key_leaves_the_copy_unproven() {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    load_keyed(&manager, &live, whole(13, ""), Some(KEY), NOW + 400).unwrap();
    drop((manager, live));
    let path = zone_store::secondary_copies::path(&state_root(&dir), &copy_id());
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(";tsig=xfr.copy.test.\n"), "{text}");
    std::fs::write(
        &path,
        text.replace(";tsig=xfr.copy.test.\n", ";tsig=other.copy.test.\n"),
    )
    .unwrap();
    let (manager, live) = start(&dir, NOW + 500);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.key(), Some(&name("other.copy.test.")));
    let check = CheckAsk {
        serial: Serial::new(13),
        from: primary(),
        at: at(NOW + 510),
        ask: ask(&manager, &live, Some(KEY)),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    let refused = manager
        .zones()
        .checked_asked(&copy_id(), &check, || UnixSeconds::new(NOW + 510));
    assert!(
        matches!(refused, Err(CheckRefused::Refused(LoadRefused::Unproven))),
        "{refused:?}"
    );
}

/// Crash after the copy of a rekey to 10 is in place, then start at `now`, with `between` given
/// the snapshot that the start reads.
fn crashed_rekey(
    copy: (zone::copy::Copy, CopyTransfer),
    now: i64,
    between: impl FnOnce(&mut settings::Unserved),
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    crate::command::copies::hooks::crash_next_load_after(
        crate::command::copies::hooks::Step::Source,
    );
    let crashed = load_keyed(&manager, &live, copy, Some(KEY), NOW + 400);
    assert!(crashed.is_err(), "{crashed:?}");
    drop((manager, live));
    let (manager, live) = start_between(&dir, now, |_, snapshot| between(snapshot));
    (dir, manager, live)
}

/// The mark of a rekey holds in every branch of the start. A start past the deadline of the
/// copy, which stops it as expired, and a start whose settings of the secondary do not read, both
/// hold the copy with no key. After the expired start, the next signed copy at 10 loads as a rekey
/// and writes its quarantine row. Break: the start reads the mark in the judgment of the witness
/// alone.
#[test]
fn the_mark_of_a_rekey_holds_in_every_branch_of_the_start() {
    let late = NOW + 400 + 2 * i64::from(WEEK);
    let (dir, manager, live) = crashed_rekey(whole(10, ""), late, |_| {});
    assert_eq!(manager.zones().held_copy(&copy_id()).unwrap().key(), None);
    let rekeyed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), late + 10);
    assert!(
        matches!(rekeyed, Ok(CopyLoaded::Served { .. })),
        "{rekeyed:?}"
    );
    assert_eq!(
        quarantine_of(&dir).map(|(first, last, _)| (first, last)),
        Some((5, 12))
    );
    // The revision before the secondary was added: its settings do not read at the start.
    let (_dir, manager, _live) = crashed_rekey(whole(10, ""), NOW + 500, |snapshot| {
        snapshot.revision = Revision::new(1);
    });
    assert_eq!(manager.zones().held_copy(&copy_id()).unwrap().key(), None);
}

/// A crash in a rekey at the same serial with other records: the start holds the copy with no
/// key, and the next signed copy at 12 with those records loads as a rekey and writes the
/// quarantine row of 5 to 12. Break: the load writes no mark.
#[test]
fn a_crash_in_a_rekey_at_the_same_serial_leaves_a_rekey() {
    let other = "www.copy.test. 300 IN A 192.0.2.77\n";
    let (dir, manager, live) = crashed_rekey(whole(12, other), NOW + 500, |_| {});
    assert_eq!(manager.zones().held_copy(&copy_id()).unwrap().key(), None);
    let rekeyed = load_keyed(&manager, &live, whole(12, other), Some(KEY), NOW + 510);
    assert!(
        matches!(rekeyed, Ok(CopyLoaded::Served { .. })),
        "{rekeyed:?}"
    );
    assert_eq!(
        quarantine_of(&dir).map(|(first, last, _)| (first, last)),
        Some((5, 12))
    );
}

/// A copy that the key signed, at 13, behind a row that a raise moved to 100 with the server
/// stopped, as `tadoru zone witness raise` or a restored backup leaves it: with no mark, the start
/// keeps its key, and a signed copy at 13 is refused as behind the row, not taken as a rekey.
/// Break: the start drops the key of each copy that the witness stops.
// The write of a row as it is builds with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_raise_past_a_keyed_copy_keeps_its_key() {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    load_keyed(&manager, &live, whole(13, ""), Some(KEY), NOW + 400).unwrap();
    drop((manager, live));
    let raised = WitnessRow {
        serial: Serial::new(100),
        digest: None,
        ..row_of_disk(&dir).unwrap()
    };
    state::testing::witness(&state_root(&dir))
        .unwrap()
        .write_row_as_is(&raised)
        .unwrap();
    let (manager, live) = start(&dir, NOW + 500);
    assert_eq!(
        manager.zones().held_copy(&copy_id()).unwrap().key(),
        Some(&name(KEY))
    );
    let behind = load_keyed(&manager, &live, whole(13, ""), Some(KEY), NOW + 510);
    assert!(
        matches!(behind, Err(LoadRefused::Behind { .. })),
        "{behind:?}"
    );
    assert_eq!(row_of_disk(&dir).unwrap().serial.value(), 100);
}

/// The marks of a rekey that the store holds.
fn marks_of(dir: &tempfile::TempDir) -> Vec<Vec<u8>> {
    rows_of(dir).rekey_pending
}

/// The next whole copy under the key takes the mark out, also where the copy is ahead of the row
/// and its row is a serve. A crash in a rekey to 10 leaves the mark, the start holds that copy
/// with no key, and a signed copy at 13 loads as a serve. After a restart the copy holds the key,
/// no mark stands, and a lagging signed copy at 11 is refused as behind. Break: only a rekey takes
/// the mark out.
#[test]
fn the_next_proven_copy_takes_the_mark_out() {
    let (dir, manager, live) = crashed_rekey(whole(10, ""), NOW + 500, |_| {});
    assert_eq!(marks_of(&dir).len(), 1);
    let ahead = load_keyed(&manager, &live, whole(13, ""), Some(KEY), NOW + 510);
    assert!(matches!(ahead, Ok(CopyLoaded::Served { .. })), "{ahead:?}");
    assert_eq!(marks_of(&dir), Vec::<Vec<u8>>::new());
    drop((manager, live));
    let (manager, live) = start(&dir, NOW + 600);
    assert_eq!(
        manager.zones().held_copy(&copy_id()).unwrap().key(),
        Some(&name(KEY))
    );
    let behind = load_keyed(&manager, &live, whole(11, ""), Some(KEY), NOW + 610);
    assert!(
        matches!(behind, Err(LoadRefused::Behind { .. })),
        "{behind:?}"
    );
}

/// A load that writes no row takes the mark out in a batch of its own. The put in place of a
/// rekey to 10 fails after its mark, so the copy at 12 stands with the mark. The next signed copy
/// at 12, with the records of that copy, is current: it writes no row, and the mark goes. Break:
/// no batch of its own for a load with no row.
#[test]
fn a_current_copy_takes_the_mark_out() {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    crate::command::copies::hooks::fail_next_load_at(crate::command::copies::hooks::Step::Source);
    let failed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 400);
    assert!(matches!(failed, Err(LoadRefused::Source(_))), "{failed:?}");
    assert_eq!(marks_of(&dir).len(), 1);
    let current = load_keyed(&manager, &live, whole(12, ""), Some(KEY), NOW + 410);
    assert!(
        matches!(current, Ok(CopyLoaded::Current { .. })),
        "{current:?}"
    );
    assert_eq!(marks_of(&dir), Vec::<Vec<u8>>::new());
}

/// The revision `name` that makes `copy.test` name `key`.
#[cfg(debug_assertions)]
fn keyed_as(manager: &ConfigManager, name: &str, key: &str, now: i64) {
    let content = format!(
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\
         primary_key = \"{key}\"\n"
    );
    let payload = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content,
    };
    generation(manager, name, payload, now);
}

/// A rekey from the key A to B whose put in place fails leaves its mark. The key then goes back
/// to A, which proved the copy at 13, so the copy is proven again. The next signed copy under A
/// still takes the mark out, and a restart keeps A. Break: the clear keys on an unproven copy
/// alone.
// The seam of a failed step builds with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_proven_copy_takes_a_mark_that_stands_out() {
    const OTHER: &str = "other.copy.test.";
    let (dir, manager, live) = keyed_after_unsigned_copies();
    load_keyed(&manager, &live, whole(13, ""), Some(KEY), NOW + 400).unwrap();
    keyed_as(&manager, "other-key", OTHER, NOW + 410);
    crate::command::copies::hooks::fail_next_load_at(crate::command::copies::hooks::Step::Source);
    let failed = load_keyed(&manager, &live, whole(10, ""), Some(OTHER), NOW + 420);
    assert!(matches!(failed, Err(LoadRefused::Source(_))), "{failed:?}");
    assert_eq!(marks_of(&dir).len(), 1);
    keyed_as(&manager, "key-back", KEY, NOW + 430);
    let proven = load_keyed(&manager, &live, whole(14, ""), Some(KEY), NOW + 440);
    assert!(
        matches!(proven, Ok(CopyLoaded::Served { .. })),
        "{proven:?}"
    );
    assert_eq!(marks_of(&dir), Vec::<Vec<u8>>::new());
    drop((manager, live));
    let (manager, _live) = start(&dir, NOW + 500);
    assert_eq!(
        manager.zones().held_copy(&copy_id()).unwrap().key(),
        Some(&name(KEY))
    );
}

/// A load that writes no row, in the step of the row, takes the mark out too. The put in place of
/// a rekey to 10 fails after its mark, and a start past the deadline stops the copy at 12, so the
/// zone no longer answers at the serial of the row. The next signed copy at 12, with the records
/// of the row, writes no row, and the mark goes. Break: the step of the row has no clear of its
/// own.
// The seam of a failed step builds with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_load_with_no_row_takes_the_mark_out() {
    let (dir, manager, live) = keyed_after_unsigned_copies();
    crate::command::copies::hooks::fail_next_load_at(crate::command::copies::hooks::Step::Source);
    let failed = load_keyed(&manager, &live, whole(10, ""), Some(KEY), NOW + 400);
    assert!(matches!(failed, Err(LoadRefused::Source(_))), "{failed:?}");
    assert_eq!(marks_of(&dir).len(), 1);
    drop((manager, live));
    let late = NOW + 400 + 2 * i64::from(WEEK);
    let (manager, live) = start(&dir, late);
    let loaded = load_keyed(&manager, &live, whole(12, ""), Some(KEY), late + 10);
    assert!(
        matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
    assert_eq!(marks_of(&dir), Vec::<Vec<u8>>::new());
}
