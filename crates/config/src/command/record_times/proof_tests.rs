//! The proof of the start for a point at the files: an old time never comes back after a cut, a
//! remake or a rollback with the server stopped, and a time that nothing took back stays.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::Payload;
use super::super::tests::{ZONE_RECORDS, by_hand, command as named, id, replace, roots_of};
use super::start_tests::{example, known, ready, seed};
use super::*;
use crate::command::journal::updates::tests::{
    add, command, generation, journal, note, restarted, update,
};
use crate::command::stopped::cut::CutDecision;
use crate::command::stopped::remake::RemakeDecision;
use settings::live::Live;

/// The deletion of every A record at `h.example.test`.
fn delete_h() -> dns_proto::Update<'static> {
    update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01h")
}

/// The identity of the A record at `h.example.test` that `live` serves.
fn digest(live: &Live) -> [u8; 32] {
    let name = dns_proto::Name::from_text("h.example.test").unwrap();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example())
        .unwrap();
    let record = zone
        .holds()
        .find(|record| record.name == name)
        .expect("h is served");
    zone::RecordIdentity::of(record).octets()
}

/// The time of the row of `digest` that the view shows.
fn shown(manager: &ConfigManager, digest: &[u8; 32]) -> Option<i64> {
    let view = manager.zones().zone_view().unwrap();
    view.times_of(&example())?
        .rows
        .get(digest)
        .map(|timed| timed.at().value())
}

/// An update at 200 deletes `h`, and the write of its times is lost.
fn lose_the_delete(manager: &ConfigManager) {
    FAIL_WRITES.with(|fail| fail.set(true));
    manager
        .zones()
        .submit_update(command("u-lost", delete_h()), UnixSeconds::new(200))
        .unwrap();
    FAIL_WRITES.with(|fail| fail.set(false));
    assert!(known(manager).is_none(), "control: unrepaired");
}

/// A generation adds `h` at 150, and a setting changes at 160, so the point is at the files. Then
/// `lose` an update that deletes `h`. Gives the revision that added `h` and the identity of `h`.
fn from_files(lose: bool) -> (tempfile::TempDir, u64, [u8; 32]) {
    let (dir, manager, live) = ready();
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        &manager,
        "h",
        replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}h IN A 192.0.2.77\n"),
        ),
        150,
    );
    let back = manager.generations.current().unwrap().unwrap().value();
    let h = digest(&live);
    generation(&manager, "note", note(), 160);
    assert_eq!(shown(&manager, &h), Some(150), "control: h has its time");
    if lose {
        lose_the_delete(&manager);
    }
    (dir, back, h)
}

/// As [`from_files`], where an update adds `h` and a checkpoint writes it to the files, so the
/// revision of the point marks the journal of the zone.
fn from_a_checkpoint(lose: bool) -> (tempfile::TempDir, u64, [u8; 32]) {
    let (dir, manager, live) = ready();
    manager
        .zones()
        .submit_update(command("u0", add("h", 77)), UnixSeconds::new(150))
        .unwrap();
    let h = digest(&live);
    manager
        .zones()
        .checkpoint(
            &example(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(155),
        )
        .unwrap();
    let back = manager.generations.current().unwrap().unwrap().value();
    generation(&manager, "note", note(), 160);
    assert_eq!(shown(&manager, &h), Some(150), "control: h has its time");
    assert_eq!(
        known(&manager).unwrap().point.unwrap().head,
        TimesHead::Files,
        "control: the point is at the files"
    );
    if lose {
        lose_the_delete(&manager);
    }
    (dir, back, h)
}

/// The command and the origin of a journal command.
fn by_command(name: &str) -> (tadoru_core::CommandId, tadoru_core::ChangeOrigin) {
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    (id(name), origin)
}

/// Damage the last frame of the journal, and cut the journal before it with the server stopped.
pub(super) fn cut(dir: &tempfile::TempDir, name: &str, now: i64) -> Option<u64> {
    let mut bytes = std::fs::read(journal(dir)).ok()?;
    *bytes.last_mut().unwrap() ^= 0xff;
    std::fs::write(journal(dir), bytes).unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example(), None).ok()? else {
        return None;
    };
    let at = cut.at();
    let (id, origin) = by_command(name);
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "cut",
        now: UnixSeconds::new(now),
    };
    manager.stopped().make_cut(cut, &command).ok()?;
    Some(at)
}

/// Damage the journal where the zone has one, and make it again with the server stopped, up to the
/// step `last` of its order.
pub(super) fn remake(dir: &tempfile::TempDir, name: &str, now: i64, last: u8) -> Option<()> {
    if !journal(dir).exists() {
        return None;
    }
    std::fs::write(journal(dir), b"not a journal, not even its header").unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let RemakeDecision::Remake(remake) = manager.stopped().decide_remake(&example()).ok()? else {
        return None;
    };
    let (id, origin) = by_command(name);
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "remake",
        now: UnixSeconds::new(now),
    };
    manager
        .make_remake_through(&remake, &command, last)
        .ok()
        .map(drop)
}

/// A rollback to revision `to` with the server stopped.
pub(super) fn rolled_back(dir: &tempfile::TempDir, name: &str, to: u64, now: i64) -> bool {
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let back = Payload::Rollback {
        to: Revision::new(to),
    };
    manager
        .submit(named(name, back), UnixSeconds::new(now))
        .is_ok()
}

/// A start serves `h` again, which came back after 200, and shows no time of it.
fn starts_with_no_time_of(dir: &tempfile::TempDir, h: &[u8; 32], case: &str) {
    let (manager, live, replayed) = restarted(dir);
    assert!(
        replayed.stopped.is_empty(),
        "{case}: {:?}",
        replayed.stopped
    );
    assert_eq!(&digest(&live), h, "{case}: control: h serves again");
    manager.zones().start_record_times_as_a_start();
    assert_eq!(shown(&manager, h), None, "{case}: the old time of h");
    assert_eq!(
        known(&manager).as_deref(),
        Some(&KnownTimes::default()),
        "{case}: the zone starts with no row"
    );
}

/// A cut to the base gives the zone its files again, and the row of `h` in the store is from before
/// the update that deleted it. The journal that the cut made stands in the ledger under a later
/// revision. Break: leave the journals of the ledger out of the proof.
#[test]
fn a_cut_brings_no_old_time_back() {
    let (dir, _, h) = from_files(true);
    assert_eq!(cut(&dir, "cut-1", 500), Some(0));
    starts_with_no_time_of(&dir, &h, "a cut");
}

/// The same where the revision of the point marks the journal that the cut replaces. Break: leave
/// the journals of the ledger out of the proof.
#[test]
fn a_cut_after_a_checkpoint_brings_no_old_time_back() {
    let (dir, _, h) = from_a_checkpoint(true);
    assert!(cut(&dir, "cut-1", 500).is_some());
    starts_with_no_time_of(&dir, &h, "a cut after a checkpoint");
}

/// A remake gives the zone its files again too, also where a crash stops it after its record in the
/// ledger and the next run of the command finishes it. Break: leave the journals of the ledger out
/// of the proof.
#[test]
fn a_remake_brings_no_old_time_back() {
    for last in [5, 2, 3, 4] {
        let (dir, _, h) = from_files(true);
        remake(&dir, "remake-1", 500, last).unwrap();
        if last < 5 {
            let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
            assert!(
                matches!(
                    manager.stopped().decide_remake(&example()),
                    Ok(RemakeDecision::Finished { .. })
                ),
                "control: step {last} leaves a remake to finish"
            );
        }
        starts_with_no_time_of(&dir, &h, &format!("a remake through step {last}"));
    }
}

/// A rollback to the revision of the same files lists the zone as unmarked, and brings `h` back.
/// Break: leave the marks and the list of each revision out of the proof, with the journals.
#[test]
fn a_rollback_brings_no_old_time_back() {
    let (dir, back, h) = from_files(true);
    assert!(rolled_back(&dir, "back", back, 300));
    starts_with_no_time_of(&dir, &h, "a rollback");
}

/// Each path that makes a journal records its first revision: an update that makes a missing journal
/// again, and a start that finds a remake a crash left between its record and its move. Neither
/// lets an old time through. Break: leave the journals of the ledger out of the proof.
#[test]
fn a_journal_made_again_by_itself_has_its_first_revision() {
    let (dir, _, h) = from_a_checkpoint(false);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, _live, _) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    let running = manager.generations.current().unwrap().unwrap();
    assert_eq!(shown(&manager, &h), Some(150), "control: nothing went");
    lose_the_delete(&manager);
    let made = manager
        .control
        .journals_of(example().as_str(), &[])
        .unwrap();
    assert_eq!(made.len(), 2, "control: the update made the journal again");
    assert_eq!(made[1].first_revision, Some(running));
    drop(manager);
    assert_eq!(cut(&dir, "cut-1", 500), Some(0));
    starts_with_no_time_of(&dir, &h, "a cut of a journal that an update made again");
}

/// A plain restart and a change of a setting with the server stopped keep the time of a zone at its
/// files, with a journal and without one. Break: a proof that is always false.
#[test]
fn a_restart_and_a_setting_changed_offline_keep_the_time() {
    for (case, (dir, _, h)) in [
        ("no journal", from_files(false)),
        ("a checkpoint", from_a_checkpoint(false)),
    ] {
        let (manager, _live, _) = restarted(&dir);
        manager.zones().start_record_times_as_a_start();
        assert_eq!(shown(&manager, &h), Some(150), "{case}: a plain restart");
        drop(manager);
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        generation(&manager, "off", replace("notes/a.md", "y\n"), 300);
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        manager.zones().start_record_times_as_a_start();
        assert_eq!(shown(&manager, &h), Some(150), "{case}: a setting");
    }
}

/// What the proof reads of the ledger, one row at a time beside a zone whose times it proves. A row
/// of the zone or one with no zone counts against the proof where its first revision is the one of
/// the point, a later one, or none. An older row does not, and neither does one of another zone.
/// Breaks: take a row with no first revision as older; take a row with no zone as another zone's.
#[cfg(debug_assertions)]
#[test]
fn a_row_of_the_ledger_that_can_be_later_gives_no_proof() {
    let own = Some("example-test");
    let point_at = |manager: &ConfigManager| known(manager).unwrap().point.unwrap();
    for (case, zone, first, proved) in [
        ("another zone", Some("other-test"), Some(0), true),
        ("this zone, older", own, Some(-1), true),
        ("no zone, older", None, Some(-1), true),
        ("this zone, the revision of the point", own, Some(0), false),
        ("this zone, no first revision", own, None, false),
        ("no zone, the revision of the point", None, Some(0), false),
        ("no zone, no first revision", None, None, false),
    ] {
        let (_dir, manager, _live) = ready();
        generation(&manager, "note", note(), 160);
        seed(&manager, &[([7; 32], timed(150))]);
        let point = point_at(&manager);
        let proved_now =
            || RecordsRead::default().proved(&manager, &example(), &point, &point_at(&manager));
        assert!(proved_now(), "{case}: control: nothing stands against it");
        {
            let ledger = manager.control.lock_for_tests();
            ledger
                .execute(
                    "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                     VALUES (?1, ?2, 0, zeroblob(32), 0, 1)",
                    ([9u8; 16].as_slice(), zone),
                )
                .unwrap();
            if let Some(first) = first {
                let revision = i64::try_from(point.revision.value()).unwrap() + first;
                ledger
                    .execute(
                        "INSERT INTO journal_first_revision (journal, revision) VALUES (?1, ?2)",
                        ([9u8; 16].as_slice(), revision),
                    )
                    .unwrap();
            }
        }
        assert_eq!(proved_now(), proved, "{case}");
    }
}

/// A revision after the point that lists the zone as unmarked, as a rollback does, gives no proof,
/// with the files of the zone as they were and no later journal in the ledger. Neither does one that
/// marks another place of the journal. Break: leave the marks and the list of each revision out of
/// the proof.
#[cfg(debug_assertions)]
#[test]
fn a_revision_that_marks_the_zone_in_another_way_gives_no_proof() {
    for case in ["as it was", "unmarked", "another place"] {
        let (dir, _, _) = from_a_checkpoint(false);
        let (manager, _live, _) = restarted(&dir);
        manager.zones().start_record_times_as_a_start();
        let stored = known(&manager).unwrap().point.unwrap();
        generation(&manager, "later", replace("notes/a.md", "y\n"), 300);
        let now = known(&manager).unwrap().point.unwrap();
        assert_ne!(stored.revision, now.revision, "{case}: control");
        let mut record = manager.recorded_generation(now.revision).unwrap().unwrap();
        let marks = record
            .journals
            .iter_mut()
            .find(|marks| marks.zone == example().as_str())
            .expect("the revision marks the journal");
        marks.head.sequence += u64::from(case == "another place");
        if case == "unmarked" {
            record.journals.clear();
            record.unmarked.push(example().as_str().to_owned());
        }
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (
                    record.to_bytes().unwrap(),
                    i64::try_from(now.revision.value()).unwrap(),
                ),
            )
            .unwrap();
        let proved = RecordsRead::default().proved(&manager, &example(), &stored, &now);
        assert_eq!(proved, case == "as it was", "{case}");
    }
}

/// A time at `at`, with a lifetime of 300.
fn timed(at: i64) -> Timed {
    Timed::new(300, Switch::On, UnixSeconds::new(at)).unwrap()
}

/// A build of before could take the old time of `h` as proved after a cut, and store it at a point
/// that no check tells from a true one: at the files, or in the journal after the next update. The
/// first start of this build empties the part, so neither shows. The control: the same rows in a
/// part of this build show, because the proof holds for them. Break: leave step 2 out.
#[test]
fn the_upgrade_drops_what_a_build_of_before_took_as_proved() {
    for (journal_head, upgrade) in [(false, true), (true, true), (false, false), (true, false)] {
        let case = format!("in a journal: {journal_head}, upgrade: {upgrade}");
        let (dir, _, h) = from_files(true);
        assert_eq!(cut(&dir, "cut-1", 500), Some(0));
        let (manager, _live, _) = restarted(&dir);
        manager.zones().start_record_times_as_a_start();
        // A revision after the cut, so the point at the files is later than its journal.
        generation(&manager, "off", replace("notes/a.md", "y\n"), 600);
        if journal_head {
            manager
                .zones()
                .submit_update(command("u2", add("a", 9)), UnixSeconds::new(610))
                .unwrap();
        }
        seed(&manager, &[(h, timed(150))]);
        let head = known(&manager).unwrap().point.unwrap().head;
        assert_eq!(head != TimesHead::Files, journal_head, "{case}: control");
        drop(manager);
        if upgrade {
            rusqlite::Connection::open(dir.path().join("state").join(state::publish::FILE))
                .unwrap()
                .execute_batch("UPDATE schema_parts SET version = 1 WHERE part = 'record_times'")
                .unwrap();
        }
        let (manager, _live, _) = restarted(&dir);
        manager.zones().start_record_times_as_a_start();
        let expected = (!upgrade).then_some(150);
        assert_eq!(shown(&manager, &h), expected, "{case}");
    }
}
