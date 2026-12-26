//! A secondary zone through the applier: a manager takes the kind, by a command and by a hand
//! edit, the revision serves the zone with no copy, and a convert of a secondary whose payload does
//! not match it.

use super::stub_patch::{create, delete, replace, running, submitted};
use super::*;
use crate::command::convert::{ConvertZone, Target};

/// A secondary of `example.test` that copies its records from one primary.
pub(super) const SECONDARY: &str =
    "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";

/// A manager that serves to a live pointer, with no zone yet.
pub(super) fn taking() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    (dir, manager, live)
}

/// A manager that serves the secondary `example-test`, with no copy.
pub(super) fn secondary() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = taking();
    submitted(&manager, "made", create("zone.toml", SECONDARY), 100).expect("a secondary");
    (dir, manager, live)
}

/// The words and the setting of a refusal of the configuration.
fn refusal(answer: Result<Revision, CommandError>) -> (Option<String>, String) {
    match answer {
        Err(CommandError::Invalid(error)) => (error.setting.clone(), error.to_string()),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// Test 30. A manager takes a revision that holds a secondary, by a command of the API and by a
/// hand edit, and publishes the zone `unloaded`. The control: the running revision moves at each
/// write. Break: keep the refusal of the kind in `judge`.
#[test]
fn a_manager_takes_a_secondary_by_a_command_and_by_a_hand_edit() {
    for hand in [false, true] {
        let (_dir, manager, live) = super::stub_patch::empty();
        let before = manager.generations.current().unwrap();
        let mut made = crate::command::tests::command("made", create("zone.toml", SECONDARY));
        if hand {
            made.origin = tadoru_core::ChangeOrigin::Filesystem;
            made.authority = tadoru_core::rights::Authority::Server;
        }
        let applied = manager.submit(made, UnixSeconds::new(100));
        assert!(applied.is_ok(), "hand {hand}: {applied:?}");
        assert_ne!(
            manager.generations.current().unwrap(),
            before,
            "hand {hand}"
        );
        let snapshot = live.load();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .expect("the secondary is published");
        assert_eq!(zone.stopped(), Some(zone::Zone::UNLOADED), "hand {hand}");
    }
}

/// The revision serves the secondary as a zone with no copy: stopped `unloaded`, with no SOA for a
/// reader of a serial, and no record. Break: the kind compiled to a zone that holds the stand-in
/// SOA as its own.
#[test]
fn a_manager_that_takes_the_kind_serves_a_secondary_with_no_copy() {
    let (_dir, _manager, live) = secondary();
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the secondary is served");
    assert_eq!(zone.held_soa(), None);
    assert_eq!(zone.stopped(), Some(zone::Zone::UNLOADED));
    assert_eq!(zone.holds().count(), 0);
}

/// A convert whose payload does not match the zone writes nothing: a secondary made a primary with
/// records of the request, whose records come from the copy alone, a primary made a secondary with
/// records, and a static stub with none. Break: the check of the records of the payload taken out,
/// so the promotion writes the records of the request.
#[test]
fn a_convert_whose_records_do_not_match_the_zone_is_refused() {
    let (_dir, manager, live) = secondary();
    let before = running(&manager);
    let files = vec![std::path::PathBuf::from("zones/example-test/zone.toml")];
    for (name, target, records) in [
        (
            "to-primary",
            Target::Primary { serial: None },
            Some(String::from(ZONE_RECORDS)),
        ),
        (
            "to-secondary",
            Target::Secondary {
                primaries: vec![String::from("192.0.2.54")],
            },
            Some(String::from(ZONE_RECORDS)),
        ),
        ("to-static", Target::StaticStub, None),
    ] {
        let payload = Payload::ConvertZone(ConvertZone {
            zone: zone::ZoneId::new("example-test").unwrap(),
            to: None,
            target,
            records,
            files: files.clone(),
        });
        let refused = submitted(&manager, name, payload, 200);
        let words = refused.unwrap_err().to_string();
        // A secondary to a secondary is the same kind before the records are looked at.
        let expected = match name {
            "to-secondary" => "is a secondary zone already",
            _ => "the request does not match zone example-test",
        };
        assert!(words.contains(expected), "{name}: {words}");
        assert_eq!(running(&manager), before);
    }
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the secondary still serves");
    assert_eq!(zone.held_soa(), None);
}

/// A primary `example.test` with no update policy, whose serial an edit must move.
const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";

/// The records of `example.test` at `serial`, with one more host where `host`.
fn records_at(serial: u32, host: bool) -> String {
    let extra = if host { "www IN A 192.0.2.80\n" } else { "" };
    ZONE_RECORDS.replace("( 1 3600", &format!("( {serial} 3600")) + extra
}

/// A primary made a secondary by its files logs no warning to raise its serial, and neither does
/// the way back at a serial past 2^31 from the stand-in: a zone with no copy holds no serial. The
/// control: an edit of the records of a primary that keeps its serial warns. Break: the skip of a
/// zone with no copy taken out of `unmoved_serials`, for the zone after and for the zone before.
#[test]
fn a_change_to_or_from_a_secondary_gives_no_warning_to_raise_a_serial() {
    let (_dir, manager, _live) = taking();
    let primary = Payload::Batch(vec![
        create("zone.toml", PLAIN),
        create("records.zone", &records_at(7, false)),
    ]);
    submitted(&manager, "primary", primary, 100).expect("a primary");
    let warned = |name: &str, payload: Payload, now: i64| {
        crate::testing::logged(|| {
            submitted(&manager, name, payload, now).expect("a revision");
        })
        .contains("did not move forward")
    };
    let kept = super::stub_patch::replace("records.zone", &records_at(7, true));
    assert!(warned("kept", kept, 110), "the control warns");
    let to_secondary = Payload::Batch(vec![
        super::stub_patch::replace("zone.toml", SECONDARY),
        Payload::DeleteFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
        },
    ]);
    assert!(!warned("to-secondary", to_secondary, 120));
    let back = Payload::Batch(vec![
        super::stub_patch::replace("zone.toml", PLAIN),
        create("records.zone", &records_at(3_000_000_000, false)),
    ]);
    assert!(!warned("back", back, 130));
}

/// The judgment of a restore passes a secondary with no copy over, though a row past the bound
/// stands at its apex, where a primary at the apex is stopped by it: a zone with no copy holds no
/// serial to judge. Break: the clause of the SOA taken out of the zones that the witness covers,
/// which the judgment of a restore reads with no skip of a stopped zone.
#[test]
fn the_judgment_of_a_restore_passes_a_zone_with_no_copy_over() {
    let preflight = || crate::WitnessPreflight {
        signing: None,
        here: crate::WitnessHereKind::Absent,
        settled: Vec::new(),
        merge: None,
        witnessed: true,
        lost: false,
        lost_cause: None,
        rows: std::collections::BTreeMap::new(),
        past_bound: [(
            b"\x07example\x04test\x00".to_vec(),
            (dns_proto::Serial::new(1), dns_proto::Serial::new(2)),
        )]
        .into_iter()
        .collect(),
        dry_run: false,
    };
    let (_dir, manager, _live) = secondary();
    let revision = manager.generations.current().unwrap().unwrap();
    let judged = crate::restore_judgments(
        &manager.snapshot_of(revision).unwrap(),
        &preflight(),
        UnixSeconds::new(200),
    );
    assert!(judged.is_empty(), "{judged:?}");
    let (_dir, manager, _live) = super::serving();
    let revision = manager.generations.current().unwrap().unwrap();
    let judged = crate::restore_judgments(
        &manager.snapshot_of(revision).unwrap(),
        &preflight(),
        UnixSeconds::new(200),
    );
    assert_eq!(judged.len(), 1, "{judged:?}");
}

/// The words of the refusal and of the stop of a secondary over a journal of a primary.
const OVER_A_JOURNAL: &str =
    "this secondary zone is at an id that holds the journal of a primary zone";

/// The command `name` with `payload`, by the API or, with `hand`, by a hand edit.
fn by(name: &str, payload: Payload, hand: bool) -> Command {
    let mut command = crate::command::tests::command(name, payload);
    if hand {
        command.origin = tadoru_core::ChangeOrigin::Filesystem;
        command.authority = tadoru_core::rights::Authority::Server;
    }
    command
}

/// The zone `example-test` that `live` serves.
fn served(live: &Live) -> Option<zone::Zone> {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .cloned()
}

/// A secondary made at the id of a deleted primary whose journal stays is refused, naming `kind`,
/// by a command of the API and by a hand edit, and the running revision stays. A restart then
/// serves no zone at the id and keeps the journal. The control: a secondary at another id is
/// taken. Break: take the secondary in the judge, whatever trace stands under its id, and the next
/// start replays the journal of the primary onto it.
#[test]
fn a_secondary_at_the_id_of_a_deleted_primary_with_a_journal_is_refused() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let gone = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    submitted(&manager, "deleted", gone, 300).expect("the deletion of the primary");
    assert!(
        journal(&dir).exists(),
        "the journal of a deleted zone stays"
    );
    for hand in [false, true] {
        let before = manager.generations.current().unwrap();
        let made = by(
            &format!("over-{hand}"),
            create("zone.toml", SECONDARY),
            hand,
        );
        let (setting, said) = refusal(
            manager
                .submit(made, UnixSeconds::new(310))
                .map(|done| done.revision),
        );
        assert_eq!(setting.as_deref(), Some("kind"), "hand {hand}: {said}");
        assert!(said.contains(OVER_A_JOURNAL), "hand {hand}: {said}");
        assert_eq!(
            manager.generations.current().unwrap(),
            before,
            "hand {hand}"
        );
    }
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(
        served(&live).is_none(),
        "a zone at the id after the restart"
    );
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(journal(&dir).exists(), "the restart keeps the journal");
    let elsewhere = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/other-test/zone.toml"),
        content: SECONDARY.replace("example.test", "other.test"),
    };
    submitted(&manager, "elsewhere", elsewhere, 400).expect("a secondary at another id");
}

/// A primary whose journal holds an update, turned into a secondary at its id, is refused by a
/// command of the API and by a hand edit, and the running revision stays. A restart then serves
/// the primary with its update replayed. Break: take the secondary in the judge, whatever trace
/// stands under its id.
#[test]
fn a_primary_with_a_journal_turned_into_a_secondary_is_refused() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    for hand in [false, true] {
        let before = manager.generations.current().unwrap();
        let turned = Payload::Batch(vec![
            replace("zone.toml", SECONDARY),
            delete("records.zone"),
        ]);
        let made = by(&format!("turned-{hand}"), turned, hand);
        let (setting, said) = refusal(
            manager
                .submit(made, UnixSeconds::new(310))
                .map(|done| done.revision),
        );
        assert_eq!(setting.as_deref(), Some("kind"), "hand {hand}: {said}");
        assert!(said.contains(OVER_A_JOURNAL), "hand {hand}: {said}");
        assert_eq!(
            manager.generations.current().unwrap(),
            before,
            "hand {hand}"
        );
    }
    drop(manager);
    let (_manager, live, _replayed) = restarted(&dir);
    let zone = served(&live).expect("the primary after the restart");
    assert_eq!(zone.stopped(), None);
    assert!(
        serves(&live, "h0"),
        "the update of the journal replays onto the primary"
    );
}

/// Put the journal of a primary of `example.test`, which holds one update, under the id of the
/// zone `example-test` in the state root of `dir`.
fn journal_of_a_primary_under(dir: &tempfile::TempDir) {
    let (other, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    std::fs::create_dir_all(journal(dir).parent().unwrap()).unwrap();
    std::fs::copy(journal(&other), journal(dir)).unwrap();
}

/// A start whose running revision holds a secondary at an id where the journal of a primary
/// stands stops the secondary with the words of its kind, and replays nothing onto it: the zone
/// holds no record. Each later start does the same. Break: take the secondary out of the stop of
/// the start, which then replays the journal of the primary onto the zone of the secondary.
#[test]
fn a_start_stops_a_secondary_over_a_journal() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    journal_of_a_primary_under(&dir);
    for start in 0..2 {
        let (manager, live, replayed) = restarted(&dir);
        let stopped: Vec<&str> = replayed
            .stopped
            .iter()
            .filter(|(id, _)| id.as_str() == "example-test")
            .map(|(_, reason)| reason.as_str())
            .collect();
        assert!(
            stopped.len() == 1 && stopped[0].contains(OVER_A_JOURNAL),
            "start {start}: {stopped:?}"
        );
        assert!(
            replayed.replayed.is_empty(),
            "start {start}: {:?}",
            replayed.replayed
        );
        let zone = served(&live).expect("the secondary is in the set");
        let reason = zone.stopped().expect("the secondary is stopped");
        assert!(reason.contains(OVER_A_JOURNAL), "start {start}: {reason}");
        assert_eq!(zone.holds().count(), 0, "start {start}");
        assert!(!serves(&live, "h0"), "start {start}: the update replayed");
        drop(manager);
    }
}

/// A journal under a secondary that the revision that runs holds already refuses no later revision:
/// an edit of another zone passes, and the reading of that revision stops the secondary as the
/// start does, with no record of that journal. That holds for a journal there at the start, and
/// for one that comes under the running secondary after it, which the start did not stop. Break:
/// look for a trace under every secondary of the revision, which then refuses the edit of the
/// other zone; or drop the look from the reading of a generation, which then replays that journal.
#[test]
fn a_journal_under_a_running_secondary_refuses_no_other_edit() {
    for case in ["at-the-start", "after-the-start"] {
        let (dir, manager, _live) = secondary();
        drop(manager);
        if case == "at-the-start" {
            journal_of_a_primary_under(&dir);
        }
        let (manager, live, _replayed) = restarted(&dir);
        if case == "after-the-start" {
            assert!(
                served(&live).and_then(|zone| zone.stopped().map(str::to_owned))
                    == Some(String::from(zone::Zone::UNLOADED)),
                "{case}"
            );
            journal_of_a_primary_under(&dir);
        }
        submitted(&manager, "other", other_secondary(), 400).expect("an edit of another zone");
        let zone = served(&live).expect("the secondary is in the set");
        let reason = zone.stopped().expect("the secondary is stopped");
        assert!(reason.contains(OVER_A_JOURNAL), "{case}: {reason}");
        assert_eq!(zone.holds().count(), 0, "{case}");
        assert!(!serves(&live, "h0"), "{case}: the update replayed");
    }
}

/// The secondary `other.test` at the id `other-test`, made by a command.
fn other_secondary() -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from("zones/other-test/zone.toml"),
        content: SECONDARY.replace("example.test", "other.test"),
    }
}

/// Put a journal file that no read can open under the id `other-test` in `dir`: its mode lets
/// nobody read it, so a reader of it fails rather than stops the zone for damage.
fn unreadable_journal_under_other(dir: &tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt;
    let place = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("other-test");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(place.join(FILE), b"a journal of a primary").unwrap();
    std::fs::set_permissions(place.join(FILE), std::fs::Permissions::from_mode(0o000)).unwrap();
    root_reads_it();
}

/// Say where the mode of a planted journal keeps no read out: root reads a file of mode 0000, so
/// a reader of it stops the zone for damage, and the test passes without telling a read of that
/// journal from none.
fn root_reads_it() {
    if rustix::process::geteuid().is_root() {
        eprintln!(
            "as root, a journal of mode 0000 reads, so this test does not tell a read of it from \
             no read"
        );
    }
}

/// A secondary over a journal that does not read, which the start stops, holds no write of
/// another zone back: an update of the primary reads it as stopped, with no read of that journal,
/// so one held zone stops and none replays, and the update lands. The control: the secondary is
/// stopped with the words of its kind. Break: drop the arm of a secondary from `held_replays`,
/// where the read of that journal fails every update with SERVFAIL.
#[test]
fn a_held_secondary_over_a_journal_holds_no_update_of_another_zone() {
    let (dir, manager, _live) = serving();
    submitted(&manager, "other", other_secondary(), 150).expect("a secondary beside");
    drop(manager);
    unreadable_journal_under_other(&dir);
    let (manager, live, replayed) = restarted(&dir);
    let other = zone::ZoneId::new("other-test").unwrap();
    let stop = replayed.stopped.iter().find(|(id, _)| *id == other);
    assert!(
        stop.is_some_and(|(_, reason)| reason.contains(OVER_A_JOURNAL)),
        "{:?}",
        replayed.stopped
    );
    let held = manager.hold_applying().unwrap();
    let read = manager
        .held_replays(
            &held,
            crate::command::journal::updates::Writing::RecordChange,
            &example_test(),
        )
        .expect("the held zones read");
    assert_eq!(read.counts_for_tests(), (0, 1), "the secondary, stopped");
    assert!(read.stops[0].1.contains(OVER_A_JOURNAL), "{:?}", read.stops);
    drop(held);
    update_n(&manager, 1, 200);
    assert!(serves(&live, "h1"), "the update of the primary lands");
}

/// A remake of a primary with no journal, and a cut of a primary whose last frame is damaged, with
/// the server stopped, each read a secondary over a journal that does not read as stopped beside
/// it, and do not refuse for that journal. Break: drop the look for a journal under a secondary
/// from `check_after`, where each command is refused because the journal of the secondary cannot
/// be read.
#[test]
fn a_remake_and_a_cut_beside_a_secondary_over_a_journal_read_it_as_stopped() {
    let (dir, manager, _live) = serving();
    submitted(&manager, "other", other_secondary(), 150).expect("a secondary beside");
    drop(manager);
    unreadable_journal_under_other(&dir);
    let decided = stopped(&dir).stopped().decide_remake(&example_test());
    assert!(
        matches!(decided, Ok(RemakeDecision::Remake(_))),
        "{decided:?}"
    );
    let (dir, manager, _live) = serving();
    submitted(&manager, "other", other_secondary(), 150).expect("a secondary beside");
    for n in 1..=3 {
        update_n(&manager, n, 200);
    }
    generation(&manager, "note", note(), 250);
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    unreadable_journal_under_other(&dir);
    let decided = stopped(&dir).stopped().decide_cut(&example_test(), None);
    assert!(matches!(decided, Ok(CutDecision::Cut(_))), "{decided:?}");
}

/// Whether the record of the running revision of `manager` neither marks nor lists a journal of
/// `example-test`.
#[cfg(debug_assertions)]
fn unmarked(manager: &ConfigManager) -> bool {
    let (marks, listed) = running_record(manager);
    !marks.iter().any(|marks| marks.zone == "example-test")
        && !listed.iter().any(|zone| zone == "example-test")
}

/// An empty journal that comes under a running secondary gets no marks from a generation: an
/// edit of another zone records none, and stops the secondary over that journal, and a restart
/// does the same. Marks of the secondary that the record of the parent holds, as an older build
/// wrote them, do not carry forward. Break: mark the journal of a secondary in the judge, where the
/// edit records the marks of that journal as the secondary's own. The journal is made through a
/// hook that builds with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_generation_marks_no_journal_under_a_secondary() {
    let (dir, manager, live) = secondary();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    submitted(&manager, "other", other_secondary(), 300).expect("an edit of another zone");
    assert!(unmarked(&manager), "{:?}", running_record(&manager));
    let over = |live: &Live| {
        let reason = served(live).and_then(|zone| zone.stopped().map(str::to_owned));
        assert!(
            reason
                .as_deref()
                .is_some_and(|reason| reason.contains(OVER_A_JOURNAL)),
            "{reason:?}"
        );
    };
    over(&live);
    #[cfg(debug_assertions)]
    {
        set_marks(&manager, header.id.octets(), (0, [0; 32]), (0, [0; 32]));
        submitted(&manager, "note", note(), 310).expect("an edit that touches no zone");
        assert!(unmarked(&manager), "{:?}", running_record(&manager));
    }
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    over(&live);
    assert!(unmarked(&manager), "{:?}", running_record(&manager));
}

/// The start reads no freeze state of a secondary that it stops over a journal, so a primary made
/// at that id after the secondary is deleted reads that journal for its doubt, as a zone new to
/// the process. Break: count the id as read before the stop over a journal, where the primary
/// takes no doubt.
#[test]
fn a_primary_made_where_a_secondary_stopped_over_a_journal_reads_its_doubt() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    journal_of_a_primary_under(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(
        !replayed.read.contains(&example_test()),
        "{:?}",
        replayed.read
    );
    assert!(!manager.freeze_state_read(&example_test()));
    submitted(&manager, "deleted", delete("zone.toml"), 300).expect("the delete of the secondary");
    let made = Payload::Batch(vec![
        create("zone.toml", PLAIN),
        create("records.zone", &records_at(1, false)),
    ]);
    submitted(&manager, "primary", made, 310).expect("a primary at the id");
    assert!(manager.freeze_state_read(&example_test()));
}

/// A primary with no update policy, whose journal holds an update that a checkpoint put in its
/// files, turned into a secondary at its id: the judge alone refuses it, by a command of the API
/// and by a hand edit, naming `kind`. No rule of a zone that takes updates holds it, and its
/// journal holds no change that its files lack. A restart serves the primary with its update.
/// Break: take the secondary in the judge, whatever trace stands under its id, where the turn
/// lands.
#[test]
fn the_judge_alone_refuses_a_primary_with_no_policy_turned_into_a_secondary() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(220),
    ));
    assert!(journal(&dir).exists(), "the checkpoint keeps the journal");
    without_policy(&manager, 250);
    for hand in [false, true] {
        let before = manager.generations.current().unwrap();
        let turned = Payload::Batch(vec![
            replace("zone.toml", SECONDARY),
            delete("records.zone"),
        ]);
        let made = by(&format!("turned-{hand}"), turned, hand);
        let (setting, said) = refusal(
            manager
                .submit(made, UnixSeconds::new(310))
                .map(|done| done.revision),
        );
        assert_eq!(setting.as_deref(), Some("kind"), "hand {hand}: {said}");
        assert!(said.contains(OVER_A_JOURNAL), "hand {hand}: {said}");
        assert_eq!(
            manager.generations.current().unwrap(),
            before,
            "hand {hand}"
        );
    }
    drop(manager);
    let (_manager, live, _replayed) = restarted(&dir);
    assert_eq!(
        served(&live).and_then(|zone| zone.stopped().map(str::to_owned)),
        None
    );
    assert!(serves(&live, "h0"), "the update replays onto the primary");
}

/// A secondary that the start stopped over a journal takes no change of its files, and the refusal
/// gives the way out of its id: a change of its apex and a turn into a primary are refused with
/// words that name no journal command, which a secondary refuses. The control: the delete that the
/// words name works. Break: the words of every other stopped zone, which name a journal cut and a
/// remake.
#[test]
fn a_secondary_stopped_over_a_journal_is_refused_an_edit_with_the_way_out_of_its_id() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    journal_of_a_primary_under(&dir);
    let (manager, _live, _replayed) = restarted(&dir);
    let edits = [
        (
            "apex",
            replace(
                "zone.toml",
                &SECONDARY.replace("example.test", "moved.test"),
            ),
        ),
        (
            "turned",
            Payload::Batch(vec![
                replace("zone.toml", PLAIN),
                create("records.zone", &records_at(1, false)),
            ]),
        ),
    ];
    for (name, edit) in edits {
        let (_, said) = refusal(submitted(&manager, name, edit, 300));
        assert!(
            said.contains("no journal command brings this one back")
                && said.contains("make the secondary under another id"),
            "{name}: {said}"
        );
        assert!(!said.contains("tadoru zone journal"), "{name}: {said}");
    }
    submitted(&manager, "deleted", delete("zone.toml"), 310).expect("the delete of the secondary");
}

/// The secondary `<label>.test` at the id `<label>-test`, made by a command.
fn secondary_at(label: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/zone.toml")),
        content: SECONDARY.replace("example.test", &format!("{label}.test")),
    }
}

/// Secondaries with no copy yet, each stopped `unloaded`, take no room of a held zone in a
/// generation: with a room of the set below the room of a file for each of three, an edit that
/// touches no zone and one more secondary both land. Break: count each stopped secondary as a held
/// zone, which then refuses every generation with the room of the set.
#[test]
fn secondaries_with_no_copy_take_no_room_of_a_generation() {
    let (_dir, manager, live) = taking();
    for label in ["one", "two", "three"] {
        submitted(&manager, label, secondary_at(label), 100).expect("a secondary");
    }
    let unloaded = live
        .load()
        .zones
        .iter()
        .filter(|zone| zone.stopped() == Some(zone::Zone::UNLOADED))
        .count();
    assert_eq!(unloaded, 3);
    manager.set_room_for_tests(1 << 20, 1 << 20);
    submitted(&manager, "note", note(), 200).expect("an edit that touches no zone");
    submitted(&manager, "four", secondary_at("four"), 210).expect("one more secondary");
}

/// The gauge `dns_journal_transactions` counts 0 for a secondary over a journal of a primary that
/// holds one transaction, and reads nothing under its id. Break: count the journal under the
/// secondary as a journal of its own, which then counts its transaction.
#[test]
fn the_gauge_counts_no_journal_under_a_secondary() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    journal_of_a_primary_under(&dir);
    let (manager, _live, _replayed) = restarted(&dir);
    manager.set_gauge_settle_for_tests(std::time::Duration::ZERO);
    let reads = || crate::command::zone_files::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
    let before = reads();
    let counts = manager.zones().journal_transactions();
    assert_eq!(
        counts.get(&example_test()),
        Some(&crate::command::JournalCount::Count(0)),
        "{counts:?}"
    );
    assert_eq!(
        reads(),
        before,
        "the gauge read the journal under the secondary"
    );
}
