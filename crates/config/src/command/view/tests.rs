#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::AtomicBool;
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::journal::updates::tests::{add, command, restarted, sent_by, stranger};
use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
use crate::{ChangeOrigin, Command, Payload};
use settings::live::Live;

/// The command that adds `example-test` from its two files.
fn add_zone() -> Command {
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    Command {
        id: id("add-zone"),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
    }
}

/// A command that sets `max_retries` to `value`, which changes no zone.
fn set_retries(name: &str, value: &str) -> Command {
    Command {
        id: id(name),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Set {
            path: std::path::PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: String::from(value),
        },
    }
}

/// A manager with a live snapshot that serves `example-test`.
fn serving() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    manager.submit(add_zone(), UnixSeconds::new(100)).unwrap();
    (dir, manager)
}

fn example_test() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// The applier publishes a view as it lets its lock go: the view of a revision holds the
/// snapshot of that revision and the state of each zone of an operator in it.
#[test]
fn a_command_publishes_the_view_of_its_revision() {
    let (_dir, manager) = serving();
    let view = manager.zones().zone_view().expect("a view");
    let revision = manager.generations.current().unwrap().unwrap();
    assert_eq!(view.snapshot.revision, revision);
    let zones = view.zones().unwrap();
    let status = zones.get(&example_test()).expect("the zone");
    assert_eq!(status.serving, None);
    assert_eq!(status.head, ZoneHead::Files);
    assert!(view.records_version(&example_test()).is_some());
}

/// The version of the records of `example-test` in a view built again now.
fn version_now(manager: &ConfigManager) -> String {
    manager.view.store(None);
    manager.locked_for_tests(|locked| locked.publish_view());
    manager
        .zones()
        .zone_view()
        .unwrap()
        .records_version(&example_test())
        .expect("a version")
}

/// The records of `example-test` that the live snapshot serves, as text.
fn served_text(manager: &ConfigManager) -> String {
    let snapshot = manager.live().unwrap().snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == &example_test())
        .unwrap();
    zone.export()
}

/// The version names what the records of a zone are made from. The same
/// view gives the same version. A record of the same revision with another nonce, as after a
/// restore that brings the revision number back, gives the same version where the files and
/// the journal are the same. A zone that the view does not hold has none.
#[cfg(debug_assertions)]
#[test]
fn the_version_names_the_inputs_of_the_zone() {
    let (_dir, manager) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    let first = version_now(&manager);
    assert_eq!(version_now(&manager), first, "the same inputs");
    let mut record = manager.recorded_generation(revision).unwrap().unwrap();
    record.nonce = Some([0x5a; 16]);
    set_record(&manager, revision.value(), Some(record.to_bytes().unwrap()));
    assert_eq!(
        version_now(&manager),
        first,
        "another nonce, the same records"
    );
    let view = manager.zones().zone_view().unwrap();
    assert_eq!(
        view.records_version(&zone::ZoneId::new("no-such-zone").unwrap()),
        None
    );
}

/// The version moves with a change of its zone alone. A revision that changes another file,
/// and an update and a checkpoint of another zone, leave it. An update of the zone, an edit of
/// a file of its directory, and a checkpoint of the zone move it. A first journal that an
/// update makes under a revision, and the next revision that marks it, leave it as the update
/// left it. Two states with one version serve the same records.
#[test]
fn the_version_moves_with_a_change_of_its_zone_alone() {
    let (_dir, manager) = serving();
    updates_tests::add_room_zone(&manager);
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut note = |manager: &ConfigManager| {
        let version = version_now(manager);
        seen.push((version.clone(), served_text(manager)));
        version
    };
    let start = note(&manager);
    manager
        .submit(set_retries("r1", "4"), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(note(&manager), start, "another file");
    manager
        .zones()
        .submit_update(updates_tests::other_command("o1", 1), UnixSeconds::new(210))
        .unwrap();
    assert_eq!(note(&manager), start, "an update of another zone");
    manager
        .zones()
        .checkpoint(
            &zone::ZoneId::new("other-test").unwrap(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(220),
        )
        .unwrap();
    assert_eq!(note(&manager), start, "a checkpoint of another zone");

    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(230))
        .unwrap();
    let updated = note(&manager);
    assert_ne!(updated, start, "an update of the zone");
    // The first journal of the zone is not in the marks of the running revision. The next
    // revision marks it at the base of its header, and the version stays.
    manager
        .submit(set_retries("r2", "5"), UnixSeconds::new(240))
        .unwrap();
    assert_eq!(
        note(&manager),
        updated,
        "the revision that marks the first journal"
    );
    manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap();
    let checkpointed = note(&manager);
    assert_ne!(checkpointed, updated, "a checkpoint of the zone");
    manager
        .submit(
            Command {
                id: id("meta"),
                origin: ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                    content: format!("{ZONE_META}# a comment\n"),
                },
            },
            UnixSeconds::new(260),
        )
        .unwrap();
    assert_ne!(
        note(&manager),
        checkpointed,
        "an edit of a file of its directory"
    );

    for (version, text) in &seen {
        for (other, other_text) in &seen {
            if version == other {
                assert_eq!(text, other_text, "one version, one set of records");
            }
        }
    }
}

/// The version and the records that the snapshot holds of `example-test`, where it has a
/// version. A zone stopped for its journal or unsettled has none, and a zone turned off has
/// one, with the records that its files and its journal give.
fn read_now(manager: &ConfigManager) -> Option<(String, String)> {
    manager.view.store(None);
    manager.locked_for_tests(|locked| locked.publish_view());
    let version = manager
        .zones()
        .zone_view()?
        .records_version(&example_test())?;
    Some((version, served_text(manager)))
}

/// A zone that the start stops for its journal is named [`ZoneState::Stopped`], is held
/// stopped, and has no version, as the snapshot holds an empty zone in its place. The zone has
/// no head of the journal after the start, so nothing but the stop keeps it from the version of
/// its files.
#[test]
fn a_zone_stopped_for_its_journal_has_no_version() {
    let (dir, manager) = serving();
    for (name, label, last) in [("u1", "h1", 1), ("u2", "h2", 2)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    let path = updates_tests::journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() - 20;
    bytes[middle] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let (manager, _live, _) = restarted(&dir);
    manager.view.store(None);
    manager.locked_for_tests(|locked| locked.publish_view());
    let view = manager.zones().zone_view().unwrap();
    let status = view.zones().unwrap().get(&example_test()).unwrap().clone();
    assert!(
        matches!(status.serving, Some((ZoneState::Stopped, _))),
        "{:?}",
        status.serving
    );
    assert!(status.stopped);
    assert_eq!(status.head, ZoneHead::Files, "the start keeps no head");
    assert_eq!(view.records_version(&example_test()), None);
}

/// A zone that `zone.toml` turns off and that the start stops for its journal is named
/// [`ZoneState::Off`] in its state, with the reason of the switch, as a zone turned off is.
/// The snapshot holds an empty zone in its place, so it has no version. A
/// zone turned off whose journal reads keeps its version, and so does the same zone after a
/// start.
#[test]
fn a_zone_turned_off_and_stopped_has_no_version() {
    let (dir, manager) = serving();
    for (name, label, last) in [("u1", "h1", 1), ("u2", "h2", 2)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    let off = Command {
        id: id("off"),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: meta_of(true, 0),
        },
    };
    manager.submit(off, UnixSeconds::new(300)).unwrap();
    let state = |manager: &ConfigManager| {
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        let view = manager.zones().zone_view().unwrap();
        let status = view.zones().unwrap().get(&example_test()).unwrap().clone();
        (status, view.records_version(&example_test()))
    };
    let (status, version) = state(&manager);
    assert!(matches!(status.serving, Some((ZoneState::Off, _))));
    assert!(!status.stopped);
    let version = version.expect("a zone turned off has a version");
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    let (status, again) = state(&manager);
    assert!(!status.stopped);
    assert_eq!(again.as_deref(), Some(version.as_str()), "a start");
    drop(manager);

    let path = updates_tests::journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() - 20;
    bytes[middle] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let (manager, _live, _) = restarted(&dir);
    let (status, version) = state(&manager);
    assert!(status.stopped, "the start stops the zone for its journal");
    assert!(
        matches!(&status.serving, Some((ZoneState::Off, reason)) if reason.contains("turns the zone off")),
        "{:?}",
        status.serving
    );
    assert_eq!(version, None);
    assert_eq!(read_now(&manager), None);
}

/// A checkpoint and a thaw write the head into the files, so a start finds no transaction to
/// replay. The version after the start is the version before it, with the same records. Review
/// found the version of the head kept until the start, and another version after it.
#[test]
fn a_start_after_a_checkpoint_or_a_thaw_keeps_the_version() {
    let (dir, manager) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(210),
        )
        .unwrap();
    let checkpointed = read_now(&manager).expect("a version");
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    assert_eq!(read_now(&manager).unwrap(), checkpointed, "a checkpoint");

    manager
        .zones()
        .submit_update(command("u2", add("h2", 2)), UnixSeconds::new(300))
        .unwrap();
    let by_hand = crate::command::tests::by_hand();
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                by_hand.clone(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(310),
        )
        .unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                by_hand,
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let thawed = read_now(&manager).expect("a version");
    assert_ne!(thawed, checkpointed);
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    assert_eq!(read_now(&manager).unwrap(), thawed, "a thaw");
}

/// A rollback to the files of a revision before an update serves those files, with the serial
/// moved forward. The version is another than the version of the update, though this process
/// keeps a head of the journal, and a start keeps it. Review found the version of the update
/// kept over the files.
#[test]
fn a_rollback_to_the_files_gives_the_version_of_the_files() {
    let (dir, manager) = serving();
    let at_files = read_now(&manager).expect("a version");
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    let updated = read_now(&manager).expect("a version");
    assert_ne!(updated, at_files);
    manager
        .submit(set_retries("r1", "4"), UnixSeconds::new(210))
        .unwrap();
    assert_eq!(
        read_now(&manager).unwrap(),
        updated,
        "a revision that marks"
    );
    manager
        .submit(
            Command {
                id: id("back"),
                origin: ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Rollback {
                    to: Revision::new(1),
                },
            },
            UnixSeconds::new(220),
        )
        .unwrap();
    let rolled = read_now(&manager).expect("a version");
    assert_ne!(rolled.0, updated.0, "the rollback");
    assert!(!rolled.1.contains("h1"), "{}", rolled.1);
    assert_ne!(rolled, at_files, "the serial moved");
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    assert_eq!(read_now(&manager).unwrap(), rolled, "the start");
}

/// The view reads no journal. The version of a zone whose first journal the marks do not name
/// yet stays while that journal cannot be read, through an update of another zone. Review found
/// a header read at each view, under the lock, whose failure gave another version.
#[test]
fn a_journal_that_does_not_read_moves_no_version() {
    let (dir, manager) = serving();
    updates_tests::add_room_zone(&manager);
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    let before = version_now(&manager);
    let path = updates_tests::journal(&dir);
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    manager
        .zones()
        .submit_update(updates_tests::other_command("o1", 1), UnixSeconds::new(210))
        .unwrap();
    assert_eq!(version_now(&manager), before);
    std::fs::rename(&aside, &path).unwrap();
}

/// A view for the tests gives a version only with the inputs of a view, and a head that the
/// inputs do not hold gives none.
#[test]
fn a_view_for_tests_gives_a_version_with_its_inputs_alone() {
    let (_dir, manager) = serving();
    let view = manager.zones().zone_view().unwrap();
    let version = view.records_version(&example_test()).unwrap();
    let zones = view.zones().unwrap().clone();
    let bare = ZoneView::for_tests(Arc::clone(&view.snapshot), Ok(zones.clone()), None);
    assert_eq!(bare.records_version(&example_test()), None);
    let with = ZoneView::for_tests(Arc::clone(&view.snapshot), Ok(zones.clone()), Some(&view));
    assert_eq!(with.records_version(&example_test()), Some(version));
    let mut at = zones;
    at.get_mut(&example_test()).unwrap().head = ZoneHead::At(JournalPlace {
        journal: [7; 16],
        sequence: 1,
    });
    let unknown = ZoneView::for_tests(Arc::clone(&view.snapshot), Ok(at), Some(&view));
    assert_eq!(unknown.records_version(&example_test()), None);
}

/// Each part of a head `At` moves the version: the journal, the place, the history, and the
/// base of its header where the marks of the revision do not name the journal. The head is
/// set alone, and the snapshot stays, so this holds the inputs of the hash and nothing that the
/// zone serves.
#[cfg(debug_assertions)]
#[test]
fn each_part_of_a_head_moves_the_version() {
    let (_dir, manager) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .submit(set_retries("r1", "4"), UnixSeconds::new(210))
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let Some(
        head @ Head::At {
            place,
            history,
            header_base,
            ..
        },
    ) = manager.head(&example_test())
    else {
        panic!("the update leaves a head");
    };
    let journal = version_now(&manager);
    let with = |head: Head| {
        manager.set_head(&example_test(), head);
        version_now(&manager)
    };
    let at = |place: JournalPlace, history, header_base| Head::At {
        place,
        history,
        revision: revision.value(),
        header_base,
    };
    let other_journal = JournalPlace {
        journal: [7; 16],
        ..place
    };
    let other_place = JournalPlace {
        sequence: place.sequence + 1,
        ..place
    };
    for (part, moved) in [
        ("the journal", at(other_journal, history, header_base)),
        ("the place", at(other_place, history, header_base)),
        ("the history", at(place, [9; 32], header_base)),
    ] {
        assert_ne!(with(moved), journal, "{part}");
    }
    // The marks of the revision name the journal at its base, so the base of the header does
    // not count. With the marks gone, it does.
    assert_eq!(with(at(place, history, header_base + 1)), journal);
    let mut record = manager.recorded_generation(revision).unwrap().unwrap();
    record.journals.clear();
    set_record(&manager, revision.value(), Some(record.to_bytes().unwrap()));
    assert_eq!(with(head), journal, "the base of the header is the base");
    assert_ne!(
        with(at(place, history, header_base + 1)),
        journal,
        "the base"
    );
}

/// A journal that goes missing under a running server gives the zone a reason at its files,
/// and refuses the next update, but the snapshot still serves the zone of the head. So the
/// version stays the version of the head, with the same records. Review found the version of
/// the files given to the records of the head.
#[test]
fn a_journal_that_goes_missing_keeps_the_version_of_its_head() {
    let (dir, manager) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .submit(set_retries("r1", "4"), UnixSeconds::new(210))
        .unwrap();
    let before = read_now(&manager).expect("a version");
    assert!(before.1.contains("h1"), "{}", before.1);
    std::fs::remove_file(updates_tests::journal(&dir)).unwrap();
    assert!(
        manager
            .zones()
            .submit_update(command("u2", add("h2", 2)), UnixSeconds::new(220))
            .is_err()
    );
    assert!(
        manager
            .at_files
            .lock()
            .unwrap()
            .contains_key(&example_test()),
        "a reason at the files"
    );
    assert_eq!(read_now(&manager).unwrap(), before);
}

/// A generator of the property test, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// The text of `zone.toml` of `example-test`: on or off, with `edits` comments.
fn meta_of(off: bool, edits: u64) -> String {
    let switch = if off { "enabled = false\n" } else { "" };
    let comments: String = (0..edits).map(|edit| format!("# edit {edit}\n")).collect();
    format!("{switch}{ZONE_META}{comments}")
}

/// A journal command of the command line, as `tadoru zone journal` records it.
fn journal_command<'a>(
    id: &'a tadoru_core::CommandId,
    origin: &'a ChangeOrigin,
    summary: &'a str,
) -> state::JournalCommand<'a> {
    state::JournalCommand {
        id,
        origin,
        by: Box::leak(Box::new(tadoru_core::Acting::server())),
        summary,
        now: tadoru_core::UnixSeconds::new(500),
    }
}

/// The kinds of step of [`one_version_names_one_set_of_records`], by the number it draws.
const STEPS: [&str; 11] = [
    "an update",
    "an update of another zone",
    "a revision of another file",
    "an edit of zone.toml",
    "a checkpoint",
    "a rollback",
    "a freeze and a thaw",
    "turning the zone off or on",
    "a start",
    "a cut and a start",
    "a remake and a start",
];

/// Two states of one zone with one version serve the same records, over
/// random runs of every change that the version names or passes over: an update of the zone
/// and of another zone, a revision of another file, an edit of `zone.toml`, a checkpoint, a
/// rollback, a start, a freeze and a thaw, turning the zone off and on, and a cut and a remake
/// with the server stopped. A start that serves the same records keeps the version. Each kind
/// of step lands at least once, so a run of refusals cannot pass.
#[test]
fn one_version_names_one_set_of_records() {
    // How many steps of each kind landed, the starts that compared a version, and the pairs of
    // states with one version.
    let mut landed = [0usize; STEPS.len()];
    let (mut starts, mut pairs) = (0, 0);
    for seed in 1..=16u64 {
        let mut draws = Draws(0x9e37_79b9_7f4a_7c15 ^ seed);
        let (dir, first) = serving();
        updates_tests::add_room_zone(&first);
        let mut seen: Vec<(String, String, String)> = Vec::new();
        seen.extend(
            read_now(&first)
                .map(|(version, text)| (version, text, format!("seed {seed} at first"))),
        );
        let mut manager = Some(first);
        let (mut off, mut edits) = (false, 0);
        for step in 0..16u64 {
            let now = 1_000 + i64::try_from(step).unwrap() * 10;
            let name = |kind: &str| format!("{kind}-{seed}-{step}");
            let last = u8::try_from(step + 1).unwrap();
            let running = manager.as_ref().unwrap();
            let before = read_now(running);
            let kind = usize::try_from(draws.below(11)).unwrap();
            let done = match kind {
                0 => running
                    .zones()
                    .submit_update(
                        command(&name("u"), add(&name("h"), last)),
                        UnixSeconds::new(now),
                    )
                    .is_ok(),
                1 => {
                    let other = updates_tests::other_command(&name("o"), last);
                    running
                        .zones()
                        .submit_update(other, UnixSeconds::new(now))
                        .is_ok()
                }
                2 => running
                    .submit(
                        set_retries(&name("r"), &step.to_string()),
                        UnixSeconds::new(now),
                    )
                    .is_ok(),
                3 | 7 => {
                    let (now_off, now_edits) = match kind {
                        3 => (off, edits + 1),
                        _ => (!off, edits),
                    };
                    let meta = Command {
                        id: id(&name("meta")),
                        origin: ChangeOrigin::Filesystem,
                        authority: tadoru_core::rights::Authority::Server,
                        acting: tadoru_core::Acting::server(),
                        revision: None,
                        payload: Payload::ReplaceFile {
                            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                            content: meta_of(now_off, now_edits),
                        },
                    };
                    let done = running.submit(meta, UnixSeconds::new(now)).is_ok();
                    if done {
                        (off, edits) = (now_off, now_edits);
                    }
                    done
                }
                4 => matches!(
                    running.zones().checkpoint(
                        &example_test(),
                        (
                            crate::command::tests::by_hand(),
                            tadoru_core::rights::Authority::Socket,
                            tadoru_core::Acting::server()
                        ),
                        UnixSeconds::new(now)
                    ),
                    Ok(crate::Checkpointed::Made(_))
                ),
                5 => {
                    let current = running.generations.current().unwrap().unwrap();
                    let to = 1 + draws.below(current.value());
                    let back = Command {
                        id: id(&name("back")),
                        origin: ChangeOrigin::Filesystem,
                        authority: tadoru_core::rights::Authority::Server,
                        acting: tadoru_core::Acting::server(),
                        revision: None,
                        payload: Payload::Rollback {
                            to: Revision::new(to),
                        },
                    };
                    let done = running.submit(back, UnixSeconds::new(now)).is_ok();
                    if done {
                        // The zone.toml put back is not known here, so the next edit of it
                        // writes the whole text again.
                        (off, edits) = (false, 0);
                    }
                    done
                }
                6 => {
                    let by_hand = crate::command::tests::by_hand();
                    let frozen = running
                        .zones()
                        .freeze(
                            &example_test(),
                            id(&name("f")),
                            (
                                by_hand.clone(),
                                tadoru_core::rights::Authority::Socket,
                                tadoru_core::Acting::server(),
                            ),
                            UnixSeconds::new(now),
                        )
                        .is_ok();
                    let thawed = running
                        .zones()
                        .thaw(
                            &example_test(),
                            id(&name("t")),
                            (
                                by_hand,
                                tadoru_core::rights::Authority::Socket,
                                tadoru_core::Acting::server(),
                            ),
                            UnixSeconds::new(now + 1),
                            crate::ThawSerial::AsWritten,
                        )
                        .is_ok();
                    frozen && thawed
                }
                _ => {
                    // A start, alone or after a cut or a remake with the server stopped.
                    drop(manager.take());
                    let path = updates_tests::journal(&dir);
                    let stopped =
                        ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
                    let origin = crate::command::tests::by_hand();
                    let command_id = id(&name("journal"));
                    let mut done = kind == 8;
                    if kind == 9 && path.exists() {
                        let mut bytes = std::fs::read(&path).unwrap();
                        *bytes.last_mut().unwrap() ^= 1;
                        std::fs::write(&path, &bytes).unwrap();
                        if let Ok(crate::CutDecision::Cut(cut)) =
                            stopped.stopped().decide_cut(&example_test(), None)
                        {
                            let command = journal_command(&command_id, &origin, "cut");
                            done = stopped.stopped().make_cut(cut, &command).is_ok();
                        }
                    }
                    if kind == 10 && path.exists() {
                        std::fs::remove_file(&path).unwrap();
                        if let Ok(crate::RemakeDecision::Remake(remake)) =
                            stopped.stopped().decide_remake(&example_test())
                        {
                            let command = journal_command(&command_id, &origin, "remake");
                            done = stopped.stopped().make_remake(remake, &command).is_ok();
                        }
                    }
                    drop(stopped);
                    let (restarted, _live, _) = restarted(&dir);
                    let after = read_now(&restarted);
                    if kind == 8
                        && let (Some(before), Some(after)) = (&before, &after)
                        && before.1 == after.1
                    {
                        assert_eq!(before.0, after.0, "seed {seed} step {step}: a start");
                        starts += 1;
                    }
                    manager = Some(restarted);
                    done
                }
            };
            landed[kind] += usize::from(done);
            if let Some((version, text)) = read_now(manager.as_ref().unwrap()) {
                let at = format!("seed {seed} step {step}: {}", STEPS[kind]);
                seen.push((version, text, at));
            }
        }
        for (index, (version, text, at)) in seen.iter().enumerate() {
            for (other, other_text, other_at) in &seen[index + 1..] {
                if version == other {
                    assert_eq!(text, other_text, "{at} and {other_at}: one version");
                    pairs += 1;
                }
            }
        }
    }
    let report: Vec<String> = STEPS
        .iter()
        .zip(landed)
        .map(|(step, count)| format!("{step}: {count}"))
        .collect();
    assert!(
        landed.iter().all(|count| *count > 0) && starts > 0 && pairs > 0,
        "{report:?}, starts compared {starts}, pairs {pairs}"
    );
}

/// Point the generation of the record of `revision` at `generation`, or at nothing.
#[cfg(debug_assertions)]
fn set_record(manager: &ConfigManager, revision: u64, generation: Option<Vec<u8>>) {
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            (generation, i64::try_from(revision).unwrap()),
        )
        .unwrap();
}

/// A record of the live revision that is missing, that names another revision, or that does
/// not read gives a view whose states do not read, rather than a zone that reads as healthy.
/// The first two have no record of the revision, and the third names why the record does not
/// read. Break: answer every case as a record that does not read.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_is_missing_or_names_another_revision_gives_no_states() {
    for case in ["missing", "another revision", "unreadable"] {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let mut before = manager.recorded_generation(revision).unwrap().unwrap();
        before.revision = Revision::new(revision.value() + 7);
        let generation = match case {
            "missing" => None,
            "unreadable" => Some(b"not a record".to_vec()),
            _ => Some(before.to_bytes().unwrap()),
        };
        set_record(&manager, revision.value(), generation);
        // A view of a new revision reads the record again.
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        let view = manager.zones().zone_view().unwrap();
        let refused = view.zones().unwrap_err();
        match case {
            "unreadable" => assert!(
                matches!(refused, ZonesUnread::Record { revision: at, .. } if *at == revision),
                "{case}: {refused:?}"
            ),
            _ => {
                let no_record = matches!(
                    refused,
                    ZonesUnread::NoRecord { revision: at } if *at == revision
                );
                assert!(no_record, "{case}: {refused:?}");
                assert_eq!(
                    refused.to_string(),
                    format!(
                        "revision {revision} has no record that reads, so the state of its \
                             zones is not known"
                    )
                );
            }
        }
    }
}

/// Each cause of states that do not read gives the words that a reader puts in its answer, and
/// nothing else. Break: put the name of the variant in front of the words.
#[test]
fn states_that_do_not_read_say_their_cause_in_words() {
    assert_eq!(
        ZonesUnread::Lost.to_string(),
        "a writer of the configuration failed while it held the zones, so their state is not \
             known until the next writer builds it again"
    );
    assert_eq!(
        ZonesUnread::NoRecord {
            revision: Revision::new(3)
        }
        .to_string(),
        "revision 3 has no record that reads, so the state of its zones is not known"
    );
    let moved = ZonesUnread::Record {
        revision: Revision::new(3),
        cause: Arc::new(crate::command::CommandError::Moved {
            base: Revision::new(2),
        }),
    };
    assert_eq!(
        moved.to_string(),
        "the record of revision 3 does not read: the configuration moved past revision 2 \
             while the change was checked, and nothing was recorded. Send it again"
    );
}

/// A read of the record that failed once is not kept: the next writer of the same revision
/// reads it again, even one that changes nothing, and its view reads. Review found one failed
/// read kept for every view of the revision.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_failed_to_read_once_reads_again_at_the_next_writer() {
    let (_dir, manager) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    set_record(&manager, revision.value(), None);
    // A first view of the revision reads the record.
    manager.view.store(None);
    manager.locked_for_tests(|locked| locked.publish_view());
    assert!(manager.zones().zone_view().unwrap().zones().is_err());
    set_record(&manager, revision.value(), Some(record.to_bytes().unwrap()));
    let refused = sent_by(
        command("r1", add("a", 1)),
        stranger(),
        tadoru_core::Transport::Tcp,
    );
    assert!(
        manager
            .zones()
            .submit_update(refused, UnixSeconds::new(200))
            .is_err()
    );
    let view = manager.zones().zone_view().unwrap();
    assert_eq!(view.snapshot.revision, revision);
    assert!(view.zones().unwrap().contains_key(&example_test()));
}

/// A refused update changes no snapshot, no head and no zone at its files, so the applier
/// builds no view: the reader finds the same view after it. An update that lands builds the
/// view of its head. Review found every writer building the view again.
#[test]
fn a_refused_update_builds_no_view() {
    let (_dir, manager) = serving();
    let before = manager.zones().zone_view().unwrap();
    for name in ["r1", "r2"] {
        let refused = sent_by(
            command(name, add("a", 1)),
            stranger(),
            tadoru_core::Transport::Tcp,
        );
        assert!(
            manager
                .zones()
                .submit_update(refused, UnixSeconds::new(200))
                .is_err()
        );
    }
    // The prerequisite "new.example.test has an A record" fails, after the update is bound to
    // its journal.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(
        b"\x03new\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
    );
    let failing = dns_proto::Update::parse(&bytes).unwrap().into_owned();
    let error = manager
        .zones()
        .submit_update(command("r3", failing), UnixSeconds::new(250))
        .expect_err("the prerequisite fails");
    assert_eq!(error.rcode(), dns_proto::Rcode::NXRRSET, "{error}");
    assert!(Arc::ptr_eq(&before, &manager.zones().zone_view().unwrap()));
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    let after = manager.zones().zone_view().unwrap();
    assert!(!Arc::ptr_eq(&before, &after));
    let status = &after.zones().unwrap()[&example_test()];
    assert!(matches!(status.head, ZoneHead::At(_)), "{status:?}");
}

/// A hook of the query path that stalls the writer once armed: it says that it stalled, and
/// waits until the test lets it go.
#[derive(Default)]
struct Stall {
    armed: AtomicBool,
    /// Whether the hook stalled, and whether the test let it go.
    state: Mutex<(bool, bool)>,
    changed: std::sync::Condvar,
}

impl Stall {
    fn hold(&self) {
        if !self.armed.load(Ordering::SeqCst) {
            return;
        }
        let mut state = self.state.lock().unwrap();
        state.0 = true;
        self.changed.notify_all();
        while !state.1 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn stalled(&self) {
        let mut state = self.state.lock().unwrap();
        while !state.0 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

/// Whether `view` reads, as a GET of the zones answers 200, and is whole: its states name each
/// zone of an operator of its snapshot, and no other.
fn whole(view: &ZoneView) -> bool {
    let Ok(zones) = view.zones() else {
        return false;
    };
    let held: std::collections::BTreeSet<&zone::ZoneId> = view
        .snapshot
        .zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
        .map(zone::Zone::id)
        .collect();
    zones.keys().collect::<std::collections::BTreeSet<_>>() == held
}

/// Every view that a reader loads while a writer stalls in the hook of the query path, and
/// while it finishes, reads and is whole, and it is the view before or the view after. A
/// generation that changes no zone and an update are each stalled. During the stall the
/// reader gets the view before. Review found every GET of the zones a 503 for the whole of a
/// writer, with a view that said the zones were changing.
#[test]
fn a_reader_gets_the_view_before_or_after_a_writer_whole() {
    for update in [false, true] {
        let stall = Arc::new(Stall::default());
        let (_dir, manager) = manager();
        let manager = manager
            .with_live(Arc::new(Live::starting()))
            .with_commit(Box::new({
                let stall = Arc::clone(&stall);
                move |_: &settings::Snapshot| stall.hold()
            }))
            .with_zones_commit(Box::new({
                let stall = Arc::clone(&stall);
                move |_: &Arc<zone::Zones>| stall.hold()
            }));
        manager.submit(add_zone(), UnixSeconds::new(100)).unwrap();
        let before = manager.zones().zone_view().unwrap();
        stall.armed.store(true, Ordering::SeqCst);
        let done = AtomicBool::new(false);
        let (during, mut seen) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| match update {
                true => {
                    manager
                        .zones()
                        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
                        .unwrap();
                }
                false => {
                    manager
                        .submit(set_retries("set", "4"), UnixSeconds::new(200))
                        .unwrap();
                }
            });
            // Each view that the reader loads, kept once while the pointer holds it.
            let reader = scope.spawn(|| {
                let mut seen: Vec<Arc<ZoneView>> = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    let view = manager.zones().zone_view().unwrap();
                    if !seen.last().is_some_and(|last| Arc::ptr_eq(last, &view)) {
                        seen.push(view);
                    }
                }
                seen
            });
            stall.stalled();
            let during: Vec<Arc<ZoneView>> = (0..100)
                .map(|_| manager.zones().zone_view().unwrap())
                .collect();
            stall.release();
            writer.join().unwrap();
            done.store(true, Ordering::SeqCst);
            (during, reader.join().unwrap())
        });
        let after = manager.zones().zone_view().unwrap();
        assert!(!Arc::ptr_eq(&before.snapshot, &after.snapshot), "{update}");
        assert!(
            during
                .iter()
                .all(|view| Arc::ptr_eq(&view.snapshot, &before.snapshot)),
            "{update}"
        );
        seen.extend(during);
        let head = |view: &ZoneView| view.zones().unwrap()[&example_test()].head;
        for view in &seen {
            assert!(whole(view), "{update}: {view:?}");
            let like = if Arc::ptr_eq(&view.snapshot, &before.snapshot) {
                &before
            } else {
                assert!(Arc::ptr_eq(&view.snapshot, &after.snapshot), "{update}");
                &after
            };
            assert_eq!(head(view), head(like), "{update}");
        }
        assert_eq!(matches!(head(&after), ZoneHead::At(_)), update);
    }
}

/// A writer whose hook panics leaves a view that does not read, a 503 of the routes, never
/// the view before it as healthy. The next writer builds the view again, with the zone
/// unsettled. Review found the healthy view before kept after a panic.
#[test]
fn a_writer_that_panics_leaves_a_view_that_does_not_read() {
    let (_dir, manager) = manager();
    let manager = manager
        .with_live(Arc::new(Live::starting()))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
    manager.submit(add_zone(), UnixSeconds::new(100)).unwrap();
    assert!(manager.zones().zone_view().unwrap().zones().is_ok());
    let update = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
    }));
    assert!(update.is_err());
    assert!(manager.zones().zone_view().unwrap().zones().is_err());
    manager
        .submit(set_retries("set", "4"), UnixSeconds::new(300))
        .unwrap();
    let view = manager.zones().zone_view().unwrap();
    let status = &view.zones().unwrap()[&example_test()];
    assert_eq!(status.head, ZoneHead::Unsettled);
}

/// A writer that panics anywhere under the lock leaves a view that does not read, though it
/// changed nothing that the view shows: what it changed is not known.
#[test]
fn a_panic_under_the_lock_leaves_a_view_that_does_not_read() {
    let (_dir, manager) = serving();
    assert!(manager.zones().zone_view().unwrap().zones().is_ok());
    let panicked = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _applying = manager.hold_applying().unwrap();
                panic!("a writer that fails");
            })
            .join()
    });
    assert!(panicked.is_err());
    assert!(manager.zones().zone_view().unwrap().zones().is_err());
}

/// A slow read of the view holds no lock of the applier: a command lands while a reader
/// keeps a view, and the reader then sees the view it loaded, whole.
#[test]
fn a_reader_of_the_view_holds_no_lock() {
    let (_dir, manager) = serving();
    let held = manager.zones().zone_view().unwrap();
    let before = held.snapshot.revision;
    manager
        .submit(set_retries("set", "4"), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(held.snapshot.revision, before);
    assert!(manager.zones().zone_view().unwrap().snapshot.revision > before);
}

/// A head that changes with no new snapshot, as after an append that failed, builds the view
/// again: the count of the heads moved.
#[test]
fn a_head_that_changes_alone_builds_the_view_again() {
    let (_dir, manager) = serving();
    let known = JournalPlace {
        journal: [7; 16],
        sequence: 1,
    };
    let applying = manager.hold_applying().unwrap();
    manager.set_head(&example_test(), Head::Unsettled { known });
    drop(applying);
    let view = manager.zones().zone_view().unwrap();
    assert_eq!(
        view.zones().unwrap()[&example_test()].head,
        ZoneHead::Unsettled
    );
}

/// A count moves at each mutable borrow and at no shared one, poisoned or not.
#[test]
fn a_count_moves_at_each_change_alone() {
    let counted: Counted<Vec<u8>> = Counted::default();
    assert!(counted.lock().unwrap().is_empty());
    assert_eq!(counted.changes(), 0);
    counted.lock().unwrap().push(1);
    assert_eq!(counted.changes(), 1);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = counted.lock().unwrap();
        panic!("a holder that fails");
    }));
    assert_eq!(counted.changes(), 1);
    counted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(2);
    assert_eq!(counted.changes(), 2);
    assert_eq!(
        *counted.lock().unwrap_or_else(PoisonError::into_inner),
        [1, 2]
    );
}

#[cfg(debug_assertions)]
mod identity;
