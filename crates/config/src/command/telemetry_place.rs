//! The rule of the place of the telemetry store on the write path: the real `judge`, for a save and
//! a dry run, with the place that a `node.toml` asks for read through
//! [`ConfigManager::places_for_tests`], in place of the keys of `node.toml`. A line `# telemetry:
//! memory <MiB>` asks for memory, a line `# telemetry: disk <MiB>` for the disk with that room, a
//! line `# telemetry: unknown` is a place that does not read, and a file with none asks for the
//! disk at the default room.

use tadoru_core::CommandState;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;
use tadoru_core::query_log_settings::{Room, Storage};

use super::tests::{command, id, manager, replace};
use super::{CheckedChange, CommandError, ConfigManager, Payload};

/// The place that the bytes of a `node.toml` of these tests ask for.
fn asked(text: &[u8]) -> Option<(Storage, Room)> {
    let text = std::str::from_utf8(text).ok()?;
    if text.contains("# telemetry: unknown") {
        return None;
    }
    let line = |storage: Storage, prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(|mib| (storage, mib))
    };
    match line(Storage::Memory, "# telemetry: memory ")
        .or_else(|| line(Storage::Disk, "# telemetry: disk "))
    {
        Some((storage, mib)) => Some((storage, Room::new(mib.parse().ok()?)?)),
        None => Some((Storage::Disk, Room::DEFAULT)),
    }
}

/// A manager that reads the place as [`asked`] does, with revision 1 adopted: the default files,
/// on the disk at the default room, at 1826 days.
fn adopted() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    manager.places_for_tests(asked);
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    (dir, manager)
}

/// A manager that adopted a `node.toml` of `text` as revision 1.
fn adopted_with(text: &str) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    manager.places_for_tests(asked);
    std::fs::write(manager.roots.config.path.join(settings::node::FILE), text).unwrap();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    (dir, manager)
}

fn save(manager: &ConfigManager, name: &str, payload: Payload) -> Result<Revision, CommandError> {
    manager
        .submit(command(name, payload), UnixSeconds::new(200))
        .map(|applied| applied.revision)
}

/// The setting that a refusal of the least room names.
fn setting_of(error: CommandError) -> String {
    match error {
        CommandError::Invalid(error) => {
            assert!(
                error.problem.contains("128"),
                "not the rule of the least room: {}",
                error.problem
            );
            error.setting.unwrap_or_default()
        }
        other => panic!("not a refusal of the files: {other:?}"),
    }
}

fn running(manager: &ConfigManager) -> Option<u64> {
    manager.generations.current().unwrap().map(Revision::value)
}

fn root_node(manager: &ConfigManager) -> Vec<u8> {
    std::fs::read(manager.roots.config.path.join(settings::node::FILE)).unwrap()
}

/// A save that sets the room under 128 MiB is refused through `judge`, in memory and on the disk.
/// Its attempt and its refusal are recorded with a revision spent, and the running generation and
/// the config root stay as they were. The control: 128 MiB is taken in either storage. Break:
/// judge the room in memory alone, or leave out the call of `telemetry_memory_holds_log` in
/// `judge`.
#[test]
fn a_save_under_the_least_room_is_refused_on_the_disk_and_in_memory() {
    let (_dir, manager) = adopted();
    let before = root_node(&manager);
    for (name, text) in [
        ("api:t1", "# telemetry: memory 64\n"),
        ("api:t2", "# telemetry: disk 64\n"),
    ] {
        let refused = save(&manager, name, replace("node.toml", text));
        assert_eq!(
            setting_of(refused.unwrap_err()),
            "telemetry_memory_mib",
            "{text}"
        );
        let recorded = manager.command_of(&id(name)).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Failed, "{text}");
        assert!(
            recorded
                .problem
                .as_deref()
                .is_some_and(|problem| problem.contains("asks for 64 MiB")),
            "{:?}",
            recorded.problem
        );
        assert_eq!(running(&manager), Some(1));
        assert_eq!(root_node(&manager), before);
    }
    assert_eq!(
        manager.command_of(&id("api:t1")).unwrap().unwrap().revision,
        Some(Revision::new(2))
    );
    let taken = save(
        &manager,
        "api:t3",
        replace("node.toml", "# telemetry: disk 128\n"),
    );
    assert_eq!(taken.unwrap(), 4);
    let taken = save(
        &manager,
        "api:t4",
        replace("node.toml", "# telemetry: memory 128\n"),
    );
    assert_eq!(taken.unwrap(), 5);
    assert_eq!(running(&manager), Some(5));
}

/// The rule of the counts in the room is gone from the write path: memory at 128 MiB is taken at
/// the default 1826 days of counts, and then 3650 days in `server.toml`. Break: put back the rule
/// of the counts in `judge`.
#[test]
fn the_days_of_the_counts_take_any_room() {
    let (_dir, manager) = adopted();
    let taken = save(
        &manager,
        "api:c1",
        replace("node.toml", "# telemetry: memory 128\n"),
    );
    assert_eq!(taken.unwrap(), 2);
    let taken = save(
        &manager,
        "api:c2",
        replace("server.toml", "stats_retention_days = 3650\n"),
    );
    assert_eq!(taken.unwrap(), 3);
    let kept = "# telemetry: memory 128\nlog_level = \"debug\"\n";
    assert_eq!(
        save(&manager, "api:c3", replace("node.toml", kept)).unwrap(),
        4
    );
}

/// A dry run of a room under the least is refused the same way, on the disk, and records neither
/// an attempt nor a refusal. The control: a dry run of 128 MiB in memory passes. Break: leave out
/// the call in `judge`.
#[test]
fn a_dry_run_under_the_least_room_is_refused() {
    let (_dir, manager) = adopted();
    let dry = command("api:d1", replace("node.toml", "# telemetry: disk 64\n"));
    let refused = manager
        .check(&dry, false, UnixSeconds::new(200))
        .outcome
        .unwrap_err();
    assert_eq!(setting_of(refused), "telemetry_memory_mib");
    assert!(manager.command_of(&id("api:d1")).unwrap().is_none());
    assert_eq!(running(&manager), Some(1));

    let dry = command("api:d2", replace("node.toml", "# telemetry: memory 128\n"));
    match manager
        .check(&dry, false, UnixSeconds::new(200))
        .outcome
        .unwrap()
    {
        CheckedChange::Passed { node, .. } => {
            assert_eq!(node.telemetry_storage(), Storage::Memory);
            assert_eq!(node.telemetry_memory_mib(), Room::new(128).unwrap());
        }
        other => panic!("{other:?}"),
    }
    assert!(manager.command_of(&id("api:d2")).unwrap().is_none());
    assert_eq!(running(&manager), Some(1));
}

/// A node that adopted 64 MiB of memory keeps it through a change of another setting, which keeps
/// its place, and through a move to the disk that keeps the room. A move to memory again with that
/// room is refused, named on `telemetry_storage`. Break: judge a kept place.
#[test]
fn a_kept_small_room_is_taken() {
    let (_dir, manager) = adopted_with("# telemetry: memory 64\n");
    save(
        &manager,
        "api:k1",
        replace("server.toml", "stats_retention_days = 3650\n"),
    )
    .unwrap();
    let kept = "# telemetry: memory 64\nlog_level = \"debug\"\n";
    assert_eq!(
        save(&manager, "api:k2", replace("node.toml", kept)).unwrap(),
        3
    );
    let to_disk = "# telemetry: disk 64\n";
    assert_eq!(
        save(&manager, "api:k3", replace("node.toml", to_disk)).unwrap(),
        4
    );
    let back = save(
        &manager,
        "api:k4",
        replace("node.toml", "# telemetry: memory 64\n"),
    );
    assert_eq!(setting_of(back.unwrap_err()), "telemetry_storage");
    assert_eq!(running(&manager), Some(4));
}

/// A running `node.toml` whose place does not read is no proof of a change: a repair of the node
/// is taken, even to a room under the least. An actual change from a place that reads is refused.
/// Break: judge an unknown place as a change.
#[test]
fn a_running_place_that_does_not_read_refuses_nothing() {
    let (_dir, manager) = adopted();
    save(
        &manager,
        "api:u1",
        replace("node.toml", "# telemetry: unknown\n"),
    )
    .unwrap();
    let repair = "# telemetry: memory 64\nlog_level = \"debug\"\n";
    assert_eq!(
        save(&manager, "api:u2", replace("node.toml", repair)).unwrap(),
        3
    );
    // From a place that reads, 64 MiB of memory, to 100 MiB on the disk: refused.
    let moved = save(
        &manager,
        "api:u3",
        replace("node.toml", "# telemetry: disk 100\n"),
    );
    assert_eq!(setting_of(moved.unwrap_err()), "telemetry_memory_mib");
    assert_eq!(running(&manager), Some(3));
}

/// The first boot adopts a node in memory under the least room, because a refusal there takes DNS
/// down: the start turns the query log off. The control: the same change as a save is refused, in
/// the tests above. Break: take `Adopt` out of the pass of `judge`.
#[test]
fn adopt_takes_a_room_under_the_least() {
    let (_dir, manager) = adopted_with("# telemetry: memory 64\n");
    assert_eq!(running(&manager), Some(1));
}

/// A rollback to a revision whose node in memory is under the least room is taken: it is the way
/// out of a bad revision. The control: the same files as a save are refused. Break: give the set
/// of a rollback the base of the running revision in `next_files`.
#[test]
fn a_rollback_takes_a_room_under_the_least() {
    let (_dir, manager) = adopted_with("# telemetry: memory 64\n");
    save(
        &manager,
        "api:r1",
        replace("node.toml", "# telemetry: memory 128\n"),
    )
    .unwrap();
    let refused = save(
        &manager,
        "api:r2",
        replace("node.toml", "# telemetry: memory 64\n"),
    );
    assert_eq!(setting_of(refused.unwrap_err()), "telemetry_memory_mib");
    assert_eq!(
        save(
            &manager,
            "api:r3",
            Payload::Rollback {
                to: Revision::new(1)
            }
        )
        .unwrap(),
        4
    );
    assert_eq!(running(&manager), Some(4));
}

/// The place that the bytes of a running `node.toml` ask for, with no reader of the tests: a value
/// that `Node::validate` refuses, a log level that does not exist, leaves the place known, and text
/// that is not TOML or not UTF-8 is a place not known. Break: read the bytes
/// through `Node::validate` in place of the TOML of `raw::Node`.
#[test]
fn the_place_of_a_running_node_reads_from_its_toml_alone() {
    let (_dir, manager) = manager();
    assert_eq!(
        manager.place_asked_by(b"log_level = \"loud\"\n"),
        Some((Storage::Disk, Room::DEFAULT))
    );
    assert_eq!(manager.place_asked_by(b"not toml ="), None);
    assert_eq!(manager.place_asked_by(b"log_level = \"\xff\xfe\"\n"), None);
}

/// A value of `telemetry_storage` or `telemetry_memory_mib` that does not validate makes the place
/// of the running node not known, while the keys that validate name it. Break: read a bad value of
/// the two as the default.
#[test]
fn a_bad_value_of_the_place_makes_the_running_place_not_known() {
    let (_dir, manager) = manager();
    assert_eq!(
        manager.place_asked_by(b"telemetry_storage = \"ram\"\n"),
        None
    );
    assert_eq!(manager.place_asked_by(b"telemetry_memory_mib = 15\n"), None);
    assert_eq!(
        manager.place_asked_by(b"telemetry_memory_mib = 4097\n"),
        None
    );
    assert_eq!(
        manager.place_asked_by(b"telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n"),
        Some((Storage::Memory, Room::new(128).unwrap()))
    );
}

/// A dry run that passes carries the `server.toml` that it judged, the candidate, so the answer
/// compares its retention with what runs, and not the running file. Break: give the running server.
#[test]
fn a_dry_run_carries_the_server_that_it_judged() {
    let (_dir, manager) = adopted();
    let dry = command(
        "api:j1",
        replace("server.toml", "retention_days = 7\nretention_mib = 2048\n"),
    );
    match manager
        .check(&dry, false, UnixSeconds::new(200))
        .outcome
        .unwrap()
    {
        CheckedChange::Passed { server, .. } => {
            assert_eq!((server.retention_days(), server.retention_mib()), (7, 2048));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(running(&manager), Some(1));
}

/// A check of a change that runs already, with no key, answers `Unchanged` with the settings of the
/// revision that it found under the lock, so what waits for a restart is of that revision: 7 days
/// saved in revision 2 and checked again. Break: read the settings of another revision.
#[test]
fn an_unchanged_check_carries_the_settings_of_its_revision() {
    let (_dir, manager) = adopted();
    let change = || replace("server.toml", "retention_days = 7\n");
    assert_eq!(save(&manager, "api:v1", change()).unwrap(), 2);
    let dry = command("api:v2", change());
    match manager
        .check(&dry, true, UnixSeconds::new(200))
        .outcome
        .unwrap()
    {
        CheckedChange::Unchanged {
            revision,
            settings: Some(settings),
            ..
        } => {
            assert_eq!(revision, 2);
            assert_eq!(settings.1.retention_days(), 7);
            assert_eq!(settings.0.telemetry_storage(), Storage::Disk);
        }
        other => panic!("{other:?}"),
    }
}
