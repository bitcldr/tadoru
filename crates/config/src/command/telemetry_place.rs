//! The rule of the place of the telemetry store on the write path: the real `judge`, for a save and
//! a dry run, with the place that a `node.toml` asks for read through
//! [`ConfigManager::places_for_tests`], in place of the keys of `node.toml`. A line `# telemetry:
//! memory <MiB>` asks for memory, a line `# telemetry: unknown` is a place that does not read, and
//! a file with neither asks for the disk.

use tadoru_core::CommandState;
use tadoru_core::Revision;
use tadoru_core::query_log_settings::{Room, Storage};

use super::tests::{command, id, manager, replace};
use super::{CheckedChange, CommandError, ConfigManager, Payload};

/// The place that the bytes of a `node.toml` of these tests ask for.
fn asked(text: &[u8]) -> Option<(Storage, Room)> {
    let text = std::str::from_utf8(text).ok()?;
    if text.contains("# telemetry: unknown") {
        return None;
    }
    match text
        .lines()
        .find_map(|line| line.strip_prefix("# telemetry: memory "))
    {
        Some(mib) => Some((Storage::Memory, Room::new(mib.parse().ok()?)?)),
        None => Some((Storage::Disk, Room::DEFAULT)),
    }
}

/// A manager that reads the place as [`asked`] does, with revision 1 adopted: the default files,
/// on the disk, at 1826 days.
fn adopted() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    manager.places_for_tests(asked);
    assert_eq!(manager.adopt(100).unwrap(), Some(1));
    (dir, manager)
}

fn save(manager: &ConfigManager, name: &str, payload: Payload) -> Result<u64, CommandError> {
    manager
        .submit(command(name, payload), 200)
        .map(|applied| applied.revision)
}

fn setting_of(error: CommandError) -> String {
    match error {
        CommandError::Invalid(error) => {
            assert!(
                error.problem.contains("do not fit a store in memory"),
                "{}",
                error.problem
            );
            error.setting.unwrap_or_default()
        }
        other => panic!("not a refusal of the files: {other:?}"),
    }
}

fn running(manager: &ConfigManager) -> Option<u64> {
    manager.generations.current().unwrap()
}

fn root_node(manager: &ConfigManager) -> Vec<u8> {
    std::fs::read(manager.roots.config.path.join(crate::node::FILE)).unwrap()
}

/// A save that moves the node to 128 MiB of memory at 1826 days is refused through `judge`. Its
/// attempt and its refusal are recorded with a revision spent, and the running generation and the
/// config root stay as they were. The control: 571 MiB is taken. Break: leave out the call of
/// `telemetry_counts_fit` in `judge`.
#[test]
fn a_save_that_moves_the_node_to_too_little_memory_is_refused() {
    let (_dir, manager) = adopted();
    let before = root_node(&manager);
    let refused = save(
        &manager,
        "api:t1",
        replace("node.toml", "# telemetry: memory 128\n"),
    );
    assert_eq!(setting_of(refused.unwrap_err()), "telemetry_memory_mib");
    let recorded = manager.command_of(&id("api:t1")).unwrap().unwrap();
    assert_eq!(recorded.state, CommandState::Failed);
    assert_eq!(recorded.revision, Some(Revision::new(2)));
    assert!(
        recorded
            .problem
            .as_deref()
            .is_some_and(|problem| problem.contains("409 days fit")),
        "{:?}",
        recorded.problem
    );
    assert_eq!(running(&manager), Some(1));
    assert_eq!(root_node(&manager), before);

    let taken = save(
        &manager,
        "api:t2",
        replace("node.toml", "# telemetry: memory 571\n"),
    );
    assert_eq!(taken.unwrap(), 3);
    assert_eq!(running(&manager), Some(3));
}

/// A dry run of the same change is refused the same way, and records neither an attempt nor a
/// refusal. The control: a dry run of 571 MiB passes. Break: leave out the call in `judge`.
#[test]
fn a_dry_run_that_moves_the_node_to_too_little_memory_is_refused() {
    let (_dir, manager) = adopted();
    let dry = command("api:d1", replace("node.toml", "# telemetry: memory 128\n"));
    let refused = manager.check(&dry, false, 200).outcome.unwrap_err();
    assert_eq!(setting_of(refused), "telemetry_memory_mib");
    assert!(manager.command_of(&id("api:d1")).unwrap().is_none());
    assert_eq!(running(&manager), Some(1));

    let dry = command("api:d2", replace("node.toml", "# telemetry: memory 571\n"));
    match manager.check(&dry, false, 200).outcome.unwrap() {
        CheckedChange::Passed { node, .. } => {
            assert_eq!(node.telemetry_storage(), Storage::Memory);
            assert_eq!(node.telemetry_memory_mib(), Room::new(571).unwrap());
        }
        other => panic!("{other:?}"),
    }
    assert!(manager.command_of(&id("api:d2")).unwrap().is_none());
    assert_eq!(running(&manager), Some(1));
}

/// A save that moves the node to memory under the least room is refused through `judge` by the
/// rule of the least room, before the counts, and the running generation stays. A node that
/// adopted 64 MiB of memory keeps it through a change of another setting, which keeps its place.
/// Break: leave out the call of `telemetry_memory_holds_log` in `judge`, or judge a kept place.
#[test]
fn a_save_under_the_least_room_is_refused_and_a_kept_small_room_is_taken() {
    let (_dir, manager) = adopted();
    let refused = save(
        &manager,
        "api:l1",
        replace("node.toml", "# telemetry: memory 64\n"),
    );
    match refused.unwrap_err() {
        CommandError::Invalid(error) => {
            assert_eq!(error.setting.as_deref(), Some("telemetry_storage"));
            assert!(
                error
                    .problem
                    .starts_with("a query log in memory needs telemetry_memory_mib of 128"),
                "{}",
                error.problem
            );
        }
        other => panic!("not a refusal of the files: {other:?}"),
    }
    assert_eq!(running(&manager), Some(1));

    let (_dir, manager) = self::manager();
    manager.places_for_tests(asked);
    std::fs::write(
        manager.roots.config.path.join(crate::node::FILE),
        "# telemetry: memory 64\n",
    )
    .unwrap();
    assert_eq!(manager.adopt(100).unwrap(), Some(1));
    save(
        &manager,
        "api:l2",
        replace("server.toml", "stats_retention_days = 204\n"),
    )
    .unwrap();
    let kept = "# telemetry: memory 64\nlog_level = \"debug\"\n";
    assert_eq!(
        save(&manager, "api:l3", replace("node.toml", kept)).unwrap(),
        3
    );
}

/// A change of `server.toml` alone is taken for a node in memory that its days outgrow, and so is a
/// change of the node that keeps its place. A change of the room is judged, and refused: 129 MiB
/// holds 412 days, not 450. Break: judge every set whose `node.toml` the base holds as it is.
#[test]
fn the_shared_file_alone_and_a_kept_place_are_taken() {
    let (_dir, manager) = adopted();
    save(
        &manager,
        "api:s1",
        replace("server.toml", "stats_retention_days = 409\n"),
    )
    .unwrap();
    save(
        &manager,
        "api:s2",
        replace("node.toml", "# telemetry: memory 128\n"),
    )
    .unwrap();
    let outgrown = save(
        &manager,
        "api:s3",
        replace("server.toml", "stats_retention_days = 450\n"),
    );
    assert_eq!(outgrown.unwrap(), 4);
    let kept = "# telemetry: memory 128\nlog_level = \"debug\"\n";
    assert_eq!(
        save(&manager, "api:s4", replace("node.toml", kept)).unwrap(),
        5
    );
    let moved = save(
        &manager,
        "api:s5",
        replace("node.toml", "# telemetry: memory 129\n"),
    );
    assert_eq!(setting_of(moved.unwrap_err()), "telemetry_memory_mib");
    assert_eq!(running(&manager), Some(5));
}

/// A running `node.toml` whose place does not read is no proof of a change: a change of the shared
/// file alone and a repair of the node are taken, even to a place that would not fit. An actual
/// change from a place that reads is refused. Break: judge an unknown place as a
/// change.
#[test]
fn a_running_place_that_does_not_read_refuses_nothing() {
    let (_dir, manager) = adopted();
    save(
        &manager,
        "api:u1",
        replace("node.toml", "# telemetry: unknown\n"),
    )
    .unwrap();
    let shared = save(
        &manager,
        "api:u2",
        replace("server.toml", "stats_retention_days = 450\n"),
    );
    assert_eq!(shared.unwrap(), 3);
    let repair = "# telemetry: memory 64\nlog_level = \"debug\"\n";
    assert_eq!(
        save(&manager, "api:u3", replace("node.toml", repair)).unwrap(),
        4
    );
    // From a place that reads, 64 MiB of memory, to 128 MiB at 450 days: refused.
    let moved = save(
        &manager,
        "api:u4",
        replace("node.toml", "# telemetry: memory 128\n"),
    );
    assert_eq!(setting_of(moved.unwrap_err()), "telemetry_memory_mib");
    assert_eq!(running(&manager), Some(4));
}

/// The first boot adopts a node in memory that does not fit, because a refusal there takes DNS
/// down: the start will judge the place, and turn telemetry off. The control: the same
/// change as a save is refused, in the test above. Break: take `Adopt` out of the pass of `judge`.
#[test]
fn adopt_takes_a_place_that_does_not_fit() {
    let (_dir, manager) = manager();
    manager.places_for_tests(asked);
    std::fs::write(
        manager.roots.config.path.join(crate::node::FILE),
        "# telemetry: memory 64\n",
    )
    .unwrap();
    assert_eq!(manager.adopt(100).unwrap(), Some(1));
    assert_eq!(running(&manager), Some(1));
}

/// A rollback to a revision whose node in memory does not fit the days of that revision is taken:
/// it is the way out of a bad revision. The control: the same files as a save are refused. Break:
/// give the set of a rollback the base of the running revision in `next_files`.
#[test]
fn a_rollback_takes_a_place_that_does_not_fit() {
    let (_dir, manager) = adopted();
    save(
        &manager,
        "api:r1",
        replace("server.toml", "stats_retention_days = 409\n"),
    )
    .unwrap();
    save(
        &manager,
        "api:r2",
        replace("node.toml", "# telemetry: memory 128\n"),
    )
    .unwrap();
    save(
        &manager,
        "api:r3",
        replace("server.toml", "stats_retention_days = 410\n"),
    )
    .unwrap();
    assert_eq!(
        save(&manager, "api:r4", replace("node.toml", "")).unwrap(),
        5
    );
    // Revision 4 asks for 128 MiB of memory at 410 days.
    let refused = save(
        &manager,
        "api:r5",
        replace("node.toml", "# telemetry: memory 128\n"),
    );
    assert_eq!(setting_of(refused.unwrap_err()), "telemetry_memory_mib");
    assert_eq!(
        save(&manager, "api:r6", Payload::Rollback { to: 4 }).unwrap(),
        7
    );
    assert_eq!(running(&manager), Some(7));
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
