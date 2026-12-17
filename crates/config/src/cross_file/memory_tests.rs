//! The least room of a store in memory, judged on the node ([`super::telemetry_memory_holds_log`]).

use std::path::Path;

use tadoru_core::query_log_settings::{Room, Storage};

use super::{RunningPlace, telemetry_memory_holds_log};
use crate::error::ConfigError;
use crate::node::Node;

fn room(mib: u32) -> Room {
    Room::new(mib).expect("a room this test names")
}

/// The default `node.toml`, asking for `storage` and `room`.
fn node(storage: Storage, mib: u32) -> Node {
    let raw: crate::raw::Node = toml::from_str("").expect("an empty node.toml");
    Node::validate(raw, Path::new(crate::node::FILE))
        .expect("the default node.toml")
        .with_telemetry(storage, room(mib))
}

fn judged(running: RunningPlace, node: &Node) -> Result<(), ConfigError> {
    telemetry_memory_holds_log(Path::new("/etc/tadoru"), running, node)
}

const DISK: RunningPlace = RunningPlace::Asked(Storage::Disk, Room::DEFAULT);

fn memory(mib: u32) -> RunningPlace {
    RunningPlace::Asked(Storage::Memory, room(mib))
}

fn disk(mib: u32) -> RunningPlace {
    RunningPlace::Asked(Storage::Disk, room(mib))
}

/// A change of `node.toml` from the disk to memory under 128 MiB is refused, in `node.toml`, with
/// the rule, the room asked for and both ways out. 128 MiB itself passes, and 127 does not. Break:
/// `<=` in place of `<` at the least room, or leave the room out of the words.
#[test]
fn memory_below_the_least_room_is_refused_and_states_the_rule() {
    let refused = judged(DISK, &node(Storage::Memory, 64)).unwrap_err();
    assert_eq!(refused.file, Path::new("/etc/tadoru/node.toml"));
    assert_eq!(refused.setting.as_deref(), Some("telemetry_memory_mib"));
    assert_eq!(
        refused.problem,
        "a query log in memory needs telemetry_memory_mib of 128 MiB or more, and this change \
         asks for 64 MiB. Raise it to 128 MiB or more, keep the room that runs, or remove it (null \
         in a PATCH) for the default of 256 MiB"
    );
    assert!(judged(DISK, &node(Storage::Memory, 128)).is_ok());
    assert!(judged(DISK, &node(Storage::Memory, 4096)).is_ok());
    let short = judged(DISK, &node(Storage::Memory, 127)).unwrap_err();
    assert!(
        short.problem.contains("asks for 127 MiB"),
        "{}",
        short.problem
    );
    assert!(judged(DISK, &node(Storage::Memory, Room::LEAST)).is_err());
}

/// A change of the room under 128 MiB is refused on the disk too, where the room does nothing
/// today, with the range and both ways out: a later move to memory would start with the query log
/// off. 128 MiB passes on the disk. Break: judge the room in memory alone.
#[test]
fn a_room_under_the_least_is_refused_on_the_disk_too() {
    for running in [DISK, memory(256), disk(128), RunningPlace::NoRevision] {
        let refused = judged(running, &node(Storage::Disk, 64)).unwrap_err();
        assert_eq!(
            refused.setting.as_deref(),
            Some("telemetry_memory_mib"),
            "{running:?}"
        );
        let keep = match running {
            RunningPlace::NoRevision => ",",
            _ => ", keep the room that runs,",
        };
        assert_eq!(
            refused.problem,
            format!(
                "a change of telemetry_memory_mib takes 128 to 4096 MiB, and this change asks for \
                 64 MiB. Raise it to 128 MiB or more{keep} or remove it (null in a PATCH) for the \
                 default of 256 MiB"
            ),
            "{running:?}"
        );
        assert!(
            judged(running, &node(Storage::Disk, 128)).is_ok(),
            "{running:?}"
        );
        assert!(
            judged(running, &node(Storage::Disk, 4096)).is_ok(),
            "{running:?}"
        );
    }
}

/// The refusal names the setting that the change moved: the room where it moved, alone or with the
/// storage, or where no revision runs, and the storage where it moved to memory alone. Break: name
/// one setting always.
#[test]
fn the_refusal_names_the_setting_that_the_change_moved() {
    for (running, storage, mib, setting) in [
        (memory(128), Storage::Memory, 127, "telemetry_memory_mib"),
        (memory(64), Storage::Memory, 100, "telemetry_memory_mib"),
        (DISK, Storage::Memory, 100, "telemetry_memory_mib"),
        (disk(100), Storage::Memory, 100, "telemetry_storage"),
        (memory(128), Storage::Disk, 100, "telemetry_memory_mib"),
        (
            RunningPlace::NoRevision,
            Storage::Memory,
            64,
            "telemetry_memory_mib",
        ),
    ] {
        let refused = judged(running, &node(storage, mib)).unwrap_err();
        assert_eq!(refused.setting.as_deref(), Some(setting), "{running:?}");
    }
}

/// A place that the change keeps passes, also under the least room, in either storage, and so
/// does a move to the disk that keeps the room, and a running place that is not known. The
/// control: the same node with no revision running is refused. Break: judge a place that did not
/// change, or read an unknown place as the disk.
#[test]
fn a_place_kept_or_unknown_is_not_judged() {
    let small = node(Storage::Memory, 64);
    assert!(judged(memory(64), &small).is_ok());
    assert!(judged(RunningPlace::Unknown, &small).is_ok());
    assert!(judged(RunningPlace::NoRevision, &small).is_err());
    let small_on_disk = node(Storage::Disk, 64);
    assert!(judged(disk(64), &small_on_disk).is_ok());
    assert!(judged(memory(64), &small_on_disk).is_ok());
    assert!(judged(RunningPlace::Unknown, &small_on_disk).is_ok());
}

/// A `node.toml` that holds 64 MiB still loads, in either storage: the range of the setting keeps
/// its least of 16. Break: raise the least of the range to 128.
#[test]
fn a_node_at_64_mib_still_loads() {
    for (storage, text) in [
        (
            Storage::Memory,
            "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 64\n",
        ),
        (Storage::Disk, "telemetry_memory_mib = 64\n"),
    ] {
        let raw: crate::raw::Node = toml::from_str(text).expect("valid TOML");
        let node = Node::validate(raw, Path::new(crate::node::FILE)).expect("it loads");
        assert_eq!(node.telemetry_storage(), storage);
        assert_eq!(node.telemetry_memory_mib(), room(64));
    }
}

/// Each way out that a refusal names passes, judged again as the next change: the least room, the
/// room that runs where that passes, the default, and the disk for a move to memory alone. The room
/// that runs is not offered where the same change with it is refused, as a move from the disk at 64
/// MiB to memory at 100 MiB. Break: offer the room that runs always.
#[test]
fn each_way_out_of_a_refusal_passes() {
    let had = |running: RunningPlace| match running {
        RunningPlace::Asked(_, had) => had.mib(),
        _ => unreachable!("a running place"),
    };
    for (running, storage, mib, keeps) in [
        (disk(64), Storage::Memory, 100, false),
        (disk(64), Storage::Memory, 64, false),
        (disk(96), Storage::Memory, 100, false),
        (disk(64), Storage::Disk, 100, true),
        (disk(128), Storage::Memory, 100, true),
        (memory(64), Storage::Memory, 100, true),
        (memory(64), Storage::Disk, 100, true),
        (memory(256), Storage::Disk, 64, true),
        (memory(256), Storage::Memory, 64, true),
        (RunningPlace::NoRevision, Storage::Memory, 64, false),
    ] {
        let refused = judged(running, &node(storage, mib)).unwrap_err().problem;
        let offers = |way: &str| refused.contains(way);
        assert_eq!(
            offers("keep the room that runs"),
            keeps,
            "{running:?} {mib}: {refused}"
        );
        let mut ways = Vec::new();
        if offers("in the same change") {
            ways.push((Storage::Memory, Room::LEAST_IN_MEMORY));
        } else {
            assert!(offers("Raise it to 128 MiB or more"), "{refused}");
            ways.push((storage, Room::LEAST_IN_MEMORY));
        }
        if offers("keep the room that runs") {
            ways.push((storage, had(running)));
        }
        if offers("(null in a PATCH) for the default") {
            ways.push((storage, Room::DEFAULT.mib()));
        }
        if offers("keep telemetry_storage = \"disk\"") {
            ways.push((Storage::Disk, mib));
        }
        assert!(ways.len() >= 2, "{running:?} {mib}: {refused}");
        for (storage, mib) in ways {
            assert!(
                judged(running, &node(storage, mib)).is_ok(),
                "{running:?}: the way out {storage:?} {mib} MiB of {refused}"
            );
        }
    }
}
