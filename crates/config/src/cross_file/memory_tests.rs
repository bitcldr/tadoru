//! The least room of a store in memory, judged on the node ([`super::telemetry_memory_holds_log`]),
//! and the advice of the counts rule beside it ([`super::telemetry_counts_fit`]).

use std::path::Path;

use tadoru_core::query_log_settings::{Room, Storage};

use super::{RunningPlace, telemetry_counts_fit, telemetry_memory_holds_log};
use crate::error::ConfigError;
use crate::node::Node;
use crate::server::Server;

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

/// The default `server.toml`, with `days` of hourly counts.
fn server(days: u32) -> Server {
    let text = format!("stats_retention_days = {days}\n");
    let raw: crate::raw::Server = toml::from_str(&text).expect("valid TOML");
    Server::validate(raw, Path::new(crate::server::FILE)).expect("valid server.toml")
}

fn judged(running: RunningPlace, node: &Node) -> Result<(), ConfigError> {
    telemetry_memory_holds_log(Path::new("/etc/tadoru"), running, node, &server(30))
}

const DISK: RunningPlace = RunningPlace::Asked(Storage::Disk, Room::DEFAULT);

fn memory(mib: u32) -> RunningPlace {
    RunningPlace::Asked(Storage::Memory, room(mib))
}

/// A change of `node.toml` from the disk to memory under 128 MiB is refused, in `node.toml`, with
/// the rule, the room asked for and both ways out. 128 MiB itself passes, and 127 does not. Break:
/// `<=` in place of `<` at the least room, or leave the room out of the words.
#[test]
fn memory_below_the_least_room_is_refused_and_states_the_rule() {
    let refused = judged(DISK, &node(Storage::Memory, 64)).unwrap_err();
    assert_eq!(refused.file, Path::new("/etc/tadoru/node.toml"));
    assert_eq!(refused.setting.as_deref(), Some("telemetry_storage"));
    assert_eq!(
        refused.problem,
        "a query log in memory needs telemetry_memory_mib of 128 MiB or more, and this change \
         asks for 64 MiB. Raise telemetry_memory_mib to 128, or set telemetry_storage = \"disk\""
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

/// The refusal names the setting that the change moved: the room where it moved, alone or with the
/// storage, and the storage where it moved alone or no revision runs. Break: name one setting
/// always.
#[test]
fn a_room_moved_below_the_least_names_telemetry_memory_mib() {
    for (running, mib, setting) in [
        (memory(128), 127, "telemetry_memory_mib"),
        (memory(64), 100, "telemetry_memory_mib"),
        (DISK, 100, "telemetry_memory_mib"),
        (
            RunningPlace::Asked(Storage::Disk, room(100)),
            100,
            "telemetry_storage",
        ),
        (RunningPlace::NoRevision, 64, "telemetry_storage"),
    ] {
        let refused = judged(running, &node(Storage::Memory, mib)).unwrap_err();
        assert_eq!(refused.setting.as_deref(), Some(setting), "{running:?}");
    }
}

/// On the disk the room does nothing, so any room in its range passes, from the disk or from
/// memory. Break: judge the room whatever the storage.
#[test]
fn disk_takes_any_room() {
    for running in [DISK, memory(128), memory(16), RunningPlace::NoRevision] {
        for mib in [Room::LEAST, 64, 127] {
            assert!(
                judged(running, &node(Storage::Disk, mib)).is_ok(),
                "{running:?} {mib}"
            );
        }
    }
}

/// A place that the change keeps passes, also under the least room, and so does a running place
/// that is not known. The control: the same node with no revision running is refused. Break: judge
/// a place that did not change, or read an unknown place as the disk.
#[test]
fn a_place_kept_or_unknown_is_not_judged() {
    let small = node(Storage::Memory, 64);
    assert!(judged(memory(64), &small).is_ok());
    assert!(judged(RunningPlace::Unknown, &small).is_ok());
    assert!(judged(RunningPlace::NoRevision, &small).is_err());
}

/// Where the days of the counts need more than the least room, the refusal of the least room
/// advises the room that the days need, so the advice passes both rules: 1,826 days need 571 MiB.
/// Break: advise the least room alone.
#[test]
fn the_least_room_advises_the_room_that_the_days_need() {
    let days = server(1826);
    let refused = telemetry_memory_holds_log(
        Path::new("/etc/tadoru"),
        DISK,
        &node(Storage::Memory, 64),
        &days,
    )
    .unwrap_err();
    assert!(
        refused
            .problem
            .contains("Raise telemetry_memory_mib to 571, or set"),
        "{}",
        refused.problem
    );
    let advised = node(Storage::Memory, 571);
    assert!(telemetry_memory_holds_log(Path::new("/etc/tadoru"), DISK, &advised, &days).is_ok());
    assert!(telemetry_counts_fit(Path::new("/etc/tadoru"), DISK, &advised, &days).is_ok());
}

/// The counts rule advises a room that the least room takes: 300 days at 64 MiB need 94 MiB for
/// their counts, so it advises 128. That room passes both rules. Break: advise the bare room that
/// the counts need.
#[test]
fn the_advice_of_the_counts_rule_is_one_the_check_takes() {
    let days = server(300);
    let refused = telemetry_counts_fit(
        Path::new("/etc/tadoru"),
        DISK,
        &node(Storage::Memory, 64),
        &days,
    )
    .unwrap_err();
    assert!(
        refused.problem.contains("300 days need 94 MiB"),
        "{}",
        refused.problem
    );
    assert!(
        refused
            .problem
            .contains("Raise telemetry_memory_mib to 128,"),
        "{}",
        refused.problem
    );
    let advised = node(Storage::Memory, 128);
    assert!(judged(DISK, &advised).is_ok());
    assert!(telemetry_counts_fit(Path::new("/etc/tadoru"), DISK, &advised, &days).is_ok());
}

/// A `node.toml` that holds memory at 64 MiB still loads: the range of the setting keeps its least
/// of 16. Break: raise the least of the range to 128.
#[test]
fn a_node_at_64_mib_still_loads() {
    let raw: crate::raw::Node =
        toml::from_str("telemetry_storage = \"memory\"\ntelemetry_memory_mib = 64\n")
            .expect("valid TOML");
    let node = Node::validate(raw, Path::new(crate::node::FILE)).expect("it loads");
    assert_eq!(node.telemetry_storage(), Storage::Memory);
    assert_eq!(node.telemetry_memory_mib(), room(64));
}
