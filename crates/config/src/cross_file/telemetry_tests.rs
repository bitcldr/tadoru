//! The rule of ADR-320 point 3 for a store in memory, judged on the node
//! ([`super::telemetry_counts_fit`], task 14 of `11-console-parity/04-logs-and-stats.md`). The
//! figures are worked by hand in the tests of `state::telemetry::place`: at 64 MiB, 204 days fit
//! and 205 do not, and 1826 days need 571 MiB.

use std::path::Path;

use state::telemetry::{Retention, Room, Storage};

use super::{RunningPlace, telemetry_counts_fit};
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

/// The default `server.toml`, with `days` of hourly counts where it names them.
fn server(days: Option<u32>) -> Server {
    let text = days.map_or(String::new(), |days| {
        format!("stats_retention_days = {days}\n")
    });
    let raw: crate::raw::Server = toml::from_str(&text).expect("valid TOML");
    Server::validate(raw, Path::new(crate::server::FILE)).expect("valid server.toml")
}

fn judged(running: RunningPlace, node: &Node, server: &Server) -> Result<(), ConfigError> {
    telemetry_counts_fit(Path::new("/etc/tadoru"), running, node, server)
}

const DISK: RunningPlace = RunningPlace::Asked(Storage::Disk, Room::DEFAULT);

/// A change of `node.toml` to memory that does not fit the default 1826 days is refused, in
/// `node.toml`, with the days that fit, the room that the days need and every way out. The control:
/// 571 MiB is taken. Break: leave out the call of `Retention::at`, or judge the running place.
#[test]
fn a_change_of_node_toml_to_memory_that_does_not_fit_is_refused() {
    let refused = judged(DISK, &node(Storage::Memory, 64), &server(None)).unwrap_err();
    assert_eq!(refused.file, Path::new("/etc/tadoru/node.toml"));
    assert_eq!(refused.setting.as_deref(), Some("telemetry_storage"));
    assert_eq!(
        refused.problem,
        "1826 days of hourly counts do not fit a store in memory of 64 MiB: its data takes three \
         quarters of the room, and the counts a quarter of that, at 60 KiB a day. 204 days fit, \
         and 1826 days need 571 MiB. Raise telemetry_memory_mib to 571, lower \
         stats_retention_days to 204, or set telemetry_storage = \"disk\""
    );
    assert!(judged(DISK, &node(Storage::Memory, 571), &server(None)).is_ok());
}

/// At 64 MiB, 204 days are taken and 205 refused, in a change of the node from the disk. Break:
/// read the days of the default `server.toml` in place of those of the revision.
#[test]
fn at_64_mib_204_days_are_taken_and_205_refused() {
    let memory = node(Storage::Memory, 64);
    assert!(judged(DISK, &memory, &server(Some(204))).is_ok());
    let refused = judged(DISK, &memory, &server(Some(205))).unwrap_err();
    assert!(
        refused.problem.starts_with("205 days of hourly counts"),
        "{}",
        refused.problem
    );
    assert!(
        refused.problem.contains("204 days fit"),
        "{}",
        refused.problem
    );
}

/// The refusal names the setting that the change moved: the room where it moved, alone or with the
/// storage, and the storage where it moved alone or no revision runs. Break: name one setting
/// always.
#[test]
fn the_refusal_names_the_setting_that_the_change_moved() {
    let memory = |mib| RunningPlace::Asked(Storage::Memory, room(mib));
    for (running, asked, setting, fit) in [
        (DISK, node(Storage::Memory, 64), "telemetry_storage", 204),
        (
            memory(571),
            node(Storage::Memory, 570),
            "telemetry_memory_mib",
            1824,
        ),
        (
            DISK,
            node(Storage::Memory, 570),
            "telemetry_memory_mib",
            1824,
        ),
        (
            RunningPlace::NoRevision,
            node(Storage::Memory, 64),
            "telemetry_storage",
            204,
        ),
    ] {
        let refused = judged(running, &asked, &server(None)).unwrap_err();
        assert_eq!(
            refused.file,
            Path::new("/etc/tadoru/node.toml"),
            "{running:?}"
        );
        assert_eq!(refused.setting.as_deref(), Some(setting), "{running:?}");
        let remedy = format!(
            "1826 days need 571 MiB. Raise telemetry_memory_mib to 571, lower \
             stats_retention_days to {fit}, or set telemetry_storage = \"disk\""
        );
        assert!(
            refused.problem.ends_with(&remedy),
            "{running:?}: {}",
            refused.problem
        );
    }
}

/// A change of `server.toml` alone is taken for a node in memory that the days outgrow (review
/// LG-A-017): its place is the one that runs. `Retention::at` gives that node the reason that the
/// start will turn telemetry off with (task 15). The control: the same node with no revision
/// running is refused. Break: judge a place that did not change.
#[test]
fn a_change_of_server_toml_alone_is_taken_for_a_node_in_memory() {
    let memory = node(Storage::Memory, 64);
    let outgrown = server(Some(205));
    let running = RunningPlace::Asked(Storage::Memory, room(64));
    assert!(judged(running, &memory, &outgrown).is_ok());
    assert!(judged(RunningPlace::NoRevision, &memory, &outgrown).is_err());

    let retention = Retention {
        max_bytes: u64::from(outgrown.retention_mib()) * 1024 * 1024,
        stats_max_age: std::time::Duration::from_secs(205 * 24 * 60 * 60),
        ..Retention::default()
    };
    let unfit = retention
        .at(memory.telemetry_storage(), memory.telemetry_memory_mib())
        .unwrap_err();
    assert_eq!(unfit.days_that_fit(), 204);
    assert!(unfit.to_string().contains("204 days fit"), "{unfit}");
}

/// A running place that is not known is not a place that changed, so nothing is refused for it,
/// even a node in memory that does not fit (review SP-P-001). The control: the same node judged
/// from the disk is refused. Break: read an unknown place as the disk.
#[test]
fn a_running_place_not_known_is_not_judged_as_a_change() {
    let memory = node(Storage::Memory, 64);
    assert!(judged(RunningPlace::Unknown, &memory, &server(None)).is_ok());
    assert!(judged(DISK, &memory, &server(None)).is_err());
}

/// The check judges the place that the revision asks for, never where the store runs: a revision
/// that waits for a restart is judged as the next start runs it. From memory to the disk is taken
/// at 1826 days though the store still runs in memory, and from the disk to memory is refused
/// though it still runs on the disk. Break: judge the running place.
#[test]
fn the_check_judges_the_requested_place_of_the_revision() {
    let from_memory = RunningPlace::Asked(Storage::Memory, room(64));
    assert!(judged(from_memory, &node(Storage::Disk, 64), &server(None)).is_ok());
    assert!(judged(DISK, &node(Storage::Memory, 64), &server(None)).is_err());
    // A room that moves on the disk changes nothing that the rule reads.
    assert!(judged(DISK, &node(Storage::Disk, 16), &server(None)).is_ok());
}

/// Every `node.toml` asks for the disk and 64 MiB until task 19 reads the keys, and the keys are
/// not settings yet: a file that writes one is refused as an unknown key. Break: add the key to
/// `raw::Node`.
#[test]
fn node_toml_asks_for_the_disk_until_its_keys_come() {
    let raw: crate::raw::Node = toml::from_str("log_level = \"debug\"\n").unwrap();
    let read = Node::validate(raw, Path::new(crate::node::FILE)).unwrap();
    assert_eq!(read.telemetry_storage(), Storage::Disk);
    assert_eq!(read.telemetry_memory_mib(), room(64));
    for key in [
        "telemetry_storage = \"memory\"\n",
        "telemetry_memory_mib = 128\n",
    ] {
        assert!(toml::from_str::<crate::raw::Node>(key).is_err(), "{key}");
    }
}
