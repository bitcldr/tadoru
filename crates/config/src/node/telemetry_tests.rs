//! The two settings of the place of the query log in `node.toml`, and the wait for a restart
//! against the place that the start asked for (task 19d of `11-console-parity/04-logs-and-stats.md`,
//! reviews SP-A-004 and QP-P-004).

use std::path::Path;

use state::telemetry::{Room, Storage};
use tadoru_core::TelemetryServed;

use super::{Node, requested_place};
use crate::raw;

fn raw_of(text: &str) -> raw::Node {
    toml::from_str(text).expect("the test wrote valid TOML")
}

fn node(text: &str) -> Node {
    Node::validate(raw_of(text), Path::new("node.toml")).expect("a node that validates")
}

/// What waits for a restart in `text`, against a start that asked for `served`.
fn waits(text: &str, served: Option<TelemetryServed>) -> Vec<&'static str> {
    let serving = tadoru_core::Serving {
        metrics: None,
        udp_workers: std::collections::BTreeMap::new(),
        devices: std::collections::BTreeMap::new(),
        clock_grace: std::time::Duration::from_secs(600),
        telemetry: served,
    };
    node(text).waits_for_restart(&serving)
}

/// The keys read: the disk and 64 MiB where the file names neither, and each value it names.
/// Break: answer the defaults whatever the file says.
#[test]
fn the_two_keys_name_the_place() {
    let place = |text: &str| requested_place(&raw_of(text), Path::new("node.toml")).unwrap();
    assert_eq!(place(""), (Storage::Disk, Room::DEFAULT));
    assert_eq!(
        place("telemetry_storage = \"memory\"\ntelemetry_memory_mib = 16\n"),
        (Storage::Memory, Room::new(16).unwrap())
    );
    assert_eq!(
        place("telemetry_memory_mib = 4096\n"),
        (Storage::Disk, Room::new(4096).unwrap())
    );
    let read = node("telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n");
    assert_eq!(read.telemetry_storage(), Storage::Memory);
    assert_eq!(read.telemetry_memory_mib(), Room::new(128).unwrap());
    assert_eq!(
        read.telemetry_served(),
        TelemetryServed::Memory { mib: 128 }
    );
}

/// A word that is not a storage, and a room outside 16 to 4096, are refused by the key that holds
/// them, so a start, a recovery and a restore refuse the file. Break: read a bad value as the
/// default.
#[test]
fn a_bad_value_is_refused_by_its_key() {
    for (text, setting) in [
        ("telemetry_storage = \"ram\"\n", "telemetry_storage"),
        ("telemetry_storage = \"Memory\"\n", "telemetry_storage"),
        ("telemetry_memory_mib = 15\n", "telemetry_memory_mib"),
        ("telemetry_memory_mib = 4097\n", "telemetry_memory_mib"),
    ] {
        let error = Node::validate(raw_of(text), Path::new("node.toml")).expect_err(text);
        assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
        let error = requested_place(&raw_of(text), Path::new("node.toml")).expect_err(text);
        assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
    }
}

/// QP-P-004: the wait is judged against the place that the start asked for, whatever revision
/// runs since. Break: judge it against the revision before, or name the room where it means
/// nothing.
#[test]
fn the_place_waits_against_what_the_start_asked_for() {
    let disk = Some(TelemetryServed::Disk);
    let memory_64 = Some(TelemetryServed::Memory { mib: 64 });
    let memory = "telemetry_storage = \"memory\"\n";
    let memory_128 = "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n";

    // A change of the storage, and of the room in memory.
    assert_eq!(waits(memory, disk), ["telemetry_storage"]);
    assert_eq!(
        waits(memory_128, disk),
        ["telemetry_storage"],
        "the room comes along"
    );
    assert_eq!(waits(memory_128, memory_64), ["telemetry_memory_mib"]);
    // An unrelated change after a change of the place: the place still waits.
    assert_eq!(
        waits(&format!("{memory}log_level = \"debug\"\n"), disk),
        ["telemetry_storage"]
    );
    // Back to what the start asked for: nothing waits.
    assert!(waits("", disk).is_empty());
    assert!(waits(memory, memory_64).is_empty());
    // A start in memory whose store turned off asked for memory all the same, with the room.
    assert_eq!(waits(memory_128, memory_64), ["telemetry_memory_mib"]);
    // A revision that asks for the disk while memory runs, with any room.
    assert_eq!(waits("", memory_64), ["telemetry_storage"]);
    assert_eq!(
        waits("telemetry_memory_mib = 256\n", memory_64),
        ["telemetry_storage"]
    );
    // A room of a revision on the disk while the disk runs means nothing.
    assert!(waits("telemetry_memory_mib = 256\n", disk).is_empty());
    // Before the start asks, nothing waits.
    assert!(waits(memory_128, None).is_empty());
}
