//! The two settings of the place of the query log in `node.toml`, and the wait for a restart
//! against the place that the start asked for.

use std::path::Path;

use tadoru_core::TelemetryServed;
use tadoru_core::query_log_settings::{Room, Storage};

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
        retention: None,
    };
    node(text).waits_for_restart(&serving)
}

/// The keys read: the disk and 256 MiB where the file names neither, and each value it names.
/// Break: answer the defaults whatever the file says.
#[test]
fn the_two_keys_name_the_place() {
    let place = |text: &str| requested_place(&raw_of(text), Path::new("node.toml")).unwrap();
    assert_eq!(place(""), (Storage::Disk, Room::DEFAULT));
    assert_eq!(Room::DEFAULT.mib(), 256);
    assert_eq!(Node::default().telemetry_memory_mib().mib(), 256);
    assert_eq!(node("").telemetry_memory_mib().mib(), 256);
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

/// The wait is judged against the place that the start asked for, whatever revision runs since.
/// Break: judge it against the revision before, or name the room where it means nothing.
#[test]
fn the_place_waits_against_what_the_start_asked_for() {
    let disk = Some(TelemetryServed::Disk);
    let memory_256 = Some(TelemetryServed::Memory { mib: 256 });
    let memory = "telemetry_storage = \"memory\"\n";
    let memory_128 = "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n";

    // A change of the storage, and of the room in memory.
    assert_eq!(waits(memory, disk), ["telemetry_storage"]);
    assert_eq!(
        waits(memory_128, disk),
        ["telemetry_storage"],
        "the room comes along"
    );
    assert_eq!(waits(memory_128, memory_256), ["telemetry_memory_mib"]);
    // An unrelated change after a change of the place: the place still waits.
    assert_eq!(
        waits(&format!("{memory}log_level = \"debug\"\n"), disk),
        ["telemetry_storage"]
    );
    // Back to what the start asked for: nothing waits.
    assert!(waits("", disk).is_empty());
    assert!(waits(memory, memory_256).is_empty());
    // A start in memory whose store turned off asked for memory all the same, with the room.
    assert_eq!(waits(memory_128, memory_256), ["telemetry_memory_mib"]);
    // A revision that asks for the disk while memory runs, with any room.
    assert_eq!(waits("", memory_256), ["telemetry_storage"]);
    assert_eq!(
        waits("telemetry_memory_mib = 256\n", memory_256),
        ["telemetry_storage"]
    );
    // A room of a revision on the disk while the disk runs means nothing.
    assert!(waits("telemetry_memory_mib = 256\n", disk).is_empty());
    // Before the start asks, nothing waits.
    assert!(waits(memory_128, None).is_empty());
}

/// The log of `f`, at the warning level and above, on this thread.
fn warned(f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, so a callsite that another thread meets first
    // still reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// A file that holds a room of 16 to 127 MiB loads, in either storage, with no line in the log: the
/// parse runs at each save and at each read of the bytes of a base, so it logs nothing. The node
/// and the text both give the warning, which names the room, the least and the default, and says
/// that a start in memory turns the query log off. A room of 128 MiB, and a file that names no
/// room, give none. Breaks: log the warning in the parse; give it from 128 on.
#[test]
fn a_room_under_the_least_loads_and_gives_its_warning() {
    for (text, mib) in [
        ("telemetry_memory_mib = 64\n", 64),
        (
            "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 127\n",
            127,
        ),
        ("telemetry_memory_mib = 16\n", 16),
    ] {
        let mut read = None;
        let log = warned(|| read = Some(node(text)));
        assert!(log.is_empty(), "{text}: {log}");
        let warning = read.unwrap().small_room_warning().expect(text);
        assert_eq!(super::small_room_warning_of(text).as_ref(), Some(&warning));
        assert_eq!(
            warning,
            format!(
                "telemetry_memory_mib is {mib} MiB, under the least of 128 MiB that a change \
                 takes, so a start with telemetry_storage = \"memory\" turns the query log off \
                 while DNS answers. Raise it to 128 MiB or more, or remove it for the default of \
                 256 MiB"
            )
        );
    }
    for text in [
        "telemetry_memory_mib = 128\n",
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 4096\n",
        "",
    ] {
        assert_eq!(node(text).small_room_warning(), None, "{text}");
        assert_eq!(super::small_room_warning_of(text), None, "{text}");
    }
    assert_eq!(super::small_room_warning_of("not toml ="), None);
}
