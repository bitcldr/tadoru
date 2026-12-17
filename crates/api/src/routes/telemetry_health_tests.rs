//! The field `telemetry` of the full health.

use std::path::PathBuf;

use query_log::{
    Effective, Emptied, Full, Left, LeftFile, Lifecycle, Off, OldCopy, Place, Reports, Retention,
    Room, Root, Storage, StoreId, Unmeasured,
};

use crate::telemetry_health::TelemetryHealth;

/// A GET of `/api/health` on `router`, with `headers`: the status and the body.
async fn health_of(
    router: &axum::Router,
    headers: &[(&str, String)],
) -> (axum::http::StatusCode, serde_json::Value) {
    let mut request = axum::http::Request::builder().uri("/api/health");
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let (status, _, body) =
        crate::zones::tests::call(router, request.body(axum::body::Body::empty()).unwrap()).await;
    let read = serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body));
    (status, read)
}

fn node(text: &str) -> config::Node {
    let raw: config::raw::Node = toml::from_str(text).unwrap();
    config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
}

fn field(node: &config::Node, reports: Reports) -> serde_json::Value {
    serde_json::to_value(TelemetryHealth::of(node, &reports)).unwrap()
}

/// The reports of a ready store with nothing to say.
fn reports() -> Reports {
    Reports {
        lifecycle: Lifecycle::Ready,
        effective: None,
        off: None,
        full: None,
        unmeasured: None,
        emptied: None,
        old_copy: None,
    }
}

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

/// The field on the socket names the requested and the effective place, and the answer of
/// liveness on a TCP door with no credential is `{"live": true}` alone, on the door of the API
/// and of the console. A credential of each role gets the field, and a credential that proves
/// nobody gets 401 with none of it. Break: give the field to the answer with no credential, or
/// leave it out of the full report.
#[tokio::test]
async fn the_full_report_alone_names_both_places() {
    for role in [
        tadoru_core::Role::Viewer,
        tadoru_core::Role::Operator,
        tadoru_core::Role::Admin,
    ] {
        let (_dir, state, _manager, token) = crate::testing::served_as(role);
        let directory = state
            .queries
            .as_ref()
            .and_then(|store| store.reports().0.effective)
            .map(|effective| effective.directory().display().to_string())
            .expect("the store of the test is ready on the disk");

        let socket = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, read) = health_of(&socket, &[]).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{read}");
        assert_eq!(
            read["telemetry"]["requested"],
            serde_json::json!({"storage": "disk", "memory_mib": 64}),
            "{read}"
        );
        assert_eq!(
            read["telemetry"]["effective"],
            serde_json::json!({"storage": "disk", "directory": directory}),
            "{read}"
        );

        for door in [crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let (status, read) = health_of(&router, &[]).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{door:?}");
            assert_eq!(read, serde_json::json!({"live": true}), "{door:?}");

            let bearer = ("authorization", format!("Bearer {token}"));
            let (status, read) = health_of(&router, &[bearer]).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{role:?} {door:?}");
            assert_eq!(
                read["telemetry"]["requested"]["storage"], "disk",
                "{role:?} {door:?}: {read}"
            );

            let wrong = ("authorization", String::from("Bearer not-a-token"));
            let (status, read) = health_of(&router, &[wrong]).await;
            assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{door:?}");
            assert!(!read.to_string().contains("telemetry"), "{read}");
            assert!(!read.to_string().contains(&directory), "{read}");
        }
    }
}

/// Each reason of `off` has a word of its own, in the closed set that the schema names, with the
/// text of the store for a person, and `unfit` carries its figures. Break: two reasons with one
/// word.
#[test]
fn each_reason_of_off_has_its_word() {
    let path = PathBuf::from("/run/tadoru/telemetry-x");
    let unfit = Retention {
        stats_max_age: std::time::Duration::from_secs(1826 * 86_400),
        ..Retention::default()
    }
    .at(Storage::Memory, room(64))
    .unwrap_err();
    let problem = || String::from("it failed");
    let cases = [
        (Off::NotLinux, "not_linux"),
        (Off::NoStoreId, "no_store_id"),
        (Off::PlaceUnread { problem: problem() }, "place_unread"),
        (
            Off::PlaceUnwritten { problem: problem() },
            "place_unwritten",
        ),
        (
            Off::PlaceUnrecorded { problem: problem() },
            "place_unrecorded",
        ),
        (Off::Unfit(unfit), "unfit"),
        (
            Off::Unreachable {
                path: path.clone(),
                problem: problem(),
            },
            "unreachable",
        ),
        (
            Off::NotMemory {
                path: path.clone(),
                magic: 0xef53,
            },
            "not_memory",
        ),
        (Off::Ramfs { path: path.clone() }, "ramfs"),
        (Off::Unbounded { path: path.clone() }, "unbounded"),
        (Off::OneDirectory { path: path.clone() }, "one_directory"),
        (
            Off::OpenPath {
                path: path.clone(),
                problem: problem(),
            },
            "open_path",
        ),
        (
            Off::Directory {
                path: path.clone(),
                problem: problem(),
            },
            "directory",
        ),
        (
            Off::StoreFile {
                path: path.clone(),
                problem: problem(),
            },
            "store_file",
        ),
        (
            Off::NoRoom {
                path: path.clone(),
                free: 1,
                held: 2,
                room: room(64),
            },
            "no_room",
        ),
        (Off::Moved { path: path.clone() }, "moved"),
        (Off::Unopenable { problem: problem() }, "unopenable"),
        (Off::Unmeasured { problem: problem() }, "unmeasured"),
        (Off::NoThread { problem: problem() }, "no_thread"),
        (Off::Panicked, "panicked"),
        (
            Off::BelowLeast {
                room: query_log::Room::DEFAULT,
            },
            "below_least",
        ),
        (Off::Busy { problem: problem() }, "busy"),
    ];
    let mut words = std::collections::BTreeSet::new();
    let node = node("telemetry_storage = \"memory\"\n");
    for (off, word) in cases {
        let text = off.to_string();
        let read = field(
            &node,
            Reports {
                off: Some(off),
                ..reports()
            },
        );
        assert_eq!(read["off"]["reason"], word, "{read}");
        assert_eq!(read["off"]["problem"], text, "{read}");
        assert!(words.insert(word), "{word} twice");
        match word {
            "unfit" => assert_eq!(
                read["off"]["unfit"],
                serde_json::json!({"days": 1826, "days_that_fit": 204, "room_needed_mib": 571}),
                "{read}"
            ),
            _ => assert!(read["off"].get("unfit").is_none(), "{read}"),
        }
        assert_eq!(
            read["requested"],
            serde_json::json!({"storage": "memory", "memory_mib": 64})
        );
        assert!(read.get("effective").is_none(), "{read}");
    }
    assert_eq!(words.len(), 22);
}

/// The room that `unfit` names is never under the least room that a change to memory takes, so
/// the advice that a reader gives from it passes the write path: 150 days at 32 MiB need 47 MiB of
/// counts, and the field says 128. Break: give the bare room of the counts.
#[test]
fn the_room_that_unfit_names_is_the_least_room_at_least() {
    let unfit = Retention {
        stats_max_age: std::time::Duration::from_secs(150 * 86_400),
        ..Retention::default()
    }
    .at(Storage::Memory, room(32))
    .unwrap_err();
    assert!(unfit.room_needed_mib() < 128, "{}", unfit.room_needed_mib());
    let read = field(
        &node("telemetry_storage = \"memory\"\ntelemetry_memory_mib = 32\n"),
        Reports {
            off: Some(Off::Unfit(unfit)),
            ..reports()
        },
    );
    assert_eq!(read["off"]["unfit"]["room_needed_mib"], 128, "{read}");
}

/// The words of `full`, `unmeasured` and `emptied`, from what the store gives, beside an effective
/// place in memory with its room. Break: give `full` the word of another reason.
#[test]
fn the_words_of_full_unmeasured_and_emptied() {
    let node = node("telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n");
    let effective = || {
        Some(Effective::Memory {
            directory: PathBuf::from("/run/tadoru/telemetry-x"),
            room: room(64),
        })
    };
    for (full, word) in [
        (
            Full::Allowance {
                files: 9,
                room: room(64),
            },
            "allowance",
        ),
        (Full::Mount { free: 3 }, "mount"),
        (Full::Sqlite, "sqlite"),
        (Full::Checkpoint { wal_bytes: 5 }, "checkpoint"),
    ] {
        let text = full.to_string();
        let read = field(
            &node,
            Reports {
                effective: effective(),
                full: Some(full),
                ..reports()
            },
        );
        assert_eq!(
            read["full"],
            serde_json::json!({"reason": word, "problem": text})
        );
        assert_eq!(
            read["effective"],
            serde_json::json!({
                "storage": "memory",
                "directory": "/run/tadoru/telemetry-x",
                "memory_mib": 64
            }),
            "the room that runs beside the room asked for"
        );
        assert_eq!(read["requested"]["memory_mib"], 128);
    }
    let read = field(
        &node,
        Reports {
            unmeasured: Some(Unmeasured {
                call: "statvfs",
                problem: String::from("refused"),
            }),
            ..reports()
        },
    );
    assert_eq!(
        read["unmeasured"],
        serde_json::json!({"call": "statvfs", "problem": "refused"})
    );
    for (emptied, word) in [
        (
            Emptied::Room {
                migration: 10,
                needed: 20,
                free: 9,
            },
            "room",
        ),
        (Emptied::MarkerUnread, "marker_unread"),
    ] {
        let text = emptied.to_string();
        let read = field(
            &node,
            Reports {
                emptied: Some(emptied),
                ..reports()
            },
        );
        assert_eq!(
            read["emptied"],
            serde_json::json!({"reason": word, "problem": text})
        );
    }
}

/// The three states of `old_copy`: not known with its reason, left with its directory, its count
/// of files, their octets and an unknown boot, and an old place that does not read, with its
/// directory or, where the runtime root is not the one that held the copy, with none.
/// The names of the files stay in the log. Break: list each file in the health, or give an empty
/// directory for none.
#[test]
fn the_states_of_an_old_copy() {
    let node = node("");
    let id = StoreId::from_bytes([3; 16]);
    let place = Place::new(Root::Runtime, id);
    let cases = [
        (
            OldCopy::Unknown {
                problem: String::from("damaged"),
            },
            serde_json::json!({"state": "unknown", "problem": "damaged"}),
        ),
        (
            OldCopy::Left(Left {
                place,
                directory: PathBuf::from("/run/tadoru/telemetry-old"),
                files: vec![
                    LeftFile {
                        name: String::from("telemetry.sqlite"),
                        bytes: Some(4096),
                    },
                    LeftFile {
                        name: String::from("telemetry.sqlite-wal"),
                        bytes: None,
                    },
                ],
                bytes: 4096,
                boot_unknown: true,
            }),
            serde_json::json!({
                "state": "left",
                "storage": "memory",
                "directory": "/run/tadoru/telemetry-old",
                "files": 2,
                "bytes": 4096,
                "boot_unknown": true
            }),
        ),
        (
            OldCopy::Unread {
                place: Place::new(Root::State, id),
                directory: Some(PathBuf::from("/var/lib/tadoru")),
                problem: String::from("refused"),
            },
            serde_json::json!({
                "state": "unread",
                "storage": "disk",
                "directory": "/var/lib/tadoru",
                "problem": "refused"
            }),
        ),
        // A runtime root that is not the one that held the copy: no directory.
        (
            OldCopy::Unread {
                place: Place::new(Root::Runtime, id),
                directory: None,
                problem: String::from("another directory"),
            },
            serde_json::json!({
                "state": "unread",
                "storage": "memory",
                "problem": "another directory"
            }),
        ),
    ];
    for (old_copy, wanted) in cases {
        let read = field(
            &node,
            Reports {
                old_copy: Some(old_copy),
                ..reports()
            },
        );
        assert_eq!(read["old_copy"], wanted);
        assert!(!read.to_string().contains("telemetry.sqlite-wal"), "{read}");
    }
}

/// A directory whose bytes are not UTF-8 is given as text for a person, with the replacement
/// character, and the field serializes. Break: serialize the path itself, and the health of such a
/// server fails.
#[test]
fn a_directory_that_is_not_utf8_reads_as_text() {
    use std::os::unix::ffi::OsStrExt as _;
    let odd = PathBuf::from(std::ffi::OsStr::from_bytes(b"/run/tadoru/t\xff-x"));
    let read = field(
        &node("telemetry_storage = \"memory\"\n"),
        Reports {
            effective: Some(Effective::Memory {
                directory: odd.clone(),
                room: room(64),
            }),
            old_copy: Some(OldCopy::Unread {
                place: Place::new(Root::Runtime, StoreId::from_bytes([3; 16])),
                directory: Some(odd),
                problem: String::from("refused"),
            }),
            ..reports()
        },
    );
    assert_eq!(read["effective"]["directory"], "/run/tadoru/t\u{fffd}-x");
    assert_eq!(read["old_copy"]["directory"], "/run/tadoru/t\u{fffd}-x");
}

/// `OffReason::ALL` comes from the declaration of the enum, so it holds every reason, each once,
/// and its words are the words that the health gives. A client of this build is held to it (`tadoru
/// health`). Break: write the list apart from the enum.
#[test]
fn every_reason_of_off_is_in_its_list() {
    let words: Vec<serde_json::Value> = crate::telemetry_health::OffReason::ALL
        .iter()
        .map(|reason| serde_json::to_value(reason).unwrap())
        .collect();
    let distinct: std::collections::BTreeSet<String> =
        words.iter().map(ToString::to_string).collect();
    assert_eq!(distinct.len(), words.len());
    assert_eq!(words.len(), 22);
}
