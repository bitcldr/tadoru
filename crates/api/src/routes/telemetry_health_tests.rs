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
    serde_json::to_value(TelemetryHealth::of(node, &reports, None)).unwrap()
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
            serde_json::json!({"storage": "disk", "memory_mib": 256}),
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
                room: query_log::Room::new(64).expect("a room"),
            },
            "below_least",
        ),
        (Off::Busy { problem: problem() }, "busy"),
    ];
    let mut words = std::collections::BTreeSet::new();
    let node = node("telemetry_storage = \"memory\"\ntelemetry_memory_mib = 64\n");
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
                // The report keeps the first names alone: `files` is the count of all.
                count: 70,
                bytes: 4096,
                boot_unknown: true,
            }),
            serde_json::json!({
                "state": "left",
                "storage": "memory",
                "directory": "/run/tadoru/telemetry-old",
                "files": 70,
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

/// The health of a flow with nothing to say: the start passed, the writes keep up, no retention
/// ran, and nothing was found.
fn quiet() -> query_log::flow::Health {
    query_log::flow::Health {
        starting: false,
        writes_behind: None,
        writes_stopped: None,
        lag: None,
        full: false,
        retention: None,
        rollups_waits: None,
        late_dropped: 0,
        lists_dropped: 0,
        rollups_stopped: None,
        redaction_restarts: None,
        redaction_stopped: None,
        redaction_waits: None,
        rollups_from: None,
        lists_owed: None,
        damaged: Vec::new(),
        damaged_more: None,
        set_aside: Vec::new(),
        set_aside_room: None,
        uncounted: None,
    }
}

/// The field for a ready store with the health `health`.
fn with_health(health: &query_log::flow::Health) -> serde_json::Value {
    let node = node("");
    serde_json::to_value(TelemetryHealth::of(&node, &reports(), Some(health))).unwrap()
}

/// The names of the fields of the health of the flow in `telemetry`.
const FLOW_FIELDS: [&str; 16] = [
    "retention",
    "damaged",
    "damaged_more",
    "set_aside",
    "set_aside_room",
    "uncounted",
    "writes_behind",
    "writes_stopped",
    "lag",
    "lists_owed",
    "redaction_waits",
    "redaction_stopped",
    "redaction_restarts",
    "rollups_waits",
    "rollups_stopped",
    "rollups_from",
];

/// Each field of the health of the flow, from a planted health: absent where the flow has nothing
/// to say, and with its words and figures where it has. `full` takes `log_room` from the flow. The
/// fields that the log of this build never sets stay absent. Break: drop the
/// `skip_serializing_if` of `uncounted`, and a quiet flow says `"uncounted": null`. Breaks:
/// leave `redaction_stopped` out; leave `rollups_waits` out; give the month of
/// `rollups_from` with no leading zero.
#[test]
fn each_field_of_the_flow_is_set_or_absent() {
    use query_log::flow::{
        Aside, AsideRoom, Bound, Damage, DarkBound, Evidence, ListsOwed, More, Retained, Stayed,
        Uncounted,
    };
    let read = with_health(&quiet());
    for name in FLOW_FIELDS.iter().chain(&["full", "unmeasured", "emptied"]) {
        assert!(read.get(*name).is_none(), "{name}: {read}");
    }

    let loud = query_log::flow::Health {
        writes_behind: Some(std::time::Duration::from_millis(7_400)),
        writes_stopped: Some(String::from("a write of the log failed")),
        lag: Some(std::time::Duration::from_secs(3)),
        full: true,
        retention: Some(Retained {
            bound: Bound::Size,
            oldest_at: Some(1_789_134_000_000),
        }),
        redaction_waits: Some(String::from("the floor of the seals")),
        redaction_stopped: Some(String::from("a job stalled")),
        redaction_restarts: Some(5),
        rollups_waits: Some(String::from("a month file does not read")),
        rollups_stopped: Some(String::from("a month file of a later version")),
        rollups_from: Some((2026, 3)),
        lists_owed: Some(ListsOwed {
            days: 2,
            first_day: 1_789_084_800_000,
            held: true,
        }),
        damaged: vec![
            Damage {
                path: String::from("log/2026/12/02/001.seg"),
                evidence: Evidence::Frame { at: 4096 },
                rows: Some(12),
            },
            Damage {
                path: String::from("log/2026/12/02/002.seg"),
                evidence: Evidence::Bytes { from: 10, to: 90 },
                rows: None,
            },
            Damage {
                path: String::from("log/2026/12/02/003.seg"),
                evidence: Evidence::Trailer { footer: 700 },
                rows: None,
            },
            Damage {
                path: String::from("log/2026/12/02/004.seg"),
                evidence: Evidence::Footer,
                rows: None,
            },
            Damage {
                path: String::from("rollups/2026-12.month"),
                evidence: Evidence::MonthFrame { from: 5, to: 50 },
                rows: None,
            },
        ],
        damaged_more: Some(More {
            count: 3,
            may_repeat: true,
        }),
        set_aside: vec![
            Aside {
                path: String::from("log/2026/12/02/005.seg"),
                to: Some(String::from("005-1789134000.seg")),
                stayed: None,
            },
            Aside {
                path: String::from("log/2026/12/02/006.seg"),
                to: None,
                stayed: Some(Stayed::Failed(String::from("a rename failed"))),
            },
            Aside {
                path: String::from("log/2026/12/02/007.seg"),
                to: None,
                stayed: Some(Stayed::Bytes),
            },
        ],
        set_aside_room: Some(AsideRoom::Trimmed {
            held: 900,
            left: 400,
            bound: 500,
            deleted: vec![String::from("set-aside/001-1.seg")],
            failed: Vec::new(),
            busy: false,
        }),
        uncounted: Some(Uncounted {
            from: 1_789_134_000_000,
            through: 1_789_137_600_000,
            questions: 42,
            bound: DarkBound::ClockBefore,
        }),
        ..quiet()
    };
    let read = with_health(&loud);
    assert_eq!(read["writes_behind"], 7, "{read}");
    assert_eq!(read["lag"], 3, "{read}");
    assert_eq!(
        read["writes_stopped"],
        serde_json::json!({"problem": "a write of the log failed"})
    );
    assert_eq!(read["full"]["reason"], "log_room", "{read}");
    assert_eq!(
        read["retention"],
        serde_json::json!({"bound": "size", "oldest": 1_789_134_000_000_i64})
    );
    assert_eq!(
        read["redaction_waits"],
        serde_json::json!({"problem": "the floor of the seals"})
    );
    // Each state in which the log drops questions or refuses reads has its reason.
    assert_eq!(
        read["redaction_stopped"],
        serde_json::json!({"problem": "a job stalled"})
    );
    assert_eq!(read["redaction_restarts"], 5, "{read}");
    assert_eq!(
        read["rollups_waits"],
        serde_json::json!({"problem": "a month file does not read"})
    );
    assert_eq!(
        read["rollups_stopped"],
        serde_json::json!({"problem": "a month file of a later version"})
    );
    assert_eq!(read["rollups_from"], "2026-03", "{read}");
    assert_eq!(
        read["lists_owed"],
        serde_json::json!({"days": 2, "first_day": 1_789_084_800_000_i64, "held": true})
    );
    assert_eq!(
        read["damaged"],
        serde_json::json!([
            {"path": "log/2026/12/02/001.seg", "kind": "frame", "place": 4096, "rows": 12},
            {"path": "log/2026/12/02/002.seg", "kind": "bytes", "range": {"from": 10, "to": 90}},
            {"path": "log/2026/12/02/003.seg", "kind": "trailer", "place": 700},
            {"path": "log/2026/12/02/004.seg", "kind": "footer"},
            {"path": "rollups/2026-12.month", "kind": "month_frame", "range": {"from": 5, "to": 50}},
        ])
    );
    assert_eq!(
        read["damaged_more"],
        serde_json::json!({"count": 3, "may_repeat": true})
    );
    assert_eq!(
        read["set_aside"],
        serde_json::json!([
            {"path": "log/2026/12/02/005.seg", "new_name": "005-1789134000.seg"},
            {"path": "log/2026/12/02/006.seg", "reason": "failed", "problem": "a rename failed"},
            {"path": "log/2026/12/02/007.seg", "reason": "bytes"},
        ])
    );
    assert_eq!(
        read["set_aside_room"],
        serde_json::json!({"state": "trimmed", "held": 900, "left": 400, "bound": 500,
                           "deleted": ["set-aside/001-1.seg"]})
    );
    assert_eq!(
        read["uncounted"],
        serde_json::json!({"from": 1_789_134_000_000_i64, "through": 1_789_137_600_000_i64,
                           "questions": 42, "bound": "clock_before"})
    );
    assert!(read.get("unmeasured").is_none() && read.get("emptied").is_none());

    let unlisted = query_log::flow::Health {
        set_aside_room: Some(AsideRoom::Unlisted {
            problem: String::from("a list failed"),
            charged: 64,
        }),
        uncounted: Some(Uncounted {
            from: 1,
            through: 0,
            questions: 0,
            bound: DarkBound::Head,
        }),
        ..quiet()
    };
    let read = with_health(&unlisted);
    assert_eq!(
        read["set_aside_room"],
        serde_json::json!({"state": "unlisted", "problem": "a list failed", "charged": 64})
    );
    assert_eq!(read["uncounted"]["bound"], "head");
    let clock = query_log::flow::Health {
        uncounted: Some(Uncounted {
            from: 1,
            through: 2,
            questions: 0,
            bound: DarkBound::Clock,
        }),
        ..quiet()
    };
    assert_eq!(with_health(&clock)["uncounted"]["bound"], "clock");
    let deleted = query_log::flow::Health {
        uncounted: Some(Uncounted {
            from: 1,
            through: 2,
            questions: 0,
            bound: DarkBound::Deleted,
        }),
        ..quiet()
    };
    assert_eq!(with_health(&deleted)["uncounted"]["bound"], "deleted");
}

/// The OpenAPI document declares each field of the health of the flow in `telemetry`, the word
/// `log_room` of `full` and the words of `bound` of `uncounted`, at the contract 5. Break: keep
/// the contract at 4.
#[tokio::test]
async fn the_document_declares_the_health_of_the_flow_at_contract_5() {
    let (_dir, router, _) = crate::routes::tests::served();
    let (_, body) =
        crate::routes::tests::call(&router, crate::routes::tests::get("/api/openapi.json")).await;
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(document["info"]["version"], "5");
    let schemas = &document["components"]["schemas"];
    let properties = &schemas["TelemetryHealth"]["properties"];
    for name in FLOW_FIELDS {
        assert!(properties.get(name).is_some(), "{name}: {properties}");
    }
    let words = |schema: &str| -> Vec<String> {
        schemas[schema]["enum"]
            .as_array()
            .map(|words| {
                words
                    .iter()
                    .filter_map(|word| word.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert!(words("FullReason").contains(&String::from("log_room")));
    assert_eq!(
        words("UncountedBound"),
        ["head", "clock", "clock_before", "deleted"]
    );
    assert_eq!(
        words("DamageKind"),
        ["frame", "bytes", "trailer", "footer", "month_frame"]
    );
}

/// The health of the flow that runs reaches `GET /api/health`: a start on a tree whose segment
/// does not read sets it aside, and `telemetry.set_aside` names it. Break: give the field the
/// reports of the store alone, and the set aside is absent.
#[tokio::test]
async fn the_health_of_the_flow_reaches_the_route() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    let root = tempfile::tempdir().unwrap();
    let segment = root.path().join("telemetry/log/2026/12/02");
    std::fs::create_dir_all(&segment).unwrap();
    std::fs::write(segment.join("001.seg"), vec![0x5a_u8; 4096]).unwrap();
    let mut running = crate::routes::tests::with_unplaced_log(&mut state);
    crate::routes::tests::place_log(&mut running, root.path());
    assert_eq!(
        crate::routes::tests::settled(&running.store).await,
        Lifecycle::Ready
    );
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (status, read) = health_of(&socket, &[]).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{read}");
    let aside = &read["telemetry"]["set_aside"];
    assert_eq!(
        aside[0]["path"], "log/2026/12/02/001.seg",
        "{}",
        read["telemetry"]
    );
    drop(running);
}
