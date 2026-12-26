//! The words of `expiry` from a report, a zone and the snapshot of the zone clock.

use std::collections::BTreeMap;
use std::time::SystemTime;

use tadoru_core::{ExpiryGate, ExpiryTask, UnixSeconds, ZoneExpiry};
use zone_store::zone_clock::{ClockSnapshot, Failed, HoldEnd};

use super::*;

/// 2027-03-01T00:00:00Z.
const T: i64 = 1_803_859_200;

/// The zone `example-test` with one record due at `due`, an expiry time in the text of the mark,
/// read with `record_expiry`.
fn zone_due(due: &str) -> zone::Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n\
         old 60 IN A 192.0.2.10 ;expires={due}\n"
    );
    zone::Zone::read_files(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test").unwrap(),
        &zone::Files::one(&text).with_record_expiry(true),
    )
    .unwrap()
}

/// Five seconds before `T`.
const PAST: &str = "2027-02-28T23:59:55Z";
/// One minute after `T`.
const FUTURE: &str = "2027-03-01T00:01:00Z";

/// A running report with `example-test` at `version`.
fn report(blocked: Option<ExpiryBlocked>, retry_at: Option<i64>, version: &str) -> ExpiryReport {
    let mut zones = BTreeMap::new();
    zones.insert(
        String::from("example-test"),
        ZoneExpiry {
            blocked,
            retry_at: retry_at.map(UnixSeconds::new),
            version: Some(version.to_owned()),
        },
    );
    ExpiryReport {
        task: ExpiryTask::Running,
        checked_at: Some(UnixSeconds::new(T)),
        gate: None,
        unsampled: false,
        zones,
    }
}

/// Each reason of the report shows with its word and, for a state, its state, where the report read
/// the zone at the version that the route serves.
#[test]
fn each_reason_shows_with_its_word() {
    let zone = zone_due(PAST);
    let cases = [
        (ExpiryBlocked::Gate, "gate", None),
        (ExpiryBlocked::Clock, "clock", None),
        (ExpiryBlocked::Outage, "outage", None),
        (
            ExpiryBlocked::State(ExpiryState::Listed),
            "state",
            Some("listed"),
        ),
        (
            ExpiryBlocked::State(ExpiryState::Frozen),
            "state",
            Some("frozen"),
        ),
        (ExpiryBlocked::Rule, "rule", None),
        (ExpiryBlocked::CrossFile, "cross-file", None),
        (ExpiryBlocked::Failed, "failed", None),
    ];
    for (blocked, word, state) in cases {
        let row = row_of(
            &zone,
            Some("v1"),
            Some(&report(Some(blocked), Some(T + 3_600), "v1")),
            UnixSeconds::new(T),
        );
        let json = serde_json::to_value(&row).unwrap();
        assert_eq!(json["blocked"], word, "{json}");
        assert_eq!(json["next_at"], T - 5, "{json}");
        assert_eq!(json["retry_at"], T + 3_600, "{json}");
        match state {
            Some(state) => assert_eq!(json["state"], state, "{json}"),
            None => assert!(json.get("state").is_none(), "{json}"),
        }
    }
}

/// A report of another version of the zone gives no reason: the zone changed since the server
/// looked, and it looks again within a second. The control: the same version.
#[test]
fn a_report_of_another_version_gives_no_reason() {
    let zone = zone_due(PAST);
    let held = report(Some(ExpiryBlocked::Rule), Some(T + 3_600), "v1");
    let row = row_of(&zone, Some("v2"), Some(&held), UnixSeconds::new(T));
    assert_eq!((row.blocked, row.retry_at), (None, None));
    let row = row_of(&zone, Some("v1"), Some(&held), UnixSeconds::new(T));
    assert_eq!(row.blocked, Some(BlockedReason::Rule));
}

/// With no report, or with a task that ended, a group past its time is held by the clock, and a
/// zone whose groups are all to come is held by nothing. The control: a running report with no
/// reason gives none.
#[test]
fn a_task_that_ended_holds_only_the_zones_past_their_time() {
    let past = zone_due(PAST);
    let future = zone_due(FUTURE);
    let mut ended = report(None, None, "v1");
    ended.task = ExpiryTask::Failed;
    for report in [None, Some(&ended)] {
        assert_eq!(
            row_of(&past, Some("v1"), report, UnixSeconds::new(T)).blocked,
            Some(BlockedReason::Clock)
        );
        assert_eq!(
            row_of(&future, Some("v1"), report, UnixSeconds::new(T)).blocked,
            None
        );
    }
    // A zone with no timed record has no `next_at`, and nothing holds it.
    let untimed = zone::Zone::read_files(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test").unwrap(),
        &zone::Files::one(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .with_record_expiry(true),
    )
    .unwrap();
    let row = row_of(&untimed, Some("v1"), Some(&ended), UnixSeconds::new(T));
    assert_eq!((row.next_at, row.blocked), (None, None));
    let running = report(None, None, "v1");
    assert_eq!(
        row_of(&past, Some("v1"), Some(&running), UnixSeconds::new(T)).blocked,
        None
    );
    assert_eq!(
        row_of(&future, Some("v1"), Some(&running), UnixSeconds::new(T)).next_at,
        Some(UnixSeconds::new(T + 60))
    );
}

/// The health report names the zone clock and the gate once, and lists the refused and failed zones
/// alone; a zone held by a state or the outage is not listed. A failed write of `aging.clock` gives
/// its step and the way out in the words of this server, with no text of the system. Nothing to say
/// gives no `expiry`.
#[test]
fn the_health_report_names_the_clock_the_gate_and_the_refused_zones() {
    assert_eq!(health_of(None, None, true), None);
    assert_eq!(
        health_of(
            Some(&report(None, None, "v1")),
            Some(&ClockSnapshot::default()),
            true
        ),
        None
    );
    let mut zones = BTreeMap::new();
    for (zone, blocked) in [
        ("a-test", ExpiryBlocked::Rule),
        ("b-test", ExpiryBlocked::CrossFile),
        ("c-test", ExpiryBlocked::Failed),
        ("d-test", ExpiryBlocked::State(ExpiryState::Received)),
        ("e-test", ExpiryBlocked::Outage),
    ] {
        zones.insert(
            zone.to_owned(),
            ZoneExpiry {
                blocked: Some(blocked),
                retry_at: Some(UnixSeconds::new(T + 60)),
                version: None,
            },
        );
    }
    let full = ExpiryReport {
        task: ExpiryTask::Running,
        checked_at: Some(UnixSeconds::new(T)),
        gate: Some(ExpiryGate::Unconfirmed),
        unsampled: false,
        zones,
    };
    let held = ClockSnapshot {
        held: Some(HoldEnd::Resume),
        failed: Some(Failed::DirectorySync),
        ..ClockSnapshot::default()
    };
    let health = health_of(Some(&full), Some(&held), true).unwrap();
    let json = serde_json::to_value(&health).unwrap();
    assert_eq!(json["gate"], "unconfirmed", "{json}");
    assert_eq!(json["checked_at"], T, "{json}");
    assert_eq!(json["clock"]["state"], "held", "{json}");
    assert_eq!(json["clock"]["ends"], "resume", "{json}");
    assert_eq!(json["clock"]["unwritten"], "directory-sync", "{json}");
    let way_out = json["clock"]["way_out"].as_str().unwrap();
    assert!(
        way_out.starts_with(Failed::DirectorySync.detail()),
        "{way_out}"
    );
    assert!(
        way_out.ends_with(
            ". Then put the state root on a file system that syncs a directory, such as ext4, XFS \
             or Btrfs on a local disk, and run `tadoru zone clock resume`"
        ),
        "{way_out}"
    );
    let listed: Vec<(&str, &str)> = json["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| {
            (
                zone["zone"].as_str().unwrap(),
                zone["blocked"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("a-test", "rule"),
            ("b-test", "cross-file"),
            ("c-test", "failed")
        ]
    );
    // The clock alone: an outage that holds a zone, and a task that ended.
    let outage = ClockSnapshot {
        outage: Some(SystemTime::UNIX_EPOCH),
        ..ClockSnapshot::default()
    };
    let waiting = report(Some(ExpiryBlocked::Outage), None, "v1");
    let health = health_of(Some(&waiting), Some(&outage), true).unwrap();
    assert_eq!(health.clock.unwrap().state, ZoneClockState::Outage);
    let mut ended = report(None, None, "v1");
    ended.task = ExpiryTask::Failed;
    let health = health_of(Some(&ended), Some(&ClockSnapshot::default()), true).unwrap();
    assert_eq!(health.clock.unwrap().state, ZoneClockState::Ended);
}

/// An outage that holds no zone says nothing: every start after a stop opens one until a quiet
/// hour. The same for a hold with no zone past its time. The control: a zone held by the outage
/// gives `outage`, and a zone held by the clock gives `held`.
#[test]
fn the_clock_shows_only_where_it_holds_a_zone() {
    let outage = ClockSnapshot {
        outage: Some(SystemTime::UNIX_EPOCH),
        ..ClockSnapshot::default()
    };
    let held = ClockSnapshot {
        held: Some(HoldEnd::Quiet),
        ..ClockSnapshot::default()
    };
    for snapshot in [outage, held] {
        assert_eq!(
            health_of(Some(&report(None, None, "v1")), Some(&snapshot), true),
            None,
            "{snapshot:?}"
        );
    }
    let clock = health_of(
        Some(&report(Some(ExpiryBlocked::Clock), None, "v1")),
        Some(&held),
        true,
    )
    .unwrap()
    .clock
    .unwrap();
    assert_eq!(
        (clock.state, clock.ends),
        (ZoneClockState::Held, Some(HoldEndWord::Quiet))
    );
    assert!(
        clock.way_out.contains("one quiet hour"),
        "{}",
        clock.way_out
    );
}

/// A terminal state comes first: a task that ended under a hold or an outage, and a broken clock,
/// say to restart, and a failed write adds its own way out beside it. An incoherent sample that
/// holds a zone, which no snapshot says, shows as `unsampled`, and a stop has a sentence of its
/// own.
#[test]
fn a_terminal_state_comes_first_and_keeps_the_write_beside_it() {
    let mut ended = report(Some(ExpiryBlocked::Clock), None, "v1");
    ended.task = ExpiryTask::Failed;
    for snapshot in [
        ClockSnapshot {
            held: Some(HoldEnd::Resume),
            ..ClockSnapshot::default()
        },
        ClockSnapshot {
            outage: Some(SystemTime::UNIX_EPOCH),
            ..ClockSnapshot::default()
        },
    ] {
        let clock = health_of(Some(&ended), Some(&snapshot), true)
            .unwrap()
            .clock
            .unwrap();
        assert_eq!(clock.state, ZoneClockState::Ended, "{snapshot:?}");
        assert!(
            clock.way_out.contains("restart the server"),
            "{}",
            clock.way_out
        );
    }
    let broken = ClockSnapshot {
        held: Some(HoldEnd::Resume),
        failed: Some(Failed::DirectorySync),
        broken: true,
        ..ClockSnapshot::default()
    };
    let clock = health_of(Some(&report(None, None, "v1")), Some(&broken), true)
        .unwrap()
        .clock
        .unwrap();
    assert_eq!(
        (clock.state, clock.unwritten),
        (ZoneClockState::Broken, Some(UnwrittenStep::DirectorySync))
    );
    assert!(
        clock.way_out.starts_with("a panic broke the zone clock"),
        "{}",
        clock.way_out
    );
    assert!(
        clock.way_out.contains("restart the server"),
        "{}",
        clock.way_out
    );
    assert!(
        clock
            .way_out
            .contains(". Also, aging.clock is written, and the directory"),
        "{}",
        clock.way_out
    );
    assert!(
        clock.way_out.contains(Failed::DirectorySync.fix()),
        "{}",
        clock.way_out
    );
    // A task that died before its first report left no zone: whether the live zones hold a timed
    // record decides, so health still says to restart.
    let empty = ExpiryReport {
        task: ExpiryTask::Failed,
        ..ExpiryReport::default()
    };
    let clock = health_of(Some(&empty), Some(&ClockSnapshot::default()), true)
        .unwrap()
        .clock
        .unwrap();
    assert_eq!(clock.state, ZoneClockState::Ended);
    assert!(
        clock.way_out.contains("restart the server"),
        "{}",
        clock.way_out
    );
    assert_eq!(
        health_of(Some(&empty), Some(&ClockSnapshot::default()), false),
        None,
        "no timed record, nothing to sweep"
    );
    assert!(timed_zones([&zone_due(PAST)]));
    let untimed = zone::Zone::read_files(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test").unwrap(),
        &zone::Files::one(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .with_record_expiry(true),
    )
    .unwrap();
    assert!(!timed_zones([&untimed]));
    let mut unsampled = report(Some(ExpiryBlocked::Clock), None, "v1");
    unsampled.unsampled = true;
    let clock = health_of(Some(&unsampled), Some(&ClockSnapshot::default()), true)
        .unwrap()
        .clock
        .unwrap();
    assert_eq!(clock.state, ZoneClockState::Unsampled);
    let stopped = ClockSnapshot {
        stopped: true,
        ..ClockSnapshot::default()
    };
    let clock = health_of(
        Some(&report(Some(ExpiryBlocked::Clock), None, "v1")),
        Some(&stopped),
        true,
    )
    .unwrap()
    .clock
    .unwrap();
    assert_eq!(clock.state, ZoneClockState::Stopped);
    assert!(!clock.way_out.is_empty());
}

/// A report entry with no version, as where the view of its snapshot was not out, gives no reason,
/// also to a route that has no version either.
#[test]
fn an_entry_with_no_version_gives_no_reason() {
    let zone = zone_due(PAST);
    let mut unversioned = report(Some(ExpiryBlocked::Rule), Some(T), "v1");
    for entry in unversioned.zones.values_mut() {
        entry.version = None;
    }
    for served in [None, Some("v1")] {
        let row = row_of(&zone, served, Some(&unversioned), UnixSeconds::new(T));
        assert_eq!((row.blocked, row.retry_at), (None, None), "{served:?}");
    }
}

/// A server with `keyed-zone`, which has `record_expiry` and a record past its time, with the
/// report of a scheduler that read the zone at the version that the routes serve and found a rule
/// that refuses its sweep, and a gate that says `wrong`.
fn reported() -> (tempfile::TempDir, crate::ApiState, String) {
    let (dir, state, manager, token) = crate::testing::served_as(tadoru_core::Role::Viewer);
    let records = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\nold IN A 192.0.2.8 ;expires=2020-01-01T00:00:00Z\n";
    let files = vec![
        config::Payload::CreateFile {
            path: std::path::PathBuf::from("zones/keyed-zone/zone.toml"),
            content: String::from(
                "name = \"keyed.test\"\nkind = \"primary\"\nrecord_expiry = true\n",
            ),
        },
        config::Payload::CreateFile {
            path: std::path::PathBuf::from("zones/keyed-zone/records.zone"),
            content: records.to_owned(),
        },
    ];
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("keyed-zone").unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let version = manager
        .zones()
        .zone_view()
        .and_then(|view| view.records_version(&zone::ZoneId::new("keyed-zone").unwrap()))
        .unwrap();
    let mut report = report(Some(ExpiryBlocked::Rule), Some(T), &version);
    report.gate = Some(ExpiryGate::Wrong);
    let entry = report.zones.remove("example-test").unwrap();
    report.zones.insert(String::from("keyed-zone"), entry);
    let state = crate::ApiState {
        expiry: Some(crate::Published::new(std::sync::Arc::new(
            arc_swap::ArcSwap::from_pointee(report),
        ))),
        ..state
    };
    (dir, state, token)
}

/// A GET of `router` at `uri`, with `headers`: the status and the body.
async fn get(
    router: &axum::Router,
    uri: &str,
    headers: &[(&str, String)],
) -> (axum::http::StatusCode, String) {
    let mut request = axum::http::Request::builder().uri(uri);
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let (status, _, body) =
        crate::zones::tests::call(router, request.body(axum::body::Body::empty()).unwrap()).await;
    (status, body)
}

/// A TCP door with no credential gives `Liveness` alone, with a report full of zones and reasons,
/// so no zone, reason or time goes to a caller that proved nobody. A credential and the socket give
/// `expiry`: the gate once, and the refused zone.
#[tokio::test]
async fn health_gives_expiry_only_to_a_caller_with_a_credential() {
    let (_dir, state, viewer) = reported();
    let tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, body) = get(&tcp, "/api/health", &[]).await;
    assert_eq!(
        (status, body.as_str()),
        (axum::http::StatusCode::OK, r#"{"live":true}"#)
    );
    let console = crate::testing::router(state.clone(), crate::Door::Console);
    let (status, body) = get(&console, "/api/health", &[]).await;
    assert_eq!(
        (status, body.as_str()),
        (axum::http::StatusCode::OK, r#"{"live":true}"#),
        "the door of the console"
    );
    let bearer = [("authorization", format!("Bearer {viewer}"))];
    let socket = crate::testing::router(state, crate::Door::Socket);
    for (router, headers) in [(&tcp, &bearer[..]), (&socket, &[][..])] {
        let (status, body) = get(router, "/api/health", headers).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["expiry"]["gate"], "wrong", "{health}");
        assert_eq!(
            health["expiry"]["zones"],
            serde_json::json!([{"zone": "keyed-zone", "blocked": "rule", "retry_at": T}]),
            "{health}"
        );
    }
}

/// The zone route gives `expiry` with the reason of a report of the version that it serves, and
/// the list leaves `expiry` out (the task line).
#[tokio::test]
async fn the_zone_route_gives_expiry_and_the_list_leaves_it_out() {
    let (_dir, state, viewer) = reported();
    let tcp = crate::testing::router(state, crate::Door::Api);
    let bearer = [("authorization", format!("Bearer {viewer}"))];
    let (status, body) = get(&tcp, "/api/zones/keyed-zone", &bearer).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let zone: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        zone["expiry"],
        serde_json::json!({"next_at": 1_577_836_800, "blocked": "rule", "retry_at": T}),
        "{zone}"
    );
    let (status, body) = get(&tcp, "/api/zones", &bearer).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert!(body.contains("keyed-zone"), "{body}");
    assert!(!body.contains("\"expiry\""), "{body}");
}
