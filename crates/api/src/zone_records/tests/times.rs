//! The time that each record of a page last changed, `modified_at` (ADR-307 Decisions 10 to 12,
//! `07-zone-types.md`, task 6 of "The time a record last changed").

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use tadoru_core::Role;

use super::{bare, call, four_zones_state, json, post, records};
use config::command::record_times::KnownTimes;

/// A change of `static-zone` through the route: an add, and a turn off of a served record.
const CHANGE: &str = r#"{"add": ["new.static.test. 300 IN A 192.0.2.50"],
    "turn_off": ["www.static.test. 300 IN A 192.0.2.8"]}"#;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The time of each record of `page` by its line, `None` where the line has no field.
fn times_of(page: &serde_json::Value) -> HashMap<String, Option<u64>> {
    page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| {
            let time = line.get("modified_at").map(|at| at.as_u64().unwrap());
            (line["record"].as_str().unwrap().to_owned(), time)
        })
        .collect()
}

/// A server of four zones with the store of the times open, as the server start opens it, and a
/// change of `static-zone` through the route, with the seconds before and after it.
async fn changed() -> (
    tempfile::TempDir,
    axum::Router,
    Arc<config::ConfigManager>,
    (u64, u64),
) {
    let (dir, state, manager) = four_zones_state(Role::Operator);
    manager.start_record_times();
    let router = bare(state);
    let before = now();
    let (status, _, body) = call(&router, post("static-zone", "times-1", CHANGE)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (dir, router, manager, (before, now()))
}

/// A record that the change added, one that it turned off, and the SOA of the serial that it moved
/// each carry the time of the change, and a record that it did not touch carries no field at all,
/// never `null` or 0. Break: give
/// every record the time of a start, or write the field as `null`.
#[tokio::test]
async fn a_change_through_the_route_gives_its_records_their_time() {
    let (_dir, router, _manager, (before, after)) = changed().await;
    let (status, _, body) = call(&router, records("static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = json(&body);
    let times = times_of(&page);
    for line in [
        "new.static.test. 300 IN A 192.0.2.50",
        "www.static.test. 300 IN A 192.0.2.8",
        "static.test. 300 IN SOA ns.static.test. admin.static.test. 8 3600 600 604800 300",
    ] {
        let at = times[line].unwrap_or_else(|| panic!("{line} has no time: {body}"));
        assert!((before..=after).contains(&at), "{line} at {at}");
    }
    let untouched = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["record"] == "ns.static.test. 300 IN A 192.0.2.1")
        .unwrap();
    assert!(
        !untouched.as_object().unwrap().contains_key("modified_at"),
        "{untouched}"
    );
    let off = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["record"] == "www.static.test. 300 IN A 192.0.2.8")
        .unwrap();
    assert_eq!(off["off"], true, "the change turned it off");
}

/// A page gives a time only where the point of the map is of the version of the zone in the view,
/// and the lifetime and the off flag of the row are those of the record. Neither the version nor
/// the entity tag follows the times. Break: give the time of a row whatever its version, its
/// lifetime or its off flag, or fold the times into the version.
#[tokio::test]
async fn a_time_shows_only_for_its_version_and_its_record() {
    let (_dir, router, manager, _) = changed().await;
    let id = zone::ZoneId::new("static-zone").unwrap();
    let view = manager.zone_view().unwrap();
    let known = view.times_of(&id).unwrap().clone();
    let (_, tag, body) = call(&router, records("static-zone")).await;
    let page = json(&body);
    let control = times_of(&page);
    let timed = control.values().filter(|at| at.is_some()).count();
    assert_eq!(timed, 3, "control: {body}");

    let mut other_version = known.point.unwrap();
    other_version.version = [0; 16];
    let drifted = |change: fn(state::record_times::Timed) -> state::record_times::Timed| {
        let rows = known
            .rows
            .iter()
            .map(|(digest, timed)| (*digest, change(*timed)))
            .collect();
        Some(KnownTimes {
            point: known.point,
            rows: Arc::new(rows),
        })
    };
    // Each case with the seconds that each time of the control moves by, or `None` where no line
    // shows a time.
    let cases = [
        ("the same map", Some(known.clone()), Some(0)),
        (
            "a point of another version",
            Some(KnownTimes {
                point: Some(other_version),
                rows: Arc::clone(&known.rows),
            }),
            None,
        ),
        (
            "another lifetime",
            drifted(|timed| {
                state::record_times::Timed::new(timed.ttl() + 1, timed.off(), timed.at()).unwrap()
            }),
            None,
        ),
        (
            "another off flag",
            drifted(|timed| {
                state::record_times::Timed::new(timed.ttl(), !timed.off(), timed.at()).unwrap()
            }),
            None,
        ),
        (
            "a later time",
            drifted(|timed| {
                state::record_times::Timed::new(timed.ttl(), timed.off(), timed.at() + 60).unwrap()
            }),
            Some(60),
        ),
        ("no map", None, None),
    ];
    for (case, times, moved) in cases {
        manager.publish_view_for_tests(view.with_times_for_tests(&id, times));
        let (status, read, body) = call(&router, records("static-zone")).await;
        assert_eq!(status, StatusCode::OK, "{case}: {body}");
        let read_page = json(&body);
        let expected: HashMap<String, Option<u64>> = control
            .iter()
            .map(|(line, at)| (line.clone(), moved.and_then(|by| at.map(|at| at + by))))
            .collect();
        assert_eq!(times_of(&read_page), expected, "{case}: {body}");
        assert_eq!(read, tag, "{case}: the entity tag moved");
        assert_eq!(read_page["version"], page["version"], "{case}");
    }
}

/// The schema gives `modified_at` as an optional number that is never null, so a client generated
/// from it reads an absent time as unknown.
#[test]
fn the_time_of_a_line_is_optional_and_never_null() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let line = &document["components"]["schemas"]["RecordLine"];
    let required = line["required"].as_array().unwrap();
    assert!(
        !required.contains(&serde_json::json!("modified_at")),
        "{line}"
    );
    let schema = &line["properties"]["modified_at"];
    assert_eq!(schema["type"], "integer", "{schema}");
    assert!(!schema.to_string().contains("null"), "{schema}");
}

/// A hand edit that adds two ANAME lines of one owner, at lifetimes 120 and 60, gives each line the
/// time of its generation at the lifetime of the set of its owner, the smallest, and the records
/// that it keeps no time. Break: judge an ANAME line by a lifetime of its own, or by its type alone.
#[tokio::test]
async fn an_aname_line_takes_the_time_of_its_generation() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    manager.start_record_times();
    let text = "$TTL 300\n@ IN SOA ns admin ( 8 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN A 192.0.2.8\n\
                lb 120 IN ANAME ns\nlb 60 IN ANAME www\n";
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("hand-edit").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/static-zone/records.zone"),
                    content: text.into(),
                },
            },
            400,
        )
        .unwrap();
    let router = bare(state);
    let (status, _, body) = call(&router, records("static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let times = times_of(&json(&body));
    for line in [
        "lb.static.test. 60 IN ANAME ns.static.test.",
        "lb.static.test. 60 IN ANAME www.static.test.",
    ] {
        assert_eq!(times.get(line), Some(&Some(400)), "{line}: {body}");
    }
    assert_eq!(times["ns.static.test. 300 IN A 192.0.2.1"], None, "{body}");
    assert_eq!(
        times.values().filter(|at| at.is_some()).count(),
        3,
        "{body}"
    );
}
