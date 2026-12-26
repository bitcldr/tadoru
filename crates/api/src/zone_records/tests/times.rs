//! The time that each record of a page last changed, `modified_at`.

use std::collections::HashMap;
use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::http::StatusCode;
use tadoru_core::Role;

use super::{bare, call, four_zones_state, json, post, records};
use config::command::record_times::KnownTimes;
use state::record_times::Timed;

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

/// The part of the times of records, opened as the server start opens it: from the open of the
/// state file.
fn opened_times(
    state_root: &std::path::Path,
) -> Result<state::record_times::TimesStart, state::StoreError> {
    state::state_file::open_at_start(state_root, &mut |_| {})
        .expect("the state file opens")
        .record_times()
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
    manager
        .zones()
        .start_record_times(opened_times(&manager.roots().state.path));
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
    let view = manager.zones().zone_view().unwrap();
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
            drifted(|timed| Timed::new(timed.ttl() + 1, timed.switch(), timed.at()).unwrap()),
            None,
        ),
        (
            "another off flag",
            drifted(|timed| {
                Timed::new(
                    timed.ttl(),
                    state::record_times::Switch::from_off(!timed.off()),
                    timed.at(),
                )
                .unwrap()
            }),
            None,
        ),
        (
            "a later time",
            drifted(|timed| {
                Timed::new(
                    timed.ttl(),
                    timed.switch(),
                    UnixSeconds::new(timed.at().value() + 60),
                )
                .unwrap()
            }),
            Some(60),
        ),
        ("no map", None, None),
    ];
    for (case, times, moved) in cases {
        config::publish_view_for_tests(&manager, view.with_times_for_tests(&id, times));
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
    manager
        .zones()
        .start_record_times(opened_times(&manager.roots().state.path));
    let text = "$TTL 300\n@ IN SOA ns admin ( 8 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN A 192.0.2.8\n\
                lb 120 IN ANAME ns\nlb 60 IN ANAME www\n";
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("hand-edit").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/static-zone/records.zone"),
                    content: text.into(),
                },
            },
            UnixSeconds::new(400),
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

/// A hand edit of `static-zone` at `at` that writes `text` as its `records.zone`.
fn hand_edit(manager: &config::ConfigManager, name: &str, text: &str, at: i64) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(name).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/static-zone/records.zone"),
                    content: text.into(),
                },
            },
            UnixSeconds::new(at),
        )
        .unwrap();
}

/// The `records.zone` of `static-zone` with the mark `mark` on `aged`, and none on `plain`.
fn marked(mark: &str) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns admin ( 8 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\nplain IN A 192.0.2.40\naged IN A 192.0.2.41 ;refreshed={mark}\n"
    )
}

/// The line of `page` that starts with `record`.
fn line_of<'p>(page: &'p serde_json::Value, record: &str) -> &'p serde_json::Value {
    page["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["record"].as_str().unwrap().starts_with(record))
        .unwrap_or_else(|| panic!("no line {record}: {page}"))
}

/// A record that ages shows the time of its `;refreshed=` mark as `refreshed_at`, and a record
/// that does not age has no such field, never `null` or 0. A new mark with the same record moves
/// `refreshed_at` and leaves `modified_at`, because a refresh is not a change of the record.
/// The mark is part of the files of the zone, so the refresh moves the version and the entity tag,
/// and one version gives one `refreshed_at`. Breaks: give every record the time of
/// the zone, write the field as `null` for none, or read `modified_at` from the mark.
#[tokio::test]
async fn a_record_that_ages_shows_the_time_of_its_mark() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    manager
        .zones()
        .start_record_times(opened_times(&manager.roots().state.path));
    hand_edit(&manager, "aged-1", &marked("2026-10-01T00:00:00Z"), 400);
    let router = bare(state);
    let (_, first_tag, body) = call(&router, records("static-zone")).await;
    let first = json(&body);
    let aged = line_of(&first, "aged.static.test.");
    assert_eq!(aged["refreshed_at"], 1_790_812_800_u64, "{body}");
    assert_eq!(aged["modified_at"], 400, "{body}");
    for plain in [
        "plain.static.test.",
        "ns.static.test.",
        "static.test. 300 IN NS",
    ] {
        let line = line_of(&first, plain).as_object().unwrap();
        assert!(!line.contains_key("refreshed_at"), "{plain}: {body}");
    }
    let version = first["version"].clone();

    // The same records with a later mark: a refresh, not a change.
    hand_edit(&manager, "aged-2", &marked("2026-10-02T00:00:00Z"), 500);
    let (_, second_tag, body) = call(&router, records("static-zone")).await;
    let second = json(&body);
    let aged = line_of(&second, "aged.static.test.");
    assert_eq!(aged["refreshed_at"], 1_790_899_200_u64, "{body}");
    assert_eq!(
        aged["modified_at"], 400,
        "a refresh leaves modified_at: {body}"
    );
    assert!(
        !line_of(&second, "plain.static.test.")
            .as_object()
            .unwrap()
            .contains_key("refreshed_at"),
        "{body}"
    );
    assert_ne!(second["version"], version, "the refresh moves the version");
    assert_ne!(second_tag, first_tag, "the refresh moves the entity tag");
    let (_, again_tag, body) = call(&router, records("static-zone")).await;
    assert_eq!(again_tag, second_tag, "one version, one tag");
    assert_eq!(
        line_of(&json(&body), "aged.static.test.")["refreshed_at"],
        1_790_899_200_u64,
        "one version gives one refreshed_at: {body}"
    );
}

/// The schema gives `refreshed_at` as an optional number that is never null.
#[test]
fn the_time_of_aging_is_optional_and_never_null() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let line = &document["components"]["schemas"]["RecordLine"];
    let required = line["required"].as_array().unwrap();
    assert!(
        !required.contains(&serde_json::json!("refreshed_at")),
        "{line}"
    );
    let schema = &line["properties"]["refreshed_at"];
    assert_eq!(schema["type"], "integer", "{schema}");
    assert!(!schema.to_string().contains("null"), "{schema}");
}

/// A record that is turned off has no `refreshed_at`, and has none after it is turned on again,
/// because a record turned off loses its mark. Break: keep the mark of a record that is off.
#[tokio::test]
async fn a_record_that_is_turned_off_has_no_refreshed_at() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    manager
        .zones()
        .start_record_times(opened_times(&manager.roots().state.path));
    hand_edit(&manager, "aged-1", &marked("2026-10-01T00:00:00Z"), 400);
    let router = bare(state);
    let line = "aged.static.test. 300 IN A 192.0.2.41";
    let (_, _, body) = call(&router, records("static-zone")).await;
    assert_eq!(
        line_of(&json(&body), line)["refreshed_at"],
        1_790_812_800_u64,
        "control: {body}"
    );
    for (key, change, off) in [
        ("off-1", format!(r#"{{"turn_off": ["{line}"]}}"#), true),
        ("on-1", format!(r#"{{"turn_on": ["{line}"]}}"#), false),
    ] {
        let (status, _, body) = call(&router, post("static-zone", key, &change)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, _, body) = call(&router, records("static-zone")).await;
        let page = json(&body);
        let aged = line_of(&page, line);
        assert_eq!(aged["off"], off, "{body}");
        assert!(
            !aged.as_object().unwrap().contains_key("refreshed_at"),
            "{key}: {body}"
        );
    }
}
