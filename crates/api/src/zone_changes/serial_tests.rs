//! The serial scheme of a new zone in `POST /api/zones`. Each test reads the files of the zone, the
//! serial that a change of its records gives, or the identity of the request as its literal text.

use axum::http::StatusCode;
use dns_proto::Serial;
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::tests::{files_of, post, send, with_defaults};
use crate::zones::tests::{call, four_zones_as};

/// The serial of the SOA in a `records.zone` that the defaults wrote.
fn first_serial(records: &str) -> u32 {
    let soa = records.lines().find(|line| line.contains(" SOA ")).unwrap();
    let open = soa.find("( ").unwrap();
    soa[open + 2..].split(' ').next().unwrap().parse().unwrap()
}

/// The seconds since 1970 now, as a serial of `unixtime` holds them in this century.
fn seconds() -> u32 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    u32::try_from(since.as_secs()).unwrap()
}

/// `YYYYMMDD00` of the day in UTC at `at`. The scheme of `zone` gives it, and
/// [`a_new_zone_takes_the_day_of_its_clock`] holds the route to literal days, midnight included.
fn today(at: std::time::SystemTime) -> u32 {
    (zone::SerialScheme::Date.next(Serial::new(0), at)).value()
}

/// Whether `serial` is the day of `before` or of `after`, the two ends of a request, so a request
/// that crosses midnight passes on the day of either end.
fn either_day(serial: u32, before: std::time::SystemTime, after: std::time::SystemTime) -> bool {
    serial == today(before) || serial == today(after)
}

/// Each scheme writes its key into `zone.toml` and gives the first serial of that scheme. The
/// table of `server.toml` names another scheme each time, so the table alone cannot give that
/// serial. The control: the same table and no `serial` writes no key, and the table decides.
#[tokio::test]
async fn each_scheme_writes_its_key_and_its_first_serial() {
    for (scheme, table) in [
        (Some("increment"), "unixtime"),
        (Some("unixtime"), "increment"),
        (Some("date"), "increment"),
        (None, "increment"),
    ] {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, table);
        let body = match scheme {
            Some(scheme) => {
                format!(r#"{{"id": "home-arpa", "name": "home.arpa", "serial": "{scheme}"}}"#)
            }
            None => String::from(r#"{"id": "home-arpa", "name": "home.arpa"}"#),
        };
        let (before, at) = (seconds(), std::time::SystemTime::now());
        let (status, _, answer) = call(&router, post(&body, &[])).await;
        let (after, until) = (seconds(), std::time::SystemTime::now());
        assert_eq!(status, StatusCode::OK, "{scheme:?}: {answer}");
        let (meta, records) = files_of(&manager, "home-arpa");
        let key = scheme.map_or(String::new(), |scheme| format!("serial = \"{scheme}\"\n"));
        assert_eq!(
            meta,
            Some(format!("name = \"home.arpa\"\nkind = \"primary\"\n{key}")),
            "{scheme:?}"
        );
        let serial = first_serial(&records.unwrap());
        match scheme {
            Some("increment") | None => assert_eq!(serial, 1, "{scheme:?}"),
            Some("unixtime") => assert!((before..=after).contains(&serial), "{serial}"),
            _ => assert!(either_day(serial, at, until), "{serial}"),
        }
    }
}

/// The key acts after the creation too, under a table of `unixtime`. A zone made with
/// `increment` moves its serial from 1 to 2, where the table would give the time. A zone made with
/// `date` starts at today's `YYYYMMDD00`, and its change gives that value + 1. The control: the
/// zone made with no `serial` starts at the time, and its change gives the time, or the old serial
/// plus 1 inside the same second.
#[tokio::test]
async fn the_next_change_moves_the_serial_by_the_scheme_of_the_zone() {
    for serial in [Some("increment"), Some("date"), None] {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "unixtime");
        let id = "made-zone";
        let body = match serial {
            Some(scheme) => {
                format!(r#"{{"id": "{id}", "name": "home.arpa", "serial": "{scheme}"}}"#)
            }
            None => format!(r#"{{"id": "{id}", "name": "home.arpa"}}"#),
        };
        let (start, at) = (seconds(), std::time::SystemTime::now());
        let (status, _, answer) = call(&router, post(&body, &[])).await;
        let until = std::time::SystemTime::now();
        assert_eq!(status, StatusCode::OK, "{answer}");
        let first = first_serial(&files_of(&manager, id).1.unwrap());
        let change = send(
            "POST",
            &format!("/api/zones/{id}/records"),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "add-www"),
            ],
            r#"{"add": ["www.home.arpa. 300 IN A 192.0.2.80"]}"#,
        );
        let (status, _, answer) = call(&router, change).await;
        let after = seconds();
        assert_eq!(status, StatusCode::OK, "{answer}");
        let changed: serde_json::Value = serde_json::from_str(&answer).unwrap();
        let moved = u32::try_from(changed["serial"].as_u64().unwrap()).unwrap();
        match serial {
            Some("increment") => assert_eq!((first, moved), (1, 2), "{answer}"),
            Some(_) => {
                assert!(either_day(first, at, until), "{first}");
                assert_eq!(moved, first + 1, "{answer}");
            }
            None => assert!((start..=after + 1).contains(&moved), "{answer}"),
        }
    }
}

/// The first serial comes from the clock of the route, so a fixed clock gives literal serials:
/// noon of 2026-10-16, its last second, and midnight after it under `date`, the time under
/// `unixtime`, and 1 under `increment`. The table names another scheme each time.
#[tokio::test]
async fn a_new_zone_takes_the_day_of_its_clock() {
    let at = |seconds: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
    for (scheme, table, now, serial) in [
        ("date", "increment", 1_792_152_000, 2_026_101_600),
        ("date", "increment", 1_792_195_199, 2_026_101_600),
        ("date", "increment", 1_792_195_200, 2_026_101_700),
        ("unixtime", "date", 1_792_152_000, 1_792_152_000),
        ("increment", "date", 1_792_152_000, 1),
    ] {
        let (_dir, _router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, table);
        let view = manager.zones().zone_view().unwrap();
        let asked: super::NewZone = serde_json::from_str(&format!(
            r#"{{"id": "home-arpa", "name": "home.arpa", "serial": "{scheme}"}}"#
        ))
        .unwrap();
        let config::Payload::Batch(files) =
            super::new_zone(&asked, &view.snapshot, (at(now), false)).unwrap()
        else {
            panic!("a primary is one batch");
        };
        let records = files
            .iter()
            .find_map(|file| match file {
                config::Payload::CreateFile { path, content } if path.ends_with("records.zone") => {
                    Some(content)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(first_serial(records), serial, "{scheme} at {now}");
    }
}

/// A word that is no scheme is a `422` of the body, before the identity: nothing is recorded
/// under the key, and no `zone.toml` is written.
#[tokio::test]
async fn a_serial_that_is_no_scheme_is_an_unreadable_body() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_defaults(&manager, "increment");
    let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
    let keyed = [("idempotency-key", "weekly")];
    let body = r#"{"id": "home-arpa", "name": "home.arpa", "serial": "weekly"}"#;
    let (status, _, answer) = call(&router, post(body, &keyed)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["type"], "/problems/unreadable-body", "{answer}");
    assert_eq!(files_of(&manager, "home-arpa"), (None, None));
    assert_eq!(
        manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
        rows
    );
}

/// A stub moves no serial, so a stub with `serial` is `invalid-zone` and writes nothing. The
/// control: the same stub with no `serial` is made.
#[tokio::test]
async fn a_stub_with_a_serial_is_an_invalid_zone() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let stub =
        r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"]"#;
    let (status, _, answer) = call(
        &router,
        post(&format!(r#"{stub}, "serial": "date"}}"#), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["type"], "/problems/invalid-zone", "{answer}");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .starts_with("it names serial, a key of a primary"),
        "{answer}"
    );
    assert_eq!(files_of(&manager, "corp"), (None, None));
    let (status, _, answer) = call(&router, post(&format!("{stub}}}"), &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(files_of(&manager, "corp").0.is_some());
}

/// One key with another `serial` is another command, so it is no repeat: the zone that the first
/// made is there, and the second is a `409`. The control: the same body under the key gets the
/// answer of its first try.
#[tokio::test]
async fn one_key_with_another_serial_is_no_repeat() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_defaults(&manager, "increment");
    let keyed = [("idempotency-key", "make-home")];
    let body = |serial: &str| format!(r#"{{"id": "home-arpa", "name": "home.arpa"{serial}}}"#);
    let (status, _, first) = call(&router, post(&body(r#", "serial": "date""#), &keyed)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    for other in [
        r#", "serial": "unixtime""#,
        r#", "serial": "increment""#,
        "",
    ] {
        let (status, _, answer) = call(&router, post(&body(other), &keyed)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{other}: {answer}");
        assert!(answer.contains("/problems/zone-exists"), "{answer}");
    }
    let (status, _, again) = call(&router, post(&body(r#", "serial": "date""#), &keyed)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again, first);
}

/// A request with no `serial` keeps the identity of the build before `serial`: its command is the
/// literal that the build before gave under the same key and caller. A request with `serial`
/// takes form 4, which names the scheme.
#[test]
fn a_request_with_no_serial_keeps_the_identity_of_today() {
    let read = |body: &str| -> super::NewZone { serde_json::from_str(body).unwrap() };
    let command = |asked: &super::NewZone| {
        config::command_id_for_key("api", "1:run-1", &super::new_zone_identity(asked)).to_string()
    };
    let bare = read(r#"{"id": "home-arpa", "name": "home.arpa"}"#);
    assert_eq!(command(&bare), "api:989b5b25ac449ea22cb02b5c");
    let dated = read(r#"{"id": "home-arpa", "name": "home.arpa", "serial": "date"}"#);
    let config::Payload::CreateFile { content, .. } = super::new_zone_identity(&dated) else {
        panic!("the identity of a new zone is one file");
    };
    assert_eq!(
        content,
        "tadoru new zone, form 4\nkind primary\nid 9 home-arpa\nname 9 home.arpa\n\
         no name_server\nno addresses\nno primaries\nno servers\nserial 4 date\n"
    );
    let unixtime = read(r#"{"id": "home-arpa", "name": "home.arpa", "serial": "unixtime"}"#);
    assert_ne!(command(&unixtime), command(&dated));
    assert_ne!(command(&dated), command(&bare));
}
