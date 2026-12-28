//! Tests of `tadoru zone` that read its items, and the journal commands of a stopped server.

use super::*;
use crate::cli::tests::{
    DANGLING, ZONE, adopted, adopted_with_zone, damaged_journal, fake_roots, fake_server,
    fake_server_of, header_of, held, http, import_zone, journaled, key_of, problem, zone_file,
};
use crate::cli::*;
use config::{Decided, Source};
use tadoru_core::{Revision, UnixSeconds};

/// `zone list` prints a line for each zone in columns: the kind, a frozen zone with the time of
/// its freeze in UTC, a zone turned off with what it answers and why, a zone stopped for its
/// journal with no count of records, records that `;off` lines turn off, and a stub zone with
/// no serial and no count. No zone is a line that says so.
#[test]
fn the_zone_list_prints_a_line_for_each_zone() {
    let rows = serde_json::json!([
        {"id": "home-arpa", "name": "home.arpa.", "kind": "primary", "enabled": true,
         "state": "dynamic", "serial": 2026101901_u32, "records": 12, "records_off": 0},
        {"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true,
         "state": "frozen", "frozen_since": 1_792_397_560_u64, "serial": 7, "records": 4,
         "records_off": 1},
        {"id": "old", "name": "old.test.", "kind": "primary", "enabled": false,
         "state": "static", "serving": "off",
         "reason": "zone.toml turns the zone off, so it answers no name and takes no update",
         "serial": 3, "records": 1, "records_off": 0},
        {"id": "broken", "name": "broken.test.", "kind": "primary", "enabled": true,
         "state": "dynamic", "serving": "stopped", "reason": "the journal is damaged",
         "serial": 5},
        {"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true,
         "state": "static"}
    ]);
    let printed = super::zone_lines(rows.as_array().unwrap());
    let expected = [
        "home-arpa  home.arpa.     primary  dynamic                               serial 2026101901  12 records",
        "lab        lab.test.      primary  frozen since 2026-10-19 08:12:40 UTC  serial 7           4 records, 1 off",
        "old        old.test.      primary  static                                serial 3           1 record          off: zone.toml turns the zone off, so it answers no name and takes no update",
        "broken     broken.test.   primary  dynamic                               serial 5                             stopped: the journal is damaged",
        "corp       corp.example.  stub     static",
    ];
    assert_eq!(printed, format!("{}\n", expected.join("\n")), "{printed}");
    assert_eq!(super::zone_lines(&[]), "no zone\n");
}

/// `zone disable` sends the entity tag that its read gave as `If-Match`, as it came, with
/// `enabled` false and no key, and where the server answers that the revision moved, it says
/// that a disable sent before can have landed.
#[test]
fn a_disable_sends_the_revision_it_read() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |method| match method {
        "GET" => http(
            "200 OK",
            "ETag: \"5.0123456789abcdef0123456789abcdef\"\r\nContent-Type: application/json\r\n",
            r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "static", "serial": 1}"#,
        ),
        _ => problem(
            "409 Conflict",
            "stale-revision",
            "this change was written against revision 5, and revision 6 is running",
        ),
    });
    let said =
        super::turn_zone(&fake_roots(dir.path()), "lab", false).expect_err("a revision that moved");
    assert!(
        said.contains("revision 6 is running") && said.contains("can have landed"),
        "{said}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[0].starts_with("GET http://localhost/api/zones/lab "),
        "{requests:?}"
    );
    let patch = requests[1].to_ascii_lowercase();
    assert!(
        patch.starts_with("patch http://localhost/api/zones/lab "),
        "{patch}"
    );
    assert!(
        patch.contains("if-match: \"5.0123456789abcdef0123456789abcdef\""),
        "{patch}"
    );
    assert!(patch.ends_with(r#"{"enabled":false}"#), "{patch}");
    assert!(!patch.contains("idempotency-key"), "{patch}");
}

/// A view that shows the zone off already, while a revision that turned it on serves, does not
/// stop the disable: it still sends the change against the revision that it read, and the
/// server refuses it as stale, rather than the command saying "off already". Review found the
/// command deciding that from the view.
#[test]
fn a_disable_of_a_zone_that_the_view_shows_off_still_asks_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |method| match method {
        "GET" => http(
            "200 OK",
            "ETag: \"5\"\r\nContent-Type: application/json\r\n",
            r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": false, "state": "static", "serial": 1}"#,
        ),
        _ => problem(
            "409 Conflict",
            "stale-revision",
            "this change was written against revision 5, and revision 6 is running",
        ),
    });
    let said =
        super::turn_zone(&fake_roots(dir.path()), "lab", false).expect_err("a view that lags");
    assert!(said.contains("can have landed"), "{said}");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "the PATCH went: {requests:?}");
    assert!(
        requests[1].to_ascii_lowercase().contains("if-match: \"5\""),
        "{requests:?}"
    );
}

/// An answer at the revision that the read gave, or an older one, is a change that changed
/// nothing: the zone was on or off already. A newer one is the change.
#[test]
fn a_turn_that_changes_nothing_says_so() {
    let id = zone::ZoneId::new("lab").unwrap();
    let answer = |revision: u64| crate::socket::Answer {
        status: 200,
        tag: None,
        retry_after: None,
        body: format!(r#"{{"revision": {revision}, "command": "api:x"}}"#),
    };
    assert_eq!(
        super::turned(&id, false, "5", &answer(5)).unwrap(),
        "zone lab is off already, and this run changed nothing"
    );
    assert_eq!(
        super::turned(&id, true, "5", &answer(6)).unwrap(),
        "turned zone lab on as revision 6. It answers its names again"
    );
    let unclear = crate::socket::Answer {
        status: 200,
        tag: None,
        retry_after: None,
        body: String::from("{}"),
    };
    let said = super::turned(&id, true, "5", &unclear).expect_err("no revision");
    assert!(said.contains("tadoru zone list"), "{said}");

    // The tag of a revision and its record reads as its revision.
    assert_eq!(
        super::turned(&id, false, "5.0123456789abcdef0123456789abcdef", &answer(5)).unwrap(),
        "zone lab is off already, and this run changed nothing"
    );
    assert_eq!(
        super::turned(&id, true, "5.0123456789abcdef0123456789abcdef", &answer(6)).unwrap(),
        "turned zone lab on as revision 6. It answers its names again"
    );
}

/// A page of records of the fake server, at `version`, with `next` where one follows.
fn records_page(version: &str, records: &[(&str, bool)], next: Option<u64>) -> String {
    let records: Vec<serde_json::Value> = records
        .iter()
        .map(|(record, off)| serde_json::json!({"record": record, "off": off}))
        .collect();
    let mut page = serde_json::json!({"zone": "lab", "version": version, "records": records});
    if let Some(next) = next {
        page["next"] = serde_json::json!(next);
    }
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &page.to_string(),
    )
}

/// `zone records` reads every page: the first with no version, each after it from `next` with
/// the version of the first. It prints one line for each record, a record turned off as its
/// `;off` line, and `--json` holds the records of every page in one list.
#[test]
fn the_records_of_a_zone_are_read_in_pages() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |request| {
        if request.contains("from=2&version=v1") {
            records_page("v1", &[("ftp.lab.test. 300 IN A 192.0.2.21", false)], None)
        } else {
            records_page(
                "v1",
                &[
                    (
                        "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300",
                        false,
                    ),
                    ("www.lab.test. 300 IN A 192.0.2.9", true),
                ],
                Some(2),
            )
        }
    });
    let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
    let id = zone::ZoneId::new("lab").unwrap();
    let read = super::read_records(&server, &id).unwrap();
    assert_eq!(
        super::record_lines(&read),
        "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300\n\
         ;off www.lab.test. 300 IN A 192.0.2.9\n\
         ftp.lab.test. 300 IN A 192.0.2.21\n"
    );
    assert_eq!(read["version"], "v1");
    assert_eq!(read["records"].as_array().unwrap().len(), 3);
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[0].starts_with("GET http://localhost/api/zones/lab/records "),
        "{requests:?}"
    );
    assert!(
        requests[1].starts_with("GET http://localhost/api/zones/lab/records?from=2&version=v1 "),
        "{requests:?}"
    );
}

/// A record with a time ends its line with `; changed <time>` in UTC, and a record with none
/// has no comment. `--json` keeps the field as the route gives it. The text reads back as a
/// master file, with the same records, a record turned off included.
#[test]
fn a_record_with_a_time_ends_its_line_with_a_comment() {
    let read = serde_json::json!({"zone": "lab", "version": "v1", "records": [
        {"record": "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300", "off": false},
        {"record": "lab.test. 300 IN NS ns.lab.test.", "off": false},
        {"record": "ns.lab.test. 300 IN A 192.0.2.53", "off": false, "modified_at": 1_793_527_200_u64},
        {"record": "www.lab.test. 300 IN A 192.0.2.9", "off": true, "modified_at": 1_793_527_261_u64},
        {"record": "txt.lab.test. 300 IN TXT \"a ; b\"", "off": false, "modified_at": 1_u64},
    ]});
    let text = super::record_lines(&read);
    assert_eq!(
        text,
        "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300\n\
         lab.test. 300 IN NS ns.lab.test.\n\
         ns.lab.test. 300 IN A 192.0.2.53 ; changed 2026-11-01T10:00:00Z\n\
         ;off www.lab.test. 300 IN A 192.0.2.9 ; changed 2026-11-01T10:01:01Z\n\
         txt.lab.test. 300 IN TXT \"a ; b\" ; changed 1970-01-01T00:00:01Z\n"
    );
    let apex = dns_proto::Name::from_text("lab.test.").unwrap();
    let zone = zone::Zone::read(zone::ZoneId::new("lab").unwrap(), apex, &text).unwrap();
    let lines = |zone: &zone::Zone| {
        let mut lines: Vec<String> = zone.holds().map(zone::Zone::master_line).collect();
        lines.extend(zone.turned_off().iter().map(zone::Zone::master_line));
        lines.sort();
        lines
    };
    assert_eq!(
        lines(&zone),
        [
            "lab.test. 300 IN NS ns.lab.test.",
            "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300",
            "ns.lab.test. 300 IN A 192.0.2.53",
            "txt.lab.test. 300 IN TXT \"a ; b\"",
            "www.lab.test. 300 IN A 192.0.2.9",
        ]
    );
    assert_eq!(zone.turned_off().len(), 1);
}

/// A time that no clock holds gives no comment, and the line still reads. Break: add the time
/// without a check, which panics.
#[test]
fn a_time_that_overflows_gives_no_comment() {
    let read = serde_json::json!({"zone": "lab", "version": "v1", "records": [
        {"record": "ns.lab.test. 300 IN A 192.0.2.53", "off": false, "modified_at": u64::MAX},
    ]});
    assert_eq!(
        super::record_lines(&read),
        "ns.lab.test. 300 IN A 192.0.2.53\n"
    );
}

/// `--json` gives the time of a record as the route does, and no field where there is none.
#[test]
fn the_json_of_records_keeps_the_time_field() {
    let dir = tempfile::tempdir().unwrap();
    fake_server_of(dir.path(), |_| {
        let page = serde_json::json!({"zone": "lab", "version": "v1", "records": [
            {"record": "a.lab.test. 300 IN A 192.0.2.1", "off": false, "modified_at": 1_793_527_200_u64},
            {"record": "b.lab.test. 300 IN A 192.0.2.2", "off": false},
        ]});
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            &page.to_string(),
        )
    });
    let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
    let id = zone::ZoneId::new("lab").unwrap();
    let read = super::read_records(&server, &id).unwrap();
    assert_eq!(read["records"][0]["modified_at"], 1_793_527_200_u64);
    assert!(read["records"][1].get("modified_at").is_none());
}

/// Where the version moves between two pages, the read starts again from the first page, and
/// gives the records of one version. Where it moves at every read, the command stops after
/// three and says so.
#[test]
fn a_read_of_records_that_moved_starts_again() {
    let dir = tempfile::tempdir().unwrap();
    let first = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&first);
    let seen = fake_server_of(dir.path(), move |request| {
        if request.contains("version=") {
            // The page after the first of the first read finds the version moved.
            if request.contains("version=v1") {
                problem("409 Conflict", "version-moved", "the records moved")
            } else {
                records_page("v2", &[("b.lab.test. 300 IN A 192.0.2.2", false)], None)
            }
        } else {
            let read = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let version = if read == 0 { "v1" } else { "v2" };
            records_page(
                version,
                &[("a.lab.test. 300 IN A 192.0.2.1", false)],
                Some(1),
            )
        }
    });
    let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
    let id = zone::ZoneId::new("lab").unwrap();
    let read = super::read_records(&server, &id).unwrap();
    assert_eq!(read["version"], "v2");
    assert_eq!(
        super::record_lines(&read),
        "a.lab.test. 300 IN A 192.0.2.1\nb.lab.test. 300 IN A 192.0.2.2\n"
    );
    assert_eq!(seen.lock().unwrap().len(), 4);

    let dir = tempfile::tempdir().unwrap();
    fake_server_of(dir.path(), |request| {
        if request.contains("version=") {
            problem("409 Conflict", "version-moved", "the records moved")
        } else {
            records_page("v1", &[("a.lab.test. 300 IN A 192.0.2.1", false)], Some(1))
        }
    });
    let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
    let said = super::read_records(&server, &id).expect_err("records that always move");
    assert!(
        said.contains("the records of zone lab moved") && said.contains("3 times"),
        "{said}"
    );
}

/// A stub zone, answered as a server that lists stubs answers it: the records are a 404 that
/// names a stub, and the read of the zone a row of the kind `stub`. The refusal says where the
/// servers of a stub are. Where the read of the zone is a 404 too, as on a server that lists no
/// stub, the refusal gives the words of the server and says that the id can name a stub. Review
/// found the stub branch fed an answer that no server gave.
#[test]
fn the_records_of_a_stub_zone_are_refused_with_where_they_are() {
    let dir = tempfile::tempdir().unwrap();
    fake_server_of(dir.path(), |request| {
        if request.contains("/records") {
            problem(
                "404 Not Found",
                "not-found",
                "corp is a stub zone, which holds no records that this route reads",
            )
        } else {
            http(
                "200 OK",
                "ETag: \"5\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static"}"#,
            )
        }
    });
    let said =
        super::zone_records(&fake_roots(dir.path()), "corp", false).expect_err("a stub zone");
    assert_eq!(
        said,
        "zone corp is a stub zone, which holds no records of its own: its servers are in the \
         files of its directory under `zones/` in the configuration root"
    );

    let dir = tempfile::tempdir().unwrap();
    fake_server_of(dir.path(), |_| {
        problem("404 Not Found", "not-found", "no zone gone")
    });
    let said =
        super::zone_records(&fake_roots(dir.path()), "gone", false).expect_err("no such zone");
    assert!(
        said.contains("404: ") && said.contains("no zone gone"),
        "{said}"
    );
    assert!(
        said.contains("Or gone names a stub zone") && said.contains("tadoru zone list"),
        "{said}"
    );
}

/// A page that does not read is refused, rather than read as part of the zone: records that are
/// no list, a record with no text, and a next page that is no number.
#[test]
fn a_page_of_records_that_does_not_read_is_refused() {
    for body in [
        r#"{"zone": "lab", "version": "v1", "records": {}}"#,
        r#"{"zone": "lab", "version": "v1", "records": [{"off": false}]}"#,
        r#"{"zone": "lab", "version": "v1", "records": [{"record": "a. 1 IN A 192.0.2.1"}]}"#,
        r#"{"zone": "lab", "version": "v1", "records": [], "next": null}"#,
        r#"{"zone": "lab", "version": "v1", "records": [], "next": "2"}"#,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let page = http("200 OK", "Content-Type: application/json\r\n", body);
        fake_server_of(dir.path(), move |_| page.clone());
        let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
        let id = zone::ZoneId::new("lab").unwrap();
        let said = super::read_records(&server, &id).expect_err(body);
        assert!(said.contains("a page of records"), "{body}: {said}");
    }
}

/// A stub zone, which the read names with the kind `stub`, takes the change as a primary does:
/// the command sends `PATCH` with `enabled`, and says the revision. Where the server refuses
/// the stub, as one that holds the journal of a primary zone, the command gives its words.
/// Break: the stub refused before anything is sent, as before.
#[test]
fn a_stub_zone_is_turned_off_and_its_refusal_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |method| match method {
        "GET" => http(
            "200 OK",
            "ETag: \"5\"\r\nContent-Type: application/json\r\n",
            r#"{"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static"}"#,
        ),
        _ => http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"revision": 6, "command": "api:1"}"#,
        ),
    });
    let said = super::turn_zone(&fake_roots(dir.path()), "corp", false);
    assert!(said.is_ok(), "{said:?}");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[1].ends_with(r#"{"enabled":false}"#),
        "{requests:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |method| match method {
        "GET" => http(
            "200 OK",
            "ETag: \"5\"\r\nContent-Type: application/json\r\n",
            r#"{"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static"}"#,
        ),
        _ => problem(
            "422 Unprocessable Entity",
            "invalid-configuration",
            "zone corp: this stub holds the journal of a primary zone; delete the stub first, \
             then make the zone again",
        ),
    });
    let said = super::turn_zone(&fake_roots(dir.path()), "corp", true).expect_err("refused");
    assert!(
        said.contains("this stub holds the journal of a primary zone"),
        "{said}"
    );
}

/// `zone import --name` beside a running server sends the text of the file as the body of
/// `PUT /api/zones/{id}/import?name=`, as text, with a key of its run and no `If-Match`. A zone
/// that exists is refused with the note that no try of this run made it, because a try after
/// one that landed gets its answer.
#[test]
fn an_import_with_a_name_sends_the_file_and_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lab.zone");
    std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n").unwrap();
    let seen = fake_server(dir.path(), |_| {
        problem("409 Conflict", "zone-exists", "zone lab exists")
    });
    let from = file.to_str().unwrap();
    let said = import_zone(&fake_roots(dir.path()), "lab", Some("lab.test"), from)
        .expect_err("a zone that exists");
    assert!(
        said.contains("No try of this run made it")
            && said.contains("tadoru zone records lab")
            && said.contains("--replace"),
        "{said}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let put = requests[0].to_ascii_lowercase();
    assert!(
        put.starts_with("put http://localhost/api/zones/lab/import?name=lab.test "),
        "{put}"
    );
    assert!(put.contains("content-type: text/plain"), "{put}");
    assert!(!put.contains("if-match"), "{put}");
    let key = key_of(&put).expect("a key");
    assert!(key.starts_with("zone-import-") && key.len() == 44, "{key}");
    assert!(
        put.ends_with("@ in soa ns admin 1 3600 600 604800 300\n"),
        "{put}"
    );
}

/// `zone import --replace` beside a running server reads the zone, and sends the entity tag of
/// that read as `If-Match`, as it came. A text that is no zone is the refusal of the server,
/// after the name of the file.
#[test]
fn an_import_that_replaces_sends_the_tag_it_read() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lab.zone");
    std::fs::write(&file, "printer IN A 300.1.1.1\n").unwrap();
    let seen = fake_server(dir.path(), |method| match method {
        "GET" => http(
            "200 OK",
            "ETag: \"5.00112233445566778899aabbccddeeff\"\r\nContent-Type: application/json\r\n",
            r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "static", "serial": 1}"#,
        ),
        _ => problem(
            "422 Unprocessable Entity",
            "invalid-import",
            "line 1: the address 300.1.1.1 does not read",
        ),
    });
    let from = file.to_str().unwrap();
    let said = import_zone(&fake_roots(dir.path()), "lab", None, from)
        .expect_err("a text that is no zone");
    assert!(said.starts_with(&format!("{from}, line 1:")), "{said}");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[0].starts_with("GET http://localhost/api/zones/lab "),
        "{requests:?}"
    );
    let put = requests[1].to_ascii_lowercase();
    assert!(
        put.starts_with("put http://localhost/api/zones/lab/import "),
        "{put}"
    );
    assert!(
        put.contains("if-match: \"5.00112233445566778899aabbccddeeff\""),
        "{put}"
    );
}

/// An import whose answer is lost, and whose next answer says that it has not settled, is sent
/// again, with the same key, the same `If-Match` and the same body each time, and the zone is
/// not read again. So a try after one that landed gets the answer of that one, and no try
/// writes over a change that landed after it. Review found a retry that read the zone again
/// and sent the old import against the tag of a newer change.
#[test]
fn an_import_whose_answer_is_lost_is_sent_again_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lab.zone");
    std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n").unwrap();
    let puts = std::sync::atomic::AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |request| {
        if request.starts_with("GET") {
            return http(
                "200 OK",
                "ETag: \"5.00112233445566778899aabbccddeeff\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "static", "serial": 1}"#,
            );
        }
        match puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            // The answer is lost: the connection closes with nothing sent.
            0 => String::new(),
            1 => problem(
                "503 Service Unavailable",
                "still-writing",
                "the write path has held this for 20 seconds",
            ),
            _ => http(
                "200 OK",
                "Content-Type: application/json\r\n",
                r#"{"revision": 9, "command": "api:first"}"#,
            ),
        }
    });
    let from = file.to_str().unwrap();
    import_zone(&fake_roots(dir.path()), "lab", None, from).expect("the third try");
    let requests = seen.lock().unwrap().clone();
    let gets = requests.iter().filter(|r| r.starts_with("GET")).count();
    assert_eq!(gets, 1, "the zone is read once: {requests:?}");
    let puts: Vec<&String> = requests.iter().filter(|r| r.starts_with("PUT")).collect();
    assert_eq!(puts.len(), 3, "{requests:?}");
    let key = key_of(puts[0]).expect("a key");
    for put in &puts {
        assert_eq!(key_of(put).as_deref(), Some(key.as_str()), "{put}");
        assert!(
            put.to_ascii_lowercase()
                .contains("if-match: \"5.00112233445566778899aabbccddeeff\""),
            "{put}"
        );
        assert!(put.ends_with("2 3600 600 604800 300\n"), "{put}");
    }
}

/// Each run makes a key of its own, at random.
#[test]
fn each_import_makes_a_key_of_its_own() {
    let first = super::import_key().unwrap();
    let second = super::import_key().unwrap();
    assert_ne!(first, second);
    assert!(
        first.starts_with("zone-import-") && first.len() == 44,
        "{first}"
    );
}

/// A frozen zone, and a zone that takes updates, are refused with the way to put the file in
/// place: the freeze, a copy of the file into the configuration root, and the thaw.
#[test]
fn an_import_refused_for_a_zone_with_updates_names_the_way() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lab.zone");
    std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n").unwrap();
    let from = file.to_str().unwrap();
    let frozen = crate::socket::Answer {
        status: 409,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": "/problems/zone-frozen", "title": "t", "detail": "zone lab is frozen"}).to_string(),
    };
    let id = zone::ZoneId::new("lab").unwrap();
    let said = super::import_refused(&frozen, &id, from);
    assert!(
        said.contains(&format!("copy {from} to zones/lab/records.zone"))
            && said.contains("tadoru zone thaw lab"),
        "{said}"
    );
    let updates = crate::socket::Answer {
        status: 422,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": "/problems/invalid-configuration", "title": "t", "detail": "zone lab takes updates: freeze the zone first"}).to_string(),
    };
    let said = super::import_refused(&updates, &id, from);
    assert!(
        said.contains("tadoru zone freeze lab")
            && said.contains(&format!("copy {from} to zones/lab/records.zone"))
            && said.contains("tadoru zone thaw lab"),
        "{said}"
    );
    // Standard input is read and gone, so the way names its text, not `-`.
    for answer in [&frozen, &updates] {
        let said = super::import_refused(answer, &id, "-");
        assert!(
            said.contains(
                "write the text that you sent on standard input to zones/lab/records.zone"
            ) && !said.contains("copy -"),
            "{said}"
        );
    }
}

/// A name of a query keeps letters, digits, `.`, `-` and `_`, and writes every other octet as
/// `%` and two hex digits.
#[test]
fn a_name_is_written_as_a_value_of_a_query() {
    assert_eq!(super::query_text("lab.example-1_x"), "lab.example-1_x");
    assert_eq!(super::query_text("a b&c=d"), "a%20b%26c%3Dd");
}

/// `zone create` sends the zone as the body of `POST /api/zones`, with no `If-Match` and no
/// key, and a zone that exists is refused with the note that a create sent before can have
/// landed, or that the id names a stub zone. Review found no test of the headers.
#[test]
fn a_create_sends_the_zone_and_no_condition() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| {
        problem("409 Conflict", "zone-exists", "zone lab exists")
    });
    let addresses = ["192.0.2.53".parse().unwrap()];
    let said = super::create_zone(
        &fake_roots(dir.path()),
        "lab",
        "lab.test",
        Some("ns.lab.test"),
        &addresses,
    )
    .expect_err("a zone that exists");
    assert!(
        said.contains("can have landed") && said.contains("stub zone"),
        "{said}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones "),
        "{post}"
    );
    assert!(!post.contains("if-match"), "{post}");
    assert!(!post.contains("idempotency-key"), "{post}");
    let body: serde_json::Value =
        serde_json::from_str(&requests[0][requests[0].find("\r\n\r\n").unwrap() + 4..]).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"id": "lab", "name": "lab.test", "name_server": "ns.lab.test",
                           "addresses": ["192.0.2.53"]})
    );
}

/// `zone delete` names the freeze that went with a stopped zone, and says nothing of one otherwise.
#[test]
fn a_delete_says_what_went_with_a_stopped_frozen_zone() {
    let id = zone::ZoneId::new("lab").unwrap();
    let said = super::deleted(&id, 7, r#"{"revision": 7, "dropped_freeze": 12}"#);
    assert!(
        said.starts_with("deleted zone lab as revision 7. "),
        "{said}"
    );
    assert!(said.contains("frozen at serial 12"), "{said}");
    for body in [r#"{"revision": 7}"#, "no json"] {
        assert_eq!(
            super::deleted(&id, 7, body),
            "deleted zone lab as revision 7"
        );
    }
}

/// `zone delete` sends `DELETE` with no `If-Match` and no key, and a zone that is not there is
/// refused with the note that a delete sent before can have landed. It names no stub zone,
/// because the server deletes a stub as it deletes a zone. An older server that answers a stub
/// with a 404 that names it keeps the note of a stub.
#[test]
fn a_delete_sends_no_condition() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| {
        problem("404 Not Found", "not-found", "no zone lab")
    });
    let said = super::delete_zone(&fake_roots(dir.path()), "lab").expect_err("a zone gone");
    assert!(
        said.contains("can have landed") && !said.contains("stub zone"),
        "{said}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let delete = requests[0].to_ascii_lowercase();
    assert!(
        delete.starts_with("delete http://localhost/api/zones/lab "),
        "{delete}"
    );
    assert!(!delete.contains("if-match"), "{delete}");
    assert!(!delete.contains("idempotency-key"), "{delete}");
    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |_| {
        problem(
            "404 Not Found",
            "not-found",
            "corp is a stub zone, which holds no records, and this route serves zones with \
             records alone",
        )
    });
    let said = super::delete_zone(&fake_roots(dir.path()), "corp").expect_err("an older server");
    assert!(
        said.contains("can have landed") && said.contains("Or corp names a stub zone"),
        "{said}"
    );
}

/// The JSON body of a request that the fake server kept.
fn json_of(request: &str) -> serde_json::Value {
    serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap()
}

/// A 200 answer of the fake server with this JSON body.
fn json_ok(body: serde_json::Value) -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &body.to_string(),
    )
}

/// The `If-Match` of a request the fake server kept, lowercased.
fn if_match_of(request: &str) -> Option<String> {
    request
        .to_ascii_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("if-match: ").map(str::to_owned))
}

use super::zone_convert as zc;

fn convert_to(kind: zc::ConvertKind) -> zc::Convert {
    zc::Convert {
        kind,
        name_server: None,
        addresses: Vec::new(),
        serial: None,
        primaries: Vec::new(),
        servers: Vec::new(),
        id: None,
    }
}

/// A fake server that answers the read of the zone with an entity tag, and every other request
/// with `answer`.
fn zone_server_of(
    dir: &Path,
    answer: impl Fn(&str) -> String + Send + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    fake_server_of(dir, move |request| {
        if request.starts_with("GET ") {
            http(
                "200 OK",
                "Content-Type: application/json\r\nETag: \"7-abc\"\r\n",
                "{}",
            )
        } else {
            answer(request)
        }
    })
}

fn converted_json() -> serde_json::Value {
    serde_json::json!({"revision": 12, "command": "convert-zone-lab", "zone": "lab",
                       "carried": ["enabled"], "dropped": ["transfer"]})
}

/// One run of a convert with no wait between tries, on the fake server of `dir`.
fn run_convert(dir: &Path, convert: &zc::Convert, check: bool) -> Result<String, String> {
    let server = super::answering(&fake_roots(dir)).unwrap().unwrap();
    let id = zone::ZoneId::new("lab").unwrap();
    let body = zc::convert_body(convert)?;
    let waits = crate::cli::zone_change::Waits {
        floor: std::time::Duration::ZERO,
        cap: std::time::Duration::from_secs(1),
    };
    zc::run(&server, &id, convert, &body, check, waits, &mut |_| {})
}

fn refused(status: u16, kind: &str, detail: &str) -> crate::socket::Answer {
    crate::socket::Answer {
        status,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": format!("/problems/{kind}"), "title": "t",
                                 "detail": detail})
        .to_string(),
    }
}

/// `zone convert` reads the zone, then sends `POST /api/zones/{id}/convert` against the tag of
/// that read, under a key of its run, and prints the revision, the command and the lists.
#[test]
fn a_convert_reads_the_zone_and_sends_the_convert_against_its_tag() {
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| json_ok(converted_json()));
    let mut convert = convert_to(zc::ConvertKind::Stub);
    convert.primaries = vec![String::from("192.0.2.1"), String::from("192.0.2.2:5353")];
    zc::convert_zone(&fake_roots(dir.path()), "lab", &convert, false)
        .expect("a convert that lands");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .starts_with("get http://localhost/api/zones/lab "),
        "{}",
        requests[0]
    );
    let post = requests[1].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones/lab/convert "),
        "{post}"
    );
    assert_eq!(if_match_of(&requests[1]).as_deref(), Some("\"7-abc\""));
    let key = key_of(&requests[1]).expect("a key");
    assert!(key.starts_with("zone-convert-") && key.len() == 45, "{key}");
    assert_eq!(
        json_of(&requests[1]),
        serde_json::json!({"kind": "stub", "primaries": ["192.0.2.1", "192.0.2.2:5353"]})
    );
    let id = zone::ZoneId::new("lab").unwrap();
    let said =
        zc::converted_said(&id, zc::ConvertKind::Stub, &converted_json().to_string()).unwrap();
    assert_eq!(
        said,
        "converted zone lab to a stub as revision 12\ncommand: convert-zone-lab\n\
         carried: enabled\ndropped: transfer"
    );
    let moved = serde_json::json!({"revision": 3, "command": "c", "zone": "lab2",
                                   "carried": [], "dropped": []});
    let said = zc::converted_said(&id, zc::ConvertKind::Primary, &moved.to_string()).unwrap();
    assert!(
        said.starts_with("converted zone lab as lab2 to a primary as revision 3")
            && said.ends_with("carried: none\ndropped: none"),
        "{said}"
    );
    let said = zc::converted_said(&id, zc::ConvertKind::Primary, "{}").expect_err("no revision");
    assert!(
        said.contains("cannot read") && said.contains("{}"),
        "{said}"
    );
}

/// A 503 `still-writing` goes again with the same key and the same tag, and the second try's
/// answer is the answer of the run. A try that never settles stops after the tries, and says
/// that the convert can have landed.
#[test]
fn a_convert_goes_again_with_the_same_key_after_a_503() {
    let dir = tempfile::tempdir().unwrap();
    let posts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&posts);
    let seen = zone_server_of(dir.path(), move |_| {
        match counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => problem("503 Service Unavailable", "still-writing", "still writing"),
            _ => json_ok(converted_json()),
        }
    });
    let said = run_convert(dir.path(), &convert_to(zc::ConvertKind::Stub), false)
        .expect("the second try lands");
    assert!(said.starts_with("converted zone lab"), "{said}");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 3, "{requests:?}");
    let (first, second) = (&requests[1], &requests[2]);
    assert!(key_of(first).is_some());
    assert_eq!(key_of(first), key_of(second));
    assert_eq!(if_match_of(first), if_match_of(second));
    assert_eq!(
        first[first.find("\r\n\r\n").unwrap()..],
        second[second.find("\r\n\r\n").unwrap()..]
    );

    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| {
        problem("503 Service Unavailable", "still-writing", "still writing")
    });
    let said = run_convert(dir.path(), &convert_to(zc::ConvertKind::Stub), false)
        .expect_err("a server that never settles");
    assert!(
        said.contains("can have landed")
            && said.contains("4 tries")
            && said.contains("`GET /api/zones/lab` shows its stub source"),
        "{said}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(
        requests.len(),
        1 + crate::cli::zone_change::CHANGE_TRIES,
        "{requests:?}"
    );
    let keys: std::collections::BTreeSet<_> = requests[1..].iter().map(|r| key_of(r)).collect();
    assert_eq!(keys.len(), 1, "one key for every try");
}

/// A 503 with no type, and one of a read of the ledger that did not end, do not say that nothing landed. A
/// full server does.
/// Break: only `still-writing` and `recovery-owed` count as open.
#[test]
fn a_convert_after_a_503_that_says_nothing_can_have_landed() {
    const BUSY: &str = "503 Service Unavailable";
    let end_of = |answer: String| {
        let dir = tempfile::tempdir().unwrap();
        let _seen = zone_server_of(dir.path(), move |_| answer.clone());
        run_convert(dir.path(), &convert_to(zc::ConvertKind::Stub), false).unwrap_err()
    };
    for answer in [
        http(BUSY, "", ""),
        problem(BUSY, "ledger-unread", "no answer yet"),
    ] {
        let said = end_of(answer);
        assert!(said.contains("The convert can have landed"), "{said}");
        assert!(!said.contains("kept nothing"), "{said}");
    }
    let said = end_of(problem(BUSY, "too-many-changes", "it is full"));
    assert!(
        said.contains("The server kept nothing of this run"),
        "{said}"
    );
}

/// A refusal of a convert after a try that lost its answer says that the convert can have
/// landed, and a refusal of the read is the words of the server alone.
#[test]
fn a_refusal_after_a_lost_answer_says_that_the_convert_can_have_landed() {
    let id = zone::ZoneId::new("lab").unwrap();
    let frozen = refused(409, "zone-frozen", "zone lab is frozen");
    let said = zc::convert_refused(&frozen, &id, false, zc::Sent::Convert);
    assert_eq!(said, "zone lab is frozen");
    let said = zc::convert_refused(&frozen, &id, false, zc::Sent::Lost);
    assert!(
        said.starts_with("zone lab is frozen. An earlier try of this run got no settled answer")
            && said.contains("can have landed"),
        "{said}"
    );
    let broken = refused(500, "storage", "the write failed");
    let said = zc::convert_refused(&broken, &id, false, zc::Sent::Lost);
    assert!(
        said.starts_with("the write failed. The server answered 500, so the convert can")
            && !said.contains("lost"),
        "{said}"
    );
    let dir = tempfile::tempdir().unwrap();
    fake_server_of(dir.path(), |_| {
        problem("404 Not Found", "not-found", "no zone lab")
    });
    let said = run_convert(dir.path(), &convert_to(zc::ConvertKind::Stub), false)
        .expect_err("a read that is refused");
    assert_eq!(said, "no zone lab");
    // With a new id, the 404 of the read carries the note of a convert that can have landed.
    let mut moved = convert_to(zc::ConvertKind::Stub);
    moved.id = Some(String::from("lab2"));
    let said = run_convert(dir.path(), &moved, false).expect_err("a read that is refused");
    assert!(
        said.starts_with(
            "no zone lab. A convert of zone lab to the new id sent before can have landed"
        ),
        "{said}"
    );
}

/// The options of a convert make the keys of a primary and the objects of a static stub, and
/// a server written wrong is refused before a request goes.
#[test]
fn a_convert_body_holds_the_keys_that_the_options_gave() {
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| json_ok(converted_json()));
    let mut convert = convert_to(zc::ConvertKind::Primary);
    convert.name_server = Some(String::from("ns.lab.test"));
    convert.addresses = vec!["192.0.2.53".parse().unwrap()];
    convert.serial = Some(String::from("date"));
    zc::convert_zone(&fake_roots(dir.path()), "lab", &convert, false).unwrap();
    let mut stub = convert_to(zc::ConvertKind::Stub);
    stub.servers = vec![
        String::from("ns1.far.test."),
        String::from("ns.lab.test.=192.0.2.1,2001:db8::1"),
    ];
    zc::convert_zone(&fake_roots(dir.path()), "lab", &stub, false).unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert_eq!(
        json_of(&requests[1]),
        serde_json::json!({"kind": "primary", "name_server": "ns.lab.test",
                           "addresses": ["192.0.2.53"], "serial": "date"})
    );
    assert_eq!(
        json_of(&requests[3]),
        serde_json::json!({"kind": "stub", "servers": [
            {"name": "ns1.far.test."},
            {"name": "ns.lab.test.", "addresses": ["192.0.2.1", "2001:db8::1"]}]})
    );
    for bad in ["=192.0.2.1", "ns.=nowhere"] {
        let mut wrong = convert_to(zc::ConvertKind::Stub);
        wrong.servers = vec![bad.to_owned()];
        let said = zc::convert_zone(&fake_roots(dir.path()), "lab", &wrong, false)
            .expect_err("a server written wrong");
        assert!(said.contains("--server"), "{said}");
    }
    assert_eq!(
        seen.lock().unwrap().len(),
        4,
        "no request for a wrong server"
    );
}

/// `zone convert --check` sends `POST /api/zones/{id}/convert/check` with no read, no key and
/// no `If-Match`, and says that nothing changed, with the lists of the answer.
#[test]
fn a_convert_check_goes_to_the_check_route_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| {
        json_ok(serde_json::json!({
            "zone": "lab", "unchanged": false, "results_owed": false,
            "carried": ["enabled"], "dropped": ["serial"],
        }))
    });
    let convert = convert_to(zc::ConvertKind::Stub);
    zc::convert_zone(&fake_roots(dir.path()), "lab", &convert, true).expect("a check that passes");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones/lab/convert/check "),
        "{post}"
    );
    assert!(
        !post.contains("if-match") && !post.contains("idempotency-key"),
        "{post}"
    );
    assert_eq!(json_of(&requests[0]), serde_json::json!({"kind": "stub"}));
    let id = zone::ZoneId::new("lab").unwrap();
    let kind = zc::ConvertKind::Stub;
    let said = zc::checked_said(
        &id,
        kind,
        &serde_json::json!({"zone": "lab", "unchanged": false, "results_owed": true,
                            "carried": ["enabled"], "dropped": []})
        .to_string(),
    )
    .unwrap();
    assert!(
        said.starts_with("zone lab can be converted to a stub. Nothing was changed\n")
            && said.contains("carried: enabled\ndropped: none")
            && said.contains("provisional"),
        "{said}"
    );
    let said = zc::checked_said(
        &id,
        kind,
        &serde_json::json!({"zone": "lab", "unchanged": true, "results_owed": false,
                            "command": "convert-x", "revision": 9,
                            "carried": [], "dropped": []})
        .to_string(),
    )
    .unwrap();
    assert!(
        said.contains("would change nothing")
            && said.contains("as command convert-x at revision 9"),
        "{said}"
    );
}

/// The words of a refusal of a convert, and the notes: the kind of a stub, the 404 and the
/// `zone-exists` of a new id only where `--id` names one, `still-writing`, the check that runs
/// again, and a result that a check owes.
#[test]
fn a_convert_refused_prints_the_words_and_the_notes() {
    use zc::Sent::{Check, Convert};
    let id = zone::ZoneId::new("lab").unwrap();
    let note =
        |answer: &crate::socket::Answer, moved, sent| zc::convert_refused(answer, &id, moved, sent);
    let same = refused(422, "same-kind", "zone lab is a stub already");
    let said = note(&same, false, Convert);
    assert!(
        said.starts_with("zone lab is a stub already.")
            && said.contains("`tadoru zone list` shows a primary, a stub or a secondary")
            && said.contains("`GET /api/zones/lab`")
            && said.contains("stub.source"),
        "{said}"
    );
    let missing = refused(404, "not-found", "no zone lab");
    assert_eq!(note(&missing, false, Convert), "no zone lab");
    let said = note(&missing, true, Convert);
    assert!(
        said.contains("to the new id sent before can have landed"),
        "{said}"
    );
    let exists = refused(409, "zone-exists", "zone lab2 exists");
    assert_eq!(note(&exists, false, Convert), "zone lab2 exists");
    let said = note(&exists, true, Convert);
    assert!(
        said.contains("to the new id sent before can have landed"),
        "{said}"
    );
    // A 503 of a convert goes again, so only a check reaches the note of a moving
    // configuration.
    let moving = refused(503, "configuration-moving", "the configuration is moving");
    assert_eq!(note(&moving, false, Convert), "the configuration is moving");
    let said = note(&moving, false, Check);
    assert!(
        said.contains("Nothing was checked")
            && said.contains("checks again")
            && !said.contains("sends the convert"),
        "{said}"
    );
    let stale = refused(409, "stale-revision", "the revision moved");
    let said = note(&stale, false, Convert);
    assert!(said.contains("reads the zone again"), "{said}");
    let owed = crate::socket::Answer {
        status: 422,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": "/problems/invalid-zone", "title": "t",
                                 "detail": "no name server", "results_owed": true})
        .to_string(),
    };
    let said = note(&owed, false, Check);
    assert!(
        said.starts_with("no name server. ") && said.contains("provisional"),
        "{said}"
    );
    assert_eq!(note(&owed, false, Convert), "no name server");
}

/// A refusal that the server gives through the socket reaches the caller, for a convert and
/// for a check.
#[test]
fn a_convert_refused_by_the_server_prints_its_words() {
    let dir = tempfile::tempdir().unwrap();
    zone_server_of(dir.path(), |_| {
        problem(
            "422 Unprocessable Entity",
            "same-kind",
            "zone lab is a stub already",
        )
    });
    let convert = convert_to(zc::ConvertKind::Stub);
    for check in [false, true] {
        let said = zc::convert_zone(&fake_roots(dir.path()), "lab", &convert, check)
            .expect_err("the same kind");
        assert!(said.starts_with("zone lab is a stub already."), "{said}");
    }
}

/// With no server a convert and a refresh say so, and an id that is not a zone id, in the path
/// or in `--id`, is refused before a request goes.
#[test]
fn convert_and_refresh_need_a_server_and_an_id() {
    let dir = tempfile::tempdir().unwrap();
    let convert = convert_to(zc::ConvertKind::Stub);
    let said =
        zc::convert_zone(&fake_roots(dir.path()), "lab", &convert, false).expect_err("no server");
    assert!(
        said.contains("no server is answering") && said.contains("`tadoru zone convert` works"),
        "{said}"
    );
    let said = zc::refresh_zone(&fake_roots(dir.path()), "lab").expect_err("no server");
    assert!(
        said.contains("no server is answering") && said.contains("`tadoru zone refresh` works"),
        "{said}"
    );
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| json_ok(converted_json()));
    let said =
        zc::convert_zone(&fake_roots(dir.path()), "../x", &convert, false).expect_err("a bad id");
    assert!(said.contains("../x is not a zone id"), "{said}");
    let mut bad_new = convert_to(zc::ConvertKind::Stub);
    bad_new.id = Some(String::from("A/b"));
    let said = zc::convert_zone(&fake_roots(dir.path()), "lab", &bad_new, false)
        .expect_err("a bad new id");
    assert!(said.contains("A/b is not a zone id"), "{said}");
    let said = zc::refresh_zone(&fake_roots(dir.path()), "../x").expect_err("a bad id");
    assert!(said.contains("../x is not a zone id"), "{said}");
    assert!(seen.lock().unwrap().is_empty(), "no request for a bad id");
}

/// `zone refresh` sends `POST /api/zones/{id}/refresh` with `{}`, no key and no `If-Match`, and
/// prints what the ask did, with the time of the next one.
#[test]
fn a_refresh_sends_an_empty_object_and_prints_what_the_ask_did() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| {
        http(
            "202 Accepted",
            "Content-Type: application/json\r\n",
            &serde_json::json!({"zone": "corp", "started": true, "running": true,
                                "queued": false, "next_refresh_at": 1_795_680_060})
            .to_string(),
        )
    });
    zc::refresh_zone(&fake_roots(dir.path()), "corp").expect("an ask that the task took");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones/corp/refresh "),
        "{post}"
    );
    assert!(
        !post.contains("if-match") && !post.contains("idempotency-key"),
        "{post}"
    );
    assert_eq!(json_of(&requests[0]), serde_json::json!({}));
    let id = zone::ZoneId::new("corp").unwrap();
    let said = zc::refreshed_said(
        &id,
        r#"{"zone":"corp","started":true,"running":true,"queued":false,"next_refresh_at":1795680060}"#,
    )
    .unwrap();
    assert!(
        said.starts_with("asked zone corp to refresh: a refresh started\n")
            && said.contains("started: true\nrunning: true\nqueued: false\n")
            && said.contains(&format!(
                "next refresh at: {}",
                crate::cli::blocklist_status::when(1_795_680_060)
            )),
        "{said}"
    );
    let said = zc::refreshed_said(
        &id,
        r#"{"zone":"corp","started":false,"running":false,"queued":true}"#,
    )
    .unwrap();
    assert!(
        said.contains("waits for a free one")
            && said.contains("queued: true")
            && !said.contains("next refresh at"),
        "{said}"
    );
    let said = zc::refreshed_said(
        &id,
        r#"{"zone":"corp","started":false,"running":false,"queued":false,"next_refresh_at":5}"#,
    )
    .unwrap();
    assert!(said.contains("under a minute old"), "{said}");
    assert!(zc::refreshed_said(&id, "[]").is_err());
}

/// A refresh that the server refuses prints its words. A static stub gets the way to a stub
/// that learns its servers, a primary is told that it needs no refresh, and a task that is busy
/// or a zone that is not followed yet says to ask again.
#[test]
fn a_refresh_refused_prints_the_words_of_the_server() {
    let id = zone::ZoneId::new("lab").unwrap();
    let said = zc::refresh_refused(
        &refused(
            409,
            "zone-kind",
            "lab is a static stub, whose servers are in its records.zone",
        ),
        &id,
    );
    assert!(
        said.starts_with("lab is a static stub")
            && said.contains("tadoru zone convert lab --kind stub --primary ADDRESS"),
        "{said}"
    );
    let said = zc::refresh_refused(
        &refused(
            409,
            "zone-kind",
            "lab is a primary zone, which holds its own records",
        ),
        &id,
    );
    assert!(
        said.contains("needs no refresh") && !said.contains("zone convert"),
        "{said}"
    );
    for kind in ["zone-pending", "refresh-busy"] {
        let said = zc::refresh_refused(&refused(409, kind, "not followed yet"), &id);
        assert_eq!(
            said,
            "not followed yet. Nothing started: run this again in a moment"
        );
    }
    assert_eq!(
        zc::refresh_refused(&refused(404, "not-found", "no zone lab"), &id),
        "no zone lab"
    );
    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |_| {
        problem(
            "503 Service Unavailable",
            "refresh-busy",
            "the refresh task did not answer",
        )
    });
    let said = zc::refresh_zone(&fake_roots(dir.path()), "lab").expect_err("a busy task");
    assert!(
        said.starts_with("the refresh task did not answer.") && said.contains("run this again"),
        "{said}"
    );
}

/// The two commands parse their words, and refuse a kind that is not one, a serial scheme that
/// is not one, and a convert with no kind.
#[test]
fn the_convert_and_refresh_commands_parse() {
    #[derive(clap::Parser)]
    struct Probe {
        #[command(subcommand)]
        command: super::ZoneCommand,
    }
    use clap::Parser as _;
    let parses = |words: &[&str]| {
        Probe::try_parse_from(std::iter::once("probe").chain(words.iter().copied()))
    };
    assert!(parses(&["refresh", "corp"]).is_ok());
    assert!(parses(&["refresh"]).is_err());
    assert!(
        parses(&[
            "convert",
            "lab",
            "--kind",
            "stub",
            "--primary",
            "192.0.2.1",
            "--check"
        ])
        .is_ok()
    );
    assert!(
        parses(&[
            "convert",
            "lab",
            "--kind",
            "primary",
            "--name-server",
            "ns.lab.test",
            "--address",
            "192.0.2.53",
            "--serial",
            "date",
            "--id",
            "lab2"
        ])
        .is_ok()
    );
    assert!(
        parses(&[
            "convert",
            "lab",
            "--kind",
            "stub",
            "--server",
            "ns.far.test."
        ])
        .is_ok()
    );
    assert!(parses(&["convert", "lab"]).is_err());
    assert!(parses(&["convert", "lab", "--kind", "cache"]).is_err());
    assert!(parses(&["convert", "lab", "--kind", "primary", "--serial", "nope"]).is_err());
}

/// A change that the server has not settled says that it can have landed and that
/// `tadoru zone list` shows whether it did, rather than leaving the advice of a key that this
/// command does not send. A change refused because the configuration kept moving says that
/// nothing was applied.
#[test]
fn a_change_that_has_not_settled_says_how_to_tell() {
    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |_| {
        problem(
            "503 Service Unavailable",
            "still-writing",
            "the write path has held this for 10 seconds. Send it again with the same \
             Idempotency-Key to get its outcome",
        )
    });
    let said = super::delete_zone(&fake_roots(dir.path()), "lab").expect_err("not settled");
    assert!(
        said.contains("can have landed")
            && said.contains("`tadoru zone list` shows whether it did")
            && said.contains("sends no Idempotency-Key"),
        "{said}"
    );
    let moving = crate::socket::Answer {
        status: 503,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": "/problems/configuration-moving", "detail": "d"})
            .to_string(),
    };
    let said = super::zone_refused(&moving, "create", &zone::ZoneId::new("lab").unwrap());
    assert!(said.contains("Nothing was applied"), "{said}");
}

/// `zone import --replace` with the server stopped checks the text before its answer of no
/// change, so the text that runs, which ends in such a backslash, is refused.
#[test]
fn an_offline_import_of_the_running_text_that_ends_so_is_refused() {
    let ended = format!("{ZONE}note IN TXT a\\");
    let (dir, roots) = adopted_with_zone(&ended);
    // The state file that a start makes, which the command needs.
    state::testing::state_file(&roots.state.path).unwrap();
    let file = zone_file(&dir, "home.zone", &ended);
    let refused =
        import_zone(&roots, "home-arpa", None, &file).expect_err("the text that runs ends so");
    assert_eq!(refused, format!("{file}, line 7: {DANGLING}"));
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// `zone journal remake` makes the journal of a zone with no anchor again, with one audit row,
/// and a second run is refused, because the zone then has an anchor that the start does not
/// stop. It refuses a zone that the configuration does not hold, and a root that another
/// process holds.
#[test]
fn a_journal_remake_makes_the_journal_once_with_the_server_stopped() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();

    let held = claim(&roots, "x").unwrap();
    let error = remake_journal(&roots, "home-arpa").expect_err("the root is held");
    assert!(error.contains(ZONE_JOURNAL_WAY_OUT), "{error}");
    drop(held);

    remake_journal(&roots, "home-arpa").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(&journal).unwrap();
    let (header, _) = zone::journal::Header::read(&bytes).unwrap();
    assert_eq!(
        header.replacement,
        Some(zone::journal::Replacement::Remake { from: None })
    );
    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let row = control.journal(header.id.octets()).unwrap().unwrap();
    assert!(row.remake && row.in_place);
    let audit = control.audit(UnixSeconds::new(0), 10).unwrap();
    let rows: Vec<_> = audit
        .iter()
        .filter(|row| row.summary == "zone journal remake home-arpa")
        .collect();
    assert_eq!(rows.len(), 1, "{audit:?}");
    assert_eq!(rows[0].state, tadoru_core::CommandState::Activated);
    drop(control);

    let again = remake_journal(&roots, "home-arpa").expect_err("the zone has an anchor");
    assert!(again.contains("does not stop it"), "{again}");
    let missing = remake_journal(&roots, "lab").expect_err("no such zone");
    assert!(missing.contains("holds no zone"), "{missing}");
}

/// `zone freeze` freezes a zone with the server stopped: the journal of the zone ends in a
/// freeze at the serial of its file, with one audit row. A second run writes nothing. It
/// refuses a zone that the configuration does not hold, and a root that another process holds,
/// with the way out and the route that comes later.
#[test]
fn a_zone_freeze_freezes_the_zone_with_the_server_stopped() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();

    let held = claim(&roots, "x").unwrap();
    let error = freeze_zone(&roots, "home-arpa").expect_err("the root is held");
    assert!(error.contains(ZONE_FREEZE_WAY_OUT), "{error}");
    drop(held);

    freeze_zone(&roots, "home-arpa").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(&journal).unwrap();
    let reading = zone::journal::outline(&bytes).unwrap();
    let freezing = reading.state().unwrap();
    assert_eq!(
        freezing.frozen().map(|frozen| frozen.serial),
        Some(Serial::new(1))
    );
    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let audit = control.audit(UnixSeconds::new(0), 10).unwrap();
    let rows: Vec<_> = audit
        .iter()
        .filter(|row| row.summary == "zone freeze home-arpa at serial 1")
        .collect();
    assert_eq!(rows.len(), 1, "{audit:?}");
    assert_eq!(rows[0].state, tadoru_core::CommandState::Activated);
    drop(control);

    freeze_zone(&roots, "home-arpa").unwrap();
    assert_eq!(
        std::fs::read(&journal).unwrap(),
        bytes,
        "a second run writes nothing"
    );
    let missing = freeze_zone(&roots, "lab").expect_err("no such zone");
    assert!(missing.contains("holds no such zone"), "{missing}");
}

/// `zone thaw` thaws a frozen zone with the server stopped: its edited file serves in a new
/// revision and its journal ends in the thaw. It refuses a root that another process holds,
/// with the way out, an edit whose records changed at the serial of the freeze, and a zone that
/// is not frozen.
#[test]
fn a_zone_thaw_thaws_the_zone_with_the_server_stopped() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    let records = roots.config.path.join("zones/home-arpa/records.zone");
    let text = std::fs::read_to_string(&records).unwrap();
    std::fs::write(&records, format!("{text}added IN A 192.0.2.7\n")).unwrap();
    let unchanged = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
        .expect_err("the serial did not move");
    assert!(unchanged.contains("the freeze at serial 1"), "{unchanged}");

    let raised = std::fs::read_to_string(&records)
        .unwrap()
        .replacen(" 1 ", " 2 ", 1);
    std::fs::write(&records, raised).unwrap();
    let held = claim(&roots, "x").unwrap();
    let error = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
        .expect_err("the root is held");
    assert!(error.contains(ZONE_THAW_WAY_OUT), "{error}");
    drop(held);
    thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let reading = zone::journal::outline(&std::fs::read(&journal).unwrap()).unwrap();
    assert_eq!(
        reading.frames.last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
    assert!(reading.state().unwrap().frozen().is_none());
    let again =
        thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).expect_err("not frozen");
    assert!(again.contains("is not frozen"), "{again}");
}

/// `zone thaw --serial-bump` thaws the edit whose serial did not move: the SOA line takes the
/// next serial, and the comments of the file stay.
#[test]
fn a_zone_thaw_with_serial_bump_moves_the_serial_and_keeps_the_file() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    let records = roots.config.path.join("zones/home-arpa/records.zone");
    let text = std::fs::read_to_string(&records).unwrap();
    std::fs::write(
        &records,
        format!("{text}; added by hand\nadded IN A 192.0.2.7\n"),
    )
    .unwrap();
    thaw_zone(&roots, "home-arpa", config::ThawSerial::Bump).unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let reading = zone::journal::read(&std::fs::read(&journal).unwrap()).unwrap();
    let thaw = &reading.transactions.last().unwrap().0;
    assert_eq!(thaw.kind, zone::journal::Kind::Thaw);
    assert_eq!(
        (thaw.serial_before, thaw.serial_after),
        (Serial::new(1), Serial::new(2))
    );
    let generation = config::Generations::new(&roots.state.path);
    let current = generation.current().unwrap().unwrap();
    let written = std::fs::read_to_string(
        generation
            .directory(current)
            .join("zones/home-arpa/records.zone"),
    )
    .unwrap();
    assert!(written.contains("; the house"), "{written}");
    assert!(written.contains("; added by hand"), "{written}");
    assert!(written.contains("( 2 3600"), "{written}");
}

/// The thaw of a running server says that it is done and gives its revision. It promises no answers
/// and no updates, because the thaw of a held zone leaves the zone stopped.
/// Break: the words of a thaw with the server stopped.
#[test]
fn a_zone_thaw_of_the_server_promises_no_answers() {
    let id = zone::ZoneId::new("home-arpa").unwrap();
    assert_eq!(
        thawed_online(&id, 12),
        "thawed zone home-arpa as revision 12"
    );
}

/// A thaw whose revision is made and whose journal took no thaw fails the command, and says
/// that the start finishes it. A thaw that the journal holds succeeds.
#[test]
fn a_zone_thaw_that_the_journal_did_not_take_fails_and_says_so() {
    let id = zone::ZoneId::new("home-arpa").unwrap();
    let applied = config::Applied {
        id: config::CommandId::new("zone-thaw:home-arpa:1").unwrap(),
        revision: Revision::new(7),
        moved_serials: Vec::new(),
    };
    let error = thaw_said(
        &id,
        config::Thaw::Unfinished {
            applied: applied.clone(),
            why: "a disk that is full".into(),
        },
    )
    .expect_err("the start finishes it");
    assert!(error.contains("revision 7 thaws zone home-arpa"), "{error}");
    assert!(error.contains("a disk that is full"), "{error}");
    assert!(error.contains("Start the server"), "{error}");
    thaw_said(&id, config::Thaw::Made(applied)).unwrap();
}

/// A thaw whose journal takes no write fails through the manager to the command, and says
/// why the write failed and that the start finishes the thaw.
#[cfg(debug_assertions)]
#[test]
fn a_zone_thaw_says_why_the_journal_took_no_thaw() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    let records = roots.config.path.join("zones/home-arpa/records.zone");
    let raised = std::fs::read_to_string(&records)
        .unwrap()
        .replacen(" 1 ", " 2 ", 1);
    std::fs::write(&records, format!("{raised}added IN A 192.0.2.7\n")).unwrap();
    config::fail_next_thaw_append_for_tests();
    let error = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
        .expect_err("the journal took no thaw");
    assert!(error.contains("a write that fails, for a test"), "{error}");
    assert!(error.contains("Start the server"), "{error}");
}

/// A freeze of a zone whose files hold every update makes no revision.
#[test]
fn a_zone_freeze_of_a_zone_at_its_files_makes_no_revision() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let current = || {
        config::Generations::new(&roots.state.path)
            .current()
            .unwrap()
    };
    let before = current();
    freeze_zone(&roots, "home-arpa").unwrap();
    assert_eq!(current(), before);
}

/// `zone checkpoint` writes the updates of a zone into its files with the server stopped: a
/// new revision whose `records.zone` holds them, the comment of the file kept, because the
/// command serves the running revision first and so knows the room that the other zones leave.
/// A second run writes nothing. It refuses a root that another process holds, with
/// the way out, a zone that the configuration does not hold, a zone with no journal, a frozen
/// zone, and a zone whose damaged journal stops it.
#[test]
fn a_zone_checkpoint_writes_the_updates_into_the_files_with_the_server_stopped() {
    let (dir, roots) = adopted();
    journaled(&roots, "home-arpa", "home.arpa");
    let current = || {
        open(&roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap()
    };

    let held = claim(&roots, "x").unwrap();
    let error = checkpoint_zone(&roots, "home-arpa").expect_err("the root is held");
    assert!(error.contains(ZONE_CHECKPOINT_WAY_OUT), "{error}");
    drop(held);
    // A restore that did not finish leaves a mix of two installations, which the start
    // refuses too.
    let mark = state::backup::unfinished_path(&roots.state.path);
    std::fs::write(&mark, b"").unwrap();
    let before = current();
    let error = checkpoint_zone(&roots, "home-arpa").expect_err("a restore did not finish");
    assert!(error.contains("did not finish"), "{error}");
    assert_eq!(current(), before, "nothing written");
    std::fs::remove_file(&mark).unwrap();

    checkpoint_zone(&roots, "home-arpa").unwrap();
    assert_eq!(current(), before.value() + 1, "a revision");
    // The audit names the person who ran it.
    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let rows = control.audit(UnixSeconds::new(0), 50).unwrap();
    let row = rows
        .iter()
        .find(|row| row.revision == Some(Revision::new(before.value() + 1)))
        .expect("the row of the checkpoint");
    assert_eq!(
        row.origin,
        tadoru_core::ChangeOrigin::Api { user: whoami() },
        "{row:?}"
    );
    // The identifier is the user of the kernel, which the environment of the shell cannot change.
    let given = control.given(&row.id).unwrap().unwrap();
    let uid = format!("uid:{}", rustix::process::getuid().as_raw());
    assert_eq!(given.id, Some(uid), "{row:?}");
    assert_eq!(given.how, Some(tadoru_core::WayIn::Cli), "{row:?}");
    drop(control);
    let records = held_text(&roots, "zones/home-arpa/records.zone");
    assert!(records.contains("192.0.2.3"), "the updates: {records}");
    assert!(
        records.contains("; the house"),
        "the layout kept: {records}"
    );
    let root_text =
        std::fs::read_to_string(roots.config.path.join("zones/home-arpa/records.zone")).unwrap();
    assert_eq!(root_text, records, "the configuration root holds it");

    checkpoint_zone(&roots, "home-arpa").unwrap();
    assert_eq!(current(), before.value() + 1, "a second run writes nothing");

    let missing = checkpoint_zone(&roots, "lab").expect_err("no such zone");
    assert!(missing.contains("holds no such zone"), "{missing}");
    let file = zone_file(&dir, "static.zone", ZONE);
    import_zone(&roots, "static-arpa", Some("static.arpa"), &file).unwrap();
    let none = checkpoint_zone(&roots, "static-arpa").expect_err("no journal");
    assert!(none.contains("it has no journal"), "{none}");
    journaled(&roots, "other-arpa", "other.arpa");
    freeze_zone(&roots, "other-arpa").unwrap();
    let frozen = checkpoint_zone(&roots, "other-arpa").expect_err("frozen");
    assert!(frozen.contains("is frozen since the freeze"), "{frozen}");
    damaged_journal(&roots, "lab-arpa", "lab.arpa");
    let damaged = checkpoint_zone(&roots, "lab-arpa").expect_err("damaged");
    assert!(damaged.contains("the zone is stopped"), "{damaged}");
}

/// `zone checkpoint` says that the new file is the export where the layout was lost, and why
/// where the running revision did not serve. It promises nothing where it wrote nothing.
#[test]
fn a_zone_checkpoint_says_when_the_layout_of_the_file_was_lost() {
    let id = zone::ZoneId::new("home-arpa").unwrap();
    let made = |layout_kept: bool, unserved: Option<&str>| config::StoppedCheckpoint {
        checkpointed: config::Checkpointed::Made(config::Applied {
            id: config::CommandId::new("checkpoint:home-arpa".to_string()).unwrap(),
            revision: Revision::new(9),
            moved_serials: Vec::new(),
        }),
        layout_kept,
        unserved: unserved.map(str::to_string),
    };
    let kept = checkpoint_said(&id, &made(true, None));
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].starts_with("checkpointed zone home-arpa as revision 9"));
    let lost = checkpoint_said(&id, &made(false, Some("no revision serves")));
    assert_eq!(lost.len(), 3, "{lost:?}");
    assert!(lost[1].contains("no revision serves"), "{lost:?}");
    assert!(lost[2].contains("is the export of the zone"), "{lost:?}");
    let already = config::StoppedCheckpoint {
        checkpointed: config::Checkpointed::Already {
            revision: Revision::new(9),
        },
        layout_kept: true,
        unserved: Some("no revision serves".to_string()),
    };
    let said = checkpoint_said(&id, &already);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("this run wrote nothing"), "{said:?}");
}

/// `zone checkpoint` against a server that answers on the socket asks the server, with a key
/// of its run and no `If-Match`, and says what it did. A refusal of the server is the refusal
/// of the command, and an answer with no revision is no success.
#[test]
fn a_zone_checkpoint_goes_to_the_server_while_it_runs() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| {
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"zone": "home-arpa", "result": "made", "revision": 14, "command": "c", "text": "export"}"#,
        )
    });
    checkpoint_command(&fake_roots(dir.path()), "home-arpa").unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        requests[0].starts_with("POST http://localhost/api/zones/home-arpa/checkpoint "),
        "{requests:?}"
    );
    assert!(
        header_of(&requests[0], "idempotency-key").is_some(),
        "{requests:?}"
    );
    assert!(
        header_of(&requests[0], "if-match").is_none(),
        "{requests:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |_| {
        problem(
            "422 Unprocessable Entity",
            "invalid-configuration",
            "zone home-arpa takes no checkpoint: it has no journal",
        )
    });
    let error =
        checkpoint_command(&fake_roots(dir.path()), "home-arpa").expect_err("the server refuses");
    assert!(error.contains("it has no journal"), "{error}");

    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |_| http("200 OK", "", "{}"));
    let error = checkpoint_command(&fake_roots(dir.path()), "home-arpa").expect_err("no revision");
    assert!(error.contains("said nothing about a revision"), "{error}");
}

/// Where the server answers that its changes are full, or that the checkpoint has not
/// settled, `zone checkpoint` asks again with the same key, and takes the answer of the first
/// try. Review found a retry that made a second checkpoint, and one that gave the key up.
#[test]
fn a_zone_checkpoint_asks_again_with_the_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&tries);
    let seen = fake_server_of(dir.path(), move |_| {
        match counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => problem(
                "503 Service Unavailable",
                "too-many-changes",
                "8 changes are already waiting for the write path. Try again in a moment",
            ),
            1 => problem(
                "503 Service Unavailable",
                "still-writing",
                "It runs as command api:1. Send the request again with the same \
                 Idempotency-Key, which answers what that command did",
            ),
            _ => http(
                "200 OK",
                "Content-Type: application/json\r\n",
                r#"{"zone": "home-arpa", "result": "made", "revision": 14, "command": "api:1"}"#,
            ),
        }
    });
    checkpoint_command(&fake_roots(dir.path()), "home-arpa").unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 3, "{requests:?}");
    let keys: Vec<_> = requests
        .iter()
        .map(|request| header_of(request, "idempotency-key"))
        .collect();
    assert!(keys[0].is_some(), "{requests:?}");
    assert!(
        keys.iter().all(|key| *key == keys[0]),
        "one key for every try"
    );
}

/// The text of `path` in the running revision.
fn held_text(roots: &Roots, path: &str) -> String {
    held(roots, path).unwrap_or_else(|| panic!("no {path} in the running revision"))
}

/// The frames that the journal of a zone holds, as the last sequence in its file.
fn last_kept(roots: &Roots, id: &str) -> u64 {
    let path = roots.state.path.join(format!("zones/{id}/updates.jnl"));
    let bytes = std::fs::read(path).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    reading.header.base + u64::try_from(reading.transactions.len()).unwrap()
}

/// `zone journal cut` keeps the whole frames of a damaged journal with one audit row, and a
/// second run is refused, because the cut journal replays. It refuses a zone that the
/// configuration does not hold, a root that another process holds, and a point past the good
/// frames. `--at` picks an earlier point.
#[test]
fn a_journal_cut_keeps_the_good_frames_once_with_the_server_stopped() {
    let (_dir, roots) = adopted();
    damaged_journal(&roots, "home-arpa", "home.arpa");

    let held = claim(&roots, "x").unwrap();
    let error = cut_journal(&roots, "home-arpa", None).expect_err("the root is held");
    assert!(error.contains(ZONE_JOURNAL_WAY_OUT), "{error}");
    drop(held);
    let past = cut_journal(&roots, "home-arpa", Some(3)).expect_err("past the good frames");
    assert!(past.contains("whole frames up to transaction 2"), "{past}");

    cut_journal(&roots, "home-arpa", Some(1)).unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(&journal).unwrap();
    let (header, _) = zone::journal::Header::read(&bytes).unwrap();
    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let row = control.journal(header.id.octets()).unwrap().unwrap();
    assert!(row.in_place && !row.remake);
    assert!(matches!(
        control.replacement(header.id.octets()).unwrap(),
        Some(state::Replacement::Cut { at: 1, .. })
    ));
    let audit = control.audit(UnixSeconds::new(0), 10).unwrap();
    let rows: Vec<_> = audit
        .iter()
        .filter(|row| row.summary == "zone journal cut home-arpa at 1")
        .collect();
    assert_eq!(rows.len(), 1, "{audit:?}");
    assert_eq!(rows[0].state, tadoru_core::CommandState::Activated);
    drop(control);

    let again = cut_journal(&roots, "home-arpa", None).expect_err("the journal replays");
    assert!(again.contains("does not stop it"), "{again}");
    let missing = cut_journal(&roots, "lab", None).expect_err("no such zone");
    assert!(missing.contains("holds no zone"), "{missing}");
}

/// A cut with no `--at` keeps the last good frame. Each run records an audit row with the
/// origin `Api` and the name of the user, and two runs record two ids.
#[test]
fn a_journal_cut_at_the_default_point_records_its_origin_and_its_own_id() {
    let (_dir, roots) = adopted();
    damaged_journal(&roots, "home-arpa", "home.arpa");
    damaged_journal(&roots, "lab", "lab.example");
    assert_eq!(last_kept(&roots, "home-arpa"), 2);

    cut_journal(&roots, "home-arpa", None).unwrap();
    cut_journal(&roots, "lab", None).unwrap();
    assert_eq!(last_kept(&roots, "home-arpa"), 2);
    assert_eq!(last_kept(&roots, "lab"), 2);

    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let audit = control.audit(UnixSeconds::new(0), 20).unwrap();
    let rows: Vec<_> = audit
        .iter()
        .filter(|row| row.summary.starts_with("zone journal cut "))
        .collect();
    assert_eq!(rows.len(), 2, "{audit:?}");
    let mut summaries: Vec<_> = rows.iter().map(|row| row.summary.as_str()).collect();
    summaries.sort_unstable();
    assert_eq!(
        summaries,
        [
            "zone journal cut home-arpa at 2",
            "zone journal cut lab at 2"
        ]
    );
    assert_ne!(rows[0].id, rows[1].id);
    for row in rows {
        assert_eq!(row.origin, config::ChangeOrigin::Api { user: whoami() });
    }
}

/// A root whose zone `home-arpa` takes the journal command `case`: a cut of a damaged
/// journal, or a remake of a zone with no journal.
#[cfg(debug_assertions)]
fn journal_command_root(case: &str) -> (tempfile::TempDir, Roots) {
    let (dir, roots) = adopted();
    match case {
        "cut" => damaged_journal(&roots, "home-arpa", "home.arpa"),
        _ => {
            let file = zone_file(&dir, "home.zone", ZONE);
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        }
    }
    (dir, roots)
}

/// The journal command `case` on zone `home-arpa`, as the command line runs it.
#[cfg(debug_assertions)]
fn run_journal_command(roots: &Roots, case: &str) -> Result<String, String> {
    match case {
        "cut" => cut_journal(roots, "home-arpa", None),
        _ => remake_journal(roots, "home-arpa"),
    }
}

/// The audit rows of the journal command `case`.
#[cfg(debug_assertions)]
fn journal_command_rows(roots: &Roots, case: &str) -> usize {
    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let audit = control.audit(UnixSeconds::new(0), 10).unwrap();
    audit
        .iter()
        .filter(|row| row.summary.starts_with(&format!("zone journal {case}")))
        .count()
}

/// The first line that the journal command `case` of [`journal_command_root`] says once it is
/// made, what it drops, and the start of its last line.
#[cfg(debug_assertions)]
fn journal_command_lines(case: &str) -> (&'static str, &'static str) {
    match case {
        "cut" => (
            "1 updates of zone home-arpa past update 2 are gone",
            "cut the journal of zone home-arpa at update 2 as journal ",
        ),
        _ => (
            "zone home-arpa had no journal, so none is replaced",
            "made the journal of zone home-arpa again as journal ",
        ),
    }
}

/// The id of the journal that the file `name` of zone `home-arpa` holds, in hexadecimal.
#[cfg(debug_assertions)]
fn journal_id_of(roots: &Roots, name: &str) -> String {
    let bytes = std::fs::read(roots.state.path.join("zones/home-arpa").join(name)).unwrap();
    let (header, _) = zone::journal::Header::read(&bytes).unwrap();
    header
        .id
        .octets()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect()
}

/// Whether the line of the journal that a cut or a remake made, which starts with `made`, is the
/// last of `lines`, or comes right before the line that the freeze state of the zone is not
/// certain, which a cut or a remake of a damaged journal prints last.
#[cfg(debug_assertions)]
fn made_last(lines: &[&str], made: &str, case: &str) -> bool {
    let freeze = format!(
        "the freeze state of zone home-arpa is not certain after this {case}, so the next \
         start stops the zone with freeze-uncertain"
    );
    match lines {
        [.., line] if line.starts_with(made) => true,
        [.., line, last] => line.starts_with(made) && last.starts_with(&freeze),
        _ => false,
    }
}

/// A cut or a remake whose new journal fails at its write records nothing, and says that a run
/// again decides afresh. It says nothing of what is gone, because nothing is. The run again
/// works, and says what it dropped before its last line.
#[cfg(debug_assertions)]
#[test]
fn a_journal_command_whose_new_journal_fails_records_nothing() {
    for case in ["cut", "remake"] {
        let (_dir, roots) = journal_command_root(case);
        zone_store::journal::fail_next_new_journal_for_tests();
        let error = run_journal_command(&roots, case).expect_err("the new journal fails");
        let words = format!("the {case} of zone home-arpa could not write its new journal: ");
        assert!(error.starts_with(&words), "{case}: {error}");
        assert!(
            error.ends_with("Nothing was recorded, so a run again decides it afresh"),
            "{case}: {error}"
        );
        let new = roots.state.path.join("zones/home-arpa/updates.jnl.new");
        assert!(!new.exists(), "{case}");
        assert_eq!(journal_command_rows(&roots, case), 0, "{case}");
        let said = run_journal_command(&roots, case).unwrap();
        let lines: Vec<&str> = said.lines().collect();
        let (first, last) = journal_command_lines(case);
        assert_eq!(lines.first(), Some(&first), "{case}: {said}");
        assert!(made_last(&lines, last, case), "{case}: {said}");
        assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
    }
}

/// A cut or a remake whose record in the ledger fails, inside its transaction and before its
/// commit, says that the ledger may not hold it, so a run again finishes it or decides afresh,
/// and what it drops where a run again finishes it. No row holds it, and the new journal stays
/// in `updates.jnl.new`. The run again moves that file to `updates.jnl.replaced`, decides
/// afresh, says what it drops, and records one row.
#[cfg(debug_assertions)]
#[test]
fn a_journal_command_whose_record_fails_is_decided_afresh() {
    for case in ["cut", "remake"] {
        let (_dir, roots) = journal_command_root(case);
        config::fail_journal_step_for_tests(2);
        let error = run_journal_command(&roots, case).expect_err("the record fails");
        let words = format!(
            "the {case} of zone home-arpa could not record its new journal in the ledger: "
        );
        assert!(error.starts_with(&words), "{case}: {error}");
        let (first, last) = journal_command_lines(case);
        let then = format!(
            "The ledger may not have recorded it, so a run again finishes it or decides it \
             afresh. Where a run again finishes it:\n{first}"
        );
        assert!(error.ends_with(&then), "{case}: {error}");
        assert_eq!(journal_command_rows(&roots, case), 0, "{case}");
        let left = journal_id_of(&roots, "updates.jnl.new");
        let said = run_journal_command(&roots, case).unwrap();
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.first(), Some(&first), "{case}: {said}");
        assert!(made_last(&lines, last, case), "{case}: {said}");
        assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
        assert_eq!(
            journal_id_of(&roots, "updates.jnl.replaced"),
            left,
            "{case}"
        );
        assert_ne!(journal_id_of(&roots, "updates.jnl"), left, "{case}");
    }
}

/// A cut or a remake that fails after its record, at the move of the old journal aside, says
/// that the next run finishes it, and what it drops then, with each command that waits: the cut
/// has one. The run again finishes it and names the new journal and the point alone, with the
/// one row of the first run.
#[cfg(debug_assertions)]
#[test]
fn a_journal_command_that_fails_after_its_record_says_what_it_drops() {
    for case in ["cut", "remake"] {
        let (_dir, roots) = journal_command_root(case);
        let (first, _) = journal_command_lines(case);
        let mut lines = vec![first.to_string()];
        if case == "cut" {
            let control = state::state_file::testing::control(&roots.state.path).unwrap();
            let origin = config::ChangeOrigin::DynamicUpdate {
                zone: "home-arpa".into(),
            };
            let waiting = config::CommandId::new("u0").unwrap();
            control
                .record_without_revision(
                    &waiting,
                    &origin,
                    &tadoru_core::Acting::server(),
                    "update",
                    &["home-arpa"],
                    UnixSeconds::new(260),
                )
                .unwrap();
            lines.push(
                "command u0 waits for zone home-arpa. The cut leaves it to the next start, \
                 which reads it against the new journal"
                    .to_string(),
            );
        }
        config::fail_journal_step_for_tests(3);
        let error = run_journal_command(&roots, case).expect_err("a step fails");
        let start = format!("the {case} of zone home-arpa could not move its old journal aside: ");
        assert!(error.starts_with(&start), "{case}: {error}");
        let then = format!(
            "Run this again, which finishes what this run made, and then:\n{}",
            lines.join("\n")
        );
        assert!(error.ends_with(&then), "{case}: {error}");
        assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
        let said = run_journal_command(&roots, case).unwrap();
        let journal = journal_id_of(&roots, "updates.jnl");
        let finished = match case {
            "cut" => format!(
                "an earlier writer cut the journal of zone home-arpa, and this run finished \
                 it. Journal {journal} is in place, cut at update 2. Start the server\n"
            ),
            _ => format!(
                "an earlier writer made the journal of zone home-arpa again as journal \
                 {journal}, and this run finished it. Start the server\n"
            ),
        };
        assert_eq!(said, finished, "{case}");
        assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
    }
}

/// A cut or a remake whose record in place fails after the update of the ledger landed says
/// that its new journal is in place, that a run again or a start records it where the ledger
/// did not, and what it drops. The ledger holds it in place, so the run again finds a zone that
/// replays, is refused, and changes no file and no row.
#[cfg(debug_assertions)]
#[test]
fn a_journal_command_whose_record_in_place_fails_says_its_journal_is_in_place() {
    for case in ["cut", "remake"] {
        let (_dir, roots) = journal_command_root(case);
        config::fail_journal_step_for_tests(5);
        let error = run_journal_command(&roots, case).expect_err("the record in place fails");
        let start = format!(
            "the {case} of zone home-arpa could not record its new journal in place: a \
             failure after the record, for a test. "
        );
        assert!(error.starts_with(&start), "{case}: {error}");
        let (first, _) = journal_command_lines(case);
        let then = format!(
            "The new journal is in place. Run this again or start the server, which records \
             it in place where the ledger did not. Now that it is in place:\n{first}"
        );
        assert!(error.ends_with(&then), "{case}: {error}");
        let directory = roots.state.path.join("zones/home-arpa");
        let files = || {
            let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&directory)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    (name, std::fs::read(entry.path()).unwrap_or_default())
                })
                .collect();
            files.sort();
            files
        };
        let before = files();
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        let bytes = std::fs::read(directory.join("updates.jnl")).unwrap();
        let (header, _) = zone::journal::Header::read(&bytes).unwrap();
        let row = control.journal(header.id.octets()).unwrap().unwrap();
        assert!(row.in_place, "{case}");
        drop(control);
        let again = run_journal_command(&roots, case).expect_err("the zone replays");
        assert!(again.contains("does not stop it"), "{case}: {again}");
        assert_eq!(files(), before, "{case}");
        assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
    }
}

/// A new zone goes in as one revision, `zone.toml` and `records.zone` together, and the
/// records keep the text as it was written. Its export reads back as the same zone.
#[test]
fn an_import_makes_a_zone_in_one_revision() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();

    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2)),
        "one revision"
    );
    assert_eq!(
        held(&roots, "zones/home-arpa/records.zone").as_deref(),
        Some(ZONE),
        "the text as written, its comment included"
    );
    let meta = held(&roots, "zones/home-arpa/zone.toml").expect("zone.toml");
    assert_eq!(meta, "name = \"home.arpa\"\nkind = \"primary\"\n");
    // The manager writes the record of the revisions, so the export waits for it to close,
    // as an export waits for any writer that holds no lock.
    drop(manager);

    let Exported { text, anames, .. } = zone_text(&roots, "home-arpa").unwrap();
    assert!(anames.is_empty());
    assert!(text.starts_with("$ORIGIN home.arpa.\n"), "{text}");
    let again = zone::Zone::read(
        zone::ZoneId::new("home-arpa").unwrap(),
        dns_proto::Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .expect("the export reads back");
    assert_eq!(again.records(), 4);
}

/// `--name` makes a zone and `--replace` replaces one, and each refuses the other's case.
#[test]
fn an_import_names_the_zone_it_needs() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    let missing = import_zone(&roots, "home-arpa", None, &file).expect_err("no zone yet");
    assert!(missing.contains("there is no zone home-arpa"), "{missing}");

    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let exists =
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("a second one");
    assert!(exists.contains("--replace"), "{exists}");

    let bad = import_zone(&roots, "Home_Arpa", Some("home.arpa"), &file).expect_err("an id");
    assert!(bad.contains("is not a zone id"), "{bad}");
}

/// `--replace` puts in the new records and takes out every other master file of the zone,
/// because the imported file holds all the records. The same text again changes nothing.
#[test]
fn a_replace_takes_the_included_files_out() {
    let (dir, roots) = adopted();
    let manager = open(&roots).unwrap();
    let directory = PathBuf::from("zones/home-arpa");
    submit_payload(
        &manager,
        Payload::Batch(vec![
            Payload::CreateFile {
                path: directory.join("zone.toml"),
                content: "name = \"home.arpa\"\nkind = \"primary\"\n".to_string(),
            },
            Payload::CreateFile {
                path: directory.join("records.zone"),
                content: format!("{ZONE}$INCLUDE iot.zone iot\n"),
            },
            Payload::CreateFile {
                path: directory.join("iot.zone"),
                content: "plug IN A 192.168.2.1\n".to_string(),
            },
        ]),
        None,
    )
    .unwrap();
    drop(manager);

    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", None, &file).unwrap();
    assert_eq!(
        held(&roots, "zones/home-arpa/records.zone").as_deref(),
        Some(ZONE)
    );
    assert_eq!(
        held(&roots, "zones/home-arpa/iot.zone"),
        None,
        "the included file went"
    );

    let manager = open(&roots).unwrap();
    let before = manager.generations().current().unwrap();
    drop(manager);
    import_zone(&roots, "home-arpa", None, &file).unwrap();
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        before,
        "no new revision"
    );
}

/// An imported file holds all its records, so an `$INCLUDE` in it is refused with a message
/// that says so, and nothing is written.
#[test]
fn an_import_with_an_include_is_refused() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", &format!("{ZONE}$INCLUDE iot.zone\n"));
    let refused =
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("an include");
    assert!(refused.contains("line 7"), "{refused}");
    assert!(refused.contains("holds all the records"), "{refused}");
    assert_eq!(held(&roots, "zones/home-arpa/zone.toml"), None);

    // A line that does not read names its line and the problem.
    let file = zone_file(
        &dir,
        "bad.zone",
        &format!("{ZONE}lamp IN A not-an-address\n"),
    );
    let refused =
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("a bad line");
    assert!(refused.contains("line 7"), "{refused}");
    assert!(refused.contains("not-an-address"), "{refused}");
}

/// The state root held by another command, with nothing that answers on the socket, refuses
/// the import with the way out: a running server would have taken it over the socket.
#[test]
fn an_import_beside_a_held_root_names_the_way_out() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    let _held = crate::cli::tests::held_as_server(&roots.state.path);
    let refused =
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("the lock is taken");
    assert!(
        refused.contains("Nothing answers on the socket"),
        "{refused}"
    );
    assert!(refused.contains("Wait for that command"), "{refused}");
}

/// Before the first start, the config root is what runs, so a zone there exists to both forms.
#[test]
fn an_import_before_the_first_start_reads_the_config_root() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    // A start that stopped before it adopted made the lock of the state root and the state file.
    drop(crate::cli::tests::owned(&roots.state.path));
    state::testing::state_file(&roots.state.path).unwrap();
    let zone = roots.config.path.join("zones/home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(zone.join("records.zone"), ZONE).unwrap();

    let file = zone_file(
        &dir,
        "new.zone",
        &format!("{ZONE}printer IN A 192.168.1.20\n"),
    );
    let exists =
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("it is there");
    assert!(exists.contains("--replace"), "{exists}");
    import_zone(&roots, "home-arpa", None, &file).unwrap();
    let records = held(&roots, "zones/home-arpa/records.zone").unwrap();
    assert!(records.contains("printer"), "{records}");
}

/// A zone in the config root that the server has not applied yet is not written over.
#[test]
fn an_import_refuses_a_zone_the_config_root_holds_unapplied() {
    let (dir, roots) = adopted();
    let zone = roots.config.path.join("zones/lab");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "name = \"lab.home.arpa\"\n").unwrap();
    std::fs::write(zone.join("records.zone"), ZONE).unwrap();

    let file = zone_file(&dir, "lab.zone", ZONE);
    let refused =
        import_zone(&roots, "lab", Some("lab.home.arpa"), &file).expect_err("an edit waits");
    assert!(refused.contains("not what revision 1 holds"), "{refused}");
    assert!(refused.contains("Start the server"), "{refused}");
    assert_eq!(
        std::fs::read_to_string(zone.join("records.zone")).unwrap(),
        ZONE
    );
}

/// The comparison with the config root reads the directory of the zone alone, so a link
/// elsewhere in the root, which a read of the whole root refuses, does not stop the import.
#[cfg(unix)]
#[test]
fn an_import_reads_the_directory_of_its_zone_alone() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", roots.config.path.join("notes.toml")).unwrap();

    let file = zone_file(
        &dir,
        "new.zone",
        &format!("{ZONE}printer IN A 192.168.1.20\n"),
    );
    import_zone(&roots, "home-arpa", None, &file).unwrap();
    let records = held(&roots, "zones/home-arpa/records.zone").unwrap();
    assert!(records.contains("printer"), "{records}");
}

/// A `zones/` that is a link is refused, as the start refuses it, even where the tree it leads
/// to holds the same files.
#[cfg(unix)]
#[test]
fn an_import_refuses_a_zones_directory_that_is_a_link() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let zones = roots.config.path.join("zones");
    let elsewhere = dir.path().join("elsewhere");
    std::fs::rename(&zones, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &zones).unwrap();

    let refused = import_zone(&roots, "home-arpa", None, &file).expect_err("a linked zones/");
    assert!(refused.contains("symbolic link"), "{refused}");
}

/// A zone directory spelled in another case is refused, as the start refuses it. On a
/// filesystem that folds case the path lookup finds it, so only the entry tells.
#[test]
fn an_import_refuses_a_zone_directory_spelled_another_way() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let zones = roots.config.path.join("zones");
    std::fs::rename(zones.join("home-arpa"), zones.join("Home-Arpa")).unwrap();

    let refused = import_zone(&roots, "home-arpa", None, &file).expect_err("another spelling");
    assert!(refused.contains("spelled another way"), "{refused}");
}

/// The owners that the warning names come from the lines of the export alone: the owners that
/// the zone holds, a wildcard owner and the apex included, also past the bound of a file that
/// the reader of a zone sets. Review found a read of the whole zone, which refused such an
/// export and lost the warning.
#[test]
fn the_aname_owners_of_an_export_are_read_from_its_lines() {
    let apex = dns_proto::Name::from_text("home.arpa.").unwrap();
    let text = format!(
        "{ZONE}@ IN ANAME nas\nwww 60 IN ANAME nas\nwww 60 IN ANAME ns\n*.dyn IN ANAME nas\n"
    );
    let zone = zone::Zone::read(zone_id("home-arpa").unwrap(), apex, &text).unwrap();
    let held: Vec<String> = zone
        .anames()
        .iter()
        .map(|owner| owner.name().to_string())
        .collect();
    let mut found = aname_owners_in(&zone.export());
    found.sort();
    let mut wanted = held.clone();
    wanted.sort();
    assert_eq!(found, wanted);
    assert_eq!(wanted.len(), 3, "{wanted:?}");

    let mut large = zone.export();
    while large.len() <= zone::MAX_TEXT_BYTES {
        large.push_str("host-with-a-long-name-for-the-bound IN A 192.168.1.20\n");
    }
    large.push_str("last IN ANAME nas\n;off old IN ANAME nas\n");
    let found = aname_owners_in(&large);
    assert!(
        found.contains(&String::from("last.home.arpa.")),
        "{found:?}"
    );
    assert_eq!(found.len(), 4, "{found:?}");
    assert!(aname_owners_in("no origin\nwww IN ANAME nas\n").is_empty());
}

/// The export names the ANAME owners, which the command prints on standard error, and a zone
/// that the revision does not hold is refused by name.
#[test]
fn an_export_names_the_aname_owners() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", &format!("{ZONE}www IN ANAME nas\n"));
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let Exported { text, anames, .. } = zone_text(&roots, "home-arpa").unwrap();
    assert_eq!(anames, ["www.home.arpa."]);
    assert!(text.contains("ANAME"), "{text}");

    let missing = zone_text(&roots, "other").expect_err("no such zone");
    assert!(missing.contains("holds no zone other"), "{missing}");
}

/// With no server, the export takes the lock and says so on standard error.
#[test]
fn an_export_with_no_server_names_the_lock() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let Exported { notes, .. } = zone_text(&roots, "home-arpa").unwrap();
    assert!(
        notes.iter().any(|note| note.contains("holds the lock")),
        "{notes:?}"
    );
}

/// `tadoru zone export` with the server stopped, beside account commands that run right after its
/// read of the ledger takes its snapshot: an add, and a remove, whose cut of the `-wal` of the
/// state file waits behind that snapshot. The export reads one snapshot: it gives the text of an
/// export with nothing beside it, and the `-wal` still holds frames after the remove, until the
/// export ends. Each account change lands. The control: the export with nothing beside it. Break:
/// a read of the ledger that ends its read transaction after its check.
#[cfg(debug_assertions)]
#[test]
fn an_export_beside_an_account_command_reads_one_snapshot() {
    use crate::accounts::{AccountCommand, with_store};
    let (_dir, roots) = adopted();
    journaled(&roots, "home-arpa", "home.arpa");
    let alone = zone_text(&roots, "home-arpa").unwrap();
    assert!(alone.text.contains("192.0.2.3"), "{}", alone.text);

    let wal = roots.state.path.join(format!("{}-wal", state::STATE_FILE));
    let beside = roots.clone();
    let logged = std::rc::Rc::new(std::cell::Cell::new(None));
    let held = std::rc::Rc::clone(&logged);
    state::testing::after_the_next_read_alone_open(move || {
        let add = AccountCommand::Add {
            name: String::from("bob"),
            role: String::from("viewer"),
            password_file: None,
            display: None,
        };
        with_store(add, &beside, 300).unwrap();
        let remove = AccountCommand::Remove {
            name: String::from("bob"),
        };
        with_store(remove, &beside, 301).unwrap();
        held.set(Some(std::fs::metadata(&wal).map_or(0, |meta| meta.len())));
    });
    let read = zone_text(&roots, "home-arpa").unwrap();
    assert_eq!(read.text, alone.text);
    assert!(
        logged.get().is_some_and(|bytes| bytes > 0),
        "{:?}",
        logged.get()
    );
    // The remove landed: a second one finds no account.
    let again = AccountCommand::Remove {
        name: String::from("bob"),
    };
    let refused = with_store(again, &roots, 302).expect_err("bob is gone");
    assert!(refused.contains("bob has no account"), "{refused}");
}

/// A lock that no server holds is another command line, and the export refuses rather than
/// read the state root while it works.
#[test]
fn an_export_refuses_a_lock_that_no_server_holds() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let held = crate::cli::tests::held_as_server(&roots.state.path);
    let refused = zone_text(&roots, "home-arpa").expect_err("another command line");
    assert!(refused.contains("another command line"), "{refused}");
    drop(held);
}

/// A state root with no lock file is refused, and the export makes no file in it: run as root,
/// a lock file that it made would be root's, and the user of the server could not start.
/// Review found the lock made with the open.
#[test]
fn an_export_makes_no_lock_file() {
    fn tree(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, u64)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            out.push((entry.path(), metadata.len()));
            if metadata.is_dir() {
                tree(&entry.path(), out);
            }
        }
    }
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let lock = roots.state.path.join(state::owner::FILE);
    std::fs::remove_file(&lock).unwrap();
    let mut before = Vec::new();
    tree(&roots.state.path, &mut before);
    before.sort();

    let refused = zone_text(&roots, "home-arpa").expect_err("no lock file");
    assert!(refused.contains("no server took"), "{refused}");
    assert!(!refused.contains("sudo -u tadoru"), "{refused}");
    let mut after = Vec::new();
    tree(&roots.state.path, &mut after);
    after.sort();
    assert_eq!(after, before);
    assert!(!lock.exists());
}

/// A state root that a restore did not finish is refused under the lock.
#[test]
fn an_export_refuses_a_restore_that_did_not_finish() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    std::fs::write(
        state::backup::unfinished_path(&roots.state.path),
        "a mark\n",
    )
    .unwrap();
    let refused = zone_text(&roots, "home-arpa").expect_err("with no server");
    assert!(refused.contains("did not finish"), "{refused}");
}

/// A user who cannot take the lock of the state root is told to run the export as the user
/// of the server or as root.
#[test]
fn an_export_names_the_user_to_run_as() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let lock = roots.state.path.join(state::owner::FILE);
    drop(crate::cli::tests::owned(&roots.state.path));
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A process that opens every file, as root does, cannot test this.
    if std::fs::File::open(&lock).is_err() {
        let refused = zone_text(&roots, "home-arpa").expect_err("a lock it cannot take");
        assert!(refused.contains("sudo -u tadoru"), "{refused}");
    }
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// With the lock free, the export takes it and reads the journal of the zone as the start
/// does, so a journal that does not read refuses it, and the lock is free again after.
#[test]
fn an_export_reads_the_journal_under_the_lock() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let journal = roots
        .state
        .path
        .join("zones/home-arpa")
        .join(zone_store::journal::FILE);
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, [0x55; 200]).unwrap();
    let refused = zone_text(&roots, "home-arpa").expect_err("a journal that does not read");
    assert!(refused.contains("stops the zone"), "{refused}");
    drop(state::owner::testing::take(&roots.state.path).expect("the export let the lock go"));
}
