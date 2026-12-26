//! The merge of a zone file through the steps of a change of records: the counts that
//! its row keeps in place of the outcomes, the line of the file of a refusal, the three ways the
//! zone can move between the read of the file and the lock, the key across the two routes, and the
//! recovery of a merge from its row.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use super::LandStep;
use super::tests::{stored, submission};
use super::{ConfigManager, RecordChangeAnswer, RecordChangeOutcome};
use crate::command::journal::hooks::submit::PANIC_AFTER;
use crate::command::journal::record_change::{
    CallerId, IdempotencyKey, QuotaScope, RecordSubmission, RecordWork,
};
use crate::command::journal::updates::tests::{
    add, add_room_zone, command as update, restarted_recovered, serving,
};
use settings::live::Live;

fn answer(manager: &ConfigManager, sent: &RecordSubmission, now: i64) -> RecordChangeAnswer {
    match manager
        .zones()
        .submit_record_change(sent, &|| UnixSeconds::new(now), &|| true, &|| {
            UnixSeconds::new(now)
        }) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

/// The merge of `text` into `zone` under `key`, unread, as the route names it before the parse.
fn unread(zone: &str, key: &str, text: &str, replace: bool) -> RecordSubmission {
    RecordSubmission::import(
        zone::ZoneId::new(zone).unwrap(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new(key).unwrap(),
        (Arc::from(text), replace),
        None,
        (
            String::from("op"),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        QuotaScope::Shared,
    )
}

/// [`unread`] into example-test, read against `apex`.
fn read_at(key: &str, text: &str, replace: bool, apex: &str) -> RecordSubmission {
    unread("example-test", key, text, replace)
        .read_import(dns_proto::Name::from_text(apex).unwrap())
        .unwrap()
}

/// [`read_at`] the apex of example-test.
fn read(key: &str, text: &str, replace: bool) -> RecordSubmission {
    read_at(key, text, replace, "example.test.")
}

fn body(stored: &super::Stored) -> serde_json::Value {
    serde_json::from_slice(&stored.body).unwrap()
}

/// The counts of a body of a merge: `added`, `removed`, `in_effect` and `skipped`.
fn counts(value: &serde_json::Value) -> [u64; 4] {
    ["added", "removed", "in_effect", "skipped"].map(|name| value[name].as_u64().unwrap())
}

/// The row of `sent`, as the ledger holds it.
fn row_of(manager: &ConfigManager, sent: &RecordSubmission) -> Option<state::RecordChange> {
    manager
        .control
        .stored_record_change(&sent.key(), UnixSeconds::new(300))
        .unwrap()
}

fn serves(live: &Live, owner: &str, last: u8) -> bool {
    let name = dns_proto::Name::from_text(owner).unwrap();
    live.load().zones.iter().any(|zone| {
        zone.holds().any(|record| {
            record.name == name && record.rdata == dns_proto::RData::A([192, 0, 2, last].into())
        })
    })
}

/// A merge lands with its counts: an add that acts, one in effect already, and a SOA that it
/// skips. Its row is of the kind `import` with the counts, the body is `RecordsImported` in its
/// fixed order with the version of the zone after it as its ETag, and a repeat gets the same
/// bytes. Break: the counts taken from the outcomes of the notes, or the row written as a change.
#[test]
fn a_merge_lands_with_its_counts() {
    let (_dir, manager, live) = serving();
    let text = "$TTL 300\n\
                @ IN SOA ns.example.test. admin.example.test. ( 9 3600 600 604800 300 )\n\
                new IN A 192.0.2.9\n\
                ns IN A 192.0.2.1\n";
    let sent = read("k1", text, false);
    let first = stored(answer(&manager, &sent, 100));
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    let value = body(&first);
    assert_eq!(counts(&value), [1, 0, 1, 1]);
    assert_eq!(value["result"], "applied");
    assert_eq!(value["serial"], 2);
    let version = manager
        .zones()
        .zone_view()
        .unwrap()
        .records_version(&zone::ZoneId::new("example-test").unwrap())
        .unwrap();
    assert_eq!(first.etag, Some(format!("\"{version}\"")));
    let row = row_of(&manager, &sent).unwrap();
    assert_eq!(
        String::from_utf8(first.body.clone()).unwrap(),
        format!(
            "{{\"command\":\"{}\",\"result\":\"applied\",\"version\":\"{version}\",\"serial\":2,\
             \"added\":1,\"removed\":0,\"in_effect\":1,\"skipped\":1}}",
            row.command().as_str()
        )
    );
    assert_eq!(row.kind(), state::RecordKind::Import);
    let state::RecordResult::Settled {
        settled: state::RecordSettled::Applied { outcomes, .. },
        ..
    } = row.result()
    else {
        panic!("{:?}", row.result())
    };
    assert_eq!(
        outcomes.counts(),
        Some(state::RecordCounts {
            added: 1,
            removed: 0,
            in_effect: 1,
            skipped: 1
        })
    );
    assert!(serves(&live, "new.example.test.", 9));
    assert_eq!(stored(answer(&manager, &sent, 110)), first, "a repeat");
}

/// With `replace`, the merge counts the served records that it takes, and the zone serves the set
/// as the file states it. Break: `removed` taken from the removals of the change.
#[test]
fn a_merge_with_replace_counts_what_it_takes() {
    let (_dir, manager, live) = serving();
    let sent = read("k1", "$TTL 300\nns IN A 192.0.2.5\n", true);
    let first = stored(answer(&manager, &sent, 100));
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    assert_eq!(counts(&body(&first)), [1, 1, 0, 0]);
    assert!(serves(&live, "ns.example.test.", 5));
    assert!(!serves(&live, "ns.example.test.", 1));
}

/// A merge in effect already is the row `unchanged` with its counts and the version as its ETag,
/// and so is a file of skipped records alone. Break: an unchanged merge stored pending.
#[test]
fn a_merge_in_effect_is_stored_unchanged() {
    let (_dir, manager, _live) = serving();
    let version = manager
        .zones()
        .zone_view()
        .unwrap()
        .records_version(&zone::ZoneId::new("example-test").unwrap())
        .unwrap();
    let soa = "@ 300 IN SOA ns.example.test. admin.example.test. ( 9 3600 600 604800 300 )\n";
    for (key, text, expected) in [
        ("k1", "ns 300 IN A 192.0.2.1\n", [0, 0, 1, 0]),
        ("k2", soa, [0, 0, 0, 1]),
    ] {
        let sent = read(key, text, false);
        let first = stored(answer(&manager, &sent, 100));
        let value = body(&first);
        assert_eq!(
            (first.status, &value["result"]),
            (200, &serde_json::json!("unchanged")),
            "{value}"
        );
        assert_eq!(counts(&value), expected, "{key}");
        assert_eq!(value["version"], version.as_str());
        assert_eq!(first.etag, Some(format!("\"{version}\"")));
        assert_eq!(
            row_of(&manager, &sent).unwrap().kind(),
            state::RecordKind::Import
        );
        assert_eq!(stored(answer(&manager, &sent, 110)), first, "a repeat");
    }
}

/// A merge that changes a note alone acts with nothing added and nothing removed: it is pending,
/// then applied, the zone serves the comment, and its serial stays. A merge of 1,500 records, past
/// the 1,000 lines that the outcomes of a row hold, lands with its counts. Break: a
/// pending merge judged by its counts, or by the outcomes of its lines.
#[test]
fn a_note_alone_and_a_large_file_land() {
    let (_dir, manager, live) = serving();
    let serial = |live: &Live| {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap()
            .soa()
            .serial
    };
    let before = serial(&live);
    let sent = read("k1", "ns 300 IN A 192.0.2.1 ; the server\n", true);
    let first = stored(answer(&manager, &sent, 100));
    let value = body(&first);
    assert_eq!(
        (first.status, &value["result"]),
        (200, &serde_json::json!("applied"))
    );
    assert_eq!(counts(&value), [0, 0, 1, 0]);
    assert_eq!(serial(&live), before, "a note alone keeps the serial");
    let a = dns_proto::Record::new(
        dns_proto::Name::from_text("ns.example.test.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::A([192, 0, 2, 1].into()),
    );
    let comment = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap()
        .comment_of(&a)
        .map(|comment| comment.as_str().to_owned());
    assert_eq!(comment.as_deref(), Some("the server"));

    let mut text = String::from("$TTL 300\n");
    for at in 0..1500 {
        text.push_str(&format!("h{at} IN A 192.0.2.7\n"));
    }
    let large = stored(answer(&manager, &read("k2", &text, false), 110));
    assert_eq!(
        large.status,
        200,
        "{}",
        String::from_utf8_lossy(&large.body)
    );
    assert_eq!(counts(&body(&large)), [1500, 0, 0, 0]);
    assert!(serves(&live, "h1499.example.test.", 7));
}

/// A refusal of the zone is stored with the line of the file where its record starts, as
/// `"list":"file"` and `"line"`, and the excerpt of that line without its CRLF, and a repeat gets
/// the same bytes. Break: the index of the line of the edit stored in place of the line of the
/// file.
#[test]
fn a_refusal_of_the_zone_is_stored_with_its_line_of_the_file() {
    let (_dir, manager, _live) = serving();
    let text = "$TTL 300\r\n; a comment\r\n\r\nns 600 IN A 192.0.2.7\r\n";
    let sent = read("k1", text, false);
    let first = stored(answer(&manager, &sent, 100));
    let value = body(&first);
    assert_eq!(
        (first.status, &value["rule"]),
        (422, &serde_json::json!("lifetime-differs"))
    );
    assert_eq!(value["list"], "file");
    assert_eq!(value["line"], 4);
    assert!(value.get("index").is_none(), "{value}");
    assert_eq!(value["excerpt"], "ns 600 IN A 192.0.2.7");
    let row = row_of(&manager, &sent).unwrap();
    assert_eq!(row.kind(), state::RecordKind::Import);
    let state::RecordResult::Settled {
        settled: state::RecordSettled::Refused { refusal, .. },
        ..
    } = row.result()
    else {
        panic!("{:?}", row.result())
    };
    let line = refusal.line().unwrap();
    assert_eq!(line.place(), state::LinePlace::File { line: 4 });
    assert_eq!(line.excerpt().as_str(), "ns 600 IN A 192.0.2.7");
    let again = stored(answer(&manager, &sent, 120));
    assert_eq!((again.status, again.body), (422, first.body));

    // A NUL in a quoted string reads, and no row keeps one: the stored excerpt shows it as
    // U+FFFD, and the refusal is a `422`, never a `500`. Break: the line kept as it is.
    let txt = stored(answer(
        &manager,
        &read("k2", "t 300 IN TXT \"x\"\n", false),
        130,
    ));
    assert_eq!(txt.status, 200, "{}", String::from_utf8_lossy(&txt.body));
    let nul = stored(answer(
        &manager,
        &read("k3", "t 600 IN TXT \"a\0b\"\n", false),
        140,
    ));
    let value = body(&nul);
    assert_eq!(
        (nul.status, &value["rule"]),
        (422, &serde_json::json!("lifetime-differs")),
        "{value}"
    );
    assert_eq!(value["excerpt"], "t 600 IN TXT \"a\u{fffd}b\"");
}

/// The zone between the read of the file and the lock: a zone that the server no longer holds is a
/// stored `404` `not-held` of the kind `import`; a zone that came after a read that found none,
/// and a held zone whose apex is not the one of the read, are each a `503` with no row, so a retry
/// reads the file again and lands. Break: the apex of the read left unchecked under the lock.
#[test]
fn the_zone_that_moved_after_the_read_stores_nothing_or_not_held() {
    let (_dir, manager, live) = serving();
    let gone = unread("missing-test", "k1", "new 300 IN A 192.0.2.9\n", false);
    let not_held = stored(answer(&manager, &gone, 100));
    assert_eq!(
        (not_held.status, &body(&not_held)["rule"]),
        (404, &serde_json::json!("not-held"))
    );
    assert_eq!(
        row_of(&manager, &gone).unwrap().kind(),
        state::RecordKind::Import
    );

    let text = "new 300 IN A 192.0.2.9\n";
    for (key, sent) in [
        ("k2", unread("example-test", "k2", text, false)),
        ("k3", read_at("k3", text, false, "example.org.")),
    ] {
        let answered = answer(&manager, &sent, 110);
        assert!(
            matches!(&answered, RecordChangeAnswer::Again { status: 503, rule: None, detail, .. }
                if detail.contains("Send the file again")),
            "{key}: {answered:?}"
        );
        assert!(row_of(&manager, &sent).is_none(), "{key}: no row");
        assert!(!serves(&live, "new.example.test.", 9), "{key}: no append");
        let again = stored(answer(&manager, &read(key, text, false), 120));
        assert_eq!(again.status, 200, "{key}: the retry lands");
        // The next key adds the record again, which is in effect then.
        let removed = super::tests::submission_of(
            "example-test",
            &format!("{key}-undo"),
            None,
            "op",
            zone::Lists {
                remove: vec![zone::Sent {
                    item: zone::Item::new(
                        dns_proto::Name::from_text("new.example.test.").unwrap(),
                        dns_proto::RData::A([192, 0, 2, 9].into()),
                    ),
                    text: String::from("new.example.test. IN A 192.0.2.9"),
                }],
                ..zone::Lists::default()
            },
        );
        assert_eq!(stored(answer(&manager, &removed, 130)).status, 200);
    }
}

/// A key that a change of lines used is `key-reused` for a merge, and the other way, whatever the
/// two say. A retry of a merge that the route could not read, of the same file, gets the stored
/// answer: the settled row answers before any plan. Break: the fingerprint of a merge
/// made with the prefix of a change.
#[test]
fn a_key_is_reused_across_the_two_routes() {
    let (_dir, manager, _live) = serving();
    let lines = submission("example-test", "k1", None, "op");
    assert_eq!(stored(answer(&manager, &lines, 100)).status, 200);
    let merge = answer(&manager, &read("k1", "h0 300 IN A 192.0.2.9\n", false), 110);
    assert!(
        matches!(merge, RecordChangeAnswer::KeyReused { .. }),
        "{merge:?}"
    );

    let first = stored(answer(
        &manager,
        &read("k2", "z 300 IN A 192.0.2.9\n", false),
        120,
    ));
    assert_eq!(first.status, 200);
    let change = answer(&manager, &submission("example-test", "k2", None, "op"), 130);
    assert!(
        matches!(change, RecordChangeAnswer::KeyReused { .. }),
        "{change:?}"
    );
    let retry = unread("example-test", "k2", "z 300 IN A 192.0.2.9\n", false);
    assert!(matches!(
        retry.change().work(),
        RecordWork::FileUnread { .. }
    ));
    assert_eq!(stored(answer(&manager, &retry, 140)), first);
}

/// A merge that a panic stops right after its append is applied at the next start, and a repeat of
/// the key gets `RecordsImported`, which the start built from the counts of the row, written out
/// here. Break: the recovery writing the body of a change for a row of a merge.
#[test]
fn a_merge_stopped_after_its_append_lands_at_the_next_start() {
    // A zone that serves its journal after one update, as `crashes.rs` makes it.
    let (dir, manager, _live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    let sent = read(
        "k1",
        "$TTL 300\nnew IN A 192.0.2.9\nns IN A 192.0.2.1\n",
        false,
    );
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Append)));
    let answered = answer(&manager, &sent, 200);
    assert!(
        matches!(
            &answered,
            RecordChangeAnswer::Internal {
                rule: "internal",
                ..
            }
        ),
        "{answered:?}"
    );
    drop(manager);
    let (manager, live, replayed, _) = restarted_recovered(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "new.example.test.", 9));
    let row = row_of(&manager, &sent).expect("the row");
    let state::RecordResult::Settled {
        settled:
            state::RecordSettled::Applied {
                outcomes,
                version: Some(version),
                ..
            },
        ..
    } = row.result()
    else {
        panic!("{:?}", row.result());
    };
    let serial = outcomes.serial();
    let version: String = version
        .octets()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let RecordChangeAnswer::Stored(stored) = answer(&manager, &sent, 300) else {
        panic!("a stored answer");
    };
    assert_eq!(
        String::from_utf8(stored.body).unwrap(),
        format!(
            "{{\"command\":\"{}\",\"result\":\"applied\",\"version\":\"{version}\",\
             \"serial\":{serial},\"added\":1,\"removed\":0,\"in_effect\":1,\"skipped\":0}}",
            row.command().as_str()
        )
    );
}

/// A zone that serves its journal after one update, as `crashes.rs` makes it.
fn journaled() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    (dir, manager, live)
}

/// A merge that a crash stops after its pending row and before its append settles `failed` at the
/// next start: the row keeps the kind `import` and clears its counts, and a repeat of the key gets
/// the stored `500` `not-in-journal`. Break: failed keeping the counts.
#[cfg(debug_assertions)]
#[test]
fn a_merge_stopped_before_its_append_fails_at_the_next_start() {
    let (dir, manager, _live) = journaled();
    let sent = read("k1", "$TTL 300\nnew IN A 192.0.2.9\n", false);
    crate::command::journal::hooks::submit::CRASH_AFTER
        .with(|crash| crash.set(Some(LandStep::Row)));
    answer(&manager, &sent, 200);
    drop(manager);
    let (manager, live, replayed, _) = restarted_recovered(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(!serves(&live, "new.example.test.", 9));
    let row = row_of(&manager, &sent).expect("the row");
    assert_eq!(row.kind(), state::RecordKind::Import);
    assert!(
        matches!(
            row.result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Failed { .. },
                ..
            }
        ),
        "{:?}",
        row.result()
    );
    let counts: Option<i64> = manager
        .control
        .lock_for_tests()
        .query_row(
            "SELECT added FROM record_changes WHERE key_id = ?1",
            [sent.key().octets().as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(counts, None, "failed clears the counts");
    let repeat = stored(answer(&manager, &sent, 300));
    assert_eq!(
        (repeat.status, &body(&repeat)["rule"]),
        (500, &serde_json::json!("not-in-journal"))
    );
}

/// A merge whose settlement the ledger refuses twice after its append is owed, and the next request
/// of the zone settles it with the live recovery, which builds `RecordsImported` from the counts of
/// the row: a repeat of the key gets that body, with the counts of the merge. Break: the live
/// recovery writing the body of a change of lines.
#[test]
fn an_owed_merge_settles_at_the_next_request_with_its_counts() {
    let (_dir, manager, live) = journaled();
    let sent = read(
        "k1",
        "$TTL 300\nnew IN A 192.0.2.9\nns IN A 192.0.2.1\n",
        false,
    );
    crate::command::journal::hooks::submit::FAULT.with(|fault| {
        fault.set(Some(
            crate::command::journal::hooks::submit::Fault::BothFail,
        ))
    });
    let first = answer(&manager, &sent, 200);
    assert!(!matches!(first, RecordChangeAnswer::Stored(_)), "{first:?}");
    assert!(serves(&live, "new.example.test.", 9), "the merge is served");
    let next = read("k2", "$TTL 300\nz IN A 192.0.2.10\n", false);
    let landed = stored(answer(&manager, &next, 210));
    assert_eq!(
        landed.status,
        200,
        "{}",
        String::from_utf8_lossy(&landed.body)
    );
    let repeat = stored(answer(&manager, &sent, 220));
    let value = body(&repeat);
    assert_eq!(
        (repeat.status, &value["result"]),
        (200, &serde_json::json!("applied")),
        "{value}"
    );
    assert_eq!(counts(&value), [1, 0, 1, 0]);
    assert!(value.get("outcomes").is_none(), "{value}");
}
