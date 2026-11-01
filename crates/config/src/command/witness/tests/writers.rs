//! The journal writers against the serial witness (task 11 of `01-serial-witness.md`, ADR-194
//! Decision 7).
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::generation::manager_rows;
use super::thaws::frames_of;
use super::*;
use crate::command::updates::UpdateFailed;
use crate::command::updates::tests::update;

/// `example-test` at `example.test`, at serial 1, with its row at 1, after a start.
fn example() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(
        row(&manager_rows(&manager), "example.test").map(|row| (row.first, row.serial)),
        Some((1, 1))
    );
    (dir, manager, live)
}

/// Make the next write of the witness of `manager` fail, after its commit where `committed`.
#[cfg(debug_assertions)]
fn fail_next(manager: &ConfigManager, committed: bool) {
    let witness = manager.witness_lock();
    let store = &witness.as_ref().unwrap().store;
    match committed {
        true => store.fail_next_write_after_commit(),
        false => store.fail_next_write(),
    }
}

/// The serial of the row of `example.test` in the store of `manager`.
fn row_serial(manager: &ConfigManager) -> Option<u32> {
    row(&manager_rows(manager), "example.test").map(|row| row.serial)
}

/// Whether `live` serves the A record of `label.example.test`.
fn holds(live: &Live, label: &str) -> bool {
    let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .is_some_and(|zone| zone.holds().any(|record| record.name == name))
}

/// An update that sends the SOA of `example.test` at `serial`, as RFC 2136 lets a client do.
fn sends_soa(serial: u32) -> dns_proto::Update<'static> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(b"\x02ns\x07example\x04test\x00");
    rdata.extend_from_slice(b"\x05admin\x07example\x04test\x00");
    for field in [serial, 3600, 600, 604_800, 300] {
        rdata.extend_from_slice(&field.to_be_bytes());
    }
    let mut rest = vec![0, 6, 0, 1, 0, 0, 1, 0x2c];
    rest.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    rest.extend_from_slice(&rdata);
    update(&rest, b"")
}

/// The changes of `example-test` in its journal, as the serial before and after each.
fn changes(dir: &tempfile::TempDir) -> Vec<(u32, u32)> {
    frames_of(dir, "example-test")
        .into_iter()
        .filter(|(kind, ..)| *kind == zone::journal::Kind::Change)
        .map(|(_, before, after)| (before, after))
        .collect()
}

/// An update counts past a row that is ahead of its head. A write of the row that commits and
/// then fails refuses update `u1` with SERVFAIL, and leaves the row at 2, which nothing served:
/// the zone serves 1 without the record, and no change is in the journal. Update `u2` then serves
/// 3, in one change from 1 to 3. The control: a write that fails before its commit leaves the row
/// at 1, and `u2` serves 2.
#[cfg(debug_assertions)]
#[test]
fn an_update_counts_past_a_row_ahead_of_its_head() {
    for committed in [true, false] {
        let (dir, manager, live) = example();
        fail_next(&manager, committed);
        let refused = manager
            .submit_update(command("u1", add("a", 1)), NOW + 10)
            .unwrap_err();
        assert!(
            matches!(&refused, UpdateFailed::Failed { reason } if reason.contains("serial witness")),
            "{refused:?}"
        );
        assert_eq!(refused.rcode(), dns_proto::Rcode::SERVFAIL);
        assert_eq!(served(&live, "example-test").0, 1);
        assert!(!holds(&live, "a"));
        assert_eq!(changes(&dir), []);
        let ahead = if committed { 2 } else { 1 };
        assert_eq!(row_serial(&manager), Some(ahead), "committed: {committed}");
        manager
            .submit_update(command("u2", add("b", 2)), NOW + 20)
            .unwrap();
        let expected = ahead + 1;
        assert_eq!(served(&live, "example-test").0, expected);
        assert!(holds(&live, "b"));
        assert_eq!(row_serial(&manager), Some(expected));
        assert_eq!(changes(&dir), [(1, expected)], "committed: {committed}");
    }
}

/// A failed write of the row refuses the update before its append. The ledger holds the command
/// as failed, with SERVFAIL and the reason that names the witness, the zone keeps serial 1 and its
/// records, and the journal holds no change. The control: the same update with no failure lands,
/// with one change in the journal.
#[cfg(debug_assertions)]
#[test]
fn a_failed_row_refuses_the_update_before_its_append() {
    for fails in [true, false] {
        let (dir, manager, live) = example();
        if fails {
            fail_next(&manager, false);
        }
        let answered = manager.submit_update(command("u1", add("a", 1)), NOW + 10);
        let recorded = manager
            .control
            .get(&crate::command::tests::id("u1"))
            .unwrap()
            .unwrap();
        match fails {
            true => {
                assert!(answered.is_err(), "{answered:?}");
                assert_eq!(recorded.state, tadoru_core::CommandState::Failed);
                let problem = recorded.problem.unwrap();
                assert!(
                    problem.starts_with(
                        "rcode 2: the serial witness of zone example-test could not be written, \
                         so the update is not in the zone, and the zone keeps serial 1"
                    ),
                    "{problem}"
                );
                assert_eq!(served(&live, "example-test").0, 1);
                assert!(!holds(&live, "a"));
                assert_eq!(changes(&dir), []);
            }
            false => {
                answered.unwrap();
                assert_eq!(recorded.state, tadoru_core::CommandState::Activated);
                assert_eq!(served(&live, "example-test").0, 2);
                assert_eq!(changes(&dir), [(1, 2)]);
            }
        }
    }
}

/// An SOA that an update sends is judged against the row (RFC 2136 section 3.6). With the zone
/// at 1 and the row at 3, as two writes that committed and failed leave them, an update that sends
/// the SOA at 2, ahead of the zone and behind the row, serves 4. The control: with the row at 1,
/// the same update serves 2, the serial that it sent. A rule by address never covers the SOA of
/// the apex, so no client sends one through the policy today, and the test judges the change of
/// the update itself.
#[test]
fn an_update_that_sends_a_serial_behind_the_row_gets_the_next_one() {
    for ahead in [true, false] {
        let (_dir, manager, live) = example();
        let before = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap()
            .clone();
        if ahead {
            set_row(&manager, (1, 3), [0xab; 32]);
        }
        let scheme = zone::SerialScheme::Increment;
        let at = super::super::gate::system_time(NOW);
        let sent = before.update(&sends_soa(2), scheme, at).unwrap();
        assert_eq!(sent.zone.soa().serial, 2);
        let (moved, written) = manager
            .judge_writer(&before, sent, scheme, (NOW, NOW))
            .unwrap();
        let expected = if ahead { 4 } else { 2 };
        assert_eq!(moved.zone.soa().serial, expected, "ahead: {ahead}");
        let moved_past = ahead.then(|| crate::command::witness::writer::Moved {
            apex: dns_proto::Name::from_text("example.test").unwrap(),
            from: 1,
            witness: 3,
            reason: zone::MoveReason::Behind,
        });
        assert_eq!(
            written,
            Written::Row {
                row: super::super::gate::served_row(&moved.zone, row_of(&manager).as_ref(), NOW),
                moved: moved_past,
            }
        );
    }
}

/// The row of `example.test` in the memory of `manager`.
fn row_of(manager: &ConfigManager) -> Option<WitnessRow> {
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .rows
        .get(&wire("example.test"))
        .cloned()
}

/// A change of the times of aging alone keeps its serial, and judges `Same`: it moves no SOA and
/// writes no row (W11-001, ADR-156). `example-test` with `[update.aging]` takes a timed add of `t`
/// at serial 2, which the row holds, and then a repeat add of `t` eight days later, past the
/// no-refresh interval, which moves its time alone. The control: an update of the same zone that
/// adds a record moves the serial to 3 and gives its row.
#[test]
fn a_change_of_times_alone_judges_same() {
    let (_dir, manager, live) = example();
    generation(
        &manager,
        "aging",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("{}[update.aging]\n", crate::command::tests::ZONE_META),
        },
        NOW + 10,
    );
    let first = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap()
        .clone();
    let sender = std::net::IpAddr::from([192, 0, 2, 1]);
    let at = |seconds: i64| super::super::gate::system_time(seconds);
    let reading = |seconds: i64| {
        zone::AgingNow::Running(zone::Refreshed::new(u64::try_from(seconds).unwrap()).unwrap())
    };
    let scheme = zone::SerialScheme::Increment;
    let timed = first
        .update_aged(&add("t", 9), scheme, at(NOW), reading(NOW), sender, false)
        .unwrap()
        .zone;
    assert_eq!(timed.soa().serial, 2);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let old = held.rows.get(&wire("example.test")).cloned();
        let row = super::super::gate::served_row(&timed, old.as_ref(), NOW);
        held.rows.insert(row.apex.clone(), row);
    }
    let later = NOW + 8 * 86_400;
    let refreshed = timed
        .update_aged(
            &add("t", 9),
            scheme,
            at(later),
            reading(later),
            sender,
            false,
        )
        .unwrap();
    assert_eq!(refreshed.zone.soa().serial, 2);
    assert!(!refreshed.change.is_empty());
    let (kept, written) = manager
        .judge_writer(&timed, refreshed, scheme, (later, later))
        .unwrap();
    assert_eq!(written, Written::Same);
    assert_eq!(kept.zone.soa().serial, 2);
    let changed = timed.update(&add("u", 7), scheme, at(later)).unwrap();
    let (moved, written) = manager
        .judge_writer(&timed, changed, scheme, (later, later))
        .unwrap();
    assert_eq!(moved.zone.soa().serial, 3);
    assert!(
        matches!(&written, Written::Row { row, moved: None } if row.serial == 3),
        "{written:?}"
    );
}

/// The row of `example.test` in the memory of `manager`: F, W, and the digest `digest`.
fn set_row(manager: &ConfigManager, (first, serial): (u32, u32), digest: [u8; 32]) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let apex = wire("example.test");
    let mut row = held.rows.get(&apex).unwrap().clone();
    row.first = first;
    row.serial = serial;
    row.digest = Some(digest);
    held.rows.insert(apex, row);
}

/// Over a seeded sample of zones at C, rows at F and W, near the zone, one move ahead of it, far
/// ahead and near the bound: the serial of an update that adds a record is one step ahead of C,
/// ahead of W and inside the bound from F, or the row holds its serial and digest and nothing is
/// written. A refusal names `witness-bound` exactly where W + 1 passes the bound, and else a
/// restart. Each outcome turns up.
#[test]
fn the_serial_of_a_writer_passes_its_row_in_one_frame() {
    const HALF: u32 = 1 << 31;
    let (_dir, manager, _live) = example();
    let mut state: u64 = 0x1405_7b7e_f767_814f;
    let mut draw = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let scheme = zone::SerialScheme::Increment;
    let at = super::super::gate::system_time(NOW);
    let mut counts = [0usize; 4];
    for _ in 0..400 {
        let c = (draw() >> 32) as u32;
        let before = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            dns_proto::Name::from_text("example.test").unwrap(),
            &crate::command::tests::ZONE_RECORDS.replace("( 1 3600", &format!("( {c} 3600")),
        )
        .unwrap();
        let candidate = || before.update(&add("a", 1), scheme, at).unwrap();
        let s = c.wrapping_add(1);
        let near = (draw() % 3) as u32;
        let (serial, same) = match draw() % 5 {
            0 => (c, false),
            1 => (s, false),
            2 => (s, true),
            3 => (c.wrapping_add(HALF - 2).wrapping_add(near), false),
            _ => (c.wrapping_sub(near), false),
        };
        let first = match draw() % 3 {
            0 => serial.wrapping_sub(HALF - 1),
            1 => serial.wrapping_sub(HALF - 2),
            _ => serial.wrapping_sub((draw() >> 34) as u32),
        };
        let digest = match same {
            true => candidate().zone.digest().octets(),
            false => [0xab; 32],
        };
        set_row(&manager, (first, serial), digest);
        let inside = |to: u32| to.wrapping_sub(first) < HALF;
        match manager.judge_writer(&before, candidate(), scheme, (NOW, NOW)) {
            Ok((moved, Written::Row { row, .. })) => {
                let to = moved.zone.soa().serial;
                assert!(zone::is_ahead(to, c), "{c} {first} {serial} {to}");
                assert!(zone::is_ahead(to, serial), "{c} {first} {serial} {to}");
                assert!(inside(to), "{c} {first} {serial} {to}");
                assert_eq!((row.first, row.serial), (first, to));
                counts[0] += 1;
            }
            Ok((kept, Written::Same)) => {
                assert!(same, "{c} {first} {serial}");
                assert_eq!(kept.zone.soa().serial, serial);
                counts[1] += 1;
            }
            Ok((_, Written::Unjudged)) => panic!("the witness is held"),
            Err(reason) if reason.starts_with("witness-bound") => {
                assert!(!inside(serial.wrapping_add(1)), "{c} {first} {serial}");
                counts[2] += 1;
            }
            Err(reason) => {
                assert!(inside(serial.wrapping_add(1)), "{c} {first} {serial}");
                assert!(reason.contains("Restart the server"), "{reason}");
                counts[3] += 1;
            }
        }
    }
    assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
}

/// The answer of `manager` to the change of records `sent` at `now`.
fn answer(
    manager: &ConfigManager,
    sent: &crate::command::record_change::RecordSubmission,
    now: i64,
) -> crate::command::record_submit::RecordChangeAnswer {
    match manager.submit_record_change(sent, &|| now, &|| true, &|| now) {
        crate::command::record_submit::RecordChangeOutcome::Answered(answer) => answer,
        crate::command::record_submit::RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

/// A change of records counts past a row that is ahead of its head, and a failed row keeps
/// nothing. A write of the row that commits and fails gives change `k1` a `503`, with no rule and
/// a detail that names the witness, and leaves the row at 2, which nothing served: the zone serves
/// 1, and no change is in the journal. Change `k2`, with one more record, then lands at 3. `k1`
/// sent again is answered as a change of its own, since nothing was kept of it. The control: a
/// write that fails before its commit leaves the row at 1, and `k2` lands at 2.
#[cfg(debug_assertions)]
#[test]
fn a_change_of_records_counts_past_a_row_ahead_of_its_head() {
    use crate::command::record_submit::RecordChangeAnswer;
    use crate::command::record_submit::tests::{adds, landed, submission, submission_of};
    let serial_of = |answer: &RecordChangeAnswer| match answer {
        RecordChangeAnswer::Stored(stored) => {
            serde_json::from_slice::<serde_json::Value>(&stored.body).unwrap()["serial"].clone()
        }
        other => panic!("{other:?}"),
    };
    for committed in [true, false] {
        let (dir, manager, live) = example();
        let first = submission("example-test", "k1", None, "op");
        fail_next(&manager, committed);
        match answer(&manager, &first, NOW + 10) {
            RecordChangeAnswer::Again {
                status: 503,
                rule: None,
                detail,
                retry_after: None,
                command: None,
            } => assert!(
                detail.starts_with(
                    "the serial witness of zone example-test could not be written, so the \
                     change is not in the zone, and nothing is kept"
                ),
                "{detail}"
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(served(&live, "example-test").0, 1);
        assert_eq!(changes(&dir), []);
        let ahead = if committed { 2 } else { 1 };
        assert_eq!(row_serial(&manager), Some(ahead), "committed: {committed}");
        let second = submission_of("example-test", "k2", None, "op", adds(2));
        let landed_second = answer(&manager, &second, NOW + 20);
        assert!(landed(&landed_second), "{landed_second:?}");
        let expected = ahead + 1;
        assert_eq!(serial_of(&landed_second), expected);
        assert_eq!(served(&live, "example-test").0, expected);
        assert_eq!(row_serial(&manager), Some(expected));
        assert_eq!(changes(&dir), [(1, expected)], "committed: {committed}");
        // `k2` holds the record of `k1`, so `k1` sent again changes nothing: a `200` of its own,
        // not the `503`, which kept nothing.
        match answer(&manager, &first, NOW + 30) {
            RecordChangeAnswer::Stored(stored) => {
                let body: serde_json::Value = serde_json::from_slice(&stored.body).unwrap();
                assert_eq!(
                    (stored.status, body["result"].as_str()),
                    (200, Some("unchanged"))
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

/// `example-test` with an order of `example.test` by dns-01 on the node, after a start.
fn acme_example() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "acme-node",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(crate::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
                .into(),
        },
        150,
    );
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    (dir, manager, live)
}

/// The value of a challenge.
const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

/// Whether `live` serves a TXT record at the owner of the challenge of `example.test`.
fn serves_challenge(live: &Live) -> bool {
    let owner = dns_proto::Name::from_text("_acme-challenge.example.test").unwrap();
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .is_some_and(|zone| zone.holds().any(|record| record.name == owner))
}

/// The record of an ACME challenge takes the path of an update, so it counts past a row that is
/// ahead of its head: after an update whose row committed and failed, the row is at 2, and the add
/// serves at 3. The control: after an update whose row failed before its commit, the add serves at
/// 2.
#[cfg(debug_assertions)]
#[test]
fn an_acme_record_counts_past_a_row_ahead_of_its_head() {
    use crate::command::acme::{AcmeOutcome, AcmeRecord, acme_id};
    for committed in [true, false] {
        let (_dir, manager, live) = acme_example();
        fail_next(&manager, committed);
        manager
            .submit_update(command("u1", add("a", 1)), NOW + 10)
            .unwrap_err();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        assert_eq!(
            manager.submit_acme_record(record, acme_id(), NOW + 20),
            AcmeOutcome::Applied
        );
        assert!(serves_challenge(&live));
        let expected = if committed { 3 } else { 2 };
        assert_eq!(
            served(&live, "example-test").0,
            expected,
            "committed: {committed}"
        );
        assert_eq!(row_serial(&manager), Some(expected));
    }
}

/// A failed row refuses the record of an ACME challenge for a retry, before its append: the
/// record is not served, and its add is failed. The control: the next order, with no failure,
/// puts the record in.
#[cfg(debug_assertions)]
#[test]
fn a_failed_row_refuses_an_acme_record_for_a_retry() {
    use crate::command::acme::{AcmeOutcome, AcmeRecord, acme_id};
    let (_dir, manager, live) = acme_example();
    fail_next(&manager, false);
    let first = acme_id();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    match manager.submit_acme_record(record, first.clone(), NOW + 10) {
        AcmeOutcome::RefusedRetry(reason) => {
            assert!(reason.contains("serial witness"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!serves_challenge(&live));
    assert_eq!(served(&live, "example-test").0, 1);
    let row = manager.control.get(&first).unwrap().unwrap();
    assert_eq!(row.state, tadoru_core::CommandState::Failed);
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    assert_eq!(
        manager.submit_acme_record(record, acme_id(), NOW + 20),
        AcmeOutcome::Applied
    );
    assert!(serves_challenge(&live));
    assert_eq!(served(&live, "example-test").0, 2);
}
