//! The journal writers against the serial witness.

use super::generation::manager_rows;
use super::thaws::frames_of;
use super::*;
use crate::command::journal::updates::UpdateFailed;
use crate::command::journal::updates::tests::update;
use dns_proto::Serial;

/// `example-test` at `example.test`, at serial 1, with its row at 1, after a start.
pub(super) fn example() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(
        row(&manager_rows(&manager), "example.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(1), Serial::new(1)))
    );
    (dir, manager, live)
}

/// Make the next write of the witness of `manager` fail, after its commit where `committed`.
#[cfg(debug_assertions)]
pub(super) fn fail_next(manager: &ConfigManager, committed: bool) {
    let witness = manager.witness_lock();
    let store = &witness.as_ref().unwrap().store;
    match committed {
        true => store.fail_next_write_after_commit(),
        false => store.fail_next_write(),
    }
}

/// The serial of the row of `example.test` in the store of `manager`.
fn row_serial(manager: &ConfigManager) -> Option<u32> {
    row(&manager_rows(manager), "example.test").map(|row| row.serial.value())
}

/// Whether `live` serves the A record of `label.example.test`.
#[cfg(debug_assertions)]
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
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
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
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 20))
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
        let answered = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10));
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
        let (moved, written) = manager.locked_for_tests(|locked| {
            locked
                .judge_writer(&before, sent, scheme, (NOW, NOW))
                .unwrap()
        });
        let expected = if ahead { 4 } else { 2 };
        assert_eq!(moved.zone.soa().serial, expected, "ahead: {ahead}");
        let moved_past = ahead.then(|| crate::command::witness::writer::Moved {
            apex: dns_proto::Name::from_text("example.test").unwrap(),
            from: Serial::new(1),
            witness: Serial::new(3),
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

/// An SOA that an update sends past the bound gets the serial after the row, where that has room
/// (RFC 2136 section 3.6). The zone serves 1000, and the row holds F = 1 and W =
/// 1000. An SOA sent at 1000 + 2^31 - 500 is ahead of the row and past the bound, and the change
/// serves 1001, with no line of a move past the row. The control: an SOA sent at
/// 1000 + 2^31 - 1500, inside the bound, serves as sent.
#[test]
fn a_sent_serial_past_the_bound_gets_the_serial_after_the_row() {
    const HALF: u32 = 1 << 31;
    for (sent, expected) in [
        (1000 + HALF - 500, 1001),
        (1000 + HALF - 1500, 1000 + HALF - 1500),
    ] {
        let (_dir, manager, _live) = example();
        let before = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            dns_proto::Name::from_text("example.test").unwrap(),
            &crate::command::tests::ZONE_RECORDS.replace("( 1 3600", "( 1000 3600"),
        )
        .unwrap();
        set_row(&manager, (1, 1000), before.digest().octets());
        let scheme = zone::SerialScheme::Increment;
        let at = super::super::gate::system_time(NOW);
        let change = before.update(&sends_soa(sent), scheme, at).unwrap();
        assert_eq!(change.zone.soa().serial, sent);
        let (moved, written) = manager.locked_for_tests(|locked| {
            locked
                .judge_writer(&before, change, scheme, (NOW, NOW))
                .unwrap()
        });
        assert_eq!(moved.zone.soa().serial, expected, "sent {sent}");
        assert!(
            matches!(&written, Written::Row { row, moved: None } if row.serial == expected),
            "{written:?}"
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
/// writes no row. `example-test` with `[update.aging]` takes a timed add of `t` at serial 2, which
/// the row holds, and then a repeat add of `t` eight days later, past the no-refresh interval,
/// which moves its time alone. The control: an update of the same zone that adds a record moves the
/// serial to 3 and gives its row.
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
        .update_aged(
            &add("t", 9),
            scheme,
            at(NOW),
            reading(NOW),
            &zone::Sender::new(sender, zone::Transport::Stream),
        )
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
            &zone::Sender::new(sender, zone::Transport::Stream),
        )
        .unwrap();
    assert_eq!(refreshed.zone.soa().serial, 2);
    assert!(!refreshed.change.is_empty());
    let (kept, written) = manager.locked_for_tests(|locked| {
        locked
            .judge_writer(&timed, refreshed, scheme, (later, later))
            .unwrap()
    });
    assert_eq!(written, Written::Same);
    assert_eq!(kept.zone.soa().serial, 2);
    let changed = timed.update(&add("u", 7), scheme, at(later)).unwrap();
    let (moved, written) = manager.locked_for_tests(|locked| {
        locked
            .judge_writer(&timed, changed, scheme, (later, later))
            .unwrap()
    });
    assert_eq!(moved.zone.soa().serial, 3);
    assert!(
        matches!(&written, Written::Row { row, moved: None } if row.serial == 3),
        "{written:?}"
    );
}

/// A change of notes alone keeps its serial, and judges `Same`: the digest leaves the notes out,
/// so it serves no new content and writes no row. `example-test` takes a note
/// of `ns` at serial 1, which the row holds, in a frame that `Transaction::change` writes from the
/// change. The control: an update of the same zone that adds a record moves the serial to 2 and
/// gives its row. Break: hash the comment of each record into `Zone::transferable`, and the
/// change keeps its serial with another digest, which the writer refuses.
#[test]
fn a_change_of_notes_alone_judges_same() {
    let (_dir, manager, live) = example();
    let base = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap()
        .clone();
    let name = dns_proto::Name::from_text("ns.example.test").unwrap();
    let record = base
        .holds()
        .find(|record| record.name == name)
        .unwrap()
        .clone();
    let noted = zone::journal::Noted {
        record: record.clone(),
        notes: zone::Notes::new(zone::RecordComment::new("the server"), None),
    };
    let change = zone::Change::default().with_notes(vec![noted]).unwrap();
    let serial = base.soa().serial;
    let frame =
        zone::journal::Transaction::change(1, (serial, serial), 1, [0; 16], &change).unwrap();
    let zone = base.replay(&frame).unwrap();
    assert_eq!(
        zone.comment_of(&record).map(|c| c.as_str()),
        Some("the server")
    );
    let scheme = zone::SerialScheme::Increment;
    let (kept, written) = manager.locked_for_tests(|locked| {
        locked
            .judge_writer(&base, zone::Applied { zone, change }, scheme, (NOW, NOW))
            .unwrap()
    });
    assert_eq!(written, Written::Same);
    assert_eq!(kept.zone.soa().serial, 1);
    let at = super::super::gate::system_time(NOW);
    let changed = base.update(&add("u", 7), scheme, at).unwrap();
    let (moved, written) = manager.locked_for_tests(|locked| {
        locked
            .judge_writer(&base, changed, scheme, (NOW, NOW))
            .unwrap()
    });
    assert_eq!(moved.zone.soa().serial, 2);
    assert!(
        matches!(&written, Written::Row { row, moved: None } if row.serial == 2),
        "{written:?}"
    );
}

/// The row of `example.test` in the memory of `manager`: F, W, and the digest `digest`. A history
/// that an earlier writer found spent is a mark of the row it had, so it goes too.
fn set_row(manager: &ConfigManager, (first, serial): (u32, u32), digest: [u8; 32]) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let apex = wire("example.test");
    held.spent.remove(&apex);
    let mut row = held.rows.get(&apex).unwrap().clone();
    row.first = Serial::new(first);
    row.serial = Serial::new(serial);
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
        match manager.locked_for_tests(|locked| {
            locked.judge_writer(&before, candidate(), scheme, (NOW, NOW))
        }) {
            Ok((moved, Written::Row { row, .. })) => {
                let to = moved.zone.soa().serial;
                assert!(to.is_ahead_of(Serial::new(c)), "{c} {first} {serial} {to}");
                assert!(
                    to.is_ahead_of(Serial::new(serial)),
                    "{c} {first} {serial} {to}"
                );
                assert!(inside(to.value()), "{c} {first} {serial} {to}");
                assert_eq!((row.first, row.serial), (Serial::new(first), to));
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
    sent: &crate::command::journal::record_change::RecordSubmission,
    now: i64,
) -> crate::command::journal::record_submit::RecordChangeAnswer {
    match manager
        .zones()
        .submit_record_change(sent, &|| UnixSeconds::new(now), &|| true, &|| {
            UnixSeconds::new(now)
        }) {
        crate::command::journal::record_submit::RecordChangeOutcome::Answered(answer) => answer,
        crate::command::journal::record_submit::RecordChangeOutcome::Abandoned => {
            panic!("abandoned")
        }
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
    use crate::command::journal::record_submit::RecordChangeAnswer;
    use crate::command::journal::record_submit::tests::{adds, landed, submission, submission_of};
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
#[cfg(debug_assertions)]
fn acme_example() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "acme-node",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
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
#[cfg(debug_assertions)]
const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

/// Whether `live` serves a TXT record at the owner of the challenge of `example.test`.
#[cfg(debug_assertions)]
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
    use crate::command::journal::acme::AcmeRecord;
    use tadoru_core::acme::{AcmeOutcome, acme_id};
    for committed in [true, false] {
        let (_dir, manager, live) = acme_example();
        fail_next(&manager, committed);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
            .unwrap_err();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        assert_eq!(
            manager
                .zones()
                .submit_acme_record(record, acme_id(), UnixSeconds::new(NOW + 20)),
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
    use crate::command::journal::acme::AcmeRecord;
    use tadoru_core::acme::{AcmeOutcome, acme_id};
    let (_dir, manager, live) = acme_example();
    fail_next(&manager, false);
    let first = acme_id();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    match manager
        .zones()
        .submit_acme_record(record, first.clone(), UnixSeconds::new(NOW + 10))
    {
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
        manager
            .zones()
            .submit_acme_record(record, acme_id(), UnixSeconds::new(NOW + 20)),
        AcmeOutcome::Applied
    );
    assert!(serves_challenge(&live));
    assert_eq!(served(&live, "example-test").0, 2);
}

/// The id of `example-test`.
#[cfg(debug_assertions)]
fn example_id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// A writer whose history has no next serial inside the bound stops its zone with `witness-bound`.
/// `example.test` has F = 1 and serves 1, and a restore raises its row to the last serial,
/// F + 2^31 - 1. An update is then refused with SERVFAIL, the zone serves nothing, its reason names
/// the reset, and no journal is made. The control: a row at F + 2^31 - 2, and the update serves the
/// last serial.
///
/// The stop logs the line of a stop at the bound, with its fields: the zone, the apex,
/// the first serial 1, the serial of the row 2^31, whose next serial passes the bound, and the
/// reset as the way out. The control logs no such line.
#[test]
fn a_writer_at_the_end_of_its_history_stops_its_zone() {
    const LAST: u32 = 1 << 31;
    for last in [true, false] {
        let (dir, manager, live) = example();
        let edited = if last { LAST } else { LAST - 1 };
        super::thaws::raise_row(&manager, "example.test", edited);
        assert_eq!(row_serial(&manager), Some(edited));
        let (dispatch, logs) = crate::testing::capture();
        let answered = tracing::dispatcher::with_default(&dispatch, || {
            manager
                .zones()
                .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 20))
        });
        let lines = super::bound_lines(&logs());
        assert_eq!(lines.len(), usize::from(last), "{lines:?}");
        match last {
            true => {
                super::holds_fields(
                    &lines[0],
                    &[
                        "zone=example-test",
                        "apex=example.test.",
                        "first=1",
                        "serial=2147483648",
                        "way_out=stop the server, and run `tadoru zone witness reset example.test.`",
                    ],
                );
                let refused = answered.unwrap_err();
                assert_eq!(refused.rcode(), dns_proto::Rcode::SERVFAIL);
                let reason = refused.to_string();
                assert!(reason.starts_with("witness-bound: "), "{reason}");
                assert!(
                    reason.contains("tadoru zone witness reset example.test"),
                    "{reason}"
                );
                assert_eq!(stop_in(&live, "example-test"), Some(Some(reason)));
                assert!(!crate::command::journal::updates::tests::journal(&dir).exists());
                assert_eq!(row_serial(&manager), Some(LAST));
            }
            false => {
                answered.unwrap();
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(served(&live, "example-test").0, LAST);
                assert_eq!(row_serial(&manager), Some(LAST));
            }
        }
    }
}

/// A clock of `unixtime` that jumps past the bound gives a writer the serial after the row. With
/// F = 1, W = 1000 and the zone at 1, an update at the clock 1 + 2^31 + 10 serves 1001: the clock
/// is not ahead of the zone, so the scheme gives 2, behind the row, and the move past the row takes
/// W + 1, since the clock past W lies past the bound. The control: at the clock 1 + 2^31 - 10,
/// inside the bound, the update serves the clock.
#[test]
fn a_clock_past_the_bound_gives_a_writer_the_serial_after_the_row() {
    let (_dir, manager, live) = example();
    generation(
        &manager,
        "unixtime",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: crate::command::tests::ZONE_META.replace(
                "kind = \"primary\"\n",
                "kind = \"primary\"\nserial = \"unixtime\"\n",
            ),
        },
        NOW + 10,
    );
    super::thaws::raise_row(&manager, "example.test", 1000);
    let jumped: i64 = 1 + (1 << 31) + 10;
    manager
        .zones()
        .submit_update_while(
            command("u1", add("a", 1)),
            UnixSeconds::new(NOW + 20),
            crate::Client::OF_THE_SERVER,
            &|| UnixSeconds::new(jumped),
        )
        .unwrap();
    assert_eq!(served(&live, "example-test").0, 1001);
    assert_eq!(row_serial(&manager), Some(1001));
    let inside: i64 = 1 + (1 << 31) - 10;
    manager
        .zones()
        .submit_update_while(
            command("u2", add("b", 2)),
            UnixSeconds::new(NOW + 30),
            crate::Client::OF_THE_SERVER,
            &|| UnixSeconds::new(inside),
        )
        .unwrap();
    assert_eq!(served(&live, "example-test").0, 2_147_483_639);
}

/// A row out of reach of one frame from the zone stops it for as long as the process runs, with a
/// reason that names a restart. No real path leaves a row there while its zone serves: the test
/// sets it in the memory of the process, with F = 101 and W = 2^31, while the zone serves 1. The
/// update is refused with SERVFAIL. The control: a row at 6, and the update serves 7.
#[test]
fn a_row_out_of_reach_stops_its_zone_and_names_a_restart() {
    for far in [true, false] {
        let (_dir, manager, live) = example();
        match far {
            true => set_row(&manager, (101, 1 << 31), [0xab; 32]),
            false => set_row(&manager, (1, 6), [0xab; 32]),
        }
        let answered = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 20));
        match far {
            true => {
                let reason = answered.unwrap_err().to_string();
                assert!(reason.starts_with("witness: "), "{reason}");
                assert!(reason.contains("Restart the server"), "{reason}");
                assert_eq!(stop_in(&live, "example-test"), Some(Some(reason)));
            }
            false => {
                answered.unwrap();
                assert_eq!(served(&live, "example-test").0, 7);
            }
        }
    }
}

/// A crash between the row of an update and its append costs one serial and no more. The next
/// start finds the zone at 1 behind its row at 2, holds it in a wait, and its move serves 3. The
/// command settles failed, as its change is not in the journal. The control: a crash after the
/// append, where the next start serves 2 with no move, and the command is activated.
#[test]
fn a_crash_between_the_row_and_the_append_costs_one_serial() {
    use crate::command::witness::hooks::WRITER_CRASH;
    use crate::command::witness::writer::WriterCrash;
    for step in [WriterCrash::Row, WriterCrash::Append] {
        let (dir, manager, _live) = example();
        WRITER_CRASH.with(|crash| crash.set(Some(step)));
        let crashed = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10));
        WRITER_CRASH.with(|crash| crash.set(None));
        assert!(
            matches!(crashed, Err(UpdateFailed::Abandoned)),
            "{crashed:?}"
        );
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let state = |manager: &ConfigManager| {
            manager
                .control
                .get(&crate::command::tests::id("u1"))
                .unwrap()
                .unwrap()
                .state
        };
        match step {
            WriterCrash::Row => {
                assert!(stop_in(&live, "example-test").unwrap().is_some());
                let moved = manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(NOW + 110));
                assert!(
                    matches!(
                        moved.as_slice(),
                        [(_, MoveOutcome::Moved { from, to, .. })] if *from == 1 && *to == 3
                    ),
                    "{moved:?}"
                );
                assert_eq!(served(&live, "example-test").0, 3);
                assert_eq!(row_serial(&manager), Some(3));
                assert_eq!(changes(&dir), [(1, 3)]);
                assert_eq!(state(&manager), tadoru_core::CommandState::Failed);
            }
            WriterCrash::Append => {
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(
                    manager
                        .witness()
                        .run_serial_moves(UnixSeconds::new(NOW + 110)),
                    []
                );
                assert_eq!(served(&live, "example-test").0, 2);
                assert_eq!(row_serial(&manager), Some(2));
                assert_eq!(state(&manager), tadoru_core::CommandState::Activated);
            }
        }
    }
}

/// The same for a change of records: a crash after its row and before its pending row costs one
/// serial, and the same key lands after the move. The control: a crash after the append, where the
/// recovery of the next start applies the change at 2, with no move.
#[test]
fn a_crash_of_a_change_between_its_row_and_its_append_costs_one_serial() {
    use crate::command::journal::record_submit::tests::{landed, submission};
    use crate::command::journal::record_submit::{CRASH_AFTER, LandStep};
    for step in [LandStep::SerialWitness, LandStep::Append] {
        let (dir, manager, _live) = example();
        let sent = submission("example-test", "k1", None, "op");
        CRASH_AFTER.with(|crash| crash.set(Some(step)));
        let crashed = answer(&manager, &sent, NOW + 10);
        CRASH_AFTER.with(|crash| crash.set(None));
        assert!(!landed(&crashed), "{crashed:?}");
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        match step {
            LandStep::SerialWitness => {
                let moved = manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(NOW + 110));
                assert!(
                    matches!(
                        moved.as_slice(),
                        [(_, MoveOutcome::Moved { from, to, .. })] if *from == 1 && *to == 3
                    ),
                    "{moved:?}"
                );
                let again = answer(&manager, &sent, NOW + 120);
                assert!(landed(&again), "{again:?}");
                assert_eq!(served(&live, "example-test").0, 4);
                assert_eq!(row_serial(&manager), Some(4));
            }
            _ => {
                assert_eq!(
                    manager
                        .witness()
                        .run_serial_moves(UnixSeconds::new(NOW + 110)),
                    []
                );
                assert_eq!(served(&live, "example-test").0, 2);
                assert_eq!(row_serial(&manager), Some(2));
            }
        }
    }
}

/// A failed write whose rows do not read back stops the zone of the writer, as nothing then says
/// which serial it served last. The control: the same failed write whose rows read back leaves the
/// zone serving.
#[cfg(debug_assertions)]
#[test]
fn a_row_that_does_not_read_back_stops_its_zone() {
    for reads in [true, false] {
        let (_dir, manager, live) = example();
        fail_next(&manager, true);
        if !reads {
            manager
                .witness_lock()
                .as_ref()
                .unwrap()
                .store
                .fail_next_read();
        }
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
            .unwrap_err();
        match reads {
            true => assert_eq!(stop_in(&live, "example-test"), Some(None)),
            false => {
                let reason = stop_in(&live, "example-test").flatten().unwrap();
                assert!(
                    reason.starts_with(
                        "witness: a write of the serial witness failed, and its rows did not \
                         read back"
                    ),
                    "{reason}"
                );
            }
        }
    }
}

/// The same for a generation, whose zones of the batch stop. The control is
/// `a_write_that_fails_after_its_commit_reads_its_rows_back`, whose rows read back.
#[cfg(debug_assertions)]
#[test]
fn a_generation_whose_rows_do_not_read_back_stops_its_zones() {
    use super::generation::{records_at, replaced, running};
    let (_dir, manager, live) = running(1);
    {
        let witness = manager.witness_lock();
        let store = &witness.as_ref().unwrap().store;
        store.fail_next_write_after_commit();
        store.fail_next_read();
    }
    let refused = manager.submit(
        crate::command::tests::command("edit", replaced(records_at("lab.test", 5, 9))),
        UnixSeconds::new(NOW + 10),
    );
    assert!(refused.is_err(), "{refused:?}");
    let reason = stop_in(&live, "lab-test").flatten().unwrap();
    assert!(reason.contains("did not read back"), "{reason}");
}

/// A checkpoint that builds the zone that serves keeps a row that lies ahead of it. Update `u1`
/// serves 2. Update `u2`, whose row commits and fails, leaves the row at 3. A checkpoint by hand
/// then lands, writes no row, and the zone serves 2. The next update serves 4. The control: with no
/// `u2`, the checkpoint lands with the row at 2, and the next update serves 3.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_keeps_a_row_ahead_of_what_it_serves() {
    for ahead in [true, false] {
        let (_dir, manager, live) = example();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
            .unwrap();
        if ahead {
            fail_next(&manager, true);
            manager
                .zones()
                .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 20))
                .unwrap_err();
        }
        let row = if ahead { 3 } else { 2 };
        assert_eq!(row_serial(&manager), Some(row));
        manager
            .zones()
            .checkpoint(
                &example_id(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(NOW + 30),
            )
            .unwrap();
        assert_eq!(served(&live, "example-test").0, 2);
        assert_eq!(row_serial(&manager), Some(row));
        manager
            .zones()
            .submit_update(command("u3", add("c", 3)), UnixSeconds::new(NOW + 40))
            .unwrap();
        assert_eq!(served(&live, "example-test").0, row + 1, "ahead: {ahead}");
    }
}

/// The records of `example.test` at `serial` with the record `a` that `add("a", 1)` adds, as a
/// file writes them.
pub(super) fn records_with_a(serial: u32) -> String {
    format!(
        "{}a 300 IN A 192.0.2.1\n",
        crate::command::tests::ZONE_RECORDS.replace("( 1 3600", &format!("( {serial} 3600"))
    )
}

/// The stop of a spent history holds the apex, whichever zone serves it, and not the id of the zone
/// that met it. `example-test` reaches the last serial F + 2^31 - 1 with the record `a`, and the
/// next update stops it. A generation deletes it and makes `b-test` at the same apex, with the same
/// records at the same serial, which the row names: `b-test` stays stopped with `witness-bound`,
/// though its judgment alone gives `Same`. A generation then makes a zone with the id
/// `example-test` at `other.test`, and it serves: the id does not carry the stop. The control: with
/// no spent history, `b-test` at the same apex and serial serves.
#[test]
fn a_spent_history_stops_whichever_zone_serves_its_apex() {
    const LAST: u32 = 1 << 31;
    for spent in [true, false] {
        let (_dir, manager, live) = example();
        super::thaws::raise_row(&manager, "example.test", LAST - 1);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
            .unwrap();
        assert_eq!(served(&live, "example-test").0, LAST);
        if spent {
            manager
                .zones()
                .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 20))
                .unwrap_err();
        }
        let file = |id: &str, name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
            content,
        };
        let gone = |id: &str, name: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        };
        generation(
            &manager,
            "b-at-x",
            Payload::Batch(vec![
                gone("example-test", "zone.toml"),
                gone("example-test", "records.zone"),
                file(
                    "b-test",
                    "zone.toml",
                    String::from("name = \"example.test\"\nkind = \"primary\"\n"),
                ),
                file("b-test", "records.zone", records_with_a(LAST)),
            ]),
            NOW + 30,
        );
        let stop = stop_in(&live, "b-test").unwrap();
        match spent {
            true => assert!(
                stop.as_deref()
                    .is_some_and(|reason| reason.starts_with("witness-bound: ")),
                "{stop:?}"
            ),
            false => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "b-test").0, LAST);
            }
        }
        generation(
            &manager,
            "old-id-elsewhere",
            Payload::Batch(vec![
                file(
                    "example-test",
                    "zone.toml",
                    String::from("name = \"other.test\"\nkind = \"primary\"\n"),
                ),
                file(
                    "example-test",
                    "records.zone",
                    super::generation::records_at("other.test", 7, 9),
                ),
            ]),
            NOW + 40,
        );
        assert_eq!(stop_in(&live, "example-test"), Some(None), "spent: {spent}");
        assert_eq!(served(&live, "example-test").0, 7);
    }
}

/// With the row at the zone, C = W = 1000 and F = 1, a clock of `unixtime` past the bound reaches
/// the bound arm of the judgment: the scheme gives the clock, which is ahead of the zone and of the
/// row and past the bound, so the change takes W + 1, 1001, with no line of a move past the row.
/// The control: a clock inside the bound serves as the scheme gives it.
#[test]
fn a_clock_past_the_bound_at_the_row_takes_the_serial_after_it() {
    let (_dir, manager, _live) = example();
    let before = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test").unwrap(),
        &crate::command::tests::ZONE_RECORDS.replace("( 1 3600", "( 1000 3600"),
    )
    .unwrap();
    set_row(&manager, (1, 1000), before.digest().octets());
    let scheme = zone::SerialScheme::UnixTime;
    for (clock, expected) in [
        (1 + (1_i64 << 31) + 10, 1001),
        (1 + (1_i64 << 31) - 10, 2_147_483_639),
    ] {
        let at = super::super::gate::system_time(clock);
        let change = before.update(&add("a", 1), scheme, at).unwrap();
        assert_eq!(i64::from(change.zone.soa().serial.value()), clock);
        let (moved, written) = manager.locked_for_tests(|locked| {
            locked
                .judge_writer(&before, change, scheme, (clock, NOW))
                .unwrap()
        });
        assert_eq!(moved.zone.soa().serial, expected, "clock {clock}");
        assert!(
            matches!(&written, Written::Row { row, moved: None } if row.serial == expected),
            "{written:?}"
        );
    }
}
