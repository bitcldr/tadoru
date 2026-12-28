//! The word of a change of records and of a merge: for the zone that the request names, and for the
//! zone of the row of its key. Each refused case has a twin that passes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::sync::Arc;

use dns_proto::Name;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::{Authority, Level, Rights, Section, Touched, Word};

use super::tests::{adds, pending, start};
use super::*;
use crate::Payload;
use crate::command::journal::record_change::{CallerId, IdempotencyKey, QuotaScope};
use crate::command::journal::updates::tests::add;
use crate::command::journal::updates::tests::{command as update, generation, journal, serving};

fn on(zones: &[(&str, Level)]) -> Authority {
    let mut rights = Rights::default();
    for (zone, level) in zones {
        rights.add(&Rights::on_zone(Name::from_text(zone).unwrap(), *level));
    }
    Authority::Account {
        rights,
        word: Word::Role,
        read: std::time::Instant::now(),
    }
}

fn section() -> Authority {
    Authority::Account {
        rights: Rights::on_section(Section::Zones, Level::Modify).unwrap(),
        word: Word::Role,
        read: std::time::Instant::now(),
    }
}

const OWN: &[(&str, Level)] = &[("example.test", Level::Modify)];
const OTHER: &[(&str, Level)] = &[("other.test", Level::Modify)];

fn lines(zone: &str, key: &str, word: Authority) -> RecordSubmission {
    sending(zone, key, word, adds(1))
}

/// An add of `h0` in `other.test`, a line that `other-test` takes.
fn add_to_other() -> zone::Lists {
    let mut lists = adds(1);
    let data = dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9));
    let item = zone::Item::new(Name::from_text("h0.other.test.").unwrap(), data);
    lists.add[0].item.item = item;
    lists.add[0].text = String::from("h0.other.test. IN A 192.0.2.9");
    lists
}

fn sending(zone: &str, key: &str, word: Authority, lists: zone::Lists) -> RecordSubmission {
    RecordSubmission::new(
        zone::ZoneId::new(zone).unwrap(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new(key).unwrap(),
        lists,
        None,
        (String::from("op"), word, tadoru_core::Acting::server()),
        QuotaScope::Shared,
    )
    .unwrap()
}

/// The merge of one record into `example-test`, read against its apex.
fn merge(key: &str, word: Authority) -> RecordSubmission {
    RecordSubmission::import(
        zone::ZoneId::new("example-test").unwrap(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new(key).unwrap(),
        (Arc::from("merged 300 IN A 192.0.2.7\n"), false),
        None,
        (String::from("op"), word, tadoru_core::Acting::server()),
        QuotaScope::Shared,
    )
    .read_import(Name::from_text("example.test").unwrap())
    .unwrap()
}

fn answer(manager: &ConfigManager, sent: &RecordSubmission, now: i64) -> RecordChangeAnswer {
    let clock = || UnixSeconds::new(now);
    let zones = manager.zones();
    match zones.submit_record_change(sent, &clock, &|| true, &clock) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

fn status(answer: &RecordChangeAnswer) -> u16 {
    match answer {
        RecordChangeAnswer::Stored(stored) => stored.status,
        other => panic!("not stored: {other:?}"),
    }
}

#[track_caller]
fn lacks(answer: Option<RecordChangeAnswer>, zone: &str) {
    match answer {
        Some(RecordChangeAnswer::NotAllowed { missing }) => {
            let apex = Name::from_text(zone).unwrap();
            assert_eq!(missing, Touched::Zone(apex, Level::Modify));
        }
        other => panic!("a refusal for a right, and not {other:?}"),
    }
}

/// The three ways to the answer of a key: under the lock, before it, and beside a file that does not
/// parse.
fn ways(manager: &ConfigManager, sent: &RecordSubmission, now: i64) -> Vec<RecordChangeAnswer> {
    let at = UnixSeconds::new(now);
    let early = match manager.zones().record_repeat(sent, at) {
        RecordRepeat::Settled(answer) => Some(answer),
        RecordRepeat::Continue => None,
    };
    let beside = manager.zones().record_answer_now(sent, at);
    early
        .into_iter()
        .chain(beside)
        .chain([answer(manager, sent, now)])
        .collect()
}

/// Everything that a refused change leaves alone: the journal, the commands, the rows of the keys, and
/// what the zone owes.
fn state_of(dir: &tempfile::TempDir, manager: &ConfigManager) -> (Vec<u8>, usize, i64, usize) {
    let rows = manager
        .control
        .lock_for_tests()
        .query_row("SELECT count(*) FROM record_changes", [], |row| row.get(0))
        .unwrap();
    (
        std::fs::read(journal(dir)).unwrap_or_default(),
        manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
        rows,
        manager.owed.lock().unwrap().len(),
    )
}

/// The zone `other.test` beside `example.test`.
fn with_other(manager: &ConfigManager) {
    let create = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.replace("example.test", "other.test"),
    };
    let files = vec![
        create("zone.toml", crate::command::tests::ZONE_META),
        create("records.zone", crate::command::tests::ZONE_RECORDS),
    ];
    generation(manager, "add-other", Payload::Batch(files), 90);
}

/// Give `example-test` the name `apex`.
fn rename(manager: &ConfigManager, name: &str, apex: &str) {
    // The zone takes updates, so a rename by hand meets its freeze first, which is no part of these tests.
    crate::command::hand_edit::uncheck_hand_edits();
    let files = [
        ("zone.toml", crate::command::tests::ZONE_META),
        ("records.zone", crate::command::tests::ZONE_RECORDS),
    ];
    let files = files.map(|(file, text)| Payload::ReplaceFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{file}")),
        content: text.replace("example.test", apex),
    });
    generation(manager, name, Payload::Batch(files.into()), 95);
}

/// A change and a merge without the right on the zone write no journal, no command, no row of the key
/// and count nothing. The same key then lands for a caller with the right. Break: ask after the row of
/// a refusal, or only in one of the two.
#[test]
fn a_change_without_the_right_leaves_nothing() {
    let (dir, manager, _live) = serving();
    let before = state_of(&dir, &manager);
    let view = on(&[("example.test", Level::View)]);
    for word in [on(OTHER), view, on(&[])] {
        lacks(
            Some(answer(
                &manager,
                &lines("example-test", "k1", word.clone()),
                100,
            )),
            "example.test",
        );
        lacks(
            Some(answer(&manager, &merge("k2", word), 100)),
            "example.test",
        );
    }
    // A zone that is not there is no secret to keep here: it takes the section, as a new zone does.
    let absent = answer(&manager, &lines("no-zone", "k3", on(OWN)), 100);
    let missing = Touched::Section(Section::Zones, Level::Modify);
    assert_eq!(absent, RecordChangeAnswer::NotAllowed { missing });
    assert_eq!(state_of(&dir, &manager), before);
    assert_eq!(
        status(&answer(&manager, &lines("no-zone", "k3", section()), 100)),
        404
    );
    assert_eq!(
        status(&answer(
            &manager,
            &lines("example-test", "k1", on(OWN)),
            110
        )),
        200
    );
    assert_eq!(status(&answer(&manager, &merge("k2", on(OWN)), 120)), 200);
}

/// A caller who lost the right gets the answer of a key on none of its ways: that of a change that
/// landed, and that of a refusal. Break: leave the question out of one way.
#[test]
fn a_stored_answer_takes_the_right() {
    let (_dir, manager, _live) = serving();
    assert_eq!(
        status(&answer(
            &manager,
            &lines("example-test", "k1", on(OWN)),
            100
        )),
        200
    );
    let frozen = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: format!("enabled = false\n{}", crate::command::tests::ZONE_META),
    };
    generation(&manager, "off", frozen, 105);
    let refused = status(&answer(
        &manager,
        &lines("example-test", "k2", on(OWN)),
        110,
    ));
    assert_eq!(refused, 409);
    for (key, stored) in [("k1", 200), ("k2", 409)] {
        let lost = ways(&manager, &lines("example-test", key, on(OTHER)), 120);
        assert_eq!(lost.len(), 3);
        for answer in lost {
            lacks(Some(answer), "example.test");
        }
        let has = ways(&manager, &lines("example-test", key, on(OWN)), 120);
        assert_eq!(has.iter().map(status).collect::<Vec<_>>(), [stored; 3]);
    }
}

/// One set of keys serves all zones of a caller, so a key can name a change of a zone that the caller
/// lost. The request on another zone gets neither the first answer nor the word that the key is used
/// for other lines. Break: ask for the zone of the request alone.
#[test]
fn a_key_of_another_zone_says_nothing_without_its_right() {
    let (dir, manager, _live) = serving();
    with_other(&manager);
    assert_eq!(
        status(&answer(
            &manager,
            &lines("example-test", "k1", on(OWN)),
            100
        )),
        200
    );
    let before = state_of(&dir, &manager);
    for answer in ways(&manager, &lines("other-test", "k1", on(OTHER)), 110) {
        lacks(Some(answer), "example.test");
    }
    assert_eq!(state_of(&dir, &manager), before);
    // The other way round: the zone of the request is asked before the row of an allowed zone answers.
    for answer in ways(&manager, &lines("other-test", "k1", on(OWN)), 110) {
        lacks(Some(answer), "other.test");
    }
    let both = on(&[
        ("example.test", Level::Modify),
        ("other.test", Level::Modify),
    ]);
    for answer in ways(&manager, &lines("other-test", "k1", both), 110) {
        assert!(
            matches!(answer, RecordChangeAnswer::KeyReused { .. }),
            "{answer:?}"
        );
    }
}

/// The id of a zone can get another name. The row of a key is of the name that its change read. Break:
/// take the name of now for the row.
#[test]
fn a_stored_answer_is_of_the_name_that_the_zone_had() {
    let (_dir, manager, _live) = serving();
    let absent = lines("example-test", "k1", on(&[("new.test", Level::Modify)]));
    generation(
        &manager,
        "off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("enabled = false\n{}", crate::command::tests::ZONE_META),
        },
        80,
    );
    assert_eq!(
        status(&answer(&manager, &lines("example-test", "k1", on(OWN)), 90)),
        409
    );
    rename(&manager, "rename", "new.test");
    for answer in ways(&manager, &absent, 110) {
        lacks(Some(answer), "example.test");
    }
    let both = on(&[("example.test", Level::Modify), ("new.test", Level::Modify)]);
    for answer in ways(&manager, &lines("example-test", "k1", both), 110) {
        assert_eq!(status(&answer), 409);
    }
}

/// The ways to a row under the lock: a row that another writer of the ledger starts after the lookup
/// before the lock, one that it starts right before the admission of a change that would land, and one
/// right before the row of a refusal.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Late {
    Lookup,
    Admission,
    Refusal,
}

/// A pending row holds its zone where a repeat meets it under the lock. A request without the right on
/// the zone of the row holds nothing and hears nothing of it, whatever way led to the row. The twin gets
/// `key-reused`, and the zone is held. Break: hold the zone before the question, or ask in one way.
#[cfg(debug_assertions)]
#[test]
fn a_pending_row_is_not_held_for_a_refused_request() {
    let both = on(&[
        ("example.test", Level::Modify),
        ("other.test", Level::Modify),
    ]);
    for late in [Late::Lookup, Late::Admission, Late::Refusal] {
        for (word, allowed) in [(on(OTHER), false), (both.clone(), true)] {
            let (_dir, manager, _live) = serving();
            with_other(&manager);
            let first = || lines("example-test", "k1", Authority::Socket);
            if late != Late::Lookup {
                BEFORE_ADMISSION.with(|hook| {
                    let first = first();
                    *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                        start(manager, &first, 100, |_| pending());
                    }));
                });
            }
            let reads = Cell::new(0);
            // The second read of the clock comes under the lock, before its lookup.
            let clock = || {
                reads.set(reads.get() + 1);
                if late == Late::Lookup && reads.get() == 2 {
                    start(&manager, &first(), 100, |_| pending());
                }
                UnixSeconds::new(100)
            };
            // A line of another zone is a refusal of the change.
            let lists = match late {
                Late::Refusal => adds(1),
                Late::Lookup | Late::Admission => add_to_other(),
            };
            let sent = sending("other-test", "k1", word, lists);
            let zones = manager.zones();
            let outcome = zones.submit_record_change(&sent, &clock, &|| true, &clock);
            let RecordChangeOutcome::Answered(answer) = outcome else {
                panic!("abandoned");
            };
            let held = manager.owed.lock().unwrap().len();
            match allowed {
                true => {
                    let reused = matches!(answer, RecordChangeAnswer::KeyReused { .. });
                    assert!(reused, "{late:?} {answer:?}");
                    assert_eq!(held, 1, "{late:?}");
                }
                false => {
                    lacks(Some(answer), "example.test");
                    assert_eq!(held, 0, "{late:?}");
                }
            }
        }
    }
}

/// A key is answered for a day, and the files of a revision go after ten later ones. A caller with the
/// right on the zone alone gets the answer still, because the record says that the zone kept its name.
/// Where the settings of the zone changed since, nobody can say so, and it takes the section. Break: go
/// by the files of the revision alone.
#[test]
fn a_stored_answer_outlives_the_files_of_its_revision() {
    let (_dir, manager, _live) = serving();
    let change = |word| lines("example-test", "k1", word);
    assert_eq!(status(&answer(&manager, &change(on(OWN)), 100)), 200);
    let later = |from: i64| {
        for count in from..from + 14 {
            let text = format!("# {count}\n");
            let payload = crate::command::tests::replace("clients.toml", &text);
            generation(&manager, &format!("later-{count}"), payload, 110 + count);
        }
    };
    later(0);
    for answer in ways(&manager, &change(on(OWN)), 200) {
        assert_eq!(status(&answer), 200);
    }
    for answer in ways(&manager, &change(on(OTHER)), 200) {
        lacks(Some(answer), "example.test");
    }
    crate::command::hand_edit::uncheck_hand_edits();
    let meta = format!("# changed\n{}", crate::command::tests::ZONE_META);
    let settings = crate::command::tests::replace("zones/example-test/zone.toml", &meta);
    generation(&manager, "settings", settings, 210);
    later(20);
    let missing = Touched::Section(Section::Zones, Level::Modify);
    for answer in ways(&manager, &change(on(OWN)), 300) {
        let wanted = RecordChangeAnswer::NotAllowed {
            missing: missing.clone(),
        };
        assert_eq!(answer, wanted);
    }
    for answer in ways(&manager, &change(section()), 300) {
        assert_eq!(status(&answer), 200);
    }
}

/// The name of the zone moves while the request is on its way to the lock: the name under the lock
/// decides, both ways. Break: ask before the lock alone.
#[test]
fn the_name_under_the_lock_decides() {
    for (word, lands) in [
        (on(OWN), false),
        (
            on(&[("example.test", Level::Modify), ("new.test", Level::Modify)]),
            true,
        ),
    ] {
        let (_dir, manager, _live) = serving();
        let renamed = Cell::new(false);
        // The first read of the clock is that of the lookup before the lock, after the first question.
        let clock = || {
            if !renamed.replace(true) {
                rename(&manager, "rename", "new.test");
            }
            UnixSeconds::new(100)
        };
        let sent = lines("example-test", "k1", word);
        let outcome = manager
            .zones()
            .submit_record_change(&sent, &clock, &|| true, &clock);
        let RecordChangeOutcome::Answered(answer) = outcome else {
            panic!("abandoned");
        };
        match lands {
            // The lines are outside the zone of the new name, which the zone says once it is asked.
            true => assert_eq!(status(&answer), 422),
            false => lacks(Some(answer), "new.test"),
        }
    }
}

/// A dynamic update and the word of the kernel need no right on the zone. Break: ask every origin.
#[test]
fn the_server_and_the_kernel_change_records_as_before() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("h", 1)), UnixSeconds::new(100))
        .unwrap();
    let kernel = lines("example-test", "k1", Authority::Socket);
    assert_eq!(status(&answer(&manager, &kernel, 110)), 200);
    let operator = lines("example-test", "k2", section());
    assert_eq!(status(&answer(&manager, &operator, 120)), 200);
}

/// A change of records whose rights are 20 seconds old writes nothing, and its key is free after it. One
/// that has the lock in time lands, though its rights get older than that under the lock. Break: leave
/// the comparison out, or compare again at a later step.
#[test]
fn a_change_of_records_can_come_too_late() {
    let (dir, manager, _live) = serving();
    let word = |seconds| {
        let apex = Name::from_text("example.test").unwrap();
        let age = std::time::Duration::from_secs(seconds);
        Authority::Account {
            rights: Rights::on_zone(apex, Level::Modify),
            word: Word::Role,
            read: std::time::Instant::now().checked_sub(age).unwrap(),
        }
    };
    let before = state_of(&dir, &manager);
    let late = answer(&manager, &lines("example-test", "k1", word(20)), 200);
    let RecordChangeAnswer::Again {
        status: 503, rule, ..
    } = late
    else {
        panic!("{late:?}");
    };
    assert_eq!(rule, Some("out-of-time"));
    assert_eq!(state_of(&dir, &manager), before);
    // The wait for the lock counts.
    let (held, holds) = std::sync::mpsc::channel();
    let waited = std::thread::scope(|scope| {
        let manager = &manager;
        scope.spawn(move || {
            let _applying = manager.hold_applying().unwrap();
            held.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2100));
        });
        holds.recv().unwrap();
        answer(manager, &lines("example-test", "k1", word(18)), 200)
    });
    assert!(
        matches!(
            waited,
            RecordChangeAnswer::Again {
                rule: Some("out-of-time"),
                ..
            }
        ),
        "{waited:?}"
    );
    assert_eq!(state_of(&dir, &manager), before);

    let slow = lines("example-test", "k1", word(18));
    // The second read of the clock is the first one under the lock, before anything of the change.
    let reads = std::cell::Cell::new(0);
    let clock = || {
        reads.set(reads.get() + 1);
        if reads.get() == 2 {
            std::thread::sleep(std::time::Duration::from_millis(2100));
        }
        UnixSeconds::new(210)
    };
    let zones = manager.zones();
    let outcome = zones.submit_record_change(&slow, &clock, &|| true, &clock);
    let RecordChangeOutcome::Answered(landed) = outcome else {
        panic!("abandoned");
    };
    let now = std::time::Instant::now();
    assert!(slow.by().1.is_past(crate::RIGHTS_LAST, now));
    assert!(reads.get() >= 2);
    assert_eq!(self::status(&landed), 200);
    // The repeat gets the first answer, however old its rights are.
    let again = answer(&manager, &lines("example-test", "k1", word(20)), 220);
    assert_eq!(self::status(&again), 200);
}
