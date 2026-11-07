//! The frames of aging (ADR-156), as this build replays them (A1a1 and A1a3 of
//! `09-authoritative-zones/10-dynamic-updates-later.md`).
//!
//! The writer of this build writes a time only where a change carries one (`Change.times`), which
//! is a carry through a replacement since A1a4. The frames of [`written`] come from that writer and
//! changes that carry no time, from a zone whose file marks a record. The frames of aging that no
//! writer of this build writes are made by hand: a time on an add, a change of times alone at an
//! equal serial, a time on a turn on, an add off, the SOA and a record held off.
//!
//! A build before A1a3 stopped a zone at each frame of aging, by point 4 of ADR-156, and A1a1 held
//! it: a time set alone, a time set and one cleared, a change with a time set, and a time on a turn
//! on, an add off, the SOA, a record held off or out of range gave `Refreshed`. A time cleared
//! alone and a removal at an equal serial gave `SerialNotAhead`, and a change that clears the time
//! of a kept record gave `Held`. This build replays each by the rules of aging, and the expected
//! times of each case are written out as literal lists, never computed by the code under test.

use std::num::NonZeroU64;

use super::*;

/// A zone whose file marks `www` and `alias` with a time, and holds `old` turned off.
const MARKED: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                      ns IN A 192.0.2.1\n\
                      www 60 IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n\
                      alias 60 IN CNAME mail ;refreshed=2026-10-01T00:00:00Z\n\
                      ;off old 60 IN A 192.0.2.9\nmail IN A 192.0.2.25\n";

/// The time of the marks of [`MARKED`], 2026-10-01T00:00:00Z.
const MARKED_AT: u64 = 1_790_812_800;

fn marked() -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        MARKED,
    )
    .unwrap()
}

/// A time that a mark can hold: 2026-09-21T13:46:40Z.
fn time() -> Option<NonZeroU64> {
    NonZeroU64::new(1_790_000_000)
}

/// An add of the one record of `line`, as `how`, with `refreshed`.
fn add(line: &str, refreshed: Option<NonZeroU64>, how: Addition) -> Added {
    Added {
        record: record(line),
        refreshed,
        how,
    }
}

/// A change of times alone on `zone`: a frame at its serial that adds `added`, and removes nothing.
fn times_alone(zone: &Zone, added: Vec<Added>) -> Transaction {
    let serial = zone.soa().serial;
    Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: serial,
        serial_after: serial,
        time: 1,
        command: [0; 16],
        removed: Vec::new(),
        added,
        noted: Vec::new(),
    }
}

/// The times of `zone`: one `owner type data time` for each timed record, in canonical order.
fn times(zone: &Zone) -> Vec<String> {
    zone.times()
        .into_iter()
        .map(|(record, time)| {
            format!(
                "{} {} {} {}",
                record.name.to_string().to_ascii_lowercase(),
                record.record_type(),
                record.rdata,
                time.get()
            )
        })
        .collect()
}

fn www_at(time: u64) -> String {
    format!("www.home.arpa. A 192.0.2.80 {time}")
}

fn alias_at(time: u64) -> String {
    format!("alias.home.arpa. CNAME mail.home.arpa. {time}")
}

/// What a frame gives: the times of the zone after it, or the error that stops it.
#[derive(Debug)]
enum Want {
    Times(Vec<String>),
    Error(ReplayError),
}

/// The frames that this build's writer writes from [`marked`] for changes that carry no time, one
/// for each way a record changes, each with the times after it. A removal, a turn off, a new
/// lifetime, another case of the owner, another case of a name in the data and a delete and an add
/// of the same record each remove a marked record and add none with a time, so its time goes. A
/// frame of a build before A1a4 is such a frame, and it replays as static. A turn on, an add off
/// and the SOA alone keep the times.
fn written() -> Vec<(&'static str, Transaction, Vec<String>)> {
    let zone = marked();
    let (www, old) = (
        record("www 60 IN A 192.0.2.80"),
        record("old 60 IN A 192.0.2.9"),
    );
    let both = vec![alias_at(MARKED_AT), www_at(MARKED_AT)];
    let changes = [
        (
            "removal",
            Change {
                removed: vec![www.clone()],
                ..Change::default()
            },
            vec![alias_at(MARKED_AT)],
        ),
        (
            "turn off",
            Change {
                removed: vec![www.clone()],
                off_added: vec![www.clone()],
                ..Change::default()
            },
            vec![alias_at(MARKED_AT)],
        ),
        (
            "turn on",
            Change {
                added: vec![old.clone()],
                off_removed: vec![old],
                ..Change::default()
            },
            both.clone(),
        ),
        (
            "add off",
            Change {
                off_added: vec![record("new IN A 192.0.2.30")],
                ..Change::default()
            },
            both.clone(),
        ),
        (
            "new lifetime",
            Change {
                removed: vec![www.clone()],
                added: vec![record("www 600 IN A 192.0.2.80")],
                ..Change::default()
            },
            vec![alias_at(MARKED_AT)],
        ),
        (
            "owner case",
            Change {
                removed: vec![www.clone()],
                added: vec![record("WWW 60 IN A 192.0.2.80")],
                ..Change::default()
            },
            vec![alias_at(MARKED_AT)],
        ),
        (
            "data case",
            Change {
                removed: vec![record("alias 60 IN CNAME mail")],
                added: vec![record("alias 60 IN CNAME MAIL")],
                ..Change::default()
            },
            vec![www_at(MARKED_AT)],
        ),
        (
            "same record",
            Change {
                removed: vec![www.clone()],
                added: vec![www],
                ..Change::default()
            },
            vec![alias_at(MARKED_AT)],
        ),
        ("soa alone", Change::default(), both),
    ];
    changes
        .into_iter()
        .map(|(label, change, want)| (label, moving(&zone, change), want))
        .collect()
}

/// This build's writer writes no time on any add of a change that carries none, whatever the zone
/// before marks, and each of its frames replays, alone and in a fold, to one zone with the times of
/// its row. Break: write a time on an `Addition::New` in `Transaction::change`, and the first
/// assertion fails. Keep the time of a removed record, and the rows that remove one fail.
#[test]
fn the_frames_of_this_writer_carry_no_time_and_replay() {
    let zone = marked();
    for (label, frame, want) in written() {
        assert!(
            frame.added.iter().all(|added| added.refreshed.is_none()),
            "{label}: a time"
        );
        let one = zone
            .replay(&frame)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        let fold = zone
            .replay_all(std::iter::once(&frame))
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(one, fold, "{label}");
        assert_eq!(times(&one), want, "{label}");
    }
}

/// The frames of aging that no writer of this build writes, made by hand from [`marked`], each
/// with what this build gives it.
fn by_hand() -> Vec<(&'static str, Transaction, Want)> {
    let zone = marked();
    let name = |text: &str| Name::from_text(text).unwrap();
    let not_ahead = || {
        Want::Error(ReplayError::SerialNotAhead {
            sequence: 1,
            before: 1,
            after: 1,
        })
    };
    let at = time().unwrap().get();
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let mut cases = Vec::new();
    cases.push((
        "times set alone",
        times_alone(
            &zone,
            vec![add("www 60 IN A 192.0.2.80", time(), Addition::New)],
        ),
        Want::Times(vec![alias_at(MARKED_AT), www_at(at)]),
    ));
    cases.push((
        "times cleared alone",
        times_alone(
            &zone,
            vec![add("www 60 IN A 192.0.2.80", None, Addition::New)],
        ),
        Want::Times(vec![alias_at(MARKED_AT)]),
    ));
    cases.push((
        "times set and cleared",
        times_alone(
            &zone,
            vec![
                add("www 60 IN A 192.0.2.80", time(), Addition::New),
                add("alias 60 IN CNAME mail", None, Addition::New),
            ],
        ),
        Want::Times(vec![www_at(at)]),
    ));
    let mut with_time = moving(
        &zone,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    with_time.added[1].refreshed = time();
    cases.push((
        "a change with a time set",
        with_time,
        Want::Times(vec![
            alias_at(MARKED_AT),
            format!("new.home.arpa. A 192.0.2.30 {at}"),
            www_at(MARKED_AT),
        ]),
    ));
    let mut clears_kept = moving(&zone, Change::default());
    clears_kept
        .added
        .push(add("www 60 IN A 192.0.2.80", None, Addition::New));
    cases.push((
        "a change that clears the time of a kept record",
        clears_kept,
        Want::Times(vec![alias_at(MARKED_AT)]),
    ));
    // A removal hidden among time changes, so the frame looks like a change of times alone.
    let mut hidden = times_alone(
        &zone,
        vec![add("alias 60 IN CNAME mail", None, Addition::New)],
    );
    hidden.removed.push(Removed {
        record: record("www 60 IN A 192.0.2.80"),
        how: Removal::Deleted,
    });
    cases.push(("a removal at an equal serial", hidden, not_ahead()));
    let mut turned_on = moving(
        &zone,
        Change {
            added: vec![record("old 60 IN A 192.0.2.9")],
            off_removed: vec![record("old 60 IN A 192.0.2.9")],
            ..Change::default()
        },
    );
    turned_on.added[1].refreshed = time();
    cases.push((
        "a time on a turn on",
        turned_on,
        Want::Error(ReplayError::TimeNotNew {
            sequence: 1,
            name: name("old.home.arpa"),
            rtype: RecordType::A,
        }),
    ));
    let mut added_off = moving(
        &zone,
        Change {
            off_added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    added_off.added[1].refreshed = time();
    cases.push((
        "a time on an add off",
        added_off,
        Want::Error(ReplayError::TimeNotNew {
            sequence: 1,
            name: name("new.home.arpa"),
            rtype: RecordType::A,
        }),
    ));
    let mut timed_soa = moving(&zone, Change::default());
    timed_soa.added[0].refreshed = time();
    cases.push((
        "a time on the SOA",
        timed_soa,
        Want::Error(ReplayError::TimedSoa { sequence: 1 }),
    ));
    let mut held_off = moving(&zone, Change::default());
    held_off
        .added
        .push(add("old 60 IN A 192.0.2.9", time(), Addition::New));
    cases.push((
        "a time on a record held off",
        held_off,
        Want::Error(ReplayError::TimeNotNew {
            sequence: 1,
            name: name("old.home.arpa"),
            rtype: RecordType::A,
        }),
    ));
    let mut far = moving(
        &zone,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    far.added[1].refreshed = NonZeroU64::new(u64::MAX);
    cases.push((
        "a time out of range",
        far,
        Want::Error(ReplayError::TimeRange {
            sequence: 1,
            name: name("new.home.arpa"),
            rtype: RecordType::A,
            time: u64::MAX,
        }),
    ));
    let mut last = moving(
        &zone,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    last.added[1].refreshed = NonZeroU64::new(253_402_300_799);
    cases.push((
        "the last time that a mark holds",
        last.clone(),
        Want::Times(vec![
            alias_at(MARKED_AT),
            "new.home.arpa. A 192.0.2.30 253402300799".to_owned(),
            www_at(MARKED_AT),
        ]),
    ));
    last.added[1].refreshed = NonZeroU64::new(253_402_300_800);
    cases.push((
        "one second past it",
        last,
        Want::Error(ReplayError::TimeRange {
            sequence: 1,
            name: name("new.home.arpa"),
            rtype: RecordType::A,
            time: 253_402_300_800,
        }),
    ));
    cases.push((
        "the SOA with no time at an equal serial",
        times_alone(
            &zone,
            vec![Added {
                record: soa,
                refreshed: None,
                how: Addition::New,
            }],
        ),
        not_ahead(),
    ));
    cases.push((
        "a new record at an equal serial",
        times_alone(&zone, vec![add("new IN A 192.0.2.30", None, Addition::New)]),
        not_ahead(),
    ));
    cases.push((
        "a record held off at an equal serial",
        times_alone(
            &zone,
            vec![add("old 60 IN A 192.0.2.9", None, Addition::New)],
        ),
        not_ahead(),
    ));
    cases.push((
        "a change of nothing at an equal serial",
        times_alone(&zone, Vec::new()),
        not_ahead(),
    ));
    cases.push((
        "a turn on at an equal serial",
        times_alone(
            &zone,
            vec![add("old 60 IN A 192.0.2.9", None, Addition::TurnedOn)],
        ),
        not_ahead(),
    ));
    cases.push((
        "a clear of a static record",
        times_alone(
            &zone,
            vec![add("mail IN A 192.0.2.25", None, Addition::New)],
        ),
        Want::Times(vec![alias_at(MARKED_AT), www_at(MARKED_AT)]),
    ));
    // A key that the same frame turns on, then adds with a time, and a record that the frame adds
    // twice (A1N-001).
    let mut on_then_time = moving(
        &zone,
        Change {
            added: vec![record("old 60 IN A 192.0.2.9")],
            off_removed: vec![record("old 60 IN A 192.0.2.9")],
            ..Change::default()
        },
    );
    on_then_time
        .added
        .push(add("old 60 IN A 192.0.2.9", time(), Addition::New));
    cases.push((
        "a time on a record turned on in the same frame",
        on_then_time,
        Want::Error(ReplayError::TimeNotNew {
            sequence: 1,
            name: name("old.home.arpa"),
            rtype: RecordType::A,
        }),
    ));
    let mut twice = moving(
        &zone,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    twice
        .added
        .push(add("new IN A 192.0.2.30", None, Addition::New));
    cases.push((
        "a record added twice in one frame",
        twice,
        Want::Error(ReplayError::Held {
            sequence: 1,
            name: name("new.home.arpa"),
            rtype: RecordType::A,
        }),
    ));
    cases.push((
        "an add off at an equal serial",
        times_alone(
            &zone,
            vec![add("new IN A 192.0.2.30", None, Addition::AddedOff)],
        ),
        not_ahead(),
    ));
    // A time change matches the record as written. At an equal serial, an add at another lifetime
    // or in another case of the owner is no time change, so the serial had to move. Where it moves,
    // the add is of a record that the zone already holds.
    for (lifetime, case, line) in [
        (
            "a time change at another lifetime at an equal serial",
            "a time change at another lifetime at a serial ahead",
            "www 600 IN A 192.0.2.80",
        ),
        (
            "a time change in another case at an equal serial",
            "a time change in another case at a serial ahead",
            "WWW 60 IN A 192.0.2.80",
        ),
    ] {
        cases.push((
            lifetime,
            times_alone(&zone, vec![add(line, time(), Addition::New)]),
            not_ahead(),
        ));
        let mut ahead = moving(&zone, Change::default());
        ahead.added.push(add(line, time(), Addition::New));
        cases.push((
            case,
            ahead,
            Want::Error(ReplayError::Held {
                sequence: 1,
                name: record(line).name,
                rtype: RecordType::A,
            }),
        ));
    }
    // A second time change of one record in a frame is refused, as a second add is (B1C-003): two
    // sets, two clears, and a set and a clear.
    for (label, first, second) in [
        (
            "two sets of one record",
            time(),
            NonZeroU64::new(1_790_000_001),
        ),
        ("two clears of one record", None, None),
        ("a set and a clear of one record", time(), None),
    ] {
        cases.push((
            label,
            times_alone(
                &zone,
                vec![
                    add("www 60 IN A 192.0.2.80", first, Addition::New),
                    add("www 60 IN A 192.0.2.80", second, Addition::New),
                ],
            ),
            Want::Error(ReplayError::Held {
                sequence: 1,
                name: name("www.home.arpa"),
                rtype: RecordType::A,
            }),
        ));
    }
    cases
}

/// Each frame made by hand gives what its row says, alone and in a fold: the times after it, or the
/// error that stops the zone. Breaks: read the serial before the shape of a change of times alone
/// in `Zone::alone`, and the rows of an equal serial that replay fail; drop the check of the SOA
/// before the set or the clear, and the SOA at an equal serial replays.
#[test]
fn the_frames_of_aging_replay_by_their_rules() {
    let zone = marked();
    for (label, frame, want) in by_hand() {
        let one = zone.replay(&frame);
        let fold = zone.replay_all(std::iter::once(&frame));
        match want {
            Want::Times(want) => {
                let one = one.unwrap_or_else(|error| panic!("{label}: {error}"));
                assert_eq!(times(&one), want, "{label}");
                assert_eq!(fold.as_ref(), Ok(&one), "{label}: the fold");
                // The fold itself took the frame, rather than the replay one by one after it gave
                // way (A1N-003).
                assert_eq!(
                    zone.folded(std::iter::once(&frame)).as_ref(),
                    Some(&one),
                    "{label}: the fold gave way"
                );
            }
            Want::Error(error) => {
                assert_eq!(one, Err(error.clone()), "{label}");
                assert_eq!(fold, Err(error), "{label}: the fold");
            }
        }
    }
}

/// A new lifetime carries the time of the record: a removal of `www` at 60 and an add at 600 with
/// the time. The add is judged after the removal, so it is a new record with its time. A restart
/// reads the file again and replays the journal, alone and in a fold, and the record has its time
/// at its new lifetime. Break: drop the time of a new record in `Zone::onto`, and the time goes.
#[test]
fn a_lifetime_change_keeps_its_time_over_a_restart() {
    let zone = marked();
    let mut frame = moving(
        &zone,
        Change {
            removed: vec![record("www 60 IN A 192.0.2.80")],
            added: vec![record("www 600 IN A 192.0.2.80")],
            ..Change::default()
        },
    );
    frame.added[1].refreshed = NonZeroU64::new(MARKED_AT);
    let restarted = marked();
    let one = restarted.replay(&frame).unwrap();
    let fold = restarted.replay_all(std::iter::once(&frame)).unwrap();
    assert_eq!(one, fold);
    assert_eq!(times(&one), [alias_at(MARKED_AT), www_at(MARKED_AT)]);
    let at_600 = record("www 600 IN A 192.0.2.80");
    assert!(one.holds().any(|held| identity(held) == identity(&at_600)));
    assert_eq!(one.time_of(&at_600), Refreshed::new(MARKED_AT));
}

/// A run of three frames, a time set alone, a change of records with a time, and a time cleared
/// alone at the new serial, gives one zone in the fold and in the replay one by one, with the
/// times of the run.
#[test]
fn a_fold_of_times_gives_what_the_replay_one_by_one_gives() {
    let zone = marked();
    let first = times_alone(
        &zone,
        vec![add("www 60 IN A 192.0.2.80", time(), Addition::New)],
    );
    let after_first = zone.replay(&first).unwrap();
    let mut second = moving(
        &after_first,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    second.sequence = 2;
    second.added[1].refreshed = NonZeroU64::new(MARKED_AT);
    let after_second = after_first.replay(&second).unwrap();
    let mut third = times_alone(
        &after_second,
        vec![add("alias 60 IN CNAME mail", None, Addition::New)],
    );
    third.sequence = 3;
    let journal = [first, second, third];
    let one_by_one = one_by_one(&zone, &journal).unwrap();
    assert_eq!(zone.replay_all(&journal).unwrap(), one_by_one);
    // The fold itself took the run, rather than the replay one by one after it gave way.
    assert_eq!(zone.folded(journal.iter()).as_ref(), Some(&one_by_one));
    let at = time().unwrap().get();
    assert_eq!(
        times(&one_by_one),
        [
            format!("new.home.arpa. A 192.0.2.30 {MARKED_AT}"),
            www_at(at)
        ]
    );
    assert_eq!(one_by_one.soa().serial, 2);
}

/// The seeds of the fuzz target `replay_fold` for the frames of aging: each frame of [`written`]
/// and of [`by_hand`] on [`MARKED`]. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone
/// seeds`, and held to that writer here.
#[test]
fn seeds_of_aging_for_the_replay_fold_target() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/replay_fold");
    let frames = written()
        .into_iter()
        .map(|(label, frame, _)| (label, frame))
        .chain(
            by_hand()
                .into_iter()
                .map(|(label, frame, _)| (label, frame)),
        );
    for (label, frame) in frames {
        let label = format!("aging-{}", label.replace(' ', "-"));
        let bytes = fold_input(MARKED, std::slice::from_ref(&frame));
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(&label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(&label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}

/// `Zone::onto` holds the range of a time on its own, for a caller that skips `Zone::alone`: a time
/// past the last moment of a mark, on a time change of a served record and on a new record, is
/// refused with `TimeRange`, and the sets keep no such time. Break: the refused set of the time
/// thrown away, which loses the time in silence (review B2N-008).
#[test]
fn the_replay_onto_the_sets_refuses_a_time_past_the_range() {
    let zone = marked();
    for (label, line) in [
        ("a time change", "www 60 IN A 192.0.2.80"),
        ("a new record", "new IN A 192.0.2.30"),
    ] {
        let mut frame = moving(&zone, Change::default());
        frame.added.push(add(
            line,
            NonZeroU64::new(Refreshed::MAX + 1),
            Addition::New,
        ));
        let (mut sets, mut off) = (Replaying::of_zone(&zone), Off::of(zone.turned_off()));
        let refused = Zone::onto(&frame, &mut sets, &mut off).unwrap_err();
        let held = record(line);
        assert_eq!(
            refused,
            ReplayError::TimeRange {
                sequence: 1,
                name: held.name.clone(),
                rtype: RecordType::A,
                time: Refreshed::MAX + 1,
            },
            "{label}"
        );
    }
}

/// The seeds of the fuzz target `replay_fold` for its check of the bound of the text: frames whose
/// change the target reads in order, by identity, as the replay does (B1C-002, B1N-001). A record
/// beside a line turned off of its owner and type, a removal of a line turned off and an add of it,
/// a turn on in another case and at another lifetime, an add of a record held off and then a new
/// record, a turn off and then an add of the same record, and an add off and then an add of it.
/// Each replays, so the target checks its bound.
#[test]
fn seeds_of_the_bound_for_the_replay_fold_target() {
    let zone = marked();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/replay_fold");
    let off = || record("old 60 IN A 192.0.2.9");
    let raw = |removed: Vec<Removed>, added: Vec<Added>| {
        let mut frame = moving(&zone, Change::default());
        frame.removed.extend(removed);
        frame.added.extend(added);
        frame
    };
    let frames = [
        (
            "bound-beside-a-line-off",
            moving(
                &zone,
                Change {
                    added: vec![record("old 60 IN A 192.0.2.10")],
                    ..Change::default()
                },
            ),
        ),
        (
            "bound-delete-off-then-add",
            raw(
                vec![Removed {
                    record: off(),
                    how: Removal::DeletedWhileOff,
                }],
                vec![add("old 60 IN A 192.0.2.9", None, Addition::New)],
            ),
        ),
        (
            "bound-turn-on-in-another-case",
            moving(
                &zone,
                Change {
                    added: vec![record("OLD 600 IN A 192.0.2.9")],
                    off_removed: vec![off()],
                    ..Change::default()
                },
            ),
        ),
        (
            "bound-add-held-off-then-new",
            raw(
                Vec::new(),
                vec![
                    add("old 60 IN A 192.0.2.9", None, Addition::New),
                    add("new IN A 192.0.2.30", None, Addition::New),
                ],
            ),
        ),
        (
            "bound-turn-off-then-add",
            raw(
                vec![Removed {
                    record: record("www 60 IN A 192.0.2.80"),
                    how: Removal::TurnedOff,
                }],
                vec![add("www 60 IN A 192.0.2.80", None, Addition::New)],
            ),
        ),
        (
            "bound-add-off-then-add",
            raw(
                Vec::new(),
                vec![
                    add("x IN A 192.0.2.40", None, Addition::AddedOff),
                    add("x IN A 192.0.2.40", None, Addition::New),
                ],
            ),
        ),
        (
            "bound-turn-off-then-delete-while-off",
            raw(
                vec![
                    Removed {
                        record: record("www 60 IN A 192.0.2.80"),
                        how: Removal::TurnedOff,
                    },
                    Removed {
                        record: record("www 60 IN A 192.0.2.80"),
                        how: Removal::DeletedWhileOff,
                    },
                ],
                Vec::new(),
            ),
        ),
    ];
    for (label, frame) in frames {
        assert!(
            zone.replay(&frame).is_ok(),
            "{label}: {:?}",
            zone.replay(&frame)
        );
        let bytes = fold_input(MARKED, std::slice::from_ref(&frame));
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}

/// The seeds of the fuzz target `replay_fold` for the frames of `Zone::time_change`: a set on a
/// static record, a clear, a new time, and all three at once, each at the serial of the zone.
#[test]
fn seeds_of_time_changes_for_the_replay_fold_target() {
    let zone = marked();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/replay_fold");
    let set = (
        record("mail IN A 192.0.2.25"),
        Refreshed::new(1_790_000_000),
    );
    let clear = (record("www 60 IN A 192.0.2.80"), None);
    let again = (
        record("alias 60 IN CNAME mail"),
        Refreshed::new(1_790_000_000),
    );
    for (label, entries) in [
        ("time-change-set", vec![set.clone()]),
        ("time-change-clear", vec![clear.clone()]),
        ("time-change-again", vec![again.clone()]),
        ("time-change-all", vec![set, clear, again]),
    ] {
        let (change, after) = zone.time_change(entries).unwrap();
        let serial = zone.soa().serial;
        let frame = Transaction::change(1, (serial, serial), 1, [0; 16], &change).unwrap();
        assert_eq!(zone.replay(&frame).unwrap(), after, "{label}");
        let bytes = fold_input(MARKED, std::slice::from_ref(&frame));
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
