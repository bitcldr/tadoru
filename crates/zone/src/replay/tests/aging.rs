//! The frames of aging (ADR-156), as this build replays them (A1a1 of
//! `09-authoritative-zones/10-dynamic-updates-later.md`).
//!
//! The writer of this build writes no time: every frame that `Transaction::change` writes carries
//! `refreshed: None`. Those frames are made here by that writer, from a zone whose file marks a
//! record. The frames of aging that no writer of this build writes are made by hand: a time on an
//! add, a change of times alone at an equal serial, a time on a turn on, an add off, the SOA and a
//! record held off. Each test holds what this build does with them. Point 4 of ADR-156 counts on it:
//! a build before aging stops a zone at such a frame, with the error of the table below, and a later
//! build reads them by the rules of aging.

use std::num::NonZeroU64;

use super::*;

/// A zone whose file marks `www` and `alias` with a time, and holds `old` turned off.
const MARKED: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                      ns IN A 192.0.2.1\n\
                      www 60 IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n\
                      alias 60 IN CNAME mail ;refreshed=2026-10-01T00:00:00Z\n\
                      ;off old 60 IN A 192.0.2.9\nmail IN A 192.0.2.25\n";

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
    }
}

/// The frames that this build's writer writes from [`marked`], one for each way a record changes:
/// a removal, a turn off, a turn on, an add off, a new lifetime, another case of the owner, another
/// case of a name in the data, a delete and an add of the same record, and the SOA alone.
fn written() -> Vec<(&'static str, Transaction)> {
    let zone = marked();
    let (www, old) = (
        record("www 60 IN A 192.0.2.80"),
        record("old 60 IN A 192.0.2.9"),
    );
    let changes = [
        (
            "removal",
            Change {
                removed: vec![www.clone()],
                ..Change::default()
            },
        ),
        (
            "turn off",
            Change {
                removed: vec![www.clone()],
                off_added: vec![www.clone()],
                ..Change::default()
            },
        ),
        (
            "turn on",
            Change {
                added: vec![old.clone()],
                off_removed: vec![old],
                ..Change::default()
            },
        ),
        (
            "add off",
            Change {
                off_added: vec![record("new IN A 192.0.2.30")],
                ..Change::default()
            },
        ),
        (
            "new lifetime",
            Change {
                removed: vec![www.clone()],
                added: vec![record("www 600 IN A 192.0.2.80")],
                ..Change::default()
            },
        ),
        (
            "owner case",
            Change {
                removed: vec![www.clone()],
                added: vec![record("WWW 60 IN A 192.0.2.80")],
                ..Change::default()
            },
        ),
        (
            "data case",
            Change {
                removed: vec![record("alias 60 IN CNAME mail")],
                added: vec![record("alias 60 IN CNAME MAIL")],
                ..Change::default()
            },
        ),
        (
            "same record",
            Change {
                removed: vec![www.clone()],
                added: vec![www],
                ..Change::default()
            },
        ),
        ("soa alone", Change::default()),
    ];
    changes
        .into_iter()
        .map(|(label, change)| (label, moving(&zone, change)))
        .collect()
}

/// This build's writer writes no time on any add, whatever the zone before marks, and each of its
/// frames replays, alone and in a fold, to one zone. Break: write a time on an `Addition::New` in
/// `Transaction::change`, and the first assertion fails.
#[test]
fn the_frames_of_this_writer_carry_no_time_and_replay() {
    let zone = marked();
    for (label, frame) in written() {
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
    }
}

/// The frames of aging that no writer of this build writes, made by hand from [`marked`], each
/// with the error that this build gives it. This is the table of point 4 of ADR-156 for a build
/// before aging, and a later build answers each by the rules of aging.
fn by_hand() -> Vec<(&'static str, Transaction, ReplayError)> {
    let zone = marked();
    let name = |text: &str| Name::from_text(text).unwrap();
    let not_ahead = ReplayError::SerialNotAhead {
        sequence: 1,
        before: 1,
        after: 1,
    };
    let refreshed = ReplayError::Refreshed { sequence: 1 };
    let mut cases = Vec::new();
    cases.push((
        "times set alone",
        times_alone(
            &zone,
            vec![add("www 60 IN A 192.0.2.80", time(), Addition::New)],
        ),
        refreshed.clone(),
    ));
    cases.push((
        "times cleared alone",
        times_alone(
            &zone,
            vec![add("www 60 IN A 192.0.2.80", None, Addition::New)],
        ),
        not_ahead.clone(),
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
        refreshed.clone(),
    ));
    let mut with_time = moving(
        &zone,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    with_time.added[1].refreshed = time();
    cases.push(("a change with a time set", with_time, refreshed.clone()));
    let mut clears_kept = moving(&zone, Change::default());
    clears_kept
        .added
        .push(add("www 60 IN A 192.0.2.80", None, Addition::New));
    cases.push((
        "a change that clears the time of a kept record",
        clears_kept,
        ReplayError::Held {
            sequence: 1,
            name: name("www.home.arpa"),
            rtype: RecordType::A,
        },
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
    cases.push(("a removal at an equal serial", hidden, not_ahead.clone()));
    let mut turned_on = moving(
        &zone,
        Change {
            added: vec![record("old 60 IN A 192.0.2.9")],
            off_removed: vec![record("old 60 IN A 192.0.2.9")],
            ..Change::default()
        },
    );
    turned_on.added[1].refreshed = time();
    cases.push(("a time on a turn on", turned_on, refreshed.clone()));
    let mut added_off = moving(
        &zone,
        Change {
            off_added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    added_off.added[1].refreshed = time();
    cases.push(("a time on an add off", added_off, refreshed.clone()));
    let mut soa = moving(&zone, Change::default());
    soa.added[0].refreshed = time();
    cases.push(("a time on the SOA", soa, refreshed.clone()));
    let mut held_off = moving(&zone, Change::default());
    held_off
        .added
        .push(add("old 60 IN A 192.0.2.9", time(), Addition::New));
    cases.push(("a time on a record held off", held_off, refreshed.clone()));
    let mut far = moving(
        &zone,
        Change {
            added: vec![record("new IN A 192.0.2.30")],
            ..Change::default()
        },
    );
    far.added[1].refreshed = NonZeroU64::new(u64::MAX);
    cases.push(("a time out of range", far, refreshed));
    cases
}

/// Each frame made by hand stops in this build with the error of its row, alone and in a fold.
/// The time is read before the serial. Break: read the serial first in `Zone::alone`, and the rows
/// of a time set at an equal serial give `SerialNotAhead`.
#[test]
fn the_frames_of_aging_stop_this_build() {
    let zone = marked();
    for (label, frame, error) in by_hand() {
        assert_eq!(zone.replay(&frame), Err(error.clone()), "{label}");
        assert_eq!(
            zone.replay_all(std::iter::once(&frame)),
            Err(error),
            "{label}: the fold"
        );
    }
}

/// The seeds of the fuzz target `replay_fold` for the frames of aging: each frame of [`written`]
/// and of [`by_hand`] on [`MARKED`]. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone
/// seeds`, and held to that writer here.
#[test]
fn seeds_of_aging_for_the_replay_fold_target() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/replay_fold");
    let frames = written().into_iter().chain(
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
