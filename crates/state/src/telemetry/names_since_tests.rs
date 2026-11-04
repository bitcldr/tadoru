//! How far back the names of the top lists reach: `names_since` of `top` and `top-blocked` in each
//! state of the lists (`10-web-console/07-hourly-stats.md`, "How far back the names reach"). The
//! harness of `live_tests.rs`, with no writer thread.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::live::Live;
use super::live_tests::{HOUR, Log, NOW, asked, log, log_with};
use super::recount::Recount;
use super::share::{Lists, hold_lists, lists_bytes};
use super::*;

/// A moment far past every hour of the tests, so no hour of a range is a clock hour.
const LATER: i64 = HOUR + 100 * HOUR_MS;

/// The start of the hour `back` hours before [`HOUR`].
const fn back(hours: i64) -> i64 {
    HOUR - hours * HOUR_MS
}

/// A blocked question for `name` at `at` from 192.0.2.`client`.
fn blocked(at: i64, name: Option<&str>, client: u8) -> QueryRow {
    QueryRow {
        name: name.map(str::to_owned),
        ..asked(at, client, 1, 0, Source::Blocked)
    }
}

/// `names_since` of the busiest names, the busiest clients and the most blocked names.
fn since(log: &Log, from: i64, to: i64, now: i64) -> [Option<i64>; 3] {
    let top = |which| {
        log.reader
            .top_at(which, from, to, 10, now)
            .unwrap()
            .names_since
    };
    [
        top(Top::Domains),
        top(Top::Clients),
        log.reader
            .top_blocked_at(from, to, 10, now)
            .unwrap()
            .names_since,
    ]
}

/// The hours that a list table holds, oldest first.
fn hours_of(log: &Log, table: &str) -> Vec<i64> {
    log.writer
        .prepare(&format!("SELECT DISTINCT hour FROM {table} ORDER BY hour"))
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// A store that kept no list answers no `names_since`: an empty store, an hour folded with both
/// switches off, and an hour whose lists hold `other` alone, because its rows name nothing. Break:
/// drop `<> other` from the walk, and the third answers its hour.
#[test]
fn no_list_that_names_a_key_answers_none() {
    let log = log();
    assert_eq!(since(&log, 0, i64::MAX, LATER), [None; 3]);

    log.privacy.set(false, false);
    log.write(&[blocked(back(3) + 1, Some("ads.example."), 1)]);
    log.fold();
    assert_eq!(log.buckets(), 1, "control: the hour has its bucket");
    assert_eq!(since(&log, 0, i64::MAX, LATER), [None; 3]);

    log.privacy.set(true, true);
    log.write(&[QueryRow {
        client: None,
        ..blocked(back(2) + 1, None, 1)
    }]);
    log.fold();
    for table in ["stats_domains", "stats_clients", "stats_blocked"] {
        assert_eq!(hours_of(&log, table), [back(2)], "control: {table}");
    }
    assert_eq!(since(&log, 0, i64::MAX, LATER), [None; 3]);
}

/// The share cuts the lists of the oldest hour, and `names_since` moves to the next hour, while
/// the bucket of the hour that lost its lists stays. Each hour holds 300 long names, so its lists
/// take pages of their own, and a share one page short frees them by the oldest hour alone.
/// Break: answer the oldest bucket of the range, and it stays at the first hour.
#[test]
fn the_share_moves_names_since_to_the_oldest_hour_it_kept() {
    let log = log();
    for (place, hour) in [back(3), back(2), back(1)].into_iter().enumerate() {
        let client = u8::try_from(place).unwrap() + 1;
        let rows: Vec<QueryRow> = (0..300)
            .map(|at| {
                let name = format!("n{at}.{}.ads.example.", "x".repeat(40));
                blocked(hour + 1 + at, Some(&name), client)
            })
            .collect();
        log.write(&rows);
    }
    log.fold();
    assert_eq!(since(&log, 0, i64::MAX, LATER), [Some(back(3)); 3]);

    let bytes = lists_bytes(&log.writer).unwrap();
    let tight = Retention {
        max_bytes: 4 * bytes - 4,
        ..Retention::default()
    };
    assert_eq!(
        hold_lists(&log.writer, tight, &log.path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
    assert_eq!(hours_of(&log, "stats_hourly"), [back(3), back(2), back(1)]);
    assert_eq!(since(&log, 0, i64::MAX, LATER), [Some(back(2)); 3]);
}

/// Each list follows its own switch: an hour folded with `store_names` off holds clients and no
/// names, and one folded with `store_clients` off holds names and no clients. Break: read the
/// oldest hour of the three lists together, as the share does, and the names answer the first
/// hour.
#[test]
fn each_list_answers_the_oldest_hour_of_its_own() {
    let log = log();
    log.privacy.set(false, true);
    log.write(&[blocked(back(3) + 1, Some("ads.example."), 1)]);
    log.fold();
    log.privacy.set(true, true);
    log.write(&[blocked(back(2) + 1, Some("ads.example."), 1)]);
    log.fold();
    log.privacy.set(true, false);
    log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
    log.fold();

    let names = Some(back(2));
    assert_eq!(
        since(&log, 0, i64::MAX, LATER),
        [names, Some(back(3)), names]
    );
    assert_eq!(
        since(&log, back(1), back(1), LATER),
        [Some(back(1)), None, Some(back(1))]
    );
}

/// A purge of `name` drops every list of names, so the names and the blocked names answer none,
/// and the clients keep theirs. A later hour folded with names gives them back from that hour.
/// Break: read the three lists together, and the names answer the hour of the clients.
#[test]
fn a_purge_of_names_answers_none_until_a_later_hour_holds_names() {
    let log = log();
    log.write(&[
        blocked(back(3) + 1, Some("ads.example."), 1),
        blocked(back(2) + 1, Some("ads.example."), 1),
    ]);
    log.fold();
    redact_column(
        &log.writer,
        Column::Name,
        true,
        "alice",
        LATER,
        &log.privacy,
    )
    .unwrap();
    assert_eq!(since(&log, 0, i64::MAX, LATER), [None, Some(back(3)), None]);

    log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
    log.fold();
    assert_eq!(
        since(&log, 0, i64::MAX, LATER),
        [Some(back(1)), Some(back(3)), Some(back(1))]
    );
}

/// The hour that holds now gives `names_since` from its rows before any fold, and read from a
/// moment three hours on the same rows answer none, which is the control. An older folded hour
/// with names comes first. Break: leave the live lists out, and the first read answers none.
#[test]
fn the_current_hour_gives_names_since_from_its_rows() {
    let log = log();
    log.write(&[blocked(HOUR + 1, Some("ads.example."), 1)]);
    let range = (back(3), HOUR);
    assert_eq!(since(&log, range.0, range.1, NOW), [Some(HOUR); 3]);
    assert_eq!(
        since(&log, range.0, range.1, NOW + 3 * HOUR_MS),
        [None; 3],
        "control: no clock hour"
    );

    log.write(&[blocked(back(3) + 1, Some("old.example."), 2)]);
    log.fold();
    log.write(&[blocked(HOUR + 2, Some("ads.example."), 1)]);
    log.live.void();
    assert_eq!(since(&log, range.0, range.1, NOW), [Some(back(3)); 3]);
}

/// With `store_names` off, a live hour keeps the list that the last fold left, as the merge does,
/// so its folded names count. Break: take the hour as replaced where its count holds no list,
/// and the names answer none.
#[test]
fn a_live_hour_with_names_off_keeps_its_folded_names() {
    let log = log();
    log.write(&[blocked(HOUR + 1, Some("ads.example."), 1)]);
    log.fold();
    log.privacy.set(false, true);
    log.write(&[blocked(HOUR + 2, Some("new.example."), 1)]);
    assert_eq!(since(&log, HOUR, HOUR, NOW), [Some(HOUR); 3]);
    assert!(
        log.reader
            .top_at(Top::Domains, HOUR, HOUR, 10, NOW)
            .unwrap()
            .ranked
            .iter()
            .all(|ranked| ranked.key != "new.example."),
        "control: the hour was not counted with names"
    );
}

/// A live list from the rows replaces the folded one, so a live hour whose rows name nothing
/// answers no names, though its folded list still holds them: a redaction of `name` with no purge
/// cleared the rows and kept the list. Before the new row, the hour is folded and its list answers,
/// which is the control, and the next fold writes what the live read answered. Break: walk the
/// folded list of a replaced hour too, and the live read answers the hour.
#[test]
fn a_live_list_that_names_nothing_replaces_the_folded_names() {
    let log = log();
    log.write(&[blocked(HOUR + 1, Some("ads.example."), 1)]);
    log.fold();
    redact_column(&log.writer, Column::Name, false, "alice", NOW, &log.privacy).unwrap();
    assert_eq!(
        since(&log, HOUR, HOUR, NOW),
        [Some(HOUR); 3],
        "control: folded"
    );

    log.live.void();
    log.write(&[blocked(HOUR + 2, None, 1)]);
    let live = [None, Some(HOUR), None];
    assert_eq!(since(&log, HOUR, HOUR, NOW), live);
    log.fold();
    log.live.void();
    assert_eq!(since(&log, HOUR, HOUR, NOW), live, "the next fold");
}

/// A range answers the oldest hour inside it: a range that holds no start of an hour answers none,
/// and so does a range before every list. Break: drop the bounds of the range from the walk, and
/// each answers the first hour.
#[test]
fn a_range_answers_the_oldest_hour_inside_it() {
    let log = log();
    log.write(&[
        blocked(back(3) + 1, Some("ads.example."), 1),
        blocked(back(2) + 1, Some("ads.example."), 1),
    ]);
    log.fold();
    assert_eq!(since(&log, back(3) + 1, back(3) + 2, LATER), [None; 3]);
    assert_eq!(since(&log, 0, back(4), LATER), [None; 3]);
    assert_eq!(since(&log, back(3) + 1, LATER, LATER), [Some(back(2)); 3]);
    assert_eq!(since(&log, back(3), back(3), LATER), [Some(back(3)); 3]);
}

/// The walk reads the key of the list from the start of the range, in its order, and stops at the
/// first named row: no scan of the table and no sort, so its cost is the hours it passes and not the
/// rows of the range. Break: order by `name` first, and the plan sorts.
#[test]
fn the_walk_follows_the_key_of_each_list() {
    let log = log();
    for (table, column) in [
        Top::Domains.table(),
        Top::Clients.table(),
        ("stats_blocked", "name"),
    ] {
        let plan: Vec<String> = log
            .writer
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                walk_of_names(table, column)
            ))
            .unwrap()
            .query_map(params![0, 1, OTHER, "[]"], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let plan = plan.join("\n");
        assert!(
            plan.contains(&format!("SEARCH {table} USING COVERING INDEX")),
            "{table}: {plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"), "{table}: {plan}");
        assert!(!plan.contains(&format!("SCAN {table}")), "{table}: {plan}");
    }
}

/// `names_missing` of the busiest names and of the busiest clients.
fn missing(log: &Log, from: i64, to: i64, now: i64) -> [bool; 2] {
    [Top::Domains, Top::Clients].map(|which| {
        log.reader
            .top_at(which, from, to, 10, now)
            .unwrap()
            .names_missing
    })
}

/// A folded hour after `names_since` counted with `store_names` off holds no names, so the names
/// miss it and the clients do not; with `store_clients` off, the other way. A range of the last
/// hour alone misses nothing, which is the control. Break: answer false for every folded hour.
#[test]
fn a_later_hour_counted_with_a_switch_off_is_missing() {
    for (names, clients, expected) in [(false, true, [true, false]), (true, false, [false, true])] {
        let log = log();
        log.write(&[blocked(back(3) + 1, Some("ads.example."), 1)]);
        log.fold();
        log.privacy.set(names, clients);
        log.write(&[blocked(back(2) + 1, Some("ads.example."), 1)]);
        log.fold();
        log.privacy.set(true, true);
        log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
        log.fold();

        assert_eq!(
            since(&log, 0, i64::MAX, LATER)[..2],
            [Some(back(3)); 2],
            "control"
        );
        assert_eq!(
            missing(&log, 0, i64::MAX, LATER),
            expected,
            "{names} {clients}"
        );
        assert_eq!(missing(&log, back(1), back(1), LATER), [false; 2]);
    }
}

/// An hour with questions before `names_since` is not counted here: `names_since` says that
/// already. Break: look at every hour of the range, and the names miss the first hour.
#[test]
fn an_hour_before_names_since_is_not_missing() {
    let log = log();
    log.privacy.set(false, true);
    log.write(&[blocked(back(3) + 1, Some("ads.example."), 1)]);
    log.fold();
    log.privacy.set(true, true);
    log.write(&[blocked(back(2) + 1, Some("ads.example."), 1)]);
    log.fold();
    assert_eq!(since(&log, 0, i64::MAX, LATER)[0], Some(back(2)), "control");
    assert_eq!(missing(&log, 0, i64::MAX, LATER), [false; 2]);
}

/// A purge of `name` drops every list of names. A late row with a name into the first hour folds
/// it again with that name, so `names_since` is that hour, and the second hour, whose questions
/// the purge left unnamed, is missing for the names alone. Break: answer false for every folded
/// hour, and the names miss nothing.
#[test]
fn an_hour_that_a_purge_cleared_is_missing() {
    let log = log();
    log.write(&[
        blocked(back(3) + 1, Some("ads.example."), 1),
        blocked(back(2) + 1, Some("ads.example."), 1),
    ]);
    log.fold();
    redact_column(
        &log.writer,
        Column::Name,
        true,
        "alice",
        LATER,
        &log.privacy,
    )
    .unwrap();
    assert_eq!(
        missing(&log, 0, i64::MAX, LATER),
        [false; 2],
        "no names_since"
    );
    log.write(&[blocked(back(3) + 2, Some("late.example."), 1)]);
    log.fold();
    assert_eq!(since(&log, 0, i64::MAX, LATER)[0], Some(back(3)), "control");
    assert_eq!(missing(&log, 0, i64::MAX, LATER), [true, false]);
}

/// An hour whose list holds `other` alone, because its questions named nothing, is missing as an
/// hour with no list is. Break: count a list with rows as one that names a key, and the names miss
/// nothing.
#[test]
fn an_hour_whose_list_holds_other_alone_is_missing() {
    let log = log();
    log.write(&[blocked(back(3) + 1, Some("ads.example."), 1)]);
    log.fold();
    log.write(&[blocked(back(2) + 1, None, 1)]);
    log.fold();
    assert_eq!(
        hours_of(&log, "stats_domains"),
        [back(3), back(2)],
        "control"
    );
    assert_eq!(missing(&log, 0, i64::MAX, LATER), [true, false]);
}

/// The hour that holds now answers from its rows: counted with `store_names` off, it has no list
/// of its own and no folded one, so the names miss it; with the switch on, nothing is missing,
/// which is the control. Counted with the switch off, a folded list of the hour with names stays,
/// so nothing is missing; folded with the switch off and counted with it on, its list from the
/// rows takes the place of the folded one, and nothing is missing either. A clock hour of updates
/// alone loses nothing. Breaks: leave the counted hours out, and the names miss nothing; take a
/// counted hour with the switch off as unnamed, and the folded names miss; judge a counted hour
/// by its folded list too, and the hour folded without names misses; count an hour with no
/// question, and the updates miss.
#[test]
fn the_current_hour_answers_from_its_rows() {
    for (names, expected) in [(false, [true, false]), (true, [false, false])] {
        let log = log();
        log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
        log.fold();
        log.privacy.set(names, true);
        log.write(&[blocked(HOUR + 1, Some("now.example."), 2)]);
        assert_eq!(missing(&log, back(1), HOUR, NOW), expected, "names {names}");
    }

    // Folded with names, counted with the switch off: the folded list stays.
    let log = super::live_tests::log();
    log.write(&[
        blocked(back(1) + 1, Some("ads.example."), 1),
        blocked(HOUR + 1, Some("now.example."), 2),
    ]);
    log.fold();
    log.privacy.set(false, true);
    log.write(&[blocked(HOUR + 2, Some("new.example."), 2)]);
    assert_eq!(
        missing(&log, back(1), HOUR, NOW),
        [false; 2],
        "the folded list stays"
    );

    // Folded with the switch off, counted with it on: the list from the rows names a key.
    let log = super::live_tests::log();
    log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
    log.fold();
    log.privacy.set(false, true);
    log.write(&[blocked(HOUR + 1, Some("now.example."), 2)]);
    log.fold();
    log.privacy.set(true, true);
    log.write(&[blocked(HOUR + 2, Some("new.example."), 2)]);
    assert_eq!(
        missing(&log, back(1), HOUR, NOW),
        [false; 2],
        "the rows take its place"
    );

    let log = super::live_tests::log();
    log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
    log.fold();
    log.write(&[QueryRow {
        kind: Kind::Update,
        ..blocked(HOUR + 1, None, 1)
    }]);
    assert_eq!(missing(&log, back(1), HOUR, NOW), [false; 2]);
}

/// The hour that holds now with more rows past the watermark than the read counts answers its
/// bucket and its folded list: folded with `store_names` off, the names miss it; folded with the
/// switch on, they do not, which is the control. Break: judge a clock hour by its rows alone, and
/// the hour folded without names misses nothing.
#[test]
fn an_uncounted_current_hour_answers_from_its_bucket() {
    for (names, expected) in [(false, [true, false]), (true, [false, false])] {
        let log = log_with(Live::bounded(1));
        log.write(&[blocked(back(1) + 1, Some("ads.example."), 1)]);
        log.fold();
        log.privacy.set(names, true);
        log.write(&[blocked(HOUR + 1, Some("now.example."), 2)]);
        log.fold();
        log.privacy.set(true, true);
        log.write(&[
            blocked(HOUR + 2, Some("a.example."), 2),
            blocked(HOUR + 3, Some("b.example."), 2),
            blocked(HOUR + 4, Some("c.example."), 2),
        ]);
        assert_eq!(missing(&log, back(1), HOUR, NOW), expected, "names {names}");
    }
}

/// A range whose hours all name keys, with a quiet hour between them, misses nothing, and nor
/// does an empty store. Break: answer true where `names_since` is absent, and the empty store
/// misses.
#[test]
fn a_range_with_no_hole_misses_nothing() {
    let log = log();
    assert_eq!(missing(&log, 0, i64::MAX, LATER), [false; 2]);
    log.write(&[
        blocked(back(4) + 1, Some("ads.example."), 1),
        blocked(back(2) + 1, Some("ads.example."), 1),
    ]);
    log.fold();
    assert_eq!(missing(&log, 0, i64::MAX, LATER), [false; 2]);
}
