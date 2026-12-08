//! `top` and `top-blocked` by the day: the daily lists where the hourly lists went, a missing
//! hour, the hours after the last seal, the early parts of an hour, the lists of the view,
//! `names_since`, `names_missing` and `kept` by the rules of today, and the memory of a read.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::hourly_tests::{DAY, tree, view_of};
use super::merge::{MERGE_BYTES, Merger, ROW_BYTES, key_bytes};
use super::peak_tests::{most_now, most_of};
use super::top::{ListKind, Log, blocked_answer};
use super::top_tests::{
    CUT, H0, H1, H2, H5, HourCase, ListAt, LogOf, NOW, blocked, blocked_within, hand,
    hand_lists_alone, hour_case, lists_of, on_slot, top, two_hours,
};
use super::{Stats, View};
use crate::frame::{Body, DailyLists, Sampling};
use crate::rollup::{DAY_MS, HOUR_MS};
use crate::{Kept, OneIn, Top};

const WHOLE_DAY: (i64, i64) = (DAY, DAY + DAY_MS - 1);
const NAMES: [(&str, u64, u64); 2] = [("a.example.", 4, 3), ("b.example.", 2, 2)];
const BOTH: u32 = (1 << 1) | (1 << 5);

/// The daily lists frame of the day, of `names`, with `missing` and the masks `named`.
fn daily(names: &[(&'static str, u64, u64)], missing: u32, named: u32) -> Body<'static> {
    let lists = Box::leak(Box::new(lists_of(names, true)));
    Body::DailyLists(Box::new(DailyLists {
        day: DAY,
        missing,
        named: [named; 3],
        origin: Some(DAY),
        lists: lists.view(),
    }))
}

/// The 24 hours of the day, with questions in H1 and H5. Where `gone`, the list frame of H5
/// went.
fn the_day(gone: bool) -> Vec<HourCase> {
    let mut hours: Vec<HourCase> = (0..24)
        .map(|index| hour_case(DAY + index * HOUR_MS, &[]))
        .collect();
    hours[1].names = vec![NAMES[0]];
    hours[5].names = vec![NAMES[1]];
    if gone {
        hours[5].list = ListAt::Gone;
    }
    hours
}

/// A day whose hourly lists are there takes them. A day whose hourly list went takes its daily
/// lists whole, with its hours outside the range, and stays exact where they are whole. Its
/// hourly keys go, so nothing counts twice. A bit of `missing` for an hour with questions makes
/// it not exact, and the bits of `named` give `names_since`, clamped to the range, and
/// `names_missing`. An hour both named and missing names a key. Break: leave out each rule.
#[test]
fn a_day_without_its_hourly_lists_takes_its_daily_lists() {
    let (_root, stats, log) = hand(&the_day(false), &[daily(&NAMES, 0, BOTH)], true);
    let hourly = blocked(&stats, &log, WHOLE_DAY);
    assert!(!hourly.rounded_to_days && hourly.answer.exact);
    let (_root, stats, log) = hand(&the_day(true), &[daily(&NAMES, 0, BOTH)], true);
    let rounded = blocked(&stats, &log, WHOLE_DAY);
    assert!(rounded.rounded_to_days && rounded.answer.exact);
    assert_eq!(rounded.answer.names, hourly.answer.names);
    let late = blocked(&stats, &log, (H5, H5));
    assert!(late.rounded_to_days);
    assert_eq!(late.answer.names, hourly.answer.names);
    assert_eq!(late.answer.names_since, Some(H5));
    let domains = top(&stats, &log, Top::Domains, (H5, H5)).answer;
    let queries: u64 = domains.ranked.iter().map(|ranked| ranked.queries).sum();
    assert_eq!(queries, 6);
    let (_root, stats, log) = hand(&the_day(true), &[daily(&NAMES, 1 << 5, BOTH)], true);
    let both = blocked(&stats, &log, WHOLE_DAY).answer;
    assert!(!both.exact);
    assert_eq!((both.names_since, both.names_missing), (Some(H1), false));
    let (_root, stats, log) = hand(&the_day(true), &[daily(&NAMES, 0, 1 << 1)], true);
    let unnamed = blocked(&stats, &log, WHOLE_DAY).answer;
    assert_eq!(
        (unnamed.names_since, unnamed.names_missing),
        (Some(H1), true)
    );
    // The clamp moved `names_since` to H5, which names no key.
    let edge = blocked(&stats, &log, (H5, H5)).answer;
    assert_eq!((edge.names_since, edge.names_missing), (Some(H5), true));
    let (_root, stats, log) = hand(&the_day(true), &[], true);
    let no_daily = blocked(&stats, &log, WHOLE_DAY);
    assert!(!no_daily.rounded_to_days && !no_daily.answer.exact);
}

/// The lists of a segment sealed with no row, as the first segment of a day can be, read: the
/// day takes its hourly lists, exact, and a range of one hour keeps the sampling of that hour
/// alone. With no daily lists, they name their keys. Break: leave the segments with no rows out
/// of the lookup of a frame.
#[test]
fn the_lists_of_a_segment_with_no_rows_read() {
    let mut hours = the_day(false);
    hours[10].sampling.n = Some((3, 3));
    let (_root, stats, log) = hand_lists_alone(&hours, &[daily(&NAMES, 0, BOTH)]);
    let one = blocked(&stats, &log, (H5, H5));
    assert!(!one.rounded_to_days && one.answer.exact);
    assert_eq!(one.answer.kept, Kept::All);
    assert_eq!(one.answer.names[0].key, "b.example.");
    let (_root, stats, log) = hand_lists_alone(&the_day(false), &[]);
    let answer = blocked(&stats, &log, WHOLE_DAY);
    assert!(!answer.rounded_to_days && answer.answer.exact);
    assert_eq!(answer.answer.names.len(), 2);
    assert_eq!(
        (answer.answer.names_since, answer.answer.names_missing),
        (Some(H1), false)
    );
}

/// The hourly keys of a day pass the bound of the merge, and the day takes its daily lists,
/// which fit: the keys that the bound sent to `other` went with the day, so it stays exact.
/// Break: keep the mark of the bound of a dropped day.
#[test]
fn a_dropped_day_takes_its_mark_of_the_bound_with_it() {
    let mut hours = the_day(true);
    hours[1].names = (0..30)
        .map(|key| {
            let name: &'static str = Box::leak(format!("n{key}.example.").into_boxed_str());
            (name, 1, 1)
        })
        .collect();
    let daily_names = [("a.example.", 30, 30), ("b.example.", 2, 2)];
    let (_root, stats, log) = hand(&hours, &[daily(&daily_names, 0, BOTH)], true);
    let answer = blocked_within(&stats, &log, WHOLE_DAY, 10, 2_000);
    assert!(answer.rounded_to_days && answer.answer.exact);
    assert_eq!(answer.answer.names[0].key, "a.example.");
    let hourly = blocked_within(&stats, &log, (H1, H5), 10, 2_000);
    assert!(hourly.rounded_to_days && hourly.answer.exact);
    let mut whole = hours.clone();
    whole[5].list = ListAt::Own;
    let (_root, stats, log) = hand(&whole, &[daily(&daily_names, 0, BOTH)], true);
    assert!(
        !blocked_within(&stats, &log, WHOLE_DAY, 10, 2_000)
            .answer
            .exact
    );
}

/// An hour whose seal went, or whose part went, holds no known count: its day takes its daily
/// lists, whose names the hourly lists of the day lack. Break: read a missing hour as empty.
#[test]
fn a_missing_hour_takes_the_daily_lists() {
    let mut gone = the_day(false);
    gone.remove(3);
    let mut part = the_day(false);
    part[3].early_parts = 1;
    let more = [
        ("a.example.", 4, 3),
        ("b.example.", 2, 2),
        ("c.example.", 5, 5),
    ];
    for hours in [gone, part] {
        let (_root, stats, log) = hand(&hours, &[daily(&more, 0, BOTH)], true);
        let answer = blocked(&stats, &log, WHOLE_DAY);
        assert!(answer.rounded_to_days);
        assert_eq!(answer.answer.names[0].key, "c.example.");
        assert!(!answer.answer.exact);
    }
}

/// The prune took the whole segment: each day takes its daily lists. A view whose open hour is in
/// that day does not allow them, as they can sum seals that the view still counts. Break: take
/// daily lists past the cutoff of the view.
#[test]
fn daily_lists_newer_than_the_view_are_not_taken() {
    let (_root, stats, log) = hand(&the_day(false), &[daily(&NAMES, 0, BOTH)], false);
    assert!(blocked(&stats, &log, WHOLE_DAY).rounded_to_days);
    stats.publish(view_of(DAY + 23 * HOUR_MS, 0, Some(CUT), 0));
    let held = blocked(&stats, &log, WHOLE_DAY);
    assert!(!held.rounded_to_days && !held.answer.exact);
    stats.publish(view_of(DAY + DAY_MS, 0, Some(CUT), 0));
    assert!(blocked(&stats, &log, WHOLE_DAY).rounded_to_days);
}

/// With no view, the hours of the range after the last seal, up to the clock, are not known: the
/// answer is not exact. A range that ends at the last seal is, and so is a range after the clock
/// or before the floor, on a store with no seal. Break: drop those hours as empty, or judge them
/// without the start of the range.
#[test]
fn the_hours_after_the_last_seal_with_no_view_are_not_exact() {
    let (root, _stats, log) = hand(&two_hours(), &[], true);
    let stats = Arc::new(Stats::new(tree(root.path()), 400));
    assert!(blocked(&stats, &log, (H0, H1)).answer.exact);
    assert!(!blocked(&stats, &log, (H0, H5)).answer.exact);
    let future = (NOW + DAY_MS, NOW + DAY_MS + HOUR_MS);
    assert!(
        blocked(&stats, &log, future).answer.exact,
        "after the clock"
    );
    let (root, _stats, log) = hand(&[], &[], true);
    let stats = Arc::new(Stats::new(tree(root.path()), 400));
    let expired = (DAY - 500 * DAY_MS, DAY - 499 * DAY_MS);
    assert!(
        blocked(&stats, &log, expired).answer.exact,
        "before the floor"
    );
}

/// Totals and `kept` hold the hours whose lists went, on the hourly path with no daily lists:
/// their questions are in `other`. `names_missing` says that an hour after `names_since` lost its
/// list, and a quiet hour or a list that went before the first name says nothing. Break: take the
/// totals from the lists, or judge `names_missing` before `names_since`.
#[test]
fn hours_whose_lists_went_keep_their_totals() {
    let mut hours = two_hours();
    hours[1].list = ListAt::Gone;
    hours[1].sampling.n = Some((3, 3));
    let (_root, stats, log) = hand(&hours, &[], true);
    let answer = top(&stats, &log, Top::Domains, (H0, H1)).answer;
    let total: u64 = answer.ranked.iter().map(|ranked| ranked.queries).sum();
    assert_eq!(total, 12);
    assert_eq!(answer.ranked.last().unwrap().queries, 6);
    assert_eq!(answer.kept, Kept::OneIn(OneIn::of(3)));
    assert_eq!((answer.names_since, answer.names_missing), (Some(H0), true));
    let mut first_gone = two_hours();
    first_gone[0].list = ListAt::Gone;
    let (_root, stats, log) = hand(&first_gone, &[], true);
    let answer = top(&stats, &log, Top::Domains, (H0, H1)).answer;
    assert_eq!(
        (answer.names_since, answer.names_missing),
        (Some(H1), false)
    );
    let mut quiet = two_hours();
    quiet.push(hour_case(H2, &[]));
    let (_root, stats, log) = hand(&quiet, &[], true);
    let answer = top(&stats, &log, Top::Domains, (H0, H2)).answer;
    assert_eq!(
        (answer.names_since, answer.names_missing),
        (Some(H0), false)
    );
}

/// `kept` over the hours of a range by the rule of today: one N is that N, two N or an N of 1
/// beside counts alone are mixed, counts alone are counts alone, and an empty range keeps every
/// question. `names_since` names the first hour with a name, and an hour of questions with no
/// name after it is `names_missing`. Break: combine the hours another way.
#[test]
fn kept_and_names_since_follow_the_rules_of_today() {
    let sampled = |n: Option<(u32, u32)>, counts: bool| Sampling { n, counts };
    let cases = [
        ([sampled(Some((1, 1)), false); 2], Kept::All),
        ([sampled(Some((3, 3)), false); 2], Kept::OneIn(OneIn::of(3))),
        (
            [sampled(Some((1, 1)), false), sampled(Some((3, 3)), false)],
            Kept::Mixed,
        ),
        ([sampled(None, true); 2], Kept::CountsAlone),
        (
            [sampled(Some((1, 1)), false), sampled(None, true)],
            Kept::Mixed,
        ),
    ];
    for (sampling, kept) in cases {
        let mut hours = two_hours();
        hours[0].sampling = sampling[0];
        hours[1].sampling = sampling[1];
        let (_root, stats, log) = hand(&hours, &[], true);
        assert_eq!(top(&stats, &log, Top::Domains, (H0, H1)).answer.kept, kept);
    }
    let (_root, stats, log) = hand(&two_hours(), &[], true);
    assert_eq!(
        top(&stats, &log, Top::Domains, (H1 + 1, H1)).answer.kept,
        Kept::All
    );
    let mut unnamed_first = two_hours();
    unnamed_first[0].names = Vec::new();
    unnamed_first[0].unnamed = (3, 0);
    let (_root, stats, log) = hand(&unnamed_first, &[], true);
    let answer = top(&stats, &log, Top::Domains, (H0, H1)).answer;
    assert_eq!(
        (answer.names_since, answer.names_missing),
        (Some(H1), false)
    );
    let mut unnamed_last = two_hours();
    unnamed_last[1].names = Vec::new();
    unnamed_last[1].unnamed = (3, 0);
    let (_root, stats, log) = hand(&unnamed_last, &[], true);
    let answer = top(&stats, &log, Top::Domains, (H0, H1)).answer;
    assert_eq!((answer.names_since, answer.names_missing), (Some(H0), true));
}

/// An early seal and the seal of the rest of its hour, which names it, are whole and exact, and
/// both lists count. An early seal alone, a seal that names an early part that went, and a seal
/// that names an unknown count of early parts are never exact, though each list is whole. Break:
/// leave out the check of the parts.
#[test]
fn an_hour_of_parts_is_exact_only_with_every_part() {
    let parts = |early: bool, ordinary: Option<u8>| {
        let mut hours = vec![hour_case(H0, &[("a.example.", 2, 2)])];
        if early {
            let mut one = hour_case(H1, &[("a.example.", 1, 1)]);
            one.early = true;
            hours.push(one);
        }
        if let Some(early_parts) = ordinary {
            let mut rest = hour_case(H1, &[("b.example.", 3, 3)]);
            rest.early_parts = early_parts;
            hours.push(rest);
        }
        let (_root, stats, log) = hand(&hours, &[], true);
        blocked(&stats, &log, (H0, H1)).answer
    };
    let whole = parts(true, Some(1));
    assert!(whole.exact);
    assert_eq!(whole.names[0].blocked + whole.names[1].blocked, 6);
    assert!(!parts(true, None).exact, "an early seal alone");
    assert!(!parts(true, Some(2)).exact, "an early part went");
    assert!(!parts(false, Some(1)).exact, "the early seal went");
    assert!(!parts(true, Some(15)).exact, "an unknown count");
}

/// The view of the open hour H2, with questions only in its next hour H3.
fn next_named(kind_names: &[(&'static str, u64, u64)], whole: bool) -> View {
    let mut view = view_of(H2, 0, Some(CUT), 0);
    view.next.figures.counters.queries = 2;
    view.next.figures.counters.blocked = 2;
    view.lists[1] = lists_of(kind_names, whole);
    view
}

/// Questions only in the next hour of the view: its names, clients and blocked names each rank,
/// and `names_since` is that hour. Its list counts as whole only where it is whole. Break: leave
/// out the next hour of the view, or take its list as whole.
#[test]
fn the_next_hour_of_the_view_names_its_keys() {
    let (_root, stats, log) = hand(&two_hours(), &[], true);
    stats.publish(next_named(&[("z.example.", 2, 2)], true));
    let next = (H2 + HOUR_MS, H2 + HOUR_MS);
    let domains = top(&stats, &log, Top::Domains, next).answer;
    assert_eq!(domains.ranked[0].key, "z.example.");
    assert_eq!(domains.names_since, Some(next.0));
    let clients = top(&stats, &log, Top::Clients, next).answer;
    assert_eq!(clients.ranked[0].key, "10.0.0.1");
    let names = blocked(&stats, &log, next).answer;
    assert_eq!(names.names[0].key, "z.example.");
    assert!(names.exact);
    stats.publish(next_named(&[("z.example.", 2, 2)], false));
    assert!(!blocked(&stats, &log, next).answer.exact);
}

/// A read takes the snapshot of the writer once, after it copied the view: a view that comes
/// while the snapshot is taken counts in the next read alone. Break: take the snapshot before
/// the view.
#[test]
fn a_read_takes_the_snapshot_after_the_view() {
    let (_root, stats, (reads, published)) = hand(&two_hours(), &[], true);
    let next = (H2 + HOUR_MS, H2 + HOUR_MS);
    let taken = Arc::new(AtomicUsize::new(0));
    let read = || {
        let (stats, published, taken) = (
            Arc::clone(&stats),
            Arc::clone(&published),
            Arc::clone(&taken),
        );
        on_slot(&reads, move |slot, reads| {
            let take = || {
                taken.fetch_add(1, Ordering::Relaxed);
                stats.publish(next_named(&[("z.example.", 2, 2)], true));
                Arc::clone(&published)
            };
            stats
                .top_blocked(slot, reads, &take, next, 10, NOW)
                .unwrap()
        })
    };
    assert!(read().answer.names.is_empty());
    assert_eq!(taken.load(Ordering::Relaxed), 1);
    assert_eq!(read().answer.names[0].key, "z.example.");
    assert_eq!(taken.load(Ordering::Relaxed), 2);
}

/// The merge stays within its bound for all that it holds at once, by a counting allocator, also
/// while its maps grow and while a day moves to the days taken. A dropped day gives its bytes
/// back. Break: leave out the old table of a map that grows, or the blocks of the keys.
#[test]
fn the_merge_stays_within_its_bound() {
    let names: Vec<String> = (0..20_000)
        .map(|key| format!("{key}-a-long-name.example."))
        .collect();
    for bound in [4_096, 100_000, 1 << 20] {
        let ((over, keys), most) = most_of(|| {
            let mut merger = Merger::new(bound);
            for (day, chunk) in names.chunks(5_000).enumerate() {
                let entries = chunk.iter().map(|name| (name.as_str(), 1, 0));
                merger.list(ListKind::Names, entries, 0, true);
                match day {
                    1 => merger.drop_day(),
                    _ => merger.keep_day(),
                }
            }
            let keys = merger.keys();
            let over = merger.over();
            drop(merger.best(usize::MAX, |(count, _)| count));
            (over, keys)
        });
        assert!(over && keys > 0, "{bound}: {keys} keys");
        let most = usize::try_from(most).unwrap();
        eprintln!("bound {bound}: {keys} keys, {most} bytes at most");
        assert!(most <= bound, "{bound}: {most} bytes");
    }
    // Each key of a day that grows its map, the old table and the new one at once.
    let ((), _) = most_of(|| {
        let mut day = Merger::new(usize::MAX);
        for name in &names[..3_000] {
            day.list(
                ListKind::Names,
                std::iter::once((name.as_str(), 1, 0)),
                0,
                true,
            );
            assert!(
                most_now() <= day.day_reach(),
                "{} past {}",
                most_now(),
                day.day_reach()
            );
        }
    });
    let mut alone = Merger::new(MERGE_BYTES);
    let entries = names[..2].iter().map(|name| (name.as_str(), 1, 0));
    alone.list(ListKind::Names, entries, 0, true);
    assert_eq!(alone.text(), 2 * key_bytes(names[0].len()));
    alone.drop_day();
    assert_eq!(alone.text(), 0, "a dropped day gives its bytes back");
}

/// The memory of a top read at the bound of its merge: 40 hours of 1,000 names each, read with a
/// bound of 1 MiB. The read holds at most the bound, one decoded lists frame, and its hours, and
/// its answer of every key takes no more than the rows that the bound keeps for it. Break: copy
/// the keys of the answer beside the map.
#[test]
fn a_top_read_holds_its_bound_and_one_frame() {
    let hours: Vec<HourCase> = (0..40)
        .map(|hour| {
            let names: Vec<(&'static str, u64, u64)> = (0..1_000)
                .map(|key| {
                    let name: &'static str =
                        Box::leak(format!("{hour}-{key}.example.").into_boxed_str());
                    (name, 2, 2)
                })
                .collect();
            hour_case(DAY + hour * HOUR_MS, &names)
        })
        .collect();
    let (_root, stats, log) = hand(&hours, &[], true);
    let range = (DAY, DAY + 39 * HOUR_MS);
    // A first read builds the catalog, which charges its own bytes.
    assert!(
        !blocked_within(&stats, &log, range, 10, 1 << 20)
            .answer
            .exact
    );
    let (reads, published) = log_parts(&log);
    let stats_held = Arc::clone(&stats);
    let (found_most, answer_most, hours_bytes) = on_slot(&reads, move |slot, reads| {
        let take = || Arc::clone(&published);
        let log = Log {
            slot,
            reads,
            take: &take,
        };
        let (found, most) = most_of(|| {
            stats_held
                .top_read(
                    &log,
                    ListKind::Blocked,
                    range,
                    super::top_tests::NOW,
                    1 << 20,
                )
                .unwrap()
        });
        let (hours_bytes, keys) = (found.hours_bytes, found.merger.keys());
        let (answer, answer_most) = most_of(|| blocked_answer(found, usize::MAX));
        assert!(!answer.answer.exact && answer.answer.names.len() > 1_000);
        let rows = keys * ROW_BYTES + 64;
        assert!(
            usize::try_from(answer_most).unwrap() <= rows,
            "{answer_most} past {rows}"
        );
        (most, answer_most, hours_bytes)
    });
    let (found_most, answer_most) = (
        usize::try_from(found_most).unwrap(),
        usize::try_from(answer_most).unwrap(),
    );
    eprintln!("read {found_most} bytes at most, answer {answer_most}, hours {hours_bytes}");
    let frame = crate::stats::LISTS_UNPACKED_BYTES + (128 << 10);
    assert!(
        found_most <= (1 << 20) + frame + hours_bytes,
        "{found_most}"
    );
    assert!(answer_most <= 1 << 20, "{answer_most}");
    // The hours of a read of a year, measured: one small entry an hour.
    let year = super::partition::Places::new(DAY, 87_600);
    eprintln!("the hours of 87,600 hours hold {} bytes", year.bytes());
    assert!(year.bytes() <= 87_600 * 48);
}

/// The hours of a read of 3,650 days, each day with 24 seals and 8 early seals, all with lists:
/// what the read keeps once its seals are in, and the most that it holds while its lists grow.
#[test]
fn the_hours_of_ten_years_of_seals_and_early_seals() {
    const DAYS: i64 = 3_650;
    let ((retained, places), most) = most_of(|| {
        let mut places = super::partition::Places::new(DAY, usize::try_from(DAYS * 24).unwrap());
        let mut add = |hour: i64, early: bool| {
            let mut one = super::catalog_tests::seal(hour, 1);
            one.early = early;
            one.lists = Some(crate::frame::Position {
                segment: 1,
                frame: 1,
            });
            let entry = super::catalog::SealEntry::of_seal(&one).unwrap();
            places.add_seal(&entry, &one);
        };
        for day in 0..DAYS {
            for index in 0..24 {
                let hour = DAY + day * DAY_MS + index * HOUR_MS;
                if index < 8 {
                    add(hour, true);
                }
                add(hour, false);
            }
        }
        places.sort();
        (places.bytes(), places.list_count())
    });
    let most = usize::try_from(most).unwrap();
    eprintln!("{places} lists: {retained} bytes kept, {most} bytes at most");
    assert_eq!(places, 116_800);
    assert_eq!(retained, 87_600 * 40 + 116_800 * 24);
    assert!(most <= 87_600 * 40 + 3 * 116_800 * 24, "{most}");
}

fn log_parts(log: &LogOf) -> LogOf {
    (Arc::clone(&log.0), Arc::clone(&log.1))
}
