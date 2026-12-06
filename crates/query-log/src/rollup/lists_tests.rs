//! The top lists: the bound of a frame of lists, the cut of long names, and the merge of the hourly
//! lists of a day.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::hour_tests::DAY;
use super::lists::{
    DayHours, LIST_BYTES, LIST_KEYS, OwnedList, OwnedLists, daily, fit_daily, fit_hourly,
};
use crate::frame::{self, Before, Body, DailyLists, HourlyLists, Read};

fn list(keys: &[(&str, u64)], other: u64, whole: bool) -> OwnedList {
    OwnedList {
        entries: keys
            .iter()
            .map(|(key, count)| ((*key).into(), *count, 0))
            .collect(),
        other,
        whole,
    }
}

fn lists(names: OwnedList) -> OwnedLists {
    OwnedLists {
        names,
        ..OwnedLists::default()
    }
}

/// The frame of the hourly lists `lists`, as the log holds it.
fn hourly_frame(hour: i64, lists: &OwnedLists) -> Vec<u8> {
    frame::write(
        3,
        &Body::HourlyLists(Box::new(HourlyLists {
            hour,
            lists: lists.view(),
        })),
    )
    .unwrap()
}

/// A thousand names of `length` bytes, with counts that fall, so their order is their place, and
/// blocked counts that a cut keeps with their keys.
fn long_names(length: usize) -> OwnedList {
    let entries = (0..LIST_KEYS)
        .map(|n| {
            let mut name = format!("{n:04}");
            name.extend(std::iter::repeat_n('x', length - 4));
            (
                name.into_boxed_str(),
                (LIST_KEYS - n) as u64 + 1,
                (n % 3) as u64,
            )
        })
        .collect();
    OwnedList {
        entries,
        other: 7,
        whole: true,
    }
}

/// [`long_names`] that zstd cannot pack well: each a counter and random letters.
fn unpacked_names(length: usize) -> OwnedList {
    let mut seed = 0x6c69_7374_u64;
    let mut names = long_names(length);
    for (name, _, _) in &mut names.entries {
        let mut text: String = name[..4].to_owned();
        for _ in 4..length {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            text.push(char::from(b'a' + (seed >> 59) as u8 % 26));
        }
        *name = text.into_boxed_str();
    }
    names
}

#[test]
fn lists_that_fit_stay_whole_and_read_back() {
    let given = OwnedLists {
        names: list(&[("a.example", 3), ("b.example", 1)], 0, true),
        clients: list(&[("10.0.0.1", 4)], 0, true),
        blocked: OwnedList {
            entries: vec![("ads.example".into(), 1, 1)],
            other: 2,
            whole: false,
        },
    };
    let fitted = fit_hourly(DAY, given.clone());
    assert_eq!(fitted, given);
    let bytes = hourly_frame(DAY, &fitted);
    let mut unpacked = Vec::new();
    let Ok(Read::Valid {
        body: Body::HourlyLists(read),
        ..
    }) = frame::read(&bytes, 0, Before::default(), &mut unpacked)
    else {
        panic!("the frame of the lists does not read");
    };
    assert_eq!(OwnedLists::of(&read.lists), given);
}

#[test]
fn long_names_that_do_not_fit_keep_the_most_that_fit() {
    let names = unpacked_names(200);
    let total: u64 = names.entries.iter().map(|(_, count, _)| count).sum::<u64>() + names.other;
    let fitted = fit_hourly(DAY, lists(names.clone()));
    let kept = fitted.names.entries.len();
    assert!(kept > 0 && kept < LIST_KEYS, "kept {kept}");
    assert!(hourly_frame(DAY, &fitted).len() <= LIST_BYTES);
    // One more key does not fit: the cut keeps the most that fit.
    let entries = names.entries[..=kept].to_vec();
    let listed: u64 = entries.iter().map(|(_, count, _)| count).sum();
    let more = OwnedList {
        entries,
        other: total - listed,
        whole: false,
    };
    assert!(hourly_frame(DAY, &lists(more)).len() > LIST_BYTES);
    // The keys kept are the first ones, the rest are in `other`, and the list is not whole.
    assert_eq!(fitted.names.entries[..], names.entries[..kept]);
    let sum: u64 = fitted
        .names
        .entries
        .iter()
        .map(|(_, count, _)| count)
        .sum::<u64>();
    assert_eq!(sum + fitted.names.other, total);
    assert!(!fitted.names.whole);
}

#[test]
fn the_daily_lists_sum_the_hours_and_stay_whole_only_where_each_hour_was() {
    let one = lists(list(&[("a.example", 3), ("b.example", 1)], 0, true));
    let two = lists(list(&[("b.example", 4), ("c.example", 1)], 2, true));
    let day = daily(&[&one, &two]);
    assert_eq!(
        day.names,
        list(
            &[("b.example", 5), ("a.example", 3), ("c.example", 1)],
            2,
            true
        )
    );
    let cut = lists(list(&[("a.example", 1)], 0, false));
    assert!(!daily(&[&one, &cut]).names.whole);
    // A day of more than a thousand keys keeps a thousand.
    let many: Vec<OwnedLists> = (0..3)
        .map(|hour| {
            let entries = (0..600)
                .map(|n| (format!("h{hour}-{n}.example").into_boxed_str(), 1, 0))
                .collect();
            lists(OwnedList {
                entries,
                other: 0,
                whole: true,
            })
        })
        .collect();
    let day = daily(&many.iter().collect::<Vec<_>>());
    assert_eq!(day.names.entries.len(), LIST_KEYS);
    assert_eq!(day.names.other, 800);
    assert!(!day.names.whole);
}

#[test]
fn the_daily_lists_fit_their_frame_with_their_missing_hours() {
    let names = unpacked_names(240);
    let fitted = fit_daily(
        DAY,
        DayHours {
            missing: 0b101,
            ..DayHours::default()
        },
        lists(names),
    );
    let bytes = frame::write(
        9,
        &Body::DailyLists(Box::new(DailyLists {
            day: DAY,
            missing: 0b101,
            named: [0; 3],
            origin: None,
            lists: fitted.view(),
        })),
    )
    .unwrap();
    assert!(bytes.len() <= LIST_BYTES);
    let kept = fitted.names.entries.len();
    assert!(kept > 0 && kept < LIST_KEYS, "kept {kept}");
}
