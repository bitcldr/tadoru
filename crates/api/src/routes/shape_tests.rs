//! The JSON that the query log writes for a page and for each answer of the stats, held to the
//! answer of its route for the same answer: the names, the order of the fields, the words and the
//! fields left out.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::queries::queries_of;

/// J-1: over 300 seeded pages of every shape, the bytes that the query log writes for a page
/// equal those of the answer of the route. Breaks: J1a, the writer leaves `client_group` out.
/// J1b, it writes `path` as its text. J1c, it writes the words of a time sort in a `before`
/// newest first.
#[test]
fn the_json_of_a_page_is_the_answer_of_the_route() {
    for seed in 0..300 {
        let (page, order) = query_log::seeded_page(seed, 40, 300);
        let written = query_log::page_json(page.clone(), order);
        let answered = serde_json::to_vec(&queries_of(page, order)).unwrap();
        assert!(
            written == answered,
            "seed {seed}:\n{}\n{}",
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(&answered)
        );
    }
}

/// The two texts, shown where they differ.
fn same(what: &str, seed: u64, written: &[u8], answered: &[u8]) {
    assert!(
        written == answered,
        "{what}, seed {seed}:\n{}\n{}",
        String::from_utf8_lossy(written),
        String::from_utf8_lossy(answered)
    );
}

/// J-3: over 300 seeded lists of hours, with every field present and absent, types and codes
/// with no name, a remainder and every `kept`, the bytes that the query log writes for the hours
/// equal those of the answer of the route, with `estimated` set and not. Breaks: J3a, the writer
/// leaves `devices` out. J3b, it keys `qtypes` by the number. J3c, the route leaves `estimated`
/// out of `Hour`.
#[test]
fn the_json_of_the_hours_is_the_answer_of_the_route() {
    for seed in 0..300 {
        let hours = query_log::seeded_hours(seed, 40);
        let answered: Vec<super::stats::Hour> = hours
            .iter()
            .map(|hour| super::stats::Hour {
                estimated: hour.estimated,
                ..super::stats::Hour::from(hour.hourly.clone())
            })
            .collect();
        let answered = serde_json::to_vec(&answered).unwrap();
        same("hourly", seed, &query_log::hours_json(hours), &answered);
    }
}

/// J-4: over 300 seeded latencies, with and without bands and with the last band, the bytes that
/// the query log writes equal those of the answer of the route. Break J4, the writer writes a
/// `to_us` of the last band as `null`.
#[test]
fn the_json_of_a_latency_is_the_answer_of_the_route() {
    for seed in 0..300 {
        let latency = query_log::seeded_latency(seed);
        let answered = serde_json::to_vec(&super::stats::Latency::from(latency)).unwrap();
        same(
            "latency",
            seed,
            &query_log::latency_json(latency),
            &answered,
        );
    }
}

/// J-5: over 300 seeded top lists, with names that JSON escapes, `other` and every `kept`, the
/// bytes that the query log writes equal those of the answer of the route, with
/// `rounded_to_days` set and not. Breaks: J5, the writer writes `one_in` beside `kept: all`.
/// J5b, the route leaves `rounded_to_days` out of `TopList`.
#[test]
fn the_json_of_a_top_list_is_the_answer_of_the_route() {
    for seed in 0..300 {
        let top = query_log::seeded_top(seed, 60, 200);
        let answered = serde_json::to_vec(&super::stats::TopList {
            rounded_to_days: top.rounded_to_days,
            ..super::stats::top_list_of(top.answer.clone())
        })
        .unwrap();
        same("top", seed, &query_log::top_json(top), &answered);
    }
}

/// J-6: the same for the lists of the most blocked names. Breaks: J6, the writer leaves `exact`
/// out. J6b, the route leaves `rounded_to_days` out of `TopBlocked`.
#[test]
fn the_json_of_a_blocked_list_is_the_answer_of_the_route() {
    for seed in 0..300 {
        let top = query_log::seeded_blocked(seed, 60, 200);
        let answered = serde_json::to_vec(&super::stats::TopBlocked {
            rounded_to_days: top.rounded_to_days,
            ..super::stats::top_blocked_of(top.answer.clone())
        })
        .unwrap();
        same("blocked", seed, &query_log::blocked_json(top), &answered);
    }
}
