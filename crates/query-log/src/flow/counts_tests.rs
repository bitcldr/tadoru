//! The count groups of the questions that the log keeps no row of: their counters of today, their
//! keys and the rest past their bound, their hours, their bytes, and their split into counts frames
//! that each fit a frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::time::Duration;

use super::counts::{Counts, forget_transports, frame_bound, merge_checked, merge_groups, split};
use super::testing::{HOUR, NOW, count};
use crate::QueryCount;
use crate::frame::{
    self, Body, CountGroup, Counters, MAX_GROUPS, MAX_HEADER, MAX_KEYS, MAX_RCODES, MAX_TYPES,
};
use crate::testing::facts;
use crate::{Privacy, Source};

fn of(at: i64, qtype: u16, rcode: u16, source: Source) -> QueryCount {
    let mut facts = facts(at, qtype, rcode, source);
    facts.elapsed = Duration::from_micros(1_500);
    facts.authoritative = Some(source == Source::Local);
    facts.transport = Some(tadoru_core::Transport::Udp);
    QueryCount::new(&facts, Privacy::STORE_ALL)
}

#[test]
fn a_question_counts_into_the_counters_of_today() {
    let mut counts = Counts::default();
    for one in [
        of(NOW, 1, 0, Source::Cache),
        of(NOW, 1, 2, Source::Forwarded),
        of(NOW, 28, 3, Source::Blocked),
        of(NOW, 28, 5, Source::Blocked),
        of(NOW, 6, 0, Source::Local),
    ] {
        counts.add(&one, Duration::ZERO, 0);
    }
    let (groups, bytes, oldest, _) = counts.take();
    assert!(bytes > 0);
    assert_eq!(oldest, Some(Duration::ZERO));
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert_eq!(group.hour, NOW.div_euclid(HOUR) * HOUR);
    let c = &group.counters;
    assert_eq!((c.queries, c.blocked, c.cached), (5, 2, 1));
    // A SERVFAIL fails, and a refusal of policy is no failure, whatever its code.
    assert_eq!((c.failed, c.failures), (1, 1));
    assert_eq!(c.authoritative, 1);
    assert_eq!(c.source(Source::Blocked), 2);
    assert_eq!(c.transport(tadoru_core::Transport::Udp), 5);
    assert_eq!(c.types, [(1, 2), (6, 1), (28, 2)]);
    assert_eq!(c.rcodes, [(0, 2), (2, 1), (3, 1), (5, 1)]);
    let band = crate::bands::band_of(1_500);
    assert_eq!((c.bands[band], c.band_sums[band]), (5, 7_500));
    assert!(counts.is_empty());
}

/// The AA bit of an answer that this server did not give from a zone of its own is no
/// authoritative answer, as the counters of today and the rows say. Break: count the AA bit of
/// any source.
#[test]
fn only_a_local_answer_with_the_aa_bit_counts_as_authoritative() {
    let mut counts = Counts::default();
    for (source, aa) in [
        (Source::Local, true),
        (Source::Local, false),
        (Source::Forwarded, true),
        (Source::Recursed, true),
    ] {
        let mut facts = facts(NOW, 1, 0, source);
        facts.authoritative = Some(aa);
        counts.add(
            &QueryCount::new(&facts, Privacy::STORE_ALL),
            Duration::ZERO,
            0,
        );
    }
    let (groups, _, _, _) = counts.take();
    assert_eq!(groups[0].counters.queries, 4);
    assert_eq!(groups[0].counters.authoritative, 1);
}

#[test]
fn keys_past_their_bound_count_in_the_rest_and_hours_rise() {
    let mut counts = Counts::default();
    let mut grew = 0;
    for qtype in 0..MAX_TYPES as u16 + 10 {
        grew += counts.add(&count(NOW, qtype + 1), Duration::from_secs(5), 0);
    }
    counts.add(&count(NOW - 3 * HOUR, 1), Duration::from_secs(2), 0);
    // A key that a group holds already adds no byte.
    assert_eq!(counts.add(&count(NOW, 1), Duration::from_secs(9), 0), 0);
    let (groups, bytes, oldest, _) = counts.take();
    assert!(bytes >= grew, "{bytes} {grew}");
    assert_eq!(oldest, Some(Duration::from_secs(2)));
    let hours: Vec<i64> = groups.iter().map(|group| group.hour).collect();
    assert!(hours[0] < hours[1]);
    let now = &groups[1].counters;
    assert_eq!(now.types.len(), MAX_TYPES);
    assert_eq!(now.other_types, 10);
    assert_eq!(now.queries, MAX_TYPES as u64 + 11);
}

/// A group of the hour `n` that holds `types` types and `rcodes` codes.
fn group(n: i64, types: usize, rcodes: usize) -> CountGroup {
    CountGroup {
        hour: n * HOUR,
        counters: Counters {
            queries: 1,
            types: (0..types as u16).map(|key| (key, 1)).collect(),
            rcodes: (0..rcodes as u16).map(|key| (key, 1)).collect(),
            ..Counters::default()
        },
    }
}

#[test]
fn the_split_keeps_each_counts_frame_within_its_groups_and_its_keys() {
    let many: Vec<CountGroup> = (0..2_500).map(|n| group(n, 1, 1)).collect();
    let frames = split(many);
    let sizes: Vec<usize> = frames.iter().map(Vec::len).collect();
    assert_eq!(sizes, [MAX_GROUPS, MAX_GROUPS, 2_500 - 2 * MAX_GROUPS]);
    let full: Vec<CountGroup> = (0..500).map(|n| group(n, MAX_TYPES, MAX_RCODES)).collect();
    let frames = split(full);
    let per = MAX_KEYS / (MAX_TYPES + MAX_RCODES);
    assert_eq!(frames[0].len(), per);
    assert_eq!(frames.iter().map(Vec::len).sum::<usize>(), 500);
    // Each frame encodes and reads back, so each is within the bounds of a frame.
    for groups in frames {
        let bytes = frame::write(0, &Body::Counts(groups)).unwrap();
        assert!(frame::Header::parse(&bytes).is_ok());
    }
    assert_eq!(split(Vec::new()), Vec::<Vec<CountGroup>>::new());
}

#[test]
fn a_merge_sums_each_hour_once_and_keeps_its_keys_within_their_bound() {
    let mut into = BTreeMap::new();
    let mut first = group(0, 0, 0).counters;
    first.queries = 2;
    first.types = vec![(1, 1), (5, 2)];
    first.sources[0] = 2;
    into.insert(0, first);
    let mut same = group(0, 0, 0).counters;
    same.queries = 3;
    same.types = vec![(1, 4), (7, 1)];
    same.rcodes = vec![(2, 3)];
    same.sources[0] = 3;
    same.bands[2] = 3;
    merge_groups(
        &mut into,
        [
            group(1, 1, 1),
            CountGroup {
                hour: 0,
                counters: same,
            },
        ],
    );
    assert_eq!(into.keys().copied().collect::<Vec<_>>(), [0, HOUR]);
    let merged = &into[&0];
    assert_eq!(merged.queries, 5);
    assert_eq!(merged.types, [(1, 5), (5, 2), (7, 1)]);
    assert_eq!(merged.rcodes, [(2, 3)]);
    assert_eq!((merged.sources[0], merged.bands[2]), (5, 3));
    // A group at the bound of its types counts a new type in the rest.
    let mut full = BTreeMap::new();
    full.insert(0, group(0, MAX_TYPES, MAX_RCODES).counters);
    let mut more = group(0, 0, 0).counters;
    more.types = vec![(MAX_TYPES as u16 + 1, 6), (0, 2)];
    more.rcodes = vec![(MAX_RCODES as u16 + 1, 4)];
    merge_groups(
        &mut full,
        [CountGroup {
            hour: 0,
            counters: more,
        }],
    );
    let full = &full[&0];
    assert_eq!((full.types.len(), full.other_types), (MAX_TYPES, 6));
    assert_eq!(full.types[0], (0, 3));
    assert_eq!((full.rcodes.len(), full.other_rcodes), (MAX_RCODES, 4));
}

/// A group of the hour `n` whose counters and keys are random, so the frame barely compresses,
/// with `keys` of its types and codes.
fn random_group(n: i64, keys: usize) -> CountGroup {
    let mut counters = Counters {
        queries: rand::random(),
        blocked: rand::random(),
        cached: rand::random(),
        failed: rand::random(),
        failures: rand::random(),
        authoritative: rand::random(),
        other_types: rand::random(),
        other_rcodes: rand::random(),
        ..Counters::default()
    };
    for value in counters
        .sources
        .iter_mut()
        .chain(counters.transports.iter_mut())
        .chain(counters.bands.iter_mut())
        .chain(counters.band_sums.iter_mut())
    {
        *value = rand::random::<u64>().max(1);
    }
    let types = keys.min(MAX_TYPES);
    counters.types = (0..types as u16)
        .map(|key| (key, rand::random::<u64>().max(1)))
        .collect();
    let rcodes = keys.saturating_sub(types).min(MAX_RCODES);
    counters.rcodes = (0..rcodes as u16)
        .map(|key| (key, rand::random::<u64>().max(1)))
        .collect();
    CountGroup {
        hour: n * HOUR,
        counters,
    }
}

#[test]
fn the_bound_of_a_counts_frame_holds_its_bytes_with_counters_that_barely_compress() {
    for round in 0..20 {
        let keys = [0, 1, 40, MAX_TYPES + MAX_RCODES][round % 4];
        let groups: Vec<CountGroup> = (0..1_500).map(|n| random_group(n, keys)).collect();
        for groups in split(groups) {
            let bound = frame_bound(&groups) + MAX_HEADER;
            let bytes = frame::write(0, &Body::Counts(groups)).unwrap();
            assert!(bytes.len() <= bound, "{} > {bound}", bytes.len());
        }
    }
}

/// The strip of the transports of the groups that the intake filled keeps every other counter
/// and the bytes that the groups charge. Breaks: the strip zeroes the questions too, or the bytes.
#[test]
fn the_strip_of_the_transports_keeps_every_other_counter() {
    let fill = || {
        let mut counts = Counts::default();
        counts.add(&of(NOW, 28, 0, Source::Forwarded), Duration::ZERO, 0);
        counts.add(&of(NOW - HOUR, 1, 3, Source::Cache), Duration::ZERO, 0);
        counts
    };
    let mut stripped = fill();
    stripped.forget_transports();
    assert_eq!(stripped.transports(), 0);
    let (after, bytes, _, _) = stripped.take();
    let (mut before, bytes_before, _, _) = fill().take();
    assert!(bytes_before > 0);
    assert_eq!(bytes, bytes_before, "the charge of the bytes");
    // The expected groups by hand, not by the strip under test.
    for group in &mut before {
        assert_eq!(group.counters.queries, 1);
        assert_eq!(group.counters.transports.iter().sum::<u64>(), 1);
        group.counters.transports = Default::default();
    }
    assert_eq!(after, before);
    let mut one = after[0].counters.clone();
    *one.transport_mut(tadoru_core::Transport::Tls) = 4;
    forget_transports(&mut one);
    assert_eq!(one, after[0].counters);
}

/// A merge keeps only the transports of the side checked at the later count of the offs, in
/// both directions, and every question of both. Break: the merge ignores the counts of the offs.
#[test]
fn a_merge_keeps_the_transports_of_the_later_side_alone() {
    let group = |hour: i64, transport: tadoru_core::Transport| {
        let mut counters = Counters {
            queries: 1,
            ..Counters::default()
        };
        *counters.transport_mut(transport) = 1;
        CountGroup { hour, counters }
    };
    let udp = tadoru_core::Transport::Udp;
    let tls = tadoru_core::Transport::Tls;
    // The groups come checked later than the side they merge into.
    let mut into = BTreeMap::from([(NOW, group(NOW, udp).counters)]);
    let mut offs = 1;
    merge_checked(&mut into, &mut offs, vec![group(NOW, tls)], 2);
    assert_eq!(
        (
            into[&NOW].queries,
            into[&NOW].transport(udp),
            into[&NOW].transport(tls)
        ),
        (2, 0, 1)
    );
    assert_eq!(offs, 2);
    // The groups come checked before the side they merge into.
    let mut into = BTreeMap::from([(NOW, group(NOW, udp).counters)]);
    let mut offs = 2;
    merge_checked(&mut into, &mut offs, vec![group(NOW, tls)], 1);
    assert_eq!(
        (
            into[&NOW].queries,
            into[&NOW].transport(udp),
            into[&NOW].transport(tls)
        ),
        (2, 1, 0)
    );
    assert_eq!(offs, 2);
    // At the same count both keep theirs.
    let mut into = BTreeMap::from([(NOW, group(NOW, udp).counters)]);
    let mut offs = 2;
    merge_checked(&mut into, &mut offs, vec![group(NOW, tls)], 2);
    assert_eq!(
        (into[&NOW].transport(udp), into[&NOW].transport(tls)),
        (1, 1)
    );
}
