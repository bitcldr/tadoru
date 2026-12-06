//! The counters of an hour: the rules of today for each counter, a row and a count of the same
//! question counting the same, the rule of the devices, the percentiles, and each bound with its
//! estimate. Also the helpers that the other tests of the rollups share.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tadoru_core::Transport;

use super::hour::{Bounds, Figures, Hour, OPEN_HOUR};
use super::{HOUR_MS, LIST_KEYS};
use crate::bands::{BANDS, band_of};
use crate::frame::{Client, Counters, Row};
use crate::{Kind, PolicyState, Source};

/// 2026-12-03 00:00 UTC, in milliseconds.
pub(super) const DAY: i64 = 1_796_256_000_000;

/// A question of the cache, of type A and NOERROR, at `at`, from the client `10.0.0.<client>`
/// with no name, for `name`.
pub(super) fn row(id: u64, at: i64, name: Option<&'static str>, client: u8) -> Row<'static> {
    Row {
        id,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 1,
        source: Source::Cache,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Kind::Query,
        authoritative: None,
        extended_errors: None,
        transport: Some(Transport::Udp),
        name,
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, client))),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// A question as the tests make it: what both a row and a count of it carry.
#[derive(Debug, Clone, Copy)]
pub(super) struct Asked {
    pub(super) source: Source,
    pub(super) rcode: u16,
    pub(super) qtype: u16,
    pub(super) authoritative: bool,
    pub(super) transport: Option<Transport>,
    pub(super) elapsed_us: u32,
}

pub(super) const SOURCES: [Source; 7] = [
    Source::Cache,
    Source::Stale,
    Source::Synthesized,
    Source::Forwarded,
    Source::Recursed,
    Source::Local,
    Source::Blocked,
];

const TRANSPORTS: [Option<Transport>; 4] = [
    Some(Transport::Udp),
    Some(Transport::Tcp),
    Some(Transport::Https),
    None,
];

/// A random question, of many record types.
pub(super) fn asked(rng: &mut StdRng) -> Asked {
    Asked {
        source: SOURCES[rng.random_range(0..SOURCES.len())],
        rcode: [0, 0, 2, 3, 5][rng.random_range(0..5)],
        qtype: rng.random_range(0..200),
        authoritative: rng.random_bool(0.3),
        transport: TRANSPORTS[rng.random_range(0..TRANSPORTS.len())],
        elapsed_us: rng.random_range(0..3_000_000),
    }
}

/// The row of `asked`.
pub(super) fn row_of(asked: Asked, id: u64, at: i64) -> Row<'static> {
    Row {
        source: asked.source,
        rcode: asked.rcode,
        qtype: asked.qtype,
        authoritative: Some(asked.authoritative),
        transport: asked.transport,
        elapsed_us: asked.elapsed_us,
        ..row(id, at, Some("a.example"), 1)
    }
}

/// The counters of one question of `asked`, by the rules of today, counted by hand.
pub(super) fn counters_of(asked: Asked) -> Counters {
    let mut counters = Counters {
        queries: 1,
        ..Counters::default()
    };
    counters.blocked = u64::from(asked.source == Source::Blocked);
    counters.cached = u64::from(asked.source == Source::Cache);
    counters.failed = u64::from(asked.rcode == 2);
    counters.failures = u64::from(asked.source != Source::Blocked && !matches!(asked.rcode, 0 | 3));
    counters.authoritative = u64::from(asked.source == Source::Local && asked.authoritative);
    *counters.source_mut(asked.source) = 1;
    if let Some(transport) = asked.transport {
        *counters.transport_mut(transport) = 1;
    }
    counters.types = vec![(asked.qtype, 1)];
    counters.rcodes = vec![(asked.rcode, 1)];
    let band = band_of(i64::from(asked.elapsed_us));
    counters.bands[band] = 1;
    counters.band_sums[band] = asked.elapsed_us.into();
    counters
}

fn figures(hour: &mut Hour) -> Figures {
    hour.figures()
}

#[test]
fn each_counter_follows_the_rule_of_today() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    let blocked = Row {
        source: Source::Blocked,
        rcode: 0,
        ..row(1, DAY, Some("ads.example"), 1)
    };
    let servfail = Row {
        source: Source::Forwarded,
        rcode: 2,
        ..row(2, DAY, Some("a.example"), 1)
    };
    let local_aa = Row {
        source: Source::Local,
        authoritative: Some(true),
        ..row(3, DAY, Some("zone.example"), 1)
    };
    // The AA bit of another source is no authoritative answer of this server.
    let forwarded_aa = Row {
        source: Source::Forwarded,
        authoritative: Some(true),
        rcode: 3,
        ..row(4, DAY, Some("b.example"), 1)
    };
    let update = Row {
        kind: Kind::Update,
        ..row(5, DAY, Some("zone.example"), 1)
    };
    for row in [&blocked, &servfail, &local_aa, &forwarded_aa, &update] {
        hour.count_row(row, 1);
    }
    let counters = hour.counters();
    assert_eq!(counters.queries, 4, "an update is no question");
    assert_eq!(counters.blocked, 1);
    assert_eq!(counters.cached, 0);
    assert_eq!(counters.failed, 1);
    assert_eq!(
        counters.failures, 1,
        "SERVFAIL alone: blocked and NXDOMAIN are no failure"
    );
    assert_eq!(counters.authoritative, 1);
    assert_eq!(counters.source(Source::Forwarded), 2);
    assert_eq!(counters.transport(Transport::Udp), 4);
    assert_eq!(counters.types, vec![(1, 4)]);
    assert_eq!(counters.rcodes, vec![(0, 2), (2, 1), (3, 1)]);
}

#[test]
fn rows_and_counts_together_equal_a_count_of_every_question() {
    let mut rng = StdRng::seed_from_u64(0x686f_7572);
    for _ in 0..50 {
        let mut hour = Hour::new(DAY, OPEN_HOUR);
        let mut expected = Counters::default();
        let mut group = Counters::default();
        for id in 1..=rng.random_range(1..400u64) {
            let asked = asked(&mut rng);
            super::add_counters(&mut expected, &counters_of(asked));
            match rng.random_bool(0.5) {
                true => hour.count_row(&row_of(asked, id, DAY + id as i64), 1),
                false => super::add_counters(&mut group, &counters_of(asked)),
            }
            if rng.random_bool(0.05) {
                hour.count_group(&std::mem::take(&mut group));
            }
        }
        hour.count_group(&group);
        assert_eq!(hour.counters(), &expected);
    }
}

#[test]
fn types_and_codes_past_their_bound_count_together() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    for qtype in 0..300u16 {
        hour.count_row(
            &Row {
                qtype,
                rcode: qtype % 100,
                ..row(u64::from(qtype) + 1, DAY, None, 1)
            },
            1,
        );
    }
    let counters = hour.counters();
    assert_eq!(counters.types.len(), crate::frame::MAX_TYPES);
    assert_eq!(counters.other_types, 300 - crate::frame::MAX_TYPES as u64);
    assert_eq!(counters.rcodes.len(), crate::frame::MAX_RCODES);
    assert_eq!(
        counters.other_rcodes,
        300 - 3 * crate::frame::MAX_RCODES as u64
    );
}

#[test]
fn a_list_and_its_other_hold_the_weight_of_every_named_row() {
    let mut rng = StdRng::seed_from_u64(0x7765_6967);
    let names: Vec<&'static str> = (0..1500)
        .map(|n| &*Box::leak(format!("n{n}.example").into_boxed_str()))
        .collect();
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    let mut weights = 0u64;
    for id in 1..5_000u64 {
        let weight = [1, 1, 10][rng.random_range(0..3)];
        let name = names[rng.random_range(0..names.len())];
        hour.count_row(&row(id, DAY, Some(name), 1), weight);
        weights += weight;
    }
    let names = hour.lists().names;
    let listed: u64 = names.entries.iter().map(|(_, count, _)| count).sum();
    assert_eq!(listed + names.other, weights);
    assert!(names.entries.windows(2).all(|pair| pair[0].1 >= pair[1].1));
}

#[test]
fn a_device_is_a_name_or_an_address_with_no_name() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    let named = |address: u8, name: &'static str| Row {
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, address))),
            name: Some(name),
            group: None,
        }),
        ..row(1, DAY, Some("a.example"), address)
    };
    // One named client on two addresses is one device.
    hour.count_row(&named(1, "laptop"), 1);
    hour.count_row(&named(2, "laptop"), 1);
    // Two addresses with no name are two devices, and the fallback name is no name.
    hour.count_row(&row(3, DAY, None, 3), 1);
    hour.count_row(&row(4, DAY, None, 4), 1);
    hour.count_row(&named(4, tadoru_core::ClientName::FALLBACK), 1);
    // A client named as an address and that address with no name are two devices.
    hour.count_row(&named(5, "10.0.0.6"), 1);
    hour.count_row(&row(6, DAY, None, 6), 1);
    // A row with no client is no device.
    hour.count_row(
        &Row {
            client: None,
            ..row(7, DAY, None, 7)
        },
        1,
    );
    let figures = figures(&mut hour);
    assert_eq!(figures.devices, 5);
    assert!(!figures.devices_estimated);
    assert_eq!(figures.counters.queries, 8);
}

#[test]
fn a_device_set_at_its_bound_of_bytes_stops_its_count() {
    // Each device of an address of four bytes costs 2 * 5 + 64 bytes.
    let bounds = Bounds {
        device_bytes: 74 * 10,
        ..OPEN_HOUR
    };
    let mut hour = Hour::new(DAY, bounds);
    for client in 0..20 {
        hour.count_row(&row(1, DAY, None, client), 1);
    }
    let figures = hour.figures();
    assert_eq!(figures.devices, 10);
    assert!(figures.devices_estimated);
    // A device that the set holds still counts no more, and the count stays stopped.
    hour.count_row(&row(2, DAY, None, 0), 1);
    assert_eq!(hour.figures().devices, 10);
}

#[test]
fn a_device_set_at_its_count_stops_too() {
    let bounds = Bounds {
        devices: 3,
        ..OPEN_HOUR
    };
    let mut hour = Hour::new(DAY, bounds);
    for client in 0..5 {
        hour.count_row(&row(1, DAY, None, client), 1);
    }
    let figures = hour.figures();
    assert_eq!((figures.devices, figures.devices_estimated), (3, true));
}

#[test]
fn the_percentiles_are_the_nearest_rank_of_rows_and_counts() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    for (id, elapsed_us) in [400, 100, 300, 200].into_iter().enumerate() {
        hour.count_row(
            &Row {
                elapsed_us,
                ..row(id as u64, DAY, None, 1)
            },
            1,
        );
    }
    // Four questions make the second the median, and the fourth the 95th and the 99th.
    assert_eq!(hour.figures().percentiles, Some([200, 400, 400]));
    // Six counted questions in the band of 250 us, with a mean of 250 us: the median moves to
    // them.
    let band = band_of(250);
    let mut group = Counters {
        queries: 6,
        ..Counters::default()
    };
    group.bands[band] = 6;
    group.band_sums[band] = 6 * 250;
    hour.count_group(&group);
    let figures = hour.figures();
    assert_eq!(figures.percentiles, Some([250, 400, 400]));
    assert!(!figures.times_estimated);
    assert_eq!(Hour::new(DAY, OPEN_HOUR).figures().percentiles, None);
}

#[test]
fn times_past_their_bound_take_the_percentiles_from_the_bands() {
    let bounds = Bounds {
        times: 3,
        ..OPEN_HOUR
    };
    let mut hour = Hour::new(DAY, bounds);
    for (id, elapsed_us) in [10, 10, 10, 5_000_000].into_iter().enumerate() {
        hour.count_row(
            &Row {
                elapsed_us,
                ..row(id as u64, DAY, None, 1)
            },
            1,
        );
    }
    let figures = hour.figures();
    assert!(figures.times_estimated);
    // Each percentile is the mean time of the questions of its band.
    assert_eq!(figures.percentiles, Some([10, 5_000_000, 5_000_000]));
    assert_eq!(BANDS, figures.counters.bands.len());
}

#[test]
fn the_lists_weigh_each_row_and_keep_their_order() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    hour.count_row(&row(1, DAY, Some("b.example"), 1), 1);
    hour.count_row(&row(2, DAY, Some("a.example"), 2), 1);
    hour.count_row(
        &Row {
            source: Source::Blocked,
            ..row(3, DAY, Some("ads.example"), 2)
        },
        1,
    );
    let lists = hour.lists();
    let keys = |list: &super::OwnedList| -> Vec<(String, u64, u64)> {
        list.entries
            .iter()
            .map(|(key, count, blocked)| (key.to_string(), *count, *blocked))
            .collect()
    };
    // Equal counts take the order of the keys. Each key counts its blocked questions too.
    assert_eq!(
        keys(&lists.names),
        [
            ("a.example", 1, 0),
            ("ads.example", 1, 1),
            ("b.example", 1, 0)
        ]
        .map(|(key, count, blocked)| (key.to_owned(), count, blocked))
    );
    assert_eq!(keys(&lists.blocked), [("ads.example".to_owned(), 1, 1)]);
    assert_eq!(
        keys(&lists.clients),
        [("10.0.0.2".to_owned(), 2, 1), ("10.0.0.1".to_owned(), 1, 0)]
    );
    assert!(lists.names.whole && lists.clients.whole && lists.blocked.whole);
    // A sampled row weighs its N, and no list of the hour then holds every key.
    hour.count_row(&row(4, DAY, Some("b.example"), 1), 10);
    let lists = hour.lists();
    assert_eq!(lists.names.entries[0], ("b.example".into(), 11, 0));
    assert!(!lists.names.whole && !lists.clients.whole);
}

#[test]
fn a_key_past_the_bounds_of_the_maps_goes_to_other() {
    let bounds = Bounds {
        top_keys: 2,
        ..OPEN_HOUR
    };
    let mut hour = Hour::new(DAY, bounds);
    for (id, name) in ["a.example", "b.example", "c.example", "a.example"]
        .into_iter()
        .enumerate()
    {
        hour.count_row(&row(id as u64, DAY, Some(name), 1), 1);
    }
    let names = hour.lists().names;
    assert_eq!(
        names.entries,
        vec![("a.example".into(), 2, 0), ("b.example".into(), 1, 0)]
    );
    assert_eq!(names.other, 1);
    assert!(!names.whole);
    // The bytes of the three maps together: each key costs twice its bytes and 64.
    let bounds = Bounds {
        top_bytes: 2 * (2 * 9 + 64),
        ..OPEN_HOUR
    };
    let mut hour = Hour::new(DAY, bounds);
    for (id, name) in ["a.example", "b.example", "c.example"]
        .into_iter()
        .enumerate()
    {
        hour.count_row(
            &Row {
                client: None,
                ..row(id as u64, DAY, Some(name), 1)
            },
            1,
        );
    }
    let names = hour.lists().names;
    assert_eq!(
        (names.entries.len(), names.other, names.whole),
        (2, 1, false)
    );
}

#[test]
fn a_list_holds_a_thousand_keys_and_the_rest_in_other() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    let names: Vec<String> = (0..LIST_KEYS + 5)
        .map(|n| format!("n{n:05}.example"))
        .collect();
    let names: Vec<&'static str> = names
        .into_iter()
        .map(|name| &*Box::leak(name.into_boxed_str()))
        .collect();
    for (id, name) in names.iter().enumerate() {
        hour.count_row(&row(id as u64, DAY + HOUR_MS / 2, Some(name), 1), 1);
    }
    let list = hour.lists().names;
    assert_eq!(list.entries.len(), LIST_KEYS);
    assert_eq!(list.other, 5);
    assert!(!list.whole);
    assert_eq!(&*list.entries[0].0, "n00000.example");
}

/// The questions of a counts group are in no top list, so a group with questions makes each list
/// of its hour not whole: an hour of counts alone, and an hour whose kept rows each weigh one.
/// A group with no question changes nothing. Break: leave the lists whole at a counts group.
#[test]
fn a_counts_group_with_questions_makes_the_lists_of_its_hour_not_whole() {
    let whole = |hour: &Hour| {
        let lists = hour.lists();
        [lists.names.whole, lists.clients.whole, lists.blocked.whole]
    };
    let questions = |queries: u64| Counters {
        queries,
        ..Counters::default()
    };
    let mut counts = Hour::new(DAY, OPEN_HOUR);
    counts.count_group(&questions(0));
    assert_eq!(whole(&counts), [true; 3]);
    counts.count_group(&questions(3));
    assert_eq!(whole(&counts), [false; 3]);
    let mut mixed = Hour::new(DAY, OPEN_HOUR);
    mixed.count_row(&row(1, DAY, Some("a.example"), 1), 1);
    assert_eq!(whole(&mixed), [true; 3]);
    mixed.count_group(&questions(2));
    assert_eq!(whole(&mixed), [false; 3]);
    assert_eq!(mixed.counters().queries, 3);
}
