//! The bounds of the memory of the rollups, each driven to its limit in the open hour and in the
//! next hour, with its degraded result: the keys and the bytes of the maps of the top lists, the
//! devices and their bytes, and the times taken. Each case holds its bound as a literal figure,
//! so a check that stops at half or at twice its bound fails it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tadoru_core::Transport;

use crate::frame::{Client, Row};
use crate::rollup::{Counting, HOUR_MS, Hour, OPEN_HOUR};
use crate::{Kind, PolicyState, Source};

/// 2026-12-03 10:00 UTC, in milliseconds: the open hour.
const OPEN: i64 = 1_796_256_000_000 + 10 * HOUR_MS;

/// The days of the stats of the counting.
const STATS_DAYS: u32 = 30;

/// A question at `at` for `name`, from `client`.
fn row<'r>(at: i64, name: Option<&'r str>, client: Option<Client<'r>>) -> Row<'r> {
    Row {
        id: 1,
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
        client,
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

/// The client of one address with no name.
fn at_address(address: IpAddr) -> Option<Client<'static>> {
    Some(Client {
        address: Some(address),
        name: None,
        group: None,
    })
}

/// The address with the number `n`.
fn address(n: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(n)))
}

/// A name of 1,024 bytes, the longest that a row holds, that `n` makes distinct.
fn long_name(n: usize) -> String {
    let head = format!("{n:08}.");
    format!("{head}{}", "a".repeat(1_024 - head.len()))
}

/// The two hours that a counting holds, each fed by `feed`.
fn both_hours(mut feed: impl FnMut(&mut Hour, i64)) -> Counting {
    let mut counting = Counting::new(OPEN, OPEN_HOUR, STATS_DAYS);
    feed(counting.open_mut(), OPEN);
    feed(counting.next_mut(), OPEN + HOUR_MS);
    counting
}

/// The open hour of `counting`, or its next hour where `next`.
fn hour_of(counting: &mut Counting, next: bool) -> &mut Hour {
    match next {
        true => counting.next_mut(),
        false => counting.open_mut(),
    }
}

/// Short names past 262,144 keys, in the open hour and the next: each map of names holds
/// 262,144 keys within its bytes, the rest go to `other`, and the list is not whole. Break: the
/// check of the keys at half or twice its bound.
#[test]
fn the_keys_of_a_map_stop_at_their_count_in_both_hours() {
    let names: Vec<String> = (0..262_144 + 100)
        .map(|n| format!("h{n}.example"))
        .collect();
    let one = at_address(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let counting = both_hours(|hour, at| {
        for name in &names {
            hour.count_row(&row(at, Some(name), one), 1);
        }
    });
    for hour in [counting.open(), counting.next()] {
        let held = hour.held();
        assert_eq!(held.keys[0], 262_144, "the names");
        assert!(held.top_bytes <= 32 << 20, "{}", held.top_bytes);
        assert_eq!(held.past[0], 100, "the weight of the names past the bound");
        assert!(!hour.lists().names.whole);
    }
}

/// Blocked names of 1,024 bytes past 32 MiB of the maps, in both hours: each name takes a key in
/// the map of the names and in the map of the blocked names, and the two maps stop at their one
/// bound of bytes before their count of keys. The rest go to `other`, and neither list is whole.
/// Break: the check of the bytes at half or twice its bound, or a bound of bytes for each map.
#[test]
fn the_bytes_of_the_maps_stop_them_in_both_hours() {
    // Each key costs twice its bytes and 64 bytes: 2,112 bytes, so 32 MiB holds 15,887 keys.
    let names: Vec<String> = (0..16_000).map(long_name).collect();
    let counting = both_hours(|hour, at| {
        for name in &names {
            let blocked = Row {
                source: Source::Blocked,
                ..row(at, Some(name), None)
            };
            hour.count_row(&blocked, 1);
        }
    });
    for hour in [counting.open(), counting.next()] {
        let held = hour.held();
        let keys = held.keys[0] + held.keys[2];
        assert_eq!(keys, (32 << 20) / 2_112, "the names and the blocked names");
        assert!(held.keys[2] > 0, "the blocked names take keys too");
        assert!(held.top_bytes <= 32 << 20, "{}", held.top_bytes);
        assert_eq!(held.past[0] + held.past[2], 2 * 16_000 - keys as u64);
        let lists = hour.lists();
        assert!(!lists.names.whole && !lists.blocked.whole);
    }
}

/// Short addresses past 65,536 devices, in both hours: the set stops at its count, and the hour
/// says that its devices are an estimate. Break: the check of the
/// devices at half or twice its bound.
#[test]
fn the_devices_stop_at_their_count_in_both_hours() {
    let mut counting = both_hours(|hour, at| {
        for n in 0..65_536 + 100 {
            hour.count_row(&row(at, None, at_address(address(n))), 1);
        }
    });
    for next in [false, true] {
        let hour = hour_of(&mut counting, next);
        let held = hour.held();
        assert_eq!(held.devices, 65_536);
        assert!(held.device_bytes <= 8 << 20, "{}", held.device_bytes);
        let figures = hour.figures();
        assert_eq!(figures.devices, 65_536);
        assert!(figures.devices_estimated);
    }
}

/// Named clients with names of 1,024 bytes past 8 MiB of devices, in both hours: the set stops at
/// its bytes before its count, and the devices are an estimate. Break: the check of
/// their bytes at half or twice its bound.
#[test]
fn the_bytes_of_the_devices_stop_them_in_both_hours() {
    // A named device costs twice its key, a mark and 1,024 bytes, and 64 bytes: 2,114 bytes.
    let names: Vec<String> = (0..4_000).map(long_name).collect();
    let mut counting = both_hours(|hour, at| {
        for (n, name) in names.iter().enumerate() {
            let client = Some(Client {
                address: Some(address(u32::try_from(n).unwrap())),
                name: Some(name),
                group: None,
            });
            hour.count_row(&row(at, None, client), 1);
        }
    });
    for next in [false, true] {
        let hour = hour_of(&mut counting, next);
        let held = hour.held();
        assert_eq!(held.devices, (8 << 20) / 2_114);
        assert!(held.device_bytes <= 8 << 20, "{}", held.device_bytes);
        assert!(hour.figures().devices_estimated);
    }
}

/// More than 1,048,576 rows in each hour: the times taken stop at their count, and the
/// percentiles of the hour come from the bands. Break: the check of the
/// times at half or twice its bound.
#[test]
fn the_times_taken_stop_at_their_count_in_both_hours() {
    let mut counting = both_hours(|hour, at| {
        for _ in 0..(1 << 20) + 100 {
            hour.count_row(&row(at, None, None), 1);
        }
    });
    for next in [false, true] {
        let hour = hour_of(&mut counting, next);
        assert_eq!(hour.held().times, 1 << 20);
        let figures = hour.figures();
        assert!(figures.times_estimated);
        assert!(figures.percentiles.is_some());
    }
}
