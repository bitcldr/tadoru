//! The counts frames, the seals and the lists (`counts.rs`, `lists.rs`): the round trip of
//! random bodies, at their bounds too, and each rule of their bodies refusing its frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tadoru_core::Transport;

use super::tests::{round_trip, text_of};
use super::*;
use crate::rollup::HOUR_MS;
use crate::{MAX_NAME_TEXT, MAX_ROW_TEXT, Source};

pub(super) fn counters(rng: &mut StdRng) -> Counters {
    let mut codes = |most: usize| {
        let mut list: Vec<(u16, u64)> = Vec::new();
        let count = match rng.random_bool(0.1) {
            true => most,
            false => rng.random_range(0..6),
        };
        let mut code = 0u16;
        for _ in 0..count {
            code += rng.random_range(1..200);
            list.push((code, rng.random_range(1..u64::MAX)));
        }
        list
    };
    let types = codes(counts::MAX_TYPES);
    let rcodes = codes(counts::MAX_RCODES);
    Counters {
        queries: rng.random(),
        blocked: rng.random(),
        cached: rng.random(),
        failed: rng.random(),
        failures: rng.random(),
        authoritative: rng.random(),
        sources: std::array::from_fn(|_| rng.random()),
        transports: std::array::from_fn(|_| rng.random()),
        types,
        other_types: rng.random(),
        rcodes,
        other_rcodes: rng.random(),
        bands: std::array::from_fn(|_| rng.random()),
        band_sums: std::array::from_fn(|_| rng.random()),
    }
}

pub(super) fn hours(rng: &mut StdRng, count: usize) -> Vec<i64> {
    let mut hour = rng.random_range(-1_000..500_000i64) * 3_600_000;
    (0..count)
        .map(|_| {
            hour += rng.random_range(1..48) * 3_600_000;
            hour
        })
        .collect()
}

pub(super) fn position(rng: &mut StdRng) -> Option<Position> {
    rng.random_bool(0.8).then(|| Position {
        segment: rng.random(),
        frame: rng.random(),
    })
}

pub(super) fn sampling(rng: &mut StdRng) -> Sampling {
    let low = rng.random_range(1..2_000u32);
    Sampling {
        n: rng
            .random_bool(0.7)
            .then(|| (low, low + rng.random_range(0..2_000))),
        counts: rng.random(),
    }
}

/// An hour that can be absent, at the start of an hour.
pub(super) fn some_hour(rng: &mut StdRng) -> Option<i64> {
    rng.random_bool(0.7)
        .then(|| rng.random_range(-1_000..500_000i64) * 3_600_000)
}

pub(super) fn groups(rng: &mut StdRng) -> Vec<CountGroup> {
    let count = rng.random_range(0..12);
    hours(rng, count)
        .into_iter()
        .map(|hour| CountGroup {
            hour,
            counters: counters(rng),
        })
        .collect()
}

pub(super) fn seal(rng: &mut StdRng) -> Seal {
    let count = rng.random_range(0..6);
    let mut percentiles = [rng.random(), rng.random(), rng.random()];
    percentiles.sort_unstable();
    let early = rng.random();
    let early_parts = match (early, rng.random_range(0..10u8)) {
        (true, _) => 0,
        (false, 9) => counts::UNKNOWN_PARTS,
        (false, parts) => parts.min(counts::MAX_EARLY_PARTS),
    };
    Seal {
        hour: hours(rng, 1)[0],
        hours: rng.random_range(1..=counts::MAX_RUN_HOURS),
        counters: counters(rng),
        devices: rng.random(),
        percentiles: rng.random_bool(0.8).then_some(percentiles),
        devices_estimated: rng.random(),
        times_estimated: rng.random(),
        early,
        purged: rng.random(),
        lists: position(rng),
        covers: position(rng),
        corrections: hours(rng, count)
            .into_iter()
            .map(|hour| Correction {
                hour,
                counters: counters(rng),
                sampling: sampling(rng),
            })
            .collect(),
        sampling: sampling(rng),
        origin: some_hour(rng),
        early_parts,
    }
}

/// The keys of a list, owned, in the order of a list: by count down and then by key. Where
/// `longest`, the list holds its 1,000 keys, each of exactly `bound` bytes.
pub(super) fn list_keys(rng: &mut StdRng, bound: usize, longest: bool) -> Vec<(String, u64)> {
    let count = match longest {
        true => lists::MAX_ENTRIES,
        false => rng.random_range(0..20),
    };
    let mut keys: Vec<(String, u64)> = (0..count)
        .map(|place| {
            let prefix = format!("{place}.");
            let length = match longest {
                true => bound - prefix.len(),
                false => rng.random_range(0..16),
            };
            let key = prefix + &text_of(rng, length);
            assert!(
                !longest || key.len() == bound,
                "a key of {} bytes",
                key.len()
            );
            (key, rng.random_range(1..5))
        })
        .collect();
    keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    keys
}

/// A list of `keys`, each with a blocked count at most its count, or its count in a list of
/// blocked names.
pub(super) fn list_of<'k>(keys: &'k [(String, u64)], rng: &mut StdRng, blocked: bool) -> List<'k> {
    List {
        entries: keys
            .iter()
            .map(|(key, count)| Entry {
                key,
                count: *count,
                blocked: match blocked {
                    true => *count,
                    false => rng.random_range(0..=*count),
                },
            })
            .collect(),
        other: rng.random(),
        whole: rng.random(),
    }
}

/// Random counts frames, seals and lists write and read back to themselves, lists of 1,000 keys
/// of the longest keys included.
#[test]
fn random_counts_seals_and_lists_read_back_to_themselves() {
    let mut rng = StdRng::seed_from_u64(0x6b69_6e64);
    for round in 0..30 {
        let longest = round % 5 == 0;
        round_trip(rng.random(), &Body::Counts(groups(&mut rng)));
        round_trip(rng.random(), &Body::Seal(Box::new(seal(&mut rng))));
        let keys = [
            list_keys(&mut rng, MAX_NAME_TEXT, longest),
            list_keys(&mut rng, MAX_ROW_TEXT, longest),
            list_keys(&mut rng, MAX_NAME_TEXT, longest),
        ];
        let lists = TopLists {
            names: list_of(&keys[0], &mut rng, false),
            clients: list_of(&keys[1], &mut rng, false),
            blocked: list_of(&keys[2], &mut rng, true),
        };
        let hour = hours(&mut rng, 1)[0];
        round_trip(
            rng.random(),
            &Body::HourlyLists(Box::new(HourlyLists {
                hour,
                lists: lists.clone(),
            })),
        );
        round_trip(
            rng.random(),
            &Body::DailyLists(Box::new(DailyLists {
                day: hour.div_euclid(86_400_000) * 86_400_000,
                missing: rng.random_range(0..1 << 24),
                named: std::array::from_fn(|_| rng.random_range(0..1 << 24)),
                origin: some_hour(&mut rng),
                lists,
            })),
        );
    }
}

/// A counts frame of 1,024 groups and a seal of 1,024 corrections read back, and one more is
/// refused. 1,024 groups of 256 record types each pass `MAX_KEYS` and are refused: the writer
/// splits a counts frame by its keys too.
#[test]
fn the_bounds_of_the_counts_hold_at_their_value() {
    let set = |types: usize| Counters {
        types: (0..types as u16).map(|code| (code, 1)).collect(),
        ..Counters::default()
    };
    let groups = |count: usize, types: usize| {
        let groups = (0..count)
            .map(|hour| CountGroup {
                hour: hour as i64 * 3_600_000,
                counters: set(types),
            })
            .collect();
        write(0, &Body::Counts(groups))
    };
    let refused = |result: Result<Vec<u8>, Unwritable>, stream: u16| match result {
        Err(Unwritable::Refused(Refusal::Stream { stream: at, fault })) => {
            assert_eq!((at, fault), (stream, Fault::Bound));
        }
        other => panic!("{other:?}"),
    };
    let full = groups(counts::MAX_GROUPS, 64).unwrap();
    let mut unpacked = Vec::new();
    assert!(matches!(
        read(&full, 0, Before::default(), &mut unpacked),
        Ok(Read::Valid { body: Body::Counts(read), .. }) if read.len() == counts::MAX_GROUPS
    ));
    refused(groups(counts::MAX_GROUPS + 1, 0), 0);
    refused(groups(counts::MAX_GROUPS, counts::MAX_TYPES), 4);

    let mut rng = StdRng::seed_from_u64(5);
    let mut sealed = seal(&mut rng);
    sealed.corrections = (0..counts::MAX_CORRECTIONS)
        .map(|hour| Correction {
            hour: hour as i64 * 3_600_000,
            counters: set(1),
            sampling: Sampling::default(),
        })
        .collect();
    round_trip(0, &Body::Seal(Box::new(sealed.clone())));
    sealed.corrections.push(Correction {
        hour: counts::MAX_CORRECTIONS as i64 * 3_600_000,
        counters: Counters::default(),
        sampling: Sampling::default(),
    });
    refused(write(0, &Body::Seal(Box::new(sealed))), 10);
}

/// The count of a source or a transport sits at the place of its code less one.
#[test]
fn a_count_sits_at_the_place_of_the_code_of_its_word() {
    let mut set = Counters::default();
    *set.source_mut(Source::Cache) += 1;
    *set.source_mut(Source::Blocked) += 7;
    *set.transport_mut(Transport::Udp) += 2;
    *set.transport_mut(Transport::Http3) += 5;
    assert_eq!(set.sources, [1, 0, 0, 0, 0, 0, 7]);
    assert_eq!(set.transports, [2, 0, 0, 0, 0, 5]);
    assert_eq!(set.source(Source::Blocked), 7);
    assert_eq!(set.transport(Transport::Http3), 5);
}

/// The counters: hours at the start of an hour and rising, codes rising with counts of 1 or
/// more, and a seal with its bounds.
#[test]
fn the_counters() {
    let group = |hour: i64, types: Vec<(u16, u64)>| CountGroup {
        hour,
        counters: Counters {
            types,
            ..Counters::default()
        },
    };
    let groups = |list: Vec<CountGroup>| write(0, &Body::Counts(list)).map(|_| ());
    let refused = |stream: u16, fault: Fault| {
        Err::<(), _>(Unwritable::Refused(Refusal::Stream { stream, fault }))
    };
    let check = |result: Result<(), Unwritable>, expected: Result<(), Unwritable>| {
        assert_eq!(format!("{result:?}"), format!("{expected:?}"));
    };
    check(
        groups(vec![group(0, vec![(1, 1)]), group(3_600_000, vec![])]),
        Ok(()),
    );
    check(groups(vec![group(1, vec![])]), refused(0, Fault::Align));
    check(
        groups(vec![group(3_600_000, vec![]), group(0, vec![])]),
        refused(0, Fault::Order),
    );
    check(
        groups(vec![group(0, vec![]), group(0, vec![])]),
        refused(0, Fault::Order),
    );
    check(
        groups(vec![group(0, vec![(2, 1), (1, 1)])]),
        refused(4, Fault::Order),
    );
    check(
        groups(vec![group(0, vec![(1, 0)])]),
        refused(4, Fault::Order),
    );
    let many: Vec<(u16, u64)> = (0..=counts::MAX_TYPES as u16)
        .map(|code| (code, 1))
        .collect();
    check(groups(vec![group(0, many[1..].to_vec())]), Ok(()));
    check(groups(vec![group(0, many)]), refused(4, Fault::Bound));

    let mut rng = StdRng::seed_from_u64(2);
    let mut seal = super::counts_tests::seal(&mut rng);
    let sealed = |seal: &Seal| write(0, &Body::Seal(Box::new(seal.clone()))).map(|_| ());
    seal.corrections.clear();
    check(sealed(&seal), Ok(()));
    seal.hours = 0;
    check(sealed(&seal), refused(0, Fault::Bound));
    seal.hours = 1;
    seal.percentiles = Some([3, 2, 4]);
    check(sealed(&seal), refused(0, Fault::Order));
    seal.percentiles = None;
    seal.hour += 1;
    check(sealed(&seal), refused(0, Fault::Align));
    seal.hour -= 1;
    seal.corrections = vec![
        Correction {
            hour: 7_200_000,
            counters: Counters::default(),
            sampling: Sampling::default(),
        },
        Correction {
            hour: 3_600_000,
            counters: Counters::default(),
            sampling: Sampling::default(),
        },
    ];
    check(sealed(&seal), refused(10, Fault::Order));
}

/// The rules of the fields of a seal that the stats need: a sampling with its low N at least 1
/// and at most its high N, an origin at the start of an hour, and a count of early parts of at
/// most 8 or the mark of an unknown count, 0 in an early seal. A correction keeps its sampling.
#[test]
fn the_fields_of_a_seal_for_the_stats() {
    let refused = |fault: Fault| {
        format!(
            "{:?}",
            Err::<(), _>(Unwritable::Refused(Refusal::Stream { stream: 0, fault }))
        )
    };
    let sealed = |seal: &Seal| {
        format!(
            "{:?}",
            write(0, &Body::Seal(Box::new(seal.clone()))).map(|_| ())
        )
    };
    let mut rng = StdRng::seed_from_u64(9);
    let mut seal = super::counts_tests::seal(&mut rng);
    seal.early = false;
    seal.early_parts = 0;
    seal.origin = Some(7_200_000);
    seal.sampling = Sampling {
        n: Some((1, 10)),
        counts: true,
    };
    assert_eq!(sealed(&seal), "Ok(())");
    seal.sampling.n = Some((0, 10));
    assert_eq!(sealed(&seal), refused(Fault::Order));
    seal.sampling.n = Some((11, 10));
    assert_eq!(sealed(&seal), refused(Fault::Order));
    seal.sampling.n = None;
    seal.origin = Some(7_200_001);
    assert_eq!(sealed(&seal), refused(Fault::Align));
    seal.origin = None;
    for (early, parts, kept) in [
        (false, counts::MAX_EARLY_PARTS, true),
        (false, counts::MAX_EARLY_PARTS + 1, false),
        (false, counts::UNKNOWN_PARTS - 1, false),
        (false, counts::UNKNOWN_PARTS, true),
        (false, counts::UNKNOWN_PARTS + 1, false),
        (true, 0, true),
        (true, 1, false),
    ] {
        seal.early = early;
        seal.early_parts = parts;
        let expected = match kept {
            true => "Ok(())".to_owned(),
            false => refused(Fault::Bound),
        };
        assert_eq!(sealed(&seal), expected, "early {early}, parts {parts}");
    }
    seal.early = false;
    seal.early_parts = 2;
    seal.corrections = vec![Correction {
        hour: 3_600_000,
        counters: Counters::default(),
        sampling: Sampling {
            n: Some((10, 10)),
            counts: false,
        },
    }];
    round_trip(0, &Body::Seal(Box::new(seal.clone())));
    seal.corrections[0].sampling.n = Some((10, 9));
    assert_eq!(
        sealed(&seal),
        format!(
            "{:?}",
            Err::<(), _>(Unwritable::Refused(Refusal::Stream {
                stream: 10,
                fault: Fault::Order
            }))
        )
    );
}

/// The lists: by count down and then by key up, distinct keys of their bound, counts of 1 or
/// more, an hour or a day at its start, and the missing hours of a day.
#[test]
fn the_lists() {
    let list = |entries: &[(&'static str, u64)]| List {
        entries: entries
            .iter()
            .map(|(key, count)| Entry {
                key,
                count: *count,
                blocked: 0,
            })
            .collect(),
        other: 0,
        whole: true,
    };
    let hourly = |names: List<'static>, hour: i64| {
        write(
            0,
            &Body::HourlyLists(Box::new(HourlyLists {
                hour,
                lists: TopLists {
                    names,
                    ..TopLists::default()
                },
            })),
        )
        .map(|_| ())
    };
    let refused = |stream: u16, fault: Fault| {
        format!(
            "{:?}",
            Err::<(), _>(Unwritable::Refused(Refusal::Stream { stream, fault }))
        )
    };
    let shown = |result: Result<(), Unwritable>| format!("{result:?}");
    assert_eq!(
        shown(hourly(list(&[("b", 3), ("a", 2), ("c", 2)]), 0)),
        "Ok(())"
    );
    assert_eq!(
        shown(hourly(list(&[("a", 2), ("b", 3)]), 0)),
        refused(2, Fault::Order)
    );
    assert_eq!(
        shown(hourly(list(&[("c", 2), ("a", 2)]), 0)),
        refused(2, Fault::Order)
    );
    assert_eq!(
        shown(hourly(list(&[("a", 3), ("a", 2)]), 0)),
        refused(2, Fault::Order)
    );
    assert_eq!(
        shown(hourly(list(&[("a", 0)]), 0)),
        refused(2, Fault::Order)
    );
    assert_eq!(shown(hourly(list(&[]), 60_000)), refused(0, Fault::Align));
    let daily_with = |day: i64, missing: u32, named: [u32; 3], origin: Option<i64>| {
        write(
            0,
            &Body::DailyLists(Box::new(DailyLists {
                day,
                missing,
                named,
                origin,
                lists: TopLists::default(),
            })),
        )
        .map(|_| ())
    };
    let daily = |day: i64, missing: u32| daily_with(day, missing, [0; 3], None);
    assert_eq!(shown(daily(86_400_000, (1 << 24) - 1)), "Ok(())");
    assert_eq!(shown(daily(86_400_000, 1 << 24)), refused(0, Fault::Bound));
    assert_eq!(shown(daily(3_600_000, 0)), refused(0, Fault::Align));
    // An hour of parts can be named and missing both.
    let all = (1 << 24) - 1;
    assert_eq!(
        shown(daily_with(86_400_000, all, [all; 3], Some(3_600_000))),
        "Ok(())"
    );
    for named in [[1 << 24, 0, 0], [0, 1 << 24, 0], [0, 0, 1 << 24]] {
        assert_eq!(
            shown(daily_with(86_400_000, 0, named, None)),
            refused(0, Fault::Bound)
        );
    }
    assert_eq!(
        shown(daily_with(86_400_000, 0, [0; 3], Some(1))),
        refused(0, Fault::Align)
    );
    // A blocked count past its count refuses the frame, in the names and in the clients.
    let blocked = |place: usize, blocked: u64| {
        let entry = List {
            entries: vec![Entry {
                key: "a.example",
                count: 2,
                blocked,
            }],
            other: 0,
            whole: true,
        };
        let mut lists = TopLists::default();
        match place {
            0 => lists.names = entry,
            _ => lists.clients = entry,
        }
        write(
            0,
            &Body::HourlyLists(Box::new(HourlyLists { hour: 0, lists })),
        )
        .map(|_| ())
    };
    for place in [0, 1] {
        assert_eq!(shown(blocked(place, 2)), "Ok(())");
        assert_eq!(
            shown(blocked(place, 3)),
            refused(2 + 3 * place as u16, Fault::Bound)
        );
    }
    let keys: Vec<String> = (0..=lists::MAX_ENTRIES)
        .map(|place| format!("{place:05}"))
        .collect();
    let many = List {
        entries: keys
            .iter()
            .map(|key| Entry {
                key,
                count: 1,
                blocked: 0,
            })
            .collect(),
        other: 0,
        whole: false,
    };
    let mut fewer = many.clone();
    fewer.entries.pop();
    let lists_of = |names: List<'_>| {
        write(
            0,
            &Body::HourlyLists(Box::new(HourlyLists {
                hour: 0,
                lists: TopLists {
                    names,
                    ..TopLists::default()
                },
            })),
        )
        .map(|_| ())
    };
    assert_eq!(shown(lists_of(fewer)), "Ok(())");
    assert_eq!(shown(lists_of(many)), refused(1, Fault::Bound));
}

/// The counts, the seal and the lists of the seeds of the fuzz targets.
pub(super) fn seed_bodies(rng: &mut StdRng) -> Vec<(&'static str, Body<'static>)> {
    // The seeds hold their keys for the whole run of the test.
    let keys: &'static [Vec<(String, u64)>; 3] = Box::leak(Box::new([
        list_keys(rng, MAX_NAME_TEXT, false),
        list_keys(rng, MAX_ROW_TEXT, false),
        list_keys(rng, MAX_NAME_TEXT, false),
    ]));
    let lists = TopLists {
        names: list_of(&keys[0], rng, false),
        clients: list_of(&keys[1], rng, false),
        blocked: list_of(&keys[2], rng, true),
    };
    vec![
        ("counts", Body::Counts(groups(rng))),
        ("seal", Body::Seal(Box::new(seal(rng)))),
        (
            "hourly-lists",
            Body::HourlyLists(Box::new(HourlyLists {
                hour: 1_764_633_600_000,
                lists: lists.clone(),
            })),
        ),
        (
            "daily-lists",
            Body::DailyLists(Box::new(DailyLists {
                day: 1_764_633_600_000,
                missing: 0b1011,
                named: [0b0110, 0b0100, 0b1010],
                origin: Some(1_764_590_400_000),
                lists,
            })),
        ),
    ]
}

/// A seal with no correction, of the hour that starts at `hour`.
fn plain_seal(hour: i64) -> Seal {
    Seal {
        hour,
        hours: 1,
        counters: Counters {
            queries: 3,
            ..Counters::default()
        },
        devices: 1,
        percentiles: Some([1, 2, 3]),
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        lists: None,
        covers: None,
        corrections: Vec::new(),
        sampling: Sampling::default(),
        origin: None,
        early_parts: 0,
    }
}

/// The bases and the corrections, as hours and questions, that a visit gave.
type Visited = (Vec<Seal>, Vec<(i64, u64)>);

/// The parts that `read_seal` gives of `frame`: the base, and the hours and the questions of the
/// corrections.
fn visited(frame: &[u8], unpacked: &mut Vec<u8>) -> Result<Visited, Refusal> {
    let (mut bases, mut corrections) = (Vec::new(), Vec::new());
    read_seal(
        frame,
        0,
        Before::default(),
        unpacked,
        &mut |part| match part {
            SealPart::Base(seal) => bases.push(seal.clone()),
            SealPart::Correction(correction) => {
                corrections.push((correction.hour, correction.counters.queries))
            }
        },
    )?;
    Ok((bases, corrections))
}

/// A seal of 1,024 corrections, whose counters repeat and hold `MAX_KEYS` codes in all, packs
/// within the bound of a seal frame of a read. The visitor gives its base once, with no
/// correction in it, then each correction once, in its order, and its unpacked body stays within
/// `SEAL_UNPACKED_BYTES`. Break: give the corrections in the first pass too.
#[test]
fn the_visitor_gives_each_correction_of_a_full_seal_once() {
    let hour = 1_796_256_000_000;
    let codes = MAX_KEYS / counts::MAX_CORRECTIONS;
    let counters = Counters {
        queries: 1,
        types: (1..codes as u16).map(|code| (code, 1)).collect(),
        rcodes: vec![(0, 1)],
        ..Counters::default()
    };
    let mut seal = plain_seal(hour);
    seal.corrections = (0..counts::MAX_CORRECTIONS as i64)
        .map(|at| Correction {
            hour: hour - (counts::MAX_CORRECTIONS as i64 - at) * HOUR_MS,
            counters: counters.clone(),
            sampling: Sampling::default(),
        })
        .collect();
    let frame = write(7, &Body::Seal(Box::new(seal.clone()))).unwrap();
    assert!(
        frame.len() <= crate::stats::SEAL_READ_BYTES,
        "{} bytes",
        frame.len()
    );
    let mut unpacked = Vec::new();
    let (bases, corrections) = visited(&frame, &mut unpacked).unwrap();
    let mut base = seal.clone();
    base.corrections.clear();
    assert_eq!(bases, vec![base]);
    let want: Vec<(i64, u64)> = seal
        .corrections
        .iter()
        .map(|correction| (correction.hour, 1))
        .collect();
    assert_eq!(corrections, want);
    assert!(
        unpacked.capacity() <= SEAL_UNPACKED_BYTES,
        "{}",
        unpacked.capacity()
    );
    // The scratch of the read: the unpacked body, the context of zstd, the base, the largest
    // correction given, and the hours and the samplings of the corrections.
    let header = Header::parse(&frame).unwrap();
    let mut context = zstd::zstd_safe::DCtx::create();
    context
        .set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(22))
        .unwrap();
    let mut into = vec![0; header.unpacked_len as usize];
    context
        .decompress(
            into.as_mut_slice(),
            &frame[frame.len() - header.body_len as usize..],
        )
        .unwrap();
    let codes = |counters: &Counters| 16 * (counters.types.capacity() + counters.rcodes.capacity());
    let mut largest = 0;
    read_seal(
        &frame,
        0,
        Before::default(),
        &mut unpacked,
        &mut |part| match part {
            SealPart::Base(seal) => {
                largest = largest.max(size_of::<Seal>() + codes(&seal.counters))
            }
            SealPart::Correction(correction) => {
                largest = largest.max(size_of::<Correction>() + codes(&correction.counters));
            }
        },
    )
    .unwrap();
    let scratch = unpacked.capacity()
        + context.sizeof()
        + 2 * largest
        + counts::MAX_CORRECTIONS * (8 + size_of::<Sampling>());
    assert!(
        scratch <= 2_411_724,
        "{scratch} bytes: {} of zstd",
        context.sizeof()
    );
}

/// A header that states a body past `SEAL_UNPACKED_BYTES` is refused by the budget before the
/// unpack allocates, and gives nothing. Break: take the budget of the file.
#[test]
fn a_seal_that_states_too_large_a_body_is_refused_before_its_unpack() {
    let frame = write(7, &Body::Seal(Box::new(plain_seal(1_796_256_000_000)))).unwrap();
    let mut header = Header::parse(&frame).unwrap();
    let body = frame[frame.len() - header.body_len as usize..].to_vec();
    header.unpacked_len = (SEAL_UNPACKED_BYTES + 1) as u32;
    let large = header.frame(&body);
    let mut unpacked = Vec::new();
    assert_eq!(visited(&large, &mut unpacked), Err(Refusal::Budget));
    assert_eq!(unpacked.capacity(), 0);
    assert!(visited(&frame, &mut unpacked).is_ok());
}

/// A seal frame whose CRC holds, but whose last stream does not decode to its end, gives `each`
/// nothing: neither its base nor a correction. Break: give the parts in the first pass.
#[test]
fn a_seal_that_fails_in_its_last_stream_gives_nothing() {
    let mut seal = plain_seal(1_796_256_000_000);
    seal.corrections = vec![Correction {
        hour: seal.hour - HOUR_MS,
        counters: Counters {
            queries: 2,
            ..Counters::default()
        },
        sampling: Sampling::default(),
    }];
    let good = write(7, &Body::Seal(Box::new(seal.clone()))).unwrap();
    let header = Header::parse(&good).unwrap();
    let mut streams = counts::encode_seal(&seal);
    streams.last_mut().unwrap().byte(0);
    let bad = super::body_tests::frame_of(header, &streams);
    let (mut bases, mut parts) = (0, 0);
    let mut unpacked = Vec::new();
    let read = read_seal(
        &bad,
        0,
        Before::default(),
        &mut unpacked,
        &mut |part| match part {
            SealPart::Base(_) => bases += 1,
            SealPart::Correction(_) => parts += 1,
        },
    );
    assert!(read.is_err(), "{read:?}");
    assert_eq!((bases, parts), (0, 0));
    assert_eq!(
        visited(&good, &mut unpacked).unwrap().1,
        vec![(seal.hour - HOUR_MS, 2)]
    );
}
