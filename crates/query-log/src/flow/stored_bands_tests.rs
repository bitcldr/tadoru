//! The bands of time in a counts frame that an earlier build wrote.
//!
//! The files keep a count for each band and no edge, so an edge that moves gives the counts of
//! every stored hour another meaning, and nothing refuses them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use super::counts::Counts;
use super::testing::NOW;
use crate::bands::{Band, Sums};
use crate::frame::{Before, Body, Counters, Read, read};
use crate::testing::facts;
use crate::{Privacy, QueryCount, Source};

/// The counts frame of [`counted`], as the build before the bands moved to `tadoru-core` wrote it,
/// in hexadecimal. Never write it again from the code of today: it stands for the files of a
/// server that runs.
const STORED: &str = "\
    54514c310300010068000000e100000014010000000000005776944a0100000000000000000000000000000000\
    000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    000000000000000000000000000028b52ffd601400bd0600040c0a00520000000700000059000000060000005f\
    666c000000030000006f000000010000007073740000002a0000009e000000760000000180e4c5b5c768520001\
    0152000100520001020163e801b6029e03a804e105d7079f0ad50d9912a518b520992bd339ef4cbf66db880183\
    b601fbf2019bc40283b003c7c004df8006ff800897d70aa79c0ed7fd1297aa19a7e021cf852dbf873cff8950ef\
    e76a8f9b8e01efe8bd01efa5fd018fc3d1029fb8c203ffcad804ffe3a006df8eac0880ade204090070e5609965\
    192ea11642837c83bc20df93cd30";

/// The edges in microseconds, as numbers of their own.
const EDGES: [u64; 41] = [
    100, 133, 178, 237, 316, 422, 562, 750, 1_000, 1_330, 1_780, 2_370, 3_160, 4_220, 5_620, 7_500,
    10_000, 13_300, 17_800, 23_700, 31_600, 42_200, 56_200, 75_000, 100_000, 133_000, 178_000,
    237_000, 316_000, 422_000, 562_000, 750_000, 1_000_000, 1_330_000, 1_780_000, 2_370_000,
    3_160_000, 4_220_000, 5_620_000, 7_500_000, 10_000_000,
];

/// The counters of two questions at each edge, one just below it and one on it, as the flow counts
/// them now.
fn counted() -> Counters {
    let mut counts = Counts::default();
    for edge in EDGES {
        for micros in [edge - 1, edge] {
            let mut facts = facts(NOW, 1, 0, Source::Forwarded);
            facts.elapsed = Duration::from_micros(micros);
            facts.transport = Some(tadoru_core::Transport::Udp);
            counts.add(
                &QueryCount::new(&facts, Privacy::STORE_ALL),
                Duration::ZERO,
                0,
            );
        }
    }
    let (mut groups, ..) = counts.take();
    assert_eq!(groups.len(), 1);
    groups.remove(0).counters
}

fn stored() -> Vec<u8> {
    STORED
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A counts frame of an earlier build reads as it read there: each band holds its count and its
/// sum of times, the percentiles are in the same bands, and the same questions counted now give the
/// same counters. Breaks: move one edge by 1; count a time on an edge in the band below it; leave
/// out one band.
#[test]
fn the_bands_of_an_earlier_build_read_the_same() {
    let frame = stored();
    let mut unpacked = Vec::new();
    let Read::Valid { body, .. } = read(&frame, 0, Before::default(), &mut unpacked).unwrap()
    else {
        panic!("this build does not read the frame");
    };
    let Body::Counts(groups) = body else {
        panic!("the frame holds no counts");
    };
    assert_eq!(groups.len(), 1);
    let read = &groups[0].counters;
    assert_eq!(read.queries, 82);
    assert_eq!(read.bands.len(), 42);
    for (band, (count, sum)) in read.bands.iter().zip(read.band_sums).enumerate() {
        // The lower edge of the band, and the time just below its upper edge.
        let times = [
            band.checked_sub(1).map(|below| EDGES[below]),
            EDGES.get(band).map(|edge| edge - 1),
        ];
        let times: Vec<u64> = times.into_iter().flatten().collect();
        assert_eq!(*count, times.len() as u64, "band {band}");
        assert_eq!(sum, times.iter().sum::<u64>(), "band {band}");
    }
    // The first band and the last one hold one question, and each other band holds two. So the ranks
    // 41, 78 and 82 are in the bands 20, 39 and 41.
    let sums = Sums::from(read.bands);
    for (share, from_us, to_us) in [
        (50, 23_700, Some(31_600)),
        (95, 5_620_000, Some(7_500_000)),
        (99, 10_000_000, None),
    ] {
        assert_eq!(
            sums.percentile(share),
            Some(Band { from_us, to_us }),
            "{share}"
        );
    }
    assert_eq!(*read, counted());
}
