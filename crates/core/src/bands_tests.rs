//! The bands of time of an hour (`bands.rs`): the edges, the band of a time and the band of the
//! nearest rank.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::bands::*;

/// Each edge is the one that the files of the query log were counted with. No edge moves without a
/// new format of those files. Breaks: move any edge by 1; add or remove one.
#[test]
fn the_edges_are_those_of_the_files() {
    assert_eq!(BANDS, 42);
    assert_eq!(
        EDGES_US,
        [
            100, 133, 178, 237, 316, 422, 562, 750, 1_000, 1_330, 1_780, 2_370, 3_160, 4_220,
            5_620, 7_500, 10_000, 13_300, 17_800, 23_700, 31_600, 42_200, 56_200, 75_000, 100_000,
            133_000, 178_000, 237_000, 316_000, 422_000, 562_000, 750_000, 1_000_000, 1_330_000,
            1_780_000, 2_370_000, 3_160_000, 4_220_000, 5_620_000, 7_500_000, 10_000_000,
        ]
    );
}

/// The edges rise from 100 µs to 10 s, and two edges next to each other differ by at most 34 %.
/// Break: write 1_780 as 1_870, and the step from 1_330 passes 1.34.
#[test]
fn the_edges_rise_by_a_third_at_most() {
    assert_eq!(EDGES_US.len(), BANDS - 1);
    assert_eq!(EDGES_US[0], 100);
    assert_eq!(EDGES_US[BANDS - 2], 10_000_000);
    for pair in EDGES_US.windows(2) {
        assert!(pair[0] < pair[1], "{pair:?}");
        assert!(pair[1] * 100 <= pair[0] * 134, "{pair:?}");
    }
    // Each decade has the same steps.
    for place in 0..EDGES_US.len() - 8 {
        assert_eq!(EDGES_US[place] * 10, EDGES_US[place + 8]);
    }
}

/// A band holds its lower edge and not its upper one. A 0 and a negative time are in band 0, and
/// 10 s and more in band 41. Break: count with `edge < elapsed`, and 100 µs falls in band 0.
#[test]
fn a_time_falls_in_the_band_that_holds_it() {
    for (elapsed, band) in [
        (i64::MIN, 0),
        (-5, 0),
        (0, 0),
        (99, 0),
        (100, 1),
        (132, 1),
        (133, 2),
        (1_000, 9),
        (9_999_999, 40),
        (10_000_000, 41),
        (i64::MAX, 41),
    ] {
        assert_eq!(band_of(elapsed), band, "{elapsed}");
        let edges = Band::at(band).unwrap();
        if elapsed >= 0 {
            assert!(edges.from_us <= elapsed.unsigned_abs(), "{elapsed}");
            assert!(edges.to_us.is_none_or(|to| elapsed.unsigned_abs() < to));
        }
    }
    assert_eq!(
        Band::at(0),
        Some(Band {
            from_us: 0,
            to_us: Some(100)
        })
    );
    assert_eq!(
        Band::at(41),
        Some(Band {
            from_us: 10_000_000,
            to_us: None
        })
    );
    assert_eq!(Band::at(BANDS), None);
}

/// The nearest rank is the rule of the exact percentile of an hour: four values make the second
/// the median, and one value is every percentile.
#[test]
fn the_nearest_rank_is_the_rule_of_an_hour() {
    for (total, share, rank) in [
        (0, 50, None),
        (1, 50, Some(1)),
        (1, 99, Some(1)),
        (2, 50, Some(1)),
        (4, 50, Some(2)),
        (100, 95, Some(95)),
        (100, 99, Some(99)),
        (101, 99, Some(100)),
        (10_u128.pow(30), 99, Some(99 * 10_u128.pow(28))),
    ] {
        assert_eq!(nearest_rank(total, share), rank, "{total} {share}");
    }
}

/// The band of a share is the first band whose count up to it reaches the rank: the counts below it
/// are under the rank. So the value at the rank is in it. None where no count is. Break: take the
/// band before it, and a rank that the first band does not reach lands one band low.
#[test]
fn the_band_of_a_share_holds_the_value_at_its_rank() {
    let mut rng = StdRng::seed_from_u64(150);
    for round in 0..10_000 {
        let counts: [u64; BANDS] = std::array::from_fn(|_| match rng.random_range(0..6) {
            0 | 1 => 0,
            2 => 1,
            3 => rng.random_range(0..1000),
            4 => rng.random(),
            _ => u64::MAX,
        });
        let counts = if round % 50 == 0 { [0; BANDS] } else { counts };
        let sums = Sums::from(counts);
        let total: u128 = counts.iter().map(|count| u128::from(*count)).sum();
        for share in [50, 95, 99] {
            let found = sums.percentile(share);
            let Some(rank) = nearest_rank(total, share) else {
                assert_eq!(found, None);
                continue;
            };
            let mut under = 0;
            let mut expected = None;
            for (place, count) in counts.iter().enumerate() {
                let before = under;
                under += u128::from(*count);
                if before < rank && rank <= under {
                    expected = Band::at(place);
                    break;
                }
            }
            assert!(expected.is_some());
            assert_eq!(found, expected, "{counts:?} {share}");
        }
    }
}
