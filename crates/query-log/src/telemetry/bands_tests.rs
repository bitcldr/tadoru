//! The bands of time of an hour (`telemetry/bands.rs`, ADR-329): the edges, the band of a time,
//! the blob of the file and the band of the nearest rank.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::bands::*;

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

/// The bands of an hour sum to its questions, and an hour of 2^31 questions or more keeps none.
/// Break: drop the bound, and an hour of 2^31 questions keeps bands.
#[test]
fn the_bands_of_an_hour_sum_to_its_questions() {
    let mut counts = [0; BANDS];
    counts[3] = 40;
    counts[41] = 10;
    assert_eq!(Bands::of_hour(counts, 50), Bands::new(counts));
    assert_eq!(Bands::of_hour(counts, 51), None);
    assert_eq!(Bands::of_hour(counts, -1), None);
    let mut all = [0; BANDS];
    all[0] = LIMIT - 1;
    assert!(Bands::of_hour(all, i64::try_from(LIMIT - 1).unwrap()).is_some());
    all[1] = 1;
    assert_eq!(Bands::of_hour(all, i64::try_from(LIMIT).unwrap()), None);
    assert_eq!(Bands::new([LIMIT; BANDS]), None);
}

/// Random bands of an hour.
fn random_bands(rng: &mut StdRng) -> Bands {
    let used = rng.random_range(0..=BANDS);
    let counts: [u64; BANDS] = std::array::from_fn(|place| {
        if place >= used || rng.random_bool(0.3) {
            return 0;
        }
        match rng.random_range(0..4) {
            0 => rng.random_range(0..128),
            1 => rng.random_range(0..1 << 14),
            2 => rng.random_range(0..1 << 21),
            _ => rng.random_range(0..LIMIT),
        }
    });
    Bands::new(counts).unwrap()
}

/// Every set of bands writes a blob that reads back as itself, of 1 + 5 bytes a band at most, and
/// with no 0 at its end. Break: write every band, zeros at the end included, and the decoder
/// refuses the blob as `TrailingZero`.
#[test]
fn a_blob_reads_back_as_its_bands() {
    let mut rng = StdRng::seed_from_u64(329);
    for _ in 0..100_000 {
        let bands = random_bands(&mut rng);
        let blob = bands.encode();
        assert_eq!(blob[0], 1);
        assert!(blob.len() <= 1 + 5 * BANDS);
        assert_eq!(Bands::decode(&blob), Ok(bands), "{blob:?}");
    }
    assert_eq!(Bands::EMPTY.encode(), [1]);
    assert_eq!(Bands::decode(&[1]), Ok(Bands::EMPTY));
    let widest = Bands::new([LIMIT - 1; BANDS]).unwrap();
    assert_eq!(widest.encode().len(), 1 + 5 * BANDS);
}

/// The decoder takes only what the encoder writes, and says why it refuses. Break: take a count in
/// a longer form than its shortest, and `[1, 0x81, 0x00]` reads as a 1 that writes back as `[1, 1]`.
#[test]
fn a_blob_that_the_encoder_does_not_write_is_refused() {
    let mut too_many = vec![1];
    too_many.extend([1; BANDS + 1]);
    for (blob, refused) in [
        (vec![], Unreadable::Empty),
        (vec![2, 1], Unreadable::Version(2)),
        (vec![0], Unreadable::Version(0)),
        (too_many, Unreadable::TooMany),
        (vec![1, 0x80], Unreadable::Truncated),
        (vec![1, 5, 0xff, 0xff], Unreadable::Truncated),
        (vec![1, 0x81, 0x00], Unreadable::NotShortest),
        (
            vec![1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
            Unreadable::NotShortest,
        ),
        (vec![1, 0x80, 0x80, 0x80, 0x80, 0x08], Unreadable::TooLarge),
        (vec![1, 0xff, 0xff, 0xff, 0xff, 0x0f], Unreadable::TooLarge),
        (vec![1, 3, 0], Unreadable::TrailingZero),
        (vec![1, 0], Unreadable::TrailingZero),
    ] {
        assert_eq!(Bands::decode(&blob), Err(refused), "{blob:?}");
    }
    // 2^31 - 1 is the largest count, in five bytes.
    let largest = [1, 0xff, 0xff, 0xff, 0xff, 0x07];
    assert_eq!(Bands::decode(&largest).unwrap().counts()[0], LIMIT - 1);
}

/// Any bytes give bands or a refusal, never a panic, and bands that were read write back the same
/// bytes. The fuzz target `bands_decode` holds the same rule for longer.
#[test]
fn any_bytes_read_as_bands_or_a_refusal() {
    let mut rng = StdRng::seed_from_u64(1729);
    for _ in 0..100_000 {
        let length = rng.random_range(0..64);
        let mut blob: Vec<u8> = (0..length).map(|_| rng.random()).collect();
        if rng.random_bool(0.5) && !blob.is_empty() {
            blob[0] = 1;
        }
        if let Ok(bands) = Bands::decode(&blob) {
            assert_eq!(bands.encode(), blob);
        }
    }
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

/// The files of the fuzz target, written by the encoder where somebody asks for them:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p query-log seeds`. A binary format cannot have
/// hand-written seeds. Without the variable, this checks that each seed is what the encoder writes
/// now, and that each regression input is still refused for its reason.
#[test]
fn seeds_for_the_decoder() {
    let fuzz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let mut typical = [0; BANDS];
    for (place, count) in [(0, 900), (1, 40), (5, 300), (9, 1_200), (16, 70), (30, 3)] {
        typical[place] = count;
    }
    let seeds = [
        ("empty", Bands::EMPTY.encode()),
        ("typical", Bands::new(typical).unwrap().encode()),
        ("widest", Bands::new([LIMIT - 1; BANDS]).unwrap().encode()),
    ];
    let regressions: [(&str, Vec<u8>, Unreadable); 3] = [
        (
            "a-count-past-the-limit",
            vec![1, 0x80, 0x80, 0x80, 0x80, 0x08],
            Unreadable::TooLarge,
        ),
        (
            "a-count-of-six-bytes",
            vec![1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
            Unreadable::NotShortest,
        ),
        ("forty-three-bands", vec![1; BANDS + 2], Unreadable::TooMany),
    ];
    if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
        let dir = fuzz.join("seeds/bands_decode");
        std::fs::create_dir_all(&dir).unwrap();
        for (label, bytes) in &seeds {
            std::fs::write(dir.join(label), bytes).unwrap();
        }
        let dir = fuzz.join("regressions/bands_decode");
        std::fs::create_dir_all(&dir).unwrap();
        for (label, bytes, _) in &regressions {
            std::fs::write(dir.join(label), bytes).unwrap();
        }
    }
    for (label, bytes) in &seeds {
        let seed = std::fs::read(fuzz.join("seeds/bands_decode").join(label)).unwrap();
        assert_eq!(
            &seed, bytes,
            "the seed {label} is not what the encoder writes"
        );
        assert!(Bands::decode(&seed).is_ok());
    }
    for (label, bytes, refused) in &regressions {
        let input = std::fs::read(fuzz.join("regressions/bands_decode").join(label)).unwrap();
        assert_eq!(&input, bytes, "{label}");
        assert_eq!(Bands::decode(&input), Err(*refused), "{label}");
    }
}
