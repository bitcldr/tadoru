//! Seeded answers of the stats of every shape, for the tests of their JSON here and in the tests
//! of the API crate: every field set and left out, types and codes with no name, every `kept`,
//! names that JSON escapes, and `estimated` and `rounded_to_days` set and not.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::{HourStats, Rounded};
use crate::bands::Band;
use crate::{
    BlockedRanked, BlockedTop, Breakdown, Hourly, Kept, Latency, OneIn, REMAINDER, Ranked,
    RankedTop, Tallied, Transports,
};

/// Pieces of text that JSON writes as they are, as an escape, or as more than one byte.
const PIECES: [&str; 12] = [
    "example", "com.", "\"", "\\", "\n", "\u{1}", "\u{7f}", "é", "\u{2028}", "日本", "\\195", "/",
];

/// Up to `most_hours` hours of the seed `seed`.
pub fn seeded_hours(seed: u64, most_hours: usize) -> Vec<HourStats> {
    let mut rng = StdRng::seed_from_u64(seed);
    let count = rng.random_range(0..=most_hours);
    (0..count).map(|_| hour(&mut rng)).collect()
}

/// A latency of the seed `seed`.
pub fn seeded_latency(seed: u64) -> Latency {
    let mut rng = StdRng::seed_from_u64(seed);
    Latency {
        answers: rng.random(),
        queries: rng.random(),
        since: maybe(&mut rng, Rng::random),
        counting: rng.random(),
        behind: rng.random(),
        p50: maybe(&mut rng, band),
        p95: maybe(&mut rng, band),
        p99: maybe(&mut rng, band),
    }
}

/// A top list of the seed `seed`: up to `most_ranks` ranks, with keys of up to `most_text`
/// characters.
pub fn seeded_top(seed: u64, most_ranks: usize, most_text: usize) -> Rounded<RankedTop> {
    let mut rng = StdRng::seed_from_u64(seed);
    let count = rng.random_range(0..=most_ranks);
    let ranked = (0..count)
        .map(|_| Ranked {
            key: key(&mut rng, most_text),
            queries: rng.random(),
            blocked: rng.random(),
        })
        .collect();
    let answer = RankedTop {
        ranked,
        names_since: maybe(&mut rng, Rng::random),
        names_missing: rng.random(),
        kept: kept(&mut rng),
    };
    Rounded {
        answer,
        rounded_to_days: rng.random(),
    }
}

/// A list of the most blocked names of the seed `seed`, as [`seeded_top`] makes one.
pub fn seeded_blocked(seed: u64, most_names: usize, most_text: usize) -> Rounded<BlockedTop> {
    let mut rng = StdRng::seed_from_u64(seed);
    let count = rng.random_range(0..=most_names);
    let names = (0..count)
        .map(|_| BlockedRanked {
            key: key(&mut rng, most_text),
            blocked: rng.random(),
        })
        .collect();
    let answer = BlockedTop {
        names,
        exact: rng.random(),
        names_since: maybe(&mut rng, Rng::random),
        names_missing: rng.random(),
        kept: kept(&mut rng),
    };
    Rounded {
        answer,
        rounded_to_days: rng.random(),
    }
}

fn hour(rng: &mut StdRng) -> HourStats {
    let hourly = Hourly {
        hour: rng.random(),
        queries: rng.random(),
        blocked: rng.random(),
        cached: rng.random(),
        failed: rng.random(),
        p50_us: rng.random(),
        p95_us: rng.random(),
        p99_us: rng.random(),
        devices: maybe(rng, Rng::random),
        breakdown: maybe(rng, breakdown),
        qtypes: maybe(rng, |rng| tallied(rng, 40)),
        rcodes: maybe(rng, |rng| tallied(rng, 20)),
        counting: rng.random(),
        behind: rng.random(),
        kept: kept(rng),
    };
    HourStats {
        hourly,
        estimated: rng.random(),
    }
}

fn breakdown(rng: &mut StdRng) -> Breakdown {
    Breakdown {
        authoritative: rng.random(),
        forwarded: rng.random(),
        recursed: rng.random(),
        local: rng.random(),
        stale: rng.random(),
        synthesized: rng.random(),
        failures: rng.random(),
        transports: Transports {
            udp: rng.random(),
            tcp: rng.random(),
            tls: rng.random(),
            https: rng.random(),
            quic: rng.random(),
            h3: rng.random(),
        },
    }
}

/// Up to `most` types or codes: known numbers, numbers with no name, numbers past a type or a
/// code, a negative number, and the remainder. Two can share a name, and so a key of the answer.
fn tallied(rng: &mut StdRng, most: usize) -> Vec<Tallied> {
    let count = rng.random_range(0..=most);
    (0..count)
        .map(|_| {
            let key = match rng.random_range(0..6) {
                0 => REMAINDER,
                1 => rng.random_range(-5..0),
                2 => rng.random_range(65_536..200_000),
                3 => i64::from(rng.random::<u16>()),
                _ => rng.random_range(0..30),
            };
            Tallied {
                key,
                // Small, so the sums of a shared key stay below the bound of u64.
                queries: rng.random_range(0..1 << 40),
            }
        })
        .collect()
}

fn band(rng: &mut StdRng) -> Band {
    Band {
        from_us: rng.random(),
        to_us: maybe(rng, Rng::random),
    }
}

fn kept(rng: &mut StdRng) -> Kept {
    match rng.random_range(0..4) {
        0 => Kept::All,
        1 => Kept::OneIn(OneIn::of(rng.random_range(2..=1000))),
        2 => Kept::Mixed,
        _ => Kept::CountsAlone,
    }
}

fn maybe<T>(rng: &mut StdRng, make: impl FnOnce(&mut StdRng) -> T) -> Option<T> {
    rng.random_bool(0.7).then(|| make(rng))
}

/// A key of up to `most` characters, mostly short, sometimes long, and sometimes `other`.
fn key(rng: &mut StdRng, most: usize) -> String {
    if rng.random_bool(0.05) {
        return crate::OTHER.to_owned();
    }
    let length = if rng.random_bool(0.1) {
        rng.random_range(0..=most)
    } else {
        rng.random_range(0..=most.min(24))
    };
    let mut out = String::new();
    while out.chars().count() < length {
        out.push_str(PIECES[rng.random_range(0..PIECES.len())]);
    }
    out
}
