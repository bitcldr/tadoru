//! The bodies of the stats: their chunks join to the JSON of an oracle that serde writes whole,
//! `estimated` and `rounded_to_days` sit last and only where true, and the `Debug` of a body
//! holds no name.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use serde::Serialize;

use super::body::{BlockedBody, HourlyBody, LatencyBody, TopBody};
use super::json::{
    BlockedOut, BlockedRest, HourOut, LatencyOut, RankOut, TopRest, blocked_json, hours_json,
    latency_json, top_json,
};
use super::seeds::{seeded_blocked, seeded_hours, seeded_latency, seeded_top};
use super::{HourStats, Rounded};
use crate::reads::{Barrier, BodyChunk, CHUNK_BYTES, Lease};
use crate::{BlockedTop, Kept, RankedTop};

/// The seeds of each answer.
const SEEDS: u64 = 300;

/// A lease of a barrier of a test alone, with the barrier.
fn lease() -> (Arc<Barrier>, Lease) {
    let barrier = Arc::new(Barrier::new());
    let lease = barrier.lease().unwrap();
    (barrier, lease)
}

/// Every chunk of a body, each held to 1 to `CHUNK_BYTES` bytes, joined.
fn joined(mut next: impl FnMut() -> Option<BodyChunk>, what: &str) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = next() {
        let size = chunk.bytes().len();
        assert!(
            (1..=CHUNK_BYTES).contains(&size),
            "{what}: a chunk of {size} bytes"
        );
        out.extend_from_slice(chunk.bytes());
    }
    assert!(next().is_none(), "{what}: a body that ended gives no more");
    out
}

/// The oracle of a top list: the ranks and the rest of its fields in one object that serde
/// writes whole, with no head, comma or tail of the writer.
#[derive(Serialize)]
struct TopWhole<'r> {
    ranks: Vec<RankOut<'r>>,
    #[serde(flatten)]
    rest: TopRest,
}

/// The oracle of a list of the most blocked names.
#[derive(Serialize)]
struct BlockedWhole<'r> {
    names: Vec<BlockedOut<'r>>,
    #[serde(flatten)]
    rest: BlockedRest,
}

fn hours_oracle(hours: &[HourStats]) -> Vec<u8> {
    serde_json::to_vec(&hours.iter().map(HourOut::of).collect::<Vec<_>>()).unwrap()
}

fn top_oracle(top: &Rounded<RankedTop>) -> Vec<u8> {
    serde_json::to_vec(&TopWhole {
        ranks: top.answer.ranked.iter().map(RankOut::of).collect(),
        rest: TopRest::of(top),
    })
    .unwrap()
}

fn blocked_oracle(top: &Rounded<BlockedTop>) -> Vec<u8> {
    serde_json::to_vec(&BlockedWhole {
        names: top.answer.names.iter().map(BlockedOut::of).collect(),
        rest: BlockedRest::of(top),
    })
    .unwrap()
}

/// The two texts, shown where they differ.
fn same(seed: u64, what: &str, written: &[u8], oracle: &[u8]) {
    assert!(
        written == oracle,
        "{what}, seed {seed}:\n{}\n{}",
        String::from_utf8_lossy(written),
        String::from_utf8_lossy(oracle)
    );
}

/// J-2s: over 300 seeds of each answer, the chunks of its body join to the bytes of an oracle
/// that serde writes whole from the same parts, and each chunk holds 1 to `CHUNK_BYTES` bytes.
/// The answers are large enough to cut, up to 120 hours and 400 ranks. Break J2s, the writer
/// of the hours writes no comma before the second hour.
#[test]
fn the_chunks_of_each_body_join_to_the_json_of_its_answer() {
    for seed in 0..SEEDS {
        let hours = seeded_hours(seed, 120);
        let oracle = hours_oracle(&hours);
        let (_barrier, share) = lease();
        let mut body = HourlyBody::new(hours, share);
        same(
            seed,
            "hourly",
            &joined(|| body.next_chunk(), "hourly"),
            &oracle,
        );

        let latency = seeded_latency(seed);
        let oracle = serde_json::to_vec(&LatencyOut::of(&latency)).unwrap();
        same(seed, "latency whole", &latency_json(latency), &oracle);
        let (_barrier, share) = lease();
        let mut body = LatencyBody::new(latency, share);
        same(
            seed,
            "latency",
            &joined(|| body.next_chunk(), "latency"),
            &oracle,
        );

        let top = seeded_top(seed, 400, 300);
        let oracle = top_oracle(&top);
        let (_barrier, share) = lease();
        let mut body = TopBody::new(top, share);
        same(seed, "top", &joined(|| body.next_chunk(), "top"), &oracle);

        let blocked = seeded_blocked(seed, 400, 300);
        let oracle = blocked_oracle(&blocked);
        let (_barrier, share) = lease();
        let mut body = BlockedBody::new(blocked, share);
        same(
            seed,
            "blocked",
            &joined(|| body.next_chunk(), "blocked"),
            &oracle,
        );
    }
}

/// The bytes of `object`, written with its flag false, with `field` true put before its last
/// `}`: where the field must sit when it is true.
fn with_last(object: &[u8], field: &str) -> Vec<u8> {
    let (close, rest) = object.split_last().unwrap();
    assert_eq!(*close, b'}');
    let mut out = rest.to_vec();
    out.extend_from_slice(format!(",\"{field}\":true}}").as_bytes());
    out
}

/// J-7: `estimated` is the last field of an hour where it is true, and absent where false, so the
/// rest of an hour is the hour of the route. The same for `rounded_to_days` in the two top lists.
/// Break J7, `estimated` is written where false.
#[test]
fn estimated_and_rounded_to_days_sit_last_and_only_where_true() {
    let mut seen = [0_usize; 4];
    for seed in 0..SEEDS {
        let hours = seeded_hours(seed, 30);
        let mut expected = vec![b'['];
        for (at, hour) in hours.iter().enumerate() {
            let mut plain = hour.clone();
            plain.estimated = false;
            let alone = hours_json(vec![plain]);
            let object = &alone[1..alone.len() - 1];
            assert!(!String::from_utf8_lossy(object).contains("estimated"));
            if at > 0 {
                expected.push(b',');
            }
            match hour.estimated {
                true => expected.extend_from_slice(&with_last(object, "estimated")),
                false => expected.extend_from_slice(object),
            }
            seen[usize::from(hour.estimated)] += 1;
        }
        expected.push(b']');
        same(seed, "hourly", &hours_json(hours), &expected);

        let top = seeded_top(seed, 20, 30);
        let mut plain = top.clone();
        plain.rounded_to_days = false;
        let bytes = top_json(plain);
        assert!(!String::from_utf8_lossy(&bytes).contains("rounded_to_days"));
        let expected = match top.rounded_to_days {
            true => with_last(&bytes, "rounded_to_days"),
            false => bytes,
        };
        seen[2 + usize::from(top.rounded_to_days)] += 1;
        same(seed, "top", &top_json(top), &expected);

        let blocked = seeded_blocked(seed, 20, 30);
        let mut plain = blocked.clone();
        plain.rounded_to_days = false;
        let bytes = blocked_json(plain);
        let expected = match blocked.rounded_to_days {
            true => with_last(&bytes, "rounded_to_days"),
            false => bytes,
        };
        same(seed, "blocked", &blocked_json(blocked), &expected);
    }
    assert!(seen.iter().all(|count| *count > 0), "{seen:?}");
}

/// E-3s: the `Debug` of a body of the stats and of its chunks, before, during and after the
/// chunks, gives the kind and the sizes and no name. Break E3s, the `Debug` of `TopBody` adds the
/// key of its first rank.
#[test]
fn the_debug_of_a_body_of_the_stats_holds_no_name() {
    let mut top = seeded_top(7, 0, 0);
    top.answer.kept = Kept::All;
    top.answer.ranked = (0..400)
        .map(|n| crate::Ranked {
            key: format!("{n}.secret.example"),
            queries: 1,
            blocked: 0,
        })
        .collect();
    let mut blocked = seeded_blocked(7, 0, 0);
    blocked.answer.names = (0..400)
        .map(|n| crate::BlockedRanked {
            key: format!("{n}.secret.example"),
            blocked: 1,
        })
        .collect();
    let (_barrier, share) = lease();
    let mut body = TopBody::new(top, share);
    let mut texts = vec![format!("{body:?}")];
    let first = body.next_chunk().unwrap();
    texts.push(format!("{body:?}"));
    texts.push(format!("{first:?}"));
    let rest: Vec<BodyChunk> = std::iter::from_fn(|| body.next_chunk()).collect();
    assert!(!rest.is_empty(), "the list is more than one chunk");
    texts.push(format!("{body:?}"));
    let (_barrier, share) = lease();
    let blocked = BlockedBody::new(blocked, share);
    texts.push(format!("{blocked:?}"));
    for text in &texts {
        assert!(!text.contains("secret"), "{text}");
        assert!(text.len() < 200, "{text}");
        assert!(
            ["TopBody", "BlockedBody", "BodyChunk"]
                .iter()
                .any(|kind| text.starts_with(kind)),
            "{text}"
        );
    }
    assert!(texts[0].contains("parts: 400"), "{}", texts[0]);
}
