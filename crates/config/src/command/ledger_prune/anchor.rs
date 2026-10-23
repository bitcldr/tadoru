#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use super::*;

const NOW: i64 = 1_800_000_000;

/// A small generator of numbers for the property below, seeded so a failure repeats.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// Over random walks of the wall clock and of the instant, the time that the anchor gives is
/// never past the wall clock, never past the anchor plus the real time since it, and a hold,
/// once seen, stays. Breaks: `max` in place of `min`, and a hold that clears.
#[test]
fn the_anchor_never_runs_ahead_of_real_time() {
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..500 {
        let start = Instant::now();
        let mut anchor = LedgerAnchor::default();
        let (mut wall, mut passed) = (NOW, 0_u64);
        let mut held = false;
        for step in 0..40 {
            passed += next(&mut seed) % 400;
            let jump = i64::try_from(next(&mut seed) % 1_000).unwrap() - 500;
            wall += jump + i64::try_from(next(&mut seed) % 400).unwrap();
            let at = start + Duration::from_secs(passed);
            match anchor.trusted(wall, at) {
                Ok(time) => {
                    assert!(!held, "a hold cleared at step {step}");
                    assert!(time <= wall);
                    let (anchor_wall, since) = anchor.at.unwrap();
                    let elapsed = i64::try_from(at.duration_since(since).as_secs()).unwrap();
                    assert!(time <= anchor_wall + elapsed, "step {step}");
                }
                Err(ClockHold::Stepped { ahead }) => {
                    assert!(ahead > LEDGER_STEP_SECONDS);
                    held = true;
                }
                Err(other) => panic!("{other:?}"),
            }
        }
    }
}

/// A wall clock 300 s ahead of the anchor plus the time since it is no step, and the time is
/// the trusted one; 301 s ahead is a step, which holds the anchor from then on, even once the
/// wall clock is back (review L2-006). The bound is written out, not read from the constant.
/// Breaks: `>=` in place of `>`, and a bound of another size.
#[test]
fn a_step_is_more_than_300_seconds_ahead() {
    let start = Instant::now();
    let minute = start + Duration::from_secs(60);
    let mut anchor = LedgerAnchor::default();
    assert_eq!(anchor.trusted(NOW, start), Ok(NOW));
    assert_eq!(anchor.trusted(NOW + 60 + 300, minute), Ok(NOW + 60));
    let mut anchor = LedgerAnchor::default();
    assert_eq!(anchor.trusted(NOW, start), Ok(NOW));
    let held = Err(ClockHold::Stepped { ahead: 301 });
    assert_eq!(anchor.trusted(NOW + 60 + 301, minute), held);
    assert_eq!(anchor.trusted(NOW + 60, minute), held, "the hold stays");
}
