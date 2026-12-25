//! The outcome of the expiry sweep, read from outside `config` as the scheduler and the reasons
//! read it. Every type of the outcome is named here, and each variant has its word.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use config::{
    ClockBlock, ConfigManager, Decided, ExpiryOutcome, PassedOver, Roots, Source, SweepCheck,
    SweepFinished, SweepRecorded,
};
use zone_store::zone_clock::{Reading, Reliance, Sample, SharedClock, ZoneClock};

/// The word of `blocked` in `expiry` of a zone for `outcome`, or `None` where nothing blocks it.
fn reason(outcome: &ExpiryOutcome) -> Option<&'static str> {
    match outcome {
        ExpiryOutcome::Nothing | ExpiryOutcome::Deferred { reason: _ } => None,
        ExpiryOutcome::Removed {
            removed: _,
            from: _,
            to: _,
            left: _,
            bound: _,
            finished:
                SweepFinished::Activated | SweepFinished::Received | SweepFinished::Unwitnessed,
        } => None,
        ExpiryOutcome::Blocked(ClockBlock::Gate(_)) => Some("gate"),
        ExpiryOutcome::Blocked(
            ClockBlock::Held(_) | ClockBlock::Unsampled | ClockBlock::Gone(_),
        ) => Some("clock"),
        ExpiryOutcome::Passed(state) => state.as_str().map(|_| "state"),
        ExpiryOutcome::Refused {
            check: SweepCheck::CrossFile,
            ..
        } => Some("cross-file"),
        ExpiryOutcome::Refused {
            check: SweepCheck::Rule | SweepCheck::Room | SweepCheck::Bound,
            ..
        } => Some("rule"),
        ExpiryOutcome::Failed {
            reason: _,
            recorded: SweepRecorded::Nothing | SweepRecorded::Failed | SweepRecorded::Received,
        } => Some("failed"),
    }
}

/// A manager over a new state root, with nothing published, passes over every zone: no zone of
/// the operator has the id. The outcome reads from outside the crate, and has no reason to show.
#[test]
fn a_sweep_of_a_manager_with_nothing_published_passes_over_the_zone() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    let reading = Reading::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_803_859_200),
        Duration::from_secs(1_000),
    );
    let clock_dir = tempfile::tempdir().unwrap();
    let (clock, _) = ZoneClock::start(clock_dir.path(), reading, Reliance::Nothing);
    let clock = SharedClock::new(
        clock,
        move || Sample::Coherent(reading),
        |_| tadoru_core::Clock::Synchronized,
    );
    let outcome = manager.zones().submit_record_expiry(
        &zone::ZoneId::new("example-test").unwrap(),
        &clock,
        UnixSeconds::new(100),
    );
    assert_eq!(outcome, ExpiryOutcome::Passed(PassedOver::NotHeld));
    assert_eq!(reason(&outcome), None);
    assert_eq!(
        reason(&ExpiryOutcome::Passed(PassedOver::Frozen)),
        Some("state")
    );
}
