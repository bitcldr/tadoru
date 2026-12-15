//! The time out of use of the slot: only a timed look moves it, it counts on the monotonic clock,
//! it starts again under another token of the use, and a look in use or under a revision that is
//! off or idle, an install and a withdraw of a revision each clear it.

use std::time::{Duration, Instant};

use super::{NOW, at, far, generation, index};
use crate::anchors::TrustAnchors;
use crate::local_root::slot::{LocalRoot, Origin, OutSince, Revised, Unused, Validating};
use crate::serial_time::SerialTime;
use crate::wall::Wall;

/// The token of the use of the looks of these tests.
const TOKEN: u64 = 7;

/// A timed look at `seconds` of the wall clock and `now` of the monotonic clock, with a checked
/// clock and the built-in anchors, under the use `usable`.
fn observe_under(
    slot: &LocalRoot,
    seconds: u64,
    now: Instant,
    usable: Option<u64>,
) -> Option<OutSince> {
    let anchors = TrustAnchors::built_in(at(NOW));
    let validating = Validating {
        anchors: &anchors,
        wall: Wall::Checked(SerialTime::from_unix(NOW)),
    };
    slot.observe(at(seconds), now, Some(validating), usable)
        .out_since
}

/// A timed look under a usable revision of [`TOKEN`].
fn observe(slot: &LocalRoot, seconds: u64, now: Instant) -> Option<OutSince> {
    observe_under(slot, seconds, now, Some(TOKEN))
}

fn since(seconds: u64, instant: Instant) -> Option<OutSince> {
    Some(OutSince {
        at: at(seconds),
        instant,
        token: TOKEN,
    })
}

/// The pure report moves nothing, also out of use and also at 1970, as the inspections of the
/// refresh task ask it. The first timed look then gives its own time, and a later one keeps it.
/// Break: `report` that sets the time.
#[test]
fn only_a_timed_look_moves_the_time_out_of_use() {
    let slot = LocalRoot::new();
    assert_eq!(slot.report(std::time::UNIX_EPOCH, None).out_since, None);
    assert_eq!(slot.report(at(NOW), None).out_since, None);
    let t1 = Instant::now();
    assert_eq!(observe(&slot, NOW + 10, t1), since(NOW + 10, t1));
    assert_eq!(
        observe(&slot, NOW + 20, t1 + Duration::from_secs(10)),
        since(NOW + 10, t1)
    );
    assert_eq!(
        slot.report(at(NOW + 30), None).out_since,
        since(NOW + 10, t1)
    );
}

/// Out of use, then a revision deletes the zone: the next look gives its own time. Break:
/// `withdraw_for` that keeps the time.
#[test]
fn a_withdraw_of_a_revision_clears_the_time() {
    let slot = LocalRoot::new();
    let t0 = Instant::now();
    observe(&slot, NOW, t0);
    slot.withdraw_for(generation(1), Revised::Deleted);
    assert_eq!(slot.report(at(NOW), None).out_since, None);
    let t2 = t0 + Duration::from_secs(60);
    assert_eq!(observe(&slot, NOW + 60, t2), since(NOW + 60, t2));
}

/// An install clears the time, before any look. Break: `install` that keeps it.
#[test]
fn an_install_clears_the_time() {
    let slot = LocalRoot::new();
    observe(&slot, NOW, Instant::now());
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(slot.report(at(NOW), None).out_since, None);
}

/// The wall clock jumps a year ahead while the monotonic clock moves a minute: the time out of use
/// is one minute on the monotonic clock. Break: the count on the wall clock.
#[test]
fn the_time_out_of_use_counts_on_the_monotonic_clock() {
    let slot = LocalRoot::new();
    let t0 = Instant::now();
    observe(&slot, NOW, t0);
    let later = t0 + Duration::from_secs(60);
    let kept = observe(&slot, NOW + 365 * 86_400, later).unwrap();
    assert_eq!(kept.at, at(NOW));
    assert_eq!(
        later.saturating_duration_since(kept.instant),
        Duration::from_secs(60)
    );
}

/// A look under a revision that is off or idle clears the time, whatever the slot holds, and the
/// next outage gets a time of its own. Break: a look off or idle that keeps the time.
#[test]
fn a_look_under_a_revision_off_or_idle_clears_the_time() {
    let slot = LocalRoot::new();
    let t0 = Instant::now();
    observe(&slot, NOW, t0);
    assert_eq!(
        observe_under(&slot, NOW + 60, t0 + Duration::from_secs(60), None),
        None
    );
    let t2 = t0 + Duration::from_secs(120);
    assert_eq!(observe(&slot, NOW + 120, t2), since(NOW + 120, t2));
}

/// The token of the use moves, as a root turned off and on again moves it, with no look between:
/// the next look starts the count again, so the time off does not count. Break: the token not
/// compared.
#[test]
fn another_token_of_the_use_starts_the_count_again() {
    let slot = LocalRoot::new();
    let t0 = Instant::now();
    observe(&slot, NOW, t0);
    let t1 = t0 + Duration::from_secs(3_600);
    assert_eq!(
        observe_under(&slot, NOW + 3_600, t1, Some(TOKEN + 2)),
        Some(OutSince {
            at: at(NOW + 3_600),
            instant: t1,
            token: TOKEN + 2,
        })
    );
}

/// A look with no write between: in use, then out of use for the clock, then in use again, then
/// out of use again. The second outage gets its own time, because the look in use cleared the
/// first. Break: a look in use that keeps the time.
#[test]
fn a_look_in_use_clears_the_time() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    let anchors = TrustAnchors::built_in(at(NOW));
    let look = |seconds: u64, now: Instant, checked: bool| {
        let wall = match checked {
            true => Wall::Checked(SerialTime::from_unix(NOW)),
            false => Wall::Implausible,
        };
        let validating = Validating {
            anchors: &anchors,
            wall,
        };
        slot.observe(at(seconds), now, Some(validating), Some(TOKEN))
    };
    let t0 = Instant::now();
    let first = look(NOW, t0, false);
    assert_eq!(first.unused, Some(Unused::Clock));
    assert_eq!(first.out_since.map(|since| since.instant), Some(t0));
    assert_eq!(
        look(NOW + 60, t0 + Duration::from_secs(60), true).out_since,
        None
    );
    let t2 = t0 + Duration::from_secs(120);
    let second = look(NOW + 120, t2, false);
    assert_eq!(second.out_since.map(|since| since.instant), Some(t2));
}

/// A slot that still holds the reason of a revision, such as `forwarding`, while the revision in
/// force makes the local root usable: the walk reads no copy, so a look under that usable revision
/// counts the time out of use. A look under a revision that is idle too clears it. Break: the
/// reason of a revision never counts, whatever the revision in force.
#[test]
fn a_reason_of_a_revision_before_counts_under_a_usable_revision() {
    let slot = LocalRoot::new();
    slot.withdraw_for(generation(1), Revised::Forwarding);
    let t0 = Instant::now();
    assert_eq!(observe(&slot, NOW, t0), since(NOW, t0));
    assert_eq!(slot.report(at(NOW), None).unused, Some(Unused::Forwarding));
    assert_eq!(
        observe_under(&slot, NOW + 60, t0 + Duration::from_secs(60), None),
        None
    );
}
