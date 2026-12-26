//! The copy that a load or a check of the refresh task gives back with its answer: the copy that
//! the book holds after the commit, whose cell the published zone answers by. And the count of the
//! zones, which moves where a commit with no publish brings the deadline of a copy earlier.

use std::time::SystemTime;

use zone::copy::CopyDeadline;
use zone_store::secondary_copies::Checked;

use super::copies::*;
use super::*;
use crate::command::copies::{
    AskHolds, CheckAsk, CheckDone, CheckRefused, Committed, CopyAsk, CopyExpired, CopyLoaded,
    CopyTransfer, LoadRefused, ParentWord, hooks,
};

/// The zone `copy-test` that `live` publishes now: its serial and its cell.
fn published(live: &Live) -> (u32, Option<CopyDeadline>) {
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    (zone.soa().serial.value(), zone.copy_deadline().cloned())
}

/// The ask of a try that holds, for the generation of `copy-test` in force, with the EDNS EXPIRE
/// `expire`.
pub(super) fn ask_of(manager: &ConfigManager, live: &Live, expire: Option<u32>) -> CopyAsk {
    let generation = manager
        .zones()
        .secondary_book(&live.snapshot(), &copy_id(), None)
        .unwrap()
        .generation;
    CopyAsk {
        parent: None,
        expire,
        generation,
        holds: Box::new(|| AskHolds::Holds),
        key: None,
        key_turn: 0,
        channel_turn: 0,
        catalog: false,
    }
}

/// The whole load of `copy` at `now`, as the refresh task asks it.
fn load_asked(
    manager: &ConfigManager,
    live: &Live,
    copy: zone::copy::Copy,
    now: i64,
) -> Committed<CopyLoaded> {
    let load = load_from(manager, copy, primary(), CopyTransfer::Whole, now);
    let ask = ask_of(manager, live, None);
    manager
        .zones()
        .load_copy_asked(load, &ask, UnixSeconds::new(now))
        .unwrap()
}

/// The check of serial `serial` at `now`, as the refresh task asks it.
fn check_asked(
    manager: &ConfigManager,
    live: &Live,
    serial: u32,
    now: i64,
) -> Committed<CheckDone> {
    let ask = CheckAsk {
        serial: Serial::new(serial),
        from: primary(),
        at: at(now),
        ask: ask_of(manager, live, None),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    manager
        .zones()
        .checked_asked(&copy_id(), &ask, || UnixSeconds::new(now))
        .unwrap()
}

/// That the copy of `committed` is the one that the zone of `live` answers by: its serial, and the
/// very cell of the published zone.
fn answers_by<T>(committed: &Committed<T>, live: &Live) {
    let (serial, cell) = published(live);
    let held = committed.held();
    assert_eq!(held.copy().zone().soa().serial.value(), serial);
    assert_eq!(Some(held.deadline()), cell.as_ref(), "the cell of the zone");
}

/// The copy that a load gives back is the one that the published zone answers by, for a new copy
/// (`Served`) and for the copy that the zone serves already (`Current`). The control: the cell of
/// the first copy is not the cell of the second. Break: build the answer from the copy that the
/// book held before the commit.
#[test]
fn a_load_gives_the_copy_that_the_zone_answers_by() {
    let (_dir, manager, live) = secondary();
    let first = load_asked(&manager, &live, copy_of(5, ""), NOW + 200);
    assert!(matches!(first.done(), CopyLoaded::Served { .. }));
    answers_by(&first, &live);

    let second = load_asked(&manager, &live, copy_of(6, ""), NOW + 300);
    assert!(matches!(second.done(), CopyLoaded::Served { .. }));
    answers_by(&second, &live);
    assert_ne!(first.held().deadline(), second.held().deadline());

    let current = load_asked(&manager, &live, copy_of(6, ""), NOW + 400);
    assert_eq!(
        current.done(),
        &CopyLoaded::Current {
            serial: Serial::new(6)
        }
    );
    answers_by(&current, &live);
    assert_eq!(
        current.held().deadline().at(),
        at(NOW + 400 + i64::from(WEEK))
    );
}

/// Whether the copy of `committed` holds the very zone that `live` publishes for `copy-test`.
fn holds_the_published_zone<T>(committed: &Committed<T>, live: &Live) -> bool {
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    std::ptr::eq(committed.held().copy().zone(), zone)
}

/// The copy that a check gives back is the one that the published zone answers by, for a check of
/// a copy that serves (`Checked`) and for one that serves again after its expiry (`ServesAgain`):
/// its serial, its cell, and for `ServesAgain` the very zone that the set publishes again. The
/// control: the zone that the expiry publishes is not the zone of the copy. Coverage, with no
/// break of its own: a check keeps the copy of the book where the values of the revision did not
/// change, so the copy before the commit and the one after it are one copy here.
#[test]
fn a_check_gives_the_copy_that_the_zone_answers_by() {
    let (_dir, manager, live) = secondary();
    load_asked(&manager, &live, copy_of(5, ""), NOW + 200);
    let checked = check_asked(&manager, &live, 5, NOW + 300);
    assert!(matches!(checked.done(), CheckDone::Checked));
    answers_by(&checked, &live);
    assert_eq!(
        checked.held().deadline().at(),
        at(NOW + 300 + i64::from(WEEK))
    );

    let deadline = checked.held().deadline().at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    assert_eq!(published(&live).1, None, "a stopped zone holds no cell");
    assert!(
        !holds_the_published_zone(&checked, &live),
        "the expiry publishes a zone of its own"
    );
    let again = check_asked(&manager, &live, 5, NOW + 400);
    assert!(matches!(again.done(), CheckDone::ServesAgain));
    answers_by(&again, &live);
    assert!(
        holds_the_published_zone(&again, &live),
        "the copy of the answer holds the zone that serves again"
    );
}

/// The value of the count of the zones that `live` holds now.
fn count(live: &Live) -> u64 {
    *live.zones_changed().borrow()
}

/// A check of serial 5 at `now` with the deadline `expires`, from the primary.
fn check_until(serial: u32, now: i64, expires: SystemTime) -> Checked {
    Checked::new(Serial::new(serial), at(now), expires, primary())
}

/// A load that finds its copy served (`Current`) and a check (`Checked`) publish nothing. Each
/// moves the count of the zones where it brings the deadline earlier, and leaves it where it
/// brings the deadline later. The control: each commit publishes no zones. Break: no move of the
/// count in the keep of a copy, or in the write of a check.
#[test]
fn a_commit_that_brings_a_deadline_earlier_moves_the_count() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let zones = Arc::clone(&live.snapshot().zones);

    // A load of the copy that serves, which brings the deadline earlier, then later.
    let before = count(&live);
    let earlier = load_until(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyTransfer::Whole,
        (NOW + 300, NOW + 1_000),
    );
    let current = manager
        .zones()
        .load_copy(earlier, UnixSeconds::new(NOW + 300))
        .unwrap();
    assert!(matches!(current, CopyLoaded::Current { .. }));
    assert!(Arc::ptr_eq(&zones, &live.snapshot().zones), "no publish");
    assert_eq!(published(&live).1.unwrap().at(), at(NOW + 1_000));
    assert_ne!(count(&live), before, "an earlier deadline of a load");

    let before = count(&live);
    let later = load_until(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyTransfer::Whole,
        (NOW + 400, NOW + 2_000),
    );
    manager
        .zones()
        .load_copy(later, UnixSeconds::new(NOW + 400))
        .unwrap();
    assert_eq!(published(&live).1.unwrap().at(), at(NOW + 2_000));
    assert_eq!(count(&live), before, "a later deadline of a load");

    // A check, which brings the deadline earlier, then later.
    let before = count(&live);
    let checked = manager.zones().checked(
        &copy_id(),
        &check_until(5, NOW + 500, at(NOW + 1_500)),
        UnixSeconds::new(NOW + 500),
    );
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    assert!(Arc::ptr_eq(&zones, &live.snapshot().zones), "no publish");
    assert_eq!(published(&live).1.unwrap().at(), at(NOW + 1_500));
    assert_ne!(count(&live), before, "an earlier deadline of a check");

    let before = count(&live);
    let checked = manager.zones().checked(
        &copy_id(),
        &check_until(5, NOW + 600, at(NOW + 3_000)),
        UnixSeconds::new(NOW + 600),
    );
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    assert_eq!(published(&live).1.unwrap().at(), at(NOW + 3_000));
    assert_eq!(count(&live), before, "a later deadline of a check");
}

/// A copy whose deadline passes while its check waits for the lock counts as expired there, though
/// the primary answered before: the check asks for the word of the parent again and moves no
/// deadline. The control: the same check with no wait moves it. Break: the time of the try for the
/// time under the lock.
#[test]
fn a_check_reads_the_clock_under_the_lock() {
    let (_dir, manager, live) = secondary();
    let zonemd = settings::zones::ZonemdPolicy::Require;
    let meta =
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nzonemd = \"require\"\n");
    generation(&manager, "require", meta, NOW + 150);
    let mut load = load_from(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyTransfer::Whole,
        NOW + 200,
    );
    load.zonemd = zonemd;
    let ask = CopyAsk {
        parent: Some(ParentWord {
            stands: Box::new(|| true),
            authenticated: false,
        }),
        ..ask_of(&manager, &live, None)
    };
    let loaded = manager
        .zones()
        .load_copy_asked(load, &ask, UnixSeconds::new(NOW + 200))
        .unwrap();
    let deadline = loaded.held().deadline().clone();
    let (before, ends) = (NOW + 210, deadline.at());
    let clock = std::rc::Rc::new(std::cell::Cell::new(before));
    let check = || {
        let ask = CheckAsk {
            serial: Serial::new(5),
            from: primary(),
            at: at(before),
            ask: ask_of(&manager, &live, None),
            zonemd,
        };
        let now = || UnixSeconds::new(clock.get());
        let done = manager.zones().checked_asked(&copy_id(), &ask, now);
        done.map(|committed| *committed.done())
    };
    let (late, past) = (std::rc::Rc::clone(&clock), NOW + 210 + i64::from(WEEK));
    assert!(at(past) > ends);
    hooks::before_next_lock(move |_| late.set(past));
    let refused = check();
    assert!(
        matches!(
            refused,
            Err(CheckRefused::Refused(LoadRefused::ParentUnasked))
        ),
        "{refused:?}"
    );
    assert_eq!(deadline.at(), ends);
    clock.set(before);
    assert_eq!(check().unwrap(), CheckDone::Checked);
    assert!(deadline.at() > ends);
}
