use std::cell::Cell;
use std::sync::TryLockError;

use serde_json::{Value, json};
use tadoru_core::{Release, ReleaseFlags};

use super::*;

thread_local! {
    /// Whether the mutex of the slot was held between the compare and the store of the last
    /// publish of this thread: `None` before a publish reached that point.
    static HELD: Cell<Option<bool>> = const { Cell::new(None) };
    /// The takes of the lock of a slot on this thread.
    static LOCKS: Cell<usize> = const { Cell::new(0) };
}

/// The hook of `UpdateSlot::lock`, at each take of the lock.
pub(super) fn count_lock() {
    LOCKS.set(LOCKS.get() + 1);
}

/// The hook of [`UpdateSlot::publish`], between its compare and its store.
pub(super) fn between_compare_and_store(inner: &Mutex<Slot>) {
    let held = matches!(inner.try_lock(), Err(TryLockError::WouldBlock));
    HELD.set(Some(held));
}

const URL: &str = "https://github.com/bitcldr/tadoru/releases/tag/v";

/// The newest release of `tags` for the choice `prereleases`, with the running version `0.1.0`.
fn latest(tags: &[&str], prereleases: Prereleases) -> Option<Latest> {
    let releases: Vec<Release> = tags
        .iter()
        .map(|tag| Release::new(tag, ReleaseFlags::default()).unwrap())
        .collect();
    let running = Version::parse("0.1.0").unwrap();
    Newest::of(&releases, &running, prereleases)
        .map(|newest| Latest::new(&newest, format!("{URL}{}", newest.version())))
}

/// A good check at `at` of `tags`, with both picks.
fn good(at: i64, tags: &[&str]) -> Outcome {
    Outcome::Good(Found::new(
        UnixSeconds::new(at),
        latest(tags, Prereleases::Skip),
        latest(tags, Prereleases::Count),
    ))
}

fn failed(at: i64, reason: UpdateReason) -> Outcome {
    Outcome::Failed {
        at: UnixSeconds::new(at),
        reason,
    }
}

/// The report of `slot` with the check on, as JSON.
fn shown(slot: &UpdateSlot) -> Value {
    serde_json::to_value(slot.update(true).unwrap()).unwrap()
}

/// Each of the six shapes of the report, field by field: waiting, a failure before any good check,
/// and a good check with a newer release or with none, alone or with a failure after it.
#[test]
fn each_shape_of_the_report_has_its_fields() {
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Skip);
    assert_eq!(shown(&slot), json!({"state": "waiting"}));

    slot.publish(epoch, failed(100, UpdateReason::Connect))
        .unwrap();
    assert_eq!(
        shown(&slot),
        json!({"state": "failed", "checked_at": 100, "reason": "connect"})
    );

    slot.publish(epoch, good(200, &[])).unwrap();
    assert_eq!(
        shown(&slot),
        json!({"state": "ok", "checked_at": 200, "newer": false})
    );

    slot.publish(epoch, failed(300, UpdateReason::Limit))
        .unwrap();
    assert_eq!(
        shown(&slot),
        json!({"state": "failed", "checked_at": 300, "reason": "limit", "newer": false,
               "good_at": 200})
    );

    slot.publish(epoch, good(400, &["v0.2.0", "v0.0.9"]))
        .unwrap();
    assert_eq!(
        shown(&slot),
        json!({"state": "ok", "checked_at": 400, "latest": "0.2.0",
               "url": "https://github.com/bitcldr/tadoru/releases/tag/v0.2.0", "prerelease": false, "newer": true})
    );

    slot.publish(epoch, failed(500, UpdateReason::Tls)).unwrap();
    assert_eq!(
        shown(&slot),
        json!({"state": "failed", "checked_at": 500, "reason": "tls", "latest": "0.2.0",
               "url": "https://github.com/bitcldr/tadoru/releases/tag/v0.2.0", "prerelease": false,
               "newer": true, "good_at": 400})
    );
}

/// A release that is not newer shows with `newer: false`.
#[test]
fn an_older_release_shows_as_not_newer() {
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Skip);
    slot.publish(epoch, good(1, &["v0.0.9"])).unwrap();
    assert_eq!(shown(&slot)["latest"], "0.0.9");
    assert_eq!(shown(&slot)["newer"], false);
}

/// Each reason has its word.
#[test]
fn each_reason_has_its_word() {
    let words: Vec<Value> = [
        UpdateReason::Connect,
        UpdateReason::Proxy,
        UpdateReason::Tls,
        UpdateReason::Timeout,
        UpdateReason::Unavailable,
        UpdateReason::Limit,
        UpdateReason::Status,
        UpdateReason::Body,
        UpdateReason::Version,
    ]
    .iter()
    .map(|reason| serde_json::to_value(reason).unwrap())
    .collect();
    assert_eq!(
        words,
        [
            "connect",
            "proxy",
            "tls",
            "timeout",
            "unavailable",
            "limit",
            "status",
            "body",
            "version"
        ]
    );
}

/// A publish of an epoch before a stop is refused, and so is one before a stop and a start. The
/// control: the epoch of now publishes.
#[test]
fn a_publish_of_an_old_epoch_is_refused() {
    let slot = UpdateSlot::new();
    let old = slot.start(Prereleases::Skip);
    slot.stop();
    assert_eq!(slot.publish(old, good(1, &["v0.2.0"])), Err(Stale));
    assert_eq!(slot.update(true), Some(Update::waiting()));

    let new = slot.start(Prereleases::Skip);
    assert_eq!(slot.publish(old, good(1, &["v0.2.0"])), Err(Stale));
    assert_eq!(shown(&slot), json!({"state": "waiting"}));

    let named = slot.publish(new, good(2, &["v0.2.0"])).unwrap();
    assert_eq!(named.unwrap().version().to_string(), "0.2.0");
    assert_eq!(shown(&slot)["latest"], "0.2.0");
}

/// A stop drops what the check found: a start after it is `waiting`.
#[test]
fn a_stop_drops_what_the_check_found() {
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Skip);
    slot.publish(epoch, good(1, &["v0.2.0"])).unwrap();
    slot.stop();
    slot.start(Prereleases::Skip);
    assert_eq!(shown(&slot), json!({"state": "waiting"}));
}

/// A new choice picks again from the last good check, after a failure too, and keeps the epoch:
/// the task of now still publishes.
#[test]
fn a_new_choice_picks_again_and_keeps_the_epoch() {
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Skip);
    slot.publish(epoch, good(1, &["v0.2.0", "v0.3.0-rc.1"]))
        .unwrap();
    assert_eq!(shown(&slot)["latest"], "0.2.0");
    assert_eq!(shown(&slot)["prerelease"], false);
    slot.prefer(Prereleases::Count);
    assert_eq!(shown(&slot)["latest"], "0.3.0-rc.1");
    assert_eq!(shown(&slot)["prerelease"], true);

    slot.publish(epoch, failed(2, UpdateReason::Connect))
        .unwrap();
    assert_eq!(shown(&slot)["latest"], "0.3.0-rc.1");
    slot.prefer(Prereleases::Skip);
    assert_eq!(shown(&slot)["state"], "failed");
    assert_eq!(shown(&slot)["latest"], "0.2.0");
    assert_eq!(shown(&slot)["prerelease"], false);
}

/// A restart moves the epoch and keeps what the check found, with the new choice.
#[test]
fn a_restart_keeps_the_report_and_moves_the_epoch() {
    let slot = UpdateSlot::new();
    let old = slot.start(Prereleases::Skip);
    slot.publish(old, good(1, &["v0.2.0", "v0.3.0-rc.1"]))
        .unwrap();
    let new = slot.restart(Prereleases::Count);
    assert_eq!(
        shown(&slot),
        json!({"state": "ok", "checked_at": 1, "latest": "0.3.0-rc.1",
               "url": "https://github.com/bitcldr/tadoru/releases/tag/v0.3.0-rc.1", "prerelease": true,
               "newer": true})
    );
    assert_eq!(slot.publish(old, failed(2, UpdateReason::Tls)), Err(Stale));
    slot.publish(new, failed(3, UpdateReason::Tls)).unwrap();
    assert_eq!(shown(&slot)["good_at"], 1);
}

/// A reader whose snapshot has the check off sees nothing, whatever the slot holds. One whose
/// snapshot has it on sees `waiting` in a slot that a stop cleared.
#[test]
fn the_field_follows_the_snapshot_of_the_reader() {
    let slot = UpdateSlot::new();
    assert_eq!(slot.update(false), None);
    assert_eq!(slot.update(true), Some(Update::waiting()));
    let epoch = slot.start(Prereleases::Skip);
    slot.publish(epoch, good(1, &["v0.2.0"])).unwrap();
    assert_eq!(slot.update(false), None);
    assert_eq!(shown(&slot)["state"], "ok");
    slot.stop();
    assert_eq!(slot.update(true), Some(Update::waiting()));
}

/// A step of the epoch of now runs, and one of an old epoch does not.
#[test]
fn a_step_runs_only_for_the_epoch_of_now() {
    let slot = UpdateSlot::new();
    let old = slot.start(Prereleases::Skip);
    assert_eq!(slot.holding(old, || 7), Ok(7));
    slot.stop();
    let ran = Cell::new(false);
    assert_eq!(slot.holding(old, || ran.set(true)), Err(Stale));
    let new = slot.start(Prereleases::Skip);
    assert_eq!(slot.holding(old, || ran.set(true)), Err(Stale));
    assert!(!ran.get());
    assert_eq!(slot.holding(new, || 8), Ok(8));
}

/// The compare and the store of a publish are one step: the mutex is held between them, and the
/// publish takes it once, so no stop and start can come between. A
/// publish that let the lock go after the compare and took it again would take it twice. The
/// control: the mutex is free once the publish returns.
#[test]
fn the_compare_and_the_store_are_one_step() {
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Skip);
    HELD.set(None);
    let before = LOCKS.get();
    slot.publish(epoch, good(1, &["v0.2.0"])).unwrap();
    assert_eq!(LOCKS.get() - before, 1);
    assert_eq!(HELD.get(), Some(true));
    assert!(slot.inner.try_lock().is_ok());
    // The count follows each take: a stop and a read take the lock once each.
    let before = LOCKS.get();
    slot.stop();
    let _ = slot.update(true);
    assert_eq!(LOCKS.get() - before, 2);
}

/// A good check whose one release is `tag` with `flags`, for both picks.
fn flagged(tag: &str, flags: ReleaseFlags) -> Outcome {
    let releases = [Release::new(tag, flags).unwrap()];
    let running = Version::parse("0.1.0").unwrap();
    let pick = |prereleases| {
        Newest::of(&releases, &running, prereleases)
            .map(|newest| Latest::new(&newest, format!("{URL}{}", newest.version())))
    };
    Outcome::Good(Found::new(
        UnixSeconds::new(1),
        pick(Prereleases::Skip),
        pick(Prereleases::Count),
    ))
}

/// `prerelease` of the report after one good check of `tag` with `flags`, counting
/// pre-releases. `None` where the field is absent.
fn prerelease_of(tag: &str, flags: ReleaseFlags) -> Option<bool> {
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Count);
    slot.publish(epoch, flagged(tag, flags)).unwrap();
    shown(&slot)["prerelease"].as_bool()
}

#[test]
fn prerelease_follows_the_tag_or_the_flag_and_is_absent_with_no_release() {
    let flag = ReleaseFlags {
        prerelease: true,
        ..ReleaseFlags::default()
    };
    assert_eq!(prerelease_of("v1.2.0", flag), Some(true));
    assert_eq!(
        prerelease_of("v1.2.0-rc.1", ReleaseFlags::default()),
        Some(true)
    );
    assert_eq!(
        prerelease_of("v1.2.0", ReleaseFlags::default()),
        Some(false)
    );
    // No release named: the field is absent, with the check good, waiting or failed first.
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Count);
    assert!(shown(&slot).get("prerelease").is_none());
    slot.publish(epoch, good(1, &[])).unwrap();
    assert!(shown(&slot).get("prerelease").is_none());
    let slot = UpdateSlot::new();
    let epoch = slot.start(Prereleases::Count);
    slot.publish(epoch, failed(1, UpdateReason::Connect))
        .unwrap();
    assert!(shown(&slot).get("prerelease").is_none());
}

#[test]
fn a_failed_check_keeps_the_prerelease_of_the_release_it_keeps() {
    for (tag, want) in [("v1.2.0-rc.1", true), ("v1.2.0", false)] {
        let slot = UpdateSlot::new();
        let epoch = slot.start(Prereleases::Count);
        slot.publish(epoch, flagged(tag, ReleaseFlags::default()))
            .unwrap();
        slot.publish(epoch, failed(2, UpdateReason::Timeout))
            .unwrap();
        let report = shown(&slot);
        assert_eq!(report["state"], "failed");
        assert_eq!(report["prerelease"], want);
    }
}
