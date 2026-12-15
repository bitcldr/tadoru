//! The look of the slot that the binary hands to the API.

use super::*;

/// The look of the slot of the binary is a timed look: a slot with no copy, looked at once at
/// `t1`, says it is out of use since `t1`, and a second look keeps `t1` and counts the time since
/// it. A look under another token of the use starts the count again, and a look off or idle counts
/// nothing. Each reason of the slot has the word of the read. Breaks: `SlotLook` that asks the
/// pure report, which counts no time; the token of the use not passed to the slot.
#[test]
fn the_look_of_the_slot_counts_the_time_out_of_use() {
    use api::LocalRootLook as _;
    let slot = resolver::LocalRoot::new();
    let anchors = Arc::new(resolver::Anchors::new(resolver::TrustAnchors::built_in(
        SystemTime::now(),
    )));
    let look = crate::local_root::SlotLook::new(Arc::clone(&slot), anchors, trusted());
    let t1 = SystemTime::now();
    let first = look.look(t1, Some(1));
    assert_eq!(first.unused, Some(api::LocalRootReason::Unloaded));
    assert_eq!(first.out_of_use.map(|out| out.since), Some(t1));
    std::thread::sleep(Duration::from_millis(20));
    let second = look.look(t1 + Duration::from_secs(1), Some(1));
    let out = second.out_of_use.unwrap();
    assert_eq!(out.since, t1);
    assert!(out.lasted >= Duration::from_millis(20), "{out:?}");
    // The root turned off and on again moves the token of the use, with no look between, as a
    // closed queue leaves it: the count starts again at the next look.
    let t2 = t1 + Duration::from_secs(3_600);
    let again = look.look(t2, Some(3)).out_of_use.unwrap();
    assert_eq!(again.since, t2);
    // Off or idle counts nothing.
    assert_eq!(look.look(t2, None).out_of_use, None);
    for (unused, word) in [
        (Unused::Off, "off"),
        (Unused::Forwarding, "forwarding"),
        (Unused::NotValidating, "not-validating"),
        (Unused::Unloaded, "unloaded"),
        (Unused::Expired, "expired"),
        (Unused::Withdrawn, "withdrawn"),
        (Unused::NoAnchor, "no-anchor"),
        (Unused::Clock, "clock"),
    ] {
        assert_eq!(unused.label(), word);
        let reason = crate::local_root::reason_of(unused);
        assert_eq!(serde_json::to_value(reason).unwrap(), word);
    }
}
