#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::crypto::testing::Signer;
use crate::signature::signature_for_test;
use dns_proto::text::Word;
use dns_proto::{Name, Record, Rrsig};

/// A day in September 2026, the start of each test.
const T0: u64 = 1_790_000_000;
/// The flags of a key signing key, and the same with REVOKE set.
const KSK: u16 = 257;
const REVOKED: u16 = 257 | 0x80;
/// The flags of a zone signing key, which the tracker ignores.
const ZSK: u16 = 256;

fn day(days: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(T0 + days * 86_400)
}

fn serial(at: SystemTime) -> u32 {
    u32::try_from(at.duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap()
}

/// A root key made for one test.
struct Key(Signer);

impl Key {
    fn new() -> Self {
        Self(Signer::new())
    }

    fn dnskey(&self, flags: u16) -> Dnskey<'static> {
        Dnskey::new(
            DnskeyFlags::new(flags),
            Dnskey::PROTOCOL,
            Algorithm::ED25519,
            self.0.public_key(),
        )
    }

    fn anchor(&self) -> AnchorKey {
        AnchorKey::new(Algorithm::ED25519, self.0.public_key())
    }
}

/// A root DNSKEY set of `published`, signed by each of `signers` under the flags it gives,
/// inside `window` and with this original TTL.
fn signed(
    published: &[(&Key, u16)],
    signers: &[(&Key, u16)],
    window: (u32, u32),
    original_ttl: u32,
) -> RecordSet {
    let records = published
        .iter()
        .map(|(key, flags)| {
            Record::new(
                Name::root(),
                Class::IN,
                Ttl::new(172_800).unwrap(),
                RData::Dnskey(key.dnskey(*flags)),
            )
        })
        .collect();
    let set = RecordSet::new(records).unwrap();
    let signatures = signers
        .iter()
        .map(|(key, flags)| {
            let tag = key.dnskey(*flags).key_tag();
            signature_for_test(&set, &key.0, tag, &Name::root(), window, original_ttl)
        })
        .collect();
    set.with_signatures(signatures).unwrap()
}

/// The same, with a signature from a day before `now` to three weeks after it, and the root's
/// original TTL of two days.
fn set(published: &[(&Key, u16)], signers: &[(&Key, u16)], now: SystemTime) -> RecordSet {
    let at = serial(now);
    signed(published, signers, (at - 86_400, at + 21 * 86_400), 172_800)
}

/// A tracker that holds these keys in Valid, and nothing else.
fn tracking(keys: &[&Key]) -> Tracker {
    Tracker {
        keys: keys
            .iter()
            .map(|key| (key.anchor(), KeyState::Valid))
            .collect(),
        deleted: false,
        last_success: None,
        original_ttl: ROOT_TTL,
        signature_expiration: None,
    }
}

fn state<'t>(tracker: &'t Tracker, key: &Key) -> Option<&'t KeyState> {
    tracker
        .keys()
        .iter()
        .find(|(tracked, _)| *tracked == key.anchor())
        .map(|(_, state)| state)
}

fn credit(tracker: &Tracker, key: &Key) -> Duration {
    match state(tracker, key) {
        Some(KeyState::AddPend { credit, .. }) => *credit,
        other => panic!("not pending: {other:?}"),
    }
}

fn pending(tracker: &Tracker, key: &Key) -> bool {
    matches!(state(tracker, key), Some(KeyState::AddPend { .. }))
}

/// K1 Valid, and K2 pending from a set on day 0 that K1 signed.
fn with_pending() -> (Key, Key, Tracker) {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1]);
    let first = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(0));
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &first, Support::default()),
        Observed::Validated(Effect::Unchanged)
    );
    (k1, k2, tracker)
}

/// Start to AddPend, NewKey: a validated set with a SEP key the tracker does not hold. The key
/// starts with no credit, the hold-down of 30 days, and the signer as its introducer.
#[test]
fn a_new_key_enters_add_pend() {
    let (k1, k2, tracker) = with_pending();
    assert_eq!(
        state(&tracker, &k2),
        Some(&KeyState::AddPend {
            first_seen: day(0),
            hold_down: HOLD_DOWN,
            credit: Duration::ZERO,
            introduced_by: vec![k1.anchor()],
        })
    );
    assert!(
        !tracker.anchors().trusts(&k2.dnskey(KSK)),
        "not an anchor yet"
    );
}

/// AddPend to Start, KeyRem: a validated set without the key drops it, credit and all.
#[test]
fn a_pending_key_that_leaves_goes_back_to_start() {
    let (k1, k2, mut tracker) = with_pending();
    let without = set(&[(&k1, KSK)], &[(&k1, KSK)], day(1));
    tracker.observe(day(1), Some(DAY), &without, Support::default());
    assert_eq!(state(&tracker, &k2), None);
}

/// AddPend to Valid, AddTime: the key is pending at day 29 and Valid at the set of day 30.
#[test]
fn the_hold_down_holds() {
    let (k1, k2, mut tracker) = with_pending();
    for days in 1..30 {
        let daily = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(days));
        assert_eq!(
            tracker.observe(day(days), Some(DAY), &daily, Support::default()),
            Observed::Validated(Effect::Unchanged),
            "day {days}"
        );
    }
    assert!(pending(&tracker, &k2), "pending at day 29");
    let last = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(30));
    assert_eq!(
        tracker.observe(day(30), Some(DAY), &last, Support::default()),
        Observed::Validated(Effect::Added)
    );
    assert_eq!(state(&tracker, &k2), Some(&KeyState::Valid));
    assert!(tracker.anchors().trusts(&k2.dnskey(KSK)));
}

/// A first set with an original TTL of 40 days holds the key for 40 days.
#[test]
fn a_longer_ttl_is_a_longer_hold_down() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1]);
    let at = serial(day(0));
    let long = |days: u32| {
        let at = at + days * 86_400;
        signed(
            &[(&k1, KSK), (&k2, KSK)],
            &[(&k1, KSK)],
            (at - 86_400, at + 21 * 86_400),
            40 * 86_400,
        )
    };
    tracker.observe(day(0), Some(DAY), &long(0), Support::default());
    tracker.observe(day(30), Some(30 * DAY), &long(30), Support::default());
    assert!(pending(&tracker, &k2), "30 days of 40");
    assert_eq!(
        tracker.observe(day(40), Some(10 * DAY), &long(40), Support::default()),
        Observed::Validated(Effect::Added)
    );
}

/// A key that two records name, with other flags, earns its credit once per set.
#[test]
fn a_key_twice_in_a_set_earns_once() {
    let (k1, k2, mut tracker) = with_pending();
    let twice = set(
        &[(&k1, KSK), (&k2, KSK), (&k2, KSK | 0x0002)],
        &[(&k1, KSK)],
        day(1),
    );
    tracker.observe(day(1), Some(DAY), &twice, Support::default());
    assert_eq!(credit(&tracker, &k2), DAY);
}

/// One set a monotonic day later, with the wall clock pushed to day 60, earns one day.
#[test]
fn a_clock_jump_earns_nothing() {
    let (k1, k2, mut tracker) = with_pending();
    let jumped = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(60));
    tracker.observe(day(60), Some(DAY), &jumped, Support::default());
    assert_eq!(credit(&tracker, &k2), DAY);
    assert!(pending(&tracker, &k2));
}

/// Fifteen sets a monotonic day apart, with the wall clock at day 2, day 0, day 2 and so on,
/// earn 15 days rather than 30.
#[test]
fn a_clock_moved_back_and_forth_earns_nothing() {
    let (k1, k2, mut tracker) = with_pending();
    for round in 0..15 {
        let wall = day(if round % 2 == 0 { 2 } else { 0 });
        let swung = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], wall);
        tracker.observe(wall, Some(DAY), &swung, Support::default());
    }
    assert_eq!(credit(&tracker, &k2), 15 * DAY);
}

/// The first set after a start, with the last success ten days back, adds one refresh
/// interval, which is one day for the root. A last success in the future adds nothing.
#[test]
fn a_start_earns_one_interval() {
    let (k1, k2, tracker) = with_pending();
    assert_eq!(tracker.last_success, Some(day(0)));
    let later = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(10));
    let mut restarted = tracker.clone();
    restarted.observe(day(10), None, &later, Support::default());
    assert_eq!(credit(&restarted, &k2), DAY);

    let mut before = tracker;
    before.last_success = Some(day(11));
    before.observe(day(10), None, &later, Support::default());
    assert_eq!(credit(&before, &k2), Duration::ZERO, "the clock went back");
}

/// Valid to Missing, KeyRem, and Missing to Valid, KeyPres. A Missing key is still an anchor,
/// and a set it signs still validates.
#[test]
fn missing_still_validates() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1, &k2]);
    let without = set(&[(&k2, KSK)], &[(&k2, KSK)], day(0));
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &without, Support::default()),
        Observed::Validated(Effect::Unchanged)
    );
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Missing));
    assert!(tracker.anchors().trusts(&k1.dnskey(KSK)));

    let back = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(1));
    assert_eq!(
        tracker.observe(day(1), Some(DAY), &back, Support::default()),
        Observed::Validated(Effect::Unchanged)
    );
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Valid));
}

/// Valid to Revoked, RevBit: K1 with REVOKE set signs the set under its new tag. K1 is never an
/// anchor again, and the effect asks for a flush.
#[test]
fn a_valid_key_revokes_itself() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1, &k2]);
    assert_ne!(k1.dnskey(KSK).key_tag(), k1.dnskey(REVOKED).key_tag());
    let revocation = set(
        &[(&k1, REVOKED), (&k2, KSK)],
        &[(&k1, REVOKED), (&k2, KSK)],
        day(0),
    );
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &revocation, Support::default()),
        Observed::Validated(Effect::Revoked)
    );
    assert_eq!(
        state(&tracker, &k1),
        Some(&KeyState::Revoked { absent_since: None }),
        "present with REVOKE set, so not absent"
    );
    assert!(!tracker.anchors().trusts(&k1.dnskey(KSK)));
    assert!(!tracker.anchors().is_deleted(), "K2 is still an anchor");
}

/// Missing to Revoked, RevBit: the same revocation, from Missing.
#[test]
fn a_missing_key_revokes_itself() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1, &k2]);
    tracker.observe(
        day(0),
        Some(DAY),
        &set(&[(&k2, KSK)], &[(&k2, KSK)], day(0)),
        Support::default(),
    );
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Missing));
    let revocation = set(
        &[(&k1, REVOKED), (&k2, KSK)],
        &[(&k1, REVOKED), (&k2, KSK)],
        day(1),
    );
    assert_eq!(
        tracker.observe(day(1), Some(DAY), &revocation, Support::default()),
        Observed::Validated(Effect::Revoked)
    );
    assert!(matches!(
        state(&tracker, &k1),
        Some(KeyState::Revoked { .. })
    ));
}

/// Revoked to Removed, RemTime: 30 days absent from the first set without it. A return resets
/// the count.
#[test]
fn a_revoked_key_is_removed_after_30_days_away() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k2]);
    tracker
        .keys
        .insert(0, (k1.anchor(), KeyState::Revoked { absent_since: None }));
    let away = |days| set(&[(&k2, KSK)], &[(&k2, KSK)], day(days));
    tracker.observe(day(0), Some(DAY), &away(0), Support::default());
    assert_eq!(
        state(&tracker, &k1),
        Some(&KeyState::Revoked {
            absent_since: Some(day(0))
        })
    );
    tracker.observe(day(29), Some(DAY), &away(29), Support::default());
    assert!(matches!(
        state(&tracker, &k1),
        Some(KeyState::Revoked { .. })
    ));

    let back = set(&[(&k1, REVOKED), (&k2, KSK)], &[(&k2, KSK)], day(29));
    tracker.observe(day(29), Some(DAY), &back, Support::default());
    assert_eq!(
        state(&tracker, &k1),
        Some(&KeyState::Revoked { absent_since: None }),
        "back in the set"
    );
    tracker.observe(day(30), Some(DAY), &away(30), Support::default());
    tracker.observe(day(59), Some(DAY), &away(59), Support::default());
    assert!(matches!(
        state(&tracker, &k1),
        Some(KeyState::Revoked { .. })
    ));
    tracker.observe(day(60), Some(DAY), &away(60), Support::default());
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Removed));
    assert_eq!(
        tracker.keys().last().map(|(key, _)| key),
        Some(&k1.anchor()),
        "a Removed key goes to the end"
    );
}

/// A pending key that revokes itself is refused for ever, rather than sent back to Start. No
/// anchor changed, so nothing is flushed.
#[test]
fn a_pending_key_that_revokes_itself_stays_revoked() {
    let (k1, k2, mut tracker) = with_pending();
    let revocation = set(
        &[(&k1, KSK), (&k2, REVOKED)],
        &[(&k1, KSK), (&k2, REVOKED)],
        day(1),
    );
    assert_eq!(
        tracker.observe(day(1), Some(DAY), &revocation, Support::default()),
        Observed::Validated(Effect::Unchanged)
    );
    assert!(matches!(
        state(&tracker, &k2),
        Some(KeyState::Revoked { .. })
    ));
    let again = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(2));
    tracker.observe(day(2), Some(DAY), &again, Support::default());
    assert!(
        matches!(state(&tracker, &k2), Some(KeyState::Revoked { .. })),
        "published again without the bit"
    );
}

/// A revoked key never comes back: K1 revoked, then published without the bit and signed by
/// K2, stays Revoked and is no anchor.
#[test]
fn a_revoked_key_never_comes_back() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k2]);
    tracker
        .keys
        .push((k1.anchor(), KeyState::Revoked { absent_since: None }));
    let again = set(&[(&k1, KSK), (&k2, KSK)], &[(&k2, KSK)], day(0));
    tracker.observe(day(0), Some(DAY), &again, Support::default());
    assert!(matches!(
        state(&tracker, &k1),
        Some(KeyState::Revoked { .. })
    ));
    assert!(!tracker.anchors().trusts(&k1.dnskey(KSK)));
}

/// Removed to Removed, KeyPres: a Removed key back in the set, without REVOKE set, stays
/// Removed and is no anchor.
#[test]
fn a_removed_key_stays_removed() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k2]);
    tracker.keys.push((k1.anchor(), KeyState::Removed));
    let again = set(&[(&k1, KSK), (&k2, KSK)], &[(&k2, KSK)], day(0));
    tracker.observe(day(0), Some(DAY), &again, Support::default());
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Removed));
    assert!(!tracker.anchors().trusts(&k1.dnskey(KSK)));
}

/// A key the tracker does not hold, which a validated set shows both revoked by its own
/// signature and not revoked, is recorded as Revoked. It never enters AddPend.
#[test]
fn a_stranger_revoked_and_not_stays_out() {
    let (k1, stranger) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1]);
    let both = set(
        &[(&k1, KSK), (&stranger, REVOKED), (&stranger, KSK)],
        &[(&k1, KSK), (&stranger, REVOKED)],
        day(0),
    );
    tracker.observe(day(0), Some(DAY), &both, Support::default());
    assert_eq!(
        state(&tracker, &stranger),
        Some(&KeyState::Revoked { absent_since: None })
    );
}

/// A set that shows K1 with REVOKE set, signed by K2 alone, does not revoke K1. K1 is absent
/// as a SEP key, so it is Missing and still an anchor.
#[test]
fn a_revoked_key_needs_its_own_signature() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1, &k2]);
    let claimed = set(&[(&k1, REVOKED), (&k2, KSK)], &[(&k2, KSK)], day(0));
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &claimed, Support::default()),
        Observed::Validated(Effect::Unchanged)
    );
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Missing));
}

/// A key introduced by K1 alone goes back to Start at the revocation of K1, and its credit with
/// it. A key that K2 vouched for too stays.
#[test]
fn a_pending_key_loses_its_revoked_introducers() {
    let (k1, k2, k3, k4) = (Key::new(), Key::new(), Key::new(), Key::new());
    let mut tracker = tracking(&[&k1, &k2]);
    let by_k1 = set(
        &[(&k1, KSK), (&k2, KSK), (&k3, KSK), (&k4, KSK)],
        &[(&k1, KSK)],
        day(0),
    );
    tracker.observe(day(0), Some(DAY), &by_k1, Support::default());
    // K1 is tried first, so K2 vouches only for a set that K1 does not sign.
    let by_k2 = set(&[(&k1, KSK), (&k2, KSK), (&k4, KSK)], &[(&k2, KSK)], day(1));
    let mut both = tracker.clone();
    both.keys.retain(|(key, _)| *key != k3.anchor());
    both.observe(day(1), Some(DAY), &by_k2, Support::default());
    let Some(KeyState::AddPend { introduced_by, .. }) = state(&both, &k4) else {
        panic!("K4 pending");
    };
    assert_eq!(introduced_by, &[k1.anchor(), k2.anchor()]);

    let revocation =
        |published: &[(&Key, u16)]| set(published, &[(&k1, REVOKED), (&k2, KSK)], day(2));
    tracker.observe(
        day(2),
        Some(DAY),
        &revocation(&[(&k1, REVOKED), (&k2, KSK), (&k3, KSK), (&k4, KSK)]),
        Support::default(),
    );
    assert!(pending(&tracker, &k3), "K3 is in the set again, and new");
    assert_eq!(
        credit(&tracker, &k3),
        Duration::ZERO,
        "its credit went to Start"
    );
    assert_eq!(
        state(&tracker, &k3).map(|state| match state {
            KeyState::AddPend { first_seen, .. } => *first_seen,
            _ => UNIX_EPOCH,
        }),
        Some(day(2)),
        "seen again from the day of the revocation"
    );

    both.observe(
        day(2),
        Some(DAY),
        &revocation(&[(&k1, REVOKED), (&k2, KSK), (&k4, KSK)]),
        Support::default(),
    );
    assert_eq!(credit(&both, &k4), 2 * DAY, "K2 still vouches for K4");
}

/// A set that only the new key signs adds no key, and `observe` answers `Unvalidated`.
#[test]
fn an_unvalidated_set_changes_nothing() {
    let (k1, k2, tracker) = with_pending();
    let mut after = tracker.clone();
    let stranger = Key::new();
    let unsigned = set(&[(&k1, KSK), (&stranger, KSK)], &[(&stranger, KSK)], day(1));
    assert_eq!(
        after.observe(day(1), Some(DAY), &unsigned, Support::default()),
        Observed::Unvalidated(Effect::Unchanged)
    );
    assert_eq!(after, tracker, "K2 is absent, and still pending");
    assert!(pending(&after, &k2));
}

/// A signature that expired at `now`, less a second, validates nothing. A set of another owner
/// is not the root's.
#[test]
fn a_signature_out_of_its_time_does_not_validate() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = tracking(&[&k1]);
    let at = serial(day(0));
    let expired = signed(
        &[(&k1, KSK), (&k2, KSK)],
        &[(&k1, KSK)],
        (at - 86_400, at - 1),
        172_800,
    );
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &expired, Support::default()),
        Observed::Unvalidated(Effect::Unchanged)
    );
    assert_eq!(state(&tracker, &k2), None);

    let records = vec![Record::new(
        Name::from_text("example.").unwrap(),
        Class::IN,
        Ttl::new(3_600).unwrap(),
        RData::Dnskey(k1.dnskey(KSK)),
    )];
    let other = RecordSet::new(records).unwrap();
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &other, Support::default()),
        Observed::Unvalidated(Effect::Unchanged)
    );
}

/// Twenty new SEP keys fill the first bound of 8, with the anchor, and none past that.
#[test]
fn the_first_bound_holds() {
    let k1 = Key::new();
    let new: Vec<Key> = (0..20).map(|_| Key::new()).collect();
    let mut published = vec![(&k1, KSK)];
    published.extend(new.iter().map(|key| (key, KSK)));
    let mut tracker = tracking(&[&k1]);
    tracker.observe(
        day(0),
        Some(DAY),
        &set(&published, &[(&k1, KSK)], day(0)),
        Support::default(),
    );
    let live = tracker.keys().iter().filter(|(_, s)| s.live()).count();
    assert_eq!(live, TRACKED);
    assert_eq!(tracker.keys().len(), TRACKED);
}

/// A key the tracker does not hold, that revokes itself in a validated set, is recorded as
/// Revoked. The second bound holds 8, and the oldest Removed key makes room. An unvalidated set
/// records none.
#[test]
fn a_revoked_stranger_is_recorded_within_the_second_bound() {
    let k1 = Key::new();
    let strangers: Vec<Key> = (0..10).map(|_| Key::new()).collect();
    let mut published = vec![(&k1, KSK)];
    published.extend(strangers.iter().map(|key| (key, REVOKED)));
    let signers: Vec<(&Key, u16)> = published.clone();

    let mut unvalidated = tracking(&[&k1]);
    let planted = set(&published, &signers[1..], day(0));
    assert_eq!(
        unvalidated.observe(day(0), Some(DAY), &planted, Support::default()),
        Observed::Unvalidated(Effect::Unchanged)
    );
    assert_eq!(
        unvalidated.keys().len(),
        1,
        "no stranger from an unvalidated set"
    );

    let mut tracker = tracking(&[&k1]);
    tracker.observe(
        day(0),
        Some(DAY),
        &set(&published, &signers, day(0)),
        Support::default(),
    );
    assert_eq!(tracker.dead(), TRACKED);

    // Two Removed keys, the first older: a new stranger takes the place of the first.
    let (old, young, late) = (Key::new(), Key::new(), Key::new());
    let mut full = tracking(&[&k1]);
    full.keys.push((old.anchor(), KeyState::Removed));
    full.keys.push((young.anchor(), KeyState::Removed));
    for stranger in &strangers[..6] {
        full.keys
            .push((stranger.anchor(), KeyState::Revoked { absent_since: None }));
    }
    let revocation = set(
        &[(&k1, KSK), (&late, REVOKED)],
        &[(&k1, KSK), (&late, REVOKED)],
        day(0),
    );
    full.observe(day(0), Some(DAY), &revocation, Support::default());
    assert_eq!(full.dead(), TRACKED);
    assert_eq!(state(&full, &old), None, "the oldest Removed went");
    assert_eq!(state(&full, &young), Some(&KeyState::Removed));
    assert!(matches!(
        state(&full, &late),
        Some(KeyState::Revoked { .. })
    ));
}

/// The trust point is deleted by one event: the last Valid or Missing key revoked by its own
/// signature. The set then validates nothing, and the deletion stays.
#[test]
fn the_last_revocation_deletes_the_trust_point() {
    let k1 = Key::new();
    let mut tracker = tracking(&[&k1]);
    let revocation = set(&[(&k1, REVOKED)], &[(&k1, REVOKED)], day(0));
    assert_eq!(
        tracker.observe(day(0), Some(DAY), &revocation, Support::default()),
        Observed::Unvalidated(Effect::Revoked)
    );
    assert!(tracker.anchors().is_deleted());
    let fresh = Key::new();
    tracker.observe(
        day(1),
        Some(DAY),
        &set(&[(&fresh, KSK)], &[(&fresh, KSK)], day(1)),
        Support::default(),
    );
    assert!(tracker.anchors().is_deleted(), "nothing validates after it");
}

/// No trusted key is not a deleted trust point. A tracker seeded before either built-in key was
/// valid trusts nothing, and a revocation of a pending key does not delete it.
#[test]
fn an_empty_list_is_not_deleted() {
    let mut tracker = Tracker::seeded(UNIX_EPOCH);
    assert!(tracker.keys().is_empty());
    assert!(!tracker.anchors().is_deleted());
    assert!(tracker.anchors().dnskeys().is_empty());
    let (k1, k2) = (Key::new(), Key::new());
    tracker.keys.push((
        k2.anchor(),
        KeyState::AddPend {
            first_seen: day(0),
            hold_down: HOLD_DOWN,
            credit: Duration::ZERO,
            introduced_by: vec![k1.anchor()],
        },
    ));
    let revocation = set(&[(&k2, REVOKED)], &[(&k2, REVOKED)], day(0));
    tracker.observe(day(0), Some(DAY), &revocation, Support::default());
    assert!(!tracker.anchors().is_deleted());
}

/// Planted signatures that spend the crypto bound leave the tracker as it was.
#[test]
fn a_spent_bound_changes_nothing() {
    let (k1, k2, tracker) = with_pending();
    let mut after = tracker.clone();
    let good = set(&[(&k1, KSK), (&k2, KSK)], &[(&k1, KSK)], day(1));
    let at = serial(day(1));
    let tag = k1.dnskey(KSK).key_tag();
    let mut planted: Vec<Record<'static>> = (0u8..20)
        .map(|n| {
            let rrsig = Rrsig::new(
                RecordType::DNSKEY,
                Algorithm::ED25519,
                0,
                172_800,
                at + 86_400,
                at - 86_400,
                tag,
                Name::root(),
                vec![n; 64],
            );
            Record::new(
                Name::root(),
                Class::IN,
                Ttl::new(172_800).unwrap(),
                RData::Rrsig(rrsig),
            )
        })
        .collect();
    planted.extend(good.signature_records(good.ttl()));
    let spent = RecordSet::new(good.to_records(good.ttl()))
        .unwrap()
        .with_signatures(planted)
        .unwrap();
    assert!(matches!(
        after.observe(day(1), Some(DAY), &spent, Support::default()),
        Observed::Spent(_)
    ));
    assert_eq!(after, tracker);
}

/// The formulas of RFC 5011 section 2.3. The root's original TTL of two days and a signature
/// three weeks away give one day and 4.8 hours. An original TTL of 600 gives the floor of one
/// hour for both. A set that validated sets both inputs.
#[test]
fn the_refresh_formulas() {
    let (k1, _k2, tracker) = with_pending();
    assert_eq!(tracker.original_ttl, ROOT_TTL);
    assert_eq!(tracker.signature_expiration, Some(day(21)));
    assert_eq!(tracker.refresh_after(day(0)), DAY);
    assert_eq!(tracker.retry_after(day(0)), Duration::from_secs(17_280));

    let mut short = tracking(&[&k1]);
    let at = serial(day(0));
    short.observe(
        day(0),
        Some(DAY),
        &signed(
            &[(&k1, KSK)],
            &[(&k1, KSK)],
            (at - 60, at + 21 * 86_400),
            600,
        ),
        Support::default(),
    );
    assert_eq!(short.refresh_after(day(0)), HOUR);
    assert_eq!(short.retry_after(day(0)), HOUR);

    // A signature a day away halves to twelve hours, and one in the past gives the floor.
    assert_eq!(
        tracker.refresh_after(day(20)),
        Duration::from_secs(12 * 3_600)
    );
    assert_eq!(tracker.refresh_after(day(22)), HOUR);
    assert_eq!(Tracker::seeded(day(0)).refresh_after(day(0)), DAY);
}

/// A first start seeds both built-in keys in Valid, and a key outside its range is not added.
#[test]
fn a_first_start_seeds_the_built_in_keys() {
    let now = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let seeded = Tracker::seeded(now);
    assert_eq!(seeded.anchors(), TrustAnchors::built_in(now));
    assert!(
        seeded
            .keys()
            .iter()
            .all(|(_, state)| *state == KeyState::Valid)
    );
    let before_2024 = UNIX_EPOCH + Duration::from_secs(1_721_260_800 - 1);
    assert_eq!(Tracker::seeded(before_2024).keys().len(), 1);
}

/// A tracker the state file gives back is the tracker that wrote it.
#[test]
fn a_restored_tracker_is_the_one_saved() {
    let (_, _, tracker) = with_pending();
    let restored = Tracker::restore(
        tracker.keys().to_vec(),
        tracker.is_deleted(),
        tracker.last_success(),
        tracker.original_ttl(),
        tracker.signature_expiration(),
    );
    assert_eq!(restored, Some(tracker));
}

/// Each state this type never reaches is refused, rather than taken from a file.
#[test]
fn a_state_the_tracker_cannot_reach_is_refused() {
    let (k1, k2, tracker) = with_pending();
    let restore = |keys: Vec<(AnchorKey, KeyState)>, deleted: bool| {
        Tracker::restore(keys, deleted, None, ROOT_TTL, None)
    };
    let pending =
        |hold_down: Duration, credit: Duration, introduced_by: Vec<AnchorKey>| KeyState::AddPend {
            first_seen: day(0),
            hold_down,
            credit,
            introduced_by,
        };
    let valid = (k1.anchor(), KeyState::Valid);
    let cases = [
        ("a key twice", vec![valid.clone(), valid.clone()], false),
        (
            "a short hold-down",
            vec![
                valid.clone(),
                (k2.anchor(), pending(DAY, Duration::ZERO, vec![k1.anchor()])),
            ],
            false,
        ),
        (
            "a credit that reached the hold-down",
            vec![
                valid.clone(),
                (
                    k2.anchor(),
                    pending(HOLD_DOWN, HOLD_DOWN, vec![k1.anchor()]),
                ),
            ],
            false,
        ),
        (
            "no introducer",
            vec![
                valid.clone(),
                (k2.anchor(), pending(HOLD_DOWN, Duration::ZERO, vec![])),
            ],
            false,
        ),
        (
            "an introducer that is no anchor",
            vec![
                (k1.anchor(), KeyState::Revoked { absent_since: None }),
                (
                    k2.anchor(),
                    pending(HOLD_DOWN, Duration::ZERO, vec![k1.anchor()]),
                ),
            ],
            false,
        ),
        (
            "a deleted trust point with an anchor",
            vec![valid.clone()],
            true,
        ),
    ];
    for (case, keys, deleted) in cases {
        assert_eq!(restore(keys, deleted), None, "{case}");
    }
    let many: Vec<(AnchorKey, KeyState)> = (0..=TRACKED + ROOT_ANCHORS.len())
        .map(|_| (Key::new().anchor(), KeyState::Valid))
        .collect();
    assert_eq!(restore(many, false), None, "past the bound");
    assert!(
        restore(tracker.keys().to_vec(), false).is_some(),
        "and the state it reached reads"
    );
    let revoked = vec![(k1.anchor(), KeyState::Revoked { absent_since: None })];
    assert!(restore(revoked, true).is_some(), "a deleted trust point");
}

/// A built-in key, from a key made for the test, with the range it gives.
fn built_in(key: &Key, valid_until: Option<u64>) -> BuiltIn {
    let text = key.dnskey(KSK).to_string();
    let base64 = text.rsplit(' ').next().unwrap().to_owned();
    BuiltIn {
        label: "KSK-TEST",
        flags: DnskeyFlags::new(KSK),
        algorithm: Algorithm::ED25519,
        public_key: Box::leak(base64.into_boxed_str()),
        valid_from: T0 - 86_400,
        valid_until,
    }
}

/// A start with a file: a built-in key the file does not know enters Valid, one it holds keeps
/// its state, and a merge that adds nothing changes nothing.
#[test]
fn a_start_adds_the_new_built_in_keys_and_keeps_the_rest() {
    let (k1, k2, k3) = (Key::new(), Key::new(), Key::new());
    let mut tracker = tracking(&[&k1]);
    tracker
        .keys
        .push((k2.anchor(), KeyState::Revoked { absent_since: None }));
    let build = [
        built_in(&k1, None),
        built_in(&k2, None),
        built_in(&k3, None),
    ];
    assert!(tracker.merge(&build, day(0)));
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Valid));
    assert_eq!(
        state(&tracker, &k2),
        Some(&KeyState::Revoked { absent_since: None }),
        "a revocation holds whatever the build says"
    );
    assert_eq!(state(&tracker, &k3), Some(&KeyState::Valid), "an upgrade");
    assert!(
        !tracker.merge(&build, day(0)),
        "the second time adds nothing"
    );
    let later = [built_in(&Key::new(), None)];
    let mut early = tracking(&[&k1]);
    assert!(
        !early.merge(&later, day(0) - 2 * DAY),
        "a key before its valid_from stays out"
    );
}

/// A built-in key past its range becomes Removed in any state, at the end of the list, and a
/// pending key it alone introduced goes back to Start.
#[test]
fn a_built_in_key_past_its_range_is_removed() {
    let (k1, k2, mut tracker) = with_pending();
    let k3 = Key::new();
    tracker.keys.insert(0, (k3.anchor(), KeyState::Valid));
    let build = [built_in(&k1, Some(T0)), built_in(&k3, None)];
    assert!(tracker.merge(&build, day(1)));
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Removed));
    assert_eq!(
        tracker.keys().last().map(|(key, _)| key),
        Some(&k1.anchor())
    );
    assert_eq!(
        state(&tracker, &k2),
        None,
        "its introducer is no anchor now"
    );
    assert!(tracker.anchors().trusts(&k3.dnskey(KSK)));
    assert!(!tracker.anchors().trusts(&k1.dnskey(KSK)));
}

/// A deleted trust point ends where a new build brings a key it does not hold.
#[test]
fn a_new_build_ends_a_deleted_trust_point() {
    let (k1, k2) = (Key::new(), Key::new());
    let mut tracker = Tracker::restore(
        vec![(k1.anchor(), KeyState::Revoked { absent_since: None })],
        true,
        None,
        ROOT_TTL,
        None,
    )
    .unwrap();
    assert!(!tracker.merge(&[built_in(&k1, None)], day(0)));
    assert!(
        tracker.anchors().is_deleted(),
        "the same build keeps it deleted"
    );
    assert!(tracker.merge(&[built_in(&k1, None), built_in(&k2, None)], day(0)));
    assert!(!tracker.anchors().is_deleted());
    assert!(tracker.anchors().trusts(&k2.dnskey(KSK)));
}

/// The rollover of RFC 5011 section 6, one refresh a day from day 0 to day 81, as the rollover
/// simulation of the tracker lists it. K1 is the anchor, K2 the key that replaces it, and Z a
/// zone key that the tracker ignores. A control tracker joins on day 30, so K2 is still pending
/// there on day 42, and a set signed by K2 alone does not validate.
#[test]
fn a_whole_rollover_passes() {
    let (k1, k2, z) = (Key::new(), Key::new(), Key::new());
    let with_k2 = |days: u64, signers: &[(&Key, u16)]| {
        set(&[(&k1, KSK), (&k2, KSK), (&z, ZSK)], signers, day(days))
    };
    let mut tracker = tracking(&[&k1]);
    let mut control: Option<Tracker> = None;
    let refresh = |tracker: &mut Tracker, days: u64, set: &RecordSet| {
        tracker.observe(day(days), Some(DAY), set, Support::default())
    };
    let validated = Observed::Validated(Effect::Unchanged);

    // Day 0: K1 alone, and the zone key.
    let before = set(&[(&k1, KSK), (&z, ZSK)], &[(&k1, KSK)], day(0));
    assert_eq!(refresh(&mut tracker, 0, &before), validated);
    assert_eq!(tracker.keys().len(), 1, "the zone key is not tracked");

    // Day 1: K2 enters AddPend with the hold-down of 30 days.
    for days in 1..10 {
        assert_eq!(
            refresh(&mut tracker, days, &with_k2(days, &[(&k1, KSK)])),
            validated
        );
    }
    assert!(pending(&tracker, &k2));
    assert!(matches!(
        state(&tracker, &k2),
        Some(KeyState::AddPend { first_seen, hold_down, .. })
            if *first_seen == day(1) && *hold_down == HOLD_DOWN
    ));

    // Day 10: a set without K2 sends it back to Start, and its credit with it.
    let without = set(&[(&k1, KSK), (&z, ZSK)], &[(&k1, KSK)], day(10));
    assert_eq!(refresh(&mut tracker, 10, &without), validated);
    assert_eq!(state(&tracker, &k2), None);

    // Day 11 to day 40: AddPend again from day 11, and still pending on day 40.
    for days in 11..41 {
        let daily = with_k2(days, &[(&k1, KSK)]);
        assert_eq!(refresh(&mut tracker, days, &daily), validated, "day {days}");
        if days == 30 {
            control = Some(tracking(&[&k1]));
        }
        if let Some(control) = control.as_mut() {
            assert_eq!(refresh(control, days, &daily), validated, "day {days}");
        }
    }
    assert!(matches!(
        state(&tracker, &k2),
        Some(KeyState::AddPend { first_seen, .. }) if *first_seen == day(11)
    ));
    assert_eq!(credit(&tracker, &k2), 29 * DAY);

    // Day 41: K2 is Valid.
    let day_41 = with_k2(41, &[(&k1, KSK)]);
    assert_eq!(
        refresh(&mut tracker, 41, &day_41),
        Observed::Validated(Effect::Added)
    );
    assert_eq!(state(&tracker, &k2), Some(&KeyState::Valid));
    assert!(tracker.anchors().trusts(&k2.dnskey(KSK)));
    let mut control = control.expect("the control joined on day 30");
    assert_eq!(refresh(&mut control, 41, &day_41), validated);

    // Day 42: the zone signs with K2 alone. The control still waits for K2.
    let by_k2 = with_k2(42, &[(&k2, KSK)]);
    assert_eq!(refresh(&mut tracker, 42, &by_k2), validated);
    assert!(matches!(
        refresh(&mut control, 42, &by_k2),
        Observed::Unvalidated(_)
    ));
    assert!(pending(&control, &k2));
    // Day 30 entered AddPend with no credit, days 31 to 41 gave eleven, and day 42 gave none.
    assert_eq!(credit(&control, &k2), 11 * DAY);
    for days in 43..50 {
        assert_eq!(
            refresh(&mut tracker, days, &with_k2(days, &[(&k2, KSK)])),
            validated
        );
    }

    // Day 50: K1 revokes itself, signed by itself and by K2.
    let revocation = set(
        &[(&k1, REVOKED), (&k2, KSK), (&z, ZSK)],
        &[(&k1, REVOKED), (&k2, KSK)],
        day(50),
    );
    assert_eq!(
        refresh(&mut tracker, 50, &revocation),
        Observed::Validated(Effect::Revoked)
    );
    assert_eq!(
        state(&tracker, &k1),
        Some(&KeyState::Revoked { absent_since: None })
    );
    assert!(!tracker.anchors().trusts(&k1.dnskey(KSK)));
    assert!(!tracker.anchors().is_deleted(), "K2 is an anchor");
    // The set of days 43 to 49, signed by K1 alone rather than by K2.
    let forged = with_k2(50, &[(&k1, KSK)]);
    assert_eq!(
        refresh(&mut tracker.clone(), 50, &forged),
        Observed::Unvalidated(Effect::Unchanged),
        "K1 without the bit signs nothing now"
    );

    // Day 51: K1 leaves the set. Day 81: 30 days away, and K1 is Removed.
    let after = |days: u64| set(&[(&k2, KSK), (&z, ZSK)], &[(&k2, KSK)], day(days));
    for days in 51..81 {
        assert_eq!(
            refresh(&mut tracker, days, &after(days)),
            validated,
            "day {days}"
        );
    }
    assert_eq!(
        state(&tracker, &k1),
        Some(&KeyState::Revoked {
            absent_since: Some(day(51))
        })
    );
    assert_eq!(refresh(&mut tracker, 81, &after(81)), validated);
    assert_eq!(state(&tracker, &k1), Some(&KeyState::Removed));
    assert_eq!(tracker.trusted_keys(), vec![k2.anchor()]);
    assert_eq!(tracker.keys().len(), 2, "K1 and K2, and never the zone key");
}

/// Whether the query path authenticates `set` at `at`: it matches the set against all of `anchors` at
/// once, as `chase` does.
fn anchored(set: &RecordSet, anchors: &TrustAnchors, at: SystemTime) -> bool {
    let candidates = CandidateKeys::new(set, Support::default()).unwrap();
    let DsMatch::Matched(entry) = candidates.match_anchor(&anchors.dnskeys()) else {
        return false;
    };
    entry
        .authenticate(SerialTime::new(serial(at)), &mut CryptoBudget::default())
        .is_ok()
}

/// The root's DNSKEY set as `dig` fetched it in September 2026, with its one signature. The
/// set holds KSK-2017, KSK-2024 and two zone keys. KSK-2017 signs it from 19 September 00:00
/// UTC to 10 October 00:00 UTC, before KSK-2024 signs the root on 11 October.
///
/// The day of the capture is not recorded. The test reads the set on 27 September 2026, the
/// day the file came into the repository, which is inside the window of the signature. Both the
/// refresh of the tracker and the match of the query path accept it.
#[test]
fn the_real_root_validates_with_the_built_in_keys() {
    // 2026-09-27T00:00:00Z and 2026-10-10T00:00:00Z.
    const CAPTURED: u64 = 1_790_467_200;
    const EXPIRATION: u64 = 1_791_590_400;
    let reply = include_bytes!("../../testdata/dnssec/root-dnskey.bin");
    let reply = dns_proto::Message::parse(reply).unwrap();
    let of_type = |rtype: RecordType| -> Vec<Record<'static>> {
        reply
            .answers
            .iter()
            .filter(|record| record.record_type() == rtype)
            .map(|record| record.clone().into_owned())
            .collect()
    };
    let set = RecordSet::new(of_type(RecordType::DNSKEY))
        .unwrap()
        .with_signatures(of_type(RecordType::RRSIG))
        .unwrap();
    let [signature] = set.signatures() else {
        panic!("one signature over the set")
    };
    assert_eq!(signature.key_tag(), 20326, "KSK-2017 signs the set");
    assert_eq!(u64::from(signature.signature_expiration()), EXPIRATION);
    let [ksk_2017, ksk_2024] = ROOT_ANCHORS.map(|built_in| built_in.key().unwrap());
    assert_eq!((ksk_2017.tag(), ksk_2024.tag()), (20326, 38696));
    let captured = UNIX_EPOCH + Duration::from_secs(CAPTURED);
    let expired = UNIX_EPOCH + Duration::from_secs(EXPIRATION + 1);

    let anchored = |at| anchored(&set, &TrustAnchors::built_in(at), at);
    assert!(anchored(captured));
    assert!(!anchored(expired), "one second after the expiration");

    let mut tracker = Tracker::seeded(captured);
    assert_eq!(
        tracker.observe(captured, None, &set, Support::default()),
        Observed::Validated(Effect::Unchanged)
    );
    assert_eq!(
        tracker.keys(),
        [
            (ksk_2017.clone(), KeyState::Valid),
            (ksk_2024.clone(), KeyState::Valid)
        ],
        "both key signing keys stay trusted, and the zone keys are never tracked"
    );
    assert_eq!(
        tracker.refresh_after(captured),
        DAY,
        "half the original TTL of two days, under half the 13 days the signature has left"
    );

    // KSK-2024 is in the set with the flags of a key signing key, so it matches. It does not
    // sign the set yet, so the check of the signature fails.
    let mut waiting = Tracker {
        keys: vec![(ksk_2024, KeyState::Valid)],
        ..Tracker::seeded(captured)
    };
    assert_eq!(
        waiting.observe(captured, None, &set, Support::default()),
        Observed::Unvalidated(Effect::Unchanged)
    );

    // One second after the expiration, the signature of KSK-2017 is out of its window.
    assert_eq!(
        Tracker::seeded(expired).observe(expired, None, &set, Support::default()),
        Observed::Unvalidated(Effect::Unchanged)
    );
}

/// The root's DNSKEY set of 23 December 2026, with its one signature, as the root zone file of IANA
/// gives it. The set still holds KSK-2017, but KSK-2024 signs it since the rollover of 11 October.
///
/// So KSK-2024 carries the trust alone. A resolver that holds only KSK-2017 finds its key in the
/// set, and no signature by it.
#[test]
fn the_real_root_after_the_rollover_validates_with_ksk_2024_alone() {
    // 2026-12-20T00:00:00Z, 2026-12-24T00:00:00Z and 2027-01-10T00:00:00Z.
    const INCEPTION: u64 = 1_797_724_800;
    const INSIDE: u64 = 1_798_070_400;
    const EXPIRATION: u64 = 1_799_539_200;
    let file = include_str!("../../testdata/dnssec/root-dnskey-2026-12-23.zone");
    let (mut keys, mut signatures) = (Vec::new(), Vec::new());
    for line in file.lines() {
        let words: Vec<Word> = line
            .split_ascii_whitespace()
            .map(|text| Word::new(text.to_owned(), false))
            .collect();
        let [owner, ttl, class, rtype, data @ ..] = &words[..] else {
            panic!("an owner, a lifetime, a class and a type: {line}")
        };
        assert_eq!((owner.text(), class.text()), (".", "IN"));
        let rtype = RecordType::parse(rtype.text()).unwrap();
        let record = Record::new(
            Name::root(),
            Class::IN,
            Ttl::new(ttl.text().parse().unwrap()).unwrap(),
            RData::from_text(rtype, data, &Name::root()).unwrap(),
        );
        match rtype {
            RecordType::DNSKEY => keys.push(record),
            RecordType::RRSIG => signatures.push(record),
            other => panic!("the file holds a {other}"),
        }
    }
    assert_eq!(keys.len(), 4, "two key signing keys and two zone keys");
    let [ksk_2017, ksk_2024] = ROOT_ANCHORS.map(|built_in| built_in.key().unwrap());
    assert_eq!((ksk_2017.tag(), ksk_2024.tag()), (20326, 38696));
    // The set holds both keys. So where one of them does not validate it, the signature is missing
    // and not the key.
    for anchor in [&ksk_2017, &ksk_2024] {
        assert!(
            keys.iter().any(|record| matches!(
                &record.rdata,
                RData::Dnskey(key) if anchor.matches(key)
            )),
            "{}",
            anchor.tag()
        );
    }
    let set = RecordSet::new(keys)
        .unwrap()
        .with_signatures(signatures)
        .unwrap();
    let [signature] = set.signatures() else {
        panic!("one signature over the set")
    };
    assert_eq!(signature.key_tag(), 38696, "KSK-2024 signs the set");
    assert_eq!(u64::from(signature.signature_inception()), INCEPTION);
    assert_eq!(u64::from(signature.signature_expiration()), EXPIRATION);

    let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
    // What the query path and the refresh of the tracker each say with these anchors at this time.
    let judge = |keys: &[&AnchorKey], now: SystemTime| {
        let keys: Vec<AnchorKey> = keys.iter().map(|key| (*key).clone()).collect();
        let mut tracker = Tracker {
            keys: keys
                .iter()
                .map(|key| (key.clone(), KeyState::Valid))
                .collect(),
            ..Tracker::seeded(now)
        };
        (
            anchored(&set, &TrustAnchors::keys(keys), now),
            tracker.observe(now, None, &set, Support::default()),
        )
    };
    let validated = (true, Observed::Validated(Effect::Unchanged));
    let refused = (false, Observed::Unvalidated(Effect::Unchanged));

    assert_eq!(judge(&[&ksk_2024], at(INSIDE)), validated, "KSK-2024 alone");
    assert_eq!(
        judge(&[&ksk_2017, &ksk_2024], at(INSIDE)),
        validated,
        "both built-in keys"
    );
    assert_eq!(judge(&[&ksk_2017], at(INSIDE)), refused, "KSK-2017 alone");

    // The signature holds at both ends of its window, and not one second outside it.
    for (seconds, expected) in [
        (INCEPTION - 1, &refused),
        (INCEPTION, &validated),
        (EXPIRATION, &validated),
        (EXPIRATION + 1, &refused),
    ] {
        assert_eq!(&judge(&[&ksk_2024], at(seconds)), expected, "{seconds}");
    }
}
