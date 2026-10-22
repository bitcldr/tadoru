//! The keys the chain of trust starts from: the root's, built in, and what the server trusts now.
//!
//! See `docs/07-dnssec-validation/04-trust-anchors.md`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, RData, RecordType, Ttl};
use tadoru_core::{CryptoLimit, RecordSet};

use crate::keys::{CandidateKeys, DsMatch, Support};
use crate::serial_time::{SerialTime, Window};
use crate::signature::{CryptoBudget, Unverified, Verified};

/// One root key as IANA publishes it (RFC 9718).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltIn {
    /// The name IANA gives the key, such as `KSK-2024`, for a log line.
    pub label: &'static str,
    /// The DNSKEY flags, 257 for both keys: `zone_key` and `secure_entry_point` set.
    pub flags: DnskeyFlags,
    /// `Algorithm::RSASHA256`, which is 8, for both keys.
    pub algorithm: Algorithm,
    /// The public key in base64, as the file writes it, so a reviewer compares it by eye.
    pub public_key: &'static str,
    /// `validFrom`, in seconds since 1970.
    pub valid_from: u64,
    /// `validUntil` where the file gives one. Neither live key has one today.
    pub valid_until: Option<u64>,
}

/// The root's keys, from `https://data.iana.org/root-anchors/root-anchors.xml` of 2026-09-27.
///
/// KSK-2010 stays out: its `validUntil` is in 2019, and RFC 9718 recommends against using a key
/// outside its range. Refreshing this list is a task like refreshing the hints: fetch the file,
/// check its signature, copy the entries, and change the date above.
pub const ROOT_ANCHORS: [BuiltIn; 2] = [
    BuiltIn {
        label: "KSK-2017",
        flags: DnskeyFlags::new(257),
        algorithm: Algorithm::RSASHA256,
        public_key: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        valid_from: 1_485_993_600,
        valid_until: None,
    },
    BuiltIn {
        label: "KSK-2024",
        flags: DnskeyFlags::new(257),
        algorithm: Algorithm::RSASHA256,
        public_key: "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
        valid_from: 1_721_260_800,
        valid_until: None,
    },
];

impl BuiltIn {
    /// The key as an anchor, or `None` where the base64 does not read, which a test rules out.
    pub fn key(&self) -> Option<AnchorKey> {
        let text = format!(
            "{} {} {} {}",
            self.flags.value(),
            Dnskey::PROTOCOL,
            self.algorithm.value(),
            self.public_key
        );
        Some(AnchorKey::of(&Dnskey::from_text(&text)?))
    }

    /// Whether `now` is inside the key's range (RFC 9718 section 2).
    pub fn valid_at(&self, now: SystemTime) -> bool {
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        // The range is closed at both ends: the key is valid at its `validUntil` itself.
        seconds >= self.valid_from && self.valid_until.is_none_or(|until| seconds <= until)
    }
}

/// One anchor: an algorithm and a public key.
///
/// A key matches a DNSKEY where the algorithm and the public key are equal. The flags and the key
/// tag play no part, because the REVOKE bit changes both, and a revoked key has to match the anchor
/// it was.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnchorKey {
    algorithm: Algorithm,
    public_key: Box<[u8]>,
}

impl AnchorKey {
    pub fn new(algorithm: Algorithm, public_key: impl Into<Box<[u8]>>) -> Self {
        Self {
            algorithm,
            public_key: public_key.into(),
        }
    }

    /// The anchor a DNSKEY is, whatever its flags.
    pub fn of(key: &Dnskey<'_>) -> Self {
        Self::new(key.algorithm(), key.public_key())
    }

    /// Whether `key` is this anchor, whatever its flags.
    pub fn matches(&self, key: &Dnskey<'_>) -> bool {
        key.algorithm() == self.algorithm && key.public_key() == &*self.public_key
    }

    /// The anchor as a DNSKEY with ZONE and SEP set, the flags of a root key signing key.
    pub fn dnskey(&self) -> Dnskey<'static> {
        Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            self.algorithm,
            self.public_key.to_vec(),
        )
    }

    /// The key tag of [`AnchorKey::dnskey`], for the health endpoint and a log line.
    pub fn tag(&self) -> u16 {
        self.dnskey().key_tag()
    }
}

/// What the root's trust point is now.
///
/// Opaque, so only this crate builds one: the built-in keys at a first start, and otherwise the
/// tracker, which alone reaches `Deleted`, from one event. An empty list fails closed and `Deleted`
/// fails open, so no caller outside may make either by mistake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors(Trust);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Trust {
    /// Every tracked key in Valid or Missing. Can be empty, and empty trusts nothing, so every
    /// answer is bogus.
    Keys(Vec<AnchorKey>),
    /// Every anchor was revoked by its own signature (RFC 5011 section 5).
    Deleted,
}

impl TrustAnchors {
    /// The built-in keys that are valid at `now`, for a first start with no state file.
    pub fn built_in(now: SystemTime) -> Self {
        Self::keys(
            ROOT_ANCHORS
                .iter()
                .filter(|built_in| built_in.valid_at(now))
                .filter_map(BuiltIn::key)
                .collect(),
        )
    }

    /// These keys, for the tracker and its state file.
    pub(crate) fn keys(keys: Vec<AnchorKey>) -> Self {
        Self(Trust::Keys(keys))
    }

    /// The trust point deleted, for the tracker, after the last trusted key revoked itself.
    pub(crate) fn deleted() -> Self {
        Self(Trust::Deleted)
    }

    /// Whether every anchor was revoked by its own signature, which makes every answer Indeterminate.
    pub fn is_deleted(&self) -> bool {
        matches!(self.0, Trust::Deleted)
    }

    /// Whether this DNSKEY is one of the anchors, and so can sign the root's key set. Never for a key
    /// with REVOKE set (RFC 5011 section 2.1), and never under `Deleted`.
    pub fn trusts(&self, key: &Dnskey<'_>) -> bool {
        match &self.0 {
            Trust::Keys(keys) => {
                !key.flags().revoke() && keys.iter().any(|anchor| anchor.matches(key))
            }
            Trust::Deleted => false,
        }
    }

    /// The anchors as DNSKEY records, for the anchor match of the root's key set.
    pub fn dnskeys(&self) -> Vec<Dnskey<'static>> {
        match &self.0 {
            Trust::Keys(keys) => keys.iter().map(AnchorKey::dnskey).collect(),
            Trust::Deleted => Vec::new(),
        }
    }

    /// The key tags, for the health endpoint and a log line.
    pub fn tags(&self) -> Vec<u16> {
        match &self.0 {
            Trust::Keys(keys) => keys.iter().map(AnchorKey::tag).collect(),
            Trust::Deleted => Vec::new(),
        }
    }

    /// The anchors as bytes, for the header of a cache snapshot, which a load compares byte for
    /// byte (`06-advanced-cache/03-persistent-cache.md`).
    ///
    /// Two anchors that trust the same keys write the same bytes: the keys go in sorted order, and
    /// a key twice goes once. The key tag stays out, because the key decides it. `Deleted` is a
    /// byte of its own, so it never equals a list, and an empty list is not `Deleted` either.
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Trust::Keys(keys) => {
                let mut keys: Vec<&AnchorKey> = keys.iter().collect();
                keys.sort();
                keys.dedup();
                let mut out = vec![KEYS];
                for key in keys {
                    out.push(key.algorithm.value());
                    // A public key comes from a DNSKEY, whose data a u16 bounds, so this length is
                    // exact.
                    let length = u32::try_from(key.public_key.len()).unwrap_or(u32::MAX);
                    out.extend_from_slice(&length.to_le_bytes());
                    out.extend_from_slice(&key.public_key);
                }
                out
            }
            Trust::Deleted => vec![DELETED],
        }
    }
}

/// The first byte of [`TrustAnchors::to_bytes`] for a list of keys.
const KEYS: u8 = 1;
/// The first byte of [`TrustAnchors::to_bytes`] for a trust point deleted.
const DELETED: u8 = 2;

/// The trust anchors of the running server, which the anchor task writes and the chain reads
/// lock-free, once per check of the root's key set.
///
/// A change of the anchors moves one count as it begins, before the new anchors are in place, and
/// another as it ends, after the flush that goes with them. While the two differ, the cache holds
/// answers that the old anchors proved beside the new anchors, so a copy of the cache taken then
/// has no anchors it was written under. [`Anchors::unchanged`] reads both counts before a copy, and
/// the first again after it (`07-dnssec-validation/04-trust-anchors.md`).
#[derive(Debug)]
pub struct Anchors {
    now: ArcSwap<TrustAnchors>,
    begun: AtomicU64,
    ended: AtomicU64,
}

/// A change of the anchors that runs, from [`Anchors::change`]. The anchor task alone holds one.
#[derive(Debug)]
#[must_use = "a change ends where `finish` is called"]
pub struct Change<'a>(&'a Anchors);

impl Anchors {
    pub fn new(anchors: TrustAnchors) -> Self {
        Self {
            now: ArcSwap::from_pointee(anchors),
            begun: AtomicU64::new(0),
            ended: AtomicU64::new(0),
        }
    }

    /// The anchors now.
    pub fn load(&self) -> Arc<TrustAnchors> {
        self.now.load_full()
    }

    /// The count of the changes that began, or `None` while a change runs. Two equal counts read
    /// at two times mean that no change began between them, so a reader that read both times
    /// worked under one set of anchors, flush included. The probe of a negative trust anchor reads
    /// it at its start and its end (`07-dnssec-validation/04-trust-anchors.md`).
    ///
    /// It reads the count of changes begun, then the count ended, then the count begun again, as
    /// the reader of a sequence lock does. A change that begins between the first two reads moves
    /// the third, so it never reads as no change. Review found the third read missing.
    pub fn changes(&self) -> Option<u64> {
        self.changes_with(|| (), || ())
    }

    /// [`Anchors::changes`], with `first` run between the first read of the count begun and the
    /// read of the count ended, and `second` between that read and the read of the count begun
    /// again, so a test puts a change in either window.
    fn changes_with(&self, first: impl FnOnce(), second: impl FnOnce()) -> Option<u64> {
        let begun = self.begun.load(Ordering::SeqCst);
        first();
        let ended = self.ended.load(Ordering::SeqCst);
        second();
        let again = self.begun.load(Ordering::SeqCst);
        (ended == begun && again == begun).then_some(begun)
    }

    /// Begin a change. The anchor task calls this after it wrote the state file, then
    /// [`Change::store`], then the flush, then [`Change::finish`].
    ///
    /// A change that is dropped without `finish` never ends, and no later change ends it. No cache
    /// snapshot is written after it, and no probe of a negative trust anchor lifts an entry after
    /// it, because [`Anchors::changes`] stays `None`. That fails safe: a snapshot with the wrong
    /// anchors brings back answers a revoked key proved.
    pub fn change(&self) -> Change<'_> {
        self.begun.fetch_add(1, Ordering::SeqCst);
        Change(self)
    }

    /// What `copy` makes of the anchors now, where no change ran while it read them.
    ///
    /// `None` without a call to `copy` where a change runs as this starts, and `None` after it
    /// where a change began while `copy` ran. Every change that began before the first read also
    /// ended before the second, flush included, so `copy` reads a cache the old anchors left.
    pub fn unchanged<T>(&self, copy: impl FnOnce(&TrustAnchors) -> T) -> Option<T> {
        let begun = self.begun.load(Ordering::SeqCst);
        if self.ended.load(Ordering::SeqCst) != begun {
            return None;
        }
        let copied = copy(&self.load());
        (self.begun.load(Ordering::SeqCst) == begun).then_some(copied)
    }
}

impl Change<'_> {
    /// Put new anchors in place.
    pub fn store(&self, anchors: TrustAnchors) {
        self.0.now.store(Arc::new(anchors));
    }

    /// End the change, after the flush that goes with it.
    pub fn finish(self) {
        self.0.ended.fetch_add(1, Ordering::SeqCst);
    }
}

/// One day, the unit of the RFC 5011 timers.
const DAY: Duration = Duration::from_secs(86_400);
/// The floor of both refresh formulas (RFC 5011 section 2.3).
const HOUR: Duration = Duration::from_secs(3_600);
/// The add hold-down at the least, and the remove hold-down (RFC 5011 section 2.4.1).
const HOLD_DOWN: Duration = Duration::from_secs(30 * 86_400);
/// The keys in AddPend, Valid or Missing together, and the keys in Revoked or Removed. Section
/// 2.4.3 of RFC 5011 asks for room for five.
const TRACKED: usize = 8;
/// The original TTL of the root's key set, two days, for a tracker that fetched nothing yet.
const ROOT_TTL: Ttl = match Ttl::new(172_800) {
    Some(ttl) => ttl,
    None => Ttl::ZERO,
};

/// One key the root published, and where it is in RFC 5011 section 4. A key in Start is a key the
/// tracker does not hold, so Start has no variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    /// Waiting out the add hold-down.
    AddPend {
        /// When the tracker first saw the key, for the state file and the health endpoint. The
        /// credit decides the hold-down, and this time does not.
        first_seen: SystemTime,
        /// The longer of 30 days and the original TTL of the first set that held the key.
        hold_down: Duration,
        /// How much of the hold-down this server saw pass, from monotonic time. See "The credit" of
        /// `04-trust-anchors.md`.
        credit: Duration,
        /// The anchors whose signatures validated the sets that held this key (RFC 5011 section
        /// 2.2). Never empty, and 8 at most.
        introduced_by: Vec<AnchorKey>,
    },
    Valid,
    Missing,
    /// `absent_since` starts where the revoked key leaves the set, which starts RemTime.
    Revoked {
        absent_since: Option<SystemTime>,
    },
    Removed,
}

impl KeyState {
    /// Whether the key is an anchor: Valid or Missing.
    fn trusted(&self) -> bool {
        matches!(self, Self::Valid | Self::Missing)
    }

    /// Whether the key counts against the first bound: AddPend, Valid or Missing.
    fn live(&self) -> bool {
        matches!(self, Self::AddPend { .. } | Self::Valid | Self::Missing)
    }
}

/// The RFC 5011 state of the root, as a value. No IO and no clock: each call takes the time, so a
/// test moves 30 days in a microsecond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracker {
    /// The keys in the order they entered, except that a key moves to the end as it becomes
    /// Removed. The first Removed key is then the oldest.
    keys: Vec<(AnchorKey, KeyState)>,
    /// Set by one event only: the last Valid or Missing key revoked.
    deleted: bool,
    /// The wall time of the last validated set, for the credit of the first set after a start.
    last_success: Option<SystemTime>,
    /// From the last validated set, for the two formulas of section 2.3.
    original_ttl: Ttl,
    signature_expiration: Option<SystemTime>,
}

/// What one set did to the anchors, so the caller knows whether to publish and whether to flush.
/// Ordered, so the larger of two is the one that decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// The anchors are the same keys.
    Unchanged,
    /// A pending key became Valid. Trust grew, and the cache stays.
    Added,
    /// An anchor revoked itself. The caller publishes the new anchors and flushes the cache.
    Revoked,
}

/// The outcome of [`Tracker::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    /// A trusted key signed the set, and the tracker took what the set holds. The refresh timer
    /// applies.
    Validated(Effect),
    /// No trusted key signed the set. Only the revocations applied, because each needs no other
    /// key. This is a failed refresh, so the retry timer applies.
    Unvalidated(Effect),
    /// A crypto bound ended a check before the steps could decide, and nothing changed. Planted
    /// signatures can spend the bound before a real one, so this is no "no". The retry applies.
    Spent(CryptoLimit),
}

impl Tracker {
    /// The built-in keys that are valid at `now`, each in Valid, for a first start with no file.
    pub fn seeded(now: SystemTime) -> Self {
        Self {
            keys: ROOT_ANCHORS
                .iter()
                .filter(|built_in| built_in.valid_at(now))
                .filter_map(BuiltIn::key)
                .map(|key| (key, KeyState::Valid))
                .collect(),
            deleted: false,
            last_success: None,
            original_ttl: ROOT_TTL,
            signature_expiration: None,
        }
    }

    /// A tracker from the state file, or `None` where the parts cannot be one that this type builds.
    ///
    /// The refusals: a key named twice. A pending key with no introducer, more than 8, or one that
    /// is not a Valid or Missing key of the list. A hold-down under 30 days, or a credit that
    /// reached it. More keys than the bounds and the built-in keys together allow. A trust
    /// point deleted that still has an anchor or a pending key.
    pub fn restore(
        keys: Vec<(AnchorKey, KeyState)>,
        deleted: bool,
        last_success: Option<SystemTime>,
        original_ttl: Ttl,
        signature_expiration: Option<SystemTime>,
    ) -> Option<Self> {
        let tracker = Self {
            keys,
            deleted,
            last_success,
            original_ttl,
            signature_expiration,
        };
        let twice = tracker
            .keys
            .iter()
            .enumerate()
            .any(|(at, (key, _))| tracker.keys[..at].iter().any(|(seen, _)| seen == key));
        let anchors = tracker.trusted_keys();
        let pending_holds = tracker.keys.iter().all(|(_, state)| match state {
            KeyState::AddPend {
                hold_down,
                credit,
                introduced_by,
                ..
            } => {
                *hold_down >= HOLD_DOWN
                    && credit < hold_down
                    && !introduced_by.is_empty()
                    && introduced_by.len() <= TRACKED
                    && introduced_by.iter().all(|key| anchors.contains(key))
            }
            _ => true,
        });
        let live = tracker.keys.len() - tracker.dead();
        let bounded = live <= TRACKED + ROOT_ANCHORS.len()
            && tracker.dead() <= 2 * TRACKED + ROOT_ANCHORS.len();
        let deletion_holds = !deleted
            || tracker
                .keys
                .iter()
                .all(|(_, state)| matches!(state, KeyState::Revoked { .. } | KeyState::Removed));
        (!twice && pending_holds && bounded && deletion_holds).then_some(tracker)
    }

    /// Each tracked key and its state, for the state file and the health endpoint.
    pub fn keys(&self) -> &[(AnchorKey, KeyState)] {
        &self.keys
    }

    /// Whether the last trusted key revoked itself, which deletes the trust point.
    pub fn is_deleted(&self) -> bool {
        self.deleted
    }

    /// The wall time of the last validated set, for the state file.
    pub fn last_success(&self) -> Option<SystemTime> {
        self.last_success
    }

    /// The original TTL of the last validated set, for the state file.
    pub fn original_ttl(&self) -> Ttl {
        self.original_ttl
    }

    /// The expiration of the signature that validated the last set, for the state file.
    pub fn signature_expiration(&self) -> Option<SystemTime> {
        self.signature_expiration
    }

    /// Bring in the keys built into this server, at a start with a state file.
    ///
    /// A built-in key the tracker does not hold enters as Valid where it is valid at `now`, and
    /// that ends a deleted trust point. A new build is the operator's new anchor, which RFC 5011
    /// section 5 asks for. A built-in key the tracker holds keeps its state, so a revocation holds
    /// whatever an older build says. A built-in key past its `valid_until` becomes Removed, in any
    /// state. `true` where a key changed.
    pub fn merge_built_in(&mut self, now: SystemTime) -> bool {
        self.merge(&ROOT_ANCHORS, now)
    }

    /// [`Tracker::merge_built_in`] with another list, for a test.
    fn merge(&mut self, built_in: &[BuiltIn], now: SystemTime) -> bool {
        let before = self.keys.clone();
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let mut removed = Vec::new();
        for entry in built_in {
            let Some(key) = entry.key() else {
                continue;
            };
            match self.keys.iter_mut().find(|(tracked, _)| *tracked == key) {
                Some((_, state)) => {
                    if entry.valid_until.is_some_and(|until| seconds > until) {
                        *state = KeyState::Removed;
                        removed.push(key);
                    }
                }
                None if entry.valid_at(now) => {
                    self.keys.push((key, KeyState::Valid));
                    self.deleted = false;
                }
                None => {}
            }
        }
        for key in removed {
            self.move_to_end(&key);
        }
        self.forget_orphans();
        self.trim_removed();
        self.keys != before
    }

    /// Each pending key keeps the introducers that are still anchors, and a pending key with none
    /// left goes back to Start, its credit with it (RFC 5011 section 2.2).
    fn forget_orphans(&mut self) {
        let anchors = self.trusted_keys();
        self.keys.retain_mut(|(_, state)| match state {
            KeyState::AddPend { introduced_by, .. } => {
                introduced_by.retain(|key| anchors.contains(key));
                !introduced_by.is_empty()
            }
            _ => true,
        });
    }

    /// The Valid and Missing keys, which the validator trusts where the trust point is not deleted.
    pub fn trusted_keys(&self) -> Vec<AnchorKey> {
        self.keys
            .iter()
            .filter(|(_, state)| state.trusted())
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Move a key to the end, as it becomes Removed, so the first Removed key is the oldest.
    fn move_to_end(&mut self, key: &AnchorKey) {
        if let Some(at) = self.keys.iter().position(|(tracked, _)| tracked == key) {
            let entry = self.keys.remove(at);
            self.keys.push(entry);
        }
    }

    /// The anchors this state gives, for the validator: the Valid and Missing keys, or `Deleted`.
    pub fn anchors(&self) -> TrustAnchors {
        if self.deleted {
            return TrustAnchors::deleted();
        }
        TrustAnchors::keys(self.trusted_keys())
    }

    /// One fetched DNSKEY set of the root, with its signatures, at `now`.
    ///
    /// `elapsed` is the monotonic time since the last validated set of this process, or `None` for
    /// the first set after a start. `support` is what the configuration treats as supported, as
    /// for every other set. The five steps of `04-trust-anchors.md` run on a copy, and the copy
    /// replaces the tracker unless a crypto bound ended a check.
    pub fn observe(
        &mut self,
        now: SystemTime,
        elapsed: Option<Duration>,
        set: &RecordSet,
        support: Support,
    ) -> Observed {
        let mut next = self.clone();
        match next.steps(now, elapsed, set, support) {
            Ok(observed) => {
                *self = next;
                observed
            }
            Err(limit) => Observed::Spent(limit),
        }
    }

    /// When to ask again after a set that validated (RFC 5011 section 2.3):
    /// `MAX(1 hour, MIN(15 days, OrigTTL / 2, RRSigExpirationInterval / 2))`.
    pub fn refresh_after(&self, now: SystemTime) -> Duration {
        self.interval(now, 2, 15 * DAY)
    }

    /// When to ask again after a failure (RFC 5011 section 2.3):
    /// `MAX(1 hour, MIN(1 day, OrigTTL / 10, RRSigExpirationInterval / 10))`.
    pub fn retry_after(&self, now: SystemTime) -> Duration {
        self.interval(now, 10, DAY)
    }

    /// The two formulas of section 2.3, which differ in the divisor and the ceiling. A signature
    /// expiration in the past counts as zero, so the floor of one hour applies.
    fn interval(&self, now: SystemTime, divisor: u32, ceiling: Duration) -> Duration {
        let ttl = Duration::from_secs(u64::from(self.original_ttl.seconds())) / divisor;
        let mut shortest = ceiling.min(ttl);
        if let Some(expiration) = self.signature_expiration {
            let left = expiration.duration_since(now).unwrap_or(Duration::ZERO);
            shortest = shortest.min(left / divisor);
        }
        shortest.max(HOUR)
    }

    /// The five steps, in order. `Err` where a bound ended a check, and the caller drops the copy.
    fn steps(
        &mut self,
        now: SystemTime,
        elapsed: Option<Duration>,
        set: &RecordSet,
        support: Support,
    ) -> Result<Observed, CryptoLimit> {
        let unchanged = Ok(Observed::Unvalidated(Effect::Unchanged));
        if set.rtype() != RecordType::DNSKEY || !set.name().is_root() || set.class() != Class::IN {
            return unchanged;
        }
        let Some(candidates) = CandidateKeys::new(set, support) else {
            return unchanged;
        };
        let serial = SerialTime::from_unix(
            now.duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        );
        let mut budget = CryptoBudget::default();
        // The credit reads the timers of the last set, so it comes before step 5 moves them.
        let gain = self.gain(now, elapsed);

        let revoked = match self.revocations(&candidates, serial, &mut budget)? {
            true => Effect::Revoked,
            false => Effect::Unchanged,
        };
        let Some((validator, verified)) = self.validation(set, support, serial, &mut budget)?
        else {
            return Ok(Observed::Unvalidated(revoked));
        };
        // Before step 3, so a stranger that the set shows both revoked and not revoked stays out.
        self.revoked_strangers(&candidates, serial, &mut budget)?;
        let added = self.presence(set, now, gain, &validator, verified.original_ttl);
        self.absence(set, now);

        self.last_success = Some(now);
        self.original_ttl = verified.original_ttl;
        // Inception at `now` makes the window ask only the expiration, which the check held to
        // `now` already. So the window is open, and `left` is the time to the expiration.
        self.signature_expiration = match serial.window(serial, verified.expiration) {
            Window::Open { left } => Some(now + Duration::from_secs(u64::from(left))),
            Window::NotYet | Window::Ended => Some(now),
        };
        Ok(Observed::Validated(revoked.max(added)))
    }

    /// What this set adds to the credit of each pending key it holds: the monotonic time since the
    /// last validated set. After a start, the wall time since the last success, one refresh
    /// interval at the most, and nothing where the wall clock is before that success.
    fn gain(&self, now: SystemTime, elapsed: Option<Duration>) -> Duration {
        match elapsed {
            Some(elapsed) => elapsed,
            None => self
                .last_success
                .and_then(|success| now.duration_since(success).ok())
                .unwrap_or(Duration::ZERO)
                .min(self.refresh_after(now)),
        }
    }

    /// Step 1. Each key in AddPend, Valid or Missing that the set revokes, by the key's own
    /// signature, goes to Revoked. `true` where an anchor was one of them.
    ///
    /// A pending key that revokes itself is refused for ever. RFC 5011 has no edge from AddPend,
    /// and Start would let it enter again. The trust point is deleted where the last Valid or
    /// Missing key goes this way. Then each pending key whose every introducer is no longer an
    /// anchor goes back to Start, and its credit with it (RFC 5011 section 2.2).
    fn revocations(
        &mut self,
        candidates: &CandidateKeys,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<bool, CryptoLimit> {
        let trusted_before = self.keys.iter().any(|(_, state)| state.trusted());
        let mut anchor_revoked = false;
        for (key, state) in &mut self.keys {
            if !state.live() || !candidates.revocation(&key.dnskey(), now, budget)? {
                continue;
            }
            anchor_revoked |= state.trusted();
            *state = KeyState::Revoked { absent_since: None };
        }
        if trusted_before && !self.keys.iter().any(|(_, state)| state.trusted()) {
            self.deleted = true;
        }
        self.forget_orphans();
        self.trim_removed();
        Ok(anchor_revoked)
    }

    /// Step 2. The first anchor whose signature over the set verifies at `now`, with what the check
    /// read from that signature, or `None` where no anchor's does.
    ///
    /// Each anchor is tried alone, so the introducer is the key that signed. A match of all at once
    /// names the signer by its key tag, and two anchors can share a tag.
    fn validation(
        &self,
        set: &RecordSet,
        support: Support,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<Option<(AnchorKey, Verified)>, CryptoLimit> {
        for (key, state) in &self.keys {
            if !state.trusted() {
                continue;
            }
            // `match_anchor` takes the candidates, so each anchor builds its own.
            let Some(candidates) = CandidateKeys::new(set, support) else {
                return Ok(None);
            };
            let DsMatch::Matched(entry) = candidates.match_anchor(&[key.dnskey()]) else {
                continue;
            };
            match entry.authenticate(now, budget) {
                Ok((_, verified)) => return Ok(Some((key.clone(), verified))),
                Err(Unverified::Spent(limit)) => return Err(limit),
                Err(_) => {}
            }
        }
        Ok(None)
    }

    /// The end of step 1, for a validated set alone. A key that revokes itself and that the
    /// tracker does not hold is recorded as Revoked, so it never enters AddPend later.
    ///
    /// Only a validated set records such a key. Anybody can make a key and revoke it, so an
    /// unvalidated set could otherwise fill the second bound with keys nobody uses. Where the bound
    /// is full, the oldest Removed key makes room. Where no key is Removed, the key is not recorded.
    fn revoked_strangers(
        &mut self,
        candidates: &CandidateKeys,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<(), CryptoLimit> {
        let mut strangers: Vec<AnchorKey> = revoked_keys(candidates.set())
            .filter(|key| !self.keys.iter().any(|(tracked, _)| tracked == key))
            .collect();
        strangers.sort();
        strangers.dedup();
        for key in strangers {
            if !candidates.revocation(&key.dnskey(), now, budget)? {
                continue;
            }
            if self.dead() >= TRACKED {
                match self
                    .keys
                    .iter()
                    .position(|(_, state)| *state == KeyState::Removed)
                {
                    Some(oldest) => {
                        self.keys.remove(oldest);
                    }
                    None => {
                        tracing::warn!(
                            tag = key.tag(),
                            "a revoked root key is past the bound of 8 and is not recorded"
                        );
                        continue;
                    }
                }
            }
            self.keys
                .push((key, KeyState::Revoked { absent_since: None }));
        }
        Ok(())
    }

    /// Step 3. Each key of the set with ZONE and SEP set and REVOKE clear. A new key enters
    /// AddPend with `validator` as its introducer. A pending key gains `gain`, adds `validator`, and
    /// becomes Valid where its credit reaches its hold-down. A Missing key becomes Valid. A Valid,
    /// Revoked or Removed key stays.
    fn presence(
        &mut self,
        set: &RecordSet,
        now: SystemTime,
        gain: Duration,
        validator: &AnchorKey,
        original_ttl: Ttl,
    ) -> Effect {
        let mut effect = Effect::Unchanged;
        for key in secure_entry_points(set) {
            let Some(at) = self.keys.iter().position(|(tracked, _)| *tracked == key) else {
                if self.keys.iter().filter(|(_, state)| state.live()).count() >= TRACKED {
                    tracing::warn!(
                        tag = key.tag(),
                        "a new root key is past the bound of 8 and is not tracked"
                    );
                    continue;
                }
                let ttl = Duration::from_secs(u64::from(original_ttl.seconds()));
                let state = KeyState::AddPend {
                    first_seen: now,
                    hold_down: HOLD_DOWN.max(ttl),
                    credit: Duration::ZERO,
                    introduced_by: vec![validator.clone()],
                };
                self.keys.push((key, state));
                continue;
            };
            let state = &mut self.keys[at].1;
            match state {
                KeyState::AddPend {
                    hold_down,
                    credit,
                    introduced_by,
                    ..
                } => {
                    *credit = credit.saturating_add(gain);
                    if !introduced_by.contains(validator) && introduced_by.len() < TRACKED {
                        introduced_by.push(validator.clone());
                    }
                    if *credit >= *hold_down {
                        *state = KeyState::Valid;
                        effect = Effect::Added;
                    }
                }
                KeyState::Missing => *state = KeyState::Valid,
                KeyState::Valid | KeyState::Revoked { .. } | KeyState::Removed => {}
            }
        }
        effect
    }

    /// Step 4. Each tracked key the set does not hold. A pending key is dropped, which is Start. A
    /// Valid key becomes Missing. A Revoked key counts its absence from the first set without it,
    /// and becomes Removed after 30 days of that. A Revoked key back in the set starts again.
    fn absence(&mut self, set: &RecordSet, now: SystemTime) {
        let present: Vec<AnchorKey> = secure_entry_points(set).collect();
        // A revoked key comes back with REVOKE set, so its presence is any key of its public key.
        let any: Vec<AnchorKey> = dnskeys(set).map(AnchorKey::of).collect();
        self.keys.retain(|(key, state)| {
            !matches!(state, KeyState::AddPend { .. }) || present.contains(key)
        });
        let mut removed = Vec::new();
        for (key, state) in &mut self.keys {
            match state {
                KeyState::Valid if !present.contains(key) => *state = KeyState::Missing,
                KeyState::Revoked { absent_since } if any.contains(key) => *absent_since = None,
                KeyState::Revoked { absent_since } => {
                    let since = *absent_since.get_or_insert(now);
                    if now
                        .duration_since(since)
                        .is_ok_and(|gone| gone >= HOLD_DOWN)
                    {
                        *state = KeyState::Removed;
                        removed.push(key.clone());
                    }
                }
                _ => {}
            }
        }
        for key in removed {
            self.move_to_end(&key);
        }
    }

    /// The keys in Revoked or Removed.
    fn dead(&self) -> usize {
        self.keys.len() - self.keys.iter().filter(|(_, state)| state.live()).count()
    }

    /// Drop the oldest Removed keys while the second bound is passed. A Revoked key is never
    /// dropped here: a tracked key that revokes itself enters Revoked past the bound, because its
    /// revocation must hold. The first bound keeps that to 8 more at the most.
    fn trim_removed(&mut self) {
        while self.dead() > TRACKED {
            let Some(oldest) = self
                .keys
                .iter()
                .position(|(_, state)| *state == KeyState::Removed)
            else {
                return;
            };
            self.keys.remove(oldest);
        }
    }
}

/// The DNSKEY records of a set.
fn dnskeys(set: &RecordSet) -> impl Iterator<Item = &Dnskey<'static>> {
    set.rdata().iter().filter_map(|rdata| match rdata {
        RData::Dnskey(key) => Some(key),
        _ => None,
    })
}

/// The keys of a set that take part in steps 3 and 4: protocol 3, ZONE and SEP set, REVOKE clear.
/// Each key once, because two records can differ in their other flags alone.
fn secure_entry_points(set: &RecordSet) -> impl Iterator<Item = AnchorKey> {
    let mut keys: Vec<AnchorKey> = dnskeys(set)
        .filter(|key| {
            let flags = key.flags();
            key.protocol() == Dnskey::PROTOCOL
                && flags.zone_key()
                && flags.secure_entry_point()
                && !flags.revoke()
        })
        .map(AnchorKey::of)
        .collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
}

/// The keys of a set with REVOKE set.
fn revoked_keys(set: &RecordSet) -> impl Iterator<Item = AnchorKey> + '_ {
    dnskeys(set)
        .filter(|key| key.flags().revoke())
        .map(AnchorKey::of)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::crypto::digest;
    use dns_proto::{DigestType, RData};
    use std::time::Duration;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    /// Each built-in key has the key tag and the SHA-256 DS digest that `root-anchors.xml` gives it,
    /// written by hand from the table of `04-trust-anchors.md`. An error in copying the base64 fails
    /// the build.
    #[test]
    fn the_built_in_keys_have_ianas_numbers() {
        let expected = [
            (
                "KSK-2017",
                20326,
                "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
            ),
            (
                "KSK-2024",
                38696,
                "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
            ),
        ];
        for (built_in, (label, tag, ds)) in ROOT_ANCHORS.iter().zip(expected) {
            assert_eq!(built_in.label, label);
            let key = built_in.key().unwrap().dnskey();
            assert_eq!(key.key_tag(), tag, "{label}");
            let mut data = vec![0];
            RData::Dnskey(key).write(&mut data);
            assert_eq!(
                hex(digest(DigestType::SHA256, &data).unwrap().as_ref()),
                ds,
                "{label}"
            );
        }
    }

    /// A key matches by its algorithm and public key: the same key revoked still matches, and it is
    /// never trusted.
    #[test]
    fn a_revoked_key_matches_and_is_not_trusted() {
        let anchors = TrustAnchors::built_in(SystemTime::now());
        let ksk = ROOT_ANCHORS[1].key().unwrap();
        let live = ksk.dnskey();
        assert!(anchors.trusts(&live));
        let revoked = Dnskey::new(
            DnskeyFlags::new(257 | 0x80),
            3,
            live.algorithm(),
            live.public_key().to_vec(),
        );
        assert!(ksk.matches(&revoked));
        assert!(!anchors.trusts(&revoked), "REVOKE set");
        let other = Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::RSASHA512,
            live.public_key().to_vec(),
        );
        assert!(!anchors.trusts(&other), "another algorithm");
        assert!(!TrustAnchors::deleted().trusts(&live));
        assert!(
            !TrustAnchors::keys(Vec::new()).trusts(&live),
            "an empty list trusts nothing"
        );
    }

    /// The built-in keys are those valid now: before its `validFrom` a key is left out.
    #[test]
    fn a_key_is_built_in_from_its_valid_from() {
        let before_2024 = UNIX_EPOCH + Duration::from_secs(1_721_260_800 - 1);
        assert_eq!(TrustAnchors::built_in(before_2024).tags(), [20326]);
        let now = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        assert_eq!(TrustAnchors::built_in(now).tags(), [20326, 38696]);
        let revoked = BuiltIn {
            valid_until: Some(1_700_000_000),
            ..ROOT_ANCHORS[0]
        };
        assert!(!revoked.valid_at(now));
        assert!(
            revoked.valid_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "valid at its end"
        );
    }

    /// The handle gives the anchors stored last.
    #[test]
    fn the_handle_gives_what_was_stored() {
        let anchors = Anchors::new(TrustAnchors::built_in(SystemTime::now()));
        assert_eq!(anchors.load().tags().len(), 2);
        let change = anchors.change();
        change.store(TrustAnchors::deleted());
        change.finish();
        assert!(anchors.load().is_deleted());
    }

    /// A copy runs where no change runs, and it is kept where no change began while it ran.
    #[test]
    fn a_copy_is_kept_where_no_change_ran() {
        let anchors = Anchors::new(TrustAnchors::built_in(SystemTime::now()));
        assert_eq!(anchors.unchanged(|now| now.tags().len()), Some(2));

        let change = anchors.change();
        let mut copied = false;
        assert_eq!(anchors.unchanged(|_| copied = true), None, "a change runs");
        assert!(!copied, "no copy starts inside a change");
        change.store(TrustAnchors::deleted());
        assert_eq!(
            anchors.unchanged(|_| ()),
            None,
            "stored, and not flushed yet"
        );
        change.finish();
        assert_eq!(anchors.unchanged(|now| now.is_deleted()), Some(true));

        assert_eq!(
            anchors.unchanged(|_| anchors.change().finish()),
            None,
            "a whole change ran during the copy"
        );
        assert_eq!(
            anchors.unchanged(|_| drop(anchors.change())),
            None,
            "a change began during the copy"
        );

        // The change dropped above never ends, and a whole change after it does not end it.
        anchors.change().finish();
        assert_eq!(anchors.unchanged(|_| ()), None);
    }

    /// The count of changes moves with each change that begins, and reads as none while one
    /// runs, its store and its flush included, so two equal counts hold no change between them.
    #[test]
    fn the_count_of_changes_moves_with_each_change() {
        let anchors = Anchors::new(TrustAnchors::built_in(SystemTime::now()));
        assert_eq!(anchors.changes(), Some(0));
        let change = anchors.change();
        assert_eq!(anchors.changes(), None, "a change runs");
        change.store(TrustAnchors::deleted());
        assert_eq!(anchors.changes(), None, "stored, and not flushed yet");
        change.finish();
        assert_eq!(anchors.changes(), Some(1));
        anchors.change().finish();
        assert_eq!(anchors.changes(), Some(2));
        drop(anchors.change());
        assert_eq!(anchors.changes(), None, "a change that never ends");
    }

    /// A change that begins after the count begun is read, and before the reader has read the
    /// count ended and begun again, reads as a change that runs. Without the read again, the count
    /// read is the one before the change, and a probe takes the new anchors for the old ones
    /// (NR2-001). A change that begins and ends in either window moves the count too: one between
    /// the first read and the read of the count ended (NF-001), and one after that read.
    #[test]
    fn a_change_that_begins_while_the_count_is_read_reads_as_one() {
        let anchors = Anchors::new(TrustAnchors::built_in(SystemTime::now()));
        let mut running = None;
        assert_eq!(
            anchors.changes_with(|| (), || running = Some(anchors.change())),
            None,
            "a change began in the second window"
        );
        let change = running.expect("the change of the window");
        assert_eq!(anchors.changes(), None, "it runs");
        change.finish();
        assert_eq!(anchors.changes(), Some(1));
        assert_eq!(
            anchors.changes_with(|| anchors.change().finish(), || ()),
            None,
            "a whole change in the first window"
        );
        assert_eq!(anchors.changes(), Some(2));
        assert_eq!(
            anchors.changes_with(|| (), || anchors.change().finish()),
            None,
            "a whole change in the second window"
        );
        assert_eq!(anchors.changes(), Some(3));
    }

    /// The bytes of the anchors follow the keys they trust and nothing else.
    #[test]
    fn the_bytes_follow_the_keys() {
        let now = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let both = TrustAnchors::built_in(now);
        let keys: Vec<AnchorKey> = ROOT_ANCHORS.iter().filter_map(BuiltIn::key).collect();
        let reversed = TrustAnchors::keys(keys.iter().rev().cloned().collect());
        assert_eq!(
            both.to_bytes(),
            reversed.to_bytes(),
            "the order plays no part"
        );
        let twice = TrustAnchors::keys(vec![keys[0].clone(), keys[1].clone(), keys[0].clone()]);
        assert_eq!(both.to_bytes(), twice.to_bytes(), "a key twice is one key");
        let before_2024 = UNIX_EPOCH + Duration::from_secs(1_721_260_800 - 1);
        let alone = TrustAnchors::built_in(before_2024);
        assert_ne!(alone.to_bytes(), both.to_bytes());
        let empty = TrustAnchors::keys(Vec::new());
        assert_ne!(empty.to_bytes(), TrustAnchors::deleted().to_bytes());
        assert_ne!(empty.to_bytes(), alone.to_bytes());

        // The algorithm and the whole key go in, so two keys that share a tag still differ.
        let short = TrustAnchors::keys(vec![
            AnchorKey::new(Algorithm::ECDSAP256SHA256, [3]),
            AnchorKey::new(Algorithm::RSASHA256, [1, 2]),
        ]);
        assert_eq!(
            short.to_bytes(),
            [KEYS, 8, 2, 0, 0, 0, 1, 2, 13, 1, 0, 0, 0, 3]
        );
    }
}

/// The RFC 5011 tracker, with keys made for each test. The wall time and the monotonic time are
/// arguments, so each test moves days at once.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tracker {
    use super::*;
    use crate::crypto::testing::Signer;
    use crate::signature::signature_for_test;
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
        let pending = |hold_down: Duration, credit: Duration, introduced_by: Vec<AnchorKey>| {
            KeyState::AddPend {
                first_seen: day(0),
                hold_down,
                credit,
                introduced_by,
            }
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

    /// The rollover of RFC 5011 section 6, one refresh a day from day 0 to day 81, as "The
    /// rollover simulation" of `04-trust-anchors.md` lists it. K1 is the anchor, K2 the key that
    /// replaces it, and Z a zone key that the tracker ignores. A control tracker joins on day 30,
    /// so K2 is still pending there on day 42, and a set signed by K2 alone does not validate.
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
        let reply = include_bytes!("../testdata/dnssec/root-dnskey.bin");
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

        // The query path matches the set against every anchor at once, as `chase` does.
        let anchored = |at: SystemTime| {
            let candidates = CandidateKeys::new(&set, Support::default()).unwrap();
            let DsMatch::Matched(entry) =
                candidates.match_anchor(&TrustAnchors::built_in(at).dnskeys())
            else {
                return false;
            };
            let serial = SerialTime::from_unix(at.duration_since(UNIX_EPOCH).unwrap().as_secs());
            entry
                .authenticate(serial, &mut CryptoBudget::default())
                .is_ok()
        };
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
}
