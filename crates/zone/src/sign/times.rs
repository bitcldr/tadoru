//! The times of a signature: 32 bits of seconds since 1970, which serial arithmetic orders
//! (RFC 4034 section 3.1.5).

use std::time::{Duration, SystemTime};

use dns_proto::{RData, Rrsig, Serial};

use crate::Zone;

const HOUR: u32 = 3_600;
const DAY: u32 = 24 * HOUR;
/// Half of the circle of the 32 bits of a time.
const HALF: u32 = 1 << 31;

/// How many days a signature lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureDays(u16);

impl SignatureDays {
    pub const MIN: u16 = 14;
    pub const MAX: u16 = 90;

    /// `None` outside [`Self::MIN`] to [`Self::MAX`].
    pub const fn new(days: u16) -> Option<Self> {
        match days {
            Self::MIN..=Self::MAX => Some(Self(days)),
            _ => None,
        }
    }

    fn seconds(self) -> u32 {
        u32::from(self.0) * DAY
    }

    /// The least time that a signature which stays has left, in seconds.
    fn kept(self) -> u32 {
        self.seconds() / 2 + HOUR
    }

    /// When a signature that ends at `end` is due for a new one. From that second on no renewal
    /// keeps it.
    pub fn due_at(self, end: SystemTime) -> SystemTime {
        end.checked_sub(Duration::from_secs(u64::from(self.kept())))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }
}

/// `at` as the field of an RRSIG. `None` before 1970.
pub(super) fn wire(at: SystemTime) -> Option<u32> {
    let seconds = at.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    u32::try_from(seconds & u64::from(u32::MAX)).ok()
}

/// The inception and the expiration of a new signature. It starts one hour back, for a validator
/// whose clock is behind.
pub(super) fn from(now: u32, days: SignatureDays) -> (u32, u32) {
    (now.wrapping_sub(HOUR), now.wrapping_add(days.seconds()))
}

/// Whether a signature with these times stays: `now` is inside them, and more than half of `days`
/// and one hour is left. Two times half a circle apart have no order, so such a signature goes.
pub(super) fn stays(rrsig: &Rrsig<'_>, now: u32, days: SignatureDays) -> bool {
    let [inception, expiration, now] = [
        rrsig.signature_inception(),
        rrsig.signature_expiration(),
        now,
    ]
    .map(Serial::new);
    expiration.is_ahead_of(inception)
        && (now == inception || now.is_ahead_of(inception))
        && expiration.is_ahead_of(now)
        && expiration.distance_from(now) > days.kept()
}

/// The last good signature of the set that is the first one to lose it, as its fields have it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FirstEnd {
    end: u32,
    /// Zero for a signature that is never good.
    lifetime: u32,
}

/// When that signature ends, and how long it lives in all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureEnd {
    pub at: SystemTime,
    pub lifetime: Duration,
}

impl FirstEnd {
    /// The first end of `sets`, each with the inceptions and the expirations of its signatures, in the
    /// order from `from`. A set is good as long as one signature of it is, so its last end counts. A
    /// signature whose expiration is not ahead of its inception is never good. It counts only in a set
    /// that has no other one, and it ends at the earlier of the two.
    pub(crate) fn of<S>(from: u32, sets: impl Iterator<Item = S>) -> Option<Self>
    where
        S: Iterator<Item = (u32, u32)>,
    {
        // The order of the fields that lie up to half a circle on each side of `from`.
        let order = |at: &u32| at.wrapping_sub(from).wrapping_add(HALF);
        let one =
            |(first, last): (u32, u32)| match Serial::new(last).is_ahead_of(Serial::new(first)) {
                true => Self {
                    end: last,
                    lifetime: last.wrapping_sub(first),
                },
                false => Self {
                    end: std::cmp::min_by_key(first, last, order),
                    lifetime: 0,
                },
            };
        let last = |set: S| {
            set.map(one)
                .max_by_key(|one| (one.lifetime > 0, order(&one.end), one.lifetime))
        };
        sets.filter_map(last)
            .min_by_key(|one| (order(&one.end), one.lifetime))
    }

    /// Its end as the moment nearest to `now` that the field can mean. One that is half a circle away
    /// is in the past. `None` where `now` is before 1970.
    pub(crate) fn seen_at(self, now: SystemTime) -> Option<SignatureEnd> {
        let wire = wire(now)?;
        let since = now.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
        let whole = SystemTime::UNIX_EPOCH + Duration::from_secs(since);
        let left = self.end.wrapping_sub(wire);
        let at = match left < HALF {
            true => whole.checked_add(Duration::from_secs(u64::from(left))),
            false => whole.checked_sub(Duration::from_secs(u64::from(left.wrapping_neg()))),
        }?;
        Some(SignatureEnd {
            at,
            lifetime: Duration::from_secs(u64::from(self.lifetime)),
        })
    }
}

/// The times that all signatures of a zone share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureTimes {
    pub newest_inception: SystemTime,
    pub earliest_end: SystemTime,
}

impl SignatureTimes {
    /// Whether every signature is in its time at `at`.
    pub fn hold_at(&self, at: SystemTime) -> bool {
        self.newest_inception <= at && at < self.earliest_end
    }
}

impl Zone {
    /// The times that all signatures of the zone share. The field of a signature has 32 bits, so
    /// each time is the moment nearest to `now` that it can mean. One that is half a circle away
    /// goes to the side that makes the signature wrong at `now`. A signature whose end is not ahead
    /// of its inception (RFC 1982) is never good: it ends where it begins, so no time holds.
    ///
    /// `None` where the zone holds no signature, or `now` is before 1970.
    pub fn signature_times(&self, now: SystemTime) -> Option<SignatureTimes> {
        let wire = wire(now)?;
        // The whole seconds of `now`, which `wire` is the low half of.
        let whole = now.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
        let whole = SystemTime::UNIX_EPOCH + Duration::from_secs(whole);
        let after = |seconds: u32| whole + Duration::from_secs(u64::from(seconds));
        let before = |seconds: u32| whole - Duration::from_secs(u64::from(seconds));
        let mut times: Option<SignatureTimes> = None;
        for record in self.signed()?.owners.values().flatten() {
            let RData::Rrsig(rrsig) = &record.rdata else {
                continue;
            };
            let since = wire.wrapping_sub(rrsig.signature_inception());
            let inception = match since < HALF {
                true => before(since),
                false => after(since.wrapping_neg()),
            };
            let left = rrsig.signature_expiration().wrapping_sub(wire);
            let end = match left < HALF {
                true => after(left),
                false => before(left.wrapping_neg()),
            };
            let [first, last] =
                [rrsig.signature_inception(), rrsig.signature_expiration()].map(Serial::new);
            let end = match last.is_ahead_of(first) {
                true => end,
                false => end.min(inception),
            };
            times = Some(match times {
                None => SignatureTimes {
                    newest_inception: inception,
                    earliest_end: end,
                },
                Some(times) => SignatureTimes {
                    newest_inception: times.newest_inception.max(inception),
                    earliest_end: times.earliest_end.min(end),
                },
            });
        }
        times
    }
}
