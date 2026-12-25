//! The times of a signature: 32 bits of seconds since 1970, which serial arithmetic orders
//! (RFC 4034 section 3.1.5).

use std::time::{Duration, SystemTime};

use dns_proto::{RData, Rrsig, Serial};

use crate::Zone;

const HOUR: u32 = 3_600;
const DAY: u32 = 24 * HOUR;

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
        && expiration.distance_from(now) > days.seconds() / 2 + HOUR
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
        const HALF: u32 = 1 << 31;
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
