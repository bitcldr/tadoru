//! The timers of the copy of a secondary, held to the bounds of its zone, and the deadline of the
//! copy, which a load and a check that worked set (RFC 1034 section 4.3.5, RFC 7314 section 4).
//!
//! Every time here is in whole seconds since 1970, the precision of the files of a copy. So the
//! deadline in the cell is the one that a file holds, and a restart reads back the same value.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::Soa;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The bounds that a secondary holds the refresh and the retry of the SOA of its copy to: the
/// four keys `min_refresh`, `max_refresh`, `min_retry` and `max_retry`. Each lower bound is at most
/// its upper bound, so a clamp never meets bounds out of order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyBounds {
    min_refresh: Duration,
    max_refresh: Duration,
    min_retry: Duration,
    max_retry: Duration,
}

/// Why [`CopyBounds::new`] refused four bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CopyBoundsError {
    /// `min_refresh` under [`CopyBounds::LOWEST_REFRESH`].
    #[error("min_refresh must be at least 60 seconds")]
    RefreshFloor,
    /// `min_retry` under [`CopyBounds::LOWEST_RETRY`].
    #[error("min_retry must be at least 10 seconds")]
    RetryFloor,
    /// `max_refresh` under `min_refresh`.
    #[error("max_refresh must be at least min_refresh")]
    RefreshOrder,
    /// `max_retry` under `min_retry`.
    #[error("max_retry must be at least min_retry")]
    RetryOrder,
    /// A bound past [`CopyBounds::HIGHEST`].
    #[error("each bound of the timers of a copy is at most 2147483647 seconds")]
    Ceiling,
}

impl CopyBounds {
    /// The bounds of a secondary that names none: those of a learned stub, so the two kinds that
    /// copy from a primary keep the same pace. 300 and 86,400 seconds for the refresh, 60 and
    /// 3,600 for the retry.
    pub const DEFAULT: Self = Self {
        min_refresh: crate::MIN_STUB_REFRESH,
        max_refresh: crate::MAX_STUB_REFRESH,
        min_retry: crate::MIN_STUB_RETRY,
        max_retry: crate::MAX_STUB_RETRY,
    };

    /// The lowest `min_refresh`, one minute, so no SOA makes a secondary ask its primary all the
    /// time.
    pub const LOWEST_REFRESH: Duration = Duration::from_secs(60);

    /// The lowest `min_retry`, ten seconds.
    pub const LOWEST_RETRY: Duration = Duration::from_secs(10);

    /// The highest bound, the longest lifetime of a record (RFC 2181 section 8).
    pub const HIGHEST: Duration = Duration::from_secs((1 << 31) - 1);

    /// The four bounds, where each lower bound is at or above its floor, each upper bound at or
    /// above its lower bound, and each at most [`Self::HIGHEST`].
    pub fn new(
        min_refresh: Duration,
        max_refresh: Duration,
        min_retry: Duration,
        max_retry: Duration,
    ) -> Result<Self, CopyBoundsError> {
        if [min_refresh, max_refresh, min_retry, max_retry]
            .iter()
            .any(|bound| *bound > Self::HIGHEST)
        {
            return Err(CopyBoundsError::Ceiling);
        }
        if min_refresh < Self::LOWEST_REFRESH {
            return Err(CopyBoundsError::RefreshFloor);
        }
        if min_retry < Self::LOWEST_RETRY {
            return Err(CopyBoundsError::RetryFloor);
        }
        if max_refresh < min_refresh {
            return Err(CopyBoundsError::RefreshOrder);
        }
        if max_retry < min_retry {
            return Err(CopyBoundsError::RetryOrder);
        }
        Ok(Self {
            min_refresh,
            max_refresh,
            min_retry,
            max_retry,
        })
    }

    pub fn min_refresh(&self) -> Duration {
        self.min_refresh
    }

    pub fn max_refresh(&self) -> Duration {
        self.max_refresh
    }

    pub fn min_retry(&self) -> Duration {
        self.min_retry
    }

    pub fn max_retry(&self) -> Duration {
        self.max_retry
    }
}

/// The timers of the copy of a secondary: the refresh, the retry and the expire of the SOA of the
/// copy, held to the bounds of its zone ([`CopyTimers::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyTimers {
    refresh: Duration,
    retry: Duration,
    expire: Duration,
}

impl CopyTimers {
    /// The timers of `soa`, the SOA of the copy, held to `bounds` in this order: the refresh
    /// between `min_refresh` and `max_refresh`; the retry between `min_retry` and `max_retry`, then
    /// at most the refresh; the expire at least the refresh plus the retry.
    ///
    /// The expire has no upper bound. A secondary answers from its own copy, and its expire is how
    /// long the primary lets it answer while every primary is down. So RFC 1034 gives that time to
    /// the primary, and EDNS EXPIRE never takes a deadline past it.
    pub fn of(soa: &Soa<'_>, bounds: CopyBounds) -> Self {
        let seconds = |value: u32| Duration::from_secs(u64::from(value));
        let refresh = seconds(soa.refresh).clamp(bounds.min_refresh, bounds.max_refresh);
        let retry = seconds(soa.retry)
            .clamp(bounds.min_retry, bounds.max_retry)
            .min(refresh);
        Self {
            refresh,
            retry,
            expire: seconds(soa.expire).max(refresh.saturating_add(retry)),
        }
    }

    /// How long the copy is good after a load or a check that worked.
    pub fn refresh(&self) -> Duration {
        self.refresh
    }

    /// How long the secondary waits after a try that failed with every primary.
    pub fn retry(&self) -> Duration {
        self.retry
    }

    /// E, the expire after the clamp: how long the copy serves with no check that worked.
    pub fn expire(&self) -> Duration {
        self.expire
    }

    /// The deadline of a copy that loaded at `now`, by a transfer whose answer carried the EDNS
    /// EXPIRE `expire`, in seconds, or none: now plus E, or now plus the smaller of the value and
    /// E. The value takes no floor, so a copy upstream that expires soon expires here at the same
    /// time.
    pub fn after_load(&self, now: SystemTime, expire: Option<u32>) -> SystemTime {
        let from = whole_seconds(now);
        let lasts = match expire {
            None => self.expire_seconds(),
            Some(value) => u64::from(value).min(self.expire_seconds()),
        };
        moment(from.saturating_add(lasts))
    }

    /// The deadline after a check that worked at `now`, an equal serial or an IXFR answer that says
    /// the copy is current, whose answer carried the EDNS EXPIRE `expire`, in seconds, or none.
    /// `deadline` is the deadline before the check. With no value: now plus E. With the value V:
    /// now plus the smaller of E and the larger of V and what is left of `deadline`. So a check
    /// keeps what is left, up to E, and never gives the copy more than E: where more than E is
    /// left, as after bounds that lowered E, the deadline comes down to now plus E.
    pub fn after_check(
        &self,
        now: SystemTime,
        expire: Option<u32>,
        deadline: SystemTime,
    ) -> SystemTime {
        let from = whole_seconds(now);
        let lasts = match expire {
            None => self.expire_seconds(),
            Some(value) => {
                let left = whole_seconds(deadline).saturating_sub(from);
                u64::from(value).max(left).min(self.expire_seconds())
            }
        };
        moment(from.saturating_add(lasts))
    }

    fn expire_seconds(&self) -> u64 {
        self.expire.as_secs()
    }
}

/// The deadline of a copy: a cell of the seconds since 1970, which the zone of the set and the
/// refresh task share. A clone shares the cell, so a check that works moves the deadline that the
/// zone answers by, with no new publish of the zone.
///
/// The cell holds one value, and no other memory is published through it, so each access is
/// relaxed: a reader sees the old deadline or the new one.
///
/// Two deadlines are equal where they are the same cell, not where they hold the same moment: a
/// zone that holds another cell answers by another copy.
#[derive(Clone)]
pub struct CopyDeadline(Arc<AtomicU64>);

impl PartialEq for CopyDeadline {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CopyDeadline {}

impl CopyDeadline {
    /// A new cell that holds `at`, in whole seconds.
    pub fn new(at: SystemTime) -> Self {
        Self(Arc::new(AtomicU64::new(whole_seconds(at))))
    }

    /// The deadline, in whole seconds.
    pub fn at(&self) -> SystemTime {
        moment(self.0.load(Ordering::Relaxed))
    }

    /// Set the deadline to `at`, in whole seconds, for every holder of the cell.
    pub fn set(&self, at: SystemTime) {
        self.0.store(whole_seconds(at), Ordering::Relaxed);
    }

    /// What is left of the deadline at `now`, in whole seconds, and nothing once it passed: the
    /// value of EDNS EXPIRE that a secondary sends (RFC 7314 section 3.2).
    pub fn left(&self, now: SystemTime) -> Duration {
        Duration::from_secs(
            self.0
                .load(Ordering::Relaxed)
                .saturating_sub(whole_seconds(now)),
        )
    }

    /// Whether the deadline passed at `now`: the copy answers no more once nothing is left.
    pub fn expired(&self, now: SystemTime) -> bool {
        self.left(now).is_zero()
    }
}

impl core::fmt::Debug for CopyDeadline {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("CopyDeadline")
            .field(&self.0.load(Ordering::Relaxed))
            .finish()
    }
}

/// The whole seconds since 1970 of `at`, and 0 for a time before 1970.
pub(crate) fn whole_seconds(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The moment `seconds` after 1970. A deadline is at most some centuries past the clock, which
/// every `SystemTime` of a Unix system holds. Where one could not, the moment is 1970, so the copy
/// counts as expired rather than serve past its time.
pub(crate) fn moment(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(UNIX_EPOCH)
}
