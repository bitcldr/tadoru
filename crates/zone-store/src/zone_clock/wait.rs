//! A wait: how much time surely passed since it began.
//!
//! The wall clock proves nothing here, because a step of it would make a wait older than it is. So a
//! wait is a sum of times inside single boots of the host, each by a clock that no step, no
//! correction and no suspend moves. The time between the last look of one boot and the first look of
//! the next counts zero, and the sum of the boots before stays. The sum then never passes the true
//! time, and a restart of the host costs a wait only the time that nobody can prove.
//!
//! An interval counts only with a look at each end that confirms what the wait is for. A look that
//! does not confirm leaves the wait with no such end, in its row too.
//!
//! The rules read no clock and no file. The caller keeps the [`StoredWait`] of each wait.

use std::time::Duration;

use super::{BootId, WaitBlocked};

/// One part in this many comes off each interval. The clock of a wait runs at the speed of the
/// crystal of the host, which can be fast by about 100 parts in a million. Ten times that leaves
/// room for a bad one, and costs 10 minutes in a week.
const FAST_CRYSTAL: u32 = 1000;

/// One look at the clock, for the waits. Only the zone clock makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitLook {
    boot_id: BootId,
    raw: Duration,
    end: Result<(), WaitBlocked>,
}

impl WaitLook {
    pub(super) fn new(boot_id: BootId, raw: Duration, end: Result<(), WaitBlocked>) -> Self {
        Self { boot_id, raw, end }
    }

    /// Whether the clock lets a wait end now.
    pub fn end(&self) -> Result<(), WaitBlocked> {
        self.end
    }

    /// The raw time from `before` to this look, with nothing taken off. `None` for a look of another
    /// boot, and for one after this look. An age is judged by it, because the credit of a wait is
    /// less than the time that passed.
    pub fn since(&self, before: &WaitLook) -> Option<Duration> {
        before.age_at(self.boot_id, self.raw)
    }

    /// How old this look is at the raw time `raw` of the boot `boot_id`.
    pub(super) fn age_at(&self, boot_id: BootId, raw: Duration) -> Option<Duration> {
        let is_same = self.boot_id == boot_id && boot_id != BootId::NONE;
        raw.checked_sub(self.raw).filter(|_| is_same)
    }
}

/// What the look at the outside world found that goes with a look at the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Every server confirms that the old thing is gone.
    Confirms,
    /// It does not say, such as where a server gave no answer.
    Silent,
    /// The old thing shows again, so the wait begins again.
    OldAgain,
}

/// What a look added to a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Looked {
    /// This time.
    Counted(Duration),
    /// Nothing, and what was proved before stays.
    Nothing(Why),
    /// The sum is zero again: a restore came in between, or the old thing shows again.
    StartedAgain,
}

/// Why a look added nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The evidence of this look does not confirm.
    Silent,
    /// The last look did not confirm, or it was in another boot of the host.
    NoEndBefore,
    /// The clock is before the last look, such as in a machine that went back to a snapshot.
    WentBack,
}

/// Why a wait does not end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotYet {
    /// The evidence of now does not confirm.
    NotConfirmed,
    /// The clock lets no wait end now.
    Clock(WaitBlocked),
    /// This much time is not proved yet.
    Short { left: Duration },
}

/// A wait that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    proved: Duration,
    restore: Option<[u8; 16]>,
    /// The boot of the last look that confirmed, [`BootId::NONE`] where a later one did not.
    boot_id: BootId,
    raw: Duration,
}

/// A wait as its row holds it. Each number fits an integer of SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredWait {
    /// The time that is proved, in milliseconds.
    pub proved_ms: u64,
    /// The id of the last restore when the wait began.
    pub restore_id: Option<[u8; 16]>,
    /// The boot of the last look, all zero where that look did not confirm.
    pub boot_id: [u8; 16],
    /// The time of the last look in that boot, in milliseconds.
    pub boot_ms: u64,
}

/// A row whose numbers no wait writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the row of a wait holds a time that is out of range")]
pub struct WaitUnread;

/// The largest number of a row.
const LARGEST: u64 = i64::MAX.unsigned_abs();

impl Wait {
    /// A wait that begins at `look`, which confirms, with `restore` as the id of the last restore.
    pub fn begin(restore: Option<[u8; 16]>, look: &WaitLook) -> Self {
        Self {
            proved: Duration::ZERO,
            restore,
            boot_id: look.boot_id,
            raw: look.raw,
        }
    }

    /// Take a look. The state of the zone clock does not matter: a hold stops the end of a wait, and
    /// not its time.
    pub fn look(
        &mut self,
        restore: Option<[u8; 16]>,
        look: &WaitLook,
        evidence: Evidence,
    ) -> Looked {
        let before = *self;
        self.boot_id = match evidence {
            Evidence::Confirms => look.boot_id,
            Evidence::Silent | Evidence::OldAgain => BootId::NONE,
        };
        self.raw = look.raw;
        if before.restore != restore || evidence == Evidence::OldAgain {
            (self.proved, self.restore) = (Duration::ZERO, restore);
            return Looked::StartedAgain;
        }
        if evidence == Evidence::Silent {
            return Looked::Nothing(Why::Silent);
        }
        if before.boot_id != look.boot_id {
            return Looked::Nothing(Why::NoEndBefore);
        }
        let Some(passed) = look.raw.checked_sub(before.raw) else {
            return Looked::Nothing(Why::WentBack);
        };
        let part = passed / FAST_CRYSTAL;
        // The part that comes off rounds up, so the credit rounds down.
        let rest = Duration::from_nanos(u64::from(part * FAST_CRYSTAL < passed));
        let counted = passed.saturating_sub(part + rest);
        self.proved = self.proved.saturating_add(counted);
        Looked::Counted(counted)
    }

    /// Take a look, and say whether the wait of `needed` ends at it. The caller keeps the wait after
    /// a refusal too, because the look changed it.
    pub fn ends(
        &mut self,
        needed: Duration,
        restore: Option<[u8; 16]>,
        look: &WaitLook,
        evidence: Evidence,
    ) -> Result<(), NotYet> {
        self.look(restore, look, evidence);
        if evidence != Evidence::Confirms {
            return Err(NotYet::NotConfirmed);
        }
        look.end.map_err(NotYet::Clock)?;
        match needed.saturating_sub(self.proved) {
            Duration::ZERO => Ok(()),
            left => Err(NotYet::Short { left }),
        }
    }

    /// A look that was silent while the zone clock was stopped or broken, so there is no look at the
    /// clock to go with it.
    pub fn cut(&mut self) {
        self.boot_id = BootId::NONE;
    }

    /// A look that saw the old thing again, with no look at the clock to go with it: the sum is zero,
    /// as after [`Evidence::OldAgain`].
    pub fn start_again(&mut self) {
        self.proved = Duration::ZERO;
        self.cut();
    }

    /// The time that is proved.
    pub fn proved(&self) -> Duration {
        self.proved
    }

    /// The wait for its row. The proved time rounds down and the time of the look rounds up, so no
    /// number of writes and reads adds time.
    pub fn stored(&self) -> StoredWait {
        let whole = |nanos: u128| {
            u64::try_from(nanos / 1_000_000)
                .unwrap_or(LARGEST)
                .min(LARGEST)
        };
        StoredWait {
            proved_ms: whole(self.proved.as_nanos()),
            restore_id: self.restore,
            boot_id: self.boot_id.to_bytes(),
            boot_ms: whole(self.raw.as_nanos().saturating_add(999_999)),
        }
    }

    /// The wait that a row holds.
    pub fn from_stored(row: &StoredWait) -> Result<Self, WaitUnread> {
        if row.proved_ms > LARGEST || row.boot_ms > LARGEST {
            return Err(WaitUnread);
        }
        Ok(Self {
            proved: Duration::from_millis(row.proved_ms),
            restore: row.restore_id,
            boot_id: BootId::from_bytes(row.boot_id),
            raw: Duration::from_millis(row.boot_ms),
        })
    }
}

#[cfg(test)]
mod tests;
