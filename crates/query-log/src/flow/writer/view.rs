//! The view of the open hour that the writer publishes into the slot of the flow, which the stats
//! of the flow read.
//!
//! The writer builds a view at once after a close that committed a seal, moved the open hour or its
//! early parts, or gave nothing, after the first close of new rollups, and right after each purge
//! of the maps of the rollups. A flush that wrote a frame, and any other close, as one that a backup
//! stalls, mark the view as waiting: a turn of the writer builds it once the gap after the start of
//! the last build passed, before another flush. The gap is [`VIEW_EVERY`], or [`BUILD_GAPS`] times
//! the time of the last build where that is longer, so the builds take at most about a twentieth
//! of the writer on any machine. Where its rollups go, the slot empties in the same call. So the
//! slot never holds a view built before the last purge, or a view of rollups that the writer no
//! longer holds.

use std::time::Duration;

use super::Writer;
use crate::rollup::{Rollups, SealKey};
use crate::stats::VIEW_EVERY;

/// The least gap after a build that waits, in times of the last build.
const BUILD_GAPS: u32 = 20;

/// Whether the view waits for a build, and when the writer last built one.
#[derive(Debug, Default)]
pub(super) struct Publish {
    /// A frame was counted since the last view, or the last build gave none.
    dirty: bool,
    /// When the last build was tried, by the monotonic clock of the flow.
    pub(super) last: Option<Duration>,
    /// How long the last build took, by the same clock.
    took: Duration,
    /// These rollups have no view built yet: the next close builds one at once.
    fresh: bool,
    /// How long a test makes each build take, on its manual clock.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(super) slow: Option<Duration>,
}

/// What a close can change of the view: the key of the last seal that the writer committed, the
/// open hour and its early parts.
pub(super) type Shown = (Option<SealKey>, i64, u8);

/// What the view of `rollups` shows, as a close can change it.
pub(super) const fn shown(rollups: &Rollups) -> Shown {
    (
        rollups.last_sealed(),
        rollups.counting().open().start(),
        rollups.early_parts(),
    )
}

impl Publish {
    /// The gap after the last build before a build that waits: [`VIEW_EVERY`], or [`BUILD_GAPS`]
    /// times the time of the last build where that is longer.
    fn gap(&self) -> Duration {
        VIEW_EVERY.max(self.took.saturating_mul(BUILD_GAPS))
    }
}

impl Writer {
    /// Set the rollups. Where they go, the slot of the view empties in the same call, and so
    /// does what the daily lists owe. A start shows what its days owe before its first turn.
    pub(super) fn set_rollups(&mut self, rollups: Option<Rollups>) {
        if rollups.is_none() {
            self.shared.views.clear();
            self.view.dirty = false;
        }
        self.view.fresh = rollups.is_some();
        self.rollups = rollups;
        self.publish_lists();
    }

    /// The view after a close that began where the view showed `before`. It builds at once where
    /// the close changed what a view shows, a seal committed or the open hour moved, where the
    /// close gave nothing, or where these rollups have no view yet. Else, as for a close that a
    /// backup stalled with nothing written, the view waits for its gap, so a close that goes
    /// again soon builds no view each time.
    pub(super) fn closed_view(&mut self, before: Shown, nothing: bool) {
        let moved = self
            .rollups
            .as_ref()
            .is_none_or(|rollups| shown(rollups) != before);
        match moved || nothing || self.view.fresh {
            true => self.publish_view(),
            false => self.counted(),
        }
    }

    /// A frame was counted: the view waits for its next build.
    pub(super) const fn counted(&mut self) {
        self.view.dirty = true;
    }

    /// Build the view of the rollups and swap it into the slot. Where the rollups give none, as
    /// while a seal waits, the slot keeps its view, and the view waits for the next build.
    pub(super) fn publish_view(&mut self) {
        self.publish(false);
    }

    /// [`Self::publish_view`] right after a purge of the maps: where the rollups give no view,
    /// the slot empties, so no view from before the purge stays.
    pub(super) fn publish_purged(&mut self) {
        self.publish(true);
    }

    fn publish(&mut self, purged: bool) {
        let began = self.shared.clock.mono();
        self.view.last = Some(began);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let (Some(by), super::super::clock::Clock::Manual(manual)) =
            (self.view.slow, &self.shared.clock)
        {
            manual.step(by);
        }
        let slot = &self.shared.views;
        let built = self
            .rollups
            .as_mut()
            .and_then(|rollups| slot.build(rollups));
        let took = self.shared.clock.mono().saturating_sub(began);
        // On the manual clock of a test, a step of another thread during the build is not its
        // time: only the step of a slow build that the test asks for counts.
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        let took = match (&self.shared.clock, self.view.slow) {
            (super::super::clock::Clock::Manual(_), None) => Duration::ZERO,
            _ => took,
        };
        self.view.took = took;
        match built {
            Some(view) => {
                slot.publish(view);
                self.view.dirty = false;
                self.view.fresh = false;
            }
            None => {
                if purged {
                    slot.clear();
                }
                self.view.dirty = self.rollups.is_some();
            }
        }
    }

    /// The moment of the monotonic clock at which the view that waits is due, where one waits:
    /// the gap of [`Publish::gap`] after the start of the last build.
    pub(super) fn view_due(&self) -> Option<Duration> {
        let waits = self.view.dirty && self.rollups.is_some();
        waits.then(|| {
            self.view
                .last
                .map_or(Duration::ZERO, |last| last + self.view.gap())
        })
    }
}
