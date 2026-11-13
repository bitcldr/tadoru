//! The warnings of the cap, the prune and the floor (task 10b). Each warning of this module goes
//! out through `Worker::emit`, which counts it and writes it once. Each kind has its own slot: the
//! warning that waits, and when the last one of that kind went out. A later warning of a kind takes
//! the place of the one that waits, so the latest change goes out once the limit passes (reviews
//! LC10-P-011, LC10-003, LC10-A-004 and LC10-A-007).

use std::sync::atomic::Ordering;
use std::time::Duration;

use rustix::io::Errno;

use super::{Stop, Worker};

/// The least time between two warnings of the stops, of failed prunes, or of entries left out.
const QUIET: Duration = Duration::from_secs(60);
/// The least time between two warnings of a line too large for the room above the floor
/// (decision 540).
const HOURLY: Duration = Duration::from_secs(3600);

/// A warning of this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::logging::file) enum Notice {
    Stopped(Stop),
    /// The file takes lines again.
    Writing,
    /// A deletion of the prune by days failed.
    PruneFailed,
    /// Entries with the name of a day that are no managed files were left out.
    Excluded,
    /// A line was too large for the room above the floor.
    TooLarge,
}

impl Notice {
    fn words(self) -> &'static str {
        match self {
            // True also where older files stay, because the file of the day alone is past the
            // cap (decision 540, reviews LC10-004 and LC10-A-006).
            Self::Stopped(Stop::Cap) => {
                "the log file of the day has no room left under the cap of the log files, and no \
                 deletion of an older file can make room, so the lines of this day are not \
                 written to a file"
            }
            Self::Stopped(Stop::Delete) => {
                "an older log file could not be deleted to keep the cap of the log files, so the \
                 lines of this day are not written to a file"
            }
            Self::Stopped(Stop::Floor) => {
                "the file system of the state root is under its floor of free room, so lines are \
                 not written to a file for a minute"
            }
            Self::Stopped(Stop::Query) => {
                "the free room of the file system of the state root could not be read, so lines \
                 are not written to a file for a minute"
            }
            Self::Stopped(Stop::Sizes) => {
                "the sizes of the log files are not known, so lines are not written to a file \
                 until the directory logs can be read"
            }
            Self::Writing => "lines are written to the log file again",
            Self::PruneFailed => "a log file older than the days to keep could not be deleted",
            Self::Excluded => {
                "entries of the directory logs have the name of a log file but are not one, so \
                 the cap and the prune leave them as they are and do not count them"
            }
            Self::TooLarge => {
                "a line is larger than the free room above the floor, so it is not written to a \
                 file. This warning comes at most once an hour"
            }
        }
    }
}

/// What a warning names, where it names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Detail {
    pub(super) file: Option<String>,
    pub(super) error: Option<String>,
    /// The entries that a warning of `Excluded` covers.
    pub(super) count: usize,
    pub(super) octets: Option<u64>,
}

impl Detail {
    pub(super) fn error(errno: Errno) -> Self {
        Self {
            error: Some(std::io::Error::from(errno).to_string()),
            ..Self::default()
        }
    }
}

/// The kinds of warning, each with its own slot and limit.
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    Stops,
    Prunes,
    Exclusions,
    Large,
}

impl Kind {
    const ALL: [Self; 4] = [Self::Stops, Self::Prunes, Self::Exclusions, Self::Large];

    fn every(self) -> Duration {
        match self {
            Self::Large => HOURLY,
            Self::Stops | Self::Prunes | Self::Exclusions => QUIET,
        }
    }
}

/// The warning of a kind that waits, and when the last one of that kind went out.
#[derive(Debug, Default)]
struct Slot {
    pending: Option<(Notice, Detail)>,
    last: Option<Duration>,
}

impl Slot {
    /// How long the warning that waits has to wait, where one waits.
    fn due(&self, now: Duration, every: Duration) -> Option<Duration> {
        self.pending.as_ref()?;
        Some(self.last.map_or(Duration::ZERO, |last| {
            every.saturating_sub(now.saturating_sub(last))
        }))
    }
}

/// The slots of the four kinds.
#[derive(Debug, Default)]
pub(super) struct Slots {
    stops: Slot,
    prunes: Slot,
    exclusions: Slot,
    large: Slot,
}

impl Slots {
    fn of(&mut self, kind: Kind) -> &mut Slot {
        match kind {
            Kind::Stops => &mut self.stops,
            Kind::Prunes => &mut self.prunes,
            Kind::Exclusions => &mut self.exclusions,
            Kind::Large => &mut self.large,
        }
    }
}

impl Worker {
    /// Note a change of the state, as a warning where it is one, with the detail of the stop.
    pub(super) fn enter(&mut self, stop: Option<Stop>) {
        let detail = std::mem::take(&mut self.room.detail);
        if self.room.state != stop {
            self.room.state = stop;
            self.note(
                Kind::Stops,
                stop.map_or(Notice::Writing, Notice::Stopped),
                detail,
            );
        }
    }

    /// Put a warning in the slot of its kind, and send it where its limit allows. Entries left out
    /// add up in the one that waits.
    pub(super) fn note(&mut self, kind: Kind, notice: Notice, mut detail: Detail) {
        let slot = self.room.slots.of(kind);
        if let (Kind::Exclusions, Some((_, waiting))) = (kind, slot.pending.as_ref()) {
            detail.count = detail.count.saturating_add(waiting.count);
            detail.file.clone_from(&waiting.file);
            detail.error.clone_from(&waiting.error);
        }
        slot.pending = Some((notice, detail));
        self.flush_notice();
    }

    /// How long until the next warning that waits can go, where one waits.
    pub(in crate::logging::file) fn notice_due(&mut self) -> Option<Duration> {
        let now = self.today.since();
        Kind::ALL
            .into_iter()
            .filter_map(|kind| self.room.slots.of(kind).due(now, kind.every()))
            .min()
    }

    /// Send each warning whose limit passed.
    pub(in crate::logging::file) fn flush_notice(&mut self) {
        let now = self.today.since();
        for kind in Kind::ALL {
            let slot = self.room.slots.of(kind);
            if slot.due(now, kind.every()) != Some(Duration::ZERO) {
                continue;
            }
            slot.last = Some(now);
            if let Some((notice, detail)) = slot.pending.take() {
                self.emit(notice, &detail);
            }
        }
    }

    /// Count a warning and write it: the one place where this module writes a warning.
    fn emit(&mut self, notice: Notice, detail: &Detail) {
        self.counts.notices.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.hooks.noticed(notice);
        let cap = self.room.limits.bytes;
        let total = self.room.files.as_ref().map(|files| files.total);
        tracing::warn!(
            cap,
            total,
            file = detail.file.as_deref(),
            error = detail.error.as_deref(),
            entries = (detail.count > 0).then_some(detail.count),
            octets = detail.octets,
            "{}",
            notice.words()
        );
    }
}
