//! The cap and the prune by days of the log files (task 10,
//! `11-console-parity/04-logs-and-stats.md`, "The cap").
//!
//! A managed file is an entry of `logs` whose name is exactly that of a day, and that is a regular
//! file of the server's uid with one link. Only managed files count against the cap, and only they
//! are deleted. An entry with the name of a day that is no such file is left as it is, out of the
//! total, with a warning (Q1). A deletion checks the entry again just before `unlinkat`, which
//! removes a name and follows no link (review LC10-P-002). No check stands against a writer of the
//! directory that replaces the entry between the check and the deletion: root and the server's
//! uid are trusted, as in task 9, and must not replace the entries while the worker runs.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rustix::fs::{AtFlags, Dir};
use rustix::io::Errno;

use super::{Checked, Day, Facts, LogDir, Refused, Worker, euid, retried};

/// The limits of the log files. Task 11 maps `log_file_mib` to `bytes`, and turns the file off for
/// `log_file_days = 0` rather than send it, so a count of days is never zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::logging) struct Limits {
    pub(in crate::logging) bytes: u64,
    pub(in crate::logging) days: NonZeroU32,
}

/// A managed file: its identity and its size, as the inventory read them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    dev: rustix::fs::Dev,
    ino: u64,
    size: u64,
}

impl Entry {
    fn of(stat: &rustix::fs::Stat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
            size: u64::try_from(stat.st_size).unwrap_or(0),
        }
    }
}

/// The managed files of the last whole inventory, and the sum of their sizes.
#[derive(Debug, Default)]
pub(super) struct Files {
    by_day: BTreeMap<Day, Entry>,
    total: u64,
}

impl Files {
    #[cfg(test)]
    pub(super) fn total(&self) -> u64 {
        self.total
    }
}

/// Why the file takes no line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stop {
    /// The file of the day has no room under the cap, and no older file is left to delete.
    Cap,
    /// A deletion that the cap needed failed, or the entry changed twice before it.
    Delete,
    /// The sizes of the files are not known.
    Sizes,
}

/// What a deletion did.
enum Deleted {
    Gone,
    /// The entry is not the one of the inventory any more, so it stays.
    Moved,
    Failed(Errno),
}

/// The state of the cap and the prune.
pub(super) struct Room {
    limits: Limits,
    /// `None` where the last inventory failed, or a size could not be known: then no line goes in
    /// until an inventory succeeds (review LC10-P-007).
    pub(super) files: Option<Files>,
    /// The day that the cap stopped, until the day or the limits change.
    capped: Option<(Day, Stop)>,
    /// Each day to whose file this run appended an octet, with the time of its last write by the
    /// monotonic clock. The prune by days keeps such a file until `days` times 24 hours passed
    /// since that write (decision 542).
    written_by_run: BTreeMap<Day, Duration>,
    /// The names that the last inventory left out, each warned once.
    excluded: BTreeSet<String>,
    /// The day of the last prune by days, so the open of a file prunes once for each new day,
    /// also after a day whose file was refused (review LC10-A-003).
    pub(super) last_prune: Option<Day>,
}

impl Room {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            files: None,
            capped: None,
            written_by_run: BTreeMap::new(),
            excluded: BTreeSet::new(),
            last_prune: None,
        }
    }
}

impl Day {
    /// The day of the managed name `name`, where `name()` of that day writes `name` back.
    pub(super) fn parse(name: &str) -> Option<Self> {
        let date = name.strip_prefix("tadoru-")?.strip_suffix(".log")?;
        let mut parts = date.split('-');
        let mut part = || parts.next()?.parse::<i64>().ok();
        let (year, month, day) = (part()?, part()?, part()?);
        let day = Self(tadoru_core::retry::days_from_civil(year, month, day)?);
        (day.name().as_deref() == Some(name)).then_some(day)
    }
}

/// Read the managed files of `dir` from its first entry, through a new descriptor of `.`, so the
/// offset of an earlier read does not hide entries (review LC10-P-001). The files go back only
/// after a whole scan, with the names left out and why.
fn scan(
    dir: &LogDir,
    me: u32,
    #[cfg(test)] hooks: &super::tests::Hooks,
) -> Result<(Files, BTreeMap<String, Refused>), Errno> {
    let mut reader = Dir::read_from(&dir.fd)?;
    let mut files = Files::default();
    let mut excluded = BTreeMap::new();
    #[cfg(test)]
    let mut left = hooks.scan_fails_after();
    while let Some(entry) = reader.read() {
        let entry = entry?;
        #[cfg(test)]
        if let Some(left) = left.as_mut() {
            *left = left.checked_sub(1).ok_or(Errno::IO)?;
        }
        let Some((day, name)) = entry
            .file_name()
            .to_str()
            .ok()
            .and_then(|name| Some((Day::parse(name)?, name)))
        else {
            continue;
        };
        let stat = match retried(|| rustix::fs::statat(&dir.fd, name, AtFlags::SYMLINK_NOFOLLOW)) {
            Ok(stat) => stat,
            // Gone since the read of the directory: not there.
            Err(Errno::NOENT) => continue,
            Err(errno) => return Err(errno),
        };
        match Checked::file(Facts::of(&stat), me) {
            Ok(_) => {
                let found = Entry::of(&stat);
                files.total = files.total.checked_add(found.size).ok_or(Errno::OVERFLOW)?;
                files.by_day.insert(day, found);
            }
            Err(refused) => {
                excluded.insert(name.to_owned(), refused);
            }
        }
    }
    Ok((files, excluded))
}

impl Worker {
    /// The uid that a managed file must have.
    fn me(&self) -> u32 {
        let me = euid();
        #[cfg(test)]
        let me = self.hooks.file_owner().unwrap_or(me);
        me
    }

    /// Read the inventory, and prune by days where `prune` says so: at the open of the directory,
    /// and at the open of the file of a day.
    pub(super) fn reckon(&mut self, today: Day, prune: bool) {
        self.inventory();
        if prune && self.prune(today) {
            self.room.last_prune = Some(today);
        }
    }

    fn inventory(&mut self) {
        let Some(dir) = self.dir.as_ref() else {
            self.room.files = None;
            return;
        };
        match scan(
            dir,
            self.me(),
            #[cfg(test)]
            &self.hooks,
        ) {
            Ok((files, excluded)) => {
                self.room.files = Some(files);
                for (name, refused) in &excluded {
                    if self.room.excluded.contains(name) {
                        continue;
                    }
                    #[cfg(test)]
                    self.hooks.excluded(name);
                    tracing::warn!(
                        file = %name,
                        %refused,
                        "an entry of the directory logs has the name of a log file but is not one, \
                         so the cap and the prune leave it as it is and do not count it"
                    );
                }
                self.room.excluded = excluded.into_keys().collect();
            }
            Err(errno) => {
                self.room.files = None;
                tracing::warn!(
                    error = %std::io::Error::from(errno),
                    "the directory logs could not be read, so no line is written to a file until \
                     it can be"
                );
            }
        }
    }

    /// Delete each managed file of a day before the anchor less `days - 1`, but for the file of the
    /// day, the held file, and each file of this run written within the last `days` times 24 hours
    /// of the monotonic clock. The anchor is the newest managed file or `today`, whichever is
    /// earlier, so a file named in the future does not prune the real history (LG-A-022, reviews
    /// LC10-P-008 and LC10-P-009, decision 542). Say whether it ran.
    fn prune(&mut self, today: Day) -> bool {
        let held = self.held.as_ref().map(|(day, _)| *day);
        let Some(files) = self.room.files.as_ref() else {
            return false;
        };
        let Some(newest) = files.by_day.keys().next_back().copied() else {
            return true;
        };
        let days = self.room.limits.days.get();
        let keep_from = Day(newest.min(today).0.saturating_sub(i64::from(days) - 1));
        let span = Duration::from_secs(u64::from(days) * 86_400);
        let now = self.today.since();
        let recent = |day: &Day| {
            self.room
                .written_by_run
                .get(day)
                .is_some_and(|last| now.saturating_sub(*last) < span)
        };
        let old: Vec<(Day, Entry)> = files
            .by_day
            .range(..keep_from)
            .filter(|(day, _)| **day != today && Some(**day) != held && !recent(day))
            .map(|(day, entry)| (*day, *entry))
            .collect();
        let mut again = false;
        for (day, entry) in old {
            match self.delete(day, entry) {
                Deleted::Gone => {}
                Deleted::Moved => again = true,
                Deleted::Failed(errno) => {
                    again = true;
                    tracing::warn!(
                        file = day.name().as_deref().unwrap_or_default(),
                        error = %std::io::Error::from(errno),
                        "a log file older than the days to keep could not be deleted"
                    );
                }
            }
        }
        if again {
            self.inventory();
        }
        true
    }

    /// Delete the managed file of `day`, where it is still `entry`: a regular file of the server
    /// with one link, the same identity and the same size.
    fn delete(&mut self, day: Day, entry: Entry) -> Deleted {
        let (Some(dir), Some(name)) = (self.dir.as_ref(), day.name()) else {
            return Deleted::Moved;
        };
        #[cfg(test)]
        self.hooks.before_delete(&name);
        let stat = match retried(|| rustix::fs::statat(&dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW)) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Deleted::Moved,
            Err(errno) => return Deleted::Failed(errno),
        };
        if Checked::file(Facts::of(&stat), self.me()).is_err() || Entry::of(&stat) != entry {
            return Deleted::Moved;
        }
        #[cfg(test)]
        if let Some(errno) = self.hooks.unlink_fails() {
            return Deleted::Failed(errno);
        }
        if let Err(errno) = retried(|| rustix::fs::unlinkat(&dir.fd, &name, AtFlags::empty())) {
            return Deleted::Failed(errno);
        }
        self.counts.deleted.fetch_add(1, Ordering::Relaxed);
        if let Some(files) = self.room.files.as_mut() {
            files.by_day.remove(&day);
            match files.total.checked_sub(entry.size) {
                Some(total) => files.total = total,
                None => self.room.files = None,
            }
        }
        Deleted::Gone
    }

    /// Delete the oldest managed files other than the file of `day` and the file of the clock's
    /// day until `needed` more octets fit the cap, or say why they cannot. The order of age is the
    /// order of the names. Where the kept files and `needed` alone are past the cap, nothing is
    /// deleted, because no deletion would make room (decision 540). The clock's day is kept too,
    /// for new limits after the clock stepped back (review LC10-002).
    fn make_room(&mut self, day: Day, needed: u64) -> Option<Stop> {
        let today = self.today.day();
        let kept = |old: Day| old == day || old == today;
        let mut looked_again = false;
        loop {
            let files = self.room.files.as_ref()?;
            let bytes = self.room.limits.bytes;
            if files
                .total
                .checked_add(needed)
                .is_some_and(|total| total <= bytes)
            {
                return None;
            }
            let own = files
                .by_day
                .iter()
                .filter(|(old, _)| kept(**old))
                .try_fold(needed, |sum, (_, entry)| sum.checked_add(entry.size));
            let fits_alone = own.is_some_and(|total| total <= bytes);
            let oldest = files
                .by_day
                .iter()
                .find(|(old, _)| !kept(**old))
                .map(|(old, entry)| (*old, *entry));
            let (Some((old, entry)), true) = (oldest, fits_alone) else {
                self.room.capped = Some((day, Stop::Cap));
                return Some(Stop::Cap);
            };
            match self.delete(old, entry) {
                Deleted::Gone => {}
                Deleted::Moved if !looked_again => {
                    looked_again = true;
                    self.inventory();
                }
                Deleted::Moved | Deleted::Failed(_) => {
                    self.room.capped = Some((day, Stop::Delete));
                    self.inventory();
                    return Some(Stop::Delete);
                }
            }
        }
    }

    /// Whether a write of `needed` octets to the file of `day` can go: the sizes are known, and
    /// the cap holds once older files are deleted. A refusal counts the line as `full`.
    pub(super) fn admit(&mut self, day: Day, needed: u64) -> bool {
        if self.room_for(day, needed).is_none() {
            return true;
        }
        self.counts.full.fetch_add(1, Ordering::Relaxed);
        false
    }

    fn room_for(&mut self, day: Day, needed: u64) -> Option<Stop> {
        match self.room.capped {
            Some((capped, stop)) if capped == day => return Some(stop),
            Some(_) => self.room.capped = None,
            None => {}
        }
        if self.room.files.is_none() {
            self.inventory();
            if self.room.files.is_none() {
                return Some(Stop::Sizes);
            }
        }
        if let Some(stop) = self.make_room(day, needed) {
            return Some(stop);
        }
        self.room.files.is_none().then_some(Stop::Sizes)
    }

    /// Count the octets of a write to the file of `day` from the size that `fstat` of the held file
    /// gives, so a cut write counts what went in, and the total moves by the difference (review
    /// LC10-P-007).
    pub(super) fn account(&mut self, day: Day, written: bool) {
        let Some((_, out)) = self.held.as_ref() else {
            return;
        };
        #[cfg(test)]
        let stat = match self.hooks.fstat_fails() {
            true => Err(Errno::IO),
            false => rustix::fs::fstat(&out.sink.fd),
        };
        #[cfg(not(test))]
        let stat = rustix::fs::fstat(&out.sink.fd);
        let now = stat.ok().map(|stat| Entry::of(&stat));
        let old = self
            .room
            .files
            .as_ref()
            .map(|files| files.by_day.get(&day).map_or(0, |entry| entry.size));
        // Any octet that went in, a line end of a repair or a part of a line, makes the day a day
        // of this run (review LC10-P-009). Where no size says whether a failed write appended,
        // the day counts as one of this run, so its file stays (review LC10-001).
        let appended = written
            || match (now, old) {
                (Some(now), Some(old)) => now.size > old,
                _ => true,
            };
        if appended {
            let at = self.today.since();
            self.room.written_by_run.insert(day, at);
        }
        let counted = now.zip(self.room.files.as_ref()).and_then(|(now, files)| {
            let total = files
                .total
                .checked_sub(old.unwrap_or(0))?
                .checked_add(now.size)?;
            Some((now, total))
        });
        match (counted, self.room.files.as_mut()) {
            (Some((now, total)), Some(files)) => {
                files.by_day.insert(day, now);
                files.total = total;
            }
            _ => self.room.files = None,
        }
    }

    /// New limits apply at once: the inventory, the prune by days, and the cap, before any line
    /// (review LC10-P-006).
    pub(super) fn set_limits(&mut self, limits: Limits) {
        self.room.limits = limits;
        self.room.capped = None;
        if self.dir.is_none() {
            return;
        }
        let today = self.today.day();
        self.inventory();
        self.prune(today);
        let held = self.held.as_ref().map_or(today, |(day, _)| *day);
        // A file of the day alone past the cap stops the day, which `make_room` records.
        let _ = self.make_room(held, 0);
    }
}
