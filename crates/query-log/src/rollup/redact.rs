//! What a redaction asks of the rollups: the early seal of the open hour, the hour that still needs
//! one, the share of early seals of a day, and a purge of the keys of a column from memory and from
//! a month file.
//!
//! An early seal holds the questions of the open hour so far, and the hour stays open: its next
//! seal holds what comes after. A day takes [`EARLY_SEALS_A_DAY`] early seals at most, counted by
//! the UTC day of the hour that each seals, from the month files and from the run. An hour that
//! counted no question since its last seal takes no early seal: that seal holds it already.
//!
//! A purge takes the keys of its columns out of the open hour, the next hour, the lists that a
//! close that waits holds, and the hourly lists in memory. While it runs, no daily lists are
//! written. A month file is written again by form 2 with the keys out of its daily lists, under the
//! hold that keeps a backup out, which the caller takes before the read: the read, the write and
//! the rename are one call on the thread of the writer, so no seal and no mark of the rollups comes
//! in between. Where the file holds a valid frame past the end that the rollups know, the rewrite
//! purges nothing and memory keeps its keys: the rollups open their file again at its new end,
//! under the same hold, and the rewrite goes again. That open can repair a torn tail.

use crate::Column;
use crate::durable::{BackupsOut, Tree};
use crate::frame::{self, Before, Body, Kind, Mark, Position, Unwritable};

use super::close::{Closed, Log, Owing, Rollups};
use super::count::Plan;
use super::lists::{DayHours, OwnedLists, daily_body};
use super::month::{MonthError, MonthRead, read_month};
use super::room::MonthRoom;
use super::{day_of, hour_of};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::redact";

/// The most early seals of one UTC day.
pub const EARLY_SEALS_A_DAY: u8 = 8;

/// The past UTC days whose daily lists are not written yet: how many, the first of them, and
/// whether the rollups hold them back for a purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListsOwed {
    /// The count of the days.
    pub days: u32,
    /// The first of them, as the time of the start of its UTC day, in milliseconds.
    pub first_day: i64,
    /// A purge of a redaction holds them back: [`Rollups::holds_lists`].
    pub held: bool,
}

/// An hour that counted questions since its last seal, and the last position that the rollups
/// counted: a seal of that hour must cover it before a redaction clears a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    pub hour: i64,
    pub covers: Option<Position>,
}

/// The early seals of the day of the open hour are used: the hour seals at its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the early seals of the day are used")]
pub struct NoShare;

/// A seal waits for its commit: it holds what the hours held before a purge, so it goes first,
/// and the purge waits for the next close.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a seal waits, and goes before the purge")]
pub struct SealWaits;

/// What a rewrite of a month file did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewritten {
    /// The file holds no key of the columns.
    Done,
    /// The file holds a valid frame past the end that the rollups know: nothing is written, the
    /// file of the rollups opens again at its new end, and the rewrite goes again.
    Grew,
    /// The store holds no such file.
    Gone,
    /// The file holds a frame of a later version: this build passes it over, and a later step
    /// deletes it.
    Later,
    /// The scan of the file ran out of its budget: no build can read it in full, so its keys
    /// cannot be cleared, and the caller deletes it.
    Damaged,
}

impl Rewritten {
    /// What the read of a month file says before its rewrite: none where it can be written again.
    const fn of(read: &MonthRead) -> Option<Self> {
        match (read.later, read.unknown) {
            (true, _) => Some(Self::Later),
            (false, true) => Some(Self::Damaged),
            (false, false) => None,
        }
    }
}

impl Rollups {
    /// The open hour, where it counted a question since its last seal, with the last position
    /// that the rollups counted.
    #[must_use]
    pub fn seal_due(&self) -> Option<Due> {
        let open = self.counting.open();
        (!open.is_empty()).then(|| Due {
            hour: open.start(),
            covers: self.counting.covers(),
        })
    }

    /// The last hour that holds a question the rollups counted, with no position: only the
    /// ordinary close of that hour covers it, and that close seals each hour before it too. It is
    /// the next hour where that hour counted a question, as a question of the next hour that came
    /// before the clock passed into it, else the open hour where it counted one.
    #[must_use]
    pub fn seal_due_whole(&self) -> Option<Due> {
        let next = self.counting.next();
        let open = self.counting.open();
        let hour = match (next.is_empty(), open.is_empty()) {
            (false, _) => next.start(),
            (true, false) => open.start(),
            (true, true) => return None,
        };
        Some(Due { hour, covers: None })
    }

    /// Whether a seal of the hour of `due` that the rollups committed covers its position: its
    /// early seal, or the seal that ended it.
    #[must_use]
    pub fn sealed_through(&self, due: Due) -> bool {
        let open = self.counting.open().start();
        open > due.hour
            || (open == due.hour && due.covers.is_some() && self.early_covers >= due.covers)
    }

    /// The early seals that the UTC day of `hour` still takes.
    #[must_use]
    pub fn share_left(&self, hour: i64) -> u8 {
        let used = self.early_days.get(&day_of(hour)).copied().unwrap_or(0);
        EARLY_SEALS_A_DAY.saturating_sub(used)
    }

    /// Seal the open hour early at `now`, where it counted a question since its last seal. The
    /// hours before the hour of the clock close first, and a seal that waits goes first, as at
    /// any close.
    ///
    /// # Errors
    ///
    /// [`NoShare`] where the day of the open hour took its early seals: nothing is sealed early.
    pub fn close_early(&mut self, log: &mut dyn Log, now: i64) -> Result<Closed, NoShare> {
        let closed = self.close_to(log, now, hour_of(now));
        if closed != Closed::Done {
            return Ok(closed);
        }
        let open = self.counting.open();
        if open.is_empty() {
            return Ok(Closed::Done);
        }
        let start = open.start();
        if self.share_left(start) == 0 {
            return Err(NoShare);
        }
        match self.seal(log, now, Plan::Hour(start), true) {
            Ok(()) => {
                self.forget_all(log);
                Ok(Closed::Done)
            }
            Err(closed) => {
                if matches!(closed, Closed::Waits(_)) {
                    self.waiting = Some(start);
                }
                Ok(closed)
            }
        }
    }

    /// Take the keys of `columns` out of the open hour, the next hour, the lists that a close
    /// that waits holds, and the hourly lists in memory, and hold the daily lists until
    /// [`Self::purged`]. A purge of the clients marks the next seal of each of the two hours.
    ///
    /// # Errors
    ///
    /// [`SealWaits`] where a seal waits for its commit: it goes again as it is, so its flags and
    /// its frame in doubt stay true, and nothing is purged. A close that ends it comes first.
    pub fn purge(&mut self, columns: &[Column]) -> Result<(), SealWaits> {
        if self.pending.is_some() {
            return Err(SealWaits);
        }
        self.purging = true;
        for column in columns {
            self.counting.open_mut().purge(*column);
            self.counting.next_mut().purge(*column);
            if let Some((_, _, lists)) = &mut self.lists {
                lists.purge(*column);
            }
            for (_, lists) in self.hourly.values_mut() {
                lists.purge(*column);
            }
        }
        if columns.contains(&Column::Client) {
            self.purged_hours.insert(self.counting.open().start());
            self.purged_hours.insert(self.counting.next().start());
        }
        Ok(())
    }

    /// The months whose file holds a frame that its open wrote again, which waits as settled for
    /// the append that takes it.
    #[cfg(test)]
    pub(crate) fn settled_months(&self) -> Vec<(i32, u8)> {
        self.settled.keys().copied().collect()
    }

    /// Whether a purge runs, and holds the daily lists.
    #[must_use]
    pub const fn purging(&self) -> bool {
        self.purging
    }

    /// Whether the daily lists are held back: a purge runs, or in memory mode the hold of the
    /// current job of a purge stands, as the writer last gave it. No pass over the owed days writes
    /// a list meanwhile.
    #[must_use]
    pub const fn holds_lists(&self) -> bool {
        self.purging || self.hold.current
    }

    /// The past days that owe their daily lists, where any: the days from the first day of the
    /// stats to the day before the open hour, the range that a pass over the owed days writes. A
    /// debt of an older day goes at the next pass with no lists, so it does not count.
    #[must_use]
    pub fn owed_lists(&self) -> Option<ListsOwed> {
        let today = day_of(self.counting.open().start());
        let mut days = self
            .owed
            .range(self.first_day()..today)
            .map(|(day, _)| *day);
        let first_day = days.next()?;
        let rest = days.count();
        Some(ListsOwed {
            days: u32::try_from(rest.saturating_add(1)).unwrap_or(u32::MAX),
            first_day,
            held: self.holds_lists(),
        })
    }

    /// The purge ended: the daily lists that wait are written. What the write came to.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn purged(&mut self, tree: &Tree) -> Owing {
        self.purged_under(tree, None)
    }

    /// [`Self::purged`], where the caller holds `out`, the hold that keeps a backup out: a month
    /// file that opens for the daily lists repairs its torn tail under it. Where a seal waits for
    /// its commit, or frames of the start wait for their count, the purge stays and nothing is
    /// written: [`Owing::Waits`]. Else the purge ends, and the days that wait are written.
    pub fn purged_under(&mut self, tree: &Tree, out: Option<&BackupsOut>) -> Owing {
        if self.pending.is_some() || self.replay.is_some() {
            return Owing::Waits;
        }
        self.purging = false;
        self.write_owed(tree, out)
    }

    /// Write the month file of `month` again with the keys of `columns` out of its daily lists,
    /// under `out`, which the caller took before this read, and close the file of the rollups.
    /// The frames of the month that memory holds for a write in doubt lose those keys too.
    ///
    /// The open file of the month syncs first. A sync that fails closes it, as at an append, and
    /// the read of the disk then rules: a frame that does not read and a torn tail are left out
    /// of the new file. Where the file holds a valid frame past the end that the rollups know,
    /// the rewrite purges nothing and memory keeps its keys: the file closes and opens again at
    /// its new end under `out`, and the caller tries again at its next tick. That open can repair
    /// a torn tail by form 2 and mark the month. A rewrite holds the writer for the read and the
    /// write of one month file.
    ///
    /// A file of a later version gives [`Rewritten::Later`], and one past the budget of its scan
    /// [`Rewritten::Damaged`]: neither is written, and the file of the rollups closes.
    ///
    /// # Errors
    ///
    /// A frame in memory that does not read, or a step of the rewrite that failed. The old file
    /// stays until the rename, and the file of the rollups closes.
    pub fn rewrite_month(
        &mut self,
        tree: &Tree,
        out: &BackupsOut,
        month: (i32, u8),
        columns: &[Column],
    ) -> Result<Rewritten, MonthError> {
        let known = match self.months.get_mut(&month) {
            Some(file) => match file.sync() {
                Ok(()) => Some(file.written_end()),
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, "a month file did not sync before its purge, and closes");
                    self.close_month(month);
                    None
                }
            },
            None => None,
        };
        let Some(read) = read_month(tree, month.0, month.1)? else {
            self.close_month(month);
            self.purge_held(month, columns)?;
            return Ok(Rewritten::Gone);
        };
        if let Some(kept) = Rewritten::of(&read) {
            self.close_month(month);
            return Ok(kept);
        }
        if known.is_some_and(|known| read.valid_end() > known) {
            tracing::warn!(target: TARGET, path = read.path, "a month file holds a frame that the rollups did not write, and its purge goes again");
            self.close_month(month);
            if let Err(error) = self.open_under(tree, month, Some(out)) {
                tracing::warn!(target: TARGET, %error, "a month file did not open again after it grew");
            }
            return Ok(Rewritten::Grew);
        }
        self.close_month(month);
        if self.fits_rewrite(tree, out, month, read.valid_end())? {
            // The prune by room took the target, in the order of the names: a whole purge.
            self.purge_held(month, columns)?;
            return Ok(Rewritten::Gone);
        }
        rewrite_purged(tree, out, &read, columns, self.room.as_deref())?;
        self.purge_held(month, columns)?;
        Ok(Rewritten::Done)
    }

    /// Close the file of `month`, where it is open, and keep its frame in doubt for the next open.
    fn close_month(&mut self, month: (i32, u8)) {
        if let Some(frame) = self
            .months
            .remove(&month)
            .and_then(|file| file.in_doubt().map(<[u8]>::to_vec))
        {
            self.doubt.insert(month, frame);
        }
    }

    /// Take the keys of `columns` out of the frames of `month` that memory holds for a write in
    /// doubt and for the append that takes a frame written again.
    ///
    /// # Errors
    ///
    /// A daily lists frame that cannot be written again.
    fn purge_held(&mut self, month: (i32, u8), columns: &[Column]) -> Result<(), Unwritable> {
        // A frame in memory that does not read matches no valid frame of a file, so it goes.
        if let Some(frame) = self.doubt.remove(&month)
            && let Some(frame) = purged_frame(&frame, columns)?
        {
            self.doubt.insert(month, frame);
        }
        if let Some((number, frame)) = self.settled.remove(&month)
            && let Some(frame) = purged_frame(&frame, columns)?
        {
            self.settled.insert(month, (number, frame));
        }
        Ok(())
    }
}

/// Write the month file of `month` of `tree` again by form 2, under `out`, with the keys of
/// `columns` out of its daily lists, where no rollups run in this process: no file of them is open,
/// so nothing syncs first and the file cannot grow under the read. What the rewrite did, as
/// [`Rollups::rewrite_month`] says.
///
/// # Errors
///
/// A read or a step of the rewrite that failed. The old file stays until the rename.
pub fn rewrite_alone(
    tree: &Tree,
    out: &BackupsOut,
    month: (i32, u8),
    columns: &[Column],
    room: Option<&mut AloneRoom<'_>>,
) -> Result<Rewritten, MonthError> {
    let Some(read) = read_month(tree, month.0, month.1)? else {
        return Ok(Rewritten::Gone);
    };
    if let Some(kept) = Rewritten::of(&read) {
        return Ok(kept);
    }
    let mut room = room;
    if let Some(alone) = room.as_deref_mut()
        && fits_alone(tree, out, alone, month, read.valid_end())?
    {
        return Ok(Rewritten::Gone);
    }
    rewrite_purged(tree, out, &read, columns, room.map(|alone| alone.room))?;
    Ok(Rewritten::Done)
}

/// The room of [`rewrite_alone`] in memory mode, with the rollups off.
#[derive(Debug)]
pub struct AloneRoom<'a> {
    /// The account of the month files.
    pub room: &'a MonthRoom,
    /// The file of the newest seal that the writer keeps: the prune by room never takes it.
    pub newest: Option<(i32, u8)>,
    /// The oldest month file that is kept after a prune by room of the rewrite, where one ran.
    pub kept_from: Option<(i32, u8)>,
}

/// The check of the room of [`rewrite_alone`] in memory mode, with the rollups off: as
/// [`Rollups::fits_rewrite`], where the only other protected file is the file of the newest seal
/// that the writer keeps. A target other than that file is an old target. Whether the prune by
/// room took the target. Each prune sets the oldest month file that is kept.
///
/// # Errors
///
/// A refusal, or a measure or a delete that failed.
fn fits_alone(
    tree: &Tree,
    out: &BackupsOut,
    alone: &mut AloneRoom<'_>,
    month: (i32, u8),
    valid: u64,
) -> Result<bool, MonthError> {
    let (room, newest) = (alone.room, alone.newest);
    let path = super::month_path(month.0, month.1);
    let old = newest != Some(month);
    let protected: std::collections::BTreeSet<(i32, u8)> = newest.into_iter().collect();
    let charge = room.rewrite_charge(valid);
    loop {
        let measure = room.measure(tree)?;
        if !measure.files.contains_key(&month) {
            return Ok(true);
        }
        let after: Vec<u64> = newest
            .filter(|newest| *newest > month)
            .and_then(|newest| measure.files.get(&newest).map(|sizes| sizes.len))
            .into_iter()
            .collect();
        let fits = room
            .rewrite_fits(&path, &measure, charge)
            .and_then(|()| match old {
                true => room.old_target_fits(&path, &measure, room.reserve(&after, false)),
                false => Ok(()),
            });
        let Err(refused) = fits else {
            room.charge(&path, charge);
            return Ok(false);
        };
        let strays: Vec<String> = measure.news.keys().cloned().collect();
        if !strays.is_empty() {
            for stray in &strays {
                tree.remove(out, stray)?;
                tracing::info!(target: TARGET, path = stray, "a stray .new of the rollups went for room");
            }
            continue;
        }
        let Some(oldest) = super::room::oldest_outside(&measure, &protected) else {
            return Err(refused);
        };
        let gone = super::month_path(oldest.0, oldest.1);
        room.retire(tree, &gone)?;
        room.retire(tree, &format!("{gone}{}", crate::durable::NEW))?;
        tree.remove(out, &format!("{gone}{}", crate::durable::NEW))?;
        tree.remove(out, &gone)?;
        tracing::info!(target: TARGET, path = gone, "the oldest month file of the rollups went for room");
        alone.kept_from = super::room::months_held(tree)
            .ok()
            .and_then(|months| months.first().copied());
    }
}

/// Write the month file of `read` again by form 2, under `out`, with the keys of `columns` out of
/// its daily lists, each valid frame at its number. A frame that does not read and a torn tail are
/// left out, and then the file holds one mark of the whole month in place of the marks of its
/// days, as a repair writes it.
///
/// # Errors
///
/// A file of a later version or past the budget of its scan, or a step of the rewrite that failed.
pub(super) fn rewrite_purged(
    tree: &Tree,
    out: &BackupsOut,
    read: &MonthRead,
    columns: &[Column],
    room: Option<&MonthRoom>,
) -> Result<(), MonthError> {
    if read.later || read.unknown {
        return Err(MonthError::Kept(
            read.path.clone(),
            "it holds frames that this build does not know",
        ));
    }
    let whole_month = read.month_marked || read.damaged || read.torn;
    let mut rewrite = tree.rewrite(&read.path)?;
    let mut month_mark = false;
    for (bytes, kind) in read.valid_frames() {
        let mut bytes = bytes.to_vec();
        match kind {
            Kind::Mark if whole_month => {
                let mut unpacked = Vec::new();
                match frame::read(&bytes, 0, Before::default(), &mut unpacked) {
                    Ok(frame::Read::Valid {
                        body: Body::Mark(Mark::Month { .. }),
                        ..
                    }) if !month_mark => month_mark = true,
                    _ => continue,
                }
            }
            Kind::DailyLists => match purged_frame(&bytes, columns)? {
                Some(purged) => bytes = purged,
                None => continue,
            },
            _ => {}
        }
        rewrite.write(&bytes)?;
    }
    if whole_month && !month_mark {
        let mark = Body::Mark(Mark::Month {
            year: read.year,
            month: read.month,
        });
        rewrite.write(&frame::write(read.next_number, &mark)?)?;
    }
    // The old file is retired before the rename over it, so its blocks count while a reader
    // still holds it.
    if let Some(room) = room {
        room.retire(tree, &read.path)?;
    }
    rewrite.finish(out)?;
    Ok(())
}

/// `frame` with the keys of `columns` out, where it is a daily lists frame, written again with its
/// number. Every other frame comes back as it is, and a frame that does not read as none.
///
/// # Errors
///
/// A daily lists frame that cannot be written again.
fn purged_frame(frame: &[u8], columns: &[Column]) -> Result<Option<Vec<u8>>, Unwritable> {
    let mut unpacked = Vec::new();
    let Ok(read) = frame::read(frame, 0, Before::default(), &mut unpacked) else {
        return Ok(None);
    };
    let frame::Read::Valid {
        header,
        body: Body::DailyLists(daily),
    } = read
    else {
        return Ok(Some(frame.to_vec()));
    };
    let mut lists = OwnedLists::of(&daily.lists);
    for column in columns {
        lists.purge(*column);
    }
    // The masks of the hours that named a key follow the lists: a purged list names none, as the
    // daily lists of a day written after the purge would say.
    let mut named = daily.named;
    for column in columns {
        match column {
            Column::Name => {
                named[0] = 0;
                named[2] = 0;
            }
            Column::Client => named[1] = 0,
        }
    }
    let hours = DayHours {
        missing: daily.missing,
        named,
        origin: daily.origin,
    };
    frame::write(header.number, &daily_body(daily.day, hours, &lists)).map(Some)
}
