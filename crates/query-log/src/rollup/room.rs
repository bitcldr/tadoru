//! The account of the month files of the rollups in memory mode: the half of the room that they
//! take, H octets, and the checks that keep them within it.
//!
//! Nothing is cached. Each check measures U again: it lists `rollups/` through the held root of
//! the tree, which every write goes through, and each file counts its blocks once, by its device and inode, also where it has two names. A file that this process
//! renamed over or unlinked while a reader still holds it keeps its blocks, so before each such
//! step the caller retires the file. A retired file counts while this process holds it, or where
//! the check of that fails. It counts once while its name is still listed, as after a failed
//! unlink or rename. A charge stands for one `.new` name while that name is listed, and adds the
//! part of the charge that the blocks of its file do not cover yet.
//!
//! The terms, with the page p of the file system:
//!
//! - `up(x)`: x rounded up to whole pages.
//! - m: `up(MARK_BYTES)`, one mark. W: `up(SEAL_BYTES)`, the largest seal.
//! - `rc(len)`: `up(len + MARK_BYTES) + p`, the room of one rewrite of a file of `len` octets,
//!   which can add a month mark, with a page of slack.
//! - R: the larger of the floor of 8 MiB and the largest `rc`, plus m for each file.
//! - g: the pages that an append adds to its file.
//! - D and M: the days and the months that the marks of one try of the window can take.
//! - K: the hold of one purge, for the seals and the marks of one try of its window.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::sync::{Mutex, PoisonError};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::durable::{DurableError, NEW, Step, Tree};

use super::count::{LATER_MARK_DAYS, TRY_DAYS};
use super::month::{FOLDER, MonthError, parse_month};

/// The largest mark frame that a read takes. The catalog keeps the same bound, and a test holds
/// this copy to it.
pub(crate) const MARK_BYTES: u64 = 1 << 10;

/// The largest seal frame that a read takes. The catalog keeps the same bound, and a test holds
/// this copy to it.
pub(crate) const SEAL_BYTES: u64 = 40_192;

/// The least reserve for the rewrites of a purge.
pub(crate) const RESERVE_FLOOR: u64 = 8 << 20;

/// The most new seals that one close writes.
const CLOSE_SEALS: u64 = 3;

/// The seals that one try of the window of a purge can write: two closes in each flush of its
/// drain, each of [`CLOSE_SEALS`] at most, the close of the end of the window, and the early seal.
pub(crate) const fn window_seals(flushes: u64) -> u64 {
    2 * CLOSE_SEALS * flushes + CLOSE_SEALS + 1
}

/// D, the days that the marks of one try of the window can take: the mark range of a close, from
/// the first day of the stats to [`LATER_MARK_DAYS`] after the day of the open hour, which moves
/// on by [`TRY_DAYS`] at most in one try.
pub(crate) const fn mark_days(stats_days: u32) -> u64 {
    stats_days as u64 + 1 + TRY_DAYS as u64 + LATER_MARK_DAYS as u64
}

/// M, the most months that a range of `days` days in a row touches, for the month marks.
pub(crate) const fn mark_months(days: u64) -> u64 {
    days.div_ceil(28) + 1
}

/// The account of the month files of one tree in memory.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "no write checks the account until it is turned on"
    )
)]
#[derive(Debug)]
pub(crate) struct MonthRoom {
    half: u64,
    page: u64,
    book: Mutex<Book>,
}

#[derive(Debug, Default)]
struct Book {
    /// The files that this process renamed over or unlinked, by their device and inode, with their
    /// blocks.
    retired: Vec<((u64, u64), u64)>,
    /// The charge that stands for each `.new` name.
    charges: BTreeMap<String, u64>,
}

/// One measure of the month files.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "no write checks the account until it is turned on"
    )
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Measure {
    /// U: the octets that the files, the retired files and the charges take.
    pub(crate) used: u64,
    /// The length and the blocks of each month file, by its month.
    pub(crate) files: BTreeMap<(i32, u8), Sizes>,
    /// What each listed `.new` name adds to U: the blocks of its file, where they count, and the
    /// rest of its charge.
    pub(crate) news: BTreeMap<String, u64>,
}

/// The length and the blocks of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sizes {
    pub(crate) len: u64,
    pub(crate) blocks: u64,
}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "no write checks the account until it is turned on"
    )
)]
impl MonthRoom {
    /// The account of a half of `half` octets on a file system of pages of `page` octets.
    pub(crate) fn new(half: u64, page: u64) -> Self {
        Self {
            half,
            page: page.max(1),
            book: Mutex::new(Book::default()),
        }
    }

    pub(crate) const fn half(&self) -> u64 {
        self.half
    }

    /// `bytes` rounded up to whole pages.
    pub(crate) const fn up(&self, bytes: u64) -> u64 {
        bytes.div_ceil(self.page).saturating_mul(self.page)
    }

    /// m, the room of one mark.
    pub(crate) const fn mark(&self) -> u64 {
        self.up(MARK_BYTES)
    }

    /// W, the room of the largest seal.
    pub(crate) const fn seal(&self) -> u64 {
        self.up(SEAL_BYTES)
    }

    /// `rc(len)` of a file of `len` octets, and the charge c of a rewrite of `len` valid octets.
    pub(crate) const fn rewrite_charge(&self, len: u64) -> u64 {
        self.up(len.saturating_add(MARK_BYTES))
            .saturating_add(self.page)
    }

    /// R over the files of the lengths `lens`, with the floor where `floor` holds. With no floor
    /// and no file it is 0.
    pub(crate) fn reserve(&self, lens: &[u64], floor: bool) -> u64 {
        let largest = lens
            .iter()
            .map(|len| self.rewrite_charge(*len))
            .max()
            .unwrap_or(0);
        let floor = if floor { RESERVE_FLOOR } else { 0 };
        let count = u64::try_from(lens.len()).unwrap_or(u64::MAX);
        largest
            .max(floor)
            .saturating_add(count.saturating_mul(self.mark()))
    }

    /// g, the pages that an append of `frame` octets at the end `end` of a file of `blocks`
    /// octets of blocks adds.
    pub(crate) const fn growth(&self, end: u64, frame: u64, blocks: u64) -> u64 {
        self.up(end.saturating_add(frame)).saturating_sub(blocks)
    }

    /// K, the hold of one purge: W for each seal of one try of its window and for the seal that
    /// waits, and m for each mark of a day and of a month that the window can write, with
    /// `stats_days` days of the stats.
    pub(crate) fn hold(&self, flushes: u64, stats_days: u32) -> u64 {
        let days = mark_days(stats_days);
        let months = mark_months(days);
        let seals = window_seals(flushes) + 1;
        seals
            .saturating_mul(self.seal())
            .saturating_add((days + months).saturating_mul(self.mark()))
    }

    /// Refuse a write to `path` where the account would take `total` octets, past the half.
    fn within(&self, path: &str, total: u64) -> Result<(), MonthError> {
        match total <= self.half {
            true => Ok(()),
            false => Err(MonthError::NoRoom {
                path: path.to_owned(),
                need: total - self.half,
                half: self.half,
            }),
        }
    }

    /// The check of an append: `U + g + R' + J <= H`.
    ///
    /// # Errors
    ///
    /// [`MonthError::NoRoom`] where it does not fit.
    pub(crate) fn append_fits(
        &self,
        path: &str,
        measure: &Measure,
        growth: u64,
        reserve_after: u64,
        held: u64,
    ) -> Result<(), MonthError> {
        let total = measure
            .used
            .saturating_add(growth)
            .saturating_add(reserve_after)
            .saturating_add(held);
        self.within(path, total)
    }

    /// The check of a rewrite of `path` with the charge `charge`: `U - S(name) + c <= H`, where
    /// S is what the `.new` of `path` adds now.
    ///
    /// # Errors
    ///
    /// [`MonthError::NoRoom`] where it does not fit.
    pub(crate) fn rewrite_fits(
        &self,
        path: &str,
        measure: &Measure,
        charge: u64,
    ) -> Result<(), MonthError> {
        let standing = measure
            .news
            .get(&format!("{path}{NEW}"))
            .copied()
            .unwrap_or(0);
        let total = measure.used.saturating_sub(standing).saturating_add(charge);
        self.within(path, total)
    }

    /// The check of the rewrite of an old target: `U + m + Rp' <= H`, where Rp' is R with no
    /// floor over the files that the purge still writes again.
    ///
    /// # Errors
    ///
    /// [`MonthError::NoRoom`] where it does not fit.
    pub(crate) fn old_target_fits(
        &self,
        path: &str,
        measure: &Measure,
        reserve_after: u64,
    ) -> Result<(), MonthError> {
        let total = measure
            .used
            .saturating_add(self.mark())
            .saturating_add(reserve_after);
        self.within(path, total)
    }

    /// The admission of a purge: `P + k * K + R* <= H`, where P is what the protected files take,
    /// k the purges whose hold stands with it, and R* their reserve.
    pub(crate) fn admits(&self, protected: u64, holds: u64, hold: u64, reserve: u64) -> bool {
        protected
            .saturating_add(holds.saturating_mul(hold))
            .saturating_add(reserve)
            <= self.half
    }

    /// Record the file at `path`, before this process renames over it or unlinks it, so that its
    /// blocks count while a reader holds it. A file that is not there records nothing.
    ///
    /// # Errors
    ///
    /// A folder that the read does not trust, or a list or a stat that failed.
    pub(crate) fn retire(&self, tree: &Tree, path: &str) -> Result<(), DurableError> {
        if let Some(stat) = stat_of(tree, path)? {
            let record = (
                crate::retention::identity(&stat),
                crate::retention::blocks(&stat),
            );
            self.book().retired.push(record);
        }
        Ok(())
    }

    /// Place the charge `charge` for the `.new` of `path`, in place of one that stands, as a retry
    /// of its rewrite takes it over.
    pub(crate) fn charge(&self, path: &str, charge: u64) {
        self.book().charges.insert(format!("{path}{NEW}"), charge);
    }

    /// Measure U: each listed file once, each retired file that is not listed and that this
    /// process still holds, and the rest of each charge whose `.new` is listed. A retired file
    /// that is listed or no longer held, and a charge whose name is gone, leave the book.
    ///
    /// # Errors
    ///
    /// A folder that the read does not trust, or a list or a stat that failed.
    pub(crate) fn measure(&self, tree: &Tree) -> Result<Measure, DurableError> {
        let found = files_of(tree)?;
        let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut blocks_of: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
        let mut files = BTreeMap::new();
        let mut used: u64 = 0;
        for (path, stat) in &found {
            let blocks = crate::retention::blocks(stat);
            let counted = match seen.insert(crate::retention::identity(stat)) {
                true => blocks,
                false => 0,
            };
            used = used.saturating_add(counted);
            blocks_of.insert(path.as_str(), (blocks, counted));
            let name = path
                .strip_prefix(FOLDER)
                .and_then(|rest| rest.strip_prefix('/'));
            if let Some(month) = name.and_then(parse_month) {
                let len = u64::try_from(stat.st_size).unwrap_or(0);
                files.insert(month, Sizes { len, blocks });
            }
        }
        let mut book = self.book();
        book.retired.retain(|(identity, _)| {
            !seen.contains(identity) && crate::open::process_holds(*identity).unwrap_or(true)
        });
        let mut retired: BTreeSet<(u64, u64)> = BTreeSet::new();
        for (identity, blocks) in &book.retired {
            if retired.insert(*identity) {
                used = used.saturating_add(*blocks);
            }
        }
        book.charges
            .retain(|name, _| blocks_of.contains_key(name.as_str()));
        let mut news = BTreeMap::new();
        for (path, (blocks, counted)) in &blocks_of {
            if !path.ends_with(NEW) {
                continue;
            }
            let rest = book
                .charges
                .get(*path)
                .map_or(0, |charge| charge.saturating_sub(*blocks));
            used = used.saturating_add(rest);
            news.insert((*path).to_owned(), counted.saturating_add(rest));
        }
        Ok(Measure { used, files, news })
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The folder of the month files, opened through the held root of `tree` and never through a
/// link. None where it is missing.
fn folder(tree: &Tree) -> Result<Option<OwnedFd>, DurableError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat(tree.root_fd(), FOLDER, flags, Mode::empty()) {
        Ok(opened) => Ok(Some(opened)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(failed(tree, FOLDER, Step::Open, errno)),
    }
}

fn failed(tree: &Tree, path: &str, step: Step, errno: Errno) -> DurableError {
    DurableError::Failed {
        path: tree.path().join(path),
        step,
        source: errno.into(),
    }
}

/// Each regular file of the folder of the month files, by its path below the root, with its
/// stat, through the held root of `tree`. A name that is not UTF-8 takes a path that no op can
/// name: a NUL, then its bytes in hex. Empty where the folder is missing.
fn files_of(tree: &Tree) -> Result<Vec<(String, rustix::fs::Stat)>, DurableError> {
    let Some(at) = folder(tree)? else {
        return Ok(Vec::new());
    };
    let copy = at.try_clone().map_err(|error| {
        failed(
            tree,
            FOLDER,
            Step::Open,
            Errno::from_io_error(&error).unwrap_or(Errno::IO),
        )
    })?;
    let listed =
        rustix::fs::Dir::new(copy).map_err(|errno| failed(tree, FOLDER, Step::Open, errno))?;
    let mut found = Vec::new();
    for entry in listed {
        let entry = entry.map_err(|errno| failed(tree, FOLDER, Step::Open, errno))?;
        let raw = entry.file_name();
        if matches!(raw.to_bytes(), b"." | b"..") {
            continue;
        }
        let name = match raw.to_str() {
            Ok(name) => name.to_owned(),
            Err(_) => {
                let hex: String = raw
                    .to_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                format!("\0{hex}")
            }
        };
        let path = format!("{FOLDER}/{name}");
        match rustix::fs::statat(&at, raw, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                found.push((path, stat));
            }
            Ok(_) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(failed(tree, &path, Step::Stat, errno)),
        }
    }
    Ok(found)
}

/// The month files of `tree`, the months rising, as the held root lists them. A name that reads
/// as no month file is passed over.
///
/// # Errors
///
/// An open, a list or a stat that failed.
pub(crate) fn months_held(tree: &Tree) -> Result<Vec<(i32, u8)>, DurableError> {
    let mut found: Vec<(i32, u8)> = files_of(tree)?
        .iter()
        .filter_map(|(path, _)| {
            path.strip_prefix(FOLDER)
                .and_then(|rest| rest.strip_prefix('/'))
                .and_then(parse_month)
        })
        .collect();
    found.sort_unstable();
    Ok(found)
}

/// The stat of the file at `path` of the folder of the month files, through the held root of
/// `tree`. None where it is gone.
///
/// # Errors
///
/// A path that is not in the folder, or an open or a stat that failed.
pub(crate) fn stat_of(tree: &Tree, path: &str) -> Result<Option<rustix::fs::Stat>, DurableError> {
    let name = path
        .strip_prefix(FOLDER)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .ok_or_else(|| DurableError::BadPath {
            path: path.to_owned(),
        })?;
    let Some(at) = folder(tree)? else {
        return Ok(None);
    };
    match rustix::fs::statat(&at, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(failed(tree, path, Step::Stat, errno)),
    }
}
