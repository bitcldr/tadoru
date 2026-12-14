//! The catalog of the month files: for each file, a summary of its seals, its daily lists and its
//! marks, each entry with its place in the file, so a read decodes only the frames that it needs.
//!
//! A refresh lists `rollups/` and keeps the summary of a file whose identity, length and head of
//! its last frame did not change. It scans any other file frame by frame, between two `fstat`
//! calls of one descriptor, and caches only what that descriptor gave. A file that changed during
//! the scan is scanned again, three times at most, and then the read is busy.
//!
//! A frame that does not read where it stands is damage or a torn tail. The scan looks for the
//! next intact frame in windows of the file, and takes a candidate only within the bounds of its
//! kind, so no read of a file holds more than one frame and its unpacked body. A file that ends in
//! a torn tail caches only its valid frames, so the next read scans it again.
//!
//! The catalog keeps the seals whose hours fall in the window of the stats, at most
//! [`SEALS_A_DAY`] distinct keys for each UTC day across every file: a start can rebuild many days
//! into the file of one month. A seal past the count of its day is not kept, and its day is not
//! exact, until the count falls and the file is scanned again. Each summary carries a charge of
//! its bytes until the last read that holds it lets it go. A refresh whose growth would take the
//! charges past the limit drops what it built, and the read is busy.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::durable::Tree;
use crate::frame::{
    self, Before, Body, Budget, Envelope, FIXED_BYTES, Kind, MAX_FRAME, MAX_HEADER, Magic, Mark,
    PartsCrc, Position, Read, Refusal, SEAL_UNPACKED_BYTES, Seal, SealPart, VERSION,
};
use crate::rollup::{
    DAMAGED_KEPT, DAY_CORRECTION_BYTES, DAY_MS, HOUR_MS, SealKey, day_of, month_of, month_path,
    months,
};
use crate::segment::{Damaged, Evidence, Reading, SegmentError};

use super::StatsError;

/// The bytes of the base of a seal, with no correction, at most: one set of counters with every
/// type and code, its fields and the table of its streams, packed.
pub const SEAL_BASE_BYTES: usize = 8 << 10;
/// The largest seal frame that a read takes: its header, its base and the share of the
/// corrections of a day. A seal of the writer never passes it.
pub const SEAL_READ_BYTES: usize = MAX_HEADER + SEAL_BASE_BYTES + DAY_CORRECTION_BYTES;
/// The largest daily lists frame that a read takes: three lists of 32 KiB packed, with room.
pub const DAILY_READ_BYTES: usize = 128 << 10;
/// The largest mark that a read takes.
const MARK_READ_BYTES: usize = 1 << 10;
/// The most bytes of the unpacked body of a daily lists frame, by the bounds of its decoder: a
/// thousand keys a list, of 1,024 bytes of text at most, with their counts.
pub const LISTS_UNPACKED_BYTES: usize = 3 << 20;
const _: () =
    assert!(3 * 1000 * (2 + crate::MAX_NAME_TEXT + 20) + (4 << 10) <= LISTS_UNPACKED_BYTES);
/// The bytes of the file that a scan holds at once where it looks for the next intact frame, or
/// checks the CRC of a frame past the bound of its kind.
const WINDOW_BYTES: usize = 64 << 10;
/// The most distinct seals of one UTC day: 24 of hours or runs, 8 early seals, and a run from
/// before the floor.
pub const SEALS_A_DAY: u8 = 33;
/// The bound of the charges of every summary that the catalog or a read holds.
pub const CATALOG_BYTES: usize = 16 << 20;
/// The scans of a file that changed during its scan, before the read is busy.
const TRIES: usize = 3;

/// The bits of the flags of a seal entry.
mod flag {
    pub(super) const DEVICES: u32 = 1;
    pub(super) const TIMES: u32 = 2;
    pub(super) const EARLY: u32 = 4;
    pub(super) const PURGED: u32 = 8;
    pub(super) const QUESTIONS: u32 = 16;
    pub(super) const NO_LISTS: u32 = 32;
    pub(super) const NO_COVERS: u32 = 64;
    pub(super) const NO_CORRECTIONS: u32 = 128;
    /// The count of the early parts, in four bits from here.
    pub(super) const PARTS_AT: u32 = 8;
}

/// A seal of a month file, as the catalog keeps it. Hours are in hours since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealEntry {
    pub(crate) number: u32,
    pub(crate) offset: u32,
    pub(crate) len: u32,
    hour: i32,
    pub(crate) hours: u32,
    flags: u32,
    lists: [u32; 3],
    covers: [u32; 3],
    /// The least and the most hour that its corrections reach.
    corrections: [i32; 2],
}

/// A daily lists frame of a month file. Its day is in days since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DailyEntry {
    day: i32,
    pub(crate) missing: u32,
    pub(crate) offset: u32,
    pub(crate) len: u32,
    pub(crate) named: [u32; 3],
    pub(crate) number: u32,
}

const _: () = assert!(size_of::<SealEntry>() == 56);
const _: () = assert!(size_of::<DailyEntry>() == 32);

fn split(position: Option<Position>) -> [u32; 3] {
    position.map_or([0; 3], |at| {
        [(at.segment >> 32) as u32, at.segment as u32, at.frame]
    })
}

fn joined(parts: [u32; 3], none: bool) -> Option<Position> {
    (!none).then(|| Position {
        segment: (u64::from(parts[0]) << 32) | u64::from(parts[1]),
        frame: parts[2],
    })
}

fn hours_of(at: i64) -> Option<i32> {
    i32::try_from(at.div_euclid(HOUR_MS)).ok()
}

impl SealEntry {
    /// The entry of `seal` alone, with no place in a file and no correction.
    #[cfg(test)]
    pub(crate) fn of_seal(seal: &Seal) -> Option<Self> {
        Self::of(seal, 0, 0, 0, None)
    }

    /// The entry of `seal` at `offset` and `len`, its corrections reaching `reach`. None where its
    /// hours do not fit an entry.
    fn of(
        seal: &Seal,
        number: u32,
        offset: u32,
        len: u32,
        reach: Option<(i64, i64)>,
    ) -> Option<Self> {
        let bits = [
            (seal.devices_estimated, flag::DEVICES),
            (seal.times_estimated, flag::TIMES),
            (seal.early, flag::EARLY),
            (seal.purged, flag::PURGED),
            (seal.counters.queries > 0, flag::QUESTIONS),
            (seal.lists.is_none(), flag::NO_LISTS),
            (seal.covers.is_none(), flag::NO_COVERS),
            (reach.is_none(), flag::NO_CORRECTIONS),
        ];
        let flags = bits.iter().filter(|(set, _)| *set).fold(
            u32::from(seal.early_parts) << flag::PARTS_AT,
            |flags, (_, bit)| flags | bit,
        );
        let (least, most) = reach.unwrap_or_default();
        Some(Self {
            number,
            offset,
            len,
            hour: hours_of(seal.hour)?,
            hours: seal.hours,
            flags,
            lists: split(seal.lists),
            covers: split(seal.covers),
            corrections: [hours_of(least)?, hours_of(most)?],
        })
    }

    fn has(&self, bit: u32) -> bool {
        self.flags & bit != 0
    }

    /// The start of its first hour.
    pub(crate) fn hour(&self) -> i64 {
        i64::from(self.hour) * HOUR_MS
    }

    /// The end of its hours.
    pub(crate) fn end(&self) -> i64 {
        self.hour() + i64::from(self.hours) * HOUR_MS
    }

    pub(crate) fn key(&self) -> SealKey {
        SealKey {
            covers: joined(self.covers, self.has(flag::NO_COVERS)),
            end: self.end(),
            ordinary: !self.early(),
            hour: self.hour(),
        }
    }

    pub(crate) fn early(&self) -> bool {
        self.has(flag::EARLY)
    }

    pub(crate) fn early_parts(&self) -> u8 {
        ((self.flags >> flag::PARTS_AT) & 15) as u8
    }

    pub(crate) fn lists(&self) -> Option<Position> {
        joined(self.lists, self.has(flag::NO_LISTS))
    }

    /// Whether its hours or its corrections meet the hours from `from` to `to`, both in.
    pub(crate) fn meets(&self, from: i64, to: i64) -> bool {
        let corrected = !self.has(flag::NO_CORRECTIONS)
            && i64::from(self.corrections[0]) * HOUR_MS <= to
            && from <= i64::from(self.corrections[1]) * HOUR_MS;
        corrected || (self.hour() <= to && from < self.end())
    }
}

impl DailyEntry {
    pub(crate) fn day(&self) -> i64 {
        i64::from(self.day) * DAY_MS
    }
}

/// The bytes that the summaries of a catalog hold: the summary of each part adds to it, and takes
/// its part back when it drops.
#[derive(Debug)]
pub(crate) struct Charge {
    bytes: usize,
    count: Arc<AtomicUsize>,
}

impl Charge {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        Self {
            bytes: 0,
            count: Arc::clone(count),
        }
    }

    /// Add `bytes`, where the count stays within `limit` after it.
    fn add(&mut self, bytes: usize, limit: usize) -> Result<(), StatsError> {
        if self.count.load(Ordering::Acquire).saturating_add(bytes) > limit {
            return Err(StatsError::Busy);
        }
        self.count.fetch_add(bytes, Ordering::AcqRel);
        self.bytes += bytes;
        Ok(())
    }

    /// The charge is `bytes` from here, at most what it was.
    fn settle(&mut self, bytes: usize) {
        let less = self.bytes.saturating_sub(bytes);
        self.count.fetch_sub(less, Ordering::AcqRel);
        self.bytes -= less;
    }

    #[cfg(test)]
    pub(crate) const fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.count.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// What a scan found of a month file that makes days of its month not exact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Faults {
    pub(crate) month_marked: bool,
    pub(crate) damaged: bool,
    pub(crate) torn: bool,
    pub(crate) later: bool,
    pub(crate) unknown: bool,
}

/// The summary of one month file.
#[derive(Debug)]
pub(crate) struct Summary {
    pub(crate) month: (i32, u8),
    /// The device and the inode of the file, as the scan found them.
    identity: (u64, u64),
    /// The length that the scan read: the file, or its valid frames before a torn tail, damage
    /// that the scan did not pass, or a frame of a later version.
    pub(crate) len: u64,
    /// The place of the last valid frame and its first bytes.
    pub(crate) last: Option<(u64, [u8; FIXED_BYTES])>,
    pub(crate) faults: Faults,
    /// The floor of the stats of the scan.
    floor: i64,
    /// The origins that its frames hold: two, and whether it holds more.
    origins: [Option<i64>; 2],
    more_origins: bool,
    /// It left out a seal past the count of its day, or past the window.
    capped: bool,
    beyond: bool,
    pub(crate) marked: Vec<i64>,
    /// The days that it makes not exact by what it left out: a seal past the count of its day, or
    /// daily lists out of place. Sorted, each once.
    pub(crate) refused: Vec<i64>,
    /// Its seals in the order of the log, each key once.
    pub(crate) seals: Vec<SealEntry>,
    pub(crate) daily: Vec<DailyEntry>,
    pub(crate) charge: Charge,
}

impl Summary {
    fn new(
        month: (i32, u8),
        identity: (u64, u64),
        len: u64,
        floor: i64,
        count: &Arc<AtomicUsize>,
    ) -> Self {
        Self {
            month,
            identity,
            len,
            last: None,
            faults: Faults::default(),
            floor,
            origins: [None; 2],
            more_origins: false,
            capped: false,
            beyond: false,
            marked: Vec::new(),
            refused: Vec::new(),
            seals: Vec::new(),
            daily: Vec::new(),
            charge: Charge::new(count),
        }
    }

    /// The bytes that it holds: its own, and the room of each list.
    pub(crate) fn bytes(&self) -> usize {
        size_of::<Self>()
            + 8 * (self.marked.capacity() + self.refused.capacity())
            + size_of::<SealEntry>() * self.seals.capacity()
            + size_of::<DailyEntry>() * self.daily.capacity()
    }

    /// Whether the file of the scan has the identity `device` and `inode`.
    pub(crate) fn is(&self, device: u64, inode: u64) -> bool {
        self.identity == (device, inode)
    }

    /// Whether the day that starts at `day` is not exact by this file.
    pub(crate) fn day_not_exact(&self, day: i64) -> bool {
        let faults = self.faults;
        let month =
            faults.month_marked || faults.damaged || faults.torn || faults.later || faults.unknown;
        self.refused.binary_search(&day).is_ok()
            || (month_of(day) == self.month && (month || self.marked.contains(&day)))
    }

    /// Each origin that its frames hold, and whether it holds more than two.
    pub(crate) fn origins(&self) -> (impl Iterator<Item = i64> + '_, bool) {
        (self.origins.iter().flatten().copied(), self.more_origins)
    }

    fn add_origin(&mut self, origin: Option<i64>) {
        let Some(origin) = origin else { return };
        match self.origins {
            [Some(one), _] | [_, Some(one)] if one == origin => {}
            [None, _] => self.origins[0] = Some(origin),
            [_, None] => self.origins[1] = Some(origin),
            _ => self.more_origins = true,
        }
    }

    /// Whether it holds a seal of `key`.
    fn holds(&self, key: &SealKey) -> bool {
        self.seals
            .binary_search_by(|seal| seal.key().cmp(key))
            .is_ok()
    }

    /// Hold `day` as refused, once, in order.
    fn refuse(&mut self, day: i64, limit: usize) -> Result<(), StatsError> {
        let Err(at) = self.refused.binary_search(&day) else {
            return Ok(());
        };
        grow(&mut self.refused, &mut self.charge, limit)?;
        self.refused.insert(at, day);
        Ok(())
    }
}

/// Room for one more item in `list`, with any growth charged within `limit` first.
fn grow<T>(list: &mut Vec<T>, charge: &mut Charge, limit: usize) -> Result<(), StatsError> {
    if list.len() == list.capacity() {
        let more = list.capacity().max(4);
        charge.add(more * size_of::<T>(), limit)?;
        list.reserve_exact(more);
    }
    Ok(())
}

/// Push `item` onto `list`, with any growth of its room charged within `limit` first.
fn push<T>(
    list: &mut Vec<T>,
    item: T,
    charge: &mut Charge,
    limit: usize,
) -> Result<(), StatsError> {
    grow(list, charge, limit)?;
    list.push(item);
    Ok(())
}

/// The counts of the distinct seals of each day of the window: from the floor, `stats_days` and
/// two days more.
#[derive(Debug, Clone)]
struct Days {
    floor: i64,
    counts: Vec<u8>,
}

impl Days {
    fn new(floor: i64, stats_days: u32) -> Self {
        Self {
            floor,
            counts: vec![0; stats_days as usize + 3],
        }
    }

    /// The count of the day that starts at `day`, where it is in the window. A day before the
    /// floor counts in the day of the floor.
    fn slot(&mut self, day: i64) -> Option<&mut u8> {
        let at = (day - self.floor).div_euclid(DAY_MS).max(0);
        self.counts.get_mut(usize::try_from(at).ok()?)
    }

    /// The start of the first day past the window.
    fn ceiling(&self) -> i64 {
        self.floor + self.counts.len() as i64 * DAY_MS
    }
}

/// A step of a test, given the path of the file that a scan read.
#[cfg(test)]
pub(crate) type Between = Box<dyn FnMut(&str) + Send>;

/// The catalog of the month files, as one refresh at a time leaves it.
pub(crate) struct Catalog {
    pub(crate) files: Vec<Arc<Summary>>,
    days: Days,
    floor: Option<i64>,
    stats_days: u32,
    pub(crate) charged: Arc<AtomicUsize>,
    pub(crate) limit: usize,
    /// The sink of damage of the run, which a scan tells of each frame that does not read.
    damaged: Arc<Damaged>,
    /// A step of a test between the read of the frames of a file and its second `fstat`.
    #[cfg(test)]
    pub(crate) between: Option<Between>,
    /// The most bytes of an index of a scan that its summary was not charged, for a test.
    #[cfg(test)]
    pub(crate) index_bytes: usize,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Catalog")
            .field("files", &self.files.len())
            .field("floor", &self.floor)
            .finish_non_exhaustive()
    }
}

/// The summaries and the counts of a refresh while it runs.
struct Building {
    files: Vec<Arc<Summary>>,
    days: Days,
    /// The days whose count fell.
    freed: BTreeSet<i64>,
}

impl Building {
    /// Take the summary of `month` out, and its seals out of the counts.
    fn forget(&mut self, month: (i32, u8)) {
        let Some(at) = self.files.iter().position(|file| file.month == month) else {
            return;
        };
        let gone = self.files.remove(at);
        for seal in &gone.seals {
            let key = seal.key();
            if self.files.iter().any(|file| file.holds(&key)) {
                continue;
            }
            let day = day_of(seal.hour()).max(self.days.floor);
            if let Some(slot) = self.days.slot(day) {
                *slot = slot.saturating_sub(1);
                self.freed.insert(day);
            }
        }
    }

    /// Count the seals of `summary` that no other summary holds, drop each past the count of its
    /// day, which its day then says, and put the summary in its place.
    fn admit(&mut self, mut summary: Summary, limit: usize) -> Result<(), StatsError> {
        let mut refused = BTreeSet::new();
        let (files, days) = (&self.files, &mut self.days);
        summary.seals.retain(|seal| {
            let key = seal.key();
            if files.iter().any(|file| file.holds(&key)) {
                return true;
            }
            let day = day_of(seal.hour()).max(days.floor);
            match days.slot(day) {
                Some(slot) if *slot < SEALS_A_DAY => {
                    *slot += 1;
                    true
                }
                _ => {
                    refused.insert(day);
                    false
                }
            }
        });
        summary.capped |= !refused.is_empty();
        for day in refused {
            summary.refuse(day, limit)?;
        }
        let at = self
            .files
            .partition_point(|file| file.month < summary.month);
        self.files.insert(at, Arc::new(summary));
        Ok(())
    }
}

impl Catalog {
    #[cfg(test)]
    pub(crate) fn new(stats_days: u32) -> Self {
        Self::new_into(stats_days, Arc::new(Damaged::new()))
    }

    /// A catalog as [`Self::new`] whose scans tell `damaged` of each frame that does not read.
    pub(crate) fn new_into(stats_days: u32, damaged: Arc<Damaged>) -> Self {
        Self {
            files: Vec::new(),
            days: Days::new(0, 0),
            floor: None,
            stats_days,
            charged: Arc::new(AtomicUsize::new(0)),
            limit: CATALOG_BYTES,
            damaged,
            #[cfg(test)]
            between: None,
            #[cfg(test)]
            index_bytes: 0,
        }
    }

    /// Bring the catalog up to the month files of `tree` and the floor `floor`, taken to the
    /// start of its day, and give its summaries. Where it cannot, it stays as it was.
    ///
    /// # Errors
    ///
    /// [`StatsError::Busy`] where a file changed during three scans, or a growth would take the
    /// charges past the limit. A read of the files that failed.
    pub(crate) fn refresh(
        &mut self,
        tree: &Tree,
        floor: i64,
    ) -> Result<Vec<Arc<Summary>>, StatsError> {
        let floor = day_of(floor);
        let (files, days) = match self.floor {
            Some(old) if floor == old => (self.files.clone(), self.days.clone()),
            Some(old) if floor > old => self.moved(floor)?,
            // The first refresh, or a floor that went back: every summary holds too little.
            _ => (Vec::new(), Days::new(floor, self.stats_days)),
        };
        let mut building = Building {
            files,
            days,
            freed: BTreeSet::new(),
        };
        let listed = months(tree)?;
        let gone: Vec<(i32, u8)> = building
            .files
            .iter()
            .map(|file| file.month)
            .filter(|month| !listed.contains(month))
            .collect();
        gone.into_iter().for_each(|month| building.forget(month));
        for month in &listed {
            let path = month_path(month.0, month.1);
            let reading = Reading::open(tree, &path)?;
            let held = building.files.iter().find(|file| file.month == *month);
            if let (Some(held), Some(reading)) = (held, &reading)
                && current(held, reading)?
            {
                continue;
            }
            self.replace(&mut building, *month, reading.as_ref(), floor)?;
        }
        // A summary that left out a seal of a day whose count fell is scanned again, once.
        let mut again = Vec::new();
        while let Some(month) = building
            .files
            .iter()
            .find(|file| {
                file.capped
                    && !again.contains(&file.month)
                    && file.refused.iter().any(|day| building.freed.contains(day))
            })
            .map(|file| file.month)
        {
            again.push(month);
            let reading = Reading::open(tree, &month_path(month.0, month.1))?;
            self.replace(&mut building, month, reading.as_ref(), floor)?;
        }
        self.files = building.files;
        self.days = building.days;
        self.floor = Some(floor);
        Ok(self.files.clone())
    }

    /// Put a new scan of the file of `month` in `building`, through `reading`, in place of its
    /// summary, or none where the file went.
    fn replace(
        &mut self,
        building: &mut Building,
        month: (i32, u8),
        reading: Option<&Reading>,
        floor: i64,
    ) -> Result<(), StatsError> {
        building.forget(month);
        let Some(reading) = reading else {
            return Ok(());
        };
        let path = month_path(month.0, month.1);
        let summary = self.scan(&path, month, reading, floor, building.days.ceiling())?;
        building.admit(summary, self.limit)
    }

    /// The summaries and the counts after the floor moved on to `floor`: the entries before it
    /// go, and the counts start again. A summary that left out a seal goes whole, so that the
    /// refresh scans its file again.
    fn moved(&self, floor: i64) -> Result<(Vec<Arc<Summary>>, Days), StatsError> {
        let mut building = Building {
            files: Vec::with_capacity(self.files.len()),
            days: Days::new(floor, self.stats_days),
            freed: BTreeSet::new(),
        };
        for old in self.files.iter().filter(|old| !old.capped && !old.beyond) {
            let mut summary = Summary::new(old.month, old.identity, old.len, floor, &self.charged);
            summary.charge.add(size_of::<Summary>(), self.limit)?;
            summary.last = old.last;
            summary.faults = old.faults;
            summary.origins = old.origins;
            summary.more_origins = old.more_origins;
            for seal in old.seals.iter().filter(|seal| seal.end() > floor) {
                push(&mut summary.seals, *seal, &mut summary.charge, self.limit)?;
            }
            for daily in old.daily.iter().filter(|daily| daily.day() >= floor) {
                push(&mut summary.daily, *daily, &mut summary.charge, self.limit)?;
            }
            for day in old.marked.iter().filter(|day| **day >= floor) {
                push(&mut summary.marked, *day, &mut summary.charge, self.limit)?;
            }
            for day in old.refused.iter().filter(|day| **day >= floor) {
                push(&mut summary.refused, *day, &mut summary.charge, self.limit)?;
            }
            settle(&mut summary);
            building.admit(summary, self.limit)?;
        }
        Ok((building.files, building.days))
    }

    /// Scan the file at `path` through `reading`, three times at most where it changes during a
    /// scan.
    fn scan(
        &mut self,
        path: &str,
        month: (i32, u8),
        reading: &Reading,
        floor: i64,
        ceiling: i64,
    ) -> Result<Summary, StatsError> {
        for _ in 0..TRIES {
            let (device, inode, len) = reading.stat()?;
            let scanned = Scan {
                reading,
                summary: Summary::new(month, (device, inode), len, floor, &self.charged),
                limit: self.limit,
                before: Before::default(),
                index: Index::new(usize::try_from((ceiling - floor) / DAY_MS).unwrap_or(0)),
                work: len.saturating_mul(4).saturating_add(MAX_FRAME as u64),
                damaged_at: Vec::new(),
            }
            .run();
            #[cfg(test)]
            if let Some(between) = self.between.as_mut() {
                between(path);
            }
            let (summary, damaged_at) = match scanned {
                Ok(scanned) => {
                    #[cfg(test)]
                    {
                        self.index_bytes = self.index_bytes.max(scanned.fixed);
                    }
                    (scanned.summary, scanned.damaged_at)
                }
                Err(Fault::Short) => continue,
                Err(Fault::Stats(error)) => return Err(error),
            };
            if reading.stat()? == (device, inode, len) {
                // Only a scan of a file that held still tells of its damage.
                for (from, to) in damaged_at {
                    let evidence = Evidence::MonthFrame { from, to };
                    self.damaged.record(path, None, evidence, None);
                }
                return Ok(summary);
            }
        }
        tracing::debug!(target: TARGET, path, "a month file changed during each scan of it");
        Err(StatsError::Busy)
    }
}

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::stats::catalog";

/// Whether `summary` still holds what `reading` gives: the same identity and length, and the same
/// head of its last frame.
fn current(summary: &Summary, reading: &Reading) -> Result<bool, StatsError> {
    let (device, inode, len) = reading.stat()?;
    if (device, inode) != summary.identity || len != summary.len {
        return Ok(false);
    }
    Ok(match summary.last {
        None => true,
        Some((at, head)) => reading
            .read(at, FIXED_BYTES)
            .is_ok_and(|bytes| bytes == head),
    })
}

/// Give each list its length as its room, and the charge the bytes that it holds then.
fn settle(summary: &mut Summary) {
    summary.marked.shrink_to_fit();
    summary.refused.shrink_to_fit();
    summary.seals.shrink_to_fit();
    summary.daily.shrink_to_fit();
    let bytes = summary.bytes();
    summary.charge.settle(bytes);
}

/// The least and the most hour of `reach` and `hour`.
fn reached(reach: Option<(i64, i64)>, hour: i64) -> Option<(i64, i64)> {
    let (least, most) = reach.unwrap_or((hour, hour));
    Some((least.min(hour), most.max(hour)))
}

/// The bounds of a frame of a month file of this version, by its kind: of the frame, and of its
/// unpacked body. None for any other frame.
fn bounds(envelope: &Envelope) -> Option<(u64, usize)> {
    let (frame, unpacked) = match (
        envelope.magic,
        Kind::of_code(envelope.kind),
        envelope.version,
    ) {
        (Magic::Rollups, Some(Kind::Seal), VERSION) => (SEAL_READ_BYTES, SEAL_UNPACKED_BYTES),
        (Magic::Rollups, Some(Kind::DailyLists), VERSION) => {
            (DAILY_READ_BYTES, LISTS_UNPACKED_BYTES)
        }
        (Magic::Rollups, Some(Kind::Mark), VERSION) => (MARK_READ_BYTES, MARK_READ_BYTES),
        _ => return None,
    };
    Some((frame as u64, unpacked))
}

/// Whether `envelope` says that its frame is of a month file of a later version.
fn newer(envelope: &Envelope) -> bool {
    envelope.magic == Magic::Rollups && envelope.version > VERSION
}

/// Why a scan did not end.
enum Fault {
    /// A read gave fewer bytes than the file held at its first `fstat`: it changed.
    Short,
    Stats(StatsError),
}

impl From<StatsError> for Fault {
    fn from(error: StatsError) -> Self {
        Self::Stats(error)
    }
}

fn read(reading: &Reading, at: u64, len: usize) -> Result<Vec<u8>, Fault> {
    reading.read(at, len).map_err(|error| match &error {
        SegmentError::Read { source, .. } if source.kind() == std::io::ErrorKind::UnexpectedEof => {
            Fault::Short
        }
        _ => Fault::Stats(StatsError::from(error)),
    })
}

/// Where a scan goes on.
enum Step {
    /// At the frame at this place.
    At(u64),
    /// Nowhere: the scan ends, and the summary holds what it read up to this place.
    End(u64),
}

/// What the search after a frame that does not read finds.
enum Found {
    /// A frame within the bounds of its kind that reads, at this place.
    Frame(u64),
    /// A frame past the bounds of its kind whose CRC holds, at this place: the scan passes over
    /// it whole.
    Over(u64, Envelope, Vec<u8>),
    /// A frame of a later version whose CRC holds, at this place.
    Later(u64),
    /// No intact frame up to the end of the file.
    Nothing,
    /// The work of the search ran out.
    Spent,
}

/// What a place where the magic of a frame starts holds.
enum Candidate {
    Not,
    Frame,
    Over(Envelope, Vec<u8>),
    Later,
    Spent,
}

/// The place in the seals of a summary that no seal holds.
const NONE: u32 = u32::MAX;

/// The seals that a scan kept, by the day of the window: so that a scan finds a seal written
/// twice, and keeps at most [`SEALS_A_DAY`] of a day, with no second copy of the keys.
struct Index {
    /// The place in the seals of the summary of the last seal kept of each day, or [`NONE`].
    last: Vec<u32>,
    /// The count of the seals kept of each day.
    counts: Vec<u8>,
    /// For each seal kept, the place of the seal of its day kept before it, or [`NONE`]. Its
    /// bytes are charged to the summary until the scan ends.
    before: Vec<u32>,
}

impl Index {
    fn new(days: usize) -> Self {
        Self {
            last: vec![NONE; days],
            counts: vec![0; days],
            before: Vec::new(),
        }
    }

    /// The bytes of the index that are not charged: a place and a count for each day.
    #[cfg(test)]
    fn fixed_bytes(&self) -> usize {
        self.last.capacity() * size_of::<u32>() + self.counts.capacity()
    }
}

/// What one scan of a month file gives.
struct Scanned {
    summary: Summary,
    /// The bytes of the index that the summary was not charged, for a test.
    #[cfg(test)]
    fixed: usize,
    /// The range of each frame that does not read, [`DAMAGED_KEPT`] at most.
    damaged_at: Vec<(u64, u64)>,
}

/// One scan of a month file.
struct Scan<'r> {
    reading: &'r Reading,
    summary: Summary,
    limit: usize,
    before: Before,
    index: Index,
    /// The bytes that the checks past the bounds of a frame and the search for intact frames can
    /// still read and unpack.
    work: u64,
    /// The range of each frame that does not read, [`DAMAGED_KEPT`] at most.
    damaged_at: Vec<(u64, u64)>,
}

impl Scan<'_> {
    /// Read each frame up to the length of the first `fstat`: its head, then the whole frame
    /// where it is within the bounds of its kind.
    /// The summary, and the range of each frame that does not read.
    fn run(mut self) -> Result<Scanned, Fault> {
        self.summary.charge.add(size_of::<Summary>(), self.limit)?;
        let mut at = 0u64;
        while at < self.summary.len {
            match self.step(at)? {
                Step::At(next) => at = next,
                Step::End(end) => {
                    self.summary.len = end;
                    break;
                }
            }
        }
        #[cfg(test)]
        let fixed = self.index.fixed_bytes();
        let damaged_at = std::mem::take(&mut self.damaged_at);
        Ok(Scanned {
            summary: self.finish(),
            #[cfg(test)]
            fixed,
            damaged_at,
        })
    }

    /// Take `cost` from the work. False where the work does not hold it.
    fn spend(&mut self, cost: u64) -> bool {
        match self.work.checked_sub(cost) {
            Some(left) => {
                self.work = left;
                true
            }
            None => false,
        }
    }

    /// The frame at `at`, and where the scan goes after it.
    fn step(&mut self, at: u64) -> Result<Step, Fault> {
        let len = self.summary.len;
        if len - at < FIXED_BYTES as u64 {
            return self.lost(at);
        }
        let head = read(self.reading, at, FIXED_BYTES)?;
        let Ok(envelope) = Envelope::parse(&head) else {
            return self.lost(at);
        };
        let frame_len = envelope.frame_len() as u64;
        if at + frame_len > len {
            return self.lost(at);
        }
        if newer(&envelope) {
            return match self.crc_holds(at, &envelope)? {
                Some(true) => {
                    self.summary.faults.later = true;
                    Ok(Step::End(at))
                }
                Some(false) => self.lost(at),
                None => Ok(self.spent(at)),
            };
        }
        let Some((most, unpacked)) = bounds(&envelope) else {
            return self.lost(at);
        };
        if frame_len > most || envelope.unpacked_len as usize > unpacked {
            return match self.crc_holds(at, &envelope)? {
                Some(true) => Ok(self.pass_over(at, &envelope, &head)),
                Some(false) => self.lost(at),
                None => Ok(self.spent(at)),
            };
        }
        let frame = read(self.reading, at, frame_len as usize)?;
        match self.take(&frame, at)? {
            true => Ok(Step::At(at + frame_len)),
            false => self.lost(at),
        }
    }

    /// Whether the CRC of the frame of `envelope` at `at` holds, read in windows of
    /// [`WINDOW_BYTES`] and never decoded. None where the work does not hold its length.
    fn crc_holds(&mut self, at: u64, envelope: &Envelope) -> Result<Option<bool>, Fault> {
        let frame_len = envelope.frame_len() as u64;
        if !self.spend(frame_len) {
            return Ok(None);
        }
        let mut crc = PartsCrc::new();
        let mut place = at;
        while place < at + frame_len {
            let part = WINDOW_BYTES.min((at + frame_len - place) as usize);
            crc.add(&read(self.reading, place, part)?);
            place += part as u64;
        }
        Ok(Some(crc.value() == envelope.crc))
    }

    /// Pass over the frame at `at` past the bounds of its kind whose CRC holds: damage, whose
    /// body is never decoded. Its number moves the numbers on where it is later.
    fn pass_over(&mut self, at: u64, envelope: &Envelope, head: &[u8]) -> Step {
        self.summary.faults.damaged = true;
        self.keep_damaged(at, at + envelope.frame_len() as u64);
        if self
            .before
            .number
            .is_none_or(|before| envelope.number > before)
        {
            self.mark_valid(envelope.number, at, head);
        }
        Step::At(at + envelope.frame_len() as u64)
    }

    /// Keep the range from `at` to `end` of a frame that does not read, within [`DAMAGED_KEPT`].
    /// A torn tail is not kept: at a refresh, it can be a write that is still under way.
    fn keep_damaged(&mut self, at: u64, end: u64) {
        if self.damaged_at.len() < DAMAGED_KEPT {
            self.damaged_at.push((at, end));
        }
    }

    /// The end of a scan at `at` whose work ran out: what follows is not known.
    fn spent(&mut self, at: u64) -> Step {
        self.summary.faults.unknown = true;
        Step::End(at)
    }

    /// A frame at `at` that does not read: damage where an intact frame follows, and else a torn
    /// tail. Damage with no intact frame after it is a torn tail too, as the start reads it.
    fn lost(&mut self, at: u64) -> Result<Step, Fault> {
        Ok(match self.look_ahead(at + 1)? {
            Found::Frame(next) => {
                self.summary.faults.damaged = true;
                self.keep_damaged(at, next);
                Step::At(next)
            }
            Found::Over(next, envelope, head) => {
                self.keep_damaged(at, next);
                self.pass_over(next, &envelope, &head)
            }
            Found::Later(next) => {
                self.summary.faults.damaged = true;
                self.keep_damaged(at, next);
                self.summary.faults.later = true;
                Step::End(next)
            }
            Found::Nothing => {
                self.summary.faults.torn = true;
                Step::End(at)
            }
            Found::Spent => self.spent(at),
        })
    }

    /// The first place at or after `from` where an intact frame of a month file starts, read in
    /// windows of [`WINDOW_BYTES`] with the magic of a frame across their edges. Each window
    /// costs the work its length.
    fn look_ahead(&mut self, from: u64) -> Result<Found, Fault> {
        let len = self.summary.len;
        let magic = Magic::Rollups.bytes();
        let mut place = from;
        while place + 4 <= len {
            let part = WINDOW_BYTES.min((len - place) as usize);
            if !self.spend(part as u64) {
                return Ok(Found::Spent);
            }
            let window = read(self.reading, place, part)?;
            for offset in window
                .windows(4)
                .enumerate()
                .filter(|(_, bytes)| *bytes == magic)
                .map(|(offset, _)| offset)
            {
                let at = place + offset as u64;
                match self.candidate(at)? {
                    Candidate::Not => {}
                    Candidate::Frame => return Ok(Found::Frame(at)),
                    Candidate::Over(envelope, head) => return Ok(Found::Over(at, envelope, head)),
                    Candidate::Later => return Ok(Found::Later(at)),
                    Candidate::Spent => return Ok(Found::Spent),
                }
            }
            place += (window.len() - 3) as u64;
        }
        Ok(Found::Nothing)
    }

    /// What the place `at` of a magic holds: a frame that reads within the bounds of its kind, a
    /// frame past them or of a later version whose CRC holds, or no intact frame. Its head costs
    /// the work, and so does each frame that its bounds let the search read: its frame, and for
    /// a frame that it decodes, its unpacked body too.
    fn candidate(&mut self, at: u64) -> Result<Candidate, Fault> {
        let len = self.summary.len;
        if len - at < FIXED_BYTES as u64 {
            return Ok(Candidate::Not);
        }
        if !self.spend(FIXED_BYTES as u64) {
            return Ok(Candidate::Spent);
        }
        let head = read(self.reading, at, FIXED_BYTES)?;
        let Ok(envelope) = Envelope::parse(&head) else {
            return Ok(Candidate::Not);
        };
        let frame_len = envelope.frame_len() as u64;
        if at + frame_len > len {
            return Ok(Candidate::Not);
        }
        let checked = |holds: Option<bool>, found: Candidate| match holds {
            Some(true) => found,
            Some(false) => Candidate::Not,
            None => Candidate::Spent,
        };
        if newer(&envelope) {
            let holds = self.crc_holds(at, &envelope)?;
            return Ok(checked(holds, Candidate::Later));
        }
        let Some((most, unpacked)) = bounds(&envelope) else {
            return Ok(Candidate::Not);
        };
        if frame_len > most || envelope.unpacked_len as usize > unpacked {
            let holds = self.crc_holds(at, &envelope)?;
            return Ok(checked(holds, Candidate::Over(envelope, head)));
        }
        if !self.spend(frame_len + u64::from(envelope.unpacked_len)) {
            return Ok(Candidate::Spent);
        }
        let frame = read(self.reading, at, frame_len as usize)?;
        Ok(match check(&frame, Before::default()) {
            Ok(()) => Candidate::Frame,
            Err(_) => Candidate::Not,
        })
    }

    /// Take the frame `frame` at `at`, where it is valid. False where it is not.
    fn take(&mut self, frame: &[u8], at: u64) -> Result<bool, StatsError> {
        let mut unpacked = Vec::new();
        match Envelope::parse(frame).map(|envelope| envelope.kind) {
            Ok(code) if code == Kind::Seal.code() => {
                let mut base = None;
                let mut reach: Option<(i64, i64)> = None;
                let read =
                    frame::read_seal(
                        frame,
                        0,
                        self.before,
                        &mut unpacked,
                        &mut |part| match part {
                            SealPart::Base(seal) => base = Some(seal.clone()),
                            SealPart::Correction(correction) => {
                                reach = reached(reach, correction.hour)
                            }
                        },
                    );
                let (Ok(header), Some(seal)) = (read, base) else {
                    return Ok(false);
                };
                self.seal(&seal, header.number, at, frame.len(), reach)?;
                self.mark_valid(header.number, at, frame);
            }
            _ => {
                let most = frame.len().saturating_add(LISTS_UNPACKED_BYTES);
                let Ok(Read::Valid { header, body }) = frame::read_within(
                    frame,
                    0,
                    self.before,
                    &mut unpacked,
                    &mut Budget::of_bytes(most),
                ) else {
                    return Ok(false);
                };
                self.body(&body, header.number, at, frame.len())?;
                self.mark_valid(header.number, at, frame);
            }
        }
        Ok(true)
    }

    fn mark_valid(&mut self, number: u32, at: u64, frame: &[u8]) {
        self.before.number = Some(number);
        let mut head = [0; FIXED_BYTES];
        head.copy_from_slice(&frame[..FIXED_BYTES]);
        self.summary.last = Some((at, head));
    }

    /// Keep what a valid daily lists frame or mark of a month file says.
    fn body(
        &mut self,
        body: &Body<'_>,
        number: u32,
        at: u64,
        len: usize,
    ) -> Result<(), StatsError> {
        let (limit, floor, month) = (self.limit, self.summary.floor, self.summary.month);
        let summary = &mut self.summary;
        let place = u32::try_from(at).ok().zip(u32::try_from(len).ok());
        match body {
            Body::DailyLists(lists) => {
                summary.add_origin(lists.origin);
                let day = i32::try_from(lists.day.div_euclid(DAY_MS)).ok();
                match (day, place) {
                    _ if lists.day < floor => {}
                    (Some(day), Some((offset, len)))
                        if month_of(lists.day) == month
                            && !summary.daily.iter().any(|daily| daily.day == day) =>
                    {
                        let entry = DailyEntry {
                            day,
                            missing: lists.missing,
                            offset,
                            len,
                            named: lists.named,
                            number,
                        };
                        push(&mut summary.daily, entry, &mut summary.charge, limit)?;
                    }
                    // Daily lists of another month, or of a day that the file holds already.
                    _ => summary.refuse(lists.day, limit)?,
                }
            }
            Body::Mark(Mark::Day(day)) => {
                if *day >= floor && month_of(*day) == month && !summary.marked.contains(day) {
                    push(&mut summary.marked, *day, &mut summary.charge, limit)?;
                }
            }
            Body::Mark(Mark::Month { year, month: of }) => {
                summary.faults.month_marked |= (*year, *of) == month;
            }
            _ => summary.faults.damaged = true,
        }
        Ok(())
    }

    /// Keep a seal whose hours reach the floor and start within the window: its key once, and
    /// at most [`SEALS_A_DAY`] keys of its day.
    fn seal(
        &mut self,
        seal: &Seal,
        number: u32,
        at: u64,
        len: usize,
        reach: Option<(i64, i64)>,
    ) -> Result<(), StatsError> {
        self.summary.add_origin(seal.origin);
        let end = seal
            .hour
            .saturating_add(i64::from(seal.hours).saturating_mul(HOUR_MS));
        if end <= self.summary.floor {
            return Ok(());
        }
        let entry = u32::try_from(at)
            .ok()
            .zip(u32::try_from(len).ok())
            .and_then(|(offset, len)| SealEntry::of(seal, number, offset, len, reach));
        let Some(entry) = entry else {
            self.summary.faults.damaged = true;
            return Ok(());
        };
        let day = day_of(seal.hour).max(self.summary.floor);
        let slot = usize::try_from((day - self.summary.floor) / DAY_MS).unwrap_or(usize::MAX);
        // A seal whose first hour is past the window has no day in the index.
        let (Some(&last), Some(&count)) = (self.index.last.get(slot), self.index.counts.get(slot))
        else {
            self.summary.beyond = true;
            return Ok(());
        };
        let key = entry.key();
        let mut place = last;
        while let Some(held) = self.summary.seals.get(place as usize) {
            if held.key() == key {
                return Ok(());
            }
            place = self.index.before[place as usize];
        }
        if count >= SEALS_A_DAY {
            self.summary.capped = true;
            return self.summary.refuse(day, self.limit);
        }
        let Ok(at) = u32::try_from(self.summary.seals.len()) else {
            self.summary.faults.damaged = true;
            return Ok(());
        };
        let (summary, limit) = (&mut self.summary, self.limit);
        push(&mut self.index.before, last, &mut summary.charge, limit)?;
        push(&mut summary.seals, entry, &mut summary.charge, limit)?;
        self.index.last[slot] = at;
        self.index.counts[slot] = count + 1;
        Ok(())
    }

    /// The summary, its seals in the order of the log.
    fn finish(mut self) -> Summary {
        self.index = Index::new(0);
        self.summary.seals.sort_by_key(SealEntry::key);
        settle(&mut self.summary);
        self.summary
    }
}

/// Whether `frame` is a valid frame of a month file within the bounds of its kind, against
/// `before`.
fn check(frame: &[u8], before: Before) -> Result<(), Refusal> {
    let mut unpacked = Vec::new();
    let envelope = Envelope::parse(frame)?;
    if envelope.kind == Kind::Seal.code() {
        return frame::read_seal(frame, 0, before, &mut unpacked, &mut |_| {}).map(|_| ());
    }
    let most = frame.len().saturating_add(LISTS_UNPACKED_BYTES);
    match frame::read_within(frame, 0, before, &mut unpacked, &mut Budget::of_bytes(most))? {
        Read::Valid { .. } => Ok(()),
        Read::Unsupported(_) => Err(Refusal::Version(envelope.version)),
    }
}
