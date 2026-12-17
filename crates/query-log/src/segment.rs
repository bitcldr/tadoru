//! The segments of the log: the files of frames under `log/YYYY/MM/DD/`, the open segment that the
//! writer appends to, its seal, and the removal of the folders that a delete empties.
//!
//! A segment is open or sealed. The writer appends whole frames to one open segment. It seals it
//! at the first of five rules ([`Rule`]) and opens the next. A sealed segment ends with its
//! trailer: the sorted names of its rows and the index of its frames, in one or more trailer
//! parts, and a footer of 32 bytes that names the first part. A sealed segment is never written
//! in place.
//!
//! The date of the folder of a segment is the UTC date of the wall clock at its open. So a step
//! of the clock back can name a new segment before an older one, and the order of the log is the
//! number in the head of each segment, not the order of the names.
//!
//! Every change of a file goes through the durable layer. `open` holds the open segment, `seal` its
//! seal, `folders` the delete of a segment and the removal of empty folders. `files` and `read` read
//! the folders and the segments, and `start` gives the log after a start.

mod damaged;
mod files;
mod folders;
mod heads;
mod newest;
mod open;
mod read;
mod seal;
mod start;

#[cfg(test)]
mod bound_tests;
#[cfg(test)]
mod damage_tests;
#[cfg(test)]
mod damaged_tests;
#[cfg(test)]
mod gap_tests;
#[cfg(test)]
mod image_tests;
#[cfg(test)]
mod newest_tests;
#[cfg(test)]
mod read_tests;
#[cfg(test)]
mod repair_tests;
#[cfg(test)]
mod run_tests;
#[cfg(test)]
mod seal_tests;
#[cfg(test)]
mod start_tests;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "bench-internals"))]
pub use damaged::ASIDES_LISTED;
pub use damaged::{Aside, Damage, Damaged, DarkBound, Evidence, More, Stayed, Uncounted};
#[cfg(feature = "bench-internals")]
pub use damaged::{DAMAGE_KEYS, DAMAGE_LISTED};
pub(crate) use files::{Entry as FileEntry, list as list_files, stat_files};
pub use folders::{
    SET_ASIDE, Source, link_aside, remove_empty_folders, remove_segment, set_aside_bytes,
};
#[cfg(any(test, feature = "bench-internals"))]
pub use folders::{SET_ASIDE_FILES, set_aside, stamp};
pub(crate) use heads::{HeadOf, Heads, heads};
#[cfg(test)]
pub(crate) use open::holds;
pub use open::{AppendError, HeadWaits, OpenSegment, SegmentError};
pub(crate) use open::{clear_column, entry};
pub(crate) use read::after_panic;
pub(crate) use read::{First, Footing, Frames, Reading, first, footing, min_head_len};
#[cfg(test)]
pub(crate) use read::{WINDOW_BYTES, hooks as read_hooks};
pub use seal::Sealed;
pub(crate) use seal::{tiles, trailer};
#[cfg_attr(
    not(any(test, feature = "bench-internals")),
    allow(unused_imports, reason = "the tests and the benches read it")
)]
pub use start::open_next_with;
pub use start::{
    DAMAGED_INPUT, Kept, Known, Log, Shape, Start, of_sealed, open_next, start_into, survey,
};
#[cfg(any(test, feature = "bench-internals"))]
pub use start::{Report, start};
pub(crate) use start::{free_slots, open_next_or_wait};

use crate::frame::NAME_BLOOM_BYTES;

/// The bytes of room that `fallocate` gives the open segment at a time, so an SD card takes the
/// file in runs of the size of its erase blocks.
pub const ROOM_STEP: u64 = 8 << 20;

/// The longest span of `at` of the rows of one segment: 24 hours, in milliseconds.
pub const MAX_SPAN_MS: i64 = 24 * 3_600_000;

/// The most bytes of the index of a segment in memory.
pub const MAX_INDEX_BYTES: usize = 2 << 20;

/// The milliseconds of a day.
const DAY_MS: i64 = 24 * 3_600_000;

/// The size at which a segment seals: a sixty-fourth of `retention_mib`, rounded down to a
/// multiple of 8 MiB, and from 8 to 64 MiB. In bytes.
#[must_use]
pub const fn segment_bytes(retention_mib: u64) -> u64 {
    let mib = retention_mib / 64 / 8 * 8;
    let mib = if mib < 8 {
        8
    } else if mib > 64 {
        64
    } else {
        mib
    };
    mib << 20
}

/// Why a segment seals, by the first rule that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// The UTC day of the clock is later than the day of the segment.
    Day,
    /// The next frame takes the frames of the segment past its size.
    Size,
    /// The next frame of rows takes the span of `at` of the segment past 24 hours.
    Span,
    /// The next frame takes the dictionary of names past its bound of names or of bytes.
    Dictionary,
    /// The next frame takes the index past its bound of entries or of bytes in memory.
    Index,
    /// A redaction starts.
    Redaction,
    /// The head of the open segment knows no bound, and the rollups of the run counted every frame
    /// before it: the next head takes their open hour. Once for each start.
    Bound,
}

/// Where a segment is: the UTC day of its folder, and its number in that day, from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub number: u32,
}

/// The first and the last year that a path of four digits names.
const YEARS: std::ops::RangeInclusive<i64> = 1970..=9999;

impl Place {
    /// The place of number `number` in the folder of the UTC day of `at`, in milliseconds since the
    /// Unix epoch. `None` where that day has no path: before 1970 or past 9999.
    #[must_use]
    pub fn of_day(at: i64, number: u32) -> Option<Self> {
        let (year, month, day) = tadoru_core::retry::civil_from_days(at.div_euclid(DAY_MS));
        if !YEARS.contains(&year) || number == 0 {
            return None;
        }
        Some(Self {
            year: i32::try_from(year).ok()?,
            month: u8::try_from(month).ok()?,
            day: u8::try_from(day).ok()?,
            number,
        })
    }

    /// The folder of the day, below the root of the store: `log/2026/12/03`.
    #[must_use]
    pub fn folder(&self) -> String {
        format!("log/{:04}/{:02}/{:02}", self.year, self.month, self.day)
    }

    /// The file name in its folder: `001.seg`.
    #[must_use]
    pub fn name(&self) -> String {
        format!("{:03}.seg", self.number)
    }

    /// The path of the segment below the root of the store.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{}/{}", self.folder(), self.name())
    }

    /// The start of its UTC day, in milliseconds since the Unix epoch.
    #[must_use]
    pub fn day_start(&self) -> i64 {
        let days = tadoru_core::retry::days_from_civil(
            self.year.into(),
            self.month.into(),
            self.day.into(),
        );
        days.map_or(i64::MIN, |days| days * DAY_MS)
    }

    /// Whether `folder`, below the root of the store, is on the path of this segment: `log`, its
    /// year, its month or its day.
    #[must_use]
    pub fn on_path(&self, folder: &str) -> bool {
        let day = self.folder();
        let mut path = String::new();
        day.split('/').any(|part| {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(part);
            path == folder
        })
    }

    /// The place of the segment at `path` below the root of the store, where every name of it
    /// reads: a year of four digits, a month and a day of two that make a date, and a number of
    /// at least three digits from 001, each in its one written form.
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        let parts: Vec<&str> = path.split('/').collect();
        let ["log", year, month, day, name] = parts[..] else {
            return None;
        };
        let (year, month, day) = (year_of(year)?, two_digits(month)?, two_digits(day)?);
        tadoru_core::retry::days_from_civil(year.into(), month.into(), day.into())?;
        let number = segment_number(name)?;
        Some(Self {
            year,
            month,
            day,
            number,
        })
    }
}

/// A year of a folder: four digits, from 1970 to 9999.
pub(crate) fn year_of(name: &str) -> Option<i32> {
    let year: i32 = digits(name, 4)?.try_into().ok()?;
    YEARS.contains(&i64::from(year)).then_some(year)
}

/// A month or a day of a folder: two digits.
pub(crate) fn two_digits(name: &str) -> Option<u8> {
    digits(name, 2)?.try_into().ok()
}

/// The number of a segment by its file name, `001.seg`: at least three digits, not 0, with no
/// zero before them past three.
pub(crate) fn segment_number(name: &str) -> Option<u32> {
    let digits = name.strip_suffix(".seg")?;
    if digits.len() < 3 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number: u32 = digits.parse().ok()?;
    (number > 0 && format!("{number:03}") == digits).then_some(number)
}

fn digits(name: &str, count: usize) -> Option<u32> {
    (name.len() == count && name.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| name.parse().ok())
        .flatten()
}

/// The number of hashes of a name in a name bloom.
const NAME_HASHES: u64 = 4;

/// The bits of a name bloom.
const NAME_BITS: u64 = (NAME_BLOOM_BYTES * 8) as u64;

/// The bits of `name` in a name bloom: four, by double hashing of FNV-1a over its bytes.
///
/// The bloom is keyed by the bytes of the name, not by its place in the sorted dictionary of the
/// segment: the open segment sorts its names only at its seal, so the place of a name changes while
/// it is open, and its bloom of each frame must hold from the first append.
pub(crate) fn name_bits(name: &str) -> [usize; NAME_HASHES as usize] {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in name.as_bytes() {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    let first = hash & 0xffff_ffff;
    let step = (hash >> 32) | 1;
    let mut bits = [0; NAME_HASHES as usize];
    for (n, bit) in bits.iter_mut().enumerate() {
        *bit = (first.wrapping_add((n as u64).wrapping_mul(step)) % NAME_BITS) as usize;
    }
    bits
}

/// Add `name` to a name bloom.
pub fn name_bloom_add(bloom: &mut [u8; NAME_BLOOM_BYTES], name: &str) {
    for bit in name_bits(name) {
        bloom[bit / 8] |= 1 << (bit % 8);
    }
}

/// Whether a frame whose name bloom is `bloom` can hold a row of `name`. A false answer is certain.
#[must_use]
#[cfg_attr(
    not(any(test, feature = "bench-internals")),
    allow(dead_code, reason = "the tests and the benches read it")
)]
pub fn name_bloom_holds(bloom: &[u8; NAME_BLOOM_BYTES], name: &str) -> bool {
    name_bits(name)
        .iter()
        .all(|bit| bloom[bit / 8] & (1 << (bit % 8)) != 0)
}
