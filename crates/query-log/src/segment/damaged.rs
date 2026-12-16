//! The sink of damage: each piece of evidence of damage that a start or a read finds in a file of
//! the log or of the rollups, once each, and each segment that a start set aside or kept.
//!
//! A piece of evidence has a key: the file, the kind of the evidence, and its place in the file.
//! A segment is known by the number in its head, as a later segment can take the path of one that
//! went. A file with no number that reads is known by a hash of its path. The path of an entry is
//! only for display. A key is listed once, however many reads find it. The list holds
//! [`DAMAGE_LISTED`] entries, and the keys that the sink keeps are [`DAMAGE_KEYS`] at most. Past
//! the list, a new key only counts. Past the keys, a key is not kept, so each sighting of it counts
//! again, and the count says that it can repeat. The acts of a repair and the cuts of a torn tail
//! are no evidence, and never come here.
//!
//! The sink also holds the hours that a start left without a count, as [`Uncounted`]: the writer
//! puts there what its rollups hold after each turn.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The most entries of evidence that the sink lists.
pub const DAMAGE_LISTED: usize = 64;

/// The most keys of evidence that the sink keeps, so that a sighting of a key it keeps counts once.
pub const DAMAGE_KEYS: usize = 16_384;

/// The most set asides that the sink lists.
pub const ASIDES_LISTED: usize = 32;

/// What was found damaged, and where in its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// A frame that an index names, or a head, that does not read: the place of the frame.
    Frame { at: u64 },
    /// Damaged bytes between valid frames, from and to.
    Bytes { from: u64, to: u64 },
    /// A trailer that does not read behind a footer that reads: the place of the footer.
    Trailer { footer: u64 },
    /// A footer that marks damaged bytes, which an earlier start sealed.
    Footer,
    /// A frame of a month file that does not read and is no cut, from and to.
    MonthFrame { from: u64, to: u64 },
}

impl Evidence {
    /// The kind and the place of the key of the evidence.
    const fn key_parts(self) -> (u8, u64) {
        match self {
            Self::Frame { at } => (0, at),
            Self::Bytes { from, .. } => (1, from),
            Self::Trailer { footer } => (2, footer),
            Self::Footer => (3, 0),
            Self::MonthFrame { from, .. } => (4, from),
        }
    }
}

/// One entry of evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Damage {
    /// The path of the file, below the root of the store.
    pub path: String,
    pub evidence: Evidence,
    /// The rows that the evidence lost, where an index names them. `None` where the count is not
    /// known, as for damaged bytes.
    pub rows: Option<u64>,
}

/// Why a segment with no valid frame stayed in `log/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stayed {
    /// `set-aside/` holds the most files.
    Full,
    /// The file takes `set-aside/` past its bound of bytes.
    Bytes,
    /// Each name of the file in `set-aside/` for that second is taken.
    Names,
    /// The move began, and its end is not known: the file can have both names.
    Unfinished,
    /// A step of the move failed: the error, as text.
    Failed(String),
}

/// A set aside of a segment: where it went, or why it stayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aside {
    /// The path of the segment, below the root of the store.
    pub path: String,
    /// The name in `set-aside/` that it took, or that the move tried last.
    pub to: Option<String>,
    /// Why it stayed in `log/`. `None` where the move ended.
    pub stayed: Option<Stayed>,
}

impl Aside {
    /// Whether the file left `log/` for `to`.
    #[must_use]
    pub const fn moved(&self) -> bool {
        self.to.is_some() && self.stayed.is_none()
    }
}

/// The count of the evidence past the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct More {
    /// The sightings of evidence that the list does not hold.
    pub count: u64,
    /// Whether one piece of evidence can count more than once: a key past the bound of the keys.
    pub may_repeat: bool,
}

/// Where the last hour with no count came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarkBound {
    /// The head of a segment past the gap: the open hour of the rollups of the run that wrote it.
    Head,
    /// No head past the gap held a bound, so the clock gave it: the hour of the clock at the start,
    /// or a later hour of a head or of a question. A question of a later hour can still hide
    /// there, where the clock stepped back while its frame was written.
    Clock,
    /// A head past the gap, of a run whose own bound came from the clock, as [`Self::Clock`] says.
    ClockBefore,
    /// The latest hour of a question of the files that a job of a redaction deleted, from the
    /// record of the job file.
    Deleted,
}

impl DarkBound {
    /// Whether the log holds the bound, so no question of the frames that went can be past it.
    #[must_use]
    pub const fn known(self) -> bool {
        matches!(self, Self::Head | Self::Deleted)
    }
}

/// The hours that a start left without a count. Retention deleted frames that only a lost seal
/// covered, so no count of these hours is whole. No seal holds them, and each question of them
/// that the run takes counts here instead. Where `through` is before `from`, no hour is dark: the
/// start met a hole whose bound came from the clock and is before its open hour, and the heads of
/// the run still carry the mark of the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uncounted {
    /// The first hour with no count, in milliseconds since the Unix epoch.
    pub from: i64,
    /// The last hour with no count.
    pub through: i64,
    /// The questions of those hours that the run took: of the frames that the start read, and
    /// of the rows that came since.
    pub questions: u64,
    /// Where `through` came from.
    pub bound: DarkBound,
}

/// What the sink holds.
#[derive(Debug, Default)]
struct Held {
    listed: Vec<Damage>,
    asides: Vec<Aside>,
    /// What the bind of the account did with `set-aside/`, where it did anything.
    room: Option<crate::retention::AsideRoom>,
    /// The hours that the start of the run left without a count, where it left any.
    uncounted: Option<Uncounted>,
    more: u64,
    may_repeat: bool,
    /// Each key: the identity of the file in the high 64 bits, then one bit set where that is a
    /// hash of the path, then the kind in 7 bits, then the low 56 bits of the place.
    keys: BTreeSet<u128>,
}

/// The sink of damage, shared by the start and the reads of one store.
#[derive(Debug)]
pub struct Damaged {
    held: Mutex<Held>,
    most_listed: usize,
    most_keys: usize,
}

impl Default for Damaged {
    fn default() -> Self {
        Self::new()
    }
}

/// The FNV-1a hash of 64 bits of `path`.
fn hash_of(path: &str) -> u64 {
    path.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The bit of a key whose file is known by a hash of its path.
const BY_PATH: u128 = 1 << 63;

/// The identity of a file in the keys: the number of the segment, or the hash of `path` with
/// [`BY_PATH`] where the file has no number that reads.
fn file_of(path: &str, segment: Option<u64>) -> (u64, u128) {
    segment.map_or_else(|| (hash_of(path), BY_PATH), |number| (number, 0))
}

/// The key of `evidence` in the file of identity `file`, known as `by`.
fn key_of((file, by): (u64, u128), evidence: Evidence) -> u128 {
    let (kind, at) = evidence.key_parts();
    (u128::from(file) << 64) | by | (u128::from(kind) << 56) | u128::from(at & ((1 << 56) - 1))
}

impl Damaged {
    /// An empty sink with the bounds of the store.
    #[must_use]
    pub fn new() -> Self {
        Self::bounded(DAMAGE_LISTED, DAMAGE_KEYS)
    }

    /// An empty sink that lists `listed` entries and keeps `keys` keys at most.
    #[cfg(test)]
    pub(crate) fn with_bounds(listed: usize, keys: usize) -> Self {
        Self::bounded(listed, keys)
    }

    const fn bounded(listed: usize, keys: usize) -> Self {
        Self {
            held: Mutex::new(Held {
                listed: Vec::new(),
                asides: Vec::new(),
                room: None,
                uncounted: None,
                more: 0,
                may_repeat: false,
                keys: BTreeSet::new(),
            }),
            most_listed: listed,
            most_keys: keys,
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record `evidence` in the file `path`, the segment of the number `segment` where its head
    /// reads, with the rows that it lost where they are known. Whether it counts: a key that the
    /// sink did not keep, listed or counted past the list.
    pub fn record(
        &self,
        path: &str,
        segment: Option<u64>,
        evidence: Evidence,
        rows: Option<u64>,
    ) -> bool {
        let counts = self.insert(&mut self.held(), path, segment, evidence, rows);
        // A frame counts in the metric once for its key, and at each sighting past the keys.
        if counts && matches!(evidence, Evidence::Frame { .. }) {
            metrics::counter!(crate::telemetry::DAMAGED_FRAMES).increment(1);
        }
        counts
    }

    /// Record the mark of damage of the footer of `path`, the segment `segment`, where the sink
    /// holds no evidence of that file: a start that tries again finds the mark of the seal that it
    /// wrote itself. Whether it counts.
    pub fn record_footer(&self, path: &str, segment: Option<u64>) -> bool {
        let mut held = self.held();
        let (file, by) = file_of(path, segment);
        let least = u128::from(file) << 64;
        let most = least | u128::from(u64::MAX);
        if held.keys.range(least..=most).any(|key| key & BY_PATH == by) {
            return false;
        }
        self.insert(&mut held, path, segment, Evidence::Footer, None)
    }

    fn insert(
        &self,
        held: &mut Held,
        path: &str,
        segment: Option<u64>,
        evidence: Evidence,
        rows: Option<u64>,
    ) -> bool {
        let key = key_of(file_of(path, segment), evidence);
        if held.keys.contains(&key) {
            return false;
        }
        if held.keys.len() >= self.most_keys {
            held.more = held.more.saturating_add(1);
            held.may_repeat = true;
            return true;
        }
        held.keys.insert(key);
        if held.listed.len() < self.most_listed {
            held.listed.push(Damage {
                path: path.to_owned(),
                evidence,
                rows,
            });
        } else {
            held.more = held.more.saturating_add(1);
        }
        true
    }

    /// Record a set aside of a segment: in place of an earlier one of its path, so the end of a
    /// move takes the place of its start.
    pub fn aside(&self, aside: Aside) {
        let mut held = self.held();
        if let Some(at) = held.asides.iter().position(|one| one.path == aside.path) {
            held.asides[at] = aside;
        } else if held.asides.len() < ASIDES_LISTED {
            held.asides.push(aside);
        }
    }

    /// The evidence listed, in the order of its record.
    #[must_use]
    pub fn listed(&self) -> Vec<Damage> {
        self.held().listed.clone()
    }

    /// The set asides listed, in the order of their first record.
    #[must_use]
    pub fn asides(&self) -> Vec<Aside> {
        self.held().asides.clone()
    }

    /// Note what the bind of the account did with `set-aside/`.
    pub fn note_room(&self, room: crate::retention::AsideRoom) {
        self.held().room = Some(room);
    }

    /// What the bind of the account did with `set-aside/`, where it did anything.
    #[must_use]
    pub fn room(&self) -> Option<crate::retention::AsideRoom> {
        self.held().room.clone()
    }

    /// Note the hours that the rollups of the run hold without a count, with the questions of
    /// them so far. None leaves the note as it is, as the rollups of a run that stopped give none.
    pub fn note_uncounted(&self, uncounted: Option<Uncounted>) {
        if uncounted.is_some() {
            self.held().uncounted = uncounted;
        }
    }

    /// The hours that the start of the run left without a count, where it left any.
    #[must_use]
    pub fn uncounted(&self) -> Option<Uncounted> {
        self.held().uncounted
    }

    /// The count of the evidence past the list, where there is any.
    #[must_use]
    pub fn more(&self) -> Option<More> {
        let held = self.held();
        (held.more > 0).then_some(More {
            count: held.more,
            may_repeat: held.may_repeat,
        })
    }
}
