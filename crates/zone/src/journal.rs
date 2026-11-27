//! The journal of a zone as bytes: the header and the transactions of `updates.jnl`.
//!
//! This module writes and reads the bytes alone. The file belongs to the command applier in
//! `config`, which opens, appends and syncs it, and which decides what a short last frame means
//! by reading the ledger. The reader here only says where the whole frames end and why.
//!
//! [`read`] reads a journal from its bytes, every record of it. [`outline`] reads it the same way
//! for a reader that takes no record. It decodes and checks one record at a time, and keeps none
//! past it. [`extent`] keeps nothing of the frames but the last sequence, and [`decode`] gives the
//! outline and the records in one pass, for a replay. One loop reads all four, so they refuse the
//! same journals alike.
//!
//! [`Frames`] reads a journal from a source a frame at a time,
//! with one frame in memory, for a reader that does not hold the whole file: the copy of a prune.
//! It opens no file: the caller hands it one.

use std::io::{self, Read};
use std::num::NonZeroU64;

use dns_proto::{Name, Record, RecordType, Serial};

use crate::{Expiry, Notes, RecordComment, ZoneId};

/// The layout of the bytes: the size of each part that has one.
mod layout {
    use crate::ZoneId;

    /// The first octets of every journal. The digit is the version of the format.
    pub(super) const MAGIC: [u8; 8] = *b"TADORUJ1";
    /// The octets of a checksum, which `blake3` gives.
    pub(super) const CHECKSUM: usize = 32;
    /// The header: the magic, the length of the zone id and the id padded with zeros to the
    /// longest id, the journal id, the base and its checksum, the flag of a replacement, its
    /// point and the journal it replaces, and the checksum. One size for every header, so no octet of it can change
    /// where the checksum is read. Review found a flipped length that made a whole header short.
    pub(super) const HEADER: usize =
        MAGIC.len() + 1 + ZoneId::MAX + 16 + 8 + CHECKSUM + 1 + 8 + 16 + CHECKSUM;
    /// The length of a frame and its check, before the transaction.
    pub(super) const LENGTH: usize = 4 + 4;
    /// The smallest transaction after the length and its check: the kind, the sequence, the two
    /// serials, the time, the command, two counts of zero, and the checksum. A frame with no note
    /// has no section of notes, so it is the smallest.
    pub(super) const SMALLEST: usize = 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4 + CHECKSUM;
    /// The fields of a note after its record: the length of its comment, and its expiry time.
    pub(super) const NOTE: usize = 4 + 8;
}

/// The most octets of one frame that the writer writes, its length and check included: 512 MiB.
/// The writer refuses a longer transaction as it encodes it. The reader takes any length
/// that four octets say, as every build did, so no journal on a disk stops reading.
///
/// It follows from the largest transaction that a writer of today makes, as an argument. A frame
/// removes records of the zone before and adds records of the zone after, and its other writers
/// hold 1 MiB at most (an edit) or no record (a mark). The room holds the zone after a change to a
/// text bound of 16 MiB, with every name in full. A zone read from its files holds 32 MiB of text
/// and 100,000 records at most. A record in wire form takes at most 16/3 octets for each octet of
/// its text, which a list of `::` in an `ipv6hint` gives (16 octets for `::,`), and 832 more: 256
/// for each of its three names at most, which its text can leave out or write relative, and its
/// fixed fields. A test holds the ratio over the widest text of each type. So a frame holds about
/// 16/3 x 16 MiB + 16/3 x 32 MiB + 100,000 x 832 octets, 335 MiB. A note writes a record of the
/// zone after again, with its comment, which the text bound of the zone after counts, and 12
/// octets. So the notes of every record of the zone after add about 16/3 x 16 MiB more, and 12
/// octets for each note, and a frame holds about 450 MiB. A comment says its length in four octets,
/// and the bound holds it. A legal change past the bound, such as the shrink of a zone that an
/// older build let grow past its room, is refused with nothing written.
pub const MAX_FRAME: usize = 512 * 1024 * 1024;

// A frame at the most says its length in four octets, on every target.
const _: () = assert!(MAX_FRAME - layout::LENGTH <= u32::MAX as usize);

/// The bound of [`Transaction::write`]: [`MAX_FRAME`], or the smaller bound that a test sets. A
/// test can only lower it, so no build writes a frame past [`MAX_FRAME`].
fn writer_bound() -> usize {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    if let Some(bound) = WRITER_BOUND.with(std::cell::Cell::get) {
        return bound.min(MAX_FRAME);
    }
    MAX_FRAME
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by a test to hold the writer to fewer octets than [`MAX_FRAME`], so a test tells the
    /// bound of the writer from the reader with a frame of a few records.
    static WRITER_BOUND: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Run `run` with the writer of this thread held to `bound` octets of a frame, or to [`MAX_FRAME`]
/// where `bound` is larger, and give the bound before it back when `run` returns or panics. For a
/// test of another crate that needs a frame past the bound of the writer without a frame of 512
/// MiB, such as the cut of `config`. The feature `test-support` turns it on in a build with debug
/// assertions, which a crate names in its `[dev-dependencies]` alone.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn with_writer_bound<T>(bound: usize, run: impl FnOnce() -> T) -> T {
    /// Gives the bound before it back on its drop, a panic included.
    struct Held(Option<usize>);
    impl Drop for Held {
        fn drop(&mut self) {
            WRITER_BOUND.with(|held| held.set(self.0));
        }
    }
    let _held = Held(WRITER_BOUND.with(|held| held.replace(Some(bound))));
    run()
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn with_writer_bound() {}

#[cfg(test)]
thread_local! {
    /// The largest capacity of the buffer in which the check of form writes a record again, since
    /// a test set it to zero, so a test sees that the check holds one record and not a frame.
    static SCRATCH_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The largest capacity of the lists of records of a frame that [`read`] decoded, noted after
    /// each frame, read or refused, since a test set it to zero: the lists take no size from a
    /// count of the frame.
    static LISTS_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The random id of one journal, which each outcome row of the ledger records beside the sequence
/// number. A journal made again gets a new one, so a row of the old journal never reads as a row of
/// the new. The caller makes it, because `zone` takes no randomness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JournalId([u8; 16]);

impl JournalId {
    pub fn new(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    pub fn octets(&self) -> [u8; 16] {
        self.0
    }
}

/// The header of a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub zone: ZoneId,
    pub id: JournalId,
    /// The sequence number of the transaction before the first frame. The first journal of a zone
    /// starts at 0. A cut keeps the base of the journal that it cuts, so it keeps its numbering. A
    /// remake starts at 0 again, with a numbering of its own. The prune moves the base
    /// forward later, of any journal, so the reader holds no rule of the base.
    pub base: u64,
    /// The checksum of the transaction before the first frame, or zeros where there was none.
    pub base_checksum: [u8; 32],
    /// The journal that this one replaces, and how, or `None` for the first journal of a zone.
    pub replacement: Option<Replacement>,
}

/// How a journal replaces another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// A cut keeps the frames of `from` up to the sequence `at`, and its header base
    /// (`tadoru zone journal cut`).
    Cut { at: u64, from: JournalId },
    /// A remake keeps no frame. It is made with a base of 0 and a checksum of zeros, and its point
    /// is 0. `from` is `None` where it replaces no journal (`tadoru zone journal remake`).
    Remake { from: Option<JournalId> },
}

/// What a transaction does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Change,
    Freeze,
    Thaw,
    Base,
}

impl Kind {
    /// Whether the kind is a mark of the journal, a freeze, a thaw or a base, which changes no
    /// record.
    pub fn is_mark(self) -> bool {
        self != Self::Change
    }
}

impl core::fmt::Display for Kind {
    /// The name of the kind.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Change => "change",
            Self::Freeze => "freeze",
            Self::Thaw => "thaw",
            Self::Base => "base",
        })
    }
}

/// How a record left the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    Deleted,
    TurnedOff,
    DeletedWhileOff,
}

/// How a record came into the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addition {
    New,
    TurnedOn,
    AddedOff,
}

/// A record that a transaction removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    pub record: Record<'static>,
    pub how: Removal,
}

/// A record that a transaction added, with its refresh time in seconds since 1970, which aging
/// reads. `None` for a record that never ages, such as one the API added. The wire writes `None`
/// as zero, which no refresh time is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub record: Record<'static>,
    pub refreshed: Option<NonZeroU64>,
    pub how: Addition,
}

/// The notes of one record after a transaction: its comment and its expiry time, or `None` where
/// the transaction clears them. A note states the whole notes of its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Noted {
    pub record: Record<'static>,
    pub notes: Option<Notes>,
}

/// One transaction of the journal, written whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub kind: Kind,
    /// One more than the transaction before.
    pub sequence: u64,
    pub serial_before: Serial,
    pub serial_after: Serial,
    /// Seconds since 1970 in UTC.
    pub time: u64,
    /// The first 16 octets of the `blake3` digest of the command id, which the recovery of a
    /// command reads.
    pub command: [u8; 16],
    pub removed: Vec<Removed>,
    pub added: Vec<Added>,
    /// The notes of the records that the transaction notes, which the replay applies after the
    /// removals and the adds. A frame with none writes no section of notes, so it is the frame of a
    /// build before notes, octet for octet.
    pub noted: Vec<Noted>,
}

/// Why a transaction could not be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JournalError {
    /// A record with no wire form, named by its owner and its type, so the caller reports the
    /// record that failed where an owner holds records of more than one type.
    #[error("the record {name} {rtype} does not write: {reason}")]
    Record {
        name: Name<'static>,
        rtype: RecordType,
        reason: String,
    },
    #[error("a transaction of {records} records holds more than a count can say")]
    TooManyRecords { records: usize },
    /// A frame past [`MAX_FRAME`]: `octets` is its length so far, the octets after its length and
    /// check, where the writer stopped.
    #[error("a transaction of {octets} octets or more is longer than the largest frame")]
    TooLong { octets: usize },
    /// A freeze, a thaw or a base changes no record, so it holds none, and no note.
    #[error("a {kind} changes no record, and holds none")]
    MarkHoldsRecords { kind: Kind },
    /// A freeze records the serial of the zone, so its serial before and after are one.
    #[error("a freeze records one serial, and this one moves it from {before} to {after}")]
    FreezeMovesSerial { before: Serial, after: Serial },
    /// A time of the change that no `Addition::New` of the frame carries: a time on a record that
    /// the change turns on, or on a record that it does not add. The frame would drop it, so it is
    /// refused. Review found such a time dropped without a word.
    #[error("the time of {name} {rtype} goes on no new record of the frame")]
    TimeUnwritten {
        name: Name<'static>,
        rtype: RecordType,
    },
}

impl Transaction {
    /// The freeze at `sequence` of a zone at `serial`, made at `time` by the command whose digest
    /// is `command`. It holds no record, and its serial before and after are the serial of the
    /// zone at the freeze.
    pub fn freeze(sequence: u64, serial: Serial, time: u64, command: [u8; 16]) -> Self {
        Self {
            kind: Kind::Freeze,
            sequence,
            serial_before: serial,
            serial_after: serial,
            time,
            command,
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        }
    }

    /// The change at `sequence` that holds `change`, from the first serial of `serials` to the
    /// second, made at `time` by the command whose digest is `command`.
    ///
    /// A record of `change` goes with the flag that says how it moved. A record removed and added
    /// off as written is turned off, because the replay moves the record removed to the list. A
    /// record removed off and added with the same owner in any case, type and canonical data is
    /// turned on, whatever its lifetime, because the replay takes a record of the list by that
    /// identity and serves the one added. A record removed off alone is deleted while off, and one
    /// added off alone is added off. The records deleted come first, in the order of
    /// `change.removed`, then those turned off, in the order of `change.off_added`, which is the
    /// order that the replay gives the list of records turned off, then those deleted while off.
    /// Review found the records turned off in the order of the zone, which a record change does not
    /// keep. The records added come in the order of `change.added`, then those added off. Only an
    /// `Addition::New` takes a refresh time, the one that `change.times` holds for that record. A
    /// record turned on or added off has none, so a change that gives one a time, or gives a time
    /// to a record that it does not add, is refused with [`JournalError::TimeUnwritten`] rather
    /// than written without it. The notes of `change` are the notes of the frame, in their order.
    pub fn change(
        sequence: u64,
        (serial_before, serial_after): (Serial, Serial),
        time: u64,
        command: [u8; 16],
        change: &crate::Change,
    ) -> Result<Self, JournalError> {
        let ids =
            |records: &[Record<'static>]| -> std::collections::HashSet<crate::update::Identity> {
                records.iter().map(crate::update::identity).collect()
            };
        let keys = |records: &[Record<'static>]| -> std::collections::HashSet<crate::RecordKey> {
            records.iter().map(crate::record_key).collect()
        };
        let (removed, off_added) = (ids(&change.removed), ids(&change.off_added));
        let (added, off_removed) = (keys(&change.added), keys(&change.off_removed));
        // The time of each added record that carries one, by the record as written in `added`.
        let times: std::collections::HashMap<crate::update::Identity, NonZeroU64> = change
            .times
            .iter()
            .map(|(record, time)| (crate::update::identity(record), NonZeroU64::from(*time)))
            .collect();
        // Each time goes on an `Addition::New`: a record that the change adds and does not turn on.
        let new: std::collections::HashSet<crate::update::Identity> = change
            .added
            .iter()
            .filter(|record| !off_removed.contains(&crate::record_key(record)))
            .map(crate::update::identity)
            .collect();
        if let Some((record, _)) = change
            .times
            .iter()
            .find(|(record, _)| !new.contains(&crate::update::identity(record)))
        {
            return Err(JournalError::TimeUnwritten {
                name: record.name.clone(),
                rtype: record.record_type(),
            });
        }
        let removals = change
            .removed
            .iter()
            .filter(|record| !off_added.contains(&crate::update::identity(record)))
            .map(|record| Removed {
                record: record.clone(),
                how: Removal::Deleted,
            })
            .chain(
                change
                    .off_added
                    .iter()
                    .filter(|record| removed.contains(&crate::update::identity(record)))
                    .map(|record| Removed {
                        record: record.clone(),
                        how: Removal::TurnedOff,
                    }),
            )
            .chain(
                change
                    .off_removed
                    .iter()
                    .filter(|record| !added.contains(&crate::record_key(record)))
                    .map(|record| Removed {
                        record: record.clone(),
                        how: Removal::DeletedWhileOff,
                    }),
            );
        let additions = change
            .added
            .iter()
            .map(|record| {
                let how = match off_removed.contains(&crate::record_key(record)) {
                    true => Addition::TurnedOn,
                    false => Addition::New,
                };
                // Only a new record carries a time.
                let refreshed = match how {
                    Addition::New => times.get(&crate::update::identity(record)).copied(),
                    _ => None,
                };
                Added {
                    record: record.clone(),
                    refreshed,
                    how,
                }
            })
            .chain(
                change
                    .off_added
                    .iter()
                    .filter(|record| !removed.contains(&crate::update::identity(record)))
                    .map(|record| Added {
                        record: record.clone(),
                        refreshed: None,
                        how: Addition::AddedOff,
                    }),
            );
        Ok(Self {
            kind: Kind::Change,
            sequence,
            serial_before,
            serial_after,
            time,
            command,
            removed: removals.collect(),
            added: additions.collect(),
            noted: change.notes.clone(),
        })
    }

    /// The thaw at `sequence` of a zone frozen at `frozen`, whose file is at `serial`. It holds
    /// no record. It is a base: the file holds the zone at its mark, and no replay crosses it.
    pub fn thaw(
        sequence: u64,
        frozen: Serial,
        serial: Serial,
        time: u64,
        command: [u8; 16],
    ) -> Self {
        Self {
            kind: Kind::Thaw,
            sequence,
            serial_before: frozen,
            serial_after: serial,
            time,
            command,
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        }
    }
}

/// Where the reading of a journal stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Every octet belongs to a whole transaction.
    Whole,
    /// The last frame is short at `offset`: its length is incomplete, or it passes its check, says
    /// a size that a transaction can have, and asks for more octets than the file holds. The
    /// command applier decides from the ledger whether that is a torn append it cuts.
    Short { offset: usize },
    /// The frame at `offset` is damaged, and nothing at or after it is read.
    Damaged { offset: usize, why: Damage },
}

/// What makes a frame damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// The length fails its check.
    Length,
    /// The length passes its check and says a size that no transaction has.
    Size,
    /// The transaction fails its checksum.
    Checksum,
    /// The checksum holds and the fields do not read: a kind, a flag, a count or a record, or they
    /// read and write again to other octets.
    Fields,
    /// The sequence number is not one more than the one before.
    Sequence,
}

/// The journal as read: its header, the whole transactions with their checksums, and where the
/// reading stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub header: Header,
    pub transactions: Vec<(Transaction, [u8; 32])>,
    pub end: End,
}

/// The journal as [`outline`] reads it: what [`read`] reads, with no record kept. A reader that
/// takes no record reads this, so it holds a [`Summary`] for each frame and not the records. While
/// the reading checks a frame, it holds one decoded record and that record written again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outline {
    pub header: Header,
    pub frames: Vec<Summary>,
    pub end: End,
}

/// One whole frame as [`outline`] reads it: the fields before its records, its checksum, its
/// octets and how many records of each flag it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub kind: Kind,
    pub sequence: u64,
    pub serial_before: Serial,
    pub serial_after: Serial,
    pub time: u64,
    pub command: [u8; 16],
    pub checksum: [u8; 32],
    /// How many octets the frame takes in the journal, its length and check included.
    pub length: u64,
    pub counts: Counts,
}

/// How many records of a frame carry each flag: the removed records by their [`Removal`], and the
/// added ones by their [`Addition`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub deleted: u32,
    pub turned_off: u32,
    pub deleted_while_off: u32,
    pub new: u32,
    pub turned_on: u32,
    pub added_off: u32,
}

/// The journal as [`decode`] reads it: its outline, and the transaction of each whole frame with
/// every record. The two come from one pass, so the transaction of each frame pairs with its
/// summary, in order, as [`Decoded::frames`] gives them, and no other value can be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    outline: Outline,
    transactions: Vec<Transaction>,
}

impl Decoded {
    /// The outline of the journal.
    pub fn outline(&self) -> &Outline {
        &self.outline
    }

    /// The summary and the transaction of each whole frame, in the order of the journal.
    pub fn frames(&self) -> impl Iterator<Item = (&Summary, &Transaction)> {
        self.outline.frames.iter().zip(&self.transactions)
    }
}

/// The journal as [`extent`] reads it: its header, the sequence of its last whole frame, or the
/// base of the header where it holds none, and where the reading stopped. Nothing of the frames
/// is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    pub header: Header,
    pub sequence: u64,
    pub end: End,
}

impl Outline {
    /// The sequence of the last whole frame, or the base of the header where there is none.
    pub fn sequence(&self) -> u64 {
        self.frames
            .last()
            .map_or(self.header.base, |frame| frame.sequence)
    }

    /// Whether the zone of the journal is frozen, from the marks of its frames.
    ///
    /// A freeze stands until the thaw that follows it at once, because nothing else appends to a
    /// frozen zone. A thaw starts from the serial of its freeze. A thaw that is the first frame of a
    /// journal whose header base is past 0 follows a freeze that a prune dropped, so it is in order.
    /// A cut keeps the base of the journal it cuts, and the first journal and a remake start at 0,
    /// so no other journal can have dropped the freeze. Any other order is refused: no writer makes
    /// it, and the start stops the zone.
    pub fn state(&self) -> Result<Freezing, OrderError> {
        let marks = self.frames.iter().map(|frame| Mark {
            kind: frame.kind,
            sequence: frame.sequence,
            serial_before: frame.serial_before,
            time: frame.time,
        });
        freezing(self.header.base, marks)
    }
}

impl Summary {
    /// The summary of `transaction`, read with `checksum` from a frame of `length` octets.
    fn of(transaction: &Transaction, checksum: [u8; 32], length: usize) -> Self {
        Self {
            kind: transaction.kind,
            sequence: transaction.sequence,
            serial_before: transaction.serial_before,
            serial_after: transaction.serial_after,
            time: transaction.time,
            command: transaction.command,
            checksum,
            length: u64::try_from(length).unwrap_or(u64::MAX),
            counts: Counts::of(transaction),
        }
    }
}

impl Counts {
    /// The counts of the records of `transaction`.
    pub fn of(transaction: &Transaction) -> Self {
        let mut counts = Self::default();
        for removed in &transaction.removed {
            counts.note_removal(removed.how);
        }
        for added in &transaction.added {
            counts.note_addition(added.how);
        }
        counts
    }

    /// Count the record of `entry`, as [`walk`] read it.
    fn note(&mut self, entry: &Entry<'_>) {
        match entry {
            Entry::Removed(_, how) => self.note_removal(*how),
            Entry::Added(_, _, how) => self.note_addition(*how),
            Entry::Noted(..) => {}
        }
    }

    fn note_removal(&mut self, how: Removal) {
        let count = match how {
            Removal::Deleted => &mut self.deleted,
            Removal::TurnedOff => &mut self.turned_off,
            Removal::DeletedWhileOff => &mut self.deleted_while_off,
        };
        *count = count.saturating_add(1);
    }

    fn note_addition(&mut self, how: Addition) {
        let count = match how {
            Addition::New => &mut self.new,
            Addition::TurnedOn => &mut self.turned_on,
            Addition::AddedOff => &mut self.added_off,
        };
        *count = count.saturating_add(1);
    }
}

/// Why a journal has no header to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    /// The file is shorter than a header. The command applier decides what that means from the
    /// ledger and the generations, as it does for a short frame.
    #[error("the journal is shorter than its header")]
    Short,
    #[error("the journal does not start with the magic of this format")]
    Magic,
    /// The header fails its checksum, or its fields do not read.
    #[error("the header of the journal is damaged")]
    Damaged,
}

/// Why a header read from a source does not read: the source fails, or its octets do not read.
#[derive(Debug, thiserror::Error)]
pub enum HeaderReadError {
    #[error("the journal does not read: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Header(#[from] HeaderError),
}

impl Header {
    /// The octets of every header, so the first frame starts after them.
    pub const OCTETS: usize = layout::HEADER;

    /// Read the header at the start of `source`: its [`Header::OCTETS`] octets, or fewer where
    /// the source ends first, which read as [`Header::read`] reads them.
    pub fn read_from(source: &mut impl Read) -> Result<Self, HeaderReadError> {
        let mut octets = [0; layout::HEADER];
        let filled = fill(source, &mut octets)?;
        let (header, _) = Self::read(&octets[..filled])?;
        Ok(header)
    }

    /// Append the header, with its checksum: 162 octets, whatever it holds.
    pub fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&layout::MAGIC);
        let zone = self.zone.as_str().as_bytes();
        // A zone id holds 40 octets at the most, so its length fits one.
        out.push(u8::try_from(zone.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(zone);
        out.resize(out.len() + ZoneId::MAX - zone.len(), 0);
        out.extend_from_slice(&self.id.0);
        out.extend_from_slice(&self.base.to_be_bytes());
        out.extend_from_slice(&self.base_checksum);
        let (flag, at, from) = match self.replacement {
            None => (0, 0, [0; 16]),
            Some(Replacement::Cut { at, from }) => (1, at, from.0),
            Some(Replacement::Remake { from }) => (2, 0, from.map_or([0; 16], |from| from.0)),
        };
        out.push(flag);
        out.extend_from_slice(&at.to_be_bytes());
        out.extend_from_slice(&from);
        let checksum = *blake3::hash(&out[start..]).as_bytes();
        out.extend_from_slice(&checksum);
    }

    /// Read the header at the start of `bytes`, and the octets it takes.
    pub fn read(bytes: &[u8]) -> Result<(Self, usize), HeaderError> {
        if bytes
            .get(..layout::MAGIC.len())
            .is_some_and(|magic| magic != layout::MAGIC)
        {
            return Err(HeaderError::Magic);
        }
        let header = bytes.get(..layout::HEADER).ok_or(HeaderError::Short)?;
        let (signed, checksum) = header.split_at(layout::HEADER - layout::CHECKSUM);
        if checksum != blake3::hash(signed).as_bytes() {
            return Err(HeaderError::Damaged);
        }
        Self::fields(signed)
            .map(|header| (header, layout::HEADER))
            .ok_or(HeaderError::Damaged)
    }

    /// The fields of a header whose checksum holds, where each is one this module writes.
    fn fields(signed: &[u8]) -> Option<Self> {
        let mut at = Cursor {
            bytes: signed,
            pos: layout::MAGIC.len(),
        };
        let length = usize::from(at.u8()?);
        let padded = at.take(ZoneId::MAX)?;
        let (zone, padding) = padded.split_at_checked(length)?;
        if padding.iter().any(|octet| *octet != 0) {
            return None;
        }
        let zone = ZoneId::new(core::str::from_utf8(zone).ok()?).ok()?;
        let id = JournalId(at.array()?);
        // The id of zeros names no journal, so no journal has it as its own: no writer makes it,
        // and the ledger refuses it as the id of a journal.
        if id.0 == [0; 16] {
            return None;
        }
        let base = at.u64()?;
        let base_checksum = at.array()?;
        let (flag, point, from) = (at.u8()?, at.u64()?, at.array()?);
        // The id of zeros names no journal, and no journal replaces itself. A cut names the
        // journal it cuts. A remake keeps no frame, so it has no point. The rules of the base hold
        // when a journal is made, not here, because the prune moves the base of any journal.
        let replacement = match flag {
            0 if point == 0 && from == [0; 16] => None,
            1 if from != [0; 16] && from != id.0 => Some(Replacement::Cut {
                at: point,
                from: JournalId(from),
            }),
            2 if point == 0 && (from == [0; 16] || from != id.0) => Some(Replacement::Remake {
                from: (from != [0; 16]).then_some(JournalId(from)),
            }),
            _ => return None,
        };
        Some(Self {
            zone,
            id,
            base,
            base_checksum,
            replacement,
        })
    }
}

impl Transaction {
    /// Append the transaction as one frame, and return its checksum. On an error nothing is
    /// appended.
    ///
    /// The frame is the length of the transaction after the length and its check, the first
    /// four octets of the `blake3` digest of the length, the fields, and the `blake3` checksum of
    /// every octet before it, the length included.
    ///
    /// A freeze, a thaw or a base that holds a record or a note is refused, and so is a freeze that
    /// moves the serial. The reader reads such a frame as damage, because it does not write again.
    /// A frame past [`MAX_FRAME`] is refused too, as soon as its encoding passes the
    /// bound, and before the octets of a comment that would pass it are copied.
    ///
    /// The notes come after the adds, where the transaction holds one: their count, then each
    /// record, the length of its comment in four octets and its octets, and its expiry time in
    /// seconds since 1970. A length of 0 is no comment and a time of 0 no expiry time. A
    /// transaction with no note writes no section, so its frame is the frame of a build before
    /// notes.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<[u8; 32], JournalError> {
        self.write_within(out, writer_bound())
    }

    /// [`Transaction::write`] with a frame of `largest` octets at the most, so a test holds the
    /// bound with a few records. The frame is encoded in `out` itself, with the bound checked after
    /// each record, and `out` is cut back to where it was on an error.
    fn write_within(&self, out: &mut Vec<u8>, largest: usize) -> Result<[u8; 32], JournalError> {
        let start = out.len();
        let written = self.encode(out, start, largest);
        if written.is_err() {
            out.truncate(start);
        }
        written
    }

    /// The frame of [`Transaction::write_within`], from `start` of `out`.
    fn encode(
        &self,
        out: &mut Vec<u8>,
        start: usize,
        largest: usize,
    ) -> Result<[u8; 32], JournalError> {
        let holds = !(self.removed.is_empty() && self.added.is_empty() && self.noted.is_empty());
        if self.kind.is_mark() && holds {
            return Err(JournalError::MarkHoldsRecords { kind: self.kind });
        }
        if self.kind == Kind::Freeze && self.serial_before != self.serial_after {
            return Err(JournalError::FreezeMovesSerial {
                before: self.serial_before,
                after: self.serial_after,
            });
        }
        // The length of the frame so far and `more` octets to come, the checksum included, held to
        // the bound.
        let within_after = |out: &Vec<u8>, more: usize| {
            let octets =
                (out.len() - start - layout::LENGTH + layout::CHECKSUM).saturating_add(more);
            match octets > largest.saturating_sub(layout::LENGTH) {
                true => Err(JournalError::TooLong { octets }),
                false => Ok(octets),
            }
        };
        let within = |out: &Vec<u8>| within_after(out, 0);
        out.extend_from_slice(&[0; layout::LENGTH]);
        out.push(match self.kind {
            Kind::Change => 0,
            Kind::Freeze => 1,
            Kind::Thaw => 2,
            Kind::Base => 3,
        });
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.serial_before.value().to_be_bytes());
        out.extend_from_slice(&self.serial_after.value().to_be_bytes());
        out.extend_from_slice(&self.time.to_be_bytes());
        out.extend_from_slice(&self.command);
        out.extend_from_slice(&count(self.removed.len())?.to_be_bytes());
        for removed in &self.removed {
            write_record(&removed.record, out)?;
            out.push(match removed.how {
                Removal::Deleted => 0,
                Removal::TurnedOff => 1,
                Removal::DeletedWhileOff => 2,
            });
            within(out)?;
        }
        out.extend_from_slice(&count(self.added.len())?.to_be_bytes());
        for added in &self.added {
            write_record(&added.record, out)?;
            let refreshed = added.refreshed.map_or(0, NonZeroU64::get);
            out.extend_from_slice(&refreshed.to_be_bytes());
            out.push(match added.how {
                Addition::New => 0,
                Addition::TurnedOn => 1,
                Addition::AddedOff => 2,
            });
            within(out)?;
        }
        if !self.noted.is_empty() {
            out.extend_from_slice(&count(self.noted.len())?.to_be_bytes());
        }
        for noted in &self.noted {
            write_record(&noted.record, out)?;
            let notes = noted.notes.as_ref();
            let comment = notes
                .and_then(Notes::comment)
                .map_or("", RecordComment::as_str);
            let octets = within_after(out, layout::NOTE + comment.len())?;
            let length =
                u32::try_from(comment.len()).map_err(|_| JournalError::TooLong { octets })?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(comment.as_bytes());
            let expiry = notes.and_then(Notes::expiry).map_or(0, Expiry::get);
            out.extend_from_slice(&expiry.to_be_bytes());
        }
        let octets = within(out)?;
        let length = u32::try_from(octets).map_err(|_| JournalError::TooLong { octets })?;
        out[start..start + 4].copy_from_slice(&length.to_be_bytes());
        out[start + 4..start + layout::LENGTH].copy_from_slice(&length_check(length));
        let checksum = *blake3::hash(&out[start..]).as_bytes();
        out.extend_from_slice(&checksum);
        Ok(checksum)
    }
}

/// Read a journal: the header, then each transaction until the bytes end or a frame does not
/// read. A transaction reads only where each of its records, written again on its own, gives the
/// octets it was read from, so a name compressed into a record reads as damage.
pub fn read(bytes: &[u8]) -> Result<Reading, HeaderError> {
    let (header, transactions, _, end) = scan(bytes, |frame, sequence, scratch| {
        let (transaction, checksum) = transaction_of(frame, sequence, scratch)?;
        let sequence = transaction.sequence;
        Ok(((transaction, checksum), sequence))
    })?;
    Ok(Reading {
        header,
        transactions,
        end,
    })
}

/// Read a journal as [`read`] does, and keep no record: the header, where the reading stopped,
/// and a [`Summary`] of each whole frame. Each record is still read and checked, so a journal
/// reads, or is damage of the same kind at the same offset, as [`read`] says. The check holds one
/// decoded record and that record written again, and drops both before the next record.
pub fn outline(bytes: &[u8]) -> Result<Outline, HeaderError> {
    let (header, frames, _, end) = scan(bytes, |frame, sequence, scratch| {
        let summary = summary_of(frame, sequence, scratch)?;
        Ok((summary, summary.sequence))
    })?;
    Ok(Outline {
        header,
        frames,
        end,
    })
}

/// Read a journal as [`read`] does, and give its outline and the transaction of each of its
/// frames, with every record, in one pass: the reading of a replay.
pub fn decode(bytes: &[u8]) -> Result<Decoded, HeaderError> {
    let mut transactions = Vec::new();
    let (header, frames, _, end) = scan(bytes, |frame, sequence, scratch| {
        let (transaction, checksum) = transaction_of(frame, sequence, scratch)?;
        let summary = Summary::of(&transaction, checksum, frame.len());
        transactions.push(transaction);
        Ok((summary, summary.sequence))
    })?;
    let outline = Outline {
        header,
        frames,
        end,
    };
    Ok(Decoded {
        outline,
        transactions,
    })
}

/// Read a journal as [`read`] does, and keep nothing of its frames: the header, the sequence of
/// the last whole frame, and where the reading stopped.
pub fn extent(bytes: &[u8]) -> Result<Extent, HeaderError> {
    let (header, _, sequence, end) = scan(bytes, |frame, sequence, scratch| {
        let (head, _) = frame_body(frame, sequence, scratch, drop)?;
        Ok(((), head.sequence))
    })?;
    Ok(Extent {
        header,
        sequence,
        end,
    })
}

/// The one loop of [`read`], [`outline`], [`decode`] and [`extent`]: the header, then each whole
/// frame as `frame_of` keeps it, the sequence of the last of them or the base, and where the
/// reading stopped. `frame_of` gets the octets of one frame whose length read, the sequence before
/// it and the buffer of the check of its form, and gives what it keeps with the sequence of the
/// frame, or its damage. Each `frame_of` checks the frame with [`frame_body`], so the readers
/// refuse alike, at the same offset, and differ only in what they keep.
fn scan<T>(
    bytes: &[u8],
    mut frame_of: impl FnMut(&[u8], u64, &mut Vec<u8>) -> Result<(T, u64), Damage>,
) -> Result<(Header, Vec<T>, u64, End), HeaderError> {
    let (header, mut offset) = Header::read(bytes)?;
    let mut kept = Vec::new();
    let mut sequence = header.base;
    let mut scratch = Vec::new();
    let end = loop {
        let Some(rest) = bytes.get(offset..).filter(|rest| !rest.is_empty()) else {
            break End::Whole;
        };
        let total = match frame_octets(rest) {
            Ok(total) => total,
            Err(None) => break End::Short { offset },
            Err(Some(why)) => break End::Damaged { offset, why },
        };
        let Some(frame) = rest.get(..total) else {
            break End::Short { offset };
        };
        match frame_of(frame, sequence, &mut scratch) {
            Ok((one, next)) => {
                kept.push(one);
                sequence = next;
                offset += total;
            }
            Err(why) => break End::Damaged { offset, why },
        }
    };
    Ok((header, kept, sequence, end))
}

/// The summary of `frame`, the octets of one frame whose length [`frame_octets`] read, where it
/// follows the transaction of `sequence`: [`frame_body`], with each record counted by its flag and
/// dropped.
fn summary_of(frame: &[u8], sequence: u64, scratch: &mut Vec<u8>) -> Result<Summary, Damage> {
    let mut counts = Counts::default();
    let (head, checksum) = frame_body(frame, sequence, scratch, |entry| counts.note(&entry))?;
    Ok(head.summary(checksum, frame.len(), counts))
}

/// The octets of the frame whose length and check start `head`, those eight included. `Err(None)`
/// where `head` holds fewer than eight octets, and the damage of the length otherwise.
fn frame_octets(head: &[u8]) -> Result<usize, Option<Damage>> {
    let mut at = Cursor {
        bytes: head,
        pos: 0,
    };
    let (length, check) = (at.u32().ok_or(None)?, at.array::<4>().ok_or(None)?);
    if check != length_check(length) {
        return Err(Some(Damage::Length));
    }
    // A size that no transaction has is damage, though the frame is short too: the length passed
    // its check, so it is the length that was written. Review found it read as short. Any length
    // that four octets say reads, past the bound of the writer too, so the frame of an
    // older build reads as it did. A sum that a target cannot hold is damage of the size.
    let length = usize::try_from(length).map_err(|_| Some(Damage::Size))?;
    if length < layout::SMALLEST {
        return Err(Some(Damage::Size));
    }
    layout::LENGTH.checked_add(length).ok_or(Some(Damage::Size))
}

/// The transaction of `frame`, the octets of one frame whose length [`frame_octets`] read, and its
/// checksum, where it follows the transaction of `sequence`: [`frame_body`], with each record kept.
/// The lists grow as records decode, so a count that the frame says costs nothing until its
/// records are there.
fn transaction_of(
    frame: &[u8],
    sequence: u64,
    scratch: &mut Vec<u8>,
) -> Result<(Transaction, [u8; 32]), Damage> {
    let (mut removed, mut added, mut noted) = (Vec::new(), Vec::new(), Vec::new());
    // A comment that the walk took and that no comment holds, which no walk gives. It is damage
    // rather than a note lost.
    let mut unheld = false;
    let read = frame_body(frame, sequence, scratch, |entry| match entry {
        Entry::Removed(record, how) => removed.push(Removed {
            record: record.into_owned(),
            how,
        }),
        Entry::Added(record, refreshed, how) => added.push(Added {
            record: record.into_owned(),
            refreshed,
            how,
        }),
        Entry::Noted(record, text, expiry) => {
            let comment = text.map(RecordComment::new);
            unheld |= comment.as_ref().is_some_and(Option::is_none);
            noted.push(Noted {
                record: record.into_owned(),
                notes: Notes::new(comment.flatten(), expiry),
            });
        }
    });
    #[cfg(test)]
    LISTS_HELD.with(|held| {
        let largest = removed
            .capacity()
            .max(added.capacity())
            .max(noted.capacity());
        held.set(held.get().max(largest));
    });
    let (head, checksum) = read?;
    if unheld {
        return Err(Damage::Fields);
    }
    Ok((head.into_transaction(removed, added, noted), checksum))
}

/// The fields before the records of `frame`, the octets of one frame whose length
/// [`frame_octets`] read, and its checksum, where it follows the transaction of `sequence`. Each
/// record goes to `take` as it is read, and `scratch` holds it written again.
///
/// The frame written again must be the same octets, or two journals that read alike can differ
/// on disk. A record is read from a slice of its own and written with no compression. So the
/// frame writes again to its octets where each record does, and the marks and the freeze keep
/// their rules. The check holds one record at a time, and no copy of the frame. The
/// format alone holds this, so a frame past the bound of the writer reads too. The kinds
/// of damage come in the order of the check that wrote the whole frame again. A field that does
/// not read comes first, then the sequence, then the form.
fn frame_body<'a>(
    frame: &'a [u8],
    sequence: u64,
    scratch: &mut Vec<u8>,
    take: impl FnMut(Entry<'a>),
) -> Result<(Head, [u8; 32]), Damage> {
    let split = frame
        .len()
        .checked_sub(layout::CHECKSUM)
        .ok_or(Damage::Size)?;
    let (signed, checksum) = frame.split_at(split);
    let checksum: [u8; 32] = checksum.try_into().map_err(|_| Damage::Size)?;
    if checksum != *blake3::hash(signed).as_bytes() {
        return Err(Damage::Checksum);
    }
    let body = signed.get(layout::LENGTH..).ok_or(Damage::Size)?;
    let walked = walk(body, scratch, take).ok_or(Damage::Fields)?;
    let head = walked.head;
    // No sequence follows the largest, so a base of `u64::MAX` takes no frame after it.
    if Some(head.sequence) != sequence.checked_add(1) {
        return Err(Damage::Sequence);
    }
    // A mark that holds a record, or a freeze that moves its serial, is a frame that the writer
    // refuses, so it does not write again.
    let mark_holds_records = head.kind.is_mark() && walked.records > 0;
    let freeze_moves = head.kind == Kind::Freeze && head.serial_before != head.serial_after;
    if walked.form == Form::Other || mark_holds_records || freeze_moves {
        return Err(Damage::Fields);
    }
    Ok((head, checksum))
}

/// Where [`Frames`] stopped, at [`Frames::offset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Every octet to the end of the source, or to the ceiling, belongs to a whole frame.
    Whole,
    /// The frame there is short where the source ends, as [`End::Short`] says.
    Short,
    /// The frame there is damaged, as [`End::Damaged`] says.
    Damaged(Damage),
    /// The frame there does not end at or before the ceiling. No octet past it was read.
    Ceiling,
}

/// One whole frame that [`Frames`] read: what its readers take of it, and no record.
#[derive(Debug)]
pub struct Frame<'a> {
    /// The sequence of its transaction.
    pub sequence: u64,
    pub checksum: [u8; 32],
    /// Where the frame starts in the journal.
    pub offset: u64,
    /// The octets of the frame as the journal holds them, its length and check included.
    pub octets: &'a [u8],
}

/// The frames of a journal read from a source one at a time, as [`read`] reads them, with one frame
/// in memory. Its buffer holds the largest frame that it read so far: a frame grows it to its own
/// length and no further, and to no more than the source holds, and a smaller frame after it keeps
/// it as it is. Each record of a frame is read, checked against its octets and dropped, so at its
/// peak the reading of a frame holds the octets of the frame, one decoded record, and that record
/// written again for the check of its form. It checks the comment of a note in place, and
/// makes no copy of it.
///
/// A ceiling makes it read no octet at or past an offset, so a reader that measured a file reads
/// what it measured and none of the frames that land after. A source that fails stops the reading:
/// the frame it was reading is lost, and [`Frames::stopped`] says nothing.
#[derive(Debug)]
pub struct Frames<R> {
    source: R,
    offset: u64,
    sequence: u64,
    ceiling: Option<u64>,
    buffer: Vec<u8>,
    /// The record that the check of form writes again: the largest record read so far.
    scratch: Vec<u8>,
    progress: Progress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    Reading,
    Stopped(Stop),
    Failed,
}

impl<R: Read> Frames<R> {
    /// The frames of `source`, which stands at `offset` of its journal, after the frame of
    /// `sequence`: after the header of the journal, the base of the header.
    pub fn new(source: R, offset: u64, sequence: u64) -> Self {
        Self {
            source,
            offset,
            sequence,
            ceiling: None,
            buffer: Vec::new(),
            scratch: Vec::new(),
            progress: Progress::Reading,
        }
    }

    /// Read no octet at or past `ceiling`, an offset of the journal.
    pub fn with_ceiling(self, ceiling: u64) -> Self {
        Self {
            ceiling: Some(ceiling),
            ..self
        }
    }

    /// The next whole frame, or `None` where the reading stopped. An error of the source stops it
    /// too, and every call after it gives `None`.
    pub fn next_frame(&mut self) -> io::Result<Option<Frame<'_>>> {
        if self.progress != Progress::Reading {
            return Ok(None);
        }
        let (sequence, checksum) = match self.step() {
            Ok(Ok(read)) => read,
            Ok(Err(stop)) => {
                self.progress = Progress::Stopped(stop);
                return Ok(None);
            }
            Err(error) => {
                self.progress = Progress::Failed;
                return Err(error);
            }
        };
        let offset = self.offset;
        // A frame holds 4 GiB at most, so its length fits any offset.
        self.offset = offset.saturating_add(self.buffer.len() as u64);
        self.sequence = sequence;
        Ok(Some(Frame {
            sequence,
            checksum,
            offset,
            octets: &self.buffer,
        }))
    }

    /// Why the reading stopped, once it did, and `None` while it reads or after a failed read.
    pub fn stopped(&self) -> Option<Stop> {
        match self.progress {
            Progress::Stopped(stop) => Some(stop),
            Progress::Reading | Progress::Failed => None,
        }
    }

    /// Where the next frame starts, or where the reading stopped.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The sequence of the last frame read, or the one that the reading started after.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The frame at the offset into the buffer, or why there is none.
    fn step(&mut self) -> io::Result<Result<(u64, [u8; 32]), Stop>> {
        let room = self
            .ceiling
            .map(|ceiling| ceiling.saturating_sub(self.offset));
        if room == Some(0) {
            return Ok(Err(Stop::Whole));
        }
        if room.is_some_and(|room| room < layout::LENGTH as u64) {
            return Ok(Err(Stop::Ceiling));
        }
        self.buffer.clear();
        self.buffer.resize(layout::LENGTH, 0);
        match fill(&mut self.source, &mut self.buffer)? {
            0 => return Ok(Err(Stop::Whole)),
            layout::LENGTH => {}
            _ => return Ok(Err(Stop::Short)),
        }
        let total = match frame_octets(&self.buffer) {
            Ok(total) => total,
            Err(None) => return Ok(Err(Stop::Short)),
            Err(Some(why)) => return Ok(Err(Stop::Damaged(why))),
        };
        if room.is_some_and(|room| room < total as u64) {
            return Ok(Err(Stop::Ceiling));
        }
        // The body comes in chunks that double up to the frame and never past it: a long length
        // over a short source costs what the source holds, and a frame costs its own octets.
        while self.buffer.len() < total {
            let filled = self.buffer.len();
            let chunk = (total - filled).min(filled.max(CHUNK));
            self.buffer.reserve_exact(chunk);
            self.buffer.resize(filled + chunk, 0);
            let read = fill(&mut self.source, &mut self.buffer[filled..])?;
            if read < chunk {
                self.buffer.truncate(filled + read);
                return Ok(Err(Stop::Short));
            }
        }
        let read = frame_body(&self.buffer, self.sequence, &mut self.scratch, drop);
        Ok(read
            .map(|(head, checksum)| (head.sequence, checksum))
            .map_err(Stop::Damaged))
    }
}

/// The first chunk of the body that [`Frames`] reads, which the chunks after it double.
const CHUNK: usize = 64 * 1024;

/// Fill `buffer` from `source` until it is full or the source ends, and say how many octets came.
/// An interrupted read is read again.
fn fill(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let (mut filled, length) = (0, buffer.len());
    while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match source.read(rest) {
            Ok(0) => break,
            // A source that says it read more than it was given counts as having filled it.
            Ok(read) => filled = filled.saturating_add(read).min(length),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// The fields of a transaction that come before its records.
#[derive(Debug, Clone, Copy)]
struct Head {
    kind: Kind,
    sequence: u64,
    serial_before: Serial,
    serial_after: Serial,
    time: u64,
    command: [u8; 16],
}

impl Head {
    /// The summary of a frame of these fields, read with `checksum` from `length` octets, whose
    /// records carry the flags of `counts`.
    fn summary(self, checksum: [u8; 32], length: usize, counts: Counts) -> Summary {
        Summary {
            kind: self.kind,
            sequence: self.sequence,
            serial_before: self.serial_before,
            serial_after: self.serial_after,
            time: self.time,
            command: self.command,
            checksum,
            length: u64::try_from(length).unwrap_or(u64::MAX),
            counts,
        }
    }

    /// The transaction of these fields and of `removed`, `added` and `noted`.
    fn into_transaction(
        self,
        removed: Vec<Removed>,
        added: Vec<Added>,
        noted: Vec<Noted>,
    ) -> Transaction {
        Transaction {
            kind: self.kind,
            sequence: self.sequence,
            serial_before: self.serial_before,
            serial_after: self.serial_after,
            time: self.time,
            command: self.command,
            removed,
            added,
            noted,
        }
    }
}

/// One record of a frame as [`walk`] read it, borrowed from the frame, with its flags, or with its
/// comment, which [`RecordComment::new`] takes, and its expiry time.
enum Entry<'a> {
    Removed(Record<'a>, Removal),
    Added(Record<'a>, Option<NonZeroU64>, Addition),
    Noted(Record<'a>, Option<&'a str>, Option<Expiry>),
}

/// Whether each record of a frame, written again on its own, gives the octets it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Every record does.
    Written,
    /// A record writes again to other octets, or does not write.
    Other,
}

/// The fields of a frame as [`walk`] read them.
struct Walked {
    head: Head,
    /// How many records the frame holds, removed, added and noted.
    records: u64,
    form: Form,
}

/// Read the fields of a transaction after its length and its check, and before its checksum, and
/// give each record to `take` as it is read. Each record is written again into `scratch` and held
/// to its octets, and the reading goes on after one that differs, so a field that does not read
/// further on is still a field that does not read. `None` where a field does not read.
///
/// Octets after the adds are a section of notes. Its count is not 0, so each set of notes has one
/// form, and a frame with no note has no section. A comment reads where its octets are text that
/// [`RecordComment::new`] takes as it stands, and an expiry time where [`Expiry::new`] takes it, so
/// each note writes again to its octets. A comment is checked in place and given to `take` as a
/// slice of the frame, so its length takes no memory, and a reader that keeps no record copies no
/// comment.
fn walk<'a>(
    bytes: &'a [u8],
    scratch: &mut Vec<u8>,
    mut take: impl FnMut(Entry<'a>),
) -> Option<Walked> {
    let mut at = Cursor { bytes, pos: 0 };
    let kind = match at.u8()? {
        0 => Kind::Change,
        1 => Kind::Freeze,
        2 => Kind::Thaw,
        3 => Kind::Base,
        _ => return None,
    };
    let head = Head {
        kind,
        sequence: at.u64()?,
        serial_before: Serial::new(at.u32()?),
        serial_after: Serial::new(at.u32()?),
        time: at.u64()?,
        command: at.array()?,
    };
    let (mut records, mut form) = (0, Form::Written);
    let mut note = |written: Form| {
        records += 1;
        if written == Form::Other {
            form = Form::Other;
        }
    };
    for _ in 0..at.u32()? {
        let (record, written) = at.record(scratch)?;
        let how = match at.u8()? {
            0 => Removal::Deleted,
            1 => Removal::TurnedOff,
            2 => Removal::DeletedWhileOff,
            _ => return None,
        };
        note(written);
        take(Entry::Removed(record, how));
    }
    for _ in 0..at.u32()? {
        let (record, written) = at.record(scratch)?;
        let refreshed = NonZeroU64::new(at.u64()?);
        let how = match at.u8()? {
            0 => Addition::New,
            1 => Addition::TurnedOn,
            2 => Addition::AddedOff,
            _ => return None,
        };
        note(written);
        take(Entry::Added(record, refreshed, how));
    }
    let notes = match at.pos < bytes.len() {
        true => at.u32().filter(|count| *count > 0)?,
        false => 0,
    };
    for _ in 0..notes {
        let (record, written) = at.record(scratch)?;
        let length = usize::try_from(at.u32()?).ok()?;
        let comment = match length {
            0 => None,
            _ => {
                let text = core::str::from_utf8(at.take(length)?).ok()?;
                Some(text).filter(|text| RecordComment::stands(text))?;
                Some(text)
            }
        };
        let expiry = match at.u64()? {
            0 => None,
            seconds => Some(Expiry::new(seconds)?),
        };
        note(written);
        take(Entry::Noted(record, comment, expiry));
    }
    (at.pos == bytes.len()).then_some(Walked {
        head,
        records,
        form,
    })
}

/// A freeze that stands: the freeze at `sequence`, of the zone at `serial`, made at `since` in
/// seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frozen {
    pub sequence: u64,
    pub serial: Serial,
    pub since: u64,
}

/// Whether a zone is frozen, as the marks of its journal say ([`Outline::state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freezing {
    /// No freeze stands: the journal holds none, or a thaw after the last one.
    Thawed,
    /// This freeze stands.
    Frozen(Frozen),
}

impl Freezing {
    /// The freeze that stands, or `None` where the zone is thawed.
    pub fn frozen(self) -> Option<Frozen> {
        match self {
            Self::Thawed => None,
            Self::Frozen(frozen) => Some(frozen),
        }
    }
}

/// Why the marks of a journal are in an order that no writer makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OrderError {
    /// A change or a base after a freeze with no thaw between them: nothing appends to a frozen
    /// zone but its thaw.
    #[error("transaction {sequence} is a {kind} after the freeze at {freeze}, with no thaw")]
    WhileFrozen {
        sequence: u64,
        kind: Kind,
        freeze: u64,
    },
    /// A second freeze while the first stands.
    #[error("transaction {sequence} freezes a zone that the freeze at {freeze} holds frozen")]
    FrozenTwice { sequence: u64, freeze: u64 },
    /// A thaw that follows a transaction other than a freeze, or that is the first transaction of
    /// a journal that a prune never moved.
    #[error("transaction {sequence} is a thaw, and no freeze comes before it")]
    ThawWithoutFreeze { sequence: u64 },
    /// A thaw that does not start from the serial of its freeze.
    #[error(
        "transaction {sequence} thaws from serial {thaw}, and the freeze before it is at {freeze}"
    )]
    ThawSerial {
        sequence: u64,
        thaw: Serial,
        freeze: Serial,
    },
}

/// The fields of a frame that the rule of [`Outline::state`] reads.
struct Mark {
    kind: Kind,
    sequence: u64,
    serial_before: Serial,
    time: u64,
}

/// The rule of [`Outline::state`] over the frames of a journal whose header base is `base`, in
/// order.
fn freezing(base: u64, marks: impl Iterator<Item = Mark>) -> Result<Freezing, OrderError> {
    let mut freezing = Freezing::Thawed;
    let mut first = true;
    for mark in marks {
        let sequence = mark.sequence;
        freezing = match (mark.kind, freezing) {
            (Kind::Freeze, Freezing::Thawed) => Freezing::Frozen(Frozen {
                sequence,
                serial: mark.serial_before,
                since: mark.time,
            }),
            (Kind::Freeze, Freezing::Frozen(frozen)) => {
                return Err(OrderError::FrozenTwice {
                    sequence,
                    freeze: frozen.sequence,
                });
            }
            (Kind::Thaw, Freezing::Frozen(Frozen { serial, .. })) => {
                if mark.serial_before != serial {
                    return Err(OrderError::ThawSerial {
                        sequence,
                        thaw: mark.serial_before,
                        freeze: serial,
                    });
                }
                Freezing::Thawed
            }
            (Kind::Thaw, Freezing::Thawed) if first && base > 0 => Freezing::Thawed,
            (Kind::Thaw, Freezing::Thawed) => {
                return Err(OrderError::ThawWithoutFreeze { sequence });
            }
            (kind @ (Kind::Change | Kind::Base), Freezing::Frozen(frozen)) => {
                return Err(OrderError::WhileFrozen {
                    sequence,
                    kind,
                    freeze: frozen.sequence,
                });
            }
            (Kind::Change | Kind::Base, Freezing::Thawed) => Freezing::Thawed,
        };
        first = false;
    }
    Ok(freezing)
}

/// The first four octets of the `blake3` digest of a length, which tells a torn length from a
/// flipped one: a flipped length passes its check with a chance of one in four billion.
fn length_check(length: u32) -> [u8; 4] {
    let digest = blake3::hash(&length.to_be_bytes());
    let mut check = [0; 4];
    check.copy_from_slice(&digest.as_bytes()[..4]);
    check
}

/// A count of records as four octets.
fn count(records: usize) -> Result<u32, JournalError> {
    u32::try_from(records).map_err(|_| JournalError::TooManyRecords { records })
}

/// Append one record in wire form, with every name written out.
fn write_record(record: &Record<'_>, out: &mut Vec<u8>) -> Result<(), JournalError> {
    record.write(out).map_err(|error| JournalError::Record {
        name: record.name.clone().into_owned(),
        rtype: record.record_type(),
        reason: error.to_string(),
    })
}

/// A reader of fields that never reads past its bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let taken = self.bytes.get(self.pos..self.pos.checked_add(length)?)?;
        self.pos += length;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.array()?))
    }

    /// One record, read from a slice that starts at it, so a name can point at nothing before it,
    /// as the writer wrote it on its own. It is written again into `scratch`, with no compression,
    /// and the form says whether that gives the octets it was read from.
    fn record(&mut self, scratch: &mut Vec<u8>) -> Option<(Record<'a>, Form)> {
        let rest = self.bytes.get(self.pos..)?;
        let (record, length) = Record::parse(rest, 0).ok()?;
        scratch.clear();
        let written = match record.write(scratch) {
            Ok(()) if rest.get(..length) == Some(&scratch[..]) => Form::Written,
            _ => Form::Other,
        };
        #[cfg(test)]
        SCRATCH_HELD.with(|held| held.set(held.get().max(scratch.capacity())));
        self.pos += length;
        Some((record, written))
    }
}

#[cfg(test)]
mod tests;
