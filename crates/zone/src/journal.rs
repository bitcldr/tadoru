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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RData, Ttl};

    fn header(cut: bool) -> Header {
        Header {
            zone: ZoneId::new("home-arpa").unwrap(),
            id: JournalId::new([7; 16]),
            base: 41,
            base_checksum: [9; 32],
            replacement: cut.then_some(Replacement::Cut {
                at: 43,
                from: JournalId::new([3; 16]),
            }),
        }
    }

    fn record(owner: &str, last: u8) -> Record<'static> {
        let name = Name::from_text(owner).unwrap();
        let ttl = Ttl::new(300).unwrap();
        Record::new(name, Class::IN, ttl, RData::A([192, 0, 2, last].into()))
    }

    fn transaction(sequence: u64) -> Transaction {
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: Serial::new(7),
            serial_after: Serial::new(8),
            time: 1_791_374_400,
            command: [5; 16],
            removed: vec![Removed {
                record: record("old.home.arpa", 1),
                how: Removal::DeletedWhileOff,
            }],
            added: vec![
                Added {
                    record: record("laptop.home.arpa", 5),
                    refreshed: NonZeroU64::new(1_791_374_400),
                    how: Addition::New,
                },
                Added {
                    record: record("printer.home.arpa", 6),
                    refreshed: None,
                    how: Addition::AddedOff,
                },
            ],
            noted: Vec::new(),
        }
    }

    /// A header and two transactions, as bytes, with the offset where each frame starts and the
    /// offset of the end.
    fn journal() -> (Vec<u8>, Vec<usize>) {
        let mut bytes = Vec::new();
        header(true).write(&mut bytes);
        let mut starts = vec![bytes.len()];
        transaction(42).write(&mut bytes).unwrap();
        starts.push(bytes.len());
        transaction(43).write(&mut bytes).unwrap();
        starts.push(bytes.len());
        (bytes, starts)
    }

    /// `bytes` with the checksum of the frame at `start` made right again, and its length and
    /// check where `length` is one, so a test can damage a field behind a checksum that holds.
    fn seal(bytes: &mut [u8], start: usize, length: Option<u32>) {
        if let Some(length) = length {
            bytes[start..start + 4].copy_from_slice(&length.to_be_bytes());
            bytes[start + 4..start + 8].copy_from_slice(&length_check(length));
        }
        let length = u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap());
        let end = start + layout::LENGTH + usize::try_from(length).unwrap();
        let checksum = *blake3::hash(&bytes[start..end - layout::CHECKSUM]).as_bytes();
        bytes[end - layout::CHECKSUM..end].copy_from_slice(&checksum);
    }

    /// A record with no wire form is named by its owner and its type. An owner with an address that
    /// writes and a record of another type that does not names the second one, so the caller
    /// reports the record that failed.
    #[test]
    fn a_record_that_does_not_write_is_named_by_its_type() {
        let data = vec![7u8; 70_000];
        let rtype = RecordType::new(65_280);
        let rdata = dns_proto::UnknownRdata::new(rtype, &data)
            .unwrap()
            .into_owned();
        let owner = Name::from_text("laptop.home.arpa").unwrap();
        let big = Record::new(
            owner.clone(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Unknown(rdata),
        );
        let mut written = transaction(42);
        written.added.push(Added {
            record: big,
            refreshed: None,
            how: Addition::New,
        });
        assert_eq!(written.added[0].record.name, owner, "an address first");
        match written.write(&mut Vec::new()) {
            Err(JournalError::Record {
                name,
                rtype: failed,
                ..
            }) => assert_eq!((name, failed), (owner, rtype)),
            other => panic!("{other:?}"),
        }
    }

    /// What is written reads back the same, every kind, flag and refresh time with it, and the
    /// checksum that `write` returned is the one that `read` gives.
    #[test]
    fn a_journal_reads_back_as_written() {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        assert_eq!(bytes.len(), layout::HEADER);
        let mut sums = Vec::new();
        let freeze = Transaction::freeze(43, Serial::new(7), 1_791_374_400, [6; 16]);
        let thaw = Transaction::thaw(44, Serial::new(7), Serial::new(9), 1_791_374_500, [7; 16]);
        for written in [transaction(42), freeze.clone(), thaw.clone()] {
            sums.push(written.write(&mut bytes).unwrap());
        }
        let mut turned = transaction(45);
        turned.removed[0].how = Removal::TurnedOff;
        turned.added[0].how = Addition::TurnedOn;
        turned.removed.push(Removed {
            record: record("gone.home.arpa", 2),
            how: Removal::Deleted,
        });
        sums.push(turned.write(&mut bytes).unwrap());
        let mut base = transaction(46);
        (base.kind, base.removed, base.added) = (Kind::Base, Vec::new(), Vec::new());
        sums.push(base.write(&mut bytes).unwrap());
        let mut empty = transaction(47);
        (empty.removed, empty.added) = (Vec::new(), Vec::new());
        sums.push(empty.write(&mut bytes).unwrap());

        let read = read(&bytes).unwrap();
        assert_eq!(read.header, header(false));
        assert_eq!(read.end, End::Whole);
        assert_eq!(read.transactions[1].0, freeze);
        assert_eq!(read.transactions[2].0, thaw);
        assert_eq!(read.transactions[3].0, turned);
        assert_eq!(read.transactions[4].0, base);
        assert_eq!(read.transactions[5].0, empty);
        let read_sums: Vec<_> = read.transactions.iter().map(|(_, sum)| *sum).collect();
        assert_eq!(read_sums, sums);
        assert_eq!(read.transactions[0].0.added[1].refreshed, None);
    }

    /// The outline gives each field of each frame as it was written, the checksum that the writer
    /// gave, the length of the frame and how many records carry each flag. The extent gives the
    /// last sequence, and the decoded reading gives the outline and the records. A frame of no
    /// record takes 89 octets: the length and its check, the smallest transaction and its checksum.
    #[test]
    fn an_outline_gives_each_field_of_each_frame() {
        let mut turned = transaction(43);
        turned.removed = vec![
            Removed {
                record: record("a.home.arpa", 1),
                how: Removal::TurnedOff,
            },
            Removed {
                record: record("b.home.arpa", 2),
                how: Removal::Deleted,
            },
        ];
        turned.added = vec![Added {
            record: record("c.home.arpa", 3),
            refreshed: None,
            how: Addition::TurnedOn,
        }];
        let mut base = transaction(46);
        (base.kind, base.removed, base.added) = (Kind::Base, Vec::new(), Vec::new());
        let mut empty = transaction(47);
        (empty.removed, empty.added) = (Vec::new(), Vec::new());
        let written = vec![
            transaction(42),
            turned,
            Transaction::freeze(44, Serial::new(8), 1_791_374_500, [6; 16]),
            Transaction::thaw(45, Serial::new(8), Serial::new(9), 1_791_374_600, [7; 16]),
            base,
            empty,
        ];
        let mut bytes = Vec::new();
        header(true).write(&mut bytes);
        let (mut starts, mut sums) = (vec![bytes.len()], Vec::new());
        for transaction in &written {
            sums.push(transaction.write(&mut bytes).unwrap());
            starts.push(bytes.len());
        }
        let lengths: Vec<u64> = starts
            .windows(2)
            .map(|pair| u64::try_from(pair[1] - pair[0]).unwrap())
            .collect();
        assert_eq!(lengths[2..], [89; 4], "frames of no record");
        // Deleted, turned off, deleted while off; new, turned on, added off.
        let counts = |flags: [u32; 6]| Counts {
            deleted: flags[0],
            turned_off: flags[1],
            deleted_while_off: flags[2],
            new: flags[3],
            turned_on: flags[4],
            added_off: flags[5],
        };
        let summary =
            |at: usize, kind, (serial_before, serial_after), time, command, flags| Summary {
                kind,
                sequence: 42 + u64::try_from(at).unwrap(),
                serial_before,
                serial_after,
                time,
                command,
                checksum: sums[at],
                length: lengths[at],
                counts: counts(flags),
            };
        let (at, none) = (1_791_374_400, [0; 6]);
        let expected = Outline {
            header: header(true),
            frames: vec![
                summary(
                    0,
                    Kind::Change,
                    (Serial::new(7), Serial::new(8)),
                    at,
                    [5; 16],
                    [0, 0, 1, 1, 0, 1],
                ),
                summary(
                    1,
                    Kind::Change,
                    (Serial::new(7), Serial::new(8)),
                    at,
                    [5; 16],
                    [1, 1, 0, 0, 1, 0],
                ),
                summary(
                    2,
                    Kind::Freeze,
                    (Serial::new(8), Serial::new(8)),
                    1_791_374_500,
                    [6; 16],
                    none,
                ),
                summary(
                    3,
                    Kind::Thaw,
                    (Serial::new(8), Serial::new(9)),
                    1_791_374_600,
                    [7; 16],
                    none,
                ),
                summary(
                    4,
                    Kind::Base,
                    (Serial::new(7), Serial::new(8)),
                    at,
                    [5; 16],
                    none,
                ),
                summary(
                    5,
                    Kind::Change,
                    (Serial::new(7), Serial::new(8)),
                    at,
                    [5; 16],
                    none,
                ),
            ],
            end: End::Whole,
        };
        let outlined = outline(&bytes).unwrap();
        assert_eq!(outlined, expected);
        assert_eq!(outlined.sequence(), 47);
        assert_eq!(
            extent(&bytes).unwrap(),
            Extent {
                header: header(true),
                sequence: 47,
                end: End::Whole
            }
        );
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.outline(), &expected);
        assert!(decoded.frames().map(|(_, t)| t).eq(&written), "the records");
        assert!(
            decoded
                .frames()
                .all(|(summary, t)| summary.sequence == t.sequence)
        );
        assert_eq!(Counts::of(&written[0]), counts([0, 0, 1, 1, 0, 1]));
        assert_eq!(Counts::of(&written[1]), counts([1, 1, 0, 0, 1, 0]));

        // The header alone: no frame, and the last sequence is the base.
        let alone = outline(&bytes[..layout::HEADER]).unwrap();
        assert_eq!(
            (alone.frames.len(), alone.sequence(), alone.end),
            (0, 41, End::Whole)
        );
        assert_eq!(extent(&bytes[..layout::HEADER]).unwrap().sequence, 41);
    }

    /// A header that does not read is refused by each reader as by `read`: cut short, another
    /// magic, or a field that fails its checksum.
    #[test]
    fn a_header_that_does_not_read_is_refused_by_each_reader() {
        let (bytes, _) = journal();
        let mut magic = bytes.clone();
        magic[0] = b'X';
        let mut damaged = bytes.clone();
        damaged[20] ^= 1;
        for (broken, why) in [
            (&bytes[..layout::HEADER - 1], HeaderError::Short),
            (&magic[..], HeaderError::Magic),
            (&damaged[..], HeaderError::Damaged),
        ] {
            assert_eq!(read(broken).err(), Some(why));
            assert_eq!(outline(broken).err(), Some(why));
            assert_eq!(extent(broken).err(), Some(why));
            assert_eq!(decode(broken).err(), Some(why));
        }
    }

    /// A freeze, a thaw and a base hold no record, and a freeze records one serial. The writer
    /// refuses each one that does not, and the reader reads such a frame as damage of its fields,
    /// because it does not write again.
    #[test]
    fn a_mark_holds_no_record_and_a_freeze_one_serial() {
        for kind in [Kind::Freeze, Kind::Thaw, Kind::Base] {
            let mut marked = transaction(42);
            marked.serial_after = marked.serial_before;
            marked.kind = kind;
            assert_eq!(
                marked.write(&mut Vec::new()),
                Err(JournalError::MarkHoldsRecords { kind })
            );
        }
        let mut moved = Transaction::freeze(42, Serial::new(7), 1, [5; 16]);
        moved.serial_after = Serial::new(8);
        assert_eq!(
            moved.write(&mut Vec::new()),
            Err(JournalError::FreezeMovesSerial {
                before: Serial::new(7),
                after: Serial::new(8)
            })
        );
        assert!(
            Transaction::thaw(42, Serial::new(7), Serial::new(8), 1, [5; 16])
                .write(&mut Vec::new())
                .is_ok()
        );

        // Behind a checksum that holds, the reader reads each such frame as damage of its fields:
        // a change with records made a freeze, a thaw or a base, and a change with none, from
        // serial 7 to 8, made a freeze.
        let damaged = |written: Transaction, kind: u8| {
            let mut bytes = Vec::new();
            header(false).write(&mut bytes);
            let start = bytes.len();
            written.write(&mut bytes).unwrap();
            bytes[start + layout::LENGTH] = kind;
            seal(&mut bytes, start, None);
            let reading = read(&bytes).unwrap();
            (reading.transactions.is_empty(), reading.end)
        };
        let mut empty = transaction(42);
        (empty.removed, empty.added) = (Vec::new(), Vec::new());
        let at = End::Damaged {
            offset: layout::HEADER,
            why: Damage::Fields,
        };
        for kind in [1, 2, 3] {
            assert_eq!(
                damaged(transaction(42), kind),
                (true, at.clone()),
                "kind {kind}"
            );
        }
        assert_eq!(damaged(empty, 1), (true, at), "a freeze from 7 to 8");
    }

    /// The outline of the journal of `header` and `transactions`, written out.
    fn outline_of(header: &Header, transactions: &[Transaction]) -> Outline {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        for transaction in transactions {
            transaction.write(&mut bytes).unwrap();
        }
        let outlined = outline(&bytes).unwrap();
        assert_eq!(outlined.end, End::Whole);
        outlined
    }

    /// A freeze stands until the thaw that follows it at once, from its serial. A thaw that is the
    /// first transaction of a journal whose base is past 0 follows a freeze that a prune dropped,
    /// and a first thaw at base 0 has no freeze. Every other order is refused.
    #[test]
    fn the_marks_of_a_journal_hold_their_order() {
        let freeze =
            |sequence| Transaction::freeze(sequence, Serial::new(7), 1_000 + sequence, [6; 16]);
        let thaw =
            |sequence| Transaction::thaw(sequence, Serial::new(7), Serial::new(9), 2_000, [7; 16]);
        let mut base = Transaction::thaw(0, Serial::new(0), Serial::new(0), 0, [0; 16]);
        base.kind = Kind::Base;
        let based = |sequence| Transaction {
            sequence,
            ..base.clone()
        };
        // Each order as the outline of the journal, written out after a base of 41, says it.
        let state_of =
            |transactions: Vec<Transaction>| outline_of(&header(false), &transactions).state();
        assert_eq!(state_of(Vec::new()), Ok(Freezing::Thawed));
        assert_eq!(
            state_of(vec![transaction(42), freeze(43)]),
            Ok(Freezing::Frozen(Frozen {
                sequence: 43,
                serial: Serial::new(7),
                since: 1_043
            }))
        );
        assert_eq!(
            state_of(vec![freeze(42), thaw(43), transaction(44)]),
            Ok(Freezing::Thawed)
        );
        assert_eq!(
            state_of(vec![thaw(42), transaction(43)]),
            Ok(Freezing::Thawed),
            "a thaw at base 41, whose freeze a prune dropped"
        );
        let unpruned = Header {
            base: 0,
            ..header(false)
        };
        assert_eq!(
            outline_of(&unpruned, &[thaw(1)]).state(),
            Err(OrderError::ThawWithoutFreeze { sequence: 1 }),
            "a first thaw at base 0"
        );
        assert_eq!(
            state_of(vec![transaction(42), thaw(43)]),
            Err(OrderError::ThawWithoutFreeze { sequence: 43 })
        );
        assert_eq!(
            state_of(vec![freeze(42), transaction(43)]),
            Err(OrderError::WhileFrozen {
                sequence: 43,
                kind: Kind::Change,
                freeze: 42
            })
        );
        assert_eq!(
            state_of(vec![freeze(42), based(43)]),
            Err(OrderError::WhileFrozen {
                sequence: 43,
                kind: Kind::Base,
                freeze: 42
            })
        );
        assert_eq!(
            state_of(vec![freeze(42), freeze(43)]),
            Err(OrderError::FrozenTwice {
                sequence: 43,
                freeze: 42
            })
        );
        let mut late = thaw(43);
        late.serial_before = Serial::new(8);
        assert_eq!(
            state_of(vec![freeze(42), late]),
            Err(OrderError::ThawSerial {
                sequence: 43,
                thaw: Serial::new(8),
                freeze: Serial::new(7)
            })
        );
    }

    /// Names inside data, names in mixed case, a class other than IN and a type this build does
    /// not know all read back octet for octet.
    #[test]
    fn every_record_reads_back_octet_for_octet() {
        let ttl = Ttl::new(60).unwrap();
        let owner = Name::from_text("MiXeD.Home.Arpa").unwrap();
        let mut unknown = Vec::new();
        owner.write(&mut unknown);
        unknown.extend_from_slice(&[0xff, 0x00, 0x00, 0x03, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
        let unknown = Record::parse(&unknown, 0).unwrap().0.into_owned();
        let records = [
            Record::new(
                owner.clone(),
                Class::IN,
                ttl,
                RData::Cname(Name::from_text("NaS.home.arpa").unwrap()),
            ),
            Record::new(
                owner.clone(),
                Class::IN,
                ttl,
                RData::Mx {
                    preference: 10,
                    exchange: Name::from_text("Mail.home.arpa").unwrap(),
                },
            ),
            Record::new(owner, Class::CH, ttl, RData::A([10, 0, 0, 1].into())),
            unknown,
        ];
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        let mut written = transaction(42);
        written.removed = Vec::new();
        written.added = records
            .iter()
            .map(|record| Added {
                record: record.clone(),
                refreshed: None,
                how: Addition::New,
            })
            .collect();
        written.write(&mut bytes).unwrap();
        let read = read(&bytes).unwrap();
        assert_eq!(read.end, End::Whole);
        let mut again = Vec::new();
        header(false).write(&mut again);
        read.transactions[0].0.write(&mut again).unwrap();
        assert_eq!(again, bytes, "the same octets, each name in its case");
        assert_eq!(
            read.transactions[0].0.added[0].record.name.to_string(),
            "MiXeD.Home.Arpa."
        );
    }

    /// The octets of a small journal, fixed here, so a change that moves the writer and the
    /// reader the same way still fails. Made once by this writer.
    #[test]
    fn the_format_is_these_octets() {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        let mut small = transaction(42);
        small.removed = Vec::new();
        small.added.truncate(1);
        small.write(&mut bytes).unwrap();
        let hex: String = bytes.iter().map(|octet| format!("{octet:02x}")).collect();
        assert_eq!(hex, FIXTURE);
    }

    /// The header of `home-arpa` without a cut, then one change of sequence 42 that adds
    /// `laptop.home.arpa A 192.0.2.5` with a refresh time: a frame of length 122.
    const FIXTURE: &str = concat!(
        "5441444f52554a3109686f6d652d6172706100000000000000000000000000000000000000000000",
        "00000000000000000007070707070707070707070707070707000000000000002909090909090909",
        "09090909090909090909090909090909090909090909090909000000000000000000000000000000",
        "000000000000000000008fb5983fac564e08670a353650e77a93b8e225b6ddeefe27e7874db9d3af",
        "67660000007a30f24f2900000000000000002a0000000700000008000000006ac634400505050505",
        "05050505050505050505050000000000000001066c6170746f7004686f6d65046172706100000100",
        "010000012c0004c0000205000000006ac63440006cb32c842ac4a7ec35553b35a842d89dd2b59bfd",
        "31fbefe6e0b23eb09e35453e",
    );

    /// A transaction with no note writes no section of notes, so its frame is the frame of the
    /// build before notes, octet for octet: a change with a record of each list, and a freeze,
    /// against the octets that the writer of that build wrote for them.
    #[test]
    fn a_frame_with_no_note_is_the_frame_of_today() {
        let mut bytes = Vec::new();
        transaction(42).write(&mut bytes).unwrap();
        Transaction::freeze(43, Serial::new(8), 1_791_374_500, [6; 16])
            .write(&mut bytes)
            .unwrap();
        let hex: String = bytes.iter().map(|octet| format!("{octet:02x}")).collect();
        assert_eq!(hex, TODAY);
    }

    /// The frames of [`a_frame_with_no_note_is_the_frame_of_today`], as the writer before notes
    /// wrote them: a change of length 194 and a freeze of length 81.
    const TODAY: &str = concat!(
        "000000c2939e49b000000000000000002a0000000700000008000000006ac6344005050505050505",
        "05050505050505050500000001036f6c6404686f6d65046172706100000100010000012c0004c000",
        "02010200000002066c6170746f7004686f6d65046172706100000100010000012c0004c000020500",
        "0000006ac6344000077072696e74657204686f6d65046172706100000100010000012c0004c00002",
        "060000000000000000020197fb8397be355584ba9445e4f4fd0070d94ae2a10e34917e78fc8d8ac0",
        "5b510000005128f567e901000000000000002b0000000800000008000000006ac634a40606060606",
        "060606060606060606060600000000000000001d1b40a2238d9e86ea66ec1e0ce2986547f3a87a1b",
        "e1461fa58af504b6ff029e",
    );

    /// The note of `record` with the comment `comment` and the expiry time `expiry`, or one that
    /// clears its notes where it has neither.
    fn noted(record: Record<'static>, comment: Option<&str>, expiry: Option<u64>) -> Noted {
        let comment = comment.map(|text| RecordComment::new(text).unwrap());
        let expiry = expiry.map(|seconds| Expiry::new(seconds).unwrap());
        Noted {
            record,
            notes: Notes::new(comment, expiry),
        }
    }

    /// The fields of [`transaction`] at `sequence` as its frame holds them, before the section of
    /// notes: the frame of today without its length, its check and its checksum.
    fn fields_of_today(sequence: u64) -> Vec<u8> {
        let mut frame = Vec::new();
        transaction(sequence).write(&mut frame).unwrap();
        frame[layout::LENGTH..frame.len() - layout::CHECKSUM].to_vec()
    }

    /// The section of notes after the adds, written out by hand: the count, then each record, the
    /// length of its comment in four octets and its octets, and its expiry time in eight. A note
    /// with no comment says a length of 0, and one with no expiry time a time of 0.
    #[test]
    fn the_notes_are_these_octets() {
        let mut written = transaction(42);
        written.noted = vec![
            noted(
                record("laptop.home.arpa", 5),
                Some("the NAS"),
                Some(1_800_000_000),
            ),
            noted(record("printer.home.arpa", 6), Some("été"), None),
            noted(record("old.home.arpa", 1), None, None),
        ];
        let mut frame = Vec::new();
        written.write(&mut frame).unwrap();
        let mut body = fields_of_today(42);
        body.extend_from_slice(&[0, 0, 0, 3]);
        body.extend_from_slice(&wire(&record("laptop.home.arpa", 5)));
        body.extend_from_slice(&[0, 0, 0, 7]);
        body.extend_from_slice(b"the NAS");
        body.extend_from_slice(&[0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0x00]);
        body.extend_from_slice(&wire(&record("printer.home.arpa", 6)));
        body.extend_from_slice(&[0, 0, 0, 5, 0xc3, 0xa9, b't', 0xc3, 0xa9]);
        body.extend_from_slice(&[0; 8]);
        body.extend_from_slice(&wire(&record("old.home.arpa", 1)));
        body.extend_from_slice(&[0; 12]);
        assert_eq!(frame, sealed_frame(&body));
        assert_eq!(verdict(&frame, 41).unwrap().0, written, "it reads back");
        assert_eq!(written_again(&frame, 41).unwrap().0, written);
    }

    /// A comment of 70,000 octets, past what two octets can say, writes its length in four and
    /// reads back whole in each reader. So does an expiry time at the last moment of a mark.
    #[test]
    fn a_note_with_a_comment_of_70_000_octets_reads_back() {
        let text: String = (0..70_000)
            .map(|at| if at % 10 == 5 { ' ' } else { 'x' })
            .collect();
        let mut written = transaction(42);
        written.noted = vec![noted(
            record("laptop.home.arpa", 5),
            Some(&text),
            Some(Expiry::MAX),
        )];
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        let start = bytes.len();
        written.write(&mut bytes).unwrap();
        // The fields of today, the count of the notes and the record of the note.
        let length = start + layout::LENGTH + fields_of_today(42).len() + 4 + 32;
        assert_eq!(bytes[length..length + 4], [0x00, 0x01, 0x11, 0x70]);
        let expiry = length + 4 + 70_000;
        assert_eq!(
            bytes[expiry..expiry + 8],
            [0, 0, 0, 0x3a, 0xff, 0xf4, 0x41, 0x7f]
        );
        let reading = read(&bytes).unwrap();
        assert_eq!(reading.end, End::Whole);
        assert_eq!(reading.transactions[0].0, written);
        assert!(held_to_reading(&bytes, "a long comment").is_some());
        // The readers that keep no record check the comment in place, and copy none of it. The
        // reading that keeps each record makes it once.
        crate::notes::COMMENTS_MADE.with(|made| made.set(0));
        outline(&bytes).unwrap();
        extent(&bytes).unwrap();
        let mut frames = Frames::new(&bytes[layout::HEADER..], layout::HEADER as u64, 41);
        while frames.next_frame().unwrap().is_some() {}
        assert_eq!(frames.stopped(), Some(Stop::Whole));
        assert_eq!(crate::notes::COMMENTS_MADE.with(std::cell::Cell::get), 0);
        read(&bytes).unwrap();
        assert_eq!(crate::notes::COMMENTS_MADE.with(std::cell::Cell::get), 1);
        let notes = reading.transactions[0].0.noted[0].notes.clone().unwrap();
        assert_eq!(notes.comment().map(RecordComment::len), Some(70_000));
    }

    /// Behind a checksum that holds, a section of notes that does not read is damage of its
    /// fields: a count of 0, so a frame has one form, octets after the adds that hold no count,
    /// a count past the notes there, a comment that is not text, that starts or ends with a blank
    /// or holds a line feed, a comment past the frame, and an expiry time past the last that a mark
    /// holds. The controls read: a comment with blanks inside, a time at the last moment, and a
    /// note with neither, which clears the notes of its record.
    #[test]
    fn a_section_of_notes_that_does_not_read_is_damage() {
        let note = |comment: &[u8], expiry: u64| {
            let mut octets = wire(&record("laptop.home.arpa", 5));
            octets.extend_from_slice(&u32::try_from(comment.len()).unwrap().to_be_bytes());
            octets.extend_from_slice(comment);
            octets.extend_from_slice(&expiry.to_be_bytes());
            octets
        };
        let section = |count: u32, notes: &[Vec<u8>]| {
            let mut body = fields_of_today(42);
            body.extend_from_slice(&count.to_be_bytes());
            body.extend(notes.concat());
            body
        };
        let last = 253_402_300_799;
        // A length one past the octets after it, and the largest length.
        let past = |length: Option<u32>| {
            let mut body = section(1, &[note(b"the NAS", 0)]);
            let at = body.len() - 8 - 7 - 4;
            let rest = u32::try_from(body.len() - at - 4).unwrap();
            body[at..at + 4].copy_from_slice(&length.unwrap_or(rest + 1).to_be_bytes());
            body
        };
        let mut stray = fields_of_today(42);
        stray.push(0);
        let damaged = [
            ("a count of 0", section(0, &[])),
            ("an octet after the adds", stray),
            ("a count past the notes", section(2, &[note(b"x", 0)])),
            ("not text", section(1, &[note(&[0xff], 0)])),
            ("a blank first", section(1, &[note(b" x", 0)])),
            ("a tab last", section(1, &[note(b"x\t", 0)])),
            ("a CR last", section(1, &[note(b"x\r", 0)])),
            ("a line feed", section(1, &[note(b"x\ny", 0)])),
            ("blanks alone", section(1, &[note(b" ", 0)])),
            ("a comment one past the frame", past(None)),
            ("a comment of the largest length", past(Some(u32::MAX))),
            ("a time past the last", section(1, &[note(b"", last + 1)])),
        ];
        for (case, body) in damaged {
            let frame = sealed_frame(&body);
            assert_eq!(verdict(&frame, 41), Err(Damage::Fields), "{case}");
            assert_eq!(written_again(&frame, 41), Err(Damage::Fields), "{case}");
            // A field that does not read comes before a sequence that does not follow.
            assert_eq!(verdict(&frame, 50), Err(Damage::Fields), "{case}");
            // Each reader refuses it alike, those that keep no record included.
            let mut journal = Vec::new();
            header(false).write(&mut journal);
            journal.extend_from_slice(&frame);
            let outlined = held_to_reading(&journal, case).unwrap();
            let damaged = End::Damaged {
                offset: layout::HEADER,
                why: Damage::Fields,
            };
            assert_eq!(outlined.end, damaged, "{case}");
        }
        let readable = [
            ("blanks inside", section(1, &[note(b"a \t\r b", 1)])),
            ("the last time", section(1, &[note(b"", last)])),
            ("neither", section(1, &[note(b"", 0)])),
        ];
        for (case, body) in readable {
            let frame = sealed_frame(&body);
            let (read, _) = verdict(&frame, 41).unwrap();
            assert_eq!(read.noted.len(), 1, "{case}");
            assert_eq!(
                written_again(&frame, 41).map(|(t, _)| t),
                Ok(read),
                "{case}"
            );
            assert_eq!(verdict(&frame, 50), Err(Damage::Sequence), "{case}");
        }
        let (cleared, _) = verdict(&sealed_frame(&section(1, &[note(b"", 0)])), 41).unwrap();
        assert_eq!(cleared.noted[0].notes, None, "a note of neither clears");
    }

    /// Every comment holds the form that the reader of the journal takes, however it was made, so
    /// the writer never writes a frame that each reader refuses. A text with a
    /// line feed makes no comment, and each comment that the reader of a file keeps, blanks and
    /// marks inside included, is taken again as it stands, written in a frame and read back.
    #[test]
    fn every_comment_writes_a_frame_that_reads() {
        for text in ["a\nb", "\n", "x\n", "\nx", " a \n b "] {
            assert_eq!(RecordComment::read(text), None, "{text:?}");
            assert_eq!(RecordComment::new(text), None, "{text:?}");
        }
        let texts = [
            " x ",
            "\t the NAS\r",
            "a \t\r b",
            "été ;refreshed=x ;expires=y",
            "\u{7f}",
        ];
        for text in texts {
            let comment = RecordComment::read(text).unwrap();
            assert_eq!(
                RecordComment::new(comment.as_str()).as_ref(),
                Some(&comment)
            );
            let mut written = transaction(42);
            written.noted = vec![Noted {
                record: record("laptop.home.arpa", 5),
                notes: Notes::new(Some(comment), None),
            }];
            let mut frame = Vec::new();
            written.write(&mut frame).unwrap();
            assert_eq!(verdict(&frame, 41).unwrap().0, written, "{text:?}");
        }
    }

    /// A second note of one record, by its owner in any case, its type and its canonical data,
    /// reads, as two adds of one record read: the replay refuses it, where the frame holds every
    /// record. Without it, the checks of the frame alone take the notes, and so
    /// do they with none.
    #[test]
    fn a_second_note_of_one_record_reads_and_does_not_replay() {
        let mut twice = transaction(42);
        twice.noted = vec![
            noted(record("Laptop.home.arpa", 5), Some("one"), None),
            noted(record("printer.home.arpa", 6), None, Some(1_800_000_000)),
            noted(record("laptop.HOME.arpa", 5), None, None),
        ];
        let mut frame = Vec::new();
        twice.write(&mut frame).unwrap();
        assert_eq!(verdict(&frame, 41).unwrap().0, twice, "it reads");
        assert_eq!(
            crate::Zone::alone(&twice, Serial::new(7)),
            Err(crate::ReplayError::NotedTwice {
                sequence: 42,
                name: Name::from_text("laptop.HOME.arpa").unwrap(),
                rtype: RecordType::A,
            })
        );
        twice.noted.pop();
        assert_eq!(
            crate::Zone::alone(&twice, Serial::new(7)),
            Ok(true),
            "a frame with notes"
        );
        twice.noted.clear();
        assert_eq!(
            crate::Zone::alone(&twice, Serial::new(7)),
            Ok(true),
            "a frame of today"
        );
    }

    /// A mark holds no note: the writer refuses a freeze, a thaw or a base with one, and the
    /// reader reads a frame of notes alone, sealed as a freeze, as damage of its fields. Written as
    /// a change, the same frame reads.
    #[test]
    fn a_mark_holds_no_note() {
        let mut alone = transaction(42);
        (alone.serial_after, alone.removed, alone.added) = (Serial::new(7), Vec::new(), Vec::new());
        alone.noted = vec![noted(record("laptop.home.arpa", 5), Some("x"), None)];
        for kind in [Kind::Freeze, Kind::Thaw, Kind::Base] {
            let marked = Transaction {
                kind,
                ..alone.clone()
            };
            let mut out = vec![1];
            assert_eq!(
                marked.write(&mut out),
                Err(JournalError::MarkHoldsRecords { kind })
            );
            assert_eq!(out, [1]);
        }
        let mut frame = Vec::new();
        alone.write(&mut frame).unwrap();
        assert_eq!(verdict(&frame, 41).unwrap().0, alone);
        for kind in [1, 2, 3] {
            frame[layout::LENGTH] = kind;
            seal(&mut frame, 0, None);
            assert_eq!(verdict(&frame, 41), Err(Damage::Fields), "kind {kind}");
            assert_eq!(
                written_again(&frame, 41),
                Err(Damage::Fields),
                "kind {kind}"
            );
        }
    }

    /// The writer holds a note to its bound before it copies the comment: a note of a comment of
    /// 1 MiB under a bound of 1,000 octets is refused with the length that it would have, and
    /// leaves `out` as it was and no larger than the frame before the comment. The fields before the
    /// notes take 49 octets, the count of the notes 4, the record 32, the length and the time 12,
    /// and the checksum 32. A frame of exactly that length writes, and one octet less does not.
    #[test]
    fn the_writer_holds_a_note_to_its_bound_before_its_comment() {
        let comment = "x".repeat(1_048_576);
        let mut long = transaction(42);
        (long.removed, long.added) = (Vec::new(), Vec::new());
        long.noted = vec![noted(record("laptop.home.arpa", 5), Some(&comment), None)];
        let octets = 49 + 4 + 32 + 12 + 1_048_576 + 32;
        let mut out = vec![1];
        assert_eq!(
            long.write_within(&mut out, 1_000),
            Err(JournalError::TooLong { octets })
        );
        assert_eq!(out, [1]);
        assert!(out.capacity() < 1_000, "{}", out.capacity());
        let mut out = vec![1];
        assert_eq!(
            long.write_within(&mut out, layout::LENGTH + octets - 1),
            Err(JournalError::TooLong { octets })
        );
        long.write_within(&mut out, layout::LENGTH + octets)
            .unwrap();
        assert_eq!(out.len(), 1 + layout::LENGTH + octets);
    }

    /// Each octet of the fields of a frame with notes, flipped by either of two masks and sealed
    /// again, reads as the check that wrote the whole frame again read it, after the right sequence
    /// and after a wrong one, and each reader reads it alike. The notes hold a comment and an
    /// expiry time, a comment of several octets for one letter with a word `;refreshed=`, an
    /// expiry time alone, and neither.
    #[test]
    fn every_octet_of_a_frame_with_notes_flipped_reads_as_before() {
        let mut written = transaction(42);
        written.noted = vec![
            noted(
                record("a.home.arpa", 1),
                Some("the NAS"),
                Some(1_800_000_000),
            ),
            noted(record("b.home.arpa", 2), Some("é ;refreshed=x"), None),
            noted(record("c.home.arpa", 3), None, Some(Expiry::MAX)),
            noted(record("d.home.arpa", 4), None, None),
        ];
        let mut frame = Vec::new();
        written.write(&mut frame).unwrap();
        assert_eq!(verdict(&frame, 41).unwrap().0, written);
        let (mut whole, mut fields, mut sequence) = (0, 0, 0);
        for at in layout::LENGTH..frame.len() - layout::CHECKSUM {
            for mask in [0x01, 0xff] {
                let mut flipped = frame.clone();
                flipped[at] ^= mask;
                seal(&mut flipped, 0, None);
                for after in [41, 50] {
                    let read = verdict(&flipped, after);
                    assert_eq!(
                        read,
                        written_again(&flipped, after),
                        "{at} {mask:#x} {after}"
                    );
                    let mut journal = Vec::new();
                    Header {
                        base: after,
                        ..header(false)
                    }
                    .write(&mut journal);
                    journal.extend_from_slice(&flipped);
                    held_to_reading(&journal, &format!("{at} {mask:#x} {after}"));
                    match read {
                        Ok(_) => whole += 1,
                        Err(Damage::Fields) => fields += 1,
                        Err(Damage::Sequence) => sequence += 1,
                        Err(why) => panic!("{at}: {why:?} behind a checksum that holds"),
                    }
                }
            }
        }
        assert!(
            whole > 0 && fields > 0 && sequence > 0,
            "{whole} {fields} {sequence}"
        );
    }

    /// A journal cut at any octet after its header reads the whole frames before the cut and
    /// stops short, or whole where the cut falls between frames. A cut inside the header is a
    /// short header. The outline, the extent and the decoded reading stop at the same place.
    #[test]
    fn a_cut_anywhere_is_short() {
        let (bytes, starts) = journal();
        for length in 0..bytes.len() {
            let cut = &bytes[..length];
            match read(cut) {
                Err(error) => {
                    assert!(length < starts[0], "{length}");
                    assert_eq!(error, HeaderError::Short, "{length}");
                    assert_eq!(outline(cut).err(), Some(HeaderError::Short), "{length}");
                    assert_eq!(extent(cut).err(), Some(HeaderError::Short), "{length}");
                    assert_eq!(decode(cut).err(), Some(HeaderError::Short), "{length}");
                }
                Ok(read) => {
                    let whole = starts.iter().filter(|start| **start <= length).count() - 1;
                    assert_eq!(read.transactions.len(), whole, "{length}");
                    let expected = match starts.contains(&length) {
                        true => End::Whole,
                        false => End::Short {
                            offset: starts[whole],
                        },
                    };
                    assert_eq!(read.end, expected, "{length}");
                    let outlined = outline(cut).unwrap();
                    assert_eq!(outlined.frames.len(), whole, "{length}");
                    assert_eq!(outlined.end, expected, "{length}");
                    let decoded = decode(cut).unwrap();
                    assert_eq!(decoded.outline(), &outlined, "{length}");
                    assert_eq!(decoded.frames().count(), whole, "{length}");
                    let extended = extent(cut).unwrap();
                    let last = 41 + u64::try_from(whole).unwrap();
                    assert_eq!((extended.sequence, extended.end), (last, expected));
                }
            }
        }
    }

    /// Any bit flipped in a length or its check fails the check, and one in the fields fails the
    /// checksum. Either stops the reading at that frame, with the frames before it read, and the
    /// outline, the extent and the decoded reading stop there too.
    #[test]
    fn a_flipped_bit_is_damage() {
        let (bytes, starts) = journal();
        for at in starts[1]..starts[2] {
            for bit in 0..8 {
                let mut flipped = bytes.clone();
                flipped[at] ^= 1 << bit;
                let read = read(&flipped).unwrap();
                assert_eq!(read.transactions.len(), 1, "{at}");
                let why = match at - starts[1] < layout::LENGTH {
                    true => Damage::Length,
                    false => Damage::Checksum,
                };
                let expected = End::Damaged {
                    offset: starts[1],
                    why,
                };
                assert_eq!(read.end, expected, "{at} bit {bit}");
                let outlined = outline(&flipped).unwrap();
                assert_eq!(decode(&flipped).unwrap().outline(), &outlined);
                assert_eq!((outlined.frames.len(), outlined.end), (1, expected.clone()));
                let extended = extent(&flipped).unwrap();
                assert_eq!((extended.sequence, extended.end), (42, expected));
            }
        }
    }

    /// A length that passes its check and says a size no transaction has is damage, whether the
    /// file holds that many octets or not. A length past the bound of the writer is no damage: the
    /// frame of an older build reads as it did.
    #[test]
    fn an_impossible_size_is_damage() {
        let (bytes, starts) = journal();
        // 81 octets is the smallest transaction: the kind, the sequence, the two serials, the
        // time, the command, two counts of zero and the checksum. The largest length is a size
        // that a frame can have where an octet count holds it, which is every target of 64 bits.
        let largest = match usize::BITS >= 64 {
            true => None,
            false => Some(Damage::Size),
        };
        for (length, expected) in [
            (0, Some(Damage::Size)),
            (80, Some(Damage::Size)),
            (81, None),
            (536_870_904, None),
            (536_870_905, None),
            (u32::MAX, largest),
        ] {
            let mut sized = bytes[..starts[1]].to_vec();
            sized.extend_from_slice(&length.to_be_bytes());
            sized.extend_from_slice(&length_check(length));
            let expected = match expected {
                Some(why) => End::Damaged {
                    offset: starts[1],
                    why,
                },
                None => End::Short { offset: starts[1] },
            };
            assert_eq!(read(&sized).unwrap().end, expected, "{length}");
        }
        // A size no transaction has is damage where the file holds that many octets too.
        let mut held = bytes[..starts[1]].to_vec();
        held.extend_from_slice(&80u32.to_be_bytes());
        held.extend_from_slice(&length_check(80));
        held.extend_from_slice(&[0; 80]);
        let expected = End::Damaged {
            offset: starts[1],
            why: Damage::Size,
        };
        assert_eq!(read(&held).unwrap().end, expected);
    }

    /// Behind a checksum that holds, a field that does not read is damage: a kind, a flag, and a
    /// count that the frame does not hold.
    #[test]
    fn a_broken_field_behind_a_good_checksum_is_damage() {
        let (bytes, starts) = journal();
        let start = starts[1];
        let kind = start + layout::LENGTH;
        let flag = starts[2] - layout::CHECKSUM - 1;
        let count = kind + 1 + 8 + 4 + 4 + 8 + 16;
        for (at, value) in [(kind, 4), (flag, 3), (count + 3, 9)] {
            let mut broken = bytes.clone();
            broken[at] = value;
            seal(&mut broken, start, None);
            let read = read(&broken).unwrap();
            let expected = End::Damaged {
                offset: start,
                why: Damage::Fields,
            };
            assert_eq!(read.end, expected, "{at}");
        }
    }

    /// A name compressed into a record reads, and writes again to other octets, so the frame is
    /// damage: the journal keeps every name in full.
    #[test]
    fn a_compressed_name_is_damage() {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        let start = bytes.len();
        let owner = Name::from_text("www.home.arpa").unwrap();
        let ttl = Ttl::new(300).unwrap();
        let mut alias = transaction(42);
        alias.removed = Vec::new();
        alias.added = vec![Added {
            record: Record::new(owner.clone(), Class::IN, ttl, RData::Cname(owner)),
            refreshed: None,
            how: Addition::New,
        }];
        alias.write(&mut bytes).unwrap();
        // The target of the alias, written in full after the owner, becomes a pointer to the
        // owner at the start of the record.
        let record = start + layout::LENGTH + 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4;
        let owner_length = 15;
        let target = record + owner_length + 10;
        let mut compressed = bytes[..target].to_vec();
        compressed[target - 2..target].copy_from_slice(&2u16.to_be_bytes());
        compressed.extend_from_slice(&[0xc0, 0x00]);
        compressed.extend_from_slice(&bytes[target + owner_length..]);
        let length = u32::try_from(compressed.len() - start - layout::LENGTH).unwrap();
        seal(&mut compressed, start, Some(length));
        let read = read(&compressed).unwrap();
        let expected = End::Damaged {
            offset: start,
            why: Damage::Fields,
        };
        assert_eq!(read.end, expected);
    }

    /// Behind a checksum that holds, a header whose fields are not ones this module writes is
    /// damage: a zone id of no octets or of 41, octets after the zone id, an id that is no zone
    /// id, a flag of three, a flag of zero with a point or a journal after it, and the flag of a
    /// remake with a point.
    #[test]
    fn a_broken_header_behind_a_good_checksum_is_damage() {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        // The magic, then the length of the zone id, the id, and after the journal id, the base
        // and its checksum, the flag, the point and the journal replaced.
        let (length, zone, flag) = (8, 9, 9 + 40 + 16 + 8 + 32);
        let empty: Vec<(usize, u8)> = (0..40)
            .map(|at| (zone + at, 0))
            .chain([(length, 0)])
            .collect();
        let cases: [&[(usize, u8)]; 8] = [
            &empty,
            &[(length, 41)],
            &[(zone + 20, 1)],
            &[(zone, b'H')],
            &[(flag, 3)],
            &[(flag + 3, 1)],
            &[(flag + 9, 1)],
            &[(flag, 2), (flag + 8, 1)],
        ];
        for case in cases {
            let mut broken = bytes.clone();
            for (at, value) in case {
                broken[*at] = *value;
            }
            let end = layout::HEADER - layout::CHECKSUM;
            let checksum = *blake3::hash(&broken[..end]).as_bytes();
            broken[end..layout::HEADER].copy_from_slice(&checksum);
            assert_eq!(
                Header::read(&broken).unwrap_err(),
                HeaderError::Damaged,
                "{case:?}"
            );
        }
    }

    /// A remake reads back with the journal it replaces or with none, and so does one whose base
    /// the prune moved. A cut reads back below its base too, which a prune past its point gives. A
    /// cut of the id of zeros is damage, and so are a cut or a remake of the journal itself and a
    /// journal whose own id is zeros.
    #[test]
    fn a_header_says_how_its_journal_replaces_another() {
        let remake = |from: Option<[u8; 16]>| Header {
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(Replacement::Remake {
                from: from.map(JournalId::new),
            }),
            ..header(false)
        };
        let pruned = Header {
            base: 9,
            base_checksum: [9; 32],
            ..remake(Some([3; 16]))
        };
        let below = Header {
            replacement: Some(Replacement::Cut {
                at: 40,
                from: JournalId::new([3; 16]),
            }),
            ..header(true)
        };
        // The id of zeros names no journal, so no journal has it as its own.
        let zeros = Header {
            id: JournalId::new([0; 16]),
            ..remake(None)
        };
        for good in [
            remake(None),
            remake(Some([3; 16])),
            pruned,
            below,
            header(true),
        ] {
            let mut bytes = Vec::new();
            good.write(&mut bytes);
            assert_eq!(Header::read(&bytes).unwrap().0, good);
        }

        let of_none = Header {
            replacement: Some(Replacement::Cut {
                at: 43,
                from: JournalId::new([0; 16]),
            }),
            ..header(true)
        };
        let cut_of_itself = Header {
            replacement: Some(Replacement::Cut {
                at: 43,
                from: JournalId::new([7; 16]),
            }),
            ..header(true)
        };
        for broken in [of_none, cut_of_itself, remake(Some([7; 16])), zeros] {
            let mut bytes = Vec::new();
            broken.write(&mut bytes);
            assert_eq!(
                Header::read(&bytes).unwrap_err(),
                HeaderError::Damaged,
                "{broken:?}"
            );
        }
    }

    /// A transaction whose sequence is not one more than the one before is damage, and so is the
    /// first one where it does not follow the base.
    #[test]
    fn a_gap_in_the_sequence_is_damage() {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        let start = bytes.len();
        transaction(43).write(&mut bytes).unwrap();
        let read = read(&bytes).unwrap();
        assert!(read.transactions.is_empty());
        let expected = End::Damaged {
            offset: start,
            why: Damage::Sequence,
        };
        assert_eq!(read.end, expected);
        let outlined = outline(&bytes).unwrap();
        assert_eq!(decode(&bytes).unwrap().outline(), &outlined);
        assert_eq!((outlined.frames.len(), outlined.end), (0, expected.clone()));
        assert_eq!(extent(&bytes).unwrap().end, expected);
    }

    /// A frame past the bound of the writer reads in each reader alike, and the oracle takes its
    /// length from the journal and not from the writer. Under a bound of 100 octets the writer
    /// refuses both frames of the journal, which read whole.
    #[test]
    fn a_frame_past_the_bound_of_the_writer_reads_in_each_reader() {
        let (bytes, starts) = journal();
        let lengths = [starts[1] - starts[0], starts[2] - starts[1]];
        assert!(lengths.iter().all(|length| *length > 100), "{lengths:?}");
        with_writer_bound(100, || {
            let refused = transaction(42).write(&mut Vec::new());
            assert!(matches!(refused, Err(JournalError::TooLong { .. })));
            let outlined = held_to_reading(&bytes, "past the bound").unwrap();
            let read: Vec<u64> = outlined.frames.iter().map(|frame| frame.length).collect();
            assert_eq!(read, lengths.map(|length| u64::try_from(length).unwrap()));
            assert_eq!(outlined.end, End::Whole);
        });
    }

    /// No sequence follows the largest: behind a header base of `u64::MAX`, a frame of sequence 0
    /// is damage, and not the frame after it.
    #[test]
    fn no_frame_follows_the_largest_base() {
        let mut bytes = Vec::new();
        Header {
            base: u64::MAX,
            ..header(false)
        }
        .write(&mut bytes);
        let start = bytes.len();
        transaction(0).write(&mut bytes).unwrap();
        let read = read(&bytes).unwrap();
        assert!(read.transactions.is_empty());
        let expected = End::Damaged {
            offset: start,
            why: Damage::Sequence,
        };
        assert_eq!(read.end, expected);
    }

    /// The check of form as the earlier reader had it, the oracle of the check record by record:
    /// the fields read with each record owned, then the whole transaction written again and held to
    /// the frame, octet for octet.
    fn written_again(frame: &[u8], sequence: u64) -> Result<(Transaction, [u8; 32]), Damage> {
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
        let transaction = fields_owned(body).ok_or(Damage::Fields)?;
        if Some(transaction.sequence) != sequence.checked_add(1) {
            return Err(Damage::Sequence);
        }
        // The frame written again with no bound but the four octets of its length.
        let mut again = Vec::with_capacity(frame.len());
        let written = transaction.write_within(&mut again, usize::MAX);
        if written.ok() != Some(checksum) || again != frame {
            return Err(Damage::Fields);
        }
        Ok((transaction, checksum))
    }

    /// The fields of a transaction as the earlier reader read them, each record owned, with the
    /// section of notes.
    fn fields_owned(bytes: &[u8]) -> Option<Transaction> {
        let mut at = Cursor { bytes, pos: 0 };
        let owned = |at: &mut Cursor<'_>| {
            let rest = at.bytes.get(at.pos..)?;
            let (record, length) = Record::parse(rest, 0).ok()?;
            at.pos += length;
            Some(record.into_owned())
        };
        let kind = [Kind::Change, Kind::Freeze, Kind::Thaw, Kind::Base]
            .get(usize::from(at.u8()?))
            .copied()?;
        let (sequence, serial_before, serial_after) = (at.u64()?, at.u32()?, at.u32()?);
        let (time, command) = (at.u64()?, at.array()?);
        let mut removed = Vec::new();
        for _ in 0..at.u32()? {
            let record = owned(&mut at)?;
            let how = [
                Removal::Deleted,
                Removal::TurnedOff,
                Removal::DeletedWhileOff,
            ]
            .get(usize::from(at.u8()?))
            .copied()?;
            removed.push(Removed { record, how });
        }
        let mut added = Vec::new();
        for _ in 0..at.u32()? {
            let record = owned(&mut at)?;
            let refreshed = NonZeroU64::new(at.u64()?);
            let how = [Addition::New, Addition::TurnedOn, Addition::AddedOff]
                .get(usize::from(at.u8()?))
                .copied()?;
            added.push(Added {
                record,
                refreshed,
                how,
            });
        }
        // The section of notes, where octets are left: a count that is not 0, then each record,
        // its comment and its expiry time. A comment holds what the reader of a file would keep
        // of it, and no line feed, or it has no value to read as.
        let mut noted = Vec::new();
        let count = match at.pos < bytes.len() {
            true => at.u32().filter(|count| *count > 0)?,
            false => 0,
        };
        for _ in 0..count {
            let record = owned(&mut at)?;
            let length = usize::try_from(at.u32()?).unwrap();
            let comment = match length {
                0 => None,
                _ => {
                    let text = core::str::from_utf8(at.take(length)?).ok()?;
                    let kept = RecordComment::read(text)?;
                    (kept.as_str() == text && !text.contains('\n')).then_some(())?;
                    Some(kept)
                }
            };
            let expiry = match at.u64()? {
                0 => None,
                seconds => Some(Expiry::new(seconds)?),
            };
            noted.push(Noted {
                record,
                notes: Notes::new(comment, expiry),
            });
        }
        (at.pos == bytes.len()).then_some(Transaction {
            kind,
            sequence,
            serial_before: Serial::new(serial_before),
            serial_after: Serial::new(serial_after),
            time,
            command,
            removed,
            added,
            noted,
        })
    }

    /// The reading of `bytes` with the oracle in place of the check of form, as [`read`] reads.
    fn read_written_again(bytes: &[u8]) -> Result<Reading, HeaderError> {
        let (header, mut offset) = Header::read(bytes)?;
        let (mut transactions, mut sequence) = (Vec::new(), header.base);
        let end = loop {
            let rest = &bytes[offset..];
            if rest.is_empty() {
                break End::Whole;
            }
            let total = match frame_octets(rest) {
                Ok(total) => total,
                Err(None) => break End::Short { offset },
                Err(Some(why)) => break End::Damaged { offset, why },
            };
            let Some(frame) = rest.get(..total) else {
                break End::Short { offset };
            };
            match written_again(frame, sequence) {
                Ok((transaction, checksum)) => {
                    sequence = transaction.sequence;
                    transactions.push((transaction, checksum));
                    offset += total;
                }
                Err(why) => break End::Damaged { offset, why },
            }
        };
        Ok(Reading {
            header,
            transactions,
            end,
        })
    }

    /// The check of form of this build on one frame, with a buffer of its own.
    fn verdict(frame: &[u8], sequence: u64) -> Result<(Transaction, [u8; 32]), Damage> {
        transaction_of(frame, sequence, &mut Vec::new())
    }

    /// The frame of `body`, the fields of a transaction: its length, the check of the length,
    /// the fields and the checksum.
    fn sealed_frame(body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len() + layout::CHECKSUM).unwrap();
        let mut frame = length.to_be_bytes().to_vec();
        frame.extend_from_slice(&length_check(length));
        frame.extend_from_slice(body);
        let checksum = *blake3::hash(&frame).as_bytes();
        frame.extend_from_slice(&checksum);
        frame
    }

    /// The fields before the records of a transaction of `kind` and `sequence`, from serial
    /// `before` to `after`.
    fn head_octets(kind: u8, sequence: u64, before: u32, after: u32) -> Vec<u8> {
        let mut head = vec![kind];
        head.extend_from_slice(&sequence.to_be_bytes());
        head.extend_from_slice(&before.to_be_bytes());
        head.extend_from_slice(&after.to_be_bytes());
        head.extend_from_slice(&1_791_374_400u64.to_be_bytes());
        head.extend_from_slice(&[5; 16]);
        head
    }

    /// One record in wire form.
    fn wire(record: &Record<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        record.write(&mut out).unwrap();
        out
    }

    /// Every seed of the target `journal_read` that is a journal, as it is or sealed as one frame,
    /// with its path.
    fn seed_journals() -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/journal_read");
        let mut journals = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            let Some((mode, rest)) = bytes.split_first() else {
                continue;
            };
            let journal = match mode % 4 {
                0 => rest.to_vec(),
                1 => {
                    // As the target seals it: a header whose base is one below the sequence.
                    let sequence = rest
                        .get(1..9)
                        .map_or(1, |octets| u64::from_be_bytes(octets.try_into().unwrap()));
                    let mut journal = Vec::new();
                    Header {
                        base: sequence.wrapping_sub(1),
                        ..header(false)
                    }
                    .write(&mut journal);
                    journal.extend_from_slice(&sealed_frame(rest));
                    journal
                }
                _ => continue,
            };
            journals.push((path, journal));
        }
        journals
    }

    /// The summary of `transaction`, read with `checksum` from a frame of `length` octets, worked
    /// out here: its fields, and the count of its records of each flag.
    fn summary_by_hand(transaction: &Transaction, checksum: [u8; 32], length: usize) -> Summary {
        let removed = |how| transaction.removed.iter().filter(|r| r.how == how).count();
        let added = |how| transaction.added.iter().filter(|a| a.how == how).count();
        let count = |n: usize| u32::try_from(n).unwrap();
        Summary {
            kind: transaction.kind,
            sequence: transaction.sequence,
            serial_before: transaction.serial_before,
            serial_after: transaction.serial_after,
            time: transaction.time,
            command: transaction.command,
            checksum,
            length: u64::try_from(length).unwrap(),
            counts: Counts {
                deleted: count(removed(Removal::Deleted)),
                turned_off: count(removed(Removal::TurnedOff)),
                deleted_while_off: count(removed(Removal::DeletedWhileOff)),
                new: count(added(Addition::New)),
                turned_on: count(added(Addition::TurnedOn)),
                added_off: count(added(Addition::AddedOff)),
            },
        }
    }

    /// Hold the outline, the extent and the decoded reading of `journal` to its reading, worked out
    /// here: the same refusal of its header, or a summary of each frame of the reading, the last
    /// sequence and the end. The length of each frame comes from its length field in `journal`, and
    /// never from the writer, whose bound a frame can pass. The lengths add up to where the reading
    /// stopped. Gives the outline, or `None` where the header does not read.
    fn held_to_reading(journal: &[u8], name: &str) -> Option<Outline> {
        let reading = match read(journal) {
            Ok(reading) => reading,
            Err(why) => {
                assert_eq!(outline(journal).err(), Some(why), "{name}");
                assert_eq!(extent(journal).err(), Some(why), "{name}");
                assert_eq!(decode(journal).err(), Some(why), "{name}");
                return None;
            }
        };
        let mut at = layout::HEADER;
        let mut frames = Vec::new();
        for (transaction, checksum) in &reading.transactions {
            let field: [u8; 4] = journal[at..at + 4].try_into().unwrap();
            let length = layout::LENGTH + usize::try_from(u32::from_be_bytes(field)).unwrap();
            frames.push(summary_by_hand(transaction, *checksum, length));
            at += length;
        }
        let stop = match reading.end {
            End::Whole => journal.len(),
            End::Short { offset } | End::Damaged { offset, .. } => offset,
        };
        assert_eq!(at, stop, "{name}: the frames end where the reading stops");
        let expected = Outline {
            header: reading.header.clone(),
            frames,
            end: reading.end.clone(),
        };
        assert_eq!(outline(journal).as_ref(), Ok(&expected), "{name}");
        let decoded = decode(journal).unwrap();
        assert_eq!(decoded.outline(), &expected, "{name}");
        let records = reading.transactions.iter().map(|(t, _)| t);
        assert!(decoded.frames().map(|(_, t)| t).eq(records), "{name}");
        let sequence = expected
            .frames
            .last()
            .map_or(reading.header.base, |frame| frame.sequence);
        let (header, end) = (reading.header.clone(), reading.end.clone());
        let extended = Extent {
            header,
            sequence,
            end,
        };
        assert_eq!(extent(journal), Ok(extended), "{name}");
        Some(expected)
    }

    /// Every seed of the target `journal_read` that is a journal gives the outline, the extent
    /// and the decoded reading that the reading which keeps every record gives, or the same
    /// refusal of its header (`held_to_reading`). The seeds hold records of every flag.
    #[test]
    fn an_outline_reads_as_the_reading_of_every_seed() {
        let (mut seen, mut notes) = (Counts::default(), 0);
        for (path, journal) in seed_journals() {
            if let Ok(reading) = read(&journal) {
                notes += reading
                    .transactions
                    .iter()
                    .map(|(t, _)| t.noted.len())
                    .sum::<usize>();
            }
            let Some(expected) = held_to_reading(&journal, &path.display().to_string()) else {
                continue;
            };
            for counts in expected.frames.iter().map(|frame| frame.counts) {
                seen.deleted += counts.deleted;
                seen.turned_off += counts.turned_off;
                seen.deleted_while_off += counts.deleted_while_off;
                seen.new += counts.new;
                seen.turned_on += counts.turned_on;
                seen.added_off += counts.added_off;
            }
        }
        let Counts {
            deleted,
            turned_off,
            deleted_while_off,
            new,
            turned_on,
            added_off,
        } = seen;
        let flags = [
            deleted,
            turned_off,
            deleted_while_off,
            new,
            turned_on,
            added_off,
        ];
        assert!(flags.iter().all(|seen| *seen > 0), "{seen:?}");
        assert!(notes > 0, "a seed with notes");
    }

    /// Every seed of the target `journal_read` that is a journal, as it is or sealed as one frame,
    /// reads as the check that wrote the whole frame again read it: the same transactions, the
    /// same end and the same kind of damage. The seeds hold a journal of each kind of
    /// damage, the marks and their order, and a frame of many short records.
    #[test]
    fn a_frame_reads_as_the_check_that_wrote_it_again_did() {
        let (mut journals, mut fields) = (0, 0);
        let mut ends = Vec::new();
        for (path, journal) in seed_journals() {
            journals += 1;
            let reading = read(&journal);
            assert_eq!(reading, read_written_again(&journal), "{}", path.display());
            if let Ok(reading) = reading {
                fields += usize::from(matches!(
                    reading.end,
                    End::Damaged {
                        why: Damage::Fields,
                        ..
                    }
                ));
                ends.push(reading.end);
            }
        }
        assert!(journals >= 20, "{journals} journals");
        assert!(fields >= 4, "{fields} frames damaged in their fields");
        assert!(ends.contains(&End::Whole));
    }

    /// The variant of `rdata`, by a match that names every variant, so a variant that `dns-proto`
    /// adds fails to build here until a record of it joins [`every_variant`].
    fn variant(rdata: &RData<'_>) -> &'static str {
        match rdata {
            RData::A(_) => "A",
            RData::Aaaa(_) => "AAAA",
            RData::Ns(_) => "NS",
            RData::Cname(_) => "CNAME",
            RData::Ptr(_) => "PTR",
            RData::Soa(_) => "SOA",
            RData::Mx { .. } => "MX",
            RData::Txt(_) => "TXT",
            RData::MailName(_) => "a mail name",
            RData::Minfo { .. } => "MINFO",
            RData::Srv { .. } => "SRV",
            RData::Dnskey(_) => "DNSKEY",
            RData::Rrsig(_) => "RRSIG",
            RData::Ds(_) => "DS",
            RData::Nsec(_) => "NSEC",
            RData::Nsec3(_) => "NSEC3",
            RData::Nsec3Param(_) => "NSEC3PARAM",
            RData::Dname(_) => "DNAME",
            RData::Dhcid(_) => "DHCID",
            RData::Hinfo(_) => "HINFO",
            RData::Rp(_) => "RP",
            RData::Naptr(_) => "NAPTR",
            RData::Apl(_) => "APL",
            RData::Caa(_) => "CAA",
            RData::Tlsa(_) => "TLSA",
            RData::Sshfp(_) => "SSHFP",
            RData::Svcb(_) => "SVCB",
            RData::Https(_) => "HTTPS",
            RData::Uri(_) => "URI",
            RData::Unknown(_) => "an unknown type",
        }
    }

    /// The owner `name` in wire form.
    fn name_octets(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        Name::from_text(name).unwrap().write(&mut out);
        out
    }

    /// The record of `owner`, of type `rtype` with the data `data`, read from its wire form: the
    /// record of the variant that `dns-proto` reads for that type.
    fn from_wire(owner: &str, rtype: u16, data: &[u8]) -> Record<'static> {
        let mut wire = name_octets(owner);
        wire.extend_from_slice(&rtype.to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        wire.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(data);
        let (record, length) = Record::parse(&wire, 0).unwrap();
        assert_eq!(length, wire.len(), "type {rtype}");
        record.into_owned()
    }

    /// A record of each variant of `RData`, the five types of a mail name among them, each with
    /// names inside in mixed case where its type has them, and each of its type the master reader
    /// reads or not: a journal made by hand can hold any of them. Each writes back to its octets.
    fn every_variant() -> Vec<Record<'static>> {
        let name = name_octets;
        let (ns, mail) = (name("Ns.home.arpa"), name("Mail.home.arpa"));
        let number = |value: u16| value.to_be_bytes();
        let soa = [
            &ns[..],
            &mail,
            &[
                0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 3, 0x84, 0, 9, 0x3a, 0x80, 0, 0, 1, 44,
            ],
        ]
        .concat();
        let rrsig = [
            &number(1)[..],
            &[13, 2, 0, 0, 1, 44, 0x68, 0x9d, 0x2f, 0, 0x68, 0x75, 0xa2, 0],
            &number(12_345),
            &name("home.arpa"),
            &[9; 64],
        ]
        .concat();
        let naptr = [
            &number(10)[..],
            &number(100),
            b"\x01S\x07SIP+D2U\x00",
            &name("_sip._udp.Home.arpa"),
        ]
        .concat();
        let svcb = [
            &number(1)[..],
            &name("Svc.home.arpa"),
            &number(1),
            &number(3),
            &[2, b'h', b'2'],
            &number(3),
            &number(2),
            &number(443),
        ]
        .concat();
        let cases: Vec<(u16, Vec<u8>)> = vec![
            (1, vec![192, 0, 2, 1]),
            (28, [&[0x20, 1, 0x0d, 0xb8][..], &[0; 11], &[1]].concat()),
            (2, ns.clone()),
            (5, name("Alias.home.arpa")),
            (12, name("Host.home.arpa")),
            (6, soa),
            (15, [&number(10)[..], &mail].concat()),
            (16, b"\x05hello\x00".to_vec()),
            (3, mail.clone()),
            (4, mail.clone()),
            (7, mail.clone()),
            (8, mail.clone()),
            (9, mail.clone()),
            (14, [&mail[..], &name("Errors.home.arpa")].concat()),
            (
                33,
                [
                    &number(0)[..],
                    &number(5),
                    &number(5060),
                    &name("Sip.home.arpa"),
                ]
                .concat(),
            ),
            (48, [&[1, 0, 3, 13][..], &[7; 64]].concat()),
            (46, rrsig),
            (43, [&number(12_345)[..], &[13, 2], &[3; 32]].concat()),
            (47, [&name("Next.home.arpa")[..], &[0, 1, 0x40]].concat()),
            (
                50,
                [&[1, 0, 0, 0, 0, 20][..], &[4; 20], &[0, 1, 0x40]].concat(),
            ),
            (51, vec![1, 0, 0, 0, 2, 0xab, 0xcd]),
            (39, name("Other.arpa")),
            (49, [&[0, 2, 1][..], &[5; 32]].concat()),
            (13, b"\x03x86\x05linux".to_vec()),
            (17, [&mail[..], &name("Info.home.arpa")].concat()),
            (35, naptr),
            (42, vec![0, 1, 24, 3, 192, 0, 2]),
            (257, [&[0, 5][..], b"issue", b"ca.example"].concat()),
            (52, [&[3, 1, 1][..], &[6; 32]].concat()),
            (44, [&[4, 2][..], &[8; 32]].concat()),
            (64, svcb),
            (
                65,
                [
                    &number(1)[..],
                    &[0],
                    &number(1),
                    &number(3),
                    &[2, b'h', b'3'],
                ]
                .concat(),
            ),
            (
                256,
                [&number(10)[..], &number(1), b"https://home.arpa/"].concat(),
            ),
            (65_280, vec![1, 2, 3]),
        ];
        let records: Vec<Record<'static>> = cases
            .iter()
            .map(|(rtype, data)| from_wire("X.home.arpa", *rtype, data))
            .collect();
        for (record, (rtype, data)) in records.iter().zip(&cases) {
            let mut written = Vec::new();
            record.write(&mut written).unwrap();
            assert!(
                written.ends_with(data),
                "type {rtype} writes back to its octets"
            );
        }
        records
    }

    /// [`every_variant`] holds a record of every variant, and one of each type of a mail name.
    #[test]
    fn the_records_of_every_variant_are_all_there() {
        let records = every_variant();
        let variants: std::collections::BTreeSet<&str> = records
            .iter()
            .map(|record| variant(&record.rdata))
            .collect();
        assert_eq!(variants.len(), 30, "{variants:?}");
        let mail: Vec<u16> = records
            .iter()
            .filter(|record| matches!(record.rdata, RData::MailName(_)))
            .map(|record| record.record_type().value())
            .collect();
        assert_eq!(mail, [3, 4, 7, 8, 9]);
    }

    /// The lines of each type that the master reader reads, each its widest text to the least wire:
    /// the samples of `rdata_text`, with `hints` times `::` in the `ipv6hint` of SVCB and HTTPS.
    /// Then the five types of a mail name and MINFO, in the generic form, the one form that the
    /// reader takes for them. The DNSSEC types are not here: the reader refuses them in a zone file.
    fn widest_lines(hints: usize) -> Vec<String> {
        let hints = vec!["::"; hints].join(",");
        let mut lines: Vec<String> = [
            "@ A 0.0.0.0",
            "@ AAAA ::",
            "@ NS @",
            "@ CNAME @",
            "@ PTR @",
            "@ DNAME @",
            "@ MX 0 @",
            "@ SOA @ @ 0 0 0 0 0",
            r#"@ TXT "" "" "" """#,
            "@ SRV 0 0 0 @",
            r#"@ NAPTR 0 0 "" "" "" @"#,
            r#"@ HINFO "" """#,
            "@ RP @ @",
            "@ DHCID AAAA",
            "@ DS 0 0 0 00",
            "@ APL 1:0.0.0.0/0",
            r#"@ CAA 0 a """#,
            "@ TLSA 0 0 0 00",
            "@ SSHFP 0 0 00",
            "@ URI 0 0 a:",
            r"@ TYPE65000 \# 0",
            r"@ MD \# 1 00",
            r"@ MF \# 1 00",
            r"@ MB \# 1 00",
            r"@ MG \# 1 00",
            r"@ MR \# 1 00",
            r"@ MINFO \# 2 0000",
        ]
        .map(str::to_string)
        .to_vec();
        lines.push(format!("@ SVCB 1 @ ipv6hint={hints}"));
        lines.push(format!("@ HTTPS 1 @ ipv6hint={hints}"));
        lines
    }

    /// The one record of `line`, read in the zone `home.arpa` with a lifetime of 0.
    fn record_of(line: &str) -> Record<'static> {
        let origin = Name::from_text("home.arpa").unwrap();
        let text = format!("$TTL 0\n{line}\n");
        let file =
            crate::master::read(&text, &origin).unwrap_or_else(|error| panic!("{line}: {error}"));
        let [record] = &file.records[..] else {
            panic!("{line}: one record");
        };
        record.clone()
    }

    /// Each octet of the fields of a frame that holds a record of every variant, flipped by either
    /// of two masks and sealed again, reads as the check that wrote the whole frame again read it.
    /// It does so after the right sequence and after a wrong one: the same transaction, or the same
    /// kind of damage. The frame reads as it is, and the sweep holds every outcome, so a check that
    /// drifts fails it.
    #[test]
    fn every_octet_of_a_frame_of_every_type_flipped_reads_as_before() {
        let records = every_variant();
        let mut written = transaction(42);
        written.removed = records
            .iter()
            .zip(
                [
                    Removal::Deleted,
                    Removal::TurnedOff,
                    Removal::DeletedWhileOff,
                ]
                .into_iter()
                .cycle(),
            )
            .map(|(record, how)| Removed {
                record: record.clone(),
                how,
            })
            .collect();
        written.added = records
            .iter()
            .zip(
                [Addition::New, Addition::TurnedOn, Addition::AddedOff]
                    .into_iter()
                    .cycle(),
            )
            .map(|(record, how)| Added {
                record: record.clone(),
                refreshed: NonZeroU64::new(1_791_374_400),
                how,
            })
            .collect();
        let mut frame = Vec::new();
        written.write(&mut frame).unwrap();
        assert_eq!(
            verdict(&frame, 41).unwrap().0,
            written,
            "the frame reads as it is"
        );
        let (mut whole, mut fields, mut sequence) = (0, 0, 0);
        for at in layout::LENGTH..frame.len() - layout::CHECKSUM {
            for mask in [0x01, 0xff] {
                let mut flipped = frame.clone();
                flipped[at] ^= mask;
                seal(&mut flipped, 0, None);
                for after in [41, 50] {
                    let read = verdict(&flipped, after);
                    assert_eq!(
                        read,
                        written_again(&flipped, after),
                        "{at} {mask:#x} {after}"
                    );
                    // The public readers over a journal of that frame, after a base of `after`.
                    let mut journal = Vec::new();
                    Header {
                        base: after,
                        ..header(false)
                    }
                    .write(&mut journal);
                    journal.extend_from_slice(&flipped);
                    held_to_reading(&journal, &format!("{at} {mask:#x} {after}"));
                    match read {
                        Ok(_) => whole += 1,
                        Err(Damage::Fields) => fields += 1,
                        Err(Damage::Sequence) => sequence += 1,
                        Err(why) => panic!("{at}: {why:?} behind a checksum that holds"),
                    }
                }
            }
        }
        assert!(
            whole > 0 && fields > 0 && sequence > 0,
            "{whole} {fields} {sequence}"
        );
    }

    /// A frame of two faults: what it holds, its fields to seal, and its kind of damage after the
    /// right sequence and after a wrong one.
    type TwoFaults = (&'static str, Vec<u8>, Damage, Damage);

    /// The fields of frames of two faults each, to seal, with the kind of damage after the right
    /// sequence, 41, and after a wrong one, 50; and a control: the address of the second case
    /// after the record before it, written in full.
    fn two_faults() -> ([TwoFaults; 5], Vec<u8>) {
        let ttl = Ttl::new(300).unwrap();
        // `www.home.arpa CNAME`, its target a pointer to its owner at the start of the record.
        let owner = Name::from_text("www.home.arpa").unwrap();
        let mut compressed = wire(&Record::new(
            owner.clone(),
            Class::IN,
            ttl,
            RData::Cname(owner),
        ));
        compressed.truncate(15 + 8);
        compressed.extend_from_slice(&[0, 2, 0xc0, 0x00]);
        let address = wire(&record("a.home.arpa", 1));
        // An address whose owner points at the owner of the record before it, at octet 45 of the
        // fields: the kind, the sequence, the serials, the time, the command and the count.
        let pointing = [&[0xc0, 45][..], &address[13..]].concat();
        let added = |records: &[&[u8]]| {
            let mut body = 0u32.to_be_bytes().to_vec();
            body.extend_from_slice(&u32::try_from(records.len()).unwrap().to_be_bytes());
            for record in records {
                body.extend_from_slice(record);
                body.extend_from_slice(&[0; 9]);
            }
            body
        };
        let removed = |records: &[&[u8]]| {
            let mut body = u32::try_from(records.len()).unwrap().to_be_bytes().to_vec();
            for record in records {
                body.extend_from_slice(record);
                body.push(0);
            }
            body.extend_from_slice(&0u32.to_be_bytes());
            body
        };
        let change = head_octets(0, 42, 7, 8);
        let cut = [&compressed[..], &[0; 9], &address[..5]].concat();
        let cases = [
            (
                "a compressed name",
                [&change[..], &added(&[&compressed])].concat(),
                Damage::Fields,
                Damage::Sequence,
            ),
            (
                "a pointer into the record before",
                [&change[..], &removed(&[&address, &pointing])].concat(),
                Damage::Fields,
                Damage::Fields,
            ),
            (
                "a compressed name, then a record cut short",
                [&change[..], &0u32.to_be_bytes(), &2u32.to_be_bytes(), &cut].concat(),
                Damage::Fields,
                Damage::Fields,
            ),
            (
                "a freeze with a record",
                [&head_octets(1, 42, 7, 7)[..], &removed(&[&address])].concat(),
                Damage::Fields,
                Damage::Sequence,
            ),
            (
                "a freeze that moves its serial",
                [&head_octets(1, 42, 7, 8)[..], &removed(&[])].concat(),
                Damage::Fields,
                Damage::Sequence,
            ),
        ];
        // The control: the same address after the record before it, written in full.
        let control = [&change[..], &removed(&[&address, &address])].concat();
        (cases, control)
    }

    /// The names in the data of each type that has them, written as a pointer to the owner at the
    /// start of the record, read as the check that wrote the whole frame again read them. The
    /// journal keeps every name in full. So a type whose data reads with a pointer is damage of its
    /// fields after the right sequence, and damage of the sequence after a wrong one. NSEC refuses
    /// the pointer, so it is damage of its fields before the sequence. SVCB and HTTPS take no
    /// compression, so their data stays an unknown payload of the same octets, and the frame reads.
    #[test]
    fn a_compressed_name_in_the_data_of_each_type_reads_as_before() {
        let pointer = [0xc0, 0x00];
        let number = |value: u16| value.to_be_bytes();
        let two = [&pointer[..], &pointer].concat();
        let rrsig = [
            &number(1)[..],
            &[13, 2, 0, 0, 1, 44],
            &[0; 8],
            &number(1),
            &pointer,
            &[9; 64],
        ]
        .concat();
        let naptr = [&number(10)[..], &number(100), b"\x01S\x00\x00", &pointer].concat();
        let srv = [&number(0)[..], &number(5), &number(5060), &pointer].concat();
        let pointed = (Err(Damage::Fields), Err(Damage::Sequence));
        let unknown = (Ok(()), Err(Damage::Sequence));
        let cases: [(&str, u16, Vec<u8>, Verdicts); 19] = [
            ("NS", 2, pointer.to_vec(), pointed),
            ("CNAME", 5, pointer.to_vec(), pointed),
            ("PTR", 12, pointer.to_vec(), pointed),
            ("DNAME", 39, pointer.to_vec(), pointed),
            ("MD", 3, pointer.to_vec(), pointed),
            ("MF", 4, pointer.to_vec(), pointed),
            ("MB", 7, pointer.to_vec(), pointed),
            ("MG", 8, pointer.to_vec(), pointed),
            ("MR", 9, pointer.to_vec(), pointed),
            ("MX", 15, [&number(10)[..], &pointer].concat(), pointed),
            ("SRV", 33, srv, pointed),
            ("MINFO", 14, two.clone(), pointed),
            ("RP", 17, two.clone(), pointed),
            ("SOA", 6, [&two[..], &[0; 20]].concat(), pointed),
            ("RRSIG", 46, rrsig, pointed),
            ("NAPTR", 35, naptr, pointed),
            (
                "NSEC",
                47,
                [&pointer[..], &[0, 1, 0x40]].concat(),
                (Err(Damage::Fields), Err(Damage::Fields)),
            ),
            ("SVCB", 64, [&number(1)[..], &pointer].concat(), unknown),
            ("HTTPS", 65, [&number(1)[..], &pointer].concat(), unknown),
        ];
        for (name, rtype, data, (right, wrong)) in cases {
            let mut record = name_octets("x.home.arpa");
            record.extend_from_slice(&rtype.to_be_bytes());
            record.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
            record.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            record.extend_from_slice(&data);
            let mut body = head_octets(0, 42, 7, 8);
            body.extend_from_slice(&1u32.to_be_bytes());
            body.extend_from_slice(&record);
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            let frame = sealed_frame(&body);
            for (after, expected) in [(41, right), (50, wrong)] {
                let new = verdict(&frame, after).map(|_| ());
                let old = written_again(&frame, after).map(|_| ());
                assert_eq!((new, old), (expected, expected), "{name}, after {after}");
            }
        }
    }

    /// What a frame reads as after the right sequence and after a wrong one.
    type Verdicts = (Result<(), Damage>, Result<(), Damage>);

    /// Where a frame has two faults, the kind of its damage is the one of the check that wrote the
    /// whole frame again: a field that does not read comes before the sequence, and the sequence
    /// before a record that writes again to other octets, a mark with a record, and a freeze that
    /// moves its serial. A record is read from its own octets, so a name at its start that points
    /// into the record before it does not read.
    #[test]
    fn the_kind_of_damage_keeps_its_order() {
        let (cases, control) = two_faults();
        for (case, body, right, wrong) in cases {
            let frame = sealed_frame(&body);
            for (after, expected) in [(41, right), (50, wrong)] {
                assert_eq!(
                    verdict(&frame, after),
                    Err(expected),
                    "{case}, after {after}"
                );
                assert_eq!(
                    written_again(&frame, after),
                    Err(expected),
                    "{case}, after {after}"
                );
                assert_eq!(
                    summary_of(&frame, after, &mut Vec::new()),
                    Err(expected),
                    "{case}, after {after}"
                );
            }
        }
        // The control reads.
        assert_eq!(
            verdict(&sealed_frame(&control), 41)
                .unwrap()
                .0
                .removed
                .len(),
            2
        );
    }

    /// The check of form holds one record at a time: over a frame of three records of 65,535
    /// octets and a thousand short ones, about 215 KB, its buffer holds 131,072 octets at most,
    /// the most that a record of 65,548 octets grows a buffer to, and not the frame.
    #[test]
    fn the_check_holds_one_record_at_a_time() {
        let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
        let owner = Name::from_text("a").unwrap();
        let large = Record::new(
            owner.clone(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Unknown(dns_proto::UnknownRdata::new(RecordType::new(65_280), data).unwrap()),
        );
        let short = Record::new(
            owner,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([192, 0, 2, 1].into()),
        );
        let mut written = transaction(42);
        written.removed = [large.clone(), large.clone(), large]
            .into_iter()
            .chain(std::iter::repeat_n(short, 1_000))
            .map(|record| Removed {
                record,
                how: Removal::Deleted,
            })
            .collect();
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        written.write(&mut bytes).unwrap();
        SCRATCH_HELD.with(|held| held.set(0));
        let reading = read(&bytes).unwrap();
        let held = SCRATCH_HELD.with(std::cell::Cell::get);
        assert_eq!(reading.end, End::Whole);
        assert_eq!(reading.transactions[0].0, written);
        assert!(bytes.len() > 214_000, "{}", bytes.len());
        assert!((65_548..=131_072).contains(&held), "{held}");
    }

    /// A count that a frame says takes no memory before its records are there: a change whose
    /// removed count is `u32::MAX`, with three records, and a change of 4 MiB whose first record
    /// does not read, both behind a checksum that holds, are damage of their fields, and the lists
    /// of the second hold nothing. The control: the change of three records says three.
    #[test]
    fn a_count_of_the_frame_takes_no_memory_before_its_records() {
        let address = wire(&record("a.home.arpa", 1));
        let mut three = head_octets(0, 42, 7, 8);
        three.extend_from_slice(&u32::MAX.to_be_bytes());
        for _ in 0..3 {
            three.extend_from_slice(&address);
            three.push(0);
        }
        three.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(verdict(&sealed_frame(&three), 41), Err(Damage::Fields));
        three[41..45].copy_from_slice(&3u32.to_be_bytes());
        let (read, _) = verdict(&sealed_frame(&three), 41).unwrap();
        assert_eq!(read.removed.len(), 3);
        // A label of 64 octets, one past the most, so the first record does not read.
        let mut large = head_octets(0, 42, 7, 8);
        large.extend_from_slice(&u32::MAX.to_be_bytes());
        large.push(64);
        large.resize(4 * 1024 * 1024, 0);
        let frame = sealed_frame(&large);
        LISTS_HELD.with(|held| held.set(0));
        assert_eq!(verdict(&frame, 41), Err(Damage::Fields));
        assert_eq!(LISTS_HELD.with(std::cell::Cell::get), 0);
    }

    /// The writer refuses a frame past its largest: the small change of [`FIXTURE`] takes 130
    /// octets, its length 122, so it writes within 130 and not within 129, and leaves no octet.
    #[test]
    fn the_writer_refuses_a_frame_past_its_largest() {
        let mut small = transaction(42);
        small.removed = Vec::new();
        small.added.truncate(1);
        let mut out = vec![1];
        assert_eq!(
            small.write_within(&mut out, 129),
            Err(JournalError::TooLong { octets: 122 })
        );
        assert_eq!(out, [1]);
        small.write_within(&mut out, 130).unwrap();
        assert_eq!(out.len(), 131);
        // The writer stops at the first record past the bound and encodes no more. The fields
        // before the records take 45 octets, the first removed record 30 with its flag, and the
        // checksum 32: 107, though the whole frame is longer.
        let mut out = vec![1];
        assert_eq!(
            transaction(42).write_within(&mut out, 114),
            Err(JournalError::TooLong { octets: 107 })
        );
        assert_eq!(out, [1]);
    }

    /// The reader checks a frame with no bound of the writer: with the writer held to 100 octets,
    /// which refuses each frame of [`journal`] now, the journal still reads whole. Review found a
    /// reader that took the bound of the writer passing every test, because no frame of a test
    /// passed the bound. The reader now writes each record again on its own.
    #[test]
    fn the_reader_takes_a_frame_past_the_bound_of_the_writer() {
        let (bytes, starts) = journal();
        assert!(starts[1] - starts[0] > 100);
        WRITER_BOUND.with(|bound| bound.set(Some(100)));
        let refused = transaction(42).write(&mut Vec::new());
        let reading = read(&bytes);
        WRITER_BOUND.with(|bound| bound.set(None));
        assert!(
            matches!(refused, Err(JournalError::TooLong { .. })),
            "{refused:?}"
        );
        let reading = reading.unwrap();
        assert_eq!(reading.transactions.len(), 2);
        assert_eq!(reading.end, End::Whole);
    }

    /// A test of another crate holds the writer to a smaller bound while a closure runs
    /// (`with_writer_bound`). The small change of [`FIXTURE`] takes 130 octets, so it is written
    /// under a bound of 130 and refused under 129. The bound before comes back when the closure
    /// returns, nested or after a panic. A bound past [`MAX_FRAME`] holds [`MAX_FRAME`], so no test
    /// raises it.
    #[test]
    fn a_test_of_another_crate_runs_under_a_smaller_bound() {
        let mut small = transaction(42);
        small.removed = Vec::new();
        small.added.truncate(1);
        let write = |small: &Transaction| {
            let mut out = Vec::new();
            small.write(&mut out).map(|_| out.len())
        };
        let refused = Err(JournalError::TooLong { octets: 122 });
        assert_eq!(with_writer_bound(130, || write(&small)), Ok(130));
        assert_eq!(with_writer_bound(129, || write(&small)), refused);
        let (inner, outer) = with_writer_bound(130, || {
            let inner = with_writer_bound(129, || write(&small));
            (inner, write(&small))
        });
        assert_eq!((inner, outer), (refused.clone(), Ok(130)));
        assert_eq!(writer_bound(), MAX_FRAME);
        let panicked = std::panic::catch_unwind(|| {
            with_writer_bound::<()>(129, || panic!("a test that fails under the bound"))
        });
        assert!(panicked.is_err());
        assert_eq!(writer_bound(), MAX_FRAME);
        assert_eq!(with_writer_bound(usize::MAX, writer_bound), MAX_FRAME);
        assert_eq!(with_writer_bound(MAX_FRAME + 1, writer_bound), MAX_FRAME);
        assert_eq!(
            with_writer_bound(MAX_FRAME - 1, writer_bound),
            MAX_FRAME - 1
        );
    }

    /// The public writer writes a frame of exactly 512 MiB and refuses one octet more: 8,190
    /// records of 65,535 octets of data and one of 24,499 or 24,500, each 14 octets more with its
    /// owner `a.`, its fields and its flag, and 89 octets of the frame around them. The data is one
    /// buffer that every record borrows, and `out` holds 512 MiB from the start, so the test takes
    /// that much memory and no more.
    #[test]
    fn the_writer_takes_512_mib_and_not_one_octet_more() {
        let large: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
        let rtype = RecordType::new(65_280);
        let owner = Name::from_text("a").unwrap();
        let removed = |data: &'static [u8]| Removed {
            record: Record::new(
                owner.clone(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Unknown(dns_proto::UnknownRdata::new(rtype, data).unwrap()),
            ),
            how: Removal::Deleted,
        };
        let mut largest = transaction(42);
        largest.added = Vec::new();
        largest.removed = (0..8_190).map(|_| removed(large)).collect();
        largest.removed.push(removed(&large[..24_499]));
        let mut out = Vec::with_capacity(536_870_912);
        let checksum = largest.write(&mut out).unwrap();
        assert_eq!(out.len(), 536_870_912);
        assert_eq!(frame_octets(&out), Ok(536_870_912));
        assert_eq!(out[out.len() - 32..], checksum);
        drop(out);

        let mut past = largest;
        past.removed.pop();
        past.removed.push(removed(&large[..24_500]));
        let mut out = Vec::with_capacity(536_870_912);
        assert_eq!(
            past.write(&mut out),
            Err(JournalError::TooLong {
                octets: 536_870_905
            })
        );
        assert!(out.is_empty());
    }

    /// The wire form of a record takes at most 16/3 octets for each octet of its line in a master
    /// file, and 832 more, which the comment of [`MAX_FRAME`] counts on. Each line is the
    /// widest text that its type reads to the least wire: a short owner left to the origin, no
    /// lifetime and no class, and one record of each type that the master reader reads. A list of
    /// `::` in an `ipv6hint` is the widest of all.
    #[test]
    fn a_record_takes_at_most_16_thirds_of_its_text_and_832_octets() {
        let lines = widest_lines(4000);
        assert_eq!(lines.len(), 29);
        for line in &lines {
            let wire = wire(&record_of(line));
            assert!(
                3 * wire.len() <= 16 * line.len() + 3 * 832,
                "{line}: {} octets for {}",
                wire.len(),
                line.len()
            );
        }
    }

    /// A source that gives `size` octets a read at most, fails where it reaches `fail`, with an
    /// interrupted read before each read where `interrupt` says so, and says how far it read.
    struct Chunks<'a> {
        bytes: &'a [u8],
        at: usize,
        size: usize,
        fail: Option<usize>,
        interrupt: bool,
        interrupted: bool,
    }

    impl<'a> Chunks<'a> {
        fn new(bytes: &'a [u8], size: usize) -> Self {
            Self {
                bytes,
                at: 0,
                size,
                fail: None,
                interrupt: false,
                interrupted: false,
            }
        }
    }

    impl Read for Chunks<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.interrupt && !std::mem::replace(&mut self.interrupted, true) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.interrupted = false;
            if self.fail.is_some_and(|fail| self.at >= fail) {
                return Err(io::Error::other("the disk fails"));
            }
            let end = self.fail.unwrap_or(usize::MAX).min(self.bytes.len());
            let length = buffer.len().min(self.size).min(end - self.at);
            buffer[..length].copy_from_slice(&self.bytes[self.at..self.at + length]);
            self.at += length;
            Ok(length)
        }
    }

    /// The offsets and sequences of the frames of `frames`, each held to the octets of `journal`
    /// at its offset and to the transaction that [`read`] reads there, and where and why it
    /// stopped.
    fn frames_of(
        frames: &mut Frames<impl Read>,
        journal: &[u8],
    ) -> (Vec<(u64, u64)>, Option<Stop>, u64) {
        let mut read = Vec::new();
        while let Some(frame) = frames.next_frame().unwrap() {
            let start = usize::try_from(frame.offset).unwrap();
            assert_eq!(frame.octets, &journal[start..start + frame.octets.len()]);
            let (transaction, checksum) = verdict(frame.octets, frame.sequence - 1).unwrap();
            assert_eq!(
                (transaction.sequence, checksum),
                (frame.sequence, frame.checksum)
            );
            let mut again = Vec::new();
            assert_eq!(transaction.write(&mut again).unwrap(), frame.checksum);
            assert_eq!(again, frame.octets);
            read.push((frame.offset, frame.sequence));
        }
        (read, frames.stopped(), frames.offset())
    }

    /// Read a frame at a time, by one octet, three or any number a read, and with an interrupted
    /// read before each, a journal cut at any octet reads the frames before the cut, and stops
    /// short there, or whole where the cut falls between frames.
    #[test]
    fn frames_read_a_cut_anywhere_as_short() {
        let (bytes, starts) = journal();
        let at = |at: usize| u64::try_from(at).unwrap();
        for length in starts[0]..=bytes.len() {
            for (size, interrupt) in [(1, false), (3, true), (usize::MAX, false)] {
                let mut source = Chunks::new(&bytes[starts[0]..length], size);
                source.interrupt = interrupt;
                let mut frames = Frames::new(source, at(starts[0]), 41);
                let whole = starts.iter().filter(|start| **start <= length).count() - 1;
                let expected: Vec<(u64, u64)> = [(at(starts[0]), 42), (at(starts[1]), 43)]
                    .into_iter()
                    .take(whole)
                    .collect();
                let stop = match starts.contains(&length) {
                    true => Stop::Whole,
                    false => Stop::Short,
                };
                let offset = at(starts[whole]);
                assert_eq!(
                    frames_of(&mut frames, &bytes),
                    (expected, Some(stop), offset),
                    "{length} {size}"
                );
            }
        }
    }

    /// With a ceiling, the frames read are the ones that end at or before it, and no octet past
    /// it is read: the reading is whole at a ceiling between frames, and stops at the ceiling
    /// before a frame that passes it, its length and check too, though the source holds it.
    #[test]
    fn frames_read_nothing_past_a_ceiling() {
        let (bytes, starts) = journal();
        let at = |at: usize| u64::try_from(at).unwrap();
        let cases = [
            (starts[1], 1, Stop::Whole),
            (starts[1] + 1, 1, Stop::Ceiling),
            (starts[1] + 7, 1, Stop::Ceiling),
            (starts[1] + 8, 1, Stop::Ceiling),
            (starts[2] - 1, 1, Stop::Ceiling),
            (starts[2], 2, Stop::Whole),
            (starts[2] + 9, 2, Stop::Whole),
        ];
        for (ceiling, whole, stop) in cases {
            let mut source = Chunks::new(&bytes[starts[0]..], 5);
            let mut frames = Frames::new(&mut source, at(starts[0]), 41).with_ceiling(at(ceiling));
            let (read, stopped, offset) = frames_of(&mut frames, &bytes);
            assert_eq!(read.len(), whole, "{ceiling}");
            assert_eq!(
                (stopped, offset),
                (Some(stop), at(starts[whole])),
                "{ceiling}"
            );
            assert!(starts[0] + source.at <= ceiling, "{ceiling}");
        }
        // A source that ends before the ceiling ends the reading as without one.
        let source = Chunks::new(&bytes[starts[0]..starts[2] - 1], 5);
        let mut frames = Frames::new(source, at(starts[0]), 41).with_ceiling(at(starts[2] + 9));
        let (read, stopped, offset) = frames_of(&mut frames, &bytes);
        assert_eq!(
            (read.len(), stopped, offset),
            (1, Some(Stop::Short), at(starts[1]))
        );
    }

    /// The buffer of the reader grows to the length of the frame and no further: a frame of three
    /// records of 65,535 octets, 196,736 octets in all, leaves a buffer of that many and less than
    /// the 262,144 of a doubling, though its chunks double from 64 KiB. A smaller frame after it
    /// keeps the buffer as it is, so the buffer is the largest frame read so far. A length that
    /// asks for more than the source holds grows it to what the source holds.
    #[test]
    fn the_buffer_of_the_reader_is_the_frame_and_no_more() {
        let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
        let owner = Name::from_text("a").unwrap();
        let mut large = transaction(42);
        large.added = Vec::new();
        large.removed = (0..3)
            .map(|_| Removed {
                record: Record::new(
                    owner.clone(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Unknown(
                        dns_proto::UnknownRdata::new(RecordType::new(65_280), data).unwrap(),
                    ),
                ),
                how: Removal::Deleted,
            })
            .collect();
        let mut bytes = Vec::new();
        large.write(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 196_736);
        let mut small = transaction(43);
        small.removed = Vec::new();
        let mut both = bytes.clone();
        let checksum = small.write(&mut both).unwrap();
        let mut frames = Frames::new(Chunks::new(&both, 4096), 0, 41);
        assert!(frames.next_frame().unwrap().is_some());
        let largest = frames.buffer.capacity();
        assert!((196_736..262_144).contains(&largest), "{largest}");
        let second = frames
            .next_frame()
            .unwrap()
            .map(|frame| (frame.sequence, frame.checksum));
        assert_eq!(second, Some((43, checksum)));
        assert_eq!(frames.buffer.len(), both.len() - bytes.len());
        assert_eq!(frames.buffer.capacity(), largest);
        assert_eq!(frames.stopped(), None);
        assert!(frames.next_frame().unwrap().is_none());
        assert_eq!(frames.stopped(), Some(Stop::Whole));
        let mut frames = Frames::new(Chunks::new(&bytes[..100_000], 4096), 0, 41);
        assert!(frames.next_frame().unwrap().is_none());
        assert_eq!(frames.stopped(), Some(Stop::Short));
        assert!(
            frames.buffer.capacity() <= 131_088,
            "{}",
            frames.buffer.capacity()
        );
    }

    /// Frames read from the offset of a frame after the one before it, and stop for damage as
    /// the reading of the whole journal does. A source that fails stops the reading with its
    /// error, and every read after it gives nothing.
    #[test]
    fn frames_read_from_an_offset_and_stop_for_damage_or_a_failed_source() {
        let (bytes, starts) = journal();
        let at = |at: usize| u64::try_from(at).unwrap();
        let mut frames = Frames::new(&bytes[starts[1]..], at(starts[1]), 42);
        let expected = (vec![(at(starts[1]), 43)], Some(Stop::Whole), at(starts[2]));
        assert_eq!(frames_of(&mut frames, &bytes), expected);
        // After another sequence, the same frame is damage of its sequence.
        let mut frames = Frames::new(&bytes[starts[1]..], at(starts[1]), 41);
        let damaged = Some(Stop::Damaged(Damage::Sequence));
        assert_eq!(
            frames_of(&mut frames, &bytes),
            (vec![], damaged, at(starts[1]))
        );
        let mut flipped = bytes.clone();
        flipped[starts[1] + 3] ^= 1;
        let mut frames = Frames::new(&flipped[starts[0]..], at(starts[0]), 41);
        let expected = (
            vec![(at(starts[0]), 42)],
            Some(Stop::Damaged(Damage::Length)),
            at(starts[1]),
        );
        assert_eq!(frames_of(&mut frames, &bytes), expected);

        for fail in [starts[0], starts[0] + 3, starts[1] - 1, starts[1] + 20] {
            let mut source = Chunks::new(&bytes, 7);
            source.at = starts[0];
            source.fail = Some(fail);
            let mut frames = Frames::new(source, at(starts[0]), 41);
            let first = frames
                .next_frame()
                .map(|frame| frame.map(|frame| frame.offset));
            let error = match fail < starts[1] {
                true => first.unwrap_err(),
                false => {
                    assert_eq!(first.unwrap(), Some(at(starts[0])));
                    frames.next_frame().unwrap_err()
                }
            };
            assert_eq!(error.to_string(), "the disk fails", "{fail}");
            assert!(frames.next_frame().unwrap().is_none(), "{fail}");
            assert_eq!(frames.stopped(), None, "{fail}");
        }
    }

    /// A header reads from a source as from its bytes, a few octets a read: whole, short where
    /// the source ends first, of another format, damaged, or not at all where the source fails.
    #[test]
    fn a_header_reads_from_a_source() {
        let (bytes, starts) = journal();
        let read_from = |bytes: &[u8], fail: Option<usize>| {
            let mut source = Chunks::new(bytes, 7);
            source.interrupt = true;
            source.fail = fail;
            Header::read_from(&mut source).map(|header| (header, source.at))
        };
        assert_eq!(read_from(&bytes, None).unwrap(), (header(true), starts[0]));
        assert_eq!(Header::OCTETS, starts[0]);
        let short = read_from(&bytes[..starts[0] - 1], None).unwrap_err();
        assert!(matches!(short, HeaderReadError::Header(HeaderError::Short)));
        let mut other = bytes.clone();
        other[0] ^= 1;
        let magic = read_from(&other, None).unwrap_err();
        assert!(matches!(magic, HeaderReadError::Header(HeaderError::Magic)));
        other[0] ^= 1;
        other[starts[0] - 1] ^= 1;
        let damaged = read_from(&other, None).unwrap_err();
        assert!(matches!(
            damaged,
            HeaderReadError::Header(HeaderError::Damaged)
        ));
        let failed = read_from(&bytes, Some(100)).unwrap_err();
        assert!(
            matches!(failed, HeaderReadError::Io(error) if error.to_string() == "the disk fails")
        );
    }

    /// A header of another format is not read, and a flipped bit anywhere in a header, with or
    /// without a cut, is damage and never a short header.
    #[test]
    fn a_header_reads_only_whole() {
        for cut in [false, true] {
            let mut bytes = Vec::new();
            header(cut).write(&mut bytes);
            assert_eq!(Header::read(&bytes).unwrap(), (header(cut), layout::HEADER));
            for at in 0..bytes.len() {
                for bit in 0..8 {
                    let mut flipped = bytes.clone();
                    flipped[at] ^= 1 << bit;
                    let expected = match at < layout::MAGIC.len() {
                        true => HeaderError::Magic,
                        false => HeaderError::Damaged,
                    };
                    assert_eq!(Header::read(&flipped).unwrap_err(), expected, "{at} {bit}");
                }
            }
        }
    }

    /// The seeds of the `journal_read` fuzz target: a whole journal, a torn one, a flipped length
    /// and a flipped field, a journal of no transaction, the fields of a transaction to seal, the
    /// octets of valid transactions to build, the fields of a header to seal, the header of a
    /// remake as it is and as fields to seal, a frozen journal, a thawed one, a change after a
    /// freeze, the fields of a freeze that holds a record or moves its serial, to seal, and a
    /// change that holds each flag of a record turned off or on. Then journals for the reader of
    /// frames, whose first octet also picks the frame it starts at, the sizes of its reads, and an
    /// interrupted read, a ceiling or a failure of its source. Then a change of a thousand short
    /// records, as it is and as fields to seal, a change of a record of every variant, and the
    /// frames of two faults each behind a wrong sequence, whose kinds of damage keep their order.
    /// Written with `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer
    /// here.
    #[test]
    fn seeds_for_the_journal_read_target() {
        let (whole, starts) = journal();
        let mut length = whole.clone();
        length[starts[1] + 3] ^= 0x01;
        let mut field = whole.clone();
        field[starts[1] + 9] ^= 0x01;
        let mut empty = Vec::new();
        header(false).write(&mut empty);
        let mut remade = Vec::new();
        Header {
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(Replacement::Remake {
                from: Some(JournalId::new([3; 16])),
            }),
            ..header(false)
        }
        .write(&mut remade);
        // The first octet is the mode of the target: zero reads the rest as it is, one seals the
        // rest as the fields of a frame, here the fields of the first transaction, two builds
        // valid transactions from the rest, and three seals the rest as the fields of a header.
        let raw = |bytes: &[u8]| [&[0], bytes].concat();
        let fields = &whole[starts[0] + layout::LENGTH..starts[1] - layout::CHECKSUM];
        // A frozen journal, a thawed one, and a change after a freeze, which the order refuses.
        let marked = |marks: &[Transaction]| {
            let mut bytes = Vec::new();
            header(false).write(&mut bytes);
            for mark in marks {
                mark.write(&mut bytes).unwrap();
            }
            bytes
        };
        let frozen = marked(&[
            transaction(42),
            Transaction::freeze(43, Serial::new(8), 1, [6; 16]),
        ]);
        let thawed = marked(&[
            Transaction::freeze(42, Serial::new(7), 1, [6; 16]),
            Transaction::thaw(43, Serial::new(7), Serial::new(9), 2, [7; 16]),
        ]);
        let mut after = transaction(43);
        after.serial_before = Serial::new(7);
        let change_after = marked(&[Transaction::freeze(42, Serial::new(7), 1, [6; 16]), after]);
        // The fields of a freeze with a record, and of a freeze that moves its serial, to seal: the
        // writer refuses both, so a sealed frame of either is damage of its fields.
        let fields_of = |kind: u8, records: bool| {
            let mut written = transaction(42);
            if !records {
                (written.removed, written.added) = (Vec::new(), Vec::new());
            }
            let mut bytes = Vec::new();
            written.write(&mut bytes).unwrap();
            bytes[layout::LENGTH] = kind;
            [&[1], &bytes[layout::LENGTH..bytes.len() - layout::CHECKSUM]].concat()
        };
        let freeze_with_records = fields_of(1, true);
        let freeze_moving = fields_of(1, false);
        // A change that turns one record off and one on, deletes one while off and adds one off.
        let host = |last: u8| {
            dns_proto::Record::new(
                dns_proto::Name::from_text(&format!("h{last}.home.arpa")).unwrap(),
                dns_proto::Class::IN,
                dns_proto::Ttl::new(300).unwrap(),
                dns_proto::RData::A([192, 0, 2, last].into()),
            )
        };
        let change = crate::Change {
            removed: vec![host(1)],
            added: vec![host(2)],
            off_removed: vec![host(2), host(3)],
            off_added: vec![host(1), host(4)],
            times: crate::Times::empty(),
            notes: Vec::new(),
        };
        let turning =
            Transaction::change(42, (Serial::new(7), Serial::new(8)), 1, [8; 16], &change).unwrap();
        let hows: Vec<Removal> = turning.removed.iter().map(|removed| removed.how).collect();
        assert_eq!(hows, [Removal::TurnedOff, Removal::DeletedWhileOff]);
        let hows: Vec<Addition> = turning.added.iter().map(|added| added.how).collect();
        assert_eq!(hows, [Addition::TurnedOn, Addition::AddedOff]);
        let flagged = marked(&[turning]);
        // A change of times alone: at an equal serial, with no removal, every record added
        // as new, one with a time and one with none.
        let mut alone = transaction(42);
        alone.serial_after = alone.serial_before;
        alone.removed.clear();
        for added in &mut alone.added {
            added.how = Addition::New;
        }
        let times_alone = marked(&[alone]);
        // A change of a thousand short records, about 18 KB: a frame whose records decode to
        // several times their octets, as it is and as fields to seal.
        let mut short = transaction(42);
        short.added = Vec::new();
        short.removed = (0..1_000)
            .map(|_| Removed {
                record: Record::new(
                    Name::from_text("a").unwrap(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A([192, 0, 2, 1].into()),
                ),
                how: Removal::Deleted,
            })
            .collect();
        let short_records = marked(&[short]);
        let short_fields =
            &short_records[layout::HEADER + layout::LENGTH..short_records.len() - layout::CHECKSUM];
        // A change that removes a record of every variant, and the frames of two faults each
        // behind a header base of 49, so that each follows a wrong sequence.
        let mut every = transaction(42);
        every.removed = every_variant()
            .into_iter()
            .map(|record| Removed {
                record,
                how: Removal::Deleted,
            })
            .collect();
        let every_type = marked(&[every]);
        let behind_a_gap = |body: &[u8]| {
            let mut bytes = Vec::new();
            Header {
                base: 49,
                ..header(false)
            }
            .write(&mut bytes);
            bytes.extend_from_slice(&sealed_frame(body));
            raw(&bytes)
        };
        let [
            compressed,
            pointing,
            cut,
            freeze_with_a_record,
            freeze_moving_serial,
        ] = two_faults().0.map(|(_, body, _, _)| behind_a_gap(&body));
        // A change with notes, one a comment and an expiry time and one that clears, then a frame
        // of notes alone at an equal serial, and a frame with two notes of one record, which
        // reads.
        let mut with_notes = transaction(42);
        with_notes.noted = vec![
            noted(
                record("laptop.home.arpa", 5),
                Some("the NAS ;refreshed=x"),
                Some(1_800_000_000),
            ),
            noted(record("old.home.arpa", 1), None, None),
        ];
        let mut notes_alone = transaction(43);
        (
            notes_alone.serial_before,
            notes_alone.removed,
            notes_alone.added,
        ) = (Serial::new(8), Vec::new(), Vec::new());
        notes_alone.noted = vec![noted(
            record("printer.home.arpa", 6),
            Some("été"),
            Some(Expiry::MAX),
        )];
        let noted_journal = marked(&[with_notes.clone(), notes_alone]);
        let mut twice = with_notes.clone();
        twice
            .noted
            .push(noted(record("LAPTOP.home.arpa", 5), Some("two"), None));
        let noted_twice = marked(&[twice]);
        let noted_fields = {
            let mut frame = Vec::new();
            with_notes.write(&mut frame).unwrap();
            [&[1], &frame[layout::LENGTH..frame.len() - layout::CHECKSUM]].concat()
        };
        let empty_notes = [&[1], &fields_of_today(42)[..], &[0, 0, 0, 0]].concat();
        let seeds = [
            ("whole", raw(&whole)),
            ("torn", raw(&whole[..starts[2] - 5])),
            ("flipped-length", raw(&length)),
            ("flipped-field", raw(&field)),
            ("empty", raw(&empty)),
            ("sealed", [&[1], fields].concat()),
            (
                "built",
                vec![2, 0, 41, 7, 9, 2, 1, 1, 200, 2, 3, 2, 4, 5, 6, 1, 7, 8],
            ),
            ("header", [&[3], &empty[8..130]].concat()),
            ("remake", raw(&remade)),
            ("remake-header", [&[3], &remade[8..130]].concat()),
            ("frozen", raw(&frozen)),
            ("thawed", raw(&thawed)),
            ("change-after-freeze", raw(&change_after)),
            ("sealed-freeze-with-records", freeze_with_records),
            ("sealed-freeze-moving", freeze_moving),
            ("flagged", raw(&flagged)),
            ("times-alone", raw(&times_alone)),
            // From the second frame, by reads of 8 and 1 octets.
            ("frames-chunked", [&[0x1c], &whole[..]].concat()),
            // Reads of 2 and 98 octets, with an interrupted read every third call.
            ("frames-interrupted", [&[0x24], &whole[..]].concat()),
            ("frames-ceiling", [&[0x48], &whole[..]].concat()),
            (
                "frames-torn-ceiling",
                [&[0x48], &whole[..starts[2] - 5]].concat(),
            ),
            // From the end, with reads of 4 and 389 octets, over a source that fails.
            ("frames-failing", [&[0x8c], &whole[..]].concat()),
            (
                "frames-built-failing",
                vec![0xce, 0, 41, 7, 9, 2, 1, 1, 200, 2, 3, 2, 4, 5],
            ),
            // A ceiling at the first frame, and a failure before it that no read reaches.
            ("frames-ceiling-at-start", vec![0xf9]),
            // A ceiling three octets into the first frame: its last two octets say 165.
            (
                "frames-ceiling-in-a-head",
                [&[0x48], &whole[..], &[165, 0]].concat(),
            ),
            // The fields of a frame of sequence 0, which follow no base.
            ("sealed-sequence-zero", {
                let mut zero = Vec::new();
                transaction(0).write(&mut zero).unwrap();
                [&[1], &zero[layout::LENGTH..zero.len() - layout::CHECKSUM]].concat()
            }),
            // A length past the largest frame of the writer, with its check, which reads short.
            ("frame-past-the-largest", {
                let length = u32::MAX.to_be_bytes();
                [&[0], &empty[..], &length, &length_check(u32::MAX)].concat()
            }),
            ("short-records", raw(&short_records)),
            ("sealed-short-records", [&[1], short_fields].concat()),
            ("every-type", raw(&every_type)),
            ("two-faults-compressed", compressed),
            ("two-faults-pointer-into-the-record-before", pointing),
            ("two-faults-compressed-then-cut", cut),
            ("two-faults-freeze-with-a-record", freeze_with_a_record),
            ("two-faults-freeze-moving", freeze_moving_serial),
            ("noted", raw(&noted_journal)),
            ("noted-twice", raw(&noted_twice)),
            ("sealed-noted", noted_fields),
            ("sealed-empty-notes", empty_notes),
            // From the second frame, by reads of 8 and 1 octets.
            (
                "frames-noted-chunked",
                [&[0x1c], &noted_journal[..]].concat(),
            ),
            // Built: one change of no removal and no add, with two notes: an address with the
            // comment `a é\tz` and a time, and an AAAA record with no comment and the last time.
            (
                "built-noted",
                vec![
                    2, 0, 41, 7, 9, 0, 0, 0, 0, 7, 8, 1, 2, 2, 0, 5, 1, 1, 5, 0, 1, 6, 2, 7, 9, 1,
                    2, 3, 4, 0, 255,
                ],
            ),
        ];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/journal_read");
        for (label, bytes) in seeds {
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(label), &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
            );
        }
    }
}
