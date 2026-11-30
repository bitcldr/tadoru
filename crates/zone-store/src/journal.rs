//! The file of the journal of a zone, `STATE_ROOT/zones/<zone-id>/updates.jnl`.
//!
//! `zone::journal` writes and reads the bytes. This module owns the file for the command applier:
//! it creates it with its header, appends one transaction at a time and syncs it before it
//! returns, so an update is on the disk before the server answers it. It decides nothing about a
//! short or damaged tail. The start reads the ledger and the generations for that, and then cuts a
//! short tail or stops the zone.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zone::ZoneId;
use zone::journal::{
    Decoded, End, Extent, Header, HeaderError, JournalError, JournalId, Outline, Transaction,
};

pub mod chain;
mod copy;
pub mod held;
pub mod lost;
pub mod prune;
pub mod rewrite;

/// The name of the journal in the directory of its zone.
pub const FILE: &str = "updates.jnl";

/// How the header base of the file of a journal stands to the base that the ledger records for that
/// journal. A prune writes the file first and the ledger after it, so a crash between the two
/// leaves the file above the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasePair {
    /// The same sequence with the same checksum.
    Same,
    /// The file is above the ledger: a prune raised it, and the ledger did not take it yet. It
    /// holds only where the file holds the floor and the marks that count, which the caller
    /// checks.
    Higher,
    /// The file is below the ledger, or holds the same sequence with another checksum. Neither
    /// base moves back, and one sequence has one checksum, so this is damage.
    Broken,
}

/// The one rule for the base `file` of the header of a journal against the base `ledger` that the
/// ledger records for it, each a sequence and its checksum. The start, the recovery, the cut and
/// the prune all read the two through it.
pub fn base_pair(ledger: (u64, [u8; 32]), file: (u64, [u8; 32])) -> BasePair {
    match file.0.cmp(&ledger.0) {
        std::cmp::Ordering::Less => BasePair::Broken,
        std::cmp::Ordering::Equal if file.1 == ledger.1 => BasePair::Same,
        std::cmp::Ordering::Equal => BasePair::Broken,
        std::cmp::Ordering::Greater => BasePair::Higher,
    }
}

/// A journal of the state root whose whole frames end in a freeze that stands ([`frozen_zones`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenJournal {
    /// Every frame reads.
    Whole(zone::journal::Frozen),
    /// A damaged frame follows the freeze, so the start stops the zone rather than serve it
    /// frozen.
    Damaged(zone::journal::Frozen),
}

/// How a restore takes a frozen journal of the state root (`StoppedHandle::frozen_at_restore`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenAtRestore {
    /// The running revision holds the zone and the journal reads frozen: the restore is refused
    /// until the zone is thawed.
    Held(zone::journal::Frozen),
    /// The running revision holds the zone as a stub, which no thaw takes, over a journal that
    /// reads frozen. A restore that changes the stub is refused for its trace of a journal
    /// (`config::StubAtRestore`), and one that drops it or leaves it goes on, because the
    /// adoption of the restored revision holds no file of a stub for a freeze.
    HeldStub(zone::journal::Frozen),
    /// The running revision holds no such zone, so no thaw takes it.
    Orphan(zone::journal::Frozen),
    /// A damaged frame follows the freeze, so the start stops the zone.
    Damaged(zone::journal::Frozen),
    /// A thaw of the running generation waits for the start to append it.
    Waiting(zone::journal::Frozen),
}

/// The zones under `zones/` of the state root `state_root` whose journal holds the zone and whose
/// whole frames end in a freeze that stands, sorted by zone. A journal that does not read as a
/// journal, holds another zone or holds its marks out of order says nothing. For a command that
/// runs before a manager can be trusted,
/// such as a restore. Each journal is read through held directories ([`held::read`]), so nothing
/// at its place makes this wait or follow a link.
///
/// # Errors
///
/// The first place that cannot be read, in the order of the zones: a link at `zones/`, at the
/// directory of a zone or at its journal, something that is not a directory at `zones/` or under
/// it with the name of a zone, a journal that is not a regular file, that changed while it was
/// read or that the memory cannot hold, and a read that fails. Such a place can hold a freeze, or
/// stands where a journal belongs, and every other check of a journal meets it too, so a caller
/// that judges the freezes refuses rather than pass over it.
pub fn frozen_zones(state_root: &Path) -> Result<Vec<(ZoneId, FrozenJournal)>, held::Unread> {
    let mut ids = held::zones(state_root)?;
    ids.sort();
    let mut frozen = Vec::new();
    for id in ids {
        let bytes = match held::read(state_root, &id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(unread) => return Err(unread),
        };
        let Ok(reading) = zone::journal::outline(&bytes) else {
            continue;
        };
        if reading.header.zone != id {
            continue;
        }
        let Ok(zone::journal::Freezing::Frozen(freeze)) = reading.state() else {
            continue;
        };
        frozen.push(match reading.end {
            End::Damaged { .. } => (id, FrozenJournal::Damaged(freeze)),
            _ => (id, FrozenJournal::Whole(freeze)),
        });
    }
    Ok(frozen)
}

/// The journal file of zone `zone` in its directory under `zones`, opened for reading and writing
/// through held directories, with no link followed and only where it is a regular file
/// ([`held::open`]), and all its octets: the file as the start opens it to replay and append, so
/// nothing at its place makes the start wait. The file stands after its last octet.
///
/// # Errors
///
/// [`JournalFileError::Place`] for a place that is not read, and [`JournalFileError::Io`] for a
/// journal that is not there and for a failure of the file system.
pub fn open_held(zones: &Path, zone: &ZoneId) -> Result<(File, Vec<u8>), JournalFileError> {
    let journal = zones.join(zone.as_str()).join(FILE);
    match held::open_writer(zones, zone) {
        Ok(Some(opened)) => Ok(opened),
        Ok(None) => Err(io(
            &journal,
            "open the journal",
            std::io::Error::from(std::io::ErrorKind::NotFound),
        )),
        // The failure names the step that failed: the journal, a directory above it, or the read
        // of the journal once it opened.
        Err(held::WriterFailed::Open(unread)) => Err(unopened(&journal, unread)),
        Err(held::WriterFailed::Read(held::Unread::Io { path, source })) => {
            Err(io(&path, "read the journal", source))
        }
        Err(held::WriterFailed::Read(unread)) => Err(JournalFileError::Place { unread }),
    }
}

/// The journal file of zone `zone` in its directory under `zones`, opened for reading through
/// held directories, with no link followed and only where it is a regular file
/// ([`held::reader`]), and not read yet: for the copy of a prune, which reads it a frame at a
/// time.
///
/// # Errors
///
/// Those of [`open_held`].
pub(crate) fn reader_held(zones: &Path, zone: &ZoneId) -> Result<File, JournalFileError> {
    let journal = zones.join(zone.as_str()).join(FILE);
    match held::reader(zones, zone, held::Name::Journal) {
        Ok(Some(opened)) => Ok(opened.into_file()),
        Ok(None) => Err(io(
            &journal,
            "open the journal",
            std::io::Error::from(std::io::ErrorKind::NotFound),
        )),
        Err(unread) => Err(unopened(&journal, unread)),
    }
}

/// The error of a held open of `journal` that failed with `unread`: a failure of the file system
/// at the journal or at a directory above it, or a place that is not read.
fn unopened(journal: &Path, unread: held::Unread) -> JournalFileError {
    match unread {
        held::Unread::Io { path, source } => {
            let doing = match path == journal {
                true => "open the journal",
                false => "open the directory",
            };
            io(&path, doing, source)
        }
        unread => JournalFileError::Place { unread },
    }
}

/// A new random journal id, of 128 random bits, for the caller to put in a new header.
/// Two ids of one zone meet with a chance of one in 2^64 after 2^32 journals.
pub fn new_id() -> JournalId {
    JournalId::new(rand::random())
}

/// One point of the journal of a zone: the random id of the journal, a sequence number, and the
/// checksum of the transaction of that number, as the header of a journal records its base. The
/// base of a new journal, with no transaction before it, has a checksum of zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalMark {
    /// The id of the journal, read at its length ([`exactly`]).
    #[serde(deserialize_with = "exactly")]
    pub journal: [u8; 16],
    pub sequence: u64,
    /// The checksum of the transaction, read at its length ([`exactly`]).
    #[serde(deserialize_with = "exactly")]
    pub checksum: [u8; 32],
}

/// The two marks of one zone in a generation. The base is the transaction that the
/// `records.zone` of the generation already holds, and the head is the last transaction when the
/// generation was made. The zone at the head is that file with the journal replayed from the base
/// to the head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneMarks {
    /// The id of the zone, as its directory is named.
    pub zone: String,
    pub base: JournalMark,
    pub head: JournalMark,
}

/// A field of `N` bytes as the record holds it: exactly `N`, each a byte. The reader of a fixed
/// array of serde takes a longer list without a word and keeps its first `N`, so the length is
/// checked here. The test of the nonce found a list of 17 read.
pub fn exactly<'de, D: serde::Deserializer<'de>, const N: usize>(
    reader: D,
) -> Result<[u8; N], D::Error> {
    let bytes: Vec<u8> = Vec::deserialize(reader)?;
    <[u8; N]>::try_from(bytes.as_slice())
        .map_err(|_| serde::de::Error::invalid_length(bytes.len(), &format!("{N} bytes").as_str()))
}

/// Why the journal could not be created, read or written.
#[derive(Debug, thiserror::Error)]
pub enum JournalFileError {
    /// An operation of the file system failed, with what it was doing.
    #[error("{path}: could not {doing}: {source}")]
    Io {
        path: PathBuf,
        doing: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// The write or the sync of an append failed, at `stage`. The frame can
    /// be whole on the disk, short, or not there, and after a sync that failed a read can find it
    /// in the cache and not on the disk.
    #[error("{path}: could not {}: {source}", .stage.doing())]
    Append {
        path: PathBuf,
        stage: AppendStage,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Header {
        path: PathBuf,
        #[source]
        source: HeaderError,
    },
    /// The header names another zone than the directory the journal is in.
    #[error("{path}: the journal belongs to zone {found}, not to {expected}")]
    OtherZone {
        path: PathBuf,
        expected: ZoneId,
        found: ZoneId,
    },
    #[error("{path}: {source}")]
    Encode {
        path: PathBuf,
        #[source]
        source: JournalError,
    },
    /// The transaction is not the one after the last whole one.
    #[error("{path}: transaction {sequence} does not follow {last}")]
    OutOfOrder {
        path: PathBuf,
        sequence: u64,
        last: u64,
    },
    /// The sequence is past what the ledger can record, `i64::MAX`, so its outcome could not be
    /// written. It is refused before anything is appended. Review found it.
    #[error("{path}: transaction {sequence} is past the highest sequence the ledger records")]
    TooHigh { path: PathBuf, sequence: u64 },
    /// The journal takes no append now: it holds octets after its last whole transaction, or an
    /// append failed and what the disk holds is not known.
    #[error("{path}: the journal takes no append: {tail}")]
    Tail { path: PathBuf, tail: Tail },
    /// A new journal whose header would not read back as written, such as a journal that names
    /// itself as the journal it replaces. Nothing is made.
    #[error("{path}: the header of the new journal would not read back as it is")]
    Unreadable { path: PathBuf },
    /// What stands at the place of the journal, or at a directory on the way to it, is not read:
    /// a link, a named pipe, a socket or a device, or something that is not a directory where one
    /// belongs. Its words end with what the operator does about it.
    #[error("{unread}. {}", .unread.way_out())]
    Place { unread: held::Unread },
    /// The journal changed under the copy of a prune, which gives the copy up: another
    /// journal in place, or a file cut below the end of the copy.
    #[error("{path}: the journal {what}, so the prune gives its copy up")]
    Changed { path: PathBuf, what: String },
    /// The copy of a prune found at `offset` what no later tick reads otherwise: a damaged frame,
    /// or a journal of the same id that ends before the end that the zone serves, or holds another
    /// history there.
    #[error("{path}: at octet {offset} the journal {why}, so the prune gives its copy up")]
    Damaged {
        path: PathBuf,
        offset: u64,
        why: Lasting,
    },
    /// The header of a cut does not keep the journal that the cut copies: another base or base
    /// checksum, another journal, no cut, or a point below the base (`Journal::copy_new`). Nothing
    /// is made.
    #[error("{path}: the header of the cut does not keep the journal it copies: {what}")]
    CutHeader { path: PathBuf, what: &'static str },
    /// The journal that a cut copies holds no whole frame up to the point of the cut: at `offset` a
    /// damaged or short frame, or the end, comes first (`Journal::copy_new`). Nothing is made.
    #[error("{path}: at octet {offset} the journal holds no whole frame up to transaction {at}")]
    CutShort { path: PathBuf, at: u64, offset: u64 },
}

/// What lasts in a journal and stops the copy of a prune, as [`JournalFileError::Damaged`] says.
/// The frames at or below the end that a zone serves are synced and only grow, while the journal
/// keeps its id, so none of these passes with time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lasting {
    /// A damaged frame.
    Frame(zone::journal::Damage),
    /// The journal ends before the end that the zone serves.
    EndsEarly,
    /// The journal holds another history at the end that the zone serves.
    OtherHistory,
}

impl core::fmt::Display for Lasting {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Frame(why) => write!(f, "holds a damaged frame ({why:?})"),
            Self::EndsEarly => f.write_str("ends before the end that the zone serves"),
            Self::OtherHistory => {
                f.write_str("holds another history at the end that the zone serves")
            }
        }
    }
}

/// What follows the last whole transaction of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tail {
    /// Nothing: an append can follow.
    None,
    /// A short frame, which the start cuts where the ledger shows that no answer depended on it.
    Short,
    /// A damaged frame, which nobody cuts: the zone stops until `tadoru zone journal cut`.
    Damaged,
    /// An append failed, and the disk holds the frame, part of it, or none. Only a reading of the
    /// file again says which, so the journal takes nothing until it is opened again.
    Unknown,
}

impl core::fmt::Display for Tail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::None => "nothing follows the last transaction",
            Self::Short => "a short frame follows the last transaction",
            Self::Damaged => "a damaged frame follows the last transaction",
            Self::Unknown => "an append failed, and the file must be read again",
        })
    }
}

/// The open journal of one zone.
#[derive(Debug)]
pub struct Journal {
    file: File,
    path: PathBuf,
    /// The sequence number of the last whole transaction, or the base of the header.
    sequence: u64,
    /// The octets of the header and the whole transactions.
    end: u64,
    tail: Tail,
}

impl Journal {
    /// Create the journal of the zone that `header` names in place, for a test. The applier writes
    /// `updates.jnl.new` and moves it into place instead (`Journal::write_new`, `Journal::place`).
    /// The file goes in the directory of the zone under `zones`, which is `STATE_ROOT/zones`. Each
    /// of the two directories, made or found, gets the mode of a directory of this server, and the
    /// directory above it is synced. Something other than a directory in their place is an error,
    /// and keeps its mode. The file, the directory of the zone and `zones` are synced before this
    /// returns, so the first update that the zone answers never sits in a file whose name the disk
    /// did not keep. An existing journal is an error, because only the start makes one again. A
    /// create that fails takes its file away again where it can.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    // Only tests call it. They are the tests of `config` now, and from the move to `zone-store` they
    // reach it across the crate line, which the feature `test-support` opens.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn create(zones: &Path, header: &Header) -> Result<Self, JournalFileError> {
        Self::create_named(zones, header, FILE)
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    pub(crate) fn create() {}

    /// A twin of [`Journal::open_reading`], as for `create`.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    pub(crate) fn open_reading() {}

    /// Write the new journal that `header` names to `updates.jnl.new` in the directory of its zone,
    /// with no frame, as `Journal::create` writes a journal, synced with both directories: step 1
    /// of the order of a new journal, which the applier, a cut and a remake all take: the new file,
    /// the row of the ledger, the old file aside, the new file in place, and the record in place. A
    /// cut copies its frames as the file holds them with `Journal::copy_new`, so no caller writes
    /// the frames of a file again through the writer and its bound. An existing `updates.jnl.new`
    /// is an error. A write that fails takes the new file away again where it can.
    pub fn write_new(zones: &Path, header: &Header) -> Result<(), JournalFileError> {
        Self::create_named(zones, header, &format!("{FILE}.new")).map(drop)
    }

    /// Move `updates.jnl.new` of zone `zone` into place, sync the directory of the zone, and open
    /// the journal: step 4 of the order of a new journal. A journal in place is an error, because
    /// only step 3 moves it. It reads the extent of the journal, because no caller takes more of
    /// it.
    pub fn place(zones: &Path, zone: &ZoneId) -> Result<Self, JournalFileError> {
        let directory = zones.join(zone.as_str());
        let path = directory.join(FILE);
        if std::fs::symlink_metadata(&path).is_ok() {
            return Err(io(
                &path,
                "move the new journal into place",
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
        let new = directory.join(format!("{FILE}.new"));
        std::fs::rename(&new, &path)
            .map_err(|source| io(&path, "move the new journal into place", source))?;
        sync_directory(&directory)?;
        fn ends(extent: &Extent) -> (&Header, u64, &End) {
            (&extent.header, extent.sequence, &extent.end)
        }
        Self::opened(zones, zone, zone::journal::extent, ends).map(|(journal, _)| journal)
    }

    /// `Journal::create`, with the file named `name` in the directory of the zone.
    fn create_named(zones: &Path, header: &Header, name: &str) -> Result<Self, JournalFileError> {
        let zone = zones.join(header.zone.as_str());
        // A header that does not read back as it is would stop the zone at the next start, so it
        // is refused before anything is made.
        let mut check = Vec::new();
        header.write(&mut check);
        if Header::read(&check).ok().map(|(read, _)| read).as_ref() != Some(header) {
            return Err(JournalFileError::Unreadable {
                path: zone.join(FILE),
            });
        }
        make_directory(zones)?;
        make_directory(&zone)?;
        let path = zone.join(name);
        // Made with its mode, which the umask can only narrow, and then given it through the
        // handle, which the umask does not touch, as `generation.rs` writes a file.
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(crate::CONFIG_FILE_MODE);
        }
        let mut file = options
            .open(&path)
            .map_err(|source| io(&path, "create the journal", source))?;
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        let written = file_mode(&file, &path)
            .and_then(|()| {
                if new_journal_fails_for_a_test() {
                    return Err(io(
                        &path,
                        "write the header",
                        std::io::Error::other("a write that fails, for a test"),
                    ));
                }
                file.write_all(&bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|source| io(&path, "write the header", source))
            })
            .and_then(|()| sync_directory(&zone))
            .and_then(|()| sync_directory(zones));
        if let Err(error) = written {
            // A journal with half a header would refuse every later create of the zone.
            let _ = std::fs::remove_file(&path);
            let _ = sync_directory(&zone);
            return Err(error);
        }
        Ok(Self {
            file,
            path,
            sequence: header.base,
            end: offset(bytes.len()),
            tail: Tail::None,
        })
    }

    /// Open the journal of `zone` in its directory under `zones`, and read its outline, which
    /// keeps no record. The journal stands after its last whole transaction, and says what follows
    /// it. It opens through held directories with no link followed, and only where it is a regular
    /// file ([`held::open`]), so a named pipe at its place is refused rather than waited on. The
    /// directory of the zone, `zones` and the directory above it are synced once it is read. A
    /// create that failed at one of those syncs left a journal whose name is not yet on the disk,
    /// and this puts it there.
    pub fn open(zones: &Path, zone: &ZoneId) -> Result<(Self, Outline), JournalFileError> {
        fn ends(outline: &Outline) -> (&Header, u64, &End) {
            (&outline.header, outline.sequence(), &outline.end)
        }
        Self::opened(zones, zone, zone::journal::outline, ends)
    }

    /// [`Journal::open`], with every record of the journal and the outline in one pass: the
    /// replay of the start.
    pub fn open_decoded(zones: &Path, zone: &ZoneId) -> Result<(Self, Decoded), JournalFileError> {
        fn ends(decoded: &Decoded) -> (&Header, u64, &End) {
            let outline = decoded.outline();
            (&outline.header, outline.sequence(), &outline.end)
        }
        Self::opened(zones, zone, zone::journal::decode, ends)
    }

    /// [`Journal::open`], with the reading that keeps every record, for a test that takes records.
    /// A test that takes the records of a journal reads them here, so a reader of `open` that takes
    /// less does not change it.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    // Only tests call it. They are the tests of `config` now, and from the move to `zone-store` they
    // reach it across the crate line, which the feature `test-support` opens.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_reading(
        zones: &Path,
        zone: &ZoneId,
    ) -> Result<(Self, zone::journal::Reading), JournalFileError> {
        fn ends(reading: &zone::journal::Reading) -> (&Header, u64, &End) {
            let last = reading.transactions.last();
            let sequence =
                last.map_or(reading.header.base, |(transaction, _)| transaction.sequence);
            (&reading.header, sequence, &reading.end)
        }
        Self::opened(zones, zone, zone::journal::read, ends)
    }

    /// [`Journal::open`], where `read` reads the octets of the file, and `ends` gives the header,
    /// the last sequence and the end of what it read.
    fn opened<T>(
        zones: &Path,
        zone: &ZoneId,
        read: impl FnOnce(&[u8]) -> Result<T, HeaderError>,
        ends: impl Fn(&T) -> (&Header, u64, &End),
    ) -> Result<(Self, T), JournalFileError> {
        let directory = zones.join(zone.as_str());
        let path = directory.join(FILE);
        let (file, bytes) = open_held(zones, zone)?;
        sync_directory(&directory)?;
        sync_directory(zones)?;
        sync_directory(parent_of(zones))?;
        let reading = read(&bytes).map_err(|source| JournalFileError::Header {
            path: path.clone(),
            source,
        })?;
        let (header, sequence, end) = ends(&reading);
        if header.zone != *zone {
            return Err(JournalFileError::OtherZone {
                path,
                expected: zone.clone(),
                found: header.zone.clone(),
            });
        }
        let (end, tail) = match *end {
            End::Whole => (bytes.len(), Tail::None),
            End::Short { offset } => (offset, Tail::Short),
            End::Damaged { offset, .. } => (offset, Tail::Damaged),
        };
        let journal = Self {
            file,
            path,
            sequence,
            end: offset(end),
            tail,
        };
        Ok((journal, reading))
    }

    /// The sequence number of the last whole transaction, or the base where there is none.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// What follows the last whole transaction.
    pub fn tail(&self) -> Tail {
        self.tail
    }

    /// Cut a short frame after the last whole transaction, and sync the file. The start calls this
    /// for a torn append, where the ledger holds no witness that an answer depended on it: no place
    /// and no highest sequence at or past it. A damaged frame and an append that failed are not cut
    /// here: a cut never takes damage, and a failed append is read again first.
    pub fn cut(&mut self) -> Result<(), JournalFileError> {
        match self.tail {
            Tail::None => return Ok(()),
            Tail::Short => {}
            tail @ (Tail::Damaged | Tail::Unknown) => {
                return Err(JournalFileError::Tail {
                    path: self.path.clone(),
                    tail,
                });
            }
        }
        self.file
            .set_len(self.end)
            .and_then(|()| self.file.sync_all())
            .map_err(|source| io(&self.path, "cut the short frame", source))?;
        self.tail = Tail::None;
        Ok(())
    }

    /// Append `transaction` and sync it, and return its checksum. The update it records can be
    /// answered once this returns.
    ///
    /// A write or a sync that fails is an error, and what the disk holds is not known: the frame,
    /// part of it, or none. This cuts the file back to the last whole transaction and syncs it, as
    /// far as the disk lets it. Where the cut or its sync fails too, the failed frame can be whole
    /// on the disk after a crash. Either way the journal then
    /// takes no append until it is opened again and what is there is read.
    pub fn append(&mut self, transaction: &Transaction) -> Result<[u8; 32], JournalFileError> {
        let group = self.encode(std::slice::from_ref(transaction))?;
        // The encode gives one checksum for each transaction, so one here.
        Ok(self
            .append_encoded(group)?
            .first()
            .copied()
            .unwrap_or_default())
    }

    /// Check and encode `transactions` as the next frames of this journal, in their order, and
    /// write nothing: each sequence the one after the one before, the first the one after the last
    /// whole transaction, each one that the ledger can hold. A `SerialMove` encodes its whole group
    /// before it writes the row of the witness, so a refusal comes before that row.
    pub fn encode(&self, transactions: &[Transaction]) -> Result<Encoded, JournalFileError> {
        if self.tail != Tail::None {
            return Err(JournalFileError::Tail {
                path: self.path.clone(),
                tail: self.tail,
            });
        }
        let mut bytes = Vec::new();
        let mut checksums = Vec::with_capacity(transactions.len());
        let mut last = self.sequence;
        for transaction in transactions {
            if Some(transaction.sequence) != last.checked_add(1) {
                return Err(JournalFileError::OutOfOrder {
                    path: self.path.clone(),
                    sequence: transaction.sequence,
                    last,
                });
            }
            if i64::try_from(transaction.sequence).is_err() {
                return Err(JournalFileError::TooHigh {
                    path: self.path.clone(),
                    sequence: transaction.sequence,
                });
            }
            checksums.push(transaction.write(&mut bytes).map_err(|source| {
                JournalFileError::Encode {
                    path: self.path.clone(),
                    source,
                }
            })?);
            last = transaction.sequence;
        }
        Ok(Encoded {
            after: self.sequence,
            last,
            bytes,
            checksums,
        })
    }

    /// Append the frames of `group`, which [`Journal::encode`] made, in one write and one sync, and
    /// give the checksum of each. A group made before another append is refused before anything
    /// is written. A failure is as for [`Journal::append`]: the file goes back to the last whole
    /// transaction where the disk lets it, and a crash can leave any prefix of the group on the
    /// disk, whole frames and a short one after them.
    pub fn append_encoded(&mut self, group: Encoded) -> Result<Vec<[u8; 32]>, JournalFileError> {
        if self.tail != Tail::None {
            return Err(JournalFileError::Tail {
                path: self.path.clone(),
                tail: self.tail,
            });
        }
        if group.after != self.sequence {
            return Err(JournalFileError::OutOfOrder {
                path: self.path.clone(),
                sequence: group.after.saturating_add(1),
                last: self.sequence,
            });
        }
        if group.checksums.is_empty() {
            return Ok(Vec::new());
        }
        // `sync_data` writes the length of the file with its data, because a reader needs the
        // length to find the data (fdatasync(2)). The write and the sync fail apart, and the error
        // names which: a sync that failed can leave a frame that a later
        // read finds in the cache and not on the disk.
        let written = if fail_for_a_test() {
            Err((
                AppendStage::Write,
                std::io::Error::other("a write that fails for a test"),
            ))
        } else if tear_for_a_test() {
            // Half of the group reaches the file, and the write fails, as a full disk can.
            self.file
                .seek(SeekFrom::Start(self.end))
                .and_then(|_| self.file.write_all(&group.bytes[..group.bytes.len() / 2]))
                .and_then(|()| self.file.sync_data())
                .map_err(|source| (AppendStage::Write, source))
                .and_then(|()| {
                    Err((
                        AppendStage::Write,
                        std::io::Error::other("a write that tears for a test"),
                    ))
                })
        } else {
            self.file
                .seek(SeekFrom::Start(self.end))
                .and_then(|_| self.file.write_all(&group.bytes))
                .map_err(|source| (AppendStage::Write, source))
                .and_then(|()| {
                    if sync_fails_for_a_test() {
                        return Err((
                            AppendStage::Sync,
                            std::io::Error::other("a sync that fails for a test"),
                        ));
                    }
                    self.file
                        .sync_data()
                        .map_err(|source| (AppendStage::Sync, source))
                })
        };
        if let Err((stage, source)) = written {
            self.tail = Tail::Unknown;
            // A test keeps the tail as a crash right after the failure keeps it.
            if !keep_tail_for_a_test() {
                let _ = self
                    .file
                    .set_len(self.end)
                    .and_then(|()| self.file.sync_all());
            }
            return Err(JournalFileError::Append {
                path: self.path.clone(),
                stage,
                source,
            });
        }
        self.end += offset(group.bytes.len());
        self.sequence = group.last;
        Ok(group.checksums)
    }
}

/// Frames that [`Journal::encode`] checked and encoded, for one append after the last whole
/// transaction `after`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    after: u64,
    last: u64,
    bytes: Vec<u8>,
    checksums: Vec<[u8; 32]>,
}

impl Encoded {
    /// The octets of the frames, in their order.
    pub fn octets(&self) -> &[u8] {
        &self.bytes
    }
}

/// The step of an append that failed ([`JournalFileError::Append`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendStage {
    /// The write of the frame.
    Write,
    /// The sync after the write.
    Sync,
}

impl AppendStage {
    /// What the append did at this stage, as its error says.
    pub fn doing(self) -> &'static str {
        match self {
            AppendStage::Write => "write a transaction",
            AppendStage::Sync => "sync a transaction",
        }
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by a test to make the next append of this thread fail as a write to the disk fails,
    /// which no test can make the disk do.
    pub static FAIL_NEXT_APPEND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test to make the sync of the next append of this thread fail, after its write.
    pub static FAIL_NEXT_SYNC: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test to make the next append of this thread write half of its frames, synced,
    /// and then fail as a write to the disk fails.
    pub static TEAR_NEXT_APPEND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test to make the next failed append of this thread leave what it wrote, as a
    /// crash right after the failure leaves it, with no cut back to the last whole transaction.
    pub static KEEP_NEXT_TAIL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

// A build without debug assertions holds no hook above. A twin of its name makes such a build
// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
thread_local! {
    #[allow(dead_code)]
    static FAIL_NEXT_APPEND: () = const {};
    #[allow(dead_code)]
    static FAIL_NEXT_SYNC: () = const {};
    #[allow(dead_code)]
    static TEAR_NEXT_APPEND: () = const {};
    #[allow(dead_code)]
    static KEEP_NEXT_TAIL: () = const {};
}

/// Whether a test asked the next append to tear. Never in a build that is not a test.
fn tear_for_a_test() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        TEAR_NEXT_APPEND.with(|tear| tear.replace(false))
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        false
    }
}

/// Whether a test asked the next failed append to keep its tail. Never in a build that is not a
/// test.
fn keep_tail_for_a_test() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        KEEP_NEXT_TAIL.with(|keep| keep.replace(false))
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        false
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by a test to make the next new journal of this thread fail at the write of its header.
    static FAIL_NEXT_NEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the next new journal of this thread fail at the write of its header, as a full disk does,
/// for a test of the binary, which cannot fill a disk: the step 1 of the order of a new journal
/// that records nothing.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_new_journal_for_tests() {
    FAIL_NEXT_NEW.with(|fail| fail.set(true));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn fail_next_new_journal_for_tests() {}

/// Whether a test asked the next new journal to fail. Never in a build without the hook.
fn new_journal_fails_for_a_test() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        FAIL_NEXT_NEW.with(|fail| fail.replace(false))
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        false
    }
}

/// Whether a test asked the sync of the next append to fail. Never in a build that is not a test.
fn sync_fails_for_a_test() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        FAIL_NEXT_SYNC.with(|fail| fail.replace(false))
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        false
    }
}

/// Whether a test asked the next append to fail. Never in a build that is not a test.
fn fail_for_a_test() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        FAIL_NEXT_APPEND.with(|fail| fail.replace(false))
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        false
    }
}

/// Make `directory` with the mode of a directory of this server where it is not there, and sync
/// the directory above it so its name is on the disk. The parent is synced where the directory was
/// there already too, because an earlier make whose sync failed left it so. Review found that.
///
/// The directory is made with its mode, which the umask can only narrow, so it is never wider than
/// that mode. `set_mode` runs where the directory was there already too, so a make whose `set_mode`
/// failed is mended by the next one. What is there already must be a directory, and not a link to
/// one: the mode of a file or of the target of a link is not this server's to change. Review found
/// each of these.
fn make_directory(directory: &Path) -> Result<(), JournalFileError> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = DirBuilder::new();
        builder.mode(crate::DIRECTORY_MODE);
        builder
    };
    #[cfg(not(unix))]
    let builder = DirBuilder::new();
    match builder.create(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let found = std::fs::symlink_metadata(directory)
                .map_err(|source| io(directory, "read what is there", source))?;
            if !found.is_dir() {
                return Err(io(
                    directory,
                    "make the directory",
                    std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "something other than a directory is there",
                    ),
                ));
            }
        }
        Err(source) => return Err(io(directory, "make the directory", source)),
    }
    set_mode(directory, crate::DIRECTORY_MODE)?;
    sync_directory(parent_of(directory))
}

/// The directory that holds `path`. A bare relative name is in the current directory, whose name
/// is `.` and not the empty path that `Path::parent` gives.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Give the open journal its mode through its handle.
fn file_mode(file: &File, path: &Path) -> Result<(), JournalFileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(crate::CONFIG_FILE_MODE))
            .map_err(|source| io(path, "set the mode", source))?;
    }
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

/// Give `path` its mode. A mode passed where the file or the directory is made goes through the
/// umask, and `set_permissions` does not, as `generation.rs` found. Review found that here too.
fn set_mode(path: &Path, mode: u32) -> Result<(), JournalFileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|source| io(path, "set the mode", source))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Flush a directory, so the names in it are on the disk. An error here is an error: a journal
/// whose name the disk can lose is no promise to the client that an update holds.
fn sync_directory(directory: &Path) -> Result<(), JournalFileError> {
    held::open_directory(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io(directory, "sync the directory", source))
}

fn io(path: &Path, doing: &'static str, source: std::io::Error) -> JournalFileError {
    JournalFileError::Io {
        path: path.to_path_buf(),
        doing,
        source,
    }
}

/// A count of octets as a file offset. A file is never longer than `u64` counts.
fn offset(octets: usize) -> u64 {
    u64::try_from(octets).unwrap_or(u64::MAX)
}

/// The first step of the digest of a journal, its history: the whole header as it is written,
/// every field and its checksum.
pub fn history_start(header: &Header) -> [u8; 32] {
    let mut encoded = Vec::new();
    header.write(&mut encoded);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tadoru journal history");
    hasher.update(&encoded);
    *hasher.finalize().as_bytes()
}

/// The step of the history of a journal over the transaction of `sequence` and `checksum`.
pub fn history_step(history: [u8; 32], sequence: u64, checksum: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&history);
    hasher.update(&sequence.to_le_bytes());
    hasher.update(checksum);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RData, Record, Ttl};
    use zone::journal::{Added, Addition, Kind};

    fn zone() -> ZoneId {
        ZoneId::new("home-arpa").unwrap()
    }

    fn header() -> Header {
        Header {
            zone: zone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        }
    }

    fn transaction(sequence: u64) -> Transaction {
        let name = Name::from_text("laptop.home.arpa").unwrap();
        let ttl = Ttl::new(300).unwrap();
        let record = Record::new(name, Class::IN, ttl, RData::A([192, 0, 2, 5].into()));
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: dns_proto::Serial::new(1),
            serial_after: dns_proto::Serial::new(2),
            time: 1_791_374_400,
            command: [5; 16],
            removed: Vec::new(),
            added: vec![Added {
                record,
                refreshed: None,
                how: Addition::New,
            }],
            noted: Vec::new(),
        }
    }

    /// The move of a new journal into place refuses a journal in place, and leaves both files.
    #[test]
    fn a_new_journal_does_not_replace_a_journal_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let old = header();
        drop(Journal::create(&zones, &old).unwrap());
        let new = header();
        Journal::write_new(&zones, &new).unwrap();
        assert!(Journal::place(&zones, &zone()).is_err());
        let directory = zones.join(zone().as_str());
        let held = |name: &str| {
            Header::read(&std::fs::read(directory.join(name)).unwrap())
                .unwrap()
                .0
        };
        assert_eq!(held(FILE).id, old.id);
        assert_eq!(held(&format!("{FILE}.new")).id, new.id);
    }

    /// A journal put in place with frames stands after its last frame, as `Journal::open` would
    /// stand it, and takes the next transaction in order. No caller of the place keeps such a
    /// journal today: a cut copies its frames and drops the journal that the place gives. The place
    /// reads the extent of the new journal, which keeps none of its frames.
    #[test]
    fn a_journal_put_in_place_stands_after_its_last_frame() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut new = Journal::create_named(&zones, &header(), &format!("{FILE}.new")).unwrap();
        for sequence in 1..=2 {
            new.append(&transaction(sequence)).unwrap();
        }
        drop(new);
        let mut placed = Journal::place(&zones, &zone()).unwrap();
        assert_eq!((placed.sequence(), placed.tail()), (2, Tail::None));
        placed.append(&transaction(3)).unwrap();
        let (opened, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((opened.sequence(), reading.frames.len()), (3, 3));
    }

    /// A header that would not read back as it is, such as a cut of the journal itself, is refused
    /// before anything is made.
    #[test]
    fn a_header_that_does_not_read_back_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut itself = header();
        itself.replacement = Some(zone::journal::Replacement::Cut {
            at: 0,
            from: itself.id,
        });
        assert!(matches!(
            Journal::create(&zones, &itself),
            Err(JournalFileError::Unreadable { .. })
        ));
        assert!(!zones.exists(), "nothing was made");
        Journal::create(&zones, &header()).unwrap();
    }

    /// A journal created with its header takes transactions in order, and reads them back whole
    /// when it is opened again. The directories it made and its file have the modes of this
    /// server.
    #[test]
    fn a_journal_keeps_what_it_appended() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        let mut sums = Vec::new();
        for sequence in 1..=3 {
            sums.push(journal.append(&transaction(sequence)).unwrap());
        }
        assert_eq!(journal.sequence(), 3);
        drop(journal);

        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.tail()), (End::Whole, Tail::None));
        assert_eq!(journal.sequence(), 3);
        let read: Vec<_> = reading.frames.iter().map(|frame| frame.checksum).collect();
        assert_eq!(read, sums);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let directory = zones.join("home-arpa");
            assert_eq!(mode(&zones), crate::DIRECTORY_MODE);
            assert_eq!(mode(&directory), crate::DIRECTORY_MODE);
            assert_eq!(mode(&directory.join(FILE)), crate::CONFIG_FILE_MODE);
        }
    }

    /// A directory that is there with another mode gets the mode of this server, so a make whose
    /// mode failed is mended by the next one.
    #[cfg(unix)]
    #[test]
    fn a_directory_with_another_mode_is_mended() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let zone = zones.join("home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        for path in [&zones, &zone] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        Journal::create(&zones, &header()).unwrap();
        for path in [&zones, &zone] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, crate::DIRECTORY_MODE, "{}", path.display());
        }
    }

    /// A file or a link where a directory of the journal goes is an error, and keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_file_in_place_of_a_directory_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        std::fs::create_dir(&zones).unwrap();
        let private = zones.join("home-arpa");
        std::fs::write(&private, b"private").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Journal::create(&zones, &header()).is_err());
        let mode = std::fs::metadata(&private).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::remove_file(&private).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, &private).unwrap();
        assert!(Journal::create(&zones, &header()).is_err());
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the target of a link keeps its mode");
    }

    /// A journal is made once: a second create of the same zone is an error, and the first one is
    /// left as it was.
    #[test]
    fn a_journal_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        assert!(Journal::create(&zones, &header()).is_err());
        let (_, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!(reading.frames.len(), 1);
    }

    /// A transaction that does not follow the last one is refused, and nothing is written.
    #[test]
    fn a_transaction_out_of_order_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        for sequence in [1, 3] {
            let refused = journal.append(&transaction(sequence)).unwrap_err();
            assert!(
                matches!(refused, JournalFileError::OutOfOrder { last: 1, .. }),
                "{refused}"
            );
        }
        let (_, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.frames.len(), reading.end), (1, End::Whole));
    }

    /// A group of three transactions appends in one write and reads back as three frames with
    /// their checksums. A group out of order is refused by its encode, before anything is written,
    /// and a group encoded before another append is refused by the append. The control: the same
    /// group encoded again appends.
    #[test]
    fn a_group_appends_whole_or_is_refused_before_it_writes() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        let refused = journal
            .encode(&[transaction(2), transaction(4)])
            .unwrap_err();
        assert!(
            matches!(
                refused,
                JournalFileError::OutOfOrder {
                    sequence: 4,
                    last: 2,
                    ..
                }
            ),
            "{refused}"
        );
        let group = [transaction(2), transaction(3), transaction(4)];
        let stale = journal.encode(&group).unwrap();
        journal.append(&transaction(2)).unwrap();
        let refused = journal.append_encoded(stale).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::OutOfOrder { last: 2, .. }),
            "{refused}"
        );
        assert_eq!(journal.sequence(), 2);

        let group = [transaction(3), transaction(4), transaction(5)];
        let encoded = journal.encode(&group).unwrap();
        let sums = journal.append_encoded(encoded).unwrap();
        assert_eq!((sums.len(), journal.sequence()), (3, 5));
        drop(journal);
        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.sequence()), (End::Whole, 5));
        let read: Vec<_> = reading.frames[2..]
            .iter()
            .map(|frame| frame.checksum)
            .collect();
        assert_eq!(read, sums);
    }

    /// A crash inside the one write of a group can leave any prefix of its octets. Cut at each
    /// octet, the journal reads as the frames of the group that are whole and a short tail after
    /// them, never as damage: the start cuts the short tail as a torn append, and keeps each whole
    /// frame. The control: the group whole reads as its three frames and no tail.
    #[test]
    fn a_group_cut_at_each_octet_reads_as_its_whole_frames() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let journal = Journal::create(&zones, &header()).unwrap();
        let group = [transaction(1), transaction(2), transaction(3)];
        let encoded = journal.encode(&group).unwrap();
        drop(journal);
        let path = zones.join(zone().as_str()).join(FILE);
        let head = std::fs::read(&path).unwrap();
        let mut ends = Vec::new();
        for transaction in &group {
            let mut one = Vec::new();
            transaction.write(&mut one).unwrap();
            ends.push(ends.last().copied().unwrap_or(0) + one.len());
        }
        let octets = encoded.octets();
        assert_eq!(ends.last().copied(), Some(octets.len()));
        for cut in 0..=octets.len() {
            let mut file = head.clone();
            file.extend_from_slice(&octets[..cut]);
            std::fs::write(&path, &file).unwrap();
            let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
            let whole = ends.iter().filter(|end| **end <= cut).count();
            assert_eq!(reading.frames.len(), whole, "cut at {cut}");
            assert_eq!(
                journal.sequence(),
                u64::try_from(whole).unwrap(),
                "cut at {cut}"
            );
            let tail = if ends.contains(&cut) || cut == 0 {
                Tail::None
            } else {
                Tail::Short
            };
            assert_eq!(journal.tail(), tail, "cut at {cut}");
        }
    }

    /// The journal file of `zones` with `extra` octets written after its one transaction.
    fn with_tail(zones: &Path, extra: &[u8]) {
        let mut journal = Journal::create(zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        drop(journal);
        let path = zones.join("home-arpa").join(FILE);
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(extra).unwrap();
    }

    /// A torn append leaves a short tail. The journal refuses to append behind it until the tail
    /// is cut, and then goes on from the last whole transaction.
    #[test]
    fn a_short_tail_is_cut_before_the_next_append() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut torn = Vec::new();
        transaction(2).write(&mut torn).unwrap();
        with_tail(&zones, &torn[..torn.len() / 2]);

        let (mut journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert!(matches!(reading.end, End::Short { .. }));
        assert_eq!((journal.sequence(), journal.tail()), (1, Tail::Short));
        let refused = journal.append(&transaction(2)).unwrap_err();
        assert!(
            matches!(
                refused,
                JournalFileError::Tail {
                    tail: Tail::Short,
                    ..
                }
            ),
            "{refused}"
        );
        journal.cut().unwrap();
        journal.append(&transaction(2)).unwrap();
        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.sequence()), (End::Whole, 2));
    }

    /// A damaged frame is never cut here, and the journal takes nothing behind it.
    #[test]
    fn a_damaged_tail_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut whole = Vec::new();
        transaction(2).write(&mut whole).unwrap();
        whole[3] ^= 0x01;
        with_tail(&zones, &whole);
        let (mut journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert!(matches!(reading.end, End::Damaged { .. }));
        assert_eq!(journal.tail(), Tail::Damaged);
        assert!(journal.cut().is_err());
        assert!(journal.append(&transaction(2)).is_err());
        let length = std::fs::metadata(zones.join("home-arpa").join(FILE))
            .unwrap()
            .len();
        assert_eq!(
            length,
            journal.end + u64::try_from(whole.len()).unwrap(),
            "kept"
        );
    }

    /// An append whose write fails leaves the journal taking nothing, until the start reads the
    /// file again.
    #[test]
    fn a_failed_append_takes_nothing_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let journal = Journal::create(&zones, &header()).unwrap();
        // The same journal through a handle that cannot write, as a disk that refuses would.
        let mut refusing = Journal {
            file: File::open(&journal.path).unwrap(),
            ..journal
        };
        assert!(matches!(
            refusing.append(&transaction(1)).unwrap_err(),
            JournalFileError::Append {
                stage: AppendStage::Write,
                ..
            }
        ));
        assert_eq!((refusing.tail(), refusing.sequence()), (Tail::Unknown, 0));
        let refused = refusing.append(&transaction(1)).unwrap_err();
        assert!(
            matches!(
                refused,
                JournalFileError::Tail {
                    tail: Tail::Unknown,
                    ..
                }
            ),
            "{refused}"
        );
        assert!(refusing.cut().is_err());
        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.tail()), (End::Whole, Tail::None));
    }

    /// A journal that is not there, whose header does not read, or that names another zone is an
    /// error that names the file.
    #[test]
    fn a_missing_foreign_or_misplaced_journal_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        assert!(matches!(
            Journal::open(&zones, &zone()).unwrap_err(),
            JournalFileError::Io { .. }
        ));
        Journal::create(&zones, &header()).unwrap();
        let other = ZoneId::new("other").unwrap();
        std::fs::create_dir_all(zones.join("other")).unwrap();
        std::fs::copy(
            zones.join("home-arpa").join(FILE),
            zones.join("other").join(FILE),
        )
        .unwrap();
        let refused = Journal::open(&zones, &other).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::OtherZone { .. }),
            "{refused}"
        );
        std::fs::write(zones.join("home-arpa").join(FILE), b"not a journal").unwrap();
        let refused = Journal::open(&zones, &zone()).unwrap_err();
        assert!(refused.to_string().contains(FILE), "{refused}");
        assert!(matches!(refused, JournalFileError::Header { .. }));
    }

    /// A sequence the ledger cannot record is refused before it is written.
    #[test]
    fn a_sequence_past_the_ledger_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut high = header();
        high.base = u64::try_from(i64::MAX).unwrap();
        let mut journal = Journal::create(&zones, &high).unwrap();
        let refused = journal.append(&transaction(high.base + 1)).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::TooHigh { .. }),
            "{refused}"
        );
        assert_eq!(journal.tail(), Tail::None);
        let (_, reading) = Journal::open(&zones, &zone()).unwrap();
        assert!(reading.frames.is_empty());
    }

    /// Two journals never share an id.
    #[test]
    fn each_journal_has_its_own_id() {
        assert_ne!(new_id(), new_id());
    }
}
