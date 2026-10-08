//! The file of the journal of a zone, `STATE_ROOT/zones/<zone-id>/updates.jnl`
//! (`docs/09-authoritative-zones/05-dynamic-updates.md`, ADR-070).
//!
//! `zone::journal` writes and reads the bytes. This module owns the file for the command applier:
//! it creates it with its header, appends one transaction at a time and syncs it before it
//! returns, so an update is on the disk before the server answers it. It decides nothing about a
//! short or damaged tail. The start reads the ledger and the generations for that, and then cuts a
//! short tail or stops the zone.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zone::ZoneId;
use zone::journal::{End, Header, HeaderError, JournalError, JournalId, Reading, Transaction};

/// The name of the journal in the directory of its zone.
pub const FILE: &str = "updates.jnl";

/// A new random journal id, of 128 random bits, for the caller to put in a new header
/// (ADR-037). Two ids of one zone meet with a chance of one in 2^64 after 2^32 journals.
pub fn new_id() -> JournalId {
    JournalId::new(rand::random())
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
    /// Create the journal of the zone that `header` names, in its directory under `zones`, which is
    /// `STATE_ROOT/zones`. Each of the two directories, made or found, gets the mode of a directory
    /// of this server, and the directory above it is synced. Something other than a directory in
    /// their place is an error, and keeps its mode. The file, the directory of the zone and `zones` are
    /// synced before this returns, so the first update that the zone answers never sits in a file
    /// whose name the disk did not keep. An existing journal is an error, because only the start
    /// makes one again. A create that fails takes its file away again where it can.
    pub fn create(zones: &Path, header: &Header) -> Result<Self, JournalFileError> {
        let zone = zones.join(header.zone.as_str());
        make_directory(zones)?;
        make_directory(&zone)?;
        let path = zone.join(FILE);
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

    /// Open the journal of `zone` in its directory under `zones`, and read it. The journal stands
    /// after its last whole transaction, and says what follows it. The directory of the zone,
    /// `zones` and the directory above it are synced first. A create that failed at one of those
    /// syncs left a journal whose name is not yet on the disk, and this puts it there.
    pub fn open(zones: &Path, zone: &ZoneId) -> Result<(Self, Reading), JournalFileError> {
        let directory = zones.join(zone.as_str());
        let path = directory.join(FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| io(&path, "open the journal", source))?;
        sync_directory(&directory)?;
        sync_directory(zones)?;
        sync_directory(parent_of(zones))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| io(&path, "read the journal", source))?;
        let reading = zone::journal::read(&bytes).map_err(|source| JournalFileError::Header {
            path: path.clone(),
            source,
        })?;
        if reading.header.zone != *zone {
            return Err(JournalFileError::OtherZone {
                path,
                expected: zone.clone(),
                found: reading.header.zone,
            });
        }
        let (end, tail) = match reading.end {
            End::Whole => (bytes.len(), Tail::None),
            End::Short { offset } => (offset, Tail::Short),
            End::Damaged { offset, .. } => (offset, Tail::Damaged),
        };
        let sequence = reading
            .transactions
            .last()
            .map_or(reading.header.base, |(transaction, _)| transaction.sequence);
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
    /// for a torn append, after the ledger shows that no answer depended on it. A damaged frame and
    /// an append that failed are not cut here: the design never cuts damage, and a failed append is
    /// read again first.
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
        if self.tail != Tail::None {
            return Err(JournalFileError::Tail {
                path: self.path.clone(),
                tail: self.tail,
            });
        }
        if Some(transaction.sequence) != self.sequence.checked_add(1) {
            return Err(JournalFileError::OutOfOrder {
                path: self.path.clone(),
                sequence: transaction.sequence,
                last: self.sequence,
            });
        }
        if i64::try_from(transaction.sequence).is_err() {
            return Err(JournalFileError::TooHigh {
                path: self.path.clone(),
                sequence: transaction.sequence,
            });
        }
        let mut bytes = Vec::new();
        let checksum =
            transaction
                .write(&mut bytes)
                .map_err(|source| JournalFileError::Encode {
                    path: self.path.clone(),
                    source,
                })?;
        // `sync_data` writes the length of the file with its data, because a reader needs the
        // length to find the data (fdatasync(2)).
        let written = self
            .file
            .seek(SeekFrom::Start(self.end))
            .and_then(|_| self.file.write_all(&bytes))
            .and_then(|()| self.file.sync_data());
        if let Err(source) = written {
            self.tail = Tail::Unknown;
            let _ = self
                .file
                .set_len(self.end)
                .and_then(|()| self.file.sync_all());
            return Err(io(&self.path, "append a transaction", source));
        }
        self.end += offset(bytes.len());
        self.sequence = transaction.sequence;
        Ok(checksum)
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
    File::open(directory)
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
            cut: None,
        }
    }

    fn transaction(sequence: u64) -> Transaction {
        let name = Name::from_text("laptop.home.arpa").unwrap();
        let ttl = Ttl::new(300).unwrap();
        let record = Record::new(name, Class::IN, ttl, RData::A([192, 0, 2, 5].into()));
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: 1,
            serial_after: 2,
            time: 1_791_374_400,
            command: [5; 16],
            removed: Vec::new(),
            added: vec![Added {
                record,
                refreshed: None,
                how: Addition::New,
            }],
        }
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
        let read: Vec<_> = reading.transactions.iter().map(|(_, sum)| *sum).collect();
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
        assert_eq!(reading.transactions.len(), 1);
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
        assert_eq!((reading.transactions.len(), reading.end), (1, End::Whole));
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
            JournalFileError::Io { .. }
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
        assert!(reading.transactions.is_empty());
    }

    /// Two journals never share an id.
    #[test]
    fn each_journal_has_its_own_id() {
        assert_ne!(new_id(), new_id());
    }
}
