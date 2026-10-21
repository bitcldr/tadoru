//! The file side of the prune of a journal (ADR-151, point 4): the copy of the frames past the new
//! base to `updates.jnl.prune`, the rounds that catch up with the frames that land meanwhile, and
//! the rename over `updates.jnl`.
//!
//! The copy runs outside the lock of the applier, and the caller takes the lock for the last
//! catch-up and the rename alone. The frames are copied as they are: a frame holds the checksum of
//! its own octets, so the frames past the new base read under the new header, whose base checksum
//! is the checksum of the frame at the new base. The copy reads the file whole, as every reader of
//! a journal does, and writes it with one sync at its end. A catch-up reads the header, the
//! checksum of the last frame copied and the octets past it, and no more. The ledger and the head
//! of the zone are the caller's. A copy that is dropped before its rename deletes its file.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zone::ZoneId;
use zone::journal::{End, Header};

use super::{FILE, JournalFileError, file_mode, io, offset, sync_directory};

/// The name of the copy of a prune, in the directory of its zone. It is not `updates.jnl.new`, so
/// the finisher of a replacement of ADR-079 never takes it.
pub const PRUNED: &str = "updates.jnl.prune";

/// The most frames past the end of a copy that the last step appends under the lock of the
/// applier. A proposal of ADR-151, which the build can move.
pub const DELTA_FRAMES: u64 = 256;

/// The most octets past the end of a copy that the last step appends under the lock of the
/// applier. A proposal of ADR-151, which the build can move.
pub const DELTA_OCTETS: u64 = 1024 * 1024;

/// The octets of a checksum at the end of each frame.
const CHECKSUM: u64 = 32;

/// The copy of a prune: `updates.jnl.prune` with the new header and the frames past the new base
/// up to a whole end of the journal it prunes.
#[derive(Debug)]
pub struct Copy {
    zone: ZoneId,
    /// The id of the journal, which the copy keeps.
    journal: [u8; 16],
    /// The new header.
    header: Header,
    /// The octets of a header, which the old file and the copy share.
    header_length: u64,
    /// The sequence and the checksum of each frame of the copy, in order.
    frames: Vec<(u64, [u8; 32])>,
    /// The sequence and the checksum of the last frame copied, or of the new base.
    end: (u64, [u8; 32]),
    /// The octets of the old file up to the end of that frame.
    end_offset: u64,
    file: File,
    path: PathBuf,
    /// Whether the copy took the place of the journal, so its drop keeps the file.
    renamed: bool,
}

/// The frames of the journal past the end of a copy, as its file holds them now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    /// How many whole frames follow the end of the copy.
    pub frames: u64,
    /// Their octets.
    pub octets: u64,
    /// The octets themselves.
    bytes: Vec<u8>,
    /// The sequence and the checksum of each of them.
    pairs: Vec<(u64, [u8; 32])>,
}

impl Delta {
    /// Whether the last step can append it under the lock: at most [`DELTA_FRAMES`] frames and
    /// [`DELTA_OCTETS`] octets.
    pub fn bounded(&self) -> bool {
        self.frames <= DELTA_FRAMES && self.octets <= DELTA_OCTETS
    }
}

/// How the rename of a prune ended.
#[derive(Debug)]
pub enum Renamed {
    /// The copy took the place of the journal, and the directory is synced: the prune is
    /// committed.
    Committed,
    /// The copy took the place of the journal, and the sync of the directory failed. The disk can
    /// hold either file after a power loss, so the zone takes no update until the next start.
    Unsynced(JournalFileError),
}

/// Delete a stray `updates.jnl.prune` of zone `zone`, as the start and each prune do: a prune
/// that failed, or a crash, left it, and no writer reads it as a journal. It never touches the
/// `updates.jnl.new` of a replacement of ADR-079.
pub fn remove_stray(zones: &Path, zone: &ZoneId) -> Result<bool, JournalFileError> {
    let directory = zones.join(zone.as_str());
    let path = directory.join(PRUNED);
    match std::fs::remove_file(&path) {
        Ok(()) => {
            sync_directory(&directory)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(io(&path, "delete the copy of a prune", source)),
    }
}

/// Where a test makes the file side of a prune fail, which no test can make the disk do.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fail {
    /// The sync of the copy as it is made.
    CopySync,
    /// An append of a delta to the copy.
    Append,
    /// The sync of the copy and its directory before the rename.
    SyncBeforeRename,
    /// The rename.
    Rename,
    /// The sync of the directory after the rename.
    SyncAfterRename,
}

#[cfg(test)]
thread_local! {
    /// Set by a test to make the file side of the next prune of this thread fail at one step.
    pub(crate) static FAIL_AT: std::cell::Cell<Option<Fail>> = const { std::cell::Cell::new(None) };
    /// Set by a test to run once in the middle of the next copy of this thread, after it read the
    /// journal, as a copy that takes long.
    pub(crate) static DURING_COPY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Whether a test asked step `step` to fail, which takes the request.
#[cfg(test)]
fn fails(step: Fail) -> bool {
    FAIL_AT.with(|fail| {
        if fail.get() == Some(step) {
            fail.set(None);
            true
        } else {
            false
        }
    })
}

/// The error a step that a test made fail gives.
#[cfg(test)]
fn test_failure(path: &Path, doing: &'static str) -> JournalFileError {
    io(
        path,
        doing,
        std::io::Error::other("a step that fails for a test"),
    )
}

impl Copy {
    /// Copy the journal `journal` of zone `zone` to `updates.jnl.prune` with the header base
    /// `base`: the header with `base` and the checksum of frame `base`, and each whole frame past
    /// it, then one sync of the file and of the directory. A stray copy is deleted first. The file
    /// must hold `journal` and frame `base` past its header base, or the journal changed, which is
    /// [`JournalFileError::Changed`].
    pub fn make(
        zones: &Path,
        zone: &ZoneId,
        journal: [u8; 16],
        base: u64,
    ) -> Result<Self, JournalFileError> {
        let directory = zones.join(zone.as_str());
        let old = directory.join(FILE);
        let bytes = std::fs::read(&old).map_err(|source| io(&old, "read the journal", source))?;
        #[cfg(test)]
        if let Some(during) = DURING_COPY.with(|hook| hook.borrow_mut().take()) {
            during();
        }
        let reading = zone::journal::read(&bytes).map_err(|source| JournalFileError::Header {
            path: old.clone(),
            source,
        })?;
        if reading.header.zone != *zone {
            return Err(JournalFileError::OtherZone {
                path: old,
                expected: zone.clone(),
                found: reading.header.zone,
            });
        }
        if reading.header.id.octets() != journal {
            return Err(changed(&old, "holds another journal"));
        }
        let Some((_, base_checksum)) = reading
            .transactions
            .iter()
            .find(|(transaction, _)| transaction.sequence == base)
        else {
            return Err(changed(&old, "holds no whole frame at the new base"));
        };
        let header = Header {
            base,
            base_checksum: *base_checksum,
            ..reading.header.clone()
        };
        let (_, header_length) =
            Header::read(&bytes).map_err(|source| JournalFileError::Header {
                path: old.clone(),
                source,
            })?;
        let mut copied = Vec::new();
        header.write(&mut copied);
        let mut end_offset = offset(header_length);
        let mut end = (base, *base_checksum);
        let mut frames = Vec::new();
        for (transaction, checksum) in &reading.transactions {
            let start = copied.len();
            let written =
                transaction
                    .write(&mut copied)
                    .map_err(|source| JournalFileError::Encode {
                        path: old.clone(),
                        source,
                    })?;
            if written != *checksum {
                return Err(JournalFileError::Copied {
                    path: old.clone(),
                    sequence: transaction.sequence,
                });
            }
            end_offset += offset(copied.len() - start);
            if transaction.sequence <= base {
                copied.truncate(start);
            } else {
                end = (transaction.sequence, *checksum);
                frames.push(end);
            }
        }
        remove_stray(zones, zone)?;
        let path = directory.join(PRUNED);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(crate::CONFIG_FILE_MODE);
        }
        let file = options
            .open(&path)
            .map_err(|source| io(&path, "create the copy of a prune", source))?;
        // The copy deletes its file when it is dropped from here on, on every error too.
        let mut copy = Self {
            zone: zone.clone(),
            journal,
            header,
            header_length: offset(header_length),
            frames,
            end,
            end_offset,
            file,
            path,
            renamed: false,
        };
        file_mode(&copy.file, &copy.path)?;
        copy.file
            .write_all(&copied)
            .map_err(|source| io(&copy.path, "write the copy of a prune", source))?;
        #[cfg(test)]
        if fails(Fail::CopySync) {
            return Err(test_failure(&copy.path, "sync the copy of a prune"));
        }
        copy.file
            .sync_all()
            .map_err(|source| io(&copy.path, "sync the copy of a prune", source))?;
        sync_directory(&directory)?;
        Ok(copy)
    }

    /// The new header base.
    pub fn base(&self) -> u64 {
        self.header.base
    }

    /// The checksum of the frame at the new base.
    pub fn base_checksum(&self) -> [u8; 32] {
        self.header.base_checksum
    }

    /// The new header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The sequence and the checksum of each frame of the copy, in order, for the history of the
    /// new journal.
    pub fn frames(&self) -> &[(u64, [u8; 32])] {
        &self.frames
    }

    /// The sequence of the last frame copied.
    pub fn end(&self) -> u64 {
        self.end.0
    }

    /// The frames that the journal holds past the end of the copy now. It reads the header of the
    /// journal, the checksum of the last frame copied and the octets past it, and no more. The
    /// journal must still be `journal`, and hold that frame with its checksum, or it changed, which
    /// is [`JournalFileError::Changed`]. A short frame after the new frames is no part of them,
    /// and a damaged one is a change too.
    pub fn delta(&self, zones: &Path) -> Result<Delta, JournalFileError> {
        let old = zones.join(self.zone.as_str()).join(FILE);
        let mut file = File::open(&old).map_err(|source| io(&old, "open the journal", source))?;
        let mut head = Vec::new();
        Read::by_ref(&mut file)
            .take(self.header_length)
            .read_to_end(&mut head)
            .map_err(|source| io(&old, "read the journal", source))?;
        let header = match Header::read(&head) {
            Ok((header, _)) => header,
            Err(_) => return Err(changed(&old, "has a header that changed under the prune")),
        };
        if header.id.octets() != self.journal {
            return Err(changed(&old, "holds another journal"));
        }
        let mut last = Vec::new();
        let holds_end = self.end_offset >= self.header_length + CHECKSUM
            && file
                .seek(SeekFrom::Start(self.end_offset - CHECKSUM))
                .and_then(|_| {
                    Read::by_ref(&mut file)
                        .take(CHECKSUM)
                        .read_to_end(&mut last)
                })
                .is_ok()
            && last.as_slice() == self.end.1;
        if !holds_end {
            return Err(changed(&old, "no longer holds the end of the copy"));
        }
        let mut rest = Vec::new();
        file.read_to_end(&mut rest)
            .map_err(|source| io(&old, "read the journal", source))?;
        // The frames past the end read under a header whose base is the end.
        let at_end = Header {
            base: self.end.0,
            base_checksum: self.end.1,
            ..self.header.clone()
        };
        let mut framed = Vec::new();
        at_end.write(&mut framed);
        let length = framed.len();
        framed.extend_from_slice(&rest);
        let reading = zone::journal::read(&framed)
            .map_err(|_| changed(&old, "does not read past the end of the copy"))?;
        let whole = match reading.end {
            End::Whole => framed.len(),
            End::Short { offset } => offset,
            End::Damaged { .. } => {
                return Err(changed(&old, "holds a damaged frame past the copy"));
            }
        };
        Ok(Delta {
            frames: offset(reading.transactions.len()),
            octets: offset(whole - length),
            bytes: framed[length..whole].to_vec(),
            pairs: reading
                .transactions
                .iter()
                .map(|(transaction, checksum)| (transaction.sequence, *checksum))
                .collect(),
        })
    }

    /// Append `delta` to the copy, with no sync: the copy then ends where the journal ended when
    /// `delta` was read. For a round outside the lock, and for the last step under it.
    pub fn append(&mut self, delta: &Delta) -> Result<(), JournalFileError> {
        let Some(last) = delta.pairs.last().copied() else {
            return Ok(());
        };
        #[cfg(test)]
        if fails(Fail::Append) {
            return Err(test_failure(&self.path, "append to the copy of a prune"));
        }
        self.file
            .seek(SeekFrom::End(0))
            .and_then(|_| self.file.write_all(&delta.bytes))
            .map_err(|source| io(&self.path, "append to the copy of a prune", source))?;
        self.end = last;
        self.end_offset += delta.octets;
        self.frames.extend_from_slice(&delta.pairs);
        Ok(())
    }

    /// Sync the copy and the directory, and rename it over `updates.jnl`, then sync the directory
    /// again. An error before the rename deletes the copy and keeps the journal. After the rename
    /// the copy is the journal, and a failed sync is [`Renamed::Unsynced`].
    pub fn rename(mut self, zones: &Path) -> Result<Renamed, JournalFileError> {
        let directory = zones.join(self.zone.as_str());
        #[cfg(test)]
        if fails(Fail::SyncBeforeRename) {
            return Err(test_failure(&self.path, "sync the copy of a prune"));
        }
        self.file
            .sync_all()
            .map_err(|source| io(&self.path, "sync the copy of a prune", source))?;
        sync_directory(&directory)?;
        let journal = directory.join(FILE);
        #[cfg(test)]
        if fails(Fail::Rename) {
            return Err(test_failure(&journal, "rename the copy of a prune"));
        }
        std::fs::rename(&self.path, &journal)
            .map_err(|source| io(&journal, "rename the copy of a prune", source))?;
        self.renamed = true;
        #[cfg(test)]
        if fails(Fail::SyncAfterRename) {
            return Ok(Renamed::Unsynced(test_failure(
                &directory,
                "sync the directory",
            )));
        }
        match sync_directory(&directory) {
            Ok(()) => Ok(Renamed::Committed),
            Err(error) => Ok(Renamed::Unsynced(error)),
        }
    }
}

impl Drop for Copy {
    /// A copy that did not take the place of the journal deletes its file, on every path that
    /// gives up the copy, an error included. Review found a failed catch-up leaving a copy as
    /// large as the journal.
    fn drop(&mut self) {
        if self.renamed {
            return;
        }
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.path.display(), %error, "the copy of a prune cannot be deleted");
        }
        if let Some(directory) = self.path.parent() {
            let _ = sync_directory(directory);
        }
    }
}

/// The refusal of a copy whose journal changed or does not hold what it needs.
fn changed(path: &Path, what: &str) -> JournalFileError {
    JournalFileError::Changed {
        path: path.to_path_buf(),
        what: what.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::journal::Journal;
    use zone::journal::{JournalId, Kind, Transaction};

    fn zone() -> ZoneId {
        ZoneId::new("example-test").unwrap()
    }

    fn transaction(sequence: u64) -> Transaction {
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: u32::try_from(sequence).unwrap(),
            serial_after: u32::try_from(sequence).unwrap() + 1,
            time: sequence,
            command: [u8::try_from(sequence % 256).unwrap(); 16],
            removed: Vec::new(),
            added: Vec::new(),
        }
    }

    /// A journal of `frames` frames, and its id.
    fn journal_of(zones: &Path, frames: u64) -> ([u8; 16], Journal) {
        let header = Header {
            zone: zone(),
            id: JournalId::new([4; 16]),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut journal = Journal::create(zones, &header).unwrap();
        for sequence in 1..=frames {
            journal.append(&transaction(sequence)).unwrap();
        }
        ([4; 16], journal)
    }

    fn read(zones: &Path) -> zone::journal::Reading {
        let bytes = std::fs::read(zones.join("example-test").join(FILE)).unwrap();
        zone::journal::read(&bytes).unwrap()
    }

    fn pruned(zones: &Path) -> PathBuf {
        zones.join("example-test").join(PRUNED)
    }

    /// A copy to base 3 holds the frames past 3, byte for byte, under a header whose base is 3
    /// with the checksum of frame 3. The frames that land after the copy come with the last step,
    /// and the renamed file reads as the journal pruned, with the same id. The copy knows each
    /// frame it holds.
    #[test]
    fn a_prune_keeps_every_frame_past_its_base() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, mut journal) = journal_of(&zones, 6);
        let before = read(&zones);
        let mut copy = Copy::make(&zones, &zone(), id, 3).unwrap();
        assert_eq!((copy.base(), copy.end()), (3, 6));
        assert_eq!(copy.base_checksum(), before.transactions[2].1);
        journal.append(&transaction(7)).unwrap();
        let delta = copy.delta(&zones).unwrap();
        assert_eq!(delta.frames, 1);
        assert!(delta.bounded());
        copy.append(&delta).unwrap();
        let after = read(&zones);
        let known: Vec<u64> = copy
            .frames()
            .iter()
            .map(|(sequence, _)| *sequence)
            .collect();
        assert_eq!(known, [4, 5, 6, 7]);
        assert_eq!(copy.header().base, 3);
        assert!(matches!(copy.rename(&zones).unwrap(), Renamed::Committed));
        let renamed = read(&zones);
        assert_eq!(renamed.header.id.octets(), id);
        assert_eq!(
            (renamed.header.base, renamed.header.base_checksum),
            (3, before.transactions[2].1)
        );
        assert_eq!(renamed.end, End::Whole);
        assert_eq!(renamed.transactions[..], after.transactions[3..]);
        assert!(!pruned(&zones).exists());
    }

    /// A short frame after the end is no part of the delta. A damaged one, another journal in
    /// place, or a file cut below the end is a change under the copy, and so is a make whose
    /// journal is another or lacks the base. Each keeps the journal.
    #[test]
    fn a_journal_that_changed_under_the_copy_refuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let path = zones.join("example-test").join(FILE);
        let (id, _journal) = journal_of(&zones, 4);
        let copy = Copy::make(&zones, &zone(), id, 2).unwrap();
        let whole = std::fs::read(&path).unwrap();
        let changed = |result: Result<Delta, JournalFileError>| {
            assert!(
                matches!(result, Err(JournalFileError::Changed { .. })),
                "{result:?}"
            );
        };

        std::fs::write(&path, [whole.as_slice(), &[0, 0, 0]].concat()).unwrap();
        assert_eq!(copy.delta(&zones).unwrap().frames, 0);
        let mut damaged = whole.clone();
        damaged.extend_from_slice(&[0xff; 64]);
        std::fs::write(&path, &damaged).unwrap();
        changed(copy.delta(&zones));
        std::fs::write(&path, &whole[..whole.len() - 10]).unwrap();
        changed(copy.delta(&zones));
        std::fs::write(&path, &whole).unwrap();
        drop(copy);
        for (journal, base) in [([5; 16], 2), (id, 9)] {
            assert!(matches!(
                Copy::make(&zones, &zone(), journal, base),
                Err(JournalFileError::Changed { .. })
            ));
        }
        assert_eq!(std::fs::read(&path).unwrap(), whole);
        assert!(!pruned(&zones).exists());
    }

    /// A delta past the bound is not bounded, so the last step gives the lock back for another
    /// round.
    #[test]
    fn a_delta_past_the_bound_is_not_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, mut journal) = journal_of(&zones, 2);
        let copy = Copy::make(&zones, &zone(), id, 1).unwrap();
        for sequence in 3..=(3 + DELTA_FRAMES) {
            journal.append(&transaction(sequence)).unwrap();
        }
        let delta = copy.delta(&zones).unwrap();
        assert_eq!(delta.frames, DELTA_FRAMES + 1);
        assert!(!delta.bounded());
    }

    /// A failure at each step before the rename keeps the journal as it was and leaves no copy,
    /// because a copy that is dropped deletes its file. A failed sync after the rename leaves the
    /// copy in place as the journal, and says so. A stray copy is deleted by the next copy and by
    /// `remove_stray`.
    #[test]
    fn each_failure_keeps_the_journal_or_says_that_it_is_unsynced() {
        for step in [
            Fail::CopySync,
            Fail::Append,
            Fail::SyncBeforeRename,
            Fail::Rename,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let zones = dir.path().join("zones");
            let (id, mut journal) = journal_of(&zones, 3);
            let whole = std::fs::read(zones.join("example-test").join(FILE)).unwrap();
            FAIL_AT.with(|fail| fail.set(Some(step)));
            let failed = Copy::make(&zones, &zone(), id, 2).and_then(|mut copy| {
                journal.append(&transaction(4))?;
                let delta = copy.delta(&zones)?;
                copy.append(&delta)?;
                copy.rename(&zones).map(drop)
            });
            assert!(failed.is_err(), "{step:?}");
            let now = std::fs::read(zones.join("example-test").join(FILE)).unwrap();
            assert!(now.starts_with(&whole), "{step:?}");
            assert_eq!(read(&zones).header.base, 0, "{step:?}");
            assert!(!pruned(&zones).exists(), "{step:?}");
            FAIL_AT.with(|fail| fail.set(None));
        }

        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, _journal) = journal_of(&zones, 3);
        std::fs::write(pruned(&zones), b"left by a crash").unwrap();
        let copy = Copy::make(&zones, &zone(), id, 2).unwrap();
        FAIL_AT.with(|fail| fail.set(Some(Fail::SyncAfterRename)));
        assert!(matches!(copy.rename(&zones).unwrap(), Renamed::Unsynced(_)));
        assert_eq!(read(&zones).header.base, 2);
        std::fs::write(pruned(&zones), b"stray").unwrap();
        std::fs::write(zones.join("example-test").join("updates.jnl.new"), b"new").unwrap();
        assert!(remove_stray(&zones, &zone()).unwrap());
        assert!(!remove_stray(&zones, &zone()).unwrap());
        assert!(zones.join("example-test").join("updates.jnl.new").exists());
    }
}
