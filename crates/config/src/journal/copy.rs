//! The copy of a cut (ADR-079): `updates.jnl.new` with the header of the cut, then each frame that
//! the cut keeps, as the journal it cuts holds it, as the prune copies its frames (ADR-151 point 1).
//! The writer writes no kept frame again, so a frame that an older build wrote past
//! `zone::journal::MAX_FRAME` is kept too (review JFFP-008 of `10-dynamic-updates-later.md`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use zone::journal::{Frames, Header, Replacement};

use super::{FILE, Journal, JournalFileError, io, offset, sync_directory};

/// The octets that the read-back of a copy compares at a time.
const CHUNK: usize = 64 * 1024;

#[cfg(test)]
thread_local! {
    /// Set by a test to run once on the copy of a cut after its sync, before it is read back.
    pub(crate) static AFTER_COPY: std::cell::RefCell<Option<super::rewrite::OnFile>> =
        const { std::cell::RefCell::new(None) };
}

impl Journal {
    /// Write the cut that `header` names to `updates.jnl.new`, from `source`, the octets of the
    /// journal that it cuts: step 1 of the order of ADR-079 for a cut.
    ///
    /// `header` must keep that journal: its zone, its base and base checksum, and a cut of its id
    /// at a point at or past the base. Each frame of `source` up to the point is read and checked
    /// with `Frames`, as `zone::journal::read` checks it, and none is kept in memory. A header that
    /// does not keep the journal is [`JournalFileError::CutHeader`], a frame that stops before the
    /// point is [`JournalFileError::CutShort`], and a source of another zone
    /// [`JournalFileError::OtherZone`]. Each makes nothing. Then the file gets the header, as
    /// `Journal::create` writes it, the octets of the kept frames as `source` holds them, one sync,
    /// and a read-back that must give those octets again. The frames past the point stay in
    /// `source` alone. On an error after the file is made, it is taken away again where it can be,
    /// and the directory of the zone is synced.
    pub(crate) fn copy_new(
        zones: &Path,
        header: &Header,
        source: &[u8],
    ) -> Result<(), JournalFileError> {
        let path = zones.join(header.zone.as_str()).join(FILE);
        let kept = kept(&path, header, source)?;
        let mut journal = Self::create_named(zones, header, &format!("{FILE}.new"))?;
        let written = journal.write_kept(header, kept);
        if written.is_err() {
            let _ = std::fs::remove_file(&journal.path);
            if let Some(directory) = journal.path.parent() {
                let _ = sync_directory(directory);
            }
        }
        written
    }

    /// Write `kept` after the header `header` of this new journal, sync the file, and read it back.
    fn write_kept(&mut self, header: &Header, kept: &[u8]) -> Result<(), JournalFileError> {
        let path = &self.path;
        self.file
            .seek(SeekFrom::Start(self.end))
            .and_then(|_| self.file.write_all(kept))
            .and_then(|()| self.file.sync_all())
            .map_err(|source| io(path, "write the frames of a cut", source))?;
        #[cfg(test)]
        if let Some(after) = AFTER_COPY.with(|hook| hook.borrow_mut().take()) {
            after(path);
        }
        let mut written = Vec::new();
        header.write(&mut written);
        read_back(path, &written, kept)
    }
}

/// The octets of the frames of `source` that the cut of `header` keeps: each frame after the
/// header of `source` up to the point of the cut, read and checked, and none kept in memory.
/// `path` names the journal in an error.
fn kept<'a>(path: &Path, header: &Header, source: &'a [u8]) -> Result<&'a [u8], JournalFileError> {
    let (old, start) = Header::read(source).map_err(|source| JournalFileError::Header {
        path: path.to_path_buf(),
        source,
    })?;
    if old.zone != header.zone {
        return Err(JournalFileError::OtherZone {
            path: path.to_path_buf(),
            expected: header.zone.clone(),
            found: old.zone,
        });
    }
    let refused = |what| JournalFileError::CutHeader {
        path: path.to_path_buf(),
        what,
    };
    let at = match header.replacement {
        Some(Replacement::Cut { at, from }) if from == old.id => at,
        Some(Replacement::Cut { .. }) => return Err(refused("it cuts another journal")),
        Some(Replacement::Remake { .. }) | None => return Err(refused("it is no cut")),
    };
    if (header.base, header.base_checksum) != (old.base, old.base_checksum) {
        return Err(refused("it keeps another base"));
    }
    if at < old.base {
        return Err(refused("its point is below its base"));
    }
    let short = |offset| JournalFileError::CutShort {
        path: path.to_path_buf(),
        at,
        offset,
    };
    let mut frames = Frames::new(
        source.get(start..).unwrap_or_default(),
        offset(start),
        old.base,
    );
    while frames.sequence() < at {
        let ended = frames
            .next_frame()
            .map_err(|source| io(path, "read the journal", source))?
            .is_none();
        if ended {
            return Err(short(frames.offset()));
        }
    }
    let end = usize::try_from(frames.offset()).unwrap_or(usize::MAX);
    source.get(start..end).ok_or_else(|| short(frames.offset()))
}

/// Read the file at `path` again, and hold it to `header`, then `kept`, octet for octet, with
/// nothing after. The read comes from the page cache, so it checks the copy and its writes, and not
/// the media: the checksum of each frame finds a fault of the media at the next start.
fn read_back(path: &Path, header: &[u8], kept: &[u8]) -> Result<(), JournalFileError> {
    let doing = "read the new journal again";
    let unlike = || {
        io(
            path,
            doing,
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "it does not hold what the cut wrote",
            ),
        )
    };
    let mut file = File::open(path).map_err(|source| io(path, doing, source))?;
    let length = file
        .metadata()
        .map_err(|source| io(path, doing, source))?
        .len();
    if length != offset(header.len() + kept.len()) {
        return Err(unlike());
    }
    let mut chunk = vec![0; CHUNK];
    for expected in header.chunks(CHUNK).chain(kept.chunks(CHUNK)) {
        let read = chunk.get_mut(..expected.len()).ok_or_else(unlike)?;
        file.read_exact(read)
            .map_err(|source| io(path, doing, source))?;
        if read != expected {
            return Err(unlike());
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::journal::new_id;
    use dns_proto::{Class, Name, RData, Record, Ttl};
    use zone::ZoneId;
    use zone::journal::{Added, Addition, JournalError, Kind, Transaction};

    /// The frames of a journal with their checksums, as its applier wrote them.
    type Written = Vec<(Transaction, [u8; 32])>;

    fn zone() -> ZoneId {
        ZoneId::new("home-arpa").unwrap()
    }

    /// The change of `sequence` that adds `records` addresses of `laptop.home.arpa`.
    fn transaction(sequence: u64, records: u8) -> Transaction {
        let name = Name::from_text("laptop.home.arpa").unwrap();
        let ttl = Ttl::new(300).unwrap();
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: 1,
            serial_after: 2,
            time: 1_791_374_400,
            command: [5; 16],
            removed: Vec::new(),
            added: (0..records)
                .map(|last| Added {
                    record: Record::new(
                        name.clone(),
                        Class::IN,
                        ttl,
                        RData::A([192, 0, 2, last].into()),
                    ),
                    refreshed: None,
                    how: Addition::New,
                })
                .collect(),
        }
    }

    /// A journal of zone `home-arpa` at header base `base`, with one frame for each count of
    /// `records`, written by the applier's own append. Gives its header, its frames with their
    /// checksums, and the octet where each frame ends, read from the length of the file after each
    /// append.
    fn journal_of(zones: &Path, base: u64, records: &[u8]) -> (Header, Written, Vec<usize>) {
        let header = Header {
            zone: zone(),
            id: new_id(),
            base,
            base_checksum: [3; 32],
            replacement: None,
        };
        let mut journal = Journal::create(zones, &header).unwrap();
        let file = zones.join(zone().as_str()).join(FILE);
        let (mut frames, mut ends) = (Vec::new(), Vec::new());
        for (step, count) in (1..).zip(records) {
            let transaction = transaction(base + step, *count);
            let checksum = journal.append(&transaction).unwrap();
            frames.push((transaction, checksum));
            ends.push(usize::try_from(std::fs::metadata(&file).unwrap().len()).unwrap());
        }
        (header, frames, ends)
    }

    /// The header of a cut of `old` at `at`, with a new id.
    fn cut_of(old: &Header, at: u64) -> Header {
        Header {
            id: new_id(),
            replacement: Some(Replacement::Cut { at, from: old.id }),
            ..old.clone()
        }
    }

    fn new_file(zones: &Path) -> std::path::PathBuf {
        zones.join(zone().as_str()).join(format!("{FILE}.new"))
    }

    /// A cut that keeps a frame past the bound of the writer copies it as the file holds it. Frame
    /// 2 holds 40 records and the others one, and the writer is held to one octet less than frame
    /// 2. The control: `Journal::write_new` of the same two frames, which writes them again, is
    /// refused with `TooLong` and leaves no file. The copy then holds the header of the cut and the
    /// octets of frames 1 and 2 as the old file holds them, and reads as those two frames
    /// (review JFFP-008).
    #[test]
    fn a_frame_past_the_bound_of_the_writer_is_copied_as_the_file_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (old, frames, ends) = journal_of(&zones, 0, &[1, 40, 1]);
        let source = std::fs::read(zones.join(zone().as_str()).join(FILE)).unwrap();
        let header = cut_of(&old, 2);
        let bound = ends[1] - ends[0] - 1;
        assert!(bound > ends[0] - Header::OCTETS && bound > ends[2] - ends[1]);
        let (refused, copied) = zone::journal::with_writer_bound(bound, || {
            let refused = Journal::write_new(&zones, &header, &frames[..2]);
            let gone = !new_file(&zones).exists();
            (
                refused.map(|()| gone),
                Journal::copy_new(&zones, &header, &source),
            )
        });
        assert!(
            matches!(
                refused,
                Err(JournalFileError::Encode {
                    source: JournalError::TooLong { .. },
                    ..
                })
            ),
            "{refused:?}"
        );
        copied.unwrap();
        let mut expected = Vec::new();
        header.write(&mut expected);
        expected.extend_from_slice(&source[Header::OCTETS..ends[1]]);
        let new = std::fs::read(new_file(&zones)).unwrap();
        assert_eq!(new, expected);
        let reading = zone::journal::read(&new).unwrap();
        assert_eq!(reading.header, header);
        assert_eq!(reading.transactions, frames[..2]);
        assert_eq!(reading.end, zone::journal::End::Whole);
    }
}
