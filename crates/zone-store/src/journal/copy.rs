//! The copy of a cut: `updates.jnl.new` with the header of the cut, then each frame that the cut
//! keeps, as the journal it cuts holds it, as the prune copies its frames. The writer writes no
//! kept frame again, so a frame that an older build wrote past `zone::journal::MAX_FRAME` is kept
//! too.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use zone::journal::{Frames, Header, Replacement};

use super::{FILE, Journal, JournalFileError, held, io, offset, sync_directory};

/// The octets that the read-back of a copy compares at a time.
const CHUNK: usize = 64 * 1024;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by a test to run once on the copy of a cut after its sync, before it is read back.
    pub(crate) static AFTER_COPY: std::cell::RefCell<Option<super::rewrite::OnFile>> =
        const { std::cell::RefCell::new(None) };
}

// A build without debug assertions holds no hook above. A twin of its name makes such a build
// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
thread_local! {
    #[allow(dead_code)]
    static AFTER_COPY: () = const {};
}

impl Journal {
    /// Write the cut that `header` names to `updates.jnl.new`, from `source`, the octets of the
    /// journal that it cuts: step 1 of the order of a new journal, for a cut.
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
    pub fn copy_new(zones: &Path, header: &Header, source: &[u8]) -> Result<(), JournalFileError> {
        let path = zones.join(header.zone.as_str()).join(FILE);
        let kept = kept(&path, header, source)?;
        let mut journal = Self::create_named(zones, header, &format!("{FILE}.new"))?;
        let written = journal.write_kept(zones, header, kept);
        if written.is_err() {
            let _ = std::fs::remove_file(&journal.path);
            if let Some(directory) = journal.path.parent() {
                let _ = sync_directory(directory);
            }
        }
        written
    }

    /// Write `kept` after the header `header` of this new journal in `zones`, sync the file, and
    /// read it back.
    fn write_kept(
        &mut self,
        zones: &Path,
        header: &Header,
        kept: &[u8],
    ) -> Result<(), JournalFileError> {
        let path = &self.path;
        self.file
            .seek(SeekFrom::Start(self.end))
            .and_then(|_| self.file.write_all(kept))
            .and_then(|()| self.file.sync_all())
            .map_err(|source| io(path, "write the frames of a cut", source))?;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(after) = AFTER_COPY.with(|hook| hook.borrow_mut().take()) {
            after(path);
        }
        read_back(zones, header, path, kept)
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

/// Read the new journal of the zone of `header` in `zones` again, at `path`, and hold it to
/// `header`, then `kept`, octet for octet, with nothing after. It opens by its name again, held,
/// so a file swapped in after the write is read and refused, and a link, a named pipe or a socket
/// there is refused in its words and does not make the cut wait. The read comes from the page
/// cache, so it checks the copy and its writes, and not the media: the checksum of each frame
/// finds a fault of the media at the next start.
fn read_back(
    zones: &Path,
    header: &Header,
    path: &Path,
    kept: &[u8],
) -> Result<(), JournalFileError> {
    let doing = "read the new journal again";
    let zone = &header.zone;
    let mut written = Vec::new();
    header.write(&mut written);
    let header = written.as_slice();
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
    let mut file = match held::reader(zones, zone, held::Name::New) {
        Ok(Some(new)) => new.into_file(),
        Ok(None) => return Err(io(path, doing, std::io::ErrorKind::NotFound.into())),
        Err(held::Unread::Io { source, .. }) => return Err(io(path, doing, source)),
        Err(unread) => return Err(JournalFileError::Place { unread }),
    };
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
    use zone::journal::{Added, Addition, JournalId, Kind, Transaction};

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
            serial_before: dns_proto::Serial::new(1),
            serial_after: dns_proto::Serial::new(2),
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
            noted: Vec::new(),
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

    /// A cut that keeps a frame past the bound of the writer copies it as the file holds it. The
    /// second frame holds 40 records and the others one, and the writer is held to one octet less
    /// than the second frame. The control: under that bound the writer refuses the second frame
    /// with `TooLong`, and takes the first. The copy then holds the header of the cut and the
    /// octets of the first two frames as the old file holds them, and reads as those two frames.
    #[cfg(debug_assertions)]
    #[test]
    fn a_frame_past_the_bound_of_the_writer_is_copied_as_the_file_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (old, frames, ends) = journal_of(&zones, 0, &[1, 40, 1]);
        let source = std::fs::read(zones.join(zone().as_str()).join(FILE)).unwrap();
        let header = cut_of(&old, 2);
        let bound = ends[1] - ends[0] - 1;
        assert!(bound > ends[0] - Header::OCTETS && bound > ends[2] - ends[1]);
        let (refused, taken, copied) = zone::journal::with_writer_bound(bound, || {
            let write = |at: usize| frames[at].0.write(&mut Vec::new()).map(|_| ());
            (
                write(1),
                write(0),
                Journal::copy_new(&zones, &header, &source),
            )
        });
        assert!(
            matches!(refused, Err(zone::journal::JournalError::TooLong { .. })),
            "{refused:?}"
        );
        assert_eq!(taken, Ok(()));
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

    /// A header that does not keep the journal that the cut copies, a source of another zone, and a
    /// frame that stops before the point make nothing: no `.new`, and for another zone no directory
    /// of it. Each is its error, with its words or its offset.
    #[test]
    fn a_cut_that_its_journal_does_not_hold_makes_nothing() {
        let other = ZoneId::new("lab").unwrap();
        for case in [
            "another base checksum",
            "another base",
            "no replacement",
            "a remake",
            "a cut of another journal",
            "a point below the base",
            "a point past the frames",
            "a damaged frame before the point",
            "a short frame before the point",
            "another zone",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let zones = dir.path().join("zones");
            let (old, _, ends) = journal_of(&zones, 5, &[1, 2, 1]);
            let mut source = std::fs::read(zones.join(zone().as_str()).join(FILE)).unwrap();
            let mut header = cut_of(&old, 8);
            match case {
                "another base checksum" => header.base_checksum = [4; 32],
                "another base" => header.base = 6,
                "no replacement" => header.replacement = None,
                "a remake" => header.replacement = Some(Replacement::Remake { from: Some(old.id) }),
                "a cut of another journal" => {
                    header.replacement = Some(Replacement::Cut {
                        at: 8,
                        from: JournalId::new([8; 16]),
                    });
                }
                "a point below the base" => header = cut_of(&old, 4),
                "a point past the frames" => header = cut_of(&old, 9),
                "a damaged frame before the point" => source[ends[0] + 20] ^= 1,
                "a short frame before the point" => source.truncate(ends[2] - 1),
                _ => header.zone = other.clone(),
            }
            let error = Journal::copy_new(&zones, &header, &source).expect_err(case);
            let what = match &error {
                JournalFileError::CutHeader { what, .. } => *what,
                JournalFileError::CutShort { at, offset, .. } => {
                    assert_eq!(*at, header_point(&header), "{case}");
                    let stopped = match case {
                        "a damaged frame before the point" => ends[0],
                        "a short frame before the point" => ends[1],
                        _ => ends[2],
                    };
                    assert_eq!(*offset, u64::try_from(stopped).unwrap(), "{case}");
                    "stops before the point"
                }
                JournalFileError::OtherZone {
                    expected, found, ..
                } => {
                    assert_eq!((expected, found), (&other, &zone()), "{case}");
                    "another zone"
                }
                _ => panic!("{case}: {error}"),
            };
            let words = match case {
                "another base checksum" | "another base" => "it keeps another base",
                "no replacement" | "a remake" => "it is no cut",
                "a cut of another journal" => "it cuts another journal",
                "a point below the base" => "its point is below its base",
                "another zone" => "another zone",
                _ => "stops before the point",
            };
            assert_eq!(what, words, "{case}");
            assert!(!new_file(&zones).exists(), "{case}");
            assert!(!zones.join("lab").exists(), "{case}");
        }
    }

    /// The point of the cut that `header` names.
    fn header_point(header: &Header) -> u64 {
        match header.replacement {
            Some(Replacement::Cut { at, .. }) => at,
            _ => panic!("no cut"),
        }
    }

    /// A copy that reads back other octets than it wrote makes nothing: one octet of a frame
    /// flipped, or one octet more, after the sync and before the read-back. The control, with the
    /// file left alone, is the copy of the test above.
    #[test]
    fn a_copy_that_reads_back_otherwise_makes_nothing() {
        for case in ["an octet flipped", "an octet more"] {
            let dir = tempfile::tempdir().unwrap();
            let zones = dir.path().join("zones");
            let (old, _, _) = journal_of(&zones, 0, &[1, 1]);
            let source = std::fs::read(zones.join(zone().as_str()).join(FILE)).unwrap();
            let flip = case == "an octet flipped";
            AFTER_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                    let mut bytes = std::fs::read(path).unwrap();
                    match flip {
                        true => *bytes.last_mut().unwrap() ^= 1,
                        false => bytes.push(0),
                    }
                    std::fs::write(path, bytes).unwrap();
                }));
            });
            let error = Journal::copy_new(&zones, &cut_of(&old, 2), &source).expect_err(case);
            assert!(
                matches!(
                    &error,
                    JournalFileError::Io {
                        doing: "read the new journal again",
                        ..
                    }
                ),
                "{case}: {error}"
            );
            assert!(!new_file(&zones).exists(), "{case}");
        }
    }

    /// A draw of numbers for the test over drawn journals, seeded, so a failure runs again the
    /// same.
    #[cfg(debug_assertions)]
    struct Draw(u64);

    #[cfg(debug_assertions)]
    impl Draw {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 33).unwrap() % bound.max(1)
        }
    }

    /// The copy of a cut over drawn journals holds the header of the cut and the octets of the
    /// journal up to its point, or makes nothing. A journal has a header base of 0 or of a drawn
    /// sequence, 0 to 12 frames of 0 to 6 records, and one fault of four: none, an octet of a frame
    /// flipped, the file cut inside a frame, or junk after the last frame. Half the copies run
    /// under a bound of the writer below the largest frame. The point goes from below the base to
    /// two past the last frame. The outcome comes from the octet where each frame ends, read from
    /// the length of the file after each append, and from the fault: the copy works where the
    /// point is at or past the base, and each frame up to it comes before the fault. Otherwise it
    /// is refused below the base, and stops at the start of the first frame that is not whole.
    #[cfg(debug_assertions)]
    #[test]
    fn a_copy_holds_the_octets_of_its_journal_up_to_its_point() {
        let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
        let (mut copied, mut refused) = (0, 0);
        for case in 0..300 {
            let dir = tempfile::tempdir().unwrap();
            let zones = dir.path().join("zones");
            let base = match draw.below(2) {
                0 => 0,
                _ => u64::try_from(draw.below(1_000) + 1).unwrap(),
            };
            let counts: Vec<u8> = (0..draw.below(13))
                .map(|_| u8::try_from(draw.below(7)).unwrap())
                .collect();
            let (old, _, ends) = journal_of(&zones, base, &counts);
            let mut source = std::fs::read(zones.join(zone().as_str()).join(FILE)).unwrap();
            let start = |frame: usize| match frame {
                0 => Header::OCTETS,
                _ => ends[frame - 1],
            };
            let frames = counts.len();
            let fault = draw.below(4);
            let whole = match fault {
                1 | 2 if frames > 0 => {
                    let frame = draw.below(frames);
                    let at = start(frame) + draw.below(ends[frame] - start(frame));
                    match fault {
                        1 => source[at] ^= 1,
                        _ => source.truncate(at),
                    }
                    frame
                }
                3 => {
                    let junk = draw.below(20) + 1;
                    source.extend((0..junk).map(|_| u8::try_from(draw.below(256)).unwrap()));
                    frames
                }
                _ => frames,
            };
            let at = (base + u64::try_from(draw.below(frames + 3)).unwrap()).saturating_sub(1);
            let header = cut_of(&old, at);
            let largest = (0..frames).map(|frame| ends[frame] - start(frame)).max();
            let bound = largest
                .filter(|_| draw.below(2) == 0)
                .map(|largest| largest - 1);
            let copy = || Journal::copy_new(&zones, &header, &source);
            let outcome = match bound {
                Some(bound) => zone::journal::with_writer_bound(bound, copy),
                None => copy(),
            };
            let kept = usize::try_from(at.saturating_sub(base)).unwrap();
            match outcome {
                Ok(()) => {
                    assert!(at >= base && kept <= whole, "{case}: copied");
                    let mut expected = Vec::new();
                    header.write(&mut expected);
                    expected.extend_from_slice(&source[Header::OCTETS..start(kept)]);
                    let new = std::fs::read(new_file(&zones)).unwrap();
                    assert_eq!(new, expected, "{case}");
                    let reading = zone::journal::read(&new).unwrap();
                    assert_eq!(reading.transactions.len(), kept, "{case}");
                    assert_eq!(reading.end, zone::journal::End::Whole, "{case}");
                    copied += 1;
                }
                Err(JournalFileError::CutHeader { what, .. }) => {
                    assert!(at < base, "{case}: {what}");
                    assert_eq!(what, "its point is below its base", "{case}");
                    assert!(!new_file(&zones).exists(), "{case}");
                    refused += 1;
                }
                Err(JournalFileError::CutShort { offset, .. }) => {
                    assert!(at >= base && kept > whole, "{case}: stopped at {offset}");
                    assert_eq!(offset, u64::try_from(start(whole)).unwrap(), "{case}");
                    assert!(!new_file(&zones).exists(), "{case}");
                    refused += 1;
                }
                Err(error) => panic!("{case}: {error}"),
            }
        }
        assert!(
            copied > 50 && refused > 50,
            "{copied} copied, {refused} refused"
        );
    }
}
