//! The reads of a segment at a start: its head, its footer and trailer where it is sealed, and the
//! scan of its frames where it is not. Nothing here writes.
//!
//! The scan reads the frames in order, with one budget for the whole file. At a valid frame it
//! goes on. At an unsupported frame it stops, and the rest of the file stays as it is. At a frame
//! that is not valid it looks ahead to the end of the file for the next intact frame. Where it
//! finds one, the bytes between are damaged, with an unknown count of rows, and it goes on there.
//! Where it finds none, the frame is a torn tail, and the scan ends. Where the budget runs out,
//! nothing past the frame is known, and the scan ends with nothing to cut.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::OnceLock;

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

use super::open::{Names, Rows, entry};
use super::{SegmentError, files};
use crate::HOUR_MS;
use crate::durable::{DurableError, Step, Tree, Untrusted};
use crate::frame::{
    self, After, Before, Body, Budget, Envelope, FIXED_BYTES, FOOTER_BYTES, Footer, Gap, GapCause,
    Head, HeadBound, IndexEntry, Kind, MAX_ENTRIES, MAX_FRAME, Magic, Read, Refusal, State, TornIf,
    Trailer,
};
use crate::retention::{self, Hold};

/// A file of the log, open to read.
#[derive(Debug)]
pub(crate) struct Reading {
    file: File,
    path: PathBuf,
    size: u64,
    /// The hold of its entry in the account of the tree, where one is bound: the blocks of the
    /// file stay charged while the read holds it, also after a delete. It drops after the file.
    hold: Option<Hold>,
}

impl AsFd for Reading {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Reading {
    /// Open the regular file at `path` below the root of `tree`, never through a symbolic link,
    /// and with no wait, so a FIFO cannot hold it. `None` where it or a folder above it is
    /// missing. Where the tree has an account, the read holds the entry of the file, and a file
    /// that the account does not hold at `path`, as after a delete or a replace, is missing too.
    pub(crate) fn open(tree: &Tree, path: &str) -> Result<Option<Self>, DurableError> {
        let Some(account) = tree.account().filter(|_| retention::in_log(path)) else {
            return Self::open_bare(tree, path);
        };
        let mut refused = None;
        let held = account.open(path, || {
            Self::open_bare(tree, path).map_err(|error| {
                refused = Some(error);
                io::Error::other("the open of a file of the log failed")
            })
        });
        match (held, refused) {
            (_, Some(error)) => Err(error),
            (Ok(held), None) => Ok(held.map(|held| {
                let (mut reading, hold) = held.into_parts();
                reading.hold = Some(hold);
                reading
            })),
            (Err(source), None) => Err(DurableError::Failed {
                path: tree.path().join(path),
                step: Step::Stat,
                source,
            }),
        }
    }

    /// [`Self::open`], with no account.
    fn open_bare(tree: &Tree, path: &str) -> Result<Option<Self>, DurableError> {
        let (above, name) = path.rsplit_once('/').unwrap_or(("", path));
        let Some(at) = files::walk(tree, above)? else {
            return Ok(None);
        };
        let here = tree.path().join(path);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let opened = match rustix::fs::openat(at.as_fd(), name, flags, Mode::empty()) {
            Ok(opened) => opened,
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(files::failed(here, Step::Open)(errno)),
        };
        let stat = rustix::fs::fstat(&opened).map_err(files::failed(here.clone(), Step::Stat))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(DurableError::Untrusted {
                path: here,
                why: Untrusted::NotAFile,
            });
        }
        Ok(Some(Self {
            file: File::from(opened),
            path: here,
            size: u64::try_from(stat.st_size).unwrap_or(0),
            hold: None,
        }))
    }

    /// The size of the file when it was opened.
    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// The device, the inode and the size of the file now, from its descriptor: a read that must
    /// know that the file did not change while it read takes it before and after.
    pub(crate) fn stat(&self) -> Result<(u64, u64, u64), SegmentError> {
        let stat = self.fstat()?;
        let size = u64::try_from(stat.st_size).unwrap_or(0);
        // The types of `st_dev` and `st_ino` differ between the backends of rustix.
        #[allow(clippy::unnecessary_cast)]
        Ok((stat.st_dev as u64, stat.st_ino as u64, size))
    }

    /// The stat of the file now, from its descriptor.
    pub(crate) fn fstat(&self) -> Result<rustix::fs::Stat, SegmentError> {
        rustix::fs::fstat(&self.file).map_err(|errno| SegmentError::Read {
            path: self.path.clone(),
            source: io::Error::from(errno),
        })
    }

    /// The bytes from `at` for `len`, which must be inside the size of the file.
    pub(crate) fn read(&self, at: u64, len: usize) -> Result<Vec<u8>, SegmentError> {
        let mut bytes = vec![0; len];
        self.file
            .read_exact_at(&mut bytes, at)
            .map_err(|source| SegmentError::Read {
                path: self.path.clone(),
                source,
            })?;
        Ok(bytes)
    }

    /// The whole file.
    pub(crate) fn all(&self) -> Result<Vec<u8>, SegmentError> {
        let len = usize::try_from(self.size).map_err(|_| SegmentError::Read {
            path: self.path.clone(),
            source: io::Error::from(io::ErrorKind::FileTooLarge),
        })?;
        self.read(0, len)
    }

    /// The bytes from `at` for `len` into `bytes`, which must be inside the size of the file.
    /// Where the capacity of `bytes` is less than `len`, it grows to `len` exactly, by [`fit`].
    fn read_into(&self, at: usize, len: usize, bytes: &mut Vec<u8>) -> Result<(), SegmentError> {
        fit(bytes, len);
        bytes.clear();
        bytes.resize(len, 0);
        let failed = |source| SegmentError::Read {
            path: self.path.clone(),
            source,
        };
        #[cfg(test)]
        if hooks::read_fails(&self.path, at, len) {
            return Err(failed(io::Error::other("a read that a test fails")));
        }
        self.file.read_exact_at(bytes, at as u64).map_err(failed)
    }
}

/// Make the capacity of `bytes` at least `len`. Where it is less, the old buffer goes first and
/// the new one takes `len` exactly: so the two are never held at once, as in a copy that grows
/// a vector, and no growth doubles the capacity.
pub(crate) fn fit(bytes: &mut Vec<u8>, len: usize) {
    if bytes.capacity() < len {
        *bytes = Vec::new();
        bytes.reserve_exact(len);
    }
}

/// The bytes of a window of the search for an intact frame, and of the check for zeros.
pub(crate) const WINDOW_BYTES: usize = 64 << 10;

/// The frames of a segment file, read a frame at a time and never whole. A read holds at most
/// the frame at its place and a candidate of its look ahead, each up to [`MAX_FRAME`], their two
/// unpacked bodies, one decoded body and a window of [`WINDOW_BYTES`].
///
/// Its states are those of [`frame::state`] on the whole file: the same places, the same
/// charges to the budget, and the same rule of a torn tail, against the size of the file at its
/// open. Bytes below that size do not change while it reads: an append writes past it, the
/// room of `fallocate` keeps the size, and a rewrite renames a new file over the old name while
/// this read keeps the old one.
#[derive(Debug)]
pub(crate) struct Frames {
    reading: Reading,
    size: usize,
    /// The bytes of the frame at the place that the read asked for.
    frame: Vec<u8>,
    /// The bytes of a candidate of the look ahead, and its unpacked body.
    candidate: Vec<u8>,
    unpacked: Vec<u8>,
    /// A window of the search for a magic, and of the check for zeros.
    window: Vec<u8>,
}

impl Frames {
    /// The frames of the segment file at `path` below the root of `tree`, opened as
    /// [`Reading::open`] opens it, or none where it is not there.
    ///
    /// # Errors
    ///
    /// A folder or a file that the layer does not trust, a failed open, or a file too large for
    /// the memory of this machine to name its places.
    pub(crate) fn open(tree: &Tree, path: &str) -> Result<Option<Self>, SegmentError> {
        let Some(reading) = Reading::open(tree, path)? else {
            return Ok(None);
        };
        let size = usize::try_from(reading.size()).map_err(|_| SegmentError::Read {
            path: reading.path.clone(),
            source: io::Error::from(io::ErrorKind::FileTooLarge),
        })?;
        Ok(Some(Self {
            reading,
            size,
            frame: Vec::new(),
            candidate: Vec::new(),
            unpacked: Vec::new(),
            window: Vec::new(),
        }))
    }

    /// The size of the file at its open: the end of the read.
    pub(crate) const fn size(&self) -> usize {
        self.size
    }

    /// The state of the frame at `at`, judged against `before`, as [`frame::state`] judges it on
    /// the whole file. `unpacked` takes the unpacked body of a frame that reads.
    ///
    /// # Errors
    ///
    /// A read of the file that failed.
    pub(crate) fn state<'u>(
        &mut self,
        at: usize,
        before: Before,
        unpacked: &'u mut Vec<u8>,
        budget: &mut Budget,
    ) -> Result<State<'u>, SegmentError> {
        let mut work = Budget::unlimited();
        let read = frame_at(
            &self.reading,
            self.size,
            &mut self.frame,
            (at, before),
            unpacked,
            &mut work,
        )?;
        let refusal = match read {
            Ok(Read::Valid { header, body }) => return Ok(State::Valid { header, body }),
            Ok(Read::Unsupported(envelope)) => return Ok(State::Unsupported(envelope)),
            Err(refusal) => refusal,
        };
        let unknown = State::Corrupt {
            refusal: Refusal::Budget,
            after: After::Unknown,
        };
        if budget.spend(work.spent()).is_err() {
            return Ok(unknown);
        }
        let after = self.look_ahead(at.saturating_add(1), budget)?;
        if after == After::Unknown {
            return Ok(unknown);
        }
        // The zeros matter only where no intact frame follows, so only then are they read.
        let torn = after == After::Nothing
            && match frame::torn_if(&refusal) {
                TornIf::Always => true,
                TornIf::ZerosAfterFrame => self.zeros_after_frame(at)?,
                TornIf::ZerosFromAt => self.zeros_from(at)?,
            };
        Ok(match torn {
            true => State::TornTail,
            false => State::Corrupt { refusal, after },
        })
    }

    /// The first place at or after `from` where an intact frame starts, as the look ahead of
    /// [`frame::state`] finds it. The windows start at `from`, each of [`WINDOW_BYTES`] or up to
    /// the end, and each next one starts 3 bytes before the end of the one before it: so a magic
    /// across their edge is found once, in the next window.
    fn look_ahead(&mut self, from: usize, budget: &mut Budget) -> Result<After, SegmentError> {
        let mut place = from;
        while self.size.saturating_sub(place) >= 4 {
            let len = WINDOW_BYTES.min(self.size - place);
            self.reading.read_into(place, len, &mut self.window)?;
            for offset in 0..=len - 4 {
                let magic = self.window.get(offset..offset + 4);
                if magic.and_then(Magic::of_bytes).is_none() {
                    continue;
                }
                let at = (place + offset, Before::default());
                let read = frame_at(
                    &self.reading,
                    self.size,
                    &mut self.candidate,
                    at,
                    &mut self.unpacked,
                    budget,
                )?;
                match read {
                    Ok(_) => return Ok(After::Frame(at.0)),
                    Err(Refusal::Budget) => return Ok(After::Unknown),
                    Err(_) => {}
                }
            }
            if place + len == self.size {
                break;
            }
            place += len - 3;
        }
        Ok(After::Nothing)
    }

    /// Whether the bytes after the frame at `at` of its full length are all zeros, or false where
    /// its envelope does not read or runs past the end.
    fn zeros_after_frame(&mut self, at: usize) -> Result<bool, SegmentError> {
        let left = self.size.saturating_sub(at);
        self.reading
            .read_into(at, left.min(FIXED_BYTES), &mut self.window)?;
        let Ok(envelope) = Envelope::parse(&self.window) else {
            return Ok(false);
        };
        match envelope.frame_len() <= left {
            true => self.zeros_from(at + envelope.frame_len()),
            false => Ok(false),
        }
    }

    /// Whether every byte from `from` to the end is zero, read a window at a time.
    fn zeros_from(&mut self, from: usize) -> Result<bool, SegmentError> {
        let mut place = from;
        while place < self.size {
            let len = WINDOW_BYTES.min(self.size - place);
            self.reading.read_into(place, len, &mut self.window)?;
            if self.window.iter().any(|byte| *byte != 0) {
                return Ok(false);
            }
            place += len;
        }
        Ok(true)
    }

    /// The capacity of each buffer that the read keeps: the frame, the candidate, its unpacked
    /// body and the window.
    #[cfg(test)]
    pub(crate) fn capacities(&self) -> [usize; 4] {
        [
            self.frame.capacity(),
            self.candidate.capacity(),
            self.unpacked.capacity(),
            self.window.capacity(),
        ]
    }
}

/// The frame at `at` of the file of `reading` of `size` bytes, read into `bytes`, as
/// [`frame::read_within`] reads it from the whole file: its 32 fixed bytes first, then the frame
/// by its lengths. `unpacked` fits its unpacked length before the unpack, so the unpack does not
/// grow it.
fn frame_at<'u>(
    reading: &Reading,
    size: usize,
    bytes: &mut Vec<u8>,
    (at, before): (usize, Before),
    unpacked: &'u mut Vec<u8>,
    budget: &mut Budget,
) -> Result<Result<Read<'u>, Refusal>, SegmentError> {
    let left = size.saturating_sub(at);
    reading.read_into(at, left.min(FIXED_BYTES), bytes)?;
    let envelope = match Envelope::parse(bytes) {
        Ok(envelope) => envelope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if envelope.frame_len() > left {
        return Ok(Err(Refusal::PastEnd));
    }
    fit(unpacked, envelope.unpacked_len as usize);
    reading.read_into(at, envelope.frame_len(), bytes)?;
    Ok(frame::read_within(bytes, 0, before, unpacked, budget))
}

/// The faults of the reads of a segment that the tests of this crate set, on their own thread.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static FAILS: RefCell<Option<(PathBuf, usize)>> = const { RefCell::new(None) };
    }

    /// While the guard lives, each read of [`super::Frames`] on this thread of the file at `path`
    /// that reaches past the byte `offset` fails.
    pub(crate) fn fail_reads_past(path: PathBuf, offset: usize) -> Fails {
        FAILS.with(|fails| *fails.borrow_mut() = Some((path, offset)));
        Fails
    }

    /// The guard of [`fail_reads_past`].
    pub(crate) struct Fails;

    impl Drop for Fails {
        fn drop(&mut self) {
            FAILS.with(|fails| fails.borrow_mut().take());
        }
    }

    /// Whether the read of `len` bytes from `at` of the file at `path` fails.
    pub(super) fn read_fails(path: &Path, at: usize, len: usize) -> bool {
        FAILS.with(|fails| {
            fails
                .borrow()
                .as_ref()
                .is_some_and(|(failing, offset)| failing == path && at + len > *offset)
        })
    }
}

/// What the first frame of a segment is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum First {
    /// A valid head, as frame 0, of this many bytes.
    Head(Head, u64),
    /// A frame of a later version.
    Later,
    /// No frame that reads as a head: an empty file, a torn head or a damaged one.
    Nothing,
}

/// The first frame of `reading`, read alone.
pub(crate) fn first(reading: &Reading) -> Result<First, SegmentError> {
    if reading.size() < FIXED_BYTES as u64 {
        return Ok(First::Nothing);
    }
    let fixed = reading.read(0, FIXED_BYTES)?;
    let Ok(envelope) = Envelope::parse(&fixed) else {
        return Ok(First::Nothing);
    };
    let len = envelope.frame_len().min(MAX_FRAME);
    if len as u64 > reading.size() {
        return Ok(First::Nothing);
    }
    let bytes = reading.read(0, len)?;
    Ok(head_of(&bytes))
}

/// What the frame at the start of `bytes` is as a head.
fn head_of(bytes: &[u8]) -> First {
    let mut unpacked = Vec::new();
    match frame::read(bytes, 0, Before::default(), &mut unpacked) {
        Ok(Read::Valid {
            header,
            body: Body::Head(head),
        }) if header.number == 0 => First::Head(head, header.frame_len() as u64),
        Ok(Read::Unsupported(_)) => First::Later,
        _ => First::Nothing,
    }
}

/// What the footer of a segment says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Footing {
    /// A footer that reads: its magic, its version, its zeros, its CRC, and its first part before
    /// it.
    Valid(Footer),
    /// A footer of a later version: the file is of a later build.
    Later,
    /// No footer that reads.
    None,
}

/// The footer of `reading`.
///
/// `Footer::read` checks the parse of the footer and then its CRC before the place of its first
/// part. Given the 32 bytes alone, a footer that parses and whose CRC holds is refused only for
/// that place, as [`Refusal::PastEnd`]. So that refusal says that the footer holds, and the place
/// is checked here against the size of the file.
pub(crate) fn footing(reading: &Reading) -> Result<Footing, SegmentError> {
    let Some(start) = reading.size().checked_sub(FOOTER_BYTES as u64) else {
        return Ok(Footing::None);
    };
    let bytes = reading.read(start, FOOTER_BYTES)?;
    Ok(footing_of(&bytes, start))
}

/// The footer of 32 bytes `bytes`, which start at `start` in their file.
pub(crate) fn footing_of(bytes: &[u8], start: u64) -> Footing {
    let Ok(fixed) = <[u8; FOOTER_BYTES]>::try_from(bytes) else {
        return Footing::None;
    };
    match (Footer::read(&fixed), Footer::parse(&fixed)) {
        (Err(Refusal::PastEnd), Ok(footer)) if footer.offset < start => Footing::Valid(footer),
        (Err(Refusal::Version(version)), _) if version > 1 => Footing::Later,
        _ => Footing::None,
    }
}

/// A sealed segment, as its head and its trailer give it.
#[derive(Debug)]
pub(crate) struct SealedRead {
    pub(crate) entries: Vec<IndexEntry>,
    /// Its footer marks damaged bytes before the trailer.
    pub(crate) damaged: bool,
    /// The number of the first part of its trailer: each frame that the segment held had a lower
    /// number, also a frame that a redaction moved into a part of its own.
    pub(crate) next_frame: u32,
}

/// What the trailer of a segment with a valid footer gives.
#[derive(Debug)]
pub(crate) enum Trailing {
    /// Every part is valid, they follow each other up to the footer and hold together, and their
    /// first entry is the head of the file.
    Sealed(SealedRead),
    /// A part, or the head, is of a later version.
    Later,
    /// A part does not read, or the parts do not hold together.
    Broken,
}

/// The trailer of `reading` that `footer` names, and the head of `first`.
pub(crate) fn trailing(
    reading: &Reading,
    footer: Footer,
    first: First,
) -> Result<Trailing, SegmentError> {
    let end = reading.size() - FOOTER_BYTES as u64;
    let Ok(len) = usize::try_from(end - footer.offset) else {
        return Ok(Trailing::Broken);
    };
    let tail = reading.read(footer.offset, len)?;
    let mut parts = Vec::new();
    let mut unpacked: Vec<Vec<u8>> = Vec::new();
    let mut at = 0;
    let mut number: Option<u32> = None;
    for _ in 0..footer.parts {
        let mut body = Vec::new();
        match frame::read(
            &tail,
            at,
            Before {
                number,
                last_id: None,
            },
            &mut body,
        ) {
            Ok(Read::Valid {
                header,
                body: Body::TrailerPart(_),
            }) => {
                number = Some(header.number);
                at += header.frame_len();
                unpacked.push(body);
            }
            Ok(Read::Unsupported(_)) => return Ok(Trailing::Later),
            _ => return Ok(Trailing::Broken),
        }
    }
    if at != tail.len() {
        return Ok(Trailing::Broken);
    }
    let mut at = 0;
    for body in &unpacked {
        let header = match frame::Header::parse(&tail[at..]) {
            Ok(header) => header,
            Err(_) => return Ok(Trailing::Broken),
        };
        at += header.frame_len();
        match frame::decode_body(&header, body) {
            Ok(Body::TrailerPart(part)) => parts.push(part),
            _ => return Ok(Trailing::Broken),
        }
    }
    let Ok(trailer) = Trailer::join(&footer, parts) else {
        return Ok(Trailing::Broken);
    };
    let entries = trailer.entries;
    let first_part = frame::Header::parse(&tail).map(|header| header.number);
    let parts_follow = match (entries.last(), first_part) {
        (Some(last), Ok(part)) => part > last.number,
        _ => false,
    };
    let head_first = match (entries.first(), first) {
        (Some(entry), First::Head(_, length)) => {
            entry.kind == Kind::Head
                && entry.number == 0
                && entry.offset == 0
                && u64::from(entry.length) == length
        }
        (_, First::Later) => return Ok(Trailing::Later),
        // A head that does not read: the trailer still names the frames.
        (Some(entry), First::Nothing) => entry.kind == Kind::Head && entry.offset == 0,
        (None, _) => false,
    };
    match (parts_follow && head_first, first_part) {
        (true, Ok(next_frame)) => Ok(Trailing::Sealed(SealedRead {
            entries,
            damaged: footer.damaged,
            next_frame,
        })),
        _ => Ok(Trailing::Broken),
    }
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// At the end of the file, after a whole frame or damaged bytes.
    File,
    /// At a torn tail at this place: no intact frame starts after it.
    Torn(u64),
    /// At a frame of a later version at this place: the rest of the file stays as it is.
    Later(u64),
    /// Where the budget of the scan ran out: nothing past this place is known.
    Unknown(u64),
}

/// What a scan of a segment found.
#[derive(Debug)]
pub(crate) struct Scan {
    /// The entry of each valid frame that is no trailer part.
    pub(crate) entries: Vec<IndexEntry>,
    pub(crate) names: Names,
    pub(crate) rows: Rows,
    /// The number after the largest number of a valid frame, trailer parts too.
    pub(crate) next_frame: u32,
    /// The end of the last valid frame that is no trailer part.
    pub(crate) keep_end: u64,
    /// The end of the last valid frame.
    pub(crate) valid_end: u64,
    /// Where a trailer starts after the last valid frame that is no trailer part: a valid trailer
    /// part, or a frame that does not read whose envelope names that kind. The bytes from here on
    /// are a seal that a cut stopped, or a damaged trailer: no rows are lost in them.
    pub(crate) trailer_start: Option<u64>,
    /// Each valid gap frame, with its number.
    pub(crate) gaps: Vec<(u32, Gap)>,
    /// The largest first id of a valid start of a run.
    pub(crate) start_id: Option<u64>,
    /// Whether an intact frame was found: valid or of a later version.
    pub(crate) intact: bool,
    /// The damaged bytes between valid frames, from and to.
    pub(crate) damaged: Vec<(u64, u64)>,
    /// Whether the frames passed a bound of the index or of the dictionary, so no trailer of this
    /// build can hold them.
    pub(crate) past_bounds: bool,
    /// The number of the last valid frame of rows or of counts, also past the bounds of the index,
    /// where `entries` keep no more.
    pub(crate) last_input: Option<u32>,
    /// The latest time of a valid frame of rows, also past the bounds of the index.
    pub(crate) max_at: Option<i64>,
    pub(crate) end: End,
    /// Whether the file is a head that a cut stopped, by [`head_cut`].
    pub(crate) head_cut: bool,
}

/// Scan the frames of `file` from the first.
pub(crate) fn scan(file: &[u8]) -> Scan {
    let mut budget = Budget::of_file(file);
    let mut scan = Scan {
        entries: Vec::new(),
        names: Names::default(),
        rows: Rows::default(),
        next_frame: 0,
        keep_end: 0,
        valid_end: 0,
        trailer_start: None,
        gaps: Vec::new(),
        start_id: None,
        intact: false,
        damaged: Vec::new(),
        past_bounds: false,
        last_input: None,
        max_at: None,
        end: End::File,
        head_cut: head_cut(file),
    };
    let mut before = Before::default();
    let mut at = 0;
    while at < file.len() {
        let mut unpacked = Vec::new();
        match frame::state(file, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, body } => {
                scan.intact = true;
                before.number = Some(header.number);
                scan.next_frame = header.number.saturating_add(1);
                let end = (at + header.frame_len()) as u64;
                scan.valid_end = end;
                if header.kind == Kind::TrailerPart {
                    scan.trailer_start.get_or_insert(at as u64);
                } else {
                    scan.trailer_start = None;
                    scan.keep_end = end;
                    match &body {
                        Body::Gap(gap) => scan.gaps.push((header.number, *gap)),
                        Body::Start(begin) => {
                            scan.start_id = scan.start_id.max(Some(begin.first_id));
                        }
                        _ => {}
                    }
                    scan.add(entry(at as u64, &header, &body), &body);
                    if header.kind == Kind::Rows {
                        before.last_id = Some(header.last_id);
                    }
                }
                at += header.frame_len();
            }
            State::Unsupported(_) => {
                scan.intact = true;
                scan.end = End::Later(at as u64);
                return scan.finished();
            }
            State::Corrupt {
                after: After::Frame(next),
                ..
            } => {
                if names_a_part(&file[at..]) {
                    scan.trailer_start.get_or_insert(at as u64);
                }
                scan.damaged.push((at as u64, next as u64));
                at = next;
            }
            State::Corrupt {
                after: After::Unknown,
                ..
            } => {
                scan.end = End::Unknown(at as u64);
                return scan.finished();
            }
            State::TornTail
            | State::Corrupt {
                after: After::Nothing,
                ..
            } => {
                if names_a_part(&file[at..]) {
                    scan.trailer_start.get_or_insert(at as u64);
                }
                scan.end = End::Torn(at as u64);
                return scan.finished();
            }
        }
    }
    scan.finished()
}

/// The least and the most bytes of a frame of a head. The least is a head that packs well: a store
/// of one byte, and the numbers of one byte. The most is the raw form of the longest body, which
/// the packer takes where nothing packs: stores and numbers of the longest varints with no bytes
/// that repeat, so at least one of them packs to nothing smaller. The least bound is `Unknown`, of
/// its tag alone, and the most is an `Open` bound whose hour takes the longest varint.
fn head_bounds() -> (usize, usize) {
    static BOUNDS: OnceLock<(usize, usize)> = OnceLock::new();
    *BOUNDS.get_or_init(|| {
        let len = |store, segment, opened_at, bound| {
            let head = Head {
                store,
                segment,
                opened_at,
                bound,
            };
            frame::write(0, &Body::Head(head)).map_or(0, |frame| frame.len())
        };
        let least = [[0; 16], [0xff; 16]]
            .into_iter()
            .map(|store| len(store, 0, 0, HeadBound::Unknown))
            .min()
            .unwrap_or(0);
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let most = (0..64)
            .map(|_| {
                let mut store = [0; 16];
                for half in store.chunks_mut(8) {
                    half.copy_from_slice(&next().to_le_bytes());
                }
                // The top bit set gives a varint of 10 bytes, and so does a sign that is set.
                let segment = next() | 1 << 63;
                let opened_at = (next() | 1 << 63).cast_signed();
                // A magnitude of 2^62 and more, at the start of an hour, and negative: the zigzag
                // of the varint then passes 2^63, which takes 10 bytes.
                let far = (next() | 0b11 << 61) & !(1 << 63);
                let hour = (far - far % HOUR_MS.cast_unsigned())
                    .cast_signed()
                    .wrapping_neg();
                let bound = HeadBound::Open { hour, policy: true };
                len(store, segment, opened_at, bound)
            })
            .max()
            .unwrap_or(usize::MAX);
        (least, most)
    })
}

/// The least bytes of a frame of a head.
pub(crate) fn min_head_len() -> usize {
    head_bounds().0
}

/// The most bytes of a frame of a head, `MAX_HEAD_LEN`.
pub(crate) fn max_head_len() -> usize {
    head_bounds().1
}

/// Whether `file` is a head that a cut stopped, which held no input: shorter than the least frame
/// of a head, or no longer than the largest one with only zeros or a first frame that runs past
/// the end. A cut can leave the size of a head write on the disk with none of its bytes, so a
/// file of zeros within that bound is a cut. A longer file that does not read is no cut, as a
/// head never runs past [`max_head_len`].
pub(crate) fn head_cut(file: &[u8]) -> bool {
    if file.len() < min_head_len() {
        return true;
    }
    if file.len() > max_head_len() {
        return false;
    }
    if file.iter().all(|byte| *byte == 0) {
        return true;
    }
    let mut unpacked = Vec::new();
    matches!(
        frame::read(file, 0, Before::default(), &mut unpacked),
        Err(Refusal::PastEnd)
    )
}

/// Whether the bytes at the start of `rest` begin a trailer part: the magic of the log and the
/// kind of a part, whatever follows, as a write of a trailer cut short leaves them.
fn names_a_part(rest: &[u8]) -> bool {
    rest.get(..6).is_some_and(|start| {
        start[..4] == Magic::Log.bytes() && start[4..6] == Kind::TrailerPart.code().to_le_bytes()
    })
}

impl Scan {
    /// The scan with no damage past the start of its trailer, whose bytes hold no rows.
    fn finished(mut self) -> Self {
        if let Some(start) = self.trailer_start {
            self.damaged.retain(|(from, _)| *from < start);
        }
        self
    }

    /// Whether the scan ended at a torn tail of rows: torn bytes that no trailer holds.
    pub(crate) fn torn_rows(&self) -> Option<u64> {
        match (self.end, self.trailer_start) {
            (End::Torn(at), None) => Some(at),
            _ => None,
        }
    }

    /// The scan of a file whose footer `footer` reads. A seal syncs every frame before a byte of
    /// its trailer, so the bytes after the last valid frame that is no trailer part are the trailer,
    /// or damage that came after the seal, and never a torn tail. The trailer starts where the
    /// footer says, where that place is past those frames, and the bytes before it are damaged and
    /// stay. Where the footer names a place before them, the trailer starts at the end of the
    /// frames if a trailer part starts there, and else the bytes up to the footer are damaged.
    pub(crate) fn sealed_by(&mut self, footer: Footer, file: &[u8]) {
        let footer_at = file.len().saturating_sub(FOOTER_BYTES) as u64;
        let frames_end = self.keep_end;
        let rest = usize::try_from(frames_end)
            .ok()
            .and_then(|at| file.get(at..))
            .unwrap_or_default();
        let start = if (frames_end..footer_at).contains(&footer.offset) {
            footer.offset
        } else if frames_end >= footer_at || names_a_part(rest) {
            frames_end
        } else {
            footer_at
        };
        self.damaged.retain(|(from, _)| *from < frames_end);
        if start > frames_end {
            self.damaged.push((frames_end, start));
        }
        self.trailer_start = Some(start);
        if let End::Torn(_) = self.end {
            self.end = End::File;
        }
    }

    /// The end of the bytes that a reseal keeps: up to the trailer that a cut stopped, else up to
    /// the end of the last valid frame that is no trailer part.
    pub(crate) fn kept_end(&self) -> u64 {
        self.trailer_start.unwrap_or(self.keep_end)
    }

    /// Count a valid frame into the scan, within the bounds of a trailer. Past them, the scan
    /// still reads the frames, and keeps no more.
    fn add(&mut self, entry: IndexEntry, body: &Body<'_>) {
        if matches!(entry.kind, Kind::Rows | Kind::Counts) {
            self.last_input = self.last_input.max(Some(entry.number));
        }
        if entry.kind == Kind::Rows {
            self.max_at = self.max_at.max(Some(entry.max_at));
        }
        if self.entries.len() >= MAX_ENTRIES {
            self.past_bounds = true;
            return;
        }
        if let Body::Rows(rows) = body {
            for name in rows.iter().filter_map(|row| row.name) {
                if !self.names.try_add(name) {
                    self.past_bounds = true;
                }
            }
            self.rows.span = Some(match self.rows.span {
                None => (entry.min_at, entry.max_at),
                Some((least, most)) => (least.min(entry.min_at), most.max(entry.max_at)),
            });
            self.rows.last_id = Some(entry.last_id);
        }
        self.entries.push(entry);
    }
}

/// Each valid gap frame among the frames `entries` of `reading`, with its number.
pub(crate) fn gaps(
    reading: &Reading,
    entries: &[IndexEntry],
) -> Result<Vec<(u32, Gap)>, SegmentError> {
    let mut found = Vec::new();
    for entry in entries.iter().filter(|entry| entry.kind == Kind::Gap) {
        let inside = entry
            .offset
            .checked_add(entry.length.into())
            .is_some_and(|end| end <= reading.size());
        if !inside {
            continue;
        }
        let bytes = reading.read(entry.offset, entry.length as usize)?;
        let mut unpacked = Vec::new();
        if let Ok(Read::Valid {
            body: Body::Gap(gap),
            ..
        }) = frame::read(&bytes, 0, Before::default(), &mut unpacked)
        {
            found.push((entry.number, gap));
        }
    }
    Ok(found)
}

/// Whether `gap` is a gap of a panic of the flow: drops of an unknown count. Only a panic writes
/// one.
pub(crate) fn of_a_panic(gap: &Gap) -> bool {
    gap.cause == GapCause::Dropped && gap.rows.is_none()
}

/// The gap of a panic after `first`, the first gap of the panic, to `now`. It begins where `first`
/// ends, so a start knows that it closes `first`.
pub(crate) fn after_panic(first: &Gap, now: i64) -> Gap {
    Gap {
        from_at: first.to_at,
        to_at: first.to_at.max(now),
        rows: None,
        cause: GapCause::Dropped,
    }
}

/// The first gap of a panic that no second gap closed, of `gaps` in the order of their segments
/// and of their frames. A first gap stays open until a later gap of a panic begins where it ends,
/// its second gap. A gap of a panic that ends before it, of a loss before the first gap, leaves it
/// open. So a pair whose gaps are in two segments closes, and the times of an earlier pair close
/// no later first gap.
pub(crate) fn open_panic<'g>(gaps: impl IntoIterator<Item = &'g Gap>) -> Option<Gap> {
    let mut open: Option<Gap> = None;
    for gap in gaps.into_iter().filter(|gap| of_a_panic(gap)) {
        open = match open {
            None => Some(*gap),
            Some(first) if gap.from_at == first.to_at => None,
            Some(first) => Some(first),
        };
    }
    open
}

/// The largest number of a gap of the cause `Lost` among `gaps`: a gap that a start wrote for the
/// frames that a seal counted and the log no longer holds.
pub(crate) fn lost_gap(gaps: &[(u32, Gap)]) -> Option<u32> {
    gaps.iter()
        .filter(|(_, gap)| gap.cause == GapCause::Lost)
        .map(|(number, _)| *number)
        .max()
}

/// The largest first id of a valid start of a run among the frames `entries` of `reading`.
pub(crate) fn start_id(
    reading: &Reading,
    entries: &[IndexEntry],
) -> Result<Option<u64>, SegmentError> {
    let mut found = None;
    for entry in entries.iter().filter(|entry| entry.kind == Kind::Start) {
        let inside = entry
            .offset
            .checked_add(entry.length.into())
            .is_some_and(|end| end <= reading.size());
        if !inside {
            continue;
        }
        let bytes = reading.read(entry.offset, entry.length as usize)?;
        let mut unpacked = Vec::new();
        if let Ok(Read::Valid {
            body: Body::Start(begin),
            ..
        }) = frame::read(&bytes, 0, Before::default(), &mut unpacked)
        {
            found = found.max(Some(begin.first_id));
        }
    }
    Ok(found)
}
