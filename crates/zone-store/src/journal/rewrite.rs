//! The file side of the prune of a journal: the copy of the frames past the new base to
//! `updates.jnl.prune`, the rounds that catch up with the frames that land meanwhile, and the
//! rename over `updates.jnl`.
//!
//! The copy runs outside the lock of the applier, and the caller takes the lock for the last
//! catch-up and the rename alone. It reads the journal a frame at a time with
//! [`zone::journal::Frames`], with one frame in memory, and writes each frame as the file holds it:
//! a frame holds the checksum of its own octets, so the frames past the new base read under the new
//! header, whose base checksum is the checksum of the frame at the new base. The copy stops at the
//! end that the zone served when the prune planned it, and syncs once. A catch-up measures the
//! file first and reads the frames up to that measure alone, so a frame that lands meanwhile is the
//! next round's. Its append reads that range again, and no more. The copy keeps the history of the
//! new journal as it writes, and no list of its frames. The ledger and the head of the zone are the
//! caller's. A copy that is dropped before its rename deletes its file.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zone::ZoneId;
use zone::journal::{Frames, Header, HeaderReadError, Stop};

use super::{
    FILE, JournalFileError, Lasting, file_mode, held, history_start, history_step, io, offset,
    reader_held, sync_directory,
};

/// The name of the copy of a prune, in the directory of its zone. It is not `updates.jnl.new`, so
/// the finisher of a replacement of a journal never takes it.
pub const PRUNED: &str = "updates.jnl.prune";

/// The most frames past the end of a copy that the last step appends under the lock of the applier.
/// A starting value, which the build can move.
pub const DELTA_FRAMES: u64 = 256;

/// The most octets past the end of a copy that the last step appends under the lock of the applier.
/// A starting value, which the build can move.
pub const DELTA_OCTETS: u64 = 1024 * 1024;

/// The octets of a checksum at the end of each frame.
const CHECKSUM: u64 = 32;

/// The end of the journal that the zone served when the prune planned it, which the copy reaches
/// and does not pass: the sequence of its last frame, and the history of the journal up to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    pub sequence: u64,
    pub history: [u8; 32],
}

/// The copy of a prune: `updates.jnl.prune` with the new header and the frames past the new base
/// up to a whole end of the journal it prunes.
#[derive(Debug)]
pub struct Copy {
    zone: ZoneId,
    /// The id of the journal, which the copy keeps.
    journal: [u8; 16],
    /// The new header.
    header: Header,
    /// The sequence and the checksum of the last frame copied, or of the new base.
    end: (u64, [u8; 32]),
    /// The octets of the old file up to the end of that frame.
    end_offset: u64,
    /// The history of the new journal up to that frame.
    history: [u8; 32],
    /// The journal it prunes, for the words of an error, and the directory of the zones, which
    /// each held open of it starts from.
    old: PathBuf,
    zones: PathBuf,
    file: File,
    path: PathBuf,
    /// Whether the copy took the place of the journal, so its drop keeps the file.
    renamed: bool,
    /// What the last check of the copy read of its file, and how many checks ran.
    checked: Option<Checked>,
    checks: usize,
}

/// What the check of a copy read again of its own file ([`Copy::check`]): the octets up to the end
/// of the last frame, and the identity of the file. The rename keeps both, so the check after the
/// rename compares them alone ([`check_renamed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    octets: u64,
    sequence: u64,
    history: [u8; 32],
    file: (u64, u64),
}

/// The frames of the journal past the end of a copy, up to the length that its file had when they
/// were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    /// How many whole frames follow the end of the copy.
    pub frames: u64,
    /// Their octets.
    pub octets: u64,
    /// The sequence and the checksum of the last of them, or the end of the copy where none.
    end: (u64, [u8; 32]),
    /// The octets of the old file up to the end of the last of them.
    end_offset: u64,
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

/// Delete a stray `updates.jnl.prune` of zone `zone`, as the start and each prune do: a prune that
/// failed, or a crash, left it, and no writer reads it as a journal. It never touches the
/// `updates.jnl.new` of a replacement of a journal.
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
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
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

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by a test to make the file side of the next prune of this thread fail at one step.
    pub static FAIL_AT: std::cell::Cell<Option<Fail>> = const { std::cell::Cell::new(None) };
    /// Set by a test to run once in the middle of the next copy of this thread, after it read the
    /// journal, as a copy that takes long.
    pub static DURING_COPY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Set by a test to run once in the next delta of this thread, after it measured the file.
    pub(crate) static DURING_DELTA: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// How many copies this thread began, for a test that counts the reads of a journal.
    pub static MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Set by a test to run once on the renamed journal, before the check of it reads it.
    pub static AFTER_RENAME: std::cell::RefCell<Option<OnFile>> =
        const { std::cell::RefCell::new(None) };
    /// Set by a test to run once on the renamed journal, after the check of it opened it and before
    /// it looks at the open file and at the name.
    pub static AFTER_RENAMED_OPEN: std::cell::RefCell<Option<OnFile>> =
        const { std::cell::RefCell::new(None) };
    /// Set by a test to run once on the copy, before the check of the copy with this index reads
    /// it: 0 for the first check, which reads it whole.
    pub static BEFORE_CHECK: std::cell::RefCell<Option<(usize, OnFile)>> =
        const { std::cell::RefCell::new(None) };
    /// Whether this thread holds the lock of the applier for a prune now, which the prune sets.
    pub static LOCKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The octets of frames that the readers of this file read while this thread held the lock
    /// of the applier for a prune: the delta, the append and the check of the copy.
    pub static READ_UNDER_LOCK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

// A build without debug assertions holds no hook above. A twin of its name makes such a build
// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
thread_local! {
    #[allow(dead_code)]
    static FAIL_AT: () = const {};
    #[allow(dead_code)]
    static DURING_COPY: () = const {};
    #[allow(dead_code)]
    static DURING_DELTA: () = const {};
    #[allow(dead_code)]
    static MADE: () = const {};
    #[allow(dead_code)]
    static AFTER_RENAME: () = const {};
    #[allow(dead_code)]
    static AFTER_RENAMED_OPEN: () = const {};
    #[allow(dead_code)]
    static BEFORE_CHECK: () = const {};
    #[allow(dead_code)]
    static LOCKED: () = const {};
    #[allow(dead_code)]
    static READ_UNDER_LOCK: () = const {};
}

/// Count `octets` of frames read, where the lock of the applier is held, for a test.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn note_read(octets: u64) {
    if LOCKED.with(std::cell::Cell::get) {
        READ_UNDER_LOCK.with(|read| read.set(read.get() + octets));
    }
}

/// What a test runs on a file of a prune, at its path.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub type OnFile = Box<dyn FnOnce(&Path)>;

/// Whether a test asked step `step` to fail, which takes the request.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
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
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn test_failure(path: &Path, doing: &'static str) -> JournalFileError {
    io(
        path,
        doing,
        std::io::Error::other("a step that fails for a test"),
    )
}

impl Copy {
    /// Copy the journal `journal` of zone `zone` to `updates.jnl.prune` with the header base
    /// `base`, up to the end `served` that the zone served: the header with `base` and the
    /// checksum of frame `base`, then each frame past it to that end, then one sync of the file and
    /// of the directory. A stray copy is deleted first. The file must hold `journal`, frame `base`
    /// past its header base, and the end with its history, or the journal changed, which is
    /// [`JournalFileError::Changed`]. A damaged frame before the end is
    /// [`JournalFileError::Damaged`].
    pub fn make(
        zones: &Path,
        zone: &ZoneId,
        journal: [u8; 16],
        base: u64,
        served: Served,
    ) -> Result<Self, JournalFileError> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        MADE.with(|made| made.set(made.get() + 1));
        let directory = zones.join(zone.as_str());
        let old = directory.join(FILE);
        // Held, with no link followed and only where it is a regular file, as each read of the
        // journal below, so nothing at its place makes the prune wait.
        let mut source = BufReader::new(reader_held(zones, zone)?);
        let header = Header::read_from(&mut source).map_err(|error| match error {
            HeaderReadError::Io(source) => io(&old, "read the journal", source),
            HeaderReadError::Header(source) => JournalFileError::Header {
                path: old.clone(),
                source,
            },
        })?;
        if header.zone != *zone {
            return Err(JournalFileError::OtherZone {
                path: old,
                expected: zone.clone(),
                found: header.zone,
            });
        }
        if header.id.octets() != journal {
            return Err(changed(&old, "holds another journal"));
        }
        if base <= header.base || served.sequence < base {
            return Err(changed(&old, "holds no whole frame at the new base"));
        }
        let mut frames = Frames::new(source, offset(Header::OCTETS), header.base);
        // The frames up to the new base are read and checked, and not copied.
        let mut history = history_start(&header);
        let base_checksum = loop {
            let Some(frame) = frames.next_frame().map_err(|source| read(&old, source))? else {
                return Err(ended(&old, &frames));
            };
            history = history_step(history, frame.sequence, &frame.checksum);
            if frame.sequence == base {
                break frame.checksum;
            }
        };
        let header = Header {
            base,
            base_checksum,
            ..header
        };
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
            end: (base, base_checksum),
            end_offset: frames.offset(),
            history: history_start(&header),
            header,
            old,
            zones: zones.to_path_buf(),
            file,
            path,
            renamed: false,
            checked: None,
            checks: 0,
        };
        file_mode(&copy.file, &copy.path)?;
        let written = |source| io(&copy.path, "write the copy of a prune", source);
        let mut out = BufWriter::new(&copy.file);
        let mut head = Vec::new();
        copy.header.write(&mut head);
        out.write_all(&head).map_err(written)?;
        while copy.end.0 < served.sequence {
            let Some(frame) = frames
                .next_frame()
                .map_err(|source| read(&copy.old, source))?
            else {
                return Err(ended(&copy.old, &frames));
            };
            let sequence = frame.sequence;
            out.write_all(frame.octets).map_err(written)?;
            history = history_step(history, sequence, &frame.checksum);
            copy.history = history_step(copy.history, sequence, &frame.checksum);
            copy.end = (sequence, frame.checksum);
            copy.end_offset = frames.offset();
        }
        if history != served.history {
            return Err(lasting(&copy.old, copy.end_offset, Lasting::OtherHistory));
        }
        out.flush().map_err(written)?;
        drop(out);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(during) = DURING_COPY.with(|hook| hook.borrow_mut().take()) {
            during();
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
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

    /// The sequence of the last frame copied.
    pub fn end(&self) -> u64 {
        self.end.0
    }

    /// The history of the new journal up to the last frame copied.
    pub fn history(&self) -> [u8; 32] {
        self.history
    }

    /// The frames that the journal holds past the end of the copy now, up to the length that the
    /// file has when it is measured. It reads the header of the journal, the checksum of the last
    /// frame copied and the frames past it, and no more. The journal must still be `journal` of
    /// its zone, and hold that frame with its checksum, or it changed, which is
    /// [`JournalFileError::Changed`]. A short frame after the new frames is no part of them, and a
    /// damaged one is [`JournalFileError::Damaged`].
    pub fn delta(&self) -> Result<Delta, JournalFileError> {
        match self.delta_within(u64::MAX)? {
            Some(delta) => Ok(delta),
            None => Err(changed(&self.old, "holds more octets than a file can")),
        }
    }

    /// [`Copy::delta`], or `None` where the file holds more than `most` octets past the end of the
    /// copy when it is measured, before any frame of them is read. Under the lock of the applier,
    /// the prune asks for [`DELTA_OCTETS`] at most, so its last hold parses no more. Review found
    /// the last hold parsing a tail of any length before it checked the bound.
    pub fn delta_within(&self, most: u64) -> Result<Option<Delta>, JournalFileError> {
        let old = &self.old;
        let mut file = reader_held(&self.zones, &self.zone)?;
        let ceiling = file
            .metadata()
            .map_err(|source| io(old, "measure the journal", source))?
            .len();
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(during) = DURING_DELTA.with(|hook| hook.borrow_mut().take()) {
            during();
        }
        match Header::read_from(&mut file) {
            Ok(header) if header.id.octets() == self.journal && header.zone == self.zone => {}
            Ok(_) => return Err(changed(old, "holds another journal")),
            Err(_) => return Err(changed(old, "has a header that changed under the prune")),
        }
        let mut last = [0; CHECKSUM as usize];
        let holds_end = self.end_offset >= offset(Header::OCTETS) + CHECKSUM
            && self.end_offset <= ceiling
            && file
                .seek(SeekFrom::Start(self.end_offset - CHECKSUM))
                .and_then(|_| file.read_exact(&mut last))
                .is_ok()
            && last == self.end.1;
        if !holds_end {
            return Err(changed(old, "no longer holds the end of the copy"));
        }
        if ceiling - self.end_offset > most {
            return Ok(None);
        }
        let mut frames =
            Frames::new(BufReader::new(file), self.end_offset, self.end.0).with_ceiling(ceiling);
        let (mut count, mut end) = (0, self.end);
        while let Some(frame) = frames.next_frame().map_err(|source| read(old, source))? {
            count += 1;
            end = (frame.sequence, frame.checksum);
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        note_read(frames.offset() - self.end_offset);
        if let Some(Stop::Damaged(why)) = frames.stopped() {
            return Err(damaged(old, frames.offset(), why));
        }
        Ok(Some(Delta {
            frames: count,
            octets: frames.offset() - self.end_offset,
            end,
            end_offset: frames.offset(),
        }))
    }

    /// Append `delta` to the copy, with no sync: the copy then ends where the journal ended when
    /// `delta` was measured. For a round outside the lock, and for the last step under it. It reads
    /// the range of `delta` again, and that range must hold the frames that `delta` counted, or
    /// the journal changed. After an error the copy is of no use, and its drop deletes it.
    pub fn append(&mut self, delta: &Delta) -> Result<(), JournalFileError> {
        if delta.frames == 0 {
            return Ok(());
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if fails(Fail::Append) {
            return Err(test_failure(&self.path, "append to the copy of a prune"));
        }
        let old = &self.old;
        let mut file = reader_held(&self.zones, &self.zone)?;
        file.seek(SeekFrom::Start(self.end_offset))
            .map_err(|source| read(old, source))?;
        let mut frames = Frames::new(BufReader::new(file), self.end_offset, self.end.0)
            .with_ceiling(delta.end_offset);
        let written = |source| io(&self.path, "append to the copy of a prune", source);
        (&self.file).seek(SeekFrom::End(0)).map_err(written)?;
        let mut out = BufWriter::new(&self.file);
        let (mut end, mut history) = (self.end, self.history);
        while let Some(frame) = frames.next_frame().map_err(|source| read(old, source))? {
            out.write_all(frame.octets).map_err(written)?;
            history = history_step(history, frame.sequence, &frame.checksum);
            end = (frame.sequence, frame.checksum);
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        note_read(frames.offset() - self.end_offset);
        if let Some(Stop::Damaged(why)) = frames.stopped() {
            return Err(damaged(old, frames.offset(), why));
        }
        if (end, frames.offset()) != (delta.end, delta.end_offset) {
            return Err(changed(
                old,
                "changed between the measure of a delta and its append",
            ));
        }
        out.flush().map_err(written)?;
        drop(out);
        (self.end, self.end_offset, self.history) = (end, delta.end_offset, history);
        Ok(())
    }

    /// Read the copy again from its own file, and hold it to what the copy wrote: the header, then
    /// each frame to the end of the copy with the history that the copy kept, and nothing after.
    /// The first check reads the file whole, after a call of `whole`, and the caller runs it
    /// outside the lock of the applier. A check after an append reads only the frames past the
    /// last check, so the check under the lock reads the last delta and no more. Each check opens
    /// the copy by its name, held, so a link, a named pipe or a socket swapped in there is refused
    /// in its words, and nothing there makes the check wait; its descriptor must then be the file
    /// that the copy wrote. A file that does not read so is an error, and the drop of the copy
    /// deletes it.
    pub fn check(&mut self, whole: impl FnOnce()) -> Result<Checked, JournalFileError> {
        let path = &self.path;
        let unlike = |what: &str| {
            io(
                path,
                "read the copy of a prune again",
                std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string()),
            )
        };
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(before) = BEFORE_CHECK.with(|hook| {
            let mut hook = hook.borrow_mut();
            match hook.as_ref() {
                Some((at, _)) if *at == self.checks => hook.take().map(|(_, before)| before),
                _ => None,
            }
        }) {
            before(path);
        }
        self.checks += 1;
        let identity = identity(
            &self
                .file
                .metadata()
                .map_err(|source| io(path, "measure the copy of a prune", source))?,
        );
        let mut file = match held::reader(&self.zones, &self.zone, held::Name::Prune) {
            Ok(Some(copy)) => copy.into_file(),
            Ok(None) => {
                let gone = std::io::Error::from(std::io::ErrorKind::NotFound);
                return Err(io(path, "open the copy of a prune", gone));
            }
            Err(held::Unread::Io { source, .. }) => {
                return Err(io(path, "open the copy of a prune", source));
            }
            Err(unread) => return Err(JournalFileError::Place { unread }),
        };
        let from = match self.checked {
            None => {
                whole();
                None
            }
            Some(checked) => {
                file.seek(SeekFrom::Start(checked.octets))
                    .map_err(|source| io(path, "read the copy of a prune again", source))?;
                Some(checked)
            }
        };
        let opened = file
            .metadata()
            .map_err(|source| io(path, "measure the copy of a prune", source))?;
        if self::identity(&opened) != identity {
            return Err(unlike("is another file than the copy"));
        }
        let mut source = BufReader::new(file);
        let (start, mut at) = match from {
            Some(checked) => (checked.octets, (checked.sequence, checked.history)),
            None => {
                match Header::read_from(&mut source) {
                    Ok(read) if read == self.header => {}
                    _ => return Err(unlike("holds another header than the copy wrote")),
                }
                let start = (self.header.base, history_start(&self.header));
                (offset(Header::OCTETS), start)
            }
        };
        let mut frames = Frames::new(source, start, at.0);
        while let Some(frame) = frames
            .next_frame()
            .map_err(|source| io(path, "read the copy of a prune again", source))?
        {
            let sequence = frame.sequence;
            at = (sequence, history_step(at.1, sequence, &frame.checksum));
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        note_read(frames.offset() - start);
        if frames.stopped() != Some(Stop::Whole) || at != (self.end.0, self.history) {
            return Err(unlike("does not read as the copy wrote it"));
        }
        let checked = Checked {
            octets: frames.offset(),
            sequence: at.0,
            history: at.1,
            file: identity,
        };
        self.checked = Some(checked);
        Ok(checked)
    }

    /// Sync the copy and the directory, and rename it over `updates.jnl`, then sync the directory
    /// again. An error before the rename deletes the copy and keeps the journal. After the rename
    /// the copy is the journal, and a failed sync is [`Renamed::Unsynced`].
    pub fn rename(mut self, zones: &Path) -> Result<Renamed, JournalFileError> {
        let directory = zones.join(self.zone.as_str());
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if fails(Fail::SyncBeforeRename) {
            return Err(test_failure(&self.path, "sync the copy of a prune"));
        }
        self.file
            .sync_all()
            .map_err(|source| io(&self.path, "sync the copy of a prune", source))?;
        sync_directory(&directory)?;
        let journal = directory.join(FILE);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if fails(Fail::Rename) {
            return Err(test_failure(&journal, "rename the copy of a prune"));
        }
        std::fs::rename(&self.path, &journal)
            .map_err(|source| io(&journal, "rename the copy of a prune", source))?;
        self.renamed = true;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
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

/// Check that `updates.jnl` of zone `zone` is the copy that a prune renamed over it, as its last
/// check `checked` read it: the same file, with the length of that check, and the header `header`.
/// It reads the header alone, so the last hold of the lock of the applier stays bounded by the last
/// delta. [`Copy::check`] read the frames of the same file before. Another file, another length or
/// another header changed. The journal opens held, so a link, a named pipe or a socket at its
/// place is refused at the open, and nothing there makes the check wait. Last, the name, read with
/// no link followed, must still give the file that the check opened, so a rename of another file
/// over the name after the open, or a link in place of it, changed too, on a Unix target. Review
/// found the open file checked and the name never looked at again.
pub fn check_renamed(
    zones: &Path,
    zone: &ZoneId,
    header: &Header,
    checked: Checked,
) -> Result<(), JournalFileError> {
    let path = zones.join(zone.as_str()).join(FILE);
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    if let Some(after) = AFTER_RENAME.with(|hook| hook.borrow_mut().take()) {
        after(&path);
    }
    let mut file = reader_held(zones, zone)?;
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    if let Some(after) = AFTER_RENAMED_OPEN.with(|hook| hook.borrow_mut().take()) {
        after(&path);
    }
    let metadata = file
        .metadata()
        .map_err(|source| io(&path, "measure the journal", source))?;
    if identity(&metadata) != checked.file || metadata.len() != checked.octets {
        return Err(changed(&path, "is not the copy that the prune read again"));
    }
    match Header::read_from(&mut file) {
        Ok(read) if read == *header => {}
        Ok(_) | Err(HeaderReadError::Header(_)) => {
            return Err(changed(&path, "holds another header after the rename"));
        }
        Err(HeaderReadError::Io(source)) => return Err(read(&path, source)),
    }
    // The name last. Only a Unix target gives a file a device and an inode here, so the compare of
    // the two holds there alone, and a link is refused on every target. A check that fails closed
    // elsewhere would stop every zone at each prune, because a failed check stops the zone.
    let named = std::fs::symlink_metadata(&path)
        .map_err(|source| io(&path, "look at the name of the journal", source))?;
    if !named.file_type().is_file() || identity(&named) != identity(&metadata) {
        return Err(changed(
            &path,
            "names another file than the copy that the check opened, or a link",
        ));
    }
    Ok(())
}

/// The device and the inode of a file, which a rename keeps. A target other than Unix gives
/// `(0, 0)` for every file, so a compare of two of them says nothing there.
fn identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), metadata.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        (0, 0)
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

/// Why the journal at `path` gave the copy no frame that it needs: a damaged frame where `frames`
/// stopped, or an end before the end that the zone serves.
fn ended<R: Read>(path: &Path, frames: &Frames<R>) -> JournalFileError {
    match frames.stopped() {
        Some(Stop::Damaged(why)) => damaged(path, frames.offset(), why),
        _ => lasting(path, frames.offset(), Lasting::EndsEarly),
    }
}

/// A read of the journal at `path` that failed.
fn read(path: &Path, source: std::io::Error) -> JournalFileError {
    io(path, "read the journal", source)
}

/// The refusal of a copy whose journal changed or does not hold what it needs.
fn changed(path: &Path, what: &str) -> JournalFileError {
    JournalFileError::Changed {
        path: path.to_path_buf(),
        what: what.to_string(),
    }
}

/// The refusal of a copy that found a damaged frame at `offset`.
fn damaged(path: &Path, offset: u64, why: zone::journal::Damage) -> JournalFileError {
    lasting(path, offset, Lasting::Frame(why))
}

/// The refusal of a copy that found at `offset` what lasts in the journal.
fn lasting(path: &Path, offset: u64, why: Lasting) -> JournalFileError {
    JournalFileError::Damaged {
        path: path.to_path_buf(),
        offset,
        why,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::journal::Journal;
    use zone::journal::{Damage, End, JournalId, Kind, Transaction};

    fn zone() -> ZoneId {
        ZoneId::new("example-test").unwrap()
    }

    fn transaction(sequence: u64) -> Transaction {
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: dns_proto::Serial::new(u32::try_from(sequence).unwrap()),
            serial_after: dns_proto::Serial::new(u32::try_from(sequence).unwrap() + 1),
            time: sequence,
            command: [u8::try_from(sequence % 256).unwrap(); 16],
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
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

    fn path(zones: &Path) -> PathBuf {
        zones.join("example-test").join(FILE)
    }

    fn reading(zones: &Path) -> zone::journal::Reading {
        zone::journal::read(&std::fs::read(path(zones)).unwrap()).unwrap()
    }

    /// The end of the journal at frame `sequence` with its history, from a reading of it whole.
    fn served(zones: &Path, sequence: u64) -> Served {
        let reading = reading(zones);
        let history = reading
            .transactions
            .iter()
            .take_while(|(transaction, _)| transaction.sequence <= sequence)
            .fold(history_start(&reading.header), |history, (at, checksum)| {
                history_step(history, at.sequence, checksum)
            });
        Served { sequence, history }
    }

    fn pruned(zones: &Path) -> PathBuf {
        zones.join("example-test").join(PRUNED)
    }

    /// A copy to base 3 of a journal that the zone serves to 6 holds the frames past 3, byte for
    /// byte, under a header whose base is 3 with the checksum of frame 3. The frames that land
    /// after the copy come with the last step, and the renamed file reads as the journal pruned,
    /// with the same id. The history of the copy is the history of the renamed file.
    #[test]
    fn a_prune_keeps_every_frame_past_its_base() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, mut journal) = journal_of(&zones, 6);
        let before = reading(&zones);
        let mut copy = Copy::make(&zones, &zone(), id, 3, served(&zones, 6)).unwrap();
        assert_eq!((copy.base(), copy.end()), (3, 6));
        assert_eq!(copy.base_checksum(), before.transactions[2].1);
        journal.append(&transaction(7)).unwrap();
        let delta = copy.delta().unwrap();
        assert_eq!(delta.frames, 1);
        assert!(delta.bounded());
        copy.append(&delta).unwrap();
        let after = reading(&zones);
        assert_eq!((copy.header().base, copy.end()), (3, 7));
        let history = copy.history();
        assert!(matches!(copy.rename(&zones).unwrap(), Renamed::Committed));
        let renamed = reading(&zones);
        assert_eq!(renamed.header.id.octets(), id);
        assert_eq!(
            (renamed.header.base, renamed.header.base_checksum),
            (3, before.transactions[2].1)
        );
        assert_eq!(renamed.end, End::Whole);
        assert_eq!(renamed.transactions[..], after.transactions[3..]);
        assert_eq!(history, served(&zones, 7).history);
        assert!(!pruned(&zones).exists());
    }

    /// The copy stops at the end that the zone serves, though the file holds more, and those
    /// frames come with a delta. A file of the same journal that ends before that end, cut
    /// between frames or inside one, or that holds another history at it, lasts as damage at the
    /// offset where it ends or at the end. A damaged frame before it is damage at its offset. A
    /// journal of another zone with the same id is refused as such.
    #[test]
    fn a_copy_reaches_the_end_that_the_zone_serves_and_no_more() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, _journal) = journal_of(&zones, 6);
        let whole = std::fs::read(path(&zones)).unwrap();
        let mut copy = Copy::make(&zones, &zone(), id, 2, served(&zones, 4)).unwrap();
        assert_eq!(copy.end(), 4);
        assert_eq!(copy.history(), {
            let header = Header {
                base: 2,
                base_checksum: copy.base_checksum(),
                ..reading(&zones).header
            };
            let pairs = &reading(&zones).transactions[2..4];
            pairs
                .iter()
                .fold(history_start(&header), |history, (at, sum)| {
                    history_step(history, at.sequence, sum)
                })
        });
        let delta = copy.delta().unwrap();
        assert_eq!(delta.frames, 2);
        copy.append(&delta).unwrap();
        assert_eq!(copy.end(), 6);
        drop(copy);

        let ends: Vec<usize> = {
            let mut ends = vec![Header::OCTETS];
            for (transaction, _) in &reading(&zones).transactions {
                let mut written = Vec::new();
                transaction.write(&mut written).unwrap();
                ends.push(ends.last().unwrap() + written.len());
            }
            ends
        };
        let served6 = served(&zones, 6);
        let refusal = |bytes: &[u8], served: Served| {
            std::fs::write(path(&zones), bytes).unwrap();
            let refused = Copy::make(&zones, &zone(), id, 2, served).unwrap_err();
            std::fs::write(path(&zones), &whole).unwrap();
            assert!(!pruned(&zones).exists());
            refused
        };
        let at = |end: usize| u64::try_from(end).unwrap();
        for cut in [ends[5], ends[5] + 9] {
            let refused = refusal(&whole[..cut], served6);
            assert!(
                matches!(refused, JournalFileError::Damaged { offset, why: Lasting::EndsEarly, .. } if offset == at(ends[5])),
                "{refused}"
            );
        }
        let other = Served {
            history: [1; 32],
            ..served6
        };
        let refused = refusal(&whole, other);
        assert!(
            matches!(refused, JournalFileError::Damaged { offset, why: Lasting::OtherHistory, .. } if offset == at(ends[6])),
            "{refused}"
        );
        let mut flipped = whole.clone();
        flipped[ends[4] + 20] ^= 1;
        let refused = refusal(&flipped, served6);
        let at = u64::try_from(ends[4]).unwrap();
        assert!(
            matches!(refused, JournalFileError::Damaged { offset, why: Lasting::Frame(Damage::Checksum), .. } if offset == at),
            "{refused}"
        );

        let mut elsewhere = Vec::new();
        Header {
            zone: ZoneId::new("other-test").unwrap(),
            ..reading(&zones).header
        }
        .write(&mut elsewhere);
        elsewhere.extend_from_slice(&whole[Header::OCTETS..]);
        let refused = refusal(&elsewhere, served6);
        assert!(
            matches!(refused, JournalFileError::OtherZone { .. }),
            "{refused}"
        );
        let refused = refusal(&whole[..Header::OCTETS - 1], served6);
        assert!(
            matches!(refused, JournalFileError::Header { .. }),
            "{refused}"
        );
    }

    /// A delta reads to the length of the file when it measured it: a frame that lands while it
    /// reads is the next one's. An append reads the range of its delta again and no more, so a
    /// frame that lands between them stays out of the copy. A range that changed between them is
    /// refused.
    #[test]
    fn a_delta_and_its_append_hold_to_the_measure() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, journal) = journal_of(&zones, 3);
        let journal = std::rc::Rc::new(std::cell::RefCell::new(journal));
        let mut copy = Copy::make(&zones, &zone(), id, 1, served(&zones, 3)).unwrap();
        journal.borrow_mut().append(&transaction(4)).unwrap();
        let landing = journal.clone();
        DURING_DELTA.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                landing.borrow_mut().append(&transaction(5)).unwrap();
            }));
        });
        let delta = copy.delta().unwrap();
        assert_eq!(delta.frames, 1);
        journal.borrow_mut().append(&transaction(6)).unwrap();
        copy.append(&delta).unwrap();
        assert_eq!(copy.end(), 4);
        let delta = copy.delta().unwrap();
        assert_eq!(delta.frames, 2);

        // Frame 5 and 6 again, of other commands, at the same octets.
        let whole = std::fs::read(path(&zones)).unwrap();
        let mut other = whole.clone();
        let (mut five, mut six) = (transaction(5), transaction(6));
        (five.command, six.command) = ([9; 16], [9; 16]);
        other.truncate(usize::try_from(copy.end_offset).unwrap());
        five.write(&mut other).unwrap();
        six.write(&mut other).unwrap();
        assert_eq!(other.len(), whole.len());
        std::fs::write(path(&zones), &other).unwrap();
        let refused = copy.append(&delta).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::Changed { .. }),
            "{refused}"
        );
    }

    /// A short frame after the end is no part of the delta, and a damaged one is damage. Another
    /// journal in place, the header of another zone with the same id, or a file cut below the end,
    /// is a change under the copy, and so is a make whose journal is another or lacks the base.
    /// Each keeps the journal.
    #[test]
    fn a_journal_that_changed_under_the_copy_refuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let path = path(&zones);
        let (id, _journal) = journal_of(&zones, 4);
        let copy = Copy::make(&zones, &zone(), id, 2, served(&zones, 4)).unwrap();
        let whole = std::fs::read(&path).unwrap();
        let changed = |result: Result<Delta, JournalFileError>| {
            assert!(
                matches!(result, Err(JournalFileError::Changed { .. })),
                "{result:?}"
            );
        };

        std::fs::write(&path, [whole.as_slice(), &[0, 0, 0]].concat()).unwrap();
        assert_eq!(copy.delta().unwrap().frames, 0);
        let mut damaged = whole.clone();
        damaged.extend_from_slice(&[0xff; 64]);
        std::fs::write(&path, &damaged).unwrap();
        let at = u64::try_from(whole.len()).unwrap();
        assert!(matches!(
            copy.delta(),
            Err(JournalFileError::Damaged { offset, why: Lasting::Frame(Damage::Length), .. }) if offset == at
        ));
        std::fs::write(&path, &whole[..whole.len() - 10]).unwrap();
        changed(copy.delta());
        // The header of another zone, with the id and the base of this journal.
        let mut elsewhere = Vec::new();
        Header {
            zone: ZoneId::new("other-test").unwrap(),
            ..reading(&zones).header
        }
        .write(&mut elsewhere);
        elsewhere.extend_from_slice(&whole[Header::OCTETS..]);
        std::fs::write(&path, &elsewhere).unwrap();
        changed(copy.delta());
        std::fs::write(&path, &whole).unwrap();
        drop(copy);
        let end = served(&zones, 4);
        for (journal, base) in [([5; 16], 2), (id, 9)] {
            assert!(matches!(
                Copy::make(&zones, &zone(), journal, base, end),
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
        let copy = Copy::make(&zones, &zone(), id, 1, served(&zones, 2)).unwrap();
        for sequence in 3..=(3 + DELTA_FRAMES) {
            journal.append(&transaction(sequence)).unwrap();
        }
        let delta = copy.delta().unwrap();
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
            let whole = std::fs::read(path(&zones)).unwrap();
            FAIL_AT.with(|fail| fail.set(Some(step)));
            let failed =
                Copy::make(&zones, &zone(), id, 2, served(&zones, 3)).and_then(|mut copy| {
                    journal.append(&transaction(4))?;
                    let delta = copy.delta()?;
                    copy.append(&delta)?;
                    copy.rename(&zones).map(drop)
                });
            assert!(failed.is_err(), "{step:?}");
            let now = std::fs::read(path(&zones)).unwrap();
            assert!(now.starts_with(&whole), "{step:?}");
            assert_eq!(reading(&zones).header.base, 0, "{step:?}");
            assert!(!pruned(&zones).exists(), "{step:?}");
            FAIL_AT.with(|fail| fail.set(None));
        }

        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, _journal) = journal_of(&zones, 3);
        std::fs::write(pruned(&zones), b"left by a crash").unwrap();
        let copy = Copy::make(&zones, &zone(), id, 2, served(&zones, 3)).unwrap();
        FAIL_AT.with(|fail| fail.set(Some(Fail::SyncAfterRename)));
        assert!(matches!(copy.rename(&zones).unwrap(), Renamed::Unsynced(_)));
        assert_eq!(reading(&zones).header.base, 2);
        std::fs::write(pruned(&zones), b"stray").unwrap();
        std::fs::write(zones.join("example-test").join("updates.jnl.new"), b"new").unwrap();
        assert!(remove_stray(&zones, &zone()).unwrap());
        assert!(!remove_stray(&zones, &zone()).unwrap());
        assert!(zones.join("example-test").join("updates.jnl.new").exists());
    }

    /// How long a read may take before a test calls it a hang.
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

    /// `run` on a thread of its own, and its answer, or a failure of the test where it does not
    /// answer within [`DEADLINE`]: a read that waits for the writer of a pipe never answers.
    fn within_deadline<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> T {
        let (send, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(run());
        });
        answer
            .recv_timeout(DEADLINE)
            .expect("the read answers, rather than wait for ever")
    }

    /// Put `case` at `path`, in place of what stands there: a named pipe, a link to `target`, or a
    /// socket, which stays bound while the listener that comes back lives.
    fn put(case: &str, path: &Path, target: &Path) -> Option<std::os::unix::net::UnixListener> {
        let _ = std::fs::remove_file(path);
        match case {
            "pipe" => {
                let made = std::process::Command::new("mkfifo")
                    .arg(path)
                    .status()
                    .expect("mkfifo runs on every Unix");
                assert!(made.success(), "mkfifo said {made}");
                None
            }
            "link" => {
                std::os::unix::fs::symlink(target, path).unwrap();
                None
            }
            _ => Some(std::os::unix::net::UnixListener::bind(path).unwrap()),
        }
    }

    /// Whether `error` refuses the place `path` as a pipe, a socket or a link.
    fn refuses(error: &JournalFileError, path: &Path) -> bool {
        matches!(error, JournalFileError::Place { unread }
            if matches!(unread, held::Unread::NotRegular(at) | held::Unread::Link(at) if at == path))
    }

    /// The make of a copy opens the journal held: a pipe, a link or a socket at the journal fails
    /// it in the words of the place, makes no copy, and does not wait on the pipe. The control:
    /// the journal itself is copied.
    /// Break run: `Copy::make` opens the journal by its path, and the pipe waits past the
    /// deadline.
    #[test]
    fn the_make_of_a_copy_refuses_a_pipe_a_link_and_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let (id, journal) = journal_of(&zones, 4);
        drop(journal);
        let served = served(&zones, 4);
        let bytes = std::fs::read(path(&zones)).unwrap();
        let target = dir.path().join("a-journal");
        std::fs::write(&target, &bytes).unwrap();
        let make = |zones: PathBuf| {
            within_deadline(move || Copy::make(&zones, &zone(), id, 2, served).map(drop))
        };
        for case in ["pipe", "link", "socket"] {
            let _socket = put(case, &path(&zones), &target);
            let refused = make(zones.clone()).unwrap_err();
            assert!(refuses(&refused, &path(&zones)), "{case}: {refused:?}");
            assert!(!pruned(&zones).exists(), "{case}");
        }
        std::fs::remove_file(path(&zones)).unwrap();
        std::fs::write(path(&zones), &bytes).unwrap();
        make(zones).expect("the journal itself is copied");
    }

    /// The append of a delta opens the journal held again: a pipe, a link or a socket swapped in
    /// at the journal after the delta was measured fails the append in the words of the place,
    /// and does not wait on the pipe. The control: with the journal in place, the append takes the
    /// frame.
    /// Break run: `Copy::append` opens the journal by its path, and the pipe waits past the
    /// deadline.
    #[test]
    fn the_append_of_a_delta_refuses_a_place_swapped_in() {
        for case in ["pipe", "link", "socket", "control"] {
            let dir = tempfile::tempdir().unwrap();
            let zones = dir.path().join("zones");
            let (id, mut journal) = journal_of(&zones, 3);
            let at = path(&zones);
            let target = dir.path().join("a-journal");
            let appended = within_deadline(move || {
                let mut copy = Copy::make(&zones, &zone(), id, 1, served(&zones, 3)).unwrap();
                journal.append(&transaction(4)).unwrap();
                std::fs::copy(path(&zones), &target).unwrap();
                let socket = std::rc::Rc::new(std::cell::RefCell::new(None));
                let held = std::rc::Rc::clone(&socket);
                if case != "control" {
                    DURING_DELTA.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(move || {
                            *held.borrow_mut() = put(case, &path(&zones), &target);
                        }));
                    });
                }
                let delta = copy.delta().unwrap();
                let appended = copy.append(&delta).map(|()| copy.end());
                drop(socket);
                appended
            });
            match case {
                "control" => assert_eq!(appended.unwrap(), 4),
                _ => {
                    let refused = appended.unwrap_err();
                    assert!(refuses(&refused, &at), "{case}: {refused:?}");
                }
            }
        }
    }
}
