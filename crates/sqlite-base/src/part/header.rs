//! What the state file is, read before SQLite opens it, and the narrowing of its modes.
//!
//! SQLite holds its locks of a file as POSIX locks of the process, and the close of any descriptor
//! of the file in the process lets every one of them go, those of a live connection included.
//! SQLite keeps its own descriptors open for that reason. So the code here closes a descriptor of
//! the state file that it opened to read only where no descriptor of this process holds the file,
//! and changes a mode through a descriptor that holds no lock: on Linux one opened with `O_PATH`,
//! whose close lets no lock go.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::error::StoreError;
use crate::open::{DATABASE_MODE, identity_of, rustix_mode, std_mode};

use super::APPLICATION_ID;

/// The magic string at the start of every SQLite database file.
const MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// The length of the header of a database file, which holds the application id at offset 68.
pub(super) const HEADER: usize = 100;

/// The magic number of a write-ahead log: its last bit says that its checksums read the words big
/// end first.
const WAL_MAGIC: u32 = 0x377f_0682;

/// The version of the format of a write-ahead log.
const WAL_VERSION: u32 = 3_007_000;

/// The length of the header of a write-ahead log, and of the header of each of its frames.
const WAL_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;

/// The magic of the header of a rollback journal.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// The bytes of a header of a rollback journal that the read takes: the magic, the count of the
/// records, the start of their checksums, the size of the database, the size of a sector and the
/// size of a page.
const JOURNAL_HEADER: usize = 28;

/// The largest `-wal` or `-journal` that the open reads before SQLite does. A larger one is the log
/// of a server under a load that holds its checkpoints off, or what a crash of it left: the read of
/// it would make every open as slow as the log is long. Past it, the open trusts the header of the
/// main file, and the check of the id through SQLite.
pub(super) const SCAN_LIMIT: u64 = 64 << 20;

/// The names of the side files of the state file, after its own name.
pub(super) const SIDES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// The name of `path` with `side` after it.
pub(super) fn side(path: &Path, side: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(side);
    PathBuf::from(name)
}

/// What a look at the name of the state file found, with no descriptor of it opened.
pub(super) struct Looked {
    /// The device and the inode of the file.
    pub(super) identity: (u64, u64),
    /// Whether a descriptor of this process holds the file already, such as the connection of
    /// another part. The file was then checked by the open of that connection.
    pub(super) held: bool,
}

/// Look at the name `opened` of the state file `path` with no link followed and no descriptor
/// opened: refuse a missing file and a file that is not regular.
pub(super) fn look(path: &Path, opened: &Path) -> Result<Looked, StoreError> {
    let stat = match rustix::fs::lstat(opened) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => {
            return Err(StoreError::NoStateFile {
                path: path.to_path_buf(),
            });
        }
        Err(error) => return Err(unopenable(path, error)),
    };
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(not_the_file(path, "it is not a regular file"));
    }
    let identity = identity_of(&stat);
    let held = crate::open::process_holds(identity).map_err(|problem| StoreError::Unopenable {
        path: path.to_path_buf(),
        problem,
    })?;
    Ok(Looked { identity, held })
}

/// The header that SQLite would read of the state file `path` at `opened`, with no lock taken,
/// no recovery and no write: the header of the main file, or of the last page 1 that a whole
/// commit of the write-ahead log holds. It refuses a file that is not a database with the
/// application id of the state file. Only where no descriptor of this process holds the file, so
/// the close of its own descriptor lets no lock go.
///
/// The open does not block, so a pipe put at the name after the look is refused rather than waited
/// on.
pub(super) fn check(
    path: &Path,
    opened: &Path,
    looked: &Looked,
) -> Result<[u8; HEADER], StoreError> {
    let mut header = [0u8; HEADER];
    let file = read_only(path, opened, "it is not a regular file")?;
    let stat = rustix::fs::fstat(&file).map_err(|error| unopenable(path, error))?;
    if identity_of(&stat) != looked.identity {
        return Err(not_the_file(
            path,
            "its name named another file while it opened",
        ));
    }
    let mut file = std::fs::File::from(file);
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(not_the_file(
                path,
                "it is shorter than the header of a database",
            ));
        }
        Err(error) => return Err(StoreError::unopenable(path, &error)),
    }
    // No descriptor of this process held the file at the look, so this close lets no lock go.
    drop(file);
    if header[..MAGIC.len()] != MAGIC[..] {
        return Err(not_the_file(path, "it is not a SQLite database"));
    }
    // SQLite rolls a hot journal back first, then reads the log over what it left.
    if let Some(older) = recovered(path, &side(opened, "-journal"), journal_page_one)? {
        header = older;
    }
    if let Some(newer) = recovered(path, &side(opened, "-wal"), page_one)? {
        header = newer;
    }
    let id = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
    if id != APPLICATION_ID {
        return Err(not_the_file(
            path,
            &format!("its application id is {id:#x}"),
        ));
    }
    Ok(header)
}

/// The page 1 that the side file `file` of the state file `path` gives back at a recovery, read by
/// `read`: `None` where the file does not stand, where it holds none, or where it is longer than
/// [`SCAN_LIMIT`].
fn recovered(
    path: &Path,
    file: &Path,
    read: fn(std::io::BufReader<std::fs::File>) -> std::io::Result<Option<[u8; HEADER]>>,
) -> Result<Option<[u8; HEADER]>, StoreError> {
    let side_failed = |error: &dyn std::fmt::Display| StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: format!("reading {}: {error}", file.display()),
    };
    let stat = match rustix::fs::lstat(file) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(side_failed(&std::io::Error::from(error))),
        Ok(stat) => stat,
    };
    if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > SCAN_LIMIT {
        tracing::warn!(target: "state::open",
            file = %file.display(),
            bytes = stat.st_size,
            limit = SCAN_LIMIT,
            "the side file of the state file is too long to read before SQLite does: the open \
             trusts the header of the file and the check of SQLite"
        );
        return Ok(None);
    }
    let handle = read_only(
        path,
        file,
        &format!("{} is not a regular file", file.display()),
    )?;
    read(std::io::BufReader::new(std::fs::File::from(handle))).map_err(|error| side_failed(&error))
}

/// The first bytes of page 1 as the rollback of the hot journal `journal` puts it back: the record
/// of page 1 in the segments of whole records from the start, each with the checksum that its
/// header seeds. `None` where the journal holds no valid header, as a journal that a commit zeroed,
/// or no such record. A segment whose header counts no record holds none that SQLite trusts, and
/// a record whose checksum fails ends the journal, as they do for SQLite. Any journal with a valid
/// header counts as hot: the read cannot see whether another process holds the file, so it takes
/// the case where SQLite rolls it back.
pub(super) fn journal_page_one(
    mut journal: impl std::io::Read,
) -> std::io::Result<Option<[u8; HEADER]>> {
    let mut found = None;
    loop {
        let mut head = [0u8; JOURNAL_HEADER];
        if !read_whole(&mut journal, &mut head)? || head[..8] != JOURNAL_MAGIC {
            return Ok(found);
        }
        let (records, nonce) = (word(&head, 8), word(&head, 12));
        let (sector, size) = (word(&head, 20), word(&head, 24));
        if !sector.is_power_of_two()
            || !(32..=65_536).contains(&sector)
            || !size.is_power_of_two()
            || !(512..=65_536).contains(&size)
        {
            return Ok(found);
        }
        let (sector, size) = (u64::from(sector), usize::try_from(size).unwrap_or(65_536));
        if !skip(&mut journal, sector - JOURNAL_HEADER as u64)? {
            return Ok(found);
        }
        let mut record = vec![0u8; size + 8];
        let mut read = 0u64;
        // A count of all ones: a journal of a writer with no sync, whose records run to its end.
        while records == u32::MAX || read < u64::from(records) {
            if !read_whole(&mut journal, &mut record)? {
                return Ok(found);
            }
            let number = word(&record, 0);
            let data = &record[4..4 + size];
            let mut sum = nonce;
            let mut at = size.saturating_sub(200);
            while at > 0 {
                sum = sum.wrapping_add(u32::from(data[at]));
                at = at.saturating_sub(200);
            }
            if number == 0 || sum != word(&record, 4 + size) {
                return Ok(found);
            }
            if number == 1 {
                let mut first = [0u8; HEADER];
                first.copy_from_slice(&data[..HEADER]);
                found = Some(first);
            }
            read += 1;
        }
        // The next header starts at the next boundary of a sector.
        let used = sector + read * (size as u64 + 8);
        let pad = (sector - used % sector) % sector;
        if records == u32::MAX || !skip(&mut journal, pad)? {
            return Ok(found);
        }
    }
}

/// Pass over `count` bytes of `reader`: `false` where it ends first.
fn skip(reader: &mut impl std::io::Read, count: u64) -> std::io::Result<bool> {
    let passed = std::io::copy(&mut reader.take(count), &mut std::io::sink())?;
    Ok(passed == count)
}

/// The word of 32 bits big end first at `at` of `bytes`, or 0 past their end.
fn word(bytes: &[u8], at: usize) -> u32 {
    bytes.get(at..at + 4).map_or(0, |four| {
        u32::from_be_bytes([four[0], four[1], four[2], four[3]])
    })
}

/// Whether SQLite can make a side file at its first read of a file with `header`: a file in
/// write-ahead logging, or one beside a side file, which SQLite takes for a log or a journal.
pub(super) fn makes_sides(opened: &Path, header: Option<&[u8; HEADER]>) -> bool {
    let logged = header.is_none_or(|header| header[18] == 2 || header[19] == 2);
    logged
        || SIDES
            .iter()
            .any(|name| rustix::fs::lstat(side(opened, name)).is_ok())
}

/// The first bytes of the last page 1 of a whole commit of the write-ahead log `wal`, as the
/// recovery of SQLite reads it: the frames from the start that hold the salts of the header and a
/// checksum that runs on from the one before, up to the last frame that ends a commit. `None` where
/// the log holds no valid header or no such page. A torn or damaged frame ends the log, as it does
/// for SQLite.
pub(super) fn page_one(mut wal: impl std::io::Read) -> std::io::Result<Option<[u8; HEADER]>> {
    let mut head = [0u8; WAL_HEADER];
    if !read_whole(&mut wal, &mut head)? {
        return Ok(None);
    }
    let magic = word(&head, 0);
    let size = word(&head, 8);
    if magic & !1 != WAL_MAGIC
        || word(&head, 4) != WAL_VERSION
        || !size.is_power_of_two()
        || !(512..=65_536).contains(&size)
    {
        return Ok(None);
    }
    let big = magic & 1 == 1;
    let (salt, mut sum) = (
        (word(&head, 16), word(&head, 20)),
        checksum(big, (0, 0), &head[..24]),
    );
    if sum != (word(&head, 24), word(&head, 28)) {
        return Ok(None);
    }
    let size = usize::try_from(size).unwrap_or(65_536);
    let (mut frame, mut page) = ([0u8; FRAME_HEADER], vec![0u8; size]);
    let (mut latest, mut committed) = (None, None);
    while read_whole(&mut wal, &mut frame)? && read_whole(&mut wal, &mut page)? {
        let number = word(&frame, 0);
        if number == 0 || (word(&frame, 8), word(&frame, 12)) != salt {
            break;
        }
        sum = checksum(big, checksum(big, sum, &frame[..8]), &page);
        if sum != (word(&frame, 16), word(&frame, 20)) {
            break;
        }
        if number == 1 {
            let mut first = [0u8; HEADER];
            first.copy_from_slice(&page[..HEADER]);
            latest = Some(first);
        }
        // A frame that ends a commit names the size of the database after it.
        if word(&frame, 4) != 0 {
            committed = latest;
        }
    }
    Ok(committed)
}

/// The checksum of a write-ahead log, run on from `start` over `bytes`, read as words of 32 bits
/// big end first where `big`, else little end first.
fn checksum(big: bool, start: (u32, u32), bytes: &[u8]) -> (u32, u32) {
    let (mut first, mut second) = start;
    let read = |four: [u8; 4]| match big {
        true => u32::from_be_bytes(four),
        false => u32::from_le_bytes(four),
    };
    for pair in bytes.as_chunks::<8>().0 {
        let [a, b, c, d, e, f, g, h] = *pair;
        first = first.wrapping_add(read([a, b, c, d])).wrapping_add(second);
        second = second.wrapping_add(read([e, f, g, h])).wrapping_add(first);
    }
    (first, second)
}

/// Fill `buffer` from `reader`: `false` where the reader ends before it is full.
fn read_whole(reader: &mut impl std::io::Read, buffer: &mut [u8]) -> std::io::Result<bool> {
    match reader.read_exact(buffer) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// A descriptor to read `opened`, the state file `path` or one of its side files, with no link
/// followed, which does not block. A file that is not regular refuses with `problem`.
fn read_only(path: &Path, opened: &Path, problem: &str) -> Result<rustix::fd::OwnedFd, StoreError> {
    use rustix::fs::{Mode, OFlags};

    let file = rustix::fs::open(
        opened,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| unopenable(path, error))?;
    let stat = rustix::fs::fstat(&file).map_err(|error| unopenable(path, error))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(not_the_file(path, problem));
    }
    Ok(file)
}

/// Narrow the state file `opened` and each of its side files that stands to the mode of a
/// database, through a descriptor that holds no lock. It looks at every name before it changes a
/// mode, so a side name that holds no regular file, which SQLite would follow, refuses with every
/// mode as it was. `words` end that refusal: what the open left of the file by then.
pub(super) fn narrow(path: &Path, opened: &Path, words: &str) -> Result<(), StoreError> {
    let mut held: Vec<Narrowing> = Vec::new();
    let names = std::iter::once((opened.to_path_buf(), true))
        .chain(SIDES.iter().map(|name| (side(opened, name), false)));
    for (file, required) in names {
        match hold(path, &file, required)? {
            Held::Absent => {}
            Held::Regular(found) => held.push(found),
            Held::Other => {
                return Err(StoreError::NotTheStateFile {
                    path: path.to_path_buf(),
                    problem: format!("{} is not a regular file. {words}", file.display()),
                });
            }
        }
    }
    held.into_iter().try_for_each(|found| found.narrow(path))
}

/// What a name of the state file holds, for the narrowing.
enum Held {
    Absent,
    Regular(Narrowing),
    Other,
}

/// A regular file of the state file to narrow, with its mode.
struct Narrowing {
    #[cfg(target_os = "linux")]
    handle: rustix::fd::OwnedFd,
    #[cfg(not(target_os = "linux"))]
    file: PathBuf,
    mode: u32,
}

/// What `file` holds. On Linux through a descriptor opened with `O_PATH`, which opens no file to
/// read or write, so its close lets no POSIX lock of this process go.
fn hold(path: &Path, file: &Path, required: bool) -> Result<Held, StoreError> {
    #[cfg(target_os = "linux")]
    let (stat, handle) = {
        use rustix::fs::{Mode, OFlags};
        match rustix::fs::open(
            file,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(handle) => (
                rustix::fs::fstat(&handle).map_err(|error| unopenable(path, error))?,
                handle,
            ),
            Err(rustix::io::Errno::NOENT) if !required => return Ok(Held::Absent),
            Err(error) => return Err(unopenable(path, error)),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let stat = match rustix::fs::lstat(file) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) if !required => return Ok(Held::Absent),
        Err(error) => return Err(unopenable(path, error)),
    };
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Ok(Held::Other);
    }
    Ok(Held::Regular(Narrowing {
        #[cfg(target_os = "linux")]
        handle,
        #[cfg(not(target_os = "linux"))]
        file: file.to_path_buf(),
        mode: std_mode(stat.st_mode) & 0o777,
    }))
}

impl Narrowing {
    fn narrow(self, path: &Path) -> Result<(), StoreError> {
        let narrowed = self.mode & DATABASE_MODE;
        if narrowed == self.mode {
            return Ok(());
        }
        // The link of the descriptor names its inode, whatever the name holds by now.
        #[cfg(target_os = "linux")]
        let changed = {
            use std::os::fd::AsRawFd as _;
            rustix::fs::chmod(
                format!("/proc/self/fd/{}", self.handle.as_raw_fd()),
                rustix_mode(narrowed),
            )
        };
        #[cfg(not(target_os = "linux"))]
        let changed = rustix::fs::chmodat(
            rustix::fs::CWD,
            &self.file,
            rustix_mode(narrowed),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        );
        changed.map_err(|error| unopenable(path, error))
    }
}

fn unopenable(path: &Path, error: rustix::io::Errno) -> StoreError {
    StoreError::unopenable(path, &std::io::Error::from(error))
}

/// The refusal of a file that is not the state file, before SQLite opens it: nothing of the file
/// changed.
pub(super) fn not_the_file(path: &Path, problem: &str) -> StoreError {
    StoreError::NotTheStateFile {
        path: path.to_path_buf(),
        problem: format!("{problem}. Nothing was changed"),
    }
}

#[cfg(test)]
mod tests;
