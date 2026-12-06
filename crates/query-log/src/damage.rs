//! A damaged file of the query log, found before an upgrade copies a table of it, and moved aside.
//!
//! A copy of a running state root taken without its `-wal` can hold a b-tree that names one page
//! twice. Nothing reads the whole table until a step of an upgrade copies it, and then the copy
//! meets the same row twice and fails, so the log stays off at every start. The rows are telemetry,
//! so the start moves such a file aside and opens a new log in its place:
//!
//! 1. Before the first pending step of an open on the disk, where that step or a later one copies a
//!    table whole (`room::WHOLE_COPIES`), the file is read once from start to end, so the check reads
//!    from the page cache, and `PRAGMA quick_check` runs. A store in memory is not checked: a move
//!    aside would keep its room, and the log there stays off as before.
//! 2. Only rows of damage make the verdict "damaged". A read error, or a check that did not run,
//!    is "not known": the step is refused, the log is off for this start, and nothing moves.
//! 3. A damaged file moves aside under `telemetry.sqlite.damaged-<time>` only while the hold of the
//!    server keeps a backup out and no other connection holds the file: no `-wal`, `-shm` or
//!    `-journal` stands once the write-ahead log is folded in. Otherwise the log is off, and the next
//!    start tries again. The hold lasts until the new log has opened.
//! 4. A side file with no main file goes under a name of its own before an open, so SQLite never
//!    replays a log of another file into the new one.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rustix::fs::{AtFlags, Mode, OFlags};

use super::keep_out::{Hold, KeepBackupsOut};
use super::mount::Off;
use super::{FILE, Stage, gate, reset, room};
use crate::error::StoreError;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::damage";

/// The start of the problem of [`StoreError::NotADatabase`] where the check found damage, which
/// [`found_damaged`] looks for.
pub const DAMAGED_BEFORE_COPY: &str = "failed the check before its upgrade copies it: ";

/// Whether `error` is the damage that the check before a copy found, and not a file that SQLite
/// could not open at all.
pub fn found_damaged(error: &StoreError) -> bool {
    matches!(error, StoreError::NotADatabase { problem, .. } if problem.starts_with(DAMAGED_BEFORE_COPY))
}

/// How long a start tries the hold that keeps a backup out, where it is busy. A tick of the prune of
/// the journals holds it for a moment, and a backup for as long as it copies.
pub(super) const BACKUP_HOLD_WAIT: Duration = Duration::from_secs(5);

/// The pause between two tries of the hold.
const HOLD_TRY_EVERY: Duration = Duration::from_millis(100);

/// What the name of a damaged file adds to [`FILE`], before its time.
pub(super) const DAMAGED: &str = ".damaged-";

/// The side files of a database, which SQLite finds by the name of the main file.
const SIDES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// How many names of one second a move tries before it gives up.
const MAX_NAMES: u32 = 1000;

/// The most characters of the damage that a line and a problem carry.
const MAX_DAMAGE: usize = 600;

/// The piece of a read of the file before the check.
const PIECE: usize = 1 << 20;

/// The check of one open: whether it ran, and the damage that it found.
#[derive(Debug)]
pub(super) struct Check {
    on_disk: bool,
    state: std::cell::RefCell<State>,
}

#[derive(Debug)]
enum State {
    NotChecked,
    Done,
    Damaged(String),
}

/// What `PRAGMA quick_check` said of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    Whole,
    Damaged(String),
    NotKnown(String),
}

impl Check {
    /// The check of an open, which checks only a store on the disk.
    pub(super) fn new(on_disk: bool) -> Self {
        Self {
            on_disk,
            state: std::cell::RefCell::new(State::NotChecked),
        }
    }

    /// The check before the step that makes `version`, from the prepare of that step. It runs once
    /// per open, before the first pending step, where that step or a later one copies a table
    /// whole. `cancelled` says whether a stop gave up on the open.
    pub(super) fn before_step(
        &self,
        connection: &Connection,
        path: &Path,
        version: u32,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), StoreError> {
        if !matches!(*self.state.borrow(), State::NotChecked) {
            return Ok(());
        }
        *self.state.borrow_mut() = State::Done;
        // A file at no version yet is one that this open made, which holds nothing to check.
        let copies = version > 1 && room::WHOLE_COPIES.iter().any(|copy| *copy >= version);
        if !self.on_disk || !copies || room::applied(connection, version) {
            return Ok(());
        }
        let not_known = |problem: String| StoreError::MigrationFailed {
            path: path.to_path_buf(),
            version,
            problem: format!("the check of the file before the copy did not finish: {problem}"),
            schema: false,
        };
        tracing::info!(target: TARGET,
            database = %path.display(),
            bytes = bytes_of(path) + bytes_of(&side(path, "-wal")),
            "checking the query log before the upgrade copies it"
        );
        let began = Instant::now();
        let mut first = true;
        let read = read_first(path, cancelled, &mut |file, buffer| {
            if std::mem::take(&mut first) {
                gate::reach(gate::Point::ReadFirst, path);
            }
            hooks::read_fails(path)?;
            file.read(buffer)
        });
        match read {
            Ok(()) => {}
            Err(ReadFirst::Stopped) => {
                return Err(not_known(String::from(
                    "the stop gave up on the open, so the check does not run",
                )));
            }
            Err(ReadFirst::Failed(problem)) => return Err(not_known(problem)),
        }
        hooks::checked(path);
        match quick_check(connection) {
            Verdict::Whole => {
                tracing::debug!(target: TARGET,
                    took_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "the query log passed its check"
                );
                Ok(())
            }
            Verdict::NotKnown(problem) => Err(not_known(problem)),
            Verdict::Damaged(damage) => {
                *self.state.borrow_mut() = State::Damaged(damage.clone());
                Err(StoreError::NotADatabase {
                    path: path.to_path_buf(),
                    problem: format!("{DAMAGED_BEFORE_COPY}{damage}"),
                })
            }
        }
    }

    /// The damage that the check found, once. The check runs again at the next open.
    pub(super) fn take_damaged(&self) -> Option<String> {
        let found = std::mem::replace(&mut *self.state.borrow_mut(), State::NotChecked);
        match found {
            State::Damaged(damage) => Some(damage),
            State::NotChecked | State::Done => None,
        }
    }
}

/// The verdict of `PRAGMA quick_check` on `connection`.
pub(super) fn quick_check(connection: &Connection) -> Verdict {
    let rows = connection
        .prepare("PRAGMA quick_check(20)")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        });
    match rows {
        Ok(rows) => of_rows(&rows),
        Err(error) => of_error(&error),
    }
}

/// The verdict of the rows of a check. A read error in a row makes the whole answer not known: a
/// page that did not read says nothing of the file.
pub(super) fn of_rows(rows: &[String]) -> Verdict {
    if rows.len() == 1 && rows[0] == "ok" {
        return Verdict::Whole;
    }
    let lines: Vec<&str> = rows
        .iter()
        .flat_map(|row| row.lines())
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("*** in database"))
        .collect();
    let text = cut(&lines.join("; "));
    if lines.is_empty() {
        return Verdict::NotKnown(String::from("the check gave no answer"));
    }
    match lines.iter().any(|line| read_error(line)) {
        true => Verdict::NotKnown(text),
        false => Verdict::Damaged(text),
    }
}

/// Whether a row of a check says that a page did not read, rather than that it is damaged: a code
/// of SQLite other than `SQLITE_CORRUPT`, or a page or a pointer map that could not be got.
fn read_error(line: &str) -> bool {
    if line.starts_with("failed to get page") || line.starts_with("Failed to read ptrmap") {
        return true;
    }
    let Some((_, code)) = line
        .split_once("error code=")
        .or_else(|| line.split_once("error code "))
    else {
        return false;
    };
    let digits: String = code.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse::<i32>()
        .map_or(true, |code| code & 0xff != rusqlite::ffi::SQLITE_CORRUPT)
}

/// The verdict of a check that answered an error: damage only for `SQLITE_CORRUPT`.
pub(super) fn of_error(error: &rusqlite::Error) -> Verdict {
    match error {
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.code == rusqlite::ErrorCode::DatabaseCorrupt =>
        {
            Verdict::Damaged(cut(&error.to_string()))
        }
        error => Verdict::NotKnown(cut(&error.to_string())),
    }
}

/// `text`, cut to [`MAX_DAMAGE`] characters.
fn cut(text: &str) -> String {
    match text.char_indices().nth(MAX_DAMAGE) {
        Some((end, _)) => format!("{} ...", &text[..end]),
        None => text.to_owned(),
    }
}

/// Why the read before the check did not end.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReadFirst {
    Failed(String),
    Stopped,
}

/// Read the main file and the `-wal` of `path` once from start to end, so the check reads from the
/// page cache: the check reads its pages in the order of its trees, and from a cold disk that is a
/// read of each page apart. Only where both fit in half of the memory that is free now. `read` reads
/// a piece, and a test gives one that fails.
pub(super) fn read_first(
    path: &Path,
    cancelled: &dyn Fn() -> bool,
    read: &mut dyn FnMut(&mut std::fs::File, &mut [u8]) -> std::io::Result<usize>,
) -> Result<(), ReadFirst> {
    let wal = side(path, "-wal");
    let bytes = bytes_of(path) + bytes_of(&wal);
    match available_memory() {
        Some(free) if bytes <= free / 2 => {}
        free => {
            tracing::debug!(target: TARGET,
                bytes,
                free,
                "the query log is not read before its check, because it is larger than half the free memory, or the free memory is not known"
            );
            return Ok(());
        }
    }
    let mut buffer = vec![0; PIECE];
    for file in [path, wal.as_path()] {
        let mut opened = match std::fs::File::open(file) {
            Ok(opened) => opened,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && file == wal => continue,
            Err(error) => return Err(ReadFirst::Failed(format!("{}: {error}", file.display()))),
        };
        // A hint for the read ahead. macOS has no such call, and the read works without it.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = rustix::fs::fadvise(&opened, 0, None, rustix::fs::Advice::Sequential);
        loop {
            if cancelled() {
                return Err(ReadFirst::Stopped);
            }
            match read(&mut opened, &mut buffer) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(ReadFirst::Failed(format!("{}: {error}", file.display())));
                }
            }
        }
    }
    // A stop after the last piece ends the read too, so the check does not run.
    if cancelled() {
        return Err(ReadFirst::Stopped);
    }
    Ok(())
}

/// `MemAvailable` of `/proc/meminfo`, in octets, or `None` where it does not read.
fn available_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text
        .lines()
        .find(|line| line.starts_with("MemAvailable:"))?;
    let kib: u64 = line
        .trim_start_matches("MemAvailable:")
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

/// The size of `path`, or 0 where it does not stand.
fn bytes_of(path: &Path) -> u64 {
    std::fs::symlink_metadata(path).map_or(0, |metadata| metadata.len())
}

/// The side file of `path` with `suffix`.
fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// What the move aside of a damaged file did.
pub(super) enum SetAside {
    /// The file is under its kept name, and the hold keeps a backup out until it drops.
    Moved(Hold),
    /// Nothing moved, for this reason, and the log is off for this start.
    Off(Off),
    /// A stop gave up on the open, and nothing more is done.
    GivenUp,
}

/// Move the damaged file of `path` aside, with `damage` as the check found it, under the hold that
/// `keep_out` gives. The tries of the hold end at a stop, and the rename runs under the lock that a
/// stop takes to give up, so nothing is renamed after a stop gave up.
pub(super) fn set_aside(
    stage: &Stage,
    path: &Path,
    damage: &str,
    keep_out: Option<&dyn KeepBackupsOut>,
) -> SetAside {
    let off = |problem: String| {
        SetAside::Off(Off::StoreFile {
            path: path.to_path_buf(),
            problem: format!("is damaged ({damage}), and {problem}"),
        })
    };
    let held_now = |by: &str| {
        off(format!(
            "{by}, so it was not moved aside. Restart the server once that process is gone"
        ))
    };
    let Some(keep_out) = keep_out else {
        return off(String::from(
            "the start has no lock that keeps a backup out, so it was not moved aside",
        ));
    };
    let cancelled = || stage.cancelled.load(std::sync::atomic::Ordering::Relaxed);
    let hold = match hold_within(keep_out, hooks::hold_wait(path), &cancelled) {
        Held::Now(hold) => hold,
        Held::Busy => return held_now("a backup holds the state root now"),
        Held::Stopped => return SetAside::GivenUp,
        Held::Failed(error) => {
            return off(format!(
                "the lock that keeps a backup out was not taken: {error}"
            ));
        }
    };
    let directory = match directory_of(path) {
        Ok(directory) => directory,
        Err(problem) => return off(format!("its directory does not open: {problem}")),
    };
    match unheld(path, &directory) {
        Unheld::Free => {}
        Unheld::Held => return held_now("another process holds it open now"),
        Unheld::Journal => {
            return off(format!(
                "a {FILE}-journal stands beside it, so it was not moved aside. Delete the \
                 {FILE}-journal with the server stopped"
            ));
        }
        Unheld::Failed(problem) => {
            return off(format!("its write-ahead log did not fold in: {problem}"));
        }
    }
    gate::reach(gate::Point::SetAside, path);
    let stamp = stamp(now());
    let renamed = std::cell::RefCell::new(None);
    let moved = stage.remove_unless_given_up(&|| {
        let base = moved_together(path, &directory, &stamp, &[("", FILE.to_owned())]).map_err(
            |problem| reset::Stopped::Refused {
                name: FILE,
                problem,
            },
        )?;
        *renamed.borrow_mut() = Some(base);
        Ok(())
    });
    let kept = match (moved, renamed.into_inner()) {
        (Ok(()), Some(base)) => path.with_file_name(base),
        (Err(reset::Stopped::GivenUp), _) => return SetAside::GivenUp,
        (Err(reset::Stopped::Refused { problem, .. }), _) => {
            return off(format!(
                "the move aside failed: {problem}. Stop the server and move the file out of the \
                 state root by hand, with its -wal and its -shm. A new log starts at the next start"
            ));
        }
        (Ok(()), None) => return off(String::from("the move aside named no file")),
    };
    // The rename is done. A sync that fails leaves it to the file system, and a power failure can
    // then bring the old name back, which the next start checks and moves aside again.
    synced(&directory, "the move aside of a damaged query log");
    let shown = shell_word(&kept.display().to_string());
    tracing::warn!(target: TARGET,
        damage,
        kept = %kept.display(),
        recover = %format!("sqlite3 {shown} .recover | sqlite3 {shown}.recovered"),
        "the query log was damaged, so it was moved aside and a new, empty log starts. Its rows \
         stay in the kept file, and the recover command copies them into a new file. The command \
         needs sqlite3, which Raspberry Pi OS Lite gets with apt install sqlite3"
    );
    gate::reach(gate::Point::AfterSetAside, path);
    if let Err(off) = sweep(path) {
        return SetAside::Off(off);
    }
    SetAside::Moved(hold)
}

/// Sync `directory` after a rename that `what` names, and warn where the sync fails: the rename is
/// done either way.
fn synced(directory: &OwnedFd, what: &str) {
    if let Err(error) = rustix::fs::fsync(directory) {
        tracing::warn!(target: TARGET,
            error = %std::io::Error::from(error),
            "the state root could not be synced after {what}"
        );
    }
}

/// What a try of the hold for a while found.
enum Held {
    Now(Hold),
    Busy,
    Stopped,
    Failed(StoreError),
}

/// Try the hold of `keep_out` with no wait, again every [`HOLD_TRY_EVERY`], for `wait` at most, and
/// stop the tries where a stop gave up.
fn hold_within(
    keep_out: &dyn KeepBackupsOut,
    wait: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Held {
    let began = Instant::now();
    loop {
        if cancelled() {
            return Held::Stopped;
        }
        match keep_out.try_hold() {
            Ok(Some(hold)) => return Held::Now(hold),
            Ok(None) if began.elapsed() >= wait => return Held::Busy,
            Ok(None) => std::thread::sleep(HOLD_TRY_EVERY.min(wait)),
            Err(error) => return Held::Failed(error),
        }
    }
}

/// The directory of `path`, opened with no link followed.
fn directory_of(path: &Path) -> Result<OwnedFd, String> {
    let resolved = crate::open::resolved(path).map_err(|error| error.to_string())?;
    let parent = resolved.parent().unwrap_or_else(|| Path::new("."));
    rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| format!("{}: {}", parent.display(), std::io::Error::from(error)))
}

/// Whether `name` stands in `directory`.
fn stands(directory: &OwnedFd, name: &str) -> bool {
    rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

/// What the check for another holder of the file found.
enum Unheld {
    /// No side file stands, once a probe folded the write-ahead log in where one stood.
    Free,
    /// A checkpoint of the probe was busy, or a `-wal` or a `-shm` stands after it closed.
    Held,
    /// A `-journal` stands after the open and the probe, which no connection in write-ahead logging
    /// makes, so it is no holder and no file to move.
    Journal,
    /// The probe failed, for this reason.
    Failed(String),
}

/// Whether another connection holds the file of `path`. Where a `-wal` or a `-shm` stands, a probe
/// checkpoints the write-ahead log and closes: as the last connection, it folds the log in and
/// removes both, and with another connection beside it the log stays.
fn unheld(path: &Path, directory: &OwnedFd) -> Unheld {
    let wal_or_shm = || {
        ["-wal", "-shm"]
            .iter()
            .any(|suffix| stands(directory, &format!("{FILE}{suffix}")))
    };
    if wal_or_shm() {
        if let Err(problem) = hooks::checkpoint_fails(path) {
            return Unheld::Failed(problem);
        }
        let probe = crate::open::resolved(path)
            .map_err(|error| error.to_string())
            .and_then(|resolved| {
                Connection::open_with_flags(
                    resolved,
                    crate::open::flags() - rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
                )
                .map_err(|error| error.to_string())
            });
        let probe = match probe {
            Ok(probe) => probe,
            Err(problem) => return Unheld::Failed(problem),
        };
        let busy = probe.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            row.get::<_, i64>(0)
        });
        drop(probe);
        match busy {
            Ok(0) => {}
            Ok(_) => return Unheld::Held,
            Err(rusqlite::Error::SqliteFailure(failure, _))
                if matches!(
                    failure.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                return Unheld::Held;
            }
            Err(error) => return Unheld::Failed(error.to_string()),
        }
        if wal_or_shm() {
            return Unheld::Held;
        }
    }
    match stands(directory, &format!("{FILE}-journal")) {
        true => Unheld::Journal,
        false => Unheld::Free,
    }
}

/// The name of `stamp` for its `n`th file of one second.
fn name_of(stamp: &str, n: u32) -> String {
    match n {
        1 => format!("{FILE}{DAMAGED}{stamp}"),
        n => format!("{FILE}{DAMAGED}{stamp}.{n}"),
    }
}

/// What a rename that never replaces a file did.
enum Renamed {
    Done,
    /// Another file has the name.
    Taken,
    Failed(String),
}

/// Rename `from` to `to` in `directory`, never over a file that stands: `renameat2` with
/// `RENAME_NOREPLACE`, or, where the file system refuses the flag, as NFS, some FUSE file systems
/// and older ZFS do, a hard link and the removal of the old name. A link refuses a name that
/// stands, so both ways keep the rule. `path` is the store, which a test keys by.
fn rename_new(path: &Path, directory: &OwnedFd, from: &str, to: &str) -> Renamed {
    let failed =
        |error: rustix::io::Errno| Renamed::Failed(std::io::Error::from(error).to_string());
    let flagged = match hooks::no_rename_flag(path) {
        true => Err(rustix::io::Errno::INVAL),
        false => rustix::fs::renameat_with(
            directory,
            from,
            directory,
            to,
            rustix::fs::RenameFlags::NOREPLACE,
        ),
    };
    match flagged {
        Ok(()) => Renamed::Done,
        Err(rustix::io::Errno::EXIST) => Renamed::Taken,
        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS) => {
            match rustix::fs::linkat(directory, from, directory, to, AtFlags::empty()) {
                Ok(()) => match rustix::fs::unlinkat(directory, from, AtFlags::empty()) {
                    Ok(()) => Renamed::Done,
                    Err(error) => failed(error),
                },
                Err(rustix::io::Errno::EXIST) => Renamed::Taken,
                Err(error) => failed(error),
            }
        }
        Err(error) => failed(error),
    }
}

/// Rename each file of `files`, a suffix and the name where the file stands, to that suffix on the
/// first name of `stamp` that is free with every one of its side names. Where a name is taken
/// meanwhile, the files that moved already go on to the next free name too, so one set of files
/// keeps one name. Give that name.
fn moved_together(
    path: &Path,
    directory: &OwnedFd,
    stamp: &str,
    files: &[(&str, String)],
) -> Result<String, String> {
    let mut at: Vec<(&str, String)> = files.to_vec();
    'names: for n in 1..=MAX_NAMES {
        let base = name_of(stamp, n);
        let ours = |name: &str| at.iter().any(|(_, now)| now == name);
        let taken = std::iter::once(base.clone())
            .chain(SIDES.iter().map(|side| format!("{base}{side}")))
            .any(|name| !ours(&name) && stands(directory, &name));
        if taken {
            continue;
        }
        for (suffix, now) in &mut at {
            let to = format!("{base}{suffix}");
            if *now == to {
                continue;
            }
            hooks::rename_taken(path, directory, &to);
            match rename_new(path, directory, now, &to) {
                Renamed::Done => *now = to,
                Renamed::Taken => continue 'names,
                Renamed::Failed(problem) => return Err(problem),
            }
        }
        return Ok(base);
    }
    Err(format!(
        "{MAX_NAMES} names of the move aside of this second are taken"
    ))
}

/// Move each side file of `path` that stands with no main file under a name of its own, so the
/// open of a new store never finds a log of another file beside it. On the disk, before each open.
pub(super) fn sweep(path: &Path) -> Result<(), Off> {
    let directory = directory_of(path).map_err(|problem| Off::StoreFile {
        path: path.to_path_buf(),
        problem: format!(
            "the directory of the query log does not open for the look for side files with no \
             store: {problem}"
        ),
    })?;
    let found: Vec<&str> = SIDES
        .iter()
        .copied()
        .filter(|suffix| stands(&directory, &format!("{FILE}{suffix}")))
        .collect();
    if found.is_empty() || stands(&directory, FILE) {
        return Ok(());
    }
    let off = |problem: String| Off::StoreFile {
        path: path.to_path_buf(),
        problem: format!(
            "has a side file with no store beside it, which a start moves aside, and {problem}"
        ),
    };
    let stamp = stamp(now());
    let files: Vec<(&str, String)> = found
        .iter()
        .map(|suffix| (*suffix, format!("{FILE}{suffix}")))
        .collect();
    let base = moved_together(path, &directory, &stamp, &files)
        .map_err(|problem| off(format!("the move failed: {problem}")))?;
    let kept: Vec<String> = found
        .iter()
        .map(|suffix| format!("{base}{suffix}"))
        .collect();
    synced(&directory, "the move aside of side files of the query log");
    tracing::warn!(target: TARGET,
        files = %found.iter().map(|suffix| format!("{FILE}{suffix}")).collect::<Vec<_>>().join(", "),
        kept = %kept.join(", "),
        "side files of the query log stood with no store beside them, so they were moved aside \
         under a name of their own, and the store opens without them"
    );
    Ok(())
}

/// The seconds since 1970, now.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// `now` as `YYYYMMDDTHHMMSSZ`, in UTC.
pub(super) fn stamp(now: i64) -> String {
    let days = now.div_euclid(86_400);
    let second = now.rem_euclid(86_400);
    let (year, month, day) = tadoru_core::retry::civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

/// `text` as one word of a shell: as it is where it holds only safe characters, and in single
/// quotes otherwise.
fn shell_word(text: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "/._-:+=,@%".contains(c);
    match text.chars().all(safe) {
        true => text.to_owned(),
        false => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// The answer of an open that a stop gave up on during the move aside: `Failed`, with no reason and
/// no line but this one.
pub(super) fn given_up(stage: &Stage) -> Option<Connection> {
    tracing::debug!(target: TARGET, "the stop gave up on the open while a damaged query log moved aside");
    stage.reach(super::Lifecycle::Failed);
    None
}

/// The steps of `MIGRATIONS` that the guard test reads, by version and text.
#[cfg(test)]
pub(super) fn steps() -> impl Iterator<Item = (u32, &'static str)> {
    super::MIGRATIONS
        .iter()
        .map(|step| (step.version, step.statements))
}

/// The settings that a test gives the check and the move of the store at a path: the wait for the
/// hold, a checkpoint of the probe or a read before the check that fails, a name of the move that
/// another file takes first, and a count of the checks that ran. A build outside the tests has none.
#[cfg(test)]
pub(crate) mod hooks {
    use std::os::fd::OwnedFd;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    static WAITS: Mutex<Vec<(PathBuf, Duration)>> = Mutex::new(Vec::new());
    static FAILING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static READS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static TAKEN: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());
    static NO_FLAG: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static CHECKS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    fn list(list: &'static Mutex<Vec<PathBuf>>) -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
        list.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wait `wait` for the hold of the store at `path`, in place of the bound of the server.
    pub(crate) fn wait_for(path: &Path, wait: Duration) {
        WAITS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), wait));
    }

    /// Make the checkpoint of the probe of the store at `path` fail.
    pub(crate) fn fail_checkpoint(path: &Path) {
        list(&FAILING).push(path.to_path_buf());
    }

    /// Make each piece of the read before the check of the store at `path` fail.
    pub(crate) fn fail_read(path: &Path) {
        list(&READS).push(path.to_path_buf());
    }

    /// Make another file take the name of the `nth` rename, from 1, of the moves of the store at
    /// `path`, just before that rename.
    pub(crate) fn take_name(path: &Path, nth: usize) {
        TAKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), nth));
    }

    /// Make the file system of the store at `path` refuse the flag that keeps a rename from
    /// replacing a file, as NFS does.
    pub(crate) fn refuse_rename_flag(path: &Path) {
        list(&NO_FLAG).push(path.to_path_buf());
    }

    /// How many checks ran on the store at `path`.
    pub(crate) fn checks_run(path: &Path) -> usize {
        list(&CHECKS).iter().filter(|at| *at == path).count()
    }

    pub(super) fn hold_wait(path: &Path) -> Duration {
        WAITS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(at, _)| at == path)
            .map_or(super::BACKUP_HOLD_WAIT, |(_, wait)| *wait)
    }

    pub(super) fn checkpoint_fails(path: &Path) -> Result<(), String> {
        match list(&FAILING).iter().any(|at| at == path) {
            true => Err(String::from("disk I/O error, as a test makes it")),
            false => Ok(()),
        }
    }

    pub(super) fn read_fails(path: &Path) -> std::io::Result<()> {
        match list(&READS).iter().any(|at| at == path) {
            true => Err(std::io::Error::other("an input error, as a test makes it")),
            false => Ok(()),
        }
    }

    pub(super) fn no_rename_flag(path: &Path) -> bool {
        list(&NO_FLAG).iter().any(|at| at == path)
    }

    pub(super) fn rename_taken(path: &Path, directory: &OwnedFd, to: &str) {
        let mut taken = TAKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(at) = taken.iter().position(|(at, _)| at == path) else {
            return;
        };
        taken[at].1 -= 1;
        if taken[at].1 == 0 {
            taken.remove(at);
            let _ = rustix::fs::openat(
                directory,
                to,
                rustix::fs::OFlags::WRONLY
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::from_raw_mode(0o600),
            );
        }
    }

    pub(super) fn checked(path: &Path) {
        list(&CHECKS).push(path.to_path_buf());
    }
}

#[cfg(not(test))]
mod hooks {
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::time::Duration;

    pub(super) const fn hold_wait(_: &Path) -> Duration {
        super::BACKUP_HOLD_WAIT
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests"
    )]
    pub(super) const fn checkpoint_fails(_: &Path) -> Result<(), String> {
        Ok(())
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests"
    )]
    pub(super) const fn read_fails(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    pub(super) const fn rename_taken(_: &Path, _: &OwnedFd, _: &str) {}

    pub(super) const fn no_rename_flag(_: &Path) -> bool {
        false
    }

    pub(super) const fn checked(_: &Path) {}
}
