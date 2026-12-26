//! The files of the signed version of a zone, in the directory of the zone under the state root:
//! `signed.zone`, the version that the server committed, and `signed.next`, one that waits for
//! the fact that commits it.
//!
//! Nothing here decides which version is committed: a row, a frame or a decision does, and the
//! caller names the exact file that the fact names by its whole [`Header`]. The served serial and
//! the digest do not name one file.
//!
//! [`prepare`] writes `signed.next` and never writes over one that stands: its rename keeps a
//! taken name, and a system or a file system with no such rename writes nothing. [`settle`] proves
//! the whole body of the candidate before it renames it, and holds that file open until its name
//! was looked at again. Both sync the directory of the zone, `zones` and the state root each time,
//! also where a directory was there already, so a run again after a sync that failed repairs it.
//! Each removal and each move syncs too, also where nothing was left to do. No mount at the
//! directory of a zone or at one of its files is crossed. Where the system cannot say that,
//! because it has no `openat2`, nothing is written.
//!
//! A link, a directory or a pipe at `signed.zone` or `signed.next` stays where it is, and the
//! call is refused. One at `signed.zone.damaged` or `signed.next.foreign` moves to a free
//! `.aside` name, so it blocks no zone.
//!
//! The caller holds the write exclusion of the state root, the lock of the applier, from before a
//! call until it returns. So no writer of this server changes a name between a look and a rename.
//! A process that is not this server is not held by it: a name that such a process replaces after
//! the last look is not seen.

use std::fs::File;
use std::io::{BufReader, BufWriter, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dns_proto::Name;
use rustix::fs::FileType;
use zone::ZoneId;
use zone::signed_file::{Encoded, FailureClass, Header, Made, SignedFile, SignedFileError};

use crate::place::{self, Chain, Directory, PlaceError};

/// The name of the committed version in the directory of its zone.
pub const COMMITTED: &str = "signed.zone";

/// The name of the version that waits for the fact that commits it.
pub const NEXT: &str = "signed.next";

/// The name of a version that was proven wrong, moved aside.
pub const DAMAGED: &str = "signed.zone.damaged";

/// The name of a `signed.next` of another build or another zone, kept for a person.
pub const FOREIGN: &str = "signed.next.foreign";

/// The two files of [`can_sign_here`]. No [`prepare`] takes such a name, so a probe deletes only
/// its own files, also while a version of the zone is written.
const PROBE: [&str; 2] = [".signing.probe.1.tmp", ".signing.probe.2.tmp"];

/// How many `.aside` names are tried for what stands in the way of a move.
const ASIDE_NAMES: u32 = 64;

/// Which of the two versions of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Committed,
    Next,
}

impl Which {
    /// The name of its file.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Committed => COMMITTED,
            Self::Next => NEXT,
        }
    }
}

/// Why a signed version did not read.
#[derive(Debug, thiserror::Error)]
pub enum SignedUnread {
    /// The place of the file, or a directory on the way to it.
    #[error(transparent)]
    Place(#[from] PlaceError),
    #[error("{path}: {source}")]
    File {
        path: PathBuf,
        #[source]
        source: SignedFileError,
    },
}

impl SignedUnread {
    /// What the caller does with the file. A place that did not give the file says nothing about
    /// it.
    pub fn class(&self) -> FailureClass {
        match self {
            Self::Place(_) => FailureClass::Temporary,
            Self::File { source, .. } => source.class(),
        }
    }
}

/// Why [`prepare`] left no `signed.next` of its own.
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error(
        "the file cannot be written safely: it needs openat2 to cross no mount and a rename that \
         keeps a taken name, and the system, a filter of system calls or the file system lacks one"
    )]
    NoSafeReplace,
    /// A `signed.next` stands, with this header where it reads.
    #[error("a signed.next stands already")]
    NextStands(Option<Box<Header>>),
    /// A step failed. Where it was a sync after the rename, `signed.next` can stand: the caller
    /// calls [`discard_next`].
    #[error(transparent)]
    Place(PlaceError),
}

/// What [`settle`] did. Both hold the version that it proved.
#[derive(Debug)]
pub enum Settled {
    /// `signed.next` was the candidate, and is `signed.zone` now.
    Renamed(SignedFile),
    /// `signed.zone` was the candidate already.
    Already(SignedFile),
}

/// Why [`settle`] did not settle the candidate.
#[derive(Debug, thiserror::Error)]
pub enum SettleError {
    #[error(
        "the system cannot replace a file without crossing a mount: it has no openat2, or a \
         filter of system calls refuses it"
    )]
    NoSafeReplace,
    /// Neither file is a whole version with the header of the candidate. [`read`] says what each
    /// is.
    #[error("neither signed.next nor signed.zone is the version that was named")]
    NoCandidate,
    /// A file could not be read now, and it can be the candidate.
    #[error(transparent)]
    Unread(SignedUnread),
    #[error(transparent)]
    Place(PlaceError),
}

/// The error of a step of a write, with a system that cannot replace safely told apart.
fn prepare_error(error: PlaceError) -> PrepareError {
    match error {
        PlaceError::NoBeneath(_) | PlaceError::NoExclusiveRename(_) => PrepareError::NoSafeReplace,
        error => PrepareError::Place(error),
    }
}

fn settle_error(error: PlaceError) -> SettleError {
    match error {
        PlaceError::NoBeneath(_) => SettleError::NoSafeReplace,
        error => SettleError::Place(error),
    }
}

/// Whether this system can write these files under `state_root`: the open that crosses no mount
/// works. [`can_sign_here`] asks the file system of a zone too.
///
/// # Errors
///
/// [`PlaceError::NoBeneath`] where the system has no `openat2`, and a state root that does not
/// open.
pub fn can_replace(state_root: &Path) -> Result<(), PlaceError> {
    place::can_open_beneath(state_root)
}

/// Prove that [`prepare`] can write a signed version of the zone `id`, before a key is made for
/// it: with two empty files in the directory of the zone, it asks the file system for the rename
/// that keeps a taken name. The first rename goes to a free name, because a system can say "taken"
/// before it asks the file system. The second one goes to a taken name, which a file system that
/// ignores the flag writes over.
///
/// It proves this moment and not a later one. The directory of the zone is made where it is
/// missing, and stays. Both files go, also after an error. [`remove_probes`] deletes those that a
/// cut left. It writes, so a dry run does not call it. The caller holds the lock of the applier, so
/// no other probe runs.
///
/// # Errors
///
/// [`PlaceError::NoBeneath`] and [`PlaceError::NoExclusiveRename`] where the system or the file
/// system cannot do it, and the other errors of [`PlaceError`] where a step failed.
pub fn can_sign_here(state_root: &Path, id: &ZoneId) -> Result<(), PlaceError> {
    can_replace(state_root)?;
    let directory = &place::chain_made(state_root, id)?.zone;
    let [from, to] = PROBE;
    let moved = || {
        directory.write_temporary_by(from, |_| Ok(()))?;
        directory.rename_new(from, to)
    };
    no_probe(directory)?;
    let proved = moved().and_then(|free| Ok(free && !moved()?));
    let cleaned = no_probe(directory);
    let proved = proved?;
    cleaned?;
    match proved {
        true => Ok(()),
        false => Err(PlaceError::NoExclusiveRename(directory.path_of(to))),
    }
}

/// Write `encoded` as `signed.next` of the zone `id`, synced with each name on the way to it, and
/// give its header. Nothing is committed: the caller records the fact that names this header.
///
/// # Errors
///
/// [`PrepareError`]. A `signed.next` that stands stays as it is.
pub fn prepare(
    state_root: &Path,
    id: &ZoneId,
    encoded: &Encoded,
    made: &Made,
) -> Result<Header, PrepareError> {
    can_replace(state_root).map_err(prepare_error)?;
    let chain = place::chain_made(state_root, id).map_err(prepare_error)?;
    let directory = &chain.zone;
    let stands = || {
        let header = header_in(directory, NEXT).ok().flatten().map(Box::new);
        PrepareError::NextStands(header)
    };
    if directory.look(NEXT).map_err(prepare_error)?.is_some() {
        return Err(stands());
    }
    let temporary = temporary_name();
    let header = directory
        .write_temporary_by(&temporary, |file| {
            let mut out = BufWriter::new(file);
            let header = encoded.write_to(made, &mut out)?;
            out.flush()?;
            Ok(header)
        })
        .map_err(prepare_error)?;
    match directory.rename_new(&temporary, NEXT) {
        Ok(true) => {}
        // It arrived after the look.
        Ok(false) => {
            directory.remove(&temporary).ok();
            return Err(stands());
        }
        Err(error) => {
            directory.remove(&temporary).ok();
            return Err(prepare_error(error));
        }
    }
    chain.sync().map_err(prepare_error)?;
    Ok(header)
}

/// The header of the version `which` of the zone `id`, or `None` where no file stands there. It
/// proves nothing about the body, so it serves to find a candidate.
///
/// # Errors
///
/// [`SignedUnread`].
pub fn read_header(
    state_root: &Path,
    id: &ZoneId,
    which: Which,
) -> Result<Option<Header>, SignedUnread> {
    match place::chain(state_root, id)? {
        None => Ok(None),
        Some(chain) => header_in(&chain.zone, which.name()),
    }
}

fn header_in(directory: &Directory, name: &str) -> Result<Option<Header>, SignedUnread> {
    let Some((file, _, _)) = directory.open(name)? else {
        return Ok(None);
    };
    Header::read_from(&mut BufReader::new(file))
        .map(Some)
        .map_err(|source| SignedUnread::File {
            path: directory.path_of(name),
            source,
        })
}

/// The version `which` of the zone `id`, whose apex is `apex`, read and proved whole, or `None`
/// where no file stands there.
///
/// # Errors
///
/// [`SignedUnread`].
pub fn read(
    state_root: &Path,
    id: &ZoneId,
    apex: &Name<'_>,
    which: Which,
) -> Result<Option<SignedFile>, SignedUnread> {
    match place::chain(state_root, id)? {
        None => Ok(None),
        Some(chain) => file_in(&chain.zone, which.name(), apex),
    }
}

/// The version at `name`, read whole through one descriptor.
fn file_in(
    directory: &Directory,
    name: &str,
    apex: &Name<'_>,
) -> Result<Option<SignedFile>, SignedUnread> {
    let Some((mut file, length, _)) = directory.open(name)? else {
        return Ok(None);
    };
    SignedFile::read_from(apex, length, &mut file)
        .map(Some)
        .map_err(|source| SignedUnread::File {
            path: directory.path_of(name),
            source,
        })
}

/// A file that was proved, held open, so its identity names no other file while this lives.
struct Proved {
    _held: File,
    named: place::FileId,
}

/// The version at `name` where it is the one of `candidate`, with its file held open. The header
/// is compared first, on the descriptor that the body is then read through, so a file with another
/// header is not decoded.
fn candidate_in(
    directory: &Directory,
    name: &str,
    apex: &Name<'_>,
    candidate: &Header,
) -> Result<Option<(SignedFile, Proved)>, SignedUnread> {
    let Some((mut file, length, named)) = directory.open(name)? else {
        return Ok(None);
    };
    let unread = |source| SignedUnread::File {
        path: directory.path_of(name),
        source,
    };
    let header = Header::read_from(&mut BufReader::new(&file)).map_err(unread)?;
    if header != *candidate {
        return Ok(None);
    }
    file.rewind()
        .map_err(|source| unread(SignedFileError::Io(source)))?;
    place::body_read();
    let read = SignedFile::read_from(apex, length, &mut file).map_err(unread)?;
    // The file can have been written over between the two reads.
    Ok((read.header() == candidate).then_some((read, Proved { _held: file, named })))
}

/// Make the version whose header is `candidate` the committed one of the zone `id`, and give it:
/// `signed.next` is read whole and renamed to `signed.zone`, or `signed.zone` is read whole and is
/// it already. Each name on the way is synced before this returns, in both cases, so a start that
/// serves a file calls it too.
///
/// A file that is damaged or does not read at one name does not stop the judgement of the other.
///
/// # Errors
///
/// [`SettleError`]. No file moved, with two cases. Where the error is a sync after the rename, a
/// run again finds the candidate at `signed.zone`. [`PlaceError::Changed`] at `signed.zone` can
/// come after the rename too: the name was then replaced, the candidate can be gone, and a run
/// again can give [`SettleError::NoCandidate`].
pub fn settle(
    state_root: &Path,
    id: &ZoneId,
    apex: &Name<'_>,
    candidate: &Header,
) -> Result<Settled, SettleError> {
    can_replace(state_root).map_err(settle_error)?;
    let Some(chain) = place::chain(state_root, id).map_err(settle_error)? else {
        return Err(SettleError::NoCandidate);
    };
    let mut unread = None;
    match candidate_in(&chain.zone, NEXT, apex, candidate) {
        Ok(Some((file, proved))) => {
            rename_next(&chain, &proved)?;
            return Ok(Settled::Renamed(file));
        }
        Ok(None) => {}
        Err(error) if error.class() == FailureClass::Temporary => unread = Some(error),
        Err(_) => {}
    }
    match candidate_in(&chain.zone, COMMITTED, apex, candidate) {
        Ok(Some((file, proved))) => {
            still(&chain.zone, COMMITTED, &proved)?;
            chain.sync().map_err(settle_error)?;
            return Ok(Settled::Already(file));
        }
        Ok(None) => {}
        Err(error) if error.class() == FailureClass::Temporary => unread = Some(error),
        Err(_) => {}
    }
    Err(match unread {
        Some(error) => match error {
            SignedUnread::Place(PlaceError::NoBeneath(_)) => SettleError::NoSafeReplace,
            error => SettleError::Unread(error),
        },
        None => SettleError::NoCandidate,
    })
}

/// Refuse where `name` no longer stands for the file that was proved.
fn still(directory: &Directory, name: &str, proved: &Proved) -> Result<(), SettleError> {
    match directory.still(name, proved.named) {
        true => Ok(()),
        false => Err(settle_error(PlaceError::Changed(directory.path_of(name)))),
    }
}

/// Make the file that was proved at `signed.next` the committed one: where the name still stands
/// for it, and the destination is a regular file of this file system or nothing. Where the two
/// names are of one file already, a rename does nothing, so `signed.next` is deleted. The name of
/// the committed file is looked at again after the syncs.
fn rename_next(chain: &Chain, proved: &Proved) -> Result<(), SettleError> {
    let directory = &chain.zone;
    deletable(directory, COMMITTED).map_err(settle_error)?;
    let there = match directory.look(COMMITTED).map_err(settle_error)? {
        None => None,
        Some(_) => Some(directory.named(COMMITTED).map_err(settle_error)?),
    };
    still(directory, NEXT, proved)?;
    match there {
        Some(named) if named == proved.named => {
            directory.remove(NEXT).map_err(settle_error)?;
        }
        _ => directory.rename(NEXT, COMMITTED).map_err(settle_error)?,
    }
    chain.sync().map_err(settle_error)?;
    still(directory, COMMITTED, proved)
}

/// Refuse anything at `name` but a regular file or nothing, before a deletion or a rename over
/// it. It looks and does not open, because neither needs a right on the file. A mount at the file
/// refuses a deletion itself.
fn deletable(directory: &Directory, name: &str) -> Result<(), PlaceError> {
    let path = || directory.path_of(name);
    match directory.look(name)? {
        None | Some(FileType::RegularFile) => Ok(()),
        Some(FileType::Symlink) => Err(PlaceError::Link(path())),
        Some(FileType::Directory) => Err(PlaceError::Directory(path())),
        Some(_) => Err(PlaceError::NotRegular(path())),
    }
}

/// Delete `signed.next` of the zone `id`, which no fact names, and sync, also where nothing was
/// there. Whether it was there. A link, a directory or a pipe there stays.
///
/// # Errors
///
/// [`PlaceError`].
pub fn discard_next(state_root: &Path, id: &ZoneId) -> Result<bool, PlaceError> {
    let Some(directory) = place::zone_for_delete(state_root, id, |name| name == NEXT)? else {
        return Ok(false);
    };
    deletable(&directory, NEXT)?;
    let removed = directory.remove(NEXT)?;
    directory.sync()?;
    Ok(removed)
}

/// Move the version `which`, which was proven wrong, to `signed.zone.damaged`, over an older one.
/// Whether it was there.
///
/// # Errors
///
/// [`PlaceError`], also where a link or something that is not a regular file stands there.
pub fn set_aside(state_root: &Path, id: &ZoneId, which: Which) -> Result<bool, PlaceError> {
    moved(state_root, id, which.name(), DAMAGED)
}

/// Move a `signed.next` of another build or another zone to `signed.next.foreign`, over an older
/// one, so the next [`prepare`] can write. Whether it was there.
///
/// # Errors
///
/// [`PlaceError`], as for [`set_aside`].
pub fn set_aside_foreign(state_root: &Path, id: &ZoneId) -> Result<bool, PlaceError> {
    moved(state_root, id, NEXT, FOREIGN)
}

/// Give the regular file `from` the name `to`, over a regular file that stands there, and sync,
/// also where `from` is not there, so a run again after a sync that failed holds the move.
fn moved(state_root: &Path, id: &ZoneId, from: &str, to: &str) -> Result<bool, PlaceError> {
    let Some(directory) = place::zone_for_delete(state_root, id, |name| name == from)? else {
        return Ok(false);
    };
    let Some((_held, _, named)) = directory.open(from)? else {
        directory.sync()?;
        return Ok(false);
    };
    match directory.look(to)? {
        None => {}
        Some(FileType::RegularFile) => {
            // Two names of one file: a rename does nothing, so the first name goes.
            if directory.named(to)? == named {
                directory.remove(from)?;
                directory.sync()?;
                return Ok(true);
            }
        }
        Some(_) => aside(&directory, to)?,
    }
    directory.rename(from, to)?;
    directory.sync()?;
    Ok(true)
}

/// Move what stands at `name`, which is no regular file, to the first free name of `<name>.aside`,
/// `<name>.aside.2` and on, for a person. The server never reads nor deletes what it moved.
fn aside(directory: &Directory, name: &str) -> Result<(), PlaceError> {
    for at in 1..=ASIDE_NAMES {
        let kept = match at {
            1 => format!("{name}.aside"),
            _ => format!("{name}.aside.{at}"),
        };
        if directory.rename_new(name, &kept)? {
            return Ok(());
        }
    }
    Err(PlaceError::NotRegular(directory.path_of(name)))
}

/// Delete both versions of the zone `id`, which is not signed any more: `signed.next` first, so a
/// cut never leaves only the version that nobody committed. It syncs also where nothing was left.
/// Whether anything went. Where a link, a directory or a pipe stands at one of the two names,
/// nothing goes.
///
/// # Errors
///
/// [`PlaceError`].
pub fn remove(state_root: &Path, id: &ZoneId) -> Result<bool, PlaceError> {
    let Some(directory) =
        place::zone_for_delete(state_root, id, |name| name == NEXT || name == COMMITTED)?
    else {
        return Ok(false);
    };
    deletable(&directory, NEXT)?;
    deletable(&directory, COMMITTED)?;
    let next = directory.remove(NEXT)?;
    directory.sync()?;
    let committed = directory.remove(COMMITTED)?;
    directory.sync()?;
    Ok(next || committed)
}

/// Delete the files that a cut [`can_sign_here`] left in the directory of each zone, signed or not.
/// Only a start calls it, before any write of its run. A directory is synced where a file went. The
/// answer has each zone whose files could not go, with why, and such a zone stops no other one.
///
/// # Errors
///
/// `zones` itself, where it does not read.
pub fn remove_probes(state_root: &Path) -> Result<Vec<(ZoneId, PlaceError)>, PlaceError> {
    let mut failed = Vec::new();
    let Some(zones) = place::zones(state_root)? else {
        return Ok(failed);
    };
    for name in zones.names()? {
        let Ok(id) = ZoneId::new(&name) else {
            continue;
        };
        let removed = place::zone_to_change(&zones, id.as_str(), |name| PROBE.contains(&name))
            .and_then(|directory| directory.map_or(Ok(false), |directory| no_probe(&directory)));
        match removed {
            Ok(_) | Err(PlaceError::DirectoryLink(_) | PlaceError::NotDirectory(_)) => {}
            Err(error) => failed.push((id, error)),
        }
    }
    Ok(failed)
}

/// Delete both files of a probe from `directory`, and sync where one went, also where the other one
/// stays. Whether one went. The first error of a deletion comes before that of the sync.
fn no_probe(directory: &Directory) -> Result<bool, PlaceError> {
    let gone = PROBE.map(|name| directory.remove(name));
    let any = gone.iter().any(|gone| matches!(gone, Ok(true)));
    let synced = match any {
        true => directory.sync(),
        false => Ok(()),
    };
    for gone in gone {
        gone?;
    }
    synced.map(|()| any)
}

/// Delete each temporary file that a cut [`prepare`] left in the directory of the zone `id`, and
/// sync. Only a start calls it, before any write of its run. The names that went, in order.
///
/// # Errors
///
/// [`PlaceError`].
pub fn remove_strays(state_root: &Path, id: &ZoneId) -> Result<Vec<String>, PlaceError> {
    let Some(directory) = place::zone_for_delete(state_root, id, stray)? else {
        return Ok(Vec::new());
    };
    let strays: Vec<String> = directory
        .names()?
        .into_iter()
        .filter(|name| stray(name))
        .collect();
    for name in &strays {
        directory.remove(name)?;
    }
    directory.sync()?;
    Ok(strays)
}

/// Whether `name` is a temporary file of [`prepare`].
pub(crate) fn stray(name: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    name.strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(NEXT))
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .and_then(|numbers| numbers.split_once('.'))
        .is_some_and(|(process, count)| digits(process) && digits(count))
}

/// A name of a temporary file that no other write of this process takes.
fn temporary_name() -> String {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    format!(
        ".{NEXT}.{}.{}.tmp",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
