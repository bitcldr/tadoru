//! The files of the copy of a secondary zone in `STATE_ROOT/zones/<zone-id>/`:
//!
//! - `secondary.zone`, the copy as its transfer gave it, with header lines that name its serial,
//!   its primary, the time of its transfer, the deadline that its load set and the mark of what
//!   the ZONEMD verification of its load found ([`zone::copy::Copy`] writes and reads the text,
//!   and [`CopyMark`] is the mark). A copy that an older build wrote has no mark;
//! - `secondary.checked`, the last check that worked, a small TOML file that each such check
//!   writes, so the copy is not written again for a check ([`Checked`]);
//! - the temporary file of each, `.secondary.zone.<pid>.<n>.tmp` and
//!   `.secondary.checked.<pid>.<n>.tmp`, written and synced before its rename;
//! - `secondary.zone.damaged`, a copy that a start could not read, or that a load had marked
//!   `verified` and whose ZONEMD verification fails at a start, moved aside for a person.
//!
//! A load writes the temporary file of the copy first, outside the lock of its writer, with
//! [`stage`], and puts it in place under that lock with [`Staged::install`]: a rename and a sync of
//! the directory. A check that worked writes `secondary.checked` with [`write_checked`]. A start
//! reads both with [`read`]. The deadline of the copy is the `expires` of `secondary.checked`
//! where that file names the serial of the copy and a check at or after its transfer, and else the
//! `expires` of the header of the copy. So each deadline is one that a load or a check of this copy
//! set, and a restart never moves it. The last check of the copy follows the same rule: the
//! `checked` of that file where it gives the deadline ([`Stored::checked`]), and else the transfer.
//! A check of an older copy at the same serial never counts: the install of a copy and its move
//! aside delete `secondary.checked` first.
//!
//! Each file of the state root opens through the held directories of [`place`]: no link is
//! followed, nothing waits on a named pipe, and only a regular file is read. The files are node
//! state: no cluster converges on them, no archive holds them, and the copy comes back from the
//! primaries.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::{Name, Serial};
use file_io::file_error::FileError;
use rustix::fs::FileType;
use zone::ZoneId;
use zone::copy::{Copy, CopyHeader, CopyMark, CopyOver, CopyReadError, RootRecords, Signer};

use crate::place;
use crate::signed_zones::{self, COMMITTED, NEXT};
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;
pub use crate::place::PlaceError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mark_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod over_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod restore_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod root_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod serial_tests;

/// The name of the copy in the directory of its zone.
pub const COPY: &str = zone::copy::COPY_FILE;

/// The name of the last check that worked in the directory of its zone.
pub const CHECKED: &str = "secondary.checked";

/// The name of a copy that a start could not read, or whose verification at a start shows that
/// the disk changed it, moved aside.
pub const DAMAGED: &str = "secondary.zone.damaged";

/// The end of the name of a directory that stood where `secondary.checked` or
/// `secondary.zone.damaged` belongs, moved aside for a person: `secondary.checked.aside`, then
/// `.aside.2` and on.
pub const ASIDE: &str = "aside";

/// The most names that a directory moved aside tries, past which the move is refused.
const ASIDE_NAMES: usize = 1_000;

/// The form of `secondary.checked` that this build writes and reads.
const CHECKED_FORM: i64 = 1;

/// The most octets of `secondary.checked`, which holds five short lines.
const CHECKED_LONGEST: u64 = 64 * 1024;

/// Why the copy of a secondary did not read at a start.
#[derive(Debug, thiserror::Error)]
pub enum CopyUnread {
    /// The place of the copy, or a directory on the way to it.
    #[error(transparent)]
    Place(#[from] PlaceError),
    /// The octets are not UTF-8.
    #[error("{0} is not UTF-8 text")]
    NotText(PathBuf),
    /// The text is no copy, or its records break a rule of a copy.
    #[error("{path}: {source}")]
    Copy {
        path: PathBuf,
        #[source]
        source: Box<CopyReadError>,
    },
}

impl CopyUnread {
    /// Whether what stands at the place of the copy is what failed: a file past the most text that
    /// a copy can hold ([`Copy::MAX_TEXT`]), a text that is not UTF-8, one that is no copy, or a
    /// directory, which no load can rename over. Such a place goes aside to
    /// `secondary.zone.damaged` ([`set_aside`]). A place that failed otherwise, such as a link, a
    /// read that the system refused or a file that the memory cannot hold, keeps what stands
    /// there, and the next load renames over it.
    pub fn damaged(&self) -> bool {
        matches!(
            self,
            Self::NotText(_)
                | Self::Copy { .. }
                | Self::Place(PlaceError::TooLarge { .. } | PlaceError::Directory(_))
        )
    }
}

/// Why a `secondary.checked` that stands counts for nothing at a start.
#[derive(Debug, thiserror::Error)]
pub enum Unchecked {
    /// It names another serial than the copy: a crash came between the rename of a new copy and
    /// its check.
    #[error("{CHECKED} names the serial {0}, not the serial of the copy")]
    OtherSerial(Serial),
    /// It names the serial of the copy, and a check before the transfer of the copy: a check of
    /// an older copy at the same serial, which a hand or an older build left.
    #[error("{CHECKED} names a check before the transfer of the copy")]
    Before(SystemTime),
    /// Its place did not read.
    #[error(transparent)]
    Place(PlaceError),
    /// Its text did not read.
    #[error(transparent)]
    Invalid(FileError),
}

/// The last check of a copy that worked, as `secondary.checked` holds it: the serial that the check
/// found, when it worked, the deadline that it set, and the primary that answered. Each time is in
/// whole seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    serial: Serial,
    checked: SystemTime,
    expires: SystemTime,
    from: SocketAddr,
}

impl Checked {
    /// A check of the serial `serial` that worked at `checked` and set the deadline `expires`, by
    /// an answer of `from`. The times drop what is past their whole seconds.
    pub fn new(serial: Serial, checked: SystemTime, expires: SystemTime, from: SocketAddr) -> Self {
        Self {
            serial,
            checked: whole(checked),
            expires: whole(expires),
            from,
        }
    }

    pub fn serial(&self) -> Serial {
        self.serial
    }

    pub fn checked(&self) -> SystemTime {
        self.checked
    }

    pub fn expires(&self) -> SystemTime {
        self.expires
    }

    pub fn from(&self) -> SocketAddr {
        self.from
    }

    /// The text of the file.
    fn to_text(&self) -> String {
        let time = file_io::moment::to_datetime;
        format!(
            "form = {CHECKED_FORM}\nserial = {}\nchecked = {}\nexpires = {}\nfrom = \"{}\"\n",
            self.serial.value(),
            time(self.checked),
            time(self.expires),
            self.from,
        )
    }

    /// The check that the text of a `secondary.checked` at `path` holds: the form of this build,
    /// and each key once, with no other key.
    fn read(path: &Path, bytes: &[u8]) -> Result<Self, FileError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            form: i64,
            serial: i64,
            checked: toml::value::Datetime,
            expires: toml::value::Datetime,
            from: String,
        }
        let invalid = |setting: &str, problem: &str| FileError::invalid(path, setting, problem);
        let text = std::str::from_utf8(bytes).map_err(|_| invalid(CHECKED, "it is not UTF-8"))?;
        let raw: Raw = toml::from_str(text).map_err(|_| {
            invalid(
                CHECKED,
                "it is not TOML, or a key is missing, unknown or of another type",
            )
        })?;
        if raw.form != CHECKED_FORM {
            return Err(invalid("form", "this build reads the form 1 alone"));
        }
        let serial = u32::try_from(raw.serial)
            .map_err(|_| invalid("serial", "a serial is from 0 to 4294967295"))?;
        let moment = |setting: &str, datetime: &toml::value::Datetime| {
            file_io::moment::from_datetime(datetime)
                .map_err(|unreadable| invalid(setting, unreadable.reason()))
        };
        let from = raw
            .from
            .parse()
            .map_err(|_| invalid("from", "it is no address with a port"))?;
        Ok(Self::new(
            Serial::new(serial),
            moment("checked", &raw.checked)?,
            moment("expires", &raw.expires)?,
            from,
        ))
    }
}

/// The text of a copy in `secondary.zone`: a [`Copy`] of a secondary, or the [`RootRecords`] of a
/// local root. Both write the same header and read by the rules of their own type.
pub trait CopyText: Sized {
    /// The text of `secondary.zone` for the copy, with its header.
    fn text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
    ) -> String;

    /// The copy of the zone `id` at `apex` that `text` holds, with its header. `signer` says whether
    /// the copy of a secondary can have the records of a signer.
    fn read_text(
        id: ZoneId,
        apex: &Name<'static>,
        text: &str,
        signer: Signer,
    ) -> Result<(CopyHeader, Self), CopyReadError>;
}

impl CopyText for Copy {
    fn text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
    ) -> String {
        self.to_text(from, transferred, expires, mark)
    }

    fn read_text(
        id: ZoneId,
        apex: &Name<'static>,
        text: &str,
        signer: Signer,
    ) -> Result<(CopyHeader, Self), CopyReadError> {
        match signer {
            Signer::Refused => Copy::read(id, apex.clone(), text),
            Signer::Taken => Copy::read_signed(id, apex.clone(), text),
        }
    }
}

/// The copy of a local root is always at the root and holds the records of its signer, so it reads
/// no apex and no [`Signer`].
impl CopyText for RootRecords {
    fn text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
    ) -> String {
        self.to_text(from, transferred, expires, mark)
    }

    fn read_text(
        id: ZoneId,
        _apex: &Name<'static>,
        text: &str,
        _signer: Signer,
    ) -> Result<(CopyHeader, Self), CopyReadError> {
        RootRecords::read(id, text)
    }
}

/// A shared copy writes and reads as the copy that it holds, so a caller that holds an `Arc`
/// stages it as it is.
impl<C: CopyText> CopyText for std::sync::Arc<C> {
    fn text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
    ) -> String {
        C::text(self, from, transferred, expires, mark)
    }

    fn read_text(
        id: ZoneId,
        apex: &Name<'static>,
        text: &str,
        signer: Signer,
    ) -> Result<(CopyHeader, Self), CopyReadError> {
        C::read_text(id, apex, text, signer)
            .map(|(header, copy)| (header, std::sync::Arc::new(copy)))
    }
}

/// The copy that a start read, with its header, which holds its mark, and its deadline: a
/// [`Copy`] of a secondary by default, or the [`RootRecords`] of a local root.
#[derive(Debug)]
pub struct Stored<C = Copy> {
    copy: C,
    header: CopyHeader,
    deadline: SystemTime,
    checked: Option<SystemTime>,
    unchecked: Option<Unchecked>,
}

impl<C> Stored<C> {
    /// The copy, built by the rules of its type, a copy of a secondary with the warnings of its
    /// build.
    pub fn copy(&self) -> &C {
        &self.copy
    }

    pub fn into_copy(self) -> C {
        self.copy
    }

    /// The header lines of the copy, with its mark ([`CopyHeader::mark`]), which is `None` for a
    /// copy that an older build wrote.
    pub fn header(&self) -> &CopyHeader {
        &self.header
    }

    /// The deadline of the copy: the `expires` of `secondary.checked` where it names the serial of
    /// the copy and a check at or after its transfer, and else the `expires` of the header.
    pub fn deadline(&self) -> SystemTime {
        self.deadline
    }

    /// The last check of the copy that worked: the `checked` of `secondary.checked` where it
    /// gave the deadline ([`Stored::deadline`]), and else `None`, where the transfer is the last
    /// moment that found the copy current.
    pub fn checked(&self) -> Option<SystemTime> {
        self.checked
    }

    /// Why a `secondary.checked` that stands counted for nothing, for a warning. `None` where it
    /// gave the deadline or is not there.
    pub fn unchecked(&self) -> Option<&Unchecked> {
        self.unchecked.as_ref()
    }
}

/// Where the copy of `id` is, under `state_root`.
pub fn path(state_root: &Path, id: &ZoneId) -> PathBuf {
    directory_path(state_root, id).join(COPY)
}

/// Where the last check of the copy of `id` that worked is, under `state_root`.
pub fn checked_path(state_root: &Path, id: &ZoneId) -> PathBuf {
    directory_path(state_root, id).join(CHECKED)
}

/// Where a copy of `id` that a start could not read goes, under `state_root`.
pub fn damaged_path(state_root: &Path, id: &ZoneId) -> PathBuf {
    directory_path(state_root, id).join(DAMAGED)
}

fn directory_path(state_root: &Path, id: &ZoneId) -> PathBuf {
    state_root.join(crate::zones::DIR).join(id.as_str())
}

/// The text of a copy, written to its temporary file and synced, and not yet in place. A drop
/// before [`Staged::install`] deletes the temporary file.
#[derive(Debug)]
pub struct Staged {
    directory: place::Directory,
    /// The name of the temporary file, until the rename takes it.
    temporary: Option<String>,
    /// Where the stamp of the deadline of the header starts in the text, and its width.
    stamp: (u64, usize),
    /// The transport that the header of the text names.
    over: CopyOver,
}

/// Write the copy `copy` of the zone `id`, which the primary `from` gave in a transfer that ended
/// at `transferred`, whose load sets the deadline `expires`, and whose ZONEMD verification gave
/// the mark `mark`, to a temporary file in the directory of the zone, and sync it. The mark is in
/// the same file as the copy, so the rename of [`Staged::install`] puts both in place at once.
/// The directories up to the zone are made where they are missing, each with a sync of the
/// directory above it. Nothing is in place until [`Staged::install`], so a crash before it leaves
/// the copy that stood, and a stray temporary file that [`remove_strays`] deletes. The copy came
/// over plain TCP, so its header holds no line of the transport.
pub fn stage<C: CopyText>(
    state_root: &Path,
    id: &ZoneId,
    copy: &C,
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
    mark: CopyMark,
) -> Result<Staged, PlaceError> {
    let text = copy.text(from, transferred, expires, mark);
    stage_text(state_root, id, text, CopyOver::Tcp)
}

/// [`stage`] for the copy of a secondary whose transfer the TSIG key `key` signed, over the
/// transport `over`: its text names the key in its header (form 3), so a start reads which key
/// proved the copy, and the transport where it is not TCP, so a start reads it too. With no key
/// and over TCP, the text of [`stage`].
#[allow(clippy::too_many_arguments)]
pub fn stage_keyed(
    state_root: &Path,
    id: &ZoneId,
    copy: &Copy,
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
    mark: CopyMark,
    key: Option<&Name<'static>>,
    over: CopyOver,
) -> Result<Staged, PlaceError> {
    let text = copy.to_text_keyed(from, transferred, expires, mark, key, over);
    stage_text(state_root, id, text, over)
}

/// The write of `text`, the text of a copy of zone `id` whose header names the transport `over`,
/// to a temporary file, for [`stage`].
fn stage_text(
    state_root: &Path,
    id: &ZoneId,
    text: String,
    over: CopyOver,
) -> Result<Staged, PlaceError> {
    // With no `openat2`, only a first copy, where no file of the store stands.
    let directory = place::zone_to_write(state_root, id, Some(restore_deletes_name))?;
    let length = u64::try_from(text.len()).unwrap_or(u64::MAX);
    // The text of a copy is at most this bound, so the reader of a start takes every file that a
    // stage writes. The check holds the writer and the reader to the same bound.
    if length > Copy::MAX_TEXT {
        return Err(PlaceError::TooLarge {
            path: directory.path_of(COPY),
            length,
            limit: Copy::MAX_TEXT,
        });
    }
    let stamp = stamp_of(&text);
    let temporary = temporary_name(COPY);
    directory.write_temporary(&temporary, text.as_bytes())?;
    Ok(Staged {
        directory,
        temporary: Some(temporary),
        stamp,
        over,
    })
}

/// The line of the deadline in the header of the text of a copy.
const EXPIRES_LINE: &str = "\n;expires=";

/// Where the stamp of the deadline starts in `text`, the text of a copy, and its width, up to the
/// end of its line. The header of each copy holds the line.
fn stamp_of(text: &str) -> (u64, usize) {
    let start = text
        .find(EXPIRES_LINE)
        .map_or(0, |at| at + EXPIRES_LINE.len());
    let width = text[start..].find('\n').unwrap_or(0);
    (u64::try_from(start).unwrap_or(0), width)
}

impl Staged {
    /// Put `expires`, in whole seconds, in the header of the staged copy in place of the deadline
    /// that [`stage`] wrote, and sync the temporary file. A load decides its deadline under the
    /// lock of its writer, after the text was staged outside it. The stamp keeps its width, so
    /// only its own bytes change.
    ///
    /// # Errors
    ///
    /// A copy that is in place already, a stamp of another width than the one that stands, which
    /// writes nothing, and a write or a sync that failed.
    pub fn set_expires(&mut self, expires: SystemTime) -> Result<(), PlaceError> {
        let Some(temporary) = self.temporary.as_deref() else {
            return Err(PlaceError::Io {
                path: self.directory.path_of(COPY),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the staged copy is in place already",
                ),
            });
        };
        let stamp = file_io::moment::to_datetime(whole(expires)).to_string();
        let (offset, width) = self.stamp;
        if stamp.len() != width {
            return Err(PlaceError::Io {
                path: self.directory.path_of(temporary),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("the deadline {stamp} is not as wide as the stamp of the staged copy"),
                ),
            });
        }
        self.directory
            .overwrite(temporary, offset, stamp.as_bytes())
    }

    /// The transport that the header of the staged copy names, so the stamp of its load and its
    /// file on the disk name one transport.
    pub fn over(&self) -> CopyOver {
        self.over
    }

    /// The path of the temporary file.
    pub fn path(&self) -> PathBuf {
        self.directory
            .path_of(self.temporary.as_deref().unwrap_or(COPY))
    }

    /// Put the copy in place: the deletion of `secondary.checked` and a sync of the directory, so
    /// no check of the copy before it counts for this one, then the rename of the temporary file
    /// over `secondary.zone` and a sync of the directory. A directory at `secondary.checked` goes
    /// aside for a person ([`ASIDE`]). A failure before the rename deletes the temporary file and
    /// leaves the copy that stood, with no check, unless its deletion is what failed: its deadline
    /// is then the one of its load, which is no later. A sync that fails after the rename leaves the new copy in
    /// place, and a power loss can still bring back the one before it. The caller takes each
    /// failure as a load that failed. The directory that the stage held, for the check of the
    /// copy ([`Installed::write_checked`]).
    pub fn install(mut self) -> Result<Installed, PlaceError> {
        let installed = Installed {
            directory: self.directory.try_clone()?,
        };
        let Some(temporary) = self.temporary.take() else {
            return Ok(installed);
        };
        let renamed =
            without_check(&self.directory).and_then(|()| self.directory.rename(&temporary, COPY));
        if let Err(error) = renamed {
            self.directory.remove(&temporary).ok();
            return Err(error);
        }
        self.directory.sync().map(|()| installed)
    }
}

/// A copy in place, with the directory of the zone that its stage held.
#[derive(Debug)]
pub struct Installed {
    directory: place::Directory,
}

impl Installed {
    /// Write `checked`, the check of the copy in place, as [`write_checked`] writes it, through the
    /// directory that the stage held. So a check after the first copy of a system with no
    /// `openat2` goes where that copy went, and opens nothing again.
    pub fn write_checked(&self, checked: &Checked) -> Result<(), PlaceError> {
        checked_in(&self.directory, checked)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(temporary) = self.temporary.take() {
            self.directory.remove(&temporary).ok();
        }
    }
}

/// Write `checked`, the last check of the copy of `id` that worked, all of it or none of it: a
/// temporary file, its sync, a rename over `secondary.checked` and a sync of the directory. The
/// directories up to the zone are made where they are missing. A failure before the rename leaves
/// the file that stood, and deletes the temporary file. A sync of the directory that fails comes
/// after the rename, so the new file stands, and a power loss can still bring back the one before
/// it. The directory of the zone opens with no mount crossed, and a system with no `openat2`
/// refuses the write: a check replaces the one that stands.
pub fn write_checked(state_root: &Path, id: &ZoneId, checked: &Checked) -> Result<(), PlaceError> {
    checked_in(&place::zone_to_write(state_root, id, None)?, checked)
}

/// The write of [`write_checked`] in the held directory of a zone.
fn checked_in(directory: &place::Directory, checked: &Checked) -> Result<(), PlaceError> {
    let temporary = temporary_name(CHECKED);
    directory.write_temporary(&temporary, checked.to_text().as_bytes())?;
    // No file renames over a directory, so one at the name goes aside first.
    let renamed = match directory.holds_directory(CHECKED) {
        true => aside(directory, CHECKED),
        false => Ok(()),
    }
    .and_then(|()| directory.rename(&temporary, CHECKED));
    if let Err(error) = renamed {
        directory.remove(&temporary).ok();
        return Err(error);
    }
    directory.sync()
}

/// The copy of the zone `id` as a start reads it: as [`read`], and refused where a mount stands at
/// the directory of the zone, since the copy beneath it can be that of another node. On a system
/// with no `openat2`, a directory on another device than `zones` counts as that mount.
///
/// # Errors
///
/// As [`read`], and [`PlaceError::MountPoint`] at a mount.
pub fn read_at_start(
    state_root: &Path,
    id: &ZoneId,
    apex: &Name<'static>,
    signer: Signer,
) -> Result<Option<Stored>, CopyUnread> {
    if let Some(mount) = place::mount_at(state_root, id)? {
        return Err(CopyUnread::Place(PlaceError::MountPoint(mount)));
    }
    read(state_root, id, apex, signer)
}

/// The copy of the local root `id` as a start reads it: as [`read_root`], and refused at a mount
/// as [`read_at_start`] refuses it.
///
/// # Errors
///
/// As [`read_root`], and [`PlaceError::MountPoint`] at a mount.
pub fn read_root_at_start(
    state_root: &Path,
    id: &ZoneId,
) -> Result<Option<Stored<RootRecords>>, CopyUnread> {
    if let Some(mount) = place::mount_at(state_root, id)? {
        return Err(CopyUnread::Place(PlaceError::MountPoint(mount)));
    }
    read_root(state_root, id)
}

/// The copy of the local root `id` under `state_root`, as [`read`] reads the copy of a secondary,
/// by the rules of [`RootRecords::whole`]: the records of a signer read back as the variants of
/// their types. A file of a copy of a secondary at another apex does not read as a root.
///
/// # Errors
///
/// As [`read`].
pub fn read_root(
    state_root: &Path,
    id: &ZoneId,
) -> Result<Option<Stored<RootRecords>>, CopyUnread> {
    read_as(state_root, id, &Name::root(), Signer::Taken)
}

/// The copy of the zone `id` at `apex` under `state_root`, with its header and its deadline, or
/// `None` where there is no copy. The copy builds by the rules of a copy, so a copy that loaded
/// with warnings loads again with them. A `secondary.checked` of another serial, or one that does
/// not read, counts for nothing, and [`Stored::unchecked`] says why. A copy with the records of a
/// signer reads where `signer` takes them.
///
/// # Errors
///
/// The place of the copy or of a directory on the way to it, and a copy that does not read:
/// [`CopyUnread::damaged`] says which of them go aside.
pub fn read(
    state_root: &Path,
    id: &ZoneId,
    apex: &Name<'static>,
    signer: Signer,
) -> Result<Option<Stored>, CopyUnread> {
    read_as(state_root, id, apex, signer)
}

/// [`read`] for a copy of either type.
fn read_as<C: CopyText>(
    state_root: &Path,
    id: &ZoneId,
    apex: &Name<'static>,
    signer: Signer,
) -> Result<Option<Stored<C>>, CopyUnread> {
    let Some(directory) = place::zone(state_root, id)? else {
        return Ok(None);
    };
    let Some(bytes) = directory.read(COPY, Copy::MAX_TEXT)? else {
        return Ok(None);
    };
    let path = directory.path_of(COPY);
    let text = std::str::from_utf8(&bytes).map_err(|_| CopyUnread::NotText(path.clone()))?;
    let (header, copy) =
        C::read_text(id.clone(), apex, text, signer).map_err(|source| CopyUnread::Copy {
            path,
            source: Box::new(source),
        })?;
    let checked = match directory.read(CHECKED, CHECKED_LONGEST) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => Checked::read(&directory.path_of(CHECKED), &bytes)
            .map(Some)
            .map_err(Unchecked::Invalid),
        Err(place) => Err(Unchecked::Place(place)),
    };
    let (deadline, last_check, unchecked) = match checked {
        Ok(Some(checked))
            if checked.serial == header.serial() && checked.checked >= header.transferred() =>
        {
            (checked.expires, Some(checked.checked), None)
        }
        Ok(Some(checked)) if checked.serial == header.serial() => (
            header.expires(),
            None,
            Some(Unchecked::Before(checked.checked)),
        ),
        Ok(Some(checked)) => (
            header.expires(),
            None,
            Some(Unchecked::OtherSerial(checked.serial)),
        ),
        Ok(None) => (header.expires(), None, None),
        Err(unchecked) => (header.expires(), None, Some(unchecked)),
    };
    Ok(Some(Stored {
        copy,
        header,
        deadline,
        checked: last_check,
        unchecked,
    }))
}

/// The serial that the header of the copy of `id` under `state_root` names, with no record read:
/// `None` where no copy stands, or where its header does not read. The move aside of the copy of
/// one serial asks this first, so it never moves the copy of another serial.
///
/// # Errors
///
/// The place of the copy or of a directory on the way to it.
pub fn stored_serial(state_root: &Path, id: &ZoneId) -> Result<Option<Serial>, PlaceError> {
    let Some(directory) = place::zone(state_root, id)? else {
        return Ok(None);
    };
    // The header and the line after it, which its reader looks at, and no more of the file.
    let most = (Copy::MAX_HEADER + Copy::MAX_LINE) as u64;
    let Some(bytes) = directory.read_prefix(COPY, most)? else {
        return Ok(None);
    };
    // The header is eight lines at most, the line of the transport of form 3 the last, so the
    // header reads as the reader of the whole copy reads it.
    let end = bytes
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'\n')
        .nth(7)
        .map_or(bytes.len(), |(at, _)| at + 1);
    let header = std::str::from_utf8(&bytes[..end])
        .ok()
        .and_then(|text| CopyHeader::read(text).ok());
    Ok(header.map(|header| header.serial()))
}

/// Move the copy of `id` aside to `secondary.zone.damaged`, over an older one, where a start could
/// not read it or found it damaged: the deletion of `secondary.checked` and of the older one, a
/// sync of the directory, the rename and a sync again. A directory at the copy goes aside the same
/// way. A directory at `secondary.checked` or at `secondary.zone.damaged` goes aside for a person
/// first ([`ASIDE`]). Whether a copy stood.
///
/// # Errors
///
/// A step that failed, and the move did not finish. The copy can then stand at either name: a
/// failed deletion or rename leaves it at `secondary.zone`, and a failed last sync comes after the
/// rename, so it stands at `secondary.zone.damaged`, which a crash can still undo.
pub fn set_aside(state_root: &Path, id: &ZoneId) -> Result<bool, PlaceError> {
    let Some(directory) = place::zone_for_delete(state_root, id, |name| name == COPY)? else {
        return Ok(false);
    };
    if !directory.stands(COPY) {
        return Ok(false);
    }
    hooks::aside_step(&directory, hooks::AsideStep::Check)?;
    without_check(&directory)?;
    cleared(&directory, DAMAGED)?;
    hooks::aside_step(&directory, hooks::AsideStep::Rename)?;
    match directory.rename(COPY, DAMAGED) {
        Ok(()) => {
            hooks::aside_step(&directory, hooks::AsideStep::Sync)?;
            directory.sync().map(|()| true)
        }
        Err(PlaceError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Delete `secondary.checked` from `directory`, or move a directory at its name aside, and sync it
/// where anything stood.
fn without_check(directory: &place::Directory) -> Result<(), PlaceError> {
    cleared(directory, CHECKED)
}

/// Delete the file `name` from `directory`, or move a directory at its name aside, which no
/// deletion of a file takes, and sync `directory` where anything stood.
fn cleared(directory: &place::Directory, name: &str) -> Result<(), PlaceError> {
    match directory.remove(name) {
        Ok(true) => directory.sync(),
        Ok(false) => Ok(()),
        Err(PlaceError::Directory(_)) => aside(directory, name),
        Err(error) => Err(error),
    }
}

/// Move the directory at `name` to the first free name of `<name>.aside`, `<name>.aside.2` and
/// on, for a person, and sync `directory`. The server never reads nor deletes what it moved.
fn aside(directory: &place::Directory, name: &str) -> Result<(), PlaceError> {
    aside_unsynced(directory, name)?;
    directory.sync()
}

/// [`aside`] with no sync, for a caller that syncs the directory once its other names went.
fn aside_unsynced(directory: &place::Directory, name: &str) -> Result<(), PlaceError> {
    let free = (1..=ASIDE_NAMES)
        .map(|at| match at {
            1 => format!("{name}.{ASIDE}"),
            _ => format!("{name}.{ASIDE}.{at}"),
        })
        .find(|kept| !directory.stands(kept))
        .ok_or_else(|| PlaceError::Directory(directory.path_of(name)))?;
    directory.rename(name, &free)
}

/// Delete each temporary file of the files of a secondary in the directory of `id`, which a crash
/// left, and sync the directory. Only a start calls it, before any write of its run: a staged copy
/// of this run is a temporary file too. The names that went, in order.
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
    if !strays.is_empty() {
        directory.sync()?;
    }
    Ok(strays)
}

/// Delete the copy of `id`, its `secondary.checked` and each temporary file of them, and sync the
/// directory, where the zone is no longer a secondary of the revision, so a zone made again at the
/// id never takes a stale copy, or where a reset forgot its row. Where a mount or a system with no
/// `openat2` refuses the delete, the copy stays: a start then takes none beneath a mount
/// ([`read_at_start`]), but with no `openat2` a restart can serve that old copy. A file that is gone is no error. A
/// staged copy of the zone then fails its install. `secondary.zone.damaged` stays for a person, and
/// a directory at the name of the copy, of its check or of a temporary file moves aside for a
/// person, as no deletion of a file takes it. The directory opens with no link followed and no
/// mount crossed, and where that open is refused while no file to delete stands there, nothing
/// goes ([`place::zone_to_change`]). It is synced where it stands, also where nothing was left to
/// delete, so a run again after a sync that failed makes the deletes of the run before durable.
/// Whether anything went.
pub fn remove(state_root: &Path, id: &ZoneId) -> Result<bool, PlaceError> {
    match place::zone_for_delete(state_root, id, removes_name)? {
        None => Ok(false),
        Some(directory) => removed_in(&directory),
    }
}

/// Whether `name` is a file that [`remove`] deletes: the copy, its check and the temporary files
/// of both.
fn removes_name(name: &str) -> bool {
    name == COPY || name == CHECKED || stray(name)
}

/// The deletes of [`remove`] in the held directory of a zone, and its sync, also where nothing
/// went: a run again after a sync that failed makes the deletes of the run before durable. A
/// directory at one of the names moves aside, as no deletion of a file takes it.
fn removed_in(directory: &place::Directory) -> Result<bool, PlaceError> {
    let mut removed = false;
    for name in directory.names()? {
        if !removes_name(&name) {
            continue;
        }
        if directory.holds_directory(&name) {
            aside_unsynced(directory, &name)?;
            removed = true;
        } else {
            removed |= directory.remove(&name)?;
        }
    }
    directory.sync()?;
    Ok(removed)
}

/// What [`remove_all_but`] did: the ids whose files went, and the ids whose files could not go,
/// each with why, both in order.
#[derive(Debug, Default)]
pub struct Swept {
    removed: Vec<ZoneId>,
    failed: Vec<(ZoneId, PlaceError)>,
}

impl Swept {
    pub fn removed(&self) -> &[ZoneId] {
        &self.removed
    }

    pub fn failed(&self) -> &[(ZoneId, PlaceError)] {
        &self.failed
    }
}

/// Delete the files of a secondary of each zone under `state_root` whose id is not in `kept`, the
/// secondaries of the revision that a start serves, as [`remove`] does. A failure at one zone does
/// not stop the others: it goes into [`Swept::failed`]. A name under `zones` that is not the id of
/// a zone, and a link or something that is not a directory at the name of a zone, hold nothing of
/// this module, and are passed over. The directory of each other zone is synced, also where
/// nothing in it went, so a start after a sync that failed makes the deletes before it durable.
/// A mount there, or a system with no `openat2`, fails the zone only where a file must go.
///
/// # Errors
///
/// `zones` itself, where it does not read: a link, something that is not a directory, or a listing
/// that fails.
pub fn remove_all_but(state_root: &Path, kept: &BTreeSet<ZoneId>) -> Result<Swept, PlaceError> {
    let Some(zones) = place::zones(state_root)? else {
        return Ok(Swept::default());
    };
    let mut swept = Swept::default();
    for name in zones.names()? {
        let Ok(id) = ZoneId::new(&name) else {
            continue;
        };
        if kept.contains(&id) {
            continue;
        }
        // Synced also where nothing went: a start after a sync that failed finds the directory
        // empty, and only a sync makes the deletes of the run before durable.
        let removed = place::zone_to_change(&zones, id.as_str(), removes_name)
            .and_then(|directory| directory.map_or(Ok(false), |directory| removed_in(&directory)));
        match removed {
            Ok(true) => swept.removed.push(id),
            Ok(false) | Err(PlaceError::DirectoryLink(_) | PlaceError::NotDirectory(_)) => {}
            Err(error) => swept.failed.push((id, error)),
        }
    }
    Ok(swept)
}

/// Whether `name` is a file of a zone that a restore deletes: the copy of a secondary, its check,
/// the damaged copy, the next signed version, which no decision names after a restore, and the
/// temporary files of all but the damaged one. An archive holds none of them.
fn restore_deletes_name(name: &str) -> bool {
    RESTORE_DELETES.contains(&name) || stray(name) || signed_zones::stray(name)
}

/// The files of a zone that a restore deletes under one fixed name.
const RESTORE_DELETES: [&str; 4] = [COPY, CHECKED, DAMAGED, NEXT];

/// The names in `directory` that a restore deletes, in order: each name of the listing that
/// [`restore_deletes_name`] takes, and each fixed name that the file system finds where the listing
/// spells it in another way, as in a directory that folds case. The server opens these files by
/// their fixed names, so what such a name finds is the file.
fn restore_deletes_in(directory: &place::Directory) -> Result<Vec<String>, PlaceError> {
    let mut found: Vec<String> = directory
        .names()?
        .into_iter()
        .filter(|name| restore_deletes_name(name))
        .collect();
    for name in RESTORE_DELETES {
        if !found.iter().any(|listed| listed == name) && directory.look(name)?.is_some() {
            found.push(name.to_owned());
        }
    }
    found.sort();
    Ok(found)
}

/// What stands at the name `signed.zone` in the directory of a zone, which a restore keeps, or why
/// a directory did not read.
#[derive(Debug)]
pub enum KeptSigned {
    /// A file: a signed version of the zone.
    File(PathBuf),
    /// Anything else, with what it is.
    Other(PathBuf, &'static str),
    /// `zones`, or the directory of a zone, that does not read.
    Unread(PlaceError),
}

/// What stands at each `signed.zone` under `state_root`, in order. A restore keeps them: one can be
/// the version that ends the hold of its zone, after the judgment of that version. It only reads,
/// with no link followed, and a mount or a system with no `openat2` does not matter, because
/// nothing there changes. So nothing here is a ground to refuse a restore.
pub fn kept_signed(state_root: &Path) -> Vec<KeptSigned> {
    let zones = match place::zones(state_root) {
        Ok(Some(zones)) => zones,
        Ok(None) => return Vec::new(),
        Err(error) => return vec![KeptSigned::Unread(error)],
    };
    let names = match zones.names() {
        Ok(names) => names,
        Err(error) => return vec![KeptSigned::Unread(error)],
    };
    ids_of(&names)
        .iter()
        .filter_map(|id| match zones.below(id.as_str()) {
            Ok(directory) => {
                let directory = directory?;
                let path = directory.path_of(COMMITTED);
                match directory.look(COMMITTED) {
                    Ok(kind) => kind.map(|kind| match kind {
                        FileType::RegularFile => KeptSigned::File(path),
                        FileType::Symlink => KeptSigned::Other(path, "a symbolic link"),
                        FileType::Directory => KeptSigned::Other(path, "a directory"),
                        _ => KeptSigned::Other(path, "no regular file"),
                    }),
                    Err(error) => Some(KeptSigned::Unread(error)),
                }
            }
            Err(PlaceError::DirectoryLink(_) | PlaceError::NotDirectory(_)) => None,
            Err(error) => Some(KeptSigned::Unread(error)),
        })
        .collect()
}

/// The path of each file of a zone that a restore deletes under the state root at
/// `state_root`, in the order of the zones and of the names ([`remove_for_restore`]): in each
/// directory of a zone, `secondary.zone`, `secondary.checked`, `secondary.zone.damaged`,
/// `signed.next` and the temporary files of all but the third. A directory at one of those names is
/// in it too, which the delete moves aside. It reads by the path, as the preview of a restore reads
/// what it deletes.
///
/// # Errors
///
/// `zones` or the directory of a zone, where it does not read: a link at `zones`, something that is
/// not a directory there, or a listing that fails.
pub fn restore_deletes(state_root: &Path) -> Result<Vec<PathBuf>, PlaceError> {
    let Some(zones) = place::zones(state_root)? else {
        return Ok(Vec::new());
    };
    Ok(files_of_zones(&zones)?
        .iter()
        .flat_map(|(directory, names)| names.iter().map(|name| directory.path_of(name)))
        .collect())
}

/// The id of each name in a listing of `zones`, in order. A name that is an id only once its case
/// is folded gives that id: where `zones` folds case, the id finds that directory, and elsewhere it
/// finds nothing, or the directory that the listing names too.
fn ids_of(names: &[String]) -> BTreeSet<ZoneId> {
    names
        .iter()
        .filter_map(|name| {
            ZoneId::new(name)
                .or_else(|_| ZoneId::new(&name.to_uppercase().to_lowercase()))
                .ok()
        })
        .collect()
}

/// Each directory of a zone under `zones`, held, with the names in it that a restore deletes, in
/// order, also a directory with none, which the delete still syncs. A name that is not the id of a
/// zone, and a link or something that is not a directory at the name of a zone, hold nothing of
/// this module and are passed over, as [`remove_all_but`] passes them over. A mount at the name of
/// a zone, or a system with no `openat2`, is refused where a file to delete stands there
/// ([`place::zone_to_sweep`]).
fn files_of_zones(
    zones: &place::Directory,
) -> Result<Vec<(place::Directory, Vec<String>)>, PlaceError> {
    let mut found = Vec::new();
    for id in ids_of(&zones.names()?) {
        match place::zone_to_sweep(zones, id.as_str(), restore_deletes_in) {
            Ok(Some(swept)) => found.push(swept),
            Ok(None) | Err(PlaceError::DirectoryLink(_) | PlaceError::NotDirectory(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(found)
}

/// Delete each file of a zone that [`restore_deletes`] lists, under the state root that
/// `root` holds open, and sync each directory of a zone, also one with nothing left to delete.
/// `root_path` names the root in the words of an error alone: nothing opens it again, so a path
/// that names another directory now sends no delete there. No link is followed and no mount is
/// crossed, at `zones` or at a zone. A directory at one of the names moves aside, as [`remove`]
/// moves one. A restore calls it under its mark at each run, so a run after a crash deletes what
/// the run before left, and syncs what it did not sync, and the next start finds no copy. The
/// paths that went, in order.
///
/// # Errors
///
/// As [`restore_deletes`], and a deletion, a move or a sync that fails. What went before the
/// failure stays gone.
pub fn remove_for_restore(
    root: std::os::fd::BorrowedFd<'_>,
    root_path: &Path,
) -> Result<Vec<PathBuf>, PlaceError> {
    let Some(zones) = place::zones_under(root, root_path)? else {
        return Ok(Vec::new());
    };
    let mut gone = Vec::new();
    for (directory, names) in files_of_zones(&zones)? {
        for name in names {
            hooks::restore_fault(&directory, &name, hooks::RestoreFault::Unlink)?;
            match directory.holds_directory(&name) {
                true => aside_unsynced(&directory, &name)?,
                false => match directory.remove(&name) {
                    Ok(_) => {}
                    Err(PlaceError::Directory(_)) => aside_unsynced(&directory, &name)?,
                    Err(error) => return Err(error),
                },
            }
            gone.push(directory.path_of(&name));
            hooks::restore_fault(&directory, &name, hooks::RestoreFault::StopAfterOne)?;
        }
        hooks::restore_fault(&directory, "", hooks::RestoreFault::Sync)?;
        directory.sync()?;
    }
    Ok(gone)
}

/// Whether `name` is a temporary file of `secondary.zone` or of `secondary.checked`, as
/// [`temporary_name`] makes them: `.<file>.<pid>.<n>.tmp`, each number in decimal digits.
fn stray(name: &str) -> bool {
    [COPY, CHECKED].iter().any(|file| {
        name.strip_prefix('.')
            .and_then(|rest| rest.strip_prefix(file))
            .and_then(|rest| rest.strip_prefix('.'))
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .and_then(|numbers| numbers.split_once('.'))
            .is_some_and(|(pid, n)| digits(pid) && digits(n))
    })
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// A name for a temporary file of `file` that nothing else picks: the process and a counter, as the
/// atomic write of the server names its own.
fn temporary_name(file: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        ".{file}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// `at` with what is past its whole seconds dropped, and 1970 for a time before it.
fn whole(at: SystemTime) -> SystemTime {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The faults of a move aside and of a delete of a restore, for the tests of this crate and of
/// `config`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use hooks::{AsideStep, RestoreFault, fail_next_restore_delete_at, fail_next_set_aside_at};

/// A build without the hooks of the tests has their fallbacks: no step of a move aside and no
/// point of a delete of a restore fails.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use super::PlaceError;
    use super::place::Directory;

    /// The steps of a move aside, of which none fails in a build without the hooks.
    pub(super) enum AsideStep {
        Check,
        Rename,
        Sync,
    }

    /// The points of a delete of a restore, of which none fails in a build without the hooks.
    pub(super) enum RestoreFault {
        Unlink,
        StopAfterOne,
        Sync,
    }

    #[inline(always)]
    pub(super) fn aside_step(_: &Directory, _: AsideStep) -> Result<(), PlaceError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn restore_fault(_: &Directory, _: &str, _: RestoreFault) -> Result<(), PlaceError> {
        Ok(())
    }
}
