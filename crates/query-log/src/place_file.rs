//! `STATE_ROOT/telemetry.place`: where the telemetry store of this state root is, the identity of
//! its directory, and the cleanup of an old place during a change.
//!
//! The text is a subset of TOML, so a person can read it, in one form only. A text reads only where
//! it is the text that [`Recorded::to_text`] writes for the values it holds, and it ends with
//! `complete = true`. The one exception is the first line of the header above the values: a first
//! line that starts and ends with the words of the one of today, with one note in brackets between
//! them, reads too. The header that a server before this one wrote has such a note. So a torn file,
//! or one edited into another form, reads as damage, but for an edit inside that note. The check is
//! one of the form, and finds no damage of a value: an edit of a digit that gives another number in
//! the same form still reads. The form proves no author either: a person can still write another
//! valid id, and the server trusts the state root to its own account.
//!
//! Three versions read. Version 2 adds the device and the inode of the runtime root that holds a
//! store in memory, for the place and for the cleanup. Version 3 adds, to a place in the
//! runtime root, the device and the inode of the state root that wrote it, which binds the store in
//! memory to its state root: a place in the state root holds them already, as the
//! identity of its directory. A text has the lowest version that holds its values: version 1 where
//! no identity of a root is written, so a file of version 1 reads and writes byte for byte as
//! before, version 2 where only one of a runtime root is, and version 3 where the state root's is.
//! A build that reads fewer versions names a later one as a later version.
//!
//! The write is that of `aging.clock`: `telemetry.place.new`, a sync, a rename over the file and a
//! sync of the state root. A loss of power then leaves the old file or the new one, never a torn
//! one. A start removes a `.new` that a crash left before it reads the file.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};

use super::{Place, Root, StoreId};

/// The name of the file in the state root.
pub const PLACE_FILE: &str = "telemetry.place";

/// The name of a write that has not reached its rename yet.
pub const PLACE_FILE_NEW: &str = "telemetry.place.new";

/// The versions that this build reads and writes: the first, the one with the identity of the
/// runtime root, and the one with the identity of the state root.
const VERSIONS: [i64; 3] = [1, 2, 3];

/// The longest file that reads. A file of version 3 takes about 620 octets.
const LONGEST: u64 = 4096;

/// The lines above the values, which say what the file is to a person who opens it.
const HEADER: &str = "# The place of the telemetry store of this state root. The server writes it at\n\
# each start where it changes. Delete it only with the server stopped.\n";

/// The words that the first line of each header starts with: of [`HEADER`], and of the header that
/// a server before this one wrote above the same values, whose first line also held a note in
/// brackets before its full stop. A file with that header still reads, and the next write of the
/// file gives it [`HEADER`].
const HEADER_START: &str = "# The place of the telemetry store of this state root";

/// The words that the first line of each header ends with.
const HEADER_END: &str = ". The server writes it at";

/// The device and the inode of a directory.
pub type Identity = (u64, u64);

/// The id of a boot of Linux, from `/proc/sys/kernel/random/boot_id`. A new tmpfs after a reboot
/// can give a new directory the device and the inode of the old one, so an equal identity proves
/// the same directory only with an equal boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootId([u8; 16]);

impl BootId {
    /// The boot of this machine now, or `None` where the kernel gives none.
    pub fn current() -> Option<Self> {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Display for BootId {
    /// The 36 characters of the kernel: lowercase hexadecimal digits in groups of 8, 4, 4, 4 and 12.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (at, byte) in self.0.iter().enumerate() {
            if matches!(at, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for BootId {
    type Err = ();

    /// Only the one text that [`std::fmt::Display`] writes.
    fn from_str(text: &str) -> Result<Self, ()> {
        let digits: String = text.chars().filter(|c| *c != '-').collect();
        let id: StoreId = digits.parse().map_err(|_| ())?;
        let boot = Self(id.to_bytes());
        match boot.to_string() == text {
            true => Ok(boot),
            false => Err(()),
        }
    }
}

/// What `telemetry.place` records: the effective place of the store, the identity of its
/// directory when the file was written, and the cleanup of an old place where a change waits for
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    pub place: Place,
    pub identity: Identity,
    /// The boot in which the identity was taken, `None` where the kernel gave none.
    pub boot: Option<BootId>,
    /// The device and the inode of the runtime root that holds the directory of a store in memory,
    /// as the start held it. `None` in a file of version 1. Only a place in the runtime root writes
    /// it: [`Recorded::to_text`] leaves it out for the state root.
    ///
    /// It is evidence that a directory was replaced, not a token of its life. In
    /// one boot a directory renamed keeps it, and another directory at the path, or another path,
    /// has another. Two names of one directory, by a link or a bind mount, have the same. A device
    /// and an inode that the system gives again to a later directory make the two look the same.
    pub runtime_root: Option<Identity>,
    /// The device and the inode of the state root that wrote a place in the runtime root, links
    /// followed. `None` in a file of version 1 or 2. Only a place in the runtime root writes it: a
    /// place in the state root holds that identity in [`Recorded::identity`].
    pub state_root: Option<Identity>,
    pub cleanup: Option<Cleanup>,
}

/// The old place of a change, whose copy of the store is still there: the pending record, with the
/// identity of its directory and its boot, so the look at the old copy knows that directory again.
/// The server never deletes the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleanup {
    pub place: Place,
    pub identity: Identity,
    pub boot: Option<BootId>,
    /// The runtime root that held the old copy in memory, as [`Recorded::runtime_root`] kept it
    /// while the store ran there, so the look tells that root from another directory at its path.
    /// `None` from a file of version 1, and for a cleanup in the state root.
    pub runtime_root: Option<Identity>,
}

/// What a read of the file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceFile {
    /// No file: the store is in the state root, as before a store could live in memory.
    Missing,
    Read(Recorded),
    /// A file that is there and does not read: the place is not known.
    Unread(PlaceUnread),
}

/// Why the file does not read. The text of the file stays out of the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlaceUnread {
    /// It is no file of a version that this build reads. The reason names the part that does not
    /// read.
    #[error("telemetry.place is damaged: {0}")]
    Damaged(&'static str),
    /// It names a version that this build does not read.
    #[error("telemetry.place has version {0}, and this build reads versions 1, 2 and 3")]
    Version(i64),
    /// The system refused the read.
    #[error("telemetry.place cannot be read: {0}")]
    Io(String),
}

/// A write that did not finish, and on which side of the rename it stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{problem}")]
pub struct PlaceUnwritten {
    /// Whether the rename took. Then the file holds the new text, and only the sync of the state
    /// root failed, so a loss of power can bring back the file before it.
    pub renamed: bool,
    pub problem: String,
}

impl Recorded {
    /// The one text of these values, in the lowest version that holds them.
    pub fn to_text(&self) -> String {
        let runtime_root = written_root(self.place, self.runtime_root);
        let cleanup_root = self
            .cleanup
            .and_then(|cleanup| written_root(cleanup.place, cleanup.runtime_root));
        let state_root = written_root(self.place, self.state_root);
        let version = match (state_root, runtime_root.or(cleanup_root)) {
            (Some(_), _) => VERSIONS[2],
            (None, Some(_)) => VERSIONS[1],
            (None, None) => VERSIONS[0],
        };
        let mut text = String::from(HEADER);
        let _ = write!(
            text,
            "version = {version}\nroot = \"{}\"\nid = \"{}\"\ndevice = {}\ninode = {}\n\
             boot = \"{}\"\n",
            self.place.root().word(),
            self.place.id(),
            self.identity.0,
            self.identity.1,
            boot_text(self.boot)
        );
        if let Some((device, inode)) = runtime_root {
            let _ = write!(
                text,
                "runtime_root_device = {device}\nruntime_root_inode = {inode}\n"
            );
        }
        if let Some((device, inode)) = state_root {
            let _ = write!(
                text,
                "state_root_device = {device}\nstate_root_inode = {inode}\n"
            );
        }
        if let Some(cleanup) = &self.cleanup {
            let _ = write!(
                text,
                "cleanup_root = \"{}\"\ncleanup_id = \"{}\"\ncleanup_device = {}\n\
                 cleanup_inode = {}\ncleanup_boot = \"{}\"\n",
                cleanup.place.root().word(),
                cleanup.place.id(),
                cleanup.identity.0,
                cleanup.identity.1,
                boot_text(cleanup.boot)
            );
        }
        if let Some((device, inode)) = cleanup_root {
            let _ = write!(
                text,
                "cleanup_runtime_root_device = {device}\ncleanup_runtime_root_inode = {inode}\n"
            );
        }
        text.push_str("complete = true\n");
        text
    }

    /// Whether this record was written for the state root of identity `state_root`, links followed.
    /// A place in the state root holds that identity as the identity of its directory,
    /// and a place in the runtime root in [`Recorded::state_root`]. A place in the runtime root of
    /// a file of version 1 or 2 holds none, so it is not bound to any state root.
    ///
    /// Two directories that both exist never have one identity, so a copy of a state root is not
    /// bound to the record of its original while the original is there. The identity is no proof
    /// of a state root across a reboot, but a store in memory lives one boot at
    /// most. The system can give the identity of a removed directory to a later one, which is then
    /// bound to its record.
    pub fn is_bound_to(&self, state_root: Identity) -> bool {
        self.state_root_identity() == Some(state_root)
    }

    /// The identity of the state root that wrote this record: the identity of its directory for a
    /// place in the state root, and [`Recorded::state_root`] for one in the runtime root.
    pub fn state_root_identity(&self) -> Option<Identity> {
        match self.place.root() {
            Root::State => Some(self.identity),
            Root::Runtime => self.state_root,
        }
    }
}

/// The identity of a root that a text writes for `place`: only for a place in the runtime root.
fn written_root(place: Place, runtime_root: Option<Identity>) -> Option<Identity> {
    match place.root() {
        Root::Runtime => runtime_root,
        Root::State => None,
    }
}

/// The root of the query log of a state root, as a command reads it with the server stopped or
/// beside it: `tadoru backup` and `tadoru rewrite` take the query log only in the state root.
/// The start writes the file before the log takes a row at a new place, and keeps
/// the log off where it cannot, so each store that took rows is at the place that the
/// file names or at its pending record. Where the file does not read, the place is not known: the
/// log of a server on the disk still runs in the state root, and no command takes it until a person
/// resets the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryLogRoot {
    /// The file names the state root, or is missing, as before a store could live in memory.
    State,
    /// The file names the runtime root: the query log is in memory.
    Runtime,
    /// The file does not read, so the place is not known.
    Unknown(PlaceUnread),
}

/// Where the query log of `state_root` is, by [`read`] alone. It reads, and writes nothing.
pub fn query_log_root(state_root: &Path) -> QueryLogRoot {
    match read(state_root) {
        PlaceFile::Missing => QueryLogRoot::State,
        PlaceFile::Read(recorded) => match recorded.place.root() {
            Root::State => QueryLogRoot::State,
            Root::Runtime => QueryLogRoot::Runtime,
        },
        PlaceFile::Unread(unread) => QueryLogRoot::Unknown(unread),
    }
}

/// Read the file in `state_root`. A link at its name, or anything that is not a regular file, is
/// damage, and only a missing name is [`PlaceFile::Missing`].
pub fn read(state_root: &Path) -> PlaceFile {
    let fd = match rustix::fs::open(
        state_root.join(PLACE_FILE),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return PlaceFile::Missing,
        Err(rustix::io::Errno::LOOP) => {
            return PlaceFile::Unread(PlaceUnread::Damaged("it is a link"));
        }
        Err(error) => {
            return PlaceFile::Unread(PlaceUnread::Io(std::io::Error::from(error).to_string()));
        }
    };
    match rustix::fs::fstat(&fd) {
        Ok(stat)
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::RegularFile => {}
        Ok(_) => return PlaceFile::Unread(PlaceUnread::Damaged("it is not a regular file")),
        Err(error) => {
            return PlaceFile::Unread(PlaceUnread::Io(std::io::Error::from(error).to_string()));
        }
    }
    let mut bytes = Vec::new();
    if let Err(error) = std::fs::File::from(fd)
        .take(LONGEST + 1)
        .read_to_end(&mut bytes)
    {
        return PlaceFile::Unread(PlaceUnread::Io(error.to_string()));
    }
    match parse(&bytes) {
        Ok(recorded) => PlaceFile::Read(recorded),
        Err(why) => PlaceFile::Unread(why),
    }
}

/// The values of a text, or why it does not read. The version comes first, from the first line
/// that names it, so a later version is named as one and not as damage.
pub fn parse(bytes: &[u8]) -> Result<Recorded, PlaceUnread> {
    if let Some(other) = version_line(bytes)
        && !VERSIONS.contains(&other)
    {
        return Err(PlaceUnread::Version(other));
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > LONGEST {
        return Err(PlaceUnread::Damaged("it is longer than 4 KiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PlaceUnread::Damaged("it is not UTF-8"))?;
    let mut keys = Keys::default();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let (key, value) = line
            .split_once(" = ")
            .ok_or(PlaceUnread::Damaged("a line is not a key and a value"))?;
        keys.take(key, value)?;
    }
    let recorded = keys.recorded()?;
    let written = recorded.to_text();
    // The header of a server before this one: a first line with the words of both headers at its
    // start and its end and one note in brackets between them, and then the rest of the text as
    // this build writes it. So an edit of the shared words, or words between them outside a note,
    // still read as damage.
    let old_form = text
        .split_once('\n')
        .zip(written.split_once('\n'))
        .is_some_and(|((first, rest), (_, after))| {
            let note = first
                .strip_prefix(HEADER_START)
                .and_then(|line| line.strip_suffix(HEADER_END))
                .and_then(|middle| middle.strip_prefix(" ("))
                .and_then(|middle| middle.strip_suffix(')'));
            rest == after && note.is_some_and(|note| !note.is_empty() && !note.contains(['(', ')']))
        });
    match text == written || old_form {
        true => Ok(recorded),
        false => Err(PlaceUnread::Damaged(
            "it is not in the form that the server writes",
        )),
    }
}

/// The values of the keys of versions 1 to 3, each at most once. Which keys a version holds is
/// left to the check of the one form after it.
#[derive(Default)]
struct Keys<'a> {
    version: Option<&'a str>,
    root: Option<&'a str>,
    id: Option<&'a str>,
    device: Option<&'a str>,
    inode: Option<&'a str>,
    cleanup_root: Option<&'a str>,
    cleanup_id: Option<&'a str>,
    cleanup_device: Option<&'a str>,
    cleanup_inode: Option<&'a str>,
    boot: Option<&'a str>,
    cleanup_boot: Option<&'a str>,
    runtime_root_device: Option<&'a str>,
    runtime_root_inode: Option<&'a str>,
    cleanup_runtime_root_device: Option<&'a str>,
    cleanup_runtime_root_inode: Option<&'a str>,
    state_root_device: Option<&'a str>,
    state_root_inode: Option<&'a str>,
    complete: Option<&'a str>,
}

impl<'a> Keys<'a> {
    fn take(&mut self, key: &str, value: &'a str) -> Result<(), PlaceUnread> {
        let slot = match key {
            "version" => &mut self.version,
            "root" => &mut self.root,
            "id" => &mut self.id,
            "device" => &mut self.device,
            "inode" => &mut self.inode,
            "cleanup_root" => &mut self.cleanup_root,
            "cleanup_id" => &mut self.cleanup_id,
            "cleanup_device" => &mut self.cleanup_device,
            "cleanup_inode" => &mut self.cleanup_inode,
            "boot" => &mut self.boot,
            "cleanup_boot" => &mut self.cleanup_boot,
            "runtime_root_device" => &mut self.runtime_root_device,
            "runtime_root_inode" => &mut self.runtime_root_inode,
            "cleanup_runtime_root_device" => &mut self.cleanup_runtime_root_device,
            "cleanup_runtime_root_inode" => &mut self.cleanup_runtime_root_inode,
            "state_root_device" => &mut self.state_root_device,
            "state_root_inode" => &mut self.state_root_inode,
            "complete" => &mut self.complete,
            _ => return Err(PlaceUnread::Damaged("a key is unknown")),
        };
        match slot.replace(value) {
            None => Ok(()),
            Some(_) => Err(PlaceUnread::Damaged("a key is there twice")),
        }
    }

    fn recorded(&self) -> Result<Recorded, PlaceUnread> {
        if self.complete != Some("true") {
            return Err(PlaceUnread::Damaged("it is cut short"));
        }
        match self.version {
            Some(version) if VERSIONS.iter().any(|known| version == known.to_string()) => {}
            _ => return Err(PlaceUnread::Damaged("it has no version")),
        }
        let missing = PlaceUnread::Damaged("a key is missing");
        let place = place_of(self.root.ok_or(missing.clone())?, self.id.ok_or(missing)?)?;
        let identity = identity_of(self.device, self.inode)?;
        let boot = boot_of(self.boot.ok_or(PlaceUnread::Damaged("a key is missing"))?)?;
        let runtime_root = root_of(
            self.runtime_root_device,
            self.runtime_root_inode,
            RUNTIME_HALF,
        )?;
        let state_root = root_of(
            self.state_root_device,
            self.state_root_inode,
            "a state root is not whole",
        )?;
        let cleanup_root = root_of(
            self.cleanup_runtime_root_device,
            self.cleanup_runtime_root_inode,
            RUNTIME_HALF,
        )?;
        let cleanup = match (
            self.cleanup_root,
            self.cleanup_id,
            self.cleanup_device,
            self.cleanup_inode,
            self.cleanup_boot,
        ) {
            (None, None, None, None, None) => None,
            (Some(root), Some(id), Some(_), Some(_), Some(cleanup_boot)) => Some(Cleanup {
                place: place_of(root, id)?,
                identity: identity_of(self.cleanup_device, self.cleanup_inode)?,
                boot: boot_of(cleanup_boot)?,
                runtime_root: cleanup_root,
            }),
            _ => return Err(PlaceUnread::Damaged("the cleanup is not whole")),
        };
        if cleanup.is_none() && cleanup_root.is_some() {
            return Err(PlaceUnread::Damaged("the cleanup is not whole"));
        }
        Ok(Recorded {
            place,
            identity,
            boot,
            runtime_root,
            state_root,
            cleanup,
        })
    }
}

/// The text of a boot in the file: its id, or `unknown`.
fn boot_text(boot: Option<BootId>) -> String {
    boot.map_or_else(|| String::from("unknown"), |boot| boot.to_string())
}

fn boot_of(value: &str) -> Result<Option<BootId>, PlaceUnread> {
    match quoted(value) {
        Some("unknown") => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|()| PlaceUnread::Damaged("a boot does not read")),
        None => Err(PlaceUnread::Damaged("a boot does not read")),
    }
}

fn place_of(root: &str, id: &str) -> Result<Place, PlaceUnread> {
    let root = quoted(root)
        .and_then(Root::from_word)
        .ok_or(PlaceUnread::Damaged("a root does not read"))?;
    let id = quoted(id)
        .and_then(|id| id.parse::<StoreId>().ok())
        .ok_or(PlaceUnread::Damaged("an id does not read"))?;
    Ok(Place::new(root, id))
}

/// The reason of half the identity of a runtime root.
const RUNTIME_HALF: &str = "a runtime root is not whole";

/// The identity of a root, the runtime root or the state root, where both of its keys are there,
/// or neither. `half` is the reason where one is missing.
fn root_of(
    device: Option<&str>,
    inode: Option<&str>,
    half: &'static str,
) -> Result<Option<Identity>, PlaceUnread> {
    match (device, inode) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => identity_of(device, inode).map(Some),
        _ => Err(PlaceUnread::Damaged(half)),
    }
}

fn identity_of(device: Option<&str>, inode: Option<&str>) -> Result<Identity, PlaceUnread> {
    let number = |value: Option<&str>| {
        let value = value.ok_or(PlaceUnread::Damaged("a key is missing"))?;
        match value.bytes().all(|byte| byte.is_ascii_digit()) {
            true => value
                .parse::<u64>()
                .map_err(|_| PlaceUnread::Damaged("a number does not read")),
            false => Err(PlaceUnread::Damaged("a number does not read")),
        }
    };
    Ok((number(device)?, number(inode)?))
}

/// The text inside two double quotes.
fn quoted(value: &str) -> Option<&str> {
    value.strip_prefix('"')?.strip_suffix('"')
}

/// The version that the first line `version = <integer>` names, read before the rest.
fn version_line(bytes: &[u8]) -> Option<i64> {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().find(|line| line.starts_with("version"))?;
    let value = line
        .strip_prefix("version")?
        .trim_start()
        .strip_prefix('=')?;
    value.trim().parse().ok()
}

/// Remove a `telemetry.place.new` that a crash left. `unlink` follows no link. Whether one was
/// there.
pub fn remove_leftover(state_root: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(state_root.join(PLACE_FILE_NEW)) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Write `recorded` into the file in `state_root`: `telemetry.place.new` with mode 0600, a sync, a
/// rename over the file and a sync of the state root.
///
/// A failure before the rename removes the `.new` and leaves the file as it was. A failure of the
/// sync of the state root comes after the rename: the file then holds `recorded`, and a loss of
/// power can bring back the file before it ([`PlaceUnwritten::renamed`]).
pub fn write(state_root: &Path, recorded: &Recorded) -> Result<(), PlaceUnwritten> {
    let path = state_root.join(PLACE_FILE);
    let new = state_root.join(PLACE_FILE_NEW);
    let before = |what: &str, error: &dyn std::fmt::Display| PlaceUnwritten {
        renamed: false,
        problem: format!("{what} {}: {error}", new.display()),
    };
    let staged = (|| {
        let _ = std::fs::remove_file(&new);
        let fd = rustix::fs::open(
            &new,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            crate::open::rustix_mode(crate::open::DATABASE_MODE),
        )
        .map_err(|error| before("making", &std::io::Error::from(error)))?;
        let mut file = std::fs::File::from(fd);
        std::io::Write::write_all(&mut file, recorded.to_text().as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|error| before("writing", &error))?;
        hook::step(state_root, Step::BeforeRename).map_err(|error| before("writing", &error))?;
        std::fs::rename(&new, &path).map_err(|error| before("renaming", &error))
    })();
    if let Err(error) = staged {
        if !hook::crashed(state_root) {
            let _ = std::fs::remove_file(&new);
        }
        return Err(error);
    }
    hook::step(state_root, Step::SyncDirectory)
        .and_then(|()| std::fs::File::open(state_root)?.sync_all())
        .map_err(|error| PlaceUnwritten {
            renamed: true,
            problem: format!(
                "{} is written, and {} could not be synced: {error}",
                path.display(),
                state_root.display()
            ),
        })
}

/// Write `recorded` into the file in the directory that `directory` holds, every step relative to
/// that descriptor: `telemetry.place.new` with mode 0600, a sync, a rename over the file and a sync
/// of the directory, as [`write()`] does by a path. A restore writes through the state root that it
/// pinned, so a root moved or swapped after its check takes no write.
/// `shown` names the state root in the errors and keys the failures of a test.
pub fn write_through(
    directory: &std::os::fd::OwnedFd,
    shown: &Path,
    recorded: &Recorded,
) -> Result<(), PlaceUnwritten> {
    let new = shown.join(PLACE_FILE_NEW);
    let before = |what: &str, error: &dyn std::fmt::Display| PlaceUnwritten {
        renamed: false,
        problem: format!("{what} {}: {error}", new.display()),
    };
    let staged = (|| {
        match rustix::fs::unlinkat(directory, PLACE_FILE_NEW, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(before("clearing", &std::io::Error::from(error))),
        }
        let fd = rustix::fs::openat(
            directory,
            PLACE_FILE_NEW,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            crate::open::rustix_mode(crate::open::DATABASE_MODE),
        )
        .map_err(|error| before("making", &std::io::Error::from(error)))?;
        let mut file = std::fs::File::from(fd);
        std::io::Write::write_all(&mut file, recorded.to_text().as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|error| before("writing", &error))?;
        hook::step(shown, Step::BeforeRename).map_err(|error| before("writing", &error))?;
        rustix::fs::renameat(directory, PLACE_FILE_NEW, directory, PLACE_FILE)
            .map_err(|error| before("renaming", &std::io::Error::from(error)))
    })();
    if let Err(error) = staged {
        if !hook::crashed(shown) {
            let _ = rustix::fs::unlinkat(directory, PLACE_FILE_NEW, rustix::fs::AtFlags::empty());
        }
        return Err(error);
    }
    hook::step(shown, Step::SyncDirectory)
        .and_then(|()| file_io::sync::full(directory).map_err(std::io::Error::from))
        .map_err(|error| PlaceUnwritten {
            renamed: true,
            problem: format!(
                "{} is written, and {} could not be synced: {error}",
                shown.join(PLACE_FILE).display(),
                shown.display()
            ),
        })
}

/// A step of [`write`] that a test can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// After the `.new` is written and synced, before the rename.
    BeforeRename,
    /// After the rename, at the sync of the state root.
    SyncDirectory,
}

/// The failures that a test arms, keyed by the state root, so the writer thread meets them too.
/// `Crash` stops the write as a crash does, and leaves the `.new` where it is.
#[cfg(test)]
pub(crate) mod hook {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::Step;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Outcome {
        Fail,
        Crash,
    }

    static ARMED: Mutex<Vec<(PathBuf, Step, Outcome)>> = Mutex::new(Vec::new());
    static CRASHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Fail the next write in `state_root` at `step`, once.
    pub(crate) fn arm(state_root: &Path, step: Step, outcome: Outcome) {
        locked(&ARMED).push((state_root.to_path_buf(), step, outcome));
    }

    pub(super) fn step(state_root: &Path, step: Step) -> std::io::Result<()> {
        let mut armed = locked(&ARMED);
        let Some(at) = armed
            .iter()
            .position(|(root, armed, _)| root == state_root && *armed == step)
        else {
            return Ok(());
        };
        let (_, _, outcome) = armed.remove(at);
        if outcome == Outcome::Crash {
            locked(&CRASHED).push(state_root.to_path_buf());
        }
        Err(std::io::Error::other("a test fails this step"))
    }

    /// Whether the last failure in `state_root` was a crash, which removes nothing after it.
    pub(super) fn crashed(state_root: &Path) -> bool {
        let mut crashed = locked(&CRASHED);
        match crashed.iter().position(|root| root == state_root) {
            Some(at) => {
                crashed.remove(at);
                true
            }
            None => false,
        }
    }
}

/// Outside the tests nothing fails a step.
#[cfg(not(test))]
mod hook {
    use std::path::Path;

    use super::Step;

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests, which can fail"
    )]
    pub(super) fn step(_: &Path, _: Step) -> std::io::Result<()> {
        Ok(())
    }

    pub(super) fn crashed(_: &Path) -> bool {
        false
    }
}
