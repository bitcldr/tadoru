//! The inputs of a restore: its archive and its passphrase file. A restore deletes and replaces
//! files of the state root and of the config root, so an input that is a file there could go in the
//! middle of the run. So the restore opens each input once, at its start, and reads it through that
//! open file alone. And before it writes anything, it looks for the open files in the two roots, and
//! refuses where one is there.
//!
//! A file is told by its device and its inode, never by its path. So a link that ends in a root, a
//! hard link in a root and a bind mount of a root at another path are each the file of the root.

use std::fs::File;
use std::io::{Read, Result as IoResult};
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::Root;
use super::setup::{Identity, Unsupported, identity, shown};

/// Which input of a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Archive,
    Passphrase,
}

impl InputKind {
    fn words(self) -> &'static str {
        match self {
            Self::Archive => "the archive",
            Self::Passphrase => "the passphrase file",
        }
    }
}

/// An open input: its file, held to the drop, the path that the operator gave, and its identity.
#[derive(Debug)]
struct Input {
    kind: InputKind,
    path: PathBuf,
    file: File,
    identity: Identity,
}

impl Input {
    /// Open `path`, with its links followed, since the path is the operator's. A pipe passes for the
    /// passphrase alone: it is read once and has no bytes on a disk that a restore could lose, and
    /// the archive is read twice.
    fn opened(kind: InputKind, path: &Path) -> Result<Self, InputUnusable> {
        let unusable = |why| InputUnusable {
            kind,
            path: path.to_path_buf(),
            why,
        };
        let unread = |errno: Errno| unusable(Unusable::Unopened(errno.into()));
        // The open of a pipe waits for its writer. The archive is no pipe, so its open does not wait.
        let wait = match kind {
            InputKind::Archive => OFlags::NONBLOCK,
            InputKind::Passphrase => OFlags::empty(),
        };
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | wait;
        let file = File::from(rustix::fs::open(path, flags, Mode::empty()).map_err(unread)?);
        let found = rustix::fs::fstat(&file).map_err(unread)?;
        match (kind, FileType::from_raw_mode(found.st_mode)) {
            (_, FileType::RegularFile) | (InputKind::Passphrase, FileType::Fifo) => Ok(Self {
                kind,
                path: path.to_path_buf(),
                file,
                identity: identity(&found),
            }),
            _ => Err(unusable(Unusable::NotAFile)),
        }
    }
}

/// The archive of a restore, open. Every read of it goes through this file, so what a stage unpacks
/// is of the file whose head it read, whatever the path names since.
#[derive(Debug)]
pub struct Archive(Input);

impl Archive {
    /// Open the archive at `path`.
    ///
    /// # Errors
    ///
    /// A path that holds a control character, since the mark of a restore names the archive on one
    /// line, a path that does not open, and an entry that is not a regular file.
    pub fn opened(path: &Path) -> Result<Self, InputUnusable> {
        if path.as_os_str().as_bytes().iter().any(u8::is_ascii_control) {
            return Err(InputUnusable {
                kind: InputKind::Archive,
                path: path.to_path_buf(),
                why: Unusable::ControlCharacter,
            });
        }
        Input::opened(InputKind::Archive, path).map(Self)
    }

    /// A read of the archive from its first byte, with a position of its own.
    pub(in crate::backup) fn read_from_start(&self) -> FromStart<'_> {
        FromStart {
            file: &self.0.file,
            at: 0,
        }
    }
}

/// A read of an open file from its first byte, which leaves the position of the file as it is.
pub(in crate::backup) struct FromStart<'a> {
    file: &'a File,
    at: u64,
}

impl Read for FromStart<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> IoResult<usize> {
        let read = self.file.read_at(buffer, self.at)?;
        self.at += read as u64;
        Ok(read)
    }
}

/// The inputs of one restore, each held open to the drop.
#[derive(Debug)]
pub struct Inputs {
    archive: Archive,
    passphrase: Option<Input>,
}

impl Inputs {
    /// Open the archive at `archive`, and the passphrase file at `passphrase` where one is given. It
    /// reads no byte of either. The open of a passphrase file that is a pipe waits for its writer.
    ///
    /// # Errors
    ///
    /// The first input that a restore cannot use.
    pub fn opened(archive: &Path, passphrase: Option<&Path>) -> Result<Self, InputUnusable> {
        Ok(Self {
            archive: Archive::opened(archive)?,
            passphrase: passphrase
                .map(|path| Input::opened(InputKind::Passphrase, path))
                .transpose()?,
        })
    }

    pub fn archive(&self) -> &Archive {
        &self.archive
    }

    /// The path of the passphrase file as the operator gave it, for words, and the text of its open
    /// file, or `None` where none was given. A second call gives an empty text, as a pipe does. The
    /// text is an error where the file does not read, or where its bytes are not UTF-8.
    pub fn passphrase_text(&self) -> Option<(&Path, IoResult<String>)> {
        let input = self.passphrase.as_ref()?;
        let mut text = String::new();
        let read = (&input.file).read_to_string(&mut text);
        Some((&input.path, read.map(|_| text)))
    }

    fn each(&self) -> impl Iterator<Item = &Input> {
        std::iter::once(&self.archive.0).chain(&self.passphrase)
    }
}

/// What a sweep of stale staging folders keeps and tells: the inputs of the restore, which can have
/// come where the sweep removes since the search of the roots, and what the sweep removed so far.
#[derive(Default)]
pub(in crate::backup) struct Spared<'a> {
    inputs: Option<&'a Inputs>,
    /// The entries that went of the folder at hand.
    gone: usize,
    removed: Vec<String>,
    /// The words of the input that the sweep met.
    met: Option<String>,
}

impl<'a> Spared<'a> {
    pub(in crate::backup) fn of(inputs: &'a Inputs) -> Self {
        Self {
            inputs: Some(inputs),
            ..Self::default()
        }
    }

    /// Whether the entry of `found` at `path`, which is no directory, is an input, so it stays.
    pub(in crate::backup) fn keeps(&mut self, found: &Stat, path: &Path) -> bool {
        let mut each = self.inputs.into_iter().flat_map(Inputs::each);
        if let Some(input) = each.find(|input| input.identity == identity(found)) {
            self.met = Some(format!(
                "{} {} is now the file {} of the state root, so the restore stops and the file \
                 stays",
                input.kind.words(),
                shown(&input.path),
                shown(path)
            ));
        }
        self.met.is_some()
    }

    pub(in crate::backup) fn count_removed(&mut self) {
        self.gone += 1;
    }

    /// The end of the entry `path` of the sweep, which went whole or not: the refusal of the sweep
    /// where it met an input there, with what it removed until then.
    pub(in crate::backup) fn after(&mut self, path: &Path, whole: bool) -> Result<(), String> {
        match (whole, std::mem::take(&mut self.gone)) {
            (true, _) => self.removed.push(shown(path)),
            (false, 0) => {}
            (false, gone) => self
                .removed
                .push(format!("entries of {} ({gone})", shown(path))),
        }
        let Some(met) = self.met.take() else {
            return Ok(());
        };
        let removed = match self.removed.is_empty() {
            true => String::from("nothing"),
            false => self.removed.join(", "),
        };
        Err(format!(
            "{met}. Copy it to a directory outside both roots, and run this again with the copy. \
             The sweep of the stale staging folders removed {removed} before it stopped. This \
             run replaced nothing"
        ))
    }
}

/// An input that a restore cannot use, found as it opens it.
#[derive(Debug)]
pub struct InputUnusable {
    pub kind: InputKind,
    pub path: PathBuf,
    pub why: Unusable,
}

/// Why a restore cannot use an input.
#[derive(Debug)]
pub enum Unusable {
    /// The path of the archive holds a control character.
    ControlCharacter,
    /// The path does not open.
    Unopened(std::io::Error),
    /// It is no regular file, and no pipe that holds the passphrase.
    NotAFile,
}

impl std::fmt::Display for InputUnusable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {} ", self.kind.words(), shown(&self.path))?;
        match (&self.why, self.kind) {
            (Unusable::ControlCharacter, _) => formatter.write_str(
                "has a control character in its path, such as a line break. Give it another name.",
            ),
            (Unusable::Unopened(source), _) => write!(formatter, "did not open: {source}."),
            (Unusable::NotAFile, InputKind::Archive) => {
                formatter.write_str("is not a regular file.")
            }
            (Unusable::NotAFile, InputKind::Passphrase) => {
                formatter.write_str("is neither a regular file nor a pipe.")
            }
        }
    }
}

impl std::error::Error for InputUnusable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.why {
            Unusable::Unopened(source) => Some(source),
            _ => None,
        }
    }
}

/// Why a restore refuses at its start, before it writes anything.
#[derive(Debug)]
pub enum StartRefused {
    /// The setup of the two roots is not one that a restore supports.
    Setup(Unsupported),
    /// An input is a file of a root.
    Inside {
        kind: InputKind,
        /// The path that the operator gave.
        given: PathBuf,
        root: Root,
        /// The path of the file in the root.
        found: PathBuf,
    },
    /// An entry of a root did not read, so nothing says whether an input is there.
    Unread {
        root: Root,
        path: PathBuf,
        source: std::io::Error,
    },
}

impl From<Unsupported> for StartRefused {
    fn from(unsupported: Unsupported) -> Self {
        Self::Setup(unsupported)
    }
}

impl std::fmt::Display for StartRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Setup(unsupported) => unsupported.fmt(formatter),
            Self::Inside {
                kind,
                given,
                root,
                found,
            } => write!(
                formatter,
                "{} {} is the file {} of {}, by its path, by a link or by a hard link. A restore \
                 deletes and replaces files there, so it could take that file. Copy it to a \
                 directory outside both roots, and run this again with the copy.",
                kind.words(),
                shown(given),
                shown(found),
                root.words()
            ),
            Self::Unread { root, path, source } => write!(
                formatter,
                "{} of {} did not read ({source}), so the restore cannot tell whether its archive \
                 or its passphrase file is there.",
                shown(path),
                root.words()
            ),
        }
    }
}

impl std::error::Error for StartRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Setup(unsupported) => Some(unsupported),
            Self::Inside { .. } => None,
            Self::Unread { source, .. } => Some(source),
        }
    }
}

/// The flags of each open of the search: a directory, with no link followed.
const FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// A read of what the entry of a name in a directory is, with no link followed.
pub(in crate::backup) type Look<'a> =
    &'a dyn Fn(BorrowedFd<'_>, &std::ffi::CStr) -> rustix::io::Result<Stat>;

/// The [`Look`] of a restore.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(in crate::backup) fn looked_at(
    directory: BorrowedFd<'_>,
    name: &std::ffi::CStr,
) -> rustix::io::Result<Stat> {
    rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
}

/// Search the open root `directory`, which `path` names, for the files of `inputs`, by their
/// identities. It writes nothing. Each directory opens through its parent with no link followed, and
/// a link is passed over: a removal of a link takes the link and not its file. A directory on
/// another device is searched like any other.
///
/// The answer is the directories that this user may not open, such as the `lost+found` of a volume.
/// The search passes over them, and over an entry that goes while it runs, as a running server
/// removes one.
///
/// # Errors
///
/// [`StartRefused::Inside`] for the first input that it finds, and [`StartRefused::Unread`] for an
/// entry that does not read for any other reason.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(in crate::backup) fn searched(
    (root, directory, path): (Root, BorrowedFd<'_>, &Path),
    inputs: &Inputs,
    look: Look<'_>,
) -> Result<Vec<PathBuf>, StartRefused> {
    let unread = |path: &Path, errno: Errno| StartRefused::Unread {
        root,
        path: path.to_path_buf(),
        source: errno.into(),
    };
    let listed = |parent: BorrowedFd<'_>, name: &std::ffi::CStr| {
        Dir::new(rustix::fs::openat(parent, name, FLAGS, Mode::empty())?)
    };
    let mut passed_over = Vec::new();
    let top = listed(directory, c".").map_err(|errno| unread(path, errno))?;
    let mut open = vec![(top, path.to_path_buf())];
    while let Some((listing, at)) = open.last_mut() {
        let entry = match listing.next() {
            Some(Ok(entry)) => entry,
            // The end, also of a directory that went while the search listed it.
            None => {
                open.pop();
                continue;
            }
            Some(Err(errno)) => return Err(unread(at, errno)),
        };
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let here = at.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        let parent = listing.fd().map_err(|errno| unread(at, errno))?;
        let found = match look(parent, name) {
            Ok(found) => found,
            Err(Errno::NOENT) => continue,
            Err(errno) => return Err(unread(&here, errno)),
        };
        if FileType::from_raw_mode(found.st_mode) == FileType::Directory {
            match listed(parent, name) {
                Ok(below) => open.push((below, here)),
                Err(Errno::NOENT) => {}
                Err(Errno::ACCESS) => passed_over.push(here),
                Err(errno) => return Err(unread(&here, errno)),
            }
        } else if let Some(input) = inputs
            .each()
            .find(|input| input.identity == identity(&found))
        {
            return Err(StartRefused::Inside {
                kind: input.kind,
                given: input.path.clone(),
                root,
                found: here,
            });
        }
    }
    Ok(passed_over)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "inputs_tests.rs"]
mod tests;
