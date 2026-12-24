//! The marker of a publication: its text, its write in step 2, and its read.

use std::io::Read as _;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sqlite_base::part::{MARKER, MARKER_NEW};

use super::{Event, FILE, Kind, PublishError, Restored, SIDES, disk, reached, stands, sync};

/// The longest marker that a read takes: the selection of a restore names entries of an archive.
pub(super) const MAX_MARKER_BYTES: u64 = 1 << 20;

/// The last number of a name aside: `state.sqlite.damaged.999`.
const MAX_ASIDE: u32 = 999;

/// The marker of a publication: its kind, and the name aside of the old file. The name of the new
/// file follows from the kind. The name aside is chosen before the marker is written, and always
/// held, so a run of step 4 again moves whatever stands under the name to the same place, and never
/// parts an old file from its side files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    kind: Kind,
    aside: String,
}

/// The marker as its file holds it, in JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    kind: String,
    new: String,
    aside: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selection: Option<Vec<String>>,
}

impl Marker {
    /// The marker of a new publication of `kind` in `root`, with the first name aside of the kind
    /// under which neither the name nor a side name of it stands. It refuses a marker that its read
    /// would refuse, so no publication places a marker that a start cannot finish: the marker of a
    /// restore with no fingerprint, and a text past [`MAX_MARKER_BYTES`]. The names are looked up
    /// below the open directory `directory` where one is given, which `root` names in the errors:
    /// a name that is free in another directory at the path can be taken in that one, and each
    /// finish of the marker would refuse.
    pub(super) fn new(
        directory: Option<BorrowedFd<'_>>,
        root: &Path,
        kind: Kind,
    ) -> Result<Self, PublishError> {
        for number in 1..=MAX_ASIDE {
            let aside = name_aside(kind.aside_stem(), number);
            if !aside_stands(directory, root, &aside)? {
                let marker = Self { kind, aside };
                marker.octets(root)?;
                return Ok(marker);
            }
        }
        Err(PublishError::NoAside {
            root: root.to_path_buf(),
        })
    }

    /// The kind of the publication.
    pub fn kind(&self) -> &Kind {
        &self.kind
    }

    /// The name aside of the old file, in the state root.
    pub fn aside(&self) -> &str {
        &self.aside
    }

    /// The text of the marker, as its file holds it. It refuses what [`Self::read`] refuses.
    pub(super) fn octets(&self, root: &Path) -> Result<Vec<u8>, PublishError> {
        let unwritable = |problem: String| PublishError::Unwritable {
            marker: root.join(MARKER),
            problem,
        };
        if let Kind::Restore(restored) = &self.kind
            && restored.fingerprint.is_empty()
        {
            return Err(unwritable(String::from(
                "the restore names no fingerprint of its archive",
            )));
        }
        let (fingerprint, selection) = match &self.kind {
            Kind::Restore(restored) => (
                Some(restored.fingerprint.clone()),
                Some(restored.selection.clone()),
            ),
            Kind::Made | Kind::Salvage => (None, None),
        };
        let text = Text {
            kind: self.kind.label().to_owned(),
            new: self.kind.new_file().to_owned(),
            aside: self.aside.clone(),
            fingerprint,
            selection,
        };
        let octets = serde_json::to_vec(&text).map_err(|error| unwritable(error.to_string()))?;
        if u64::try_from(octets.len()).unwrap_or(u64::MAX) > MAX_MARKER_BYTES {
            return Err(unwritable(format!(
                "its text is {} bytes, past the {MAX_MARKER_BYTES} that a start reads",
                octets.len()
            )));
        }
        Ok(octets)
    }

    /// Step 2: write the marker under its staging name, sync it, rename it to its name, and sync
    /// the directory.
    pub(super) fn write(&self, root: &Path) -> Result<(), PublishError> {
        let octets = self.octets(root)?;
        let (staged, marker) = (root.join(MARKER_NEW), root.join(MARKER));
        super::write_synced(&staged, &octets)?;
        std::fs::rename(&staged, &marker)
            .map_err(|error| disk("placing the marker", &staged, error))?;
        reached(Event::PlacedMarker)?;
        sync(root, Event::SyncedPlaced, true)
    }

    /// The marker that stands in `root`, if one does. It is read with no link followed, and must
    /// be a regular file of at most 1 MiB that names the new file and a name aside of its kind.
    pub(super) fn read(root: &Path) -> Result<Option<Self>, PublishError> {
        Self::read_in(None, root)
    }

    /// [`Marker::read`] below the open directory `directory` where one is given, which `root`
    /// names in the errors, and else by the path `root`.
    pub(super) fn read_in(
        directory: Option<BorrowedFd<'_>>,
        root: &Path,
    ) -> Result<Option<Self>, PublishError> {
        use rustix::fs::{Mode, OFlags};

        let marker = root.join(MARKER);
        let bad = |problem: String| PublishError::BadMarker {
            marker: marker.clone(),
            problem,
        };
        let (directory, name) = match directory {
            Some(directory) => (directory, Path::new(MARKER)),
            None => (rustix::fs::CWD, marker.as_path()),
        };
        let opened = match rustix::fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(opened) => opened,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) => return Err(bad(String::from("it is a link"))),
            Err(error) => return Err(disk("reading", &marker, error.into())),
        };
        let file = std::fs::File::from(opened);
        let found = file
            .metadata()
            .map_err(|error| disk("reading", &marker, error))?;
        if !found.file_type().is_file() {
            return Err(bad(String::from("it is not a regular file")));
        }
        let mut octets = Vec::new();
        file.take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut octets)
            .map_err(|error| disk("reading", &marker, error))?;
        if u64::try_from(octets.len()).unwrap_or(u64::MAX) > MAX_MARKER_BYTES {
            return Err(bad(format!("it is longer than {MAX_MARKER_BYTES} bytes")));
        }
        let text: Text = serde_json::from_slice(&octets).map_err(|error| bad(error.to_string()))?;
        let kind = match (text.kind.as_str(), text.fingerprint, text.selection) {
            ("made", None, None) => Kind::Made,
            ("salvage", None, None) => Kind::Salvage,
            ("restore", Some(fingerprint), Some(selection)) if !fingerprint.is_empty() => {
                Kind::Restore(Restored {
                    fingerprint,
                    selection,
                })
            }
            (kind, _, _) => {
                return Err(bad(format!(
                    "the kind {kind:?} does not come with the fields that it holds"
                )));
            }
        };
        if text.new != kind.new_file() {
            return Err(bad(format!(
                "it names the new file {:?}, which is not the one of a publication of the kind {}",
                text.new,
                kind.label()
            )));
        }
        if !(1..=MAX_ASIDE).any(|number| name_aside(kind.aside_stem(), number) == text.aside) {
            return Err(bad(format!(
                "it names the place aside {:?}, which is not one of a publication of the kind {}",
                text.aside,
                kind.label()
            )));
        }
        Ok(Some(Self {
            kind,
            aside: text.aside,
        }))
    }
}

/// Whether the name `aside`, or a side name of it, stands in `root`, looked up below `directory`
/// where one is given.
fn aside_stands(
    directory: Option<BorrowedFd<'_>>,
    root: &Path,
    aside: &str,
) -> Result<bool, PublishError> {
    for side in SIDES.into_iter().chain([""]) {
        if stands_in(directory, root, &format!("{aside}{side}"))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `name` stands in `root`, a link as a link, looked up below `directory` where one is
/// given.
fn stands_in(
    directory: Option<BorrowedFd<'_>>,
    root: &Path,
    name: &str,
) -> Result<bool, PublishError> {
    let Some(directory) = directory else {
        return stands(&root.join(name));
    };
    match rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(disk("looking at", &root.join(name), error.into())),
    }
}

/// Each state file that a restore in the open directory `directory`, which `root` names, moved
/// aside, where no state file stands in it. A build of a new state file takes nothing from such a
/// file. A publication takes the lowest free number, so the numbers do not tell which is the newest.
///
/// # Errors
///
/// [`PublishError::Disk`] where a name cannot be looked at.
pub fn asides_with_no_file(
    directory: BorrowedFd<'_>,
    root: &Path,
) -> Result<Vec<PathBuf>, PublishError> {
    let mut aside = Vec::new();
    if stands_in(Some(directory), root, FILE)? {
        return Ok(aside);
    }
    let stem = Kind::Restore(Restored {
        fingerprint: String::new(),
        selection: Vec::new(),
    })
    .aside_stem();
    for number in 1..=MAX_ASIDE {
        let name = name_aside(stem, number);
        if stands_in(Some(directory), root, &name)? {
            aside.push(root.join(name));
        }
    }
    Ok(aside)
}

/// The name aside `stem` for the first number, and `stem.N` for the next ones.
fn name_aside(stem: &str, number: u32) -> String {
    match number {
        1 => stem.to_owned(),
        number => format!("{stem}.{number}"),
    }
}
