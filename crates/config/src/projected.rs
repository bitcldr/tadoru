//! What this server last wrote into the config root, file by file.
//!
//! The projection writes the running generation into the config root, and
//! afterwards something has to be able to say which of two things a differing
//! file is: a save somebody made, or text a projection did not finish writing.
//!
//! A revision number cannot answer that. A projection is per file, so its
//! progress is per file: one revision can be half written, and then the number
//! describes neither what is there nor what should be. Review found three ways
//! that goes wrong, and they all had the same shape.
//!
//! So this records a hash per path, updated as each file is written. Anything on
//! disk that matches its hash is this server's own work. Anything that does not
//! is somebody's, including a file that is recorded and now absent, which is a
//! deletion rather than a missing write.
//!
//! See `docs/03-config-store-and-api/03-generations.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atomic;
use crate::error::ConfigError;

/// The file name in the state root.
pub const FILE: &str = state::backup::PROJECTION;

/// What the config root holds, as this server last wrote it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Projection {
    /// Path to hash, hex so a person can read the file.
    #[serde(default)]
    files: BTreeMap<String, String>,
}

/// What the record says, or why it says nothing.
///
/// Three states, and they are kept apart on purpose. The first version returned
/// an empty [`Projection`] for all three, and every defect this area has
/// produced came from that one collapse: "this server has written nothing here"
/// and "nobody knows what this server wrote" are opposite answers, and an empty
/// record made the second one behave like the first. It answered every question
/// with "not mine", so a pass read this server's own unfinished work as
/// somebody's edit and wrote an older configuration over a newer one. Found by
/// review.
#[derive(Debug)]
pub enum Record {
    /// Read, and it names what this server last wrote, file by file.
    Kept(Projection),
    /// There is no record file. On a first boot that is ordinary, because
    /// nothing has been projected yet. With a generation running it means the
    /// record is lost.
    Absent,
    /// There is a record file and it cannot be read or parsed. Not the same as
    /// absent: something is there, and a fresh record written over it throws
    /// away whatever it held.
    Unusable(ConfigError),
}

impl Record {
    /// Read the record, saying which of the three states it is in.
    pub fn read(state_root: &Path) -> Self {
        let path = state_root.join(FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Self::Absent,
            Err(error) => return Self::Unusable(ConfigError::unreadable(&path, &error)),
        };
        match toml::from_str(&text) {
            Ok(projection) => Self::Kept(projection),
            Err(error) => Self::Unusable(ConfigError::unparsable(&path, &error, &text)),
        }
    }

    /// The record when there is one to use, and `None` when there is not.
    ///
    /// For the callers that need only "can this be trusted". Both of the other
    /// states become `None`, which is a collapse the caller has to handle rather
    /// than a map that answers questions it does not know the answers to.
    pub fn usable(self) -> Option<Projection> {
        match self {
            Self::Kept(projection) => Some(projection),
            Self::Absent | Self::Unusable(_) => None,
        }
    }
}

impl Projection {
    pub fn write(&self, state_root: &Path) -> Result<(), ConfigError> {
        let path = state_root.join(FILE);
        let text = toml::to_string(self).map_err(|error| {
            ConfigError::invalid(&path, "projection", format!("cannot be written: {error}"))
        })?;
        atomic::write(&path, &text, crate::CONFIG_FILE_MODE)
    }

    /// Record that this path now holds these bytes.
    pub fn set(&mut self, path: &Path, contents: &[u8]) {
        self.files.insert(key(path), hex(contents));
    }

    /// Record that this path is gone.
    pub fn remove(&mut self, path: &Path) {
        self.files.remove(&key(path));
    }

    /// Whether what is on disk is this server's own work.
    ///
    /// `on_disk` is `None` for a file that is not there. A path that is recorded
    /// and now absent is somebody's deletion, which is why absence is not
    /// automatically agreement.
    pub fn matches(&self, path: &Path, on_disk: Option<&[u8]>) -> bool {
        match (self.files.get(&key(path)), on_disk) {
            (Some(recorded), Some(bytes)) => recorded == &hex(bytes),
            // Never written and not there: nothing to disagree about.
            (None, None) => true,
            // Written and now gone, or there and never written by us.
            (Some(_), None) | (None, Some(_)) => false,
        }
    }

    /// Whether the record names `digest`, a SHA-256 digest, as what this server last wrote at
    /// `path`.
    pub fn holds(&self, path: &Path, digest: &[u8; 32]) -> bool {
        let named: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        self.files.get(&key(path)) == Some(&named)
    }

    /// Every path this server has written, for finding the ones now missing.
    pub fn paths(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.files.keys().map(PathBuf::from)
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// One spelling of a path, so a key written on one platform reads on another.
fn key(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn hex(contents: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(contents).into();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn what_was_written_is_recognised_and_what_was_not_is_not() {
        let mut projection = Projection::default();
        let path = Path::new("server.toml");
        projection.set(path, b"# ours\n");

        assert!(projection.matches(path, Some(b"# ours\n")));
        assert!(!projection.matches(path, Some(b"# somebody else\n")));
    }

    /// A file this server wrote and that is now gone is a deletion somebody
    /// made, not a write that did not happen.
    #[test]
    fn a_recorded_file_that_is_gone_does_not_match() {
        let mut projection = Projection::default();
        let path = Path::new("notes/example.md");
        projection.set(path, b"# a note\n");

        assert!(!projection.matches(path, None));
        projection.remove(path);
        assert!(projection.matches(path, None));
    }

    /// A file nobody wrote and that is not there is nothing at all.
    #[test]
    fn a_path_that_was_never_written_and_is_not_there_agrees() {
        let projection = Projection::default();
        assert!(projection.matches(Path::new("never.toml"), None));
        assert!(!projection.matches(Path::new("never.toml"), Some(b"appeared\n")));
    }

    #[test]
    fn it_survives_being_written_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut projection = Projection::default();
        projection.set(Path::new("node.toml"), b"# node\n");
        projection.set(Path::new("zones/a/zone.toml"), b"# zone\n");
        projection.write(dir.path()).unwrap();

        let back = Record::read(dir.path()).usable().expect("it was written");
        assert_eq!(back, projection);
        assert!(back.matches(Path::new("node.toml"), Some(b"# node\n")));
    }

    /// No file at all is `Absent`, which on a first boot is ordinary.
    #[test]
    fn nothing_written_reads_back_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(Record::read(dir.path()), Record::Absent));
        assert!(Record::read(dir.path()).usable().is_none());
    }

    /// A record that will not parse is `Unusable`, and that is a different
    /// state from `Absent`.
    ///
    /// Both used to read back as an empty record, which answers "not mine"
    /// about every file in the config root. That answer is a guess, and acting
    /// on it wrote an older configuration over a newer one. The caller decides
    /// now, and it has the two states to decide with. Found by review.
    #[test]
    fn text_that_will_not_parse_is_unusable_rather_than_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), "files = ").unwrap();

        let record = Record::read(dir.path());
        let Record::Unusable(error) = &record else {
            panic!("half a line parsed as a record: {record:?}");
        };
        assert!(error.to_string().contains(FILE), "{error}");
        assert!(record.usable().is_none());
    }

    /// A record that is there and cannot be read is unusable too, rather than
    /// absent. A permission problem is not an empty record.
    #[cfg(unix)]
    #[test]
    fn a_record_that_cannot_be_read_is_unusable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Running as root reads it anyway, and then this proves nothing.
        if std::fs::read_to_string(&path).is_ok() {
            return;
        }
        assert!(matches!(Record::read(dir.path()), Record::Unusable(_)));
    }
}
