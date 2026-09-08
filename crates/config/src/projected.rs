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
pub const FILE: &str = "projected.toml";

/// What the config root holds, as this server last wrote it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Projection {
    /// Path to hash, hex so a person can read the file.
    #[serde(default)]
    files: BTreeMap<String, String>,
}

impl Projection {
    /// Read it, or the empty one when nothing has been projected.
    ///
    /// Unreadable text is the empty one rather than a failure to start. Every
    /// file then looks like somebody's, which leaves them alone and hands the
    /// question to the reconcile: the cautious direction, since the alternative
    /// is writing over saves on the strength of a file that will not parse.
    pub fn read(state_root: &Path) -> Self {
        let path = state_root.join(FILE);
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        toml::from_str(&text).unwrap_or_else(|error| {
            tracing::warn!(
                file = %path.display(),
                %error,
                "cannot read what was last written into the config root; \
                 treating every file as somebody's edit"
            );
            Self::default()
        })
    }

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
        let path = Path::new("zones/example.test/zone.toml");
        projection.set(path, b"# a zone\n");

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

        let back = Projection::read(dir.path());
        assert_eq!(back, projection);
        assert!(back.matches(Path::new("node.toml"), Some(b"# node\n")));
    }

    #[test]
    fn nothing_written_reads_back_as_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Projection::read(dir.path()).is_empty());
    }

    /// Text that will not parse leaves every file looking like somebody's, so
    /// the reconcile decides rather than this writing over saves.
    #[test]
    fn text_that_will_not_parse_is_the_cautious_answer() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), "files = ").unwrap();

        let projection = Projection::read(dir.path());
        assert!(projection.is_empty());
        assert!(!projection.matches(Path::new("server.toml"), Some(b"anything\n")));
    }
}
