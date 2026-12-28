//! A directory of a test as it stands, and the way back to it. A test that runs over the same node many
//! times makes the node once, and not once for each run.

use std::path::{Path, PathBuf};

/// A copy of a whole directory, made at one moment.
pub(super) struct Saved {
    of: PathBuf,
    copy: tempfile::TempDir,
}

impl Saved {
    /// Save the directory `of`. Nothing in it can be open for a write.
    pub(super) fn of(of: &Path) -> Self {
        let copy = tempfile::tempdir().unwrap();
        fill(&copy.path().join("copy"), of);
        Self {
            of: of.to_path_buf(),
            copy,
        }
    }

    /// Put the directory back as it was, at its own path: the names, the octets and the modes. What
    /// came since goes.
    pub(super) fn put_back(&self) {
        std::fs::remove_dir_all(&self.of).unwrap();
        fill(&self.of, &self.copy.path().join("copy"));
    }
}

/// Make the directory `to` as a copy of `from`.
fn fill(to: &Path, from: &Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (at, kind) = (to.join(entry.file_name()), entry.file_type().unwrap());
        if kind.is_dir() {
            fill(&at, &entry.path());
        } else {
            assert!(kind.is_file(), "{}: no file", entry.path().display());
            // The copy takes the mode of the file too.
            std::fs::copy(entry.path(), &at).unwrap();
        }
    }
    std::fs::set_permissions(to, from.metadata().unwrap().permissions()).unwrap();
}

/// What came, went or changed since the save is as before after [`Saved::put_back`], two times in a row.
/// Breaks: what came stays. A directory gets the default mode.
#[test]
fn a_saved_directory_comes_back_as_it_was() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    fn holds(at: &Path, all: &mut BTreeMap<PathBuf, (u32, Option<Vec<u8>>)>) {
        let mode = at.metadata().unwrap().permissions().mode();
        all.insert(at.to_path_buf(), (mode, std::fs::read(at).ok()));
        if at.is_dir() {
            for entry in std::fs::read_dir(at).unwrap() {
                holds(&entry.unwrap().path(), all);
            }
        }
    }
    let of = |at: &Path| {
        let mut all = BTreeMap::new();
        holds(at, &mut all);
        all
    };
    let mode = std::fs::Permissions::from_mode;
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("secrets");
    std::fs::create_dir(&inner).unwrap();
    std::fs::write(inner.join("key"), "a key").unwrap();
    std::fs::set_permissions(inner.join("key"), mode(0o600)).unwrap();
    std::fs::set_permissions(&inner, mode(0o710)).unwrap();
    std::fs::write(dir.path().join("gone"), "").unwrap();
    let before = of(dir.path());
    assert_eq!(before.len(), 4);
    let saved = Saved::of(dir.path());
    for _ in 0..2 {
        std::fs::write(inner.join("key"), "another key").unwrap();
        std::fs::write(inner.join("came"), "").unwrap();
        std::fs::remove_file(dir.path().join("gone")).unwrap();
        std::fs::set_permissions(&inner, mode(0o755)).unwrap();
        assert_ne!(of(dir.path()), before);
        saved.put_back();
        assert_eq!(of(dir.path()), before);
    }
}
