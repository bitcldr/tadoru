#![allow(clippy::unwrap_used)]

use std::io::ErrorKind;
use std::sync::Mutex;

use super::*;

type Found = Result<bool, ErrorKind>;

/// The active revision with the file that it names, and what the look at each path finds.
#[derive(Clone)]
struct Host {
    active: Arc<Mutex<(Revision, Option<PathBuf>)>>,
    files: Arc<Mutex<Vec<(PathBuf, Found)>>>,
}

impl Host {
    fn new(active: Option<&str>) -> Self {
        Self {
            active: Arc::new(Mutex::new((Revision::new(1), active.map(PathBuf::from)))),
            files: Arc::default(),
        }
    }

    /// The next revision names `path`.
    fn name(&self, path: Option<&str>) {
        let mut active = self.active.lock().unwrap();
        let next = Revision::new(active.0.value() + 1);
        *active = (next, path.map(PathBuf::from));
    }

    /// The look at `path` finds `found` from now on. A path with no word is not there.
    fn set(&self, path: &str, found: Found) {
        self.files.lock().unwrap().insert(0, (path.into(), found));
    }

    fn witness(&self) -> Witness {
        let (active, files) = (self.clone(), self.clone());
        Witness::at_start(
            move || active.active.lock().unwrap().clone(),
            move |path| {
                let files = files.files.lock().unwrap();
                let found = files.iter().find(|(name, _)| name == path);
                found.map_or(Ok(false), |(_, found)| found.map_err(io::Error::from))
            },
        )
    }
}

const NO: Word = Word {
    seen: false,
    came: false,
};
const SEEN: Word = Word {
    seen: true,
    came: false,
};
const CAME: Word = Word {
    seen: true,
    came: true,
};

/// The word after one look.
fn looked(witness: &Witness) -> Word {
    witness.look();
    witness.word()
}

/// A file that the start did not find and a later look does came in this run. One that was there at
/// the start did not. Once seen, a file stays seen.
#[test]
fn a_file_that_the_start_did_not_find_came() {
    let host = Host::new(Some("a"));
    let witness = host.witness();
    assert_eq!(looked(&witness), NO);
    host.set("a", Ok(true));
    assert_eq!(witness.word(), NO, "a word needs a look");
    assert_eq!(looked(&witness), CAME);
    assert_eq!(host.witness().word(), SEEN, "the next start");
    host.set("a", Ok(false));
    assert_eq!(looked(&witness), CAME);
}

/// A first look that fails does not say that the file was not there, so nothing says that it came.
#[test]
fn a_first_look_that_fails_proves_no_absence() {
    let host = Host::new(Some("a"));
    host.set("a", Err(ErrorKind::PermissionDenied));
    let witness = host.witness();
    assert_eq!(looked(&witness), NO);
    host.set("a", Ok(false));
    assert_eq!(looked(&witness), NO);
    host.set("a", Ok(true));
    assert_eq!(looked(&witness), SEEN);
}

/// The answer is of one path. Another one begins with no witness, at once and before any look, and it
/// never counts as one that came, also after the way back, and where no look saw the way.
#[test]
fn another_path_starts_the_look_again() {
    let host = Host::new(Some("a"));
    host.set("a", Ok(true));
    let witness = host.witness();
    assert_eq!(witness.word(), SEEN);
    host.name(Some("b"));
    assert_eq!(witness.word(), NO);
    assert_eq!(looked(&witness), NO);
    host.set("b", Ok(true));
    assert_eq!(looked(&witness), SEEN);
    host.name(None);
    assert_eq!(looked(&witness), NO);

    for looks in [true, false] {
        let host = Host::new(Some("a"));
        let witness = host.witness();
        host.name(Some("b"));
        if looks {
            assert_eq!(looked(&witness), NO);
        }
        host.name(Some("a"));
        host.set("a", Ok(true));
        assert_eq!(looked(&witness), SEEN, "{looks}");
    }
}

/// A file that came stays one that came under a later revision with the same path, because a look
/// saw it come.
#[test]
fn a_later_revision_keeps_what_a_look_saw() {
    let host = Host::new(Some("a"));
    let witness = host.witness();
    host.set("a", Ok(true));
    assert_eq!(looked(&witness), CAME);
    host.name(Some("a"));
    assert_eq!(looked(&witness), CAME);
}

/// With no path at the start there is no word on absence.
#[test]
fn a_start_with_no_path_proves_no_absence() {
    let host = Host::new(None);
    let witness = host.witness();
    assert_eq!(looked(&witness), NO);
    host.name(Some("a"));
    host.set("a", Ok(true));
    assert_eq!(looked(&witness), SEEN);
}
