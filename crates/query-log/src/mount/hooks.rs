//! What a test does in [`super::PlacedTree::make`] in memory, after the check of the place and
//! before the make of the tree: the step of another process between the two.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

type Step = Box<dyn FnOnce() + Send>;

static BEFORE_MAKE: Mutex<Vec<(PathBuf, Step)>> = Mutex::new(Vec::new());

/// The step for the tree at `path`, until it runs or this drops.
pub(crate) struct BeforeMake {
    path: PathBuf,
}

impl Drop for BeforeMake {
    fn drop(&mut self) {
        BEFORE_MAKE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(path, _)| *path != self.path);
    }
}

/// Run `step` once, at the next make of the tree at `path`, after its check and before its make.
pub(crate) fn before_make(path: &Path, step: impl FnOnce() + Send + 'static) -> BeforeMake {
    BEFORE_MAKE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((path.to_path_buf(), Box::new(step)));
    BeforeMake {
        path: path.to_path_buf(),
    }
}

/// Run the step that a test gave for the tree at `path`, where it gave one.
pub(super) fn run(path: &Path) {
    let step = {
        let mut steps = BEFORE_MAKE.lock().unwrap_or_else(PoisonError::into_inner);
        let at = steps.iter().position(|(given, _)| given == path);
        at.map(|at| steps.remove(at).1)
    };
    if let Some(step) = step {
        step();
    }
}
