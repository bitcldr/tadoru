//! What a test gives in place of the file system, for the runtime root that it names and every
//! directory under it: the kind, the figures of `fstatvfs`, and a step right after the make.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::Figures;

/// What a test does right after the make of the directory of the store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AfterMake {
    #[default]
    Nothing,
    /// The step fails.
    Fail,
    /// Another process moves the new directory aside, to its name with `.made` after it, and puts
    /// in its place one that others can write.
    Replace,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Faked {
    root: PathBuf,
    pub(crate) magic: Option<u64>,
    pub(crate) figures: Option<Figures>,
    pub(crate) after_make: AfterMake,
}

impl Faked {
    pub(super) fn magic(&self) -> Option<u64> {
        self.magic
    }

    pub(super) fn figures(&self) -> Option<Figures> {
        self.figures
    }
}

static FAKED: Mutex<Vec<Faked>> = Mutex::new(Vec::new());

/// The fake of a root and the directories under it, until this drops.
#[derive(Debug)]
pub(crate) struct Given {
    root: PathBuf,
}

impl Drop for Given {
    fn drop(&mut self) {
        FAKED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|faked| faked.root != self.root);
    }
}

/// Give `magic`, `figures` and `after_make` to `root`, which must exist.
pub(crate) fn give(
    root: &Path,
    magic: Option<u64>,
    figures: Option<Figures>,
    after_make: AfterMake,
) -> Given {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    FAKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Faked {
            root: root.clone(),
            magic,
            figures,
            after_make,
        });
    Given { root }
}

pub(super) fn of(path: &Path) -> Option<Faked> {
    FAKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|faked| path.starts_with(&faked.root))
        .cloned()
}

/// The step of a test right after the make of `name` under `runtime`.
pub(super) fn after_make(
    fake: Option<&Faked>,
    runtime: &OwnedFd,
    name: &str,
) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    match fake.map(|fake| fake.after_make) {
        Some(AfterMake::Fail) => Err(String::from("a test failed the step after the make")),
        Some(AfterMake::Replace) => {
            let root = PathBuf::from(format!("/proc/self/fd/{}", runtime.as_raw_fd()));
            let root = std::fs::canonicalize(root).map_err(|error| error.to_string())?;
            std::fs::rename(root.join(name), root.join(format!("{name}.made")))
                .map_err(|error| error.to_string())?;
            std::fs::create_dir(root.join(name)).map_err(|error| error.to_string())?;
            std::fs::set_permissions(
                root.join(name),
                std::os::unix::fs::PermissionsExt::from_mode(0o777),
            )
            .map_err(|error| error.to_string())
        }
        Some(AfterMake::Nothing) | None => Ok(()),
    }
}
