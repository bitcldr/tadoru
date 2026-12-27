//! What the name of a file of the config root says about it: which side of the cluster it is on, whether
//! it can be absent, and whether it is text.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use settings::error::ConfigError;

use crate::generation::{FileSet, Scope};

/// Which side of the cluster boundary a file is on.
///
/// By name, because the boundary is a file rather than a per-setting flag: a setting is replicated
/// because of which file it is in, which is a question anybody can answer by looking.
pub(super) fn scope_of(relative: &Path) -> Scope {
    match relative.to_str() {
        Some("node.toml" | "bootstrap.toml") => Scope::Local,
        _ => Scope::Shared,
    }
}

/// Whether a file that the set does not hold reads as the empty file for a [`super::Payload::Set`] and a
/// [`super::Payload::ReplaceFile`], and is already at every default for a [`super::Payload::Unset`]:
/// `blocking.toml`, `clients.toml` and `sign-in.toml`, whose absence means every default.
/// Every other path that the set does not hold is refused, so
/// a zone file still needs [`super::Payload::CreateFile`] and a mistake in a path is still refused.
///
/// The exact spelling, and not `Path` equality, which compares components: `blocking.toml/` equals
/// `blocking.toml` there, and the set would then hold the file under the spelling it was sent with.
/// `node.toml` and `server.toml` are not here, because `validate` refuses a set without them.
pub(super) fn reads_empty_when_absent(relative: &Path) -> bool {
    matches!(
        relative.to_str(),
        Some(settings::blocking::FILE | settings::clients::FILE | settings::sign_in::FILE)
    )
}

/// Whether this server reads the file at `path`, inside the config root, as text: a settings file
/// of the config root, a file of a zone, or a path that the zones directory does not permit. Such a
/// file takes no bytes that need not be text, whether a source names it or not.
pub(crate) fn read_as_text(path: &Path) -> bool {
    settings::ConfigFile::ALL
        .iter()
        .any(|file| Path::new(file.name()) == path)
        || matches!(
            settings::zones::placement_of(path),
            Ok(settings::zones::Placement::Part(..)) | Err(_)
        )
}

/// Whether `files` holds a file under another spelling of the name of `sign-in.toml`, or in a directory of
/// that name.
pub(super) fn has_other_sign_in(files: &FileSet) -> bool {
    other_sign_in(files).next().is_some()
}

fn other_sign_in(files: &FileSet) -> impl Iterator<Item = &PathBuf> {
    files.keys().filter(|path| {
        path.as_path() != Path::new(settings::sign_in::FILE) && settings::sign_in::is_its_name(path)
    })
}

/// The entry of the config root that `path` is or lies in: its name, and whether it is a file.
fn entry_of(path: &Path) -> Option<(&OsStr, bool)> {
    let mut parts = path.components();
    let name = parts.next()?.as_os_str();
    Some((name, parts.next().is_none()))
}

/// Refuse a new set that brings `sign-in.toml` and another spelling of its name, or a directory of that
/// name, together. A volume that folds case takes the two for one file, so nobody could tell which of them
/// says how people sign in.
///
/// A set of an older build can hold the two, and a restore or an upgrade makes it run. So a set passes where
/// each of these names is one that the running revision holds, whose files `held` gives: a save of something
/// else goes on. The name is that of the entry in the config root, with its kind, so another file in a
/// directory that is there brings no new one.
pub(super) fn check_sign_in_alone(
    root: &Path,
    files: &FileSet,
    held: impl FnOnce() -> BTreeSet<PathBuf>,
) -> Result<(), ConfigError> {
    let own = Path::new(settings::sign_in::FILE);
    let Some(first) = other_sign_in(files)
        .next()
        .filter(|_| files.contains_key(own))
    else {
        return Ok(());
    };
    let held = held();
    let entries: BTreeSet<_> = held.iter().filter_map(|path| entry_of(path)).collect();
    let brought = match held.contains(own) {
        true => {
            other_sign_in(files).find(|path| entry_of(path).is_none_or(|at| !entries.contains(&at)))
        }
        false => Some(first),
    };
    match brought {
        None => Ok(()),
        Some(beside) => Err(ConfigError::invalid(
            &root.join(beside),
            "payload",
            format!(
                "has the name of {} in another spelling, or lies in a directory of that name, and one \
                 volume can take the two for one file. Delete one of them first",
                settings::sign_in::FILE
            ),
        )),
    }
}
