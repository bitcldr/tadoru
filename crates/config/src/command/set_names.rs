//! The names of the files of a set that a command writes, held to one identity on every volume
//! (`docs/12-zone-replication/01-serial-witness.md`, task 17a3, decision 106).
//!
//! A volume that folds Unicode case and normalization, such as APFS or HFS+, takes `ſ.md` (long s)
//! for `s.md`, and a volume that ignores case takes `Notes.md` for `notes.md`. Two such names in
//! one generation land on one file, on the node or at a restore, and the generation then fails its
//! check. No one fold matches every volume, so the write path takes no new name outside ASCII. A
//! name that the running revision holds stays, as the configurations of today have it. In ASCII,
//! two entries of the set that differ in case alone, files or the directories on the way to them,
//! are refused, unless the running revision held them both.
//!
//! One alias stays open, by the choice of the maintainer: a held `ſ.md` beside a new ASCII `s.md`.
//! Telling it apart needs the Unicode tables that the check does without.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::ConfigError;

/// The words of a part outside ASCII that the running revision does not hold.
const OUTSIDE_ASCII: &str = "has a name outside ASCII that the running revision does not hold, \
                             and a volume that folds Unicode case or normalization can take it \
                             for another file of the configuration. Choose a name in ASCII";

/// Whether an entry of a path is the file at its end or a directory on the way to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Directory,
    File,
}

/// One entry of a set: a path from the config root, a file or a directory.
type Entry = (PathBuf, Kind);

/// Each entry that `paths` name, by its ASCII fold: every directory on the way to a file, and the
/// file. Two spellings of one fold are two names that a volume that ignores case takes for one.
fn fold_groups<'a>(paths: impl IntoIterator<Item = &'a Path>) -> BTreeMap<String, BTreeSet<Entry>> {
    let mut groups: BTreeMap<String, BTreeSet<Entry>> = BTreeMap::new();
    for path in paths {
        let parts: Vec<Component<'_>> = path.components().collect();
        let mut prefix = PathBuf::new();
        for (at, part) in parts.iter().enumerate() {
            prefix.push(part);
            let kind = match at + 1 == parts.len() {
                true => Kind::File,
                false => Kind::Directory,
            };
            groups
                .entry(prefix.to_string_lossy().to_ascii_lowercase())
                .or_default()
                .insert((prefix.clone(), kind));
        }
    }
    groups
}

/// Refuse a path of `set`, the paths of the files that a command writes, whose name a volume can
/// take for another. The running revision, whose paths are `held`, keeps what it holds; `held` is
/// empty where no revision runs.
///
/// - A part outside ASCII that the running revision does not hold at the same place, as a file
///   where it is the last part and as a directory where it is not.
/// - Two entries that differ in ASCII case alone, a file or a directory on the way to one, such as
///   `Notes/a.md` beside `notes/b.md`, or a file `notes` beside `NOTES/a.md`. A group of such
///   entries that the running revision holds whole stays, as it is or smaller; a group that gains
///   a spelling is refused, and the new spelling is named.
///
/// The refusal names the first such path under the config root `root`, in the order of `set`.
///
/// # Errors
///
/// A [`ConfigError`] of the setting `payload`, which the API answers as an invalid configuration.
pub fn check_set_names<'a>(
    root: &Path,
    held: impl IntoIterator<Item = &'a Path>,
    set: impl IntoIterator<Item = &'a Path>,
) -> Result<(), ConfigError> {
    let files: BTreeSet<&Path> = held.into_iter().collect();
    let directories: BTreeSet<&Path> = files
        .iter()
        .flat_map(|file| file.ancestors().skip(1))
        .filter(|directory| !directory.as_os_str().is_empty())
        .collect();
    let set: Vec<&Path> = set.into_iter().collect();
    for path in &set {
        let parts: Vec<Component<'_>> = path.components().collect();
        let mut prefix = PathBuf::new();
        for (at, part) in parts.iter().enumerate() {
            prefix.push(part);
            if part.as_os_str().as_encoded_bytes().is_ascii() {
                continue;
            }
            let kept = match at + 1 == parts.len() {
                true => files.contains(prefix.as_path()),
                false => directories.contains(prefix.as_path()),
            };
            if !kept {
                return Err(ConfigError::invalid(
                    &root.join(path),
                    "payload",
                    OUTSIDE_ASCII,
                ));
            }
        }
    }
    let was = fold_groups(files.iter().copied());
    let groups = fold_groups(set.iter().copied());
    for path in &set {
        for prefix in path
            .ancestors()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .skip(1)
        {
            let fold = prefix.to_string_lossy().to_ascii_lowercase();
            let Some(group) = groups.get(&fold).filter(|group| group.len() > 1) else {
                continue;
            };
            let held_group = was.get(&fold);
            let Some(named) = group
                .iter()
                .find(|entry| held_group.is_none_or(|held| !held.contains(*entry)))
            else {
                // Every entry of the group was held: a pair of an older build stays.
                continue;
            };
            let Some(beside) = group.iter().find(|entry| entry.0 != named.0) else {
                // One spelling as a file and a directory at once is not a matter of case, and
                // the stage refuses it.
                continue;
            };
            return Err(ConfigError::invalid(
                &root.join(&named.0),
                "payload",
                format!(
                    "differs from {} in case alone, and a volume that ignores case takes the two \
                     for one file or directory. Keep one of them",
                    beside.0.display()
                ),
            ));
        }
    }
    Ok(())
}

/// The tests write the revision of an older build through a hook that only a build with debug
/// assertions holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
