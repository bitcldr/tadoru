//! The stream of the entries of an archive at a restore: the path of each entry, its kind, the
//! entries of the revisions that the restore leaves out, which it checks as they stream past and
//! writes nowhere, and the budget of the bytes that it writes into its staging folder.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use super::names::{self, LeftOut};
use super::{Entry, Manifest, Message, StoreError, UNLISTED_REFUSAL};

/// What the stream of a restore holds to: the manifest, the revisions that it leaves out, and the
/// bytes that it may write, the room that it asked of its place.
pub(super) struct Selection<'a> {
    pub(super) manifest: &'a Manifest,
    pub(super) left_out: &'a LeftOut,
    pub(super) budget: u64,
}

/// The refusal of an entry of the stream at `shown`, a path inside the archive, for `why`.
fn refused(shown: &str, why: &str) -> StoreError {
    StoreError::failed(
        "checking the archive",
        &Message(format!(
            "{shown} {why}, so this archive is not one to unpack"
        )),
    )
}

/// The raw path of an entry, `raw`, held to the rule of a path of an archive: split on `/`, as the
/// fold of the names splits it, every part is a plain name. One empty part at the end is allowed on
/// a directory entry alone. So a root, a `.` or a `..` part anywhere, and an empty part in the
/// middle refuse. `unpack_in` skips a `..` part and drops a `.` part or a root, and
/// `Path::components` drops a `.` part in the middle, so neither reads the path that the archive
/// holds. The parts, with the empty one at the end left out.
fn plain_parts(raw: &[u8], directory: bool) -> Result<Vec<&[u8]>, StoreError> {
    let mut parts: Vec<&[u8]> = raw.split(|byte| *byte == b'/').collect();
    if directory && parts.len() > 1 && parts.last().is_some_and(|last| last.is_empty()) {
        parts.pop();
    }
    if parts
        .iter()
        .any(|part| part.is_empty() || *part == b"." || *part == b"..")
    {
        return Err(names::refusal(format!(
            "{} is a path of the archive with a part that is no plain name: a root, a `.` or a \
             `..` part, or an empty part, which no backup writes, so this archive is not one to \
             unpack",
            String::from_utf8_lossy(raw)
        )));
    }
    Ok(parts)
}

/// The revision of `parts`, the parts of the path of an entry of the stream, where they lie below
/// `state/generations/<n>`, by the fold of the second part: a revision that the restore leaves out
/// is a place of its own in any case. `None` for any other path, and for `state/generations/<n>`
/// itself, which answers with the count of parts below it.
fn below_revision(parts: &[&[u8]]) -> Option<(u64, usize)> {
    if parts.len() < 3 || parts[0] != b"state" || !parts[1].eq_ignore_ascii_case(b"generations") {
        return None;
    }
    let number = std::str::from_utf8(parts[2]).ok()?;
    let revision: u64 = number.parse().ok()?;
    (revision.to_string() == number).then_some((revision, parts.len() - 3))
}

/// The path inside the state root of `parts`, without `state`.
fn inside_path(parts: &[&[u8]]) -> PathBuf {
    parts[1..]
        .iter()
        .map(|part| OsStr::from_bytes(part))
        .collect()
}

/// Read each entry of `entries`, and write each that the restore places into `directory`.
///
/// Before either branch, the path of the entry meets [`plain_parts`], and its kind is a plain file
/// or a directory. An entry of a revision that `selection` leaves out is written nowhere: a
/// directory entry on the way to a listed path of it is taken, a file entry must be a listed path
/// of it streaming past once with the size and the BLAKE3 of its entry, and any other entry below
/// the directory of that revision, in any case, refuses as one that the manifest does not list.
/// After the stream, each listed path of a left-out revision streamed past once. Each file entry
/// that is written is charged its size as the stream gives it, with a PAX record, against the
/// budget, before it is written.
///
/// # Errors
///
/// The first refusal, or `unpacking` of a failed read or write.
pub(super) fn unpacked<R: Read>(
    entries: tar::Entries<'_, R>,
    directory: &Path,
    selection: &Selection<'_>,
    unpacking: impl Fn(std::io::Error) -> StoreError,
) -> Result<(), StoreError> {
    let left_out: BTreeMap<&Path, &Entry> = selection
        .manifest
        .entries
        .iter()
        .filter(|entry| {
            names::revision_of(&entry.path)
                .is_some_and(|revision| selection.left_out.contains(&revision))
        })
        .map(|entry| (entry.path.as_path(), entry))
        .collect();
    // The directories on the way to a listed path of a left-out revision, once, so a directory
    // entry of the stream is one look.
    let on_the_way: BTreeSet<&Path> = left_out
        .keys()
        .flat_map(|path| path.ancestors().skip(1))
        .filter(|path| !path.as_os_str().is_empty())
        .collect();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut written: u64 = 0;
    for entry in entries {
        let mut entry = entry.map_err(&unpacking)?;
        let kind = entry.header().entry_type();
        let raw = entry.path_bytes().into_owned();
        let shown = String::from_utf8_lossy(&raw).into_owned();
        let parts = plain_parts(&raw, kind.is_dir())?;
        top_checked(&parts)?;
        kind_checked(kind, &parts, &shown)?;
        if let Some((revision, _)) =
            below_revision(&parts).filter(|(revision, _)| selection.left_out.contains(revision))
        {
            let path = inside_path(&parts);
            left_out_entry(
                &mut entry,
                (&path, revision, &shown),
                (&left_out, &on_the_way),
                &mut seen,
            )?;
            continue;
        }
        if kind.is_file() {
            written = written
                .checked_add(entry.size())
                .filter(|written| *written <= selection.budget)
                .ok_or_else(|| {
                    refused(
                        &shown,
                        &format!(
                            "takes the archive past the {} bytes that it holds by its manifest \
                             with the revisions that this restore leaves out left out",
                            selection.budget
                        ),
                    )
                })?;
        }
        entry.unpack_in(directory).map_err(&unpacking)?;
    }
    for path in left_out.keys() {
        if !seen.contains(*path) {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is in the manifest and not in the archive",
                    path.display()
                )),
            ));
        }
    }
    Ok(())
}

/// Refuse an entry whose first part is not one of the exact names that a backup writes at the top
/// of an archive: `state` and what lies below it, and the manifest and its MAC. A staging volume
/// that ignores case would take `STATE/generations/2/x` as `state/generations/2/x`, past the
/// branch of a left-out revision, which reads the exact name.
fn top_checked(parts: &[&[u8]]) -> Result<(), StoreError> {
    let top = parts.first().copied().unwrap_or_default();
    let manifest = parts.len() == 1
        && (top == super::MANIFEST.as_bytes() || top == super::MANIFEST_MAC.as_bytes());
    match top == b"state" || manifest {
        true => Ok(()),
        false => Err(names::refusal(format!(
            "{} is beside the state root in the archive, where a backup writes nothing but its \
             manifest, so this archive is not one to unpack",
            String::from_utf8_lossy(top)
        ))),
    }
}

/// Refuse a kind that no backup writes, before `tar` writes it. The bound of the stream counts the
/// bytes that the archive stores, and a sparse entry stores a few and unpacks to as many as its
/// header says. A backup writes plain files alone, so a link of either kind is refused too: a hard
/// link in place of one of two equal listed files passes their sizes and checksums, a link that a
/// later entry overwrites leaves no trace for the walk after the stream, and a symbolic link can
/// point out of the staging directory. Named inside the state root, and never by where a link
/// points.
fn kind_checked(kind: tar::EntryType, parts: &[&[u8]], shown: &str) -> Result<(), StoreError> {
    let what = match kind {
        _ if kind.is_file() || kind.is_dir() => return Ok(()),
        _ if kind.is_symlink() => String::from("a link"),
        _ if kind.is_hard_link() => String::from("a hard link"),
        _ => format!("an entry of the kind {kind:?}"),
    };
    let name = match parts.first() {
        Some(first) if *first == b"state" && parts.len() > 1 => {
            inside_path(parts).display().to_string()
        }
        _ => shown.to_owned(),
    };
    Err(StoreError::failed(
        "checking the archive",
        &Message(format!(
            "{name} is {what}, which no backup writes, so this archive is not one to unpack"
        )),
    ))
}

/// An entry of a left-out revision, at `path` inside the state root, shown as `shown`: checked as it
/// streams past and written nowhere.
fn left_out_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    (path, revision, shown): (&Path, u64, &str),
    (listed, on_the_way): (&BTreeMap<&Path, &Entry>, &BTreeSet<&Path>),
    seen: &mut BTreeSet<PathBuf>,
) -> Result<(), StoreError> {
    let kind = entry.header().entry_type();
    if kind.is_dir() {
        let on_the_way = path == Path::new("generations").join(revision.to_string())
            || on_the_way.contains(path);
        return match on_the_way {
            true => Ok(()),
            false => Err(refused(shown, UNLISTED_REFUSAL)),
        };
    }
    let Some(expected) = listed.get(path) else {
        return Err(refused(shown, UNLISTED_REFUSAL));
    };
    if !seen.insert(path.to_path_buf()) {
        return Err(refused(
            shown,
            "streams past twice, so what it holds depends on the order it is read in",
        ));
    }
    if entry.size() != expected.bytes {
        return Err(refused(
            shown,
            &format!(
                "is {} bytes, and the manifest says {}",
                entry.size(),
                expected.bytes
            ),
        ));
    }
    let mut hasher = blake3::Hasher::new();
    std::io::copy(entry, &mut hasher)
        .map_err(|error| StoreError::failed("reading the archive", &error))?;
    if hasher.finalize().to_hex().as_str() != expected.blake3 {
        return Err(refused(shown, "is not what the manifest says it is"));
    }
    Ok(())
}
