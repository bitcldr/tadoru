//! The readers of the zones of a config root on disk: every zone for a start, one zone for a
//! command that compares it with a generation, and one zone directory for `tadoru config validate`.
//!
//! They walk the config root through held directories, with no link followed, and hand the files
//! that they read to the rules of [`settings::zones`], which a file set goes through as well. So the
//! root and a file set accept the same trees.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use tadoru_core::zone_folder::DIR;
use zone::{Served, ZoneId, Zones};

use settings::error::ConfigError;
use settings::zones::{
    self, Catalogs, META, Part, Parts, RECORDS, another_spelling, assemble, part_of,
    spelled_like_dir,
};

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod identity_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_catalog_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The files of zone `id` in a config root, read from its directory alone, or no files where the
/// root holds no directory for it.
///
/// For a command that compares one zone of the config root with a generation. A file of another
/// zone, or outside `zones/`, does not stop it. The directory is read as the start reads it: no
/// link, no file that is not a zone's, and the bound of each part. `zones/` itself is no link
/// either, as [`read`] holds it, or the comparison reads a tree that the projection then refuses to
/// write into. Review found that. Both directories are found among the entries of their parent by
/// their exact names, as [`read`] finds `zones/`, so `Zones/` or `Home-Arpa/` on a filesystem that
/// folds case is refused here as the start refuses it. Review found that too.
pub fn parts_in_root(root: &Path, id: &ZoneId) -> Result<Parts<'static>, ConfigError> {
    // Each directory opens relative to the one before it with no link followed, so a directory
    // swapped for a link between a look and the reads leads nowhere outside the root. The reads by
    // path that came before followed one, and the comparison then missed an edit that the import
    // wrote over. The plan pass of the walk through held directories found it.
    let top = match crate::walk::Directory::root(root) {
        Ok(top) => top,
        Err(crate::walk::Refused::Missing(_)) => return Ok(Parts::default()),
        Err(refused) => return Err(refused.into_config("zones")),
    };
    let Some(zones) = step(&top, DIR)? else {
        return Ok(Parts::default());
    };
    let Some(directory) = step(&zones, id.as_str())? else {
        return Ok(Parts::default());
    };
    let parts = parts_in(&directory, &mut 0)?;
    held_still(&directory, &zones, id.as_str())?;
    held_still(&zones, &top, DIR)?;
    Ok(parts)
}

/// The directory `name` in `parent`, found among its entries by its exact name and opened relative
/// to it, or `None` where it is not there. A link or anything that is not a directory is refused.
fn step(
    parent: &crate::walk::Directory,
    name: &str,
) -> Result<Option<crate::walk::Directory>, ConfigError> {
    if !spelled_exactly(parent, name)? {
        return Ok(None);
    }
    let each = parent.path().join(name);
    match parent.kind(std::ffi::OsStr::new(name)) {
        Ok(crate::walk::Kind::Directory) => {}
        Ok(crate::walk::Kind::Link) => {
            return Err(crate::walk::Refused::Link(each).into_config("zones"));
        }
        Ok(_) => {
            let problem = match name {
                DIR => format!("is not a directory, and it is where a zone holding {META} sits"),
                _ => format!(
                    "is not a directory, and a zone is a directory holding {META} and {RECORDS}"
                ),
            };
            return Err(ConfigError::invalid(&each, "zones", problem));
        }
        Err(crate::walk::Refused::Missing(_)) => return Ok(None),
        Err(refused) => return Err(refused.into_config("zones")),
    }
    parent
        .open(std::ffi::OsStr::new(name))
        .map(Some)
        .map_err(|refused| refused.into_config("zones"))
}

/// That `name` in `parent` still names `held`, once the files under it were read.
fn held_still(
    held: &crate::walk::Directory,
    parent: &crate::walk::Directory,
    name: &str,
) -> Result<(), ConfigError> {
    held.still_named(parent, std::ffi::OsStr::new(name))
        .map_err(|refused| refused.into_config("zones"))
}

/// Whether `parent` holds an entry called `name`, letter for letter. An entry that is `name` in
/// another case is refused: the start refuses it, as `zones` spelled another way or as a name
/// that is not a zone id. No entry at all, or no `parent`, is `false`.
fn spelled_exactly(parent: &crate::walk::Directory, name: &str) -> Result<bool, ConfigError> {
    let names = match parent.names() {
        Err(crate::walk::Refused::Missing(_)) => return Ok(false),
        Err(refused) => return Err(refused.into_config("zones")),
        Ok(names) => names,
    };
    for found in names {
        let found = found.map_err(|refused| refused.into_config("zones"))?;
        if found == std::ffi::OsStr::new(name) {
            return Ok(true);
        }
        if found
            .to_str()
            .is_some_and(|text| text.eq_ignore_ascii_case(name))
        {
            return Err(match name {
                DIR => another_spelling(Path::new(&found)),
                _ => ConfigError::invalid(
                    &parent.path().join(&found),
                    "zones",
                    format!("is the zone directory {name} spelled another way. Write it as {name}"),
                ),
            });
        }
    }
    Ok(false)
}

/// Read every zone under a config root.
///
/// For a start that reads the config root rather than a generation ([`crate::load`]). Each
/// directory under `zones/` is one zone, and every entry in it goes through [`part_of`], which
/// is what a file set goes through. So the root and the set accept the same trees: a third file,
/// a directory inside a zone and a name that is not a zone id are refused on both paths. The
/// first version of this read the two files by name and looked at nothing else, which accepted
/// on the start what the write path refuses. Review found that.
///
/// A catalog zone takes the timers of the `[zones]` that a `server.toml` with no such table gives,
/// and no row of the serial witness, as this reads no `server.toml`.
pub fn read(root: &Path, served: Served) -> Result<Zones, ConfigError> {
    assemble(root, parts_under(root)?, served, &Catalogs::default())
}

/// The files of every zone under a config root, by zone, as [`read`] reads them.
pub fn parts_under(root: &Path) -> Result<BTreeMap<ZoneId, Parts<'static>>, ConfigError> {
    // The name has to be `zones` letter for letter. `root.join(DIR)` opens `Zones/` on a
    // case-insensitive filesystem, which macOS has by default, while the write path keeps the
    // name it read and calls `Zones/home-arpa/zone.toml` an ordinary file. So one path served a
    // zone the other never validated. Review found it. Looking the name up in the root's own
    // entries makes both paths use the same string comparison, on every filesystem.
    // Each directory opens relative to the one before it with no link followed, so a directory
    // swapped for a link between the look at it and the reads under it leads nowhere outside the
    // root.
    let directory = root.join(DIR);
    let top = match crate::walk::Directory::root(root) {
        // No config root here is no zones. `crate::load` reads the files it needs by name and
        // says what is missing, so this is not the place to refuse it.
        Err(crate::walk::Refused::Missing(_)) => return Ok(BTreeMap::new()),
        Err(refused) => return Err(refused.into_config("zones")),
        Ok(top) => top,
    };
    let mut named = false;
    for name in top
        .names()
        .map_err(|refused| refused.into_config("zones"))?
    {
        let name = name.map_err(|refused| refused.into_config("zones"))?;
        if name == std::ffi::OsStr::new(DIR) {
            named = true;
            break;
        }
        // And the same name spelled another way is refused rather than ignored, which is what
        // the write path does with it. Ignoring it left the start silent about a directory that
        // holds the zones on this filesystem. Found by review.
        if spelled_like_dir(&name) {
            return Err(another_spelling(Path::new(&name)));
        }
    }
    // No zones directory is no zones. A config root written before this build has none, and a
    // server with no local zone is the ordinary case.
    if !named {
        return Ok(BTreeMap::new());
    }
    // The zones directory itself, before anything in it is read, and not a link to one. Without
    // this a `zones` symbolic link read a tree from anywhere on the machine while the write path
    // refused the same config root. Review found it.
    let Some(zones) = step(&top, DIR)? else {
        return Ok(BTreeMap::new());
    };

    // What every zone's files come to, against the bound a file set carries. A per-file bound
    // alone let fifty zones of four megabytes each pass a start that no revision could hold,
    // which review found. A config root over the bound is refused either way, because the zones
    // are part of it.
    let mut total = 0u64;
    let mut parts: BTreeMap<ZoneId, Parts<'static>> = BTreeMap::new();
    for name in zones
        .names()
        .map_err(|refused| refused.into_config("zones"))?
    {
        let name = name.map_err(|refused| refused.into_config("zones"))?;
        let path = directory.join(&name);
        // An editor's leavings are skipped, the same as everywhere else this walks a directory a
        // person writes into (`settings::skipped::skipped_name`). The name rather than the path,
        // because the path rule holds one file at the top of the config root.
        if settings::skipped::skipped_name(&name).is_some() {
            continue;
        }
        match zones
            .kind(&name)
            .map_err(|refused| refused.into_config("zones"))?
        {
            crate::walk::Kind::Directory => {}
            crate::walk::Kind::Link => {
                return Err(crate::walk::Refused::Link(path).into_config("zones"));
            }
            // The words `placement_of` uses for the same path in a file set. A zone is a
            // directory, so a file here is a zone that answers nothing.
            _ => {
                return Err(ConfigError::invalid(
                    &path,
                    "zones",
                    format!(
                        "sits directly in the zones directory, and a zone is a directory holding \
                         {META} and {RECORDS}"
                    ),
                ));
            }
        }
        let id = id_of(&path)?;
        let held = zones
            .open(&name)
            .map_err(|refused| refused.into_config("zones"))?;
        let found = parts_in(&held, &mut total)?;
        held.still_named(&zones, &name)
            .map_err(|refused| refused.into_config("zones"))?;
        // An empty zone directory is not a zone here, because it is not one on the write path
        // either: a file set holds files, so `mkdir zones/home-arpa` reaches no revision and
        // nothing refuses it. A version of this refused the start instead, which stopped a
        // server over a directory an operator made and had not filled in. Review found it. One
        // of the two files is still half a zone, and still a refusal.
        if found.meta.is_none() && found.records.is_none() && found.included.is_empty() {
            continue;
        }
        parts.insert(id, found);
    }
    held_still(&zones, &top, DIR)?;
    Ok(parts)
}

/// The zone id a directory's name is, or a refusal naming the directory.
fn id_of(directory: &Path) -> Result<ZoneId, ConfigError> {
    let name = directory
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    ZoneId::new(name).map_err(|problem| {
        ConfigError::invalid(
            directory,
            "zones",
            format!("is not a zone id, because {problem}"),
        )
    })
}

/// The files of one zone, read from the directory that holds them.
///
/// Every entry is judged, rather than the two known names being opened and the rest ignored. A
/// third file in a zone directory is a refused revision on the write path, so it must be a
/// refused start here as well.
///
/// `total` is what every zone read so far came to, because the bound is on the set and not on
/// one file.
fn parts_of(directory: &Path, total: &mut u64) -> Result<Parts<'static>, ConfigError> {
    // A directory, and not a link to one. `check_one` reaches here with whatever path an operator
    // typed. The write path refuses a linked zone directory, so a zone behind one cannot be
    // committed and must not read as valid. Review found it. The open refuses a link as well, so a
    // swap after this look is refused too, and this look gives the message.
    if !kind_of(directory)?.is_dir() {
        return Err(ConfigError::invalid(
            directory,
            "zones",
            format!("is not a directory, and a zone is a directory holding {META} and {RECORDS}"),
        ));
    }
    let held =
        crate::walk::Directory::root(directory).map_err(|refused| refused.into_config("zones"))?;
    parts_in(&held, total)
}

/// The files of one zone, read from the held directory that holds them, each relative to it.
fn parts_in(
    directory: &crate::walk::Directory,
    total: &mut u64,
) -> Result<Parts<'static>, ConfigError> {
    let mut parts = Parts::default();
    for name in directory
        .names()
        .map_err(|refused| refused.into_config("zones"))?
    {
        let name = name.map_err(|refused| refused.into_config("zones"))?;
        if settings::skipped::skipped_name(&name).is_some() {
            continue;
        }
        // Judged before it is read, the same order the write path uses: a file that is not one
        // of a zone's two is refused whatever is in it.
        let part = part_of(directory.path(), &name)?;
        let text = text_in(directory, &name, &part, total)?;
        match part {
            Part::Meta => parts.meta = Some(Cow::Owned(text)),
            Part::Records => parts.records = Some(Cow::Owned(text)),
            Part::Included(name) => {
                parts.included.insert(name, Cow::Owned(text));
            }
        }
    }
    Ok(parts)
}

/// What a path is, without following a link.
///
/// A symbolic link is refused rather than followed, and the config root's own walk refuses one
/// for the same reason: what it leads to is outside what this server manages, and a generation
/// refuses one anyway. Following one here would
/// let a zone directory read a file from anywhere on the machine.
fn kind_of(path: &Path) -> Result<std::fs::FileType, ConfigError> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| ConfigError::unreadable(path, &error))?;
    let kind = metadata.file_type();
    if kind.is_symlink() {
        return Err(ConfigError::invalid(
            path,
            "zones",
            "is a symbolic link. A configuration file is one this server wrote or a person \
             edited in place, not a pointer somewhere else",
        ));
    }
    Ok(kind)
}

/// One file's text, read under the bound the write path applies.
///
/// The same two bounds, so a master file that passes the command line passes the write path. An
/// unbounded read here accepted a file the next revision would refuse, which review found.
/// Not a pipe and not a socket either: reading one can block for as long as nobody writes to
/// it, and this runs while the server starts.
fn text_in(
    directory: &crate::walk::Directory,
    name: &std::ffi::OsStr,
    part: &Part,
    total: &mut u64,
) -> Result<String, ConfigError> {
    let path = &directory.path().join(name);
    match directory
        .kind(name)
        .map_err(|refused| refused.into_config("zones"))?
    {
        crate::walk::Kind::File(_) => {}
        crate::walk::Kind::Link => {
            return Err(crate::walk::Refused::Link(path.clone()).into_config("zones"));
        }
        _ => return Err(ConfigError::invalid(path, "zones", "is not a regular file")),
    }
    // The bound of the part, the one `settings::max_bytes_of` gives on the write path. The look above
    // gives the message about a link, and this read opens relative to the held directory without
    // following one, so a swap between the two reads nothing from outside the directory.
    let bytes = directory
        .read_file(name, part.max_bytes())
        .map_err(|refused| match refused {
            crate::walk::Refused::NotRegular(path) => {
                ConfigError::invalid(&path, "zones", "is not a regular file")
            }
            other => other.into_config("configuration"),
        })?;
    *total = total.saturating_add(bytes.len() as u64);
    if *total > crate::command::MAX_TOTAL_BYTES {
        return Err(ConfigError::invalid(
            path,
            "zones",
            format!(
                "brings the zones past {} bytes, which is what a whole configuration holds",
                crate::command::MAX_TOTAL_BYTES
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        ConfigError::invalid(
            path,
            "content",
            "is not text, so it cannot be a configuration file",
        )
    })
}

/// Check the files of one zone, from the directory that holds them.
///
/// What `tadoru config validate` calls for a path that is a directory. One file of a zone
/// cannot be checked alone: the records are read against the apex that `zone.toml` names, so a
/// pass over the records without it would report nothing about the rule that matters.
///
/// The set is not checked, because one directory is not the set. Two zones with one name, and
/// more zones than this build holds, are refusals the write path makes. A target that is an alias
/// inside the zone is checked here, against the zone alone. The bounds of a secondary are checked
/// against each other where the file writes both, and against `[zones]` only by the write path,
/// with the `server.toml` of the set.
///
/// An empty directory is half a zone here and no zone to [`read`]. The two answers are both right
/// for who asks: a sweep over the config root passes a directory an operator made and has not
/// filled in, and an operator who names that directory asked about it and gets the missing file.
/// Review read the difference as a disagreement, so it is written down.
pub fn check_one(directory: &Path) -> Result<(), ConfigError> {
    let id = id_of(directory)?;
    let mut total = 0u64;
    let parts = parts_of(directory, &mut total)?;
    // The parent of the directory stands in for the config root, so a refusal names the path the
    // operator typed rather than a path built from a root this call does not know.
    let root = directory
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new(""));
    zones::check_without_set(root, &id, &parts)
}

/// Whether the revision in force of `generations` names `primary_client_certificate = true` on a
/// secondary with encrypted primaries, on the own list of a secondary catalog zone, or on a table
/// of one, used by a member or not. Where `published`, the snapshot in force, is that revision,
/// its encrypted secondaries answer, and no file is read. Else, at the start, the `zone.toml` of
/// each zone of its directory answers. Each zone opens through held directories with no link
/// followed. `false` where no revision is in force, and where the pointer or the directory does
/// not read: a caller then takes the need of the identity as new. A `zone.toml` that does not read
/// names nothing.
///
/// The binary reads it under the lock of the applier, which alone moves the pointer, so the
/// answer is the revision in force at that moment.
pub fn in_force_shows_client_identity(
    generations: &crate::Generations,
    published: Option<&settings::live::Snapshot>,
) -> bool {
    let Ok(Some(revision)) = generations.current() else {
        return false;
    };
    if let Some(published) = published.filter(|published| published.revision == revision) {
        return published
            .encrypted_secondaries
            .showing_client_certificate()
            .is_some();
    }
    let Ok(top) = crate::walk::Directory::root(&generations.directory(revision)) else {
        return false;
    };
    let Ok(zones) = top.open(std::ffi::OsStr::new(DIR)) else {
        return false;
    };
    let Ok(names) = zones.names() else {
        return false;
    };
    for name in names {
        let Some(id) = name
            .ok()
            .and_then(|name| name.to_str().and_then(|name| ZoneId::new(name).ok()))
        else {
            continue;
        };
        let meta = Path::new(DIR).join(id.as_str()).join(META);
        let Ok(bytes) = zones
            .open(std::ffi::OsStr::new(id.as_str()))
            .and_then(|zone| {
                zone.read_file(std::ffi::OsStr::new(META), settings::max_bytes_of(&meta))
            })
        else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if !zones::says_kind(text, zones::SECONDARY)
            && !zones::says_kind(text, zones::SECONDARY_CATALOG)
        {
            continue;
        }
        let Ok(raw) = toml::from_str::<settings::raw::Zone>(text) else {
            continue;
        };
        let shows = |channel: &zones::PrimaryChannel| {
            channel
                .encrypted()
                .is_some_and(zones::EncryptedPrimaries::shows_client_certificate)
        };
        let Ok(checked) = zones::validate_meta(&raw, &meta) else {
            continue;
        };
        // A secondary catalog zone shows the identity with its own list, and with each table that
        // shows it, used by a member or not, as the snapshot counts it.
        let showing = match checked.kind() {
            zones::ZoneKind::Secondary(secondary) => shows(secondary.channel()),
            zones::ZoneKind::SecondaryCatalog(catalog) => {
                shows(catalog.channel())
                    || shows(catalog.member().channel())
                    || catalog
                        .groups()
                        .iter()
                        .any(|profile| shows(profile.settings().channel()))
            }
            _ => false,
        };
        if showing {
            return true;
        }
    }
    false
}
