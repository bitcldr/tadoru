//! The key file of a signed zone that has its retired name while no other one took its place.
//!
//! A change of keys gives the old file its retired name, and after that the new one its place. A change
//! that ended between the two, because the prepared file went, leaves the zone with no key file, though
//! its own one is there. A start then gives that file its name again. A restore ends an open change
//! without a walk, and leaves the same files. But it also holds each name that this node served signed,
//! and a hold moves nothing: a person moves the file then, with the command in the log.

use std::ops::Deref;

use dns_proto::Name;
use zone::ZoneId;

use super::guard::Protected;
use super::key_look::says_nothing;
use super::lost::KEYS_DIR;
use crate::command::witness::apex_key;
use crate::command::{KeyFileFault, KeyFiles, RetiredName};

/// What a start did for a zone with no `keys.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Back {
    /// The file has its name again, and a power cut keeps that.
    Done(RetiredName),
    /// Nothing moved, though the file is or can be the one of a protected name, with why.
    Stays(RetiredName, &'static str),
    /// Nothing moved. The first file was refused, so nothing says whose key it has, and the second one
    /// is another file of a protected name.
    Refused(RetiredName, Option<RetiredName>),
    /// Nothing moved, and nobody moves it there: the file has a protected name, and the zone of the
    /// directory has another one, or nothing says which.
    Foreign(RetiredName, Name<'static>, Result<Name<'static>, String>),
    /// No key is missing.
    NotAsked,
}

/// Give the key file with which a zone was last served signed the name `keys.toml` again, for each
/// zone that has none, at a start, once the changes that the last run left were tried. `name_of` is
/// the name of a zone by the generations. A state that is not sure moves nothing and is one
/// line of the log with the command of a person.
///
/// Where the store protects no name, it opens nothing. It says whether a file got that name.
pub(super) fn settle<'a, F: Deref<Target = dyn KeyFiles + 'a>>(
    open: impl FnOnce() -> Result<F, KeyFileFault>,
    facts: &Protected,
    name_of: impl Fn(&ZoneId) -> Result<Name<'static>, String>,
) -> bool {
    if !facts.knows_each_name() || facts.is_empty() {
        return false;
    }
    let listed = open().and_then(|files| Ok((files.zones()?, files)));
    let (zones, files) = match listed {
        Ok(listed) => listed,
        Err(fault) => {
            tracing::warn!(
                fault = fault.to_string(),
                "the retired key files of the signed zones were not looked at"
            );
            return false;
        }
    };
    let mut is_back = false;
    for id in zones {
        let end = one(&*files, facts, &id, &name_of);
        // After an error the file can have its new name too.
        is_back |= !matches!(end, Ok(Back::NotAsked));
        say(&id, end);
    }
    is_back
}

fn one(
    files: &dyn KeyFiles,
    facts: &Protected,
    id: &ZoneId,
    name_of: impl Fn(&ZoneId) -> Result<Name<'static>, String>,
) -> Result<Back, KeyFileFault> {
    // A file there that does not read is no missing one, and the guard says what is wrong with it.
    if !matches!(files.current(id), Ok(None)) {
        return Ok(Back::NotAsked);
    }
    let names = files.retired(id)?.names;
    if names.is_empty() {
        return Ok(Back::NotAsked);
    }
    let zone = name_of(id);
    let (mut other, mut refused, mut foreign) = (None, None, None);
    for name in names {
        let file = match files.read_retired(id, &name) {
            Ok(Some(file)) => file,
            Err(fault) if says_nothing(fault) => return Err(fault),
            Err(KeyFileFault::Refused(_) | KeyFileFault::Linked) => {
                refused.get_or_insert(name);
                continue;
            }
            // It is no whole key file, so no name was served with it.
            Ok(None) | Err(_) => continue,
        };
        let apex = file.apex();
        if !facts.protects(apex) {
            continue;
        }
        // The file says its own name, and a later zone can have the id of its directory.
        if !zone
            .as_ref()
            .is_ok_and(|zone| apex_key(zone) == apex_key(apex))
        {
            foreign.get_or_insert_with(|| Back::Foreign(name, apex.clone(), zone.clone()));
            continue;
        }
        if facts.served_key(apex) != Some(file.identity()) {
            other.get_or_insert(name);
            continue;
        }
        if !facts.is_settled(apex) {
            return Ok(Back::Stays(
                name,
                "it is the one with which its name was last served signed, but that name is held, \
                 or a change of its signing did not end",
            ));
        }
        // If a power cut takes the rename back after a sync that failed, the file has its retired
        // name again and the next start does this move again. Until then nothing deletes a prepared
        // file on the word of this one, because the sweep syncs it first.
        files.put_back(id, file.identity(), &name)?;
        return Ok(Back::Done(name));
    }
    Ok(match (refused, other) {
        (Some(refused), other) => Back::Refused(refused, other),
        (None, Some(other)) => Back::Stays(
            other,
            "it is not the one with which the zone was last served signed",
        ),
        (None, None) => foreign.unwrap_or(Back::NotAsked),
    })
}

fn say(id: &ZoneId, end: Result<Back, KeyFileFault>) {
    let zone = id.as_str();
    let directory = format!("{KEYS_DIR}/{id}");
    match end {
        Ok(Back::NotAsked) => {}
        Ok(Back::Done(name)) => tracing::warn!(
            zone,
            file = name.as_str(),
            "gave the key file of a signed zone its name keys.toml again, because a change of its \
             keys ended between its two steps"
        ),
        Ok(Back::Stays(name, why)) => tracing::error!(
            zone,
            file = name.as_str(),
            why,
            "a signed zone has no key file, and a retired one is there. To use it, stop the server \
             and run this in the state directory: mv -n {directory}/{} {directory}/keys.toml",
            name.as_str()
        ),
        Ok(Back::Foreign(name, apex, own)) => tracing::error!(
            zone,
            file = name.as_str(),
            key_of = apex.to_string(),
            zone_name = own.map_or_else(|problem| problem, |own| own.to_string()),
            "a zone has no key file, and a retired one in its directory is of another name, or \
             nothing says which name the zone has. It is not the key file of this zone, so do not \
             give it the name keys.toml here. Keep it: it can be the only copy of a key"
        ),
        Ok(Back::Refused(name, other)) => tracing::error!(
            zone,
            file = name.as_str(),
            other = other.as_ref().map(RetiredName::as_str),
            "a signed zone has no key file, and a retired one was refused: it has a wrong mode, a \
             wrong owner or a second name. It can be the one of the zone, so repair it before you \
             use another one. Stop the server, repair it and start again: the start then reads it, \
             and moves it or says what to do"
        ),
        Err(fault) => tracing::warn!(
            zone,
            fault = fault.to_string(),
            "the retired key files of a signed zone were not settled, and the next start looks again"
        ),
    }
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
