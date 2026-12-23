//! The row of a member sent back: a change of the API that sends a member of a secondary catalog
//! zone the primaries, the pins and the client certificate that it takes from its catalog changes
//! nothing.
//!
//! The read of a member shows the primaries in force, its own or those of its catalog, with their
//! pins and the flag of the client certificate. A client that reads the zone and sends the row
//! back would write them into the member's own file, which cuts the member off its catalog: a later
//! change of `[member]`, of a profile or of the catalog, such as a new pin, no longer reaches it.
//! So where the member's own file writes no `primaries`, and the change sends the list in force,
//! with the pins and the flag in force or none, the step drops the three together. Where one of
//! them differs it keeps all three, so the member's own file never writes pins with no list. It
//! reads the running files under the lock of the applier, so a list in force that a revision
//! changed since the client read the zone is compared as it runs now. A hand edit and the command
//! line write what they say.
//!
//! A member that leaves a list that pins check for a list of its own names pins of its own in the
//! same change, else the change is refused at `primaries`.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use settings::error::ConfigError;
use settings::zones::{Part, Placement};
use tadoru_core::ChangeOrigin;
use zone::ZoneId;

use super::{Command, CommandError, Payload};
use crate::generation::FileSet;

/// The three settings of the channel of a member that the step compares.
const PRIMARIES: &str = "primaries";
const PINS: &str = "primary_pins";
const FLAG: &str = "primary_client_certificate";

/// The payload of `command` without the settings that send a member its inherited channel again,
/// read against `files`, the running files under the lock. `None` where nothing is left, so the
/// change writes what runs. A command that does not come from the API, or that sends no such
/// change, is given back as it is.
///
/// # Errors
///
/// A member that leaves primaries that pins check, for a list of its own, with no pins of its own
/// in the change.
pub(super) fn without_echo<'a>(
    command: &'a Command,
    files: &FileSet,
    root: &Path,
) -> Result<Option<Cow<'a, Payload>>, CommandError> {
    if !may_echo(command) {
        return Ok(Some(Cow::Borrowed(&command.payload)));
    }
    let members: Vec<&Payload> = match &command.payload {
        Payload::Batch(members) => members.iter().collect(),
        payload => vec![payload],
    };
    let mut dropped: Vec<PathBuf> = Vec::new();
    for (path, id) in members.iter().filter_map(|member| set_of_primaries(member)) {
        let Some(inherited) = settings::zones::inherited_of(root, files, &id) else {
            continue;
        };
        let sent = |key: &str| value_of(&members, path, key);
        let primaries = sent(PRIMARIES).flatten();
        let echoes = primaries.is_some_and(|value| inherited.sends_primaries(value))
            && inherited.sends_pins(sent(PINS).flatten())
            && inherited.sends_flag(sent(FLAG).flatten());
        if echoes {
            dropped.push(path.to_path_buf());
        } else if inherited.pinned() && sent(PINS).flatten().is_none() {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &root.join(path),
                PRIMARIES,
                "leaves the primaries that pins check, which the member takes from its catalog, \
                 and this change names no pin of its own. Send primary_pins beside primaries, or \
                 send the list in force to keep taking it",
            )));
        }
    }
    if dropped.is_empty() {
        return Ok(Some(Cow::Borrowed(&command.payload)));
    }
    let kept: Vec<Payload> = members
        .into_iter()
        .filter(|member| {
            !channel_of(member).is_some_and(|path| dropped.iter().any(|one| one == path))
        })
        .cloned()
        .collect();
    Ok(match kept.len() {
        0 => None,
        _ => Some(Cow::Owned(Payload::Batch(kept))),
    })
}

/// Whether `command` can send a member its inherited channel again, by its shape alone: a change
/// of the API with a `Set` of `primaries` in a `zone.toml`. Only such a command needs the whole set
/// of the running files for [`without_echo`].
pub(super) fn may_echo(command: &Command) -> bool {
    fn names(payload: &Payload) -> bool {
        match payload {
            Payload::Batch(members) => members.iter().any(names),
            payload => set_of_primaries(payload).is_some(),
        }
    }
    matches!(command.origin, ChangeOrigin::Api { .. }) && names(&command.payload)
}

/// The path and the zone of `payload`, where it is a `Set` of `primaries` in a `zone.toml`.
fn set_of_primaries(payload: &Payload) -> Option<(&Path, ZoneId)> {
    let Payload::Set { path, setting, .. } = payload else {
        return None;
    };
    let Ok(Placement::Part(id, Part::Meta)) = settings::zones::placement_of(path) else {
        return None;
    };
    (key_of(setting) == Some(PRIMARIES)).then_some((path.as_path(), id))
}

/// The path of `payload`, where it changes one of the three settings of the channel of a
/// `zone.toml`.
fn channel_of(payload: &Payload) -> Option<&Path> {
    let (Payload::Set { path, setting, .. } | Payload::Unset { path, setting }) = payload else {
        return None;
    };
    key_of(setting)
        .filter(|key| [PRIMARIES, PINS, FLAG].contains(key))
        .map(|_| path.as_path())
}

/// What `members` send for `key` of the file at `path`: `None` where no member names it,
/// `Some(None)` for an `Unset`, which is `null`, and `Some(Some(value))` for a `Set`.
fn value_of<'a>(members: &[&'a Payload], path: &Path, key: &str) -> Option<Option<&'a str>> {
    members.iter().find_map(|member| match member {
        Payload::Set {
            path: at,
            setting,
            value,
        } if at == path && key_of(setting) == Some(key) => Some(Some(value.as_str())),
        Payload::Unset { path: at, setting } if at == path && key_of(setting) == Some(key) => {
            Some(None)
        }
        _ => None,
    })
}

/// `setting` read as a TOML key path, where it is one of the three settings of the channel.
fn key_of(setting: &str) -> Option<&'static str> {
    let keys = toml_edit::Key::parse(setting).ok()?;
    let [key] = keys.as_slice() else {
        return None;
    };
    [PRIMARIES, PINS, FLAG]
        .into_iter()
        .find(|name| *name == key.get())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "echo_tests.rs"]
mod tests;
