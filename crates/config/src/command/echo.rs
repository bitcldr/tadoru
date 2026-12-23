//! The row of a member sent back: a change of the API that sends a member of a secondary catalog
//! zone the `primaries` that it takes from its catalog changes nothing.
//!
//! The read of a member shows the primaries in force, its own or those of its catalog. A client
//! that reads the zone and sends the row back would write them into the member's own file, which
//! cuts the member off its catalog: a later change of `[member]`, of a profile or of the catalog
//! no longer reaches it. So where the member's own file writes no `primaries`, and the sent list
//! names the primaries in force, the step drops that `Set`. It reads the running files under the
//! lock of the applier, so a list in force that a revision changed since the client read the zone
//! is compared as it runs now. A hand edit and the command line write what they say.

use std::borrow::Cow;
use std::path::Path;

use settings::zones::{Part, Placement};
use tadoru_core::ChangeOrigin;

use super::{Command, Payload};
use crate::generation::FileSet;

/// The payload of `command` with each `Set` that sends a member its inherited primaries again
/// left out, read against `files`, the running files under the lock. `None` where nothing is left,
/// so the change writes what runs. A command that does not come from the API, or that sends no
/// such `Set`, is given back as it is.
pub(super) fn without_echo<'a>(
    command: &'a Command,
    files: &FileSet,
    root: &Path,
) -> Option<Cow<'a, Payload>> {
    if !may_echo(command) {
        return Some(Cow::Borrowed(&command.payload));
    }
    let echoes = |payload: &Payload| sends_inherited(payload, files, root);
    match &command.payload {
        Payload::Batch(members) if members.iter().any(echoes) => {
            let kept: Vec<Payload> = members
                .iter()
                .filter(|member| !echoes(member))
                .cloned()
                .collect();
            (!kept.is_empty()).then_some(Cow::Owned(Payload::Batch(kept)))
        }
        payload if echoes(payload) => None,
        payload => Some(Cow::Borrowed(payload)),
    }
}

/// Whether `command` can send a member its inherited primaries again, by its shape alone: a change
/// of the API with a `Set` of `primaries` in a `zone.toml`. Only such a command needs the whole set
/// of the running files for [`without_echo`].
pub(super) fn may_echo(command: &Command) -> bool {
    fn names(payload: &Payload) -> bool {
        match payload {
            Payload::Set { path, setting, .. } => {
                matches!(
                    settings::zones::placement_of(path),
                    Ok(Placement::Part(_, Part::Meta))
                ) && is_primaries(setting)
            }
            Payload::Batch(members) => members.iter().any(names),
            _ => false,
        }
    }
    matches!(command.origin, ChangeOrigin::Api { .. }) && names(&command.payload)
}

/// Whether `setting`, read as a TOML key path, is `primaries` itself.
fn is_primaries(setting: &str) -> bool {
    toml_edit::Key::parse(setting).is_ok_and(|keys| keys.len() == 1 && keys[0].get() == "primaries")
}

/// Whether `payload` is a `Set` of `primaries` in the `zone.toml` of a member whose own file
/// writes none, with the primaries that it takes from its catalog.
fn sends_inherited(payload: &Payload, files: &FileSet, root: &Path) -> bool {
    let Payload::Set {
        path,
        setting,
        value,
    } = payload
    else {
        return false;
    };
    let Ok(Placement::Part(id, Part::Meta)) = settings::zones::placement_of(path) else {
        return false;
    };
    is_primaries(setting)
        && settings::zones::inherited_of(root, files, &id)
            .is_some_and(|inherited| inherited.sends_primaries(value))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "echo_tests.rs"]
mod tests;
