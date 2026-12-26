//! The edits of signed zones that wait for the clock.
//!
//! A command that is refused gets a row, and no pass judges the same edit again in this run. The
//! clock of a start is in doubt for a while, so an edit that needs a signature then makes no command.
//! The next pass looks again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use tadoru_core::Revision;
use zone::ZoneId;

use super::{Change, in_a_zone};
use crate::command::{ConfigManager, zone_of_path};

/// Whether `change` takes a zone away.
fn removes_a_zone(change: &Change) -> bool {
    matches!(change, Change::Removed(path)
        if in_a_zone(path) && path.file_name() == Some(settings::zones::META.as_ref()))
}

/// Whether the zone `id` has a signing policy after `changes`, and no hold. Such a zone needs the
/// clock. One that is held or turned off changes with no signature. Another edit of a signed zone
/// waits too, which costs only time. A `zone.toml` that does not read says
/// nothing, so its command goes on and is refused.
fn needs_clock(
    manager: &ConfigManager,
    revision: Revision,
    id: &ZoneId,
    changes: &[Change],
) -> bool {
    let meta = Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::META);
    let text = match changes.iter().find(|change| change.path() == meta) {
        Some(Change::Edited(_, text) | Change::Added(_, text)) => text.clone(),
        Some(_) => return false,
        None => match manager.running_text(revision, &meta) {
            Some(text) => text,
            None => return false,
        },
    };
    let read = settings::zones::signing_in(&text, &meta);
    read.is_ok_and(|read| read.policy.is_some() && read.enabled && !manager.is_held_at(&read.apex))
}

/// Take the changes out of `changes` that wait for the clock, and give the zones that they are of.
/// Each zone waits alone. Only where a zone goes in the same pass, every zone waits with it: the zone
/// that goes can be the old name of one that comes.
pub(super) fn hold(
    manager: &ConfigManager,
    revision: Revision,
    changes: &mut Vec<Change>,
) -> BTreeMap<ZoneId, String> {
    let zones: BTreeSet<ZoneId> = changes
        .iter()
        .filter(|change| in_a_zone(change.path()))
        .filter_map(|change| zone_of_path(change.path()))
        .collect();
    let mut waits: BTreeSet<ZoneId> = zones
        .iter()
        .filter(|id| needs_clock(manager, revision, id, changes))
        .cloned()
        .collect();
    if waits.is_empty() {
        return BTreeMap::new();
    }
    let Some(why) = manager.no_signing_now(&waits) else {
        return BTreeMap::new();
    };
    if changes.iter().any(removes_a_zone) {
        waits = zones;
    }
    changes.retain(|change| {
        !in_a_zone(change.path())
            || zone_of_path(change.path()).is_none_or(|id| !waits.contains(&id))
    });
    waits.into_iter().map(|id| (id, why.clone())).collect()
}
