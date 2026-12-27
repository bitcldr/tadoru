//! The pairs of the guard: each signed name before and after a generation, by its apex.
//!
//! A pair is made only for the zones that the generation touches: a file of the zone changed, it
//! came or went, or a thaw writes its frame. Every other zone keeps its name and its policy.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use dns_proto::Name;
use settings::error::ConfigError;
use tadoru_core::{CommandId, Revision};
use zone::{Origin, SigningPolicy, Zone, ZoneId};

use super::guard::{
    Before, Cause, Changed, GuardRefused, Named, Parent, Policied, Protected, UNKNOWN, hooks,
    kind_of, meta_of, metas, same_meta,
};
use super::leave::Leaving;
use super::transition::{self, Pair, Place, Refusal, Side};
use super::turn::Turn;
use crate::command::witness::apex_key;
use crate::command::zone_files::freeze;
use crate::command::{CommandError, Locked};
use crate::generation::{FileSet, ThawRecord};

/// The command of a generation, and the turn that can permit it to end a signing.
pub(in crate::command) type Asks<'a, 'h> = (&'a CommandId, &'a Turn<'h>);

/// A zone that a generation touches, before and after it.
struct Touched {
    id: ZoneId,
    before: Option<Named>,
    /// Whether the file of the generation before gave `before`. Where another one did, this one does
    /// not say that the change needs a decision.
    is_read: bool,
    after: Option<Named>,
    thaws: bool,
}

/// The zones at one name. A stub zone can stand at the name of a primary that is turned off, so a side
/// can have two of them. The one with a policy counts, because it is the one that a change can take
/// out of the signed state.
#[derive(Default)]
struct AtName<'t> {
    before: Option<&'t Touched>,
    after: Option<&'t Touched>,
}

fn side<'z>(id: &'z ZoneId, named: &'z Named) -> Side<'z> {
    Side {
        id,
        kind: named.kind,
        policy: named.policy.as_ref(),
        enabled: named.enabled,
        source: None,
        served_denial: None,
    }
}

/// Put `one` at `side`, but not over a zone with a policy. `of` gives the zone of that side.
fn put<'t>(
    side: &mut Option<&'t Touched>,
    one: &'t Touched,
    of: impl Fn(&Touched) -> Option<&Named>,
) {
    let has_policy = |one: &Touched| of(one).is_some_and(|named| named.policy.is_some());
    if side.is_none_or(|there| !has_policy(there)) {
        *side = Some(one);
    }
}

impl AtName<'_> {
    fn pair(&self, cause: Option<Cause>) -> Pair<'_> {
        let before = self
            .before
            .and_then(|one| Some((one, one.before.as_ref()?)));
        let after = self.after.and_then(|one| Some((one, one.after.as_ref()?)));
        Pair {
            before: before.map(|(one, named)| side(&one.id, named)),
            after: after.map(|(one, named)| side(&one.id, named)),
            cause,
        }
    }
}

impl Locked<'_> {
    /// Judge the names of a generation of `zones` from `files` which this server signs, signed or
    /// holds, against its parent, before the replay of the journals. It gives the zones with a policy
    /// that stay as they are, and those that change. The first generation of a server changes
    /// nothing, and a zone with a policy then waits for its signature.
    ///
    /// It refuses each change with which a name leaves the signed state and nothing permits it, and one of a name that has a
    /// step of its signing that did not end. What a zone that stays signed may change is judged after
    /// the replay ([`Locked::transitions`]). A zone of `thaws` is one that changes, also with the same
    /// files, because the frame of a thaw needs a decision.
    ///
    /// Only the command `asks` can have a permission, from its turn and for one name. With `None` no
    /// name leaves.
    ///
    /// # Errors
    ///
    /// [`GuardRefused`] with a [`CommandError::Invalid`], which names the `zone.toml` of the first
    /// such zone.
    pub(in crate::command) fn guard_signing(
        &self,
        parent: Parent<'_>,
        zones: &zone::UncheckedZones,
        files: &FileSet,
        (thaws, asks): (&[ThawRecord], Option<Asks<'_, '_>>),
    ) -> Result<Policied<'_>, GuardRefused> {
        let mut found = Policied::default();
        if hooks::passes() {
            return Ok(found);
        }
        let parent = match parent {
            Parent::First => return Ok(found),
            Parent::Unread => None,
            Parent::Known(parent) => Some(parent),
        };
        let facts = self.facts();
        found.protected = Arc::clone(&facts.protected);
        // No name is protected, and no `zone.toml` gives a policy.
        if !facts.can_bar() {
            return Ok(found);
        }
        let protected = &facts.protected;
        // Nothing says which zones the parent held, so nothing says which of them are gone.
        let Some(parent) = parent else {
            return Err(GuardRefused::Other(CommandError::Invalid(
                ConfigError::invalid(
                    &self.roots.config.path.join(crate::ZONES_DIR),
                    "signing",
                    "belongs to a zone that this server can have served signed, and the record of the \
                 generation before does not read, so nothing says whether this change removes it. \
                 This build cannot change a signed zone yet",
                ),
            )));
        };
        let touched = self.touched(parent, (zones, files), thaws, (protected, &mut found))?;
        // The policy of any zone says that this server signed, and so can have signed this one too.
        let has_policy = || {
            let sides = |one: &Touched| {
                [&one.before, &one.after]
                    .into_iter()
                    .flatten()
                    .any(|side| side.policy.is_some())
            };
            !found.carried.is_empty() || touched.iter().any(sides)
        };
        for one in &touched {
            self.refuse_unknown(&facts, &one.id, has_policy)?;
        }
        let mut names: BTreeMap<Vec<u8>, (&Name<'static>, AtName<'_>)> = BTreeMap::new();
        for one in &touched {
            if let Some(before) = &one.before {
                let at = names.entry(apex_key(&before.apex));
                let (_, at) = at.or_insert_with(|| (&before.apex, AtName::default()));
                put(&mut at.before, one, |one| one.before.as_ref());
            }
            if let Some(after) = &one.after {
                let at = names.entry(apex_key(&after.apex));
                let (_, at) = at.or_insert_with(|| (&after.apex, AtName::default()));
                put(&mut at.after, one, |one| one.after.as_ref());
            }
        }
        for (name, at) in names.into_values() {
            let asks = asks.map(|asks| (asks, parent.revision));
            self.place_name(name, &at, (protected, asks), &mut found)?;
        }
        Ok(found)
    }

    /// Each zone that the generation of `files` touches. The zones with a policy that it leaves as
    /// they are go into `found`.
    fn touched(
        &self,
        parent: &crate::generation::ConfigGeneration,
        (zones, files): (&zone::UncheckedZones, &FileSet),
        thaws: &[ThawRecord],
        (protected, found): (&Protected, &mut Policied<'_>),
    ) -> Result<Vec<Touched>, GuardRefused> {
        let mut touched = Vec::new();
        for (meta, id) in metas(files.keys()) {
            let same_file = same_meta(parent, files, meta);
            let zone = zones
                .iter()
                .find(|zone| zone.origin() == Origin::Operator && *zone.id() == id);
            let policy = zone.and_then(|zone| zone.overrides().signing());
            let unchanged = same_file
                && self.zone_unchanged(Some(parent), files, &id).unwrap_or(false)
                // Another build can fill in another default for the same file.
                && self
                    .served_zone(&id)
                    .is_none_or(|served| served.policy.as_ref() == policy);
            let thaws = thaws.iter().any(|thaw| thaw.zone == id.as_str());
            if unchanged && !thaws {
                if policy.is_some() {
                    found.carried.push(id);
                }
                continue;
            }
            // A stub and a local root are in no set of zones, so their file gives the name.
            let after = match zone {
                Some(zone) => Some(named(zone)),
                None => self.named_in(files, meta),
            };
            let (before, is_read) = match same_file {
                // The same octets say the same.
                true => (after.clone(), true),
                false => self.known_before(&id, parent, protected)?,
            };
            touched.push(Touched {
                id,
                before,
                is_read,
                after,
                thaws,
            });
        }
        let held = parent.manifest.iter().map(|entry| &entry.path);
        for (_, id) in metas(held).filter(|(meta, _)| !files.contains_key(*meta)) {
            let (before, is_read) = self.known_before(&id, parent, protected)?;
            touched.push(Touched {
                id,
                before,
                is_read,
                after: None,
                thaws: false,
            });
        }
        Ok(touched)
    }

    /// The zone `id` of `parent`, or `None` where `parent` holds no such zone, and whether its own
    /// file gave it.
    ///
    /// # Errors
    ///
    /// The refusal of a zone of which nothing says the name.
    fn known_before(
        &self,
        id: &ZoneId,
        parent: &crate::generation::ConfigGeneration,
        protected: &Protected,
    ) -> Result<(Option<Named>, bool), GuardRefused> {
        match self.named_before(id, parent, protected) {
            Before::None => Ok((None, true)),
            Before::Named(named, is_read) => Ok((Some(named), is_read)),
            Before::Unknown => Err(GuardRefused::Other(CommandError::Invalid(
                ConfigError::invalid(
                    &self.roots.config.path.join(meta_of(id)),
                    "signing",
                    format!(
                        "belongs to zone {id}, which {UNKNOWN}, and this build cannot end the \
                         signing of a zone yet. Leave the files of the zone as they are"
                    ),
                ),
            ))),
        }
    }

    /// Judge the name `name` with the zones `at` it by the first table, and note in `found` what the
    /// generation does there.
    fn place_name<'s>(
        &'s self,
        name: &Name<'static>,
        at: &AtName<'_>,
        (protected, asks): (&Protected, Option<(Asks<'_, '_>, Revision)>),
        found: &mut Policied<'s>,
    ) -> Result<(), GuardRefused> {
        let cause = protected.cause(name);
        let pair = at.pair(cause);
        let renamed = at.before.and_then(|one| one.after.as_ref());
        let renamed = renamed.map(|named| &named.apex).filter(|new| *new != name);
        let is_frozen = || {
            at.before
                .is_some_and(|one| matches!(self.files_held(&one.id), freeze::Held::Frozen(_)))
        };
        let hold = protected.hold(name);
        // An override permits it, and else what the looks saw, for a change that a command sends.
        let by_override =
            asks.and_then(|((command, turn), _)| turn.permission(command, name, hold.as_ref()));
        let not_yet = Cell::new(None);
        // The key file for which the looks permit it, and what they judged.
        let looked = Cell::new(None);
        let permitted = || {
            let own = by_override
                .as_ref()
                .map(|(permission, ..)| permission.clone());
            own.or_else(|| {
                asks?;
                hooks::permitted(name).or_else(|| {
                    let id = pair.before?.id;
                    let shown = self.ds_gone(id, name, None);
                    let shown = shown.map(|(permission, key, judged)| {
                        looked.set(Some((key, judged)));
                        hooks::judged();
                        permission
                    });
                    shown.map_err(|why| not_yet.set(Some(why))).ok()
                })
            })
        };
        let known = protected.knows_each_name();
        let placed = transition::place(&pair, known, renamed, is_frozen, permitted);
        let placed = placed.map(|placed| {
            placed.map_err(|refusal| match (refusal, not_yet.take()) {
                (Refusal::Leaves(way), Some(why)) => Refusal::LeavesEarly(way, why),
                (refusal, _) => refusal,
            })
        });
        let refused = |refusal: &Refusal| {
            let id = pair.after.or(pair.before).map(|side| side.id);
            let Some(id) = id else {
                return Ok(());
            };
            let error = refusal.error(&self.roots.config.path, id, name);
            let is_signed = [pair.before, pair.after]
                .iter()
                .flatten()
                .any(|side| side.policy.is_some())
                || matches!(cause, Some(Cause::Served | Cause::Held));
            let is_read = at.before.is_none_or(|one| one.is_read);
            Err(match is_signed && is_read {
                true => GuardRefused::ServedSigned(error),
                false => GuardRefused::Other(error),
            })
        };
        match placed {
            None => Ok(()),
            Some(Err(refusal)) => refused(&refusal),
            Some(Ok(Place::Leaves(way, permission))) => {
                let (Some(before), Some(((command, _), active))) = (pair.before, asks) else {
                    return refused(&Refusal::Leaves(way));
                };
                // The person was told what becomes of the zone.
                if by_override.as_ref().is_some_and(|(_, _, own)| *own != way) {
                    return refused(&Refusal::Leaves(way));
                }
                // Its key file is not retired before the change is made, and the name has one target.
                let signs = |one: Option<&Touched>| {
                    let after = one.and_then(|one| one.after.as_ref());
                    after.is_some_and(|named| named.policy.is_some())
                };
                if signs(at.before) || signs(at.after) {
                    return refused(&Refusal::SignsAgain);
                }
                let granted = self.grant(name, (command, active), hold, permission);
                let granted = match (by_override, looked.take()) {
                    (Some((_, key, _)), _) => granted.on_key(key),
                    (None, Some((key, judged))) => granted.on_key(Some(Ok(key))).on_judged(judged),
                    (None, None) => granted,
                };
                found
                    .leaves
                    .push(Leaving::new(granted, before.id.clone(), name.clone(), &way));
                Ok(())
            }
            // The store protects no such name, so a start can activate its change with no decision.
            Some(Ok(Place::Free)) => Ok(()),
            Some(Ok(Place::Signed | Place::InHold)) => {
                let after = at.after.filter(|one| {
                    let policy = one.after.as_ref().and_then(|named| named.policy.as_ref());
                    policy.is_some() || one.thaws
                });
                match after {
                    Some(one) => found.changed.push(Changed {
                        id: one.id.clone(),
                        before: pair.before.map(|side| Prior {
                            id: side.id.clone(),
                            policy: side.policy.cloned(),
                            enabled: side.enabled,
                        }),
                        cause,
                        thaws: one.thaws,
                        served_key: protected.served_key(name),
                    }),
                    None => found.quiet.extend(quiet(name, &pair)),
                }
                Ok(())
            }
        }
    }

    /// What the `zone.toml` `meta` of `files` says, or `None` where it does not read, which the check
    /// of the set refuses.
    pub(super) fn named_in(&self, files: &FileSet, meta: &Path) -> Option<Named> {
        let text = std::str::from_utf8(&files.get(meta)?.0).ok()?;
        settings::zones::signing_in(text, &self.roots.config.path.join(meta)).ok()
    }
}

/// A held name, or one that was served signed or whose zone has a policy, where the zone changes with
/// no version, no frame and no row. The gate of the rows judges no such zone, because the name stops
/// it or its policy does.
#[derive(Debug)]
pub(in crate::command) struct Quiet {
    pub(super) apex: Name<'static>,
    /// The zone there after the change, or the one of before where none is.
    pub(super) id: ZoneId,
}

fn quiet(name: &Name<'static>, pair: &Pair<'_>) -> Option<Quiet> {
    let side = pair.after.or(pair.before)?;
    Some(Quiet {
        apex: name.clone(),
        id: side.id.clone(),
    })
}

/// The zone at a name in the generation before.
#[derive(Debug)]
pub(super) struct Prior {
    pub(super) id: ZoneId,
    pub(super) policy: Option<SigningPolicy>,
    pub(super) enabled: bool,
}

/// What `zone` says of its signing.
pub(super) fn named(zone: &Zone) -> Named {
    Named {
        apex: zone.apex().clone(),
        policy: zone.overrides().signing().cloned(),
        enabled: zone.enabled(),
        kind: kind_of(zone),
    }
}
