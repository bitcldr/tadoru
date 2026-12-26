//! What a generation does with each signed name: which one keeps its signed version, which one gets
//! a new one, and which change this build refuses.
//!
//! The judgment is of names and not of ids, because a resolver knows a zone by its name. It reads no
//! file and asks no clock. So a dry run, a pass over the files and a save get the same answer.

use std::path::Path;

use dns_proto::Name;
use settings::error::ConfigError;
use zone::{SigningPolicy, ZoneId};

use super::guard::{Cause, meta_of};
use crate::command::CommandError;

/// A primary at a name, in the generation of before or in the new one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Side<'z> {
    pub(super) id: &'z ZoneId,
    pub(super) policy: Option<&'z SigningPolicy>,
    /// Whether the zone answers. One that is turned off is in the set and answers nothing.
    pub(super) enabled: bool,
    /// The digest of the source with its journal, or `None` where nothing says it.
    pub(super) source: Option<[u8; 32]>,
}

/// What a generation does with a name whose zone is signed after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transition {
    /// The signed version that is there serves on.
    Carried,
    /// The zone gets a new signed version, made with the clock and the key.
    Signs,
    /// `signature_days` alone changes. No version is made: the next renewal takes the new value.
    LaterDays,
    /// The zone was turned off and stays so. It answers nothing, so it gets no version.
    Off,
    /// A thaw writes its frame, and no version is made: the records are those of the version that
    /// is there, or the name is held and answers nothing. No key and no clock is asked.
    Thaws,
}

/// Why this build leaves a signed name as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The name is signed, or was, and has no signed zone after the change.
    Ends,
    /// The zone is turned off, so the signed name has no answer.
    TurnsOff,
    /// Another zone id takes the name.
    OtherId,
    /// Another algorithm, another number of keys or another denial in a zone that is signed.
    OtherForm,
    /// The name is held, and the change is no thaw of its zone.
    Held,
    /// A step of its signing did not end.
    Owed,
}

impl Refusal {
    /// The refusal of a change of the zone `id` at `name`, for the configuration root `root`.
    pub(super) fn error(self, root: &Path, id: &ZoneId, name: &Name<'_>) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &root.join(meta_of(id)),
            "signing",
            format!("belongs to zone {id} at {name}, which {}", self.says()),
        ))
    }

    /// What a refusal says after the name of the zone.
    fn says(self) -> &'static str {
        match self {
            Self::Ends => {
                "was served signed, and this build cannot end the signing of a zone yet. Leave \
                 the zone and its [signing] table as they are"
            }
            Self::TurnsOff => {
                "is signed, and this build cannot turn off a signed zone yet. Leave the zone turned \
                 on"
            }
            Self::OtherId => {
                "is signed under another zone id, and this build cannot move a signed zone to \
                 another id. Keep the id of the zone"
            }
            Self::OtherForm => {
                "is signed, and a signed zone keeps its algorithm, its split_keys and its denial. Put \
                 back these values"
            }
            Self::Held => {
                "is held, because nothing says which key its parent names, and this build \
                 changes a held zone only by the thaw of a signed zone"
            }
            Self::Owed => {
                "has a step of its signing that did not end. Try again once that step is done"
            }
        }
    }
}

/// What the generation does with a name that has the zone `before` in the generation of before and
/// `after` in the new one, each `None` for no primary there. `cause` says why the store protects the
/// name. `thaws` says that the generation thaws the zone `after`. `None` is for a name that is signed
/// on neither side.
///
/// A source that nothing says is another one, because a signed version with a wrong source would
/// serve what the files do not say.
pub(super) fn judge(
    before: Option<Side<'_>>,
    after: Option<Side<'_>>,
    cause: Option<Cause>,
    thaws: bool,
) -> Option<Result<Transition, Refusal>> {
    let was = before.and_then(|side| side.policy);
    let policy = after.and_then(|side| side.policy);
    if was.is_none() && policy.is_none() && cause.is_none() {
        return None;
    }
    Some(match cause {
        Some(Cause::Held) if !thaws => Err(Refusal::Held),
        Some(Cause::Owed) => Err(Refusal::Owed),
        Some(Cause::Served | Cause::Held) | None => match (after, policy) {
            (Some(after), Some(policy)) => judge_signed(before, was, after, policy, cause)
                .and_then(|transition| match thaws {
                    true => thawed(transition, was.is_some(), cause),
                    false => Ok(transition),
                }),
            _ => Err(Refusal::Ends),
        },
    })
}

/// What the thaw of a zone does that gets `transition` from any other change. `was_signed` says that
/// the zone had a policy before.
///
/// A held zone makes no version, because nothing says which key signs it. One that had no policy is
/// not the zone that the hold is for. A zone with the records of its version keeps that version, but
/// the frame of the thaw still needs the decision.
fn thawed(
    transition: Transition,
    was_signed: bool,
    cause: Option<Cause>,
) -> Result<Transition, Refusal> {
    match transition {
        Transition::Off => Ok(Transition::Off),
        _ if cause == Some(Cause::Held) => match was_signed {
            true => Ok(Transition::Thaws),
            false => Err(Refusal::Held),
        },
        Transition::Carried => Ok(Transition::Thaws),
        Transition::Signs | Transition::LaterDays | Transition::Thaws => Ok(transition),
    }
}

/// What a zone gets that has no signed version that it can keep.
fn first(after: Side<'_>) -> Transition {
    match after.enabled {
        true => Transition::Signs,
        false => Transition::Off,
    }
}

/// [`judge`] for a zone that has `policy` after the change, at a name with no open step.
fn judge_signed(
    before: Option<Side<'_>>,
    was: Option<&SigningPolicy>,
    after: Side<'_>,
    policy: &SigningPolicy,
    cause: Option<Cause>,
) -> Result<Transition, Refusal> {
    let protected = was.is_some() || cause.is_some();
    let was_on = before.is_some_and(|before| before.enabled);
    if !after.enabled && protected && was_on {
        return Err(Refusal::TurnsOff);
    }
    let Some(before) = before else {
        return Ok(first(after));
    };
    if protected && before.id != after.id {
        return Err(Refusal::OtherId);
    }
    let Some(was) = was else {
        return Ok(first(after));
    };
    let form = |policy: &SigningPolicy| (policy.algorithm(), policy.split_keys(), policy.denial());
    if form(was) != form(policy) {
        return Err(Refusal::OtherForm);
    }
    if !after.enabled || !was_on {
        return Ok(first(after));
    }
    let same_source = before.source.is_some() && before.source == after.source;
    Ok(match (same_source, was == policy) {
        (true, true) => Transition::Carried,
        (true, false) => Transition::LaterDays,
        (false, _) => Transition::Signs,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
