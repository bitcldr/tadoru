//! What a generation does with each name that is signed, was served signed or is held: the two tables
//! of the guard.
//!
//! The first table ([`place`]) says whether the name leaves the signed state. The second one
//! ([`judge`]) says what a zone that stays signed may change, and whether it gets a new version. Both
//! judge names and not ids, because a resolver knows a zone by its name. They read nothing
//! themselves and ask no clock. So a dry run, a pass over the files and a save get the same answer.

use std::path::Path;

use dns_proto::Name;
use settings::error::ConfigError;
use signer::{KeyFileId, KeyMode, SigningAlgorithm};
use state::Permission;
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, SigningPolicy, ZoneId};

use super::ds_gone::NotYet;
use super::guard::{Cause, Kind, meta_of};
use super::key_look::says_nothing;
use super::key_read::KeyRead;
use super::lost::KEYS_DIR;
use super::show::word_of;
use crate::PrintedCommand;
use crate::command::{CommandError, KeyFileFault};

/// A zone at a name, in the generation of before or in the new one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Side<'z> {
    pub(super) id: &'z ZoneId,
    /// The kind that the files give, also where the zone is stopped or turned off.
    pub(super) kind: Kind,
    /// The policy of a primary that asks for a signature.
    pub(super) policy: Option<&'z SigningPolicy>,
    /// Whether the zone answers. One that is turned off is in the set and answers nothing.
    pub(super) enabled: bool,
    /// The digest of the source with its journal, or `None` where nothing says it.
    pub(super) source: Option<[u8; 32]>,
    /// The denial of the signed version of it in the set served now. A zone that waits for its
    /// signature has no version, so it has `None`.
    pub(super) served_denial: Option<Denial>,
}

/// A name before and after a change.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pair<'z> {
    /// `None` for no zone there.
    pub(super) before: Option<Side<'z>>,
    pub(super) after: Option<Side<'z>>,
    /// Why the store protects the name.
    pub(super) cause: Option<Cause>,
}

impl<'z> Pair<'z> {
    fn was(&self) -> Option<&'z SigningPolicy> {
        self.before.and_then(|side| side.policy)
    }

    fn is_signed_after(&self) -> bool {
        self.after.is_some_and(|side| side.policy.is_some())
    }
}

/// Where a change leaves a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Place {
    /// It never served a signed answer, so its zone can stop to ask for one.
    Free,
    /// Its zone is signed. [`judge`] says what the zone may change.
    Signed,
    /// It serves nothing, before and after. No version and no row comes of the change.
    InHold,
    /// It leaves the signed state by a permission, which the decision then records.
    Leaves(Way, Permission),
}

/// How a name leaves the signed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Way {
    /// Its zone asks for no signature any more.
    Off,
    /// Its zone gets a kind that this server never signs.
    OtherKind,
    /// Another zone id takes the name. The key file is under the old id.
    OtherZone(ZoneId),
    /// Its zone gets another name.
    Renamed(Name<'static>),
    Gone,
}

impl Way {
    /// What a refusal says of the change.
    fn says(&self) -> String {
        match self {
            Self::Off => String::from("ends its signing"),
            Self::OtherKind => String::from("makes it a zone of a kind that is never signed"),
            Self::OtherZone(id) => format!("gives the name to zone {id}"),
            Self::Renamed(name) => format!("gives the zone the name {name}"),
            Self::Gone => String::from("removes the zone"),
        }
    }
}

/// What a generation does with a zone that is signed after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transition {
    /// The signed version that is there serves on.
    Carried,
    /// The zone gets a new signed version, made with the clock and the key.
    Signs,
    /// The table alone changes, and the version that serves is one of its keys. No version is made:
    /// the next renewal takes the new `signature_days`.
    LaterDays,
    /// The zone is turned off. It answers nothing, so it gets no version.
    Off,
    /// The name is held and answers nothing, so its zone gets no version.
    InHold,
    /// A thaw writes its frame, and no version is made: the records are those of the version that
    /// is there, or the name is held and answers nothing. No key and no clock is asked.
    Thaws,
}

/// Why a signed name stays as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The name leaves the signed state, and nothing permits it.
    Leaves(Way),
    /// The same, for a change that a person or a command sent, with what the looks miss.
    LeavesEarly(Way, NotYet),
    /// The change signs the zone of the name that leaves, or another zone at that name.
    SignsAgain,
    /// The zone is frozen and ends its signing. With no signature it stops at once.
    Frozen,
    /// The zone ends its signing while nothing says whether it was served signed.
    Unknown,
    /// Another algorithm, another number of keys or another denial in a zone that is signed.
    OtherForm,
    /// The table comes back to the keys that serve, with another denial, and no signed
    /// version with that denial and the same records is there.
    DenialNotServed,
    /// The new table of a held zone does not fit the key file, which has these keys.
    NotTheKeys(SigningAlgorithm, KeyMode),
    /// The key file is not the one with which the name was last served signed.
    OtherKey,
    NoKey,
    KeyUnread(KeyFileFault),
    /// This process has no way to the key file, and the change asks for it.
    KeyNotOpen,
    /// A step of its signing did not end.
    Owed,
}

impl Refusal {
    /// The refusal of a change of the zone `id` at `name`, for the configuration root `root`.
    pub(super) fn error(&self, root: &Path, id: &ZoneId, name: &Name<'_>) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &root.join(meta_of(id)),
            "signing",
            format!(
                "belongs to zone {id} at {name}, which {}",
                self.says(id, name)
            ),
        ))
    }

    /// What a refusal says after the name of the zone.
    fn says(&self, id: &ZoneId, name: &Name<'_>) -> String {
        match self {
            Self::LeavesEarly(way, not_yet) => {
                let now = match way {
                    Way::Off => format!(
                        ". An admin ends the signing at once with `{}`, which shows the risk first",
                        PrintedCommand::Leave {
                            apex: &name.to_string()
                        }
                    ),
                    Way::Gone => format!(
                        ". Or an admin first ends the signing with `{}`, which shows the risk \
                         first, and then sends this change. If the records of the zone do not read, \
                         `--delete-zone` in place of `--leave` does both",
                        PrintedCommand::Leave {
                            apex: &name.to_string()
                        }
                    ),
                    _ => format!(
                        ". Or an admin first ends the signing with `{}`, which shows the risk \
                         first, and then sends this change",
                        PrintedCommand::Leave {
                            apex: &name.to_string()
                        }
                    ),
                };
                format!(
                    "was served signed or is held. The change {}, and this is not allowed yet. {}{now}",
                    way.says(),
                    not_yet.says()
                )
            }
            Self::Leaves(Way::Off) => format!(
                "was served signed or is held. The change ends its signing, and an edit alone cannot \
                 end the signing of a zone. Leave its [signing] table as it is. An admin ends the \
                 signing with `{}`, which shows the risk first",
                PrintedCommand::Leave {
                    apex: &name.to_string()
                }
            ),
            Self::Leaves(Way::Gone) => format!(
                "was served signed or is held. The change removes the zone, and a deletion alone \
                 cannot end the signing of a zone. Leave the zone and its [signing] table as they \
                 are. An admin ends the signing first with `{}`, which shows the risk, and then \
                 deletes the zone. If the records of the zone do not read, `--delete-zone` in place \
                 of `--leave` does both",
                PrintedCommand::Leave {
                    apex: &name.to_string()
                }
            ),
            Self::Leaves(way) => format!(
                "was served signed or is held. The change {}, and this change cannot end the signing \
                 of a zone. Leave the zone and its [signing] table as they are",
                way.says()
            ),
            Self::SignsAgain => String::from(
                "ends its signing in this change, and the same change signs the zone under another \
                 name, or another zone at this name. First end the signing alone. Then sign the zone in \
                 a second change",
            ),
            Self::Frozen => format!(
                "is frozen, so it has no answer once its signing ends. First run tadoru zone thaw {id}"
            ),
            Self::Unknown => String::from(
                "can be one that was served signed, because the facts of the signing are lost. Leave \
                 its [signing] table as it is",
            ),
            Self::OtherForm => String::from(
                "is signed, and a signed zone keeps its algorithm, its split_keys and its denial. Keep \
                 the values that the running table has now",
            ),
            Self::DenialNotServed => String::from(
                "is signed, and its [signing] table changes the denial beside the algorithm or \
                 split_keys. These two are those of its key file, but no signed version with that \
                 denial and the same records is there. Change the algorithm and split_keys alone, \
                 and keep the denial that the table has now",
            ),
            Self::NotTheKeys(algorithm, mode) => format!(
                "is held, and its [signing] table asks for other keys than its key file has. The \
                 algorithm of the key file is {}, and its split_keys is {}",
                word_of(*algorithm),
                *mode == KeyMode::KskZsk
            ),
            Self::OtherKey => String::from(
                "gets no new signed version: its key file is not the one with which it was last \
                 served. Put that key file back",
            ),
            Self::NoKey => String::from(
                "gets no new signed version: it has no key file. Put back the key file with which it \
                 was last served",
            ),
            Self::KeyUnread(fault) => format!(
                "gets no other keys and no new signed version: its key file \
                 {KEYS_DIR}/{id}/keys.toml does not read ({fault}). {}",
                match says_nothing(*fault) {
                    true => "Try again",
                    false => "Put back a key file that this server reads",
                }
            ),
            Self::KeyNotOpen => String::from(
                "takes other days or other keys only with its key file, and this command cannot \
                 read that file. Start the server first",
            ),
            Self::Owed => String::from(
                "has a step of its signing that did not end. Try again once that step is done",
            ),
        }
    }
}

/// The first table: whether the name of `pair` leaves the signed state. `None` is for a name that no
/// row is about. `is_known` says that the store names each protected name.
///
/// `renamed` is the name that the zone of before has after the change, where it has another one.
/// `is_frozen` says that the zone of before is frozen, and `permitted` why the name can leave. They
/// are asked only where a row needs them.
pub(super) fn place(
    pair: &Pair<'_>,
    is_known: bool,
    renamed: Option<&Name<'static>>,
    is_frozen: impl FnOnce() -> bool,
    permitted: impl FnOnce() -> Option<Permission>,
) -> Option<Result<Place, Refusal>> {
    let (was, is) = (pair.was().is_some(), pair.is_signed_after());
    match pair.cause {
        Some(Cause::Owed | Cause::Unproven) => return Some(Err(Refusal::Owed)),
        None => {
            return match (was, is) {
                (_, true) => Some(Ok(Place::Signed)),
                (true, false) if !is_known => Some(Err(Refusal::Unknown)),
                (true, false) => Some(Ok(Place::Free)),
                (false, false) => None,
            };
        }
        Some(Cause::Served | Cause::Held) => {}
    }
    if let Some(way) = way_out(pair, renamed) {
        // No permission brings a frozen zone an answer.
        if way == Way::Off && is_frozen() {
            return Some(Err(Refusal::Frozen));
        }
        return Some(match permitted() {
            Some(permission) => Ok(Place::Leaves(way, permission)),
            None => Err(Refusal::Leaves(way)),
        });
    }
    Some(Ok(match is && pair.cause == Some(Cause::Served) {
        true => Place::Signed,
        // A name with no signed zone before left already, and it stays stopped.
        false => Place::InHold,
    }))
}

/// How the signed zone of before leaves the name of `pair`, or `None` where none was there or where
/// it stays.
fn way_out(pair: &Pair<'_>, renamed: Option<&Name<'static>>) -> Option<Way> {
    let before = pair.before.filter(|side| side.policy.is_some())?;
    let Some(after) = pair.after else {
        return Some(renamed.map_or(Way::Gone, |name| Way::Renamed(name.clone())));
    };
    if after.id != before.id {
        return Some(Way::OtherZone(after.id.clone()));
    }
    if after.kind != Kind::Primary {
        return Some(Way::OtherKind);
    }
    after.policy.is_none().then_some(Way::Off)
}

/// The second table: what the zone of `pair` gets, which [`place`] left signed or in a hold. `thaws`
/// says that the generation thaws the zone. `served` is the key file with which the name was last
/// served signed, and `key` reads the one that is there. It is asked only where a row needs it.
///
/// A source that nothing says is another one, because a signed version with a wrong source would
/// serve what the files do not say.
pub(super) fn judge(
    pair: &Pair<'_>,
    thaws: bool,
    served: Option<KeyFileId>,
    key: impl FnOnce() -> KeyRead,
) -> Result<Transition, Refusal> {
    let signed = pair.after.and_then(|side| Some((side, side.policy?)));
    if pair.cause == Some(Cause::Held) {
        return in_hold(pair, signed, thaws, key);
    }
    let Some((after, policy)) = signed else {
        // Such a name has no version, so there is none to change.
        return Ok(Transition::InHold);
    };
    let was = pair.was();
    if pair.cause != Some(Cause::Served) {
        return Ok(thawed(version(pair, after, policy), thaws));
    }
    if let Some(was) = was
        && form_of(was) != form_of(policy)
    {
        return comes_back(pair, (after, policy), was, served, key);
    }
    let transition = version(pair, after, policy);
    if matches!(transition, Transition::Signs | Transition::LaterDays) {
        match key() {
            KeyRead::Reads(keys) if served.is_some_and(|served| served != keys.identity) => {
                return Err(Refusal::OtherKey);
            }
            // The step that makes a version reads the file again and says this itself.
            KeyRead::Missing if transition == Transition::LaterDays => return Err(Refusal::NoKey),
            KeyRead::Fault(fault) if transition == Transition::LaterDays => {
                return Err(Refusal::KeyUnread(fault));
            }
            // No later step of the new days asks for the file. A version is made only with it.
            KeyRead::NotOpen if transition == Transition::LaterDays => {
                return Err(Refusal::KeyNotOpen);
            }
            KeyRead::NotOpen | KeyRead::Reads(_) | KeyRead::Missing | KeyRead::Fault(_) => {}
        }
    }
    Ok(thawed(transition, thaws))
}

/// What `policy` asks of the keys of a zone.
fn keys_of(policy: &SigningPolicy) -> (PolicyAlgorithm, bool) {
    (policy.algorithm(), policy.split_keys())
}

/// What a signed zone keeps of `policy`.
fn form_of(policy: &SigningPolicy) -> ((PolicyAlgorithm, bool), Denial) {
    (keys_of(policy), policy.denial())
}

/// [`judge`] for a table that asks for other keys or another denial than the table `was` before it. A
/// signed zone keeps both. The one way is back: an adoption can bring a table that the signed
/// version does not have, and the table then comes back to that version and to the keys that made it.
fn comes_back(
    pair: &Pair<'_>,
    (after, policy): (Side<'_>, &SigningPolicy),
    was: &SigningPolicy,
    served: Option<KeyFileId>,
    key: impl FnOnce() -> KeyRead,
) -> Result<Transition, Refusal> {
    let served_denial = pair.before.and_then(|before| before.served_denial);
    let is_there = has_same_source(pair, after) && served_denial == Some(policy.denial());
    let keeps_denial = was.denial() == policy.denial();
    if !keeps_denial && !is_there && keys_of(was) == keys_of(policy) {
        return Err(Refusal::OtherForm);
    }
    match key() {
        KeyRead::Reads(keys) if served.is_some_and(|served| served != keys.identity) => {
            Err(Refusal::OtherKey)
        }
        KeyRead::Reads(keys) if served.is_some() && keys.agrees(policy) => {
            match (is_there, keeps_denial) {
                (true, _) => Ok(Transition::LaterDays),
                (false, true) => Ok(first(after)),
                (false, false) => Err(Refusal::DenialNotServed),
            }
        }
        KeyRead::Reads(_) => Err(Refusal::OtherForm),
        KeyRead::Missing => Err(Refusal::NoKey),
        KeyRead::Fault(fault) => Err(Refusal::KeyUnread(fault)),
        KeyRead::NotOpen => Err(Refusal::KeyNotOpen),
    }
}

/// [`judge`] for a held name. No key signs there, so each edit passes but a table that the key file
/// contradicts.
fn in_hold(
    pair: &Pair<'_>,
    signed: Option<(Side<'_>, &SigningPolicy)>,
    thaws: bool,
    key: impl FnOnce() -> KeyRead,
) -> Result<Transition, Refusal> {
    if let Some((after, policy)) = signed {
        let is_same = pair
            .was()
            .is_some_and(|was| keys_of(was) == keys_of(policy));
        if !is_same {
            match key() {
                KeyRead::Reads(keys) if keys.agrees(policy) => {}
                KeyRead::Reads(keys) => {
                    return Err(Refusal::NotTheKeys(keys.algorithm, keys.mode));
                }
                // The next key follows the table.
                read if read.is_lost() => {}
                KeyRead::Fault(fault) => return Err(Refusal::KeyUnread(fault)),
                KeyRead::NotOpen | KeyRead::Missing => return Err(Refusal::KeyNotOpen),
            }
        }
        if !after.enabled && !thaws {
            return Ok(Transition::Off);
        }
    }
    Ok(match thaws {
        true => Transition::Thaws,
        false => Transition::InHold,
    })
}

/// `transition` for a zone that the generation thaws where `thaws` says so. The frame of a thaw needs
/// a decision, also where the zone keeps its version.
fn thawed(transition: Transition, thaws: bool) -> Transition {
    match (transition, thaws) {
        (Transition::Carried, true) => Transition::Thaws,
        _ => transition,
    }
}

/// What a zone gets that has no signed version that it can keep.
fn first(after: Side<'_>) -> Transition {
    match after.enabled {
        true => Transition::Signs,
        false => Transition::Off,
    }
}

/// Whether the zone `after` is the one of before with the same records, turned on on both sides. A
/// version of the records that already serve is no new one.
fn has_same_source(pair: &Pair<'_>, after: Side<'_>) -> bool {
    pair.before.is_some_and(|before| {
        before.id == after.id
            && before.enabled
            && after.enabled
            && before.source.is_some()
            && before.source == after.source
    })
}

/// Whether the zone `after` with `policy` keeps the version of before.
fn version(pair: &Pair<'_>, after: Side<'_>, policy: &SigningPolicy) -> Transition {
    let Some(was) = pair.before.and_then(|before| before.policy) else {
        return first(after);
    };
    if !has_same_source(pair, after) {
        return first(after);
    }
    match (form_of(was) == form_of(policy), was == policy) {
        (true, true) => Transition::Carried,
        (true, false) => Transition::LaterDays,
        (false, _) => Transition::Signs,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
