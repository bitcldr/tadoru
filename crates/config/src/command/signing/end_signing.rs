//! The end of the signing of a name, by a person who saw what stands and what the risk is. One turn
//! judges all that the person saw again, writes the audit row, and then ends the signing.
//!
//! Where a signed zone stands at the name, that is a change of its `zone.toml`, and the guard of the
//! signed names refuses such a change with no permission. So the turn makes it with a [`Permit`] that
//! this turn alone has. Where the records of that zone do not read, no unsigned zone can answer in its
//! place, so the change deletes the zone, by a way of its own. Where no such zone stands, no zone
//! changes, and one write of the serial witness ends the hold of the name.
//!
//! The decision of the one or the other names the audit row, and it is the receipt of the override:
//! after a cut, the row gets its end from it, or fails where no decision is there.

use dns_proto::Name;
use signer::KeyFile;
use state::{AuditState, NewOverride, OverrideWay, Permission, StoreError};
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, Again, ChangeOrigin, CommandId, Revision, UnixSeconds};
use zone::signed_file::Denial;
use zone::{SigningPolicy, ZoneId};

use super::ask::{Ask, AskId, Runs};
use super::generation::NO_KEYS;
use super::guard::meta_of;
use super::leave_held::{HeldLeave, Left};
use super::preview::{OverrideError, Stands};
use super::release::{Asked, bounded};
use super::run::SizeKey;
use super::source_at::{Found, Records};
use super::turn::{Permit, Turn, hooks};
use crate::command::applying::{AfterTry, Purpose};
use crate::command::handles::{SigningHandle, StoppedHandle};
use crate::command::touched::in_time;
use crate::command::witness::{apex_key, apex_shown};
use crate::command::{By, Command, CommandError, ConfigManager, Locked, Payload};

/// What a person asks for, with the answer to the preview that they saw.
#[derive(Clone, Copy)]
pub(in crate::command) struct NewEnd<'a> {
    pub(in crate::command) command: &'a CommandId,
    pub(in crate::command) actor: &'a str,
    /// Who makes the change, for the audit and for its rights.
    pub(in crate::command) by: &'a By,
    pub(in crate::command) apex: &'a Name<'a>,
    /// The way that the person took: the zone goes on with no signature, or it goes.
    pub(in crate::command) way: OverrideWay,
    pub(in crate::command) ask: &'a AskId,
}

impl<'a> NewEnd<'a> {
    fn asked(&self) -> Asked<'a> {
        (self.command, self.actor, self.apex, self.way)
    }

    fn is_open(&self) -> OverrideError {
        OverrideError::NotSettled(format!("the override {}", self.command))
    }

    /// The change of the zone file. Each comment and each other setting of the file stays.
    fn turns_off(&self, id: &ZoneId) -> Command {
        self.change(Payload::Set {
            path: meta_of(id),
            setting: String::from("signing.enabled"),
            value: String::from("false"),
        })
    }

    fn change(&self, payload: Payload) -> Command {
        Command {
            id: self.command.clone(),
            origin: self.by.0.clone(),
            authority: self.by.1.clone(),
            acting: self.by.2.clone(),
            revision: None,
            payload,
        }
    }
}

/// How the signing of a name ends.
enum Ends {
    /// With this change of the signed zone at the name.
    Change(Box<Command>),
    /// With one write of the serial witness, where no zone at the name asks for a signature.
    Held(Box<HeldLeave>),
}

/// What one override keeps from its first turn to its last.
struct Kept {
    _runs: Runs,
    taken: Ask,
    /// The id of the audit row.
    audit: [u8; 16],
}

impl SigningHandle<'_> {
    /// End the signing of `apex` as command `command` of `actor`, who saw the way `ask` of a preview. A
    /// zone at the name then serves with no signature. It gives the answer that the audit keeps, and a
    /// repeat of the command gets the same one.
    ///
    /// # Errors
    ///
    /// [`OverrideError`]. A failure before the first write leaves no row in the audit, and the log
    /// says it.
    pub fn end_signing(
        &self,
        command: &CommandId,
        (actor, by): (&str, &By),
        apex: &Name<'_>,
        ask: &AskId,
    ) -> Result<String, OverrideError> {
        self.manager.end_signing(&NewEnd {
            command,
            actor,
            by,
            apex,
            way: OverrideWay::Leave,
            ask,
        })
    }

    /// [`Self::end_signing`] of a signed zone whose records do not read, which goes with each of its
    /// files.
    ///
    /// # Errors
    ///
    /// Those of [`Self::end_signing`].
    pub fn delete_signed(
        &self,
        command: &CommandId,
        (actor, by): (&str, &By),
        apex: &Name<'_>,
        ask: &AskId,
    ) -> Result<String, OverrideError> {
        self.manager.end_signing(&NewEnd {
            command,
            actor,
            by,
            apex,
            way: OverrideWay::Delete,
            ask,
        })
    }
}

impl StoppedHandle<'_> {
    /// [`SigningHandle::end_signing`] with the server stopped, by a person who can write the files of
    /// the server. It ends the hold of a name with no signed zone alone, because the end of the signing
    /// of a zone changes the zone. The next start serves what stands at the name.
    ///
    /// # Errors
    ///
    /// Those of [`SigningHandle::end_signing`].
    pub fn end_signing(
        &self,
        command: &CommandId,
        (actor, by): (&str, &Acting),
        apex: &Name<'_>,
        ask: &AskId,
    ) -> Result<String, OverrideError> {
        let origin = ChangeOrigin::Api {
            user: actor.to_owned(),
        };
        self.manager.end_signing(&NewEnd {
            command,
            actor,
            by: &(origin, Authority::Socket, by.clone()),
            apex,
            way: OverrideWay::Leave,
            ask,
        })
    }
}

impl ConfigManager {
    /// [`SigningHandle::end_signing`].
    pub(in crate::command) fn end_signing(
        &self,
        ask: &NewEnd<'_>,
    ) -> Result<String, OverrideError> {
        let mut kept = None;
        let done = self.in_turns(|guard, turn| {
            // What the process owes is tried before the look, because it can change what stands.
            let mut tried = self.hold_by(guard, Purpose::Command)?.tried();
            match self.end_in_turn(ask, &mut kept, &mut tried, turn) {
                Ok(None) => Err(CommandError::Busy),
                Ok(Some(answer)) => Ok(Ok(answer)),
                Err(error) => Ok(Err(error)),
            }
        });
        let done = done.unwrap_or_else(|error| Err(refused(error)));
        if let Err(error) = &done {
            tracing::warn!(
                command = ask.command.as_str(),
                zone = apex_shown(&apex_key(ask.apex)),
                reason = %error,
                "a person asked for the end of the signing of a zone, and it has no answer that says so"
            );
        }
        done
    }

    /// One turn of [`ConfigManager::end_signing`]. `None` where it asks for the digest of the records.
    fn end_in_turn(
        &self,
        ask: &NewEnd<'_>,
        kept: &mut Option<Kept>,
        tried: &mut AfterTry<'_>,
        turn: &Turn<'_>,
    ) -> Result<Option<String>, OverrideError> {
        let locked = tried.locked();
        let kept = match kept {
            Some(kept) => kept,
            None => {
                if let Some(answer) = locked.answer_to(ask.asked())? {
                    return Ok(Some(answer));
                }
                // A request sent again while this one asks for work with no lock finds no row yet.
                let who = (ask.command, ask.actor, &*apex_key(ask.apex));
                let runs = locked.override_asks().begins(who)?;
                kept.insert(Kept {
                    _runs: runs,
                    taken: locked.take_kept(ask.actor, ask.apex, ask.way, ask.ask)?,
                    audit: rand::random(),
                })
            }
        };
        in_time(&ask.by.1).map_err(refused)?;
        let tried = tried.generation().map_err(|shut| refused(shut.into()))?;
        let locked = tried.locked();
        let Some(stands) = locked.judge_end(ask.apex, &kept.taken, turn)? else {
            return Ok(None);
        };
        let ends = match &stands.named {
            Some((id, _)) if stands.is_signed() => {
                let change = match ask.way {
                    OverrideWay::Delete => ask.change(self.deletes(id, stands.noted.revision)?),
                    _ => ask.turns_off(id),
                };
                self.ask_names(&change).map_err(refused)?;
                Ends::Change(Box::new(change))
            }
            _ => Ends::Held(Box::new(locked.ready_to_leave(&stands)?)),
        };

        let now = UnixSeconds::new(self.wall_now());
        let key = apex_key(ask.apex);
        let (shown, said) = (bounded(&kept.taken.shown), bounded(&kept.taken.said));
        let row = NewOverride {
            audit: kept.audit,
            command: ask.command,
            apex: &key,
            asked: ask.way,
            actor: ask.actor,
            by: &ask.by.2,
            shown: &shown,
            said: &said,
        };
        if let Some(next) = locked.record_word(&row, &ask.by.1, now)? {
            let apex = stands.apex;
            return Err(OverrideError::TooMany { apex, next });
        }
        let named = stands.named.filter(|_| ask.way == OverrideWay::Delete);
        let deletes = named.map(|(id, _)| id);
        let (apex, hold, key) = (stands.apex, stands.noted.hold, stands.noted.key);
        let change = match ends {
            Ends::Change(change) => *change,
            Ends::Held(leave) => {
                let of = (ask.command, stands.noted.revision);
                let granted = locked.grant(&apex, of, hold, Permission::asked(kept.audit));
                let granted = granted.on_key(key);
                return match locked.leave_held(*leave, granted, now) {
                    Ok(Left::Done) => {
                        hooks::hold_ended();
                        locked.answer_of(ask).map(Some)
                    }
                    Ok(Left::NotSettled) => Err(ask.is_open()),
                    Err(error) => Err(locked.fails(&row, error.to_string(), now)),
                };
            }
        };
        turn.permits(Permit {
            command: ask.command.clone(),
            apex,
            hold,
            key,
            deletes,
            audit: kept.audit,
        });
        let applied = self.apply_turn(tried, change, Again::Never, now.value(), turn);
        // The work of the change goes on without a new judgment, so no later turn takes it up.
        turn.asks_no_more();
        locked.answer_after(ask, &row, applied.err(), now).map(Some)
    }

    /// The change that takes the zone `id` out of the generation `active`, with each of its files.
    fn deletes(&self, id: &ZoneId, active: Revision) -> Result<Payload, OverrideError> {
        let files = self.recorded_files(active).map_err(refused)?;
        let files = files.ok_or_else(|| {
            OverrideError::Unknown(format!("the ledger has no record of revision {active}"))
        })?;
        let meta = meta_of(id);
        let own = files
            .into_iter()
            .filter(|path| path.parent() == meta.parent());
        let own = own.map(|path| Payload::DeleteFile { path });
        Ok(Payload::Batch(own.collect()))
    }
}

/// What a person hears where the change ended with `error` before the audit row.
fn refused(error: CommandError) -> OverrideError {
    match error {
        CommandError::Stopping => OverrideError::Stopping,
        CommandError::NotSettled { command } => {
            OverrideError::NotSettled(format!("the command {command}"))
        }
        error => OverrideError::Refused(error.logged().to_string()),
    }
}

impl Locked<'_> {
    /// What stands at `apex`, where all is what the person of `taken` saw. `None` where the turn asks
    /// for the digest of the records.
    fn judge_end(
        &self,
        apex: &Name<'_>,
        taken: &Ask,
        turn: &Turn<'_>,
    ) -> Result<Option<Stands>, OverrideError> {
        let stands = self.judged_again(apex, taken)?;
        // The person agreed to lose the records for this fault, and not for another one.
        if let Found::Damaged(_) = &taken.found
            && stands.records.found() != taken.found
        {
            return Err(OverrideError::Changed);
        }
        if let (Records::Read { zone, key, .. }, Found::Read(digest)) =
            (&stands.records, &taken.found)
        {
            // The digest depends on no key and on no denial.
            let size = SizeKey {
                source: key.clone(),
                shape: stands.key.as_ref().map_or(NO_KEYS, KeyFile::shape),
                denial: (zone.overrides().signing()).map_or(Denial::Nsec, SigningPolicy::denial),
            };
            match turn.sizes(size, zone) {
                None => return Ok(None),
                Some(sizes) if sizes.digest.octets() != *digest => {
                    return Err(OverrideError::Changed);
                }
                Some(_) => {}
            }
        }
        Ok(Some(stands))
    }

    /// The answer to `ask`, whose audit row is there. One with no end has none yet.
    fn answer_of(&self, ask: &NewEnd<'_>) -> Result<String, OverrideError> {
        self.answer_to(ask.asked())?.ok_or_else(|| ask.is_open())
    }

    /// The answer after the change of `ask` ended with `error` or as asked. Its audit row is there.
    fn answer_after(
        &self,
        ask: &NewEnd<'_>,
        row: &NewOverride<'_>,
        error: Option<CommandError>,
        now: UnixSeconds,
    ) -> Result<String, OverrideError> {
        let command = ask.command;
        if matches!(error, Some(CommandError::NotSettled { .. })) {
            return Err(ask.is_open());
        }
        hooks::hold_ended();
        let unknown = |error: StoreError| OverrideError::OutcomeUnread(error.to_string());
        let own = self.control.signing_override(command).map_err(unknown)?;
        if own.is_some_and(|own| own.state == AuditState::Received) {
            match (self.decision_of(command).map_err(unknown)?, error) {
                (None, Some(error)) => {
                    return Err(self.fails(row, self.recorded_words(&error), now));
                }
                _ => self.end_by_receipt(command, now),
            }
        }
        self.answer_of(ask)
    }
}
