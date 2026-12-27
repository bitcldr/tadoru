//! The end of the signing of a zone that stays, by a person who saw what stands and what the risk is.
//!
//! It is a change of the `zone.toml` of the zone, and the guard of the signed names refuses such a
//! change with no permission. So one turn judges all that the person saw again, writes the audit row,
//! and then makes the change with a [`Permit`] that this turn alone has. The decision of the change
//! names the audit row, and it is the receipt of the override: after a cut, the row gets its end from
//! it, or fails where no decision is there.

use dns_proto::Name;
use signer::KeyFile;
use state::{AuditState, NewOverride, OverrideWay, StoreError};
use tadoru_core::{Again, CommandId, UnixSeconds};
use zone::signed_file::Denial;
use zone::{SigningPolicy, ZoneId};

use super::ask::{Ask, AskId, Runs};
use super::generation::NO_KEYS;
use super::guard::meta_of;
use super::preview::{OverrideError, Stands};
use super::release::{Asked, bounded};
use super::run::SizeKey;
use super::source_at::{Found, Records};
use super::turn::{Permit, Turn};
use crate::command::applying::{AfterTry, Purpose};
use crate::command::handles::SigningHandle;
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
    pub(in crate::command) ask: &'a AskId,
}

impl<'a> NewEnd<'a> {
    fn asked(&self) -> Asked<'a> {
        (self.command, self.actor, self.apex, OverrideWay::Leave)
    }

    /// The change of the zone file. Each comment and each other setting of the file stays.
    fn change(&self, id: &ZoneId) -> Command {
        Command {
            id: self.command.clone(),
            origin: self.by.0.clone(),
            authority: self.by.1.clone(),
            acting: self.by.2.clone(),
            revision: None,
            payload: Payload::Set {
                path: meta_of(id),
                setting: String::from("signing.enabled"),
                value: String::from("false"),
            },
        }
    }
}

/// What one override keeps from its first turn to its last.
struct Kept {
    _runs: Runs,
    taken: Ask,
    /// The id of the audit row.
    audit: [u8; 16],
}

impl SigningHandle<'_> {
    /// End the signing of the zone at `apex`, which then serves with no signature, as command `command`
    /// of `actor`, who saw the way `ask` of a preview. It gives the answer that the audit keeps, and a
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
                let way = OverrideWay::Leave;
                kept.insert(Kept {
                    _runs: runs,
                    taken: locked.take_kept(ask.actor, ask.apex, way, ask.ask)?,
                    audit: rand::random(),
                })
            }
        };
        in_time(&ask.by.1).map_err(refused)?;
        let tried = tried.generation().map_err(|shut| refused(shut.into()))?;
        let locked = tried.locked();
        let Some((id, stands)) = locked.judge_end(ask.apex, &kept.taken, turn)? else {
            return Ok(None);
        };
        let change = ask.change(&id);
        self.ask_names(&change).map_err(refused)?;

        let now = UnixSeconds::new(self.wall_now());
        let key = apex_key(ask.apex);
        let (shown, said) = (bounded(&kept.taken.shown), bounded(&kept.taken.said));
        let row = NewOverride {
            audit: kept.audit,
            command: ask.command,
            apex: &key,
            asked: OverrideWay::Leave,
            actor: ask.actor,
            by: &ask.by.2,
            shown: &shown,
            said: &said,
        };
        locked.record_release(&row, now)?;
        turn.permits(Permit {
            command: ask.command.clone(),
            apex: ask.apex.clone().into_owned(),
            hold: stands.noted.hold,
            key: stands.noted.key,
            audit: kept.audit,
        });
        let applied = self.apply_turn(tried, change, Again::Never, now.value(), turn);
        // The work of the change goes on without a new judgment, so no later turn takes it up.
        turn.asks_no_more();
        locked.answer_after(ask, &row, applied.err(), now).map(Some)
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
    /// The zone at `apex` and what stands there, where all is what the person of `taken` saw. `None`
    /// where the turn asks for the digest of the records.
    fn judge_end(
        &self,
        apex: &Name<'_>,
        taken: &Ask,
        turn: &Turn<'_>,
    ) -> Result<Option<(ZoneId, Stands)>, OverrideError> {
        let (id, stands) = self.judged_again(apex, taken)?;
        if !stands.is_signed() {
            return Err(OverrideError::Refused(String::from(
                "no zone at this name asks for a signature, and this server cannot end the hold of such \
                 a name yet",
            )));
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
        Ok(Some((id, stands)))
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
        let open = || OverrideError::NotSettled(format!("the override {command}"));
        if matches!(error, Some(CommandError::NotSettled { .. })) {
            return Err(open());
        }
        let unknown = |error: StoreError| OverrideError::Unknown(error.to_string());
        let own = self.control.signing_override(command).map_err(unknown)?;
        if own.is_some_and(|own| own.state == AuditState::Received) {
            match (self.decision_of(command).map_err(unknown)?, error) {
                (None, Some(error)) => {
                    return Err(self.fails(row, self.recorded_words(&error), now));
                }
                _ => self.end_by_receipt(command, now),
            }
        }
        self.answer_to(ask.asked())?.ok_or_else(open)
    }
}
