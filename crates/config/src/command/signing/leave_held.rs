//! The end of the signing of a held name at which no signed zone stands, by a person who saw what stands
//! and what the risk is.
//!
//! No generation changes, so one write of the serial witness does all of it: the hold and the fact that
//! the name was served signed go, and the write leaves a receipt. The caller wrote the audit row before.
//! Then the clients get what stands at the name: an unsigned zone, another kind of zone, or nothing, and
//! then a zone above the name can answer. The audit row gets its end by the receipt, and the old files of
//! the zone go last.
//!
//! From before the write until the clients have the end, the name counts as held in this process. So a
//! cut, an error or another write in between never lets it answer before the serve gate judged it.
//! [`Locked::retry_leaves`] goes on with what did not end. With the server stopped, the next start
//! judges the name, publishes and takes the files away.

use std::sync::Arc;

use dns_proto::Name;
use settings::live::{Live, Snapshot};
use state::{BaseRow, DecisionKind, NewDecision, SigningHold};
use tadoru_core::{CommandId, Revision, UnixSeconds};
use zone::{Origin, Zone, ZoneId};
use zone_store::signed_zones::Which;

use super::debt::VersionFile;
use super::generation::base_of;
use super::key_look::says_nothing;
use super::leave::{Granted, KeyEnd};
use super::lost::KEYS_DIR;
use super::preview::{OverrideError, Stands, other_stop, zone_of};
use super::renew::wrote_nothing;
use super::source::{Again, NoSource};
use super::walk::Waits;
use crate::command::journal::updates::GenerationReplay;
use crate::command::witness::apex_key;
use crate::command::witness::lists::PublishedAs;
use crate::command::{CommandError, KeyFileFault, KeyFiles, Locked};

/// What a turn found of a held name with no signed zone, where a person can end its signing.
pub(super) struct HeldLeave {
    apex: Name<'static>,
    hold: Option<SigningHold>,
    active: Revision,
    base: Option<BaseRow>,
    /// The zone whose old files go, and what becomes of its key file. `None` where nothing proves that
    /// a zone of this server has files of this name.
    files: Option<(ZoneId, KeyEnd)>,
    /// The zones that can have those files: the one that the row names, and the one at the name.
    from: (Option<ZoneId>, Option<ZoneId>),
}

/// How far the end of a signing came once its write began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Left {
    /// The audit row has its end, which says if the signing ended.
    Done,
    /// A later try goes on, and the audit row has no end yet.
    NotSettled,
}

/// The name `apex` counts as held again where the publication did not end, also after a panic.
struct HoldsAgain<'l> {
    locked: Locked<'l>,
    apex: &'l [u8],
    is_served: bool,
}

impl Drop for HoldsAgain<'_> {
    fn drop(&mut self) {
        if !self.is_served {
            self.locked.set_leaving(self.apex, true);
        }
    }
}

impl Locked<'_> {
    /// Whether the signing of the held name of `stands` can end with no change of a zone. It writes
    /// nothing. The caller read the zone and the records of `stands` under this same lock.
    ///
    /// # Errors
    ///
    /// Why it cannot: a signed zone, a way that is closed, or a file that says nothing sure.
    pub(super) fn ready_to_leave(&self, stands: &Stands) -> Result<HeldLeave, OverrideError> {
        stands.leaves_unsigned()?;
        let files = self.end_of_files(stands.noted.keys_of.clone(), &stands.apex)?;
        let at_name = stands.named.as_ref().map(|(id, _)| id.clone());
        Ok(HeldLeave {
            apex: stands.apex.clone(),
            hold: stands.noted.hold.clone(),
            active: stands.noted.revision,
            base: stands.noted.row.as_ref().map(base_of),
            files,
            from: (stands.noted.row.as_ref().and_then(zone_of), at_name),
        })
    }

    /// The zone `id`, whose old files are those of `apex`, with what becomes of its key file.
    fn end_of_files(
        &self,
        id: Option<ZoneId>,
        apex: &Name<'_>,
    ) -> Result<Option<(ZoneId, KeyEnd)>, OverrideError> {
        let files = id.map(|id| match self.key_end(&id, apex) {
            Ok(end) => Ok((id, end)),
            Err(error) => Err(OverrideError::Refused(error.logged().to_string())),
        });
        files.transpose()
    }

    /// End the signing of the name of `leave` with the permission `granted`, whose audit row is written,
    /// and give the clients what stands at the name.
    ///
    /// # Errors
    ///
    /// The store took nothing for certain, so the caller ends the audit row as failed.
    pub(super) fn leave_held(
        &self,
        leave: HeldLeave,
        granted: Granted<'_>,
        now: UnixSeconds,
    ) -> Result<Left, OverrideError> {
        let HeldLeave {
            apex,
            hold,
            active,
            base,
            files,
            from,
        } = leave;
        let refused = |why: String| OverrideError::Refused(why);
        let command = granted.command().clone();
        let target = granted.leaves_held(&apex, (hold.as_ref(), active), base, files.clone());
        let target = target.ok_or(OverrideError::Changed)?;
        if self.live.is_none() {
            let held = self.hold_witness_stopped();
            held.map_err(|error| refused(error.to_string()))?;
        }
        // The next start judges the name by the generation that the pointer names, so a power cut must
        // not take the pointer back.
        let synced = self.generations.sync_pointer();
        synced.map_err(|error| refused(CommandError::Invalid(error).logged().to_string()))?;

        // A hand can put a key file there at any time, and the lock does not stop that. The decision names
        // the file that goes, so the look for it comes last.
        let id = self.zone_with_files(&apex, from)?;
        if self.end_of_files(id, &apex)? != files {
            return Err(OverrideError::Changed);
        }

        let apex = apex_key(&apex);
        let decision = NewDecision {
            command: command.clone(),
            kind: DecisionKind::Leave,
            targets: vec![target],
        };
        // Both stand before the write, so no way out of the write lets the name answer.
        self.unsettled().put_leave(&apex, Some(&command));
        self.set_leaving(&apex, true);
        let written = self.on_store(Some(active), |store, basis| {
            store.decide(&decision, basis, now)
        });
        match written {
            Ok(()) => {}
            Err(error) if wrote_nothing(&error) => {
                self.leaves_no_more(&apex);
                return Err(refused(error.to_string()));
            }
            // The store says below if it has the decision.
            Err(error) => {
                let problem = error.to_string();
                tracing::error!(
                    command = command.as_str(),
                    problem,
                    "it is not known whether the signing of a held name ended, so the server asks the \
                 serial witness again"
                );
            }
        }
        Ok(match self.settle_leave(&apex, &command, now) {
            // The end of the row can wait for the ledger alone.
            Ok(()) if self.owner().held().iter().any(|(own, _)| *own == command) => {
                Left::NotSettled
            }
            Ok(()) => Left::Done,
            Err(Waits(problem)) => {
                says_waits(&command, &problem);
                Left::NotSettled
            }
        })
    }

    /// Go on with each end of a held name that is not at its end.
    pub(super) fn retry_leaves(&self, now: UnixSeconds) {
        for (apex, command) in self.unsettled().leaves() {
            if let Err(Waits(problem)) = self.settle_leave(&apex, &command, now) {
                says_waits(&command, &problem);
            }
        }
    }

    /// Prove what the store has of `command`, which ends the signing of `apex`, and go on from there. The
    /// write itself is never done again: the person asked for it once.
    fn settle_leave(
        &self,
        apex: &[u8],
        command: &CommandId,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let active = self.generations.current()?;
        self.generations.sync_pointer()?;
        let apexes = [apex.to_vec()];
        self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))?;
        if self.decision_of(command)?.is_some()
            && let Some(live) = &self.live
        {
            self.publish_left(live, (apex, command), now)?;
        }
        self.leaves_no_more(apex);
        self.end_by_receipt(command, now);
        if self.live.is_some() {
            self.pay_debts(now);
        }
        Ok(())
    }

    fn set_leaving(&self, apex: &[u8], is_leaving: bool) {
        if let Some(held) = self.witness_lock().as_mut() {
            held.set_leaving(apex, is_leaving);
        }
    }

    fn leaves_no_more(&self, apex: &[u8]) {
        self.set_leaving(apex, false);
        self.unsettled().put_leave(apex, None);
    }

    /// Give the clients what stands at the name `apex`, whose signing `command` ended. The other zones of
    /// the set stay as they are.
    fn publish_left(
        &self,
        live: &Live,
        (apex, command): (&[u8], &CommandId),
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let published = live.snapshot();
        if self.generations.current()? != Some(published.revision) {
            return Err(Waits(String::from(
                "another revision serves than the one that the pointer names",
            )));
        }
        // The gate judges no held name, so it is not one from here on.
        self.set_leaving(apex, false);
        let mut holds_again = HoldsAgain {
            locked: *self,
            apex,
            is_served: false,
        };
        let mut snapshot = Snapshot::clone(&published);
        let mut zones = published.zones.iter();
        let zone = zones.find(|zone| {
            zone.origin() == Origin::Operator && zone.enabled() && apex_key(zone.apex()) == apex
        });
        let again = match zone {
            Some(zone) => self.serves_unsigned(&mut snapshot, zone, (command, now))?,
            None => None,
        };
        self.keep_stops(&mut snapshot);
        let facts = self.protected_names().unwrap_or_default();
        let set = snapshot.zones.with_withheld(&facts.withheld());
        // The clients have no version of it, so its list of differences starts empty.
        let fresh: Vec<ZoneId> = zone.map(|zone| zone.id().clone()).into_iter().collect();
        let (zones, emptied) = self.listed(set, PublishedAs::Versions(&[], &fresh));
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
        holds_again.is_served = true;
        if let Some(Again { zone, head }) = again
            && let Some(head) = self.head(zone.id()).or(head)
        {
            self.set_head(zone.id(), head);
        }
        emptied.log(*self);
        tracing::info!(
            command = command.as_str(),
            "the signing of a held name ended, and the clients have what stands at the name"
        );
        Ok(())
    }

    /// Put `zone`, which was held, into `snapshot` as a start gives it: a copy as the book holds it, and
    /// each other zone from its files and its journal, with the serve gate. A zone that another cause
    /// stops keeps that stop.
    fn serves_unsigned(
        &self,
        snapshot: &mut Snapshot,
        zone: &Zone,
        (command, now): (&CommandId, UnixSeconds),
    ) -> Result<Option<Again>, Waits> {
        let id = zone.id();
        if let Some(stop) = zone.explicit_stop().and_then(other_stop) {
            tracing::warn!(
                zone = id.as_str(),
                stop,
                "the hold of a zone ended, and another cause stops the zone"
            );
            return Ok(None);
        }
        let stops = |snapshot: &mut Snapshot, why: String| {
            let reason: Arc<str> = Arc::from(format!(
                "its hold ended, and its records cannot serve: {why}. Correct that, then restart the \
                 server"
            ));
            tracing::error!(zone = id.as_str(), reason = &*reason, "the zone is stopped");
            self.zone_book().stop_first(id, &reason);
            let stop = [(id.clone(), reason)];
            snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stop));
        };
        let copy = match snapshot.secondaries.contains(id) {
            true => self.copy_again(snapshot, id, now.value())?,
            false => None,
        };
        let is_copy = copy.is_some();
        let again = match copy {
            Some(zone) => Again { zone, head: None },
            None => match self.source_again(id) {
                Ok(again) => again,
                Err(NoSource::Unknown(why)) => return Err(Waits(why)),
                Err(NoSource::Wrong { problem, .. }) => {
                    stops(snapshot, problem);
                    return Ok(None);
                }
            },
        };
        match self.set_of(snapshot, &again.zone) {
            Ok(zones) => snapshot.zones = Arc::new(zones),
            Err(why) => {
                stops(snapshot, why);
                return Ok(None);
            }
        }
        // The stop of the hold goes. Nothing else stops the zone.
        self.zone_book()
            .forget_stops_except(&|stopped| stopped != id);
        if is_copy {
            return Ok(None);
        }
        let mut replay = GenerationReplay::default();
        replay.read_again(id, again.head, again.zone.frozen());
        let taken = [id.clone()];
        let gate = self.judge_taken(snapshot, &replay, (command, &taken), now.value())?;
        self.write_generation_rows(&gate)?;
        snapshot.zones = Arc::new(snapshot.zones.with_stopped(&gate.held()));
        self.hold_generation_gate(gate);
        Ok(Some(again))
    }

    /// The zone that has the old files of `apex`, at which no signed zone stands: the one that the row names,
    /// else the one at the name, else the one whose key file names this name. The id alone proves nothing,
    /// because a later zone can have it, so [`Self::has_files_of`] judges it.
    ///
    /// The preview shows the key file of this zone, and the end of the signing retires it.
    ///
    /// # Errors
    ///
    /// A read that failed, and two directories with a key file of this name.
    pub(super) fn zone_with_files(
        &self,
        apex: &Name<'_>,
        (of_row, at_name): (Option<ZoneId>, Option<ZoneId>),
    ) -> Result<Option<ZoneId>, OverrideError> {
        let unknown = |error: &dyn std::fmt::Display| OverrideError::Unknown(error.to_string());
        let open = self.key_files.as_ref().ok_or(OverrideError::NoKeyFiles)?;
        let files = open().map_err(|fault| unknown(&fault))?;
        for id in of_row.into_iter().chain(at_name) {
            if self.has_files_of(&*files, &id, apex)? {
                return Ok(Some(id));
            }
        }
        let mut found: Option<ZoneId> = None;
        for id in files.zones().map_err(|fault| unknown(&fault))? {
            let names_it = match files.apex(&id) {
                Ok(of) => of.is_some_and(|of| of == *apex),
                Err(fault) if says_nothing(fault) => return Err(unread_at(&id, fault)),
                Err(_) => false,
            };
            if !names_it || self.is_elsewhere(&id, apex)? {
                continue;
            }
            if let Some(first) = found.replace(id.clone()) {
                return Err(OverrideError::Refused(format!(
                    "two key files name {apex}: {KEYS_DIR}/{first}/keys.toml and {KEYS_DIR}/{id}/keys.toml. Stop \
                     the server, move the one that is not in use out of the state directory, and keep \
                     it"
                )));
            }
        }
        Ok(found)
    }

    /// Whether the files under `id` are the ones of `apex`. The key file says it. With no key file, a signed
    /// version has to name `apex`. Beside a key file that this build cannot read, no version can name
    /// another apex.
    fn has_files_of(
        &self,
        files: &dyn KeyFiles,
        id: &ZoneId,
        apex: &Name<'_>,
    ) -> Result<bool, OverrideError> {
        let is_own = match files.apex(id) {
            Ok(Some(of)) => of == *apex,
            Ok(None) => self.versions_name(id, apex)? == Some(true),
            Err(fault) if says_nothing(fault) => return Err(unread_at(id, fault)),
            Err(_) => self.versions_name(id, apex)? != Some(false),
        };
        Ok(is_own && !self.is_elsewhere(id, apex)?)
    }

    /// Whether the signed versions under `id` name `apex`, or `None` where none names an apex. One that
    /// names another apex decides.
    fn versions_name(&self, id: &ZoneId, apex: &Name<'_>) -> Result<Option<bool>, OverrideError> {
        let mut names = None;
        for which in [Which::Next, Which::Committed] {
            let file = self.version_file(id, which);
            match file.map_err(|Waits(why)| OverrideError::Unknown(why))? {
                VersionFile::Of(name) if apex_key(&name) == apex_key(apex) => names = Some(true),
                VersionFile::Of(_) => return Ok(Some(false)),
                // Neither proves a name.
                VersionFile::Nothing | VersionFile::Nobodys | VersionFile::Unknown(_) => {}
            }
        }
        Ok(names)
    }

    fn is_elsewhere(&self, id: &ZoneId, apex: &Name<'_>) -> Result<bool, OverrideError> {
        self.signs_elsewhere(id, &apex_key(apex))
            .map_err(OverrideError::Unknown)
    }
}

/// The look at the key file of the zone `id` said nothing, for `fault`.
fn unread_at(id: &ZoneId, fault: KeyFileFault) -> OverrideError {
    OverrideError::Unknown(format!("{KEYS_DIR}/{id}: {fault}"))
}

fn says_waits(command: &CommandId, problem: &str) {
    tracing::error!(
        command = command.as_str(),
        problem,
        "the end of the signing of a held name is not at its end, so the name gives no answer yet. The \
         server tries again by itself"
    );
}
