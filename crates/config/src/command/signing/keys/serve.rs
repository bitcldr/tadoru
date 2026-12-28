//! The publication of the version that a change of keys signed, and the room that it needs.
//!
//! Once the row of the zone moved, the version is the one of the zone, whatever the clients have. So
//! the duty to publish it ends only where they have it, or where no file has it any more. A start can
//! leave this duty too, and it can have stopped the zone. Then the records of the zone are in no
//! memory, and they are read again.

use std::sync::Arc;

use state::WitnessRow;
use tadoru_core::UnixSeconds;
use zone::sign::Holding;
use zone::signed_file::{Change, FailureClass, Header};
use zone::{Zone, ZoneId};
use zone_store::signed_zones::{Which, read};

use super::{FileOwed, KeyWork, MadeByKeys, Stage};
use crate::command::Locked;
use crate::command::journal::updates::Head;
use crate::command::signing::renew::{End, shared, waits};
use crate::command::signing::run::TurnBudget;
use crate::command::signing::source::{Again, NoSource};
use crate::command::signing::start::{STOP_FILES, names};
use crate::command::signing::turn::hooks;
use crate::command::signing::unsettled::Open;
use crate::command::signing::version::NamedFile;
use crate::command::witness::apex_key;
use crate::command::witness::lists::PublishedAs;

/// A version on its source, with its file.
type InFile = (Arc<Zone>, Arc<NamedFile>);

/// Whether the zone of a set is stopped, and only because its signed files could not serve.
fn waits_for_files(zone: &Zone) -> bool {
    zone.explicit_stop()
        .is_some_and(|reason| reason.starts_with(STOP_FILES))
}

impl Locked<'_> {
    /// `work` with its version in memory and room for it, where a start left the change and its row
    /// did not move yet. `None` where nothing is to ask: the change has no version, the version is
    /// there already, or the walk finds what is wrong.
    ///
    /// # Errors
    ///
    /// There is no room, or a read failed. The key file and the row stay as they are then.
    pub(super) fn with_room(&self, id: &ZoneId, work: &KeyWork) -> Result<Option<Open>, End> {
        let Some(live) = self.live.as_ref().filter(|_| work.lacks_its_version()) else {
            return Ok(None);
        };
        // The row of a change with an end moved, or it never moves.
        let decision = self.decision_of(&work.command)?;
        if decision.is_none_or(|decision| decision.head.end.is_some()) {
            return Ok(None);
        }
        let published = live.snapshot();
        let Some(zone) = shared(&published, id) else {
            return Ok(None);
        };
        let ground = match zone.explicit_stop() {
            None => Arc::clone(zone),
            Some(_) => match self.source_again(id) {
                Ok(again) => again.zone,
                Err(NoSource::Wrong { .. }) => return Ok(None),
                Err(unknown) => return Err(unknown.into()),
            },
        };
        let own = |header: &Header| {
            matches!(&header.made().change,
                Change::Decision { command } if command == work.command.as_str())
        };
        let Some((version, file)) = self.version_in_files(&ground, own)? else {
            return Ok(None);
        };
        if !self.unsettled().takes_a_row() {
            return waits("too many signed zones wait for the write of their row");
        }
        if let Err(why) = self.set_of(&published, &version) {
            if waits_for_files(zone) {
                self.stop_for_room(id, zone, &why);
            }
            return waits(format!(
                "the version that its new keys signed has no room: {why}"
            ));
        }
        // It takes no share of the memory: that can wait, and here the lock is held. An open change has
        // one version at most.
        let made = MadeByKeys {
            version,
            file,
            source: Arc::clone(zone),
            digest: None,
            compared: None,
            before: None,
            _room: None,
        };
        Ok(Some(work.with(made)))
    }

    /// Give the clients the version of the row of `work`, which is proven, and say what its file
    /// still needs. The version of this process is in memory, so it serves also where its file is
    /// lost. A lost version that no memory has asks for a renewal.
    ///
    /// # Errors
    ///
    /// A read that failed, or no room. The duty stays then.
    pub(super) fn publish_keys(
        &self,
        id: &ZoneId,
        work: &KeyWork,
        now: UnixSeconds,
    ) -> Result<(), End> {
        let ends = |owed| self.owe(id, work.at(Stage::Result(owed)));
        let Some(live) = &self.live else {
            ends(FileOwed::Nothing);
            return Ok(());
        };
        let published = live.snapshot();
        let Some(zone) = shared(&published, id).filter(|zone| self.can_serve(zone)) else {
            tracing::warn!(
                zone = id.as_str(),
                "the zone stopped while its keys changed, so its version waits for the next start"
            );
            ends(FileOwed::Nothing);
            return Ok(());
        };
        let again = match waits_for_files(zone) {
            true => Some(self.source_again(id)?),
            false => None,
        };
        let ground = again.as_ref().map_or(zone, |again| &again.zone);
        let active = self.generations.current()?;
        let row = self.proven_row(zone.apex(), active)?;
        let made = work.made.as_ref();
        let found = match made.filter(|made| names(row.as_ref(), &made.file.header)) {
            // The run compared this very version, so its difference stands for no other one.
            Some(made) if again.is_none() && Arc::ptr_eq(&made.source, zone) => {
                Some((Arc::clone(&made.version), Arc::clone(&made.file)))
            }
            Some(made) => {
                let version = Zone::clone(ground).with_form_of(&made.version);
                let is_it = version.served_soa().serial == made.version.served_soa().serial;
                is_it.then(|| (Arc::new(version), Arc::clone(&made.file)))
            }
            None => self.version_in_files(ground, |header| names(row.as_ref(), header))?,
        };
        let (next, owed, changes) = match found {
            Some((version, file)) => {
                self.renewal_marks.found(id);
                let owed = FileOwed::Rename(Arc::clone(&version), file);
                (version, owed, again.is_some() || !is_of(zone, row.as_ref()))
            }
            // The change failed before the first version of the zone, so nothing is lost. The zone
            // waits for its first signature again.
            None if !self.protected().was_served_signed(zone.apex()) => {
                (Arc::clone(ground), FileOwed::Nothing, again.is_some())
            }
            None => {
                self.lose(id, zone.apex())?;
                (Arc::clone(ground), FileOwed::Nothing, again.is_some())
            }
        };
        if !changes {
            ends(owed);
            return Ok(());
        }
        // Its own room is the one that it takes now.
        self.leave_room_but(Some(id));
        let set = self.set_of(&published, &next);
        self.leave_room_but(None);
        let set = match set {
            Ok(set) => set,
            Err(why) => return self.has_no_room((id, zone), work, &why, now),
        };
        let (zones, emptied) = match made
            .filter(|made| Arc::ptr_eq(&made.source, zone) && Arc::ptr_eq(&made.version, &next))
            .and_then(|made| made.compared.as_ref())
        {
            Some(own) => self.listed(set, PublishedAs::Versions(std::slice::from_ref(own), &[])),
            None => {
                // It reads both versions whole, as the digest of a source does.
                hooks::digested();
                self.listed(set, PublishedAs::Generation)
            }
        };
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
        // The clients have it, so its room is taken, and only its file and its result are left.
        ends(owed);
        if let Some(again) = again {
            self.runs_again(id, &again, work.head);
        }
        let run = made.and_then(|made| made.before);
        if let Some(octets) = run.or_else(|| self.octets_of_large(zone)) {
            self.retire((Arc::clone(zone), octets));
        }
        emptied.log(*self);
        self.end_what_serves(live);
        Ok(())
    }

    /// The octets that the signed version `zone` holds, by the measure of a run, where it is one that a
    /// turn makes with no lock. `None` for a smaller one, and where no key file says its form.
    fn octets_of_large(&self, zone: &Zone) -> Option<usize> {
        if zone.signed().is_none() || TurnBudget::full().walks(zone) {
            return None;
        }
        let files = self.key_files_open().ok()?;
        let keys = files.read(zone.id(), zone.apex()).ok()??;
        let denial = zone.overrides().signing()?.denial();
        let nothing = Holding {
            records: 0,
            parts: 0,
        };
        let size = zone.signed_size(&keys.shape(), denial);
        Some(size.room(nothing).keeps)
    }

    /// Whether the clients have the zone `id` stopped for its signed files.
    pub(in crate::command::signing) fn is_stopped_for_files(&self, id: &ZoneId) -> bool {
        let Some(live) = &self.live else {
            return false;
        };
        shared(&live.snapshot(), id).is_some_and(|zone| waits_for_files(zone))
    }

    /// Whether a version of `zone` can go to the clients: nothing holds it, and no stop but the one
    /// of its files. The start judges any other zone.
    fn can_serve(&self, zone: &Zone) -> bool {
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return false;
        };
        let facts = held.protected();
        facts.knows_each_name()
            && facts.is_settled(zone.apex())
            && !held.is_past_bound(&apex_key(zone.apex()))
            && (zone.explicit_stop().is_none() || waits_for_files(zone))
    }

    /// The row of `zone` moved to a version that has no room, so the zone stops, the command gets its
    /// end, and the version waits for the room.
    fn has_no_room(
        &self,
        (id, zone): (&ZoneId, &Zone),
        work: &KeyWork,
        why: &str,
        now: UnixSeconds,
    ) -> Result<(), End> {
        // This stop makes the place in the journal one that is not settled.
        let head = match zone.explicit_stop() {
            None => self.head(id),
            Some(_) => work.head,
        };
        self.stop_for_room(id, zone, why);
        let left = KeyWork {
            head,
            made: None,
            ..work.clone()
        };
        self.owe(id, left.at(left.stage.clone()));
        if matches!(left.stage, Stage::Publishing) {
            self.finish_keys(&left.command, now)?;
            self.owe(id, left.at(Stage::Serving));
        }
        waits(format!(
            "the version that its new keys signed has no room: {why}"
        ))
    }

    /// Stop `zone` because its version has no room, also where it is stopped for its files already: the
    /// cause is another one now.
    fn stop_for_room(&self, id: &ZoneId, zone: &Zone, why: &str) {
        let reason = format!("{STOP_FILES}: the version that its new keys signed has no room");
        let says_it = |stop: &str| stop.starts_with(&reason);
        if !zone.explicit_stop().is_some_and(says_it) {
            self.stop_zone(
                id,
                &format!(
                    "{reason}: {why}. Remove records of other zones, or zones, that you do not need. \
                     The zone then serves with no restart"
                ),
            );
        }
    }

    /// Forget the stop of the zone `id`, which serves the records `again` now. `head` is its place in
    /// its journal from before the stop, where this process has it. One that was not settled then
    /// stays so, because it can stand for an append that failed.
    pub(in crate::command::signing) fn runs_again(
        &self,
        id: &ZoneId,
        again: &Again,
        head: Option<Head>,
    ) {
        self.zone_book().forget_stops_except(&|zone| zone != id);
        if let Some(head) = head.or(again.head) {
            self.set_head(id, head);
        }
        if let Some(frozen) = again.zone.frozen() {
            let held = self.frozen.lock();
            let mut held = held.unwrap_or_else(std::sync::PoisonError::into_inner);
            held.insert(id.clone(), frozen);
        }
        tracing::info!(
            zone = id.as_str(),
            "the stop of a zone for its signing ended"
        );
    }

    /// The version on `zone` of the first file whose header `is_it` takes. `None` where no name has
    /// it whole.
    fn version_in_files(
        &self,
        zone: &Arc<Zone>,
        is_it: impl Fn(&Header) -> bool,
    ) -> Result<Option<InFile>, End> {
        let mut unread = None;
        for which in [Which::Next, Which::Committed] {
            match read(&self.roots.state.path, zone.id(), zone.apex(), which) {
                Ok(Some(file)) => {
                    let header = file.header().clone();
                    if is_it(&header)
                        && let Ok(version) = file.onto(Zone::clone(zone))
                    {
                        let file = NamedFile {
                            header,
                            placed: None,
                        };
                        return Ok(Some((Arc::new(version), Arc::new(file))));
                    }
                }
                Err(error) if error.class() == FailureClass::Temporary => unread = Some(error),
                // Damage is no version, and a file of another zone or build is not this one.
                Ok(None) | Err(_) => {}
            }
        }
        match unread {
            Some(error) => Err(error.into()),
            None => Ok(None),
        }
    }
}

/// Whether `zone` serves the version that `row` names.
fn is_of(zone: &Zone, row: Option<&WitnessRow>) -> bool {
    zone.signed().is_some()
        && row.is_some_and(|row| {
            row.serial == zone.served_soa().serial && row.digest == Some(zone.digest().octets())
        })
}
