//! The recovery of the rows of the changes of records at a start: one read of every row with a
//! place, the reading of each zone with rows, the check of every settled row before any repair, and
//! the hold of each command that waits.

use std::collections::BTreeMap;
use tadoru_core::UnixSeconds;

use state::PlacedRecordChange;
use tadoru_core::CommandId;

use super::super::hooks;
use super::after::{Recovering, Waits};
use super::check::{Check, Settled, check};
use crate::command::signing::guard::StartBars;
use crate::command::{ConfigManager, Owed, Until};

/// What the recovery of the rows of the changes of records did at a start.
#[derive(Debug, Default)]
pub(in crate::command) struct RecordsRecovered {
    /// The commands of settled rows that stayed at `received`, now moved on.
    pub(in crate::command) repaired: Vec<CommandId>,
    /// The commands that stay at `received`, each holding its zone, or every zone. A row that
    /// waits for the replay of the start is here too, and the replay can settle it.
    pub(in crate::command) held: Vec<CommandId>,
    /// The commands of pending rows that the start settled `failed` or `unknown` from the journal
    /// of their zone.
    pub(in crate::command) settled: Vec<CommandId>,
    /// The zones that the start stops, each with the reason.
    pub(in crate::command) stopped: Vec<(zone::ZoneId, String)>,
}

impl RecordsRecovered {
    /// Whether the recovery read the row of `command` and settled what it could of it.
    pub(in crate::command) fn handled(&self, command: &CommandId) -> bool {
        self.repaired.contains(command)
            || self.held.contains(command)
            || self.settled.contains(command)
    }
}

/// A settled row whose check agreed, and whose command waits for its repair.
struct Repair {
    zone: zone::ZoneId,
    key: state::RecordKey,
    command: CommandId,
    /// The revision of its request, and its place.
    at: (u64, state::JournalPlace),
}

impl crate::command::Locked<'_> {
    /// The recovery of every row of a change of records with a place, at `now`, read once
    /// (`placed_record_changes`), by the zones of the rows:
    /// - The list does not read: every zone stops, and the commands that rows name are held, by
    ///   `recover`, as before.
    /// - A row does not read, names no zone id, or is a settled row whose journal is of another
    ///   zone: nothing says which journal it can change, so every zone stops and every zone is
    ///   held.
    /// - Every settled row is checked against the journal of its zone. A row that disagrees stops
    ///   its zone. Only after every row is checked, a command of a row that agrees and stayed at
    ///   `received` is repaired, where its zone does not stop, `decides` holds, and no zone stops
    ///   for every zone. A row whose check does not run, or whose repair fails, holds its zone.
    /// - Each pending row is decided from the same reading, where `decides` holds and the checks
    ///   of its zone did not stop it ([`ConfigManager::decide_pending`]). Else it holds its zone.
    ///
    /// `decides` is false where the start could not tell which commands rows name: every command at
    /// `received` then waits, so the start decides and repairs nothing. The rows of a zone of `bars`
    /// wait for the replay: a change of a signed zone is served only with its signature, so its
    /// answer and its command say so only after the publication.
    pub(super) fn recover_records(
        &self,
        now: i64,
        unfinished: &BTreeMap<zone::ZoneId, String>,
        decides: bool,
        bars: &StartBars<'_>,
    ) -> RecordsRecovered {
        let mut recovered = RecordsRecovered::default();
        let rows = match self.control.placed_record_changes() {
            Ok(rows) => rows,
            Err(error) => {
                self.stop_every_zone_at_start(&format!(
                    "the ledger cannot list the changes of records, so the start cannot tell \
                     which journal a change can change: {error}"
                ));
                return recovered;
            }
        };
        let mut zones: BTreeMap<String, Vec<PlacedRecordChange>> = BTreeMap::new();
        for row in rows {
            match row {
                Ok(row) => zones.entry(row.zone().to_owned()).or_default().push(row),
                Err(error) => {
                    let named = match &error {
                        state::StoreError::Unreadable { id, .. } => id.clone(),
                        other => other.to_string(),
                    };
                    self.stop_every_zone_at_start(&format!(
                        "the row {named} of a change of records does not read, so the start cannot \
                         tell which journal it can change: {error}"
                    ));
                    self.owed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .entry(None)
                        .or_insert(Owed::Unread { row: named });
                }
            }
        }
        let running = self.running_record();
        let mut repair = Vec::new();
        for (zone, rows) in &zones {
            let at = Zone {
                name: zone,
                rows,
                running: running.as_ref(),
                unfinished,
                decides,
                bars,
            };
            self.recover_zone(now, &at, &mut recovered, &mut repair);
        }
        let stopped = |id: &zone::ZoneId| recovered.stopped.iter().any(|(zone, _)| zone == id);
        let every = self.every_zone_stopped().is_some();
        let mut held = Vec::new();
        let mut repaired = Vec::new();
        let mut waiting = Vec::new();
        for Repair {
            zone,
            key,
            command,
            at,
        } in repair
        {
            if !decides || every || stopped(&zone) {
                held.push((Some(zone), command));
                continue;
            }
            if bars.of(&zone).is_some() {
                // The command ends once the zone serves the journal that the check agreed with.
                waiting.push(Recovering::new(key, command, zone, at, Waits::Repair));
                continue;
            }
            match self
                .control
                .repair_record_change(&key, &command, UnixSeconds::new(now))
            {
                Ok(()) => {
                    tracing::warn!(%command, %zone, "the start moved on the command of a settled change of records, which agrees with its journal");
                    repaired.push(command);
                }
                Err(error) => {
                    tracing::error!(%command, %zone, %error, "the command of a settled change of records cannot be moved on");
                    held.push((Some(zone), command));
                }
            }
        }
        recovered.repaired = repaired;
        for row in waiting {
            self.wait_for_the_replay(row, &mut recovered);
        }
        for (zone, command) in held {
            self.hold_at_start(zone, &command, Until::NextStart);
            recovered.held.push(command);
        }
        recovered
    }
}

impl crate::command::Locked<'_> {
    /// The recovery of the rows of `zone` at `now`. A settled row that agrees and whose command
    /// stayed at `received` goes to `repair`. The settled rows are checked first, and the pending
    /// rows of a zone that a check stops wait undecided.
    fn recover_zone(
        &self,
        now: i64,
        zone: &Zone<'_>,
        recovered: &mut RecordsRecovered,
        repair: &mut Vec<Repair>,
    ) {
        let rows = zone.rows;
        let Ok(id) = zone::ZoneId::new(zone.name) else {
            self.stop_every_zone_at_start(&format!(
                "the ledger gives a change of records the zone {}, which is no zone id, so the \
                 start cannot tell which journal it can change",
                zone.name
            ));
            self.hold_rows(None, rows.iter(), recovered);
            return;
        };
        // Whether each journal of the rows is of the zone, once each. A ledger that cannot say
        // stops the zone until the next start, whatever the state of the commands of its rows,
        // because no row of it is checked, and each command at `received` holds it.
        let of_zone = match self.journals_of(&id, rows) {
            Ok(of_zone) => of_zone,
            Err(error) => {
                let reason = format!(
                    "the ledger cannot say whether a journal of a change of records is a journal \
                     of zone {id}, so the start checks no change of the zone: {error}. The zone \
                     answers SERVFAIL and takes no change until the server stops, and the next \
                     start reads it again"
                );
                self.stop_at_start(&id, &reason);
                recovered.stopped.push((id.clone(), reason));
                self.hold_rows(Some(&id), rows.iter(), recovered);
                return;
            }
        };
        // A row whose journal the ledger does not give as of its zone can change another journal,
        // which no row names, so it holds every zone, as before. A settled one stops every zone
        // too: its frame can be in a journal that no check reads.
        let (rows, stray): (Vec<&PlacedRecordChange>, Vec<&PlacedRecordChange>) = rows
            .iter()
            .partition(|row| of_zone.get(&row.place().journal) == Some(&true));
        for row in &stray {
            if Settled::of(row.result()).is_some() {
                self.stop_every_zone_at_start(&format!(
                    "the journal of the change of records {} is not of its zone, so the start \
                     cannot tell which journal it can change",
                    row.command()
                ));
                tracing::error!(
                    zone = id.as_str(),
                    command = row.command().as_str(),
                    "the journal of a change of records is not of the zone that its row names, so \
                     every zone is stopped"
                );
            }
        }
        self.hold_rows(None, stray, recovered);
        // No running record: the replay of the start refuses to run, so nothing is checked,
        // stopped or repaired, and each row whose command waits holds its zone.
        let Some(running) = zone.running else {
            self.hold_rows(Some(&id), rows.iter().copied(), recovered);
            return;
        };
        let reading = self.read_zone(&id, running, zone.unfinished.get(&id));
        let (settled, pending): (Vec<&PlacedRecordChange>, Vec<&PlacedRecordChange>) = rows
            .iter()
            .partition(|row| Settled::of(row.result()).is_some());
        let mut stops = false;
        for row in settled {
            let Some(settled) = Settled::of(row.result()) else {
                continue;
            };
            match check(row.command(), settled, row.place(), &reading) {
                Check::Agrees if row.received() => repair.push(Repair {
                    zone: id.clone(),
                    key: row.key(),
                    command: row.command().clone(),
                    at: (row.revision().value(), row.place()),
                }),
                Check::Agrees => {}
                Check::Unread(why) => {
                    if row.received() {
                        tracing::warn!(command = %row.command(), zone = %id, %why, "the start cannot check a settled change of records against its journal, so its command waits");
                    }
                    self.hold_rows(Some(&id), [row], recovered);
                }
                Check::Stop(reason) => {
                    stops = true;
                    self.stop_at_start(&id, &reason);
                    recovered.stopped.push((id.clone(), reason));
                    self.hold_rows(Some(&id), [row], recovered);
                }
            }
        }
        match (zone.decides && zone.bars.of(&id).is_none(), stops) {
            (true, false) => self.decide_pending(now, &id, &pending, &reading, recovered),
            // A frame of a signed zone counts only once the zone serves it, and no frame only once
            // the replay proves the end of the journal, so its row waits for both. No other row of
            // such a zone is decided here.
            (false, false)
                if zone.decides && self.wait_for_the_proof(&id, &pending, &reading, recovered) => {}
            (false, _) => self.hold_rows(Some(&id), pending, recovered),
            (true, true) => {
                for row in &pending {
                    tracing::warn!(command = %row.command(), zone = %id, "the start stops the zone of a pending change of records for another change, so it decides it at the next start");
                }
                self.hold_rows(Some(&id), pending, recovered);
            }
        }
    }
}

impl ConfigManager {
    /// Whether each journal of `rows` is a journal of zone `id`, read once per journal.
    pub(super) fn journals_of<'a>(
        &self,
        id: &zone::ZoneId,
        rows: impl IntoIterator<Item = &'a PlacedRecordChange>,
    ) -> Result<BTreeMap<[u8; 16], bool>, state::StoreError> {
        hooks::recovery::journals_of_fails()?;
        let mut of_zone = BTreeMap::new();
        for row in rows {
            let journal = row.place().journal;
            if let std::collections::btree_map::Entry::Vacant(vacant) = of_zone.entry(journal) {
                vacant.insert(self.journal_of_zone(journal, id)?);
            }
        }
        Ok(of_zone)
    }

    /// Hold the zone `zone`, or every zone for `None`, for each of `rows` whose command stayed at
    /// `received`, until the next start.
    fn hold_rows<'a>(
        &self,
        zone: Option<&zone::ZoneId>,
        rows: impl IntoIterator<Item = &'a PlacedRecordChange>,
        recovered: &mut RecordsRecovered,
    ) {
        for row in rows.into_iter().filter(|row| row.received()) {
            self.hold_at_start(zone.cloned(), row.command(), Until::NextStart);
            recovered.held.push(row.command().clone());
        }
    }

    /// Hold the zone `zone`, or every zone for `None`, as owing the result of `command`, which
    /// stays at `received` for the start that `until` names. A zone that owes a result already
    /// keeps it. Where its entry is a row that waits for the replay of this start, the command is
    /// kept beside it, so the zone stays held when that row settles.
    pub(super) fn hold_at_start(
        &self,
        zone: Option<zone::ZoneId>,
        command: &CommandId,
        until: Until,
    ) {
        match until {
            Until::NextStart => {
                tracing::warn!(%command, zone = ?zone, "a change of records waits for the next start, and its zone takes no change of its journal until then")
            }
            Until::LaterBuild => {
                tracing::warn!(%command, zone = ?zone, "a change of records waits for the recovery of a later build, and its zone takes no change of its journal until then")
            }
        }
        let mut owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match owed.entry(zone) {
            std::collections::btree_map::Entry::Vacant(vacant) => {
                vacant.insert(Owed::started(command.clone(), until));
            }
            std::collections::btree_map::Entry::Occupied(mut occupied) => {
                if let Owed::Recovering(row) = occupied.get_mut() {
                    row.hold_too(command.clone());
                }
            }
        }
    }
}

/// The rows of one zone, and what the start reads them with.
struct Zone<'a> {
    name: &'a str,
    rows: &'a [PlacedRecordChange],
    running: Option<&'a (u64, crate::ConfigGeneration)>,
    unfinished: &'a BTreeMap<zone::ZoneId, String>,
    decides: bool,
    bars: &'a StartBars<'a>,
}
