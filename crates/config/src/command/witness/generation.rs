//! The serve gate of a generation (ADR-194, `docs/12-zone-replication/01-serial-witness.md`, "The
//! serve gate" and "How a serial moves", task 9).
//!
//! A generation judges each zone that it brings to serving with new content against the row of
//! its apex, inside its checks and before anything is staged. `Same` serves as it is built.
//! `Ahead` serves, and its row goes into one batch that the save writes after the stage and before
//! the flip. `MovePast` holds the zone stopped with a wait, which a `SerialMove` lifts. A candidate
//! at or past the bound refuses a change of the files, and stops the zone of a rollback or a
//! restore, which a serial never refuses.

use std::sync::Arc;

use state::{WitnessRow, WitnessWrite};
use zone::{Judgment, WitnessStop, Witnessed};

use super::super::updates::GenerationReplay;
use super::super::{CommandError, ConfigManager, Payload};
use super::gate::{Wait, WaitKind, move_reason, served_row, system_time, witnessed_of};
use super::{Stop, apex_of, witnessed};

/// What a generation does where the serial of a zone cannot serve or move, by its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Class {
    /// A change of the files, as a person or the API makes it: a refusal names the serial to write.
    Edit,
    /// A rollback or a restore, the way out of a bad revision: a serial never refuses it, and the
    /// zone stops instead.
    PutBack,
    /// A thaw or a checkpoint, whose file is bound to its journal: a refusal until task 10.
    JournalBound,
    /// A zone of a change of the files or of a thaw that does not change its files, such as a
    /// zone that the reconcile of a start meets beside an edit of `server.toml`. Nothing of it is
    /// refused and no text of it is written: it waits for its move or stops, as at a start
    /// (R-W9A-005).
    Bystander,
}

/// The class of `payload`, with every variant named, so a new payload says what it is.
pub(in crate::command) fn class_of(payload: &Payload) -> Class {
    match payload {
        Payload::ReplaceFile { .. }
        | Payload::CreateFile { .. }
        | Payload::DeleteFile { .. }
        | Payload::Set { .. }
        | Payload::Unset { .. }
        | Payload::Batch(_) => Class::Edit,
        Payload::Rollback { .. } | Payload::Adopt => Class::PutBack,
        Payload::Thaw { .. } | Payload::Checkpoint { .. } => Class::JournalBound,
        // None of these makes a revision, and `refuse_no_revision` turns each away before a
        // generation is built. A change of the files is the strict side.
        Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. } => Class::Edit,
    }
}

/// Whether a zone keeps the row it has with no judgment: its files are `unchanged`, and the
/// generation builds it as `zone` with the serial and the digest of `before`, the zone that the
/// live snapshot served. Unchanged files are no unchanged content: a zone that served from a head
/// of its journal can serve at its files, as a rollback that lists it can make it, so the pair of
/// the serial and the digest is compared, as the row keys them (R-W9A-001, R-W92-001). The digest
/// is read only where the files and the serial are the same.
pub(in crate::command) fn keeps_its_row(
    unchanged: bool,
    before: Option<&zone::Zone>,
    zone: &zone::Zone,
) -> bool {
    unchanged
        && before.is_some_and(|before| {
            before.soa().serial == zone.soa().serial && before.digest() == zone.digest()
        })
}

/// The class of zone `id` in a generation of `payload`, whose class is `class`: a zone whose files
/// a change of the files or a thaw or a checkpoint does not name is a bystander of it.
fn class_for(payload: &Payload, class: Class, id: &zone::ZoneId) -> Class {
    let named = match payload {
        Payload::Thaw { zone, .. } | Payload::Checkpoint { zone, .. } => zone == id,
        payload => {
            let mut paths: Vec<std::path::PathBuf> = Vec::new();
            super::super::touched_paths(payload, &mut paths);
            let directory = std::path::Path::new(crate::zones::DIR).join(id.as_str());
            paths.iter().any(|path| path.starts_with(&directory))
        }
    };
    match class {
        Class::Edit | Class::JournalBound if !named => Class::Bystander,
        class => class,
    }
}

/// What the gate of a generation judged. The waits and the stops are in the snapshot of the
/// judgment already, for a dry run and a save alike. A save keeps the rest: it writes the rows
/// after its stage and before its flip, and holds the waits and the stops once it flips.
#[derive(Debug, Default)]
pub(in crate::command) struct GenerationGate {
    /// The rows that the zones of the generation serve, one per apex.
    pub(in crate::command) writes: Vec<WitnessRow>,
    /// The zones that wait for their serial to move.
    pub(in crate::command) waits: Vec<(zone::ZoneId, Wait)>,
    /// The zones that a serial stops until the process ends, with the reason.
    pub(in crate::command) stops: Vec<(zone::ZoneId, String)>,
}

impl GenerationGate {
    /// The stop of each zone that the gate holds, for the snapshot of the generation.
    fn held(&self) -> Vec<(zone::ZoneId, Arc<str>)> {
        self.waits
            .iter()
            .map(|(id, wait)| (id.clone(), Arc::clone(&wait.reason)))
            .chain(
                self.stops
                    .iter()
                    .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str()))),
            )
            .collect()
    }
}

/// The refusal of a generation for the serial of zone `id`, naming its `records.zone`.
fn refused(manager: &ConfigManager, id: &zone::ZoneId, problem: String) -> CommandError {
    CommandError::Invalid(crate::ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::RECORDS),
        "serial",
        problem,
    ))
}

impl ConfigManager {
    /// The serve gate of a generation of `payload`, on `snapshot` as the replay of its check
    /// built it, at the time `now` of the command. It judges each zone that the generation brings
    /// to serving with new content: a zone that `unchanged` does not count unchanged, or that the
    /// live snapshot does not serve at its id and apex. A zone that a stop, a wait or the seed holds
    /// is not judged. The waits and the stops go into `snapshot` as stops, so a dry run checks what
    /// the save publishes. Nothing is written. Nothing where the process holds no witness, as for
    /// the command line.
    ///
    /// # Errors
    ///
    /// The refusal of a change whose serial cannot serve: at or past 2^31 from the first serial of
    /// its apex, or with no serial left to move to.
    pub(in crate::command) fn judge_generation(
        &self,
        payload: &Payload,
        (snapshot, replay): (&mut crate::live::Snapshot, &GenerationReplay),
        unchanged: &dyn Fn(&zone::ZoneId) -> bool,
        now: i64,
    ) -> Result<GenerationGate, CommandError> {
        let class = class_of(payload);
        // Read before the lock of the witness, which no other lock is taken under.
        let mut held_back: Vec<zone::ZoneId> = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        held_back.extend(
            self.start_stops_of(&snapshot.zones)
                .into_iter()
                .map(|(id, _)| id),
        );
        let live = self.live.as_ref().map(|live| live.snapshot());
        let witness = self.witness_lock();
        let Some(held) = witness.as_ref() else {
            return Ok(GenerationGate::default());
        };
        let defaults = snapshot.server.zone_defaults().serial();
        let built = Arc::clone(&snapshot.zones);
        let mut gate = GenerationGate::default();
        for zone in built.iter().filter(|zone| witnessed(zone)) {
            let id = zone.id();
            if zone.stopped().is_some() || held_back.contains(id) || held.waits.contains_key(id) {
                continue;
            }
            let apex = apex_of(zone);
            let row = held.rows.get(&apex);
            if held.past_bound.contains_key(&apex)
                || matches!(held.stop_of(zone), Some(Stop::Lasting(_)))
                || (held.seed_owed && row.is_none())
            {
                continue;
            }
            // A zone that served on with the same files, at the same serial and with the same
            // content, keeps the row it has (R-W9A-001, R-W92-001).
            let before = live.as_ref().and_then(|live| {
                live.zones.iter().find(|before| {
                    before.origin() == zone::Origin::Operator
                        && before.id() == id
                        && before.enabled()
                        && before.stopped().is_none()
                        && apex_of(before) == apex
                })
            });
            if keeps_its_row(unchanged(id), before, zone) {
                continue;
            }
            let class = class_for(payload, class, id);
            if gate.writes.iter().any(|written| written.apex == apex) {
                return Err(refused(
                    self,
                    id,
                    format!(
                        "two zones of this change serve {}, which the serial witness keys one \
                         row by",
                        zone.apex()
                    ),
                ));
            }
            let scheme = zone.overrides().serial().unwrap_or(defaults);
            let frozen = replay.frozen_of(id).is_some();
            let judged = Witnessed::judge(
                row.and_then(witnessed_of).as_ref(),
                held.lost,
                (zone.soa().serial, zone.digest()),
                scheme,
                system_time(now),
            );
            match judged {
                Judgment::Same => {}
                Judgment::Ahead => gate.writes.push(served_row(zone, row, now)),
                Judgment::MovePast { .. } => {
                    let witness = row.map_or(zone.soa().serial, |row| row.serial);
                    let wait = Wait {
                        kind: match frozen {
                            true => WaitKind::Frozen,
                            false => WaitKind::Move,
                        },
                        reason: move_reason(zone, witness, frozen),
                        zones: Arc::clone(&built),
                        head: None,
                        revision: snapshot.revision,
                    };
                    gate.waits.push((id.clone(), wait));
                }
                Judgment::Stop(stop) => {
                    let reason = held.stop_text(zone, row, stop);
                    match (class, stop) {
                        (Class::PutBack | Class::Bystander, _) => {
                            gate.stops.push((id.clone(), reason));
                        }
                        (_, WitnessStop::Bound) => {
                            return Err(refused(self, id, bound_problem(zone, row, scheme, now)));
                        }
                        // A fenced row and a lost history stop the zone before its judgment.
                        (_, WitnessStop::Fenced | WitnessStop::HistoryLost) => {
                            gate.stops.push((id.clone(), reason));
                        }
                    }
                }
            }
        }
        drop(witness);
        let stops = gate.held();
        if !stops.is_empty() {
            snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        }
        Ok(gate)
    }

    /// Write the rows of `gate` in one transaction and one sync, for a save, after its stage and
    /// before its flip. The rows in memory change once the write returns.
    ///
    /// An error can come after the commit, from the sync, so the write can be on the disk all the
    /// same. The rows are then read back from the store, so the next judgment counts from what the
    /// disk holds. Where that read fails too, each zone of the batch stops until the process ends.
    ///
    /// # Errors
    ///
    /// The failed write, which refuses the generation: nothing is flipped or published, and each
    /// zone keeps serving what it served, which its row covers.
    pub(in crate::command) fn write_generation_rows(
        &self,
        gate: &GenerationGate,
    ) -> Result<(), CommandError> {
        if gate.writes.is_empty() {
            return Ok(());
        }
        let mut witness = self.witness_lock();
        let Some(held) = witness.as_mut() else {
            return Ok(());
        };
        let writes: Vec<WitnessWrite> = gate
            .writes
            .iter()
            .cloned()
            .map(WitnessWrite::Serve)
            .collect();
        let Err(error) = held.store.record(&writes) else {
            for row in &gate.writes {
                let kept = held.rows.get(&row.apex).and_then(|old| old.max_expire);
                let mut row = row.clone();
                row.max_expire = row.max_expire.max(kept);
                held.rows.insert(row.apex.clone(), row);
            }
            return Ok(());
        };
        let refusal = CommandError::Storage(state::StoreError::Failed {
            operation: "writing the serial witness of the zones of a generation",
            problem: error.to_string(),
        });
        match held.store.read_all() {
            Ok(rows) => {
                held.rows = rows
                    .rows
                    .into_iter()
                    .map(|row| (row.apex.clone(), row))
                    .collect();
                held.past_bound = rows
                    .past_bound
                    .into_iter()
                    .map(|row| (row.apex.clone(), row))
                    .collect();
            }
            Err(read) => {
                drop(witness);
                let reason = format!(
                    "{}: a write of the serial witness failed, and its rows did not read back, so \
                     nothing says which serial the zone served last. Restart the server: {read}",
                    super::STOP_WAITS
                );
                for id in gate
                    .writes
                    .iter()
                    .filter_map(|row| row.zone_id.as_deref())
                    .filter_map(|id| zone::ZoneId::new(id).ok())
                {
                    self.stop_zone(&id, &reason);
                }
            }
        }
        Err(refusal)
    }

    /// Hold the waits and the stops of `gate` once its generation flipped, before the stops of
    /// the process are kept on its snapshot. Each gets its log line.
    pub(in crate::command) fn hold_generation_gate(&self, gate: GenerationGate) {
        for (id, reason) in &gate.stops {
            tracing::error!(
                zone = %id,
                %reason,
                "a zone serves nothing: its serial cannot move past the serial it served"
            );
            self.stopped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(id.clone(), Arc::from(reason.as_str()));
        }
        if let Some(held) = self.witness_lock().as_mut() {
            for (id, wait) in gate.waits {
                tracing::info!(zone = %id, reason = %wait.reason, "a zone waits for the serial witness");
                held.waits.insert(id, wait);
            }
        }
    }
}

/// The problem of a change whose zone `zone` the bound stops against `row`: the serial to write
/// where one is inside the bound, and else the reset.
fn bound_problem(
    zone: &zone::Zone,
    row: Option<&WitnessRow>,
    scheme: zone::SerialScheme,
    now: i64,
) -> String {
    let id = zone.id();
    let apex = zone.apex();
    let (first, witness) = row.map_or((0, 0), |row| (row.first, row.serial));
    let next = scheme.next(witness, system_time(now));
    let next = match zone::is_inside_bound(next, first) {
        true => Some(next),
        false => Some(witness.wrapping_add(1)).filter(|one| zone::is_inside_bound(*one, first)),
    };
    match next {
        Some(next) => format!(
            "zone {id} serves serial {}, and {apex} served serial {witness}: a serial at or past \
             2^31 from its first serial {first} cannot serve. Write a serial ahead of {witness} \
             and less than 2^31 from {first}, such as {next}, in its SOA record",
            zone.soa().serial
        ),
        None => format!(
            "zone {id} has no serial left inside 2^31 from the first serial {first} of {apex}: the \
             serial witness holds serial {witness}. Stop the server, and run `tadoru zone \
             witness reset {apex}` to start its history again on purpose"
        ),
    }
}
