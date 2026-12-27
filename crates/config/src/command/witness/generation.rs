//! The serve gate of a generation.
//!
//! A generation judges each zone that it brings to serving with new content against the row of
//! its apex, inside its checks and before anything is staged. `Same` serves as it is built.
//! `Ahead` serves, and its row goes into one batch that the save writes after the stage and before
//! the flip. `MovePast` holds the zone stopped with a wait, which a `SerialMove` lifts. A candidate
//! at or past the bound refuses a change of the files, and stops the zone of a rollback or a
//! restore, which a serial never refuses.

use std::sync::Arc;

use dns_proto::Serial;
use state::{WitnessRow, WitnessWrite};
use zone::journal::Transaction;
use zone::{Judgment, MoveReason, WitnessStop, Witnessed};

use crate::generation::{FileSet, MoveRecord};

use super::super::rollback::SerialNote;
use super::super::{CommandError, ConfigManager, MovedSerial, Payload};
use super::gate::{
    BoundLine, CatalogMove, Wait, WaitKind, count_move, move_reason, reason_word, served_row,
    system_time, witnessed_of,
};
use super::{FreezeDoubt, Known, Stop, apex_of, hooks, witnessed};
use crate::command::journal::updates::{Append, Bound, GenerationReplay, Head, command_digest};
use crate::command::signing::leave::Unsigned;

/// What a generation does where the serial of a zone cannot serve or move, by its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Class {
    /// A change of the files, as a person or the API makes it: a refusal names the serial to write.
    Edit,
    /// A rollback or a restore, the way out of a bad revision: a serial never refuses it, and the
    /// zone stops instead.
    PutBack,
    /// A thaw or a checkpoint, whose file is bound to its journal, so neither moves a serial in
    /// the gate. A thaw chooses its serial past the row before its record binds it
    /// (`witness/thaw.rs`). A checkpoint writes the head of its journal into its file, and a zone
    /// whose head is behind its row waits for its `SerialMove`. A move is refused.
    JournalBound,
    /// A zone of a change of the files or of a thaw that does not change its files, such as a zone
    /// that the reconcile of a start meets beside an edit of `server.toml`. Nothing of it is
    /// refused and no text of it is written: it waits for its move or stops, as at a start.
    Bystander,
}

/// The class of `payload`, with every variant named, so a new payload says what it is.
pub(in crate::command) fn class_of(payload: &Payload) -> Class {
    match payload {
        Payload::ReplaceFile { .. }
        | Payload::CreateFile { .. }
        | Payload::ReplaceBytes { .. }
        | Payload::CreateBytes { .. }
        | Payload::DeleteFile { .. }
        | Payload::Set { .. }
        | Payload::Unset { .. }
        | Payload::Batch(_) => Class::Edit,
        // A primary that a convert makes meets the gate as a new zone of the API does.
        Payload::ConvertZone(_) => Class::Edit,
        // The applier lowers a sync of a catalog zone into a batch of the files of its members
        // before the gate reads it, so this names it for the `match` alone.
        Payload::CatalogSync { .. } => Class::Edit,
        Payload::Rollback { .. } | Payload::Adopt => Class::PutBack,
        Payload::Thaw { .. } | Payload::Checkpoint { .. } => Class::JournalBound,
        // None of these makes a revision, and `refuse_no_revision` turns each away before a
        // generation is built. A change of the files is the strict side.
        Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. } => Class::Edit,
    }
}

/// Whether a zone keeps the row it has with no judgment: its files are `unchanged`, and the
/// generation builds it as `zone` with the serial and the digest of `before`, the zone that the
/// live snapshot served. Unchanged files are no unchanged content: a zone that served from a head
/// of its journal can serve at its files, as a rollback that lists it can make it, so the pair of
/// the serial and the digest is compared, as the row keys them. The digest is read only where the
/// files and the serial are the same.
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
            let directory = std::path::Path::new(crate::ZONES_DIR).join(id.as_str());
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
#[derive(Debug, Default, Clone)]
pub(in crate::command) struct GenerationGate {
    /// The rows that the zones of the generation serve, one per apex.
    pub(in crate::command) writes: Vec<WitnessRow>,
    /// The zones that wait for their serial to move.
    pub(in crate::command) waits: Vec<(zone::ZoneId, Wait)>,
    /// The zones that a serial stops until the process ends, with the reason.
    pub(in crate::command) stops: Vec<(zone::ZoneId, String)>,
    /// The record of each serial that the generation moved in its text.
    pub(in crate::command) moves: Vec<MoveRecord>,
    /// The line of each such move, logged right before the flip.
    pub(in crate::command) lines: Vec<MovedLine>,
    /// Each catalog zone that its build moved past its row, logged once the rows are written.
    pub(in crate::command) catalogs: Vec<CatalogMove>,
    /// Every zone that the gate judged, moved or not.
    pub(in crate::command) judged: Vec<zone::ZoneId>,
    /// Each zone whose wait for its move ends, since the generation serves it.
    pub(in crate::command) ended: Vec<zone::ZoneId>,
    /// The line of each stop of `stops` at the bound.
    pub(in crate::command) bound: Vec<BoundLine>,
    /// Each zone that the generation read under an id that the process had not read, and the doubt
    /// of the freeze state of each in doubt, which the process keeps once it flips.
    pub(in crate::command) read: Vec<zone::ZoneId>,
    pub(in crate::command) doubts: Vec<(zone::ZoneId, FreezeDoubt)>,
    /// What each zone serves whose signing the generation ends. Its row moves with that end, and in
    /// no batch of the others.
    pub(in crate::command) unsigned: Vec<Unsigned>,
}

/// The warning that a generation moved the serial of a zone past the serial that it served.
#[derive(Debug, Clone)]
pub(in crate::command) struct MovedLine {
    zone: zone::ZoneId,
    apex: String,
    from: Serial,
    to: Serial,
    witness: Serial,
    reason: MoveReason,
    /// The text could not take the serial in place, so `records.zone` is the export of the zone.
    whole: bool,
}

impl MovedLine {
    /// Write the line to the log, as a warning.
    pub(in crate::command) fn log(&self) {
        if self.whole {
            tracing::warn!(
                zone = %self.zone,
                serial = self.to.value(),
                "the serve gate moved the serial of the zone and wrote its records.zone whole, \
                 because its text cannot take the new serial in place, as where an $INCLUDE line \
                 splits it or where it ends in a backslash that escapes nothing, so the layout of \
                 the file was not kept"
            );
        }
        tracing::warn!(
            zone = %self.zone,
            apex = %self.apex,
            from = self.from.value(),
            to = self.to.value(),
            witness = self.witness.value(),
            reason = reason_word(self.reason),
            "moved the serial of a zone past the serial it served"
        );
        count_move(self.reason);
    }
}

/// A `records.zone` with its serial moved: the zone that it reads as, its text, the digest of the
/// text that it replaced, and whether it is the export of the zone.
struct Moved {
    zone: zone::Zone,
    text: String,
    replaced: [u8; 32],
    whole: bool,
}

/// The size of the set of a generation, as its moves so far leave it: each move takes the size of
/// the text that it replaced off and adds the size of its own, so a move that shrinks a text leaves
/// room for a later one.
struct Grown {
    total: u64,
}

/// What the move of the serial of a zone in its text came to.
enum Text {
    Moved(Box<Moved>),
    /// The text cannot take the serial, for the reason, which a refusal and a stop name.
    Unmoved(String),
}

impl GenerationGate {
    /// Each serial that a rollback moved, as `notes` say, and each that this gate moved. Where both
    /// moved one zone, the move goes from the serial put back to the one of the gate.
    pub(in crate::command) fn moved_serials(&self, notes: &[SerialNote]) -> Vec<MovedSerial> {
        let mut moved: Vec<MovedSerial> = notes
            .iter()
            .filter_map(|note| match note {
                SerialNote::Moved { zone, from, to } => Some(MovedSerial {
                    zone: zone.clone(),
                    from: *from,
                    to: *to,
                }),
                _ => None,
            })
            .collect();
        for line in &self.lines {
            match moved.iter_mut().find(|moved| moved.zone == line.zone) {
                Some(moved) => moved.to = line.to,
                None => moved.push(MovedSerial {
                    zone: line.zone.clone(),
                    from: line.from,
                    to: line.to,
                }),
            }
        }
        moved
    }

    /// The stop of each zone that the gate holds, for the snapshot of the generation.
    pub(in crate::command) fn held(&self) -> Vec<(zone::ZoneId, Arc<str>)> {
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
pub(super) fn refused(manager: &ConfigManager, id: &zone::ZoneId, problem: String) -> CommandError {
    CommandError::Invalid(settings::ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::RECORDS),
        "serial",
        problem,
    ))
}

/// What [`crate::command::Locked::judge_generation`] judges a generation with.
struct Judging<'a> {
    payload: &'a Payload,
    snapshot: &'a settings::live::Snapshot,
    replay: &'a GenerationReplay,
    files: &'a FileSet,
    unchanged: &'a dyn Fn(&zone::ZoneId) -> bool,
    /// Each zone that a rollback stops, with the reason.
    put_back: &'a [(zone::ZoneId, String)],
    now: i64,
    /// Each zone that another stop of this process holds.
    held_back: Vec<zone::ZoneId>,
    fresh: Vec<(zone::ZoneId, FreezeDoubt)>,
    doubted: Vec<zone::ZoneId>,
    /// The zones whose signing the generation of this command ends and that stay at their names.
    unsigned: (&'a tadoru_core::CommandId, &'a [zone::ZoneId]),
    live: Option<Arc<settings::live::Snapshot>>,
}

impl crate::command::Locked<'_> {
    /// The serve gate of a generation of `payload`, on `snapshot` as the replay of its check
    /// built it, at the time `now` of the command. It judges each zone that the generation brings
    /// to serving with new content: a zone that `unchanged` does not count unchanged, or that the
    /// live snapshot does not serve at its id and apex. A zone that a stop, a wait or the seed holds
    /// is not judged. The waits and the stops go into `snapshot` as stops, so a dry run checks what
    /// the save publishes. Nothing is written.
    ///
    /// A command with the server stopped holds no witness. It judges each zone that `listed_anew`
    /// names and that serves its files, by a read of the witness: the start cannot move the serial of
    /// such a zone, because its journal can have no anchor. The start judges every other zone.
    ///
    /// # Errors
    ///
    /// The refusal of a change whose serial cannot serve: at or past 2^31 from the first serial of
    /// its apex, or with no serial left to move to. With the server stopped, a witness that does not
    /// read, where it has to judge a zone.
    pub(in crate::command) fn judge_generation(
        &self,
        payload: &Payload,
        (snapshot, replay): (&mut settings::live::Snapshot, &GenerationReplay),
        (files, unchanged): (&mut FileSet, &dyn Fn(&zone::ZoneId) -> bool),
        (put_back, unsigned): PutBackAndUnsigned<'_>,
        listed_anew: &dyn Fn(&zone::ZoneId) -> bool,
        now: i64,
    ) -> Result<GenerationGate, CommandError> {
        // Read before the lock of the witness, which no other lock is taken under.
        let mut held_back: Vec<zone::ZoneId> = self.zone_book().stopped_ids();
        held_back.extend(
            self.start_stops_of(&snapshot.zones)
                .into_iter()
                .map(|(id, _)| id),
        );
        // The zones whose freeze state is in doubt: those that this process holds, and each that
        // this generation brings under an id that the process had not read, with the doubt that its
        // reading found. The process keeps the reading of every such zone, turned off, stopped or
        // held back too, and with no witness held, so a zone turned on later keeps its doubt, and
        // the command applier knows the freeze state of the others.
        let fresh: Vec<(zone::ZoneId, FreezeDoubt)> = replay
            .fresh
            .iter()
            .filter_map(|(id, doubt)| doubt.clone().map(|doubt| (id.clone(), doubt)))
            .collect();
        let read: Vec<zone::ZoneId> = replay.fresh.iter().map(|(id, _)| id.clone()).collect();
        let doubted: Vec<zone::ZoneId> = snapshot
            .zones
            .iter()
            .map(|zone| zone.id().clone())
            .filter(|id| {
                self.freeze_doubt_of(id).is_some() || fresh.iter().any(|(fresh, _)| fresh == id)
            })
            .collect();
        let live = self.live.as_ref().map(|live| live.snapshot());
        let judging = Judging {
            payload,
            snapshot: &*snapshot,
            replay,
            files: &*files,
            unchanged,
            put_back,
            now,
            held_back,
            fresh,
            doubted,
            unsigned,
            live,
        };
        let mut gate = GenerationGate {
            read,
            doubts: judging.fresh.clone(),
            ..GenerationGate::default()
        };
        let witness = self.witness_lock();
        let mut texts: Vec<(std::path::PathBuf, String)> = Vec::new();
        let mut moved_zones: Vec<zone::Zone> = Vec::new();
        let moved = (&mut texts, &mut moved_zones);
        match witness.as_ref() {
            Some(held) => self.judge_against(held, &judging, &|_| true, &mut gate, moved)?,
            // A command with the server stopped. A frozen zone waits for its thaw, which chooses
            // its serial. A zone whose freeze is in doubt has no such thaw to come: its journal has
            // no anchor, so the command that settles it can only say that it is not frozen.
            None => {
                let asked = |id: &zone::ZoneId| {
                    listed_anew(id) && replay.serves_files_of(id) && replay.frozen_of(id).is_none()
                };
                let Some(held) = self.witness_for(&judging.snapshot.zones, &asked)? else {
                    return Ok(gate);
                };
                let judging = Judging {
                    fresh: Vec::new(),
                    doubted: Vec::new(),
                    ..judging
                };
                self.judge_against(&held, &judging, &asked, &mut gate, moved)?;
            }
        }
        drop(witness);
        for (path, text) in texts {
            let scope = super::super::scope_of(&path);
            files.insert(path, (text.into_bytes(), scope));
        }
        if !moved_zones.is_empty() {
            let zones = snapshot.zones.with_zones(moved_zones).map_err(|error| {
                CommandError::Invalid(settings::ConfigError::invalid(
                    &self.roots.config.path.join(crate::ZONES_DIR),
                    "zones",
                    format!("the zones with their serials moved break a rule of a set: {error}"),
                ))
            })?;
            snapshot.zones = Arc::new(zones);
        }
        let stops = gate.held();
        if !stops.is_empty() {
            snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        }
        Ok(gate)
    }

    /// The judgment of [`Self::judge_generation`] against the rows of `held`, of the zones that
    /// `asked` names. It fills `gate`, and `texts` and `moved_zones` with each text that a move
    /// changes and the zone that it reads as.
    fn judge_against(
        &self,
        held: &Known,
        judging: &Judging<'_>,
        asked: &dyn Fn(&zone::ZoneId) -> bool,
        gate: &mut GenerationGate,
        (texts, moved_zones): (&mut Vec<(std::path::PathBuf, String)>, &mut Vec<zone::Zone>),
    ) -> Result<(), CommandError> {
        let Judging {
            payload,
            snapshot,
            replay,
            files,
            unchanged,
            put_back,
            unsigned: _,
            now,
            ref held_back,
            ref fresh,
            ref doubted,
            ref live,
        } = *judging;
        let class = class_of(payload);
        let defaults = snapshot.server.zone_defaults().serial();
        let built = Arc::clone(&snapshot.zones);
        // The size of the set as the moves of this generation leave it, for the bound of the set.
        let mut grown = Grown {
            total: files
                .values()
                .map(|(bytes, _)| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                .fold(0, u64::saturating_add),
        };
        for zone in built.iter().filter(|zone| witnessed(zone)) {
            let id = zone.id();
            if !asked(id) {
                continue;
            }
            if judging.unsigned.1.contains(id) {
                let moved = (&mut *texts, &mut *moved_zones);
                self.judge_unsigned((held, judging), zone, (gate, &mut grown), moved)?;
                continue;
            }
            // A copy of a secondary that the generation keeps was judged at its load or at the
            // start, as a copy is, and its serial is its primary's, so no move is judged for it.
            if zone.stopped().is_some()
                || held_back.contains(id)
                || snapshot.secondaries.contains(id)
            {
                continue;
            }
            // A zone that waits for its move is judged where the generation serves the text that it
            // stages for it, changed or turned on: where that serves, the wait ends. A zone that
            // waits frozen is judged by its own thaw, which chose its serial past the row, so the
            // wait ends with it. A wait for an owed result or a restart stays. A zone that the
            // rollback stops is judged whatever its wait for a move, so a stronger stop of the gate
            // wins over the rollback's. A wait for a thaw, an owed result or a restart keeps its
            // own way out, which a restart does not change.
            let put = put_back
                .iter()
                .find(|(stopped, _)| stopped == id)
                .map(|(_, reason)| reason);
            let waiting = match held.waits.get(id) {
                None => false,
                Some(wait)
                    if put.is_some()
                        && matches!(
                            wait.kind,
                            WaitKind::Move | WaitKind::Refused | WaitKind::Off
                        ) =>
                {
                    true
                }
                Some(wait) => {
                    let ends = match wait.kind {
                        WaitKind::Move | WaitKind::Refused => !unchanged(id),
                        WaitKind::Off => true,
                        WaitKind::Frozen => {
                            matches!(payload, Payload::Thaw { zone, .. } if zone == id)
                        }
                        WaitKind::Owed { .. } | WaitKind::Failed => false,
                    };
                    if !ends || !replay.serves_files_of(id) {
                        continue;
                    }
                    true
                }
            };
            let apex = apex_of(zone);
            let row = held.rows.get(&apex);
            // A zone whose freeze state is not certain is stopped through every generation, and
            // is not judged. One that this generation brings under a fresh id stops here,
            // and the process keeps its doubt once the generation flips.
            if let Some((_, doubt)) = fresh.iter().find(|(fresh, _)| fresh == id) {
                gate.stops.push((id.clone(), doubt.reason(id)));
                continue;
            }
            // A zone with a signing policy serves the serial of its signed form, and no zone of
            // this set has the form yet.
            if zone.overrides().signing().is_some()
                || held.past_bound.contains_key(&apex)
                || matches!(
                    held.stop_of(zone),
                    Some(Stop::Lasting(_) | Stop::Spent(_) | Stop::Signing(_))
                )
                || (held.seed_owed && row.is_none())
                || doubted.contains(id)
            {
                continue;
            }
            // A zone that served on with the same files, at the same serial and with the same
            // content, keeps the row it has.
            let before = live.as_ref().and_then(|live| {
                live.zones.iter().find(|before| {
                    before.origin() == zone::Origin::Operator
                        && before.id() == id
                        && before.enabled()
                        && before.stopped().is_none()
                        && apex_of(before) == apex
                })
            });
            if !waiting && put.is_none() && keeps_its_row(unchanged(id), before, zone) {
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
            gate.judged.push(id.clone());
            let scheme = zone.overrides().serial().unwrap_or(defaults);
            let freeze = replay.frozen_of(id);
            let frozen = freeze.is_some();
            // A frozen zone that this generation makes or brings back, as over a kept journal that
            // ends in a freeze, needs a thaw from its head H to move past its row in one step. A
            // zone that served frozen keeps its files until its thaw, so the gate meets it only
            // where the generation makes it or brings it back, and every write of its row since
            // held its bound. A row behind H needs nothing of the thaw: any serial ahead of H is
            // ahead of it.
            if let (Some(freeze), Some(row)) = (freeze, row)
                && !freeze.serial.is_ahead_of(row.serial)
                && !zone::thaws_past(freeze.serial, row.serial)
            {
                // Where W plus 1 passes the bound from F, the history has no room for the move of
                // the start, so the reset comes after the zone is made and before the thaw: a reset
                // before the zone exists would delete the row.
                let way = match zone::is_inside_bound(row.serial.plus(1), row.first) {
                    true => format!(
                        "Make the zone under another id, which has no journal yet. Or make it \
                         with the server stopped, run `tadoru zone thaw {id} --serial-bump` with \
                         the server still stopped, and start the server"
                    ),
                    false => format!(
                        "No serial past {} has room inside 2^31 from the first serial {}. Make \
                         the zone with the server stopped, run `tadoru zone witness reset {}`, \
                         then `tadoru zone thaw {id} --serial-bump`, still with the server \
                         stopped, and start the server",
                        row.serial,
                        row.first,
                        zone.apex()
                    ),
                };
                let problem = format!(
                    "zone {id} is frozen at serial {} by the journal that it is made over, and {} \
                     served serial {}, too far past it for a thaw to move past it in one step. \
                     {way}",
                    freeze.serial,
                    zone.apex(),
                    row.serial
                );
                match class {
                    Class::PutBack | Class::Bystander => {
                        gate.stops
                            .push((id.clone(), format!("{}: {problem}", super::STOP_WAITS)));
                        continue;
                    }
                    Class::Edit | Class::JournalBound => return Err(refused(self, id, problem)),
                }
            }
            let judged = Witnessed::judge(
                row.and_then(witnessed_of).as_ref(),
                held.lost,
                (zone.soa().serial, zone.digest()),
                scheme,
                system_time(now),
            );
            // A rollback that could not choose a serial stops its zone, where the judgment gives
            // no stop of its own: the bound and the frozen bound have their own ways out.
            if let Some(reason) = put
                && !matches!(judged, Judgment::Stop(_))
            {
                gate.stops.push((id.clone(), reason.clone()));
                continue;
            }
            // The wait of a zone that this judgment serves, moved or not, ends with it.
            let serves = match &judged {
                Judgment::Same | Judgment::Ahead => true,
                Judgment::MovePast { .. } => !frozen && replay.serves_files_of(id),
                Judgment::Stop(_) => true,
            };
            if waiting && serves {
                gate.ended.push(id.clone());
            }
            match judged {
                Judgment::Same => {}
                Judgment::Ahead => {
                    gate.catalogs
                        .extend(CatalogMove::of(zone, row, &snapshot.catalogs));
                    gate.writes.push(served_row(zone, row, now));
                }
                Judgment::MovePast { to, reason } => {
                    // A checkpoint writes the zone that serves into its files, and changes no
                    // content. Where the row lies ahead of that zone, as a write of a journal
                    // writer that committed and failed leaves it, nothing served the serial of the
                    // row, so the row stays ahead and the checkpoint lands.
                    if matches!(payload, Payload::Checkpoint { .. })
                        && reason == MoveReason::Behind
                        && before.is_some_and(|before| {
                            before.soa().serial == zone.soa().serial
                                && before.digest() == zone.digest()
                        })
                    {
                        continue;
                    }
                    let witness = row.map_or(zone.soa().serial, |row| row.serial);
                    // A thaw and a checkpoint keep their file bound to their journal, so neither
                    // moves a serial here. A thaw chooses its serial before its record
                    // (`witness/thaw.rs`), so a move here is a thaw that another path sent.
                    if class == Class::JournalBound {
                        let problem = match payload {
                            Payload::Checkpoint { .. } => format!(
                                "the checkpoint of zone {id} would serve serial {}, and {} \
                                 served serial {witness}: a checkpoint cannot move a serial, so it \
                                 writes nothing",
                                zone.soa().serial,
                                zone.apex()
                            ),
                            _ => format!(
                                "zone {id} would serve serial {}, and {} served serial \
                                 {witness}: the serial of the thaw does not move past it. Write \
                                 a serial ahead of {witness}, such as {to}, in its records.zone, \
                                 and thaw it again with `tadoru zone thaw {id}`, or thaw it with \
                                 `tadoru zone thaw {id} --serial-bump`",
                                zone.soa().serial,
                                zone.apex()
                            ),
                        };
                        return Err(refused(self, id, problem));
                    }
                    // Only a zone that the replay serves at its files moves in its text: its
                    // candidate is that text. A bystander keeps its text, and waits for a
                    // `SerialMove`.
                    let movable = !frozen
                        && replay.serves_files_of(id)
                        && matches!(class, Class::Edit | Class::PutBack);
                    let moved = match movable {
                        true => Some(self.moved_text(files, zone, to, class, &mut grown)?),
                        false => None,
                    };
                    if let Some(Text::Unmoved(why)) = moved {
                        let problem = format!(
                            "the records of zone {id} at serial {} are not the records that {} \
                             served at serial {witness}, and {why}",
                            zone.soa().serial,
                            zone.apex()
                        );
                        match class {
                            Class::PutBack | Class::Bystander => {
                                gate.stops.push((
                                    id.clone(),
                                    format!("{}: {problem}", super::STOP_WAITS),
                                ));
                                continue;
                            }
                            Class::Edit | Class::JournalBound => {
                                return Err(refused(self, id, problem));
                            }
                        }
                    }
                    if let Some(Text::Moved(boxed)) = moved {
                        let Moved {
                            zone: moved,
                            text,
                            replaced,
                            whole,
                        } = *boxed;
                        gate.writes.push(served_row(&moved, row, now));
                        gate.moves.push(MoveRecord {
                            zone: id.as_str().to_owned(),
                            serial_before: zone.soa().serial,
                            serial_after: to,
                            replaced,
                        });
                        gate.lines.push(MovedLine {
                            zone: id.clone(),
                            apex: zone.apex().to_string(),
                            from: zone.soa().serial,
                            to,
                            witness,
                            reason,
                            whole,
                        });
                        texts.push((records_path(id), text));
                        moved_zones.push(moved);
                        continue;
                    }
                    // A zone that waits already keeps its wait.
                    if waiting {
                        continue;
                    }
                    let wait = Wait {
                        kind: match frozen {
                            true => WaitKind::Frozen,
                            false => WaitKind::Move,
                        },
                        reason: move_reason(zone, witness, frozen),
                        zones: Arc::clone(&built),
                        head: None,
                        revision: snapshot.revision.value(),
                        replayed: None,
                    };
                    gate.waits.push((id.clone(), wait));
                }
                Judgment::Stop(stop) => {
                    let reason = held.stop_text(zone, row, stop);
                    match (class, stop) {
                        (Class::PutBack | Class::Bystander, _) => {
                            gate.stops.push((id.clone(), reason));
                            if stop == WitnessStop::Bound {
                                gate.bound.push(BoundLine::of(zone, row));
                            }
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
        Ok(())
    }
}

/// Each zone that a rollback stops, with the reason, and then the zones whose signing the command ends.
pub(in crate::command) type PutBackAndUnsigned<'a> = (
    &'a [(zone::ZoneId, String)],
    (&'a tadoru_core::CommandId, &'a [zone::ZoneId]),
);

impl crate::command::Locked<'_> {
    /// Judge what `zone` serves once its signing ended, against the row of its apex, which has the
    /// serial of its signed version. The serial moves in its text, or with transactions that go into
    /// its journal once the change is decided and made.
    ///
    /// # Errors
    ///
    /// The refusal of a zone with no records, or with no serial to move to.
    fn judge_unsigned(
        &self,
        (held, judging): (&Known, &Judging<'_>),
        zone: &zone::Zone,
        (gate, grown): (&mut GenerationGate, &mut Grown),
        (texts, moved_zones): (&mut Vec<(std::path::PathBuf, String)>, &mut Vec<zone::Zone>),
    ) -> Result<(), CommandError> {
        let id = zone.id();
        let stays = |problem: String| {
            let problem = format!("zone {id} keeps its signature, because {problem}");
            refused(self, id, problem)
        };
        if let Some(reason) = zone.explicit_stop() {
            return Err(stays(format!("its records are not known: {reason}")));
        }
        let in_doubt = judging.held_back.contains(id) || judging.doubted.contains(id);
        if in_doubt || matches!(self.head(id), Some(Head::Unsettled { .. })) {
            let problem = "this server stopped it, and its records or its freeze are not certain. \
                           Start the server again";
            return Err(stays(String::from(problem)));
        }
        let row = held.rows.get(&apex_of(zone));
        let defaults = judging.snapshot.server.zone_defaults().serial();
        let scheme = zone.overrides().serial().unwrap_or(defaults);
        let judged = Witnessed::judge(
            row.and_then(witnessed_of).as_ref(),
            held.lost,
            (zone.soa().serial, zone.digest()),
            scheme,
            system_time(judging.now),
        );
        let mut added = None;
        let moved = match judged {
            Judgment::Same | Judgment::Ahead => None,
            Judgment::Stop(WitnessStop::Bound) => {
                return Err(refused(
                    self,
                    id,
                    bound_problem(zone, row, scheme, judging.now),
                ));
            }
            Judgment::Stop(stop) => return Err(stays(held.stop_text(zone, row, stop))),
            Judgment::MovePast { to, reason } if judging.replay.serves_files_of(id) => {
                let class = match class_of(judging.payload) {
                    Class::PutBack => Class::PutBack,
                    Class::Edit | Class::JournalBound | Class::Bystander => Class::Edit,
                };
                let text = self.moved_text(judging.files, zone, to, class, grown)?;
                let moved = match text {
                    Text::Moved(moved) => *moved,
                    Text::Unmoved(why) => return Err(stays(why)),
                };
                gate.moves.push(MoveRecord {
                    zone: id.as_str().to_owned(),
                    serial_before: zone.soa().serial,
                    serial_after: to,
                    replaced: moved.replaced,
                });
                gate.lines.push(MovedLine {
                    zone: id.clone(),
                    apex: zone.apex().to_string(),
                    from: zone.soa().serial,
                    to,
                    witness: row.map_or(zone.soa().serial, |row| row.serial),
                    reason,
                    whole: moved.whole,
                });
                texts.push((records_path(id), moved.text));
                Some(moved.zone)
            }
            Judgment::MovePast { to, .. } => {
                let (moved, frames) = self.moved_by_frames(judging, zone, to).map_err(stays)?;
                added = Some(frames);
                Some(moved)
            }
        };
        let serves = moved.as_ref().unwrap_or(zone);
        gate.judged.push(id.clone());
        if held.waits.contains_key(id) {
            gate.ended.push(id.clone());
        }
        gate.unsigned.push(Unsigned {
            zone: id.clone(),
            row: unsigned_row(serves),
            source: serves.source_digest().octets(),
            added,
        });
        moved_zones.extend(moved);
        Ok(())
    }

    /// `zone` at the serial `to`, with the transactions that bring its journal there, and the end of
    /// the journal after them. Nothing is written.
    ///
    /// # Errors
    ///
    /// Why its journal does not take them.
    fn moved_by_frames(
        &self,
        judging: &Judging<'_>,
        zone: &zone::Zone,
        to: Serial,
    ) -> Result<(zone::Zone, (state::Frames, state::JournalEnd)), String> {
        let Some(live) = &judging.live else {
            return Err(String::from("no server runs on this configuration"));
        };
        let bound = self.bound(zone.id(), live.revision.value());
        let Bound::Journal(journal) = bound.map_err(|failure| failure.to_string())? else {
            return Err(String::from("its journal is not there"));
        };
        let digest = command_digest(judging.unsigned.0);
        moved_by(zone, to, journal.id(), |steps| {
            let encoded = journal.encode_steps(digest, steps, judging.now);
            let (transactions, encoded) =
                encoded.map_err(|(Append::Refused(reason) | Append::Io { reason, .. })| {
                    format!("its journal does not take another serial: {reason}")
                })?;
            Ok((transactions, encoded.octets().to_vec(), encoded.last()))
        })
    }

    /// What `zone` serves once its signing ended by `command`, where its journal ends in `end` and
    /// holds other transactions than the change made for it. `scheme` is the one of a zone that names
    /// none. Nothing is written.
    ///
    /// # Errors
    ///
    /// Why it serves nothing: it has no serial left, or its serial has to move after a freeze.
    pub(in crate::command) fn unsigned_after(
        &self,
        command: &tadoru_core::CommandId,
        (zone, end): (&zone::Zone, state::JournalEnd),
        scheme: zone::SerialScheme,
        now: i64,
    ) -> Result<state::NewSource, String> {
        let witness = self.witness_lock();
        let Some(held) = witness.as_ref() else {
            return Err(String::from("the serial witness is not open"));
        };
        let row = held.rows.get(&apex_of(zone));
        let judged = Witnessed::judge(
            row.and_then(witnessed_of).as_ref(),
            held.lost,
            (zone.soa().serial, zone.digest()),
            zone.overrides().serial().unwrap_or(scheme),
            system_time(now),
        );
        let (moved, frames, end) = match judged {
            Judgment::Same | Judgment::Ahead => (None, None, end),
            Judgment::Stop(stop) => return Err(held.stop_text(zone, row, stop)),
            Judgment::MovePast { .. } if zone.frozen().is_some() => {
                return Err(String::from(
                    "its journal ends in a freeze, and its serial has to move",
                ));
            }
            Judgment::MovePast { to, .. } => {
                let digest = command_digest(command);
                let encode = |steps: &[zone::MoveStep]| {
                    let time = u64::try_from(now).unwrap_or(0);
                    frames_after(end.sequence, (digest, time), steps)
                };
                let (moved, (frames, end)) = moved_by(zone, to, end.journal, encode)?;
                (Some(moved), Some(frames), end)
            }
        };
        let serves = moved.as_ref().unwrap_or(zone);
        Ok(state::NewSource {
            row: unsigned_row(serves),
            source: serves.source_digest().octets(),
            frames,
            end,
        })
    }

    /// The serve gate of the zones `taken` of `snapshot`, each at a name that another zone left with
    /// this generation: right after the end of its signing, and before the set of the generation is
    /// published. Such a zone waits or stops as at a start, because its generation runs already.
    pub(in crate::command) fn judge_taken(
        &self,
        snapshot: &settings::live::Snapshot,
        replay: &GenerationReplay,
        (command, taken): (&tadoru_core::CommandId, &[zone::ZoneId]),
        now: i64,
    ) -> Result<GenerationGate, CommandError> {
        let mut gate = GenerationGate::default();
        let witness = self.witness_lock();
        let Some(held) = witness.as_ref() else {
            return Ok(gate);
        };
        let files = FileSet::new();
        let judging = Judging {
            payload: &Payload::Batch(Vec::new()),
            snapshot,
            replay,
            files: &files,
            unchanged: &|_| false,
            put_back: &[],
            now,
            held_back: self.zone_book().stopped_ids(),
            fresh: Vec::new(),
            doubted: Vec::new(),
            unsigned: (command, &[]),
            live: None,
        };
        let asked = |id: &zone::ZoneId| taken.contains(id);
        let moved = (&mut Vec::new(), &mut Vec::new());
        self.judge_against(held, &judging, &asked, &mut gate, moved)?;
        Ok(gate)
    }
}

impl ConfigManager {
    /// The `records.zone` of `zone` in `files` with its serial moved to `to` and nothing else
    /// changed (`thaw::serial_moved`), with the zone that it reads as. For a rollback and a
    /// restore, a text that cannot take the serial in place is the export of the zone with the
    /// moved serial (`rollback::moved_text`), as a rollback writes it. Else the reason that the
    /// text cannot take it, with the way out: in place, inside the bound of a file, or inside the
    /// bound of the set, which `grown` counts over the moves of the generation.
    fn moved_text(
        &self,
        files: &FileSet,
        zone: &zone::Zone,
        to: Serial,
        class: Class,
        grown: &mut Grown,
    ) -> Result<Text, CommandError> {
        let root = &self.roots.config.path;
        let id = zone.id();
        let path = records_path(id);
        let in_place = || unmoved_why(Unmovable::InPlace, to);
        let Some((bytes, _)) = files.get(&path) else {
            return Ok(Text::Unmoved(in_place()));
        };
        let before = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let replaced = <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(bytes));
        let parts =
            settings::zones::parts_in_set(root, files, id).map_err(CommandError::Invalid)?;
        let (text, whole) = match class {
            Class::PutBack => match super::super::rollback::moved_text(root, id, &parts, to) {
                Some(settings::zones::Rewritten::Kept(text)) => (text, false),
                Some(settings::zones::Rewritten::Whole(text)) => (text, true),
                None => return Ok(Text::Unmoved(in_place())),
            },
            Class::Edit | Class::JournalBound | Class::Bystander => {
                let (read, document) = settings::zones::document_quietly(root, id, &parts)
                    .map_err(CommandError::Invalid)?;
                match super::super::zone_files::thaw::serial_moved(&read, &document, to) {
                    Ok(Some(text)) => (text, false),
                    Ok(None) | Err(zone::Rewrite::Canonical) => {
                        return Ok(Text::Unmoved(in_place()));
                    }
                }
            }
        };
        let size = u64::try_from(text.len()).unwrap_or(u64::MAX);
        // The bounds that a moved text must fit: of a file, and of the set. A test lowers them.
        let bound = hooks::lowered_file_bound().unwrap_or_else(|| settings::max_bytes_of(&path));
        if size > bound {
            return Ok(Text::Unmoved(unmoved_why(Unmovable::File(bound), to)));
        }
        let after = grown.total.saturating_sub(before).saturating_add(size);
        let total = hooks::lowered_total_bound().unwrap_or(crate::command::MAX_TOTAL_BYTES);
        if after > total {
            return Ok(Text::Unmoved(unmoved_why(Unmovable::Set(total), to)));
        }
        let mut moved = parts.clone();
        moved.records = Some(std::borrow::Cow::Owned(text.clone()));
        let moved =
            settings::zones::one_quietly(root, id, &moved).map_err(CommandError::Invalid)?;
        // The text reads as the zone with its serial moved alone, or nothing moves.
        if moved.soa().serial != to || moved.holds().count() != zone.holds().count() {
            return Ok(Text::Unmoved(in_place()));
        }
        grown.total = after;
        Ok(Text::Moved(Box::new(Moved {
            zone: moved,
            text,
            replaced,
            whole,
        })))
    }
}

impl crate::command::Locked<'_> {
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
        let Err(error) = held.store.record_long(&writes) else {
            held.take_written(&gate.writes);
            gate.catalogs.iter().for_each(CatalogMove::log);
            return Ok(());
        };
        let refusal = CommandError::Storage(state::StoreError::Failed {
            operation: "writing the serial witness of the zones of a generation",
            problem: error.to_string(),
        });
        if let Err(read) = held.reload() {
            drop(witness);
            let reason = super::unread_reason(&read);
            for id in gate
                .writes
                .iter()
                .filter_map(|row| row.zone_id.as_deref())
                .filter_map(|id| zone::ZoneId::new(id).ok())
            {
                self.stop_zone(&id, &reason);
            }
        }
        Err(refusal)
    }
}

impl crate::command::Locked<'_> {
    /// Hold the waits and the stops of `gate` once its generation flipped, before the stops of
    /// the process are kept on its snapshot. Each gets its log line.
    pub(in crate::command) fn hold_generation_gate(&self, gate: GenerationGate) {
        // The doubt of each zone that the generation brings under a fresh id, which logs its own
        // line, and lasts as the doubts of the start do.
        self.note_freeze_doubts(gate.read.iter().cloned(), gate.doubts.clone());
        for (id, reason) in &gate.stops {
            match gate.bound.iter().find(|line| line.zone == *id) {
                Some(line) => line.log(),
                None if gate.doubts.iter().any(|(doubted, _)| doubted == id) => {}
                None => tracing::error!(
                    zone = %id,
                    %reason,
                    "a zone serves nothing: its serial cannot move past the serial it served"
                ),
            }
            // A stop that the process holds already keeps its reason, and its way out.
            self.zone_book().stop_first(id, &Arc::from(reason.as_str()));
        }
        self.end_waits(&gate.ended);
        if let Some(held) = self.witness_lock().as_mut() {
            for (id, wait) in gate.waits {
                tracing::info!(zone = %id, reason = %wait.reason, "a zone waits for the serial witness");
                held.waits.insert(id, wait);
            }
        }
    }

    /// Drop the wait of each zone of `ids`, which the generation that comes next serves.
    pub(in crate::command) fn end_waits<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a zone::ZoneId>,
    ) {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return;
        };
        for id in ids {
            if held.waits.remove(id).is_some() {
                tracing::info!(zone = %id, "a generation serves a zone that waited for the serial witness");
            }
        }
    }
}

/// Why the text of a zone cannot take a moved serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Unmovable {
    /// The text cannot take a new serial in place.
    InPlace,
    /// The text with the new serial passes the bound of a file, in octets.
    File(u64),
    /// The set with the new text passes its bound, in octets.
    Set(u64),
}

/// The words of `why` for the serial `to`, with the way out, as the refusal of an edit and the
/// stop of a rollback name them.
pub(in crate::command) fn unmoved_why(why: Unmovable, to: Serial) -> String {
    match why {
        Unmovable::InPlace => format!(
            "its records.zone cannot take a new serial in place, as where an $INCLUDE line \
             splits it or where it ends in a backslash that escapes nothing. Write serial {to} \
             in its SOA record"
        ),
        Unmovable::File(bound) => format!(
            "with serial {to} its records.zone passes the bound of {bound} octets of a file. \
             Make the file smaller, then write serial {to} in its SOA record"
        ),
        Unmovable::Set(total) => format!(
            "with serial {to} the configuration passes the bound of {total} octets in total. \
             Make it smaller, then write serial {to} in the SOA record of the zone"
        ),
    }
}

/// The path of the `records.zone` of zone `id` in a file set.
fn records_path(id: &zone::ZoneId) -> std::path::PathBuf {
    std::path::Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::RECORDS)
}

/// The row of `zone`, which serves with no signature.
fn unsigned_row(zone: &zone::Zone) -> state::NewRow {
    state::NewRow {
        serial: zone.soa().serial,
        digest: zone.digest().octets(),
        digest_version: zone::ContentDigest::VERSION,
        expire: zone.soa().expire,
    }
}

/// Transactions with their octets, and the sequence and the checksum of the last one.
type Encoded = (Vec<Transaction>, Vec<u8>, Option<(u64, [u8; 32])>);

/// The transactions of `steps` after the one at `sequence`, by the command of `digest` at `time`.
fn frames_after(
    mut sequence: u64,
    (digest, time): ([u8; 16], u64),
    steps: &[zone::MoveStep],
) -> Result<Encoded, String> {
    let (mut transactions, mut octets, mut last) = (Vec::new(), Vec::new(), None);
    for step in steps {
        sequence = sequence.saturating_add(1);
        let serials = (step.before, step.after);
        let made = Transaction::change(sequence, serials, time, digest, &step.change);
        let made = made.map_err(|error| error.to_string())?;
        let checksum = made.write(&mut octets);
        last = Some((sequence, checksum.map_err(|error| error.to_string())?));
        transactions.push(made);
    }
    Ok((transactions, octets, last))
}

/// `zone` at the serial `to`, with the transactions of `encode` that bring its journal `journal` there,
/// and the end of the journal after them.
fn moved_by(
    zone: &zone::Zone,
    to: Serial,
    journal: [u8; 16],
    encode: impl FnOnce(&[zone::MoveStep]) -> Result<Encoded, String>,
) -> Result<(zone::Zone, (state::Frames, state::JournalEnd)), String> {
    let none = || format!("no transaction brings its journal to serial {to}");
    let plan = zone::MovePlan::new(zone.soa().serial, to).ok_or_else(none)?;
    let (transactions, octets, last) = encode(&zone.serial_steps(&plan))?;
    let mut moved = zone.clone();
    for transaction in &transactions {
        moved = moved
            .replay(transaction)
            .map_err(|error| error.to_string())?;
    }
    let (Some(first), Some((sequence, checksum))) = (transactions.first(), last) else {
        return Err(none());
    };
    let frames = state::Frames {
        journal,
        first_sequence: first.sequence,
        what: state::FramesOf::Octets(octets),
    };
    let end = state::JournalEnd {
        journal,
        sequence,
        checksum,
    };
    Ok((moved, (frames, end)))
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
    let (first, witness) = row.map_or((Serial::new(0), Serial::new(0)), |row| {
        (row.first, row.serial)
    });
    let next = scheme.next(witness, system_time(now));
    let next = match zone::is_inside_bound(next, first) {
        true => Some(next),
        false => Some(witness.plus(1)).filter(|one| zone::is_inside_bound(*one, first)),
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
