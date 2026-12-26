//! The serve gate.
//!
//! Every move of a zone from not serving to serving judges its candidate serial and digest against
//! the row of its apex first. `Same` serves. `Ahead` serves once its row is written. `MovePast`
//! leaves the zone stopped with a wait, which a `SerialMove` lifts. A candidate past the bound
//! stops the zone. This module holds the judgment of the start and the waits; the move itself is
//! in `serial_move.rs`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::{WitnessRow, WitnessState, WitnessWrite};
use tadoru_core::CommandId;
use zone::{ContentDigest, Judgment, MoveReason, RowState, WitnessStop, Witnessed};

use super::super::{CommandError, ConfigManager};
use super::way_out::{PrintedCommand, StoppedAt, reset_way};
use super::{
    Held, Known, STOP_BOUND, STOP_FENCED, STOP_HISTORY_LOST, STOP_WAITS, apex_of, witnessed,
};
use crate::command::journal::updates::Head;
use crate::command::signing::guard::{Candidate, Protected};

/// Why a zone waits for the witness before it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum WaitKind {
    /// Its serial moves past its row by a `SerialMove`, which the queue runs.
    Move,
    /// It is frozen, and a freeze holds every writer: `tadoru zone thaw --serial-bump` moves it
    /// in the frame of the thaw, whose generation ends the wait. No move is queued.
    Frozen,
    /// Its move waits for the result of a change of records that the zone owes, the command where
    /// it is known. The settle of that result wakes it.
    Owed { command: Option<CommandId> },
    /// The zone is turned off, so the queue does no work for it. A generation that turns it on
    /// makes the wait `Move` again.
    Off,
    /// The move was refused before any write of its source, by a check that a change of the
    /// configuration can pass: the room, the checks across the zones, a candidate that does not
    /// replay. A generation makes the wait `Move` again.
    Refused,
    /// A write whose outcome is not clear failed: the row of the ledger, the first journal, or the
    /// row of the witness. It waits for a restart, so a store that refuses is not tried in a loop.
    Failed,
}

/// A zone that the serve gate holds stopped until its serial moves past its row.
#[derive(Debug, Clone)]
pub(in crate::command) struct Wait {
    pub(in crate::command) kind: WaitKind,
    /// The reason that the zone publishes as its stop.
    pub(in crate::command) reason: Arc<str>,
    /// The zones as the replay or the generation built them, before any stop took their records:
    /// the candidate of the wait is the zone of its id there, which the move moves.
    pub(in crate::command) zones: Arc<zone::Zones>,
    /// The head of the zone when the candidate was built, `None` for a zone with no journal or
    /// where a generation built it, whose head comes with its publish.
    pub(in crate::command) head: Option<Head>,
    /// The revision that ran when the candidate was built.
    pub(in crate::command) revision: u64,
    /// The head that the replay of the last generation gave the zone, where its head stayed
    /// `Unsettled` through it because the zone owed the result of a change of records. Once that
    /// result settles, the head comes back from it where everything agrees. A change of
    /// the kind of the wait keeps it.
    pub(in crate::command) replayed: Option<Head>,
}

/// What the gate of the start judged, before anything is written: the rows of `Ahead`, the waits
/// and the stops of the bound. [`ConfigManager::commit_start_gate`] writes the rows and holds the
/// waits once the checks of the start pass.
#[derive(Debug, Default)]
pub(in crate::command) struct StartGate {
    writes: Vec<WitnessRow>,
    waits: Vec<(zone::ZoneId, Wait)>,
    /// The zones that a candidate past the bound stops, with the reason, for as long as the
    /// process runs, as the other stops of the start.
    pub(in crate::command) stops: Vec<(zone::ZoneId, String)>,
    /// The line of each stop of `stops` at the bound.
    bound: Vec<BoundLine>,
    /// Each catalog zone that its build moved past its row, logged once its row is written.
    catalogs: Vec<CatalogMove>,
}

/// A catalog zone whose build moved its serial past the serial of its row, as its records are not
/// the records of the row. The gate judges it ahead of the row, and logs the line once the row is
/// written. It is no mistake of an operator, so the line is no warning and no count of
/// [`crate::telemetry::SERIAL_MOVES`].
#[derive(Debug, Clone)]
pub(in crate::command) struct CatalogMove {
    zone: zone::ZoneId,
    apex: String,
    from: Serial,
    to: Serial,
}

impl CatalogMove {
    /// The move of `zone`, which the gate judged ahead of its row `row`, where it is a catalog zone
    /// of `catalogs` and the row stands. A catalog zone builds at the serial of its row or past it,
    /// so one ahead of a row moved.
    pub(in crate::command) fn of(
        zone: &zone::Zone,
        row: Option<&WitnessRow>,
        catalogs: &std::collections::HashSet<zone::ZoneId>,
    ) -> Option<Self> {
        let row = row.filter(|_| catalogs.contains(zone.id()))?;
        Some(Self {
            zone: zone.id().clone(),
            apex: zone.apex().to_string(),
            from: row.serial,
            to: zone.soa().serial,
        })
    }

    /// The move of the catalog zone `zone` at `apex` that a decision made.
    pub(in crate::command) fn made(
        zone: zone::ZoneId,
        apex: String,
        (from, to): (Serial, Serial),
    ) -> Self {
        Self {
            zone,
            apex,
            from,
            to,
        }
    }

    /// Write the line to the log.
    pub(in crate::command) fn log(&self) {
        tracing::info!(
            zone = %self.zone,
            apex = %self.apex,
            from = self.from.value(),
            to = self.to.value(),
            "a catalog zone moved its serial past the serial it served, as its records changed"
        );
    }
}

impl Wait {
    /// The candidate of the wait of zone `id`: its zone as it was built, not stopped.
    pub(in crate::command) fn candidate(&self, id: &zone::ZoneId) -> Option<&zone::Zone> {
        self.zones
            .iter()
            .find(|zone| zone.id() == id && zone.stopped().is_none())
    }
}

impl StartGate {
    /// The stop of each zone that waits, with its reason, for the snapshot of the start.
    pub(in crate::command) fn waits(&self) -> Vec<(zone::ZoneId, Arc<str>)> {
        self.waits
            .iter()
            .map(|(id, wait)| (id.clone(), Arc::clone(&wait.reason)))
            .collect()
    }

    /// Whether the gate changes what the start publishes.
    pub(in crate::command) fn changes_the_publish(&self) -> bool {
        !self.waits.is_empty() || !self.stops.is_empty()
    }
}

/// The row of the witness of `row` as the judgment of `zone` reads it, or `None` for a row that
/// holds no history the judgment can take. A row past the bound never comes here: the store
/// gives it apart, and it stops its zone.
pub(in crate::command) fn witnessed_of(row: &WitnessRow) -> Option<Witnessed> {
    let state = match row.state {
        WitnessState::Served => RowState::Served,
        WitnessState::Fenced => RowState::Fenced,
    };
    Witnessed::new(
        row.first,
        row.serial,
        row.digest.map(ContentDigest::new),
        row.digest_version,
        state,
    )
    .ok()
}

/// The time `now`, in seconds since 1970, as the serial schemes read it.
pub(in crate::command) fn system_time(now: i64) -> SystemTime {
    u64::try_from(now)
        .ok()
        .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Count a move of the serial of a zone past the serial witness for `reason`, in
/// [`crate::telemetry::SERIAL_MOVES`]. Each line `moved the serial of a zone past the serial it
/// served` comes with it.
pub(in crate::command) fn count_move(reason: MoveReason) {
    metrics::counter!(
        crate::telemetry::SERIAL_MOVES,
        settings::telemetry::REASON => reason_word(reason)
    )
    .increment(1);
}

/// The words of a reason of a move, as the log names it.
pub(in crate::command) fn reason_word(reason: MoveReason) -> &'static str {
    match reason {
        MoveReason::Behind => "behind",
        MoveReason::SameSerialOtherRecords => "same-serial-other-records",
        MoveReason::Undefined => "undefined",
        MoveReason::DigestVersion => "digest-version",
    }
}

/// The row that a zone served at its candidate writes: F of the row where one stands, W the
/// candidate, its digest, and the larger EXPIRE.
pub(in crate::command) fn served_row(
    zone: &zone::Zone,
    old: Option<&WitnessRow>,
    now: i64,
) -> WitnessRow {
    let serial = zone.soa().serial;
    let expire = Some(zone.soa().expire);
    WitnessRow {
        spent_at: None,
        apex: apex_of(zone),
        first: old.map_or(serial, |old| old.first),
        serial,
        digest: Some(zone.digest().octets()),
        digest_version: ContentDigest::VERSION,
        state: WitnessState::Served,
        zone_id: Some(zone.id().to_string()),
        served_at: UnixSeconds::new(now),
        max_expire: old.and_then(|old| old.max_expire).max(expire),
    }
}

/// The reason of a zone that waits for its move past the row at `witness`.
pub(in crate::command) fn move_reason(
    zone: &zone::Zone,
    witness: Serial,
    frozen: bool,
) -> Arc<str> {
    let id = zone.id();
    let serial = zone.soa().serial;
    Arc::from(match frozen {
        false => format!(
            "{STOP_WAITS}: zone {id} serves serial {serial}, and its serial moves past the serial \
             {witness} that it served before the zone serves"
        ),
        true => format!(
            "{STOP_WAITS}: zone {id} serves serial {serial}, behind the serial {witness} that it \
             served, and it is frozen. Run `tadoru zone thaw {id} --serial-bump`"
        ),
    })
}

/// What the judgment of one zone gives.
enum Gated {
    Serve,
    Write(WitnessRow),
    Wait(Wait),
    Stop(String, Option<BoundLine>),
}

/// The line that a stop at the bound logs, with its fields: the zone, its apex, the first serial of
/// the apex, and the serial that reaches the bound. The start, a rollback, a journal writer and a
/// `SerialMove` that stop a zone at the bound each log it, beside the line that every stop logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct BoundLine {
    pub(in crate::command) zone: zone::ZoneId,
    pub(in crate::command) apex: String,
    pub(in crate::command) first: Serial,
    pub(in crate::command) serial: Serial,
}

impl BoundLine {
    /// The line of `zone`, whose serial `serial` reaches the bound from the first serial `first`.
    pub(in crate::command) fn new(zone: &zone::Zone, first: Serial, serial: Serial) -> Self {
        Self {
            zone: zone.id().clone(),
            apex: zone.apex().to_string(),
            first,
            serial,
        }
    }

    /// The line of `zone`, whose judgment against `row` stops at the bound: the serial is the
    /// candidate of the zone where it lies at or past 2^31 from the first serial, and else the
    /// serial of the row, which lies at the end of the history, so no move past it has room.
    pub(in crate::command) fn of(zone: &zone::Zone, row: Option<&WitnessRow>) -> Self {
        let candidate = zone.soa().serial;
        let Some(row) = row else {
            return Self::new(zone, candidate, candidate);
        };
        let serial = match candidate.distance_from(row.first) >= 1 << 31 {
            true => candidate,
            false => row.serial,
        };
        Self::new(zone, row.first, serial)
    }

    /// Log the line.
    pub(in crate::command) fn log(&self) {
        let way_out = format!(
            "stop the server, and run `{}` to start the history of the apex again on purpose",
            PrintedCommand::Reset {
                apex: &self.apex.to_string()
            }
        );
        tracing::error!(
            zone = %self.zone,
            apex = %self.apex,
            first = self.first.value(),
            serial = self.serial.value(),
            %way_out,
            "a zone serves nothing: its serial reaches half the serial space past its first serial"
        );
    }
}

/// The reason of a stop `stop` that the gate gives `zone` at its candidate serial `candidate`,
/// judged against `row`, frozen where `frozen`: [`stop_text`], and for a frozen zone at the bound
/// that no frame from its head reaches past its row, the thaw with the server stopped.
/// The gate and the answer of a statement of a freeze state share it.
pub(in crate::command) fn judged_stop_reason(
    zone: &zone::Zone,
    row: Option<&WitnessRow>,
    stop: WitnessStop,
    frozen: bool,
    candidate: Serial,
    protected: &Protected,
) -> String {
    let mut reason = stop_text(zone, row, stop, protected);
    if let (true, WitnessStop::Bound, Some(row)) = (frozen, stop, row)
        && !zone::thaw_reaches(candidate, row.serial)
    {
        reason.push_str(&format!(
            ". The zone is frozen at serial {candidate}, too far from {} for one thaw frame: \
             after the reset, run `tadoru zone thaw {} --serial-bump` with the server still \
             stopped, then start it",
            row.serial,
            zone.id()
        ));
    }
    reason
}

impl Known {
    /// The reason of a stop `stop` that the judgment of `zone` against `row` gives, with its way
    /// out: the gate and the move share it.
    pub(in crate::command) fn stop_text(
        &self,
        zone: &zone::Zone,
        row: Option<&WitnessRow>,
        stop: WitnessStop,
    ) -> String {
        stop_text(zone, row, stop, &self.signing)
    }
}

impl Held {
    /// The judgment of `zone` against its row at `now`, with the scheme `scheme`, and what the
    /// gate does with it. `frozen` says that the zone is frozen. `head` and `revision` go with a
    /// wait.
    fn gate(
        &self,
        (zone, zones): (&zone::Zone, &Arc<zone::Zones>),
        scheme: zone::SerialScheme,
        frozen: bool,
        (head, revision): (Option<Head>, u64),
        now: i64,
    ) -> Gated {
        let apex = apex_of(zone);
        let row = self.rows.get(&apex);
        let held = row.and_then(witnessed_of);
        let candidate = (zone.soa().serial, zone.digest());
        match Witnessed::judge(
            held.as_ref(),
            self.lost,
            candidate,
            scheme,
            system_time(now),
        ) {
            Judgment::Same => Gated::Serve,
            Judgment::Ahead => Gated::Write(served_row(zone, row, now)),
            Judgment::MovePast { .. } => {
                let witness = row.map_or(candidate.0, |row| row.serial);
                Gated::Wait(Wait {
                    kind: match frozen {
                        true => WaitKind::Frozen,
                        false => WaitKind::Move,
                    },
                    reason: move_reason(zone, witness, frozen),
                    zones: Arc::clone(zones),
                    head,
                    revision,
                    replayed: None,
                })
            }
            Judgment::Stop(stop) => {
                let reason =
                    judged_stop_reason(zone, row, stop, frozen, candidate.0, &self.signing);
                Gated::Stop(
                    reason,
                    (stop == WitnessStop::Bound).then(|| BoundLine::of(zone, row)),
                )
            }
        }
    }
}

impl ConfigManager {
    /// The judgment of the serve gate for each zone that the start serves, from `snapshot` as the
    /// replay leaves it, before any stop takes its records. A zone that another stop holds,
    /// `held_back` or its own, is not judged: it does not go to serving. A zone with no row while
    /// the seed of a first start is owed is the seed's. `frozen` names the zones whose journal ends
    /// in a freeze, and `head_of` gives the head that the replay gives a zone. Nothing is written.
    /// Nothing where the process holds no witness.
    pub(in crate::command) fn judge_start(
        &self,
        snapshot: &settings::live::Snapshot,
        held_back: &[(zone::ZoneId, String)],
        frozen: &[(zone::ZoneId, zone::journal::Frozen)],
        head_of: &dyn Fn(&zone::ZoneId) -> Option<Head>,
    ) -> StartGate {
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return StartGate::default();
        };
        let now = self.wall_now();
        let defaults = snapshot.server.zone_defaults().serial();
        let mut gate = StartGate::default();
        let mut written: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
        for zone in snapshot.zones.iter().filter(|zone| witnessed(zone)) {
            let id = zone.id();
            if zone.stopped().is_some() || held_back.iter().any(|(stopped, _)| stopped == id) {
                continue;
            }
            let apex = apex_of(zone);
            if held.past_bound.contains_key(&apex)
                || (held.seed_owed && !held.rows.contains_key(&apex))
            {
                continue;
            }
            let scheme = zone.overrides().serial().unwrap_or(defaults);
            let is_frozen = frozen.iter().any(|(frozen, _)| frozen == id);
            let gated = held.gate(
                (zone, &snapshot.zones),
                scheme,
                is_frozen,
                (head_of(id), snapshot.revision.value()),
                now,
            );
            match gated {
                Gated::Serve => {}
                Gated::Write(row) => {
                    let old = held.rows.get(&row.apex);
                    gate.catalogs
                        .extend(CatalogMove::of(zone, old, &snapshot.catalogs));
                    if written.insert(row.apex.clone(), ()).is_none() {
                        gate.writes.push(row);
                    }
                }
                Gated::Wait(wait) => gate.waits.push((id.clone(), wait)),
                Gated::Stop(reason, line) => {
                    gate.stops.push((id.clone(), reason));
                    gate.bound.extend(line);
                }
            }
        }
        gate
    }

    /// Write the rows of `gate` in one transaction and one sync, and hold its waits, once the
    /// checks of the start pass and before its publish (step 3 before step 5). A failed write
    /// refuses the start: nothing is published, and the next start judges again. Each wait and each
    /// stop gets its log line.
    ///
    /// # Errors
    ///
    /// The failed write of the rows.
    pub(in crate::command) fn commit_start_gate(
        &self,
        gate: &StartGate,
    ) -> Result<(), CommandError> {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return Ok(());
        };
        if !gate.writes.is_empty() {
            let writes: Vec<WitnessWrite> = gate
                .writes
                .iter()
                .cloned()
                .map(WitnessWrite::Serve)
                .collect();
            held.store.record_long(&writes).map_err(|error| {
                CommandError::Storage(state::StoreError::Failed {
                    operation: "writing the serial witness of the zones of the start",
                    problem: error.to_string(),
                })
            })?;
            held.take_written(&gate.writes);
        }
        gate.catalogs.iter().for_each(CatalogMove::log);
        for (id, wait) in &gate.waits {
            tracing::info!(zone = %id, reason = %wait.reason, "a zone waits for the serial witness");
            held.waits.insert(id.clone(), wait.clone());
        }
        for (id, reason) in &gate.stops {
            match gate.bound.iter().find(|line| line.zone == *id) {
                Some(line) => line.log(),
                None => tracing::error!(
                    zone = %id,
                    %reason,
                    "a zone serves nothing: its serial cannot move past the serial it served"
                ),
            }
        }
        Ok(())
    }

    /// The stop of each zone of `zones` that waits for the witness, with its reason, for every
    /// publish of this process, so no generation serves such a zone unjudged.
    pub(in crate::command) fn witness_waits_now(
        &self,
        zones: &zone::Zones,
    ) -> Vec<(zone::ZoneId, Arc<str>)> {
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return Vec::new();
        };
        zones
            .iter()
            .filter_map(|zone| {
                held.waits
                    .get(zone.id())
                    .map(|wait| (zone.id().clone(), Arc::clone(&wait.reason)))
            })
            .collect()
    }

    /// The reason that zone `id` waits for the witness, or `None`. A freeze and the prune of a
    /// journal refuse such a zone.
    pub(in crate::command) fn witness_wait_of(&self, id: &zone::ZoneId) -> Option<Arc<str>> {
        self.witness_lock()
            .as_ref()
            .and_then(|held| held.waits.get(id))
            .map(|wait| Arc::clone(&wait.reason))
    }

    /// Take the candidate of each wait from `snapshot`, a generation that this process is about
    /// to publish, before its stops take the records of its zones: the move then builds from what
    /// the generation serves. A zone that the snapshot no longer holds keeps its wait until
    /// [`ConfigManager::forget_gone_waits`]. The head of a wait moves only with the publish, so it
    /// goes, and the move reads the zone again.
    ///
    /// The kind follows what the generation changed. A zone turned off waits `Off`, which the queue
    /// skips, and turned on it waits `Move` again. A wait `Refused` waits `Move` again, since the
    /// generation can have made room or mended the zone. `Frozen`, `Owed` and `Failed` stay: a
    /// thaw, a settle and a restart end them.
    pub(in crate::command) fn refresh_waits(&self, snapshot: &settings::live::Snapshot) {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return;
        };
        for (id, wait) in held.waits.iter_mut() {
            let Some(zone) = snapshot
                .zones
                .iter()
                .find(|zone| zone.id() == id && zone.origin() == zone::Origin::Operator)
            else {
                continue;
            };
            if zone.stopped().is_none() {
                wait.zones = Arc::clone(&snapshot.zones);
                wait.revision = snapshot.revision.value();
                wait.head = None;
            }
            wait.kind = match (&wait.kind, zone.enabled()) {
                (WaitKind::Move | WaitKind::Refused, false) => WaitKind::Off,
                (WaitKind::Off | WaitKind::Refused, true) => WaitKind::Move,
                (kind, _) => kind.clone(),
            };
        }
    }

    /// Drop the wait of each zone that `snapshot`, once published, no longer holds, as the stops
    /// go. A zone made again under the id is another zone, which a generation judges. A
    /// zone turned off keeps its wait, so it waits again once it is turned on.
    pub(in crate::command) fn forget_gone_waits(&self, snapshot: &settings::live::Snapshot) {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return;
        };
        held.waits.retain(|id, _| {
            snapshot
                .zones
                .iter()
                .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        });
    }
}

/// The reason of the stop of `candidate` at `name` by its row alone: the fenced `row`, or no row in a
/// store that lost its history. The start, a generation and the preview of a restore share it.
pub(super) fn row_stop_text(
    name: &dns_proto::Name<'_>,
    candidate: Candidate<'_>,
    row: Option<&WitnessRow>,
    protected: &Protected,
) -> String {
    let apex = name.to_string();
    let raise = PrintedCommand::raise(&apex);
    let signed =
        StoppedAt::of(protected, name, candidate, row).words(name, "Stop the server, and ");
    match row {
        Some(_) => {
            let way = signed.unwrap_or_else(|| {
                format!(
                    "Stop the server, and run `tadoru zone witness accept`, or `{raise}` with the \
                     serial that its secondaries hold"
                )
            });
            format!(
                "{STOP_FENCED}: the row of {name} in the serial witness came from a restore, and \
                 nothing says which serials its secondaries hold. {way}"
            )
        }
        None => {
            let way = signed.unwrap_or_else(|| {
                format!(
                    "Stop the server, and run `{raise}` with the serial that its secondaries hold, \
                     or `tadoru zone witness accept` where none holds a serial ahead of the one \
                     that the zone serves now"
                )
            });
            format!(
                "{STOP_HISTORY_LOST}: the serial witness was lost, so nothing says which serials \
                 {name} served. {way}"
            )
        }
    }
}

/// [`Held::stop_text`], which reads nothing of the witness that the process holds but `protected`.
pub(super) fn stop_text(
    zone: &zone::Zone,
    row: Option<&WitnessRow>,
    stop: WitnessStop,
    protected: &Protected,
) -> String {
    let name = zone.apex();
    let candidate = Candidate::Zone(zone);
    match stop {
        WitnessStop::Bound => {
            let (first, witness) = row.map_or((Serial::new(0), Serial::new(0)), |row| {
                (row.first, row.serial)
            });
            format!(
                "{STOP_BOUND}: zone {} serves serial {}, and the serial witness holds the first \
                 serial {first} and the serial {witness} for {name}: the zone cannot serve or \
                 move inside 2^31 from its first serial, so it serves nothing. {}",
                zone.id(),
                zone.soa().serial,
                reset_way(name, protected)
            )
        }
        WitnessStop::Fenced => row_stop_text(name, candidate, row, protected),
        WitnessStop::HistoryLost => row_stop_text(name, candidate, None, protected),
    }
}
