//! The serial witness at a start (ADR-194 Decisions 2, 11 and 12,
//! `docs/12-zone-replication/01-serial-witness.md`, "The start" and "A lost or damaged witness").
//!
//! The start opens `serials.sqlite` before it recovers anything
//! ([`ConfigManager::open_witness`]): it makes the store at the first start of this build, makes
//! it again with the mark of a lost history where it was lost, settles each audited command that
//! the last run did not finish, and prunes `applied`. The manager then holds the store and every
//! row in memory.
//!
//! Inside the replay of the start, before its publish, a first start seeds a row for each zone that
//! serves, and writes the mark `witness_since` ([`ConfigManager::seed_witness`]). Every publish of
//! this process stops each zone that a row says to stop: a row past the bound, a fenced row, and an
//! apex with no row in a store whose history is lost ([`ConfigManager::witness_stops_of`]). Those
//! stops need no candidate serial. The judgment of a candidate, and the moves, are the serve gate.

use std::collections::BTreeMap;
use std::sync::Arc;

use state::{
    AuditState, PastBoundRow, SerialWitness, SettledCommand, WitnessFound, WitnessRow,
    WitnessState, WitnessWrite,
};
use zone::Origin;

use super::{CommandError, ConfigManager};

mod command;
mod freeze;
mod gate;
mod generation;
mod lines;
mod restore;
mod restore_frozen;
mod serial_move;
mod thaw;
pub(super) mod writer;

pub use command::{
    OpenedWitness, WitnessAccepted, WitnessCommandDone, WitnessCommandError, WitnessListing,
    witness_list,
};
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use command::{WitnessCommandStop, stop_next_witness_command_for_tests};
pub use freeze::STOP_FREEZE_UNCERTAIN;
pub(super) use freeze::{FreezeDoubt, FreezeDoubts, read_of};
use gate::{Wait, WaitKind};
pub(super) use gate::{judged_stop_reason, move_reason, reason_word, system_time, witnessed_of};
pub(super) use generation::{GenerationGate, Unmovable, unmoved_why};
pub use lines::command_settle_line;
pub(in crate::command) use lines::{apex_shown, hex, utc_text};
pub use restore::{
    RestoreJudgment, RestoreOutcome, RestoreStage, RestoredRow, WitnessHereKind, WitnessPreflight,
    WitnessRestore, WitnessRestoreError, WitnessRestoreRefused, WitnessRestored,
    restore_holds_witness, restore_judgments, restore_settle_line,
};
pub use restore_frozen::{FrozenPastRestore, frozen_past_restore};
pub use serial_move::MoveOutcome;
pub(super) use thaw::{ThawCause, ThawJudged};
pub(super) use writer::{Written, log_moved};

/// The reason of a stop for a row past the bound.
pub const STOP_BOUND: &str = "witness-bound";
/// The reason of a stop for a fenced row.
pub const STOP_FENCED: &str = "witness-fenced";
/// The reason of a stop for an apex with no row in a store whose history is lost.
pub const STOP_HISTORY_LOST: &str = "witness-history-lost";
/// The reason of a stop that waits for the witness: here, a zone that a generation of a first
/// start publishes before the replay of the start seeds its row. It lifts at that publish.
pub const STOP_WAITS: &str = "witness";

/// The witness that this process holds from its start.
pub(super) struct Held {
    store: SerialWitness,
    /// Whether the store holds the mark of a lost history. It stays for good.
    lost: bool,
    /// Every good row, by its apex in lowercased wire form.
    rows: BTreeMap<Vec<u8>, WitnessRow>,
    /// Every row past the bound, by its apex.
    past_bound: BTreeMap<Vec<u8>, PastBoundRow>,
    /// The time of the start: the time of the rows that it seeds and of the mark.
    at: i64,
    /// Whether the seed is still owed: a first start, or a first start that stopped before its
    /// mark, until the replay of the start seeds and marks.
    seed_owed: bool,
    /// Whether a publish of this process carried a stop of [`STOP_WAITS`], which the replay of the
    /// start must publish away.
    waits_published: bool,
    /// Each zone that the serve gate holds stopped until its serial moves past its row, by its id
    /// (`gate.rs`).
    waits: BTreeMap<zone::ZoneId, Wait>,
    /// Each apex whose history a journal writer found spent, with the reason of its stop: no next
    /// serial lies inside the bound (W11-002). The stop holds whichever zone serves the apex, for
    /// as long as the process runs, and not a zone id, which can serve another apex later
    /// (R-W11-001).
    spent: BTreeMap<Vec<u8>, String>,
    /// Stop the seed before the mark, as a crash there leaves it.
    #[cfg(test)]
    crash_before_mark: bool,
}

/// Why the start of the witness failed, by the stage that failed. Each message says what the
/// start left behind, so an operator knows where the history stands.
#[derive(Debug, thiserror::Error)]
pub enum WitnessStartError {
    /// The file cannot be opened for a cause that is no damage, and nothing moved.
    #[error(
        "the serial witness {} cannot be opened, and nothing was moved: {error}. Fix the cause \
         and start again. Where the file cannot come back, move it aside with the server \
         stopped: the next start then reads the witness as lost",
        path.display()
    )]
    Open {
        path: std::path::PathBuf,
        error: state::StoreError,
    },
    /// The witness was lost, and its remake failed. The error names each file moved aside, and
    /// the next start takes the remake up where this one stopped.
    #[error("{0}. The next start takes it up where this one stopped")]
    Remake(state::StoreError),
    /// A command of the witness that the last run left could not be settled. Each settle in
    /// `settled` was written before the failure and stands, and the log names each. No row of the
    /// witness changed: a settle writes the audit rows and the entries alone.
    #[error(
        "the start could not settle the commands of the serial witness that the last run did not \
         finish: {error}. It settled {} before the failure, and the log names each. The next \
         start settles the rest. No row of the witness changed",
        settled.len()
    )]
    Settle {
        settled: Vec<SettledCommand>,
        error: state::StoreError,
    },
    /// The prune of `applied`, or of the passed quarantine rows, failed. The commands settled, and
    /// no row of the witness changed.
    #[error(
        "the start could not prune the entries or the passed quarantine rows of the serial \
         witness, and no row of the witness changed: {0}"
    )]
    Prune(state::StoreError),
}

/// What the start of the witness found and did, for the log of the binary and for a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessStarted {
    pub found: WitnessFound,
    /// Each audited command that the start settled, for its log line.
    pub settled: Vec<SettledCommand>,
    /// How many settled entries of `applied` the prune deleted.
    pub pruned: usize,
    /// How many quarantine rows whose deadline passed the prune deleted (ADR-195).
    pub pruned_quarantine: usize,
    /// The good rows, and the rows past the bound.
    pub rows: usize,
    pub past_bound: usize,
    /// Whether the store holds the mark of a lost history.
    pub history_lost: bool,
}

/// The apex of `zone` as the witness keys it: the wire form, lowercased. A length octet is at most
/// 63, below every capital letter, so the octets lowercase as text.
fn apex_of(zone: &zone::Zone) -> Vec<u8> {
    zone.apex().wire().to_ascii_lowercase()
}

/// The reason of the stop of a zone at `name` whose row lies at or past the bound: its first
/// serial `first` and its serial `serial`. The start and the answer of a statement of a freeze
/// state share it.
pub(super) fn past_bound_reason(name: &dns_proto::Name<'_>, first: u32, serial: u32) -> String {
    format!(
        "{STOP_BOUND}: the serial witness holds serial {serial} for {name}, at or past 2^31 from \
         its first serial {first}, so the zone serves nothing. Stop the server, and run `tadoru \
         zone witness reset {name}` to start its history again on purpose"
    )
}

/// The reason of the stop of a zone at `name` whose row holds the mark of a spent history
/// (ADR-308): a journal writer found no next serial past `serial` inside 2^31 from the first
/// serial `first`. The start, a generation, the answer of a statement and the preview of a restore
/// give it, with the way out.
pub(super) fn spent_reason(name: &dns_proto::Name<'_>, first: u32, serial: u32) -> String {
    format!(
        "{STOP_BOUND}: the serial witness marks the history of {name} spent at serial {serial}, \
         from its first serial {first}: a change found no next serial inside 2^31 from the first \
         serial, so the zone takes no change and serves nothing. Stop the server, and run `tadoru \
         zone witness reset {name}` to start its history again on purpose"
    )
}

/// The reason of a zone that another stop holds, `stop`, which the serial witness stops too for
/// `reason`. The start, a generation and the report of a statement compose the two this one way.
pub(super) fn with_witness_stop(stop: &str, reason: &str) -> String {
    format!("{stop}. The serial witness stops it too: {reason}")
}

/// Whether the witness covers `zone`: a zone of an operator that is turned on. A zone that this
/// build serves itself has no row, and a zone turned off serves nothing.
fn witnessed(zone: &zone::Zone) -> bool {
    zone.origin() == Origin::Operator && zone.enabled()
}

/// A stop that the witness gives a zone.
enum Stop {
    /// It lasts until the process ends, as a stop of the replay of the start.
    Lasting(String),
    /// A journal writer found the history of the apex spent: it lasts until the process ends, by
    /// the apex (W11-002, R-W11-001).
    Spent(String),
    /// It waits for the seed of the start, and lifts at its publish.
    Waits(String),
}

/// The reason of a stop of a zone whose write of the serial witness failed and whose rows did not
/// read back after it, as `read` says.
fn unread_reason(read: &state::StoreError) -> String {
    format!(
        "{STOP_WAITS}: a write of the serial witness failed, and its rows did not read back, so \
         nothing says which serial the zone served last. Restart the server: {read}"
    )
}

impl Held {
    /// Take `row`, which the store wrote, into the rows held, with the larger EXPIRE of the row
    /// that it replaces: a write never lowers `max_expire`. The mark of a spent history stays
    /// where W stays, as the store keeps it (ADR-308).
    fn take_written(&mut self, row: &WitnessRow) {
        let old = self.rows.get(&row.apex);
        let kept = old.and_then(|old| old.max_expire);
        let spent = old
            .filter(|old| old.serial == row.serial)
            .and_then(|old| old.spent_at);
        let mut row = row.clone();
        row.max_expire = row.max_expire.max(kept);
        row.spent_at = spent;
        self.rows.insert(row.apex.clone(), row);
    }

    /// Read every row again from the store, after a write that failed and can still be on the
    /// disk (W9-004).
    ///
    /// # Errors
    ///
    /// The read that failed. The rows held then stay as they were.
    fn reload(&mut self) -> Result<(), state::StoreError> {
        let rows = self.store.read_all()?;
        self.rows = rows
            .rows
            .into_iter()
            .map(|row| (row.apex.clone(), row))
            .collect();
        self.past_bound = rows
            .past_bound
            .into_iter()
            .map(|row| (row.apex.clone(), row))
            .collect();
        Ok(())
    }

    /// The stop of `zone` that its row gives, with its reason, or `None`.
    fn stop_of(&self, zone: &zone::Zone) -> Option<Stop> {
        let apex = apex_of(zone);
        let name = zone.apex();
        if let Some(past) = self.past_bound.get(&apex) {
            return Some(Stop::Lasting(past_bound_reason(
                name,
                past.first,
                past.serial,
            )));
        }
        if let Some(reason) = self.spent.get(&apex) {
            return Some(Stop::Spent(reason.clone()));
        }
        // The mark of a spent history that the store holds, which a journal writer wrote in this
        // process or before it (ADR-308). It lasts until a reset with the server stopped, and it
        // stops whichever zone serves the apex, worked out at each publish by the apex and never
        // kept by a zone id (R-SP-001). It comes before a fence: `accept` keeps the mark, and only
        // the reset lifts it.
        if let Some(row) = self.rows.get(&apex).filter(|row| row.spent_at.is_some()) {
            return Some(Stop::Spent(spent_reason(name, row.first, row.serial)));
        }
        match self.rows.get(&apex) {
            Some(row) if row.state == WitnessState::Fenced => Some(Stop::Lasting(format!(
                "{STOP_FENCED}: the row of {name} in the serial witness came from a restore, \
                 and nothing says which serials its secondaries hold. Stop the server, and run \
                 `tadoru zone witness accept`, or `tadoru zone witness raise {name} <serial>` \
                 with the serial that its secondaries hold"
            ))),
            Some(_) => None,
            None if self.lost => Some(Stop::Lasting(format!(
                "{STOP_HISTORY_LOST}: the serial witness was lost, so nothing says which serials \
                 {name} served. Stop the server, and run `tadoru zone witness raise {name} \
                 <serial>` with the serial that its secondaries hold, or `tadoru zone witness \
                 accept` where none holds a serial ahead of the one that the zone serves now"
            ))),
            None if self.seed_owed => Some(Stop::Waits(format!(
                "{STOP_WAITS}: the start writes the row of {name} in the serial witness before \
                 the zone serves"
            ))),
            None => None,
        }
    }
}

impl ConfigManager {
    /// Open the serial witness for the start of the server, at `now`, before the recovery: make
    /// it at the first start of this build, or again with the mark of a lost history where it was
    /// lost, settle each audited command that the last run did not finish, and prune `applied`.
    /// The manager holds the store and its rows from then on. Each settle and a lost history get
    /// a log line.
    ///
    /// # Errors
    ///
    /// [`WitnessStartError`], by the stage that failed: the open, the remake of a lost store, the
    /// settle, or the prune. The start refuses then, and serves nothing.
    pub fn open_witness(&self, now: i64) -> Result<WitnessStarted, WitnessStartError> {
        let path = self.roots.state.path.join(state::witness::FILE);
        let start = SerialWitness::open_at_start(&self.roots.state.path, &self.control, now)
            .map_err(|error| match error {
                state::StoreError::WitnessRemake { .. } => WitnessStartError::Remake(error),
                error => WitnessStartError::Open {
                    path: path.clone(),
                    error,
                },
            })?;
        let mut settled = Vec::new();
        let settling =
            state::settle_witness_commands_into(&self.control, &start.store, now, &mut settled);
        for one in &settled {
            log_settle(one);
        }
        settling.map_err(|error| WitnessStartError::Settle {
            settled: settled.clone(),
            error,
        })?;
        let pruned = start
            .store
            .prune_applied(now)
            .map_err(WitnessStartError::Prune)?;
        // Beside it, the quarantine rows whose deadline passed, so none of them holds a place of
        // the quarantine (R5AA-001).
        let pruned_quarantine = start
            .store
            .prune_quarantine(now)
            .map_err(WitnessStartError::Prune)?;
        // The rows that the publishes hold come from after the prune, so a row that it deleted
        // holds no apex in its whole-zone time for the life of the process (R-14B-002).
        let quarantine = match pruned_quarantine {
            0 => start.rows.quarantine.clone(),
            _ => {
                start
                    .store
                    .read_all()
                    .map_err(|error| WitnessStartError::Open {
                        path: path.clone(),
                        error,
                    })?
                    .quarantine
            }
        };
        let lost = start
            .store
            .file()
            .map_err(|error| WitnessStartError::Open {
                path: path.clone(),
                error,
            })?
            .history_lost
            .is_some();
        let path = path.display().to_string();
        let shown = |moved: &[std::path::PathBuf]| -> Vec<String> {
            moved
                .iter()
                .map(|moved| moved.display().to_string())
                .collect()
        };
        match &start.found {
            WitnessFound::Damaged { moved, problem } => tracing::error!(
                %path,
                moved = ?shown(moved),
                %problem,
                way_out = WAY_OUT,
                "the serial witness is lost, and every zone with no row stops"
            ),
            WitnessFound::Lost { moved } => tracing::error!(
                %path,
                moved = ?shown(moved),
                way_out = WAY_OUT,
                "the serial witness is lost, and every zone with no row stops"
            ),
            _ if lost => tracing::error!(
                %path,
                way_out = WAY_OUT,
                "the serial witness is lost, and every zone with no row stops"
            ),
            _ => {}
        }
        let started = WitnessStarted {
            found: start.found.clone(),
            settled,
            pruned,
            pruned_quarantine,
            rows: start.rows.rows.len(),
            past_bound: start.rows.past_bound.len(),
            history_lost: lost,
        };
        let seed_owed = matches!(start.found, WitnessFound::First | WitnessFound::Unmarked);
        let held = Held {
            store: start.store,
            lost,
            rows: start
                .rows
                .rows
                .into_iter()
                .map(|row| (row.apex.clone(), row))
                .collect(),
            past_bound: start
                .rows
                .past_bound
                .into_iter()
                .map(|row| (row.apex.clone(), row))
                .collect(),
            at: now,
            seed_owed,
            waits_published: false,
            waits: BTreeMap::new(),
            spent: BTreeMap::new(),
            #[cfg(test)]
            crash_before_mark: false,
        };
        self.hold_whole_zone_times(&quarantine);
        *self.witness_lock() = Some(held);
        Ok(started)
    }

    /// The stop of each zone of `zones` that the witness covers and that its row stops, with the
    /// reason: a row past the bound, a fenced row, and an apex with no row in a store whose
    /// history is lost. Each lasts until the process ends. Nothing where the process holds no
    /// witness, as for the command line.
    pub(super) fn witness_stops_of(&self, zones: &zone::Zones) -> Vec<(zone::ZoneId, Arc<str>)> {
        let mut stops = self.witness_stops(zones, |stop| match stop {
            Stop::Lasting(reason) => Some(reason),
            Stop::Spent(_) | Stop::Waits(_) => None,
        });
        // A zone whose freeze state is not certain stops too, for as long as the process runs
        // (ADR-309). Where a row stops it as well, the row's reason comes first.
        for (id, reason) in self.freeze_stops_of(zones) {
            match stops.iter_mut().find(|(stopped, _)| *stopped == id) {
                Some((_, stop)) => {
                    *stop = Arc::from(format!("{stop}. The serial witness stops it too: {reason}"));
                }
                None => stops.push((id, reason)),
            }
        }
        stops
    }

    /// At the start, the line of the bound for each zone of `zones` whose row holds the mark of a
    /// spent history (ADR-308, task 12a), which the replay stops through
    /// [`ConfigManager::witness_stops_of`]. A marked row that has room, which only a hand edit of
    /// the file makes, stops its zone all the same, with one warning more.
    pub(super) fn log_spent_at_start(&self, zones: &zone::Zones) {
        let lines: Vec<(gate::BoundLine, bool)> = {
            let held = self.witness_lock();
            let Some(held) = held.as_ref() else {
                return;
            };
            zones
                .iter()
                .filter(|zone| witnessed(zone))
                .filter(|zone| !held.past_bound.contains_key(&apex_of(zone)))
                .filter_map(|zone| {
                    let row = held.rows.get(&apex_of(zone))?;
                    row.spent_at?;
                    let room = zone::is_inside_bound(row.serial.wrapping_add(1), row.first);
                    Some((gate::BoundLine::new(zone, row.first, row.serial), room))
                })
                .collect()
        };
        for (line, room) in lines {
            if room {
                tracing::warn!(
                    zone = %line.zone,
                    apex = %line.apex,
                    first = line.first,
                    serial = line.serial,
                    "the serial witness marks the history of an apex spent, and its row has room, \
                     so the zone stops until a reset all the same"
                );
            }
            line.log();
        }
    }

    /// The stop of each zone of `zones` at an apex whose history a journal writer found spent, for
    /// every publish of this process. It is kept by the apex, and never by the id of the zone, so
    /// a zone made again at the apex under another id stops too, and an id that serves another
    /// apex does not (R-W11-001).
    pub(super) fn witness_spent_of(&self, zones: &zone::Zones) -> Vec<(zone::ZoneId, Arc<str>)> {
        self.witness_stops(zones, |stop| match stop {
            Stop::Spent(reason) => Some(reason),
            Stop::Lasting(_) | Stop::Waits(_) => None,
        })
    }

    /// The stop of each zone of `zones` that the witness covers and whose apex has no row, while
    /// the seed of a first start is owed. A generation that the start publishes before its replay
    /// carries these, and the replay publishes them away once it seeds. So no zone serves before
    /// its row is written. Calling this notes that a publish carries them.
    pub(super) fn witness_waits_of(&self, zones: &zone::Zones) -> Vec<(zone::ZoneId, Arc<str>)> {
        let waits = self.witness_stops(zones, |stop| match stop {
            Stop::Waits(reason) => Some(reason),
            Stop::Lasting(_) | Stop::Spent(_) => None,
        });
        if !waits.is_empty()
            && let Some(held) = self.witness_lock().as_mut()
        {
            held.waits_published = true;
        }
        waits
    }

    fn witness_stops(
        &self,
        zones: &zone::Zones,
        pick: impl Fn(Stop) -> Option<String>,
    ) -> Vec<(zone::ZoneId, Arc<str>)> {
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return Vec::new();
        };
        zones
            .iter()
            .filter(|zone| witnessed(zone))
            .filter_map(|zone| {
                held.stop_of(zone)
                    .and_then(&pick)
                    .map(|reason| (zone.id().clone(), Arc::from(reason)))
            })
            .collect()
    }

    /// Whether a publish of this process carried a stop that waits for the seed, so the replay of
    /// the start must publish.
    pub(super) fn witness_waits_published(&self) -> bool {
        self.witness_lock()
            .as_ref()
            .is_some_and(|held| held.waits_published)
    }

    /// The seed and the mark of a first start, inside the replay of the start, after its checks
    /// and before its publish: a row for each apex of a zone of `zones` that the witness covers,
    /// that `stopped` does not name and that has no row, from its serial and its digest, in one
    /// write and one sync. Then the mark `witness_since`. A row that exists stays as it is. A
    /// store whose history is lost takes no seed, and gets the mark alone. Nothing where no seed
    /// is owed.
    ///
    /// # Errors
    ///
    /// A failed write of the rows or of the mark. The start refuses then: the next start finds
    /// the store with no mark, and seeds again.
    pub(super) fn seed_witness(
        &self,
        zones: &zone::Zones,
        stopped: &[(zone::ZoneId, String)],
    ) -> Result<(), CommandError> {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return Ok(());
        };
        if !held.seed_owed {
            return Ok(());
        }
        let mut seeds: BTreeMap<Vec<u8>, WitnessRow> = BTreeMap::new();
        if !held.lost {
            for zone in zones.iter().filter(|zone| witnessed(zone)) {
                let apex = apex_of(zone);
                let held_back = zone.stopped().is_some()
                    || stopped.iter().any(|(id, _)| id == zone.id())
                    || held.rows.contains_key(&apex)
                    || held.past_bound.contains_key(&apex);
                if held_back || seeds.contains_key(&apex) {
                    continue;
                }
                let serial = zone.soa().serial;
                seeds.insert(
                    apex.clone(),
                    WitnessRow {
                        spent_at: None,
                        apex,
                        first: serial,
                        serial,
                        digest: Some(zone.digest().octets()),
                        digest_version: zone::ContentDigest::VERSION,
                        state: WitnessState::Served,
                        zone_id: Some(zone.id().to_string()),
                        served_at: held.at,
                        max_expire: Some(zone.soa().expire),
                    },
                );
            }
            let writes: Vec<WitnessWrite> =
                seeds.values().cloned().map(WitnessWrite::Seed).collect();
            if !writes.is_empty() {
                held.store.record(&writes).map_err(|error| {
                    CommandError::Storage(state::StoreError::Failed {
                        operation: "seeding the serial witness at its first start",
                        problem: error.to_string(),
                    })
                })?;
            }
            let path = held.store.path().display().to_string();
            match seeds.len() {
                0 => tracing::info!(
                    %path,
                    zones = 0,
                    kept = held.rows.len(),
                    "made the serial witness, and no zone starts its history now"
                ),
                zones => tracing::warn!(
                    %path,
                    zones,
                    kept = held.rows.len(),
                    "made the serial witness, and the zones start their history now"
                ),
            }
        }
        held.rows.extend(seeds);
        #[cfg(test)]
        if held.crash_before_mark {
            return Err(CommandError::Storage(state::StoreError::Refused {
                problem: String::from("the test stops the start before the mark"),
            }));
        }
        self.control.mark_witness_since(held.at).map_err(|error| {
            CommandError::Storage(state::StoreError::Failed {
                operation: "writing the mark that the serial witness exists",
                problem: error.to_string(),
            })
        })?;
        held.seed_owed = false;
        held.waits_published = false;
        Ok(())
    }

    /// The first and the last serial of the row of the apex `apex`, for a rollback that counts
    /// from it: `None` where this process holds no witness, as a command of the command line with
    /// the server stopped, and `Some(None)` where the apex has no row. A row past the bound gives
    /// its serials too: a stop of the witness holds its zone, whatever the rollback writes.
    pub(super) fn witness_row_serials(
        &self,
        apex: &dns_proto::Name<'_>,
    ) -> Option<Option<(u32, u32)>> {
        let key = apex.wire().to_ascii_lowercase();
        let witness = self.witness_lock();
        let held = witness.as_ref()?;
        Some(
            held.rows
                .get(&key)
                .map(|row| (row.first, row.serial))
                .or_else(|| held.past_bound.get(&key).map(|row| (row.first, row.serial))),
        )
    }

    fn witness_lock(&self) -> std::sync::MutexGuard<'_, Option<Held>> {
        self.witness
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The way out of a lost witness, for its log line.
const WAY_OUT: &str = "stop the server, and run `tadoru zone witness accept` for the zones that \
                       serve now, or `tadoru zone witness raise <apex> <serial>` for each apex \
                       with the serial that its secondaries hold";

/// The log line of one settle of an audited command at a start.
fn log_settle(settled: &SettledCommand) {
    let command: String = settled
        .command
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let Some(intent) = settled.summary.as_deref() else {
        // An entry whose audit row is gone, as with a `control.sqlite` made again: the rows that
        // its command intended went with the row.
        tracing::error!(
            %command,
            "the start settled an entry of the serial witness as unknown: its audit row is gone, \
             so nothing says which rows its command intended. Read the rows of the witness, and \
             run the command again where they are not what you meant"
        );
        return;
    };
    match settled.state {
        AuditState::Applied => tracing::info!(
            %command,
            %intent,
            "the start settled a command of the serial witness that the last run did not \
             finish: it landed"
        ),
        AuditState::Failed => tracing::warn!(
            %command,
            %intent,
            "the start settled a command of the serial witness that the last run did not \
             finish: it did not land, so run it again"
        ),
        AuditState::Unknown | AuditState::Received => tracing::error!(
            %command,
            %intent,
            "the start settled a command of the serial witness as unknown: nothing proves \
             whether it landed, so read the rows of the witness against the rows it intended"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
