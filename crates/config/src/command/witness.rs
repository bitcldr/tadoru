//! The serial witness at a start.
//!
//! The start opens the part `serials` of the state file before it recovers anything
//! ([`WitnessHandle::open_started`]), from the step of the state file, which makes the part at the
//! first start of this build and makes it again with the mark of a lost history where it was lost.
//! The open settles each audited command that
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
use tadoru_core::{CommandId, UnixSeconds};

use dns_proto::Serial;
use state::{
    AuditState, PastBoundRow, SerialWitness, SettledCommand, WitnessFound, WitnessRow,
    WitnessState, WitnessWrite,
};
use zone::Origin;

use super::{CommandError, ConfigManager};

pub(super) mod book;
mod command;
pub(super) mod copies;
mod freeze;
mod gate;
mod generation;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(super) mod hooks;
mod lines;
pub(super) mod lists;
mod offline;
pub(super) use offline::AtApex;
pub(super) mod owed_lists;
mod restore;
mod restore_frozen;
pub(in crate::command) mod restore_keys;
mod serial_move;
mod thaw;
mod way_out;
pub(super) mod writer;

use crate::command::WitnessHandle;
use crate::command::copies::STOP_WITNESS_BEHIND;
use crate::command::signing::guard::{Candidate, Protected, has_signed};
use crate::command::signing::lost::OpenedBy;
pub(super) use command::each_meta;
pub use command::{
    OpenedWitness, WitnessAccepted, WitnessCommandDone, WitnessCommandError, WitnessListing,
    witness_list,
};
pub use freeze::STOP_FREEZE_UNCERTAIN;
pub(super) use freeze::{FreezeDoubt, FreezeDoubts, read_of};
pub(super) use gate::{
    CatalogMove, count_move, judged_stop_reason, move_reason, reason_word, system_time,
    witnessed_of,
};
use gate::{Wait, WaitKind};
pub(super) use generation::{GenerationGate, Unmovable, unmoved_why};
pub use lines::command_settle_line;
pub(in crate::command) use lines::{apex_shown, hex, utc_text};
pub use restore::{
    DryCopies, RestoreJudgment, RestoreOutcome, RestoredRow, WitnessHereKind, WitnessPreflight,
    WitnessRestore, WitnessRestoreError, WitnessRestoreRefused, WitnessRestored, decided_here,
    restore_holds_witness, restore_judgments, restore_settle_line,
};
pub use restore_frozen::{FrozenPastRestore, RunningKind, frozen_past_restore};
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use restore_keys::key_file_for_tests;
pub use restore_keys::{
    Archived, HeldFacts, HeldSlot, HeldZone, RestoreKeys, hold_steps, key_file_reads,
};
pub use serial_move::MoveOutcome;
pub(super) use thaw::{ThawCause, ThawJudged};
pub(super) use way_out::zone_argument;
pub use way_out::{HeldRow, PrintedCommand, journal_aside};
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

/// What the serve gate judges a zone by: the rows of the witness, and what the process found of them
/// since. A command with the server stopped reads it alone ([`offline`]), with no store to write.
pub(super) struct Known {
    /// Whether the store holds the mark of a lost history. It stays for good.
    lost: bool,
    /// Every good row, by its apex in lowercased wire form.
    rows: BTreeMap<Vec<u8>, WitnessRow>,
    /// Every row past the bound, by its apex.
    past_bound: BTreeMap<Vec<u8>, PastBoundRow>,
    /// Whether the seed is still owed: a first start, or a first start that stopped before its
    /// mark, until the replay of the start seeds and marks.
    seed_owed: bool,
    /// Each zone that the serve gate holds stopped until its serial moves past its row, by its id
    /// (`gate.rs`).
    waits: BTreeMap<zone::ZoneId, Wait>,
    /// Each apex whose history a journal writer found spent, with the reason of its stop: no next
    /// serial lies inside the bound. The stop holds whichever zone serves the apex, for as long as
    /// the process runs, and not a zone id, which can serve another apex later.
    spent: BTreeMap<Vec<u8>, String>,
    /// The names that this server signed, as the store says after each read of it.
    signing: Arc<Protected>,
}

/// The witness that this process holds from its start.
pub(super) struct Held {
    store: SerialWitness,
    known: Known,
    /// Each apex whose copy of a secondary is in a rekey that its batch has not written yet: a
    /// start holds its copy with no key.
    rekey_pending: std::collections::BTreeSet<Vec<u8>>,
    /// The time of the start: the time of the rows that it seeds and of the mark.
    at: i64,
    /// Whether a publish of this process carried a stop of [`STOP_WAITS`], which the replay of the
    /// start must publish away.
    waits_published: bool,
    /// Whether a write of a change of signed zones can be on the disk and not in what is held here,
    /// because no read worked after it.
    behind: bool,
    /// Each name that the start of this process held and that no read of the store showed as held
    /// since. The write of the hold failed, or its end is not known, so only this keeps the name from
    /// an answer.
    run_holds: std::collections::BTreeSet<Vec<u8>>,
    /// Each name whose signing ended by a change that a start found with no proof of its end, by the
    /// command of that change. The rows say already that the name can serve with no signature, and a
    /// power cut can take them back. So the name serves nothing until the proof passes.
    unproven: BTreeMap<CommandId, Vec<Vec<u8>>>,
    /// Each name whose hold a person ends in this process, from before that write until the clients
    /// have what stands at the name then. It counts as held, whatever a read of the store shows.
    leaving: std::collections::BTreeSet<Vec<u8>>,
    /// The names as the last read of the store gave them, without the three sets above.
    stored: Arc<Protected>,
    /// The copy of the first and the last serial of every row, past the bound included, with the
    /// row as the judgment reads it, that a reader takes with no lock of the witness
    /// ([`WitnessHandle::witness_serials`], and the build of a catalog zone). Each change of the
    /// rows held stores it again whole, once for the change.
    serials: Arc<arc_swap::ArcSwapOption<Serials>>,
    /// What the hooks of the seed hold: nothing in a build without them.
    hooks: hooks::Seed,
}

impl std::ops::Deref for Held {
    type Target = Known;

    fn deref(&self) -> &Known {
        &self.known
    }
}

impl std::ops::DerefMut for Held {
    fn deref_mut(&mut self) -> &mut Known {
        &mut self.known
    }
}

impl Known {
    /// The rows `rows` and those past the bound, with `lost` for the mark of a lost history and
    /// `signing` for the names that this server signed. No seed is owed.
    fn of(
        (rows, past_bound): (Vec<WitnessRow>, Vec<PastBoundRow>),
        lost: bool,
        signing: Protected,
    ) -> Self {
        Self {
            lost,
            rows: rows
                .into_iter()
                .map(|row| (row.apex.clone(), row))
                .collect(),
            past_bound: past_bound
                .into_iter()
                .map(|row| (row.apex.clone(), row))
                .collect(),
            seed_owed: false,
            waits: BTreeMap::new(),
            spent: BTreeMap::new(),
            signing: Arc::new(signing),
        }
    }
}

/// The rows that one write of the seed of a first start carries at most, so each write holds the
/// write lock for a short time. The seed covers at most the [`zone::MAX_ZONES`] zones of the
/// operator, so today it is one write. A test of this crate seeds in batches of one
/// (`hooks::seed_batch`), so a seed of two zones takes two.
const SEED_BATCH: usize = 1_000;

/// The first and the last serial of each row of the witness, by its apex in lowercased wire form,
/// with the row as the judgment reads it, `None` for a row past the bound.
pub(super) type Serials = BTreeMap<Vec<u8>, ((Serial, Serial), Option<zone::Witnessed>)>;

/// The copy of the serials of `rows` and of the rows past the bound `past_bound`.
fn serials_of<'r>(
    rows: impl Iterator<Item = &'r state::WitnessRow>,
    past_bound: impl Iterator<Item = &'r state::PastBoundRow>,
) -> Serials {
    rows.map(|row| {
        let serials = (row.first, row.serial);
        (row.apex.clone(), (serials, gate::witnessed_of(row)))
    })
    .chain(past_bound.map(|row| (row.apex.clone(), ((row.first, row.serial), None))))
    .collect()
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
    /// The store lost which zones this server signed, and the holds in their place did not land.
    #[error(
        "the serial witness lost which zones this server served signed, and the start could not \
         hold them: {0}. Nothing is served. Fix the cause and start again"
    )]
    Signing(state::StoreError),
}

/// What the start of the witness found and did, for the log of the binary and for a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessStarted {
    pub found: WitnessFound,
    /// Each audited command that the start settled, for its log line.
    pub settled: Vec<SettledCommand>,
    /// How many settled entries of `applied` the prune deleted.
    pub pruned: usize,
    /// How many quarantine rows whose deadline passed the prune deleted.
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
    apex_key(zone.apex())
}

/// The apex `name` as the witness keys it, as [`apex_of`] keys the apex of a zone.
pub(super) fn apex_key(name: &dns_proto::Name<'_>) -> Vec<u8> {
    name.wire().to_ascii_lowercase()
}

/// The reason of the stop of a zone at `name` whose row lies at or past the bound: its first
/// serial `first` and its serial `serial`. The start and the answer of a statement of a freeze
/// state share it. An apex of `protected` whose row belongs to an open change has another way out.
pub(super) fn past_bound_reason(
    name: &dns_proto::Name<'_>,
    first: Serial,
    serial: Serial,
    protected: &Protected,
) -> String {
    format!(
        "{STOP_BOUND}: the serial witness holds serial {serial} for {name}, at or past 2^31 from \
         its first serial {first}, so the zone serves nothing. {}",
        way_out::reset_way(name, protected)
    )
}

/// The reason of the stop of a zone at `name` whose row holds the mark of a spent history:
/// a journal writer found no next serial past `serial` inside 2^31 from the first
/// serial `first`. The start, a generation, the answer of a statement and the preview of a restore
/// give it, with the way out.
pub(super) fn spent_reason(
    name: &dns_proto::Name<'_>,
    first: Serial,
    serial: Serial,
    protected: &Protected,
) -> String {
    format!(
        "{STOP_BOUND}: the serial witness marks the history of {name} spent at serial {serial}, \
         from its first serial {first}: a change found no next serial inside 2^31 from the first \
         serial, so the zone takes no change and serves nothing. {}",
        way_out::reset_way(name, protected)
    )
}

/// The reason of a zone that another stop holds, `stop`, which the serial witness stops too for
/// `reason`. The start, a generation and the report of a statement compose the two this one way.
pub(super) fn with_witness_stop(stop: &str, reason: &str) -> String {
    format!("{stop}. {STOPS_TOO}{reason}")
}

/// The stops that `reason` puts together, each with the word of its cause first.
pub(super) fn stops_in(reason: &str) -> impl Iterator<Item = &str> {
    reason.split(STOPS_TOO)
}

/// The words between the reason of another stop and the reason of the witness in one reason.
const STOPS_TOO: &str = "The serial witness stops it too: ";

/// The first word of each reason of a stop of the witness that the gauge counts, in the order of
/// the labels of [`crate::telemetry::WITNESS_STOPS`]. [`WitnessStop::Behind`] is not one of them.
const STOP_WORDS: [&str; 5] = [
    STOP_BOUND,
    STOP_FENCED,
    STOP_HISTORY_LOST,
    STOP_FREEZE_UNCERTAIN,
    STOP_WAITS,
];

/// The cause of a stop of the serial witness, which a reason names as its first word and a colon.
/// A reader of a reason takes the cause from this type, and never from its words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessStop {
    /// The serial of the zone is at or past the bound of its history ([`STOP_BOUND`]).
    Bound,
    /// The row of the zone came from a restore ([`STOP_FENCED`]).
    Fenced,
    /// The serial witness was lost ([`STOP_HISTORY_LOST`]).
    HistoryLost,
    /// The zone waits for the witness ([`STOP_WAITS`]).
    Waits,
    /// A journal of the zone does not read to its end ([`STOP_FREEZE_UNCERTAIN`]).
    FreezeUncertain,
    /// A secondary zone whose copy is behind the witness ([`STOP_WITNESS_BEHIND`]).
    Behind,
}

impl WitnessStop {
    /// Each cause with the word that starts its reason.
    const WORDS: [(Self, &'static str); 6] = [
        (Self::Bound, STOP_BOUND),
        (Self::Fenced, STOP_FENCED),
        (Self::HistoryLost, STOP_HISTORY_LOST),
        (Self::Waits, STOP_WAITS),
        (Self::FreezeUncertain, STOP_FREEZE_UNCERTAIN),
        (Self::Behind, STOP_WITNESS_BEHIND),
    ];

    /// The cause that `reason`, the reason of a stopped zone, names: the word that starts it, or
    /// that starts the part after [`STOPS_TOO`] where another stop comes first. `None` where the
    /// witness does not stop the zone. A word counts with its colon, so `witness` does not take a
    /// reason that starts with `witness-bound`.
    #[must_use]
    pub fn of(reason: &str) -> Option<Self> {
        let named = |text: &str| {
            Self::WORDS.into_iter().find_map(|(stop, word)| {
                text.strip_prefix(word)
                    .is_some_and(|rest| rest.starts_with(':'))
                    .then_some(stop)
            })
        };
        named(reason).or_else(|| named(reason.split_once(STOPS_TOO)?.1))
    }

    /// The word that starts the reason of this cause.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Bound => STOP_BOUND,
            Self::Fenced => STOP_FENCED,
            Self::HistoryLost => STOP_HISTORY_LOST,
            Self::Waits => STOP_WAITS,
            Self::FreezeUncertain => STOP_FREEZE_UNCERTAIN,
            Self::Behind => STOP_WITNESS_BEHIND,
        }
    }
}

/// The word of the stop of the witness that `reason` names, for the gauge: as [`WitnessStop::of`],
/// and `None` for [`WitnessStop::Behind`], which the gauge does not count.
fn stop_word(reason: &str) -> Option<&'static str> {
    match WitnessStop::of(reason)? {
        WitnessStop::Behind => None,
        stop => Some(stop.word()),
    }
}

/// Set [`crate::telemetry::WITNESS_STOPS`] from `zones`, the zones that serve now: for each of the
/// [`STOP_WORDS`], the zones of an operator whose stop the witness names with it, 0 included.
fn set_stop_gauge(zones: &zone::Zones) {
    let mut counts = [0_u32; STOP_WORDS.len()];
    let words = zones
        .iter()
        // A zone turned off serves nothing whatever the witness holds, and the health report
        // names it `off`, so it is not counted though it keeps its stop.
        .filter(|zone| zone.origin() == Origin::Operator && zone.enabled())
        .filter_map(|zone| stop_word(zone.stopped()?));
    for word in words {
        if let Some(at) = STOP_WORDS.iter().position(|known| *known == word) {
            counts[at] = counts[at].saturating_add(1);
        }
    }
    for (word, count) in STOP_WORDS.into_iter().zip(counts) {
        metrics::gauge!(
            crate::telemetry::WITNESS_STOPS,
            settings::telemetry::REASON => word
        )
        .set(f64::from(count));
    }
}

/// Fewer serials than this past W inside the bound, and the warning of a spent arc comes: an
/// eighth of the 2^31 serials of a history.
const ARC_WARNING: u32 = 1 << 28;

/// How many serials lie past `serial` inside 2^31 from `first`: 0 at the last serial of the
/// history, and 0 for a serial past it.
fn arc_left(first: Serial, serial: Serial) -> u32 {
    ((1_u32 << 31) - 1).saturating_sub(serial.distance_from(first))
}

/// The warning of a spent arc where `new`, the row that replaces `old`, has fewer than
/// [`ARC_WARNING`] serials left, and `old` had more, had another first serial, or was not there.
fn warn_if_short(old: Option<&WitnessRow>, new: &WitnessRow) {
    let short = |row: &WitnessRow| arc_left(row.first, row.serial) < ARC_WARNING;
    if short(new) && !old.is_some_and(|old| old.first == new.first && short(old)) {
        let apex = dns_proto::Name::parse(&new.apex, 0)
            .map(|(apex, _)| apex.to_string())
            .unwrap_or_default();
        log_arc(
            new.zone_id.as_deref().unwrap_or_default(),
            &apex,
            new.first,
            new.serial,
        );
    }
}

/// The warning that the history of `apex`, served by zone `zone`, has fewer than
/// [`ARC_WARNING`] serials left past `serial` inside 2^31 from `first`.
fn log_arc(zone: &str, apex: &str, first: Serial, serial: Serial) {
    tracing::warn!(
        zone = %zone,
        apex = %apex,
        first = first.value(),
        serial = serial.value(),
        left = arc_left(first, serial),
        "a zone has used most of its serial space"
    );
}

/// Whether the witness covers `zone`: a zone of an operator that is turned on and holds an SOA of
/// its own. A zone that this build serves itself has no row, a zone turned off serves nothing, and
/// a secondary with no copy has no serial to witness: its SOA is a stand-in that it never served.
fn witnessed(zone: &zone::Zone) -> bool {
    zone.origin() == Origin::Operator && zone.enabled() && zone.held_soa().is_some()
}

/// A stop that the witness gives a zone.
enum Stop {
    /// It lasts until the process ends, as a stop of the replay of the start.
    Lasting(String),
    /// A journal writer found the history of the apex spent: it lasts until the process ends, by
    /// the apex.
    Spent(String),
    /// This server signed the apex, and what stands there does not answer signed. It is worked
    /// out at each publish by the apex, as a spent history, and ends with its cause.
    Signing(String),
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
    /// where W stays, as the store keeps it.
    ///
    /// Where a row brings its history to fewer than [`ARC_WARNING`] serials left, from more or
    /// from another first serial, it logs the warning of a spent arc once. The copy of the serials
    /// is stored once, after every row of `rows`.
    fn take_written<'r>(&mut self, rows: impl IntoIterator<Item = &'r WitnessRow>) {
        for row in rows {
            self.take_one(row);
        }
        self.publish_serials();
    }

    /// One row of [`Held::take_written`].
    fn take_one(&mut self, row: &WitnessRow) {
        let old = self.rows.get(&row.apex);
        warn_if_short(old, row);
        let kept = old.and_then(|old| old.max_expire);
        let spent = old
            .filter(|old| old.serial == row.serial)
            .and_then(|old| old.spent_at);
        let mut row = row.clone();
        row.max_expire = row.max_expire.max(kept);
        row.spent_at = spent;
        self.rows.insert(row.apex.clone(), row);
    }

    /// Read every row again from the store, after a write that failed and can still be on the disk.
    ///
    /// # Errors
    ///
    /// The read that failed. The rows held then stay as they were.
    ///
    /// A row that the failed write committed after all can bring its history past the line of
    /// [`ARC_WARNING`], so each row read is held to the row before it, as a write is.
    pub(super) fn reload(&mut self) -> Result<(), state::StoreError> {
        let rows = self.store.read_all()?;
        let before = std::mem::take(&mut self.rows);
        self.rows = rows
            .rows
            .into_iter()
            .map(|row| (row.apex.clone(), row))
            .collect();
        for row in self.rows.values() {
            warn_if_short(before.get(&row.apex), row);
        }
        self.past_bound = rows
            .past_bound
            .into_iter()
            .map(|row| (row.apex.clone(), row))
            .collect();
        self.rekey_pending = rows.rekey_pending.into_iter().collect();
        // What this start could not read stays so for the life of the process.
        let open = self.signing.open();
        let signing = Protected::of(&rows.signing).with_open(open);
        self.run_holds
            .retain(|apex| !rows.signing.holds.iter().any(|hold| hold.apex == *apex));
        self.stored = Arc::new(signing);
        self.protect_again();
        self.publish_serials();
        self.behind = false;
        Ok(())
    }

    /// Hold `apexes` in this process, until a read of the store shows the hold of each.
    pub(super) fn hold_for_this_run(&mut self, apexes: impl IntoIterator<Item = Vec<u8>>) {
        self.run_holds.extend(apexes);
        self.protect_again();
    }

    /// Withhold `apexes`, whose signing `command` ended with no proof, until [`Held::set_proven`]. With
    /// none, no name waits for `command`.
    pub(super) fn set_unproven(&mut self, command: &CommandId, apexes: Vec<Vec<u8>>) {
        if apexes.is_empty() {
            self.set_proven(command);
        } else {
            self.unproven.insert(command.clone(), apexes);
            self.protect_again();
        }
    }

    /// The end of `command` is proven, so its names serve what the rows say.
    pub(super) fn set_proven(&mut self, command: &CommandId) {
        if self.unproven.remove(command).is_some() {
            self.protect_again();
        }
    }

    /// The names that wait for the proof of the end of `command`.
    pub(super) fn unproven_of(&self, command: &CommandId) -> &[Vec<u8>] {
        self.unproven.get(command).map_or(&[], Vec::as_slice)
    }

    /// Say whether a person ends the hold of `apex` now and the clients do not have the end yet.
    pub(super) fn set_leaving(&mut self, apex: &[u8], is_leaving: bool) {
        match is_leaving {
            true => self.leaving.insert(apex.to_vec()),
            false => self.leaving.remove(apex),
        };
        self.protect_again();
    }

    /// Bring the names that the store gave together with those that this process holds back.
    fn protect_again(&mut self) {
        let signing = Protected::clone(&self.stored).with_held(self.run_holds.iter().cloned());
        let signing = signing.with_unproven(self.unproven.values().flatten());
        self.signing = Arc::new(signing.with_leaving(self.leaving.iter().cloned()));
    }

    /// Run `call` on the store, with the restore and the loss that the last read of it gave and the
    /// revision `active` that the pointer names. The rows held stay as they were, so the caller
    /// reads them again ([`Held::reload`]).
    pub(super) fn on_signing<T>(
        &self,
        active: Option<u64>,
        call: impl FnOnce(&SerialWitness, &state::SigningBasis) -> Result<T, state::StoreError>,
    ) -> Result<T, state::StoreError> {
        let (restore, lost) = self.signing.stands();
        let basis = state::SigningBasis {
            restore,
            lost,
            active,
        };
        call(&self.store, &basis)
    }

    /// Say that a write of a change of signed zones comes, so what is held can be behind the disk
    /// until the next [`Held::reload`] works.
    pub(super) fn fall_behind(&mut self) {
        self.behind = true;
    }

    /// Whether a write of a change of signed zones can be on the disk and not in what is held.
    pub(super) fn is_behind(&self) -> bool {
        self.behind
    }

    /// The good row at `apex`, in lowercased wire form.
    pub(super) fn row_at(&self, apex: &[u8]) -> Option<&WitnessRow> {
        self.rows.get(apex)
    }

    /// Each good row, and the apex of each row past the bound.
    pub(super) fn all_rows(&self) -> (Vec<&WitnessRow>, Vec<&[u8]>) {
        let past = self.past_bound.keys().map(Vec::as_slice);
        (self.rows.values().collect(), past.collect())
    }

    /// Whether the row at `apex`, in lowercased wire form, is past the bound, so it is no good one.
    pub(super) fn is_past_bound(&self, apex: &[u8]) -> bool {
        self.past_bound.contains_key(apex)
    }

    /// Store the copy of the serials of every row held, past the bound included.
    fn publish_serials(&self) {
        let serials = serials_of(self.rows.values(), self.past_bound.values());
        self.serials.store(Some(Arc::new(serials)));
    }

    /// The names that this server signed, as the store says.
    pub(super) fn protected(&self) -> Arc<Protected> {
        Arc::clone(&self.signing)
    }
}

impl Known {
    /// The stop of `zone` that its row gives, with its reason, or `None`.
    fn stop_of(&self, zone: &zone::Zone) -> Option<Stop> {
        self.stop_at(zone.apex(), Candidate::Zone(zone))
    }

    /// The stop of `candidate` at the apex `name`, with its reason, or `None`. A stop that the row
    /// gives comes before the one of an apex that this server signed, and that one before the wait
    /// for the seed.
    fn stop_at(&self, name: &dns_proto::Name<'static>, candidate: Candidate<'_>) -> Option<Stop> {
        let row = self.row_stop_at(name, candidate);
        match row {
            None | Some(Stop::Waits(_)) => {
                let signing = self.signing.stop(name, candidate);
                signing.map(Stop::Signing).or(row)
            }
            Some(Stop::Lasting(_) | Stop::Spent(_) | Stop::Signing(_)) => row,
        }
    }

    /// The stop that the row of the apex `name` gives `candidate`, with its reason, or `None`.
    fn row_stop_at(
        &self,
        name: &dns_proto::Name<'static>,
        candidate: Candidate<'_>,
    ) -> Option<Stop> {
        let apex = apex_key(name);
        if let Some(past) = self.past_bound.get(&apex) {
            return Some(Stop::Lasting(past_bound_reason(
                name,
                past.first,
                past.serial,
                &self.signing,
            )));
        }
        if let Some(reason) = self.spent.get(&apex) {
            return Some(Stop::Spent(reason.clone()));
        }
        // The mark of a spent history that the store holds, which a journal writer wrote in this
        // process or before it. It lasts until a reset with the server stopped, and it stops
        // whichever zone serves the apex, worked out at each publish by the apex and never kept by
        // a zone id. It comes before a fence: `accept` keeps the mark, and only the reset lifts it.
        if let Some(row) = self.rows.get(&apex).filter(|row| row.spent_at.is_some()) {
            return Some(Stop::Spent(spent_reason(
                name,
                row.first,
                row.serial,
                &self.signing,
            )));
        }
        match self.rows.get(&apex) {
            Some(row) if row.state == WitnessState::Fenced => Some(Stop::Lasting(
                gate::row_stop_text(name, candidate, Some(row), &self.signing),
            )),
            Some(_) => None,
            None if self.lost => Some(Stop::Lasting(gate::row_stop_text(
                name,
                candidate,
                None,
                &self.signing,
            ))),
            None if self.seed_owed => Some(Stop::Waits(format!(
                "{STOP_WAITS}: the start writes the row of {name} in the serial witness before \
                 the zone serves"
            ))),
            None => None,
        }
    }
}

/// [`ConfigManager::open`] for the start of the server, over `control`, the ledger that the step of
/// the state file gave it (`state::state_file::OpenedState::control`), which gave back the space of
/// an older migration of the ledger. The witness opens next, from the same step. A function, not a
/// method, so the manager keeps the count of its public methods.
///
/// # Errors
///
/// As [`ConfigManager::open`].
pub fn open_started(
    roots: &crate::Roots,
    control: state::ControlStore,
) -> Result<ConfigManager, CommandError> {
    let generations = crate::Generations::new(&roots.state.path);
    generations.prepare(crate::generation::Ownership::Owner)?;
    let manager = ConfigManager::of_store(roots, generations, control);
    manager.record_a_first_boot()?;
    Ok(manager)
}

impl WitnessHandle<'_> {
    /// Open the serial witness for the start of the server, at `now`, before the recovery, from the
    /// part `serials` that the step of the state file `opened` made, checked, migrated or salvaged:
    /// settle each audited command that the last run did not finish, and prune `applied` and the
    /// quarantine. The manager holds the store and its rows from then on. Each settle and a lost
    /// history get a log line.
    ///
    /// # Errors
    ///
    /// [`WitnessStartError`], by the stage that failed: the open, the settle, or the prune. The
    /// start refuses then, and serves nothing.
    pub fn open_started(
        self,
        opened: &mut state::state_file::OpenedState,
        now: UnixSeconds,
    ) -> Result<WitnessStarted, WitnessStartError> {
        self.opened_by(OpenedBy::Server { knows_keys: false }, opened, now)
    }

    fn opened_by(
        self,
        opened_by: OpenedBy,
        opened: &mut state::state_file::OpenedState,
        now: UnixSeconds,
    ) -> Result<WitnessStarted, WitnessStartError> {
        let path = self.manager.roots.state.path.join(state::STATE_FILE);
        let start =
            opened
                .witness(&self.manager.control)
                .map_err(|error| WitnessStartError::Open {
                    path: path.clone(),
                    error,
                })?;
        self.started(start, path, now.value(), opened_by)
    }

    /// [`WitnessHandle::open_started`] for a test, whose process has not run the step of the state
    /// file yet: it runs the step first, then opens the witness from it. The ledger of the manager
    /// closes over the step and takes the ledger of the step after it, so a salvage moves aside no
    /// file that the process holds open. The binary runs the step once at its start, before any
    /// part has a connection, and calls [`WitnessHandle::open_started`] instead, so only the tests
    /// and the feature `test-support` build this.
    ///
    /// # Errors
    ///
    /// As [`WitnessHandle::open_started`], and the refusal of the step.
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_witness(self, now: UnixSeconds) -> Result<WitnessStarted, WitnessStartError> {
        let path = self.manager.roots.state.path.join(state::STATE_FILE);
        let root = &self.manager.roots.state.path;
        let mut opened = self
            .manager
            .control
            .closed_over(|| {
                let mut opened = state::state_file::open_at_start(root, &mut |_| {}).map_err(
                    |error| match error {
                        state::state_file::StateFileError::Store(error) => error,
                        error => state::StoreError::Failed {
                            operation: "opening the state file",
                            problem: error.to_string(),
                        },
                    },
                )?;
                let control = opened.control()?;
                Ok((opened, control))
            })
            .map_err(|error| WitnessStartError::Open {
                path: path.clone(),
                error,
            })?;
        self.opened_by(OpenedBy::Server { knows_keys: true }, &mut opened, now)
    }

    /// [`WitnessHandle::open_started`] for the process of a restore, after its merge: it opens the
    /// part that the restore left, with no step, since the restore holds the lock of the accounts
    /// that the step takes.
    ///
    /// # Errors
    ///
    /// As [`WitnessHandle::open_started`], and [`WitnessStartError::Open`] where the state file
    /// holds no part, which the merge never leaves where a store stands.
    pub fn open_restored(self, now: UnixSeconds) -> Result<WitnessStarted, WitnessStartError> {
        let path = self.manager.roots.state.path.join(state::STATE_FILE);
        let opened = state::state_file::witness_at_restore(
            &self.manager.roots.state.path,
            &self.manager.control,
        )
        .and_then(|start| {
            start.ok_or_else(|| state::StoreError::Refused {
                problem: String::from("the state file that the restore left holds no part serials"),
            })
        });
        let start = opened.map_err(|error| WitnessStartError::Open {
            path: path.clone(),
            error,
        })?;
        self.started(start, path, now.value(), OpenedBy::Restore)
    }

    fn started(
        self,
        start: state::WitnessStart,
        path: std::path::PathBuf,
        now: i64,
        opened_by: OpenedBy,
    ) -> Result<WitnessStarted, WitnessStartError> {
        let mut settled = Vec::new();
        let settling = state::settle_witness_commands_into(
            &self.manager.control,
            &start.store,
            UnixSeconds::new(now),
            &mut settled,
        );
        for one in &settled {
            log_settle(one);
        }
        settling.map_err(|error| WitnessStartError::Settle {
            settled: settled.clone(),
            error,
        })?;
        let pruned = start
            .store
            .prune_applied(UnixSeconds::new(now))
            .map_err(WitnessStartError::Prune)?;
        // Beside it, the quarantine rows whose deadline passed, so none of them holds a place of
        // the quarantine.
        let pruned_quarantine = start
            .store
            .prune_quarantine(UnixSeconds::new(now))
            .map_err(WitnessStartError::Prune)?;
        // The rows that the publishes hold come from after the prune, so a row that it deleted
        // holds no apex in its whole-zone time for the life of the process.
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
        let mut signing = start.rows.signing;
        let open = self.manager.hold_lost_facts(
            &start.store,
            &signing,
            opened_by,
            UnixSeconds::new(now),
        )?;
        if signing.lost.is_some() {
            signing = start
                .store
                .read_all()
                .map_err(WitnessStartError::Signing)?
                .signing;
        }
        let lost = start
            .store
            .file()
            .map_err(|error| WitnessStartError::Open {
                path: path.clone(),
                error,
            })?
            .history_lost
            .is_some();
        let mut way_out = String::from(WAY_OUT);
        if lost {
            let running = self.manager.generations.current().ok().flatten();
            let running = running.map(|revision| self.manager.generations.directory(revision));
            if has_signed(&signing, running.as_deref()) {
                way_out = format!("{way_out}. {}", way_out::NO_ACCEPT_FOR_SIGNED);
            }
        }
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
                way_out = way_out.as_str(),
                "the serial witness is lost, and every zone with no row stops"
            ),
            WitnessFound::Lost { moved } => tracing::error!(
                %path,
                moved = ?shown(moved),
                way_out = way_out.as_str(),
                "the serial witness is lost, and every zone with no row stops"
            ),
            _ if lost => tracing::error!(
                %path,
                way_out = way_out.as_str(),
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
        let signing = Protected::of(&signing).with_open(open);
        let known = Known {
            seed_owed,
            ..Known::of((start.rows.rows, start.rows.past_bound), lost, signing)
        };
        let held = Held {
            store: start.store,
            stored: Arc::clone(&known.signing),
            known,
            rekey_pending: start.rows.rekey_pending.into_iter().collect(),
            at: now,
            waits_published: false,
            behind: false,
            run_holds: std::collections::BTreeSet::new(),
            unproven: BTreeMap::new(),
            leaving: std::collections::BTreeSet::new(),
            serials: Arc::clone(&self.manager.witness_serials),
            hooks: hooks::seed(),
        };
        held.publish_serials();
        self.manager
            .hold_plain()
            .locked()
            .hold_whole_zone_times(&quarantine);
        *self.manager.witness_lock() = Some(held);
        Ok(started)
    }
}

impl ConfigManager {
    /// The stop of each zone of `zones` that the witness covers and that its row stops, with the
    /// reason: a row past the bound, a fenced row, and an apex with no row in a store whose
    /// history is lost. Each lasts until the process ends. Nothing where the process holds no
    /// witness, as for the command line.
    pub(super) fn witness_stops_of(&self, zones: &zone::Zones) -> Vec<(zone::ZoneId, Arc<str>)> {
        let mut stops = self.witness_stops(zones, |stop| match stop {
            Stop::Lasting(reason) => Some(reason),
            Stop::Spent(_) | Stop::Signing(_) | Stop::Waits(_) => None,
        });
        // A zone whose freeze state is not certain stops too, for as long as the process runs.
        // Where a row stops it as well, the row's reason comes first.
        for (id, reason) in self.freeze_stops_of(zones) {
            match stops.iter_mut().find(|(stopped, _)| *stopped == id) {
                Some((_, stop)) => {
                    *stop = Arc::from(format!("{stop}. {STOPS_TOO}{reason}"));
                }
                None => stops.push((id, reason)),
            }
        }
        stops
    }

    /// At the start, the line of the bound for each zone of `zones` whose row holds the mark of a
    /// spent history, which the replay stops through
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
                    let room = zone::is_inside_bound(row.serial.plus(1), row.first);
                    Some((gate::BoundLine::new(zone, row.first, row.serial), room))
                })
                .collect()
        };
        for (line, room) in lines {
            if room {
                tracing::warn!(
                    zone = %line.zone,
                    apex = %line.apex,
                    first = line.first.value(),
                    serial = line.serial.value(),
                    "the serial witness marks the history of an apex spent, and its row has room, \
                     so the zone stops until a reset all the same"
                );
            }
            line.log();
        }
    }

    /// At the start, the warning of a spent arc for each zone of `zones` that the witness covers
    /// and whose row has fewer than [`ARC_WARNING`] serials left inside the bound. A row past the
    /// bound or with the mark of a spent history gets the line of the bound instead
    /// ([`ConfigManager::log_spent_at_start`]).
    pub(super) fn log_arc_at_start(&self, zones: &zone::Zones) {
        let lines: Vec<(String, String, Serial, Serial)> = {
            let held = self.witness_lock();
            let Some(held) = held.as_ref() else {
                return;
            };
            zones
                .iter()
                .filter(|zone| witnessed(zone))
                .filter_map(|zone| {
                    let row = held.rows.get(&apex_of(zone))?;
                    let spent = row.spent_at.is_some();
                    (!spent && arc_left(row.first, row.serial) < ARC_WARNING).then(|| {
                        (
                            zone.id().to_string(),
                            zone.apex().to_string(),
                            row.first,
                            row.serial,
                        )
                    })
                })
                .collect()
        };
        for (zone, apex, first, serial) in lines {
            log_arc(&zone, &apex, first, serial);
        }
    }

    /// The stop of each zone of `zones` at an apex whose history a journal writer found spent, for
    /// every publish of this process. It is kept by the apex, and never by the id of the zone, so a
    /// zone made again at the apex under another id stops too, and an id that serves another apex
    /// does not. The stop of an apex that this server signed goes the same way.
    pub(super) fn witness_spent_of(&self, zones: &zone::Zones) -> Vec<(zone::ZoneId, Arc<str>)> {
        self.witness_stops(zones, |stop| match stop {
            Stop::Spent(reason) | Stop::Signing(reason) => Some(reason),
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
            Stop::Lasting(_) | Stop::Spent(_) | Stop::Signing(_) => None,
        });
        if !waits.is_empty()
            && let Some(held) = self.witness_lock().as_mut()
        {
            held.waits_published = true;
        }
        waits
    }

    /// The stop that a start gives `zone` by its row of the serial witness. The stops by the signing are
    /// not in it.
    pub(super) fn row_stop_of(&self, zone: &zone::Zone) -> Option<String> {
        let held = self.witness_lock();
        match held.as_ref().filter(|_| witnessed(zone))?.stop_of(zone)? {
            Stop::Lasting(reason) | Stop::Spent(reason) => Some(reason),
            Stop::Signing(_) | Stop::Waits(_) => None,
        }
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
    /// that `stopped` does not name and that has no row, from its serial and its digest, in
    /// batches of [`SEED_BATCH`] rows, each one long write and one sync. Then the mark
    /// `witness_since`. A row that exists stays as it is. A
    /// store whose history is lost takes no seed, and gets the mark alone. Nothing where no seed
    /// is owed.
    ///
    /// # Errors
    ///
    /// A failed write of the rows or of the mark. The start refuses then: the next start finds
    /// the store with no mark, keeps the rows of the batches that landed, and seeds the rest.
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
                        served_at: UnixSeconds::new(held.at),
                        max_expire: Some(zone.soa().expire),
                    },
                );
            }
            let kept = held.rows.len();
            let seeds: Vec<(Vec<u8>, WitnessRow)> = seeds.into_iter().collect();
            // In batches, each a long write of its own. A seed that fails part way refuses the
            // start with no mark, and leaves the rows of the batches before it. The next start
            // seeds again, and keeps each row that exists, as it keeps any other.
            for rows in seeds.chunks(super::hooks::seed_batch(SEED_BATCH)) {
                let writes: Vec<WitnessWrite> = rows
                    .iter()
                    .map(|(_, row)| WitnessWrite::Seed(row.clone()))
                    .collect();
                hooks::seed_batch_fails(&mut held.hooks, &held.store);
                held.store.record_long(&writes).map_err(|error| {
                    CommandError::Storage(state::StoreError::Failed {
                        operation: "seeding the serial witness at its first start",
                        problem: error.to_string(),
                    })
                })?;
                held.rows.extend(rows.iter().cloned());
            }
            let path = held.store.path().display().to_string();
            match seeds.len() {
                0 => tracing::info!(
                    %path,
                    zones = 0,
                    kept,
                    "made the serial witness, and no zone starts its history now"
                ),
                zones => tracing::warn!(
                    %path,
                    zones,
                    kept,
                    "made the serial witness, and the zones start their history now"
                ),
            }
        }
        held.publish_serials();
        if let Some(error) = hooks::stops_before_mark(&held.hooks) {
            return Err(error);
        }
        self.control
            .mark_witness_since(UnixSeconds::new(held.at))
            .map_err(|error| {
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
    ) -> Option<Option<(Serial, Serial)>> {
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
}

impl WitnessHandle<'_> {
    /// The first serial and the last served serial of the row of the apex `apex`, for
    /// `GET /api/zones/{id}`: `None` where this process holds no witness or the apex has no row. A
    /// fenced row and a row past the bound give theirs too. It reads the copy that each change of
    /// the rows stores, and takes no lock: a writer holds the lock of the witness through its
    /// sync, which a reader must not wait for.
    pub fn witness_serials(self, apex: &dns_proto::Name<'_>) -> Option<(Serial, Serial)> {
        let key = apex.wire().to_ascii_lowercase();
        self.manager
            .witness_serials
            .load()
            .as_ref()?
            .get(&key)
            .map(|(serials, _)| *serials)
    }

    /// The row of the apex `apex` as the judgment reads it, from the same copy as
    /// [`WitnessHandle::witness_serials`], for the build of a catalog zone: `None` where this
    /// process holds no copy, the apex has no row, or its row lies past the bound.
    pub(in crate::command) fn witness_row(
        self,
        apex: &dns_proto::Name<'_>,
    ) -> Option<zone::Witnessed> {
        let key = apex.wire().to_ascii_lowercase();
        self.manager
            .witness_serials
            .load()
            .as_ref()?
            .get(&key)
            .and_then(|(_, witnessed)| *witnessed)
    }
}

impl ConfigManager {
    /// Keep the copy of the serials of `rows`, the rows of the witness that a command of the
    /// command line opened with the server stopped, so its builds of the running revision take
    /// the serial of a catalog zone from its row, as the next start does.
    pub(in crate::command) fn copy_rows_of_command(&self, rows: &state::WitnessRows) {
        let serials = serials_of(rows.rows.iter(), rows.past_bound.iter());
        self.witness_serials.store(Some(Arc::new(serials)));
    }
}

impl ConfigManager {
    /// Set the gauges of the witness that a publish of the view of `zones` sets: the zones that
    /// it stops ([`crate::telemetry::WITNESS_STOPS`]), and, where this process holds a witness,
    /// its rows (`state::witness::names::WITNESS_ROWS`) from the copy of their serials.
    pub(super) fn set_witness_gauges(&self, zones: &zone::Zones) {
        set_stop_gauge(zones);
        if let Some(serials) = self.witness_serials.load().as_ref() {
            metrics::gauge!(state::witness::names::WITNESS_ROWS)
                .set(f64::from(u32::try_from(serials.len()).unwrap_or(u32::MAX)));
        }
    }

    pub(in crate::command) fn witness_lock(&self) -> std::sync::MutexGuard<'_, Option<Held>> {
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
        // An entry whose audit row is gone, as with a ledger made again: the rows that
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

/// A build without the hooks of the serial witness has their fallbacks, which give what the witness
/// does alone: no stop of an audited command and no fault of its steps, the plain take of the lock
/// by the listing, no fault of the seed, the bounds of the files and of the set, no refusal of a
/// publish of the lists, no fault of a step of a restore, and no crash of a journal writer or of a
/// move of a serial.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
pub(super) mod hooks {
    use std::path::Path;

    use state::{Owner, SerialWitness, StoreError};

    use super::super::CommandError;
    use super::command::{WitnessCommandError, WitnessCommandStop};
    use super::restore::Step;
    use super::serial_move::{MoveCrash, MoveOutcome};
    use super::writer::WriterCrash;

    /// A witness holds nothing for the hooks of its seed.
    pub(super) struct Seed;

    #[inline(always)]
    pub(super) fn seed() -> Seed {
        Seed
    }

    #[inline(always)]
    pub(super) fn seed_batch_fails(_: &mut Seed, _: &SerialWitness) {}

    #[inline(always)]
    pub(super) fn stops_before_mark(_: &Seed) -> Option<CommandError> {
        None
    }

    #[inline(always)]
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn crash_here(_: WitnessCommandStop) -> Result<(), WitnessCommandError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn write_fails_at(_: &SerialWitness, _: WitnessCommandStop) {}

    #[inline(always)]
    pub(super) fn fails_after_commit_at(_: &SerialWitness, _: WitnessCommandStop) -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn read_fails_at(_: &SerialWitness, _: WitnessCommandStop) {}

    #[inline(always)]
    pub(super) fn copy_cleanup_fails(_: WitnessCommandStop) -> Option<String> {
        None
    }

    #[inline(always)]
    pub(super) fn take_existing(_: &Path) -> Option<Result<Owner, StoreError>> {
        None
    }

    #[inline(always)]
    pub(super) fn listed(_: &Path) {}

    #[inline(always)]
    pub(super) fn lowered_file_bound() -> Option<u64> {
        None
    }

    #[inline(always)]
    pub(super) fn lowered_total_bound() -> Option<u64> {
        None
    }

    #[inline(always)]
    pub(super) fn owners_built() {}

    #[inline(always)]
    pub(super) fn publish_refused(_: &[zone::Published<'_>]) -> Option<zone::PublishError> {
        None
    }

    #[inline(always)]
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn fault(_: Step) -> Result<(), StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::command) fn writer_crashes_after(_: WriterCrash) -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn move_crashes(_: MoveCrash) -> Option<MoveOutcome> {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(in crate::command) mod tests;
