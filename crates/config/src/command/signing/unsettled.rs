//! The signed versions whose last write has no known end, behind the gate of the applier.
//!
//! The disk is the truth. A stop of the server loses only what is here, and the next start judges
//! the same files and rows again.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use super::keys::{KeyWork, Stage};
use super::release::ReleaseWork;
use crate::command::journal::updates::{Frame, JournalEnd, OpenJournal, Replayed};
use crate::command::seams::DoubtShare;
use crate::command::zone_files::room::Carried;
use state::{JournalPlace, SignedServe, WitnessRow};
use tadoru_core::CommandId;
use zone::{Zone, ZoneId};
use zone_store::journal::Before;

use super::admission::Room;
use super::unproven::Unproven;
use super::version::NamedFile;
use super::write::Ends;

/// The most zones whose version can wait in memory, and the most open changes of keys.
pub(super) const MOST_ROWS: usize = 8;

/// What a zone still owes.
#[derive(Debug, Clone)]
pub(super) enum Open {
    /// The row can name a version that is not published: its write has no known end, or the
    /// publication did not end. The zone serves what it served before.
    Row(Arc<RowWork>),
    /// The version serves, and its file still has the name `signed.next`.
    Rename(Arc<NamedFile>),
    /// A change of its keys is not at its end.
    Keys(Arc<KeyWork>),
    /// An update of the zone wrote its frame or can have written it, and its version is not served.
    /// The frame decides, so the row says nothing before the frame is on the disk.
    Journal(Arc<JournalWork>),
    /// A person ended its hold, and the clients do not have its version yet.
    Release(Arc<ReleaseWork>),
    /// A freeze of the zone wrote its frame or can have written it, and nobody has the freeze. Only a
    /// take-back ends it.
    Freeze(Arc<FreezeWork>),
}

/// A freeze that is not at its end.
pub(super) struct FreezeWork {
    pub(super) command: CommandId,
    pub(super) journal: Mutex<Written>,
}

impl std::fmt::Debug for FreezeWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("FreezeWork").field(&self.command).finish()
    }
}

/// The version of an update that is not at its end.
pub(super) struct JournalWork {
    pub(super) version: Arc<Zone>,
    /// The zone that serves.
    pub(super) source: Arc<Zone>,
    pub(super) ends: Ends,
    pub(super) file: Arc<NamedFile>,
    /// The row that it was made on.
    pub(super) base: Option<WitnessRow>,
    pub(super) serve: SignedServe,
    pub(super) place: JournalPlace,
    pub(super) frame: Frame,
    pub(super) carried: Carried,
    /// The revision that serves. No other one comes beside this work.
    pub(super) revision: u64,
    pub(super) now: i64,
    pub(super) journal: Mutex<Written>,
    /// Whether its command can have a row: the write of the row began.
    pub(super) has_row: AtomicBool,
    pub(super) _room: Option<Room>,
}

/// How a command of a signed zone ended.
#[derive(Debug, Clone)]
pub(in crate::command) enum CommandEnd {
    /// The zone serves its frame, which is at this place.
    Served(JournalPlace),
    /// It changed nothing, so it has no frame.
    Unchanged,
    /// It has no frame, for this reason. An add of a challenge lets itself go.
    Failed(String),
    /// [`Self::Failed`] for the removal of a challenge that no later try can make. Its add goes too.
    Releases(String),
}

/// The end of a command of a signed zone that the ledger did not take yet.
#[derive(Debug, Clone)]
pub(super) struct LateEnd {
    pub(super) command: CommandId,
    pub(super) end: CommandEnd,
}

/// The journal that an update appends its frame to.
pub(super) struct Written {
    pub(super) journal: OpenJournal,
    /// Where it stood before the append.
    pub(super) before: Before,
    /// The digest of the journal with the frame. `None` until the append and its sync passed.
    pub(super) history: Option<[u8; 32]>,
}

impl Written {
    /// Prove that no frame of the append that it was made for is on the disk.
    pub(super) fn take_back(&mut self) -> Result<(), String> {
        let before = self.before;
        let taken = self.journal.retract(&before);
        taken.map_err(|error| error.to_string())
    }

    pub(super) fn of(journal: OpenJournal) -> Self {
        Self {
            before: journal.end(),
            journal,
            history: None,
        }
    }
}

impl JournalWork {
    /// Whether the frame is on the disk for sure.
    pub(super) fn has_frame(&self) -> bool {
        let written = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        written.history.is_some()
    }
}

impl std::fmt::Debug for JournalWork {
    /// The zone and its serials alone, with no record and no signature.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalWork")
            .field("zone", self.version.id())
            .field("serial", &self.version.served_soa().serial)
            .field("serves", &self.source.served_soa().serial)
            .finish_non_exhaustive()
    }
}

/// A version whose row can name it or not.
#[derive(Debug)]
pub(super) struct RowWork {
    /// The version on its source.
    pub(super) version: Arc<Zone>,
    pub(super) file: Arc<NamedFile>,
    /// The row that it was made on.
    pub(super) base: Option<WitnessRow>,
    /// The zone that it was made from, as the set of the clients held it.
    pub(super) source: Arc<Zone>,
    /// The octets of the zone before, after a large run.
    pub(super) before: Option<usize>,
    /// The share of the version in the memory, which goes back with this work.
    pub(super) _room: Option<Room>,
}

/// How many records more than `source`, the zone that serves, `version` has.
fn adds(version: &Zone, source: &Zone) -> usize {
    version.served_count().saturating_sub(source.served_count())
}

/// Each zone with a write that did not end, by its id. Only a turn of the held gate reaches it.
#[derive(Debug, Default)]
pub(in crate::command) struct Unsettled {
    open: Mutex<BTreeMap<ZoneId, Open>>,
    /// The command of each end of a hold with no signed zone that is not at its end, by the apex in
    /// lowercased wire form. No zone has to be there.
    leaves: Mutex<BTreeMap<Vec<u8>, CommandId>>,
    /// Each zone that the start stopped because the disk took no write for its proof.
    unproven: Mutex<BTreeMap<ZoneId, Unproven>>,
    /// What the replay of the start proved of the journal of each zone with a signing policy, and the
    /// last frame of each update since then.
    start: Mutex<Option<Arc<Replayed>>>,
    /// A published version has the change of a command whose end the ledger did not take.
    ends: AtomicBool,
    /// The write of each zone whose end the ledger did not take. The one of a change of records is in
    /// the results that the server owes.
    late: Mutex<BTreeMap<ZoneId, LateEnd>>,
    /// Each update whose result is not known, with its share in the doubt of its zone, which the
    /// query path reads. An owner of the start has its own command here too.
    doubts: Mutex<BTreeMap<CommandId, DoubtShare>>,
    /// The zone of each write that asked for work with no lock and is not at its end.
    runs: Arc<Mutex<Vec<ZoneId>>>,
}

/// A zone in the list of the writes that asked for a run. It leaves the list as this drops, after a
/// panic too.
#[derive(Debug)]
pub(super) struct Listed {
    runs: Arc<Mutex<Vec<ZoneId>>>,
    zone: ZoneId,
}

/// The place of a write in the list of the runs, which its caller owns: it is empty until a turn asks
/// for a run. A share in the doubt of the zone has to end before it, because a freeze takes a doubt with
/// no run for an end that the ledger did not take.
#[derive(Debug, Default)]
pub(in crate::command) struct InRuns(RefCell<Option<Listed>>);

impl InRuns {
    pub(super) fn enters(&self, zone: impl FnOnce() -> Listed) {
        self.0.borrow_mut().get_or_insert_with(zone);
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = runs.iter().position(|zone| *zone == self.zone) {
            runs.swap_remove(at);
        }
    }
}

impl Unsettled {
    /// Put the zone `id` into the list of the writes that asked for a run.
    pub(super) fn lists(&self, id: &ZoneId) -> Listed {
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        runs.push(id.clone());
        Listed {
            runs: Arc::clone(&self.runs),
            zone: id.clone(),
        }
    }

    /// Whether a write of the zone `id` asked for a run and is not at its end.
    pub(in crate::command) fn has_run(&self, id: &ZoneId) -> bool {
        let runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        runs.contains(id)
    }

    /// What the zone `id` owes.
    pub(super) fn of(&self, id: &ZoneId) -> Option<Open> {
        self.held().get(id).cloned()
    }

    /// Say what the zone `id` owes now, or that it owes nothing.
    pub(super) fn put(&self, id: &ZoneId, open: Option<Open>) {
        let mut held = self.held();
        match open {
            Some(open) => held.insert(id.clone(), open),
            None => held.remove(id),
        };
    }

    /// The command of the write of `id` that has no known end, where one is open.
    pub(in crate::command) fn write_of(&self, id: &ZoneId) -> Option<CommandId> {
        match self.held().get(id) {
            Some(Open::Journal(work)) => Some(work.ends.command().clone()),
            _ => None,
        }
    }

    /// Whether the open work of some zone ends `command`.
    pub(in crate::command) fn has_write(&self, command: &CommandId) -> bool {
        let held = self.held();
        let mut open = held.values();
        open.any(|open| matches!(open, Open::Journal(work) if work.ends.command() == command))
    }

    /// Say which end of the last write of the zone `id` the ledger did not take, or that it has it.
    pub(super) fn late(&self, id: &ZoneId, late: Option<LateEnd>) {
        let mut held = self.late.lock().unwrap_or_else(PoisonError::into_inner);
        match late {
            Some(late) => held.insert(id.clone(), late),
            None => held.remove(id),
        };
    }

    /// The command of the last write of the zone `id`, where the ledger did not take its end.
    pub(super) fn late_of(&self, id: &ZoneId) -> Option<CommandId> {
        let held = self.late.lock().unwrap_or_else(PoisonError::into_inner);
        held.get(id).map(|late| late.command.clone())
    }

    /// Each zone with an end that the ledger did not take.
    pub(super) fn lates(&self) -> BTreeMap<ZoneId, LateEnd> {
        let held = self.late.lock().unwrap_or_else(PoisonError::into_inner);
        held.clone()
    }

    /// The command of the change of the keys of `id`, where one is open.
    pub(super) fn keys_of(&self, id: &ZoneId) -> Option<CommandId> {
        match self.held().get(id) {
            Some(Open::Keys(work)) => Some(work.command.clone()),
            _ => None,
        }
    }

    /// Whether the zone `id` waits for its key file alone, so a freeze and a thaw of it go on.
    pub(super) fn is_key_alone(&self, id: &ZoneId) -> bool {
        matches!(self.held().get(id), Some(Open::Keys(work)) if work.is_alone)
    }

    /// The command of the change that a person asked for and that `id` still waits for.
    pub(super) fn command_of(&self, id: &ZoneId) -> Option<CommandId> {
        match self.held().get(id)? {
            Open::Keys(work) => Some(work.command.clone()),
            Open::Release(work) => Some(work.command.clone()),
            Open::Row(_) | Open::Rename(_) | Open::Journal(_) | Open::Freeze(_) => None,
        }
    }

    /// Whether the change `command` of keys is open here.
    pub(super) fn has_keys(&self, command: &CommandId) -> bool {
        let held = self.held();
        let mut open = held.values();
        open.any(|open| matches!(open, Open::Keys(work) if work.command == *command))
    }

    /// The start serves the version of the row of the zone `id`, so a change of keys whose result the
    /// ledger has owes nothing more.
    pub(super) fn is_served(&self, id: &ZoneId) {
        let mut held = self.held();
        if matches!(held.get(id), Some(Open::Keys(work)) if matches!(work.stage, Stage::Serving)) {
            held.remove(id);
        }
    }

    /// Each zone that owes something.
    pub(super) fn zones(&self) -> Vec<ZoneId> {
        self.held().keys().cloned().collect()
    }

    /// Whether nobody knows how the journal of the zone `id` ends.
    pub(super) fn is_uncertain(&self, id: &ZoneId) -> bool {
        matches!(
            self.held().get(id),
            Some(Open::Journal(_) | Open::Freeze(_))
        )
    }

    /// Each zone with an update or a freeze whose result is not known, and whether it is a freeze.
    pub(in crate::command) fn uncertain(&self) -> BTreeMap<ZoneId, bool> {
        let held = self.held();
        let each = held.iter().filter_map(|(id, open)| match open {
            Open::Journal(_) => Some((id.clone(), false)),
            Open::Freeze(_) => Some((id.clone(), true)),
            Open::Row(_) | Open::Rename(_) | Open::Keys(_) | Open::Release(_) => None,
        });
        each.collect()
    }

    /// The version of each update whose result is not known, but the one of the zone `but`. Its
    /// journal can have the update, so each change of another zone is judged beside it.
    pub(in crate::command) fn waiting_but(&self, but: Option<&ZoneId>) -> Vec<Arc<Zone>> {
        let held = self.held();
        let others = held.iter().filter(|(id, _)| Some(*id) != but);
        others
            .filter_map(|(_, open)| match open {
                Open::Journal(work) => Some(Arc::clone(&work.version)),
                _ => None,
            })
            .collect()
    }

    /// What the versions that wait for their row add to the records of the zones that serve, but for
    /// the one of the zone `but`.
    pub(super) fn records_but(&self, but: Option<&ZoneId>) -> usize {
        let held = self.held();
        let others = held.iter().filter(|(id, _)| Some(*id) != but);
        others
            .map(|(_, open)| match open {
                Open::Row(work) => adds(&work.version, &work.source),
                Open::Journal(work) => adds(&work.version, &work.source),
                Open::Rename(_) | Open::Freeze(_) => 0,
                Open::Keys(work) => work.adds(),
                Open::Release(work) => work.adds(),
            })
            .fold(0, usize::saturating_add)
    }

    /// Keep what the start proved, for the ends of the commands that a later version has.
    pub(in crate::command) fn keep_start(&self, start: Replayed) {
        *self.start.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(start));
    }

    /// Say that each zone of `zones` serves a version with this source now, which has every frame
    /// that the start proved.
    pub(super) fn serves_from(&self, zones: &[(ZoneId, zone::ContentDigest)]) {
        let mut start = self.start.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(start) = start.as_mut() {
            Arc::make_mut(start).serves_from(zones);
        }
    }

    /// Say that the zone `id` serves `source`, and that `source` has the whole journal, which ends at
    /// `end`. A renewal then ends the commands up to it.
    pub(super) fn ends_at(
        &self,
        id: &ZoneId,
        journal: [u8; 16],
        end: JournalEnd,
        source: zone::ContentDigest,
    ) {
        let mut start = self.start.lock().unwrap_or_else(PoisonError::into_inner);
        let start = start.get_or_insert_default();
        Arc::make_mut(start).ends_at(id, journal, end, source);
    }

    /// Keep `doubt`, the share of `command` in the doubt of its zone, until its result is known.
    pub(super) fn doubt(&self, command: &CommandId, doubt: DoubtShare) {
        self.doubts().insert(command.clone(), doubt);
    }

    /// Whether the result of `command` is not known.
    pub(super) fn is_in_doubt(&self, command: &CommandId) -> bool {
        self.doubts().contains_key(command)
    }

    /// The result of `command` is known.
    pub(super) fn end_doubt(&self, command: &CommandId) {
        drop(self.doubts().remove(command));
    }

    fn doubts(&self) -> std::sync::MutexGuard<'_, BTreeMap<CommandId, DoubtShare>> {
        self.doubts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forget what the start proved, as for a zone that a save signed after it.
    #[cfg(all(test, debug_assertions))]
    pub(super) fn forget_start(&self) {
        *self.start.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub(super) fn start(&self) -> Option<Arc<Replayed>> {
        self.start
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Say whether a command that a published version ends still waits for the ledger.
    pub(in crate::command) fn ends_again(&self, is: bool) {
        self.ends.store(is, Ordering::Relaxed);
    }

    /// What [`Self::ends_again`] said last.
    pub(super) fn has_ends(&self) -> bool {
        self.ends.load(Ordering::Relaxed)
    }

    /// Whether a later try has something to end here.
    pub(in crate::command) fn owes(&self) -> bool {
        self.has_ends()
            || !self.held().is_empty()
            || !self.leaves_held().is_empty()
            || !self.unproven_held().is_empty()
    }

    /// Say that the start stopped the zone `id` for a proof that waits for the disk, or that it does not
    /// wait any more.
    pub(super) fn put_unproven(&self, id: &ZoneId, unproven: Option<Unproven>) {
        let mut held = self.unproven_held();
        match unproven {
            Some(unproven) => held.insert(id.clone(), unproven),
            None => held.remove(id),
        };
    }

    /// Each zone whose proof waits for the disk.
    pub(super) fn unproven(&self) -> BTreeMap<ZoneId, Unproven> {
        self.unproven_held().clone()
    }

    fn unproven_held(&self) -> std::sync::MutexGuard<'_, BTreeMap<ZoneId, Unproven>> {
        self.unproven.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say which command ends the hold of the name `apex` now, or that none does.
    pub(super) fn put_leave(&self, apex: &[u8], command: Option<&CommandId>) {
        let mut leaves = self.leaves_held();
        match command {
            Some(command) => leaves.insert(apex.to_vec(), command.clone()),
            None => leaves.remove(apex),
        };
    }

    /// Each name whose hold a command ends, with that command.
    pub(super) fn leaves(&self) -> Vec<(Vec<u8>, CommandId)> {
        let leaves = self.leaves_held();
        let leaves = leaves.iter();
        leaves
            .map(|(apex, command)| (apex.clone(), command.clone()))
            .collect()
    }

    fn leaves_held(&self) -> std::sync::MutexGuard<'_, BTreeMap<Vec<u8>, CommandId>> {
        self.leaves.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether one more version can wait in memory for its row.
    pub(super) fn takes_a_row(&self) -> bool {
        let waits = |open: &&Open| match open {
            Open::Row(_) | Open::Journal(_) => true,
            Open::Rename(_) | Open::Freeze(_) => false,
            Open::Release(_) => true,
            Open::Keys(work) => work.has_a_version(),
        };
        self.held().values().filter(waits).count() < MOST_ROWS
    }

    /// Whether one more change of keys can be open. One of a zone in a hold counts here alone.
    pub(super) fn takes_keys(&self) -> bool {
        let is_keys = |open: &&Open| matches!(open, Open::Keys(_));
        self.held().values().filter(is_keys).count() < MOST_ROWS
    }

    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<ZoneId, Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
