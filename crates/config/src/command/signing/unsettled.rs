//! The signed versions whose last write has no known end, behind the gate of the applier.
//!
//! The disk is the truth. A stop of the server loses only what is here, and the next start judges
//! the same files and rows again.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use super::keys::{KeyWork, Stage};
use crate::command::journal::updates::Replayed;
use state::WitnessRow;
use tadoru_core::CommandId;
use zone::{Zone, ZoneId};

use super::admission::Room;
use super::version::NamedFile;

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

impl RowWork {
    /// How many records more than the zone that serves the version has.
    fn adds(&self) -> usize {
        let served = self.source.served_count();
        self.version.served_count().saturating_sub(served)
    }
}

/// Each zone with a write that did not end, by its id. Only a turn of the held gate reaches it.
#[derive(Debug, Default)]
pub(in crate::command) struct Unsettled {
    open: Mutex<BTreeMap<ZoneId, Open>>,
    /// What the replay of the start proved of the journal of each zone with a signing policy. No
    /// writer of this build changes such a journal, so it stands until the process ends.
    start: Mutex<Option<Arc<Replayed>>>,
    /// A published version has the change of a command whose end the ledger did not take.
    ends: AtomicBool,
}

impl Unsettled {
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

    /// The command of the change of the keys of `id`, where one is open.
    pub(super) fn keys_of(&self, id: &ZoneId) -> Option<CommandId> {
        match self.held().get(id) {
            Some(Open::Keys(work)) => Some(work.command.clone()),
            _ => None,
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

    /// What the versions that wait for their row add to the records of the zones that serve, but for
    /// the one of the zone `but`.
    pub(super) fn records_but(&self, but: Option<&ZoneId>) -> usize {
        let held = self.held();
        let adds = held.iter().filter(|(id, _)| Some(*id) != but);
        adds.map(|(_, open)| match open {
            Open::Row(work) => work.adds(),
            Open::Rename(_) => 0,
            Open::Keys(work) => work.adds(),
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
        self.has_ends() || !self.held().is_empty()
    }

    /// Whether one more version can wait in memory for its row.
    pub(super) fn takes_a_row(&self) -> bool {
        let waits = |open: &&Open| match open {
            Open::Row(_) => true,
            Open::Rename(_) => false,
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
