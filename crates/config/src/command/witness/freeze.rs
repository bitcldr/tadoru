//! `freeze-uncertain` (ADR-194 Decision 9, ADR-309, `docs/12-zone-replication/01-serial-witness.md`,
//! "The freeze").
//!
//! The journal is the only record of a freeze, and a frame of it can be gone. Each start finds,
//! for each zone of the operator, whether its freeze state is in doubt: its journal does not read,
//! its journal is gone though something knows that it had one, or a cut or a remake made it and
//! did not read the journal that it replaced. The start finds the doubts whether or not it holds
//! the serial witness, because the command applier records what it read when it makes a missing
//! journal again. Where the process holds the witness, every publish stops a zone in doubt with
//! [`STOP_FREEZE_UNCERTAIN`] until the process ends, by its id, so no serve gate judges it and no
//! `SerialMove` writes into a zone that an operator froze. `tadoru zone journal settle-freeze` is
//! the way out (task 15).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::super::ConfigManager;

/// The reason of a stop for a zone whose freeze state is not certain.
pub const STOP_FREEZE_UNCERTAIN: &str = "freeze-uncertain";

/// Why the freeze state of a zone is not certain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum FreezeDoubt {
    /// The reading of its journal at the start stops the zone for its journal.
    Unread,
    /// Its journal is gone, and the ledger or the running revision knows that it had one.
    Gone,
}

/// What the start found of the freeze state of the zones (ADR-309).
#[derive(Debug, Default)]
pub(in crate::command) struct FreezeDoubts {
    /// Each zone that the start, or a generation of this process, read, in doubt or not.
    read: BTreeSet<zone::ZoneId>,
    /// Each zone in doubt, with why.
    doubts: BTreeMap<zone::ZoneId, FreezeDoubt>,
}

impl FreezeDoubt {
    /// The words of the log field `cause`.
    fn cause(&self) -> &'static str {
        match self {
            Self::Unread => "unread",
            Self::Gone => "gone",
        }
    }

    /// The reason of the stop of zone `id`, with its way out. The command and its flags are task
    /// 15, which sets the words of the way out as it builds it.
    pub(in crate::command) fn reason(&self, id: &zone::ZoneId) -> String {
        let state = format!("tadoru zone journal settle-freeze {id}");
        match self {
            Self::Unread => format!(
                "{STOP_FREEZE_UNCERTAIN}: the journal of zone {id} does not read to its end, so a \
                 freeze in it can be lost. Stop the server, cut or remake the journal, and state \
                 the freeze state of the zone with `{state}`"
            ),
            Self::Gone => format!(
                "{STOP_FREEZE_UNCERTAIN}: the journal of zone {id} is gone, and it can have held a \
                 freeze. Stop the server, and state the freeze state of the zone with `{state}`, \
                 or restore a backup"
            ),
        }
    }
}

impl ConfigManager {
    /// Keep `doubts`, what the reading of each zone of `read` found (ADR-309), for the whole
    /// process: the start gives every zone that it read, and a generation each zone that it brings
    /// to serve under an id that this process did not read. A doubt that the process holds stays,
    /// so a zone deleted and made again under its id stays in doubt. Each new doubt logs its line:
    /// an error where the process holds the witness, which stops the zone, and else a line at
    /// debug, since the zone then serves as phase 09 serves it.
    pub(in crate::command) fn note_freeze_doubts(
        &self,
        read: impl IntoIterator<Item = zone::ZoneId>,
        doubts: Vec<(zone::ZoneId, FreezeDoubt)>,
    ) {
        let stops = self.witness_lock().is_some();
        let mut held = self
            .freeze_doubts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.read.extend(read);
        for (id, doubt) in doubts {
            if held.doubts.contains_key(&id) {
                continue;
            }
            let way_out = doubt.reason(&id);
            match stops {
                true => tracing::error!(
                    zone = %id,
                    cause = doubt.cause(),
                    %way_out,
                    "a zone serves nothing: its freeze state is not certain"
                ),
                false => tracing::debug!(
                    zone = %id,
                    cause = doubt.cause(),
                    "the freeze state of a zone is not certain, and no serial witness is held"
                ),
            }
            held.read.insert(id.clone());
            held.doubts.insert(id, doubt);
        }
    }

    /// The doubt of the freeze state of zone `id` that this process holds, or `None`.
    pub(in crate::command) fn freeze_doubt_of(&self, id: &zone::ZoneId) -> Option<FreezeDoubt> {
        self.freeze_doubts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .doubts
            .get(id)
            .cloned()
    }

    /// The stop of each zone of `zones` that the witness covers and whose freeze state is in
    /// doubt, with its reason, for every publish of this process. Nothing where the process holds
    /// no witness.
    pub(in crate::command) fn freeze_stops_of(
        &self,
        zones: &zone::Zones,
    ) -> Vec<(zone::ZoneId, Arc<str>)> {
        if self.witness_lock().is_none() {
            return Vec::new();
        }
        let held = self
            .freeze_doubts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        zones
            .iter()
            .filter(|zone| super::witnessed(zone))
            .filter_map(|zone| {
                held.doubts
                    .get(zone.id())
                    .map(|doubt| (zone.id().clone(), Arc::from(doubt.reason(zone.id()))))
            })
            .collect()
    }
}
