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
    /// The journal that it reads was made by a cut or a remake that did not read the journal that
    /// it replaced, or by one of an older build, which said nothing: `journal` is the cut or the
    /// remake.
    Replaced { journal: [u8; 16], by: ReplacedBy },
}

/// What made the journal of a [`FreezeDoubt::Replaced`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum ReplacedBy {
    /// A cut that did not read what it dropped.
    Cut,
    /// A remake that did not read the journal that it replaced.
    Remake,
    /// A cut or a remake of an older build, which recorded nothing of what it read.
    OlderBuild,
    /// A journal that the ledger does not hold, or a read of the ledger that failed, as the words
    /// say.
    Unknown(String),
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
            Self::Replaced { by, .. } => match by {
                ReplacedBy::Cut => "cut",
                ReplacedBy::Remake => "remake",
                ReplacedBy::OlderBuild => "older-build",
                ReplacedBy::Unknown(_) => "unknown",
            },
        }
    }

    /// The journal of the doubt, in hex, where it names one.
    fn journal(&self) -> Option<String> {
        match self {
            Self::Replaced { journal, .. } => Some(super::super::remake::hex(journal)),
            Self::Unread | Self::Gone => None,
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
            Self::Replaced { journal, by } => {
                let journal = super::super::remake::hex(journal);
                let made = match by {
                    ReplacedBy::Cut => String::from(
                        "was made by a cut that did not read the journal that it replaced to its \
                         end",
                    ),
                    ReplacedBy::Remake => String::from(
                        "was made by a remake that did not read the journal that it replaced to \
                         its end",
                    ),
                    ReplacedBy::OlderBuild => String::from(
                        "was made by a cut or a remake of an older build, which did not record \
                         what it read",
                    ),
                    ReplacedBy::Unknown(why) => format!("cannot say how it was made: {why}"),
                };
                format!(
                    "{STOP_FREEZE_UNCERTAIN}: journal {journal} of zone {id} {made}, so a freeze \
                     can be lost. Stop the server, and state the freeze state of the zone with \
                     `{state}`"
                )
            }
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
            let journal = doubt.journal().unwrap_or_default();
            match stops {
                true => tracing::error!(
                    zone = %id,
                    journal,
                    cause = doubt.cause(),
                    %way_out,
                    "a zone serves nothing: its freeze state is not certain"
                ),
                false => tracing::debug!(
                    zone = %id,
                    journal,
                    cause = doubt.cause(),
                    "the freeze state of a zone is not certain, and no serial witness is held"
                ),
            }
            held.read.insert(id.clone());
            held.doubts.insert(id, doubt);
        }
    }

    /// The doubt that the ledger gives the journal `current` of zone `id`, which reads it whole
    /// (ADR-309): back from `current` over each cut, to the journal that began its numbering, a
    /// first journal or a remake. A cut or a remake whose writer did not record `read` or `held`
    /// is a doubt, and so is one of an older build, which recorded nothing, a journal that the
    /// ledger does not hold, a row that names another zone, and a read of the ledger that fails.
    /// A row from before migration 5 names no zone. The caller read the header of `current`, which
    /// names the zone, so its row may name none. A row behind it that names none is a doubt, since
    /// nothing says whose history it holds (R-W122-001). A first journal holds its own history whole, so it ends the walk with no doubt.
    pub(in crate::command) fn replacement_doubt(
        &self,
        id: &zone::ZoneId,
        current: [u8; 16],
    ) -> Option<FreezeDoubt> {
        let unknown = |journal: [u8; 16], why: String| {
            Some(FreezeDoubt::Replaced {
                journal,
                by: ReplacedBy::Unknown(why),
            })
        };
        let mut journal = current;
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(journal) {
                return unknown(
                    journal,
                    String::from("the links of the ledger close a circle"),
                );
            }
            let row = match self.control.journal(journal) {
                Ok(Some(row)) => row,
                Ok(None) => return unknown(journal, String::from("the ledger holds no row of it")),
                Err(error) => return unknown(journal, error.to_string()),
            };
            // A row of another zone holds nothing of the history of this one (R-W12-002), and a
            // row behind the current journal that names no zone may be one (R-W122-001).
            match row.zone.as_deref() {
                Some(zone) if zone != id.as_str() => {
                    return unknown(
                        journal,
                        format!("the ledger holds it as a journal of zone {zone}"),
                    );
                }
                None if journal != current => {
                    return unknown(journal, String::from("its row of the ledger names no zone"));
                }
                Some(_) | None => {}
            }
            let replacement = match self.control.replacement(journal) {
                Ok(replacement) => replacement,
                Err(error) => return unknown(journal, error.to_string()),
            };
            let (cut, from) = match replacement {
                None => return None,
                Some(state::Replacement::Remake { .. }) => (false, None),
                Some(state::Replacement::Cut { from, .. }) => (true, Some(from)),
            };
            let by = match (row.freeze_read, cut) {
                (Some(state::FreezeRead::Read | state::FreezeRead::Held), _) => None,
                (Some(state::FreezeRead::Unread), true) => Some(ReplacedBy::Cut),
                (Some(state::FreezeRead::Unread), false) => Some(ReplacedBy::Remake),
                (None, _) => Some(ReplacedBy::OlderBuild),
            };
            if let Some(by) = by {
                return Some(FreezeDoubt::Replaced { journal, by });
            }
            // A remake begins a numbering of its own, and a cut keeps the frames of the journal
            // that it cut, so the walk goes on to that journal.
            journal = from?;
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
