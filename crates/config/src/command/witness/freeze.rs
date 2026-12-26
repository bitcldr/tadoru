//! `freeze-uncertain`.
//!
//! The journal is the only record of a freeze, and a frame of it can be gone. Each start finds,
//! for each zone of the operator, whether its freeze state is in doubt: its journal does not read,
//! its journal is gone though something knows that it had one, or a cut or a remake made it and
//! did not read the journal that it replaced. The start finds the doubts whether or not it holds
//! the serial witness, because the command applier records what it read when it makes a missing
//! journal again. Where the process holds the witness, every publish stops a zone in doubt with
//! [`STOP_FREEZE_UNCERTAIN`] until the process ends, by its id, so no serve gate judges it and no
//! `SerialMove` writes into a zone that an operator froze. `tadoru zone journal settle-freeze` is
//! the way out: a statement of the operator that binds a journal of the zone. A start
//! trusts the reading of a journal that an activated statement binds, and a cut or a remake
//! carries the statement where it records `read`, since the statement makes the journal that it
//! replaced certain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::super::ConfigManager;

/// The reason of a stop for a zone whose freeze state is not certain.
pub const STOP_FREEZE_UNCERTAIN: &str = "freeze-uncertain";

/// Why the freeze state of a zone is not certain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum FreezeDoubt {
    /// Its journal is damaged, and the start stops the zone for it.
    Unread,
    /// A read of its journal or of the ledger failed, or a write that the reading makes, which
    /// proves nothing of the journal.
    Failed,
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

/// What the start found of the freeze state of the zones.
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
            Self::Unread | Self::Failed => "unread",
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
            Self::Replaced { journal, .. } => Some(super::super::stopped::remake::hex(journal)),
            Self::Unread | Self::Failed | Self::Gone => None,
        }
    }

    /// The reason of the stop of zone `id`, with its way out: `tadoru zone journal settle-freeze`
    /// with its flags. A gone journal takes `--not-frozen` alone.
    pub(in crate::command) fn reason(&self, id: &zone::ZoneId) -> String {
        let command = "tadoru zone journal settle-freeze";
        let zone = super::zone_argument(id);
        let both = format!(
            "`{command} --not-frozen {zone}`, or `{command} --frozen-at <serial> {zone}` with the \
             serial at the head of its journal where it was frozen"
        );
        match self {
            Self::Unread => format!(
                "{STOP_FREEZE_UNCERTAIN}: the journal of zone {id} does not read to its end, so a \
                 freeze in it can be lost. Stop the server, cut or remake the journal, and then \
                 state the freeze state of the zone with {both}. If the cut says that the start \
                 does not stop the zone for its journal, start the server again. If the cut refuses \
                 the journal itself, and the remake refuses because the journal ends in a freeze, \
                 the journal has to leave its place. {}",
                super::journal_aside(id)
            ),
            Self::Failed => format!(
                "{STOP_FREEZE_UNCERTAIN}: this start could not read the journal of zone {id} to its \
                 end, so a freeze in it is not known. The journal itself can be whole, so leave it \
                 in its place, and start the server again. If the read fails again, repair the \
                 cause that the log names, or restore a backup"
            ),
            Self::Gone => format!(
                "{STOP_FREEZE_UNCERTAIN}: the journal of zone {id} is gone, and it can have held a \
                 freeze. Stop the server, and state `{command} --not-frozen {zone}`, or restore \
                 a backup"
            ),
            Self::Replaced { journal, by } => {
                let journal = super::super::stopped::remake::hex(journal);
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
                     {both}"
                )
            }
        }
    }
}

impl ConfigManager {
    /// Keep `doubts`, what the reading of each zone of `read` found, for the whole process: the
    /// start gives every zone that it read, and a generation each zone that it brings to serve
    /// under an id that this process did not read. A doubt that the process holds stays, so a zone
    /// deleted and made again under its id stays in doubt. Each new doubt logs its line: an error
    /// where the process holds the witness, which stops the zone, and else a line at debug, since
    /// with no witness a doubt stops no zone.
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

    /// The doubt that the ledger gives the journal `current` of zone `id`, which reads it whole:
    /// back from `current` over each cut, to the journal that began its numbering, a first journal
    /// or a remake. A cut or a remake whose writer did not record `read` or `held` is a doubt, and
    /// so is one of an older build, which recorded nothing, a journal that the ledger does not
    /// hold, a row that names another zone, and a read of the ledger that fails. A row from before
    /// migration 5 names no zone. The caller read the header of `current`, which names the zone, so
    /// its row may name none. A row behind it that names none is a doubt, since nothing says whose
    /// history it holds. A first journal holds its own history whole, so it ends the walk with no
    /// doubt.
    pub(in crate::command) fn replacement_doubt(
        &self,
        id: &zone::ZoneId,
        current: [u8; 16],
    ) -> Option<FreezeDoubt> {
        self.replacement_walk(id, current).err()
    }

    /// The walk of [`ConfigManager::replacement_doubt`]: the statement that ended it, where one
    /// did, or the doubt.
    fn replacement_walk(
        &self,
        id: &zone::ZoneId,
        current: [u8; 16],
    ) -> Result<Option<state::FreezeStatement>, FreezeDoubt> {
        let unknown = |journal: [u8; 16], why: String| {
            Err(FreezeDoubt::Replaced {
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
            // A row of another zone holds nothing of the history of this one, and a row behind the
            // current journal that names no zone may be one.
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
            // A statement of the operator that binds this journal makes its reading certain, and
            // the walk reached it over writers that read what they replaced.
            if let Some(statement) = self.statement_binding(id, Some(journal), false) {
                return Ok(Some(statement));
            }
            let replacement = match self.control.replacement(journal) {
                Ok(replacement) => replacement,
                Err(error) => return unknown(journal, error.to_string()),
            };
            let (cut, from) = match replacement {
                None => return Ok(None),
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
                return Err(FreezeDoubt::Replaced { journal, by });
            }
            // A remake begins a numbering of its own, and a cut keeps the frames of the journal
            // that it cut, so the walk goes on to that journal.
            let Some(from) = from else {
                return Ok(None);
            };
            journal = from;
        }
    }

    /// The doubt of the freeze state of zone `id` that a reading `reader` gives: a journal that is
    /// `gone`, or the walk back from `journal`, the journal that it read whole,
    /// each with the statements of the operator. Every reader takes it: the start, a
    /// generation of an id that the process did not read, and a command with the server stopped.
    /// Where a statement settles a doubt, the start logs it.
    pub(in crate::command) fn doubt_of_reading(
        &self,
        id: &zone::ZoneId,
        gone: bool,
        journal: Option<[u8; 16]>,
        reader: crate::command::journal::updates::ReadFor,
    ) -> Option<FreezeDoubt> {
        let (doubt, statement) = match (gone, journal) {
            (true, _) => match self.statement_binding(id, self.gone_journal(id), true) {
                Some(statement) => (None, Some(statement)),
                None => (Some(FreezeDoubt::Gone), None),
            },
            (false, Some(journal)) => match self.replacement_walk(id, journal) {
                Ok(statement) => (None, statement),
                Err(doubt) => (Some(doubt), None),
            },
            (false, None) => (None, None),
        };
        if let Some(statement) = statement
            && reader == crate::command::journal::updates::ReadFor::Start
        {
            let journal = statement
                .journal
                .map(|journal| super::super::stopped::remake::hex(&journal))
                .unwrap_or_default();
            let (stated, serial) = match statement.stated {
                state::Stated::NotFrozen => ("not-frozen", None),
                state::Stated::FrozenAt(serial) => ("frozen-at", Some(serial.value())),
            };
            let line = "the freeze state of a zone is certain by the statement of an operator";
            match self.witness_lock().is_some() {
                true => tracing::info!(
                    zone = %id,
                    journal,
                    statement = stated,
                    serial,
                    command = %statement.command,
                    actor = statement.actor,
                    "{line}"
                ),
                false => tracing::debug!(
                    zone = %id,
                    journal,
                    statement = stated,
                    serial,
                    command = %statement.command,
                    actor = statement.actor,
                    "{line}"
                ),
            }
        }
        doubt
    }

    /// The activated statement of zone `id` that binds `journal`, where the ledger holds one.
    /// With `gone`, only a statement made over a gone journal counts: a statement over
    /// a journal that read says nothing of the frames that the journal took after it and then
    /// lost with its file. A ledger that cannot be read gives none, so the doubt stands.
    pub(in crate::command) fn statement_binding(
        &self,
        id: &zone::ZoneId,
        journal: Option<[u8; 16]>,
        gone: bool,
    ) -> Option<state::FreezeStatement> {
        self.control
            .freeze_statements_of(id.as_str())
            .ok()?
            .into_iter()
            .rev()
            .find(|statement| {
                statement.state == tadoru_core::CommandState::Activated
                    && statement.journal == journal
                    && (!gone || statement.on == state::StatedOn::Gone)
            })
    }

    /// The journal that a statement of a gone journal of zone `id` binds: the journal of the zone
    /// that the ledger records last, or `None` where it records none. Any journal that a
    /// writer records for the zone after the statement is another, so the statement then binds
    /// nothing. A ledger that cannot be read gives the id of zeros, which no statement binds.
    pub(in crate::command) fn gone_journal(&self, id: &zone::ZoneId) -> Option<[u8; 16]> {
        match self.control.journals_of(id.as_str(), &[]) {
            Ok(journals) => journals
                .iter()
                .rev()
                .find(|journal| journal.row.zone.as_deref() == Some(id.as_str()))
                .map(|journal| journal.journal),
            Err(_) => Some([0; 16]),
        }
    }

    /// Whether this process read the freeze state of zone `id`, at its start or in a generation,
    /// with or without a doubt.
    pub(in crate::command) fn freeze_state_read(&self, id: &zone::ZoneId) -> bool {
        self.freeze_doubts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read
            .contains(id)
    }

    /// Whether this process read the freeze state of zone `id`, at its start or in a generation,
    /// and found no doubt: the command applier then makes a missing journal of the zone again as
    /// `held`.
    pub(in crate::command) fn freeze_state_held(&self, id: &zone::ZoneId) -> bool {
        let held = self
            .freeze_doubts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.read.contains(id) && !held.doubts.contains_key(id)
    }

    /// The freeze state of journal `from` of zone `id`, where `bytes` hold it whole to its known
    /// end: a header of this zone and of that journal, no damage and no short frame, its marks in
    /// the order that a writer makes, and no sequence past its end that the ledger or a head of
    /// this process knows. `None` where any of that fails, or the ledger cannot
    /// say.
    pub(in crate::command) fn whole_state(
        &self,
        id: &zone::ZoneId,
        from: [u8; 16],
        bytes: Option<&[u8]>,
    ) -> Option<zone::journal::Freezing> {
        let reading = zone::journal::outline(bytes?).ok()?;
        if reading.header.zone != *id
            || reading.header.id.octets() != from
            || reading.end != zone::journal::End::Whole
            || !matches!(self.try_knows_past(from, reading.sequence()), Ok(false))
        {
            return None;
        }
        reading.state().ok()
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

    /// The reason of the doubt of the freeze state of zone `id` that this process holds, where it
    /// holds the serial witness: the files of the zone wait for a statement and a start. `None`
    /// where the process holds no witness: with none, a doubt stops no zone, so such an edit
    /// passes.
    pub(in crate::command) fn doubt_held(&self, id: &zone::ZoneId) -> Option<String> {
        if !self.holds_witness() {
            return None;
        }
        self.freeze_doubt_of(id).map(|doubt| doubt.reason(id))
    }

    /// Whether this process holds the serial witness.
    pub(in crate::command) fn holds_witness(&self) -> bool {
        self.witness_lock().is_some()
    }

    /// The reason of the doubt of the freeze state of zone `id`, whose journal is not there, before
    /// the first replay of this process, as the replay of the start would find it, where the
    /// process holds the serial witness. The pass of the start adopts the edits that
    /// wait before the replay reads the journals, so it asks here for each zone whose files changed.
    /// The journal is gone where the running revision marks or lists the zone, or the ledger records
    /// one in place, as the replay reads it, unless a statement made over a gone journal binds it.
    /// Where the revision cannot be read, the doubt stands: the files then wait until the replay,
    /// and the next pass takes them where the replay finds none.
    pub(in crate::command) fn gone_before_replay(&self, id: &zone::ZoneId) -> Option<String> {
        if !self.holds_witness() {
            return None;
        }
        // With no revision, nothing places the zone against a journal.
        let placed = match self.generations.current() {
            Ok(None) => false,
            Ok(Some(revision)) => match self.recorded_generation(revision) {
                Ok(Some(record)) => {
                    record
                        .journals
                        .iter()
                        .any(|marks| marks.zone == id.as_str())
                        || record.unmarked.iter().any(|zone| zone == id.as_str())
                }
                Ok(None) | Err(_) => true,
            },
            Err(_) => true,
        };
        let gone = placed || self.had_journal(id);
        self.doubt_of_reading(
            id,
            gone,
            None,
            crate::command::journal::updates::ReadFor::Generation,
        )
        .map(|doubt| doubt.reason(id))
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

/// What a cut or a remake records of the journal that it replaces: `read` where
/// it read that journal `whole`, that journal was itself `certain`, and the new journal `kept` its
/// freeze state, and else `unread`.
pub(in crate::command) fn read_of(whole: bool, certain: bool, kept: bool) -> state::FreezeRead {
    match whole && certain && kept {
        true => state::FreezeRead::Read,
        false => state::FreezeRead::Unread,
    }
}
