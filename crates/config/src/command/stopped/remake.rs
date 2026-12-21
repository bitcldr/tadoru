//! `tadoru zone journal remake`, for a run with the server stopped: the decision of
//! whether a zone takes a remake, which journal it replaces, and what it names, and the steps that
//! make it.

use dns_proto::Serial;
use tadoru_core::Revision;
use tadoru_core::{CommandId, CommandState};
use zone::Origin;
use zone::journal::Header;

use crate::command::StoppedHandle;
use crate::command::secondaries::Journalless;
use crate::command::{CommandError, ConfigManager};
use zone_store::journal::FILE;

/// A remake of the journal of a zone, decided before any of its steps.
#[derive(Debug, PartialEq, Eq)]
pub struct Remake {
    /// The zone.
    pub zone: zone::ZoneId,
    /// The running revision, which the remake records as its first.
    pub revision: tadoru_core::Revision,
    /// The journal that the remake replaces, which its link goes out of, or `None`.
    pub from: Option<[u8; 16]>,
    /// The commands at `received` with no revision that name the zone or name none. The remake
    /// decides none of them.
    pub waiting: Vec<CommandId>,
    /// What the zone loses.
    pub gone: Gone,
    /// What the remake read of the journal that it replaces, which the ledger keeps:
    /// `read` where it read that journal whole, that journal was certain, and it ended thawed.
    pub freeze_read: state::FreezeRead,
}

impl Remake {
    /// The line that `tadoru zone journal remake` prints where the remake records `unread`: the
    /// freeze state of the zone is not certain, and the statement to make before the next start.
    /// `None` where it records `read`.
    pub fn freeze_line(&self) -> Option<String> {
        unread_line(&self.zone, "remake", self.freeze_read)
    }
}

/// The line of a cut or a remake, `made`, of zone `id` that records `read`: `None` where it read
/// the journal that it replaced whole and certain, and else the words of `freeze-uncertain` with
/// the statement to make before the next start.
pub(in crate::command) fn unread_line(
    id: &zone::ZoneId,
    made: &str,
    read: state::FreezeRead,
) -> Option<String> {
    match read {
        state::FreezeRead::Read | state::FreezeRead::Held => None,
        state::FreezeRead::Unread => {
            let command = format!("tadoru zone journal settle-freeze {id}");
            Some(format!(
                "the freeze state of zone {id} is not certain after this {made}, so the next \
                 start stops the zone with {}. Before that start, state it with `{command} \
                 --not-frozen`, or with `{command} --frozen-at <serial>` and the serial at the \
                 head of its journal where the zone was frozen",
                crate::command::witness::STOP_FREEZE_UNCERTAIN
            ))
        }
    }
}

/// What a remake takes from a zone, as the command names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// The zone has an anchor. Its files hold the floor of the current journal, and `count`
    /// known transactions past it are gone.
    PastTheFloor { count: u64 },
    /// The zone has no anchor, and the remake replaces `journal`, of which the ledger knows the
    /// sequence `highest`, where it knows one.
    Replaced {
        journal: [u8; 16],
        highest: Option<u64>,
    },
    /// The zone has no anchor, and no journal is replaced.
    Nothing,
}

/// What [`StoppedHandle::decide_remake`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum RemakeDecision {
    /// A remake that an earlier run left was finished, `journal` is in place, and nothing is left.
    Finished { journal: [u8; 16] },
    /// The remake to make.
    Remake(Remake),
}

/// Why a journal command decides or makes nothing.
#[derive(Debug, thiserror::Error)]
pub enum JournalCommandError {
    /// The journal command does not run on this zone now.
    #[error("{0}")]
    Refused(String),
    /// What an earlier writer left could not be finished, or a step of this command after its
    /// record in the ledger failed: the move of the old journal aside, or the move of the new one
    /// into place.
    #[error("{0}")]
    Unfinished(String),
    /// The write of the new journal of this command, step 1 of the order of a new journal, failed
    /// before the ledger recorded anything, and the file was taken away again where it could be. A
    /// run again decides afresh.
    #[error("{0}")]
    Unmade(String),
    /// The record of this command in the ledger, step 2 of the order of a new journal, failed: the
    /// new journal, its link and the audit row in one transaction. The ledger may hold that
    /// transaction or not, so a run again finishes the work or decides afresh.
    #[error("{0}")]
    Uncertain(String),
    /// The new journal of this command is in place, and its record in place, step 5 of a cut or
    /// remake, failed. The ledger may hold that record or not: an update that landed can fail after
    /// it. A run again, or a start, records it in place where the ledger did not, and a run again
    /// that finds it recorded is refused, because the zone then replays.
    #[error("{0}")]
    Placed(String),
    /// A read of the ledger, or a write of the reading of the start such as the cut of a torn
    /// append, failed inside that reading, so nothing says whether the journal is whole.
    #[error("{0}")]
    Unreadable(String),
    /// A read or a write of the ledger or of the configuration failed.
    #[error(transparent)]
    Failed(#[from] CommandError),
}

impl From<state::StoreError> for JournalCommandError {
    fn from(error: state::StoreError) -> Self {
        Self::Failed(CommandError::from(error))
    }
}

impl JournalCommandError {
    /// The refusal of a journal command on zone `id` whose journal stands at a place that is not
    /// read, such as a named pipe, a socket or a link, in the words of the place and its way out. A
    /// failure of the file system is a reading that failed. Each read of `updates.jnl` by a journal
    /// command goes through held directories, with no link followed and no wait
    /// ([`zone_store::journal::held`]).
    pub(in crate::command) fn of_place(
        id: &zone::ZoneId,
        unread: &zone_store::journal::held::Unread,
    ) -> Self {
        use zone_store::journal::held::Unread;
        // The rule of a regular file is said only where the place breaks it.
        let rule = match unread {
            Unread::Link(_) | Unread::NotRegular(_) => {
                " A journal command reads only a regular file, through no link."
            }
            _ => "",
        };
        let said = format!(
            "the journal of zone {id} is not read: {unread}.{rule} {}",
            unread.way_out()
        );
        match unread {
            zone_store::journal::held::Unread::Io { .. } => Self::Unreadable(said),
            _ => Self::Refused(said),
        }
    }
}

/// What a journal command makes, which says when the finish of an earlier writer left
/// its work done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Work {
    Remake,
    Cut,
    /// A statement of a freeze state, which makes no journal.
    Statement,
}

/// What [`ConfigManager::prepare_journal_command`] found.
pub(in crate::command) enum Prepared {
    /// The finish put or recorded in place a journal of the work of the command, which the start
    /// does not stop: nothing is left to do.
    Finished([u8; 16]),
    /// The zone as the command reads it, past the refusals that every journal command shares.
    Read(Box<Read>),
}

/// A zone as a journal command reads it, once what an earlier writer left is finished.
pub(in crate::command) struct Read {
    /// The running revision, checked against its record.
    pub(in crate::command) revision: u64,
    /// The zone that the revision serves.
    pub(in crate::command) served: zone::Zone,
    /// The marks of the zone in the revision.
    pub(in crate::command) marks: Option<crate::generation::ZoneMarks>,
    /// Whether the revision lists the zone as unmarked.
    pub(in crate::command) listed: bool,
    /// The thaw of the zone that the revision commits, where it commits one.
    pub(in crate::command) thaw: Option<crate::generation::ThawRecord>,
    /// `STATE_ROOT/zones`.
    pub(in crate::command) zones_dir: std::path::PathBuf,
    /// The octets of `updates.jnl`, where it reads.
    pub(in crate::command) bytes: Option<Vec<u8>>,
    /// The chain of the zone and the rows that it read, where the zone has an anchor.
    pub(in crate::command) anchored:
        Option<(zone_store::journal::chain::Chain, Vec<state::ZoneJournal>)>,
    /// The commands that the ledger holds unfinished, none with a revision.
    pub(in crate::command) unfinished: Vec<state::Recorded>,
    /// The running revision with its zones at their files and unchecked, which
    /// [`ConfigManager::check_after`] builds the set of the next start from.
    pub(in crate::command) unserved: settings::Unserved,
}

/// The header that the reading of the start takes of `bytes`, the journal of zone `id`: a whole
/// reading of this zone that is not damaged, so the two readings of one run build one chain. The
/// extent reads every frame as the start does, and keeps none.
fn start_header(id: &zone::ZoneId, bytes: Option<&[u8]>) -> Option<Header> {
    bytes
        .and_then(|bytes| zone::journal::extent(bytes).ok())
        .filter(|reading| reading.header.zone == *id)
        .filter(|reading| !matches!(reading.end, zone::journal::End::Damaged { .. }))
        .map(|reading| reading.header)
}

impl ConfigManager {
    /// The freeze in which the whole frames of `bytes`, the journal of zone `id`, end, where it
    /// stands. The freeze that a thaw of the running generation follows, and that the journal does
    /// not hold yet, is no freeze that stands: that zone is thawed already.
    pub(in crate::command) fn standing_freeze(
        &self,
        id: &zone::ZoneId,
        bytes: Option<&[u8]>,
    ) -> Result<Option<zone::journal::Frozen>, CommandError> {
        let Some(Ok(reading)) = bytes.map(zone::journal::outline) else {
            return Ok(None);
        };
        let Ok(zone::journal::Freezing::Frozen(frozen)) = reading.state() else {
            return Ok(None);
        };
        if reading.header.zone != *id
            || self.thawed_by_waiting(id, frozen.sequence, frozen.serial)?
        {
            return Ok(None);
        }
        Ok(Some(frozen))
    }

    /// Whether the running generation thaws zone `id` from the freeze at `sequence` and `serial`,
    /// and the journal does not hold the thaw yet.
    pub(in crate::command) fn thawed_by_waiting(
        &self,
        id: &zone::ZoneId,
        sequence: u64,
        serial: Serial,
    ) -> Result<bool, CommandError> {
        Ok(self
            .waiting_thaw_record()?
            .filter(|(waiting, _, _)| waiting == id)
            .is_some_and(|(_, thaw, _)| {
                sequence.checked_add(1) == Some(thaw.sequence) && serial == thaw.serial_before
            }))
    }

    /// What a journal command reads of zone `id` before it decides, with the server
    /// stopped and its root claimed.
    ///
    /// It finishes first what an earlier writer left, as the applier does: a `.new` that holds the
    /// current journal goes into place, and any other `.new` to `updates.jnl.replaced`. Where
    /// `updates.jnl` holds the current journal and the ledger does not record it in place, it is
    /// recorded in place, where its reading is not damaged, which is narrower than the rule that a
    /// journal whose header reads is in place. Both come before the refusals. Where either finished
    /// the `work` of this command and the start does not stop the zone, there is nothing left to
    /// do, before the refusals too.
    ///
    /// It refuses a zone that the running revision does not hold, a command with a revision that
    /// a start has not settled, a name that is not a directory in place of the zone or of `zones/`,
    /// and a `pending.jnl`.
    pub(in crate::command) fn prepare_journal_command(
        &self,
        id: &zone::ZoneId,
        work: Work,
    ) -> Result<Prepared, JournalCommandError> {
        let refused = |problem: String| Err(JournalCommandError::Refused(problem));
        let Some(revision) = self.verified_current()? else {
            return refused("no revision is running, so no zone is held".to_string());
        };
        // The zones at their files, unchecked. The files can break a rule that a journal mends, so
        // the rules of a set run on the set that the next start serves after the command
        // ([`ConfigManager::check_after`]), and only for new work: a retry of a command that an
        // earlier run left finishes here first.
        let unserved = self.snapshot_of(revision)?;
        let Some(served) = unserved
            .zones
            .iter()
            .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
            .cloned()
        else {
            return refused(format!("revision {revision} holds no zone {id}"));
        };
        // A secondary and a catalog zone keep no journal, so no journal command makes one.
        if let Some(kind) = Journalless::in_unserved(&unserved, id) {
            return refused(kind.reason(id));
        }
        // The work of this command that the finish put in place or recorded in place, which
        // leaves nothing to do where the start does not stop the zone.
        let is_work = |journal: [u8; 16]| -> Result<bool, JournalCommandError> {
            let replacement = self.control.replacement(journal)?;
            Ok(match work {
                Work::Remake => matches!(replacement, Some(state::Replacement::Remake { .. })),
                Work::Cut => matches!(replacement, Some(state::Replacement::Cut { .. })),
                Work::Statement => false,
            })
        };
        let mut placed = None;
        let finished =
            self.finish_journal(id, revision.value())
                .map_err(|failure| match failure {
                    crate::command::UpdateFailed::Command(error) => {
                        JournalCommandError::Failed(error)
                    }
                    other => JournalCommandError::Unfinished(other.to_string()),
                })?;
        if let Some(journal) = finished
            && is_work(journal)?
        {
            placed = Some(journal);
        }
        let read = self.journal_read(id, revision.value(), unserved, served)?;
        if let Some((chain, journals)) = &read.anchored {
            let current = chain.current();
            let file_holds = start_header(id, read.bytes.as_deref())
                .map(|header| header.id.octets())
                == Some(current);
            let row = journals.iter().find(|journal| journal.journal == current);
            if file_holds && row.is_some_and(|row| !row.row.in_place) {
                self.control.record_in_place(current)?;
                tracing::warn!(zone = %id, "recorded in place a journal that the last writer left");
                if is_work(current)? {
                    placed = Some(current);
                }
            }
        }
        // A command whose work is finished this way stops there, before its refusals,
        // where the start does not stop the zone. Work damaged or lost since is made again.
        if let Some(journal) = placed
            && self.read_of_start(&read).is_ok()
        {
            return Ok(Prepared::Finished(journal));
        }
        let unfinished = self.control.unfinished()?;
        self.journal_refusals(id, work, &read, &unfinished)?;
        Ok(Prepared::Read(Box::new(Read { unfinished, ..read })))
    }

    /// What [`ConfigManager::prepare_journal_command`] reads of zone `id`, with its refusals, and
    /// with no write: it finishes nothing that an earlier writer left. So it can read a zone
    /// beside a running server, for a message that names a journal command only where the
    /// command can work ([`ConfigManager::cut_of`]).
    pub(in crate::command) fn read_journal_command(
        &self,
        id: &zone::ZoneId,
        work: Work,
    ) -> Result<Read, JournalCommandError> {
        let Some(revision) = self.verified_current()? else {
            return Err(JournalCommandError::Refused(
                "no revision is running, so no zone is held".to_string(),
            ));
        };
        let unserved = self.snapshot_of(revision)?;
        let Some(served) = unserved
            .zones
            .iter()
            .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
            .cloned()
        else {
            return Err(JournalCommandError::Refused(format!(
                "revision {revision} holds no zone {id}"
            )));
        };
        if let Some(kind) = Journalless::in_unserved(&unserved, id) {
            return Err(JournalCommandError::Refused(kind.reason(id)));
        }
        let read = self.journal_read(id, revision.value(), unserved, served)?;
        // Beside a running server, the command that asks is unfinished while it runs, and a start
        // settles every other one before a journal command runs, so no unfinished command refuses
        // this reading.
        self.journal_refusals(id, work, &read, &[])?;
        Ok(read)
    }

    /// Zone `id` of the running `revision` as a journal command reads it, `served` among the
    /// zones of `unserved`, with no write and no refusal but a revision with no record.
    fn journal_read(
        &self,
        id: &zone::ZoneId,
        revision: u64,
        unserved: settings::Unserved,
        served: zone::Zone,
    ) -> Result<Read, JournalCommandError> {
        let record = self
            .recorded_generation(Revision::new(revision))?
            .ok_or_else(|| {
                JournalCommandError::Refused(format!("revision {revision} has no record"))
            })?;
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str())
            .cloned();
        let listed = record.unmarked.iter().any(|zone| zone == id.as_str());
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        // Through held directories, so a named pipe at the place refuses the command at once.
        let bytes = zone_store::journal::held::read_in(&zones_dir, id)
            .map_err(|unread| JournalCommandError::of_place(id, &unread))?;
        let header = start_header(id, bytes.as_deref());
        let anchored = self
            .chain_of_zone(
                id,
                Revision::new(revision),
                marks.as_ref(),
                listed,
                header.as_ref(),
            )
            .map_err(CommandError::from)?;
        let thaw = record
            .thaws
            .iter()
            .find(|thaw| thaw.zone == id.as_str())
            .cloned();
        Ok(Read {
            revision,
            served,
            marks,
            listed,
            thaw,
            zones_dir,
            bytes,
            anchored,
            unfinished: Vec::new(),
            unserved,
        })
    }

    /// The refusals that every journal command shares once it read zone `id` as `read`, with
    /// `unfinished`, the commands that the ledger holds unfinished. It writes nothing.
    fn journal_refusals(
        &self,
        id: &zone::ZoneId,
        work: Work,
        read: &Read,
        unfinished: &[state::Recorded],
    ) -> Result<(), JournalCommandError> {
        let refused = |problem: String| Err(JournalCommandError::Refused(problem));
        let directory = read.zones_dir.join(id.as_str());
        // A remake of a frozen journal would drop its freeze, and thaw the zone without a thaw.
        // So would a cut, but for one case: the anchored current journal
        // whose whole frames end in the freeze, cut at the freeze (`decide_cut`), which keeps it.
        // Every other journal command over a freeze that stands is refused here, as before.
        if let Some(frozen) = self.standing_freeze(id, read.bytes.as_deref())? {
            let current = read.anchored.as_ref().map(|(chain, _)| chain.current());
            let file = read
                .bytes
                .as_deref()
                .and_then(|bytes| Header::read(bytes).ok())
                .map(|(header, _)| header.id.octets());
            let cut_keeps = current.is_some() && file == current;
            match work {
                // A statement decides on a freeze that stands itself.
                Work::Statement => {}
                Work::Cut if cut_keeps => {}
                Work::Cut => {
                    return refused(format!(
                        "the journal of zone {id} ends in the freeze at serial {}, and a cut \
                         would drop it. Thaw the zone first",
                        frozen.serial
                    ));
                }
                Work::Remake if cut_keeps => {
                    return refused(format!(
                        "the journal of zone {id} ends in the freeze at serial {}, and a remake \
                         would drop it. Thaw the zone first, or, where the start stops it, cut the \
                         journal back to the freeze with tadoru zone journal cut {id}",
                        frozen.serial
                    ));
                }
                Work::Remake => {
                    return refused(format!(
                        "the journal of zone {id} ends in the freeze at serial {}, and a remake \
                         would drop it. Thaw the zone first",
                        frozen.serial
                    ));
                }
            }
        }
        if let Some((command, revision)) = unfinished
            .iter()
            .find_map(|command| command.revision.map(|revision| (command, revision)))
        {
            return refused(format!(
                "command {} of revision {revision} is {}, and a start settles it first",
                command.id,
                command.state.label()
            ));
        }
        // A name that is not a directory, a link to nothing included, in place of the directory
        // of the zone or of `zones/`, as the check of the applier reads it.
        let not_a_directory = |at: &std::path::Path| {
            std::fs::symlink_metadata(at).is_ok()
                && !std::fs::metadata(at).is_ok_and(|kind| kind.is_dir())
        };
        if not_a_directory(&read.zones_dir) || not_a_directory(&directory) {
            return refused(format!(
                "a name that is not a directory, or a link to nothing, stands in place of the \
                 directory of zone {id}, and a journal command makes no directory through it"
            ));
        }
        match std::fs::symlink_metadata(directory.join("pending.jnl")) {
            Ok(_) => {
                return refused(format!(
                    "zones/{id}/pending.jnl exists, and a start appends it first"
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => {
                return refused(format!(
                    "whether zones/{id}/pending.jnl exists cannot be read: {error}"
                ));
            }
        }
        Ok(())
    }

    /// Refuse a remake or a cut whose result the next start would not serve whole. `after` is the
    /// zone of `read` as the next start reads it after the command: at its files after a remake,
    /// or replayed to the point of a cut. Each other zone of an operator is read as the start reads
    /// it, without a write ([`crate::command::journal::updates::ReadFor::Generation`]), and one stopped for its
    /// journal counts by its name, as does a catalog zone or a secondary over a trace of a journal
    /// under its id. The rules of a set run on that set, and then the checks across
    /// the files.
    ///
    /// A refusal names the rule. It also covers a set that the start would serve with another
    /// zone stopped for its replay, because a command on one zone must not take another down.
    /// Review found a remake that dropped the journal which mended a rule, and the next start then
    /// refused the whole set.
    ///
    /// It assumes a stopped server, as the journal commands of today run: it reads without the
    /// lock of the applier, and with no zone held stopped and no `Unsettled` head. A command that
    /// runs beside a server must hold `applying` across its decision and its making, and read the
    /// zones held stopped as `replay_for_generation` does.
    pub(in crate::command) fn check_after(
        &self,
        read: &Read,
        after: zone::Zone,
        work: Work,
    ) -> Result<(), JournalCommandError> {
        let record = self
            .recorded_generation(Revision::new(read.revision))?
            .ok_or_else(|| {
                JournalCommandError::Refused(format!("revision {} has no record", read.revision))
            })?;
        let id = after.id().clone();
        let mut replays = vec![after];
        let mut stops: Vec<(zone::ZoneId, std::sync::Arc<str>)> = Vec::new();
        let others = read
            .unserved
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator && *zone.id() != id);
        for other in others {
            let name = other.id().as_str();
            // A catalog zone or a secondary over a trace of a journal under its id stops, as the
            // start stops it, and nothing of that place is read.
            if let Some(reason) = self.over_a_journal(&read.unserved, other.id()) {
                stops.push((other.id().clone(), std::sync::Arc::from(reason.as_str())));
                continue;
            }
            let reading = self.replay_one(
                &read.zones_dir,
                other,
                crate::command::journal::updates::ZoneRecord::in_generation(&record, other.id()),
                read.revision,
                crate::command::journal::updates::ReadFor::Generation,
            );
            match reading {
                Ok(one) => replays.extend(one.replayed_zone()),
                Err(
                    crate::command::journal::updates::Stop::Journal(reason)
                    | crate::command::journal::updates::Stop::Differs(reason),
                ) => {
                    stops.push((other.id().clone(), std::sync::Arc::from(reason.as_str())));
                }
                Err(crate::command::journal::updates::Stop::Failed(reason)) => {
                    return Err(JournalCommandError::Unreadable(format!(
                        "the journal of zone {name} cannot be read: {reason}"
                    )));
                }
            }
        }
        let what = work.name();
        let refused = |problem: String| {
            JournalCommandError::Refused(format!(
                "after the {what} of zone {id}, the zones that the next start serves {problem}. \
                 Change the record or the setting that it names first. A zone stopped for its \
                 journal takes no change until its own remake or cut, so change the other zone \
                 that the rule names"
            ))
        };
        let set = read
            .unserved
            .zones
            .with_stopped(&stops)
            .with_zones(replays)
            .and_then(zone::UncheckedZones::check)
            .map_err(|error| refused(format!("break a rule of a set of zones: {error}")))?;
        settings::cross_file::check_zones(
            &self.roots.config.path,
            Some(&read.unserved.node),
            &read.unserved.server,
            &set,
            &read.unserved.stubs,
        )
        .map_err(|error| refused(format!("break a check across the files: {error}")))
    }

    /// The reading of the start of the zone of `read`, as `replay_one` gives it.
    pub(in crate::command) fn read_of_start(
        &self,
        read: &Read,
    ) -> Result<crate::command::journal::updates::OneReplay, crate::command::journal::updates::Stop>
    {
        self.replay_one(
            &read.zones_dir,
            &read.served,
            crate::command::journal::updates::ZoneRecord {
                marks: read.marks.as_ref(),
                listed: read.listed,
                thaw: read.thaw.as_ref(),
            },
            read.revision,
            crate::command::journal::updates::ReadFor::Start,
        )
    }

    /// The reading of zone `read` as the check of a generation reads it, which writes nothing
    /// ([`crate::command::journal::updates::ReadFor::Generation`]).
    pub(in crate::command) fn read_of_generation(
        &self,
        read: &Read,
    ) -> Result<crate::command::journal::updates::OneReplay, crate::command::journal::updates::Stop>
    {
        self.replay_one(
            &read.zones_dir,
            &read.served,
            crate::command::journal::updates::ZoneRecord {
                marks: read.marks.as_ref(),
                listed: read.listed,
                thaw: read.thaw.as_ref(),
            },
            read.revision,
            crate::command::journal::updates::ReadFor::Generation,
        )
    }

    /// The commands of `read` that wait at `received` with no revision and name zone `id` or
    /// none, read after the reading of the start, so a ledger that fails there answers as
    /// unreadable first.
    pub(in crate::command) fn waiting_for(
        &self,
        id: &zone::ZoneId,
        read: &Read,
    ) -> Result<Vec<CommandId>, JournalCommandError> {
        let mut waiting = Vec::new();
        for command in &read.unfinished {
            if command.revision.is_none() && command.state == CommandState::Received {
                let zones = self.control.zones_of(&command.id)?;
                if zones.is_empty() || zones.iter().any(|zone| zone == id.as_str()) {
                    waiting.push(command.id.clone());
                }
            }
        }
        Ok(waiting)
    }
}

impl StoppedHandle<'_> {
    /// Decide a remake of the journal of zone `id`, with the server stopped and its root claimed.
    ///
    /// It reads the zone through [`ConfigManager::prepare_journal_command`], which finishes what
    /// an earlier writer left and refuses what every journal command refuses. It refuses a zone
    /// with an anchor that the start does not stop for its journal or for a change of records
    /// ([`ConfigManager::records_stop_of`]). A stop for a check of the set
    /// is no stop for the journal. With an anchor the remake replaces the current journal. With
    /// no anchor it replaces the journal of the zone that the file holds, where that has no link
    /// out, or else the last journal that the ledger records for the zone, where that has no link
    /// out, or none. With an anchor, a journal that the ledger records
    /// with no zone is refused where the file holds it under another zone. With no anchor, a file
    /// whose header or ledger row names another zone names no journal of this zone, and the header
    /// reader refuses a journal with the id of zeros.
    ///
    /// Last, for a remake to make, it refuses one whose result the next start would not serve
    /// whole: the zone at its files with each other zone as the start reads it
    /// ([`ConfigManager::check_after`]). A remake that an earlier run left is finished before it.
    ///
    /// A read of the ledger, or a write of the reading, that fails inside that reading is no stop
    /// for the journal, and answers [`JournalCommandError::Unreadable`].
    ///
    /// It writes no transaction, runs no recovery and decides no waiting command. The reading of
    /// the start writes what the start writes: it cuts a torn append, and moves a header cut short
    /// of a journal not in place aside.
    pub fn decide_remake(self, id: &zone::ZoneId) -> Result<RemakeDecision, JournalCommandError> {
        let refused = |problem: String| Err(JournalCommandError::Refused(problem));
        let read = match self.manager.prepare_journal_command(id, Work::Remake)? {
            Prepared::Finished(journal) => return Ok(RemakeDecision::Finished { journal }),
            Prepared::Read(read) => read,
        };
        let revision = read.revision;
        let bytes = read.bytes.as_deref();
        let Some((chain, journals)) = &read.anchored else {
            // With no anchor, the remake replaces the journal of the zone that the file holds,
            // where that has no link out, or else the last journal that the ledger records for
            // the zone, where that has no link out. A damaged file still names its
            // journal.
            let open = |journal: [u8; 16]| -> Result<bool, JournalCommandError> {
                Ok(self.manager.control.successor(journal)?.is_none())
            };
            let in_file = bytes
                .and_then(|bytes| Header::read(bytes).ok())
                .map(|(header, _)| header)
                .filter(|header| header.zone == *id)
                .map(|header| header.id.octets());
            // The journal of the file is of this zone where the ledger records it for this zone,
            // with no zone, or not at all. The ledger refuses a link from a journal of another
            // zone, so such a file names no journal of this zone.
            let of_zone = |journal: [u8; 16]| -> Result<bool, JournalCommandError> {
                Ok(self
                    .manager
                    .control
                    .journal(journal)?
                    .is_none_or(|row| row.zone.is_none_or(|zone| zone == id.as_str())))
            };
            let from = match in_file {
                Some(journal) if of_zone(journal)? && open(journal)? => Some(journal),
                _ => {
                    let journals = self.manager.control.journals_of(id.as_str(), &[])?;
                    match journals
                        .iter()
                        .rev()
                        .find(|journal| journal.row.zone.as_deref() == Some(id.as_str()))
                    {
                        Some(journal) if open(journal.journal)? => Some(journal.journal),
                        _ => None,
                    }
                }
            };
            let gone = match from {
                Some(journal) => Gone::Replaced {
                    journal,
                    highest: self.manager.control.highest_sequence(journal)?,
                },
                None => Gone::Nothing,
            };
            // A remake that replaces no journal of the zone loses nothing of it.
            let freeze_read = match from {
                Some(journal) => self.manager.remake_read(id, journal, bytes),
                None => state::FreezeRead::Read,
            };
            self.manager
                .check_after(&read, read.served.clone(), Work::Remake)?;
            return Ok(RemakeDecision::Remake(Remake {
                zone: id.clone(),
                revision: Revision::new(revision),
                from,
                waiting: self.manager.waiting_for(id, &read)?,
                gone,
                freeze_read,
            }));
        };
        let reading = self.manager.read_of_start(&read);
        if let Err(crate::command::journal::updates::Stop::Failed(reason)) = reading {
            return Err(JournalCommandError::Unreadable(reason));
        }
        // Only a zone that the start does not stop for its journal can be read whole.
        let journal_read = reading.is_ok();
        // The recovery of the start stops the zone for a change of records, and a remake is a way
        // out.
        if let Ok(one) = reading
            && self.manager.records_stop_of(id, &read.unfinished).is_none()
        {
            let reason = one.at_files.map_or_else(String::new, |reason| {
                format!(". The start serves its files: {reason}")
            });
            return refused(format!(
                "zone {id} has an anchor, and the start does not stop it for its journal{reason}"
            ));
        }
        // The pairs that the lost rule reads: the ledger, the marks, and the point of the cut that
        // made the current journal.
        let floor = chain.floor().sequence;
        let known = self
            .manager
            .known_pairs(id, chain, journals, read.marks.as_ref())
            .map_err(CommandError::from)?
            .into_iter()
            .chain(chain.cut_point())
            .filter(|(journal, sequence)| chain.counts(*journal, *sequence))
            .map(|(_, sequence)| sequence)
            .max()
            .unwrap_or(floor);
        let from = chain.current();
        // A row from before migration 5 names no zone, and the ledger gives it the zone of the
        // remake. The header of the file is the witness of its zone where the file holds it.
        let no_zone = journals
            .iter()
            .any(|journal| journal.journal == from && journal.row.zone.is_none());
        let other_zone = bytes
            .and_then(|bytes| Header::read(bytes).ok())
            .is_some_and(|(header, _)| header.id.octets() == from && header.zone != *id);
        if no_zone && other_zone {
            return refused(format!(
                "the ledger records journal {} with no zone, and the file holds it under another \
                 zone",
                hex(&from)
            ));
        }
        self.manager
            .check_after(&read, read.served.clone(), Work::Remake)?;
        let freeze_read = match journal_read {
            true => self.manager.remake_read(id, from, bytes),
            false => state::FreezeRead::Unread,
        };
        Ok(RemakeDecision::Remake(Remake {
            zone: id.clone(),
            revision: Revision::new(revision),
            from: Some(from),
            waiting: self.manager.waiting_for(id, &read)?,
            gone: Gone::PastTheFloor {
                count: known.saturating_sub(floor),
            },
            freeze_read,
        }))
    }
}

impl ConfigManager {
    /// What a remake of journal `from` of zone `id`, whose file holds `bytes`, records of it:
    /// `read` where `bytes` hold that journal whole to its known end, the ledger gives it
    /// no doubt, and no freeze stands at its end, or one stands that a thaw of the running
    /// generation follows, which `standing_freeze` reads as none. A remake starts thawed, so a
    /// freeze at the end of the old journal would be lost.
    fn remake_read(
        &self,
        id: &zone::ZoneId,
        from: [u8; 16],
        bytes: Option<&[u8]>,
    ) -> state::FreezeRead {
        let whole = self.whole_state(id, from, bytes);
        let kept = match whole {
            Some(zone::journal::Freezing::Thawed) => true,
            Some(zone::journal::Freezing::Frozen(_)) => {
                matches!(self.standing_freeze(id, bytes), Ok(None))
            }
            None => false,
        };
        crate::command::witness::read_of(
            whole.is_some(),
            self.replacement_doubt(id, from).is_none(),
            kept,
        )
    }
}

impl StoppedHandle<'_> {
    /// Make the remake that [`StoppedHandle::decide_remake`] decided, with the audit row of
    /// `command`, in the order of a new journal: the new journal in `updates.jnl.new`; the journal,
    /// its link and the row in one transaction of the ledger; the old file, where there is one, to
    /// `updates.jnl.replaced`; the new journal in place; and its record in place. A step that fails
    /// leaves what the steps before it made. The next run finishes it in `decide_remake`, and
    /// writes no second row where no generation ran between. Gives the id of the new journal.
    ///
    /// It takes the decision, so one decision makes one remake at most.
    pub fn make_remake(
        self,
        remake: Remake,
        command: &state::JournalCommand<'_>,
    ) -> Result<[u8; 16], JournalCommandError> {
        self.manager.make_remake_through(&remake, command, 5)
    }
}

impl ConfigManager {
    /// The steps of [`StoppedHandle::make_remake`] up to step `last`, so a test can leave what a
    /// crash after that step leaves.
    pub(in crate::command) fn make_remake_through(
        &self,
        remake: &Remake,
        command: &state::JournalCommand<'_>,
        last: u8,
    ) -> Result<[u8; 16], JournalCommandError> {
        let zone = &remake.zone;
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let header = Header {
            zone: zone.clone(),
            id: zone_store::journal::new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Remake {
                from: remake.from.map(zone::journal::JournalId::new),
            }),
        };
        let journal = header.id.octets();
        zone_store::journal::Journal::write_new(&zones_dir, &header)
            .map_err(|error| Work::Remake.unmade(zone, &error))?;
        if last < 2 {
            return Ok(journal);
        }
        self.control
            .record_journal_command(
                command,
                recorded(journal),
                zone.as_str(),
                0,
                [0; 32],
                remake.revision,
                state::Replacement::Remake { from: remake.from },
                remake.freeze_read,
            )
            .map_err(|error| Work::Remake.uncertain(zone, &error))?;
        self.put_in_place(Work::Remake, zone, journal, last)?;
        Ok(journal)
    }

    /// Steps 3 to 5 of the order of a new journal for the new journal `journal` of zone `zone`,
    /// which `work` made, up to step `last`. The old file, where there is one, goes to
    /// `updates.jnl.replaced`. The new journal goes into place, and the ledger records it in place.
    pub(in crate::command) fn put_in_place(
        &self,
        work: Work,
        zone: &zone::ZoneId,
        journal: [u8; 16],
        last: u8,
    ) -> Result<(), JournalCommandError> {
        if last < 3 {
            return Ok(());
        }
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let directory = zones_dir.join(zone.as_str());
        let path = directory.join(FILE);
        if step_fails_for_a_test(3) {
            return Err(work.unfinished(
                zone,
                "move its old journal aside",
                &"a step that fails, for a test",
            ));
        }
        if std::fs::symlink_metadata(&path).is_ok() {
            crate::command::journal::updates::move_aside(
                &zones_dir,
                zone,
                zone_store::journal::held::Name::Journal,
                "replaced",
            )
            .map_err(|error| work.unfinished(zone, "move its old journal aside", &error))?;
        }
        if last < 4 {
            return Ok(());
        }
        zone_store::journal::Journal::place(&zones_dir, zone)
            .map_err(|error| work.unfinished(zone, "put its new journal in place", &error))?;
        if last < 5 {
            return Ok(());
        }
        self.control
            .record_in_place(journal)
            .map_err(|error| work.placed(zone, &error))?;
        // A test makes the step fail after the record in place landed, as an error that comes
        // after the update of the ledger does.
        if step_fails_for_a_test(5) {
            return Err(work.placed(zone, &"a failure after the record, for a test"));
        }
        match work {
            Work::Remake => {
                tracing::warn!(zone = %zone, "made the journal of the zone again as a remake");
            }
            Work::Cut => tracing::warn!(zone = %zone, "cut the journal of the zone"),
            // A statement puts no journal in place.
            Work::Statement => {}
        }
        Ok(())
    }
}

impl Work {
    /// Why a step of this work on the files of zone `zone` failed.
    pub(in crate::command) fn unfinished(
        self,
        zone: &zone::ZoneId,
        step: &str,
        error: &dyn std::fmt::Display,
    ) -> JournalCommandError {
        JournalCommandError::Unfinished(format!(
            "the {} of zone {zone} could not {step}: {error}",
            self.name()
        ))
    }

    /// Why the record of this work on zone `zone` in the ledger, step 2 of the order of a new
    /// journal, failed, where the ledger may hold it or not.
    pub(in crate::command) fn uncertain(
        self,
        zone: &zone::ZoneId,
        error: &dyn std::fmt::Display,
    ) -> JournalCommandError {
        JournalCommandError::Uncertain(format!(
            "the {} of zone {zone} could not record its new journal in the ledger: {error}",
            self.name()
        ))
    }

    /// Why the record in place of the new journal of this work on zone `zone`, step 5 of a cut or
    /// remake, failed, with the journal in place.
    pub(in crate::command) fn placed(
        self,
        zone: &zone::ZoneId,
        error: &dyn std::fmt::Display,
    ) -> JournalCommandError {
        JournalCommandError::Placed(format!(
            "the {} of zone {zone} could not record its new journal in place: {error}",
            self.name()
        ))
    }

    /// Why the write of the new journal of this work on zone `zone`, step 1 of the order of a new
    /// journal, failed, with nothing recorded.
    pub(in crate::command) fn unmade(
        self,
        zone: &zone::ZoneId,
        error: &dyn std::fmt::Display,
    ) -> JournalCommandError {
        JournalCommandError::Unmade(format!(
            "the {} of zone {zone} could not write its new journal: {error}",
            self.name()
        ))
    }

    /// The name of the work in a message.
    fn name(self) -> &'static str {
        match self {
            Self::Remake => "remake",
            Self::Cut => "cut",
            Self::Statement => "statement",
        }
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// The step of the order of a new journal at which a test makes the next cut or remake of this
    /// thread fail.
    static FAIL_STEP: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}

/// Make step `step` of the order of a new journal of the next cut or remake of this thread fail,
/// for a test of the binary, which cannot make the ledger or the disk fail at a given step. At step
/// 2 the ledger refuses the id of zeros, which it records for no journal, inside the transaction of
/// the record, as a ledger that fails before its commit does. At step 3 the move of the old journal
/// aside fails. At step 5 the record in place lands, and the step fails after it. No other step
/// takes it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_journal_step_for_tests(step: u8) {
    FAIL_STEP.with(|fail| fail.set(Some(step)));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn fail_journal_step_for_tests() {}

/// Whether a test asked step `step` of the next cut or remake to fail, which takes the request.
/// Never in a build without the hook.
fn step_fails_for_a_test(step: u8) -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        FAIL_STEP.with(|fail| {
            let asked = fail.get() == Some(step);
            if asked {
                fail.set(None);
            }
            asked
        })
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        let _ = step;
        false
    }
}

/// The id of the new journal `journal` that step 2 records, or the id of zeros, which the ledger
/// refuses inside the transaction of the record, where a test asked step 2 to fail.
pub(in crate::command) fn recorded(journal: [u8; 16]) -> [u8; 16] {
    match step_fails_for_a_test(2) {
        true => [0; 16],
        false => journal,
    }
}

pub(in crate::command) fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}
