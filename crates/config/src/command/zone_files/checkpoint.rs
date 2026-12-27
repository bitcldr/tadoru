//! The checkpoint of a zone: a generation whose `records.zone` holds the zone at the head of its
//! journal, so its base and its head are the same.
//!
//! The command applier builds the file under its lock, with [`zone::Document::apply`], so the
//! comments and the layout of the file stay. The zone it writes is the zone that this process
//! serves at the head of the journal, where the head of the zone proves it, or else the journal
//! replayed onto the files.

use std::time::{Duration, Instant};
use tadoru_core::{Revision, UnixSeconds};
pub use zone_store::journal::prune::{
    CHECKPOINT_BYTES, CHECKPOINT_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS,
};

use crate::command::By;
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, ChangeOrigin};

use super::hooks;
use crate::command::StoppedHandle;
use crate::command::UpdateFailed;
use crate::command::ZonesHandle;
use crate::command::applying::Purpose;
use crate::command::journal::updates::{Head, ReadFor};
use crate::command::{Applied, Command, CommandError, CommandId, ConfigManager, Payload};
use crate::generation::{ConfigGeneration, FileSet, JournalMark};
use settings::error::ConfigError;
use zone_store::journal::FILE;

/// What a checkpoint did ([`ZonesHandle::checkpoint`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checkpointed {
    /// The checkpoint is this revision.
    Made(Applied),
    /// The running revision `revision` already marks the zone at the head of its journal as both
    /// base and head, and lists it not. Nothing was written.
    Already { revision: Revision },
}

/// The words of the ledger row of a keyed checkpoint that found its zone at its files, before the
/// revision that had it there, so a repeat of the key reads the revision back.
const ALREADY_IN: &str = ", already at its files in revision ";

/// What a checkpoint by hand of a running server did ([`ZonesHandle::checkpoint_named`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandCheckpoint {
    /// The checkpoint, or that the zone was at its files already.
    pub checkpointed: Checkpointed,
    /// Whether the text of `records.zone` kept the layout of the file, where this try made the
    /// checkpoint. `None` where it made none, or where a repeat of a key answers from the ledger,
    /// which does not keep it.
    pub layout_kept: Option<bool>,
}

/// What [`StoppedHandle::checkpoint_with_server_stopped`] did, and what the person who asked is
/// told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedCheckpoint {
    /// The checkpoint, or that the zone was at its files already.
    pub checkpointed: Checkpointed,
    /// Whether the text of `records.zone` kept the layout of the file, where a checkpoint was
    /// made. `false` is the export of the zone, which keeps the comment of each record and drops
    /// the other comments and the layout.
    pub layout_kept: bool,
    /// Why the running revision did not serve before the checkpoint, where it did not. The room
    /// of the other zones was then unknown, and a checkpoint that was made wrote the export.
    pub unserved: Option<String>,
}

/// Who asks for a checkpoint: a person or a command by hand, a trigger, or a freeze.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Asked {
    Hand,
    Trigger,
    /// The checkpoint of a freeze, which never binds a listed zone to its files: the freeze
    /// refuses such a zone first.
    Freeze,
}

/// What a checkpoint stages: the file set with the new `records.zone`, and the mark that becomes
/// both the base and the head of the zone.
pub(in crate::command) struct CheckpointFiles {
    pub(in crate::command) files: FileSet,
    pub(in crate::command) zone: zone::ZoneId,
    pub(in crate::command) head: JournalMark,
    /// The digest of the journal at `head` ([`crate::command::journal::updates::history_of`]), read with it.
    history: [u8; 32],
    /// The base in the header of the journal at `head`, read with it.
    header_base: u64,
    /// Whether the text of `records.zone` kept the layout of the file, or is the zone written
    /// whole.
    layout_kept: bool,
}

impl ZonesHandle<'_> {
    /// Checkpoint zone `zone` at the last whole transaction of its journal, as a revision of its
    /// own, by hand: a person or a command asked for it, and `origin` names who, for the audit.
    ///
    /// Under the lock of the applier, it first finishes what a writer of the journal left,
    /// as the applier and the journal commands do. Where the running revision already
    /// marks the zone at that head as base and head, and lists it not, the checkpoint is done and
    /// nothing is written. Every refusal that does not depend on the ledger comes before the row:
    /// the files are built once to check, and the command stages that build. Each attempt
    /// is a command of its own, with a random part in its id, so a failed one does not stand in for
    /// the next. After the publish, the head of the zone moves to the new revision.
    ///
    /// It refuses while the ledger holds an unfinished command of a revision or of the zone, which
    /// a start settles first, as a freeze does: a revision before it would leave that command
    /// overtaken. It verifies the running revision against its record before anything else.
    pub fn checkpoint(
        self,
        zone: &zone::ZoneId,
        (origin, authority, acting): By,
        now: UnixSeconds,
    ) -> Result<Checkpointed, CommandError> {
        self.manager
            .checkpoint_by_hand(zone, None, false, (origin, authority, acting), now.value())
            .map(|done| done.checkpointed)
    }

    /// [`ZonesHandle::checkpoint`] as command `id`, which the caller names, so the answer of a
    /// request that ran out of time can say which command it waits for.
    pub fn checkpoint_named(
        self,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: UnixSeconds,
    ) -> Result<HandCheckpoint, CommandError> {
        self.manager.checkpoint_by_hand(
            zone,
            Some(id),
            false,
            (origin, authority, acting),
            now.value(),
        )
    }

    /// [`ZonesHandle::checkpoint_named`] of a request that carries a key, so `id` names every try
    /// of it. Where the ledger holds `id`, the try answers what the ledger says: the revision of
    /// the checkpoint, that the zone was at its files already in a revision, its refusal, or that
    /// it has not settled. A refusal and an answer of a zone at its files are recorded under `id`,
    /// with no revision, so a retry of the key gets them again though the zone moved on.
    pub fn checkpoint_keyed(
        self,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: UnixSeconds,
    ) -> Result<HandCheckpoint, CommandError> {
        self.manager.checkpoint_by_hand(
            zone,
            Some(id),
            true,
            (origin, authority, acting),
            now.value(),
        )
    }
}

impl ConfigManager {
    /// The checkpoint by hand of a running server, as command `id` where one is named.
    fn checkpoint_by_hand(
        &self,
        zone: &zone::ZoneId,
        id: Option<CommandId>,
        keyed: bool,
        by: By,
        now: i64,
    ) -> Result<HandCheckpoint, CommandError> {
        // Every owed result is tried with the lock, as for every generation. A zone that
        // still owes one is in the way, so the refusal is kept under no key. A
        // zone that the try stopped goes on to the answer for a stopped zone.
        let repeat = id.as_ref().filter(|_| keyed);
        let mut tried = self.hold_applying_asked_for(&by, zone, Purpose::Command, repeat)?;
        let (origin, acting) = (by.0.clone(), by.2.clone());
        // What the checkpoint of the first try did is asked before its answer.
        let answered = || {
            let row = match &id {
                Some(id) if keyed => self.control.get(id)?,
                _ => None,
            };
            if let Some(row) = &row {
                self.ask_stored(&by.1, row, false)?;
            }
            Ok::<_, CommandError>(row)
        };
        // While a change of signed zones is not at its end, a key that the ledger holds gets its
        // answer, and a new checkpoint waits with nothing kept. The change has a row that waits,
        // which would refuse the checkpoint below and keep that refusal under its key.
        if let Err(shut) = tried.locked().nothing_open() {
            return match answered()? {
                Some(row) => repeated_checkpoint(row),
                None => Err(shut.into()),
            };
        }
        self.frozen_refusal(zone)?;
        self.owed_refusal(zone)?;
        if let Some(row) = answered()? {
            return repeated_checkpoint(row);
        }
        // No key keeps this refusal.
        tried.locked().settle_for_checkpoint(zone)?;
        let decided = self.waiting_row(zone, None).and_then(|waiting| {
            if let Some(waiting) = waiting {
                return Err(CommandError::Unfinished {
                    id: waiting.id,
                    state: waiting.state,
                });
            }
            let current = self.verified_current()?;
            self.checkpoint_kept(
                tried.generation()?,
                zone,
                now,
                current.map(Revision::value),
                Asked::Hand,
                by,
                id.clone(),
            )
        });
        match decided {
            Ok((Checkpointed::Already { revision }, _)) if keyed => {
                if let Some(id) = &id {
                    let summary = format!("zone checkpoint {zone}{ALREADY_IN}{revision}");
                    if let state::Outcome::Recorded(()) = self.control.record_without_revision(
                        id,
                        &origin,
                        &acting,
                        &summary,
                        &[zone.as_str()],
                        UnixSeconds::new(now),
                    )? {
                        self.control.set_state(
                            id,
                            tadoru_core::CommandState::Activated,
                            None,
                            UnixSeconds::new(now),
                        )?;
                    }
                }
                Ok(HandCheckpoint {
                    checkpointed: Checkpointed::Already { revision },
                    layout_kept: None,
                })
            }
            Ok((checkpointed, layout_kept)) => Ok(HandCheckpoint {
                layout_kept: matches!(checkpointed, Checkpointed::Made(_)).then_some(layout_kept),
                checkpointed,
            }),
            Err(error) => match (&id, keyed, &error) {
                (
                    Some(id),
                    true,
                    CommandError::Invalid(_)
                    | CommandError::Frozen(_)
                    | CommandError::ZoneState(_)
                    | CommandError::Unfinished { .. },
                ) => {
                    let summary = format!("zone checkpoint {zone}, refused");
                    match self.keep_refused(
                        id,
                        (&origin, &acting),
                        &summary,
                        &error.to_string(),
                        now,
                    ) {
                        Ok(()) => Err(error),
                        Err(kept) => Err(kept),
                    }
                }
                _ => Err(error),
            },
        }
    }
}

/// The answer that `row`, the row of the key of a checkpoint by hand, gives each repeat of the key.
fn repeated_checkpoint(row: state::Recorded) -> Result<HandCheckpoint, CommandError> {
    let already = row
        .summary
        .rsplit_once(ALREADY_IN)
        .and_then(|(_, revision)| revision.parse::<u64>().ok());
    match (row.state, row.revision, already) {
        (tadoru_core::CommandState::Activated, Some(revision), _) => Ok(HandCheckpoint {
            checkpointed: Checkpointed::Made(crate::command::Applied {
                id: row.id,
                revision,
                moved_serials: Vec::new(),
            }),
            layout_kept: None,
        }),
        (tadoru_core::CommandState::Activated, None, Some(revision)) => Ok(HandCheckpoint {
            checkpointed: Checkpointed::Already {
                revision: Revision::new(revision),
            },
            layout_kept: None,
        }),
        (tadoru_core::CommandState::Failed, ..) => Err(CommandError::AlreadyFailed {
            id: row.id,
            problem: row
                .problem
                .unwrap_or_else(|| String::from("no reason was recorded")),
        }),
        (state, ..) => Err(CommandError::Unfinished { id: row.id, state }),
    }
}

impl StoppedHandle<'_> {
    /// [`ZonesHandle::checkpoint`] with the server stopped, for `tadoru zone checkpoint`. The
    /// manager is one that the command line opened with a live pointer of its own, which nothing
    /// published into, and with no hook of a server.
    ///
    /// Under the lock of the applier, and before anything is written, it refuses:
    /// - an unfinished command of a revision or of the zone, which a start settles first
    /// - a running revision that does not verify against its record, or none
    /// - a config root that holds an edit that the running revision does not hold, because the
    ///   projection of the checkpoint would write over an edit that the next start imports
    /// - a new journal of the zone that a writer left (`updates.jnl.new`), which a start finishes
    ///
    /// It then serves the running revision into the live pointer as the next start would serve
    /// it, with nothing written ([`ConfigManager::serve_without_writes`]). So the checkpoint
    /// counts the room that the other zones leave, and keeps the layout of the file where it
    /// fits. Where that serve fails, the live pointer stays empty, the room is none,
    /// and a checkpoint that is made writes the export. The answer says so.
    pub fn checkpoint_with_server_stopped(
        self,
        zone: &zone::ZoneId,
        (origin, authority, acting): By,
        now: UnixSeconds,
    ) -> Result<StoppedCheckpoint, CommandError> {
        let stopped = |reason: &str| {
            CommandError::Invalid(ConfigError::invalid(
                &self.manager.roots.config.path,
                "configuration",
                reason,
            ))
        };
        let Some(live) = &self.manager.live else {
            return Err(stopped(
                "this manager has no live pointer to serve the running revision into",
            ));
        };
        if let Some(refused) = self.manager.serving_refusal(live) {
            return Err(refused);
        }
        hooks::before_stopped_lock();
        // Right after the lock: the same check again, so a writer that published while this waited
        // for the lock is seen before anything is tried, then a zone that owes the result of a
        // change of records, and then the try of every other result.
        let mut tried = self.manager.hold_applying_tried_for(zone, live)?;
        self.manager.frozen_refusal(zone)?;
        // The checkpoint makes a generation, and the pointer of the open change moves first.
        let open = self.manager.open_decision().map_err(|problem| {
            refused(
                self.manager,
                zone,
                &format!(
                    "the serial witness does not say whether a change of signed zones is open: \
                     {problem}. Fix the cause, start the server once, stop it, and run this again"
                ),
            )
        })?;
        if let Some(command) = open {
            return Err(refused(
                self.manager,
                zone,
                &format!(
                    "the change {command} of signed zones has not settled. Start the server once, \
                     stop it, and run this again"
                ),
            ));
        }
        self.manager
            .nothing_unfinished(zone, ". Start the server once, stop it, and run this again")?;
        let current = self.manager.verified_current()?;
        let Some(revision) = current else {
            return Err(refused(self.manager, zone, "no revision runs"));
        };
        let record = self
            .manager
            .recorded_generation(revision)?
            .ok_or_else(|| refused(self.manager, zone, "the running revision has no record"))?;
        let edits = self.manager.edits_in_root(&record)?;
        if let Some(first) = edits.first() {
            return Err(refused(
                self.manager,
                zone,
                &format!(
                    "the config root holds an edit that revision {revision} does not hold, in {} \
                     and {} other files, and the projection of a checkpoint would write over it. \
                     Start the server, which takes the edit, stop it, and run this again",
                    first.display(),
                    edits.len() - 1
                ),
            ));
        }
        let new = self
            .manager
            .roots
            .state
            .path
            .join(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(format!("{FILE}.new"));
        if std::fs::symlink_metadata(&new).is_ok() {
            return Err(refused(
                self.manager,
                zone,
                &format!(
                    "a writer of its journal left {}, which the next start finishes or moves \
                     aside. Start the server once, stop it, and run this again",
                    new.display()
                ),
            ));
        }
        let unserved = tried
            .locked()
            .serve_without_writes(live, revision.value())
            .err()
            .map(|error| error.to_string());
        // The preflight of this machine runs on the generation after the row of its command, so a
        // refusal there would spend a revision. It runs here on the running revision first, which
        // the checkpoint changes in one `records.zone` alone. Review found the refusal after a
        // write.
        if let Some(preflight) = &self.manager.preflight {
            let snapshot = match unserved {
                None => live.snapshot(),
                Some(_) => std::sync::Arc::new(
                    self.manager
                        .snapshot_of(revision)?
                        .serve(std::sync::Arc::new(zone::Zones::default())),
                ),
            };
            if let Err(problem) = preflight.preflight(&snapshot) {
                return Err(refused(
                    self.manager,
                    zone,
                    &format!(
                        "revision {revision} does not pass the checks of this machine, and the \
                         next start refuses it too: {problem}"
                    ),
                ));
            }
        }
        let (checkpointed, layout_kept) = self.manager.checkpoint_kept(
            tried.generation()?,
            zone,
            now.value(),
            current.map(Revision::value),
            Asked::Hand,
            (origin, authority, acting),
            None,
        )?;
        Ok(StoppedCheckpoint {
            checkpointed,
            layout_kept,
            unserved,
        })
    }
}

impl ConfigManager {
    /// The refusal of the checkpoint with the server stopped on a manager that serves a server: one
    /// with a hook of a server, or whose live pointer holds a published revision.
    pub(in crate::command) fn serving_refusal(
        &self,
        live: &settings::live::Live,
    ) -> Option<CommandError> {
        (self.commit.is_some() || live.revision() != settings::live::Live::NOTHING_PUBLISHED).then(
            || {
                CommandError::Invalid(ConfigError::invalid(
                    &self.roots.config.path,
                    "configuration",
                    "this manager serves a server, so a checkpoint with the server stopped does \
                     not run on it",
                ))
            },
        )
    }

    /// [`ZonesHandle::checkpoint`] with the lock of the applier held, under the running revision
    /// `current` that the caller read before any check that can fail, for a trigger or a freeze.
    /// Its command has the origin of the zone, and `acting` of who asked for it: the server for a
    /// trigger, and the person of a freeze.
    pub(in crate::command) fn checkpoint_locked(
        &self,
        tried: crate::command::applying::Tried<'_>,
        zone: &zone::ZoneId,
        now: i64,
        current: Option<u64>,
        (asked, acting): (Asked, Acting),
    ) -> Result<Checkpointed, CommandError> {
        let origin = ChangeOrigin::DynamicUpdate {
            zone: zone.as_str().to_string(),
        };
        let by = (origin, Authority::Server, acting);
        self.checkpoint_kept(tried, zone, now, current, asked, by, None)
            .map(|(checkpointed, _)| checkpointed)
    }

    /// [`ConfigManager::checkpoint_locked`] with the origin of its command, and whether the text
    /// of a checkpoint that it made kept the layout of the file. `true` where it made none.
    #[allow(clippy::too_many_arguments)]
    fn checkpoint_kept(
        &self,
        tried: crate::command::applying::Tried<'_>,
        zone: &zone::ZoneId,
        now: i64,
        current: Option<u64>,
        asked: Asked,
        (origin, authority, acting): By,
        named: Option<CommandId>,
    ) -> Result<(Checkpointed, bool), CommandError> {
        tried.locked().settled(zone)?;
        // A trigger never checkpoints a frozen zone, whatever path brought it here: the scans
        // pass over it, and a reading that does not read reaches this.
        if asked == Asked::Trigger
            && self
                .frozen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(zone)
        {
            return Err(refused(
                self,
                zone,
                "the zone is frozen, and a trigger writes no file over an edit in progress",
            ));
        }
        let Some(revision) = current else {
            return Err(refused(self, zone, "no revision runs"));
        };
        // A secondary keeps no journal and no records of this server, so nothing folds. Here, so
        // the checkpoint with the server running and the one with it stopped both refuse it.
        self.refuse_onto_journalless(zone)?;
        self.refuse_onto_local_root(zone, revision)?;
        // A person who names a zone hears first that the revision does not hold it, or turns it
        // off, rather than why its journal does not read.
        if asked == Asked::Hand {
            let files = self.current_files(Some(Revision::new(revision)))?;
            let parts = settings::zones::parts_in_set(&self.roots.config.path, &files, zone)?;
            if parts.meta.is_none() {
                return Err(refused(
                    self,
                    zone,
                    &format!("revision {revision} holds no such zone"),
                ));
            }
        }
        self.finish_journal(zone, revision)
            .map_err(|failure| match failure {
                UpdateFailed::Command(error) => error,
                other => refused(self, zone, &other.to_string()),
            })?;
        // A frozen zone takes no checkpoint, by hand or by a trigger: its files wait for the edit
        // and the thaw. The journal says whether a freeze stands, read after the finish, so a
        // journal that a writer left in place of the current one is read too.
        if let Ok(reading) = self.journal_outline(zone)
            && let Ok(zone::journal::Freezing::Frozen(frozen)) = reading.state()
        {
            return Err(frozen_refusal(
                self,
                zone,
                &format!(
                    "the zone is frozen since the freeze at serial {}, and its files wait for its \
                     thaw",
                    frozen.serial
                ),
            ));
        }
        let head = self.journal_head(zone)?;
        if let Some(record) = self.recorded_generation(Revision::new(revision))?
            && !record.unmarked.iter().any(|listed| listed == zone.as_str())
            && record.journals.iter().any(|marks| {
                marks.zone == zone.as_str() && marks.base == head && marks.head == head
            })
        {
            self.forget_checkpointed(zone, head);
            return Ok((
                Checkpointed::Already {
                    revision: Revision::new(revision),
                },
                true,
            ));
        }
        let checked = tried
            .locked()
            .checkpoint_files(zone, head, current, asked)?;
        let (layout_kept, history, header_base) =
            (checked.layout_kept, checked.history, checked.header_base);
        let id = match named {
            Some(id) => id,
            None => {
                let random: [u8; 16] = rand::random();
                let random: String = random.iter().map(|octet| format!("{octet:02x}")).collect();
                CommandId::new(format!(
                    "checkpoint:{zone}:{revision}:{}:{random}",
                    head.sequence
                ))
                .ok_or_else(|| refused(self, zone, "the command of the checkpoint has no name"))?
            }
        };
        let command = Command {
            id,
            origin,
            authority,
            acting,
            revision: None,
            payload: Payload::Checkpoint {
                zone: zone.clone(),
                head,
            },
        };
        // The staging takes this build, under the same lock, rather than building it again. The
        // guard clears it on every way out, a panic included, so no later command finds it.
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prepared = Some(Prepared {
            revision,
            files: checked,
        });
        let clear = ClearPrepared { manager: self };
        let applied = self.apply_locked(tried, command, tadoru_core::Again::Never, now);
        drop(clear);
        let applied = applied?;
        if !layout_kept {
            tracing::warn!(
                zone = %zone,
                revision = applied.revision.value(),
                "the checkpoint wrote the zone whole, so the layout of its file was not kept"
            );
        }
        // The zone served is the file of the checkpoint, at the head, under the new revision. An
        // unsettled head stays, because the next update or start settles it.
        if !matches!(self.head(zone), Some(Head::Unsettled { .. })) {
            self.set_head(
                zone,
                Head::At {
                    place: state::JournalPlace {
                        journal: head.journal,
                        sequence: head.sequence,
                    },
                    history,
                    revision: applied.revision.value(),
                    header_base,
                },
            );
        }
        self.at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(zone);
        self.forget_checkpointed(zone, head);
        Ok((Checkpointed::Made(applied), layout_kept))
    }

    /// Drop the due and failed entries of `zone` at or below `head`, which a checkpoint reached,
    /// by hand or by the tick. An entry of another journal stays, and the tick reads it again.
    fn forget_checkpointed(&self, zone: &zone::ZoneId, head: JournalMark) {
        let covered = |place: &state::JournalPlace| {
            place.journal == head.journal && place.sequence <= head.sequence
        };
        let mut checkpoints = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if checkpoints
            .due
            .get(zone)
            .is_some_and(|due| covered(&due.place))
        {
            checkpoints.due.remove(zone);
        }
        if checkpoints
            .failed
            .get(zone)
            .is_some_and(|failed| covered(&failed.place))
        {
            checkpoints.failed.remove(zone);
        }
    }

    /// Refuse a checkpoint by hand while the ledger holds an unfinished command of a revision, or
    /// of `zone`, as a freeze does: a start settles it first, and a revision before that would
    /// leave the command overtaken ([`ConfigManager::waiting_command`]).
    /// `way_out` follows the reason, for the caller to say what the person does next.
    fn nothing_unfinished(&self, zone: &zone::ZoneId, way_out: &str) -> Result<(), CommandError> {
        match self.waiting_command(zone, None)? {
            Some(problem) => Err(refused(self, zone, &format!("{problem}{way_out}"))),
            None => Ok(()),
        }
    }
}

impl crate::command::Locked<'_> {
    /// Refuse a zone that this process holds stopped, whose last update did not settle, or that
    /// owes the result of a change of records.
    fn settled(&self, zone: &zone::ZoneId) -> Result<(), CommandError> {
        if let Some((_, reason)) = self.owed_barrier(zone) {
            return Err(in_the_way(self, zone, &reason));
        }
        if let Some(reason) = self.zone_book().stop_reason(zone) {
            return Err(in_the_way(
                self,
                zone,
                &format!("the zone is stopped: {reason}"),
            ));
        }
        if let Some(Head::Unsettled { .. }) = self.head(zone) {
            return Err(in_the_way(
                self,
                zone,
                "the last update of the zone did not settle, and the next update or start \
                 settles it",
            ));
        }
        Ok(())
    }
}

impl ConfigManager {
    /// The last whole transaction of the journal of `zone`, or its header base where it holds none.
    /// A journal that is missing, does not read, is of another zone or does not end whole has no
    /// head to checkpoint. It reads the outline, with the refusals of the checkpoint.
    pub(in crate::command) fn journal_head(
        &self,
        zone: &zone::ZoneId,
    ) -> Result<JournalMark, CommandError> {
        self.journal_outline(zone).map(|reading| mark_of(&reading))
    }

    /// The journal of `zone` as [`ConfigManager::journal_outline`] reads it and refuses it, with
    /// every record: the build of the files of a checkpoint keeps its full reading, and its helpers
    /// take the outline of the same pass.
    pub(in crate::command) fn journal_decoded(
        &self,
        zone: &zone::ZoneId,
    ) -> Result<zone::journal::Decoded, CommandError> {
        self.journal_whole(zone, zone::journal::decode, zone::journal::Decoded::outline)
    }

    /// The journal of `zone`, with no record kept, where it is a journal of the zone that ends
    /// whole, or the refusal that says why not. The head of a checkpoint and its check of a freeze
    /// read it, and so do the check of a thaw, the freeze and the mark of a thaw: none takes a
    /// record.
    pub(in crate::command) fn journal_outline(
        &self,
        zone: &zone::ZoneId,
    ) -> Result<zone::journal::Outline, CommandError> {
        fn itself(outline: &zone::journal::Outline) -> &zone::journal::Outline {
            outline
        }
        self.journal_whole(zone, zone::journal::outline, itself)
    }

    /// The journal of `zone`, read by `read`, where it is a journal of the zone that ends whole,
    /// or the refusal that says why not. `outline` gives the outline of what `read` read.
    fn journal_whole<T>(
        &self,
        zone: &zone::ZoneId,
        read: impl FnOnce(&[u8]) -> Result<T, zone::journal::HeaderError>,
        outline: impl Fn(&T) -> &zone::journal::Outline,
    ) -> Result<T, CommandError> {
        // Through held directories, so nothing at the place of the journal makes this wait.
        let bytes = match zone_store::journal::held::read(&self.roots.state.path, zone) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Err(refused(
                    self,
                    zone,
                    "it has no journal, so no update waits to be written into its files",
                ));
            }
            Err(unread) => {
                return Err(refused(
                    self,
                    zone,
                    &format!("its journal is not read: {unread}. {}", unread.way_out()),
                ));
            }
        };
        let journal = read(&bytes).map_err(|error| {
            refused(
                self,
                zone,
                &format!("the header of its journal does not read: {error}"),
            )
        })?;
        let reading = outline(&journal);
        if reading.header.zone != *zone {
            return Err(refused(
                self,
                zone,
                &format!(
                    "its journal belongs to zone {}. `tadoru zone journal remake {zone}` makes \
                     its journal again",
                    reading.header.zone
                ),
            ));
        }
        match reading.end {
            zone::journal::End::Whole => Ok(journal),
            zone::journal::End::Short { .. } => Err(refused(
                self,
                zone,
                "its journal ends in a torn append, which the next start cuts first. Start the \
                 server once, and run this again",
            )),
            zone::journal::End::Damaged { .. } => Err(refused(
                self,
                zone,
                &format!(
                    "its journal is damaged after its last whole transaction. Where the ledger \
                     anchors the journal, `tadoru zone journal cut {zone}` keeps the whole frames \
                     before the damage. Otherwise `tadoru zone journal remake {zone}` makes it \
                     again"
                ),
            )),
        }
    }
}

impl crate::command::Locked<'_> {
    /// The file set of a checkpoint of `zone` at `head` over the running revision `current`.
    ///
    /// The zone at the head is the zone that this process serves, where its head proves it
    /// ([`ConfigManager::served_at_head`]), or else the zone at its files with the journal
    /// replayed, as the check of a generation reads it. Its change from the files goes into the
    /// text of `records.zone` through
    /// [`zone::Document::apply`]. Where that gives [`zone::Rewrite::Canonical`], or a text that
    /// does not read as the zone at the head, the file is the export of that zone, and a warning
    /// says that the layout was not kept. A listed zone is bound to its files where its journal is
    /// whole and the reading serves those files.
    ///
    /// It refuses a zone that the revision does not hold, that this process holds stopped, whose
    /// last update did not settle, whose journal moved since `head`, or that nothing places
    /// against its journal.
    ///
    /// Where [`ZonesHandle::checkpoint`] built these files under the same lock, for the same
    /// zone, head and revision, it takes that build rather than building it again.
    pub(in crate::command) fn checkpointed(
        &self,
        zone: &zone::ZoneId,
        head: JournalMark,
        current: Option<Revision>,
    ) -> Result<CheckpointFiles, CommandError> {
        hooks::before_staging();
        let prepared = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prepared
            .take();
        if let Some(prepared) = prepared
            && current == Some(Revision::new(prepared.revision))
            && prepared.files.zone == *zone
            && prepared.files.head == head
        {
            return Ok(prepared.files);
        }
        self.checkpoint_files(zone, head, current.map(Revision::value), Asked::Hand)
    }
}

impl crate::command::Locked<'_> {
    /// [`ConfigManager::checkpointed`] for a checkpoint that `asked` for. A trigger never binds a
    /// listed zone to its files: that is the checkpoint by hand.
    fn checkpoint_files(
        &self,
        zone: &zone::ZoneId,
        head: JournalMark,
        current: Option<u64>,
        asked: Asked,
    ) -> Result<CheckpointFiles, CommandError> {
        hooks::checkpoint_built();
        let Some(revision) = current else {
            return Err(refused(self, zone, "no revision runs"));
        };
        self.verified_base(Revision::new(revision))?;
        let record = self
            .recorded_generation(Revision::new(revision))?
            .ok_or_else(|| refused(self, zone, "the running revision has no record"))?;
        self.settled(zone)?;
        let decoded = self.journal_decoded(zone)?;
        let reading = decoded.outline();
        if mark_of(reading) != head {
            return Err(refused(
                self,
                zone,
                "its journal moved since the checkpoint was asked for",
            ));
        }
        let mut files = self.current_files(Some(Revision::new(revision)))?;
        let root = &self.roots.config.path;
        let parts = settings::zones::parts_in_set(root, &files, zone)?;
        if parts.meta.is_none() {
            return Err(refused(
                self,
                zone,
                &format!("revision {revision} holds no such zone"),
            ));
        }
        let history = crate::command::journal::updates::history_of(reading);
        // The zone that this process serves at the head, where its head proves it. Otherwise the
        // zone at its files with the journal replayed.
        let snapshot = self.served_at_head(zone, head, history, revision, &record, reading);
        let replayed;
        let at_head = match snapshot.as_ref().and_then(|snapshot| {
            snapshot.zones.iter().find(|served| {
                served.origin() == zone::Origin::Operator
                    && served.id() == zone
                    && served.stopped().is_none()
            })
        }) {
            Some(served) => served,
            None => {
                replayed = self.replayed_at_head(zone, revision, &record, &parts, asked)?;
                &replayed
            }
        };

        let path = std::path::Path::new(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::RECORDS);
        // The kept layout fits one master file and what the other zones with updates leave of
        // the whole configuration. Otherwise the export, which the bound of the zone holds, so the
        // set that the writers counted still fits.
        let room = match self.live.as_ref().map(|live| live.snapshot()) {
            Some(live) if live.revision == revision => {
                self.checkpoint_room(zone, &live)
                    .map_err(|failure| match failure {
                        UpdateFailed::Command(error) => error,
                        other => refused(self, zone, &other.to_string()),
                    })?
            }
            _ => 0,
        };
        let (text, layout_kept, read_bound) =
            match settings::zones::checkpoint_text(root, zone, &parts, at_head, room)? {
                Some((settings::zones::Rewritten::Kept(text), bound)) => (text, true, bound),
                Some((settings::zones::Rewritten::Whole(text), bound)) => (text, false, bound),
                None => {
                    return Err(refused(
                        self,
                        zone,
                        "the export of the zone does not read back as the zone",
                    ));
                }
            };
        // The bound of the zone at the head, kept under the files that this checkpoint writes, so
        // the next revision does not count it again. The text reads back as the zone at the head,
        // notes included, and the larger of the two bounds holds the zone that the next start
        // reads.
        let meta = std::path::Path::new(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::META);
        if let Some((meta, _)) = files.get(&meta) {
            let place = state::JournalPlace {
                journal: head.journal,
                sequence: head.sequence,
            };
            self.note_checkpointed_bound(
                zone,
                (place, history),
                (text.as_bytes(), meta),
                at_head.text_bound().max(read_bound),
            );
        }
        let scope = crate::command::scope_of(&path);
        files.insert(path, (text.into_bytes(), scope));
        Ok(CheckpointFiles {
            files,
            zone: zone.clone(),
            head,
            history,
            header_base: reading.header.base,
            layout_kept,
        })
    }
}

impl ConfigManager {
    /// The live snapshot, where it serves `zone` at `head`: the head of the zone in this process
    /// is at the place of `head` with the digest `history`, under the running revision `revision`,
    /// which is the revision of the snapshot too. While that revision is live, the zone served is
    /// the zone this process built, and it holds the journal up to that place ([`Head::At`]). The
    /// caller holds the lock of the applier, so neither moves. A journal with no transaction, or
    /// whose base in `record` is its head already, is left to the replay, which says why it takes
    /// no checkpoint.
    fn served_at_head(
        &self,
        zone: &zone::ZoneId,
        head: JournalMark,
        history: [u8; 32],
        revision: u64,
        record: &ConfigGeneration,
        reading: &zone::journal::Outline,
    ) -> Option<std::sync::Arc<settings::live::Snapshot>> {
        let Some(Head::At {
            place,
            history: held,
            revision: at,
            ..
        }) = self.head(zone)
        else {
            return None;
        };
        let marked_at_head = record
            .journals
            .iter()
            .any(|marks| marks.zone == zone.as_str() && marks.base == head);
        if place.journal != head.journal
            || place.sequence != head.sequence
            || held != history
            || at != revision
            || reading.frames.is_empty()
            || marked_at_head
        {
            return None;
        }
        let snapshot = self.live.as_ref()?.snapshot();
        (snapshot.revision == revision).then_some(snapshot)
    }
}

impl crate::command::Locked<'_> {
    /// The zone at the head of its journal, from the files of revision `revision`, whose record is
    /// `record`, with the journal replayed as the check of a generation reads it. A listed zone
    /// serves its files, and a checkpoint by hand binds its journal to them.
    fn replayed_at_head(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
        record: &ConfigGeneration,
        parts: &settings::zones::Parts<'_>,
        asked: Asked,
    ) -> Result<zone::Zone, CommandError> {
        hooks::checkpoint_replayed();
        let root = &self.roots.config.path;
        let served = settings::zones::one(root, zone, parts)?;
        let recorded = crate::command::journal::updates::ZoneRecord::in_generation(record, zone);
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let one = self
            .replay_one(&zones_dir, &served, recorded, revision, ReadFor::Generation)
            .map_err(|stop| {
                self.stop_where_it_differs(zone, &stop);
                refused(self, zone, &stop.refusal())
            })?;
        // The journal ends at the head, so the replay ends there too.
        let at_files = one.at_files;
        match one.replayed_zone() {
            Some(at_head) => Ok(at_head),
            // A listed zone serves its files, and the checkpoint binds its journal to them.
            None if recorded.listed && asked == Asked::Hand => Ok(served),
            None => Err(match at_files {
                Some(reason) => refused(
                    self,
                    zone,
                    &format!(
                        "it serves its files, because {reason}. `tadoru zone journal remake \
                         {zone}` makes its journal again from its files, and drops the updates \
                         past them"
                    ),
                ),
                None => refused(
                    self,
                    zone,
                    "nothing in its journal is past the base that its files hold",
                ),
            }),
        }
    }
}

// The hooks of the checkpoints that the tests of this crate name here.
#[cfg(test)]
pub(in crate::command) use hooks::{
    BEFORE_STOPPED_LOCK, CHECKPOINT_BUILDS, CHECKPOINT_REPLAYS, GAUGE_READS, PANIC_BEFORE_STAGING,
    RECORD_COUNTS, TRIGGER_READS,
};

/// Clears the build of the checkpoint that runs when it is dropped, on every way out of the
/// checkpoint.
struct ClearPrepared<'a> {
    manager: &'a ConfigManager,
}

impl Drop for ClearPrepared<'_> {
    fn drop(&mut self) {
        self.manager
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prepared = None;
    }
}

/// A build of the files of a checkpoint under revision `revision`, which the staging of its
/// command takes ([`ConfigManager::checkpointed`]).
pub(in crate::command) struct Prepared {
    revision: u64,
    files: CheckpointFiles,
}

impl std::fmt::Debug for Prepared {
    /// The zone, the head and the revision, not the bytes of the whole set.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("revision", &self.revision)
            .field("zone", &self.files.zone)
            .field("head", &self.files.head)
            .finish_non_exhaustive()
    }
}

/// The last whole transaction of `reading`, or its header base where it holds none.
fn mark_of(reading: &zone::journal::Outline) -> JournalMark {
    let (sequence, checksum) = reading.frames.last().map_or(
        (reading.header.base, reading.header.base_checksum),
        |frame| (frame.sequence, frame.checksum),
    );
    JournalMark {
        journal: reading.header.id.octets(),
        sequence,
        checksum,
    }
}

/// A zone whose replay work past its base passes this is due for a checkpoint. The work
/// is the size of the zone, in records, at each transaction after the base, summed. A replay folds
/// the journal and builds the zone once (`zone::Zone::replay_all`), so the work bounds what a
/// replay that is refused costs, the fold and then the replay one by one, about 28 s per zone at
/// the 7 µs a record that a benchmark measured, and the rate of generations. It is
/// soft.
pub const CHECKPOINT_REPLAY: u64 = 4_000_000;

/// The transactions of a journal past the base of its zone, as the triggers of a checkpoint count
/// them: how many, the bytes of their frames, and the work of their replay, which is the size of
/// the zone after each of them, summed. The work only grows, so a zone that shrinks does not fall
/// back below the limit. `size` is the size of the zone after the last of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::command) struct AfterBase {
    count: u64,
    bytes: u64,
    work: u64,
    size: u64,
}

impl AfterBase {
    /// The transactions of `reading` past sequence `base`, in a zone of `size` records at the
    /// last of them. The size after each earlier one is worked out back from there, by the
    /// records that each one added and removed.
    pub(in crate::command) fn of(reading: &zone::journal::Outline, base: u64, size: u64) -> Self {
        let mut after = Self::starting(size);
        let mut at = size;
        for frame in reading.frames.iter().rev() {
            if frame.sequence > base {
                after.count = after.count.saturating_add(1);
                after.bytes = after.bytes.saturating_add(frame.length);
                after.work = after.work.saturating_add(at);
                at = at
                    .saturating_sub(added_by(frame.counts))
                    .saturating_add(removed_by(frame.counts));
            }
        }
        after
    }

    /// No transaction yet, in a zone of `size` records.
    pub(in crate::command) fn starting(size: u64) -> Self {
        Self {
            size,
            ..Self::default()
        }
    }

    /// Count one more transaction: its frame, and the size of the zone after it.
    pub(in crate::command) fn append(&mut self, transaction: &zone::journal::Transaction) {
        self.count = self.count.saturating_add(1);
        let counts = zone::journal::Counts::of(transaction);
        self.bytes = self.bytes.saturating_add(frame_length(transaction));
        self.size = self
            .size
            .saturating_add(added_by(counts))
            .saturating_sub(removed_by(counts));
        self.work = self.work.saturating_add(self.size);
    }

    /// The size of the zone, in records, after the last transaction counted.
    pub(in crate::command) fn size(self) -> u64 {
        self.size
    }

    /// Whether the transactions past the base pass any of `limits`: their count, their bytes, or
    /// the work of their replay.
    pub(in crate::command) fn due(self, limits: Limits) -> bool {
        self.count > limits.transactions || self.bytes > limits.bytes || self.work > limits.replay
    }

    /// Whether the work of their replay passes twice its limit, past which a due zone no longer
    /// gives way to waiting updates.
    pub(in crate::command) fn pressing(self, limits: Limits) -> bool {
        self.work > limits.replay.saturating_mul(2)
    }
}

/// The length of the frame of `transaction`.
fn frame_length(transaction: &zone::journal::Transaction) -> u64 {
    let mut frame = Vec::new();
    let length = transaction.write(&mut frame).map_or(0, |_| frame.len());
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// The records that a frame of `counts` added to the zone, the records turned off counted with
/// it: a record new or added off. A record turned on was in the zone already, in its list of
/// records turned off, which a replay copies too.
fn added_by(counts: zone::journal::Counts) -> u64 {
    u64::from(counts.new).saturating_add(u64::from(counts.added_off))
}

/// The records that a frame of `counts` took from the zone, the records turned off counted with it:
/// a record deleted, or deleted while off. A record turned off stays in the zone, in its list of
/// records turned off. Review found the two counted as a removal and an add, so a zone that turns
/// records off read smaller than its replay.
fn removed_by(counts: zone::journal::Counts) -> u64 {
    u64::from(counts.deleted).saturating_add(u64::from(counts.deleted_while_off))
}

/// How many transactions past the place where its checkpoint failed make a zone of `records`
/// records due again: [`CHECKPOINT_RETRY_TRANSACTIONS`], or fewer in a large zone, the limit of
/// the replay over its records, and at least one.
fn retry_step(limits: Limits, records: u64) -> u64 {
    match limits.replay.checked_div(records) {
        Some(step) => step.clamp(1, CHECKPOINT_RETRY_TRANSACTIONS),
        None => CHECKPOINT_RETRY_TRANSACTIONS,
    }
}

/// The limits of the triggers: [`CHECKPOINT_TRANSACTIONS`], [`CHECKPOINT_BYTES`] and
/// [`CHECKPOINT_REPLAY`], or smaller ones that a test sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Limits {
    pub(in crate::command) transactions: u64,
    pub(in crate::command) bytes: u64,
    pub(super) replay: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            transactions: CHECKPOINT_TRANSACTIONS,
            bytes: CHECKPOINT_BYTES,
            replay: CHECKPOINT_REPLAY,
        }
    }
}

/// The last change transaction of `reading` past sequence `base`. A freeze, a thaw and a base
/// transaction change no record, so they start no quiet timer.
fn last_change(reading: &zone::journal::Outline, base: u64) -> Option<&zone::journal::Summary> {
    reading
        .frames
        .iter()
        .rev()
        .take_while(|frame| frame.sequence > base)
        .find(|frame| frame.kind == zone::journal::Kind::Change)
}

/// The point that the replay of a zone starts from, which the triggers count from: the floor of
/// its chain where it has an anchor, the base of its marks, or else the header base.
pub(in crate::command) fn base_of(
    chain: Option<&zone_store::journal::chain::Chain>,
    marks: Option<&crate::generation::ZoneMarks>,
    header_base: u64,
) -> u64 {
    match (chain, marks) {
        (Some(chain), _) => chain.floor().sequence,
        (None, Some(marks)) => marks.base.sequence,
        (None, None) => header_base,
    }
}

impl ConfigManager {
    /// Note that zone `zone` is due for a checkpoint, where its journal ends at `place`, at the
    /// moment `at`. The caller holds the lock of the applier, and the running revision is that of
    /// the generation store, the one source that the tick and a failure read too.
    ///
    /// A zone whose last checkpoint failed is due again only once its journal grew by
    /// [`CHECKPOINT_RETRY_TRANSACTIONS`] since, counted within one journal (another journal counts
    /// as grown), once [`CHECKPOINT_RETRY_SECONDS`] passed, or under another running revision. A
    /// zone due already keeps the moment it was first noted, which bounds how long it gives way to
    /// updates. A quiet zone whose moment lies ahead is due at `at`.
    pub(in crate::command) fn note_due(
        &self,
        zone: &zone::ZoneId,
        place: state::JournalPlace,
        at: Instant,
    ) {
        self.note_due_for(zone, place, at, Why::Limit);
    }

    /// Note that zone `zone` is due for a checkpoint because the room of the set is full.
    /// The tick checkpoints such a zone whatever its limits say, because its checkpoint gives back
    /// the room past its file. It still gives way to waiting updates as any due zone does.
    pub(in crate::command) fn note_room(
        &self,
        zone: &zone::ZoneId,
        place: state::JournalPlace,
        at: Instant,
    ) {
        self.note_due_for(zone, place, at, Why::Room);
    }

    /// [`ConfigManager::note_due`] for `why`. An entry noted for room keeps that kind.
    fn note_due_for(&self, zone: &zone::ZoneId, place: state::JournalPlace, at: Instant, why: Why) {
        let revision = self.generations.current().ok().flatten();
        let mut checkpoints = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(failed) = checkpoints.failed.get(zone)
            && !failed.retry(place, revision, at)
        {
            return;
        }
        let since = checkpoints
            .due
            .get(zone)
            .map_or(at, |due| due.since.min(at));
        let why = match checkpoints.due.get(zone) {
            Some(due) if due.why == Why::Room => Why::Room,
            _ => why,
        };
        checkpoints
            .due
            .insert(zone.clone(), Due { place, since, why });
    }

    /// Note that zone `zone`, which has no update policy, took a change transaction at the moment
    /// `changed`, where its journal ends at `place`. It is due [`CHECKPOINT_QUIET_SECONDS`] later,
    /// so a run of changes makes one checkpoint. The caller holds the lock of the applier.
    ///
    /// A generation that takes away the policy of a zone with change transactions past its base
    /// notes it, and so does a start. The other producers call it when they land: an API change of
    /// a record, the removal of an ACME challenge record,
    /// a rollback transaction, and a thaw.
    pub(in crate::command) fn note_quiet(
        &self,
        zone: &zone::ZoneId,
        place: state::JournalPlace,
        changed: Instant,
    ) {
        let ready = changed
            .checked_add(Duration::from_secs(CHECKPOINT_QUIET_SECONDS))
            .unwrap_or(changed);
        self.note_quiet_ready(zone, place, ready, changed);
    }

    /// Note `zone` quiet, due at the moment `ready`, where its journal ends at `place`, at the
    /// moment `at`. An entry at the same place stays as it is, so its moment and the bound of its
    /// wait do not move. Where the place moved, the later moment wins. A zone due past a limit
    /// stays due as it is, and a failed zone follows the rules of [`ConfigManager::note_due`].
    fn note_quiet_ready(
        &self,
        zone: &zone::ZoneId,
        place: state::JournalPlace,
        ready: Instant,
        at: Instant,
    ) {
        let revision = self.generations.current().ok().flatten();
        let mut checkpoints = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(failed) = checkpoints.failed.get(zone)
            && !failed.retry(place, revision, at)
        {
            return;
        }
        let since = match checkpoints.due.get(zone) {
            Some(due) if due.why != Why::Quiet || due.place == place => return,
            Some(due) => due.since.max(ready),
            None => ready,
        };
        checkpoints.due.insert(
            zone.clone(),
            Due {
                place,
                since,
                why: Why::Quiet,
            },
        );
    }

    /// Note each zone of `zones` whose journal holds more past its base than a checkpoint lets
    /// stand under revision `revision`, so a restart does not forget a checkpoint that was due.
    /// Each zone comes with whether it has an update policy, and one without a policy that holds
    /// a change transaction past its base is noted quiet, from the time of the last one. The
    /// caller leaves out the zones that the start stops. A listed zone with no anchor takes no
    /// trigger: it is checkpointed by hand.
    pub(in crate::command) fn note_due_at_start(
        &self,
        revision: u64,
        zones: &[(zone::ZoneId, bool)],
    ) {
        let record = self
            .recorded_generation(Revision::new(revision))
            .ok()
            .flatten();
        let (now, at) = self.clocks();
        for (zone, policy) in zones {
            self.note_reading(record.as_ref(), zone, revision, *policy, now, at);
        }
    }

    /// Note each zone whose update policy the generation of `after` took away, where `before` is
    /// the snapshot it replaced, and that holds a change transaction past its base, as quiet. The
    /// caller holds the lock of the applier, and the clocks are read here, under it.
    pub(in crate::command) fn note_quiet_zones(
        &self,
        before: Option<&settings::live::Snapshot>,
        after: &settings::live::Snapshot,
    ) {
        let Some(before) = before else {
            return;
        };
        let removed = policy_removed(&before.zones, &after.zones);
        if removed.is_empty() {
            return;
        }
        let record = self.recorded_generation(after.revision).ok().flatten();
        let (now, at) = self.clocks();
        for zone in &removed {
            self.note_reading(
                record.as_ref(),
                zone,
                after.revision.value(),
                false,
                now,
                at,
            );
        }
    }

    /// Note `zone` as [`ConfigManager::trigger_reading`] reads it under revision `revision`, whose
    /// record is `record`, where the wall clock reads `now` at the moment `at`. A zone whose
    /// journal is there but does not read is due now, so the tick reads it again under the lock,
    /// and a checkpoint that still cannot read it fails into the rules of a retry.
    fn note_reading(
        &self,
        record: Option<&ConfigGeneration>,
        zone: &zone::ZoneId,
        revision: u64,
        policy: bool,
        now: i64,
        at: Instant,
    ) {
        let reading = match record {
            Some(record) => self.trigger_reading_in(record, zone, revision, policy),
            None if self.journal_absent(zone) => Trigger::Absent,
            None => Trigger::Unread,
        };
        match reading {
            Trigger::Due { place, .. } => self.note_due(zone, place, at),
            Trigger::Quiet { place, time } => {
                self.note_quiet_ready(zone, place, quiet_moment(time, now, at), at);
            }
            Trigger::Unread => {
                let place = state::JournalPlace {
                    journal: [0; 16],
                    sequence: 0,
                };
                self.note_due(zone, place, at);
            }
            Trigger::Below | Trigger::Listed | Trigger::Absent => {}
        }
    }

    /// The wall clock and the monotonic clock, read together.
    fn clocks(&self) -> (i64, Instant) {
        let wall = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .wall;
        (wall(), Instant::now())
    }

    /// The wall clock of the checkpoints, in seconds since 1970, which a test can set. The try of
    /// an owed result reads it under the lock of a writer, so it is never read while
    /// the state of the checkpoints is held.
    pub(in crate::command) fn wall_now(&self) -> i64 {
        self.clocks().0
    }

    /// The journal file of `zone` in the state root.
    pub(in crate::command) fn journal_path(&self, zone: &zone::ZoneId) -> std::path::PathBuf {
        self.roots
            .state
            .path
            .join(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(FILE)
    }

    /// The limits of the triggers of this manager.
    pub(in crate::command) fn checkpoint_limits(&self) -> Limits {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .limits
    }

    /// The size of `zone` in records as this process serves it, which the work of the replay
    /// counts from. Where the zone is at its head ([`Head::At`]) and the size at that head is
    /// known, it is that size, carried from the last update. Otherwise the zone served is counted
    /// once, and the count kept for that head. A zone that it does not serve counts none, so the
    /// other limits alone hold it.
    pub(in crate::command) fn served_size(&self, zone: &zone::ZoneId) -> u64 {
        let head = match self.head(zone) {
            Some(Head::At {
                place, revision, ..
            }) => Some((place, revision)),
            _ => None,
        };
        if let Some((place, revision)) = head
            && let Some(size) = self
                .checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sizes
                .get(zone)
                .filter(|size| size.place == place && size.revision == revision)
        {
            return size.records;
        }
        let records = self.served_records(zone);
        if let Some((place, revision)) = head {
            self.note_size(zone, place, revision, records);
        }
        records
    }

    /// Keep that the zone `zone` served at `place` under revision `revision` holds `records`
    /// records.
    pub(in crate::command) fn note_size(
        &self,
        zone: &zone::ZoneId,
        place: state::JournalPlace,
        revision: u64,
        records: u64,
    ) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sizes
            .insert(
                zone.clone(),
                Size {
                    place,
                    revision,
                    records,
                },
            );
    }

    /// The records of `zone` as this process serves it, counted one by one.
    fn served_records(&self, zone: &zone::ZoneId) -> u64 {
        hooks::records_counted();
        self.live.as_ref().map_or(0, |live| {
            live.load()
                .zones
                .iter()
                .find(|held| held.origin() == zone::Origin::Operator && held.id() == zone)
                // The records turned off too, which a replay copies as it copies the rest.
                .map_or(0, |held| {
                    u64::try_from(held.records().saturating_add(held.turned_off().len()))
                        .unwrap_or(u64::MAX)
                })
        })
    }

    /// Whether `zone` reads as due with the work of its replay past twice its limit, under the
    /// running revision `running`.
    fn pressing(&self, zone: &zone::ZoneId, running: Option<Revision>) -> bool {
        running.is_some_and(|revision| {
            matches!(
                self.trigger_reading(zone, revision, self.has_policy(zone)),
                Trigger::Due { pressing: true, .. }
            )
        })
    }

    /// What a trigger reads of `zone` under revision `revision`, where `policy` says whether the
    /// zone has an update policy.
    fn trigger_reading(&self, zone: &zone::ZoneId, revision: Revision, policy: bool) -> Trigger {
        hooks::trigger_read();
        let Ok(Some(record)) = self.recorded_generation(revision) else {
            return Trigger::Unread;
        };
        self.trigger_reading_in(&record, zone, revision.value(), policy)
    }

    /// Whether `zone` has no journal: its held open finds nothing at its place. Any other answer,
    /// a link, a named pipe or a socket there included, is a journal that does not read. Both scans
    /// run under the lock of the applier, and every writer of a journal holds it and replaces a
    /// journal by rename, so a journal is not missing for a moment between the two reads.
    fn journal_absent(&self, zone: &zone::ZoneId) -> bool {
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        matches!(
            zone_store::journal::held::reader(
                &zones,
                zone,
                zone_store::journal::held::Name::Journal
            ),
            Ok(None)
        )
    }

    /// [`ConfigManager::trigger_reading`] with `record`, the record of revision `revision`, read
    /// once for a pass over many zones.
    fn trigger_reading_in(
        &self,
        record: &ConfigGeneration,
        zone: &zone::ZoneId,
        revision: u64,
        policy: bool,
    ) -> Trigger {
        // A frozen zone takes no checkpoint from a trigger, which would write `records.zone` over
        // an edit in progress.
        if self
            .frozen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(zone)
        {
            return Trigger::Below;
        }
        let (reading, base) = match self.journal_past(record, zone, revision) {
            JournalPast::Absent => return Trigger::Absent,
            JournalPast::Unread => return Trigger::Unread,
            JournalPast::Listed => return Trigger::Listed,
            JournalPast::Read { reading, base } => (reading, base),
        };
        let head = mark_of(&reading);
        let place = state::JournalPlace {
            journal: head.journal,
            sequence: head.sequence,
        };
        let limits = self.checkpoint_limits();
        let after = AfterBase::of(&reading, base, self.served_size(zone));
        if after.due(limits) {
            return Trigger::Due {
                place,
                pressing: after.pressing(limits),
            };
        }
        match last_change(&reading, base) {
            Some(change) if !policy => Trigger::Quiet {
                place,
                time: change.time,
            },
            _ => Trigger::Below,
        }
    }

    /// One read of the journal of `zone` against `record`, the record of revision `revision`: the
    /// journal and the sequence that its replay starts from, the base of the chain of its marks.
    fn journal_past(
        &self,
        record: &ConfigGeneration,
        zone: &zone::ZoneId,
        revision: u64,
    ) -> JournalPast {
        // Held, so a link, a named pipe or a socket at the place is a journal that does not read,
        // and nothing there makes the trigger wait.
        let bytes = match zone_store::journal::held::read(&self.roots.state.path, zone) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return JournalPast::Absent,
            Err(_) => return JournalPast::Unread,
        };
        let Ok(reading) = zone::journal::outline(&bytes) else {
            return JournalPast::Unread;
        };
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str());
        let listed = record.unmarked.iter().any(|listed| listed == zone.as_str());
        let Ok(anchored) = self.chain_of_zone(
            zone,
            Revision::new(revision),
            marks,
            listed,
            Some(&reading.header),
        ) else {
            return JournalPast::Unread;
        };
        let chain = anchored.map(|(chain, _)| chain);
        if listed && chain.is_none() {
            return JournalPast::Listed;
        }
        let base = base_of(chain.as_ref(), marks, reading.header.base);
        JournalPast::Read { reading, base }
    }
}

impl ZonesHandle<'_> {
    /// What the gauge `dns_journal_transactions` shows for each zone of an operator of the live
    /// snapshot: the transactions of its journal past its base, as the next start replays them and
    /// the limits of a checkpoint count them, or [`JournalCount::Unknown`].
    ///
    /// - A zone with no journal counts 0, where neither the ledger nor the record of the running
    ///   revision knows of a journal of the zone. A journal missing where one of them knows of it,
    ///   such as for the moment of a rename into place, is unknown.
    /// - A journal that does not read, that belongs to another zone, or that is damaged before its
    ///   end is unknown, because a start stops such a zone and replays nothing. A short last frame,
    ///   a torn append, counts the whole transactions before it, which a start replays.
    /// - A zone that the running revision lists with no anchor is unknown, because it serves its
    ///   files and its journal is not replayed.
    /// - A secondary and a catalog zone count 0, and nothing under their id is read: they keep no
    ///   journal, and a start replays none onto them, a journal of a primary under the id too.
    ///
    /// The file is read through one handle, and the read is kept under the device, the inode, the
    /// length and the times of change of that handle after the read. A sample that finds the same
    /// key reads nothing, and a new revision works out only the base again. A file whose inode
    /// changed less than [`GAUGE_SETTLE`] before the read is read again at the next sample, because
    /// two writes in one tick of the clock of the file system leave the same times. It takes no
    /// lock of the applier.
    pub fn journal_transactions(self) -> std::collections::BTreeMap<zone::ZoneId, JournalCount> {
        let mut counts = std::collections::BTreeMap::new();
        let Some(live) = self.manager.live.as_ref() else {
            return counts;
        };
        let snapshot = live.snapshot();
        let revision = snapshot.revision;
        let zones: std::collections::BTreeSet<zone::ZoneId> = snapshot
            .zones
            .iter()
            .filter(|held| held.origin() == zone::Origin::Operator)
            .map(|held| held.id().clone())
            .collect();
        let journalless = |zone: &zone::ZoneId| {
            snapshot.secondaries.contains(zone) || snapshot.catalogs.contains(zone)
        };
        let journalless: std::collections::BTreeSet<zone::ZoneId> = zones
            .iter()
            .filter(|zone| journalless(zone))
            .cloned()
            .collect();
        drop(snapshot);
        let (mut cached, settle) = {
            let mut checkpoints = self
                .manager
                .checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                std::mem::take(&mut checkpoints.gauge),
                checkpoints.gauge_settle,
            )
        };
        let mut kept = std::collections::HashMap::new();
        let mut record: Option<Option<ConfigGeneration>> = None;
        for zone in &zones {
            let entry = cached.remove(zone);
            if journalless.contains(zone) {
                counts.insert(zone.clone(), JournalCount::Count(0));
                continue;
            }
            let (count, entry) =
                self.manager
                    .gauge_count(zone, revision.value(), settle, entry, &mut record);
            counts.insert(zone.clone(), count);
            if let Some(entry) = entry {
                kept.insert(zone.clone(), entry);
            }
        }
        // The zones that left the snapshot leave the cache with it.
        self.manager
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .gauge = kept;
        counts
    }
}

impl ConfigManager {
    /// The count of `zone` under `revision` for [`ZonesHandle::journal_transactions`], from the
    /// entry `cached` where its key still holds and it settled, and the entry to keep. A read
    /// settles where the inode of the file changed at least `settle` before it. `record` is the
    /// record of `revision`, read once for a sample where a zone needs it.
    fn gauge_count(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
        settle: std::time::Duration,
        cached: Option<GaugeEntry>,
        record: &mut Option<Option<ConfigGeneration>>,
    ) -> (JournalCount, Option<GaugeEntry>) {
        let mut record_of = |manager: &Self| -> Option<ConfigGeneration> {
            record
                .get_or_insert_with(|| {
                    manager
                        .recorded_generation(Revision::new(revision))
                        .ok()
                        .flatten()
                })
                .clone()
        };
        let started = std::time::SystemTime::now();
        // Held, so a link, a named pipe or a socket at the place counts as unknown, and nothing
        // there makes the tick wait: the gauge goes on to the next zone.
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let opened = zone_store::journal::held::reader(
            &zones,
            zone,
            zone_store::journal::held::Name::Journal,
        );
        let (file, bytes) = match opened.map(|held| held.map(|held| held.take())) {
            Ok(Some(Ok(read))) => read,
            Ok(None) => {
                if let Some(GaugeEntry::Absent {
                    revision: at,
                    count,
                }) = cached
                    && at == revision
                {
                    return (
                        count,
                        Some(GaugeEntry::Absent {
                            revision: Revision::new(revision),
                            count,
                        }),
                    );
                }
                let Some(record) = record_of(self) else {
                    return (JournalCount::Unknown, None);
                };
                let marked = record
                    .journals
                    .iter()
                    .any(|marks| marks.zone == zone.as_str());
                let in_place = match self.control.journals_of(zone.as_str(), &[]) {
                    Ok(journals) => journals.iter().any(|journal| {
                        journal.row.in_place && journal.row.zone.as_deref() == Some(zone.as_str())
                    }),
                    Err(_) => return (JournalCount::Unknown, None),
                };
                let count = match marked || in_place {
                    true => JournalCount::Unknown,
                    false => JournalCount::Count(0),
                };
                return (
                    count,
                    Some(GaugeEntry::Absent {
                        revision: Revision::new(revision),
                        count,
                    }),
                );
            }
            Ok(Some(Err(_))) | Err(_) => return (JournalCount::Unknown, None),
        };
        let Ok(found) = file.metadata() else {
            return (JournalCount::Unknown, None);
        };
        let key = FileKey::of(&found);
        // A file that changed length under the read is read again at the next sample.
        if usize::try_from(key.length).ok() != Some(bytes.len()) {
            return (JournalCount::Unknown, None);
        }
        let mut read = match cached {
            Some(GaugeEntry::File(read)) if read.key == key && read.settled => read,
            _ => {
                hooks::gauge_read();
                GaugeRead {
                    key,
                    settled: key.changed_before(started, settle),
                    journal: whole_journal(zone, &bytes),
                    counted: None,
                }
            }
        };
        if let Some((at, count)) = read.counted
            && at == revision
        {
            return (count, Some(GaugeEntry::File(read)));
        }
        let Some((header, sequences)) = read.journal.as_ref() else {
            read.counted = Some((revision, JournalCount::Unknown));
            return (JournalCount::Unknown, Some(GaugeEntry::File(read)));
        };
        let Some(record) = record_of(self) else {
            return (JournalCount::Unknown, Some(GaugeEntry::File(read)));
        };
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str());
        let listed = record.unmarked.iter().any(|listed| listed == zone.as_str());
        let Ok(anchored) =
            self.chain_of_zone(zone, Revision::new(revision), marks, listed, Some(header))
        else {
            // A ledger that does not read now: unknown, and asked again at the next sample.
            return (JournalCount::Unknown, Some(GaugeEntry::File(read)));
        };
        let chain = anchored.map(|(chain, _)| chain);
        let count = if listed && chain.is_none() {
            JournalCount::Unknown
        } else {
            let base = base_of(chain.as_ref(), marks, header.base);
            let past = sequences.len() - sequences.partition_point(|sequence| *sequence <= base);
            JournalCount::Count(u64::try_from(past).unwrap_or(u64::MAX))
        };
        read.counted = Some((revision, count));
        (count, Some(GaugeEntry::File(read)))
    }

    /// Whether the zone `zone` that this process serves now has an update policy. A zone that it
    /// does not serve counts as one with a policy, so it takes no quiet checkpoint.
    pub(in crate::command) fn has_policy(&self, zone: &zone::ZoneId) -> bool {
        self.live.as_ref().is_none_or(|live| {
            live.load()
                .zones
                .iter()
                .find(|held| held.origin() == zone::Origin::Operator && held.id() == zone)
                .is_none_or(|held| held.policy().is_some())
        })
    }
}

impl ZonesHandle<'_> {
    /// Run at most one due checkpoint, and give the zone and its outcome. The binary calls it once
    /// a minute from a timer of its own. `now` is the time that rows record, and `at` the moment of
    /// the tick, which the wait and the retry measure.
    ///
    /// The whole tick holds the lock of the applier, so no update or generation comes between its
    /// claim of a zone, the checkpoint, and what it keeps of the outcome. A failed zone whose hour
    /// passed, or whose running revision changed, is due again first. The zone due longest runs
    /// first, and a quiet zone not before its moment. Where `busy` says that updates wait, a zone
    /// gives way until it has waited [`CHECKPOINT_WAIT_SECONDS`], or until the work of its replay
    /// passes twice its limit. The tick passes over each zone that gives way, to the first that
    /// does not, and runs none where each one gives way. Just before the checkpoint,
    /// it reads the zone again under the lock. A listed zone with no anchor loses its entries, and
    /// so does a zone no longer past a limit and not quiet. A quiet zone whose moment lies ahead
    /// goes back with it. After either, the tick goes on to the next zone. A failure is kept with
    /// the place that the journal holds, or else the place that was noted, and the revision that
    /// the tick read, and is warned once for that place. A panic of the checkpoint puts the zone
    /// back as due. Right after its lock, the tick tries every result that a zone owes, as every
    /// generation does. A zone that still owes one is taken before any read of it, and
    /// refused at once: its failure is kept with the place that was noted,
    /// and nothing of its state or its journal is read. A zone that waits for the serial witness
    /// is passed over: its entry goes back one retry wait ahead, and no failure is kept.
    pub fn run_one_due_checkpoint(
        self,
        now: UnixSeconds,
        at: Instant,
        busy: bool,
    ) -> Option<(zone::ZoneId, Result<Checkpointed, CommandError>)> {
        // A closed applier takes no checkpoint. The next start finds the due zones again from the
        // journals. The tick makes a generation, so every owed result is tried with the lock and
        // before any read, as for every generation.
        let Ok(mut tried) = self.manager.hold_for_tried(Purpose::Write) else {
            return None;
        };
        // A change of signed zones that is not at its end takes no other generation. No zone is
        // taken from the queue, so none is kept as failed, and the next tick tries again.
        tried.locked().nothing_open().ok()?;
        // A due zone that the try stopped is answered as stopped, and nothing of it is read. It
        // records no failure of a checkpoint: a stopped zone takes none until a start, which finds
        // the due zones again from the journals.
        if let Some(stopped) = self.manager.drop_stopped_due(tried.stopped(), at) {
            return Some(stopped);
        }
        // A zone that no checkpoint can take leaves the queue before anything is chosen, and that is
        // no failure of a checkpoint.
        self.manager.drop_barred_due();
        // A due zone that still owes the result of a change of records is chosen from the queue
        // alone, the one due longest first, and refused before anything is read: the generation,
        // the policy, the snapshot or the journal.
        if let Some(refused) = self.manager.refuse_owed_due(at) {
            return Some(refused);
        }
        let running = self.manager.generations.current().ok().flatten();
        {
            let mut checkpoints = self
                .manager
                .checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A zone that owes a result stays failed: it is tried again once it owes nothing.
            let again: Vec<(zone::ZoneId, state::JournalPlace)> = checkpoints
                .failed
                .iter()
                .filter(|(zone, failed)| {
                    self.manager.owed_barrier(zone).is_none()
                        && !checkpoints.due.contains_key(*zone)
                        && (at.saturating_duration_since(failed.at) >= retry_wait()
                            || failed.revision != running.map(Revision::value))
                })
                .map(|(zone, failed)| (zone.clone(), failed.place))
                .collect();
            for (zone, place) in again {
                checkpoints.due.insert(
                    zone,
                    Due {
                        place,
                        since: at,
                        why: Why::Limit,
                    },
                );
            }
        }
        // The candidates in turn, under the lock: one that the reading drops, or puts back with a
        // moment ahead, leaves the tick to the next, so a ripe zone does not wait a minute. Each
        // turn takes an entry that is due now away, puts it back ahead, or leaves its zone out of this
        // tick, so the turns end.
        let mut left_out = std::collections::BTreeSet::new();
        let mut claimed = PutBack {
            manager: self.manager,
            zone: None,
        };
        let (zone, due, owed) = loop {
            let (zone, due) = {
                // The zones whose moment came, the one due longest first.
                let mut candidates: Vec<(zone::ZoneId, Due)> = self
                    .manager
                    .checkpoints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .due
                    .iter()
                    .filter(|(zone, due)| due.since <= at && !left_out.contains(*zone))
                    .map(|(zone, due)| (zone.clone(), *due))
                    .collect();
                candidates.sort_by_key(|(_, due)| due.since);
                // The first that does not give way to waiting updates: it has waited the bound,
                // nothing waits, or the work of its replay passes twice its limit. Where each one
                // gives way, the tick runs none.
                // A zone that owes a result is taken at once, before any read of it.
                let (zone, due) = candidates.into_iter().find(|(zone, due)| {
                    let waits = busy && at.saturating_duration_since(due.since) < give_way();
                    self.manager.owed_barrier(zone).is_some()
                        || !waits
                        || self.manager.pressing(zone, running)
                })?;
                self.manager
                    .checkpoints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .due
                    .remove(&zone);
                claimed.zone = Some((zone.clone(), due));
                (zone, due)
            };
            // The barrier of a change of records, before any read of the zone.
            if let Some((_, reason)) = self.manager.owed_barrier(&zone) {
                break (zone, due, Some(reason));
            }
            // A zone that waits for the serial witness takes no checkpoint: its head lies behind
            // its row until its move lands, and a checkpoint moves no serial. Its entry goes back
            // one retry wait ahead, with no failure kept, and the tick goes on to the next zone.
            if self.manager.witness_wait_of(&zone).is_some() {
                tracing::debug!(
                    %zone,
                    "the zone waits for the serial witness, and takes its checkpoint after its move"
                );
                claimed.zone = None;
                if let Some(since) = at.checked_add(retry_wait()) {
                    self.manager
                        .checkpoints
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .due
                        .insert(zone, Due { since, ..due });
                }
                continue;
            }
            // Nor does a signed zone whose last write is not at its end. It keeps its moment, so it
            // gives way to updates no longer than before, and the next tick looks again. A write that
            // is in its run holds no checkpoint back: a busy zone has one at each tick.
            if let Err(open) = tried.locked().settle_for_checkpoint(&zone) {
                let (id, reason) = (zone.as_str(), open.logged().to_string());
                tracing::debug!(zone = id, reason, "the zone takes its checkpoint later");
                claimed.put_back();
                left_out.insert(zone);
                continue;
            }
            // The zone again, as it stands under the lock: a generation can have listed it, or a
            // checkpoint can have taken it below the limits, since it was noted. Where nothing
            // reads, the checkpoint says why, and the failure is kept.
            let Some(revision) = running else {
                break (zone, due, None);
            };
            match self
                .manager
                .trigger_reading(&zone, revision, self.manager.has_policy(&zone))
            {
                // The room of the set is full, and this checkpoint gives back the room past the
                // file of the zone, whatever its limits say. A listed zone takes no checkpoint of
                // a trigger, as below.
                Trigger::Below | Trigger::Quiet { .. } if due.why == Why::Room => {
                    break (zone, due, None);
                }
                Trigger::Listed | Trigger::Below => {
                    claimed.zone = None;
                    self.manager
                        .checkpoints
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .failed
                        .remove(&zone);
                }
                // A quiet entry at the place it was noted keeps its moment, which has come. Any
                // other entry takes its moment from the last change, by the clocks of the tick, and
                // goes back with it where it lies ahead.
                Trigger::Quiet { place, .. } if due.why == Why::Quiet && due.place == place => {
                    break (zone, due, None);
                }
                Trigger::Quiet { place, time } => {
                    let ready = quiet_moment(time, now.value(), at);
                    if ready <= at {
                        break (zone, due, None);
                    }
                    claimed.zone = None;
                    self.manager
                        .checkpoints
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .due
                        .insert(
                            zone,
                            Due {
                                place,
                                since: ready,
                                why: Why::Quiet,
                            },
                        );
                }
                Trigger::Due { .. } | Trigger::Unread | Trigger::Absent => {
                    break (zone, due, None);
                }
            }
        };
        let read = owed.is_none();
        let outcome = match owed {
            Some(reason) => Err(in_the_way(self.manager, &zone, &reason)),
            None => match tried.generation() {
                Ok(tried) => self.manager.checkpoint_locked(
                    tried,
                    &zone,
                    now.value(),
                    running.map(Revision::value),
                    (Asked::Trigger, Acting::server()),
                ),
                Err(shut) => Err(shut.into()),
            },
        };
        claimed.zone = None;
        let head = (read && outcome.is_err())
            .then(|| self.manager.journal_head(&zone).ok())
            .flatten();
        let size = (read && outcome.is_err()).then(|| self.manager.served_size(&zone));
        let mut checkpoints = self
            .manager
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &outcome {
            Ok(made) => {
                checkpoints.failed.remove(&zone);
                if let Checkpointed::Made(applied) = made {
                    tracing::info!(%zone, revision = applied.revision.value(), "checkpointed the zone");
                }
            }
            Err(error) => {
                // The place that the journal holds now, where it reads, rather than the place of
                // a note that could not read it.
                let place = head.map_or(due.place, |head| state::JournalPlace {
                    journal: head.journal,
                    sequence: head.sequence,
                });
                let step = retry_step(checkpoints.limits, size.unwrap_or(0));
                let failed = Failed {
                    place,
                    at,
                    revision: running.map(Revision::value),
                    step,
                };
                let again = checkpoints
                    .failed
                    .insert(zone.clone(), failed)
                    .is_some_and(|before| before.place == place);
                if again {
                    tracing::debug!(%zone, error = %error.logged(), "the zone took no checkpoint again");
                } else {
                    tracing::warn!(%zone, error = %error.logged(), "the zone took no checkpoint");
                }
            }
        }
        Some((zone, outcome))
    }
}

impl ConfigManager {
    /// Drop every entry of the queue of the checkpoints of each zone that the signing keeps from any
    /// new file: its name was served signed, and it has no policy and no hold.
    fn drop_barred_due(&self) {
        let queued: std::collections::BTreeSet<zone::ZoneId> = {
            let checkpoints = self
                .checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let failed = checkpoints.failed.keys();
            checkpoints.due.keys().chain(failed).cloned().collect()
        };
        for zone in queued
            .iter()
            .filter(|zone| self.frozen_refusal(zone).is_err())
        {
            let mut checkpoints = self
                .checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            checkpoints.due.remove(zone);
            checkpoints.failed.remove(zone);
        }
    }

    /// Drop every entry of the queue of the checkpoints of each zone of `stopped`, which the try
    /// of the tick stopped, and give the stop of the one due longest, as the tick answers it. No
    /// state of such a zone and nothing of its journal is read.
    fn drop_stopped_due(
        &self,
        stopped: &[(zone::ZoneId, String)],
        at: Instant,
    ) -> Option<(zone::ZoneId, Result<Checkpointed, CommandError>)> {
        let mut checkpoints = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut answered: Option<(Due, &zone::ZoneId, &str)> = None;
        for (zone, reason) in stopped {
            checkpoints.failed.remove(zone);
            let Some(due) = checkpoints.due.remove(zone) else {
                continue;
            };
            tracing::warn!(%zone, %reason, "the zone took no checkpoint, because a try stopped it");
            if due.since <= at && answered.is_none_or(|(first, ..)| due.since < first.since) {
                answered = Some((due, zone, reason));
            }
        }
        let (_, zone, reason) = answered?;
        let refusal = in_the_way(self, zone, &format!("the zone is stopped: {reason}"));
        Some((zone.clone(), Err(refusal)))
    }

    /// The refusal of the tick for the due zone that owes the result of a change of records and
    /// is due longest, taken from the queue of the checkpoints alone, or `None` where no due zone
    /// owes one. Its failure is kept with the place that was noted, and the running revision is
    /// read only for that record, after the barrier.
    fn refuse_owed_due(
        &self,
        at: Instant,
    ) -> Option<(zone::ZoneId, Result<Checkpointed, CommandError>)> {
        let mut checkpoints = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (zone, due, reason) = checkpoints
            .due
            .iter()
            .filter(|(_, due)| due.since <= at)
            .filter_map(|(zone, due)| Some((zone.clone(), *due, self.owed_barrier(zone)?.1)))
            .min_by_key(|(_, due, _)| due.since)?;
        checkpoints.due.remove(&zone);
        let running = self.generations.current().ok().flatten();
        let step = retry_step(checkpoints.limits, 0);
        let again = checkpoints
            .failed
            .insert(
                zone.clone(),
                Failed {
                    place: due.place,
                    at,
                    revision: running.map(Revision::value),
                    step,
                },
            )
            .is_some_and(|before| before.place == due.place);
        if again {
            tracing::debug!(%zone, %reason, "the zone took no checkpoint again");
        } else {
            tracing::warn!(%zone, %reason, "the zone took no checkpoint");
        }
        let refusal = in_the_way(self, &zone, &reason);
        Some((zone, Err(refusal)))
    }
}

/// What a trigger reads of a zone ([`ConfigManager::trigger_reading`]).
enum Trigger {
    /// Its transactions past its base pass a limit, and its journal ends at `place`. `pressing`
    /// says that the work of their replay passes twice its limit.
    Due {
        place: state::JournalPlace,
        pressing: bool,
    },
    /// They pass no limit, the zone has no update policy, and the last change transaction past
    /// its base was made at `time`, on the clock of the journal.
    Quiet {
        place: state::JournalPlace,
        time: u64,
    },
    /// They pass no limit, and the zone has a policy or no change transaction past its base.
    Below,
    /// The revision lists the zone, and it has no anchor: it is checkpointed by hand.
    Listed,
    /// The record, the journal or the chain does not read.
    Unread,
    /// The zone has no journal: its read and its metadata both say that the file is not there.
    Absent,
}

/// Puts a claimed zone back as due where its checkpoint waits, or where the tick panics.
struct PutBack<'a> {
    manager: &'a ConfigManager,
    zone: Option<(zone::ZoneId, Due)>,
}

impl PutBack<'_> {
    fn put_back(&mut self) {
        if let Some((zone, due)) = self.zone.take() {
            self.manager
                .checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .due
                .insert(zone, due);
        }
    }
}

impl Drop for PutBack<'_> {
    fn drop(&mut self) {
        self.put_back();
    }
}

/// A journal that grows by this many transactions past the place where its checkpoint failed
/// makes its zone due again.
pub const CHECKPOINT_RETRY_TRANSACTIONS: u64 = 100;

/// This many seconds after a checkpoint failed, its zone is due again.
pub const CHECKPOINT_RETRY_SECONDS: u64 = 3600;

fn retry_wait() -> Duration {
    Duration::from_secs(CHECKPOINT_RETRY_SECONDS)
}

fn give_way() -> Duration {
    Duration::from_secs(CHECKPOINT_WAIT_SECONDS)
}

/// A zone without an update policy is due this many seconds after the last change transaction past
/// its base.
pub(in crate::command) const CHECKPOINT_QUIET_SECONDS: u64 = 300;

/// The moment a zone whose last change was made at `time`, on the wall clock that reads `now` at
/// the moment `at`, is due: [`CHECKPOINT_QUIET_SECONDS`] less the age of the change, and at least
/// `at`. The wall clock is read once, so a clock that jumped moves a checkpoint by five minutes at
/// most.
fn quiet_moment(time: u64, now: i64, at: Instant) -> Instant {
    let time = i64::try_from(time).unwrap_or(i64::MAX);
    let age = u64::try_from(now.saturating_sub(time)).unwrap_or(0);
    let remaining = CHECKPOINT_QUIET_SECONDS.saturating_sub(age);
    at.checked_add(Duration::from_secs(remaining)).unwrap_or(at)
}

/// Each operator's zone of `after` that is not stopped and has no update policy, where the
/// operator's zone of the same id in `before` had one.
pub(in crate::command) fn policy_removed(
    before: &zone::Zones,
    after: &zone::Zones,
) -> Vec<zone::ZoneId> {
    after
        .iter()
        .filter(|zone| {
            zone.origin() == zone::Origin::Operator
                && zone.stopped().is_none()
                && zone.policy().is_none()
                && before.iter().any(|held| {
                    held.origin() == zone::Origin::Operator
                        && held.id() == zone.id()
                        && held.policy().is_some()
                })
        })
        .map(|zone| zone.id().clone())
        .collect()
}

/// The wall clock in seconds since 1970.
fn wall_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// What one read of the journal of a zone gives ([`ConfigManager::journal_past`]).
enum JournalPast {
    /// No journal: the zone serves its files.
    Absent,
    /// The journal, or the ledger that anchors it, does not read.
    Unread,
    /// The running revision lists the zone with no anchor, so it serves its files and its journal
    /// is not replayed.
    Listed,
    /// The journal, and the sequence that its replay starts from.
    Read {
        reading: zone::journal::Outline,
        base: u64,
    },
}

/// What the gauge `dns_journal_transactions` knows of the journal of a zone
/// ([`ZonesHandle::journal_transactions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalCount {
    /// The transactions past the base, which the next start replays.
    Count(u64),
    /// Not known now: the journal does not read, belongs to another zone or is damaged before its
    /// end, the running revision lists the zone with no anchor, or the journal is missing where the
    /// ledger or the record knows of one.
    Unknown,
}

/// What the gauge keeps of the journal of a zone between two samples.
#[derive(Debug, Clone)]
pub(in crate::command) enum GaugeEntry {
    /// One read of the file, under the key of the handle that read it.
    File(GaugeRead),
    /// No file, with the count that it gave under `revision`.
    Absent {
        revision: Revision,
        count: JournalCount,
    },
}

/// One read of the journal file of a zone for the gauge.
#[derive(Debug, Clone)]
pub(in crate::command) struct GaugeRead {
    key: FileKey,
    /// Whether the inode changed at least [`Checkpoints::gauge_settle`] before the read. A read
    /// that did not settle is not kept past the next sample.
    settled: bool,
    /// The header and the sequence of each whole transaction, or `None` where the file is no
    /// journal of the zone that a start replays.
    journal: Option<(zone::journal::Header, Vec<u64>)>,
    /// The count under the revision that the last sample ran under. A new revision works out only
    /// the base again from the sequences.
    counted: Option<(u64, JournalCount)>,
}

/// What a read of a file is a read of: the device and the inode of the handle, its length, and
/// the times of its last change of content and of its inode, from `fstat` after the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileKey {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileKey {
    fn of(found: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            device: found.dev(),
            inode: found.ino(),
            length: found.len(),
            modified: (found.mtime(), found.mtime_nsec()),
            changed: (found.ctime(), found.ctime_nsec()),
        }
    }

    /// Whether the inode changed at least `settle` before `started`. A time of change before
    /// 1970, or one that does not read, has not settled.
    fn changed_before(&self, started: std::time::SystemTime, settle: std::time::Duration) -> bool {
        let (seconds, nanoseconds) = self.changed;
        let (Ok(seconds), Ok(nanoseconds)) = (u64::try_from(seconds), u32::try_from(nanoseconds))
        else {
            return false;
        };
        std::time::Duration::new(seconds, 0)
            .checked_add(std::time::Duration::from_nanos(u64::from(nanoseconds)))
            .and_then(|since| std::time::UNIX_EPOCH.checked_add(since))
            .and_then(|changed| changed.checked_add(settle))
            .is_some_and(|settled| settled <= started)
    }
}

/// How long before a read the inode of a journal changes for the gauge to keep the read. A file
/// system keeps the times of a file to a tick of its clock, of a few milliseconds and on some file
/// systems of a second. Two writes in one tick leave the same times, and the same length where
/// the second writes over the first.
pub(in crate::command) const GAUGE_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// The header and the sequences of the whole transactions of `bytes`, where they are a journal of
/// `zone` that a start replays: one that reads, that names `zone`, and that is whole or ends with
/// a short frame, a torn append. A journal damaged before its end gives `None`, because a start
/// stops its zone and replays nothing.
fn whole_journal(zone: &zone::ZoneId, bytes: &[u8]) -> Option<(zone::journal::Header, Vec<u64>)> {
    let reading = zone::journal::outline(bytes).ok()?;
    if reading.header.zone != *zone || matches!(reading.end, zone::journal::End::Damaged { .. }) {
        return None;
    }
    let sequences = reading.frames.iter().map(|frame| frame.sequence).collect();
    Some((reading.header, sequences))
}

/// The checkpoints of the zones: those that are due, and those that failed, with the limits and
/// the wall clock of the triggers, and the reads that the gauge `dns_journal_transactions` keeps
/// between two samples.
#[derive(Debug)]
pub(in crate::command) struct Checkpoints {
    pub(in crate::command) due: std::collections::BTreeMap<zone::ZoneId, Due>,
    pub(in crate::command) failed: std::collections::HashMap<zone::ZoneId, Failed>,
    /// The size of each zone at its head, carried from update to update.
    pub(in crate::command) sizes: std::collections::HashMap<zone::ZoneId, Size>,
    /// What the gauge keeps of the journal of each zone between two samples.
    pub(in crate::command) gauge: std::collections::HashMap<zone::ZoneId, GaugeEntry>,
    /// [`GAUGE_SETTLE`], or another bound for a test.
    pub(super) gauge_settle: std::time::Duration,
    /// The bound of the text of each zone at its head, carried the same way.
    pub(in crate::command) texts: std::collections::HashMap<zone::ZoneId, super::room::TextBound>,
    /// The caps that the room of every zone is held to.
    pub(in crate::command) caps: super::room::Caps,
    pub(in crate::command) limits: Limits,
    pub(super) wall: fn() -> i64,
    /// The build of the checkpoint that runs, for the staging of its command.
    pub(in crate::command) prepared: Option<Prepared>,
}

impl Default for Checkpoints {
    fn default() -> Self {
        Self {
            due: std::collections::BTreeMap::new(),
            failed: std::collections::HashMap::new(),
            sizes: std::collections::HashMap::new(),
            gauge: std::collections::HashMap::new(),
            gauge_settle: GAUGE_SETTLE,
            texts: std::collections::HashMap::new(),
            caps: super::room::Caps::default(),
            limits: Limits::default(),
            wall: wall_clock,
            prepared: None,
        }
    }
}

impl Checkpoints {
    /// Keep the zones that `held` says are still served, and forget the rest.
    pub(in crate::command) fn retain(&mut self, held: impl Fn(&zone::ZoneId) -> bool) {
        self.due.retain(|zone, _| held(zone));
        self.failed.retain(|zone, _| held(zone));
        self.sizes.retain(|zone, _| held(zone));
        self.texts.retain(|zone, _| held(zone));
    }
}

/// The size of a zone in records, as this process served it at `place` under `revision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Size {
    place: state::JournalPlace,
    revision: u64,
    records: u64,
}

/// A zone due for a checkpoint: where its journal ended when it was noted, since when, and why.
/// The moment of a quiet zone can lie ahead, and a tick runs no zone before its moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Due {
    pub(in crate::command) place: state::JournalPlace,
    pub(in crate::command) since: Instant,
    pub(in crate::command) why: Why,
}

/// Why a zone is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Why {
    /// Past a limit, or due again after a failure. A newer change does not move it.
    Limit,
    /// Quiet: it has no update policy, and its moment is five minutes after its last change. A
    /// newer change moves it.
    Quiet,
    /// The room of the set is full, and its checkpoint gives back the room past its file.
    /// It is checkpointed whatever its limits say, and a newer change does not move it.
    Room,
}

/// A checkpoint that failed: the place that was noted, when it failed, and the running revision
/// that the tick read, where it read one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Failed {
    pub(in crate::command) place: state::JournalPlace,
    pub(in crate::command) at: Instant,
    pub(in crate::command) revision: Option<u64>,
    /// The transactions past `place` that make the zone due again ([`retry_step`]).
    pub(in crate::command) step: u64,
}

impl Failed {
    /// Whether a zone that failed at this place is due again, where its journal ends at `place`
    /// under the running revision `revision` at the moment `at`.
    fn retry(&self, place: state::JournalPlace, revision: Option<Revision>, at: Instant) -> bool {
        let grown = place.journal != self.place.journal
            || place.sequence >= self.place.sequence.saturating_add(self.step);
        grown
            || at.saturating_duration_since(self.at) >= retry_wait()
            || revision != self.revision.map(Revision::new)
    }
}

/// The refusal of a checkpoint of `zone`, naming its `records.zone` in the config root.
/// The refusal of a checkpoint of a frozen zone, whose files wait for its thaw: a conflict with the
/// state of the zone, as for every change of a frozen zone.
fn frozen_refusal(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    match refused(manager, zone, problem) {
        CommandError::Invalid(error) => CommandError::Frozen(error),
        other => other,
    }
}

/// The refusal of a checkpoint of a zone whose state a later change or a start settles.
fn in_the_way(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    match refused(manager, zone, problem) {
        CommandError::Invalid(error) => CommandError::ZoneState(error),
        other => other,
    }
}

fn refused(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::RECORDS),
        "checkpoint",
        format!("zone {zone} takes no checkpoint: {problem}"),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RData, Record, Ttl};
    use zone::journal::{Added, Addition, Header, JournalId, Kind, Outline, Transaction};

    fn transaction(sequence: u64) -> Transaction {
        let record = Record::new(
            Name::from_text("a.example.test").unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([192, 0, 2, 1].into()),
        );
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: dns_proto::Serial::new(1),
            serial_after: dns_proto::Serial::new(2),
            time: 1_791_374_400,
            command: [5; 16],
            removed: Vec::new(),
            added: vec![Added {
                record,
                refreshed: None,
                how: Addition::New,
            }],
            noted: Vec::new(),
        }
    }

    /// The journal of `example-test` after a base of 0, which holds `transactions`, written out and
    /// outlined.
    fn journal_of(transactions: &[Transaction]) -> Outline {
        let mut bytes = Vec::new();
        Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: JournalId::new([1; 16]),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        }
        .write(&mut bytes);
        for transaction in transactions {
            transaction.write(&mut bytes).unwrap();
        }
        let outline = zone::journal::outline(&bytes).unwrap();
        assert_eq!(
            outline.frames.len(),
            transactions.len(),
            "every frame reads"
        );
        outline
    }

    /// A frame past `MAX_FRAME` counts all its octets in the triggers, as the file holds them, and
    /// so does a frame of `MAX_FRAME` octets. A zone with such a frame is due past 4 MiB. The
    /// summaries are built here, so no frame of 512 MiB is written.
    #[test]
    fn a_frame_past_the_largest_counts_its_real_octets_in_the_triggers() {
        let largest = u64::try_from(zone::journal::MAX_FRAME).unwrap();
        let mut reading = journal_of(&[transaction(1), transaction(2), transaction(3)]);
        reading.frames[1].length = largest + 1;
        reading.frames[2].length = largest;
        let after = AfterBase::of(&reading, 1, 10);
        assert_eq!(
            after.bytes,
            2 * largest + 1,
            "the frame past the largest counts"
        );
        assert_eq!((after.count, after.work), (2, 10 + 9));
        // The one frame past the base is the one past the largest, so it alone makes the zone
        // due. The same frame at a small length does not.
        let mut alone = journal_of(&[transaction(1), transaction(2)]);
        alone.frames[1].length = largest + 1;
        assert!(AfterBase::of(&alone, 1, 10).due(Limits::default()));
        alone.frames[1].length = 100;
        assert!(!AfterBase::of(&alone, 1, 10).due(Limits::default()));
    }

    /// The triggers count each transaction past the base, by the bytes of its frame and by the
    /// size of the zone after it, and a checkpoint is due only past 1,000 transactions, past
    /// 4 MiB, or past a replay work of 4,000,000.
    #[test]
    fn the_triggers_count_past_the_base_and_fire_past_their_limits() {
        let reading = journal_of(&[transaction(1), transaction(2), transaction(3)]);
        let mut frame = Vec::new();
        transaction(2).write(&mut frame).unwrap();
        let length = u64::try_from(frame.len()).unwrap();
        // Each transaction adds one record: a zone of 10 records after the third held 9 after
        // the second.
        assert_eq!(
            AfterBase::of(&reading, 1, 10),
            AfterBase {
                count: 2,
                bytes: 2 * length,
                work: 10 + 9,
                size: 10,
            }
        );
        let at = |count, bytes| {
            AfterBase {
                count,
                bytes,
                ..AfterBase::default()
            }
            .due(Limits::default())
        };
        assert!(!at(CHECKPOINT_TRANSACTIONS, CHECKPOINT_BYTES));
        assert!(at(CHECKPOINT_TRANSACTIONS + 1, 0));
        assert!(at(0, CHECKPOINT_BYTES + 1));
        // The work of a zone of `records` records over `count` transactions that keep its size,
        // against the strict limit: 40 transactions in a zone of 100,000 records stand and 41 do
        // not, 400 in one of 10,000 stand and 401 do not, and a zone of 4,000 records or fewer
        // reaches the limit of transactions first.
        let replay = |count: u64, records: u64| {
            AfterBase {
                count,
                work: count.saturating_mul(records),
                ..AfterBase::default()
            }
            .due(Limits::default())
        };
        assert!(!replay(40, 100_000));
        assert!(replay(41, 100_000));
        assert!(!replay(400, 10_000));
        assert!(replay(401, 10_000));
        assert!(!replay(CHECKPOINT_TRANSACTIONS, 4_000));
        assert!(replay(CHECKPOINT_TRANSACTIONS + 1, 1));
    }

    /// The work of the replay only grows: a transaction that removes records adds the smaller
    /// size of the zone after it, and the work never falls back. Past twice the limit, a zone is
    /// pressing.
    #[test]
    fn the_work_of_the_replay_only_grows() {
        let mut after = AfterBase::starting(10);
        after.append(&transaction(1));
        assert_eq!((after.work, after.size()), (11, 11));
        let mut removal = transaction(2);
        removal.removed = std::mem::take(&mut removal.added)
            .into_iter()
            .chain(transaction(2).added)
            .map(|added| zone::journal::Removed {
                record: added.record,
                how: zone::journal::Removal::Deleted,
            })
            .collect();
        after.append(&removal);
        assert_eq!(
            (after.work, after.size()),
            (11 + 9, 9),
            "a shrink adds less"
        );
        let limits = Limits {
            replay: 10,
            ..Limits::default()
        };
        assert!(after.due(limits) && !after.pressing(limits));
        after.append(&transaction(3));
        assert!(after.pressing(limits), "30 passes twice 10");
        assert_eq!(after.size(), 10);
        assert_eq!(
            AfterBase::starting(5).size(),
            5,
            "an empty journal counts no work"
        );
        assert!(!AfterBase::starting(u64::MAX).due(Limits::default()));
    }

    /// The size of the zone counts its records turned off: a record turned off or on moves no
    /// record in or out of what a replay copies, one added off adds one, and one deleted while off
    /// takes one away. The same holds read back from the journal.
    #[test]
    fn the_work_of_the_replay_counts_each_flag() {
        use zone::journal::{Addition, Removal, Removed};
        let flagged = |sequence: u64, removal: Option<Removal>, addition: Option<Addition>| {
            let mut flagged = transaction(sequence);
            let record = flagged.added[0].record.clone();
            flagged.added = match addition {
                Some(how) => vec![Added {
                    how,
                    ..flagged.added[0].clone()
                }],
                None => Vec::new(),
            };
            flagged.removed = removal
                .map(|how| Removed { record, how })
                .into_iter()
                .collect();
            flagged
        };
        for (removal, addition, size) in [
            (Some(Removal::TurnedOff), None, 10),
            (None, Some(Addition::TurnedOn), 10),
            (None, Some(Addition::AddedOff), 11),
            (Some(Removal::DeletedWhileOff), None, 9),
            (Some(Removal::Deleted), None, 9),
            (None, Some(Addition::New), 11),
        ] {
            let mut after = AfterBase::starting(10);
            let one = flagged(1, removal, addition);
            after.append(&one);
            assert_eq!(after.size(), size, "{removal:?} {addition:?}");
            let reading = journal_of(&[transaction(1), flagged(2, removal, addition)]);
            // The zone held `size` records after the flagged one, so it held 10 before it, and
            // the work counts both sizes.
            assert_eq!(
                AfterBase::of(&reading, 0, size).work,
                size + 10,
                "{removal:?} {addition:?}"
            );
            let mut both = AfterBase::starting(9);
            both.append(&transaction(1));
            both.append(&flagged(2, removal, addition));
            assert_eq!(both.work, 10 + size, "{removal:?} {addition:?}");
        }
    }

    /// The size that the work of a replay counts from holds the records turned off, which a replay
    /// copies as it copies the rest.
    #[test]
    fn the_size_of_a_zone_counts_its_records_turned_off() {
        // A hand edit of a zone that takes updates, which the check refuses outside a test.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, _live) = crate::command::journal::updates::tests::serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let served = manager.served_size(&id);
        crate::command::journal::updates::tests::generation(
            &manager,
            "off",
            crate::command::tests::replace(
                "zones/example-test/records.zone",
                &format!(
                    "{}www IN A 192.0.2.80\n;off old IN A 192.0.2.9\n;off mail IN A 192.0.2.25\n",
                    crate::command::tests::ZONE_RECORDS
                ),
            ),
            200,
        );
        assert_eq!(
            manager.served_size(&id),
            served + 3,
            "one served and two off"
        );
    }

    /// A large zone is tried again after fewer transactions: the limit of the replay over its
    /// records, at least one and at most 100.
    #[test]
    fn a_large_zone_is_retried_after_fewer_transactions() {
        let limits = Limits::default();
        assert_eq!(retry_step(limits, 100_000), 40);
        assert_eq!(retry_step(limits, 10), CHECKPOINT_RETRY_TRANSACTIONS);
        assert_eq!(retry_step(limits, 0), CHECKPOINT_RETRY_TRANSACTIONS);
        assert_eq!(retry_step(limits, u64::MAX), 1);
    }

    /// The quiet timer counts from the last change transaction past the base, and not from a
    /// freeze after it.
    #[test]
    fn the_quiet_timer_counts_from_the_last_change_past_the_base() {
        let freeze = Transaction::freeze(3, dns_proto::Serial::new(2), 1_791_374_400, [5; 16]);
        let reading = journal_of(&[transaction(1), transaction(2), freeze]);
        let sequence = |base| last_change(&reading, base).map(|change| change.sequence);
        assert_eq!(sequence(0), Some(2));
        assert_eq!(sequence(1), Some(2));
        assert_eq!(sequence(2), None, "a freeze alone past the base");
    }

    /// A quiet zone is due five minutes less the age of its last change after the moment it is
    /// read, and not before that moment. A change ahead of the clock waits five minutes.
    #[test]
    fn the_quiet_moment_is_five_minutes_less_the_age_of_the_change() {
        let at = Instant::now();
        let ahead = |time, now| quiet_moment(time, now, at).duration_since(at).as_secs();
        assert_eq!(ahead(1_000, 1_060), CHECKPOINT_QUIET_SECONDS - 60);
        assert_eq!(ahead(1_000, 9_000), 0, "long ago");
        assert_eq!(
            ahead(2_000, 1_000),
            CHECKPOINT_QUIET_SECONDS,
            "ahead of the clock"
        );
        assert_eq!(ahead(0, i64::MIN), CHECKPOINT_QUIET_SECONDS);
        assert_eq!(ahead(u64::MAX, i64::MAX), CHECKPOINT_QUIET_SECONDS);
    }
}
