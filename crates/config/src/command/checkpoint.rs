//! The checkpoint of a zone: a generation whose `records.zone` holds the zone at the head of its
//! journal, so its base and its head are the same (ADR-070).
//!
//! The command applier builds the file under its lock from the journal, with
//! [`zone::Document::apply`], so the comments and the layout of the file stay. See
//! `09-authoritative-zones/05-dynamic-updates.md`.

use tadoru_core::ChangeOrigin;

use super::UpdateFailed;
use super::updates::{Head, ReadFor};
use super::{Applied, Command, CommandError, CommandId, ConfigManager, Payload};
use crate::error::ConfigError;
use crate::generation::{FileSet, JournalMark};
use crate::journal::FILE;

/// What a checkpoint did ([`ConfigManager::checkpoint`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checkpointed {
    /// The checkpoint is this revision.
    Made(Applied),
    /// The running revision `revision` already marks the zone at the head of its journal as both
    /// base and head, and lists it not. Nothing was written.
    Already { revision: u64 },
}

/// What a checkpoint stages: the file set with the new `records.zone`, and the mark that becomes
/// both the base and the head of the zone.
pub(super) struct CheckpointFiles {
    pub(super) files: FileSet,
    pub(super) zone: zone::ZoneId,
    pub(super) head: JournalMark,
    /// The digest of the journal at `head` ([`super::updates::history_of`]), read with it.
    history: [u8; 32],
    /// Whether the text of `records.zone` kept the layout of the file, or is the zone written
    /// whole.
    layout_kept: bool,
}

impl ConfigManager {
    /// Checkpoint zone `zone` at the last whole transaction of its journal, as a revision of its
    /// own.
    ///
    /// Under the lock of the applier, it first finishes what a writer of the journal left
    /// (ADR-079), as the applier and the journal commands do. Where the running revision already
    /// marks the zone at that head as base and head, and lists it not, the checkpoint is done and
    /// nothing is written. Every refusal that does not depend on the ledger comes before the row:
    /// the files are built once to check, and once more as the command stages them. Each attempt
    /// is a command of its own, with a random part in its id, so a failed one does not stand in for
    /// the next. After the publish, the head of the zone moves to the new revision.
    pub fn checkpoint(&self, zone: &zone::ZoneId, now: i64) -> Result<Checkpointed, CommandError> {
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.settled(zone)?;
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let Some(revision) = current else {
            return Err(refused(self, zone, "no revision runs"));
        };
        self.finish_journal(zone, revision)
            .map_err(|failure| match failure {
                UpdateFailed::Command(error) => error,
                other => refused(self, zone, &other.to_string()),
            })?;
        let head = self.journal_head(zone)?;
        if let Some(record) = self.recorded_generation(revision)?
            && !record.unmarked.iter().any(|listed| listed == zone.as_str())
            && record.journals.iter().any(|marks| {
                marks.zone == zone.as_str() && marks.base == head && marks.head == head
            })
        {
            return Ok(Checkpointed::Already { revision });
        }
        let checked = self.checkpointed(zone, head, current)?;
        let random: [u8; 16] = rand::random();
        let random: String = random.iter().map(|octet| format!("{octet:02x}")).collect();
        let id = CommandId::new(format!(
            "checkpoint:{zone}:{revision}:{}:{random}",
            head.sequence
        ))
        .ok_or_else(|| refused(self, zone, "the command of the checkpoint has no name"))?;
        let command = Command {
            id,
            origin: ChangeOrigin::DynamicUpdate {
                zone: zone.as_str().to_string(),
            },
            revision: None,
            payload: Payload::Checkpoint {
                zone: zone.clone(),
                head,
            },
        };
        let applied = self.apply_locked(command, now)?;
        if !checked.layout_kept {
            tracing::warn!(
                zone = %zone,
                revision = applied.revision,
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
                    history: checked.history,
                    revision: applied.revision,
                },
            );
        }
        self.at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(zone);
        Ok(Checkpointed::Made(applied))
    }

    /// Refuse a zone that this process holds stopped, or whose last update did not settle.
    fn settled(&self, zone: &zone::ZoneId) -> Result<(), CommandError> {
        if let Some(reason) = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(zone)
        {
            return Err(refused(
                self,
                zone,
                &format!("the zone is stopped: {reason}"),
            ));
        }
        if let Some(Head::Unsettled { .. }) = self.head(zone) {
            return Err(refused(
                self,
                zone,
                "the last update of the zone did not settle, and the next update or start \
                 settles it",
            ));
        }
        Ok(())
    }

    /// The last whole transaction of the journal of `zone`, or its header base where it holds none.
    /// A journal that is missing, does not read, is of another zone or does not end whole has no
    /// head to checkpoint.
    pub(super) fn journal_head(&self, zone: &zone::ZoneId) -> Result<JournalMark, CommandError> {
        self.journal_reading(zone).map(|reading| mark_of(&reading))
    }

    /// The journal of `zone` as [`ConfigManager::journal_head`] reads it.
    fn journal_reading(&self, zone: &zone::ZoneId) -> Result<zone::journal::Reading, CommandError> {
        let path = self
            .roots
            .state
            .path
            .join(crate::zones::DIR)
            .join(zone.as_str())
            .join(FILE);
        let bytes = std::fs::read(&path).map_err(|error| {
            refused(self, zone, &format!("its journal cannot be read: {error}"))
        })?;
        let reading = zone::journal::read(&bytes).map_err(|error| {
            refused(
                self,
                zone,
                &format!("the header of its journal does not read: {error}"),
            )
        })?;
        if reading.header.zone != *zone || reading.end != zone::journal::End::Whole {
            return Err(refused(
                self,
                zone,
                "its journal belongs to another zone or does not end whole",
            ));
        }
        Ok(reading)
    }

    /// The file set of a checkpoint of `zone` at `head` over the running revision `current`.
    ///
    /// The zone at the head is the zone at its files with the journal replayed, as the check of a
    /// generation reads it. Its change from the files goes into the text of `records.zone` through
    /// [`zone::Document::apply`]. Where that gives [`zone::Rewrite::Canonical`], or a text that
    /// does not read as the zone at the head, the file is the export of that zone, and a warning
    /// says that the layout was not kept. A listed zone is bound to its files where its journal is
    /// whole and the reading serves those files.
    ///
    /// It refuses a zone that the revision does not hold, that this process holds stopped, whose
    /// last update did not settle, whose journal moved since `head`, or that nothing places
    /// against its journal.
    pub(super) fn checkpointed(
        &self,
        zone: &zone::ZoneId,
        head: JournalMark,
        current: Option<u64>,
    ) -> Result<CheckpointFiles, CommandError> {
        let Some(revision) = current else {
            return Err(refused(self, zone, "no revision runs"));
        };
        self.verified_base(revision)?;
        let record = self
            .recorded_generation(revision)?
            .ok_or_else(|| refused(self, zone, "the running revision has no record"))?;
        self.settled(zone)?;
        let reading = self.journal_reading(zone)?;
        if mark_of(&reading) != head {
            return Err(refused(
                self,
                zone,
                "its journal moved since the checkpoint was asked for",
            ));
        }
        let mut files = self.current_files(Some(revision))?;
        let root = &self.roots.config.path;
        let parts = crate::zones::parts_in_set(root, &files, zone)?;
        if parts.meta.is_none() {
            return Err(refused(
                self,
                zone,
                &format!("revision {revision} holds no such zone"),
            ));
        }
        let served = crate::zones::one(root, zone, &parts)?;
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str());
        let listed = record.unmarked.iter().any(|listed| listed == zone.as_str());
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let one = self
            .replay_one(
                &zones_dir,
                &served,
                marks,
                listed,
                revision,
                ReadFor::Generation,
            )
            .map_err(|stop| {
                refused(
                    self,
                    zone,
                    &format!("the next start stops it for its journal: {stop}"),
                )
            })?;
        // The journal ends at `head`, so the replay ends there too.
        let at_files = one.at_files;
        let at_head = match one.replayed_zone() {
            Some(at_head) => at_head,
            // A listed zone serves its files, and the checkpoint binds its journal to them.
            None if listed => served,
            None => {
                return Err(refused(
                    self,
                    zone,
                    at_files
                        .unwrap_or("nothing in its journal is past the base that its files hold"),
                ));
            }
        };

        let (text, layout_kept) = match crate::zones::checkpoint_text(root, zone, &parts, &at_head)?
        {
            Some(crate::zones::Rewritten::Kept(text)) => (text, true),
            Some(crate::zones::Rewritten::Whole(text)) => (text, false),
            None => {
                return Err(refused(
                    self,
                    zone,
                    "the export of the zone does not read back as the zone",
                ));
            }
        };
        let path = std::path::Path::new(crate::zones::DIR)
            .join(zone.as_str())
            .join(crate::zones::RECORDS);
        let scope = super::scope_of(&path);
        files.insert(path, (text.into_bytes(), scope));
        Ok(CheckpointFiles {
            files,
            zone: zone.clone(),
            head,
            history: super::updates::history_of(&reading),
            layout_kept,
        })
    }
}

/// The last whole transaction of `reading`, or its header base where it holds none.
fn mark_of(reading: &zone::journal::Reading) -> JournalMark {
    let (sequence, checksum) = reading.transactions.last().map_or(
        (reading.header.base, reading.header.base_checksum),
        |(transaction, checksum)| (transaction.sequence, *checksum),
    );
    JournalMark {
        journal: reading.header.id.octets(),
        sequence,
        checksum,
    }
}

/// The refusal of a checkpoint of `zone`, naming its `records.zone` in the config root.
fn refused(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::zones::DIR)
            .join(zone.as_str())
            .join(crate::zones::RECORDS),
        "checkpoint",
        format!("zone {zone} takes no checkpoint: {problem}"),
    ))
}
