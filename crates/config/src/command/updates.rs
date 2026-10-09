//! The path of an RFC 2136 update through the command applier
//! (`09-authoritative-zones/05-dynamic-updates.md`, "The path of an update").
//!
//! An update changes the records of a zone and nothing else. It appends one transaction to the
//! journal of the zone, publishes the new zones to the query path, and records its outcome. It
//! makes no generation (ADR-070) and no revision (ADR-075).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dns_proto::Rcode;
use state::{JournalPlace, Outcome};
use tadoru_core::CommandState;
use zone::journal::{Added, Addition, Header, Kind, Removal, Removed, Transaction};
use zone::{Origin, SerialScheme};

use super::{Command, ConfigManager, Payload};
use crate::journal::{FILE, Journal, Tail, new_id};

/// What an update did, when it did not fail. Each answers NOERROR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateDone {
    /// The update changed the zone, and its transaction is in the journal.
    Applied,
    /// The update changed nothing. No transaction was written.
    Unchanged,
    /// This command was applied before, and this is the same answer.
    Repeated,
}

/// Why an update did not apply.
#[derive(Debug, thiserror::Error)]
pub enum UpdateFailed {
    /// The update is refused for what it asks, with the code of its answer: a prerequisite that
    /// fails, a name outside the zone, a check across zones or files. The row of the command
    /// says `failed` with the code, so a retry gets the same code. The reason is for the log, and
    /// the client gets the code alone.
    #[error("{reason}")]
    Refused { rcode: Rcode, reason: String },
    /// The server cannot apply it, and wrote nothing: no zone published, a journal it cannot
    /// trust, a clock before 1970. The row says `failed`, and the answer is SERVFAIL.
    #[error("{reason}")]
    Failed { reason: String },
    /// The append failed, and the disk can hold the transaction whole or not at all. The row
    /// stays at `received` for the recovery by the command id (a later task), the answer is
    /// SERVFAIL, and the zone takes no further update in this process. A publish that did not
    /// return leaves the zone the same way, though nothing answers it.
    #[error("{reason}")]
    Unsettled { reason: String },
    /// The command itself failed: a repeated identifier that has not settled, an identifier of
    /// a change of the configuration, or a failure of the ledger.
    #[error("{0}")]
    Command(#[from] super::CommandError),
}

impl UpdateFailed {
    fn refused(rcode: Rcode, reason: impl Into<String>) -> Self {
        Self::Refused {
            rcode,
            reason: reason.into(),
        }
    }

    fn failed(reason: impl Into<String>) -> Self {
        Self::Failed {
            reason: reason.into(),
        }
    }

    /// The code of the answer to the client.
    pub fn rcode(&self) -> Rcode {
        match self {
            Self::Refused { rcode, .. } => *rcode,
            Self::Failed { .. } | Self::Unsettled { .. } | Self::Command(_) => Rcode::SERVFAIL,
        }
    }

    /// The `problem` of the row: the code first, so a retry reads it back.
    fn problem(&self) -> String {
        format!("rcode {}: {self}", self.rcode().value())
    }

    /// The refusal a `problem` row records, read back for a retry.
    fn from_problem(problem: &str) -> Option<Self> {
        let rest = problem.strip_prefix("rcode ")?;
        let (code, reason) = rest.split_once(": ")?;
        let rcode = Rcode::new(code.parse().ok()?)?;
        Some(match rcode {
            Rcode::SERVFAIL => Self::failed(reason),
            rcode => Self::refused(rcode, reason),
        })
    }
}

/// Where the journal of a zone stands, as this process left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Head {
    /// After this transaction, which this process appended and published while `revision` was the
    /// revision of the live snapshot. `history` is the digest of the journal up to `place`
    /// ([`history_of`]). While that revision is live, the zone served is the zone this process
    /// built, and it holds the journal up to `place`. Under a later revision the head still binds
    /// the journal: it must be there, and hold `place` with the same history. A writer of the
    /// journal in this process other than `apply_update` makes a new revision first or moves this
    /// head to what it wrote, or the next update reads the journal as lost.
    At {
        place: JournalPlace,
        history: [u8; 32],
        revision: u64,
    },
    /// An append failed, or a publish did not return, so the disk or the query path can hold the
    /// transaction or not.
    Unsettled,
}

/// The digest of a journal: its header, then each transaction by its sequence and checksum, each
/// step over the one before. The checksum of a frame covers that frame alone, so this is what ties
/// a journal to every frame it holds. Review found a valid frame replaced before the last one
/// passing a check of the last checksum.
fn history_of(reading: &zone::journal::Reading) -> [u8; 32] {
    reading.transactions.iter().fold(
        history_start(&reading.header),
        |history, (transaction, checksum)| history_step(history, transaction.sequence, checksum),
    )
}

/// The first step: the whole header as it is written, every field and its checksum.
fn history_start(header: &Header) -> [u8; 32] {
    let mut encoded = Vec::new();
    header.write(&mut encoded);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tadoru journal history");
    hasher.update(&encoded);
    *hasher.finalize().as_bytes()
}

/// The digest of a journal up to `sequence`, where it holds that sequence.
fn history_at(reading: &zone::journal::Reading, sequence: u64) -> Option<[u8; 32]> {
    let mut history = history_start(&reading.header);
    if sequence == reading.header.base {
        return Some(history);
    }
    for (transaction, checksum) in &reading.transactions {
        history = history_step(history, transaction.sequence, checksum);
        if transaction.sequence == sequence {
            return Some(history);
        }
    }
    None
}

fn history_step(history: [u8; 32], sequence: u64, checksum: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&history);
    hasher.update(&sequence.to_le_bytes());
    hasher.update(checksum);
    *hasher.finalize().as_bytes()
}

/// What the journal of a zone is before an update, once it is known that the zone served holds
/// every transaction of it.
enum Bound {
    /// The journal exists, and stands where the zone served stands.
    Journal(OpenJournal),
    /// The zone never had a journal. The first change makes one.
    None,
}

impl ConfigManager {
    /// Apply the update that `command` carries, and answer with what it did.
    ///
    /// Under the lock of the applier, as every command is. The steps are those of the design: the
    /// zone as it is published now, held to its journal; `Zone::update`; the checks across the
    /// zones of a set (`Zones::with_zone`) and across the files (`cross_file::check`); one
    /// transaction appended and synced; the new zones published; and the outcome recorded with the
    /// place of the transaction.
    pub fn submit_update(&self, command: Command, now: i64) -> Result<UpdateDone, UpdateFailed> {
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Payload::ZoneUpdate { zone: id, update } = &command.payload else {
            return Err(UpdateFailed::failed(
                "submit_update takes a ZoneUpdate and no other payload",
            ));
        };
        let summary = super::summarize(&command.payload);
        match self
            .control
            .record_without_revision(&command.id, &command.origin, &summary, now)
            .map_err(super::CommandError::from)?
        {
            Outcome::Recorded(()) => {}
            Outcome::AlreadyRecorded(recorded) => {
                if recorded.revision.is_some() {
                    return Err(super::CommandError::NotARevision { id: recorded.id }.into());
                }
                // One identifier names one change. The summary names the zone and a digest of the
                // update, so an identifier reused for another change is refused rather than
                // answered with the first outcome.
                if recorded.summary != summary || recorded.origin != command.origin {
                    return Err(UpdateFailed::failed(format!(
                        "command {} was another change, of another zone or from another origin",
                        recorded.id
                    )));
                }
                return match recorded.state {
                    CommandState::Activated => Ok(UpdateDone::Repeated),
                    CommandState::Failed => Err(recorded
                        .problem
                        .as_deref()
                        .and_then(UpdateFailed::from_problem)
                        .unwrap_or_else(|| {
                            super::CommandError::AlreadyFailed {
                                id: recorded.id.clone(),
                                problem: recorded
                                    .problem
                                    .clone()
                                    .unwrap_or_else(|| "no reason was recorded".to_string()),
                            }
                            .into()
                        })),
                    state => Err(super::CommandError::Unfinished {
                        id: recorded.id,
                        state,
                    }
                    .into()),
                };
            }
        }

        let outcome = self.apply_update(&command, id, update, now);
        if let Err(failure @ (UpdateFailed::Refused { .. } | UpdateFailed::Failed { .. })) =
            &outcome
        {
            self.control
                .set_state(
                    &command.id,
                    CommandState::Failed,
                    Some(&failure.problem()),
                    now,
                )
                .map_err(super::CommandError::from)?;
        }
        outcome
    }

    /// Steps 3 to 5 of the design, with the command already recorded.
    fn apply_update(
        &self,
        command: &Command,
        id: &zone::ZoneId,
        update: &dns_proto::Update<'static>,
        now: i64,
    ) -> Result<UpdateDone, UpdateFailed> {
        let Some(live) = &self.live else {
            return Err(UpdateFailed::failed(
                "no configuration is published, so there is no zone to update",
            ));
        };
        let at = u64::try_from(now)
            .ok()
            .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .ok_or_else(|| UpdateFailed::failed(format!("the clock reads {now}, before 1970")))?;
        if self.head(id) == Some(Head::Unsettled) {
            return Err(UpdateFailed::failed(format!(
                "an append to the journal of zone {id}, or the publish after it, did not settle, \
                 and the zone takes no further update in this process"
            )));
        }
        let published = live.snapshot();
        // Before the start publishes, nothing is served, which is no reason to tell the client
        // that this server does not hold the zone.
        if published.revision == crate::live::Live::NOTHING_PUBLISHED {
            return Err(UpdateFailed::failed(
                "no configuration is published yet, so there is no zone to update",
            ));
        }
        let Some(before) = published
            .zones
            .iter()
            .find(|held| held.origin() == Origin::Operator && held.id() == id)
        else {
            return Err(UpdateFailed::refused(
                Rcode::NOTAUTH,
                format!("zone {id} is not one this server holds"),
            ));
        };

        // The zone served must hold every transaction of its journal before anything is decided
        // against it, a change that is no change and a prerequisite that fails included. Review
        // found a deletion answered `Unchanged` against a zone that lacked the add it deleted.
        let bound = self.bound(id, published.revision)?;

        // The scheme of the serial is the default until the zone defaults carry one
        // (`08-zone-defaults.md`).
        let applied = before
            .update(update, SerialScheme::default(), at)
            .map_err(|error| UpdateFailed::refused(error.rcode(), error.to_string()))?;
        if applied.change.is_empty() {
            self.control
                .set_state(&command.id, CommandState::Activated, None, now)
                .map_err(super::CommandError::from)?;
            return Ok(UpdateDone::Unchanged);
        }
        let serial_before = before.soa().serial;
        let serial_after = applied.zone.soa().serial;

        // Every check across the zones of a set, and every check across the files that a
        // generation runs, on the set with the new zone in it: an update makes no generation, so
        // nothing else runs them. A change that breaks one is refused. Review found an update that
        // deleted the cut under a `[[forward]]` passing.
        let zones = published
            .zones
            .with_zone(applied.zone)
            .map_err(|error| UpdateFailed::refused(Rcode::REFUSED, error.to_string()))?;
        crate::cross_file::check(
            &self.roots.config.path,
            &published.blocking,
            &published.clients,
            &published.server,
            &zones,
        )
        .map_err(|error| UpdateFailed::refused(Rcode::REFUSED, error.to_string()))?;

        let mut journal = match bound {
            Bound::Journal(journal) => journal,
            Bound::None => self.made_journal(id)?,
        };
        let (place, history) =
            match journal.append_change(command, serial_before, serial_after, now, &applied.change)
            {
                Ok(appended) => appended,
                // A write to the disk that failed can leave the transaction whole or not at
                // all. Every other refusal of `append` comes before anything is written.
                Err(Append::Io(reason)) => {
                    self.set_head(id, Head::Unsettled);
                    return Err(UpdateFailed::Unsettled { reason });
                }
                Err(Append::Refused(reason)) => return Err(UpdateFailed::failed(reason)),
            };

        // The zone is unsettled until the publish returns: a zones hook that panics leaves the
        // transaction on disk and the query path on the zones before it. Review found the head set
        // before the publish, and the next update journaled against the zones before.
        self.set_head(id, Head::Unsettled);

        // The transaction is on disk, which is the commit. Publish the zones, then write the
        // outcome. The zones alone, through their own hook: the revision stays, and the readers
        // of a new revision do not wake. Nothing else publishes while the lock of the applier is
        // held, and the binary starts the channel of updates after the first publish of the
        // start, so the live snapshot is still `published`.
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit(zones);
            }
        });
        self.set_head(
            id,
            Head::At {
                place,
                history,
                revision: published.revision,
            },
        );
        self.control
            .finish_in_journals(&command.id, CommandState::Activated, None, now, &[place])
            .map_err(super::CommandError::from)?;
        Ok(UpdateDone::Applied)
    }

    fn head(&self, id: &zone::ZoneId) -> Option<Head> {
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied()
    }

    fn set_head(&self, id: &zone::ZoneId, head: Head) {
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), head);
    }

    /// The journal of a zone, where the zone served under `revision` holds every transaction of
    /// it. Nothing is written here.
    ///
    /// `revision` is the revision of the live snapshot, not the one `generations.current()` names:
    /// the two differ where the commit of a generation did not return, and the rule is about the
    /// zone served. A journal is lost where it is missing and something knows of it, or where it
    /// does not hold what is known of it: the head this process appended (the whole journal while
    /// that revision is live, the journal up to that head after it), the head of the marks of that
    /// revision with its checksum, or the highest sequence of the ledger. A later task makes a lost
    /// journal again above every known sequence number, so this refuses rather than append or start
    /// over at zero.
    ///
    /// The zone served holds its journal in two cases alone. It is the zone this process published
    /// after its last append, while that revision is still live. Or it is the file of that
    /// revision, and the journal holds no transaction past what the file holds: the base of the
    /// marks of that revision, or the base of the header where no revision marked the journal. A
    /// zone listed as `unmarked` holds an unknown part of it, until a checkpoint, a thaw, a lost,
    /// cut or remade journal, or a rollback or a restore that records its own marks binds the
    /// journal to the files again (ADR-074). The replay of the journal at the start and in every
    /// generation (later tasks) makes the other cases hold, so until then a zone with updates takes
    /// no further update after a change of the configuration or a restart. Review found a guess
    /// from the serial defeated by a hand edit that moved the serial by one.
    fn bound(&self, id: &zone::ZoneId, revision: u64) -> Result<Bound, UpdateFailed> {
        let failed = |error: &dyn std::fmt::Display| UpdateFailed::failed(error.to_string());
        let lost = || {
            UpdateFailed::failed(format!(
                "the journal of zone {id} is lost or differs from what is known of it, and a \
                 start makes it again"
            ))
        };
        let record = self
            .recorded_generation(revision)
            .map_err(|error| failed(&error))?
            .ok_or_else(|| {
                UpdateFailed::failed(format!(
                    "the record of revision {revision} cannot be read, so nothing says where \
                     the journal of zone {id} stands"
                ))
            })?;
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str());
        let listed = record.unmarked.iter().any(|zone| zone == id.as_str());
        let highest = |journal: [u8; 16]| {
            self.control
                .highest_sequence(journal)
                .map_err(|error| failed(&error))
        };
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let path = zones_dir.join(id.as_str()).join(FILE);
        let exists = path
            .try_exists()
            .map_err(|error| UpdateFailed::failed(format!("{}: {error}", path.display())))?;

        // A head of this process says where the zone served stands only while its revision is
        // live. A missing journal that this process wrote under any revision is lost: a
        // generation drops the head of a zone it no longer holds, so a zone deleted and made again
        // is another zone. Review found both a head that outlived its zone and a head ignored
        // after an unrelated generation.
        let written = matches!(self.head(id), Some(Head::At { .. }));
        let head = match self.head(id) {
            Some(Head::At {
                place,
                history,
                revision: at,
            }) if at == revision => Some((place, history)),
            _ => None,
        };

        if !exists {
            // Marks name a journal, so a new one could not match them: any marks make a missing
            // journal lost. Review found a header-only journal, marked and then removed, made
            // again, and the next update refusing the new journal as lost.
            if written || marks.is_some() || listed {
                return Err(lost());
            }
            return Ok(Bound::None);
        }

        let (journal, reading) = Journal::open(&zones_dir, id).map_err(|error| failed(&error))?;
        if journal.tail() != Tail::None {
            return Err(UpdateFailed::failed(format!(
                "the journal of zone {id} ends in a frame that is short or damaged, and the zone \
                 takes no update until the start cuts it or the journal is cut"
            )));
        }
        let journal_id = reading.header.id.octets();
        let sequence = journal.sequence();
        // The checksum this journal holds at a sequence: the base of its header, or a whole
        // transaction. A mark is a journal, a sequence and a checksum, so a journal made again
        // with the same id and sequence and another frame there is another journal. Review found
        // the position checked without the checksum.
        let checksum_at = |at: u64| {
            if at == reading.header.base {
                return Some(reading.header.base_checksum);
            }
            reading
                .transactions
                .iter()
                .find(|(transaction, _)| transaction.sequence == at)
                .map(|(_, checksum)| *checksum)
        };
        let holds_mark = |mark: &crate::generation::JournalMark| {
            mark.journal == journal_id && checksum_at(mark.sequence) == Some(mark.checksum)
        };
        if highest(journal_id)?.is_some_and(|highest| highest > sequence) {
            return Err(lost());
        }
        if let Some(marks) = marks
            && !holds_mark(&marks.head)
        {
            return Err(lost());
        }
        if listed {
            return Err(UpdateFailed::failed(format!(
                "zone {id} is listed as unmarked, so nothing says which transactions of its \
                 journal its files hold. It takes no update until a checkpoint, a thaw, a lost, \
                 cut or remade journal, or a rollback or a restore that records its own marks \
                 binds the journal to the files again"
            )));
        }
        let history = history_of(&reading);
        // A head of an earlier revision no longer says where the zone served stands, but it still
        // says what this process wrote: the journal must hold it, with the same history. Review
        // found a journal replaced by an empty one with another id passing after a generation.
        if let Some(Head::At {
            place,
            history: held,
            revision: at,
        }) = self.head(id)
            && at != revision
            && (place.journal != journal_id || history_at(&reading, place.sequence) != Some(held))
        {
            return Err(lost());
        }
        let holds = match (head, marks) {
            (Some((place, held)), _) => {
                if place.journal != journal_id || place.sequence != sequence || history != held {
                    return Err(lost());
                }
                true
            }
            (None, Some(marks)) => marks.base.sequence == sequence && holds_mark(&marks.base),
            (None, None) => sequence == reading.header.base,
        };
        if !holds {
            return Err(UpdateFailed::failed(format!(
                "the zone {id} served does not hold every transaction of its journal, which the \
                 replay at the start and in every generation settles"
            )));
        }
        Ok(Bound::Journal(OpenJournal {
            journal,
            id: journal_id,
            history,
        }))
    }

    /// A new journal for a zone that never had one.
    fn made_journal(&self, id: &zone::ZoneId) -> Result<OpenJournal, UpdateFailed> {
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let header = Header {
            zone: id.clone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        let journal = Journal::create(&zones_dir, &header)
            .map_err(|error| UpdateFailed::failed(error.to_string()))?;
        Ok(OpenJournal {
            journal,
            id: header.id.octets(),
            history: history_start(&header),
        })
    }
}

/// An open journal with the random id of its header, which the ledger records beside the
/// sequence of each transaction.
struct OpenJournal {
    journal: Journal,
    id: [u8; 16],
    /// The digest of the journal as it stands ([`history_of`]).
    history: [u8; 32],
}

/// Why an append did not happen.
enum Append {
    /// A write to the disk failed: the transaction can be whole on the disk or not at all.
    Io(String),
    /// Refused before anything was written.
    Refused(String),
}

impl OpenJournal {
    /// Append the change as one transaction, synced, and give its place in the journal and the
    /// digest of the journal after it.
    fn append_change(
        &mut self,
        command: &Command,
        serial_before: u32,
        serial_after: u32,
        now: i64,
        change: &zone::Change,
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let sequence = self.journal.sequence().checked_add(1).ok_or_else(|| {
            Append::Refused("the journal is at the highest sequence there is".to_string())
        })?;
        let digest = blake3::hash(command.id.as_str().as_bytes());
        let mut digest16 = [0; 16];
        digest16.copy_from_slice(&digest.as_bytes()[..16]);
        let transaction = Transaction {
            kind: Kind::Change,
            sequence,
            serial_before,
            serial_after,
            time: u64::try_from(now).unwrap_or(0),
            command: digest16,
            removed: change
                .removed
                .iter()
                .map(|record| Removed {
                    record: record.clone(),
                    how: Removal::Deleted,
                })
                .collect(),
            added: change
                .added
                .iter()
                .map(|record| Added {
                    record: record.clone(),
                    refreshed: None,
                    how: Addition::New,
                })
                .collect(),
        };
        let checksum = self
            .journal
            .append(&transaction)
            .map_err(|error| match error {
                crate::journal::JournalFileError::Io { .. } => Append::Io(error.to_string()),
                error => Append::Refused(error.to_string()),
            })?;
        self.history = history_step(self.history, sequence, &checksum);
        Ok((
            JournalPlace {
                journal: self.id,
                sequence,
            },
            self.history,
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
    use crate::live::Live;
    use dns_proto::Update;
    use tadoru_core::ChangeOrigin;

    /// An update to `example.test` that adds `new.example.test A 192.0.2.9`.
    fn add_host() -> Update<'static> {
        update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9], b"\x03new")
    }

    /// An update to `example.test` with one record of class IN at `owner`, then the rest of the
    /// record from the type on.
    fn update(rest: &[u8], owner: &[u8]) -> Update<'static> {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(b"\x07example\x04test\x00");
        bytes.extend_from_slice(rest);
        Update::parse(&bytes).unwrap().into_owned()
    }

    fn command(name: &str, update: Update<'static>) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::DynamicUpdate {
                zone: "example-test".into(),
            },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("example-test").unwrap(),
                update,
            },
        }
    }

    /// A manager that serves `example.test`, with its live pointer.
    fn serving() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
        let (dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                Command {
                    id: id("add-zone"),
                    origin: ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::Batch(vec![
                        files("zone.toml", ZONE_META),
                        files("records.zone", ZONE_RECORDS),
                    ]),
                },
                100,
            )
            .unwrap();
        (dir, manager, live)
    }

    fn holds_new(live: &Live) -> bool {
        let name = dns_proto::Name::from_text("new.example.test").unwrap();
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    }

    /// An update appends one transaction, publishes the zone, makes no revision, and records its
    /// place in the ledger.
    #[test]
    fn an_update_is_journaled_published_and_makes_no_revision() {
        let (dir, manager, live) = serving();
        assert!(!holds_new(&live));
        let done = manager
            .submit_update(command("u1", add_host()), 200)
            .unwrap();
        assert_eq!(done, UpdateDone::Applied);
        assert!(holds_new(&live), "the live pointer holds the new record");

        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) =
            Journal::open(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
        assert_eq!(reading.transactions.len(), 1);
        let (transaction, _) = &reading.transactions[0];
        assert_eq!((transaction.kind, transaction.sequence), (Kind::Change, 1));
        assert_eq!(transaction.added.len(), 2, "the record, and the new SOA");
        assert_eq!(transaction.serial_after, transaction.serial_before + 1);

        assert_eq!(
            manager.generations.current().unwrap(),
            Some(1),
            "no new generation"
        );
        assert_eq!(live.revision(), 1, "and no new revision");
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!((row.revision, row.state), (None, CommandState::Activated));
        let places = manager.control.places_of(&id("u1")).unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0].sequence, 1);
        assert_eq!(
            manager.control.highest_sequence(places[0].journal).unwrap(),
            Some(1)
        );
    }

    /// The same update twice: the second changes nothing and writes nothing. A repeated command
    /// gets its first answer.
    #[test]
    fn a_repeat_and_an_update_that_changes_nothing_write_nothing() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add_host()), 200)
            .unwrap();
        assert_eq!(
            manager
                .submit_update(command("u1", add_host()), 210)
                .unwrap(),
            UpdateDone::Repeated
        );
        assert_eq!(
            manager
                .submit_update(command("u2", add_host()), 220)
                .unwrap(),
            UpdateDone::Unchanged
        );
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) =
            Journal::open(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
        assert_eq!(reading.transactions.len(), 1);
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated);
        assert!(manager.control.places_of(&id("u2")).unwrap().is_empty());
    }

    /// A refusal is recorded as failed, with its code for the client and its reason for the log,
    /// and writes nothing. A prerequisite that fails is NXRRSET, and a zone this server does not
    /// hold is NOTAUTH.
    #[test]
    fn a_refused_update_is_recorded_and_writes_nothing() {
        let (dir, manager, live) = serving();
        // The prerequisite "new.example.test has an A record" fails.
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(
            b"\x03new\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
        );
        let failing = Update::parse(&bytes).unwrap().into_owned();
        let error = manager
            .submit_update(command("u1", failing.clone()), 200)
            .expect_err("the prerequisite fails");
        assert_eq!(error.rcode(), Rcode::NXRRSET, "{error}");
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert!(row.problem.is_some());
        // A retry of a refused command gets the same code back.
        let again = manager
            .submit_update(command("u1", failing), 210)
            .expect_err("refused before");
        assert_eq!(again.rcode(), Rcode::NXRRSET, "{again}");
        // The same identifier with another update is another change, and is refused.
        let other = manager
            .submit_update(command("u1", add_host()), 215)
            .expect_err("another change under one identifier");
        assert!(matches!(other, UpdateFailed::Failed { .. }), "{other}");

        let other = Command {
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("nothing-here").unwrap(),
                update: add_host(),
            },
            ..command("u2", add_host())
        };
        let error = manager.submit_update(other, 220).expect_err("no such zone");
        assert_eq!(error.rcode(), Rcode::NOTAUTH, "{error}");
        assert!(!holds_new(&live));
        let zones = dir.path().join("state").join(crate::zones::DIR);
        assert!(
            !zones.join("example-test").join(FILE).exists(),
            "no journal was made"
        );
    }

    /// An identifier of a change of the configuration is refused for an update, and an update
    /// with no live pointer is refused.
    #[test]
    fn an_update_needs_its_own_identifier_and_a_published_zone() {
        let (_dir, manager, _live) = serving();
        let error = manager
            .submit_update(command("add-zone", add_host()), 200)
            .expect_err("the identifier names a revision");
        assert!(matches!(
            error,
            UpdateFailed::Command(super::super::CommandError::NotARevision { .. })
        ));

        let (_dir, bare) = crate::command::tests::manager();
        let error = bare
            .submit_update(command("u1", add_host()), 200)
            .expect_err("nothing is published");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    }

    /// A zone whose generation marks a journal that is missing is a lost journal. The update
    /// refuses rather than start the journal over at zero.
    #[test]
    fn a_lost_journal_is_not_started_over() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add_host()), 200)
            .unwrap();
        // A generation after the first update marks the journal.
        manager
            .submit(
                super::super::tests::command(
                    "note",
                    Payload::CreateFile {
                        path: std::path::PathBuf::from("notes/a.md"),
                        content: "x\n".into(),
                    },
                ),
                300,
            )
            .unwrap();
        let journal = dir
            .path()
            .join("state")
            .join(crate::zones::DIR)
            .join("example-test")
            .join(FILE);
        std::fs::remove_file(&journal).unwrap();
        let error = manager
            .submit_update(
                command(
                    "u2",
                    update(
                        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 10],
                        b"\x04more",
                    ),
                ),
                400,
            )
            .expect_err("the journal is lost");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert!(!journal.exists());
    }

    fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path()
            .join("state")
            .join(crate::zones::DIR)
            .join("example-test")
            .join(FILE)
    }

    fn transactions(dir: &tempfile::TempDir) -> Vec<(u64, u32, u32)> {
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) =
            Journal::open(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
        reading
            .transactions
            .iter()
            .map(|(transaction, _)| {
                (
                    transaction.sequence,
                    transaction.serial_before,
                    transaction.serial_after,
                )
            })
            .collect()
    }

    /// The update that adds `<label>.example.test A 192.0.2.<last>`.
    fn add(label: &str, last: u8) -> Update<'static> {
        let mut owner = vec![u8::try_from(label.len()).unwrap()];
        owner.extend_from_slice(label.as_bytes());
        update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last], &owner)
    }

    fn generation(manager: &ConfigManager, name: &str, payload: Payload, now: i64) {
        manager
            .submit(super::super::tests::command(name, payload), now)
            .unwrap();
    }

    fn note() -> Payload {
        Payload::CreateFile {
            path: std::path::PathBuf::from("notes/a.md"),
            content: "x\n".into(),
        }
    }

    /// Two changes in a row: the second appends after the first, from the serial it left.
    #[test]
    fn two_updates_in_a_row_follow_each_other() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 210)
            .unwrap();
        assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
    }

    /// A journal cut back to a whole frame, below what this process appended or what the ledger
    /// holds, is refused as lost, and nothing is appended or published.
    #[test]
    fn a_journal_short_of_what_is_known_is_refused() {
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let after_one = std::fs::read(journal(&dir)).unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 210)
            .unwrap();
        std::fs::write(journal(&dir), &after_one).unwrap();
        for restarted in [false, true] {
            if restarted {
                // The heads of this process are gone after a restart, and the ledger still knows.
                manager.heads.lock().unwrap().clear();
            }
            let name = format!("u3-{restarted}");
            let error = manager
                .submit_update(command(&name, add("c", 3)), 220)
                .expect_err("the journal ends short");
            assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
            assert_eq!(transactions(&dir).len(), 1);
            let row = manager.control.get(&id(&name)).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed);
        }
        let c = dns_proto::Name::from_text("c.example.test").unwrap();
        assert!(
            !live
                .load()
                .zones
                .iter()
                .any(|zone| zone.holds().any(|record| record.name == c))
        );
    }

    /// After a restart, a journal cut back to its header holds no transaction whose serial the
    /// update could compare, and the ledger still knows its highest sequence. It is refused as
    /// lost.
    #[test]
    fn a_journal_cut_to_its_header_is_refused_by_the_ledger() {
        let (dir, manager, _live) = serving();
        let header_only = {
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let bytes = std::fs::read(journal(&dir)).unwrap();
            let (_, length) = Header::read(&bytes).unwrap();
            bytes[..length].to_vec()
        };
        std::fs::write(journal(&dir), &header_only).unwrap();
        manager.heads.lock().unwrap().clear();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 210)
            .expect_err("the ledger knows sequence 1");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert!(transactions(&dir).is_empty());
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }

    /// A journal replaced by another one, with no transaction to compare, is refused: by the head
    /// this process wrote where no generation marks the journal yet, and after a restart by the
    /// marks of the running generation.
    #[test]
    fn a_replaced_journal_is_refused() {
        for marked in [false, true] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            if marked {
                generation(&manager, "note", note(), 250);
                manager.heads.lock().unwrap().clear();
            }
            let other = Header {
                zone: zone::ZoneId::new("example-test").unwrap(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                cut: None,
            };
            let mut bytes = Vec::new();
            other.write(&mut bytes);
            std::fs::write(journal(&dir), &bytes).unwrap();
            let error = manager
                .submit_update(command("u2", add("b", 2)), 300)
                .expect_err("another journal");
            assert_eq!(error.rcode(), Rcode::SERVFAIL, "{marked}: {error}");
            assert!(transactions(&dir).is_empty(), "{marked}");
        }
    }

    /// A journal lost right after the first update, before any generation marks it, is not
    /// started over at zero.
    #[test]
    fn a_journal_lost_before_any_generation_is_not_started_over() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 210)
            .expect_err("the journal is lost");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert!(!journal(&dir).exists());
    }

    /// A generation rebuilds the zones from their files, so the zone served no longer holds the
    /// journal. The next update is refused rather than journaled against the older zone.
    #[test]
    fn an_update_after_a_generation_that_dropped_the_journal_is_refused() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 300);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 400)
            .expect_err("the zone does not hold the journal");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert_eq!(transactions(&dir), [(1, 1, 2)]);
    }

    /// A zone that the running generation lists as unmarked, whose journal is gone, is a lost
    /// journal too.
    #[test]
    fn a_missing_journal_of_an_unmarked_zone_is_lost() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        std::fs::remove_file(journal(&dir)).unwrap();
        manager.heads.lock().unwrap().clear();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 400)
            .expect_err("the journal is lost");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert!(!journal(&dir).exists());
    }

    /// A write to the disk that fails leaves the row at `received` for the recovery by the command
    /// id, and the zone takes no further update in this process. The next row says why. The switch
    /// fails the write before it starts, so what this holds is the stop, not a frame left whole.
    #[test]
    fn a_zone_whose_append_did_not_settle_takes_no_update() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u0", add("z", 9)), 150)
            .unwrap();
        crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the write fails");
        assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
        assert_eq!(error.rcode(), Rcode::SERVFAIL);
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received, "left for the recovery");
        let next = manager
            .submit_update(command("u2", add("b", 2)), 210)
            .expect_err("unsettled");
        assert!(matches!(next, UpdateFailed::Failed { .. }), "{next}");
        assert_eq!(transactions(&dir).len(), 1, "nothing more was appended");
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }

    /// A refusal of `append` that comes before anything is written is settled: the row says
    /// `failed`, and the zone is not stopped. A sequence past what the ledger records, and one
    /// past what a number holds, are both refused that way, and neither panics.
    #[test]
    fn a_refusal_of_the_journal_before_any_write_is_settled() {
        for base in [u64::try_from(i64::MAX).unwrap(), u64::MAX] {
            let (dir, manager, _live) = serving();
            let header = Header {
                zone: zone::ZoneId::new("example-test").unwrap(),
                id: new_id(),
                base,
                base_checksum: [0; 32],
                cut: None,
            };
            Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
            for name in ["u1", "u2"] {
                let error = manager
                    .submit_update(command(name, add("a", 1)), 200)
                    .expect_err("past the highest sequence");
                assert!(
                    matches!(error, UpdateFailed::Failed { .. }),
                    "{base}: {error}"
                );
                let row = manager.control.get(&id(name)).unwrap().unwrap();
                assert_eq!(row.state, CommandState::Failed, "{base}");
            }
            assert!(transactions(&dir).is_empty());
        }
    }

    /// A hand edit that moves the serial to where the journal ended does not make the file hold
    /// the journal. The zone served holds it only where the rule says, so the next update is
    /// refused: for a zone listed as unmarked and for a zone whose marks moved forward.
    #[test]
    fn a_hand_edit_at_the_serial_of_the_journal_is_refused() {
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        for marked in [false, true] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            if marked {
                generation(&manager, "note", note(), 250);
            }
            generation(
                &manager,
                "edit",
                super::super::tests::replace("zones/example-test/records.zone", &at_two),
                300,
            );
            let error = manager
                .submit_update(command("u2", add("b", 2)), 400)
                .expect_err("the file does not hold the journal");
            assert!(
                matches!(error, UpdateFailed::Failed { .. }),
                "{marked}: {error}"
            );
            assert_eq!(transactions(&dir), [(1, 1, 2)], "{marked}");
        }
    }

    /// After a generation, the zone served lacks the journal, so an update that would change
    /// nothing there and a prerequisite that would fail there are refused, not answered.
    #[test]
    fn nothing_is_decided_against_a_zone_that_lacks_its_journal() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        // Delete the A set at a.example.test: class ANY, type A, no data.
        let delete = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01a");
        // The prerequisite "a.example.test has an A set": class ANY, type A, no data.
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(
            b"\x01a\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
        );
        let condition = Update::parse(&bytes).unwrap().into_owned();
        for (name, update) in [("delete", delete), ("condition", condition)] {
            let error = manager
                .submit_update(command(name, update), 300)
                .expect_err("the zone lacks its journal");
            assert!(
                matches!(error, UpdateFailed::Failed { .. }),
                "{name}: {error}"
            );
            let row = manager.control.get(&id(name)).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed, "{name}");
        }
        assert_eq!(transactions(&dir), [(1, 1, 2)]);
    }

    /// A journal that the marks name at its header, written to by an update and then missing after
    /// a restart, is lost: the marks name it, whatever the ledger holds.
    #[test]
    fn a_missing_journal_written_after_its_marks_is_lost() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        generation(&manager, "note", note(), 150);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.journals[0].head.sequence, 0, "marked at its header");
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        manager.heads.lock().unwrap().clear();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("the marks name the journal");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert!(!journal(&dir).exists());
    }

    /// After a restart with no generation since the journal was written, no revision marks it,
    /// and the file holds none of its transactions, so the zone served lacks them.
    #[test]
    fn a_journal_no_revision_marks_is_not_held_by_the_file() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager.heads.lock().unwrap().clear();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("the file lacks transaction 1");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert_eq!(transactions(&dir), [(1, 1, 2)]);
    }

    /// A zone listed as unmarked is refused even where its journal holds no transaction, because
    /// the list says nothing binds the journal to the files until a task clears the entry.
    #[test]
    fn a_listed_zone_is_refused_whatever_its_journal_holds() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        generation(&manager, "note", note(), 150);
        generation(&manager, "back", Payload::Rollback { to: 1 }, 160);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the zone is listed");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert!(transactions(&dir).is_empty());
    }

    /// A running record that does not decode is a failure that wrote nothing, and the row says
    /// `failed`.
    #[test]
    fn a_record_that_does_not_decode_is_a_failure() {
        let (_dir, manager, _live) = serving();
        manager
            .control
            .stage(&id("add-zone"), b"not a generation")
            .unwrap();
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the record does not decode");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }

    /// Before the start publishes, an update is a failure of the server, not NOTAUTH.
    #[test]
    fn an_update_before_the_first_publish_is_a_failure() {
        let (_dir, manager) = crate::command::tests::manager();
        let manager = manager.with_live(Arc::new(Live::starting()));
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("nothing is published");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }

    /// A refusal of the set alone: a DNAME link before a chain of aliases counts with them, which
    /// one zone does not see. The update that makes the chain one link too long is REFUSED and
    /// writes nothing.
    #[test]
    fn a_refusal_of_the_set_alone_is_refused() {
        let (dir, manager, live) = serving();
        let mut records = format!("{ZONE_RECORDS}a IN DNAME t.example.test.\nx.t IN CNAME c1\n");
        for n in 1..7 {
            records.push_str(&format!("c{n} IN CNAME c{}\n", n + 1));
        }
        generation(
            &manager,
            "chain",
            super::super::tests::replace("zones/example-test/records.zone", &records),
            150,
        );
        let before = live.load().zones.clone();
        // c7.example.test CNAME c8.example.test.
        let mut rest = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
        rest.extend_from_slice(b"\x02c8\x07example\x04test\x00");
        let error = manager
            .submit_update(command("u1", update(&rest, b"\x02c7")), 200)
            .expect_err("nine links");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        assert!(
            Arc::ptr_eq(&before, &live.load().zones),
            "nothing was published"
        );
        assert!(!journal(&dir).exists(), "nothing was written");
    }

    /// An update that deletes the cut under a `[[forward]]` is refused by the check across the
    /// files, as a generation would be, and writes nothing.
    #[test]
    fn an_update_that_breaks_a_check_across_files_is_refused() {
        let (dir, manager, _live) = serving();
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        generation(
            &manager,
            "cut",
            super::super::tests::replace("zones/example-test/records.zone", &delegated),
            150,
        );
        generation(
            &manager,
            "forward",
            super::super::tests::replace(
                "server.toml",
                "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
            ),
            160,
        );
        // Delete the NS set at iot.example.test: class ANY, type NS, no data.
        let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
        let error = manager
            .submit_update(command("u1", delete), 200)
            .expect_err("the forward would land in the zone");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        assert!(!journal(&dir).exists(), "nothing was written");
    }

    /// `submit` refuses an update before it spends a revision, alone or in a batch.
    #[test]
    fn submit_refuses_an_update_and_records_nothing() {
        let (_dir, manager, _live) = serving();
        for (name, payload) in [
            ("alone", command("x", add("a", 1)).payload),
            (
                "batched",
                Payload::Batch(vec![command("x", add("a", 1)).payload]),
            ),
        ] {
            let error = manager
                .submit(super::super::tests::command(name, payload), 200)
                .expect_err("an update is not a change of the configuration");
            assert!(
                matches!(error, super::super::CommandError::Invalid(_)),
                "{error}"
            );
            assert!(manager.control.get(&id(name)).unwrap().is_none());
        }
        assert_eq!(manager.generations.current().unwrap(), Some(1));
    }

    /// An update publishes through the zones hook, never the hook of a generation.
    #[test]
    fn an_update_runs_the_zones_hook_alone() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let commits = Arc::new(AtomicUsize::new(0));
        let zone_commits = Arc::new(AtomicUsize::new(0));
        let manager = {
            let commits = Arc::clone(&commits);
            let zone_commits = Arc::clone(&zone_commits);
            manager
                .with_live(Arc::clone(&live))
                .with_commit(Box::new(move |_| {
                    commits.fetch_add(1, Ordering::SeqCst);
                }))
                .with_zones_commit(Box::new(move |_| {
                    zone_commits.fetch_add(1, Ordering::SeqCst);
                }))
        };
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "add-zone",
            Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
            100,
        );
        assert_eq!(commits.load(Ordering::SeqCst), 1);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        assert_eq!(commits.load(Ordering::SeqCst), 1, "the generation hook ran");
        assert_eq!(zone_commits.load(Ordering::SeqCst), 1);
    }

    /// An identifier names one change: reused for another zone, it is refused.
    #[test]
    fn a_reused_identifier_for_another_zone_is_refused() {
        let (_dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let other = Command {
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("other-zone").unwrap(),
                update: add("a", 1),
            },
            ..command("u1", add("a", 1))
        };
        let error = manager
            .submit_update(other, 210)
            .expect_err("another change");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    }

    /// Two different updates of one zone get two identifiers, keyed or not, and one update
    /// gets one.
    #[test]
    fn two_updates_get_two_identifiers() {
        let one = command("x", add("a", 1)).payload;
        let two = command("x", add("b", 2)).payload;
        assert_ne!(
            super::super::command_id("api", &one, 3),
            super::super::command_id("api", &two, 3)
        );
        assert_ne!(
            super::super::command_id_for_key("api", "key", &one),
            super::super::command_id_for_key("api", "key", &two)
        );
        assert_eq!(
            super::super::command_id("api", &one, 3),
            super::super::command_id("api", &command("y", add("a", 1)).payload, 3)
        );
    }

    /// A clock before 1970 is a failure of the server, and writes nothing.
    #[test]
    fn a_clock_before_1970_is_refused() {
        let (dir, manager, _live) = serving();
        let error = manager
            .submit_update(command("u1", add("a", 1)), -5)
            .expect_err("the clock is wrong");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert!(!journal(&dir).exists());
    }

    /// A zones hook that panics leaves the transaction on disk and the query path on the zones
    /// before it, so the zone takes no further update in this process.
    #[test]
    fn a_publish_that_did_not_return_stops_the_zone() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (dir, manager) = crate::command::tests::manager();
        let live = Arc::new(Live::starting());
        let panicked = Arc::new(AtomicBool::new(false));
        let manager = {
            let panicked = Arc::clone(&panicked);
            manager
                .with_live(Arc::clone(&live))
                .with_zones_commit(Box::new(move |_| {
                    if !panicked.swap(true, Ordering::SeqCst) {
                        panic!("a zones hook that fails once");
                    }
                }))
        };
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "add-zone",
            Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
            100,
        );
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit_update(command("u1", add("a", 1)), 200)
        }));
        assert!(first.is_err(), "the hook panicked");
        assert!(!holds_new_named(&live, "a.example.test"));
        let error = manager
            .submit_update(command("u2", add("b", 2)), 210)
            .expect_err("the zone is unsettled");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("did not settle")),
            "{error}"
        );
        assert_eq!(transactions(&dir), [(1, 1, 2)]);
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);
    }

    fn holds_new_named(live: &Live, text: &str) -> bool {
        let name = dns_proto::Name::from_text(text).unwrap();
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    }

    /// A journal whose last frame is replaced by another valid frame at the same sequence is
    /// another journal: the checksum of the head differs, and the update is refused as lost.
    #[test]
    fn a_frame_replaced_at_the_same_sequence_is_refused() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let (_, length) = Header::read(&bytes).unwrap();
        let mut replaced = bytes[..length].to_vec();
        let mut other = reading.transactions[0].0.clone();
        other.time += 1;
        other.write(&mut replaced).unwrap();
        std::fs::write(journal(&dir), &replaced).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another frame at sequence 1");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert_eq!(transactions(&dir).len(), 1);
    }

    /// A header with the id and the base that the marks name, but another base checksum, is
    /// another journal.
    #[test]
    fn a_header_with_another_base_checksum_is_refused() {
        let (dir, manager, _live) = serving();
        let header = |checksum: [u8; 32]| Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: zone::journal::JournalId::new([4; 16]),
            base: 0,
            base_checksum: checksum,
            cut: None,
        };
        Journal::create(
            &dir.path().join("state").join(crate::zones::DIR),
            &header([1; 32]),
        )
        .unwrap();
        generation(&manager, "note", note(), 150);
        let mut bytes = Vec::new();
        header([2; 32]).write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("another base checksum");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
    }

    /// A journal that a revision marks, even at its header alone, is lost when it is missing: a
    /// new journal could not match the marks.
    #[test]
    fn a_missing_journal_that_the_marks_name_is_lost() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        generation(&manager, "note", note(), 150);
        std::fs::remove_file(journal(&dir)).unwrap();
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the marks name a journal");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert!(!journal(&dir).exists(), "no journal was made");
    }

    /// The head of a zone says nothing once a generation deleted the zone and made it again: the
    /// zone made again takes its first update in this process as after a restart.
    #[test]
    fn a_zone_made_again_is_not_held_by_the_head_of_the_zone_before() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let delete = |name: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        };
        generation(
            &manager,
            "delete-zone",
            Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
            250,
        );
        std::fs::remove_file(journal(&dir)).unwrap();
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "make-zone",
            Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
            260,
        );
        assert_eq!(
            manager
                .submit_update(command("u2", add("b", 2)), 300)
                .unwrap(),
            UpdateDone::Applied
        );
        assert_eq!(transactions(&dir), [(1, 1, 2)]);
    }

    /// A journal lost and then followed by a generation that does not mark it is still lost in
    /// this process, which wrote it: the head goes only with the zone.
    #[test]
    fn a_journal_lost_before_an_unrelated_generation_is_lost() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        generation(&manager, "note", note(), 250);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("this process wrote the journal");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert!(!journal(&dir).exists(), "no journal was made");
    }

    /// A valid frame replaced before the last one, with the last one kept, changes the digest of
    /// the whole journal, so the next update is refused as lost.
    #[test]
    fn an_earlier_frame_replaced_is_refused() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 210)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let (_, length) = Header::read(&bytes).unwrap();
        let mut replaced = bytes[..length].to_vec();
        let mut first = reading.transactions[0].0.clone();
        first.time += 1;
        first.write(&mut replaced).unwrap();
        let kept = reading.transactions[1].1;
        let rewritten = reading.transactions[1].0.write(&mut replaced).unwrap();
        assert_eq!(rewritten, kept, "the last frame is the same");
        std::fs::write(journal(&dir), &replaced).unwrap();
        let error = manager
            .submit_update(command("u3", add("c", 3)), 300)
            .expect_err("frame 1 is another frame");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert_eq!(transactions(&dir).len(), 2);
    }

    /// A header whose base checksum changed under the first frame is another journal. Both the
    /// head of the marks and the digest of the head of this process refuse it, so this test holds
    /// the two together. `a_journal_cut_below_the_head_of_its_marks_is_refused` holds the marks
    /// alone.
    #[test]
    fn a_journal_that_lost_the_mark_of_its_revision_is_refused() {
        let (dir, manager, _live) = serving();
        let header = |checksum: [u8; 32]| Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: zone::journal::JournalId::new([5; 16]),
            base: 0,
            base_checksum: checksum,
            cut: None,
        };
        Journal::create(
            &dir.path().join("state").join(crate::zones::DIR),
            &header([1; 32]),
        )
        .unwrap();
        generation(&manager, "note", note(), 150);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (_, length) = Header::read(&bytes).unwrap();
        let mut rewritten = Vec::new();
        header([2; 32]).write(&mut rewritten);
        rewritten.extend_from_slice(&bytes[length..]);
        std::fs::write(journal(&dir), &rewritten).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("the mark of the revision is gone");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert_eq!(transactions(&dir).len(), 1);
    }

    /// A journal cut back below the head of the marks of the live revision, where the ledger holds
    /// no place of the transaction cut and this process wrote none, is lost: only the marks know.
    #[test]
    fn a_journal_cut_below_the_head_of_its_marks_is_refused() {
        // The journal comes from another server, so this ledger has no place of its transaction.
        let (elsewhere, other, _other_live) = serving();
        other
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&elsewhere)).unwrap();
        let (dir, manager, _live) = serving();
        std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(
            (
                record.journals[0].base.sequence,
                record.journals[0].head.sequence
            ),
            (0, 1)
        );
        let (_, length) = Header::read(&bytes).unwrap();
        std::fs::write(journal(&dir), &bytes[..length]).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("the marks name transaction 1");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }

    /// A head of an earlier revision still binds the journal it wrote: a journal replaced by an
    /// empty one with another id after a generation is lost.
    #[test]
    fn a_journal_replaced_after_a_generation_is_lost() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        generation(&manager, "note", note(), 250);
        let other = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        let mut bytes = Vec::new();
        other.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("this process wrote another journal");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
    }

    /// The digest of the head covers the whole header: a header rewritten with a cut it did not
    /// have, every frame kept, is another journal.
    #[test]
    fn a_header_rewritten_with_a_cut_is_refused() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (mut header, length) = Header::read(&bytes).unwrap();
        header.cut = Some(zone::journal::Cut {
            at: 0,
            from: zone::journal::JournalId::new([6; 16]),
        });
        let mut rewritten = Vec::new();
        header.write(&mut rewritten);
        rewritten.extend_from_slice(&bytes[length..]);
        std::fs::write(journal(&dir), &rewritten).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another header");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert_eq!(transactions(&dir).len(), 1);
    }

    /// A generation whose commit hook panics leaves the snapshot before it served, so the heads of
    /// its zones stay: a journal of a zone still served, missing afterwards, is lost.
    #[test]
    fn a_generation_whose_commit_panics_keeps_the_heads() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (dir, manager) = crate::command::tests::manager();
        let live = Arc::new(Live::starting());
        let armed = Arc::new(AtomicBool::new(false));
        let manager = {
            let armed = Arc::clone(&armed);
            manager
                .with_live(Arc::clone(&live))
                .with_commit(Box::new(move |_| {
                    if armed.swap(false, Ordering::SeqCst) {
                        panic!("a commit hook that fails once");
                    }
                }))
        };
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "add-zone",
            Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
            100,
        );
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let delete = |name: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        };
        armed.store(true, Ordering::SeqCst);
        let deleted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit(
                super::super::tests::command(
                    "delete-zone",
                    Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
                ),
                250,
            )
        }));
        assert!(deleted.is_err(), "the commit hook panicked");
        assert_eq!(live.revision(), 1, "the snapshot before is still served");
        std::fs::remove_file(journal(&dir)).unwrap();
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("the zone served lacks its journal");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert!(!journal(&dir).exists(), "no journal was made");
    }

    /// A journal with the head's id, cut to a header whose base is the head's place and whose base
    /// checksum is the frame's, is not the journal this process wrote: the digest of its history
    /// differs, though a generation marks it at that base.
    #[test]
    fn a_journal_cut_to_the_place_of_the_head_is_lost() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let mut header = reading.header.clone();
        header.base = 1;
        header.base_checksum = reading.transactions[0].1;
        let mut cut = Vec::new();
        header.write(&mut cut);
        std::fs::write(journal(&dir), &cut).unwrap();
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(
            (
                record.journals[0].base.sequence,
                record.journals[0].head.sequence
            ),
            (1, 1),
            "marked at its header"
        );
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another history");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }
}
