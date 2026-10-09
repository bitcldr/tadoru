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
    /// stays at `received` for the recovery by the command id at the next start, the answer is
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

    /// The failure of an update that `Zone::update` did not apply. A change that does not replay is
    /// a defect of this build rather than something the update asks, so it fails with SERVFAIL as
    /// `Failed`, which is also how the ledger reads it back. Every other reason is refused with its
    /// own code. Review found the defect filed as `Refused` and read back as `Failed`.
    fn from_update(error: zone::UpdateError) -> Self {
        match error {
            zone::UpdateError::Unreplayable { .. } => Self::failed(error.to_string()),
            error => Self::refused(error.rcode(), error.to_string()),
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

    /// The failure a `problem` row records, read back for a retry.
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
    /// transaction or not. `known` is the furthest place that this process saw the journal hold:
    /// the place an append returned whose publish did not return, or the place the journal held
    /// before an append that failed, which can be its header base. `known` witnesses history past a
    /// sequence only where its own sequence is greater ([`ConfigManager::knows_past`]). A failed
    /// append is no witness of its own: `Journal::append` cuts the file back where it can, and a
    /// witness would list the zone at the next generation that changes its records. Review found a
    /// committed append forgotten once its publish panicked, then an append that wrote nothing
    /// taken as history, and then a failed append that erased the head before it.
    Unsettled { known: JournalPlace },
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

/// The first 16 octets of the `blake3` digest of a command id, which a transaction carries so that
/// the recovery finds its command.
pub(super) fn command_digest(id: &tadoru_core::CommandId) -> [u8; 16] {
    let digest = blake3::hash(id.as_str().as_bytes());
    let mut first = [0; 16];
    first.copy_from_slice(&digest.as_bytes()[..16]);
    first
}

/// What a scan of the journals of the zones found for the commands that wait at `received`.
#[derive(Debug, Default)]
pub(super) struct Scan {
    /// Every place of each wanted command, by the digest of its id, in order and once each.
    pub places: std::collections::HashMap<[u8; 16], Vec<JournalPlace>>,
    /// The zones, by the name of their directory, whose journal could not be synced or read; whose
    /// header is damaged, names another zone, or is cut short while the running generation marks or
    /// lists the zone; that is damaged after its header; that is behind what the ledger or the
    /// marks know, or whose place in the ledger cannot be read; whose sequence is past what the
    /// ledger holds; that is a link to nothing; or that is missing while the running generation
    /// marks or lists it.
    pub unread: std::collections::BTreeSet<String>,
    /// Whether the directory of the zones could not be synced or listed whole, or a zone in it is a
    /// link to nothing.
    pub unlisted: bool,
    /// Whether the pointer or the record of the running generation could not be read, or the
    /// pointer is gone where the store of the generations is not known to be empty, so the marks
    /// are not known.
    pub marks_unknown: bool,
}

impl Scan {
    /// Whether no known obstacle stands before a decision: the directory of the zones is not there,
    /// with no link to nothing in its place, or was synced and listed whole, the marks of the
    /// running generation were read, and every journal that is there, or that the running
    /// generation marks or lists, was synced and read to its end with at most a short last frame,
    /// names the zone of its directory in its header, ends at a sequence that the ledger can hold,
    /// the ledger gave its highest sequence for the journal without an error, and the journal ends
    /// at or past every sequence of it that the ledger or the marks know. A header shorter than a
    /// header, in a zone that the running generation neither marks nor lists, counts as a journal
    /// with no transaction. Then a command found nowhere is taken as never written, and a command
    /// found is taken to have every one of its places. A journal that nothing marks and that went
    /// missing or was cut below its header is not known, which task 939 of the feature file owns. A
    /// command of an update names the zone it writes only in its payload, so no other journal can
    /// be ruled out. Review found a decision from the zone of the origin, which nothing ties to the
    /// journal.
    pub fn complete(&self) -> bool {
        !self.unlisted && !self.marks_unknown && self.unread.is_empty()
    }
}

/// Where each wanted command stands in the journals of the zones, by the digest of its id. Every
/// whole transaction before a short last frame counts.
///
/// The directory of the zones and the one above it are synced once, and each journal and its
/// directory before it is read: a frame that the last run wrote and did not sync can be in the
/// cache and not on the disk, and the ledger must not record a place the disk does not hold.
/// Review found the scan trusting the cache. What could not be read is in `Scan::unread`, so the
/// commands that wait are not decided. A zone directory that is a link is followed, as the writer
/// follows it.
///
/// `behind` says whether the ledger or the marks of the running generation know a sequence of a
/// journal past its last whole transaction: the zone, the journal id and that sequence. It answers
/// yes where the ledger cannot be read. Such a journal is not a torn append, which no answer
/// depended on, but a journal that lost a transaction, and its zone is unread. Review found a short
/// frame taken as torn whatever the ledger held. `marked` names the zones whose journal the running
/// generation marks, or lists as unmarked: such a journal that is missing, or cut below its header,
/// lost what the marks name. A link whose target is missing makes the scan incomplete, in place of
/// the zones, a zone or a journal, because the target can come back. Task 939 of the feature file
/// (the lost journal) widens what `behind` and `marked` read to every kept generation.
pub(super) fn journaled_commands(
    zones_dir: &std::path::Path,
    wanted: &std::collections::HashSet<[u8; 16]>,
    behind: &dyn Fn(&str, [u8; 16], u64) -> bool,
    marked: &std::collections::BTreeSet<String>,
) -> Scan {
    use std::io::Read as _;
    let mut scan = Scan::default();
    let unlisted = |scan: &mut Scan, path: &std::path::Path, error: &dyn std::fmt::Display| {
        tracing::error!(path = %path.display(), %error, "the zones cannot be read whole");
        scan.unlisted = true;
    };
    // A name that is there, a link to nothing included.
    let present = |path: &std::path::Path| std::fs::symlink_metadata(path).is_ok();
    let entries = match std::fs::read_dir(zones_dir) {
        Ok(entries) => entries,
        // `present` follows every link above the last name, so a state root that is gone or is a
        // link to nothing reads here as no zones. Where it was gone before the marks were read, the
        // store of the generations, which is under the same state root, could not be read either,
        // and the marks are unknown. A state root that goes away between the two reads, where the
        // running generation marks or lists no zone, is the unmarked loss that task 939 owns.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !present(zones_dir) => {
            // No zones at all: a journal the marks name is lost with them.
            scan.unread.extend(marked.iter().cloned());
            return scan;
        }
        Err(error) => {
            unlisted(&mut scan, zones_dir, &error);
            return scan;
        }
    };
    let synced = std::fs::File::open(zones_dir)
        .and_then(|directory| directory.sync_all())
        .and_then(|()| match zones_dir.parent() {
            Some(parent) => std::fs::File::open(parent)?.sync_all(),
            None => Ok(()),
        });
    if let Err(error) = synced {
        unlisted(&mut scan, zones_dir, &error);
        return scan;
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                unlisted(&mut scan, zones_dir, &error);
                continue;
            }
        };
        let directory = entry.path();
        // A zone is a directory, or a link to one. A file beside them, such as one an editor
        // left, is not one. An entry whose kind cannot be read can be a zone.
        match std::fs::metadata(&directory) {
            Ok(kind) if kind.is_dir() => {}
            Ok(_) => continue,
            Err(error) => {
                unlisted(&mut scan, &directory, &error);
                continue;
            }
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        seen.insert(name.clone());
        let path = directory.join(FILE);
        let is_marked = marked.contains(&name);
        let mut unread = |why: &dyn std::fmt::Display| {
            tracing::error!(path = %path.display(), %why, "a journal cannot be read at the start");
            scan.unread.insert(name.clone());
        };
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !present(&path) => {
                if is_marked {
                    unread(&"the running generation marks a journal that is missing");
                }
                continue;
            }
            Err(error) => {
                unread(&error);
                continue;
            }
        };
        let synced = file
            .sync_all()
            .and_then(|()| std::fs::File::open(&directory)?.sync_all());
        if let Err(error) = synced {
            unread(&error);
            continue;
        }
        let mut bytes = Vec::new();
        if let Err(error) = file.read_to_end(&mut bytes) {
            unread(&error);
            continue;
        }
        let reading = match zone::journal::read(&bytes) {
            Ok(reading) => reading,
            // A header shorter than a header, in a zone that the running generation neither marks
            // nor lists, is treated as holding no transaction: a create syncs its header before
            // any append, so a crash during a create is the ordinary cause.
            Err(zone::journal::HeaderError::Short) if !is_marked => continue,
            Err(error) => {
                unread(&error);
                continue;
            }
        };
        if reading.header.zone.as_str() != name {
            unread(&format!("the header names zone {}", reading.header.zone));
            continue;
        }
        // Damage can hide a whole frame after it, which an operator's cut or repair decides. A
        // short last frame is a torn append, which no answer depended on.
        if let zone::journal::End::Damaged { .. } = reading.end {
            unread(&"the journal is damaged after its header");
            continue;
        }
        let journal = reading.header.id.octets();
        let last = reading
            .transactions
            .last()
            .map_or(reading.header.base, |(transaction, _)| transaction.sequence);
        if behind(&name, journal, last) {
            unread(
                &"the ledger cannot say where the journal ends, or the ledger or the marks know a \
                  transaction past its end",
            );
            continue;
        }
        // The ledger holds a sequence as an integer of SQLite, so a place past it is a journal
        // made by hand, which an operator decides.
        if i64::try_from(last).is_err() {
            unread(&"a sequence past what the ledger records");
            continue;
        }
        for (transaction, _) in &reading.transactions {
            if wanted.contains(&transaction.command) {
                scan.places
                    .entry(transaction.command)
                    .or_default()
                    .push(JournalPlace {
                        journal,
                        sequence: transaction.sequence,
                    });
            }
        }
    }
    // A zone that the marks name and whose directory is gone lost its journal too.
    for zone in marked.difference(&seen) {
        tracing::error!(
            zone,
            "the running generation marks a journal of a zone that is missing"
        );
        scan.unread.insert(zone.clone());
    }
    for places in scan.places.values_mut() {
        places.sort_by_key(|place| (place.journal, place.sequence));
        places.dedup();
    }
    scan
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
    /// The scan of the journals for the commands without a revision that wait at `received`
    /// (`wanted`), with what the ledger and the marks of the running generation know of each
    /// journal. A pointer that cannot be read, a pointer that is gone where the store of the
    /// generations holds an entry named like a revision or cannot be listed, or a record that
    /// cannot be read leaves the marks unknown, and a ledger read that fails counts as knowing
    /// more, so the scan is not complete rather than a command discarded. Review found an error of
    /// the pointer or of the record read as knowing nothing.
    pub(super) fn scan_journals(&self, wanted: &std::collections::HashSet<[u8; 16]>) -> Scan {
        let running = match self.generations.current() {
            // No pointer where the store holds an entry named like a revision, or cannot be
            // listed, is not known to be a first boot, so the marks of the running generation are
            // not known. Review found a deleted pointer read as no marks at all, and then a
            // listing that failed read as no generation.
            Ok(None) => match self.generations.holds_revision() {
                Ok(false) => Ok(None),
                Ok(true) => Err(
                    "the pointer of the generations is gone, and the store holds an \
                                 entry named like a revision"
                        .to_string(),
                ),
                Err(error) => Err(format!("the pointer of the generations is gone: {error}")),
            },
            Ok(Some(revision)) => match self.recorded_generation(revision) {
                Ok(Some(generation)) => Ok(Some(generation)),
                Ok(None) => Err(format!("revision {revision} has no record that reads")),
                Err(error) => Err(format!("revision {revision}: {error}")),
            },
            Err(error) => Err(format!("the pointer of the generations: {error}")),
        };
        let running = match running {
            Ok(running) => Some(running),
            Err(problem) => {
                tracing::error!(
                    %problem,
                    "the running generation cannot be read, so no update left unfinished is \
                     decided at this start"
                );
                None
            }
        };
        let marks_unknown = running.is_none();
        let running = running.flatten();
        let behind = |zone: &str, journal: [u8; 16], last: u64| {
            let ledger = match self.control.highest_sequence(journal) {
                Ok(highest) => highest.is_some_and(|highest| highest > last),
                Err(error) => {
                    tracing::error!(zone, %error, "the ledger cannot say where a journal ends");
                    true
                }
            };
            let marks = running.as_ref().is_some_and(|generation| {
                generation.journals.iter().any(|marks| {
                    marks.zone == zone
                        && marks.head.journal == journal
                        && marks.head.sequence > last
                })
            });
            ledger || marks
        };
        // The zones whose journal the running generation knows of: marked, or listed as unmarked,
        // which holds history too (ADR-074).
        let marked: std::collections::BTreeSet<String> = running
            .as_ref()
            .map(|generation| {
                generation
                    .journals
                    .iter()
                    .map(|marks| marks.zone.clone())
                    .chain(generation.unmarked.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
        let mut scan = journaled_commands(
            &self.roots.state.path.join(crate::zones::DIR),
            wanted,
            &behind,
            &marked,
        );
        scan.marks_unknown = marks_unknown;
        scan
    }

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
        if matches!(self.head(id), Some(Head::Unsettled { .. })) {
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
            .map_err(UpdateFailed::from_update)?;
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
            Bound::None => self.made_journal(id, published.revision)?,
        };
        // The place the journal holds before this append. Where the append fails, the head of the
        // zone keeps it.
        let held = JournalPlace {
            journal: journal.id,
            sequence: journal.journal.sequence(),
        };
        let (place, history) =
            match journal.append_change(command, serial_before, serial_after, now, &applied.change)
            {
                Ok(appended) => appended,
                // A write to the disk that failed can leave the transaction whole or not at
                // all. Every other refusal of `append` comes before anything is written.
                Err(Append::Io(reason)) => {
                    self.set_head(id, Head::Unsettled { known: held });
                    return Err(UpdateFailed::Unsettled { reason });
                }
                Err(Append::Refused(reason)) => return Err(UpdateFailed::failed(reason)),
            };

        // The zone is unsettled until the publish returns: a zones hook that panics leaves the
        // transaction on disk and the query path on the zones before it. Review found the head set
        // before the publish, and the next update journaled against the zones before.
        self.set_head(id, Head::Unsettled { known: place });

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

    /// Whether the ledger, or a head of this process, knows a sequence of `journal` past `last`:
    /// the place of an append that this process published, or the furthest place that this process
    /// saw the journal hold where an append or its publish did not settle. Where the outcome of an
    /// update was not written, a head can be the only witness in this process. Where the ledger
    /// cannot be read, this answers yes.
    pub(super) fn knows_past(&self, journal: [u8; 16], last: u64) -> bool {
        let in_heads = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|head| match head {
                Head::At { place, .. } | Head::Unsettled { known: place } => {
                    place.journal == journal && place.sequence > last
                }
            });
        in_heads
            || match self.control.highest_sequence(journal) {
                Ok(highest) => highest.is_some_and(|highest| highest > last),
                Err(error) => {
                    let journal: String =
                        journal.iter().map(|octet| format!("{octet:02x}")).collect();
                    tracing::warn!(
                        %error,
                        journal,
                        "the highest sequence of a journal cannot be read, so it counts as known"
                    );
                    true
                }
            }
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

    /// A new journal for a zone that never had one, made while `revision` is served.
    ///
    /// The ledger records that revision for the new id before the file exists, so every transaction
    /// of the journal comes after it, and a recovered place needs no revision of its own (ADR-076).
    /// An existing journal gets no record: where the ledger holds none, when it was made is not
    /// known, and a record at a later append would claim it. Review found an append to a journal of
    /// unknown origin recording the revision served then, as if the journal were made under it.
    fn made_journal(&self, id: &zone::ZoneId, revision: u64) -> Result<OpenJournal, UpdateFailed> {
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let header = Header {
            zone: id.clone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        self.control
            .record_first_revision(header.id.octets(), revision)
            .map_err(super::CommandError::from)?;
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
        let digest16 = command_digest(&command.id);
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

    /// The applier records the revision served when it makes a journal. A journal made before a
    /// generation that changed the records, missing when that generation was made and back since,
    /// is listed by the next generation rather than marked onto the new records (ADR-076).
    #[test]
    fn a_journal_back_from_before_the_parent_is_not_marked() {
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        let (dir, manager, _live) = serving();
        let served = manager.generations.current().unwrap().unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let path = journal(&dir);
        let (header, _) = Header::read(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            manager.control.first_revision(header.id.octets()).unwrap(),
            Some(served)
        );

        let aside = path.with_extension("aside");
        std::fs::rename(&path, &aside).unwrap();
        generation(
            &manager,
            "edit",
            super::super::tests::replace("zones/example-test/records.zone", &at_two),
            300,
        );
        std::fs::rename(&aside, &path).unwrap();
        generation(&manager, "note", note(), 400);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.journals.is_empty(), "{:?}", record.journals);
        assert_eq!(record.unmarked, ["example-test"]);
    }

    /// A journal that the applier did not make keeps no first revision: an append to it records
    /// none, so the next generation lists its zone rather than marks it (ADR-076).
    #[test]
    fn an_append_to_a_journal_of_unknown_origin_records_no_first_revision() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let (on_disk, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert_eq!(
            on_disk.id, header.id,
            "the update appended to the journal there"
        );
        assert_eq!(
            manager.control.first_revision(header.id.octets()).unwrap(),
            None
        );
        generation(&manager, "note", note(), 300);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.journals.is_empty(), "{:?}", record.journals);
        assert_eq!(record.unmarked, ["example-test"]);
    }

    /// The ordinary first marking, with no record by hand: the applier makes the journal and
    /// records the revision served, and the next generation, which leaves the zone alone, marks the
    /// journal from its base to its head (ADR-076).
    #[test]
    fn the_next_generation_marks_a_journal_the_applier_made() {
        let (_dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 300);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
        let marks = &record.journals[..];
        assert_eq!(marks.len(), 1);
        assert_eq!(
            (
                marks[0].zone.as_str(),
                marks[0].base.sequence,
                marks[0].head.sequence
            ),
            ("example-test", 0, 1)
        );
    }

    /// The applier records the revision served, not the one the pointer names. Where the commit of
    /// a generation that changed the records did not return, the live snapshot still serves the
    /// revision before it, a journal made then records that revision, and the next generation
    /// lists the zone rather than marks the journal onto records that do not hold it (ADR-076).
    #[test]
    fn a_journal_made_after_a_publish_that_did_not_return_is_not_marked() {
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
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        armed.store(true, Ordering::SeqCst);
        let edited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit(
                super::super::tests::command(
                    "edit",
                    super::super::tests::replace("zones/example-test/records.zone", &at_two),
                ),
                150,
            )
        }));
        assert!(edited.is_err());
        assert_eq!(live.revision(), 1);
        assert_eq!(manager.generations.current().unwrap(), Some(2));
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert_eq!(
            manager.control.first_revision(header.id.octets()).unwrap(),
            Some(1),
            "the revision served"
        );
        generation(&manager, "note", note(), 300);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.journals.is_empty(), "{:?}", record.journals);
        assert_eq!(record.unmarked, ["example-test"]);
    }

    /// A journal cut to its header, whose id the ledger or this process knows past that header, is
    /// not marked as an empty journal under records that changed: its transactions can come back
    /// and move the marks forward onto records that do not hold them. The witness is the ledger's
    /// highest sequence, or the head of this process where the outcome was not written.
    #[test]
    fn an_empty_journal_behind_what_is_known_is_not_marked() {
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        for witness in ["the ledger", "the head of this process"] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let path = journal(&dir);
            let bytes = std::fs::read(&path).unwrap();
            let (header, length) = Header::read(&bytes).unwrap();
            if witness == "the head of this process" {
                manager
                    .control
                    .lock_for_tests()
                    .execute("DELETE FROM journal_highest", [])
                    .unwrap();
            } else {
                manager
                    .heads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
            }
            std::fs::write(&path, &bytes[..length]).unwrap();
            assert!(manager.knows_past(header.id.octets(), 0), "{witness}");
            assert!(!manager.knows_past(header.id.octets(), 1), "{witness}");
            assert!(
                !manager.knows_past([9; 16], 0),
                "{witness}: another journal"
            );
            generation(
                &manager,
                "edit",
                super::super::tests::replace("zones/example-test/records.zone", &at_two),
                300,
            );
            let running = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(running).unwrap().unwrap();
            assert!(
                record.journals.is_empty(),
                "{witness}: {:?}",
                record.journals
            );
            assert_eq!(record.unmarked, ["example-test"], "{witness}");
        }
    }

    /// An append whose publish panicked leaves the head unsettled, and the outcome unwritten. The
    /// place of the unsettled head still witnesses the transaction: the journal cut to its header
    /// is not marked as empty under records that changed.
    #[test]
    fn an_unsettled_head_witnesses_an_empty_journal() {
        let (dir, manager) = crate::command::tests::manager();
        let live = Arc::new(Live::starting());
        let manager = manager
            .with_live(Arc::clone(&live))
            .with_zones_commit(Box::new(|_| panic!("a zones hook that fails")));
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
        assert!(first.is_err());
        let path = journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let (header, length) = Header::read(&bytes).unwrap();
        assert_eq!(
            manager
                .control
                .highest_sequence(header.id.octets())
                .unwrap(),
            None
        );
        std::fs::write(&path, &bytes[..length]).unwrap();
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        generation(
            &manager,
            "edit",
            super::super::tests::replace("zones/example-test/records.zone", &at_two),
            300,
        );
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.journals.is_empty(), "{:?}", record.journals);
        assert_eq!(record.unmarked, ["example-test"]);
    }

    /// A first append that fails with an I/O error and writes nothing is no witness: the next
    /// generation marks the empty journal at its base, under records that changed too.
    #[test]
    fn an_append_that_failed_is_no_witness() {
        let (dir, manager, _live) = serving();
        crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("the write fails");
        assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
        let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert!(!manager.knows_past(header.id.octets(), 0));
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        generation(
            &manager,
            "edit",
            super::super::tests::replace("zones/example-test/records.zone", &at_two),
            300,
        );
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
        let marks = &record.journals[..];
        assert_eq!(marks.len(), 1);
        assert_eq!((marks[0].base.sequence, marks[0].head.sequence), (0, 0));
    }

    /// A failed append keeps the place the journal held before it as the head, so a transaction
    /// whose outcome was not written keeps its witness: the journal cut to its header is not marked
    /// as empty under records that changed.
    #[test]
    fn a_failed_append_keeps_the_witness_before_it() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .control
            .lock_for_tests()
            .execute("DELETE FROM journal_highest", [])
            .unwrap();
        crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
        let error = manager
            .submit_update(command("u2", add("b", 2)), 210)
            .expect_err("the write fails");
        assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
        let path = journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let (header, length) = Header::read(&bytes).unwrap();
        assert!(manager.knows_past(header.id.octets(), 0));
        assert!(!manager.knows_past(header.id.octets(), 1));
        std::fs::write(&path, &bytes[..length]).unwrap();
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        generation(
            &manager,
            "edit",
            super::super::tests::replace("zones/example-test/records.zone", &at_two),
            300,
        );
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.journals.is_empty(), "{:?}", record.journals);
        assert_eq!(record.unmarked, ["example-test"]);
    }

    /// A ledger that cannot be read counts as knowing more, so an empty journal it cannot vouch for
    /// takes the rules of a journal with history, and a journal of unknown origin is listed.
    #[test]
    fn an_empty_journal_is_not_marked_where_the_ledger_cannot_be_read() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                [],
            )
            .unwrap();
        assert!(manager.knows_past(header.id.octets(), 0));
        generation(&manager, "note", note(), 300);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(record.journals.is_empty(), "{:?}", record.journals);
        assert_eq!(record.unmarked, ["example-test"]);
    }

    /// A change that does not replay fails as `Failed`, with SERVFAIL, and every other reason of
    /// `Zone::update` is refused with its own code. Each reads back from the ledger as the same
    /// variant, so a retry gets the same answer.
    #[test]
    fn an_update_error_is_refused_or_failed_by_its_kind() {
        let name = dns_proto::Name::from_text("a.example.test").unwrap();
        let unreplayable = zone::UpdateError::Unreplayable {
            name: name.clone(),
            rtype: dns_proto::RecordType::A,
        };
        let failed = UpdateFailed::from_update(unreplayable);
        assert!(matches!(failed, UpdateFailed::Failed { .. }));
        assert!(matches!(
            UpdateFailed::from_problem(&failed.problem()),
            Some(UpdateFailed::Failed { .. })
        ));
        let refused = UpdateFailed::from_update(zone::UpdateError::NotZone { name });
        assert!(matches!(
            refused,
            UpdateFailed::Refused {
                rcode: Rcode::NOTZONE,
                ..
            }
        ));
        assert!(matches!(
            UpdateFailed::from_problem(&refused.problem()),
            Some(UpdateFailed::Refused {
                rcode: Rcode::NOTZONE,
                ..
            })
        ));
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
        // A journal whose places the ledger never got: the outcome of its update was not written, a
        // generation marked the journal, and the journal was cut before a start could recover the
        // place. It is copied from another server here only to get such a journal, so the revision
        // it was made under is recorded by hand.
        let (elsewhere, other, _other_live) = serving();
        other
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let bytes = std::fs::read(journal(&elsewhere)).unwrap();
        let (dir, manager, _live) = serving();
        std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
        let (header, _) = Header::read(&bytes).unwrap();
        let served = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_first_revision(header.id.octets(), served)
            .unwrap();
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

    /// A journal of zone `example-test` under `dir` with one transaction that names `command`.
    fn journal_naming(dir: &tempfile::TempDir, command: &str) -> JournalPlace {
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let mut journal = Journal::create(&zones, &header).unwrap();
        journal
            .append(&Transaction {
                kind: Kind::Change,
                sequence: 1,
                serial_before: 1,
                serial_after: 2,
                time: 1,
                command: command_digest(&id(command)),
                removed: Vec::new(),
                added: Vec::new(),
            })
            .unwrap();
        JournalPlace {
            journal: header.id.octets(),
            sequence: 1,
        }
    }

    fn origin() -> tadoru_core::ChangeOrigin {
        ChangeOrigin::DynamicUpdate {
            zone: "example-test".into(),
        }
    }

    /// An update whose transaction the last run appended and whose outcome it never wrote is
    /// finished `activated` with its place by the recovery, not discarded.
    #[test]
    fn a_command_in_the_journal_is_finished_by_the_recovery() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        let place = journal_naming(&dir, "u1");
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.journaled, [id("u1")]);
        assert!(recovered.discarded.is_empty());
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated);
        assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [place]);
        assert_eq!(
            manager.control.highest_sequence(place.journal).unwrap(),
            Some(1)
        );
    }

    /// An update not in any journal is discarded, with a reason that names the journal. A change
    /// of the configuration left at `received` keeps the reason of staging.
    #[test]
    fn a_command_not_in_the_journal_is_discarded() {
        let (dir, manager) = crate::command::tests::manager();
        journal_naming(&dir, "someone-else");
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        manager
            .control
            .record(&id("c1"), &origin(), "a change", 110)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert!(recovered.journaled.is_empty());
        assert_eq!(recovered.discarded.len(), 2);
        let update = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(update.state, CommandState::Failed);
        assert!(update.problem.unwrap().contains("journal"));
        let change = manager.control.get(&id("c1")).unwrap().unwrap();
        assert!(change.problem.unwrap().contains("staged"));
    }

    /// A place that another command holds cannot be given to a second one: the command is written
    /// off with the reason, and the recovery goes on.
    #[test]
    fn a_place_held_by_another_command_is_written_off() {
        let (dir, manager) = crate::command::tests::manager();
        let place = journal_naming(&dir, "u1");
        manager
            .control
            .record_without_revision(&id("u0"), &origin(), "update", 90)
            .unwrap();
        manager
            .control
            .finish_in_journals(&id("u0"), CommandState::Activated, None, 95, &[place])
            .unwrap();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.unfinishable.len(), 1);
        assert!(
            recovered.unfinishable[0].1.contains("u0"),
            "{:?}",
            recovered
        );
        assert!(recovered.journaled.is_empty());
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());
        assert_eq!(manager.control.places_of(&id("u0")).unwrap(), [place]);
    }

    fn wanted(names: &[&str]) -> std::collections::HashSet<[u8; 16]> {
        names.iter().map(|name| command_digest(&id(name))).collect()
    }

    /// The scan counts the whole frames before a short last frame, reads only the commands it is
    /// asked for, skips a file beside the zones, follows a link to a zone, and reports a journal
    /// damaged after its header, one whose header does not read, one whose header names another
    /// zone, and one it cannot read at all.
    #[test]
    fn the_scan_reads_whole_frames_and_reports_what_it_cannot_read() {
        let (dir, _manager) = crate::command::tests::manager();
        let place = journal_naming(&dir, "u1");
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let whole = std::fs::read(journal(&dir)).unwrap();
        let mut second = Vec::new();
        Transaction {
            kind: Kind::Change,
            sequence: 2,
            serial_before: 2,
            serial_after: 3,
            time: 1,
            command: command_digest(&id("u2")),
            removed: Vec::new(),
            added: Vec::new(),
        }
        .write(&mut second)
        .unwrap();

        // A frame of `u2` cut by one octet is a short last frame: `u1` before it counts.
        let mut short = whole.clone();
        short.extend_from_slice(&second[..second.len() - 1]);
        std::fs::write(journal(&dir), &short).unwrap();
        assert!(matches!(
            zone::journal::read(&short).unwrap().end,
            zone::journal::End::Short { .. }
        ));
        let scan = journaled_commands(
            &zones,
            &wanted(&["u1", "u2"]),
            &|_, _, _| false,
            &Default::default(),
        );
        assert_eq!(scan.places[&command_digest(&id("u1"))], [place]);
        assert!(!scan.places.contains_key(&command_digest(&id("u2"))));
        assert!(scan.complete());
        assert!(
            journaled_commands(
                &zones,
                &wanted(&["u9"]),
                &|_, _, _| false,
                &Default::default()
            )
            .places
            .is_empty()
        );

        // Damage with a whole frame after it can hide a command, so the journal is unread.
        let mut damaged = whole.clone();
        damaged.extend_from_slice(&[0xff; 40]);
        damaged.extend_from_slice(&second);
        std::fs::write(journal(&dir), &damaged).unwrap();
        let scan = journaled_commands(
            &zones,
            &wanted(&["u1", "u2"]),
            &|_, _, _| false,
            &Default::default(),
        );
        assert!(scan.places.is_empty());
        assert!(!scan.complete());
        std::fs::write(journal(&dir), &whole).unwrap();

        std::fs::write(zones.join(".DS_Store"), b"a file beside the zones").unwrap();
        std::fs::create_dir_all(zones.join("broken")).unwrap();
        std::fs::write(zones.join("broken").join(FILE), b"not a journal").unwrap();
        std::fs::create_dir_all(zones.join("moved")).unwrap();
        std::fs::copy(journal(&dir), zones.join("moved").join(FILE)).unwrap();
        std::fs::create_dir_all(zones.join("folder").join(FILE)).unwrap();
        let scan = journaled_commands(
            &zones,
            &wanted(&["u1"]),
            &|_, _, _| false,
            &Default::default(),
        );
        assert_eq!(
            scan.unread.iter().map(String::as_str).collect::<Vec<_>>(),
            ["broken", "folder", "moved"]
        );
        assert!(!scan.unlisted);
        assert!(!scan.complete());
    }

    /// A command whose journal could not be read stays at `received`, and the next start that
    /// reads it finishes it. A zones directory that cannot be listed keeps every such command.
    #[test]
    fn a_command_whose_journal_cannot_be_read_waits() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        journal_naming(&dir, "u1");
        let bytes = std::fs::read(journal(&dir)).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        std::fs::create_dir_all(journal(&dir)).unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u1")]);
        assert!(!recovered.is_empty());
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);

        std::fs::remove_dir(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.journaled, [id("u1")]);

        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 100)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let _ = std::fs::remove_dir_all(&zones);
        std::fs::write(&zones, b"not a directory").unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u2")]);
    }

    /// A zone directory that is a link is followed, as the writer follows it.
    #[cfg(unix)]
    #[test]
    fn the_scan_follows_a_link_to_a_zone() {
        let (dir, _manager) = crate::command::tests::manager();
        let place = journal_naming(&dir, "u1");
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let elsewhere = dir.path().join("elsewhere");
        std::fs::rename(zones.join("example-test"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, zones.join("example-test")).unwrap();
        let scan = journaled_commands(
            &zones,
            &wanted(&["u1"]),
            &|_, _, _| false,
            &Default::default(),
        );
        assert_eq!(scan.places[&command_digest(&id("u1"))], [place]);
        assert!(scan.complete());
    }

    /// A command found in one journal while another journal is unread waits: its other places
    /// can be in the journal not read. The next start that reads both finishes it with both, and
    /// the highest sequence of each journal moves. A change of the configuration left at
    /// `received` is discarded whatever the journals say.
    #[test]
    fn a_command_found_while_a_journal_is_unread_waits() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        manager
            .control
            .record(&id("c1"), &origin(), "a change", 110)
            .unwrap();
        let first = journal_naming(&dir, "u1");
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let header = Header {
            zone: zone::ZoneId::new("other-zone").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: None,
        };
        let mut other = Journal::create(&zones, &header).unwrap();
        other
            .append(&Transaction {
                kind: Kind::Change,
                sequence: 1,
                serial_before: 1,
                serial_after: 2,
                time: 1,
                command: command_digest(&id("u1")),
                removed: Vec::new(),
                added: Vec::new(),
            })
            .unwrap();
        drop(other);
        let second_path = zones.join("other-zone").join(FILE);
        let bytes = std::fs::read(&second_path).unwrap();
        std::fs::remove_file(&second_path).unwrap();
        std::fs::create_dir_all(&second_path).unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u1")]);
        assert_eq!(recovered.discarded, [id("c1")]);
        assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());

        std::fs::remove_dir(&second_path).unwrap();
        std::fs::write(&second_path, &bytes).unwrap();
        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.journaled, [id("u1")]);
        let mut places = manager.control.places_of(&id("u1")).unwrap();
        places.sort_by_key(|place| (place.journal, place.sequence));
        let second = JournalPlace {
            journal: header.id.octets(),
            sequence: 1,
        };
        let mut expected = vec![first, second];
        expected.sort_by_key(|place| (place.journal, place.sequence));
        assert_eq!(places, expected);
        assert_eq!(
            manager.control.highest_sequence(second.journal).unwrap(),
            Some(1)
        );
    }

    /// A journal that ends short of what the ledger knows is not a torn append: it lost a
    /// transaction, so the scan is not complete and the command waits.
    #[test]
    fn a_journal_behind_the_ledger_makes_the_command_wait() {
        let (dir, manager) = crate::command::tests::manager();
        let place = journal_naming(&dir, "u1");
        manager
            .control
            .record_without_revision(&id("u0"), &origin(), "update", 90)
            .unwrap();
        manager
            .control
            .finish_in_journals(
                &id("u0"),
                CommandState::Activated,
                None,
                95,
                &[JournalPlace {
                    journal: place.journal,
                    sequence: 2,
                }],
            )
            .unwrap();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u1")]);
        assert_eq!(
            manager.control.get(&id("u1")).unwrap().unwrap().state,
            CommandState::Received
        );
    }

    /// A link to nothing, in place of the zones, of a zone or of a journal, makes the command
    /// wait: the target can come back. A journal whose sequence is past what the ledger holds
    /// makes it wait too.
    #[cfg(unix)]
    #[test]
    fn a_link_to_nothing_and_a_sequence_too_high_make_the_command_wait() {
        let nowhere = |dir: &tempfile::TempDir| dir.path().join("nowhere");
        let zones_of = |dir: &tempfile::TempDir| dir.path().join("state").join(crate::zones::DIR);
        // What a case makes under the state root: the zones, then where a link points.
        type Make = fn(&tempfile::TempDir, std::path::PathBuf, std::path::PathBuf);
        let cases: [(&str, Make); 4] = [
            ("zones", |_, zones, nowhere| {
                std::fs::remove_dir_all(&zones).unwrap();
                std::os::unix::fs::symlink(nowhere, zones).unwrap();
            }),
            ("zone", |_, zones, nowhere| {
                std::os::unix::fs::symlink(nowhere, zones.join("gone-zone")).unwrap();
            }),
            ("journal", |_, zones, nowhere| {
                std::fs::create_dir_all(zones.join("gone-zone")).unwrap();
                std::os::unix::fs::symlink(nowhere, zones.join("gone-zone").join(FILE)).unwrap();
            }),
            ("sequence", |_, zones, _| {
                let header = Header {
                    zone: zone::ZoneId::new("high-zone").unwrap(),
                    id: new_id(),
                    base: u64::MAX,
                    base_checksum: [0; 32],
                    cut: None,
                };
                Journal::create(&zones, &header).unwrap();
            }),
        ];
        for (name, make) in cases {
            let (dir, manager) = crate::command::tests::manager();
            manager
                .control
                .record_without_revision(&id("u1"), &origin(), "update", 100)
                .unwrap();
            std::fs::create_dir_all(zones_of(&dir)).unwrap();
            make(&dir, zones_of(&dir), nowhere(&dir));
            let recovered = manager.recover(200).unwrap();
            assert_eq!(recovered.waiting, [id("u1")], "{name}");
        }
    }

    /// A command that wrote to two journals is finished with both places, and the highest
    /// sequence of each moves.
    #[test]
    fn a_command_in_two_journals_gets_both_places() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        let first = journal_naming(&dir, "u1");
        let header = Header {
            zone: zone::ZoneId::new("other-zone").unwrap(),
            id: new_id(),
            base: 4,
            base_checksum: [0; 32],
            cut: None,
        };
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let mut other = Journal::create(&zones, &header).unwrap();
        other
            .append(&Transaction {
                kind: Kind::Change,
                sequence: 5,
                serial_before: 1,
                serial_after: 2,
                time: 1,
                command: command_digest(&id("u1")),
                removed: Vec::new(),
                added: Vec::new(),
            })
            .unwrap();
        let second = JournalPlace {
            journal: header.id.octets(),
            sequence: 5,
        };
        manager.recover(200).unwrap();
        let mut places = manager.control.places_of(&id("u1")).unwrap();
        places.sort_by_key(|place| (place.journal, place.sequence));
        let mut expected = vec![first, second];
        expected.sort_by_key(|place| (place.journal, place.sequence));
        assert_eq!(places, expected);
        assert_eq!(
            manager.control.highest_sequence(second.journal).unwrap(),
            Some(5)
        );
    }

    /// One recovery that meets a change of the configuration at `received`, an update in a
    /// journal and an update in none decides each in its own way.
    #[test]
    fn a_mixed_recovery_decides_each_command() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record(&id("c1"), &origin(), "a change", 90)
            .unwrap();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 110)
            .unwrap();
        journal_naming(&dir, "u1");
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.journaled, [id("u1")]);
        assert_eq!(recovered.discarded, [id("c1"), id("u2")]);
        assert!(recovered.waiting.is_empty());
    }

    /// The real path: the append is on disk, the publish panics before the outcome, and the next
    /// start finishes the command from its journal.
    #[test]
    fn an_update_whose_publish_panicked_is_finished_at_the_next_start() {
        let (dir, manager) = crate::command::tests::manager();
        let live = Arc::new(Live::starting());
        let manager = manager
            .with_live(Arc::clone(&live))
            .with_zones_commit(Box::new(|_| panic!("a zones hook that fails")));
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
        assert!(first.is_err());
        assert_eq!(
            manager.control.get(&id("u1")).unwrap().unwrap().state,
            CommandState::Received
        );
        drop(manager);
        let restarted = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = restarted.recover(300).unwrap();
        assert_eq!(recovered.journaled, [id("u1")]);
        let places = restarted.control.places_of(&id("u1")).unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0].sequence, 1);
        // A retry of the command gets the answer of a change that was made.
        assert_eq!(
            restarted
                .submit_update(command("u1", add("a", 1)), 400)
                .unwrap(),
            UpdateDone::Repeated
        );
    }

    /// The marks of the running generation alone tell that a journal lost a transaction: a journal
    /// cut to its header, missing, or cut below its header, while the marks name its transaction 1
    /// and the ledger holds no place and no highest sequence of it. The command waits, and the
    /// start after the journal comes back finishes it. A record of the generation that cannot be
    /// read waits too.
    #[test]
    fn the_marks_alone_keep_a_command_waiting() {
        type Damage = fn(&std::path::Path, &[u8], usize);
        let cases: [(&str, Damage); 5] = [
            ("cut to its header", |path, _, header| {
                let bytes = std::fs::read(path).unwrap();
                std::fs::write(path, &bytes[..header]).unwrap();
            }),
            ("missing", |path, _, _| std::fs::remove_file(path).unwrap()),
            ("cut below its header", |path, _, _| {
                let bytes = std::fs::read(path).unwrap();
                std::fs::write(path, &bytes[..10]).unwrap();
            }),
            ("its zone directory gone", |path, _, _| {
                std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
            }),
            ("the zones directory gone", |path, _, _| {
                std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap()).unwrap();
            }),
        ];
        for (name, damage) in cases {
            let (dir, manager, _live) = serving();
            let place = journal_naming(&dir, "u2");
            let served = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_first_revision(place.journal, served)
                .unwrap();
            manager
                .control
                .record_without_revision(&id("u2"), &origin(), "update", 150)
                .unwrap();
            generation(&manager, "note", note(), 160);
            let running = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(running).unwrap().unwrap();
            assert_eq!(record.journals[0].head.sequence, 1, "{name}: marked at 1");
            let whole = std::fs::read(journal(&dir)).unwrap();
            let (_, header) = Header::read(&whole).unwrap();
            damage(&journal(&dir), &whole, header);
            let recovered = manager.recover(200).unwrap();
            assert_eq!(recovered.waiting, [id("u2")], "{name}");
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::write(journal(&dir), &whole).unwrap();
            let recovered = manager.recover(300).unwrap();
            assert_eq!(
                recovered.journaled,
                [id("u2")],
                "{name}: the journal came back"
            );
        }

        // A pointer to a revision that has no record leaves the marks unknown: the update waits,
        // and `recover` returns. The check of the running generation then stops the start in the
        // binary. A pointer that does not read stops `recover`, and the update is not decided
        // before that.
        for (pointer, starts) in [("99\n", true), ("not a number\n", false)] {
            let (dir, manager, _live) = serving();
            journal_naming(&dir, "u2");
            manager
                .control
                .record_without_revision(&id("u2"), &origin(), "update", 150)
                .unwrap();
            std::fs::write(
                dir.path().join("state").join("generations").join("current"),
                pointer,
            )
            .unwrap();
            let recovered = manager.recover(200);
            assert_eq!(recovered.is_ok(), starts, "{pointer}");
            if let Ok(recovered) = recovered {
                assert_eq!(recovered.waiting, [id("u2")], "{pointer}");
            }
            assert_eq!(
                manager.control.get(&id("u2")).unwrap().unwrap().state,
                CommandState::Received,
                "{pointer}"
            );
        }
    }

    /// A header cut short in a zone that the running generation neither marks nor lists is treated
    /// as holding no transaction, even where the file was a whole journal with a transaction before
    /// the cut: the scan is complete, and a command that no journal holds is discarded.
    #[test]
    fn a_short_header_in_an_unmarked_zone_holds_nothing() {
        let (dir, manager) = crate::command::tests::manager();
        journal_naming(&dir, "someone-else");
        let bytes = std::fs::read(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &bytes[..10]).unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let scan = journaled_commands(
            &zones,
            &wanted(&["u1"]),
            &|_, _, _| false,
            &Default::default(),
        );
        assert!(scan.complete());
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 100)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.discarded, [id("u1")]);
    }

    /// A journal cut under a new id (`tadoru zone journal cut`), holding its header alone, is read
    /// whole: the marks of the old id say nothing of it, and a command that no journal holds is
    /// discarded. A journal replaced by another without a cut reads the same today, which task 939
    /// owns.
    #[test]
    fn a_journal_cut_under_a_new_id_is_read() {
        let (dir, manager, _live) = serving();
        let old = journal_naming(&dir, "someone-else");
        generation(&manager, "note", note(), 150);
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            cut: Some(zone::journal::Cut {
                at: 0,
                from: zone::journal::JournalId::new(old.journal),
            }),
        };
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", 160)
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.discarded, [id("u1")]);
        assert!(recovered.waiting.is_empty());
    }

    /// A zone that the running generation lists as unmarked has a journal with history, so its
    /// journal missing is a lost journal, and the command waits.
    #[test]
    fn a_missing_journal_of_a_listed_zone_keeps_the_command_waiting() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        generation(&manager, "back", Payload::Rollback { to: 1 }, 260);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        assert!(record.journals.is_empty());
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 300)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let recovered = manager.recover(400).unwrap();
        assert_eq!(recovered.waiting, [id("u2")]);
    }

    /// The scan reads the marks after the staged commands are settled: a generation left staged
    /// that marks the journal is activated first, and its marks keep the update waiting where
    /// the journal lost the transaction they name. The start after the journal comes back
    /// finishes it.
    #[test]
    fn the_scan_reads_the_marks_of_the_generation_the_recovery_activates() {
        use crate::generation::{JournalMark, Marks, ZoneMarks};
        let (dir, manager, _live) = serving();
        let place = journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 150)
            .unwrap();
        let whole = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&whole).unwrap();
        let mark = |sequence: u64, checksum: [u8; 32]| JournalMark {
            journal: place.journal,
            sequence,
            checksum,
        };
        let mut files = manager.current_files(Some(1)).unwrap();
        files.insert(
            std::path::PathBuf::from("notes/a.md"),
            (b"x\n".to_vec(), crate::generation::Scope::Shared),
        );
        let marks = Marks {
            zones: vec![ZoneMarks {
                zone: "example-test".into(),
                base: mark(0, [0; 32]),
                head: mark(1, reading.transactions[0].1),
            }],
            unmarked: Vec::new(),
        };
        let staged = manager
            .generations
            .stage_with_marks(2, Some(1), &files, Vec::new(), marks)
            .unwrap();
        let generation = staged.generation().clone();
        drop(staged);
        manager
            .control
            .record(&id("c2"), &origin(), "a change", 160)
            .unwrap();
        manager
            .control
            .stage(&id("c2"), &generation.to_bytes().unwrap())
            .unwrap();
        let (_, header) = Header::read(&whole).unwrap();
        std::fs::write(journal(&dir), &whole[..header]).unwrap();

        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.finished, [id("c2")]);
        assert_eq!(recovered.waiting, [id("u2")]);
        std::fs::write(journal(&dir), &whole).unwrap();
        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.journaled, [id("u2")]);
        assert_eq!(manager.control.places_of(&id("u2")).unwrap(), [place]);
    }

    /// A record of the running generation that does not decode keeps the update undecided, and
    /// the start then stops on that record.
    #[test]
    fn a_record_that_does_not_decode_keeps_the_update_undecided() {
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 150)
            .unwrap();
        manager
            .control
            .stage(&id("add-zone"), b"not a generation")
            .unwrap();
        manager
            .control
            .set_state(&id("add-zone"), CommandState::Activated, None, 160)
            .unwrap();
        assert!(manager.recover(200).is_err());
        assert_eq!(
            manager.control.get(&id("u2")).unwrap().unwrap().state,
            CommandState::Received
        );
    }

    /// A pointer that is gone while the store holds a revision is not a first boot: the marks are
    /// not known, so the update waits.
    #[test]
    fn a_lost_pointer_keeps_the_update_waiting() {
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 150)
            .unwrap();
        std::fs::remove_file(dir.path().join("state").join("generations").join("current")).unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u2")]);
    }

    /// A store of the generations that is a link to nothing is not a first boot either: the
    /// update waits, and it finishes once the store is back.
    #[cfg(unix)]
    #[test]
    fn a_store_that_is_a_link_to_nothing_keeps_the_update_waiting() {
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 150)
            .unwrap();
        let store = dir.path().join("state").join("generations");
        let moved = dir.path().join("state").join("generations.moved");
        std::fs::rename(&store, &moved).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u2")]);
        std::fs::remove_file(&store).unwrap();
        std::fs::rename(&moved, &store).unwrap();
        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.journaled, [id("u2")]);
    }

    /// A state root moved away after the open, with a link to nothing in its place, is not a
    /// first boot either: the update waits, and it finishes once the state root is back.
    #[cfg(unix)]
    #[test]
    fn a_state_root_that_is_gone_keeps_the_update_waiting() {
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 150)
            .unwrap();
        let state = dir.path().join("state");
        let moved = dir.path().join("state.moved");
        std::fs::rename(&state, &moved).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &state).unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.waiting, [id("u2")]);
        std::fs::remove_file(&state).unwrap();
        std::fs::rename(&moved, &state).unwrap();
        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.journaled, [id("u2")]);
    }

    /// A missing pointer in a store that cannot be listed is not a first boot either: the update
    /// stays at `received` at this start. The start refuses this state before the recovery, so no
    /// adopt hides the marks.
    #[cfg(unix)]
    #[test]
    fn a_lost_pointer_in_a_store_that_cannot_be_listed_keeps_the_update_received() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", 150)
            .unwrap();
        let store = dir.path().join("state").join("generations");
        std::fs::remove_file(store.join("current")).unwrap();
        // The pointer path still resolves to nothing, and the listing fails.
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o300)).unwrap();
        if std::fs::read_dir(&store).is_ok() {
            // Running as root, which lists it anyway, and then this proves nothing.
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let recovered = manager.recover(200);
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Ok(recovered) = recovered {
            assert_eq!(recovered.waiting, [id("u2")]);
        }
        assert_eq!(
            manager.control.get(&id("u2")).unwrap().unwrap().state,
            CommandState::Received
        );
    }
}
