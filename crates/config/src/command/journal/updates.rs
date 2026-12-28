//! The path of an RFC 2136 update through the command applier.
//!
//! An update changes the records of a zone and nothing else. It appends one transaction to the
//! journal of the zone, publishes the new zones to the query path, and records its outcome. It
//! makes no generation and no revision.

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tadoru_core::{Revision, UnixSeconds};

use dns_proto::{Rcode, Serial};
use state::{JournalPlace, Outcome, StoreError};
use tadoru_core::CommandState;
use zone::journal::{Header, Summary, Transaction};
use zone::{Origin, ZoneId};

use super::hooks;
#[cfg(test)]
use super::hooks::updates::FILES_ALONE;
use crate::command::ZonesHandle;
use crate::command::applying::{Applying, Purpose};
use crate::command::secondaries::Journalless;
use crate::command::signing::guard::Bar;
use crate::command::signing::published::Published;
use crate::command::signing::turn::{
    Asker, FirstTime, InRuns, NoPass, NotRun, Turn, Until, Waiter,
};
use crate::command::signing::unsettled::CommandEnd;
use crate::command::signing::write::{Client, Ends, NotWritten, SignedWrite, no_version};
use crate::command::zone_files::{checkpoint, room};
use crate::command::{Command, CommandError, ConfigManager, Payload, Run, summarize, witness};
use replay::Step;
use settings::live::Snapshot;
mod append;
mod aside;
pub(in crate::command) use aside::move_aside;
pub(in crate::command) use generation_replay::{GenerationReplay, Unreplayed};
pub(in crate::command) use scan::journaled_commands;
pub(in crate::command) use zone_store::journal::AppendStage;
use zone_store::journal::chain::{Chain, Standing, chain, named_by, recorded};
use zone_store::journal::held::{self, Name};
use zone_store::journal::lost::{FileReading, Known, lost};
use zone_store::journal::{BasePair, FILE, Journal, Tail, base_pair, new_id};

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
    /// The update is refused because its zone is frozen, and it wrote nothing: REFUSED, as
    /// [`UpdateFailed::Refused`] is, and counted as refused. Its own case so that the answer can
    /// carry code 18 and the text `zone frozen` over a connection, as the query path answers an
    /// update of a frozen zone before the queue. The row says `failed` with
    /// REFUSED and that it was frozen, so a retry reads the same case back.
    #[error("{reason}")]
    Frozen { reason: String },
    /// The server cannot apply it, and wrote nothing: no zone published, a journal it cannot
    /// trust, a clock before 1970. The row says `failed`, and the answer is SERVFAIL.
    #[error("{reason}")]
    Failed { reason: String },
    /// The record of an ACME challenge is refused for now, and wrote nothing: its zone is turned
    /// off, stopped or frozen, and a later removal can apply. An update from a client
    /// never meets it. The row says `failed` with REFUSED.
    #[error("{reason}")]
    Waits { reason: String },
    /// The append failed, and the disk can hold the transaction whole or not at all. The row
    /// stays at `received` for the recovery by the command id at the next start, the answer is
    /// SERVFAIL, and the zone takes no further update in this process. A publish that did not
    /// return leaves the zone the same way, though nothing answers it. The record of an ACME
    /// challenge is unsettled too where the ledger took its place alone and its row waits at
    /// `received`, because its removal reads that row.
    #[error("{reason}")]
    Unsettled { reason: String },
    /// The zone is signed, and the result of this update, or of a command before it, is not known.
    /// The client gets no answer, because SERVFAIL says that nothing took effect.
    #[error("{reason}")]
    NotKnown { reason: String },
    /// The command itself failed: a repeated identifier that has not settled, an identifier of
    /// a change of the configuration, or a failure of the ledger.
    #[error("{0}")]
    Command(#[from] CommandError),
    /// Nobody waits for the update any more: its query is gone, or its deadline passed while it
    /// waited for the lock of the applier. It wrote nothing, and nothing answers it
    /// ([`ZonesHandle::submit_update_while`]).
    #[error("nobody waits for the update any more, so it wrote nothing")]
    Abandoned,
}

impl UpdateFailed {
    pub(in crate::command) fn refused(rcode: Rcode, reason: impl Into<String>) -> Self {
        Self::Refused {
            rcode,
            reason: reason.into(),
        }
    }

    /// The failure of an update that `Zone::update` did not apply. A change that does not replay is
    /// a defect of this build rather than something the update asks, so it fails with SERVFAIL as
    /// `Failed`, which is also how the ledger reads it back. So does an update of a stopped zone,
    /// which the check above refuses first. Every other reason is refused with its own code. Review
    /// found the defect filed as `Refused` and read back as `Failed`.
    fn from_update(error: zone::UpdateError) -> Self {
        match error {
            zone::UpdateError::Unreplayable { .. } | zone::UpdateError::Stopped { .. } => {
                Self::failed(error.to_string())
            }
            error => Self::refused(error.rcode(), error.to_string()),
        }
    }

    pub(in crate::command) fn failed(reason: impl Into<String>) -> Self {
        Self::Failed {
            reason: reason.into(),
        }
    }

    /// The code of the answer to the client. For [`UpdateFailed::NotKnown`], which gets no answer,
    /// the code of its row in the query log.
    pub fn rcode(&self) -> Rcode {
        match self {
            Self::Refused { rcode, .. } => *rcode,
            Self::Waits { .. } | Self::Frozen { .. } => Rcode::REFUSED,
            Self::Failed { .. }
            | Self::Unsettled { .. }
            | Self::NotKnown { .. }
            | Self::Command(_)
            | Self::Abandoned => Rcode::SERVFAIL,
        }
    }

    /// The `problem` of the row: the code first, so a retry reads it back. A refusal for now says
    /// so after the code, so a retry reads it back as one.
    fn problem(&self) -> String {
        let kind = match self {
            Self::Waits { .. } => " for now",
            Self::Frozen { .. } => " frozen",
            _ => "",
        };
        format!("rcode {}{kind}: {self}", self.rcode().value())
    }

    /// The failure a `problem` row records, read back for a retry.
    pub(in crate::command) fn from_problem(problem: &str) -> Option<Self> {
        let rest = problem.strip_prefix("rcode ")?;
        let (code, reason) = rest.split_once(": ")?;
        if let Some(code) = code.strip_suffix(" for now") {
            return (code == Rcode::REFUSED.value().to_string()).then(|| Self::Waits {
                reason: reason.to_owned(),
            });
        }
        if let Some(code) = code.strip_suffix(" frozen") {
            return (code == Rcode::REFUSED.value().to_string()).then(|| Self::Frozen {
                reason: reason.to_owned(),
            });
        }
        let rcode = Rcode::new(code.parse().ok()?)?;
        Some(match rcode {
            Rcode::SERVFAIL => Self::failed(reason),
            rcode => Self::refused(rcode, reason),
        })
    }
}

/// Where the journal of a zone stands, as this process left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Head {
    /// After this transaction, which this process appended and published while `revision` was the
    /// revision of the live snapshot, or which the start replayed and published under `revision`
    /// ([`ConfigManager::settle_replayed`]). `history` is the digest of the journal up to `place`
    /// ([`history_of`]). While that revision is live, the zone served is the zone this process
    /// built, and it holds the journal up to `place`. Under a later revision the head still binds
    /// the journal: it must be there, and hold `place` with the same history. A writer of the
    /// journal in this process other than `apply_update` and the start makes a new revision first
    /// or moves this head to what it wrote, or the next update reads the journal as lost.
    /// `header_base` is the base in the header of that journal, which the writer read with the
    /// history. The version of the records of the zone names it where the marks of the revision do
    /// not name the journal, so a view reads no file.
    At {
        place: JournalPlace,
        history: [u8; 32],
        revision: u64,
        header_base: u64,
    },
    /// An append failed, or a publish did not return, so the disk or the query path can hold the
    /// transaction or not. Or the replay of the start stopped the zone, or left it at its files,
    /// after an update of this process set a head `At` ([`ConfigManager::settle_replayed`]), so the
    /// zone served can lack that transaction. `known` is the furthest place that this process saw
    /// the journal hold: the place an append returned whose publish did not return, the place the
    /// journal held before an append that failed, which can be its header base, or the place of
    /// that head `At`. `known` witnesses history past a sequence only where its own sequence is
    /// greater ([`ConfigManager::knows_past`]). A failed append is no witness of its own:
    /// `Journal::append` cuts the file back where it can, and a witness would list the zone at the
    /// next generation that changes its records. Review found a committed append forgotten once its
    /// publish panicked, then an append that wrote nothing taken as history, and then a failed
    /// append that erased the head before it.
    Unsettled { known: JournalPlace },
}

/// Add each stop of a spent history of `spent` to `stops`: the reason of a zone that `stops`
/// holds already takes it after its own, as the start composes them.
fn compose_spent(stops: &mut Vec<(ZoneId, Arc<str>)>, spent: Vec<(ZoneId, Arc<str>)>) {
    for (id, reason) in spent {
        match stops.iter_mut().find(|(stopped, _)| *stopped == id) {
            Some((_, stop)) => *stop = Arc::from(witness::with_witness_stop(stop, &reason)),
            None => stops.push((id, reason)),
        }
    }
}

impl ConfigManager {
    /// Delete the copy of a prune, `updates.jnl.prune`, in every directory of a zone under `zones/`
    /// of the state root, as the start does before it reads any journal. A crash or a failure left
    /// it, and no writer reads it as a journal. It never deletes the `updates.jnl.new` of a
    /// replacement of a journal. A copy that cannot be deleted, or a listing of the zones that does
    /// not read, is warned, and the next start or prune of the zone deletes the copy. Review found
    /// the copy of a zone that the start left at its files kept, and the errors not warned.
    ///
    /// The copy of a zone of `barred` stays, as each file of its journal does. A directory whose zone
    /// is in no set asks the generations which name the zone had.
    fn remove_prune_copies(&self, barred: &BTreeMap<ZoneId, Bar>) {
        let bars = self.start_bars();
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let entries = match std::fs::read_dir(&zones_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                tracing::warn!(path = %zones_dir.display(), %error, "the start cannot list the zones, so it deletes no copy of a prune");
                return;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    tracing::warn!(path = %zones_dir.display(), %error, "an entry of the zones does not read, so the start can leave the copy of a prune in it");
                    continue;
                }
            };
            let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|name| ZoneId::new(name).ok())
            else {
                continue;
            };
            if barred.contains_key(&id) || bars.of(&id).is_some() {
                continue;
            }
            if let Err(error) = zone_store::journal::rewrite::remove_stray(&zones_dir, &id) {
                tracing::warn!(zone = %id, %error, "the copy of a prune cannot be deleted");
            }
        }
    }

    /// The base of the file of a zone with no anchor, whose header is `header`, against the base
    /// that the ledger records for its journal, as the start reads it: the reason that the file
    /// breaks the rule, or `None`. A ledger that does not read is a failure. The recovery reads the
    /// same rule ([`broken_base`]).
    fn base_without_anchor(&self, header: &Header) -> Result<Option<String>, Stop> {
        let row = self
            .control
            .journal(header.id.octets())
            .map_err(|error| Stop::Failed(error.to_string()))?
            .map(|row| (row.base, row.base_checksum));
        Ok(broken_base(row, header))
    }

    /// Record the base of each file that a prune raised above the ledger, for each zone of
    /// `replayed` that the start runs: one that it does not stop, after the checks of the set and
    /// across the files, and after the publish. A zone that stops keeps the base of the ledger.
    fn record_raised(&self, replayed: &Replayed) {
        for (id, header) in &replayed.raised {
            if !replayed.stopped.iter().any(|(stopped, _)| stopped == id) {
                self.record_file_base(header);
            }
        }
    }

    /// Record the header base of the file of a journal where it is above the base that the ledger
    /// records, as the start does for a zone whose file holds its floor and its marks. A prune
    /// writes the file first and the ledger after it, so a crash between the two leaves the ledger
    /// below the file. The rule of the header base reads the two as they are, so a ledger that
    /// refuses the base, or does not read, is warned, and the zone goes on.
    fn record_file_base(&self, header: &Header) {
        let journal = header.id.octets();
        let below = match self.control.journal(journal) {
            Ok(Some(row)) => row.base < header.base,
            Ok(None) => false,
            Err(error) => {
                tracing::warn!(zone = %header.zone, %error, "the ledger cannot give the base of a journal");
                false
            }
        };
        if !below {
            return;
        }
        match self
            .control
            .record_pruned_base(journal, header.base, header.base_checksum)
        {
            Ok(()) => tracing::info!(
                zone = %header.zone,
                base = header.base,
                "the ledger takes the base of a journal that a prune raised before a crash"
            ),
            Err(error) => tracing::warn!(
                zone = %header.zone,
                base = header.base,
                %error,
                "the ledger does not take the base of a journal that a prune raised"
            ),
        }
    }
}

/// The digest of a journal: its header, then each transaction by its sequence and checksum, each
/// step over the one before. The checksum of a frame covers that frame alone, so this is what ties
/// a journal to every frame it holds. Review found a valid frame replaced before the last one
/// passing a check of the last checksum.
pub(in crate::command) fn history_of(reading: &zone::journal::Outline) -> [u8; 32] {
    reading
        .frames
        .iter()
        .fold(history_start(&reading.header), |history, frame| {
            history_step(history, frame.sequence, &frame.checksum)
        })
}

/// The steps of the digest, which the copy of a prune takes too.
pub(in crate::command) use zone_store::journal::{history_start, history_step};

/// The digest of a journal up to `sequence`, where it holds that sequence.
pub(in crate::command) fn history_at(
    reading: &zone::journal::Outline,
    sequence: u64,
) -> Option<[u8; 32]> {
    let mut history = history_start(&reading.header);
    if sequence == reading.header.base {
        return Some(history);
    }
    for frame in &reading.frames {
        history = history_step(history, frame.sequence, &frame.checksum);
        if frame.sequence == sequence {
            return Some(history);
        }
    }
    None
}

/// The first 16 octets of the `blake3` digest of a command id, which a transaction carries so that
/// the recovery finds its command.
pub(in crate::command) fn command_digest(id: &tadoru_core::CommandId) -> [u8; 16] {
    let digest = blake3::hash(id.as_str().as_bytes());
    let mut first = [0; 16];
    first.copy_from_slice(&digest.as_bytes()[..16]);
    first
}

/// The command of an RFC 2136 update of zone `zone` from `sender` over `transport`, as the binary
/// submits it ([`ZonesHandle::submit_update`]).
///
/// Its id is `update:` and 128 random bits in hex, so every update that arrives is its own command.
/// A derived id (`command_id`) would give two updates of the same change at one revision the same
/// id, because an update makes no revision. The second would then be answered as a repeat without
/// being applied, and the two would share the digest that the journal and the recovery read. An
/// update has no key of its own to retry with: a sender that sends it again sends a new update, and
/// the zone decides what it changes.
pub fn update_command(
    zone: ZoneId,
    update: dns_proto::Update<'static>,
    sender: zone::Sender,
    transport: tadoru_core::Transport,
) -> Command {
    let random: [u8; 16] = rand::random();
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let id = tadoru_core::CommandId::new(format!("update:{hex}")).unwrap_or_else(|| {
        // It cannot run. It is here because the workspace lints deny `expect` outside tests.
        unreachable!("the id of an update is 39 characters")
    });
    Command {
        id,
        origin: tadoru_core::ChangeOrigin::DynamicUpdate {
            zone: zone.as_str().to_string(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone,
            update,
            sender,
            transport,
        },
    }
}

/// Why the policy of `zone` refuses `update` from `sender` over `transport`, or `None` where it
/// lets the update in. DNS over HTTPS first, because the address of its sender can come
/// from a header of a proxy, and then the rules ([`zone::Zone::allows`]). The query path asks the
/// same before the queue. The command applier asks again under its lock, which `_applying` proves,
/// against the zone served then, because a generation can narrow or remove a rule while the update
/// waits. The reason names no address, because the row of the command keeps it, and a backup
/// keeps the row.
fn policy_refusal(
    _applying: &Applying<'_>,
    zone: &zone::Zone,
    update: &dns_proto::Update<'_>,
    (from, transport): (&zone::Sender, tadoru_core::Transport),
    table: &[dns_proto::IpNet],
) -> Option<String> {
    let id = zone.id();
    if let Some(defect) = crate::command::payload::way_disagrees(from, transport) {
        return Some(defect);
    }
    // `query_from` of the zone, and else `table`, the one of `[zones]`, first, as the query path
    // reads it. A generation can narrow the list while the update waits in
    // the queue, so the applier reads it again here. Its REFUSED carries no code, as a stranger's
    // does. Review found an update applied after its sender left the list.
    let sender = from.address();
    if !zone
        .overrides()
        .query_from()
        .unwrap_or(table)
        .iter()
        .any(|range| range.contains(sender))
    {
        // No address: the reason goes into the row of the command, which a backup keeps.
        return Some(format!("the sender is outside query_from of zone {id}"));
    }
    if transport.is_http() {
        return Some(format!(
            "zone {id} takes no update over DNS over HTTPS, whose sender a proxy can name"
        ));
    }
    let over = transport.label();
    (!zone.allows(update, from)).then(|| {
        format!(
            "the update policy of zone {id} does not let this sender make this update over {over}"
        )
    })
}

/// Whether `apply_update` refuses `command` by the policy of `zone` or by `query_from`, with
/// `table` the list of `[zones]`, so the steps before its row read and write nothing for it. A
/// command that carries no update is no update to admit.
fn refused_by_policy(
    applying: &Applying<'_>,
    zone: &zone::Zone,
    command: &Command,
    table: &[dns_proto::IpNet],
) -> bool {
    match &command.payload {
        Payload::ZoneUpdate {
            update,
            sender,
            transport,
            ..
        } => policy_refusal(applying, zone, update, (sender, *transport), table).is_some(),
        // No policy reads the record of a challenge, and its own check runs under the lock. Nor
        // does one read a change of records through the API, whose route is the authorization.
        Payload::AcmeRecord(_) | Payload::RecordChange(_) => false,
        _ => true,
    }
}

/// What the checks before the row of a writer read: the command of an update or of a challenge,
/// whose policy holds it and whose row in the ledger answers it, or a change of records through
/// the API, which no policy reads and which has no command row until its start draws its id.
#[derive(Clone, Copy)]
pub(in crate::command) enum Writing<'a> {
    Command(&'a Command),
    RecordChange,
    /// A `SerialMove`, before its row: its zone is published stopped by its wait, which the
    /// move lifts, so the stop of the wait holds no repair back.
    SerialMove,
    /// A `RecordExpiry`, which no policy reads and which has no row before its writes.
    RecordExpiry,
    /// The set of the copy of a secondary zone, which no policy reads and which has no row. Its
    /// zone is often stopped, with no copy or an expired one, or turned off.
    Load,
}

impl Writing<'_> {
    /// Whether the policy of `zone` or `query_from` refuses the command, as
    /// [`refused_by_policy`] reads it. A change of records is never refused here.
    fn refused(
        self,
        applying: &Applying<'_>,
        zone: &zone::Zone,
        table: &[dns_proto::IpNet],
    ) -> bool {
        match self {
            Writing::Command(command) => refused_by_policy(applying, zone, command, table),
            Writing::RecordChange | Writing::SerialMove | Writing::RecordExpiry | Writing::Load => {
                false
            }
        }
    }

    /// Whether the ledger holds a row of the command, whose outcome answers it. A change of
    /// records has none yet. An error where the ledger cannot say.
    fn recorded(self, control: &state::ControlStore) -> Result<bool, state::StoreError> {
        match self {
            Writing::Command(command) => control.get(&command.id).map(|row| row.is_some()),
            Writing::RecordChange | Writing::SerialMove | Writing::RecordExpiry | Writing::Load => {
                Ok(false)
            }
        }
    }
}

/// Who writes a change of records: a client with its update, which the policy of the zone holds,
/// or the server for an ACME challenge, which its placement or its add holds. The update
/// of a challenge is built under the lock, at the apex of the zone served then.
#[derive(Clone, Copy)]
enum Writer<'a> {
    Client(
        &'a dns_proto::Update<'static>,
        &'a zone::Sender,
        tadoru_core::Transport,
    ),
    Acme(&'a super::acme::AcmeRecord),
}

/// The digest that the transaction of `command` carries, which the recovery finds it by. The
/// record of an ACME challenge binds what it changes too.
pub(in crate::command) fn journal_digest(command: &Command) -> [u8; 16] {
    match &command.payload {
        Payload::AcmeRecord(record) => super::acme::journal_digest(&command.id, &record.entry()),
        _ => command_digest(&command.id),
    }
}

/// [`journal_digest`] of the command of `row`, from the ledger, for the recovery of a start. A
/// command of origin `acme` without its entry is a ledger that cannot be read, and the digest of
/// its id alone would miss its transaction.
pub(in crate::command) fn row_digest(
    control: &state::ControlStore,
    row: &state::Recorded,
) -> Result<[u8; 16], state::StoreError> {
    let tadoru_core::ChangeOrigin::Acme { .. } = row.origin else {
        return Ok(command_digest(&row.id));
    };
    match control.acme_entry(&row.id)? {
        Some((entry, _)) => Ok(super::acme::journal_digest(&row.id, &entry)),
        None => Err(state::StoreError::Unreadable {
            table: "commands",
            id: row.id.as_str().to_owned(),
            problem: String::from(
                "the origin acme and no entry in acme_records, so its transaction cannot be \
                 found. Restore the state file from a backup, or start with a fresh state root",
            ),
        }),
    }
}

/// What a scan of the journals of the zones found for the commands that wait at `received`.
#[derive(Debug, Default)]
pub(in crate::command) struct Scan {
    /// Each place of each wanted command, by the digest of its id, with its zone, in order and once.
    pub places: std::collections::HashMap<[u8; 16], Vec<(String, JournalPlace)>>,
    /// The digest of each wanted command with a frame that is no freeze.
    pub changing: std::collections::HashSet<[u8; 16]>,
    /// The zones, by the name of their directory, whose scan is incomplete. The journal
    /// could not be synced or read, its header is damaged or names another zone, it is damaged
    /// after its header, its sequence is past what the ledger holds, or it is a link to nothing.
    /// Or the judge of `journaled_commands` gave a reason: the journal is lost, for example.
    pub unread: std::collections::BTreeSet<String>,
    /// The zones, by the name of their directory, whose journal the scan read whole, each with the
    /// id of the journal and its last sequence.
    pub journals: BTreeMap<String, JournalPlace>,
    /// Whether the directory of the zones did not sync or list whole, the kind of an entry in it did
    /// not read, or the ledger did not list the zones of its journals where a command names no zone.
    pub unlisted: bool,
    /// Whether the pointer or the record of the running generation could not be read, or the
    /// pointer is gone where the store of the generations is not known to be empty, so the marks
    /// are not known.
    pub marks_unknown: bool,
}

impl Scan {
    /// Whether the scan of each of `zones` is complete, or of every zone where `zones` is empty.
    /// A reason that names no zone makes every scan incomplete: `Scan::unlisted`, or the
    /// marks of the running generation that are not known. Where the scans are complete, a command
    /// found nowhere was never written, and a command found has every one of its places. An update
    /// writes the journal of its own zone alone, which the ledger records for the command, so the
    /// scan of another zone cannot hide it.
    pub fn complete_for(&self, zones: &[String]) -> bool {
        let unread = match zones {
            [] => !self.unread.is_empty(),
            zones => zones.iter().any(|zone| self.unread.contains(zone)),
        };
        !self.unlisted && !self.marks_unknown && !unread
    }

    /// The zones, by the name of their directory, whose journal holds a place of the command with
    /// `digest`, of `zones`, or of every zone where `zones` is empty, once each.
    pub fn zones_in(&self, digest: &[u8; 16], zones: &[String]) -> Vec<String> {
        let mut found: Vec<String> = self
            .places
            .get(digest)
            .into_iter()
            .flatten()
            .filter(|(zone, _)| zones.is_empty() || zones.contains(zone))
            .map(|(zone, _)| zone.clone())
            .collect();
        found.dedup();
        found
    }

    /// The places of the command with `digest` in the journals of `zones`, or of every zone where
    /// `zones` is empty. An update writes the journal of its own zone alone, so a transaction of it
    /// in the journal of another zone is a copy made by hand, and no place of it.
    pub fn places_in(&self, digest: &[u8; 16], zones: &[String]) -> Vec<JournalPlace> {
        self.places
            .get(digest)
            .into_iter()
            .flatten()
            .filter(|(zone, _)| zones.is_empty() || zones.contains(zone))
            .map(|(_, place)| *place)
            .collect()
    }
}

/// The judge of a zone in the scan of the journals: why the scan of the zone is incomplete, from
/// its name, what its file holds and the summaries of the whole frames of the file, or `None`.
type Judge<'a> = dyn Fn(&str, FileReading<'_>, &[Summary]) -> Option<String> + 'a;

/// Why the file of the current journal of `chain` does not hold what a replay starts from, or
/// `None`: the base of its header against the base that the ledger records for it (`row`), each
/// mark of `marks` whose pair counts, and the floor of the chain.
/// `frame` gives the checksum of a whole frame of the file. The start, the check of a generation
/// and the recovery read a file by this one rule, so a command waits where the start stops its
/// zone. Review found the recovery reading a file that a prune raised by its end alone.
pub(in crate::command) fn unheld_by_file(
    chain: &Chain,
    row: Option<(u64, [u8; 32])>,
    header: &Header,
    marks: Option<&crate::generation::ZoneMarks>,
    frame: impl Fn(u64) -> Option<[u8; 32]>,
) -> Option<String> {
    if let Some(reason) = broken_base(row, header) {
        return Some(reason);
    }
    let header_base = (header.base, header.base_checksum);
    let unheld = marks
        .into_iter()
        .flat_map(|marks| [&marks.base, &marks.head])
        .any(|mark| {
            chain.counts(mark.journal, mark.sequence) && !chain.holds(mark, header_base, &frame)
        });
    if unheld {
        return Some("the journal does not hold the marks of the revision".to_string());
    }
    // The point that the replay starts from. A cut below the floor does not hold it.
    if !chain.holds(&chain.floor(), header_base, &frame) {
        return Some("the journal does not hold the point that its files start from".to_string());
    }
    None
}

/// Why the header base of a file breaks the rule of the header base against the base that the
/// ledger records for its journal (`row`): it is below it, or the same with another checksum.
/// `None` where it holds, or where the ledger has no row of the journal.
fn broken_base(row: Option<(u64, [u8; 32])>, header: &Header) -> Option<String> {
    let row = row?;
    (base_pair(row, (header.base, header.base_checksum)) == BasePair::Broken).then(|| {
        format!(
            "the header base {} of the journal is below the base {} that the ledger records, \
                 or the same with another checksum",
            header.base, row.0
        )
    })
}

/// The checksum of the whole frame at a sequence of `frames`, as [`Chain::holds`] reads it.
pub(in crate::command) fn frame_in(frames: &[Summary]) -> impl Fn(u64) -> Option<[u8; 32]> + '_ {
    move |sequence| {
        frames
            .iter()
            .find(|frame| frame.sequence == sequence)
            .map(|frame| frame.checksum)
    }
}

/// What the journal of a zone is before an update, once it is known that the zone served holds
/// every transaction of it.
pub(in crate::command) enum Bound {
    /// The journal exists, and stands where the zone served stands.
    Journal(OpenJournal),
    /// The zone never had a journal. The first change makes one.
    None,
}

impl ConfigManager {
    /// The scan of the journals for the commands without a revision that wait at `received`
    /// (`wanted`), with a judge of each zone by the rule of a lost journal. A pointer that cannot
    /// be read, a pointer that is gone where the store of the generations holds an entry named like
    /// a revision or cannot be listed, or a record that cannot be read leaves the marks unknown. A
    /// ledger read that fails makes the scan of the zone incomplete. So a command waits rather than
    /// being discarded. Review found an error of the pointer or of the record read as knowing
    /// nothing.
    pub(in crate::command) fn scan_journals(&self, wanted: &HashSet<[u8; 16]>) -> Scan {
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
                Ok(Some(generation)) => Ok(Some((revision, generation))),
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
        // The zones judged where their directory is absent: those that the running generation
        // marks or lists, and those that a waiting command names. A command that names no zone
        // waits for every zone, so every zone that the ledger records a journal of is judged too.
        let mut expected: std::collections::BTreeSet<String> = running
            .as_ref()
            .map(|(_, generation)| {
                generation
                    .journals
                    .iter()
                    .map(|marks| marks.zone.clone())
                    .chain(generation.unmarked.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
        // The zones that a waiting command names, which the lost rule reads. A command that names
        // no zone, or whose zones the ledger cannot give, names every zone.
        let mut named = std::collections::BTreeSet::new();
        let mut every_zone = false;
        // A change of records with no row can have its frame in any journal. One with a row costs
        // the same look, and no more.
        let mut lists_all = false;
        match self.control.unfinished() {
            Ok(unfinished) => {
                for command in unfinished.iter().filter(|command| {
                    command.revision.is_none() && command.state == CommandState::Received
                }) {
                    lists_all |= command.id.as_str().starts_with("records:");
                    match self.control.zones_of(&command.id) {
                        Ok(zones) if !zones.is_empty() => named.extend(zones),
                        _ => every_zone = true,
                    }
                }
            }
            Err(_) => every_zone = true,
        }
        expected.extend(named.iter().cloned());
        let mut ledger_unlisted = false;
        if every_zone || lists_all {
            match self.control.zones_with_journals() {
                Ok(zones) => expected.extend(zones),
                Err(error) => {
                    tracing::error!(%error, "the ledger cannot list the zones of its journals");
                    ledger_unlisted = true;
                }
            }
        }
        let judge = |name: &str, file: FileReading<'_>, frames: &[Summary]| {
            let waiting = every_zone || named.contains(name);
            self.scan_judge(name, file, frames, running.as_ref(), waiting)
        };
        let mut scan = journaled_commands(
            &self.roots.state.path.join(crate::ZONES_DIR),
            wanted,
            &judge,
            &expected,
        );
        scan.unlisted |= ledger_unlisted;
        scan.marks_unknown = marks_unknown;
        scan
    }

    /// The reason that the scan of zone `name` is incomplete, or `None`, from what its
    /// file holds, the running generation, if there is one, and whether a waiting command names
    /// the zone. The scan is incomplete where the current journal is lost, or where its header is
    /// cut short and the ledger records it in place. A zone with no anchor has two more reasons.
    /// Its file holds a journal, and a pair that counts for that journal is past its end. Or the
    /// zone is listed, and its last recorded journal is in place, has no link out, and is missing.
    /// A listed zone with no anchor and a header cut short is incomplete too, because the replay
    /// stops it.
    fn scan_judge(
        &self,
        name: &str,
        file: FileReading<'_>,
        frames: &[Summary],
        running: Option<&(Revision, crate::generation::ConfigGeneration)>,
        waiting: bool,
    ) -> Option<String> {
        let marks = running.and_then(|(_, generation)| {
            generation.journals.iter().find(|marks| marks.zone == name)
        });
        let listed = running
            .is_some_and(|(_, generation)| generation.unmarked.iter().any(|zone| zone == name));
        let header = match file {
            FileReading::Holds { header, .. } => Some(header),
            FileReading::Missing | FileReading::HeaderCutShort => None,
        };
        // A name that is no zone id has no journal in the ledger, and so no anchor. Without a
        // running generation, no journal was made under it.
        let anchored = match (ZoneId::new(name), running) {
            (Ok(id), Some((revision, _))) => {
                match self.chain_of_zone(&id, *revision, marks, listed, header) {
                    Ok(anchored) => anchored.map(|anchored| (id, anchored)),
                    Err(error) => {
                        return Some(format!(
                            "the ledger cannot give the chain of the zone: {error}"
                        ));
                    }
                }
            }
            _ => None,
        };
        if let Some((id, (chain, journals))) = anchored {
            // The file by the rule of the start: its base against the base of the ledger, the marks
            // of the revision and the floor. A file that the start stops leaves the command
            // waiting. Review found a raised file read by its end alone.
            if let Some(header) = header
                && header.id.octets() == chain.current()
            {
                let row = journals
                    .iter()
                    .find(|journal| journal.journal == chain.current())
                    .map(|journal| (journal.row.base, journal.row.base_checksum));
                if let Some(reason) = unheld_by_file(&chain, row, header, marks, frame_in(frames)) {
                    return Some(reason);
                }
            }
            let pairs = match self.known_pairs(&id, &chain, &journals, marks) {
                Ok(pairs) => pairs,
                Err(error) => {
                    return Some(format!(
                        "the ledger cannot say where the journal ends: {error}"
                    ));
                }
            };
            let in_place = journals
                .iter()
                .any(|journal| journal.journal == chain.current() && journal.row.in_place);
            let known = Known { in_place, waiting };
            if let Some(reason) = lost(&chain, file, pairs, known) {
                return Some(format!("the journal is lost: {reason}"));
            }
            return (file == FileReading::HeaderCutShort && in_place).then(|| {
                "the header of the journal is cut short, and the ledger records the journal in \
                 place"
                    .to_string()
            });
        }
        match file {
            // The journal that the file holds anchors the chain, so a pair counts where it names
            // that journal, or a journal that it replaces through cuts. The point of the
            // cut that made it is a pair that `lost` reads, and it covers every pair of a replaced
            // journal, which counts only at or below that point. So the pairs to give are those of
            // the journal itself.
            FileReading::Holds { header, .. } => {
                let journals = match self.control.journals_of(name, &named_by(Some(header))) {
                    Ok(journals) => journals,
                    Err(error) => {
                        return Some(format!(
                            "the ledger cannot give the journals of the zone: {error}"
                        ));
                    }
                };
                let own = crate::generation::JournalMark {
                    journal: header.id.octets(),
                    sequence: header.base,
                    checksum: header.base_checksum,
                };
                // The base of the file against the base of the ledger, as with an anchor.
                let row = journals
                    .iter()
                    .find(|journal| journal.journal == own.journal)
                    .map(|journal| (journal.row.base, journal.row.base_checksum));
                if let Some(reason) = broken_base(row, header) {
                    return Some(reason);
                }
                // A marked standing takes its anchor from the mark alone, so the revision does
                // not count here.
                let revision = running.map_or(Revision::new(0), |(revision, _)| *revision);
                // A link out of the journal that the file holds does not count for a zone with no
                // anchor, so the file's journal stays the current one.
                let ledger: Vec<_> = recorded(&journals)
                    .into_iter()
                    .map(|mut row| {
                        if row.replaces.is_some_and(|(from, _)| from == own.journal) {
                            row.replaces = None;
                        }
                        row
                    })
                    .collect();
                let chain = chain(
                    name,
                    revision,
                    &Standing::Marked(own),
                    &ledger,
                    Some(header),
                )?;
                let pairs = match self.control.highest_sequence(own.journal) {
                    Ok(highest) => highest.map(|highest| (own.journal, highest)),
                    Err(error) => {
                        return Some(format!(
                            "the ledger cannot say where the journal ends: {error}"
                        ));
                    }
                };
                let known = Known {
                    in_place: false,
                    waiting: false,
                };
                lost(&chain, file, pairs, known)
                    .map(|reason| format!("the journal is behind what the ledger knows: {reason}"))
            }
            FileReading::Missing if listed => match self.control.journals_of(name, &[]) {
                Ok(journals) => {
                    let linked_out = |id: [u8; 16]| {
                        journals
                            .iter()
                            .any(|journal| journal.replaces.is_some_and(|(from, _)| from == id))
                    };
                    journals
                        .iter()
                        .rfind(|journal| journal.row.zone.as_deref() == Some(name))
                        .filter(|last| last.row.in_place && !linked_out(last.journal))
                        .map(|_| {
                            "the revision lists the zone, and its last recorded journal is in \
                             place and missing"
                                .to_string()
                        })
                }
                Err(error) => Some(format!(
                    "the ledger cannot give the journals of the zone: {error}"
                )),
            },
            FileReading::Missing => None,
            FileReading::HeaderCutShort => listed.then(|| {
                "the header of the journal is cut short, and the revision lists the zone"
                    .to_string()
            }),
        }
    }
}

impl ZonesHandle<'_> {
    /// Apply the update that `command` carries, and answer with what it did.
    ///
    /// Under the lock of the applier, as every command is. The steps are these: the zone as it is
    /// published now, held to its journal; `Zone::update`; the checks across the zones of a set
    /// (`Zones::with_zone`) and across the files (`cross_file::check`); one transaction appended
    /// and synced; the new zones published; and the outcome recorded with the place of the
    /// transaction.
    ///
    /// `now` is the moment of the ledger, and of the serial too.
    ///
    /// The row of an update stays at least 7 days after it finishes, and then the prune of the
    /// ledger can delete it, so the same id is a new command after that. The query path
    /// draws 128 random bits for each new update, so no other command takes its id. A retry of
    /// the same update repeats its id, and the 7 days cover those repeats. A caller that passes an
    /// id of its own is outside that guarantee.
    pub fn submit_update(
        self,
        command: Command,
        now: UnixSeconds,
    ) -> Result<UpdateDone, UpdateFailed> {
        self.submit_update_while(command, now, Client::OF_THE_SERVER, &|| now)
    }

    /// [`ZonesHandle::submit_update`] for an update that a client waits for: `client.wanted` says
    /// whether it still does. It is asked once the lock of the applier is held and the try of what
    /// the zone owes ran (step 1 before step 2), before anything reads or writes for the update
    /// itself, and again just before the row. The try can settle the result of another command, or
    /// stop the zone, though the update is then abandoned. Where it says no, the update writes
    /// nothing and fails as [`UpdateFailed::Abandoned`], which nothing answers. So an update whose
    /// deadline passed while it waited for the lock leaves no row and no transaction, and its
    /// client got SERVFAIL for a change that did not happen. Those two are the points where it is
    /// decided. After them a deadline that passes can still give a late SERVFAIL for an update that
    /// applies.
    ///
    /// `now` is the moment that the ledger records, from when the update arrived. `serial_now`
    /// reads the clock for the serial, in seconds since 1970. It is read
    /// once, under the lock, after the row and before the update applies. So an update that waited
    /// for the lock gets the time it applied rather than the time it arrived: under `date`, the
    /// day after a midnight that passed while it waited. An update dropped before it never reads
    /// it.
    ///
    /// The row of the update stays at least 7 days, as [`ZonesHandle::submit_update`] says.
    pub fn submit_update_while(
        self,
        command: Command,
        now: UnixSeconds,
        client: Client<'_>,
        serial_now: &dyn Fn() -> UnixSeconds,
    ) -> Result<UpdateDone, UpdateFailed> {
        // The record of a challenge has an entry point of its own, and so has a change
        // of records through the API.
        if matches!(command.payload, Payload::AcmeRecord(_)) {
            return Err(UpdateFailed::failed(
                "the record of an ACME challenge goes through submit_acme_record",
            ));
        }
        if matches!(command.payload, Payload::RecordChange(_)) {
            return Err(UpdateFailed::failed(
                "a change of records through the API goes through submit_record_change",
            ));
        }
        if matches!(command.payload, Payload::RecordExpiry { .. }) {
            return Err(UpdateFailed::failed(
                "an expiry sweep goes through submit_record_expiry",
            ));
        }
        self.manager
            .submit_change(command, now.value(), client, &|| serial_now().value())
    }
}

/// Why a signed zone is unsettled while the result of an update is not known.
const UNCERTAIN: &str = "the server does not know the result of the last update or \
    freeze of the zone. It \
    tries again each minute. Until a try works, the zone takes no update and gets no new signature, \
    and the server takes no change of the configuration. Make sure that the disk is healthy";

impl ConfigManager {
    /// The journal change of an update or of the record of a challenge, which
    /// [`ZonesHandle::submit_update_while`] and [`ZonesHandle::submit_acme_record`] share.
    pub(in crate::command) fn submit_change(
        &self,
        command: Command,
        now: i64,
        client: Client<'_>,
        serial_now: &dyn Fn() -> i64,
    ) -> Result<UpdateDone, UpdateFailed> {
        let zone = match &command.payload {
            Payload::ZoneUpdate { zone, .. } => Some(zone.clone()),
            _ => None,
        };
        // From its commit on, the answer of the update says what became of the update itself. One that
        // needs a run commits before it, so it lands although its client left. The share in the doubt
        // stays here until the write takes it, and it ends before the place in `runs` does.
        let runs = InRuns::default();
        let committed = Cell::new(false);
        let early = Cell::new(None);
        let commit = || (client.commits)().inspect(|_| committed.set(true));
        let placed = || {
            if !committed.get() {
                early.set(commit());
            }
            committed.get()
        };
        let until = || Until {
            deadline: client.deadline.filter(|_| !committed.get()),
        };
        let waiter = Waiter {
            asker: match zone {
                Some(_) => Asker::Update,
                None => Asker::Command,
            },
            until: &until,
            placed: &placed,
        };
        let client = Client {
            wanted: &|| committed.get() || (client.wanted)(),
            commits: &|| early.take().or_else(commit),
            deadline: client.deadline,
        };
        let time = FirstTime::default();
        let serial_now = || time.or(serial_now);
        let answer = |failed, was_in_doubt| match &zone {
            Some(zone) if !committed.get() => self.doubted(zone, failed, was_in_doubt),
            _ => failed,
        };
        // A refusal of the lock comes with no lock, so the doubt can end before the answer to it.
        let was_in_doubt = zone.as_ref().is_some_and(|zone| self.is_in_doubt(zone));
        let done = self.write_in_turns(waiter, &runs, |held, turn| {
            let applying = match self.hold_by(held, Purpose::Write) {
                Ok(applying) => applying,
                Err(shut) => return Err(answer(CommandError::from(shut).into(), was_in_doubt)),
            };
            // Asked under the lock, because the next turn can end a doubt.
            self.change_held((&applying, turn), &command, now, client, &serial_now)
                .map_err(|failed| answer(failed, false))
        });
        done.unwrap_or_else(|error| {
            let failed = match error {
                NotRun::NoPass(NoPass::Late) => UpdateFailed::Abandoned,
                NotRun::NoPass(NoPass::Stopping) => CommandError::Stopping.into(),
                error => UpdateFailed::failed(no_version(&error.to_string())),
            };
            Err(answer(failed, was_in_doubt))
        })
    }

    fn change_held(
        &self,
        (applying, turn): (&Applying<'_>, &Turn<'_>),
        command: &Command,
        now: i64,
        client: Client<'_>,
        serial_now: &dyn Fn() -> i64,
    ) -> Result<UpdateDone, UpdateFailed> {
        let wanted = client.wanted;
        // A zone that owes the result of a change of records tries it first, right after the
        // lock and before `wanted`, any read and any row, and takes no change of its journal
        // where it stays owed.
        let (tried, acme) = match &command.payload {
            Payload::ZoneUpdate { zone, .. } => (Some(zone), false),
            Payload::AcmeRecord(record) => (Some(record.zone()), true),
            _ => (None, false),
        };
        if let Some(zone) = tried {
            self.update_barrier(applying, zone, acme)?;
        }
        if !wanted() {
            return Err(UpdateFailed::Abandoned);
        }
        let (id, writer) = match &command.payload {
            Payload::ZoneUpdate {
                zone,
                update,
                sender,
                transport,
            } => (zone, Writer::Client(update, sender, *transport)),
            Payload::AcmeRecord(record) => {
                // Under the lock, before every path that answers from an existing row: an id of
                // the record of a challenge names one record, so a row of it with another entry,
                // or with none, is another command, for good.
                if let Some(reason) = super::acme::taken(record, &command.id, &self.control)
                    .map_err(CommandError::from)?
                {
                    return Err(UpdateFailed::refused(Rcode::REFUSED, reason));
                }
                // A removal of an add that the ledger holds without its outcome yet waits for it,
                // with no row: the recovery of a start can still find its transaction.
                if let Some(reason) =
                    super::acme::unsettled_add(record, &self.control).map_err(CommandError::from)?
                {
                    return Err(UpdateFailed::Unsettled { reason });
                }
                (record.zone(), Writer::Acme(record))
            }
            // Its writer comes with `submit_record_change`, and neither
            // `submit_update` nor `submit_acme_record` takes it.
            Payload::RecordChange(_) => {
                return Err(UpdateFailed::failed(
                    "a change of records through the API goes through submit_record_change",
                ));
            }
            _ => {
                return Err(UpdateFailed::failed(
                    "submit_update takes a ZoneUpdate and no other payload",
                ));
            }
        };
        let summary = summarize(&command.payload);
        // A zone turned off answers no name, and the query path sends it no update. A new one that
        // arrives all the same is refused before anything reads or writes for it: no remake of its
        // journal, no read of the held zones and no row.
        // Review found the remake running first. An update sent again gets the answer of its row
        // first, as anywhere, because the change it reports happened or failed already. Review
        // found such an update refused.
        if let Some(published) = self.live.as_ref().map(|live| live.snapshot())
            && published
                .zones
                .iter()
                .any(|zone| zone.origin() == Origin::Operator && zone.id() == id && !zone.enabled())
        {
            if let Some(recorded) = self.control.get(&command.id).map_err(CommandError::from)? {
                return answer_of_recorded(recorded, &summary, command);
            }
            let reason = format!("zone {id} is turned off, and takes no update");
            return Err(match writer {
                Writer::Client(update, sender, _) => UpdateFailed::refused(
                    unserved_rcode(
                        &published.zones,
                        update,
                        sender,
                        published.server.zone_defaults().query_from(),
                    ),
                    reason,
                ),
                Writer::Acme(_) => UpdateFailed::Waits { reason },
            });
        }
        // A missing journal that is not lost is made again before the row, so a remake
        // that fails writes no row.
        self.remake_missing(applying, Writing::Command(command), id)?;
        // A held zone whose journal cannot be read fails the update before its row too, so the
        // same identifier can be sent again.
        let held = self.held_replays(applying, Writing::Command(command), id)?;
        // Asked again before the row, which costs nothing yet: the two steps above can take long
        // where they read journals. Past this point a late SERVFAIL can still come for an update
        // that applies.
        if !wanted() {
            return Err(UpdateFailed::Abandoned);
        }
        let has_row = Cell::new(false);
        let record = || match writer {
            Writer::Client(..) => self.control.record_without_revision(
                &command.id,
                &command.origin,
                &command.acting,
                &summary,
                &[id.as_str()],
                UnixSeconds::new(now),
            ),
            Writer::Acme(record) => self.control.record_acme(
                &command.id,
                &command.origin,
                &command.acting,
                &summary,
                &record.entry(),
                &record.txt(),
                UnixSeconds::new(now),
            ),
        };
        let begins = || {
            if !has_row.get() && !matches!(record()?, Outcome::Recorded(())) {
                return Err(StoreError::Failed {
                    operation: "recording an update",
                    problem: format!("command {} has a row already", command.id),
                });
            }
            has_row.set(true);
            Ok(())
        };
        // The row of a signed zone comes right before its frame, so a turn that asks for a run leaves
        // none.
        let earlier = match self.signing_bar(id) {
            Some(_) => self.control.get(&command.id).map_err(CommandError::from)?,
            None => match record().map_err(CommandError::from)? {
                Outcome::Recorded(()) => {
                    has_row.set(true);
                    None
                }
                Outcome::AlreadyRecorded(recorded) => Some(recorded),
            },
        };
        if let Some(recorded) = earlier {
            return answer_of_recorded(recorded, &summary, command);
        }

        let outcome = self.apply_update(
            (applying, turn),
            (command, &begins),
            id,
            writer,
            (held, client),
            (now, serial_now),
        );
        if let Err(
            failure @ (UpdateFailed::Refused { .. }
            | UpdateFailed::Frozen { .. }
            | UpdateFailed::Failed { .. }
            | UpdateFailed::Waits { .. }),
        ) = &outcome
            && !turn.asks()
        {
            begins().map_err(CommandError::from)?;
            // Each of these comes before the append, so the command wrote nothing. An add of a
            // challenge lets itself go. A removal refused for good lets the add that it names go, where
            // the ledger holds that add for the same record.
            let problem = failure.problem();
            let end = match writer {
                Writer::Acme(record)
                    if matches!(failure, UpdateFailed::Refused { .. })
                        && matches!(record.change(), super::acme::AcmeChange::Remove { .. }) =>
                {
                    CommandEnd::Releases(problem)
                }
                _ => CommandEnd::Failed(problem),
            };
            (applying.locked().give_end(id, &command.id, end, now)).map_err(CommandError::from)?;
        }
        outcome
    }

    /// The set of `published` with `zone` in place of its zone, checked across zones and across
    /// files, with the held zones of `held` ([`ConfigManager::set_with_held`]). A change of records
    /// makes no generation, so nothing else runs these checks for it. A refusal of any of them is
    /// [`UpdateFailed::Refused`].
    pub(in crate::command) fn set_with(
        &self,
        published: &Snapshot,
        held: Held,
        zone: zone::Zone,
    ) -> Result<zone::Zones, UpdateFailed> {
        self.set_with_held(published, held, zone)
            .map_err(|refused| UpdateFailed::refused(Rcode::REFUSED, refused.to_string()))
    }

    /// Steps 3 to 5 of an update. `begins` writes the row of the command where it has none yet. `held` is what
    /// [`ConfigManager::held_replays`] read before the row.
    fn apply_update(
        &self,
        (applying, turn): (&Applying<'_>, &Turn<'_>),
        (command, begins): (&Command, &dyn Fn() -> Result<(), StoreError>),
        id: &ZoneId,
        writer: Writer<'_>,
        (held, client): (Held, Client<'_>),
        (now, serial_now): (i64, &dyn Fn() -> i64),
    ) -> Result<UpdateDone, UpdateFailed> {
        let Some(live) = &self.live else {
            return Err(UpdateFailed::failed(
                "no configuration is published, so there is no zone to update",
            ));
        };
        // The time of the serial, read under the lock, and not the moment the update arrived.
        let serial_at = serial_now();
        let at = u64::try_from(serial_at)
            .ok()
            .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .ok_or_else(|| {
                UpdateFailed::failed(format!("the clock reads {serial_at}, before 1970"))
            })?;
        let published = live.snapshot();
        // Before the start publishes, nothing is served, which is no reason to tell the client
        // that this server does not hold the zone.
        if published.revision == settings::live::Live::NOTHING_PUBLISHED {
            return Err(UpdateFailed::failed(
                "no configuration is published yet, so there is no zone to update",
            ));
        }
        let Some(before) = published
            .zones
            .iter()
            .find(|held| held.origin() == Origin::Operator && held.id() == id)
        else {
            let rcode = match writer {
                Writer::Client(update, sender, _) => unserved_rcode(
                    &published.zones,
                    update,
                    sender,
                    published.server.zone_defaults().query_from(),
                ),
                Writer::Acme(_) => Rcode::REFUSED,
            };
            return Err(UpdateFailed::refused(
                rcode,
                format!("zone {id} is not one this server holds"),
            ));
        };
        let built;
        let update = match writer {
            Writer::Client(update, ..) => update,
            Writer::Acme(record) => {
                built = record
                    .update(before.apex())
                    .map_err(|reason| UpdateFailed::refused(Rcode::REFUSED, reason))?;
                &built
            }
        };
        // The policy again, under the lock, on the zone served now: a generation can narrow or
        // remove a rule while the update waits in the queue. Before the stop, in the order of the
        // query path, so a refusal stays the refusal it is for the zone served. The record of a
        // challenge takes the check of its placement or of its add instead.
        let refusal = match writer {
            Writer::Client(_, sender, transport) => policy_refusal(
                applying,
                before,
                update,
                (sender, transport),
                published.server.zone_defaults().query_from(),
            ),
            Writer::Acme(record) => super::acme::refusal(record, before, &published, &self.control)
                .map_err(CommandError::from)?,
        };
        if let Some(reason) = refusal {
            return Err(UpdateFailed::refused(Rcode::REFUSED, reason));
        }
        // A stopped zone takes no update, whatever its journal looks like now: its files are known
        // to be behind its journal. Review found an update accepted onto the files of a stopped
        // zone once its journal was moved aside.
        if let Some(reason) = before.stopped() {
            let reason =
                format!("zone {id} is stopped, and takes no update in this process: {reason}");
            return Err(match writer {
                Writer::Client(..) => UpdateFailed::failed(reason),
                Writer::Acme(_) => UpdateFailed::Waits { reason },
            });
        }
        // A frozen zone takes no change that does not come from its files, so an edit by hand
        // waits for its thaw.
        if let Some(frozen) = before.frozen() {
            let reason = format!(
                "zone {id} is frozen since the freeze at serial {}, and takes no update until its \
                 thaw",
                frozen.serial
            );
            // The record of a challenge fails its order with this reason, so it names the way out.
            return Err(match writer {
                Writer::Client(..) => UpdateFailed::Frozen { reason },
                Writer::Acme(_) => UpdateFailed::Waits {
                    reason: format!(
                        "{reason}. Thaw it with tadoru zone thaw {id}, and the next order puts \
                         the record in"
                    ),
                },
            });
        }
        // After the stop, so a zone that a generation stopped says why.
        if matches!(self.head(id), Some(Head::Unsettled { .. })) {
            return Err(UpdateFailed::failed(format!(
                "an append to the journal of zone {id}, the publish after it, or the replay of \
                 the start did not settle, and the zone takes no further update in this process"
            )));
        }

        // The zone served must hold every transaction of its journal before anything is decided
        // against it, a change that is no change and a prerequisite that fails included. Review
        // found a deletion answered `Unchanged` against a zone that lacked the add it deleted.
        // `remake_missing` finished what an earlier writer left, before the row.
        let bound = self.bound(id, published.revision.value())?;
        // The zone serves its journal now, so the reason of the start or of a remake to keep it at
        // its files is over, whether or not the update changes anything. Taken to change only
        // where it names the zone, so an update refused below builds no view (`command/view.rs`).
        let mut at_files = self
            .at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if at_files.contains_key(id) {
            at_files.remove(id);
        }
        drop(at_files);

        // The serial moves by the scheme of the zone's `zone.toml`, and else by `[zones]` of the
        // active generation, read per update, so a generation that changes
        // either counts from the next update on. The replay reads the serials that each
        // transaction recorded, and never a scheme.
        let scheme = before
            .overrides()
            .serial()
            .unwrap_or_else(|| published.server.zone_defaults().serial());
        let applied = before
            .update(update, scheme, at)
            .map_err(UpdateFailed::from_update)?;
        if applied.change.is_empty() {
            begins().map_err(CommandError::from)?;
            let ended = (applying.locked()).give_end(id, &command.id, CommandEnd::Unchanged, now);
            ended.map_err(CommandError::from)?;
            return Ok(UpdateDone::Unchanged);
        }
        // Where the process holds the serial witness, the serial counts from the row of the apex,
        // and an SOA that the update sends is judged too. Before the room and
        // the checks, so both count the serial that the zone serves. The row of a signed zone counts
        // the serial of its versions, so the serial of its records moves by the scheme alone.
        let is_signed = applying.locked().is_signed(before);
        let (applied, written) = match is_signed {
            true => (applied, witness::Written::Unjudged),
            false => applying
                .locked()
                .judge_writer(before, applied, scheme, (serial_at, now))
                .map_err(UpdateFailed::failed)?,
        };
        let serial_before = before.soa().serial;
        let serial_after = applied.zone.soa().serial;

        // The room of the checkpoint, before the checks across files, which cost more: a change
        // that grows the zone past one master file, or the set past a whole configuration once
        // each zone with updates is checkpointed, is refused.
        let (carried, no_room) = applying.locked().room_after(
            id,
            (before, &applied.zone),
            &applied.change,
            &published,
        )?;
        match no_room {
            None => {}
            Some(room::NoRoom::File(reason)) => {
                return Err(UpdateFailed::refused(Rcode::REFUSED, reason));
            }
            // A full set waits for the checkpoints of the zones with updates, which each free the
            // room past its file, so they are noted due for room, which the tick checkpoints
            // whatever their limits say. An update is refused, and the record of a challenge is
            // tried again.
            Some(room::NoRoom::Set { reason, due }) => {
                let now = std::time::Instant::now();
                for (zone, place) in due {
                    self.note_room(&zone, place, now);
                }
                return Err(match writer {
                    Writer::Client(..) => UpdateFailed::refused(Rcode::REFUSED, reason),
                    Writer::Acme(_) => UpdateFailed::Waits {
                        reason: format!(
                            "{reason}. Once there is room, the next order puts the record in"
                        ),
                    },
                });
            }
        }

        if is_signed {
            let write = SignedWrite {
                command: &command.id,
                digest: journal_digest(command),
                ends: &|_| Some(Ends::Command(command.id.clone())),
                // A ledger that takes no row says so once more where this one fails.
                begin: &|_| begins().is_ok(),
                through: None,
                published: &published,
                before,
                source: applied.zone,
                change: applied.change,
                scheme,
                asked: before.asked_serial(update).map(|asked| (asked, at)),
                journal: bound,
                held,
                carried,
                now,
            };
            let wrote = applying.locked().write_signed(live, turn, write, client);
            return match (wrote, writer) {
                (Ok(_), _) => Ok(UpdateDone::Applied),
                // The record of a challenge is tried again, as where the files have no room.
                (Err(NotWritten::Full(reason)), Writer::Acme(_)) => {
                    Err(UpdateFailed::Waits { reason })
                }
                // No later try of it fits.
                (Err(NotWritten::Large(reason)), Writer::Acme(_)) => {
                    Err(UpdateFailed::refused(Rcode::REFUSED, reason))
                }
                (Err(why), _) => Err(why.into()),
            };
        }

        // A zone whose policy does not count yet has its row to write too.
        begins().map_err(CommandError::from)?;
        let zones = self.set_with(&published, held, applied.zone)?;
        // The list of each zone, decided against the zones that serve now, before anything of the
        // update is written.
        let publish = witness::lists::PublishedAs::Journal {
            id,
            base: before,
            change: &applied.change,
        };
        let (zones, emptied) = applying.locked().listed(zones, publish);

        let mut journal = match bound {
            Bound::Journal(journal) => journal,
            Bound::None => self.made_journal(id, published.revision.value())?,
        };
        // The row of the witness is the last write before the append. A
        // failed row refuses the update, and nothing else is written for it.
        if let witness::Written::Row { row, .. } = &written {
            applying.locked().write_writer_row(id, row).map_err(|error| {
                UpdateFailed::failed(format!(
                    "the serial witness of zone {id} could not be written, so the update is not \
                     in the zone, and the zone keeps serial {serial_before}: {error}"
                ))
            })?;
        }
        // A crash leaves the command at `received`, which the recovery of the next start settles.
        if witness::hooks::writer_crashes_after(witness::writer::WriterCrash::Row) {
            return Err(UpdateFailed::Abandoned);
        }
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
                Err(Append::Io { reason, .. }) => {
                    self.set_head(id, Head::Unsettled { known: held });
                    return Err(UpdateFailed::Unsettled { reason });
                }
                Err(Append::Refused(reason)) => return Err(UpdateFailed::failed(reason)),
            };
        if witness::hooks::writer_crashes_after(witness::writer::WriterCrash::Append) {
            return Err(UpdateFailed::Abandoned);
        }

        applying.locked().serve_append(
            live,
            id,
            zones,
            (&journal, published.revision.value()),
            (place, history),
            carried,
            None,
        );
        // The lists that started empty, now that the zones that hold them serve.
        emptied.log(applying.locked());
        if let witness::Written::Row {
            moved: Some(moved), ..
        } = &written
        {
            witness::log_moved(id, moved, serial_after);
        }
        // The transaction is synced and the zone is published, so the update is made. It answers
        // NOERROR, as RFC 2136 asks of a change that happened, only where the ledger witnesses
        // that an answer depended on it: the outcome with its place, or else the place alone as
        // the highest sequence of the journal. Without a witness, a power cut that loses the tail
        // would let the next start cut the transaction as a torn append, and an answered update
        // would be gone. So that one case answers SERVFAIL for a change that is on disk and
        // served. Review found NOERROR answered with no witness.
        let finished = || {
            self.control.finish_in_journals(
                &command.id,
                CommandState::Activated,
                None,
                UnixSeconds::new(now),
                &[place],
            )
        };
        if let Err(error) = finished().or_else(|_| finished()) {
            if let Err(witness) = self.control.record_highest(place) {
                tracing::error!(
                    command = %command.id,
                    zone = %id,
                    %error,
                    %witness,
                    "an update is applied and served, and the ledger holds no witness of it, so \
                     it answers SERVFAIL"
                );
                return Err(CommandError::from(error).into());
            }
            // The row stays at `received`. The recovery of the next start normally finishes it
            // from the journal by the command id. It can leave it waiting where the scan of the
            // zone is incomplete, refuse the start, or fail it where another command holds the
            // place.
            tracing::warn!(
                command = %command.id,
                zone = %id,
                %error,
                "an update is applied and served, and the ledger took its place alone, so the next \
                 start normally finishes its outcome"
            );
            // The removal of a challenge reads the row of its add, which waits at `received`.
            if let Writer::Acme(_) = writer {
                return Err(UpdateFailed::Unsettled {
                    reason: format!("the ledger took the place of command {} alone", command.id),
                });
            }
        }
        Ok(UpdateDone::Applied)
    }

    /// Each zone held in this process that the check of a generation reads with its replay, as it
    /// reads it ([`ConfigManager::replay_for_generation`]). A zone is held where this process
    /// holds it stopped, or where its head is `Unsettled`: the journal of such a zone can hold a
    /// transaction that the zone served lacks. The zone of the update is left out, because it
    /// takes no update while it is held.
    ///
    /// Each zone is built from its own files in the running revision, read as the manifest records
    /// them ([`ConfigManager::zone_files_in`]). A file of a held zone that is not as recorded, a
    /// file in its directory that the manifest does not name, and a link in place of `zones` or of
    /// its directory fail the update with SERVFAIL, before its row. Its journal is read as the next
    /// start reads it, and nothing is written. A zone with nothing to replay is at its files. A
    /// zone that the reading stops for its journal counts by its name, as the check of a
    /// generation reads it. Nothing is read where no zone is held, where the ledger holds a row of
    /// the command of `writing`, whose outcome answers it, or where `apply_update` refuses the
    /// update before its check. A read that says nothing of a journal fails the update with
    /// SERVFAIL, before its row.
    pub(in crate::command) fn held_replays(
        &self,
        applying: &Applying<'_>,
        writing: Writing<'_>,
        updated: &ZoneId,
    ) -> Result<Held, UpdateFailed> {
        let Some(live) = &self.live else {
            return Ok(Held::default());
        };
        let published = live.snapshot();
        // An update that `apply_update` refuses before its check reads nothing, so it gets its own
        // answer: a zone this server does not hold, an update that its policy refuses, and a zone
        // that is itself held.
        let Some(served) = published
            .zones
            .iter()
            .find(|zone| zone.origin() == Origin::Operator && zone.id() == updated)
        else {
            return Ok(Held::default());
        };
        // A load does not lift the stop of a secondary over a trace of a journal under its id, which
        // holds until that journal is gone: the zone stays stopped, as the start and each
        // generation stop it, and does not turn from stopped to served and back.
        if matches!(writing, Writing::Load)
            && served.stopped().is_some()
            && let Some(kind) = Journalless::in_snapshot(&published, updated)
            && let Some(trace) = self.journal_trace(updated)
        {
            let reason = super::super::secondaries::journalless_with_journal(kind, updated, &trace);
            return Err(UpdateFailed::failed(format!(
                "zone {updated} is stopped: {reason}"
            )));
        }
        // The stop of a zone that waits for its `SerialMove` is the move's own.
        // A load serves a zone that a stop of its copy holds, such as `unloaded` or `expired`.
        let own = matches!(writing, Writing::Load)
            || (matches!(writing, Writing::SerialMove)
                && served.stopped().is_some()
                && self.witness_wait_of(updated).as_deref() == served.stopped());
        if writing.refused(
            applying,
            served,
            published.server.zone_defaults().query_from(),
        ) || (served.stopped().is_some() && !own)
            || served.frozen().is_some()
            || (!served.enabled() && !matches!(writing, Writing::Load))
            || matches!(self.head(updated), Some(Head::Unsettled { .. }))
        {
            return Ok(Held::default());
        }
        self.held_of(applying, writing, &published, Some(updated))
    }

    /// The held zones of `published`, the revision in force, but `except`, read as
    /// [`ConfigManager::held_replays`] reads them, with no gate on a zone that the set serves:
    /// the load of a copy of the root, which is in no set, counts its records beside them.
    pub(in crate::command) fn held_replays_of_root(
        &self,
        applying: &Applying<'_>,
    ) -> Result<Held, UpdateFailed> {
        let Some(live) = &self.live else {
            return Ok(Held::default());
        };
        self.held_of(applying, Writing::Load, &live.snapshot(), None)
    }

    /// The held zones of `published` but `except`, each read as the next generation reads it.
    fn held_of(
        &self,
        applying: &Applying<'_>,
        writing: Writing<'_>,
        published: &Snapshot,
        except: Option<&ZoneId>,
    ) -> Result<Held, UpdateFailed> {
        let revision = published.revision;
        let mut held: std::collections::BTreeSet<ZoneId> = applying
            .locked()
            .zone_book()
            .stopped_ids()
            .into_iter()
            .collect();
        held.extend(
            self.heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|(_, head)| matches!(head, Head::Unsettled { .. }))
                .map(|(id, _)| id.clone()),
        );
        if let Some(except) = except {
            held.remove(except);
        }
        // The journal of such a zone can have the update that the zone does not serve yet, so its
        // version counts, and nothing reads that journal.
        let waiting = applying.locked().unsettled().waiting_but(except);
        let mut out = Held::default();
        for version in waiting {
            held.remove(version.id());
            out.replays.push(zone::Zone::clone(&version));
        }
        if held.is_empty() || revision == settings::live::Live::NOTHING_PUBLISHED {
            return Ok(out);
        }
        let failed = |error: &dyn std::fmt::Display| UpdateFailed::failed(error.to_string());
        // A ledger that cannot be read does not skip the read: the insert of the row can still
        // work after it, and the update would then land without the held zones.
        match writing.recorded(&self.control) {
            Ok(true) => return Ok(Held::default()),
            Ok(false) => {}
            Err(error) => return Err(failed(&error)),
        }
        let record = self.recorded_generation(revision).map_err(|e| failed(&e))?;
        let record = record.ok_or_else(|| failed(&format!("revision {revision} has no record")))?;
        let directory = self.generations.directory(revision);
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        for id in held {
            // The files of this zone alone, as recorded: the whole running set held up to
            // `MAX_TOTAL_BYTES` for each update, and built a zone from a damaged file. A file that
            // is not as recorded fails the update with SERVFAIL, before its row.
            let files = self.zone_files_in(&record, &id).map_err(|e| failed(&e))?;
            // A catalog zone keeps no journal, and no file of it holds its records: the update
            // builds it as the next start does, and stops it where the start stops it, over a
            // trace of a journal under its id.
            if settings::zones::catalogs_in_set(&directory, &files)
                .is_ok_and(|ids| ids.contains(&id))
                && let Some(trace) = self.journal_trace(&id)
            {
                let reason = super::super::secondaries::catalog_with_journal(&id, &trace);
                out.stops.push((id, Arc::from(reason.as_str())));
                continue;
            }
            // A secondary keeps no journal either: over a trace of a journal under its id it stops
            // as the start stops it, and nothing of that place is read.
            if Journalless::in_snapshot(published, &id) == Some(Journalless::Secondary)
                && let Some(trace) = self.journal_trace(&id)
            {
                let reason = super::super::secondaries::journalless_with_journal(
                    Journalless::Secondary,
                    &id,
                    &trace,
                );
                out.stops.push((id, Arc::from(reason.as_str())));
                continue;
            }
            let catalogs = settings::zones::Catalogs::of(published.server.zone_defaults());
            let rows = self.rows();
            let catalogs = catalogs.with_rows(&rows);
            if let Some(built) = settings::zones::catalog_in_set(&directory, &files, &id, &catalogs)
                .map_err(|e| failed(&e.logged()))?
            {
                out.replays.push(built);
                continue;
            }
            let at_files = settings::zones::zone_of(&directory, &files, &id)
                .map_err(|e| failed(&e.logged()))?;
            let Some(at_files) = at_files else {
                continue;
            };
            let reading = self.replay_one(
                &zones_dir,
                &at_files,
                ZoneRecord::in_generation(&record, &id),
                revision.value(),
                ReadFor::Generation,
            );
            match reading {
                Ok(one) => out
                    .replays
                    .push(one.replayed.map_or(at_files, |(zone, _)| zone)),
                Err(Stop::Failed(reason)) => {
                    let again = match writing {
                        Writing::Load => "The next try reads it again",
                        _ => "The update can be submitted again",
                    };
                    return Err(UpdateFailed::failed(format!(
                        "the journal of zone {id} cannot be read: {reason}. {again}"
                    )));
                }
                Err(Stop::Journal(reason) | Stop::Unread(reason) | Stop::Differs(reason)) => {
                    out.stops.push((id, Arc::from(reason.as_str())));
                }
            }
        }
        Ok(out)
    }

    /// Zone `id` as the files of revision `revision` and its journal give it now, read as the held
    /// zones of an update are read, and nothing written: the candidate of a `SerialMove` whose wait
    /// is older than the head or the revision of the zone. The reason where the files or the
    /// journal do not read, or the journal stops the zone.
    pub(in crate::command) fn zone_as_read(
        &self,
        id: &ZoneId,
        revision: u64,
    ) -> Result<zone::Zone, String> {
        let record = self
            .recorded_generation(Revision::new(revision))
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("revision {revision} has no record"))?;
        let directory = self.generations.directory(Revision::new(revision));
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let files = self
            .zone_files_in(&record, id)
            .map_err(|error| error.to_string())?;
        // The summary of a refusal, as a stop of the zone logs it, which quotes no value.
        let at_files = settings::zones::zone_of(&directory, &files, id)
            .map_err(|error| error.logged().to_string())?
            .ok_or_else(|| format!("revision {revision} holds no zone {id}"))?;
        match self.replay_one(
            &zones_dir,
            &at_files,
            ZoneRecord::in_generation(&record, id),
            revision,
            ReadFor::Generation,
        ) {
            Ok(one) => Ok(one.replayed_zone().unwrap_or(at_files)),
            Err(
                Stop::Failed(reason)
                | Stop::Journal(reason)
                | Stop::Unread(reason)
                | Stop::Differs(reason),
            ) => Err(reason),
        }
    }

    /// The snapshot of the running revision with the journal of each zone replayed onto it, for
    /// the start. The start serves what the
    /// journal holds, and an update is answered once its transaction is there, so a zone without
    /// its journal would lose answered updates at every restart.
    ///
    /// Each operator's zone reads its journal after the base of its marks, or after the base of the
    /// header where the revision marks no journal, and replays the whole transactions past it
    /// together with [`zone::Zone::replay_all`], which builds the zone once and judges the run one
    /// by one on any refusal. A run that breaks a rule and mends it serves the mended zone where the
    /// whole run folds. History that no revision marked replays only where the ledger says
    /// the journal was made while this revision was served. An empty journal needs no
    /// such witness, but nothing must know a sequence of it past its base. A short last
    /// frame that nothing knows past is a torn append, and a header cut short in a zone that the
    /// revision neither marks nor lists is a torn create: the start cuts the one and moves the
    /// other aside, and logs a warning. Each zone stopped for its journal goes into the unchecked
    /// set by its name ([`zone::UncheckedZones::with_stopped`]), then the replayed zones together
    /// ([`zone::UncheckedZones::with_zones`]), and the rules of a set run once on the result
    /// ([`zone::UncheckedZones::check`]). The checks across the files run on that set too, with
    /// each stopped zone by its name ([`settings::cross_file::check_zones`]). Where no zone replays,
    /// the set at its files with its stops is checked the same way.
    /// [`ZonesHandle::replay_and_publish`] runs them again on the set it serves, whatever
    /// replayed. Where the set is refused, the zones go in one at a time, in passes, and then with
    /// one zone left out at a time. A replayed zone that a set does not keep counts as stopped.
    /// Each zone that no such set keeps is stopped. A zone is stopped too where its files are known
    /// to be behind its journal: the journal is damaged, lost while marked, behind a link to
    /// nothing, or against its marks, or it does not replay. A zone serves its files where nothing
    /// places them against its journal. [`Replayed::stopped`], [`Replayed::at_files`] and
    /// the log say why. [`ZonesHandle::replay_and_publish`] stops each zone of
    /// [`Replayed::stopped`].
    ///
    /// No head is set here. [`ZonesHandle::replay_and_publish`] publishes the snapshot, then
    /// sets the heads, so a head never claims a zone that is not served.
    fn replay_journals(
        &self,
        unserved: settings::Unserved,
        barred: &BTreeMap<ZoneId, Bar>,
    ) -> Result<(Snapshot, Replayed), CommandError> {
        let (snapshot, mut replayed) =
            self.replay_journals_with(unserved, ReadFor::Start, barred)?;
        let proofs = std::mem::take(&mut replayed.proofs);
        replayed.sources = proof::sources(proofs, &snapshot.zones);
        Ok((snapshot, replayed))
    }

    /// [`ConfigManager::replay_journals`] with the journals read by `reader`. The export of a
    /// zone at its head reads them as the check of a generation does, which writes nothing, and
    /// gets the set as the next start serves it, with its checks across the files.
    pub(in crate::command) fn replay_journals_as(
        &self,
        unserved: settings::Unserved,
        reader: ReadFor,
    ) -> Result<(Snapshot, Replayed), CommandError> {
        self.replay_journals_with(unserved, reader, &BTreeMap::new())
    }

    /// [`ConfigManager::replay_journals_as`], where the start proves what it read of the journal of
    /// each zone of `barred` ([`OneReplay::proven`]), and stops the zone where the disk does not
    /// take it. The ledger takes no base of its file, and a header cut short stays in its place. A
    /// zone that only the lost facts of the signing bar is read with no write at all.
    fn replay_journals_with(
        &self,
        unserved: settings::Unserved,
        reader: ReadFor,
        barred: &BTreeMap<ZoneId, Bar>,
    ) -> Result<(Snapshot, Replayed), CommandError> {
        let unserved = settings::live::reserved(self.live.as_deref(), unserved);
        let revision = unserved.revision;
        let record = self.recorded_generation(revision)?.ok_or_else(|| {
            CommandError::Invalid(settings::ConfigError::invalid(
                &self.roots.state.path,
                "generation",
                format!("revision {revision} has no record to replay its journals against"),
            ))
        })?;
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let mut replayed = Replayed::default();
        let mut zones_after = Vec::new();
        let mut heads = Vec::new();
        let operators: Vec<&zone::Zone> = unserved
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .collect();
        for served in operators {
            let id = served.id().clone();
            let recorded = ZoneRecord::in_generation(&record, &id);
            // A catalog zone and a secondary take no journal, so a journal of a primary under its
            // id stops it rather than replay onto the records that the server builds or copies.
            // The start reads no freeze state there, so the id is not read: a later turn of the
            // zone into a primary reads that journal for its doubt.
            if let Some(reason) = self.over_a_journal(&unserved, &id) {
                tracing::error!(zone = %id, %reason, "the zone is stopped");
                replayed.stopped.push((id, reason));
                continue;
            }
            if reader == ReadFor::Start {
                replayed.read.push(id.clone());
            }
            let reads = match (reader, barred.get(&id)) {
                (ReadFor::Start, Some(bar)) if bar.proves => ReadFor::Proof,
                (ReadFor::Start, Some(_)) => ReadFor::Generation,
                _ => reader,
            };
            let read = self
                .replay_one(&zones_dir, served, recorded, revision.value(), reads)
                .and_then(|mut one| {
                    if reads == ReadFor::Proof {
                        replayed.proofs.push((id.clone(), one.proven(self, &id)?));
                    }
                    Ok(one)
                });
            match read {
                Ok(one) => {
                    // A journal that is gone, or one that a cut or a remake made and did not read
                    // what it replaced. A command of the command line reads the doubt
                    // too, as `accept` and `raise` read the freeze state of a zone.
                    let doubt = self.doubt_of_reading(&id, one.gone, one.journal, reader);
                    if let Some(doubt) = doubt {
                        replayed.doubts.push((id.clone(), doubt));
                    }
                    if let Some(reason) = one.at_files {
                        tracing::warn!(
                            zone = %id,
                            reason = %reason,
                            "the zone serves its files, for the reason given"
                        );
                        replayed.at_files.push((id.clone(), reason.to_string()));
                    }
                    if let Some(cut) = one.cut {
                        tracing::warn!(zone = %id, cut, "the start cut the journal of the zone");
                        replayed.cut.push(id.clone());
                    }
                    if let Some((journal, last)) = one.torn {
                        replayed.torn.push((id.clone(), journal, last));
                    }
                    if let Some(repair) = one.repair {
                        replayed.repairs.push((id.clone(), repair));
                    }
                    if let Some(frozen) = one.frozen {
                        replayed.frozen.push((id.clone(), frozen));
                    }
                    if let Some(header) = one.raised {
                        replayed.raised.push((id.clone(), header));
                    }
                    if let Some((zone, head)) = one.replayed {
                        zones_after.push(zone);
                        heads.push((id, head, one.count));
                    }
                }
                Err(stop) => {
                    let reason = stop.to_string();
                    tracing::error!(zone = %id, %reason, "the zone is stopped");
                    // A thaw of the running generation that the start could not append holds the
                    // freeze state of the zone, thawed, so that stop alone is no doubt.
                    if !stop.is_thaw_not_appended() {
                        replayed.doubts.push((id.clone(), stop.doubt()));
                    }
                    replayed.stopped.push((id, reason));
                }
            }
        }
        // The set at its files, with each zone that the start stops by its name, where no replay
        // goes in: the rules of a set run on it too, and a set that breaks one refuses the start.
        let at_files = |stopped: &[(ZoneId, String)]| {
            let stops: Vec<(ZoneId, Arc<str>)> = stopped
                .iter()
                .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
                .collect();
            settings::zones::check(&self.roots.config.path, unserved.zones.with_stopped(&stops))
                .map_err(CommandError::Invalid)
        };
        if zones_after.is_empty() {
            let set = at_files(&replayed.stopped)?;
            return Ok((unserved.serve(Arc::new(set)), replayed));
        }
        // The set with every replayed zone, checked once. Where it is refused, the zones go in one
        // at a time, in order, each checked with the zones kept before it. The pass runs again over
        // the zones it refused until a pass keeps no zone, so a zone that needs a zone later in the
        // order is kept once that zone is. Then one zone can be left out (below), and it gets the
        // refusal of the whole set. Each other zone still refused is stopped, with the reason of
        // its last check. Review found one damaged journal sending every replayed zone to its
        // files, and then a zone refused for a state that the set never held.
        //
        // The checks across the files read each zone as the start serves it where the set is kept.
        // A zone stopped for its journal counts by its name alone. So does each replayed zone that
        // the set does not keep. Such a zone is stopped, and its files can lack a cut that a
        // forward needs.
        let journal_stops: Vec<(ZoneId, Arc<str>)> = replayed
            .stopped
            .iter()
            .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
            .collect();
        let replaying: Vec<ZoneId> = zones_after.iter().map(|zone| zone.id().clone()).collect();
        // The rules of a set and the checks across the files read one set. It holds each stopped
        // zone by its name, as the check of an update and of a generation read it. Review found
        // the rules reading the files of a stopped zone here, which refused a replay that an
        // update had passed.
        let checked = |zones: &[zone::Zone]| -> Result<zone::Zones, String> {
            let mut stops = journal_stops.clone();
            stops.extend(
                replaying
                    .iter()
                    .filter(|id| !zones.iter().any(|zone| zone.id() == *id))
                    .map(|id| (id.clone(), Arc::from("its replay is not kept"))),
            );
            let set = unserved
                .zones
                .with_stopped(&stops)
                .with_zones(zones.to_vec())
                .and_then(zone::UncheckedZones::check)
                .map_err(|error| {
                    format!("the replayed zones break a rule of a set of zones: {error}")
                })?;
            settings::cross_file::check_zones(
                &self.roots.config.path,
                Some(&unserved.node),
                &unserved.server,
                &set,
                &unserved.stubs,
            )
            .map_err(|error| {
                format!("the replayed zones break a check across the files: {error}")
            })?;
            Ok(set)
        };
        let (set, kept) = match checked(&zones_after) {
            Ok(set) => (Some(set), heads),
            Err(whole) => {
                let mut kept_zones: Vec<zone::Zone> = Vec::new();
                let mut kept = Vec::new();
                let mut set = None;
                let mut waiting: Vec<_> = zones_after
                    .into_iter()
                    .zip(heads)
                    .map(|(zone, head)| (zone, head, String::new()))
                    .collect();
                loop {
                    let before = waiting.len();
                    let mut refused = Vec::new();
                    for (zone, head, _) in waiting {
                        kept_zones.push(zone);
                        match checked(&kept_zones) {
                            Ok(with) => {
                                set = Some(with);
                                kept.push(head);
                            }
                            Err(reason) => {
                                // The zone pushed above.
                                if let Some(zone) = kept_zones.pop() {
                                    refused.push((zone, head, reason));
                                }
                            }
                        }
                    }
                    waiting = refused;
                    if waiting.is_empty() || waiting.len() == before {
                        break;
                    }
                }
                // Zones whose replays need each other pass together and never one at a time.
                // Where the passes stall, one waiting zone can still be the whole cause: the kept
                // zones with every waiting zone but that one are checked, and the first such set
                // that passes is kept. Review found two zones whose updates named each other's
                // hosts both serving their files because a third zone broke a check.
                if waiting.len() > 1 {
                    for out in 0..waiting.len() {
                        let mut with = kept_zones.clone();
                        with.extend(
                            waiting
                                .iter()
                                .enumerate()
                                .filter(|(at, _)| *at != out)
                                .map(|(_, (zone, _, _))| zone.clone()),
                        );
                        if let Ok(all) = checked(&with) {
                            set = Some(all);
                            // The set kept and the zone left out are the whole set, so the
                            // refusal of the whole set is the reason of the zone left out.
                            // Review found it keeping the reason of its last pass, a check
                            // against zones that the start does not serve.
                            let mut left = waiting.remove(out);
                            left.2 = whole.clone();
                            kept.extend(waiting.into_iter().map(|(_, head, _)| head));
                            waiting = vec![left];
                            break;
                        }
                    }
                }
                for (_, (id, _, _), reason) in waiting {
                    tracing::error!(zone = %id, %reason, "the zone is stopped");
                    replayed.stopped.push((id, reason));
                }
                (set, kept)
            }
        };
        let Some(set) = set else {
            let set = at_files(&replayed.stopped)?;
            return Ok((unserved.serve(Arc::new(set)), replayed));
        };
        for (id, head, count) in kept {
            replayed.replayed.push((id.clone(), count));
            replayed.heads.push((id, head));
        }
        Ok((unserved.serve(Arc::new(set)), replayed))
    }
}

impl crate::command::Locked<'_> {
    /// Replay the journal of each zone of `unserved` onto its files, for the check of a new
    /// generation, and give the snapshot that it serves. `marks` are the marks that the
    /// generation records. The write path publishes the snapshot, then settles what this gives
    /// ([`ConfigManager::settle_generation`]). The recovery of a staged generation checks with it,
    /// and drops what it gives, because the start publishes and settles.
    ///
    /// It reads each journal as the next start does, and writes nothing ([`ReadFor::Generation`]).
    /// The stops for a journal go into the unchecked set, then the replayed zones together, and
    /// then the rules of a set run once, on that set ([`zone::UncheckedZones::check`]). So a rule
    /// that the files break and a journal mends refuses nothing. The checks of the zones across
    /// the files then run on the set as the next start serves it, whatever replayed. A zone stopped for its
    /// journal counts by its name alone there. A refusal of either refuses the generation. A zone
    /// that the generation lists, or that has no anchor, stays at its files. A zone that this
    /// process holds stopped joins the set where it replays, and stays stopped. A zone that the
    /// start would stop for its journal is stopped too, as the start does. Where the
    /// generation marks and changes a zone that the reading stops, the generation is refused.
    pub(in crate::command) fn replay_for_generation(
        &self,
        unserved: settings::Unserved,
        marks: &crate::generation::Marks,
        changed: &dyn Fn(&ZoneId) -> bool,
        run: Run,
    ) -> Result<(Snapshot, GenerationReplay), Unreplayed> {
        let unserved = settings::live::reserved(self.live.as_deref(), unserved);
        let mut out = GenerationReplay::default();
        if let Some(alone) = hooks::updates::files_alone(&self.roots.config.path, &unserved) {
            return alone
                .map(|snapshot| (snapshot, out))
                .map_err(Unreplayed::Refused);
        }
        let invalid = |problem: String| {
            CommandError::Invalid(settings::ConfigError::invalid(
                &self.roots.config.path.join(crate::ZONES_DIR),
                "zones",
                problem,
            ))
        };
        let refused = |problem: String| Unreplayed::Refused(invalid(problem));
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let held_stopped: Vec<ZoneId> = self.zone_book().stopped_ids();
        let mut zones = Vec::new();
        // Each zone that the reading stops for its journal, held stopped or not.
        let mut journal_stops: Vec<(ZoneId, Arc<str>)> = Vec::new();
        for served in unserved.zones.iter() {
            let id = served.id();
            if served.origin() != Origin::Operator {
                continue;
            }
            let marked = marks.zones.iter().find(|marks| marks.zone == id.as_str());
            let refuses = marked.is_some() && changed(id);
            // A zone that this process holds stopped because its journal differs from what it wrote
            // refuses each generation that changes and marks it, with the reason of its stop. Its
            // head went unsettled with the stop, so the reading below no longer sees the
            // difference, and would take marks from octets that this process did not write. Review
            // found a later generation that took them.
            if refuses && let Some(reason) = self.stopped_for_difference(id) {
                return Err(refused(format!(
                    "zone {id} changes, and {}",
                    Stop::Differs(reason.to_string()).refusal()
                )));
            }
            // A catalog zone or a secondary over a trace of a journal under its id is stopped, as
            // the start stops it, and nothing of that place is read as its journal.
            let over = self.over_a_journal(&unserved, id);
            let reading = match &over {
                Some(reason) => Err(Stop::Journal(reason.clone())),
                None => self.replay_one(
                    &zones_dir,
                    served,
                    ZoneRecord::in_marks(marks, id),
                    unserved.revision.value(),
                    ReadFor::Generation,
                ),
            };
            // A zone under an id that this process has not read, such as one made again over a
            // kept journal, gets the doubt of its freeze state from this reading. An id
            // that the start read keeps its answer: only this process wrote its journal since.
            if over.is_none() && !self.freeze_state_read(id) {
                let doubt = match &reading {
                    Ok(one) => {
                        self.doubt_of_reading(id, one.gone, one.journal, ReadFor::Generation)
                    }
                    Err(stop) => Some(stop.doubt()),
                };
                out.fresh.push((id.clone(), doubt));
            }
            match reading {
                Ok(one) => {
                    if let Some(frozen) = one.frozen {
                        out.frozen.push((id.clone(), frozen));
                    }
                    match one.replayed {
                        Some((zone, head)) => {
                            if !held_stopped.contains(id) {
                                out.heads.push((id.clone(), head));
                            }
                            zones.push(zone);
                        }
                        None if !held_stopped.contains(id) => out.at_files.push(id.clone()),
                        None => {}
                    }
                }
                // A read that says nothing of the journal refuses the generation, whatever it
                // changes, and the zone served stays as it was.
                Err(Stop::Failed(reason)) => {
                    return Err(Unreplayed::Unread(invalid(format!(
                        "the journal of zone {id} cannot be read: {reason}. The change can be \
                         submitted again"
                    ))));
                }
                Err(Stop::Journal(reason) | Stop::Unread(reason)) if refuses => {
                    return Err(refused(format!(
                        "zone {id} changes, and the next start would stop it for its journal: \
                         {reason}"
                    )));
                }
                // The first generation that finds the difference and changes the zone stops it too,
                // under the lock, so the zone does not serve on while its journal holds octets that
                // this process did not write. A dry run gives the same refusal and stops nothing.
                Err(stop @ Stop::Differs(_)) if refuses => {
                    if matches!(run, Run::Save) {
                        self.stop_for_difference(id, &stop.to_string());
                    }
                    return Err(refused(format!(
                        "zone {id} changes, and {}",
                        stop.refusal()
                    )));
                }
                Err(stop @ (Stop::Journal(_) | Stop::Unread(_) | Stop::Differs(_))) => {
                    let reason: Arc<str> = Arc::from(stop.to_string().as_str());
                    if matches!(stop, Stop::Journal(_)) {
                        out.damaged.push(id.clone());
                    }
                    if matches!(stop, Stop::Differs(_)) {
                        out.differing.push((id.clone(), Arc::clone(&reason)));
                    }
                    // A dry run stops nothing, so it says what the next start does.
                    if !held_stopped.contains(id) {
                        match run {
                            Run::Save => {
                                tracing::error!(zone = %id, %reason, "the zone is stopped");
                            }
                            Run::Look | Run::Dry => tracing::info!(
                                zone = %id,
                                %reason,
                                "the next start would stop the zone for its journal"
                            ),
                        }
                        out.stopped.push((id.clone(), Arc::clone(&reason)));
                    }
                    journal_stops.push((id.clone(), reason));
                }
            }
        }
        // The rules of a set, once, on the set as the next start serves it: each zone stopped for
        // its journal by its name alone, each replay in place, and each other zone at its files.
        // The zones held stopped are in it with their replays, as the next start reads them, so a
        // set that it would refuse is refused here. A rollback and a restore list the zones that
        // they put back, so each of those is checked at its files.
        // And each copy of a secondary that the revision keeps (`command/copies/kept.rs`).
        out.copies = self.kept_copies(&unserved);
        // A zone whose journal this reading does not know can break a rule by its stop alone.
        let known = journal_stops.len() == out.damaged.len();
        let broken = |error: CommandError| match known {
            true => Unreplayed::Refused(error),
            false => Unreplayed::Unread(error),
        };
        let set = unserved
            .zones
            .with_stopped(&journal_stops)
            .with_shared_zones(out.copies.zones())
            .and_then(|set| set.with_zones(zones))
            .and_then(zone::UncheckedZones::check)
            .map_err(|error| {
                broken(invalid(format!(
                    "the zones as this generation serves them break a rule of a set of zones: \
                     {error}"
                )))
            })?;
        // The set holds each zone stopped for its journal already, those of `out.stopped`
        // included, so the snapshot publishes those stops.
        // Each zone whose journal ends in a freeze is published frozen, as the journal says. A
        // stopped zone stays thawed.
        let snapshot = unserved.serve(Arc::new(set.with_frozen(&out.frozen)));
        // The checks of the zones across the files, every time, on the set as the next start
        // serves it. A zone stopped for its journal counts by its name alone, a zone held stopped
        // whose journal replays counts with its replay, and a listed zone with its files.
        settings::cross_file::check_zones(
            &self.roots.config.path,
            Some(&snapshot.node),
            &snapshot.server,
            &snapshot.zones,
            &snapshot.stubs,
        )
        .map_err(|error| broken(error.into()))?;
        Ok((snapshot, out))
    }

    /// Settle what the check of a generation replayed, once the generation is published. Each
    /// replayed zone gets its head, so the next update finds the zone served holding its journal.
    /// A zone with a head `Unsettled` keeps it, as at the start
    /// ([`ConfigManager::settle_replayed`]).
    /// Each zone that the check stopped stays stopped, and a head `At` of it becomes `Unsettled`.
    pub(in crate::command) fn settle_generation(&self, replay: &GenerationReplay) {
        self.keep_renewed(&replay.copies);
        for (id, head) in &replay.heads {
            if !matches!(self.head(id), Some(Head::Unsettled { .. })) {
                self.set_head(id, *head);
            }
        }
        self.zone_book().stop_all_then(
            replay
                .stopped
                .iter()
                .map(|(id, reason)| (id.clone(), Arc::clone(reason))),
            |stopped| {
                self.zone_book()
                    .differing_extend(replay.differing.iter().cloned());
                // The freezes as the journals of this generation say, which every operator's zone
                // of it was read for, and no zone that this process holds stopped. The map is a
                // cache of them for the triggers.
                let mut frozen = self
                    .frozen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                frozen.clear();
                for (id, freeze) in &replay.frozen {
                    if !stopped.contains_key(id) {
                        frozen.insert(id.clone(), *freeze);
                    }
                }
                drop(frozen);
                self.frozen_read
                    .store(true, std::sync::atomic::Ordering::Release);
            },
        );
        for (id, _) in &replay.stopped {
            if let Some(Head::At { place, .. }) = self.head(id) {
                self.set_head(id, Head::Unsettled { known: place });
            }
        }
        // A zone that owes the result of a change of records stays held through the generation. One
        // that the generation serves at its files no longer holds the journal of the result, so its
        // head goes.
        self.detach_owed_at_files(&replay.at_files);
        self.hold_owed_heads();
        // The head that this replay gave each zone that waits for its move and whose head stays
        // unsettled, so the settle of what it owes can give the head back.
        self.note_replayed_heads(&|id| replay.head_of(id));
    }

    /// Keep the stop of each zone in `snapshot` that this process stopped, for a generation of this
    /// process. The check of the generation reads such a zone, but the zone stays stopped until the
    /// process ends. A zone that the snapshot no longer holds is passed over, and
    /// [`ConfigManager::forget_gone_zones`] drops its stop once the snapshot is published, so a
    /// zone made again answers in this process. The next start reads the journal that it finds
    /// for the zone made again, and can stop that zone.
    pub(in crate::command) fn keep_stops(&self, snapshot: &mut Snapshot) {
        // The stops of the recovery of the start, which last until the process ends: each zone that
        // it stopped, a zone deleted and made again under its name too, and every zone, the zones
        // that this generation adds too, where it stopped every zone.
        let from_start = self.start_stops_of(&snapshot.zones);
        // The stops of the serial witness: each lasts as the stops of the start do. A zone whose
        // row the start has yet to seed waits for it, in this snapshot alone.
        let from_witness = self.witness_stops_of(&snapshot.zones);
        let mut waits = self.witness_waits_of(&snapshot.zones);
        // A zone that waits for its serial to move stays stopped through the generation, and its
        // move builds from what the generation serves (the serve gate).
        self.refresh_waits(snapshot);
        waits.extend(self.witness_waits_now(&snapshot.zones));
        let mut stops: Vec<(ZoneId, Arc<str>)> = self.zone_book().stop_first_all_then(
            from_start.into_iter().chain(from_witness),
            |stopped| {
                stopped
                    .iter()
                    .map(|(id, reason)| (id.clone(), Arc::clone(reason)))
                    .collect()
            },
        );
        // A spent history stops whichever zone serves its apex, by the apex and never by an id that
        // the process keeps, with the reason that the start gives.
        compose_spent(&mut stops, self.witness_spent_of(&snapshot.zones));
        // A wait does not mask a stop that the generation's own reading gave the zone, such as one
        // for its journal.
        let read_stopped: Vec<ZoneId> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.stopped().is_some())
            .map(|zone| zone.id().clone())
            .collect();
        for (id, reason) in waits {
            if !stops.iter().any(|(stopped, _)| *stopped == id) && !read_stopped.contains(&id) {
                stops.push((id, reason));
            }
        }
        if !stops.is_empty() {
            snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        }
        self.withhold_signed(snapshot);
    }

    /// Forget the stop and the reason at its files of each zone that `snapshot` no longer holds,
    /// once it is published, as the heads are: a zone made again is another zone. Before the
    /// publish, a commit hook that panics leaves the zones before served, with their stops.
    pub(in crate::command) fn forget_gone_zones(&self, snapshot: &Snapshot) {
        let held = |id: &ZoneId| {
            snapshot
                .zones
                .iter()
                .any(|zone| zone.origin() == Origin::Operator && zone.id() == id)
        };
        self.zone_book().forget_stops_except(&held);
        self.at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, _| held(id));
        self.frozen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, _| held(id));
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(held);
        // A wait of the serial witness goes with its zone, as a stop does.
        self.forget_gone_waits(snapshot);
        // And the copy of a secondary that the revision no longer holds, or holds at another apex.
        self.forget_gone_copies(snapshot);
    }
}

impl ConfigManager {
    /// Each zone that `record`, the record of `revision`, lists as unmarked and that has no
    /// anchor, the last remake made under the revision, with the reason that names it at
    /// its files: [`AtFilesReason::MissingUnmarked`] where its journal is missing, whose way out
    /// is a remake, and [`AtFilesReason::Unmarked`] otherwise, whose way out is a checkpoint. With `strict`, a chain of a listed zone that the ledger cannot give is an error,
    /// and without it a warning, and the zone counts as at its files.
    pub(in crate::command) fn listed_in(
        &self,
        record: &crate::ConfigGeneration,
        revision: u64,
        strict: bool,
    ) -> Result<AtFiles, CommandError> {
        let mut listed = Vec::new();
        for zone in &record.unmarked {
            let Ok(id) = ZoneId::new(zone) else {
                continue;
            };
            let anchored = match self.chain_of_zone(&id, Revision::new(revision), None, true, None)
            {
                Ok(chain) => chain.is_some(),
                Err(error) if strict => return Err(error.into()),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        zone = %id,
                        "the ledger cannot give the chain of a listed zone"
                    );
                    false
                }
            };
            if !anchored {
                // A zone with no journal at all, as after a restore onto a new machine, takes no
                // checkpoint, so its reason is the one whose way out is a remake. A
                // file that cannot be looked at is no missing journal.
                let missing = std::fs::symlink_metadata(self.journal_path(&id))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
                let reason = match missing {
                    true => AtFilesReason::MissingUnmarked,
                    false => AtFilesReason::Unmarked,
                };
                listed.push((id, Arc::from(reason.to_string())));
            }
        }
        Ok(listed)
    }

    /// Whether the record of `revision` lists zone `id` at its files with no anchor, as
    /// [`ConfigManager::listed_in`] reads it for every zone, or `None` where the record does
    /// not read. The chain of `id` alone is read, so a listed zone whose chain the ledger cannot
    /// give holds back no other zone. An error where the ledger cannot say for `id`.
    pub(in crate::command) fn listed_unanchored(
        &self,
        id: &ZoneId,
        revision: u64,
    ) -> Result<Option<bool>, CommandError> {
        let Some(record) = self.recorded_generation(Revision::new(revision))? else {
            return Ok(None);
        };
        if !record.unmarked.iter().any(|zone| zone == id.as_str()) {
            return Ok(Some(false));
        }
        let chain = self.chain_of_zone(id, Revision::new(revision), None, true, None)?;
        Ok(Some(chain.is_none()))
    }

    /// The states of [`ZonesHandle::zone_states`], with `listed` as the zones that the record of
    /// the revision lists at their files ([`ConfigManager::listed_in`]), and `at_head` as
    /// the zones that it marks at one place as base and head ([`marked_at_head`]).
    pub(in crate::command) fn states_of(
        &self,
        snapshot: &Snapshot,
        listed: &[(ZoneId, Arc<str>)],
        at_head: &MarkedAtHead,
    ) -> Vec<(ZoneId, ZoneState, Arc<str>)> {
        // By key, so the cost grows with the zones and the log of their count: the view builds
        // these at each change (`command/view.rs`). Review found a scan of the zones per zone.
        let held: HashSet<&ZoneId> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(zone::Zone::id)
            .collect();
        // The result of a change of records that each zone owes, with the command and the way
        // out. A zone that is off, stopped or at its files keeps that state,
        // and its reason says what it owes too. Any other zone that owes is `unsettled` for it.
        let owed: BTreeMap<&ZoneId, String> = held
            .iter()
            .filter_map(|id| Some((*id, self.owed_barrier(id)?.1)))
            .collect();
        // A freeze can wait for its end in a zone that a hold stops, and a later turn ends it there too.
        let uncertain = self.renewal_marks.uncertain();
        let mut named: BTreeMap<ZoneId, (ZoneState, Arc<str>)> = BTreeMap::new();
        let mut name = |id: &ZoneId, state: ZoneState, reason: Arc<str>| {
            if held.contains(id) && !named.contains_key(id) {
                let reason = match owed.get(id) {
                    Some(owes) if reason.as_ref() != owes.as_str() => {
                        Arc::from(format!("{reason}, and {owes}"))
                    }
                    _ => reason,
                };
                let reason = match uncertain.get(id) {
                    Some(true) if state != ZoneState::Unsettled => {
                        Arc::from(format!("{reason}, and {UNCERTAIN}"))
                    }
                    _ => reason,
                };
                named.insert(id.clone(), (state, reason));
            }
        };
        // A zone turned off first, because it answers no name, whatever its journal says.
        for zone in snapshot.zones.iter().filter(|zone| !zone.enabled()) {
            name(
                zone.id(),
                ZoneState::Off,
                Arc::from(
                    "zone.toml turns the zone off, so it answers no name and takes no update",
                ),
            );
        }
        for zone in snapshot.zones.iter() {
            if let Some(reason) = zone.stopped() {
                name(zone.id(), ZoneState::Stopped, Arc::from(reason));
            }
        }
        for (id, reason) in listed {
            name(id, ZoneState::AtFiles, Arc::clone(reason));
        }
        for (id, reason) in self
            .at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            name(id, ZoneState::AtFiles, Arc::clone(reason));
        }
        for (id, owes) in &owed {
            name(id, ZoneState::Unsettled, Arc::from(owes.as_str()));
        }
        for id in uncertain.keys() {
            name(id, ZoneState::Unsettled, Arc::from(UNCERTAIN));
        }
        let mut earlier: Vec<(ZoneId, state::JournalPlace)> = Vec::new();
        let mut heads: Vec<(ZoneId, bool)> = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(id, head)| match head {
                Head::At {
                    revision, place, ..
                } if *revision < snapshot.revision.value() => {
                    earlier.push((id.clone(), *place));
                    None
                }
                Head::Unsettled { .. } => Some((id.clone(), true)),
                Head::At { .. } => None,
            })
            .collect();
        // A head of an earlier revision names the zone at its files only where the files of the
        // revision can lack its transactions. Where the revision marks the zone at that head as
        // base and head, and lists it not, as after a checkpoint or a thaw, its files hold every
        // transaction, and `bound` takes the next update. A server named such a zone at its files,
        // after a checkpoint of the tick and a generation of another zone, while it took updates.
        // Each zone is found by its key in `at_head`, and a record that did not read marks none.
        heads.extend(
            earlier
                .iter()
                .filter(|(id, place)| at_head.get(id) != Some(place))
                .map(|(id, _)| (id.clone(), false)),
        );
        for (id, unsettled) in &heads {
            let (state, reason) = match unsettled {
                false => (
                    ZoneState::AtFiles,
                    "a change of the configuration served the zone from its files after an \
                     update, and the zone takes no update until the next start replays its journal",
                ),
                true => (
                    ZoneState::Unsettled,
                    "an append to the journal, or the publish after it, did not finish, and the \
                     zone takes no update until the next start replays its journal",
                ),
            };
            name(id, state, Arc::from(reason));
        }
        named
            .into_iter()
            .map(|(id, (state, reason))| (id, state, reason))
            .collect()
    }
}

impl crate::command::Locked<'_> {
    /// Set the head of each zone that [`ConfigManager::replay_journals`] replayed, once the
    /// snapshot it gave is published, so the next update finds the zone served holding its
    /// journal. Without this the next update refuses the zone, which is the safe side.
    ///
    /// Each zone of [`Replayed::stopped`] is kept stopped until the process ends or a generation
    /// deletes the zone ([`ConfigManager::keep_stops`]). A zone with a head `Unsettled` keeps it. A
    /// zone of [`Replayed::stopped`] or of [`Replayed::at_files`] with a head `At` from an update
    /// before the replay gets `Unsettled` at the same place: the zone served can lack the
    /// transaction of that head, and the place stays a witness of the journal. Review found such a
    /// head taking the next update onto files that did not hold the update before it. A zone of
    /// [`Replayed::proves`] keeps its head.
    fn settle_replayed(&self, replayed: &Replayed) {
        for (id, head) in &replayed.heads {
            // An append or a publish of this process that did not settle before the replay stays
            // unsettled, as the refusal of the next update says. After a failed append the disk
            // can lack the frame that the replay read from the cache. Review found the replay
            // taking that head away.
            if !matches!(self.head(id), Some(Head::Unsettled { .. })) {
                self.set_head(id, *head);
            }
        }
        self.zone_book().stop_all_then(
            replayed
                .stopped
                .iter()
                .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str()))),
            |_| (),
        );
        let mut at_files = self
            .at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, reason) in &replayed.at_files {
            at_files.insert(id.clone(), Arc::from(reason.as_str()));
        }
        drop(at_files);
        // The freezes as the journals of the start say, and no zone stopped, by the start or by
        // this process. The map is a cache for the triggers, so a freeze that the reconcile of the
        // start cached goes where the replay stops its zone.
        self.zone_book().with_stopped(|stopped| {
            let mut frozen = self
                .frozen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            frozen.clear();
            for (id, freeze) in &replayed.frozen {
                if !stopped.contains_key(id) {
                    frozen.insert(id.clone(), *freeze);
                }
            }
            drop(frozen);
            self.frozen_read
                .store(true, std::sync::atomic::Ordering::Release);
        });
        // A zone at its files can hold a head `At` as a stopped zone can: an update before the
        // replay onto a journal that held no transaction passes `bound`, and the replay then finds
        // history that the ledger does not place. Review found the head of such a zone taking the
        // next update.
        for (id, _) in replayed.stopped.iter().chain(&replayed.at_files) {
            let head = self.head(id).filter(|head| !replayed.proves(id, head));
            if let Some(Head::At { place, .. }) = head {
                self.set_head(id, Head::Unsettled { known: place });
            }
        }
        // A zone that owes the result of a change of records is held at what it serves: a
        // generation holds it, the health report names it, and it has no version.
        self.hold_owed_heads();
    }
}

impl ZonesHandle<'_> {
    /// The start's replay of the journals, in the one order the binary and the tests share: the
    /// snapshot of the running revision with each journal replayed onto it
    /// (`ConfigManager::replay_journals`) and each zone of [`Replayed::stopped`] stopped
    /// ([`zone::Zone::with_stopped`]), published through `publish` where the revision is not live
    /// yet or [`Replayed::replayed`] or [`Replayed::stopped`] names a zone, and then the heads of
    /// the replayed zones set (`ConfigManager::settle_replayed`). The reconcile of the start can
    /// publish the revision first. Its check replays each journal that the generation places, and
    /// stops each zone known to be behind its journal, as every generation does. The start
    /// publishes again what its own reading decided, with its writes: a torn append cut, a header
    /// cut short moved aside. A head is set only once the zone it names is served. Review found the
    /// start keeping the reconcile's snapshot while the heads named the replay, and then the order
    /// held by a test helper alone.
    ///
    /// Before the publish, the checks of the zones across the files run on the set that it serves
    /// ([`settings::cross_file::check_zones`]). A refusal there refuses the start. The replay then
    /// publishes and settles nothing, though the reconcile of the start may have published before.
    ///
    /// All of it runs under the lock of the applier, as an update does. An update runs after the
    /// heads are set, or before the replay. In the second case the replay reads the journal of the
    /// zone, and one of three things happens. It replays the transaction where the journal is
    /// placed against the files. It leaves the zone serving its files without the transaction.
    /// Or it stops the zone. Review found an update applied between the replay and its
    /// publish, and the publish taking it away while its head stayed.
    pub fn replay_and_publish<E: From<CommandError>>(
        self,
        unserved: settings::Unserved,
        publish: impl FnOnce(Snapshot) -> Result<(), E>,
    ) -> Result<Replayed, E> {
        let applying = self
            .manager
            .hold_for(Purpose::Recovery)
            .map_err(CommandError::from)?;
        let locked = applying.locked();
        locked.replay_and_publish(unserved, false, |_, snapshot| publish(snapshot))
    }
}

impl crate::command::Locked<'_> {
    /// [`ZonesHandle::replay_and_publish`] under the lock of the caller, for a publication of the running
    /// revision that a server which runs already needs once more. `again`: it needs one, and tries later.
    pub(in crate::command) fn replay_and_publish<E: From<CommandError>>(
        &self,
        unserved: settings::Unserved,
        again: bool,
        publish: impl FnOnce(Self, Snapshot) -> Result<(), E>,
    ) -> Result<Replayed, E> {
        // The zones that no step below writes for, known before the first one.
        let barred = self.barred_of(&unserved.zones);
        for (id, bar) in &barred {
            tracing::warn!(
                zone = id.as_str(),
                reason = bar.reason,
                "the start changes no transaction of the journal of a zone"
            );
        }
        self.remove_prune_copies(&barred);
        let revision = unserved.revision;
        let (mut snapshot, mut replayed) = self.replay_journals(unserved, &barred)?;
        // What the reading found of the freeze state of each zone, kept for the process before
        // the stops of the witness read it.
        self.note_freeze_doubts(
            std::mem::take(&mut replayed.read),
            std::mem::take(&mut replayed.doubts),
        );
        // The stops of the recovery of this start go with those of the replay: a zone whose row of
        // a change of records and journal disagree, and every zone where the recovery could not
        // tell which zone a row can change. Where the replay stops a zone too, its reason names the
        // reason of the start first, and then the replay's.
        for (id, reason) in self.start_stops_of(&snapshot.zones) {
            match replayed.stopped.iter_mut().find(|(zone, _)| *zone == id) {
                Some((_, replay)) => {
                    *replay = format!("{reason}. The replay of the start stops it too: {replay}");
                }
                None => replayed.stopped.push((id, reason.to_string())),
            }
        }
        // The stops of the serial witness, which a row gives: past the bound, fenced, or no row
        // after a lost history. Where another stop holds the zone, its reason comes
        // first.
        for (id, reason) in self.witness_stops_of(&snapshot.zones) {
            match replayed.stopped.iter_mut().find(|(zone, _)| *zone == id) {
                Some((_, stop)) => *stop = witness::with_witness_stop(stop, &reason),
                None => replayed.stopped.push((id, reason.to_string())),
            }
        }
        let spent = self.witness_spent_of(&snapshot.zones);
        // The zones as the replay leaves them, before the stops take their records: the seed of
        // a first start reads their serials and their digests.
        let replayed_zones = Arc::clone(&snapshot.zones);
        // The serve gate judges each zone that no stop holds against the row of its apex.
        // A candidate past the bound stops its zone as the other stops of the start do.
        // A zone whose serial moves past its row waits for its `SerialMove`, stopped, and keeps
        // its head. Nothing is written yet.
        let held_back: Vec<(ZoneId, String)> = replayed
            .stopped
            .iter()
            .cloned()
            .chain(
                spent
                    .iter()
                    .map(|(id, reason)| (id.clone(), reason.to_string())),
            )
            .collect();
        let gate = self.judge_start(&snapshot, &held_back, &replayed.frozen, &|id| {
            replayed.head_of(id)
        });
        replayed.stopped.extend(gate.stops.iter().cloned());
        // Each zone of `Replayed::stopped` is stopped: its files are known to be behind its
        // journal, which can hold an answered update that they lack, or take away a record that
        // they hold, so the zone answers SERVFAIL rather than either.
        let mut stops: Vec<(ZoneId, Arc<str>)> = replayed
            .stopped
            .iter()
            .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
            .collect();
        compose_spent(&mut stops, spent);
        stops.extend(gate.waits());
        snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        // Each zone whose journal ends in a freeze answers frozen. A stopped zone stays thawed.
        snapshot.zones = Arc::new(snapshot.zones.with_frozen(&replayed.frozen));
        self.withhold_signed(&mut snapshot);
        // The checks across the files, on the set that the start serves, whatever it replayed. The
        // passes above kept no replay that breaks one, so a refusal here does not come from a
        // journal. A zone at its files, or a name, breaks it with every replayed zone stopped. The
        // start refuses that set, as a check of the files alone did.
        settings::cross_file::check_zones(
            &self.roots.config.path,
            Some(&snapshot.node),
            &snapshot.server,
            &snapshot.zones,
            &snapshot.stubs,
        )
        .map_err(|error| E::from(CommandError::Invalid(error)))?;
        let live = self
            .live
            .as_ref()
            .map_or(settings::live::Live::NOTHING_PUBLISHED, |live| {
                live.revision().value()
            });
        // Every zone that the start serves, listed ones too, is looked at for a checkpoint that
        // is due, with whether it has an update policy. A stopped zone takes none.
        let operators: Vec<(ZoneId, bool)> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator && zone.stopped().is_none())
            .map(|zone| (zone.id().clone(), zone.policy().is_some()))
            .collect();
        // The signed version of each zone with a signing policy, on the set that passed the checks.
        // Its rows are written here, before the publish.
        let signing =
            self.signing_start(&mut snapshot, &replayed, UnixSeconds::new(self.wall_now()))?;
        signing.is_read(again)?;
        replayed.stops_for_signing(&signing.stops);
        // The seed and the mark of a first start, after the checks and before the publish, so no
        // zone serves before its row. A generation of the start that
        // published a zone waiting for its row is published away here.
        let waited = self.witness_waits_published();
        // A zone at a name that was served signed gets no row either: it is not served.
        let unseeded = [held_back, gate.stops.clone()].concat();
        self.seed_witness(&replayed_zones, &unseeded)?;
        // The rows of the zones that the gate judged ahead, before the publish, and its waits.
        self.commit_start_gate(&gate)?;
        // The copy of each secondary, judged once the seed is written (`command/copies/start.rs`).
        let copies = self.copies_at_start(&mut snapshot, self.wall_now())?;
        // A spent history that the store marks gives the line of the bound. Its stop holds the
        // apex, so it stays out of the stops that this process keeps by zone id, and every publish
        // works it out again. A history with little room left gives its warning once at each
        // start. Both read the set with the copies in it.
        self.log_spent_at_start(&snapshot.zones);
        self.log_arc_at_start(&snapshot.zones);
        let mut published = Published::default();
        if again
            || waited
            || !copies.is_empty()
            || gate.changes_the_publish()
            || signing.changes_the_publish()
            || replayed.needs_publish(live, revision.value())
        {
            // Every list of differences starts empty at a start (`command/witness/lists.rs`).
            let mut emptied = witness::lists::EmptiedLists::default();
            let listed = self.with_lists(&snapshot.zones, witness::lists::PublishedAs::Start);
            if let Some(listed) = listed {
                snapshot.zones = Arc::new(listed.zones);
                emptied = listed.emptied;
            }
            let zones = Arc::clone(&snapshot.zones);
            publish(*self, snapshot)?;
            emptied.log(*self);
            published = Published::of(&replayed, &zones);
        }
        self.keep_start_copies(copies);
        self.settle_replayed(&replayed);
        // The rows of changes of records that the recovery of the start left for the replay,
        // against what this call published, with every head of a zone that owes held already.
        let stopped = self.settle_recovering(&replayed, revision.value(), &published);
        replayed.stopped.extend(stopped);
        // The commands and the overrides whose change a signed zone serves now, or that a cut ended.
        let signed = replayed.of_signed();
        self.end_at_start(
            &published,
            signed.as_ref(),
            UnixSeconds::new(self.wall_now()),
        );
        if let Some(signed) = signed {
            self.unsettled().keep_start(signed);
        }
        self.record_raised(&replayed);
        self.note_due_at_start(revision.value(), &operators);
        Ok(replayed)
    }
}

impl crate::command::Locked<'_> {
    /// The start's replay of revision `revision`, with no write, published into `live` and
    /// settled, for a command of the command line that counts against what the next start serves
    /// ([`crate::StoppedHandle::checkpoint_with_server_stopped`]). It reads each journal as the check of a
    /// generation does ([`ReadFor::Generation`]), and keeps what the start keeps: the zones that it
    /// stops, the zones at their files, the freezes, and the checks across the files. A zone whose
    /// journal the next start repairs first, such as a torn append that it cuts, counts as held
    /// back at its files, because the start can fail that write and stop the zone. So the room
    /// that the other zones leave is never more than the start counts. The caller holds the lock
    /// of the applier.
    pub(in crate::command) fn serve_without_writes(
        &self,
        live: &settings::live::Live,
        revision: u64,
    ) -> Result<(), CommandError> {
        let unserved = self.snapshot_of(Revision::new(revision))?;
        let (mut snapshot, mut replayed) =
            self.replay_journals_as(unserved, ReadFor::Generation)?;
        let repairs = std::mem::take(&mut replayed.repairs);
        let stops: Vec<(ZoneId, Arc<str>)> = replayed
            .stopped
            .iter()
            .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
            .collect();
        snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        snapshot.zones = Arc::new(snapshot.zones.with_frozen(&replayed.frozen));
        settings::cross_file::check_zones(
            &self.roots.config.path,
            Some(&snapshot.node),
            &snapshot.server,
            &snapshot.zones,
            &snapshot.stubs,
        )
        .map_err(CommandError::Invalid)?;
        live.publish(snapshot);
        self.settle_replayed(&replayed);
        // A zone that the start repairs first holds back its room, as a zone at its files does.
        // Its head stays as the reading set it, so a checkpoint of that zone says why it waits for
        // the start, rather than that an update did not settle. Review found the second.
        let mut at_files = self
            .at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, repair) in repairs {
            let stopped = replayed.stopped.iter().any(|(stopped, _)| *stopped == id);
            if !stopped && !at_files.contains_key(&id) {
                at_files.insert(id, Arc::from(format!("the next start {repair} first")));
            }
        }
        Ok(())
    }
}

impl ConfigManager {
    /// Whether the ledger records a journal of zone `id` in place, which a zone that nothing
    /// places against a journal had all the same: a zone made again over the journal of its id,
    /// which went. Where the ledger cannot say, it did, so the doubt stands.
    pub(in crate::command) fn had_journal(&self, id: &ZoneId) -> bool {
        self.control
            .journals_of(id.as_str(), &[])
            .map_or(true, |journals| {
                journals.iter().any(|journal| {
                    journal.row.in_place && journal.row.zone.as_deref() == Some(id.as_str())
                })
            })
    }

    /// The journal of `served` replayed onto it, the reason the zone serves its files
    /// ([`OneReplay::at_files`]), or why the zone is stopped: for its journal, or for a read of
    /// the ledger that failed ([`Stop`]). The steps are in `replay`, and run in this order.
    pub(in crate::command) fn replay_one(
        &self,
        zones_dir: &std::path::Path,
        served: &zone::Zone,
        recorded: ZoneRecord<'_>,
        revision: u64,
        reader: ReadFor,
    ) -> Result<OneReplay, Stop> {
        self.replay_octets(zones_dir, served, recorded, revision, (reader, None))
    }

    /// [`ConfigManager::replay_one`], where the octets are read in place of the file.
    pub(in crate::command) fn replay_octets(
        &self,
        zones_dir: &std::path::Path,
        served: &zone::Zone,
        recorded: ZoneRecord<'_>,
        revision: u64,
        (reader, octets): (ReadFor, Option<&[u8]>),
    ) -> Result<OneReplay, Stop> {
        let ZoneRecord {
            marks,
            listed,
            thaw,
        } = recorded;
        let id = served.id();
        let directory = zones_dir.join(id.as_str());
        let path = directory.join(FILE);
        let one = replay::OneZone {
            manager: self,
            zones_dir,
            served,
            id,
            directory: &directory,
            path: &path,
            marks,
            listed,
            thaw,
            revision,
            reader,
            octets,
        };
        let missing = one.missing();
        one.no_link_to_nothing(missing)?;
        let (header, short) = match one.first_reading(missing)? {
            Step::Next(first) => first,
            Step::Done(done) => return Ok(done),
        };
        let file = replay::file_reading(header.as_ref(), missing, short);
        let (anchored, chain_unread) =
            match one.anchored(header.as_ref().map(|reading| &reading.header), file)? {
                Step::Next(anchored) => anchored,
                Step::Done(done) => return Ok(done),
            };
        if let Some(done) = one.lost_or_cut_short(anchored.as_ref(), file, chain_unread)? {
            return Ok(done);
        }
        let (current_row, current_in_place) = replay::current_of(anchored.as_ref());
        let chain = anchored.map(|(chain, _)| chain);
        if missing {
            return Ok(one.missing_journal(chain.as_ref(), current_in_place));
        }
        if listed && chain.is_none() {
            return one.listed_unanchored(chain_unread);
        }
        let ((last, tail), decoded, mut journal) = match one.opened(chain_unread)? {
            Step::Next(opened) => opened,
            Step::Done(done) => return Ok(done),
        };
        let reading = decoded.outline();
        let (frozen, journal_id) =
            one.checked(reading, chain.as_ref(), current_row, chain_unread)?;
        let base = match one.base(
            reading,
            chain.as_ref(),
            journal_id,
            last,
            frozen,
            chain_unread,
        )? {
            Step::Next(base) => base,
            Step::Done(done) => return Ok(done),
        };
        one.not_past(journal_id, last, chain_unread)?;
        let (zone, count) = one.replayed(&decoded, base, last, chain_unread)?;
        let cut = replay::torn_cut(tail, &mut journal)?;
        // The proof of a cut of a short frame after transaction `last`, which `Journal::cut`
        // synced, for the torn row of a change of records that the start settles.
        let torn = cut.map(|_| (journal_id, last));
        let end = proof::JournalEnd::of(reading);
        // A reading that writes nothing leaves the cut for the next start.
        let repair = (tail == Tail::Short && journal.is_none()).then_some("cuts a torn append");
        let raised = one.raised(current_row, reading);
        let replayed = one.with_head(zone, count, reading, journal_id, last);
        Ok(OneReplay {
            replayed,
            count,
            cut,
            torn,
            repair,
            at_files: None,
            frozen,
            raised,
            gone: false,
            journal: Some(journal_id),
            held: journal.map(|journal| (journal, end)),
        })
    }

    /// The chain of zone `id` under `revision`, from the ledger and the header of its file, or
    /// `None` where the zone has no anchor and keeps the rule that the start stops a zone whose
    /// files are behind its journal. An error where the ledger cannot be read.
    pub(in crate::command) fn chain_of_zone(
        &self,
        id: &ZoneId,
        revision: Revision,
        marks: Option<&crate::generation::ZoneMarks>,
        listed: bool,
        header: Option<&Header>,
    ) -> Result<Option<(Chain, Vec<state::ZoneJournal>)>, state::StoreError> {
        let standing = match (marks, listed) {
            (Some(marks), _) => Standing::Marked(marks.base),
            (None, true) => Standing::Listed,
            (None, false) => Standing::Neither,
        };
        let journals = self.control.journals_of(id.as_str(), &named_by(header))?;
        let ledger = recorded(&journals);
        let chain = chain(id.as_str(), revision, &standing, &ledger, header);
        Ok(chain.map(|chain| (chain, journals)))
    }

    /// The pairs that the start knows of zone `id`: the highest sequence that the ledger records
    /// for each journal it reads, the marks of the running revision, and a head of this process.
    /// An error where the ledger cannot say.
    pub(in crate::command) fn known_pairs(
        &self,
        id: &ZoneId,
        chain: &Chain,
        journals: &[state::ZoneJournal],
        marks: Option<&crate::generation::ZoneMarks>,
    ) -> Result<Vec<([u8; 16], u64)>, state::StoreError> {
        let mut pairs = Vec::new();
        // Each journal that the ledger reads for the zone, and each journal of the chain, which a
        // journal that the ledger places with no row of its own can be.
        let mut asked = HashSet::new();
        let ids = journals
            .iter()
            .map(|journal| journal.journal)
            .chain(chain.journals().iter().copied());
        for journal in ids {
            if asked.insert(journal)
                && let Some(highest) = self.control.highest_sequence(journal)?
            {
                pairs.push((journal, highest));
            }
        }
        if let Some(marks) = marks {
            pairs.push((marks.base.journal, marks.base.sequence));
            pairs.push((marks.head.journal, marks.head.sequence));
        }
        match self.head(id) {
            Some(Head::At { place, .. } | Head::Unsettled { known: place }) => {
                pairs.push((place.journal, place.sequence));
            }
            None => {}
        }
        Ok(pairs)
    }

    /// Whether a command that an earlier run left at `received`, with no revision, names zone
    /// `id` or names no zone. Where the ledger cannot say, it does.
    pub(in crate::command) fn waiting_names(&self, id: &ZoneId) -> bool {
        self.try_waiting_names(id).unwrap_or(true)
    }

    /// Whether a command that an earlier run left at `received`, with no revision, names zone
    /// `id` or names no zone, or the error where the ledger cannot say.
    fn try_waiting_names(&self, id: &ZoneId) -> Result<bool, state::StoreError> {
        for command in self.control.unfinished()? {
            if command.revision.is_none() && command.state == CommandState::Received {
                let zones = self.control.zones_of(&command.id)?;
                if zones.is_empty() || zones.iter().any(|zone| zone == id.as_str()) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Why the journal that `reading` holds, whose last whole transaction is `last`, is not what
    /// the head `At` of zone `id` in this process names, or `None` where it is, or where the zone
    /// has no head `At` of that journal. Each writer of this process moves the head to
    /// what it appended, so the file ends at the place of the head and holds its history. The
    /// history starts with the whole header and steps over the checksum of each frame, so a frame
    /// written again, with a valid checksum of its own, gives another history.
    ///
    /// A head of another journal is left to the chain and its lost reading: the finish of a
    /// replacement of a journal puts in place the journal that the ledger records as current, under
    /// a head of the journal that it replaces, and a file of a journal that the chain does not name
    /// stops the zone before this.
    fn differs_from_head(
        &self,
        id: &ZoneId,
        reading: &zone::journal::Outline,
        last: u64,
    ) -> Option<String> {
        let Some(Head::At { place, history, .. }) = self.head(id) else {
            return None;
        };
        if place.journal != reading.header.id.octets() {
            return None;
        }
        let what = if place.sequence != last {
            format!(
                "the file ends at transaction {last}, and this process wrote it up to transaction {}",
                place.sequence
            )
        } else if history_of(reading) != history {
            format!("the file holds another history up to transaction {last}")
        } else {
            return None;
        };
        Some(format!(
            "the journal differs from what this process wrote: {what}"
        ))
    }
}

impl crate::command::Locked<'_> {
    /// Stop zone `id` in this process for `reason`, because its journal differs from what this
    /// process wrote, and keep the cause beside the stop. So each later generation that
    /// changes and marks the zone is refused with that reason, though the head of the zone no
    /// longer says what the file holds. Under the lock of the applier.
    pub(in crate::command) fn stop_for_difference(&self, id: &ZoneId, reason: &str) {
        self.zone_book().differ(id, Arc::from(reason));
        self.stop_zone(id, reason);
    }
}

impl crate::command::Locked<'_> {
    /// Stop zone `id` where `stop`, a reading of a writer under the lock of the applier, found its
    /// journal unlike what this process wrote. A checkpoint, a freeze and a thaw call it as they
    /// refuse, so the first of them that finds the difference stops the zone, as a generation
    /// does.
    pub(in crate::command) fn stop_where_it_differs(&self, id: &ZoneId, stop: &Stop) {
        if let Stop::Differs(reason) = stop {
            self.stop_for_difference(id, reason);
        }
    }
}

impl crate::command::Locked<'_> {
    /// The reason of the stop of zone `id`, where this process holds it stopped because its
    /// journal differs from what it wrote.
    fn stopped_for_difference(&self, id: &ZoneId) -> Option<Arc<str>> {
        self.zone_book().differing_reason(id)
    }
}

impl ConfigManager {
    /// Whether the ledger, or a head of this process, knows a sequence of `journal` past `last`:
    /// the place of an append that this process published or that the start replayed, or the
    /// furthest place that this process saw the journal hold where an append, its publish, or the
    /// replay of the start did not settle. Where the outcome of an update was not written, a head
    /// can be the only witness in this process. Where the ledger cannot be read, this answers yes.
    pub(in crate::command) fn knows_past(&self, journal: [u8; 16], last: u64) -> bool {
        self.try_knows_past(journal, last).unwrap_or_else(|error| {
            let journal: String = journal.iter().map(|octet| format!("{octet:02x}")).collect();
            tracing::warn!(
                %error,
                journal,
                "the highest sequence of a journal cannot be read, so it counts as known"
            );
            true
        })
    }

    /// Whether the ledger, or a head of this process, knows a sequence of `journal` past `last`,
    /// or the error where the ledger cannot say and no head knows one.
    pub(in crate::command) fn try_knows_past(
        &self,
        journal: [u8; 16],
        last: u64,
    ) -> Result<bool, state::StoreError> {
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
        if in_heads {
            return Ok(true);
        }
        Ok(self
            .control
            .highest_sequence(journal)?
            .is_some_and(|highest| highest > last))
    }

    pub(in crate::command) fn head(&self, id: &ZoneId) -> Option<Head> {
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied()
    }

    pub(in crate::command) fn set_head(&self, id: &ZoneId, head: Head) {
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), head);
    }

    /// The journal of a zone, where the zone served under `revision` holds every transaction of
    /// it. The one write is the record in place of the current journal of a zone with an anchor,
    /// just before it is given for the append.
    ///
    /// `revision` is the revision of the live snapshot, not the one `generations.current()` names:
    /// the two differ where the commit of a generation did not return, and the rule is about the
    /// zone served. A journal is lost where it is missing and something knows of it, or where it
    /// does not hold what is known of it: the head this process appended (the whole journal while
    /// that revision is live, the journal up to that head after it), the head of the marks of that
    /// revision with its checksum, or the highest sequence of the ledger. This refuses rather than
    /// append or start over at zero. `tadoru zone journal cut` and `tadoru zone journal remake`
    /// are the way back.
    ///
    /// Where the zone has an anchor, the chain and the lost reading decide, without the
    /// rule of a waiting command. A mark whose pair does not count is no reason for a refusal, a
    /// missing current journal refuses the update until it is made again, and a journal never in
    /// place, of a zone that is neither marked nor listed, gives way to a first journal. The
    /// current journal of a zone with an anchor, whose file is there, is recorded in place before
    /// the append.
    ///
    /// The zone served holds its journal in two cases alone. It is the zone that a head of this
    /// process names, while that revision is still live: the zone this process published after its
    /// last append, or the zone that the start published after it replayed the journal
    /// ([`ConfigManager::replay_journals`]). Or it is the file of that revision, and the journal
    /// holds no transaction past what the file holds: the floor of the chain, or with no anchor the
    /// base of the marks of that revision, or the base of the header where no revision marked the
    /// journal. A zone listed as `unmarked`
    /// holds an unknown part of it, until a checkpoint, a thaw, a lost, cut or remade journal, or a
    /// rollback or a restore that records its own marks binds the journal to the files again.
    /// The check of each generation replays the journal and sets the heads, so the other
    /// cases hold after a change of the configuration ([`ConfigManager::replay_for_generation`]).
    /// Review found a guess from the serial defeated by a hand edit that moved the serial by one.
    pub(in crate::command) fn bound(
        &self,
        id: &ZoneId,
        revision: u64,
    ) -> Result<Bound, UpdateFailed> {
        self.bound_reading(id, revision, &std::cell::Cell::new(false))
    }

    /// [`ConfigManager::bound`], which sets `lost` where it refuses a journal that is lost or
    /// differs from what is known of it, so a change of records stores `journal-lost` for it and
    /// answers any other failure as one to send again (step 6).
    pub(in crate::command) fn bound_reading(
        &self,
        id: &ZoneId,
        revision: u64,
        lost_seen: &std::cell::Cell<bool>,
    ) -> Result<Bound, UpdateFailed> {
        let failed = |error: &dyn std::fmt::Display| UpdateFailed::failed(error.to_string());
        let lost = || {
            lost_seen.set(true);
            UpdateFailed::failed(format!(
                "the journal of zone {id} is lost or differs from what is known of it, and the \
                 zone takes no update until the journal is back as it was, or made again"
            ))
        };
        let record = self
            .recorded_generation(Revision::new(revision))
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
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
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
                ..
            }) if at == revision => Some((place, history)),
            _ => None,
        };

        // The chain of the zone and its lost reading, without the rule of a waiting
        // command, because the update of this call waits at `received` itself.
        let opened = if exists {
            Some(Journal::open(&zones_dir, id).map_err(|error| failed(&error))?)
        } else {
            None
        };
        let header = opened.as_ref().map(|(_, reading)| &reading.header);
        let anchored = self
            .chain_of_zone(id, Revision::new(revision), marks, listed, header)
            .map_err(|error| failed(&error))?;
        let mut to_record = None;
        if let Some((chain, journals)) = &anchored {
            let file = match &opened {
                Some((journal, reading)) => FileReading::Holds {
                    header: &reading.header,
                    end: journal.sequence(),
                },
                None => FileReading::Missing,
            };
            let pairs = self
                .known_pairs(id, chain, journals, marks)
                .map_err(|error| failed(&error))?;
            let current = chain.current();
            let in_place = journals
                .iter()
                .any(|journal| journal.journal == current && journal.row.in_place);
            let known = Known {
                in_place,
                waiting: false,
            };
            if zone_store::journal::lost::lost(chain, file, pairs, known).is_some() {
                return Err(lost());
            }
            // A missing current journal of a zone with an anchor is made again as a remake before
            // the row of the update (`remake_missing`), so `bound` meets one only where the check
            // of the remake refused it or the remake failed, and refuses the update. A journal that
            // the ledger never recorded in place took no append, so the next update of a zone that
            // is neither marked nor listed makes a first journal.
            if opened.is_none() && (in_place || marks.is_some() || listed) {
                return Err(UpdateFailed::failed(format!(
                    "the journal of zone {id} is missing, and the zone takes no update until its \
                     journal is made again"
                )));
            }
            // No append goes to a journal that the ledger does not record in place.
            // Where the file holds the current journal with a header that reads, the writer
            // records it in place, once every check below passed. A journal with no row, which
            // only a header names, is read as the file holds it.
            let recorded = journals.iter().any(|journal| journal.journal == current);
            if opened.is_some() && recorded && !in_place {
                to_record = Some(current);
            }
        }
        // With no anchor, a journal that the file holds and the ledger records out of place, after
        // a crash after step 4 or a record that failed, is recorded in place the same way, once
        // every check below passed. A journal with no row is read as the file holds it.
        if anchored.is_none()
            && let Some((_, reading)) = &opened
            && let Some(row) = self
                .control
                .journal(reading.header.id.octets())
                .map_err(|error| failed(&error))?
            && row.zone.as_deref() == Some(id.as_str())
            && !row.in_place
        {
            to_record = Some(reading.header.id.octets());
        }
        let chain = anchored.map(|(chain, _)| chain);
        let Some((journal, reading)) = opened else {
            // Marks name a journal, so a new one could not match them: any marks make a missing
            // journal lost. Review found a header-only journal, marked and then removed, made
            // again, and the next update refusing the new journal as lost.
            if written || marks.is_some() || listed {
                return Err(lost());
            }
            return Ok(Bound::None);
        };
        if journal.tail() != Tail::None {
            return Err(UpdateFailed::failed(format!(
                "the journal of zone {id} ends in a frame that is short or damaged, and the zone \
                 takes no update until a start that replays the journal cuts the torn append, or \
                 the journal is cut"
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
                .frames
                .iter()
                .find(|frame| frame.sequence == at)
                .map(|frame| frame.checksum)
        };
        let holds_mark = |mark: &crate::generation::JournalMark| {
            mark.journal == journal_id && checksum_at(mark.sequence) == Some(mark.checksum)
        };
        if highest(journal_id)?.is_some_and(|highest| highest > sequence) {
            return Err(lost());
        }
        // With an anchor, a mark whose pair counts must be held, and a mark whose pair does not
        // count is no reason for a refusal.
        let frame = |at: u64| {
            reading
                .frames
                .iter()
                .find(|frame| frame.sequence == at)
                .map(|frame| frame.checksum)
        };
        let header_base = (reading.header.base, reading.header.base_checksum);
        match (&chain, marks) {
            (Some(chain), Some(marks)) => {
                let unheld = [&marks.base, &marks.head].into_iter().any(|mark| {
                    chain.counts(mark.journal, mark.sequence)
                        && !chain.holds(mark, header_base, frame)
                });
                if unheld {
                    return Err(lost());
                }
            }
            (None, Some(marks)) if !holds_mark(&marks.head) => return Err(lost()),
            _ => {}
        }
        if listed && chain.is_none() {
            return Err(UpdateFailed::failed(format!(
                "zone {id} is listed as unmarked, so nothing says which updates of its journal its \
                 files hold, and it takes none. `tadoru zone checkpoint {id}` keeps the files and the \
                 journal. `tadoru zone journal remake {id}` keeps the files and drops the journal. \
                 Both leave its updates out. Stop the server for the remake, or for a stopped zone"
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
            ..
        }) = self.head(id)
            && at != revision
            && (place.journal != journal_id || history_at(&reading, place.sequence) != Some(held))
        {
            return Err(lost());
        }
        // The zone served holds its journal where this process published it after its last
        // append under this revision, or where the current journal holds no transaction past its
        // floor. With no anchor, past the base mark or the header base.
        let holds = match (head, &chain, marks) {
            (Some((place, held)), _, _) => {
                if place.journal != journal_id || place.sequence != sequence || history != held {
                    return Err(lost());
                }
                true
            }
            (None, Some(chain), _) => {
                let floor = chain.floor();
                floor.sequence == sequence && chain.holds(&floor, header_base, frame)
            }
            (None, None, Some(marks)) => marks.base.sequence == sequence && holds_mark(&marks.base),
            (None, None, None) => sequence == reading.header.base,
        };
        if !holds {
            return Err(UpdateFailed::failed(format!(
                "the zone {id} served does not hold every transaction of its journal, and takes no \
                 update until a start replays the journal onto its files"
            )));
        }
        if let Some(current) = to_record {
            self.control
                .record_in_place(current)
                .map_err(|error| failed(&error))?;
        }
        // A journal that the ledger holds no row of, or a row from before migration 5 that names no
        // zone, as a restore that keeps a journal and puts back an older ledger leaves one, takes
        // its row with the zone of its header at this first write, once every check above passed.
        // So the history that the writes leave stays tied to the zone after the prune of the
        // ledger and a restore that carries no journal.
        if reading.header.zone == *id
            && self
                .control
                .journal(journal_id)
                .map_err(|error| failed(&error))?
                .is_none_or(|row| row.zone.is_none())
        {
            let remake = matches!(
                reading.header.replacement,
                Some(zone::journal::Replacement::Remake { .. })
            );
            self.control
                .record_found_journal(
                    journal_id,
                    id.as_str(),
                    reading.header.base,
                    reading.header.base_checksum,
                    remake,
                )
                .map_err(|error| failed(&error))?;
        }
        // What the triggers of a checkpoint count: the transactions past the point that the
        // replay of the zone starts from.
        let base = checkpoint::base_of(chain.as_ref(), marks, reading.header.base);
        Ok(Bound::Journal(OpenJournal {
            journal,
            id: journal_id,
            history,
            header_base: reading.header.base,
            after: checkpoint::AfterBase::of(&reading, base, self.served_size(id)),
            appended: Vec::new(),
        }))
    }

    /// Whether the place of the journal of zone `id` is one that the held open of the writer takes,
    /// before a new journal is made there: `zones` and the folder of the zone directories, not
    /// links, and the journal, where it stands, a regular file. Otherwise the words of the place
    /// and its way out, before the file `updates.jnl.new` or a row of the ledger is made.
    fn held_place(&self, id: &ZoneId) -> Result<(), String> {
        match zone_store::journal::held::read(&self.roots.state.path, id) {
            Ok(_) => Ok(()),
            Err(unread) => Err(format!("{unread}. {}", unread.way_out())),
        }
    }

    /// Make the first journal of zone `id` in the order of a new journal: the file
    /// `updates.jnl.new`, synced; the row in the ledger, with the zone, the header base and the
    /// first revision `revision`; the move into place; and the record in place. A step that fails
    /// leaves what the steps before it made, and the next writer finishes it
    /// (`ConfigManager::finish_journal`), or `bound` records in place a journal that `updates.jnl`
    /// holds. No append goes to the journal before the record in place.
    pub(in crate::command) fn made_journal(
        &self,
        id: &ZoneId,
        revision: u64,
    ) -> Result<OpenJournal, UpdateFailed> {
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        // `bound` found no journal, but a name in place of it, such as a link to nothing, would
        // refuse the move into place after the row. Nothing is written for it.
        let path = zones_dir.join(id.as_str()).join(FILE);
        if std::fs::symlink_metadata(&path).is_ok() {
            return Err(UpdateFailed::failed(format!(
                "{} is there and holds no journal, so zone {id} takes no update",
                path.display()
            )));
        }
        self.held_place(id).map_err(UpdateFailed::failed)?;
        let header = Header {
            zone: id.clone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones_dir, &header)
            .map_err(|error| UpdateFailed::failed(error.to_string()))?;
        self.control
            .record_journal(
                header.id.octets(),
                id.as_str(),
                header.base,
                header.base_checksum,
                Revision::new(revision),
            )
            .map_err(CommandError::from)?;
        let journal = Journal::place(&zones_dir, id)
            .map_err(|error| UpdateFailed::failed(error.to_string()))?;
        self.control
            .record_in_place(header.id.octets())
            .map_err(CommandError::from)?;
        Ok(OpenJournal {
            journal,
            id: header.id.octets(),
            history: history_start(&header),
            header_base: header.base,
            after: checkpoint::AfterBase::starting(self.served_size(id)),
            appended: Vec::new(),
        })
    }
}

impl crate::command::Locked<'_> {
    /// Serve the transaction that `journal` took at `place`, with the digest `history` after it,
    /// under the revision `revision`, as every writer of a change of a journal does after its
    /// append (step 16). The zone is unsettled until the publish returns: a zones hook that panics
    /// leaves the transaction on disk and the query path on the zones before it. Review found the
    /// head set before the publish, and the next update journaled against the zones before. The
    /// transaction is on disk, which is the commit: the zones are published alone, through their
    /// own hook, so the revision stays, and the readers of a new revision do not wake. Nothing else
    /// publishes while the lock of the applier is held. Then the head is at the journal, and the
    /// size of the zone, the carried bound of the room and a zone due for a checkpoint are noted.
    /// Gives the change as it is served.
    ///
    /// The times of the records come from the zone before the append, `from` where the writer gives
    /// it, else the zone that `live` serves, to the zone in `zones`. A serial move gives its
    /// candidate, because `live` serves the zone stopped while it waits.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::command) fn serve_append(
        &self,
        live: &settings::live::Live,
        id: &ZoneId,
        zones: zone::Zones,
        (journal, revision): (&OpenJournal, u64),
        (place, history): (JournalPlace, [u8; 32]),
        carried: room::Carried,
        from: Option<&zone::Zone>,
    ) -> Served {
        let snapshot = live.snapshot();
        match (
            from.or_else(|| snapshot.zones.iter().find(|zone| zone.id() == id)),
            zones.iter().find(|zone| zone.id() == id),
        ) {
            (Some(before), Some(after)) => {
                self.times_queue_frames(id, (before, after), &journal.appended);
            }
            _ => self.times_queue(crate::command::record_times::Pending::Unknown(id.clone())),
        }
        self.set_head(id, Head::Unsettled { known: place });
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
        let head = Head::At {
            place,
            history,
            revision,
            header_base: journal.header_base,
        };
        self.set_head(id, head);
        let served = Served(JournalAt {
            place,
            history,
            header_base: journal.header_base,
            revision,
        });
        // The checkpoint comes after the answer, as a command of its own. The size of the zone
        // after this transaction is carried to the next change, so no change counts the records
        // of the zone one by one.
        self.note_size(id, place, revision, journal.after.size());
        self.note_carried(id, carried, (place, history));
        if journal.after.due(self.checkpoint_limits()) {
            self.note_due(id, place, std::time::Instant::now());
        }
        served
    }
}

impl ConfigManager {
    /// Finish a journal of zone `id` that a crash left past step 2 of the order of a new journal,
    /// under the live revision `revision`. Where `updates.jnl.new` holds the current journal of the
    /// chain under that revision, and the ledger does not record it in place, the old file moves to
    /// `updates.jnl.replaced`, the new one into place, and the ledger records it in place. Any
    /// other `updates.jnl.new` moves to `updates.jnl.replaced`, so no writer meets it again: one
    /// made under an earlier revision has no anchor now, and the update makes a journal of its own.
    /// A journal that `updates.jnl` holds and the ledger records out of place is `bound`'s to
    /// record in place, after its checks, so an update that it refuses records nothing. The applier
    /// runs this before its check, and a journal command before its refusals. It gives the journal
    /// that it put in place, where it put one.
    pub(in crate::command) fn finish_journal(
        &self,
        id: &ZoneId,
        revision: u64,
    ) -> Result<Option<[u8; 16]>, UpdateFailed> {
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let path = zones_dir.join(id.as_str()).join(FILE);
        let ledger = |error: state::StoreError| UpdateFailed::from(CommandError::from(error));
        let aside = |at: Name| {
            move_aside(&zones_dir, id, at, "replaced").map_err(|error| {
                UpdateFailed::failed(format!(
                    "a journal of zone {id} cannot be moved aside: {error}"
                ))
            })
        };
        // The header alone, held, so nothing at the place of the `.new` makes the writer wait. A
        // `.new` that no row names can be a copy that a crash cut short, as long as the journal it
        // copies, and only its header says which journal it holds. A `.new` of the current journal
        // is read whole as it goes into place. A name that is not a directory, or a link, in place
        // of the zone or of `zones/` holds no new journal, and `bound` refuses the update for its
        // own reason.
        let read = match held::reader(&zones_dir, id, Name::New) {
            Ok(Some(new)) => match Header::read_from(&mut new.into_file()) {
                Ok(header) => Ok(Some(header)),
                Err(zone::journal::HeaderReadError::Header(_)) => Ok(None),
                Err(zone::journal::HeaderReadError::Io(error)) => Err(error.to_string()),
            },
            Ok(None) | Err(held::Unread::NotDirectory(_) | held::Unread::DirectoryLink(_)) => {
                return Ok(None);
            }
            Err(unread) => Err(format!("{unread}. {}", unread.way_out())),
        };
        match read {
            Ok(header) => {
                let header = header.filter(|header| header.zone == *id);
                let current = match &header {
                    Some(header) => self.is_current_out_of_place(id, revision, header)?,
                    None => false,
                };
                match header.filter(|_| current) {
                    Some(header) => {
                        if std::fs::symlink_metadata(&path).is_ok() {
                            aside(Name::Journal)?;
                        }
                        Journal::place(&zones_dir, id)
                            .map_err(|error| UpdateFailed::failed(error.to_string()))?;
                        self.control
                            .record_in_place(header.id.octets())
                            .map_err(ledger)?;
                        tracing::warn!(zone = %id, "finished a new journal that the last writer left");
                        return Ok(Some(header.id.octets()));
                    }
                    None => {
                        tracing::warn!(
                            zone = %id,
                            "a new journal that is not the current one, moved aside"
                        );
                        aside(Name::New)?;
                    }
                }
            }
            Err(error) => {
                return Err(UpdateFailed::failed(format!(
                    "a new journal of zone {id} cannot be read: {error}"
                )));
            }
        }
        Ok(None)
    }

    /// Make the missing current journal of zone `id` again as a remake, before the row of the
    /// command of `writing`. The finish of a `.new` that an earlier writer left comes first, for
    /// every update of a held zone, and a finish that fails answers SERVFAIL with no row. Then a
    /// check that writes nothing: the zone is held, published, not stopped and settled; no
    /// `pending.jnl` is there; the ledger holds no row of the command; the zone has an anchor under
    /// the live revision, and its current journal is missing, in place or marked or listed, and not
    /// lost by the lost rule with the commands that wait at `received`. Where a check fails, this
    /// does nothing, and the update takes the path of today with its refusals. Where each holds,
    /// the remake goes through the order of a new journal, and a step that fails answers SERVFAIL,
    /// with no row of the command.
    ///
    /// Where the check reads the journal as lost, or the remake fails, the zone is named at its
    /// files with the reason, which [`ZonesHandle::zone_states`] gives the health report. The
    /// entry ends at the next update that passes the check, where `bound` accepts the zone, or at
    /// the next start.
    pub(in crate::command) fn remake_missing(
        &self,
        applying: &Applying<'_>,
        writing: Writing<'_>,
        id: &ZoneId,
    ) -> Result<(), UpdateFailed> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        let published = live.snapshot();
        let revision = published.revision;
        if revision == settings::live::Live::NOTHING_PUBLISHED {
            return Ok(());
        }
        // A zone turned off makes no journal again: it takes no update.
        let Some(held) = published
            .zones
            .iter()
            .find(|held| held.origin() == Origin::Operator && held.id() == id && held.enabled())
        else {
            return Ok(());
        };
        // A writer finishes what an earlier writer left first: a `.new` of a remake that failed or
        // stopped after step 1 or 2. A finish that fails is a remake that fails. Before the policy
        // and `query_from`.
        self.finish_journal(id, revision.value())
            .inspect_err(|failure| {
                self.set_at_files(
                    id,
                    format!("a journal that an earlier writer left cannot be finished: {failure}"),
                );
            })?;
        // A frozen zone takes no update, so it makes no journal again either: a journal made again
        // would hold no freeze, and would thaw the zone without a thaw. The stop of a zone that
        // waits for its `SerialMove` is the move's own, which it lifts. Any other stop holds the
        // remake back, for a move too.
        let own = matches!(writing, Writing::SerialMove)
            && held.stopped().is_some()
            && self.witness_wait_of(id).as_deref() == held.stopped();
        let stopped = held.stopped().is_some() && !own;
        if writing.refused(
            applying,
            held,
            published.server.zone_defaults().query_from(),
        ) || stopped
            || held.frozen().is_some()
            || matches!(self.head(id), Some(Head::Unsettled { .. }))
        {
            return Ok(());
        }
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let directory = zones_dir.join(id.as_str());
        let present = |path: &std::path::Path| std::fs::symlink_metadata(path).is_ok();
        // A name that is not a directory, a link to nothing included, in place of the directory
        // of the zone or of `zones/` makes a journal that does not read, not a missing one.
        let not_a_directory = |path: &std::path::Path| {
            present(path) && !std::fs::metadata(path).is_ok_and(|kind| kind.is_dir())
        };
        if present(&directory.join("pending.jnl"))
            || present(&directory.join(FILE))
            || not_a_directory(&directory)
            || not_a_directory(&zones_dir)
        {
            return Ok(());
        }
        if !matches!(writing.recorded(&self.control), Ok(false)) {
            return Ok(());
        }
        let Ok(Some(record)) = self.recorded_generation(revision) else {
            return Ok(());
        };
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str());
        let listed = record.unmarked.iter().any(|zone| zone == id.as_str());
        let Ok(Some((chain, journals))) = self.chain_of_zone(id, revision, marks, listed, None)
        else {
            return Ok(());
        };
        let current = chain.current();
        let in_place = journals
            .iter()
            .any(|journal| journal.journal == current && journal.row.in_place);
        // A journal never in place took no append: the zone takes a first journal, as `bound`
        // reads it.
        if !(in_place || marks.is_some() || listed) {
            return Ok(());
        }
        let Ok(pairs) = self.known_pairs(id, &chain, &journals, marks) else {
            return Ok(());
        };
        let known = Known {
            in_place,
            waiting: self.waiting_names(id),
        };
        if let Some(lost) = lost(&chain, FileReading::Missing, pairs, known) {
            self.set_at_files(
                id,
                format!(
                    "the journal is lost, and no update makes it again while this holds: {lost}"
                ),
            );
            return Ok(());
        }
        // The check passed, so what an earlier refusal or failure named ends here.
        self.at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
        let header = Header {
            zone: id.clone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Remake {
                from: Some(zone::journal::JournalId::new(current)),
            }),
        };
        let failed = |error: &dyn std::fmt::Display| {
            tracing::error!(zone = %id, %error, "the missing journal of the zone cannot be made again");
            self.set_at_files(
                id,
                format!("the remake of the missing journal did not finish: {error}"),
            );
            UpdateFailed::failed(format!(
                "the missing journal of zone {id} cannot be made again: {error}"
            ))
        };
        self.held_place(id).map_err(|error| failed(&error))?;
        Journal::write_new(&zones_dir, &header).map_err(|error| failed(&error))?;
        self.control
            .record_replacement(
                header.id.octets(),
                id.as_str(),
                header.base,
                header.base_checksum,
                revision,
                state::Replacement::Remake {
                    from: Some(current),
                },
                // This process holds the freeze state of the zone where its start read it with no
                // doubt, and a frozen zone makes no journal again.
                match self.freeze_state_held(id) {
                    true => state::FreezeRead::Held,
                    false => state::FreezeRead::Unread,
                },
            )
            .map_err(|error| failed(&error))?;
        Journal::place(&zones_dir, id).map_err(|error| failed(&error))?;
        self.control
            .record_in_place(header.id.octets())
            .map_err(|error| failed(&error))?;
        // A head of the zone names the journal that the remake replaced. The zone that serves
        // holds every transaction of the new journal, which holds none, so the head moves to its
        // start. Otherwise `bound` reads the new journal as one that is lost or differs, as it did
        // after the wake of an owed move.
        if let Some(Head::At { .. }) = self.head(id) {
            self.set_head(
                id,
                Head::At {
                    place: JournalPlace {
                        journal: header.id.octets(),
                        sequence: header.base,
                    },
                    history: history_start(&header),
                    revision: revision.value(),
                    header_base: header.base,
                },
            );
        }
        tracing::warn!(zone = %id, "made the missing journal of the zone again as a remake");
        Ok(())
    }

    /// Name zone `id` at its files with `reason`, in place of an earlier reason.
    pub(in crate::command) fn set_at_files(&self, id: &ZoneId, reason: String) {
        self.at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), Arc::from(reason));
    }

    /// Whether `header`, the header of `updates.jnl.new`, names the current journal of the chain
    /// of zone `id` under `revision`, and the ledger records it out of place. The chain
    /// reads `updates.jnl` as the file, and never the new one, so a new journal that the ledger
    /// does not link cannot take the anchor from the journal in place.
    fn is_current_out_of_place(
        &self,
        id: &ZoneId,
        revision: u64,
        header: &Header,
    ) -> Result<bool, UpdateFailed> {
        // Through held directories, so a named pipe at the place reads as no journal at once.
        let file = zone_store::journal::held::read(&self.roots.state.path, id)
            .ok()
            .flatten()
            .and_then(|bytes| Header::read(&bytes).ok())
            .map(|(file, _)| file)
            .filter(|file| file.zone == *id);
        let Some((chain, journals)) = self.chain_under(id, revision, file.as_ref())? else {
            return Ok(false);
        };
        let journal = header.id.octets();
        Ok(chain.current() == journal
            && journals
                .iter()
                .any(|row| row.journal == journal && !row.row.in_place))
    }

    /// The chain of zone `id` under `revision`, with the marks and the list of that revision and
    /// `header` as the header of `updates.jnl`, or `None` where the zone has no anchor.
    fn chain_under(
        &self,
        id: &ZoneId,
        revision: u64,
        header: Option<&Header>,
    ) -> Result<Option<(Chain, Vec<state::ZoneJournal>)>, UpdateFailed> {
        let failed = |error: &dyn std::fmt::Display| {
            UpdateFailed::failed(format!(
                "the ledger or the record of revision {revision} cannot say which journal of zone \
                 {id} is current: {error}"
            ))
        };
        let record = self
            .recorded_generation(Revision::new(revision))
            .map_err(|error| failed(&error))?
            .ok_or_else(|| failed(&"no record"))?;
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str());
        let listed = record.unmarked.iter().any(|zone| zone == id.as_str());
        self.chain_of_zone(id, Revision::new(revision), marks, listed, header)
            .map_err(|error| failed(&error))
    }
}

/// The answer of an update whose identifier the ledger already holds: its first outcome, where the
/// row is of this change.
fn answer_of_recorded(
    recorded: state::Recorded,
    summary: &str,
    command: &Command,
) -> Result<UpdateDone, UpdateFailed> {
    if recorded.revision.is_some() {
        return Err(CommandError::NotARevision { id: recorded.id }.into());
    }
    // One identifier names one change. The summary names the zone and a digest of the update, so
    // an identifier reused for another change is refused rather than answered with the first
    // outcome.
    if recorded.summary != summary || recorded.origin != command.origin {
        return Err(UpdateFailed::failed(format!(
            "command {} was another change, of another zone or from another origin",
            recorded.id
        )));
    }
    match recorded.state {
        CommandState::Activated => Ok(UpdateDone::Repeated),
        CommandState::Failed => Err(recorded
            .problem
            .as_deref()
            .and_then(UpdateFailed::from_problem)
            .unwrap_or_else(|| {
                CommandError::AlreadyFailed {
                    id: recorded.id.clone(),
                    problem: recorded
                        .problem
                        .clone()
                        .unwrap_or_else(|| "no reason was recorded".to_string()),
                }
                .into()
            })),
        state => Err(CommandError::Unfinished {
            id: recorded.id,
            state,
        }
        .into()),
    }
}

/// The code that the query path gives an update of a zone that this server does not serve, a zone
/// turned off or one that the set does not hold, for the set `zones`.
/// REFUSED for a zone turned off at the name of the zone section, as for a name outside every
/// zone. NOTAUTH where a zone of an operator that answers covers that name and a rule of it names
/// the sender. The sender must also be inside the `query_from` of that zone: its own, or else
/// `table`, the list of `[zones]`. REFUSED otherwise, which tells a stranger nothing. Review found NOTAUTH going to a
/// sender outside the list.
fn unserved_rcode(
    zones: &zone::Zones,
    update: &dns_proto::Update<'_>,
    from: &zone::Sender,
    table: &[dns_proto::IpNet],
) -> Rcode {
    let section = &update.zone().name;
    if zones.turned_off_at(section).is_some() {
        return Rcode::REFUSED;
    }
    let sender = from.address();
    let named = zones
        .covering_in(section, Origin::Operator)
        .is_some_and(|zone| {
            zone.overrides()
                .query_from()
                .unwrap_or(table)
                .iter()
                .any(|range| range.contains(sender))
                && zone
                    .policy()
                    .is_some_and(|policy| policy.names_sender(from))
        });
    match named {
        true => Rcode::NOTAUTH,
        false => Rcode::REFUSED,
    }
}

/// What a zone that takes no update as its journal says answers, or a zone turned off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneState {
    /// `zone.toml` turns the zone off: it answers no name and takes no update.
    Off,
    /// The zone answers SERVFAIL and takes no update: its files are known to be behind its
    /// journal.
    Stopped,
    /// The zone serves its files and takes no update: nothing places its files against its
    /// journal, a change of the configuration served the files after an update, or an update
    /// could not make its missing journal again.
    AtFiles,
    /// An append to the journal, or the publish after it, did not finish. The answers of the zone
    /// can hold that update or not, and come from its files once a later change of the
    /// configuration served the files. It takes no update in this process.
    Unsettled,
}

/// Zones at their files, each with the reason.
pub(in crate::command) type AtFiles = Vec<(ZoneId, Arc<str>)>;

/// Each zone that a record marks at one place as both base and head, and does not list, with that
/// place, by id ([`marked_at_head`]).
pub(in crate::command) type MarkedAtHead = std::collections::HashMap<ZoneId, state::JournalPlace>;

/// The zones that `record` marks at one place as both base and head, as a checkpoint or a thaw
/// marks them, and does not list as unmarked. The files of such a zone hold its journal up to that
/// place, so a head of an earlier revision at that place does not name the zone at its files
/// ([`ZonesHandle::zone_states`]). Built once per record, so each zone is found by its key.
pub(in crate::command) fn marked_at_head(record: &crate::ConfigGeneration) -> MarkedAtHead {
    let unmarked: HashSet<&str> = record.unmarked.iter().map(String::as_str).collect();
    record
        .journals
        .iter()
        .filter(|marks| marks.base == marks.head && !unmarked.contains(marks.zone.as_str()))
        .filter_map(|marks| {
            let id = ZoneId::new(&marks.zone).ok()?;
            Some((
                id,
                state::JournalPlace {
                    journal: marks.head.journal,
                    sequence: marks.head.sequence,
                },
            ))
        })
        .collect()
}

/// What the start did with the journal of each zone (`ZonesHandle::replay_and_publish`).
#[derive(Debug, Default, Clone)]
pub struct Replayed {
    /// The zones whose journal was replayed, with the count of transactions past the base.
    pub replayed: Vec<(ZoneId, usize)>,
    /// The zones whose journal the start cut: a torn append cut, or a header cut short moved aside.
    pub cut: Vec<ZoneId>,
    /// Each short frame that the start cut and synced: the zone, the journal, and the last whole
    /// transaction before it. A torn row of a change of records settles by it.
    pub(in crate::command) torn: Vec<(ZoneId, [u8; 16], u64)>,
    /// The zones whose files are known to be behind their journal, with the reason. Each is stopped
    /// ([`zone::Zone::with_stopped`]) and answers SERVFAIL until the process ends or a generation
    /// deletes the zone.
    pub stopped: Vec<(ZoneId, String)>,
    /// The zones that serve their files and take no update, with the reason: nothing places their
    /// files against the journal. The files can lack an answered update in the cases where the
    /// files are behind the journal.
    pub at_files: Vec<(ZoneId, String)>,
    /// The head of each replayed zone, which [`ConfigManager::settle_replayed`] sets once the
    /// snapshot is published.
    heads: Vec<(ZoneId, Head)>,
    /// The header of each journal whose file base a prune raised above the ledger, which the
    /// start records once the snapshot is published, for a zone that it does not stop.
    raised: Vec<(ZoneId, Header)>,
    /// The zones whose journal the next start repairs before it serves them, with the repair,
    /// where the reading wrote nothing ([`ReadFor::Generation`]).
    repairs: Vec<(ZoneId, &'static str)>,
    /// The zones whose journal ends in a freeze that stands, with the freeze. The start publishes
    /// each one frozen, where it does not stop it.
    pub frozen: Vec<(ZoneId, zone::journal::Frozen)>,
    /// Each zone that the reading of the start read, for the freeze state of each.
    pub(in crate::command) read: Vec<ZoneId>,
    /// Each zone whose freeze state the reading found not certain, with why. Every reader finds
    /// it, and the start keeps it.
    pub(in crate::command) doubts: Vec<(ZoneId, witness::FreezeDoubt)>,
    /// What the reading of each barred zone proved, until the set is known.
    proofs: Vec<(ZoneId, proof::Proof)>,
    /// The source of each barred zone that the replay of the start read. One that is not here
    /// proves nothing.
    sources: BTreeMap<ZoneId, Source>,
    /// The zones of [`Self::stopped`] that the rule of the signed versions stopped.
    by_signing: HashSet<ZoneId>,
}

impl Replayed {
    /// The source that the replay of the start proved for the barred zone `id`.
    pub(in crate::command) fn source_of(&self, id: &ZoneId) -> &Source {
        self.sources.get(id).unwrap_or(&Source::Unknown)
    }

    /// The head that the replay of the start gives zone `id`, where it replayed the zone.
    pub(in crate::command) fn head_of(&self, id: &ZoneId) -> Option<Head> {
        self.heads
            .iter()
            .find(|(zone, _)| zone == id)
            .map(|(_, head)| *head)
    }

    /// Whether the start publishes the replayed snapshot: where the revision is not live yet, or
    /// where [`Replayed::replayed`] names a zone, which the snapshot holds after its checks, or
    /// where [`Replayed::stopped`] names a zone, which the snapshot holds stopped. The reconcile of
    /// the start can publish the revision first, with each journal replayed. The start still
    /// publishes what its own reading decided, which can differ where it writes.
    fn needs_publish(&self, live: u64, revision: u64) -> bool {
        live != revision
            || !self.replayed.is_empty()
            || !self.stopped.is_empty()
            || !self.frozen.is_empty()
    }
}

/// Who reads a journal through `ConfigManager::replay_one`. The start can cut a torn append and
/// move a header cut short aside. The check of a generation runs while the server serves, and
/// writes nothing: it answers as the start would after those writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum ReadFor {
    Start,
    /// The start, for a zone that it can serve only signed. It cuts a torn append, which the proof
    /// of the journal takes anyway. A header cut short stays, and the ledger takes no base.
    Proof,
    Generation,
    /// The proof of the source of a decided change (`ConfigManager::target_source`). It answers as a
    /// start, writes nothing, and does not compare the journal with the head of this process,
    /// because the change can add transactions of its own to it.
    Target,
}

/// The held zones that the check of an update reads ([`ConfigManager::held_replays`]): each one
/// that replays, and each one that the reading stops for its journal, with the reason.
#[derive(Debug, Default)]
pub(in crate::command) struct Held {
    replays: Vec<zone::Zone>,
    stops: Vec<(ZoneId, Arc<str>)>,
}

/// Why the start stops a zone (`ConfigManager::replay_one`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Stop {
    /// The journal is lost, does not read, does not hold its marks, or does not replay.
    Journal(String),
    /// A read of the journal did not work: for a fault of the disk, for the memory of the process,
    /// or because the file changed. It stops the zone as [`Stop::Journal`] does, but it proves
    /// nothing of the journal.
    Unread(String),
    /// A read of the ledger, or a write that the reading makes, failed, so nothing says whether
    /// the journal is whole. The start stops the zone, which is the safe side, and a remake must
    /// not read it as a journal to replace.
    Failed(String),
    /// The journal differs from what this process wrote: the file does not end at the head `At`
    /// of the zone, or holds another history up to it. This process stops the zone. A
    /// start has no head, and reads the journal again by its own rules, so no reason of this kind
    /// says what the next start does.
    Differs(String),
}

/// The reason of the stop of a zone whose start could not append the thaw that its running
/// generation commits.
pub(in crate::command) const THAW_NOT_APPENDED: &str =
    "the thaw of its generation is not in its journal, and the start could not append it";

impl Stop {
    /// The stop of a start that could not append the thaw that its running generation commits.
    fn thaw_not_appended() -> Self {
        Self::Journal(THAW_NOT_APPENDED.to_string())
    }

    /// Whether this is the stop of [`Stop::thaw_not_appended`], whose running generation holds the
    /// freeze state of the zone, thawed.
    pub(in crate::command) fn is_thaw_not_appended(&self) -> bool {
        matches!(self, Self::Journal(reason) if reason == THAW_NOT_APPENDED)
    }

    /// The doubt of the freeze state of the zone that this stop leaves: a read or a write that
    /// failed says nothing of the journal, so its way out touches no journal.
    fn doubt(&self) -> witness::FreezeDoubt {
        match self {
            Self::Failed(_) | Self::Unread(_) => witness::FreezeDoubt::Failed,
            Self::Journal(_) | Self::Differs(_) => witness::FreezeDoubt::Unread,
        }
    }

    /// The words of a refusal of a checkpoint, a freeze or a thaw that this stop is in the way of,
    /// true for its cause: the next start stops the zone for a stop of the journal, and for a
    /// journal that differs from what this process wrote, a start reads it again.
    pub(in crate::command) fn refusal(&self) -> String {
        match self {
            Self::Journal(reason) | Self::Unread(reason) | Self::Failed(reason) => {
                format!("the next start stops it for its journal: {reason}")
            }
            Self::Differs(reason) => format!(
                "this process stops it for its journal until a start of the server reads the \
                 journal again: {reason}"
            ),
        }
    }
}

impl Stop {
    /// A stop of zone `id` for `reason` after `reading` said yes or failed, where `unread` says
    /// whether the chain of the zone could not be read before it.
    fn of_reading<T>(
        id: &ZoneId,
        unread: bool,
        reading: &Result<T, state::StoreError>,
        reason: &str,
    ) -> Self {
        match reading {
            Ok(_) if !unread => Self::Journal(reason.to_string()),
            Ok(_) => Self::Failed(reason.to_string()),
            Err(error) => {
                tracing::warn!(
                    zone = %id,
                    %error,
                    "the ledger cannot say where the journal of the zone ends"
                );
                Self::Failed(reason.to_string())
            }
        }
    }
}

impl Stop {
    /// A stop for a transaction that does not replay, where `unread` says whether the chain of the
    /// zone could not be read before it. A replay starts from the files, which no stop empties. So
    /// a replay onto a stopped zone is a defect of this build, and says nothing of the journal.
    fn of_replay(error: &zone::ReplayError, unread: bool) -> Self {
        match error {
            zone::ReplayError::Stopped { .. } => Self::Failed(error.to_string()),
            error if unread => Self::Failed(error.to_string()),
            error => Self::Journal(error.to_string()),
        }
    }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Journal(reason)
            | Self::Unread(reason)
            | Self::Failed(reason)
            | Self::Differs(reason) => f.write_str(reason),
        }
    }
}

/// The freeze that stands in `reading`, or why the order of its marks is one that no writer makes
/// (`zone::journal::Outline::state`), as the reason of a stop.
fn frozen_of(reading: &zone::journal::Outline) -> Result<Option<zone::journal::Frozen>, String> {
    reading
        .state()
        .map(zone::journal::Freezing::frozen)
        .map_err(|error| format!("the marks of the journal are out of order: {error}"))
}

/// The freeze that the journal of zone `id` in `bytes` ends in, read as the replay reads it. A
/// journal that does not read, that holds another zone, that is damaged, or whose marks are out of
/// order gives the reason, as the replay stops such a zone. A torn last frame is no reason: the
/// replay cuts it and reads the frames before it.
pub(in crate::command) fn freeze_in(
    id: &ZoneId,
    bytes: &[u8],
) -> Result<Option<zone::journal::Frozen>, String> {
    let reading = zone::journal::outline(bytes)
        .map_err(|error| format!("the journal does not read: {error}"))?;
    if reading.header.zone != *id {
        return Err(format!(
            "the journal holds zone {}, not zone {id}",
            reading.header.zone
        ));
    }
    if let zone::journal::End::Damaged { offset, why } = reading.end {
        return Err(format!("the journal is damaged at octet {offset}: {why:?}"));
    }
    frozen_of(&reading)
}

/// Whether the thaw `thaw`, which a revision commits with the marks `marks`, waits to be appended
/// to the journal of `reading`: the marks are the thaw as both base and head, the last whole
/// transaction is its freeze, at the sequence before it and the serial it starts from, and the
/// thaw made again from its record has the checksum of the marks. A journal
/// that holds the thaw already, or that differs in any of these, is read by the rules of its marks.
pub(in crate::command) fn thaw_pending(
    reading: &zone::journal::Outline,
    marks: &crate::generation::ZoneMarks,
    thaw: &crate::generation::ThawRecord,
) -> bool {
    let Ok(mark) = thaw.mark(reading.header.id.octets()) else {
        return false;
    };
    let freeze = reading.frames.last();
    marks.base == mark
        && marks.head == mark
        && thaw.zone == reading.header.zone.as_str()
        && freeze.is_some_and(|freeze| {
            freeze.kind == zone::journal::Kind::Freeze
                && freeze.sequence.checked_add(1) == Some(thaw.sequence)
                && freeze.serial_after == thaw.serial_before
        })
}

/// What a revision records of the journal of one zone: its marks, whether it lists the zone as
/// unmarked, and the thaw of the zone that it commits.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::command) struct ZoneRecord<'a> {
    pub(in crate::command) marks: Option<&'a crate::generation::ZoneMarks>,
    pub(in crate::command) listed: bool,
    pub(in crate::command) thaw: Option<&'a crate::generation::ThawRecord>,
}

impl<'a> ZoneRecord<'a> {
    /// What generation `record` records of zone `id`.
    pub(in crate::command) fn in_generation(
        record: &'a crate::generation::ConfigGeneration,
        id: &ZoneId,
    ) -> Self {
        Self::of(&record.journals, &record.unmarked, &record.thaws, id)
    }

    /// What the marks `marks` of a new generation record of zone `id`.
    pub(in crate::command) fn in_marks(marks: &'a crate::generation::Marks, id: &ZoneId) -> Self {
        Self::of(&marks.zones, &marks.unmarked, &marks.thaws, id)
    }

    fn of(
        journals: &'a [crate::generation::ZoneMarks],
        unmarked: &'a [String],
        thaws: &'a [crate::generation::ThawRecord],
        id: &ZoneId,
    ) -> Self {
        Self {
            marks: journals.iter().find(|marks| marks.zone == id.as_str()),
            listed: unmarked.iter().any(|zone| zone == id.as_str()),
            thaw: thaws.iter().find(|thaw| thaw.zone == id.as_str()),
        }
    }
}

/// Why a zone serves its files and takes no update, where nothing places its files against its
/// journal, as the reading found it. A refusal that names a way out matches on it, so each reason
/// gets the way that works for it. Its text is the reason that the state of the zone and each
/// refusal give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum AtFilesReason {
    /// The journal file is missing, and the ledger cannot be read, so nothing says whether
    /// the zone had one. Nothing changes until the ledger reads again.
    LedgerUnread,
    /// The journal is missing and not lost: the zone has an anchor, or the revision marks
    /// or lists it. The next update makes the journal again, as a remake.
    JournalMissing,
    /// The journal is missing, the revision lists the zone as unmarked, and the zone has no anchor.
    MissingUnmarked,
    /// The revision lists the zone as unmarked, so nothing says which transactions its files hold.
    /// A checkpoint by hand binds the journal to them.
    Unmarked,
    /// The ledger does not say that the journal was made while this revision was served. The zone
    /// takes no update until a start replays the journal, and a remake makes it again.
    NotMadeWhileServed,
}

impl core::fmt::Display for AtFilesReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::LedgerUnread => {
                "the ledger cannot be read, so nothing says whether the zone had a journal"
            }
            Self::JournalMissing => "the journal is missing, and the next update makes it again",
            Self::MissingUnmarked => {
                "the journal is missing, and the revision lists the zone as unmarked"
            }
            Self::Unmarked => {
                "the revision lists the zone as unmarked, so nothing says which transactions its \
                 files hold"
            }
            Self::NotMadeWhileServed => {
                "the ledger does not say that the journal was made while this revision was \
                 served, so nothing says which transactions its files hold"
            }
        })
    }
}

/// The journal of one zone replayed onto it.
#[derive(Default)]
pub(in crate::command) struct OneReplay {
    /// The zone after the replay and its head, where a transaction past the base was replayed.
    replayed: Option<(zone::Zone, Head)>,
    count: usize,
    /// What the start cut from the journal, where it cut something.
    cut: Option<&'static str>,
    /// The journal and the last whole transaction before a short frame that the start cut and
    /// synced, where it cut one.
    torn: Option<([u8; 16], u64)>,
    /// What the next start writes to the journal before it serves the zone, where a reading that
    /// writes nothing found such a repair and left it ([`ReadFor::Generation`]).
    repair: Option<&'static str>,
    /// Why the zone serves its files and takes no update, where nothing places its files against
    /// the journal.
    pub(in crate::command) at_files: Option<AtFilesReason>,
    /// The freeze that stands, where the journal ends in one.
    frozen: Option<zone::journal::Frozen>,
    /// The header of a file whose base a prune raised above the ledger, which the start records
    /// once the zone runs ([`ConfigManager::record_raised`]).
    raised: Option<Header>,
    /// The journal of the zone is missing while the zone serves its files, and the ledger or the
    /// revision knows that it had one, so a freeze in it can be lost.
    gone: bool,
    /// The id of the journal that the reading read whole, whose writer the ledger says.
    journal: Option<[u8; 16]>,
    /// The journal that the start read and opened for its appends, with its last frame.
    held: Option<(Journal, proof::JournalEnd)>,
}

impl OneReplay {
    /// The zone after the replay, where a transaction past the base was replayed.
    pub(in crate::command) fn into_replayed(self) -> Option<zone::Zone> {
        self.replayed.map(|(zone, _)| zone)
    }

    /// The freeze that stands, where the journal ends in one.
    pub(in crate::command) fn frozen(&self) -> Option<zone::journal::Frozen> {
        self.frozen
    }

    /// Whether the journal of the zone is gone while it serves its files, and the ledger or the
    /// revision knows that it had one.
    pub(in crate::command) fn journal_gone(&self) -> bool {
        self.gone
    }

    /// The serial of the zone after the replay, where a transaction past the base was replayed.
    pub(in crate::command) fn replayed_serial(&self) -> Option<Serial> {
        self.replayed.as_ref().map(|(zone, _)| zone.soa().serial)
    }

    /// The zone after the replay, where a transaction past the base was replayed.
    pub(in crate::command) fn replayed_zone(self) -> Option<zone::Zone> {
        self.replayed.map(|(zone, _)| zone)
    }

    /// A zone that serves its files, for `reason`.
    fn at_files(reason: AtFilesReason) -> Self {
        Self {
            at_files: Some(reason),
            ..Self::default()
        }
    }

    /// [`OneReplay::at_files`] for a journal that is gone, which the zone had.
    fn gone(reason: AtFilesReason) -> Self {
        Self {
            gone: true,
            ..Self::at_files(reason)
        }
    }
}

/// An open journal with the random id of its header, which the ledger records beside the
/// sequence of each transaction.
pub(in crate::command) struct OpenJournal {
    journal: Journal,
    id: [u8; 16],
    /// The digest of the journal as it stands ([`history_of`]).
    history: [u8; 32],
    /// The base in the header of the journal ([`Head::At`]).
    header_base: u64,
    /// The transactions after the base of the zone, which the triggers of a checkpoint count.
    after: checkpoint::AfterBase,
    /// The transactions of the last append, which [`ConfigManager::serve_append`] gives the times
    /// of the records from.
    appended: Vec<Transaction>,
}

/// A journal at a place, with its digest there and the base of its header, under a revision:
/// the head of a zone at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalAt {
    place: JournalPlace,
    history: [u8; 32],
    header_base: u64,
    revision: u64,
}

/// The journal of a zone as it stands before a change of records appends to it. Only an open
/// journal makes one ([`OpenJournal::before`]), so it is the journal as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Before(JournalAt);

/// A change that a journal took and the zone serves. Only [`ConfigManager::serve_append`] makes
/// one, after the publish, so it names a place that the journal holds and the head that the zone
/// serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Served(JournalAt);

impl JournalAt {
    fn head(self) -> Head {
        Head::At {
            place: self.place,
            history: self.history,
            revision: self.revision,
            header_base: self.header_base,
        }
    }
}

impl Before {
    /// The place that the journal holds.
    pub(in crate::command) fn place(self) -> JournalPlace {
        self.0.place
    }

    /// The place of the next append: the sequence after, in the same journal.
    pub(in crate::command) fn intended(self) -> Option<JournalPlace> {
        let sequence = self.0.place.sequence.checked_add(1)?;
        Some(JournalPlace {
            sequence,
            ..self.0.place
        })
    }

    /// The revision that the change runs under.
    pub(in crate::command) fn revision(self) -> u64 {
        self.0.revision
    }

    /// The head of the zone at the journal as it stands.
    pub(in crate::command) fn head(self) -> Head {
        self.0.head()
    }
}

impl Served {
    /// The place of the change.
    pub(in crate::command) fn place(self) -> JournalPlace {
        self.0.place
    }

    /// The revision that the change ran under.
    pub(in crate::command) fn revision(self) -> u64 {
        self.0.revision
    }

    /// The head of the zone at the change.
    pub(in crate::command) fn head(self) -> Head {
        self.0.head()
    }
}

/// Why an append did not happen.
#[derive(Debug)]
pub(in crate::command) enum Append {
    /// A write to the disk failed: the transaction can be whole on the disk, short, or not
    /// there. `stage` says whether the write or the sync failed: after a sync
    /// that failed, a read can find the frame in the cache and not on the disk.
    Io { stage: AppendStage, reason: String },
    /// Refused before anything was written.
    Refused(String),
}

impl OpenJournal {
    /// The journal as it stands before an append, under the revision `revision`.
    pub(in crate::command) fn before(&self, revision: u64) -> Before {
        Before(JournalAt {
            place: self.place(),
            history: self.history,
            header_base: self.header_base,
            revision,
        })
    }

    /// The place that the journal holds before the next append.
    pub(in crate::command) fn place(&self) -> JournalPlace {
        JournalPlace {
            journal: self.id,
            sequence: self.journal.sequence(),
        }
    }

    /// The base in the header of the journal ([`Head::At`]).
    pub(in crate::command) fn header_base(&self) -> u64 {
        self.header_base
    }
}

/// The readers of the held zones and the change served with no publish that the tests of this
/// crate take.
#[cfg(test)]
mod testing {
    use super::{Head, Held, JournalAt, Served};

    impl Held {
        /// How many held zones replay, and how many stop, for a test.
        pub(in crate::command) fn counts_for_tests(&self) -> (usize, usize) {
            (self.replays.len(), self.stops.len())
        }
    }

    impl Served {
        /// A change served at `head`, which no publish made, for a test that a settlement refuses
        /// it.
        pub(in crate::command) fn forged(head: Head) -> Served {
            let Head::At {
                place,
                history,
                revision,
                header_base,
            } = head
            else {
                panic!("a head at a journal");
            };
            Served(JournalAt {
                place,
                history,
                header_base,
                revision,
            })
        }
    }
}

mod barrier;
mod generation_replay;
pub(in crate::command) mod held_set;
mod proof;
pub(in crate::command) use proof::{Absence, Frame, JournalEnd, Source};
mod replay;
mod scan;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(in crate::command) mod tests;
mod zone_states;
