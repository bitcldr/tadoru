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
use zone::Origin;
use zone::journal::{Added, Addition, Header, Kind, Removal, Removed, Transaction};

use super::{Command, CommandError, ConfigManager, Payload};
use crate::journal::chain::{Chain, Standing, chain, named_by, recorded};
use crate::journal::lost::{FileReading, Known, Lost, lost, lost_without_ledger};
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
    /// The update is refused because its zone is frozen, and it wrote nothing: REFUSED, as
    /// [`UpdateFailed::Refused`] is, and counted as refused. Its own case so that the answer can
    /// carry code 18 and the text `zone frozen` over a connection, as the query path answers an
    /// update of a frozen zone before the queue (`06-freeze-thaw.md`). The row says `failed` with
    /// REFUSED and that it was frozen, so a retry reads the same case back.
    #[error("{reason}")]
    Frozen { reason: String },
    /// The server cannot apply it, and wrote nothing: no zone published, a journal it cannot
    /// trust, a clock before 1970. The row says `failed`, and the answer is SERVFAIL.
    #[error("{reason}")]
    Failed { reason: String },
    /// The record of an ACME challenge is refused for now, and wrote nothing: its zone is turned
    /// off, stopped or frozen, and a later removal can apply (ADR-082). An update from a client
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
    /// The command itself failed: a repeated identifier that has not settled, an identifier of
    /// a change of the configuration, or a failure of the ledger.
    #[error("{0}")]
    Command(#[from] super::CommandError),
    /// Nobody waits for the update any more: its query is gone, or its deadline passed while it
    /// waited for the lock of the applier. It wrote nothing, and nothing answers it
    /// ([`ConfigManager::submit_update_while`]).
    #[error("nobody waits for the update any more, so it wrote nothing")]
    Abandoned,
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

    fn failed(reason: impl Into<String>) -> Self {
        Self::Failed {
            reason: reason.into(),
        }
    }

    /// The code of the answer to the client.
    pub fn rcode(&self) -> Rcode {
        match self {
            Self::Refused { rcode, .. } => *rcode,
            Self::Waits { .. } | Self::Frozen { .. } => Rcode::REFUSED,
            Self::Failed { .. } | Self::Unsettled { .. } | Self::Command(_) | Self::Abandoned => {
                Rcode::SERVFAIL
            }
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
    pub(super) fn from_problem(problem: &str) -> Option<Self> {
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
pub(super) enum Head {
    /// After this transaction, which this process appended and published while `revision` was the
    /// revision of the live snapshot, or which the start replayed and published under `revision`
    /// ([`ConfigManager::settle_replayed`]). `history` is the digest of the journal up to `place`
    /// ([`history_of`]). While that revision is live, the zone served is the zone this process
    /// built, and it holds the journal up to `place`. Under a later revision the head still binds
    /// the journal: it must be there, and hold `place` with the same history. A writer of the
    /// journal in this process other than `apply_update` and the start makes a new revision first
    /// or moves this head to what it wrote, or the next update reads the journal as lost.
    At {
        place: JournalPlace,
        history: [u8; 32],
        revision: u64,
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

/// The digest of a journal: its header, then each transaction by its sequence and checksum, each
/// step over the one before. The checksum of a frame covers that frame alone, so this is what ties
/// a journal to every frame it holds. Review found a valid frame replaced before the last one
/// passing a check of the last checksum.
pub(super) fn history_of(reading: &zone::journal::Reading) -> [u8; 32] {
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

pub(super) fn history_step(history: [u8; 32], sequence: u64, checksum: &[u8; 32]) -> [u8; 32] {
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

/// The command of an RFC 2136 update of zone `zone` from `sender` over `transport`, as the binary
/// submits it ([`ConfigManager::submit_update`]).
///
/// Its id is `update:` and 128 random bits in hex, so every update that arrives is its own command.
/// A derived id (`command_id`) would give two updates of the same change at one revision the same
/// id, because an update makes no revision. The second would then be answered as a repeat without
/// being applied, and the two would share the digest that the journal and the recovery read. An
/// update has no key of its own to retry with: a sender that sends it again sends a new update, and
/// the zone decides what it changes.
pub fn update_command(
    zone: zone::ZoneId,
    update: dns_proto::Update<'static>,
    sender: std::net::IpAddr,
    transport: tadoru_core::Transport,
) -> Command {
    let random: [u8; 16] = rand::random();
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let id = tadoru_core::CommandId::new(format!("update:{hex}")).unwrap_or_else(|| {
        // Thirty-nine characters, never empty and under the limit, so this cannot run. It is here
        // because the workspace lints deny `expect` outside tests.
        unreachable!("the id of an update is 39 characters")
    });
    Command {
        id,
        origin: tadoru_core::ChangeOrigin::DynamicUpdate {
            zone: zone.as_str().to_string(),
        },
        revision: None,
        payload: Payload::ZoneUpdate {
            zone,
            update,
            sender,
            transport,
        },
    }
}

/// The lock of the command applier, held. A check that must run under the lock takes it as its
/// first argument, and only [`ConfigManager::hold_applying`] makes one, from the lock of that
/// manager. So the compiler holds the check of the policy under the lock. Review found a test that
/// could not tell a check under the lock from one just before it.
pub(super) struct Applying<'a> {
    manager: &'a ConfigManager,
    _guard: std::sync::MutexGuard<'a, super::Gate>,
}

impl Drop for Applying<'_> {
    /// Publish the view of the zones before the lock goes, so the next reader sees what this
    /// writer left, and no reader sees half of it (`command/view.rs`). A writer that panics
    /// leaves a view whose states do not read, because what it changed is not known, and the next
    /// writer builds the view again.
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.manager.lose_view();
        } else {
            self.manager.publish_view();
        }
    }
}

impl ConfigManager {
    /// Take the lock of the command applier, as every writer does, as the proof of [`Applying`].
    /// The one way to take it, so every writer meets the gate: where [`ConfigManager::close`]
    /// closed the applier, or has begun to, the lock is let go at once and the writer refuses
    /// before it reads or writes anything. The flag is read with the lock held, so a close that
    /// began while this waited is seen.
    pub(super) fn hold_applying(&self) -> Result<Applying<'_>, super::Closed> {
        let guard = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == super::Gate::Closed || self.closing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(super::Closed);
        }
        Ok(Applying {
            manager: self,
            _guard: guard,
        })
    }

    /// Close the command applier, for a stop of the server.
    ///
    /// It says so first, and then takes the lock of the applier, so it returns only once the
    /// writer that holds the lock has finished: a command, an update, a checkpoint or a pass of
    /// the watcher. Every writer that gets the lock after the close began, including the ones that
    /// waited for it before the close, refuses with [`CommandError::Stopping`] before it reads or
    /// writes anything. After it returns, nothing writes the configuration, a journal or the
    /// ledger, and nothing publishes `Live`. A second close changes nothing, and nothing opens the
    /// gate again.
    pub fn close(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut gate = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *gate = super::Gate::Closed;
    }
}

/// Why the policy of `zone` refuses `update` from `sender` over `transport`, or `None` where it
/// lets the update in (ADR-071). DNS over HTTPS first, because the address of its sender can come
/// from a header of a proxy, and then the rules ([`zone::Zone::allows`]). The query path asks the
/// same before the queue. The command applier asks again under its lock, which `_applying` proves,
/// against the zone served then, because a generation can narrow or remove a rule while the update
/// waits. The reason names no address, because the row of the command keeps it, and a backup
/// keeps the row.
fn policy_refusal(
    _applying: &Applying<'_>,
    zone: &zone::Zone,
    update: &dns_proto::Update<'_>,
    (sender, transport): (std::net::IpAddr, tadoru_core::Transport),
    table: &[dns_proto::IpNet],
) -> Option<String> {
    let id = zone.id();
    // `query_from` of the zone, and else `table`, the one of `[zones]`, first, as the query path
    // reads it (`08-zone-defaults.md`). A generation can narrow the list while the update waits in
    // the queue, so the applier reads it again here. Its REFUSED carries no code, as a stranger's
    // does. Review found an update applied after its sender left the list.
    let sender = sender.to_canonical();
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
    if transport == tadoru_core::Transport::Https {
        return Some(format!(
            "zone {id} takes no update over DNS over HTTPS, whose sender a proxy can name"
        ));
    }
    let over = transport.label();
    (!zone.allows(update, sender, transport == tadoru_core::Transport::Udp)).then(|| {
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
        } => policy_refusal(applying, zone, update, (*sender, *transport), table).is_some(),
        // No policy reads the record of a challenge, and its own check runs under the lock.
        Payload::AcmeRecord(_) => false,
        _ => true,
    }
}

/// Who writes a change of records: a client with its update, which the policy of the zone holds,
/// or the server for an ACME challenge, which its placement or its add holds (ADR-082). The update
/// of a challenge is built under the lock, at the apex of the zone served then.
#[derive(Clone, Copy)]
enum Writer<'a> {
    Client(
        &'a dns_proto::Update<'static>,
        std::net::IpAddr,
        tadoru_core::Transport,
    ),
    Acme(&'a super::acme::AcmeRecord),
}

/// The digest that the transaction of `command` carries, which the recovery finds it by. The
/// record of an ACME challenge binds what it changes too (ADR-082).
fn journal_digest(command: &Command) -> [u8; 16] {
    match &command.payload {
        Payload::AcmeRecord(record) => super::acme::journal_digest(&command.id, &record.entry()),
        _ => command_digest(&command.id),
    }
}

/// [`journal_digest`] of the command of `row`, from the ledger, for the recovery of a start. A
/// command of origin `acme` without its entry is a ledger that cannot be read, and the digest of
/// its id alone would miss its transaction.
pub(super) fn row_digest(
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
                 found. Restore control.sqlite from a backup, or start with a fresh state root",
            ),
        }),
    }
}

/// What a scan of the journals of the zones found for the commands that wait at `received`.
#[derive(Debug, Default)]
pub(super) struct Scan {
    /// Every place of each wanted command, by the digest of its id, with the zone of its
    /// directory, in order and once each.
    pub places: std::collections::HashMap<[u8; 16], Vec<(String, JournalPlace)>>,
    /// The zones, by the name of their directory, whose scan is incomplete (ADR-079). The journal
    /// could not be synced or read, its header is damaged or names another zone, it is damaged
    /// after its header, its sequence is past what the ledger holds, or it is a link to nothing.
    /// Or the judge of `journaled_commands` gave a reason: the journal is lost, for example.
    pub unread: std::collections::BTreeSet<String>,
    /// Whether the directory of the zones could not be synced or listed whole, the kind of an entry
    /// in it could not be read, or the ledger could not list the zones of its journals where a
    /// command names no zone.
    pub unlisted: bool,
    /// Whether the pointer or the record of the running generation could not be read, or the
    /// pointer is gone where the store of the generations is not known to be empty, so the marks
    /// are not known.
    pub marks_unknown: bool,
}

impl Scan {
    /// Whether the scan of each of `zones` is complete, or of every zone where `zones` is empty
    /// (ADR-079). A reason that names no zone makes every scan incomplete: `Scan::unlisted`, or the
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
/// `judge` gives the reason that the scan of a zone is incomplete, or none, from what its file
/// holds: missing, a header cut short, or a journal of the zone with no damage and its end. A
/// journal that is behind what the ledger knows is not a torn append, but a journal that lost a
/// transaction, and `judge` names it. Review found a short frame taken as torn whatever the ledger
/// held. `expected` names the zones whose directory is judged as a missing file where it is absent.
/// A link whose target is missing makes the scan incomplete, in place of the zones, a zone or a
/// journal, because the target can come back.
pub(super) fn journaled_commands(
    zones_dir: &std::path::Path,
    wanted: &std::collections::HashSet<[u8; 16]>,
    judge: &dyn Fn(&str, FileReading<'_>) -> Option<String>,
    expected: &std::collections::BTreeSet<String>,
) -> Scan {
    use std::io::Read as _;
    let mut scan = Scan::default();
    let unlisted = |scan: &mut Scan, path: &std::path::Path, error: &dyn std::fmt::Display| {
        tracing::error!(path = %path.display(), %error, "the zones cannot be read whole");
        scan.unlisted = true;
    };
    // A zone with no directory is judged as a missing file.
    let absent = |scan: &mut Scan, zone: &String| {
        if let Some(why) = judge(zone, FileReading::Missing) {
            tracing::error!(zone, %why, "the scan of a zone with no directory is incomplete");
            scan.unread.insert(zone.clone());
        }
    };
    // A name that is there, a link to nothing included.
    let present = |path: &std::path::Path| std::fs::symlink_metadata(path).is_ok();
    let entries = match std::fs::read_dir(zones_dir) {
        Ok(entries) => entries,
        // `present` follows every link above the last name, so a state root that is gone or is a
        // link to nothing reads here as no zones. Where it was gone before the marks were read, the
        // store of the generations, which is under the same state root, could not be read either,
        // and the marks are unknown.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !present(zones_dir) => {
            for zone in expected {
                absent(&mut scan, zone);
            }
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
        let name = entry.file_name().to_string_lossy().into_owned();
        // A zone is a directory, or a link to one. A file beside them, such as one an editor
        // left, is not one. But a name that is not a directory, in place of a zone that is
        // judged, and a link to nothing make a journal that does not read (ADR-079): the
        // directory can come back with the journal. An entry whose kind cannot be read can be
        // any zone.
        match std::fs::metadata(&directory) {
            Ok(kind) if kind.is_dir() => {}
            Ok(_) if !expected.contains(&name) => continue,
            Ok(_) => {
                tracing::error!(
                    zone = name,
                    "a name that is not a directory stands in place of a zone"
                );
                seen.insert(name.clone());
                scan.unread.insert(name);
                continue;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && (expected.contains(&name) || zone::ZoneId::new(&name).is_ok()) =>
            {
                tracing::error!(zone = name, "a link to nothing stands in place of a zone");
                seen.insert(name.clone());
                scan.unread.insert(name);
                continue;
            }
            Err(error) => {
                unlisted(&mut scan, &directory, &error);
                continue;
            }
        }
        seen.insert(name.clone());
        let path = directory.join(FILE);
        let mut unread = |why: &dyn std::fmt::Display| {
            tracing::error!(path = %path.display(), %why, "a journal cannot be read at the start");
            scan.unread.insert(name.clone());
        };
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !present(&path) => {
                if let Some(why) = judge(&name, FileReading::Missing) {
                    unread(&why);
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
            // A create syncs its header before any append, so a header cut short of a journal
            // that the ledger does not record in place holds no transaction. The judge says
            // whether it is damage instead.
            Err(zone::journal::HeaderError::Short) => {
                if let Some(why) = judge(&name, FileReading::HeaderCutShort) {
                    unread(&why);
                }
                continue;
            }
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
        // short last frame is a torn append, which no answer depended on where the ledger holds no
        // witness of it.
        if let zone::journal::End::Damaged { .. } = reading.end {
            unread(&"the journal is damaged after its header");
            continue;
        }
        let journal = reading.header.id.octets();
        let last = reading
            .transactions
            .last()
            .map_or(reading.header.base, |(transaction, _)| transaction.sequence);
        let file = FileReading::Holds {
            header: &reading.header,
            end: last,
        };
        if let Some(why) = judge(&name, file) {
            unread(&why);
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
                scan.places.entry(transaction.command).or_default().push((
                    name.clone(),
                    JournalPlace {
                        journal,
                        sequence: transaction.sequence,
                    },
                ));
            }
        }
    }
    for zone in expected.difference(&seen) {
        absent(&mut scan, zone);
    }
    for places in scan.places.values_mut() {
        places.sort_by_key(|(_, place)| (place.journal, place.sequence));
        places.dedup();
    }
    scan
}

/// What the journal of a zone is before an update, once it is known that the zone served holds
/// every transaction of it.
pub(super) enum Bound {
    /// The journal exists, and stands where the zone served stands.
    Journal(OpenJournal),
    /// The zone never had a journal. The first change makes one.
    None,
}

impl ConfigManager {
    /// The scan of the journals for the commands without a revision that wait at `received`
    /// (`wanted`), with a judge of each zone by ADR-079. A pointer that cannot be read, a pointer
    /// that is gone where the store of the generations holds an entry named like a revision or
    /// cannot be listed, or a record that cannot be read leaves the marks unknown. A ledger read
    /// that fails makes the scan of the zone incomplete. So a command waits rather than being
    /// discarded. Review found an error of the pointer or of the record read as knowing nothing.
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
        match self.control.unfinished() {
            Ok(unfinished) => {
                for command in unfinished.iter().filter(|command| {
                    command.revision.is_none() && command.state == CommandState::Received
                }) {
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
        if every_zone {
            match self.control.zones_with_journals() {
                Ok(zones) => expected.extend(zones),
                Err(error) => {
                    tracing::error!(%error, "the ledger cannot list the zones of its journals");
                    ledger_unlisted = true;
                }
            }
        }
        let judge = |name: &str, file: FileReading<'_>| {
            let waiting = every_zone || named.contains(name);
            self.scan_judge(name, file, running.as_ref(), waiting)
        };
        let mut scan = journaled_commands(
            &self.roots.state.path.join(crate::zones::DIR),
            wanted,
            &judge,
            &expected,
        );
        scan.unlisted |= ledger_unlisted;
        scan.marks_unknown = marks_unknown;
        scan
    }

    /// The reason that the scan of zone `name` is incomplete, or `None` (ADR-079), from what its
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
        running: Option<&(u64, crate::generation::ConfigGeneration)>,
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
        let anchored = match (zone::ZoneId::new(name), running) {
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
            // that journal, or a journal that it replaces through cuts (ADR-079). The point of the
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
                // A marked standing takes its anchor from the mark alone, so the revision does
                // not count here.
                let revision = running.map_or(0, |(revision, _)| *revision);
                // A link out of the journal that the file holds does not count for a zone with no
                // anchor (ADR-079), so the file's journal stays the current one.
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

    /// Apply the update that `command` carries, and answer with what it did.
    ///
    /// Under the lock of the applier, as every command is. The steps are those of the design: the
    /// zone as it is published now, held to its journal; `Zone::update`; the checks across the
    /// zones of a set (`Zones::with_zone`) and across the files (`cross_file::check`); one
    /// transaction appended and synced; the new zones published; and the outcome recorded with the
    /// place of the transaction.
    ///
    /// `now` is the moment of the ledger, and of the serial too.
    pub fn submit_update(&self, command: Command, now: i64) -> Result<UpdateDone, UpdateFailed> {
        self.submit_update_while(command, now, &|| true, &|| now)
    }

    /// [`ConfigManager::submit_update`] for an update that a client waits for: `wanted` says
    /// whether it still does. It is asked once the lock of the applier is held, before anything
    /// reads or writes for the update, and again just before the row. Where it says no, the update
    /// writes nothing and fails as [`UpdateFailed::Abandoned`], which nothing answers. So an update
    /// whose deadline passed while it waited for the lock leaves no row and no transaction, and its
    /// client got SERVFAIL for a change that did not happen. Those two are the points where it is
    /// decided. After them a deadline that passes can still give a late SERVFAIL for an update that
    /// applies.
    ///
    /// `now` is the moment that the ledger records, from when the update arrived. `serial_now`
    /// reads the clock for the serial (`08-zone-defaults.md`), in seconds since 1970. It is read
    /// once, under the lock, after the row and before the update applies. So an update that waited
    /// for the lock gets the time it applied rather than the time it arrived: under `date`, the
    /// day after a midnight that passed while it waited. An update dropped before it never reads
    /// it.
    pub fn submit_update_while(
        &self,
        command: Command,
        now: i64,
        wanted: &dyn Fn() -> bool,
        serial_now: &dyn Fn() -> i64,
    ) -> Result<UpdateDone, UpdateFailed> {
        // The record of a challenge has an entry point of its own (ADR-082).
        if matches!(command.payload, Payload::AcmeRecord(_)) {
            return Err(UpdateFailed::failed(
                "the record of an ACME challenge goes through submit_acme_record",
            ));
        }
        self.submit_change(command, now, wanted, serial_now)
    }

    /// The journal change of an update or of the record of a challenge, which
    /// [`ConfigManager::submit_update_while`] and [`ConfigManager::submit_acme_record`] share.
    pub(super) fn submit_change(
        &self,
        command: Command,
        now: i64,
        wanted: &dyn Fn() -> bool,
        serial_now: &dyn Fn() -> i64,
    ) -> Result<UpdateDone, UpdateFailed> {
        let applying = self.hold_applying().map_err(super::CommandError::from)?;
        if !wanted() {
            return Err(UpdateFailed::Abandoned);
        }
        let (id, writer) = match &command.payload {
            Payload::ZoneUpdate {
                zone,
                update,
                sender,
                transport,
            } => (zone, Writer::Client(update, *sender, *transport)),
            Payload::AcmeRecord(record) => {
                // Under the lock, before every path that answers from an existing row: an id of
                // the record of a challenge names one record, so a row of it with another entry,
                // or with none, is another command, for good (ADR-082).
                if let Some(reason) = super::acme::taken(record, &command.id, &self.control)
                    .map_err(super::CommandError::from)?
                {
                    return Err(UpdateFailed::refused(Rcode::REFUSED, reason));
                }
                // A removal of an add that the ledger holds without its outcome yet waits for it,
                // with no row: the recovery of a start can still find its transaction.
                if let Some(reason) = super::acme::unsettled_add(record, &self.control)
                    .map_err(super::CommandError::from)?
                {
                    return Err(UpdateFailed::Unsettled { reason });
                }
                (record.zone(), Writer::Acme(record))
            }
            _ => {
                return Err(UpdateFailed::failed(
                    "submit_update takes a ZoneUpdate and no other payload",
                ));
            }
        };
        let summary = super::summarize(&command.payload);
        // A zone turned off answers no name, and the query path sends it no update. A new one that
        // arrives all the same is refused before anything reads or writes for it: no remake of its
        // journal, no read of the held zones and no row (`09-authoritative-zones/07-zone-types.md`).
        // Review found the remake running first. An update sent again gets the answer of its row
        // first, as anywhere, because the change it reports happened or failed already. Review
        // found such an update refused.
        if let Some(published) = self.live.as_ref().map(|live| live.snapshot())
            && published
                .zones
                .iter()
                .any(|zone| zone.origin() == Origin::Operator && zone.id() == id && !zone.enabled())
        {
            if let Some(recorded) = self
                .control
                .get(&command.id)
                .map_err(super::CommandError::from)?
            {
                return answer_of_recorded(recorded, &summary, &command);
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
        // A missing journal that is not lost is made again before the row (ADR-079), so a remake
        // that fails writes no row.
        self.remake_missing(&applying, &command, id)?;
        // A held zone whose journal cannot be read fails the update before its row too, so the
        // same identifier can be sent again.
        let held = self.held_replays(&applying, &command, id)?;
        // Asked again before the row, which costs nothing yet: the two steps above can take long
        // where they read journals. Past this point a late SERVFAIL can still come for an update
        // that applies.
        if !wanted() {
            return Err(UpdateFailed::Abandoned);
        }
        let recorded = match writer {
            Writer::Client(..) => self.control.record_without_revision(
                &command.id,
                &command.origin,
                &summary,
                &[id.as_str()],
                now,
            ),
            Writer::Acme(record) => self.control.record_acme(
                &command.id,
                &command.origin,
                &summary,
                &record.entry(),
                &record.txt(),
                now,
            ),
        };
        match recorded.map_err(super::CommandError::from)? {
            Outcome::Recorded(()) => {}
            Outcome::AlreadyRecorded(recorded) => {
                return answer_of_recorded(recorded, &summary, &command);
            }
        }

        let outcome = self.apply_update(&applying, &command, id, writer, held, (now, serial_now));
        if let Err(
            failure @ (UpdateFailed::Refused { .. }
            | UpdateFailed::Frozen { .. }
            | UpdateFailed::Failed { .. }
            | UpdateFailed::Waits { .. }),
        ) = &outcome
        {
            // Each of these comes before the append, so the command wrote nothing. An add of a
            // challenge lets itself go, and a removal refused for good, which its add proves, lets
            // the add go, in the commit of its outcome (ADR-082).
            let problem = failure.problem();
            let removal = |record: &super::acme::AcmeRecord| {
                matches!(record.change(), super::acme::AcmeChange::Remove { .. })
            };
            match writer {
                Writer::Acme(record) if !removal(record) => {
                    self.control.fail_unwritten(&command.id, &problem, now)
                }
                Writer::Acme(record)
                    if matches!(failure, UpdateFailed::Refused { .. })
                        && super::acme::proves(record, &self.control)
                            .map_err(super::CommandError::from)? =>
                {
                    self.control.fail_releasing(&command.id, &problem, now)
                }
                _ => self
                    .control
                    .set_state(&command.id, CommandState::Failed, Some(&problem), now),
            }
            .map_err(super::CommandError::from)?;
        }
        outcome
    }

    /// Steps 3 to 5 of the design, with the command already recorded. `held` is what
    /// [`ConfigManager::held_replays`] read before the row.
    fn apply_update(
        &self,
        applying: &Applying<'_>,
        command: &Command,
        id: &zone::ZoneId,
        writer: Writer<'_>,
        held: Held,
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
        // challenge takes the check of its placement or of its add instead (ADR-082).
        let refusal = match writer {
            Writer::Client(_, sender, transport) => policy_refusal(
                applying,
                before,
                update,
                (sender, transport),
                published.server.zone_defaults().query_from(),
            ),
            Writer::Acme(record) => super::acme::refusal(record, before, &published, &self.control)
                .map_err(super::CommandError::from)?,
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
        // waits for its thaw (`06-freeze-thaw.md`).
        if let Some(frozen) = before.frozen() {
            let reason = format!(
                "zone {id} is frozen since the freeze at serial {}, and takes no update until its \
                 thaw",
                frozen.serial
            );
            return Err(match writer {
                Writer::Client(..) => UpdateFailed::Frozen { reason },
                Writer::Acme(_) => UpdateFailed::Waits { reason },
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
        // `remake_missing` finished what an earlier writer left, before the row (ADR-079).
        let bound = self.bound(id, published.revision)?;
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
        // active generation (`08-zone-defaults.md`), read per update, so a generation that changes
        // either counts from the next update on. The replay reads the serials that each
        // transaction recorded, and never a scheme.
        let applied = before
            .update(
                update,
                before
                    .overrides()
                    .serial()
                    .unwrap_or_else(|| published.server.zone_defaults().serial()),
                at,
            )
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
        //
        // A held zone whose journal replays counts with its replay too, as the check of the next
        // generation reads it. The set published keeps the copy it serves. A refusal that the
        // replays give without this update is none of the update's, and the set published
        // decides then, as before. Review found an update that named a host of such a zone
        // passing, and every later generation refused.
        let refused =
            |error: zone::ZoneError| UpdateFailed::refused(Rcode::REFUSED, error.to_string());
        let check = |zones: &zone::Zones| {
            crate::cross_file::check(
                &self.roots.config.path,
                &published.blocking,
                &published.clients,
                &published.server,
                zones,
                &published.stubs,
            )
            .map_err(|error| UpdateFailed::refused(Rcode::REFUSED, error.to_string()))
        };
        let Held { replays, stops } = held;
        let mut replayed: Vec<zone::ZoneId> =
            replays.iter().map(|zone| zone.id().clone()).collect();
        replayed.extend(stops.iter().map(|(id, _)| id.clone()));
        // Each set comes from the one before and shares its zones: the replays and the stops, the
        // update in it, then the zones served put back by their `Arc`. No zone is copied.
        let base = (!replayed.is_empty())
            .then(|| published.zones.with_stopped(&stops).with_zones(replays))
            .and_then(Result::ok)
            .filter(|base| check(base).is_ok());
        let zones = match base {
            Some(base) => {
                let with = base.with_zone(applied.zone).map_err(refused)?;
                check(&with)?;
                with.with_zones_from(&published.zones, &replayed)
                    .map_err(refused)?
            }
            None => published.zones.with_zone(applied.zone).map_err(refused)?,
        };
        check(&zones)?;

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
        // held: the replay of the start publishes under it too, and the binary starts the channel
        // of updates after `replay_and_publish` returns. So the live snapshot is still
        // `published`.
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
        // The checkpoint comes after the answer, as a command of its own.
        // The size of the zone after this transaction is carried to the next update, so no
        // update counts the records of the zone one by one.
        self.note_size(id, place, published.revision, journal.after.size());
        if journal.after.due(self.checkpoint_limits()) {
            self.note_due(id, place, std::time::Instant::now());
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
                now,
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
                return Err(super::CommandError::from(error).into());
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
    /// `command`, whose outcome answers it, or where `apply_update` refuses the update before its
    /// check. A read that says nothing of a journal fails the update with SERVFAIL, before its row.
    fn held_replays(
        &self,
        applying: &Applying<'_>,
        command: &Command,
        updated: &zone::ZoneId,
    ) -> Result<Held, UpdateFailed> {
        let Some(live) = &self.live else {
            return Ok(Held::default());
        };
        let published = live.snapshot();
        let revision = published.revision;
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
        if refused_by_policy(
            applying,
            served,
            command,
            published.server.zone_defaults().query_from(),
        ) || served.stopped().is_some()
            || served.frozen().is_some()
            || !served.enabled()
            || matches!(self.head(updated), Some(Head::Unsettled { .. }))
        {
            return Ok(Held::default());
        }
        let mut held: std::collections::BTreeSet<zone::ZoneId> = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        held.extend(
            self.heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|(_, head)| matches!(head, Head::Unsettled { .. }))
                .map(|(id, _)| id.clone()),
        );
        held.remove(updated);
        if held.is_empty() || revision == crate::live::Live::NOTHING_PUBLISHED {
            return Ok(Held::default());
        }
        let failed = |error: &dyn std::fmt::Display| UpdateFailed::failed(error.to_string());
        // A ledger that cannot be read does not skip the read: the insert of the row can still
        // work after it, and the update would then land without the held zones.
        match self.control.get(&command.id) {
            Ok(Some(_)) => return Ok(Held::default()),
            Ok(None) => {}
            Err(error) => return Err(failed(&error)),
        }
        let record = self.recorded_generation(revision).map_err(|e| failed(&e))?;
        let record = record.ok_or_else(|| failed(&format!("revision {revision} has no record")))?;
        let directory = self.generations.directory(revision);
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let mut out = Held::default();
        for id in held {
            // The files of this zone alone, as recorded: the whole running set held up to
            // `MAX_TOTAL_BYTES` for each update, and built a zone from a damaged file. A file that
            // is not as recorded fails the update with SERVFAIL, before its row.
            let files = self.zone_files_in(&record, &id).map_err(|e| failed(&e))?;
            let at_files =
                crate::zones::zone_of(&directory, &files, &id).map_err(|e| failed(&e))?;
            let Some(at_files) = at_files else {
                continue;
            };
            let reading = self.replay_one(
                &zones_dir,
                &at_files,
                ZoneRecord::in_generation(&record, &id),
                revision,
                ReadFor::Generation,
            );
            match reading {
                Ok(one) => out
                    .replays
                    .push(one.replayed.map_or(at_files, |(zone, _)| zone)),
                Err(Stop::Failed(reason)) => {
                    return Err(UpdateFailed::failed(format!(
                        "the journal of zone {id} cannot be read: {reason}. The update can be \
                         submitted again"
                    )));
                }
                Err(Stop::Journal(reason)) => out.stops.push((id, Arc::from(reason.as_str()))),
            }
        }
        Ok(out)
    }

    /// The snapshot of the running revision with the journal of each zone replayed onto it, for
    /// the start (`09-authoritative-zones/05-dynamic-updates.md`). The start serves what the
    /// journal holds, and an update is answered once its transaction is there, so a zone without
    /// its journal would lose answered updates at every restart.
    ///
    /// Each operator's zone reads its journal after the base of its marks, or after the base of the
    /// header where the revision marks no journal, and replays each whole transaction past it with
    /// [`zone::Zone::replay`]. History that no revision marked replays only where the ledger says
    /// the journal was made while this revision was served (ADR-076). An empty journal needs no
    /// such witness, but nothing must know a sequence of it past its base (ADR-077). A short last
    /// frame that nothing knows past is a torn append, and a header cut short in a zone that the
    /// revision neither marks nor lists is a torn create: the start cuts the one and moves the
    /// other aside, and logs a warning. Each zone stopped for its journal goes into the unchecked
    /// set by its name ([`zone::UncheckedZones::with_stopped`]), then the replayed zones together
    /// ([`zone::UncheckedZones::with_zones`]), and the rules of a set run once on the result
    /// ([`zone::UncheckedZones::check`]). The checks across the files run on that set too, with
    /// each stopped zone by its name ([`crate::cross_file::check_zones`]). Where no zone replays,
    /// the set at its files with its stops is checked the same way.
    /// [`ConfigManager::replay_and_publish`] runs them again on the set it serves, whatever
    /// replayed. Where the set is refused, the zones go in one at a time, in passes, and then with
    /// one zone left out at a time. A replayed zone that a set does not keep counts as stopped.
    /// Each zone that no such set keeps is stopped. A zone is stopped too where its files are known
    /// to be behind its journal: the journal is damaged, lost while marked, behind a link to
    /// nothing, or against its marks, or it does not replay. A zone serves its files where nothing
    /// places them against its journal (ADR-078). [`Replayed::stopped`], [`Replayed::at_files`] and
    /// the log say why. [`ConfigManager::replay_and_publish`] stops each zone of
    /// [`Replayed::stopped`].
    ///
    /// No head is set here. [`ConfigManager::replay_and_publish`] publishes the snapshot, then
    /// sets the heads, so a head never claims a zone that is not served.
    fn replay_journals(
        &self,
        unserved: crate::Unserved,
    ) -> Result<(crate::live::Snapshot, Replayed), super::CommandError> {
        self.replay_journals_as(unserved, ReadFor::Start)
    }

    /// [`ConfigManager::replay_journals`] with the journals read by `reader`. The export of a
    /// zone at its head reads them as the check of a generation does, which writes nothing, and
    /// gets the set as the next start serves it, with its checks across the files
    /// (`09-authoritative-zones/04-zone-files.md`).
    pub(super) fn replay_journals_as(
        &self,
        unserved: crate::Unserved,
        reader: ReadFor,
    ) -> Result<(crate::live::Snapshot, Replayed), super::CommandError> {
        let revision = unserved.revision;
        let record = self.recorded_generation(revision)?.ok_or_else(|| {
            super::CommandError::Invalid(crate::ConfigError::invalid(
                &self.roots.state.path,
                "generation",
                format!("revision {revision} has no record to replay its journals against"),
            ))
        })?;
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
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
            match self.replay_one(
                &zones_dir,
                served,
                ZoneRecord::in_generation(&record, &id),
                revision,
                reader,
            ) {
                Ok(one) => {
                    if let Some(reason) = one.at_files {
                        tracing::warn!(
                            zone = %id,
                            reason,
                            "the zone serves its files, for the reason given"
                        );
                        replayed.at_files.push((id.clone(), reason.to_string()));
                    }
                    if let Some(cut) = one.cut {
                        tracing::warn!(zone = %id, cut, "the start cut the journal of the zone");
                        replayed.cut.push(id.clone());
                    }
                    if let Some(frozen) = one.frozen {
                        replayed.frozen.push((id.clone(), frozen));
                    }
                    if let Some((zone, head)) = one.replayed {
                        zones_after.push(zone);
                        heads.push((id, head, one.count));
                    }
                }
                Err(stop) => {
                    let reason = stop.to_string();
                    tracing::error!(zone = %id, %reason, "the zone is stopped");
                    replayed.stopped.push((id, reason));
                }
            }
        }
        // The set at its files, with each zone that the start stops by its name, where no replay
        // goes in: the rules of a set run on it too, and a set that breaks one refuses the start.
        let at_files = |stopped: &[(zone::ZoneId, String)]| {
            let stops: Vec<(zone::ZoneId, Arc<str>)> = stopped
                .iter()
                .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
                .collect();
            crate::zones::check(&self.roots.config.path, unserved.zones.with_stopped(&stops))
                .map_err(super::CommandError::Invalid)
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
        let journal_stops: Vec<(zone::ZoneId, Arc<str>)> = replayed
            .stopped
            .iter()
            .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
            .collect();
        let replaying: Vec<zone::ZoneId> =
            zones_after.iter().map(|zone| zone.id().clone()).collect();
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
            crate::cross_file::check_zones(
                &self.roots.config.path,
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

    /// Replay the journal of each zone of `unserved` onto its files, for the check of a new
    /// generation (ADR-070), and give the snapshot that it serves. `marks` are the marks that the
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
    /// start would stop for its journal is stopped too, as the start does (ADR-078). Where the
    /// generation marks and changes a zone that the reading stops, the generation is refused.
    pub(super) fn replay_for_generation(
        &self,
        unserved: crate::Unserved,
        marks: &crate::generation::Marks,
        changed: &dyn Fn(&zone::ZoneId) -> bool,
    ) -> Result<(crate::live::Snapshot, GenerationReplay), super::CommandError> {
        let mut out = GenerationReplay::default();
        #[cfg(test)]
        if FILES_ALONE.with(|files_alone| files_alone.replace(false)) {
            let zones = crate::zones::check(&self.roots.config.path, unserved.zones.clone())?;
            let snapshot = unserved.serve(Arc::new(zones));
            crate::cross_file::check_zones(
                &self.roots.config.path,
                &snapshot.server,
                &snapshot.zones,
                &snapshot.stubs,
            )?;
            return Ok((snapshot, out));
        }
        let refused = |problem: String| {
            super::CommandError::Invalid(crate::ConfigError::invalid(
                &self.roots.config.path.join(crate::zones::DIR),
                "zones",
                problem,
            ))
        };
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let held_stopped: Vec<zone::ZoneId> = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut zones = Vec::new();
        // Each zone that the reading stops for its journal, held stopped or not.
        let mut journal_stops: Vec<(zone::ZoneId, Arc<str>)> = Vec::new();
        for served in unserved.zones.iter() {
            let id = served.id();
            if served.origin() != Origin::Operator {
                continue;
            }
            let marked = marks.zones.iter().find(|marks| marks.zone == id.as_str());
            let reading = self.replay_one(
                &zones_dir,
                served,
                ZoneRecord::in_marks(marks, id),
                unserved.revision,
                ReadFor::Generation,
            );
            let refuses = marked.is_some() && changed(id);
            match reading {
                Ok(one) => {
                    if let Some(frozen) = one.frozen {
                        out.frozen.push((id.clone(), frozen));
                    }
                    if let Some((zone, head)) = one.replayed {
                        if !held_stopped.contains(id) {
                            out.heads.push((id.clone(), head));
                        }
                        zones.push(zone);
                    }
                }
                // A read that says nothing of the journal refuses the generation, whatever it
                // changes, and the zone served stays as it was.
                Err(Stop::Failed(reason)) => {
                    return Err(refused(format!(
                        "the journal of zone {id} cannot be read: {reason}. The change can be \
                         submitted again"
                    )));
                }
                Err(Stop::Journal(reason)) if refuses => {
                    return Err(refused(format!(
                        "zone {id} changes, and the next start would stop it for its journal: \
                         {reason}"
                    )));
                }
                Err(Stop::Journal(reason)) => {
                    let reason: Arc<str> = Arc::from(reason.as_str());
                    if !held_stopped.contains(id) {
                        tracing::error!(zone = %id, %reason, "the zone is stopped");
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
        let set = unserved
            .zones
            .with_stopped(&journal_stops)
            .with_zones(zones)
            .and_then(zone::UncheckedZones::check)
            .map_err(|error| {
                refused(format!(
                    "the zones as this generation serves them break a rule of a set of zones: \
                     {error}"
                ))
            })?;
        // The set holds each zone stopped for its journal already, those of `out.stopped`
        // included, so the snapshot publishes those stops.
        // Each zone whose journal ends in a freeze is published frozen, as the journal says. A
        // stopped zone stays thawed.
        let snapshot = unserved.serve(Arc::new(set.with_frozen(&out.frozen)));
        // The checks of the zones across the files, every time, on the set as the next start
        // serves it. A zone stopped for its journal counts by its name alone, a zone held stopped
        // whose journal replays counts with its replay, and a listed zone with its files.
        crate::cross_file::check_zones(
            &self.roots.config.path,
            &snapshot.server,
            &snapshot.zones,
            &snapshot.stubs,
        )?;
        Ok((snapshot, out))
    }

    /// Settle what the check of a generation replayed, once the generation is published. Each
    /// replayed zone gets its head, so the next update finds the zone served holding its journal.
    /// A zone with a head `Unsettled` keeps it, as at the start
    /// ([`ConfigManager::settle_replayed`]).
    /// Each zone that the check stopped stays stopped, and a head `At` of it becomes `Unsettled`.
    pub(super) fn settle_generation(&self, replay: &GenerationReplay) {
        for (id, head) in &replay.heads {
            if !matches!(self.head(id), Some(Head::Unsettled { .. })) {
                self.set_head(id, *head);
            }
        }
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, reason) in &replay.stopped {
            stopped.insert(id.clone(), Arc::clone(reason));
        }
        // The freezes as the journals of this generation say, which every operator's zone of it
        // was read for, and no zone that this process holds stopped. The map is a cache of them
        // for the triggers.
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
        drop(stopped);
        for (id, _) in &replay.stopped {
            if let Some(Head::At { place, .. }) = self.head(id) {
                self.set_head(id, Head::Unsettled { known: place });
            }
        }
    }

    /// Keep the stop of each zone in `snapshot` that this process stopped, for a generation of this
    /// process. The check of the generation reads such a zone, but the zone stays stopped until the
    /// process ends. A zone that the snapshot no longer holds is passed over, and
    /// [`ConfigManager::forget_gone_zones`] drops its stop once the snapshot is published, so a
    /// zone made again answers in this process. The next start reads the journal that it finds
    /// for the zone made again, and can stop that zone.
    pub(super) fn keep_stops(&self, snapshot: &mut crate::live::Snapshot) {
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !stopped.is_empty() {
            let stops: Vec<(zone::ZoneId, Arc<str>)> = stopped
                .iter()
                .map(|(id, reason)| (id.clone(), Arc::clone(reason)))
                .collect();
            snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        }
    }

    /// Forget the stop and the reason at its files of each zone that `snapshot` no longer holds,
    /// once it is published, as the heads are: a zone made again is another zone. Before the
    /// publish, a commit hook that panics leaves the zones before served, with their stops.
    pub(super) fn forget_gone_zones(&self, snapshot: &crate::live::Snapshot) {
        let held = |id: &zone::ZoneId| {
            snapshot
                .zones
                .iter()
                .any(|zone| zone.origin() == Origin::Operator && zone.id() == id)
        };
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, _| held(id));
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
    }

    /// Each operator's zone of `snapshot` that takes no update as its journal says, with what it
    /// answers and why, in the order of the zone ids. The health report names them.
    ///
    /// A zone turned off is [`ZoneState::Off`]. A zone that `snapshot` holds stopped is
    /// [`ZoneState::Stopped`]. A zone is
    /// [`ZoneState::AtFiles`] where the revision of `snapshot` lists it as unmarked and it has no
    /// anchor (ADR-079), where the
    /// replay of the start left it at its files, where the check of a remake read its missing
    /// journal as lost or the remake failed (ADR-079), or where it holds a head of an earlier
    /// revision than the one of `snapshot`, from an update of this process or from the replay of the
    /// start. After such a head a generation served the zone from its files, and the zone takes no
    /// update until the next start replays its journal. A zone whose append or publish did not
    /// settle is [`ZoneState::Unsettled`]. The first source that names a zone gives its reason, in
    /// that order. A record that cannot be read names no listed zone, and the log says so. A zone
    /// that `bound` accepts, or whose check of a remake passes, leaves the reasons of the start and
    /// of a remake.
    pub fn zone_states(
        &self,
        snapshot: &crate::live::Snapshot,
    ) -> Vec<(zone::ZoneId, ZoneState, Arc<str>)> {
        // A record that cannot be read names no listed zone and is logged, so the health report
        // still answers.
        let listed = match self.listed_at_files(snapshot.revision, false) {
            Ok(Some(listed)) => listed,
            Ok(None) => Vec::new(),
            Err(error) => {
                tracing::warn!(
                    %error,
                    revision = snapshot.revision,
                    "the record of the revision cannot be read, so the health report names no \
                     zone that it lists"
                );
                Vec::new()
            }
        };
        self.states_of(snapshot, &listed)
    }

    /// Each zone that the record of `revision` lists as unmarked and that has no anchor, the last
    /// remake made under the revision (ADR-079), with the reason that names it at its files.
    /// `None` where no record of the revision reads: no row, no record in it, or a record of
    /// another revision. With `strict`, a chain of a listed zone that the ledger cannot give is an
    /// error, and without it a warning, and the zone counts as at its files.
    pub(super) fn listed_at_files(
        &self,
        revision: u64,
        strict: bool,
    ) -> Result<Option<AtFiles>, CommandError> {
        let Some(record) = self.recorded_generation(revision)? else {
            return Ok(None);
        };
        let mut listed = Vec::new();
        for zone in &record.unmarked {
            let Ok(id) = zone::ZoneId::new(zone) else {
                continue;
            };
            let anchored = match self.chain_of_zone(&id, revision, None, true, None) {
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
                listed.push((
                    id,
                    Arc::from(
                        "the revision lists the zone as unmarked, so nothing says which \
                         transactions its files hold",
                    ),
                ));
            }
        }
        Ok(Some(listed))
    }

    /// The states of [`ConfigManager::zone_states`], with `listed` as the zones that the record of
    /// the revision lists at their files ([`ConfigManager::listed_at_files`]).
    pub(super) fn states_of(
        &self,
        snapshot: &crate::live::Snapshot,
        listed: &[(zone::ZoneId, Arc<str>)],
    ) -> Vec<(zone::ZoneId, ZoneState, Arc<str>)> {
        // By key, so the cost grows with the zones and the log of their count: the view builds
        // these at each change (`command/view.rs`). Review found a scan of the zones per zone.
        let held: std::collections::HashSet<&zone::ZoneId> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(zone::Zone::id)
            .collect();
        let mut named: std::collections::BTreeMap<zone::ZoneId, (ZoneState, Arc<str>)> =
            std::collections::BTreeMap::new();
        let mut name = |id: &zone::ZoneId, state: ZoneState, reason: Arc<str>| {
            if held.contains(id) && !named.contains_key(id) {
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
        let heads: Vec<(zone::ZoneId, bool)> = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(id, head)| match head {
                Head::At { revision, .. } if *revision < snapshot.revision => {
                    Some((id.clone(), false))
                }
                Head::Unsettled { .. } => Some((id.clone(), true)),
                Head::At { .. } => None,
            })
            .collect();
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

    /// Set the head of each zone that [`ConfigManager::replay_journals`] replayed, once the
    /// snapshot it gave is published, so the next update finds the zone served holding its
    /// journal. Without this the next update refuses the zone, which is the safe side.
    ///
    /// Each zone of [`Replayed::stopped`] is kept stopped until the process ends or a generation
    /// deletes the zone ([`ConfigManager::keep_stops`]). A zone with a head `Unsettled` keeps it. A
    /// zone of [`Replayed::stopped`] or of [`Replayed::at_files`] with a head `At` from an update
    /// before the replay gets `Unsettled` at the same place: the zone served can lack the
    /// transaction of that head, and the place stays a witness of the journal. Review found such a
    /// head taking the next update onto files that did not hold the update before it.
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
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, reason) in &replayed.stopped {
            stopped.insert(id.clone(), Arc::from(reason.as_str()));
        }
        drop(stopped);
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
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        drop(stopped);
        // A zone at its files can hold a head `At` as a stopped zone can: an update before the
        // replay onto a journal that held no transaction passes `bound`, and the replay then finds
        // history that the ledger does not place. Review found the head of such a zone taking the
        // next update.
        for (id, _) in replayed.stopped.iter().chain(&replayed.at_files) {
            if let Some(Head::At { place, .. }) = self.head(id) {
                self.set_head(id, Head::Unsettled { known: place });
            }
        }
    }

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
    /// ([`crate::cross_file::check_zones`]). A refusal there refuses the start. The replay then
    /// publishes and settles nothing, though the reconcile of the start may have published before.
    ///
    /// All of it runs under the lock of the applier, as an update does. An update runs after the
    /// heads are set, or before the replay. In the second case the replay reads the journal of the
    /// zone, and one of three things happens. It replays the transaction where the journal is
    /// placed against the files. It leaves the zone serving its files without the transaction
    /// (ADR-078). Or it stops the zone. Review found an update applied between the replay and its
    /// publish, and the publish taking it away while its head stayed.
    pub fn replay_and_publish<E: From<super::CommandError>>(
        &self,
        unserved: crate::Unserved,
        publish: impl FnOnce(crate::live::Snapshot) -> Result<(), E>,
    ) -> Result<Replayed, E> {
        let _applying = self.hold_applying().map_err(super::CommandError::from)?;
        let revision = unserved.revision;
        let (mut snapshot, replayed) = self.replay_journals(unserved)?;
        // Each zone of `Replayed::stopped` is stopped: its files are known to be behind its
        // journal, which can hold an answered update that they lack, or take away a record that
        // they hold, so the zone answers SERVFAIL rather than either.
        let stops: Vec<(zone::ZoneId, Arc<str>)> = replayed
            .stopped
            .iter()
            .map(|(id, reason)| (id.clone(), Arc::from(reason.as_str())))
            .collect();
        snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        // Each zone whose journal ends in a freeze answers frozen. A stopped zone stays thawed.
        snapshot.zones = Arc::new(snapshot.zones.with_frozen(&replayed.frozen));
        // The checks across the files, on the set that the start serves, whatever it replayed. The
        // passes above kept no replay that breaks one, so a refusal here does not come from a
        // journal. A zone at its files, or a name, breaks it with every replayed zone stopped. The
        // start refuses that set, as a check of the files alone did.
        crate::cross_file::check_zones(
            &self.roots.config.path,
            &snapshot.server,
            &snapshot.zones,
            &snapshot.stubs,
        )
        .map_err(|error| E::from(super::CommandError::Invalid(error)))?;
        let live = self
            .live
            .as_ref()
            .map_or(crate::live::Live::NOTHING_PUBLISHED, |live| live.revision());
        // Every zone that the start serves, listed ones too, is looked at for a checkpoint that
        // is due, with whether it has an update policy. A stopped zone takes none.
        let operators: Vec<(zone::ZoneId, bool)> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator && zone.stopped().is_none())
            .map(|zone| (zone.id().clone(), zone.policy().is_some()))
            .collect();
        if replayed.needs_publish(live, revision) {
            publish(snapshot)?;
        }
        self.settle_replayed(&replayed);
        self.note_due_at_start(revision, &operators);
        Ok(replayed)
    }

    /// The journal of `served` replayed onto it, the reason the zone serves its files
    /// ([`OneReplay::at_files`]), or why the zone is stopped: for its journal, or for a read of
    /// the ledger that failed ([`Stop`]).
    pub(super) fn replay_one(
        &self,
        zones_dir: &std::path::Path,
        served: &zone::Zone,
        recorded: ZoneRecord<'_>,
        revision: u64,
        reader: ReadFor,
    ) -> Result<OneReplay, Stop> {
        let ZoneRecord {
            marks,
            listed,
            thaw,
        } = recorded;
        let id = served.id();
        let directory = zones_dir.join(id.as_str());
        let path = directory.join(FILE);
        let missing = std::fs::symlink_metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        // A link to nothing in place of the zones or of the zone can come back with the journal on
        // it, as the recovery reads it. Such a file does not read, and is no missing file.
        let dangling = |at: &std::path::Path| {
            std::fs::symlink_metadata(at).is_ok() && std::fs::metadata(at).is_err()
        };
        if missing && (dangling(zones_dir) || dangling(&directory)) {
            return Err(Stop::Journal(
                "the journal is behind a link to nothing".to_string(),
            ));
        }
        // The lost reading of ADR-079, where the zone has an anchor. A zone with no anchor keeps
        // the rules below (ADR-078). A file that does not read (damaged, or of another zone) is no
        // reading here, and the rules below stop the zone with its own reason.
        let bytes = if missing {
            None
        } else {
            std::fs::read(&path).ok()
        };
        let header = bytes
            .as_deref()
            .and_then(|bytes| zone::journal::read(bytes).ok())
            .filter(|reading| reading.header.zone == *id)
            .filter(|reading| !matches!(reading.end, zone::journal::End::Damaged { .. }));
        // A thaw that the revision commits and the journal does not hold yet: the flip of the
        // thaw comes before its append (`06-freeze-thaw.md`). The check of the generation of the
        // thaw reads the zone thawed at its files, before the marks and the lost reading, which
        // would read the mark of the thaw as a transaction that the journal lost. The start
        // appends the thaw before it replays, so a start that still finds it missing could not
        // append it, and stops the zone. A torn frame after the freeze is the torn append of the
        // thaw, which the start cuts before it appends.
        if let (Some(thaw), Some(marks), Some(reading)) = (thaw, marks, header.as_ref())
            && thaw_pending(reading, marks, thaw)
            && !*self
                .try_knows_past(reading.header.id.octets(), thaw.sequence.saturating_sub(1))
                .as_ref()
                .unwrap_or(&true)
        {
            return match reader {
                ReadFor::Generation => Ok(OneReplay::default()),
                ReadFor::Start => Err(Stop::Journal(
                    "the thaw of its generation is not in its journal, and the start could not \
                     append it"
                        .to_string(),
                )),
            };
        }
        let short = bytes.as_deref().is_some_and(|bytes| {
            matches!(Header::read(bytes), Err(zone::journal::HeaderError::Short))
        });
        let file = match (&header, missing, short) {
            (Some(reading), _, _) => Some(FileReading::Holds {
                header: &reading.header,
                end: reading
                    .transactions
                    .last()
                    .map_or(reading.header.base, |(transaction, _)| transaction.sequence),
            }),
            (None, true, _) => Some(FileReading::Missing),
            (None, false, true) => Some(FileReading::HeaderCutShort),
            (None, false, false) => None,
        };
        let mut chain_unread = false;
        let anchored = match self.chain_of_zone(
            id,
            revision,
            marks,
            listed,
            header.as_ref().map(|reading| &reading.header),
        ) {
            Ok(anchored) => anchored,
            Err(error) => {
                // A missing file with no ledger stops a zone that had a journal (ADR-080). Any
                // other zone with a missing file serves its files and takes no update until a
                // start that can read the ledger, so no update makes a journal over one that only
                // the ledger knows.
                let had_one = marks.is_some()
                    || listed
                    || self.head(id).is_some()
                    || std::fs::symlink_metadata(&directory).is_ok();
                if let Some(reason) = file.and_then(|file| lost_without_ledger(file, had_one)) {
                    return Err(Stop::Failed(format!("the journal is lost: {reason}")));
                }
                if file == Some(FileReading::Missing) {
                    return Ok(OneReplay::at_files(
                        "the ledger cannot be read, so nothing says whether the zone had a journal",
                    ));
                }
                // A header cut short is moved aside only where the ledger can say that its journal
                // is not in place (ADR-079).
                if file == Some(FileReading::HeaderCutShort) {
                    return Err(Stop::Failed(format!(
                        "the header of the journal is cut short, and the ledger cannot say \
                         whether the journal is in place: {error}"
                    )));
                }
                tracing::warn!(zone = %id, %error, "the ledger cannot give the chain of the zone");
                chain_unread = true;
                None
            }
        };
        // Without the chain, the rules below read the journal without its anchor, and a stop
        // they give is no stop for the journal that the ledger would give.
        let journal_stop = |reason: String| {
            if chain_unread {
                Stop::Failed(reason)
            } else {
                Stop::Journal(reason)
            }
        };
        if let (Some((chain, journals)), Some(file)) = (&anchored, file) {
            let pairs = self
                .known_pairs(id, chain, journals, marks)
                .map_err(|error| {
                    Stop::Failed(format!(
                        "the ledger cannot say where the journal ends: {error}"
                    ))
                })?;
            let current = chain.current();
            let in_place = journals
                .iter()
                .any(|journal| journal.journal == current && journal.row.in_place);
            let waiting = self.try_waiting_names(id);
            if let Err(error) = &waiting {
                tracing::warn!(zone = %id, %error, "the ledger cannot say which commands wait");
            }
            let known = Known {
                in_place,
                waiting: *waiting.as_ref().unwrap_or(&true),
            };
            if let Some(reason) = lost(chain, file, pairs, known) {
                // A ledger that cannot say whether a command waits reads as one that does.
                let unread = reason == Lost::MissingAndWaitedFor && waiting.is_err();
                let reason = format!("the journal is lost: {reason}");
                return Err(if unread {
                    Stop::Failed(reason)
                } else {
                    journal_stop(reason)
                });
            }
            // A header cut short of the current journal in place does not read. Not in place, it
            // is a create that did not finish, and it is moved aside whatever the marks.
            if file == FileReading::HeaderCutShort {
                if in_place {
                    return Err(journal_stop(
                        "the header of the journal is cut short, and the ledger records the \
                         journal in place"
                            .to_string(),
                    ));
                }
                if reader == ReadFor::Start {
                    move_aside(&directory, &path, "torn").map_err(|error| {
                        Stop::Failed(format!("a header cut short cannot be moved aside: {error}"))
                    })?;
                }
                // The journal was never in place, so it took no append. A zone that the revision
                // marks or lists now has a missing journal that is not lost, so it serves its files
                // and the next update makes the journal again, as at the next start. Any other
                // zone takes a first journal at the next update, as `bound` reads it.
                if reader == ReadFor::Start {
                    tracing::warn!(
                        zone = %id,
                        "a header cut short of a journal not in place, moved aside"
                    );
                }
                return Ok(OneReplay {
                    cut: (reader == ReadFor::Start).then_some("a header cut short, moved aside"),
                    at_files: (marks.is_some() || listed)
                        .then_some("the journal is missing, and the next update makes it again"),
                    ..OneReplay::default()
                });
            }
        }
        let current_in_place = anchored.as_ref().is_some_and(|(chain, journals)| {
            journals
                .iter()
                .any(|journal| journal.journal == chain.current() && journal.row.in_place)
        });
        let chain = anchored.map(|(chain, _)| chain);
        if missing {
            // A missing journal of a zone with an anchor that is not lost: the files hold every
            // known transaction, and the next update makes the journal again as a remake
            // (ADR-079). A marked zone has an anchor, and the lost reading above found it not
            // lost. A journal never in place took no append, and the next update of a zone that is
            // neither marked nor listed makes a first journal.
            if chain.is_some() && (current_in_place || marks.is_some() || listed) {
                return Ok(OneReplay::at_files(
                    "the journal is missing, and the next update makes it again",
                ));
            }
            if listed {
                return Ok(OneReplay::at_files(
                    "the journal is missing, and the revision lists the zone as unmarked",
                ));
            }
            return Ok(OneReplay::default());
        }
        // A listed zone is read, not opened, so nothing is written or cut. Its journal stops the
        // zone where it does not read, belongs to another zone, is damaged, or where the ledger or
        // a head knows a transaction past its end or the ledger cannot say. Otherwise nothing
        // places the files against the journal, and the zone serves them and takes no update
        // (ADR-078). Review found a listed journal that the ledger knew to be short of answered
        // updates served as the files.
        if listed && chain.is_none() {
            let bytes = std::fs::read(&path)
                .map_err(|error| journal_stop(format!("the journal cannot be read: {error}")))?;
            let reading = zone::journal::read(&bytes).map_err(|error| {
                journal_stop(format!("the header of the journal does not read: {error}"))
            })?;
            if reading.header.zone != *id {
                return Err(journal_stop(
                    "the journal belongs to another zone".to_string(),
                ));
            }
            let last = reading
                .transactions
                .last()
                .map_or(reading.header.base, |(transaction, _)| transaction.sequence);
            if let zone::journal::End::Damaged { .. } = reading.end {
                return Err(journal_stop(format!(
                    "the journal is damaged after transaction {last}"
                )));
            }
            let frozen = frozen_of(&reading).map_err(journal_stop)?;
            let past = self.try_knows_past(reading.header.id.octets(), last);
            if *past.as_ref().unwrap_or(&true) {
                return Err(Stop::of_reading(
                    id,
                    chain_unread,
                    &past,
                    "the revision lists the zone as unmarked, and either its journal ends short of \
                     a transaction that the ledger or this process knows, or the ledger cannot say \
                     where the journal ends",
                ));
            }
            return Ok(OneReplay {
                frozen,
                ..OneReplay::at_files(
                    "the revision lists the zone as unmarked, so nothing says which transactions \
                     its files hold",
                )
            });
        }
        // The start opens the journal for its appends. The check of a generation opens it as the
        // start does, and writes nothing.
        let opened = match reader {
            ReadFor::Start => Journal::open(zones_dir, id).map(|(journal, reading)| {
                ((journal.sequence(), journal.tail()), reading, Some(journal))
            }),
            ReadFor::Generation => read_without_writes(zones_dir, id),
        };
        let ((last, tail), reading, mut journal) = match opened {
            Ok(opened) => opened,
            // A header cut short where nothing names the journal is taken as a create that the
            // last run did not finish: the header is synced before any append. Another cause can
            // leave the same file, so its octets are kept.
            Err(crate::journal::JournalFileError::Header {
                source: zone::journal::HeaderError::Short,
                ..
            }) if marks.is_none() => {
                // The start moves it aside rather than deleting it, so a journal that something
                // else cut short leaves its octets for a person to read. The check of a
                // generation leaves it for the next start.
                if reader == ReadFor::Start {
                    move_aside(&directory, &path, "torn").map_err(|error| {
                        Stop::Failed(format!("a header cut short cannot be moved aside: {error}"))
                    })?;
                }
                return Ok(OneReplay {
                    cut: (reader == ReadFor::Start).then_some("a header cut short, moved aside"),
                    ..OneReplay::default()
                });
            }
            // A file that cannot be opened for its appends, or a directory that cannot be synced,
            // says nothing of the journal.
            Err(error @ crate::journal::JournalFileError::Io { .. }) => {
                return Err(Stop::Failed(error.to_string()));
            }
            Err(error) => return Err(journal_stop(error.to_string())),
        };
        // Damage first, before the marks, the ledger and the end, so the reason names it: a damaged
        // frame also cuts the reading short of the marks. Review found damage reported as a journal
        // that does not hold its marks.
        if let Tail::Damaged | Tail::Unknown = tail {
            return Err(journal_stop(format!(
                "the journal is damaged after transaction {last}: {tail}"
            )));
        }
        // The marks in the order that a writer makes them, and the freeze that stands. Every
        // reader holds the same rule, so the check of a generation stops the zone as the start
        // does.
        let frozen = frozen_of(&reading).map_err(journal_stop)?;
        let journal_id = reading.header.id.octets();
        let header_base = crate::generation::JournalMark {
            journal: journal_id,
            sequence: reading.header.base,
            checksum: reading.header.base_checksum,
        };
        // A mark is in this journal where it is the header's base, or a whole transaction of it
        // with the same checksum.
        let holds = |mark: &crate::generation::JournalMark| {
            mark.journal == journal_id
                && (*mark == header_base
                    || reading.transactions.iter().any(|(transaction, checksum)| {
                        transaction.sequence == mark.sequence && *checksum == mark.checksum
                    }))
        };
        // With an anchor, a mark whose pair counts must be held, and a mark whose pair does not
        // count is no reason for a stop. The replay starts at the floor (ADR-079).
        if let Some(chain) = &chain {
            // The file is the current journal that the chain names, read again here.
            if journal_id != chain.current() {
                return Err(journal_stop(
                    "the file changed while the start read it, and holds another journal"
                        .to_string(),
                ));
            }
            let frame = |sequence: u64| {
                reading
                    .transactions
                    .iter()
                    .find(|(transaction, _)| transaction.sequence == sequence)
                    .map(|(_, checksum)| *checksum)
            };
            let header_base = (reading.header.base, reading.header.base_checksum);
            let unheld = marks
                .into_iter()
                .flat_map(|marks| [&marks.base, &marks.head])
                .any(|mark| {
                    chain.counts(mark.journal, mark.sequence)
                        && !chain.holds(mark, header_base, frame)
                });
            if unheld {
                return Err(journal_stop(
                    "the journal does not hold the marks of the revision".to_string(),
                ));
            }
            // The file holds its floor, the point that the replay starts from. A cut below the
            // floor does not.
            if !chain.holds(&chain.floor(), header_base, frame) {
                return Err(journal_stop(
                    "the journal does not hold the point that its files start from".to_string(),
                ));
            }
        }
        let base = match (marks, &chain) {
            (_, Some(chain)) => chain.floor().sequence,
            (Some(marks), None) if !(holds(&marks.base) && holds(&marks.head)) => {
                return Err(journal_stop(
                    "the journal does not hold the marks of the revision".to_string(),
                ));
            }
            (Some(marks), None) => marks.base.sequence,
            (None, None) if reading.transactions.is_empty() => reading.header.base,
            // History past the header that no revision marked was written onto these files only
            // where the journal was made while this revision was served (ADR-076). Otherwise
            // nothing places the files against the journal, and the zone serves them (ADR-078).
            (None, None) => match self.control.first_revision(journal_id) {
                Ok(Some(first)) if first == revision => reading.header.base,
                // The ledger or a head of this process knows a transaction past the end of the
                // journal, which the files can lack, or the ledger cannot say.
                Ok(_) => {
                    let past = self.try_knows_past(journal_id, last);
                    if *past.as_ref().unwrap_or(&true) {
                        return Err(Stop::of_reading(
                            id,
                            chain_unread,
                            &past,
                            "the ledger cannot say where the journal ends, or the ledger or this \
                             process knows a transaction past its end",
                        ));
                    }
                    return Ok(OneReplay {
                        frozen,
                        ..OneReplay::at_files(
                            "the ledger does not say that the journal was made while this \
                             revision was served, so nothing says which transactions its files \
                             hold",
                        )
                    });
                }
                Err(error) => {
                    tracing::warn!(zone = %id, %error, "the ledger cannot give a first revision");
                    return Err(Stop::Failed(
                        "the ledger cannot say whether the journal was made while this \
                         revision was served"
                            .to_string(),
                    ));
                }
            },
        };
        let past = self.try_knows_past(journal_id, last);
        if *past.as_ref().unwrap_or(&true) {
            return Err(Stop::of_reading(
                id,
                chain_unread,
                &past,
                "the ledger cannot say where the journal ends, or the ledger or this process \
                 knows a transaction past its end",
            ));
        }
        let mut zone = served.clone();
        let mut count = 0;
        for (transaction, _) in reading
            .transactions
            .iter()
            .filter(|(transaction, _)| transaction.sequence > base)
        {
            zone = zone
                .replay(transaction)
                .map_err(|error| Stop::of_replay(&error, chain_unread))?;
            count += 1;
        }
        // A torn append is cut once the whole frames before it replayed.
        let cut = match (tail, &mut journal) {
            (Tail::Short, Some(journal)) => {
                journal
                    .cut()
                    .map_err(|error| Stop::Failed(error.to_string()))?;
                Some("a torn append, cut")
            }
            _ => None,
        };
        let replayed = (count > 0).then(|| {
            let head = Head::At {
                place: JournalPlace {
                    journal: journal_id,
                    sequence: last,
                },
                history: history_of(&reading),
                revision,
            };
            (zone, head)
        });
        Ok(OneReplay {
            replayed,
            count,
            cut,
            at_files: None,
            frozen,
        })
    }

    /// The chain of zone `id` under `revision` (ADR-079), from the ledger and the header of its
    /// file, or `None` where the zone has no anchor and keeps the rule of ADR-078. An error where
    /// the ledger cannot be read.
    pub(super) fn chain_of_zone(
        &self,
        id: &zone::ZoneId,
        revision: u64,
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
    pub(super) fn known_pairs(
        &self,
        id: &zone::ZoneId,
        chain: &Chain,
        journals: &[state::ZoneJournal],
        marks: Option<&crate::generation::ZoneMarks>,
    ) -> Result<Vec<([u8; 16], u64)>, state::StoreError> {
        let mut pairs = Vec::new();
        // Each journal that the ledger reads for the zone, and each journal of the chain, which a
        // journal that the ledger places with no row of its own can be.
        let mut asked = std::collections::HashSet::new();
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
    /// `id` or names no zone (ADR-079). Where the ledger cannot say, it does.
    pub(super) fn waiting_names(&self, id: &zone::ZoneId) -> bool {
        self.try_waiting_names(id).unwrap_or(true)
    }

    /// Whether a command that an earlier run left at `received`, with no revision, names zone
    /// `id` or names no zone, or the error where the ledger cannot say.
    fn try_waiting_names(&self, id: &zone::ZoneId) -> Result<bool, state::StoreError> {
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

    /// Whether the ledger, or a head of this process, knows a sequence of `journal` past `last`:
    /// the place of an append that this process published or that the start replayed, or the
    /// furthest place that this process saw the journal hold where an append, its publish, or the
    /// replay of the start did not settle. Where the outcome of an update was not written, a head
    /// can be the only witness in this process. Where the ledger cannot be read, this answers yes.
    pub(super) fn knows_past(&self, journal: [u8; 16], last: u64) -> bool {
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
    fn try_knows_past(&self, journal: [u8; 16], last: u64) -> Result<bool, state::StoreError> {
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

    pub(super) fn head(&self, id: &zone::ZoneId) -> Option<Head> {
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied()
    }

    pub(super) fn set_head(&self, id: &zone::ZoneId, head: Head) {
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
    /// are the way back (ADR-079).
    ///
    /// Where the zone has an anchor (ADR-079), the chain and the lost reading decide, without the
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
    /// rollback or a restore that records its own marks binds the journal to the files again
    /// (ADR-074). The check of each generation replays the journal and sets the heads, so the other
    /// cases hold after a change of the configuration ([`ConfigManager::replay_for_generation`]).
    /// Review found a guess from the serial defeated by a hand edit that moved the serial by one.
    pub(super) fn bound(&self, id: &zone::ZoneId, revision: u64) -> Result<Bound, UpdateFailed> {
        let failed = |error: &dyn std::fmt::Display| UpdateFailed::failed(error.to_string());
        let lost = || {
            UpdateFailed::failed(format!(
                "the journal of zone {id} is lost or differs from what is known of it, and the \
                 zone takes no update until the journal is back as it was, or made again"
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

        // The chain of the zone and its lost reading (ADR-079), without the rule of a waiting
        // command, because the update of this call waits at `received` itself.
        let opened = if exists {
            Some(Journal::open(&zones_dir, id).map_err(|error| failed(&error))?)
        } else {
            None
        };
        let header = opened.as_ref().map(|(_, reading)| &reading.header);
        let anchored = self
            .chain_of_zone(id, revision, marks, listed, header)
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
            if crate::journal::lost::lost(chain, file, pairs, known).is_some() {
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
            // No append goes to a journal that the ledger does not record in place (ADR-079).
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
        // With an anchor, a mark whose pair counts must be held, and a mark whose pair does not
        // count is no reason for a refusal (ADR-079).
        let frame = |at: u64| {
            reading
                .transactions
                .iter()
                .find(|(transaction, _)| transaction.sequence == at)
                .map(|(_, checksum)| *checksum)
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
        // The zone served holds its journal where this process published it after its last
        // append under this revision, or where the current journal holds no transaction past its
        // floor (ADR-079). With no anchor, past the base mark or the header base.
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
        // What the triggers of a checkpoint count: the transactions past the point that the
        // replay of the zone starts from.
        let base = super::checkpoint::base_of(chain.as_ref(), marks, reading.header.base);
        Ok(Bound::Journal(OpenJournal {
            journal,
            id: journal_id,
            history,
            after: super::checkpoint::AfterBase::of(&reading, base, self.served_size(id)),
        }))
    }

    /// Make the first journal of zone `id` in the order of ADR-079: the file `updates.jnl.new`,
    /// synced; the row in the ledger, with the zone, the header base and the first revision
    /// `revision`; the move into place; and the record in place. A step that fails leaves what the
    /// steps before it made, and the next writer finishes it (`ConfigManager::finish_journal`), or
    /// `bound` records in place a journal that `updates.jnl` holds. No append goes to the journal
    /// before the record in place.
    pub(super) fn made_journal(
        &self,
        id: &zone::ZoneId,
        revision: u64,
    ) -> Result<OpenJournal, UpdateFailed> {
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        // `bound` found no journal, but a name in place of it, such as a link to nothing, would
        // refuse the move into place after the row. Nothing is written for it.
        let path = zones_dir.join(id.as_str()).join(FILE);
        if std::fs::symlink_metadata(&path).is_ok() {
            return Err(UpdateFailed::failed(format!(
                "{} is there and holds no journal, so zone {id} takes no update",
                path.display()
            )));
        }
        let header = Header {
            zone: id.clone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones_dir, &header, &[])
            .map_err(|error| UpdateFailed::failed(error.to_string()))?;
        self.control
            .record_journal(
                header.id.octets(),
                id.as_str(),
                header.base,
                header.base_checksum,
                revision,
            )
            .map_err(super::CommandError::from)?;
        let (journal, _) = Journal::place(&zones_dir, id)
            .map_err(|error| UpdateFailed::failed(error.to_string()))?;
        self.control
            .record_in_place(header.id.octets())
            .map_err(super::CommandError::from)?;
        Ok(OpenJournal {
            journal,
            id: header.id.octets(),
            history: history_start(&header),
            after: super::checkpoint::AfterBase::starting(self.served_size(id)),
        })
    }

    /// Finish a journal of zone `id` that a crash left past step 2 of ADR-079, under the live
    /// revision `revision`. Where `updates.jnl.new` holds the current journal of the chain under
    /// that revision, and the ledger does not record it in place, the old file moves to
    /// `updates.jnl.replaced`, the new one into place, and the ledger records it in place. Any
    /// other `updates.jnl.new` moves to `updates.jnl.replaced`, so no writer meets it again: one
    /// made under an earlier revision has no anchor now, and the update makes a journal of its
    /// own. A journal that `updates.jnl` holds and the ledger records out of place is `bound`'s to
    /// record in place, after its checks, so an update that it refuses records nothing. The
    /// applier runs this before its check, and a journal command before its refusals. It gives the
    /// journal that it put in place, where it put one.
    pub(super) fn finish_journal(
        &self,
        id: &zone::ZoneId,
        revision: u64,
    ) -> Result<Option<[u8; 16]>, UpdateFailed> {
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let directory = zones_dir.join(id.as_str());
        let path = directory.join(FILE);
        let new = directory.join(format!("{FILE}.new"));
        let ledger =
            |error: state::StoreError| UpdateFailed::from(super::CommandError::from(error));
        let aside = |at: &std::path::Path| {
            move_aside(&directory, at, "replaced").map_err(|error| {
                UpdateFailed::failed(format!(
                    "a journal of zone {id} cannot be moved aside: {error}"
                ))
            })
        };
        match std::fs::read(&new) {
            Ok(bytes) => {
                let header = Header::read(&bytes)
                    .ok()
                    .map(|(header, _)| header)
                    .filter(|header| header.zone == *id);
                let current = match &header {
                    Some(header) => self.is_current_out_of_place(id, revision, header)?,
                    None => false,
                };
                match header.filter(|_| current) {
                    Some(header) => {
                        if std::fs::symlink_metadata(&path).is_ok() {
                            aside(&path)?;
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
                        aside(&new)?;
                    }
                }
            }
            // A name that is not a directory in place of the zone or of `zones/` holds no new
            // journal, and `bound` refuses the update for its own reason (ADR-079).
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => {
                return Err(UpdateFailed::failed(format!(
                    "a new journal of zone {id} cannot be read: {error}"
                )));
            }
        }
        Ok(None)
    }

    /// Make the missing current journal of zone `id` again as a remake, before the row of
    /// `command` (ADR-079). The finish of a `.new` that an earlier writer left comes first, for
    /// every update of a held zone, and a finish that fails answers SERVFAIL with no row. Then a
    /// check that writes nothing: the zone is held, published,
    /// not stopped and settled; no `pending.jnl` is there; the ledger holds no row of `command`;
    /// the zone has an anchor under the live revision, and its current journal is missing, in place
    /// or marked or listed, and not lost by the lost rule with the commands that wait at
    /// `received`. Where a check fails, this does nothing, and the update takes the path of today
    /// with its refusals. Where each holds, the remake goes through the steps of ADR-079, and a
    /// step that fails answers SERVFAIL, with no row of `command`.
    ///
    /// Where the check reads the journal as lost, or the remake fails, the zone is named at its
    /// files with the reason, which [`ConfigManager::zone_states`] gives the health report. The
    /// entry ends at the next update that passes the check, where `bound` accepts the zone, or at
    /// the next start.
    fn remake_missing(
        &self,
        applying: &Applying<'_>,
        command: &Command,
        id: &zone::ZoneId,
    ) -> Result<(), UpdateFailed> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        let published = live.snapshot();
        let revision = published.revision;
        if revision == crate::live::Live::NOTHING_PUBLISHED {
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
        // A writer finishes what an earlier writer left first (ADR-079): a `.new` of a remake
        // that failed or stopped after step 1 or 2. A finish that fails is a remake that fails.
        // Before the policy and `query_from`, as ADR-079 orders it.
        self.finish_journal(id, revision).inspect_err(|failure| {
            self.set_at_files(
                id,
                format!("a journal that an earlier writer left cannot be finished: {failure}"),
            );
        })?;
        // A frozen zone takes no update, so it makes no journal again either: a journal made
        // again would hold no freeze, and would thaw the zone without a thaw.
        if refused_by_policy(
            applying,
            held,
            command,
            published.server.zone_defaults().query_from(),
        ) || held.stopped().is_some()
            || held.frozen().is_some()
            || matches!(self.head(id), Some(Head::Unsettled { .. }))
        {
            return Ok(());
        }
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let directory = zones_dir.join(id.as_str());
        let present = |path: &std::path::Path| std::fs::symlink_metadata(path).is_ok();
        // A name that is not a directory, a link to nothing included, in place of the directory
        // of the zone or of `zones/` makes a journal that does not read, not a missing one
        // (ADR-079).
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
        if !matches!(self.control.get(&command.id), Ok(None)) {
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
        // The check passed, so what an earlier refusal or failure named ends here (ADR-079).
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
        Journal::write_new(&zones_dir, &header, &[]).map_err(|error| failed(&error))?;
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
            )
            .map_err(|error| failed(&error))?;
        Journal::place(&zones_dir, id).map_err(|error| failed(&error))?;
        self.control
            .record_in_place(header.id.octets())
            .map_err(|error| failed(&error))?;
        tracing::warn!(zone = %id, "made the missing journal of the zone again as a remake");
        Ok(())
    }

    /// Name zone `id` at its files with `reason`, in place of an earlier reason.
    fn set_at_files(&self, id: &zone::ZoneId, reason: String) {
        self.at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), Arc::from(reason));
    }

    /// Whether `header`, the header of `updates.jnl.new`, names the current journal of the chain
    /// of zone `id` under `revision` (ADR-079), and the ledger records it out of place. The chain
    /// reads `updates.jnl` as the file, and never the new one, so a new journal that the ledger
    /// does not link cannot take the anchor from the journal in place.
    fn is_current_out_of_place(
        &self,
        id: &zone::ZoneId,
        revision: u64,
        header: &Header,
    ) -> Result<bool, UpdateFailed> {
        let path = self
            .roots
            .state
            .path
            .join(crate::zones::DIR)
            .join(id.as_str())
            .join(FILE);
        let file = std::fs::read(&path)
            .ok()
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
        id: &zone::ZoneId,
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
            .recorded_generation(revision)
            .map_err(|error| failed(&error))?
            .ok_or_else(|| failed(&"no record"))?;
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str());
        let listed = record.unmarked.iter().any(|zone| zone == id.as_str());
        self.chain_of_zone(id, revision, marks, listed, header)
            .map_err(|error| failed(&error))
    }
}

/// Move `path` to the first free name of `updates.jnl.<name>`, `updates.jnl.<name>.2` and on in
/// `directory`, such as `updates.jnl.torn`, then sync the directory. The octets are synced first.
/// The name is reserved as a new empty file, which fails where the name is taken, so no earlier
/// file moved aside is replaced. One rename then replaces only that empty file, so a crash leaves
/// the journal at one of the two names, and at worst an empty reserved file. Review found a second
/// torn create replacing the octets of the first, and then a hard link, which some file systems
/// lack.
pub(super) fn move_aside(
    directory: &std::path::Path,
    path: &std::path::Path,
    name: &str,
) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()?;
    let mut number = 1u32;
    let aside = loop {
        let file = match number {
            1 => format!("{FILE}.{name}"),
            _ => format!("{FILE}.{name}.{number}"),
        };
        let aside = directory.join(file);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&aside)
        {
            Ok(_) => break aside,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => number += 1,
            Err(error) => return Err(error),
        }
    };
    std::fs::rename(path, &aside)?;
    std::fs::File::open(directory)?.sync_all()
}

/// The answer of an update whose identifier the ledger already holds: its first outcome, where the
/// row is of this change.
fn answer_of_recorded(
    recorded: state::Recorded,
    summary: &str,
    command: &Command,
) -> Result<UpdateDone, UpdateFailed> {
    if recorded.revision.is_some() {
        return Err(super::CommandError::NotARevision { id: recorded.id }.into());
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
    }
}

/// The code that the query path gives an update of a zone that this server does not serve, a zone
/// turned off or one that the set does not hold, for the set `zones` (`05-dynamic-updates.md`).
/// REFUSED for a zone turned off at the name of the zone section, as for a name outside every
/// zone. NOTAUTH where a zone of an operator that answers covers that name and a rule of it names
/// the sender. The sender must also be inside the `query_from` of that zone: its own, or else
/// `table`, the list of `[zones]`. REFUSED otherwise, which tells a stranger nothing. Review found NOTAUTH going to a
/// sender outside the list.
fn unserved_rcode(
    zones: &zone::Zones,
    update: &dns_proto::Update<'_>,
    sender: std::net::IpAddr,
    table: &[dns_proto::IpNet],
) -> Rcode {
    let section = &update.zone().name;
    if zones.turned_off_at(section).is_some() {
        return Rcode::REFUSED;
    }
    let sender = sender.to_canonical();
    let named = zones
        .covering_in(section, Origin::Operator)
        .is_some_and(|zone| {
            zone.overrides()
                .query_from()
                .unwrap_or(table)
                .iter()
                .any(|range| range.contains(sender))
                && zone.policy().is_some_and(|policy| {
                    policy.rules().iter().any(|rule| rule.covers_sender(sender))
                })
        });
    match named {
        true => Rcode::NOTAUTH,
        false => Rcode::REFUSED,
    }
}

/// What a zone that takes no update as its journal says answers (ADR-078), or a zone turned off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneState {
    /// `zone.toml` turns the zone off: it answers no name and takes no update
    /// (`09-authoritative-zones/07-zone-types.md`).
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
pub(super) type AtFiles = Vec<(zone::ZoneId, Arc<str>)>;

/// What the start did with the journal of each zone (`ConfigManager::replay_and_publish`).
#[derive(Debug, Default)]
pub struct Replayed {
    /// The zones whose journal was replayed, with the count of transactions past the base.
    pub replayed: Vec<(zone::ZoneId, usize)>,
    /// The zones whose journal the start cut: a torn append cut, or a header cut short moved aside.
    pub cut: Vec<zone::ZoneId>,
    /// The zones whose files are known to be behind their journal, with the reason. Each is stopped
    /// ([`zone::Zone::with_stopped`]) and answers SERVFAIL until the process ends or a generation
    /// deletes the zone.
    pub stopped: Vec<(zone::ZoneId, String)>,
    /// The zones that serve their files and take no update, with the reason: nothing places their
    /// files against the journal. The files can lack an answered update in the cases that ADR-078
    /// names.
    pub at_files: Vec<(zone::ZoneId, String)>,
    /// The head of each replayed zone, which [`ConfigManager::settle_replayed`] sets once the
    /// snapshot is published.
    heads: Vec<(zone::ZoneId, Head)>,
    /// The zones whose journal ends in a freeze that stands, with the freeze. The start publishes
    /// each one frozen, where it does not stop it (`09-authoritative-zones/06-freeze-thaw.md`).
    pub frozen: Vec<(zone::ZoneId, zone::journal::Frozen)>,
}

impl Replayed {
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

/// What the check of a generation replayed ([`ConfigManager::replay_for_generation`]).
#[derive(Debug, Default)]
pub(super) struct GenerationReplay {
    /// The head of each replayed zone, set once the generation is published.
    heads: Vec<(zone::ZoneId, Head)>,
    /// The zones that the start would stop for their journal, published stopped with the reason.
    stopped: Vec<(zone::ZoneId, Arc<str>)>,
    /// The zones whose journal ends in a freeze that stands, with the freeze, published frozen.
    frozen: Vec<(zone::ZoneId, zone::journal::Frozen)>,
}

#[cfg(test)]
thread_local! {
    /// Set by a test to check the next generation of this thread against its files alone. A build
    /// before the replay of the check did that. So a test can build the state that such a build
    /// left for the start.
    pub(super) static FILES_ALONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A journal as `replay_one` reads it: the last sequence and what follows it, and the reading. The
/// journal opened for its appends comes with them where the reader opened one.
type Opened = ((u64, Tail), zone::journal::Reading, Option<Journal>);

/// The journal of zone `id` under `zones_dir` as `Journal::open` reads it. It opens the file for
/// writing and each directory that the start syncs, as the start does. It writes and syncs
/// nothing. So it gives no failed write or sync of the start. Those are the cut of a torn append,
/// a move aside, and the sync of a directory. No journal comes back.
fn read_without_writes(
    zones_dir: &std::path::Path,
    id: &zone::ZoneId,
) -> Result<Opened, crate::journal::JournalFileError> {
    let directory = zones_dir.join(id.as_str());
    let path = &directory.join(FILE);
    use crate::journal::JournalFileError;
    use std::io::Read as _;
    // Opened for writing, as the start opens it, so a file that the start cannot append to fails
    // here too. Nothing is written, and no directory is synced.
    let io = |doing: &'static str| {
        move |source| JournalFileError::Io {
            path: path.to_path_buf(),
            doing,
            source,
        }
    };
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io("open the journal"))?;
    let state = match zones_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    for opened in [directory.as_path(), zones_dir, state] {
        std::fs::File::open(opened).map_err(|source| JournalFileError::Io {
            path: opened.to_path_buf(),
            doing: "open the directory",
            source,
        })?;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(io("read the journal"))?;
    let reading = zone::journal::read(&bytes).map_err(|source| JournalFileError::Header {
        path: path.to_path_buf(),
        source,
    })?;
    if reading.header.zone != *id {
        return Err(JournalFileError::OtherZone {
            path: path.to_path_buf(),
            expected: id.clone(),
            found: reading.header.zone,
        });
    }
    let tail = match reading.end {
        zone::journal::End::Whole => Tail::None,
        zone::journal::End::Short { .. } => Tail::Short,
        zone::journal::End::Damaged { .. } => Tail::Damaged,
    };
    let last = reading
        .transactions
        .last()
        .map_or(reading.header.base, |(transaction, _)| transaction.sequence);
    Ok(((last, tail), reading, None))
}

/// Who reads a journal through `ConfigManager::replay_one`. The start can cut a torn append and
/// move a header cut short aside. The check of a generation runs while the server serves, and
/// writes nothing: it answers as the start would after those writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadFor {
    Start,
    Generation,
}

/// The held zones that the check of an update reads ([`ConfigManager::held_replays`]): each one
/// that replays, and each one that the reading stops for its journal, with the reason.
#[derive(Debug, Default)]
struct Held {
    replays: Vec<zone::Zone>,
    stops: Vec<(zone::ZoneId, Arc<str>)>,
}

/// Why the start stops a zone (`ConfigManager::replay_one`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stop {
    /// The journal is lost, does not read, does not hold its marks, or does not replay (ADR-079).
    Journal(String),
    /// A read of the ledger, or a write that the reading makes, failed, so nothing says whether
    /// the journal is whole. The start stops the zone, which is the safe side, and a remake must
    /// not read it as a journal to replace.
    Failed(String),
}

impl Stop {
    /// A stop of zone `id` for `reason` after `reading` said yes or failed, where `unread` says
    /// whether the chain of the zone could not be read before it.
    fn of_reading<T>(
        id: &zone::ZoneId,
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
            Self::Journal(reason) | Self::Failed(reason) => f.write_str(reason),
        }
    }
}

/// The freeze that stands in `reading`, or why the order of its marks is one that no writer makes
/// (`zone::journal::state`), as the reason of a stop.
fn frozen_of(reading: &zone::journal::Reading) -> Result<Option<zone::journal::Frozen>, String> {
    zone::journal::state(reading)
        .map(zone::journal::Freezing::frozen)
        .map_err(|error| format!("the marks of the journal are out of order: {error}"))
}

/// The freeze that the journal of zone `id` in `bytes` ends in, read as the replay reads it. A
/// journal that does not read, that holds another zone, that is damaged, or whose marks are out of
/// order gives the reason, as the replay stops such a zone. A torn last frame is no reason: the
/// replay cuts it and reads the frames before it.
pub(super) fn freeze_in(
    id: &zone::ZoneId,
    bytes: &[u8],
) -> Result<Option<zone::journal::Frozen>, String> {
    let reading = zone::journal::read(bytes)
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
/// thaw made again from its record has the checksum of the marks (`06-freeze-thaw.md`). A journal
/// that holds the thaw already, or that differs in any of these, is read by the rules of its marks.
pub(super) fn thaw_pending(
    reading: &zone::journal::Reading,
    marks: &crate::generation::ZoneMarks,
    thaw: &crate::generation::ThawRecord,
) -> bool {
    let Ok(mark) = thaw.mark(reading.header.id.octets()) else {
        return false;
    };
    let freeze = reading
        .transactions
        .last()
        .map(|(transaction, _)| transaction);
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
/// unmarked, and the thaw of the zone that it commits (`06-freeze-thaw.md`).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ZoneRecord<'a> {
    pub(super) marks: Option<&'a crate::generation::ZoneMarks>,
    pub(super) listed: bool,
    pub(super) thaw: Option<&'a crate::generation::ThawRecord>,
}

impl<'a> ZoneRecord<'a> {
    /// What generation `record` records of zone `id`.
    pub(super) fn in_generation(
        record: &'a crate::generation::ConfigGeneration,
        id: &zone::ZoneId,
    ) -> Self {
        Self::of(&record.journals, &record.unmarked, &record.thaws, id)
    }

    /// What the marks `marks` of a new generation record of zone `id`.
    pub(super) fn in_marks(marks: &'a crate::generation::Marks, id: &zone::ZoneId) -> Self {
        Self::of(&marks.zones, &marks.unmarked, &marks.thaws, id)
    }

    fn of(
        journals: &'a [crate::generation::ZoneMarks],
        unmarked: &'a [String],
        thaws: &'a [crate::generation::ThawRecord],
        id: &zone::ZoneId,
    ) -> Self {
        Self {
            marks: journals.iter().find(|marks| marks.zone == id.as_str()),
            listed: unmarked.iter().any(|zone| zone == id.as_str()),
            thaw: thaws.iter().find(|thaw| thaw.zone == id.as_str()),
        }
    }
}

/// The journal of one zone replayed onto it.
#[derive(Default)]
pub(super) struct OneReplay {
    /// The zone after the replay and its head, where a transaction past the base was replayed.
    replayed: Option<(zone::Zone, Head)>,
    count: usize,
    /// What the start cut from the journal, where it cut something.
    cut: Option<&'static str>,
    /// Why the zone serves its files and takes no update, where nothing places its files against
    /// the journal (ADR-078).
    pub(super) at_files: Option<&'static str>,
    /// The freeze that stands, where the journal ends in one (`06-freeze-thaw.md`).
    frozen: Option<zone::journal::Frozen>,
}

impl OneReplay {
    /// The freeze that stands, where the journal ends in one.
    pub(super) fn frozen(&self) -> Option<zone::journal::Frozen> {
        self.frozen
    }

    /// The zone after the replay, where a transaction past the base was replayed.
    pub(super) fn replayed_zone(self) -> Option<zone::Zone> {
        self.replayed.map(|(zone, _)| zone)
    }

    /// A zone that serves its files, for `reason`.
    fn at_files(reason: &'static str) -> Self {
        Self {
            at_files: Some(reason),
            ..Self::default()
        }
    }
}

/// An open journal with the random id of its header, which the ledger records beside the
/// sequence of each transaction.
pub(super) struct OpenJournal {
    journal: Journal,
    id: [u8; 16],
    /// The digest of the journal as it stands ([`history_of`]).
    history: [u8; 32],
    /// The transactions after the base of the zone, which the triggers of a checkpoint count.
    after: super::checkpoint::AfterBase,
}

/// Why an append did not happen.
pub(super) enum Append {
    /// A write to the disk failed: the transaction can be whole on the disk or not at all.
    Io(String),
    /// Refused before anything was written.
    Refused(String),
}

impl OpenJournal {
    /// The place that the journal holds before the next append.
    pub(super) fn place(&self) -> JournalPlace {
        JournalPlace {
            journal: self.id,
            sequence: self.journal.sequence(),
        }
    }

    /// Append the freeze of the zone at `serial` as the next transaction, made by `command` at
    /// `now`, synced, and give its place in the journal and the digest of the journal after it
    /// (`06-freeze-thaw.md`).
    pub(super) fn append_freeze(
        &mut self,
        command: &tadoru_core::CommandId,
        serial: u32,
        now: i64,
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let sequence = self.journal.sequence().checked_add(1).ok_or_else(|| {
            Append::Refused("the journal is at the highest sequence there is".to_string())
        })?;
        let transaction = Transaction::freeze(
            sequence,
            serial,
            u64::try_from(now).unwrap_or(0),
            command_digest(command),
        );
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
        let digest16 = journal_digest(command);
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
        self.after.append(&transaction);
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
pub(super) mod tests {
    use super::super::checkpoint::{
        CHECKPOINT_RETRY_SECONDS, CHECKPOINT_RETRY_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS,
    };
    use super::super::{CutDecision, Gone, JournalCommandError, RemakeDecision};
    use super::*;
    use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
    use crate::live::Live;
    use dns_proto::Update;
    use tadoru_core::{ChangeOrigin, Transport};

    /// An update to `example.test` that adds `new.example.test A 192.0.2.9`.
    pub(in crate::command) fn add_host() -> Update<'static> {
        update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9], b"\x03new")
    }

    /// An update to `example.test` with one record of class IN at `owner`, then the rest of the
    /// record from the type on.
    pub(in crate::command) fn update(rest: &[u8], owner: &[u8]) -> Update<'static> {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(b"\x07example\x04test\x00");
        bytes.extend_from_slice(rest);
        Update::parse(&bytes).unwrap().into_owned()
    }

    /// The `zone.toml` of a zone at `apex`, whose policy lets [`sender`] change every type at every
    /// name of the zone.
    fn meta(apex: &str) -> String {
        format!(
            "name = \"{apex}\"\nkind = \"primary\"\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
             names = [\"{apex}\", \"*.{apex}\"]\ntypes = [\"*\"]\n"
        )
    }

    /// A sender that no rule of a test zone names.
    pub(in crate::command) fn stranger() -> std::net::IpAddr {
        std::net::IpAddr::from([198, 51, 100, 1])
    }

    /// `command` as sent by `address` over `over`.
    pub(in crate::command) fn sent_by(
        mut command: Command,
        address: std::net::IpAddr,
        over: Transport,
    ) -> Command {
        if let Payload::ZoneUpdate {
            sender, transport, ..
        } = &mut command.payload
        {
            *sender = address;
            *transport = over;
        }
        command
    }

    /// The sender of every update of these tests, which the policy of each test zone names.
    fn sender() -> std::net::IpAddr {
        std::net::IpAddr::from([192, 0, 2, 1])
    }

    pub(in crate::command) fn command(name: &str, update: Update<'static>) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::DynamicUpdate {
                zone: "example-test".into(),
            },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("example-test").unwrap(),
                update,
                sender: sender(),
                transport: Transport::Tcp,
            },
        }
    }

    /// A manager that serves `example.test`, with its live pointer.
    pub(in crate::command) fn serving() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
        serving_with(|manager| manager)
    }

    /// [`serving`], with `hooks` given the manager before the zone is made.
    fn serving_with(
        hooks: impl FnOnce(ConfigManager) -> ConfigManager,
    ) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
        let (dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = hooks(manager.with_live(Arc::clone(&live)));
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

    /// A zone turned off stays in the live set, turned off, with its journal. The health report
    /// names it `Off`, and an update that reaches the applier all the same is REFUSED, as the
    /// update of a name outside every zone, and writes no transaction and no row. Turned on again,
    /// it takes updates on the journal it had.
    #[test]
    fn a_zone_turned_off_is_held_named_and_takes_no_update() {
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add_host()), 200)
            .unwrap();
        let meta = |text: String| Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: text,
        };
        generation(
            &manager,
            "off",
            meta(format!("enabled = false\n{ZONE_META}")),
            300,
        );
        let snapshot = live.snapshot();
        let held = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .expect("the zone stays in the set");
        assert!(!held.enabled());
        assert!(holds_new(&live), "with the update of its journal");
        let states = manager.zone_states(&snapshot);
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].1, ZoneState::Off);
        let refused = manager
            .submit_update(command("u2", add("other", 7)), 400)
            .expect_err("a zone turned off");
        assert!(
            matches!(
                refused,
                UpdateFailed::Refused {
                    rcode: Rcode::REFUSED,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert!(
            manager.control.get(&id("u2")).unwrap().is_none(),
            "no row for it"
        );
        assert_eq!(transactions(&dir).len(), 1, "no transaction for it");

        generation(&manager, "on", meta(ZONE_META.to_string()), 500);
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        let done = manager
            .submit_update(command("u3", add("other", 7)), 600)
            .unwrap();
        assert_eq!(done, UpdateDone::Applied);
        assert_eq!(transactions(&dir).len(), 2, "on the journal it had");
    }

    /// An update of a zone that the set does not hold is answered as the query path answers it: NOTAUTH
    /// to a sender that a rule of the zone above its zone section names, and REFUSED to a stranger.
    /// A sender that the rule names and `query_from` leaves out is a stranger too.
    #[test]
    fn an_update_of_a_zone_not_held_is_answered_as_the_query_path_answers() {
        let (_dir, manager, _live) = serving();
        let nowhere = |name: &str, from: std::net::IpAddr| {
            let command = Command {
                payload: Payload::ZoneUpdate {
                    zone: zone::ZoneId::new("nothing-here").unwrap(),
                    update: add_host(),
                    sender: from,
                    transport: Transport::Tcp,
                },
                ..command(name, add_host())
            };
            manager
                .submit_update(command, 200)
                .expect_err("no such zone")
                .rcode()
        };
        assert_eq!(nowhere("n1", sender()), Rcode::NOTAUTH);
        assert_eq!(nowhere("n2", stranger()), Rcode::REFUSED);
        generation(
            &manager,
            "narrow",
            super::super::tests::replace(
                "server.toml",
                "[zones]\nquery_from = [\"198.51.100.0/24\"]\n",
            ),
            300,
        );
        assert_eq!(
            nowhere("n3", sender()),
            Rcode::REFUSED,
            "outside query_from"
        );
    }

    /// An update that applied and is sent again after its zone was turned off gets the answer of
    /// its row, and writes nothing new. A new update of that zone is refused.
    #[test]
    fn an_update_sent_again_to_a_zone_turned_off_gets_its_answer() {
        let (dir, manager, _live) = serving();
        let first = command("u1", add_host());
        let done = manager.submit_update(first.clone(), 200).unwrap();
        assert_eq!(done, UpdateDone::Applied);
        generation(
            &manager,
            "off",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                content: format!("enabled = false\n{ZONE_META}"),
            },
            300,
        );
        let row = manager.control.get(&id("u1")).unwrap();
        let again = manager.submit_update(first, 400).expect("its first answer");
        assert_eq!(again, UpdateDone::Repeated);
        assert_eq!(transactions(&dir).len(), 1, "no new transaction");
        assert_eq!(
            manager.control.get(&id("u1")).unwrap(),
            row,
            "the row as it was"
        );
        let refused = manager
            .submit_update(command("u2", add("other", 7)), 500)
            .expect_err("a new update of a zone turned off");
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    }

    /// An update of a zone turned off whose journal is missing under an anchor makes no journal
    /// again and writes no row: the refusal comes before the remake. Review found the remake first.
    #[test]
    fn a_zone_turned_off_makes_no_journal_again() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add_host()), 200)
            .unwrap();
        generation(
            &manager,
            "off",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                content: format!("enabled = false\n{ZONE_META}"),
            },
            300,
        );
        std::fs::remove_file(journal(&dir)).unwrap();
        let refused = manager
            .submit_update(command("u2", add("other", 7)), 400)
            .expect_err("a zone turned off");
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
        assert!(!journal(&dir).exists(), "no journal was made again");
        assert!(
            manager.control.get(&id("u2")).unwrap().is_none(),
            "no row for it"
        );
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
        // The ledger names the zone of the command and of the journal it made, with the header
        // base, and records the journal in place (ADR-079).
        assert_eq!(
            manager.control.zones_of(&id("u1")).unwrap(),
            ["example-test"]
        );
        let row = manager.control.journal(places[0].journal).unwrap().unwrap();
        assert_eq!(
            (
                row.zone.as_deref(),
                row.base,
                row.base_checksum,
                row.in_place
            ),
            (Some("example-test"), 0, [0; 32], true)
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
                sender: sender(),
                transport: Transport::Tcp,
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

    pub(in crate::command) fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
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
    pub(in crate::command) fn add(label: &str, last: u8) -> Update<'static> {
        let mut owner = vec![u8::try_from(label.len()).unwrap()];
        owner.extend_from_slice(label.as_bytes());
        update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last], &owner)
    }

    pub(in crate::command) fn generation(
        manager: &ConfigManager,
        name: &str,
        payload: Payload,
        now: i64,
    ) {
        manager
            .submit(super::super::tests::command(name, payload), now)
            .unwrap();
    }

    /// A generation checked against its files alone, as a build before the replay of the check
    /// made one ([`FILES_ALONE`]).
    pub(in crate::command) fn generation_of_files(
        manager: &ConfigManager,
        name: &str,
        payload: Payload,
        now: i64,
    ) {
        FILES_ALONE.with(|files_alone| files_alone.set(true));
        generation(manager, name, payload, now);
    }

    pub(in crate::command) fn note() -> Payload {
        Payload::CreateFile {
            path: std::path::PathBuf::from("notes/a.md"),
            content: "x\n".into(),
        }
    }

    /// The ledger records a new journal after its file is written (ADR-079), so a write that fails
    /// records nothing and makes nothing.
    #[cfg(unix)]
    #[test]
    fn a_journal_whose_write_fails_records_nothing() {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        // The state root takes no new entry, so `zones/` cannot be made. Reading finds no journal.
        // `Journal::create` sets the mode of a directory that it finds, so a `zones/` that is
        // there would be opened up again.
        let _ = std::fs::remove_dir_all(&zones);
        let state = dir.path().join("state");
        let mode = |mode| std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(&state, mode(0o555)).unwrap();
        // A user that the mode does not stop, such as root, cannot run this test.
        if std::fs::create_dir(&zones).is_ok() {
            std::fs::remove_dir(&zones).unwrap();
            std::fs::set_permissions(&state, mode(0o755)).unwrap();
            return;
        }
        let result = manager.submit_update(command("u1", add_host()), 200);
        std::fs::set_permissions(&state, mode(0o755)).unwrap();
        let error = result.expect_err("the journal cannot be made");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");

        let rows: Vec<([u8; 16], Option<String>, bool)> = {
            let connection = manager.control.lock_for_tests();
            let mut statement = connection
                .prepare("SELECT journal, zone, in_place FROM journals")
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?.try_into().unwrap(),
                        row.get(1)?,
                        row.get(2)?,
                    ))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert!(rows.is_empty(), "{rows:?}");
        assert!(!zones.exists(), "nothing was made");
    }

    /// A journal that the ledger cannot record in place takes no append. Its file stays in place,
    /// and the next update records it in place and appends to it, after a restart or not.
    #[test]
    fn a_journal_not_recorded_in_place_is_recorded_before_its_append() {
        let (dir, manager, _live) = serving();
        manager
            .control
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_place BEFORE UPDATE ON journals
                 BEGIN SELECT RAISE(ABORT, 'no place'); END;",
            )
            .unwrap();
        let error = manager
            .submit_update(command("u1", add_host()), 200)
            .expect_err("the journal is not recorded in place");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert!(journal(&dir).exists(), "the file stays in place");
        let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert!(
            !manager
                .control
                .journal(header.id.octets())
                .unwrap()
                .unwrap()
                .in_place
        );
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_place")
            .unwrap();
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

        manager
            .submit_update(command("u2", add("a", 1)), 210)
            .unwrap();
        let places = manager.control.places_of(&id("u2")).unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0].journal, header.id.octets());
        let row = manager.control.journal(places[0].journal).unwrap().unwrap();
        assert!(row.in_place, "the journal that took the append is in place");
    }

    /// A crash after each step of the order of ADR-079 leaves what the next writer finishes, with
    /// a restart before it or not. After step 1 the ledger does not record the journal in
    /// `updates.jnl.new`, so it moves to `updates.jnl.replaced`, and the update makes a journal of
    /// its own. After step 2 the update finishes the journal and appends to it, and after step 4
    /// it records the journal in place and appends to it. A new journal that is not the current
    /// one, beside a journal in place, moves aside too.
    #[test]
    fn a_crash_after_each_step_of_a_new_journal_is_finished() {
        for (step, restart) in [
            (1, false),
            (2, false),
            (4, false),
            (1, true),
            (2, true),
            (4, true),
        ] {
            let (dir, manager, live) = serving();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let revision = manager.generations.current().unwrap().unwrap();
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            Journal::write_new(&zones, &header, &[]).unwrap();
            if step >= 2 {
                manager
                    .control
                    .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                    .unwrap();
            }
            if step >= 4 {
                drop(Journal::place(&zones, &example_test()).unwrap());
            }
            let (manager, _live) = if restart {
                drop(manager);
                let (manager, live, replayed) = restarted(&dir);
                assert!(
                    replayed.stopped.is_empty(),
                    "{step}: {:?}",
                    replayed.stopped
                );
                (manager, live)
            } else {
                (manager, live)
            };
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let place = manager.control.places_of(&id("u1")).unwrap()[0];
            let directory = zones.join("example-test");
            assert!(!directory.join(format!("{FILE}.new")).exists(), "{step}");
            if step == 1 {
                assert_ne!(place.journal, header.id.octets(), "{step}");
                assert!(
                    directory.join(format!("{FILE}.replaced")).exists(),
                    "{step}"
                );
            } else {
                assert_eq!(place.journal, header.id.octets(), "{step}");
            }
            let row = manager.control.journal(place.journal).unwrap().unwrap();
            assert!(row.in_place, "{step}");
        }

        // A new journal that the ledger does not hold, beside a journal in place.
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let stray = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &stray, &[]).unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 210)
            .unwrap();
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        assert_eq!(
            manager.control.places_of(&id("u2")).unwrap()[0].journal,
            first
        );
        let directory = zones.join("example-test");
        assert!(!directory.join(format!("{FILE}.new")).exists());
        assert!(directory.join(format!("{FILE}.replaced")).exists());
    }

    /// A journal in place of a zone with no anchor, which the ledger records out of place, is
    /// recorded in place by `bound` before the update appends to it. The journal was made under
    /// revision 99, which does not run, so `bound` reads no chain. An update that `bound` refuses,
    /// because the zone served lacks a transaction of the journal, records nothing in place. Nor
    /// does a row of another zone with the id of the journal in the file.
    #[test]
    fn a_journal_of_a_zone_with_no_anchor_is_recorded_in_place_before_its_append() {
        for case in ["appended", "refused", "another zone"] {
            let (dir, manager, _live) = serving();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let zone = if case == "another zone" {
                "other-zone"
            } else {
                "example-test"
            };
            manager
                .control
                .record_journal(header.id.octets(), zone, 0, [0; 32], 99)
                .unwrap();
            let mut made = Journal::create(&zones, &header).unwrap();
            if case == "refused" {
                made.append(&Transaction {
                    kind: Kind::Change,
                    sequence: 1,
                    serial_before: 1,
                    serial_after: 2,
                    time: 1,
                    command: command_digest(&id("u0")),
                    removed: Vec::new(),
                    added: Vec::new(),
                })
                .unwrap();
            }
            drop(made);
            let result = manager.submit_update(command("u1", add("a", 1)), 200);
            let row = manager
                .control
                .journal(header.id.octets())
                .unwrap()
                .unwrap();
            match case {
                "appended" => {
                    result.unwrap();
                    let place = manager.control.places_of(&id("u1")).unwrap()[0];
                    assert_eq!(place.journal, header.id.octets());
                    assert!(row.in_place, "{case}");
                }
                "refused" => {
                    let error = result.expect_err("the zone served lacks a transaction");
                    assert!(error.to_string().contains("does not hold"), "{error}");
                    assert!(!row.in_place, "{case}");
                }
                _ => assert!(!row.in_place, "{case}"),
            }
        }
    }

    /// A new journal left past step 2 under an earlier revision is no current journal after a
    /// generation, because it has no anchor under the revision that runs (ADR-079). The update
    /// moves it aside and makes a journal of its own, which the next generation marks.
    #[test]
    fn a_new_journal_of_an_earlier_revision_is_moved_aside() {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let revision = manager.generations.current().unwrap().unwrap();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &header, &[]).unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        generation(&manager, "n1", note_at("one"), 150);
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let place = manager.control.places_of(&id("u1")).unwrap()[0];
        assert_ne!(place.journal, header.id.octets());
        let directory = zones.join("example-test");
        assert!(directory.join(format!("{FILE}.replaced")).exists());
        generation(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager).head.journal, place.journal);
    }

    /// The finish of a new journal over a journal in place (ADR-079). A remake that the ledger
    /// records as the current journal moves the old file to `updates.jnl.replaced`, and itself into
    /// place. A new journal with the id of the journal in place, which the ledger records in place,
    /// is not out of place, so it moves aside, and the journal in place keeps its frames. So does a
    /// journal that the ledger records with no link, beside the journal in place, marked or not: it
    /// is not on the chain, which reads `updates.jnl` as the file. A new journal that cannot be read
    /// fails the update.
    #[test]
    fn the_finish_of_a_new_journal_over_a_journal_in_place() {
        for case in [
            "remake",
            "the same journal",
            "no link",
            "no link, not marked",
            "unreadable",
        ] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let manager = if case == "no link" {
                generation(&manager, "n1", note_at("one"), 250);
                drop(manager);
                restarted(&dir).0
            } else {
                manager
            };
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let directory = zones.join("example-test");
            let revision = manager.generations.current().unwrap().unwrap();
            let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
            let first = reading.header.id;
            match case {
                "remake" => {
                    let remake = Header {
                        zone: example_test(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
                    };
                    manager
                        .control
                        .record_replacement(
                            remake.id.octets(),
                            "example-test",
                            0,
                            [0; 32],
                            revision,
                            state::Replacement::Remake {
                                from: Some(first.octets()),
                            },
                        )
                        .unwrap();
                    Journal::write_new(&zones, &remake, &[]).unwrap();
                    // The update can be refused after the finish; the files are what count here.
                    let _ = manager.submit_update(command("u2", add("b", 2)), 300);
                    let (_, placed) = Journal::open(&zones, &example_test()).unwrap();
                    assert_eq!(placed.header.id, remake.id, "{case}");
                    let row = manager
                        .control
                        .journal(remake.id.octets())
                        .unwrap()
                        .unwrap();
                    assert!(row.in_place, "{case}");
                    let replaced = directory.join(format!("{FILE}.replaced"));
                    let (old, _) = Header::read(&std::fs::read(replaced).unwrap()).unwrap();
                    assert_eq!(old.id, first, "{case}");
                }
                "the same journal" => {
                    Journal::write_new(&zones, &reading.header, &[]).unwrap();
                    manager
                        .submit_update(command("u2", add("b", 2)), 300)
                        .unwrap();
                    assert_eq!(transactions(&dir).len(), 2, "{case}");
                    assert!(
                        directory.join(format!("{FILE}.replaced")).exists(),
                        "{case}"
                    );
                }
                "no link" | "no link, not marked" => {
                    let stray = Header {
                        zone: example_test(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let running = manager.generations.current().unwrap().unwrap();
                    manager
                        .control
                        .record_journal(stray.id.octets(), "example-test", 0, [0; 32], running)
                        .unwrap();
                    Journal::write_new(&zones, &stray, &[]).unwrap();
                    manager
                        .submit_update(command("u2", add("b", 2)), 300)
                        .unwrap();
                    assert_eq!(transactions(&dir).len(), 2, "{case}");
                    let (_, placed) = Journal::open(&zones, &example_test()).unwrap();
                    assert_eq!(placed.header.id, first, "{case}");
                    assert!(
                        directory.join(format!("{FILE}.replaced")).exists(),
                        "{case}"
                    );
                }
                _ => {
                    std::fs::create_dir(directory.join(format!("{FILE}.new"))).unwrap();
                    let error = manager
                        .submit_update(command("u2", add("b", 2)), 300)
                        .expect_err("the new journal cannot be read");
                    assert!(error.to_string().contains("cannot be read"), "{error}");
                }
            }
        }
    }

    /// A link to nothing in place of the journal of a zone with no journal refuses the update
    /// before anything is written: no new journal and no row.
    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_a_first_journal_writes_nothing() {
        let (dir, manager, _live) = serving();
        let directory = dir
            .path()
            .join("state")
            .join(crate::zones::DIR)
            .join("example-test");
        std::fs::create_dir_all(&directory).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), directory.join(FILE)).unwrap();
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("a link to nothing holds no journal");
        assert!(error.to_string().contains("holds no journal"), "{error}");
        assert!(!directory.join(format!("{FILE}.new")).exists());
        let rows: i64 = manager
            .control
            .lock_for_tests()
            .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    /// A torn create, a new journal cut short before the ledger recorded it, is met by a
    /// generation, then a start, then an update. The generation records nothing for the zone, the
    /// start serves its files, and the update moves the torn file aside and makes a journal of its
    /// own.
    #[test]
    fn a_torn_create_is_moved_aside_by_the_next_update() {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &header, &[]).unwrap();
        let new = zones.join("example-test").join(format!("{FILE}.new"));
        let bytes = std::fs::read(&new).unwrap();
        std::fs::write(&new, &bytes[..10]).unwrap();
        generation(&manager, "n1", note_at("one"), 150);
        let (journals, unmarked) = running_record(&manager);
        assert!(
            journals.is_empty() && unmarked.is_empty(),
            "{journals:?} {unmarked:?}"
        );
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let place = manager.control.places_of(&id("u1")).unwrap()[0];
        assert_ne!(place.journal, header.id.octets());
        assert!(!new.exists());
        assert!(
            zones
                .join("example-test")
                .join(format!("{FILE}.replaced"))
                .exists()
        );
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
                replacement: None,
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

    /// A generation after an update serves the zone with its journal replayed, and the zone takes
    /// the next update. After a generation checked against its files alone, the zone served lacks
    /// the journal. The next update is then refused rather than journaled against the older zone.
    #[test]
    fn an_update_after_a_generation_follows_the_journal() {
        for files_alone in [false, true] {
            let (dir, manager, live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            if files_alone {
                generation_of_files(&manager, "note", note(), 300);
                let error = manager
                    .submit_update(command("u2", add("b", 2)), 400)
                    .expect_err("the zone does not hold the journal");
                assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
                assert_eq!(transactions(&dir), [(1, 1, 2)]);
                continue;
            }
            generation(&manager, "note", note(), 300);
            assert!(serves(&live, "a"), "the replayed zone");
            assert!(manager.zone_states(&live.snapshot()).is_empty());
            manager
                .submit_update(command("u2", add("b", 2)), 400)
                .unwrap();
            assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
        }
    }

    /// The check of a generation replays the journal and writes nothing, and a zone that the
    /// change does not touch refuses nothing. A damaged journal stops its zone, as the start does,
    /// and the file stays as it is. A torn tail stays, and the zone is served replayed. A header
    /// cut short stays too. The next start cuts the tail and moves the header aside.
    #[test]
    fn the_check_of_a_generation_writes_nothing_and_stops_what_the_start_stops() {
        for case in ["damaged", "torn", "header"] {
            let (dir, manager, live) = serving();
            if case == "header" {
                std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
                std::fs::write(journal(&dir), b"TAD").unwrap();
            } else {
                for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                    manager
                        .submit_update(command(name, add(label, last)), 200)
                        .unwrap();
                }
            }
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            match case {
                "damaged" => *bytes.last_mut().unwrap() ^= 1,
                "torn" => bytes.extend_from_slice(&[0, 0, 1]),
                _ => {}
            }
            std::fs::write(journal(&dir), &bytes).unwrap();
            generation(&manager, "note", note(), 300);
            assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes, "{case}");
            match case {
                "damaged" => {
                    let reason = stop_of(&live).flatten().expect("stopped");
                    assert!(reason.contains("damaged"), "{reason}");
                    let states = manager.zone_states(&live.snapshot());
                    assert_eq!(states[0].1, ZoneState::Stopped, "{states:?}");
                }
                "torn" => assert!(serves(&live, "b"), "{case}"),
                _ => assert_eq!(stop_of(&live), Some(None), "{case}"),
            }
            drop(manager);
            let (_manager, _live, replayed) = restarted(&dir);
            match case {
                "damaged" => assert_eq!(replayed.stopped.len(), 1, "{case}"),
                _ => assert_eq!(replayed.cut, [example_test()], "{case}"),
            }
        }
    }

    /// A replayed set that breaks a rule of a set of zones refuses the generation. An update of
    /// `other.test` makes `host` an alias. A generation then adds an MX of `example.test` at that
    /// name, which the files of `other.test` do not hold as an alias.
    #[test]
    fn a_replayed_set_that_breaks_a_rule_of_zones_refuses_the_generation() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, _live) = serving();
        add_other(&manager);
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
        alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
        manager
            .submit_update(
                command_other("o1", update_in(OTHER, &alias, b"\x04host")),
                200,
            )
            .unwrap();
        let records = format!("{ZONE_RECORDS}@ IN MX 10 host.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        let error = manager
            .submit(super::super::tests::command("mx", edit), 300)
            .expect_err("the MX names an alias of the replayed zone");
        assert!(error.to_string().contains("set of zones"), "{error}");
    }

    /// The check of a generation keeps a head `Unsettled`, as the start does.
    #[test]
    fn a_generation_keeps_an_unsettled_head() {
        let (_dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
            panic!("the update set a head");
        };
        let unsettled = Head::Unsettled { known: place };
        manager.set_head(&example_test(), unsettled);
        generation(&manager, "note", note(), 300);
        assert_eq!(manager.head(&example_test()), Some(unsettled));
    }

    /// A reading that says nothing of the journal refuses the generation, whether the generation
    /// changes the zone or not. The zone keeps serving as it was. The ledger cannot give the
    /// highest sequences in two cases. In the others, the start cannot open the journal for its
    /// appends, or cannot open the directory of the zone to sync it.
    #[test]
    fn a_journal_that_cannot_be_read_refuses_the_generation() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        for case in ["ledger", "ledger, changed", "read-only", "directory"] {
            let (dir, manager, live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            if case == "read-only" {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::Permissions::from_mode(0o444);
                    std::fs::set_permissions(journal(&dir), mode).unwrap();
                }
                // A user that the mode does not stop, such as root, cannot run this case.
                let opens = std::fs::OpenOptions::new().write(true).open(journal(&dir));
                if opens.is_ok() {
                    continue;
                }
            } else if case == "directory" {
                // The directory of the zone can be passed through and not read, so the start
                // cannot sync it.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::Permissions::from_mode(0o311);
                    std::fs::set_permissions(journal(&dir).parent().unwrap(), mode).unwrap();
                }
                if std::fs::File::open(journal(&dir).parent().unwrap()).is_ok() {
                    continue;
                }
            } else {
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch("DROP TABLE journal_highest")
                    .unwrap();
            }
            let payload = match case {
                "ledger, changed" => {
                    let records = format!("{ZONE_RECORDS}host IN A 192.0.2.80\n");
                    super::super::tests::replace("zones/example-test/records.zone", &records)
                }
                _ => note(),
            };
            let error = manager
                .submit(super::super::tests::command("change", payload), 300)
                .expect_err("nothing says whether the journal replays");
            // Before the asserts, so a failed assert leaves a directory that can be removed.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(journal(&dir).parent().unwrap(), mode).unwrap();
            }
            let error = error.to_string();
            assert!(error.contains("can be submitted again"), "{case}: {error}");
            if case == "directory" {
                let directory = journal(&dir).parent().unwrap().display().to_string();
                assert!(error.contains("open the directory"), "{case}: {error}");
                assert!(error.contains(&directory), "{case}: {error}");
            }
            assert!(serves(&live, "a") && stop_of(&live) == Some(None), "{case}");
        }
    }

    /// A header cut short of a remake that the ledger records out of place stays as it is after a
    /// generation. The next start moves it aside, as it does today.
    #[test]
    fn a_generation_leaves_a_header_cut_short_of_an_anchored_zone() {
        let (dir, _remake, ledger) = remade(false, |zones, _, _| {
            std::fs::write(zones.join("example-test").join(FILE), b"TAD").unwrap();
        });
        drop(ledger);
        generation(&stopped(&dir), "after the remake", note_at("after"), 300);
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), b"TAD");
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.cut, [example_test()]);
        assert!(!journal(&dir).exists());
    }

    /// A rollback and a restore list a zone whose current journal under the parent is lost
    /// (ADR-079), though the parent neither marks nor lists it. The journal was made under the
    /// parent and is missing, and the ledger knows sequence 1 of it. A missing journal that took
    /// no update is not lost, and the generation records nothing for its zone, unless a command
    /// that names the zone waits. A file that holds another empty journal of the zone is lost, and
    /// so is a header cut short in place while a command waits. A restore submits
    /// `Payload::Adopt` over the generation that it put back.
    #[test]
    fn a_rollback_and_a_restore_list_a_zone_whose_journal_is_lost() {
        // What stands in place of the journal at the rollback.
        #[derive(Debug, Clone, Copy)]
        enum Left {
            Missing,
            AnotherEmptyJournal,
            HeaderCutShort,
        }
        // The put-back command, whether the journal took an update, what is left of it, whether a
        // command waits for the zone, and whether the generation lists the zone.
        let cases = [
            (
                Payload::Rollback { to: 1 },
                true,
                Left::Missing,
                false,
                true,
            ),
            (
                Payload::Rollback { to: 1 },
                false,
                Left::Missing,
                false,
                false,
            ),
            (
                Payload::Rollback { to: 1 },
                false,
                Left::Missing,
                true,
                true,
            ),
            (
                Payload::Rollback { to: 1 },
                true,
                Left::AnotherEmptyJournal,
                false,
                true,
            ),
            (
                Payload::Rollback { to: 1 },
                false,
                Left::HeaderCutShort,
                true,
                true,
            ),
            (Payload::Adopt, true, Left::Missing, false, true),
        ];
        for (put_back, updated, left, waits, lost) in cases {
            let (dir, manager, _live) = serving();
            generation(&manager, "n1", note_at("one"), 150);
            let revision = manager.generations.current().unwrap().unwrap();
            if updated {
                manager
                    .submit_update(command("u1", add("a", 1)), 200)
                    .unwrap();
            } else {
                let header = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let zones = dir.path().join("state").join(crate::zones::DIR);
                manager
                    .control
                    .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                    .unwrap();
                drop(Journal::create(&zones, &header).unwrap());
                manager.control.record_in_place(header.id.octets()).unwrap();
            }
            let (journals, unmarked) = running_record(&manager);
            assert!(
                journals.is_empty() && unmarked.is_empty(),
                "{journals:?} {unmarked:?}"
            );
            let bytes = std::fs::read(journal(&dir)).unwrap();
            std::fs::remove_file(journal(&dir)).unwrap();
            match left {
                Left::Missing => {}
                // An empty journal that the ledger does not know: the old rules mark an empty
                // journal at its base, so only the lost reading lists the zone.
                Left::AnotherEmptyJournal => {
                    let (header, _) = Header::read(&bytes).unwrap();
                    let other = Header {
                        id: new_id(),
                        ..header
                    };
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    drop(Journal::create(&zones, &other).unwrap());
                }
                Left::HeaderCutShort => std::fs::write(journal(&dir), &bytes[..10]).unwrap(),
            }
            manager.heads.lock().unwrap().clear();
            if waits {
                // A command at `received` that names the zone can be in the journal in place.
                manager
                    .control
                    .record_without_revision(&id("u9"), &origin(), "update", &["example-test"], 290)
                    .unwrap();
            }
            generation(&manager, "back", put_back.clone(), 300);
            let (journals, unmarked) = running_record(&manager);
            assert!(journals.is_empty(), "{put_back:?} {left:?}: {journals:?}");
            if lost {
                assert_eq!(unmarked, ["example-test"], "{put_back:?} {left:?}");
            } else {
                assert!(unmarked.is_empty(), "{put_back:?} {left:?}: {unmarked:?}");
            }
        }
    }

    /// A rollback over a ledger that cannot give the chain lists a zone whose journal is missing
    /// and whose directory is there, as a generation that follows the parent does.
    #[test]
    fn a_rollback_over_a_ledger_that_cannot_answer_lists_a_missing_journal() {
        let (dir, manager, _live) = serving();
        generation(&manager, "n1", note_at("one"), 150);
        let zones = dir.path().join("state").join(crate::zones::DIR);
        std::fs::create_dir_all(zones.join("example-test")).unwrap();
        manager
            .control
            .lock_for_tests()
            .execute_batch("ALTER TABLE journal_links RENAME TO journal_links_gone")
            .unwrap();
        // The marks alone: the replay refuses a generation over a ledger that fails.
        generation_of_files(&manager, "back", Payload::Rollback { to: 1 }, 300);
        let (journals, unmarked) = running_record(&manager);
        assert!(journals.is_empty(), "{journals:?}");
        assert_eq!(unmarked, ["example-test"]);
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
                replacement: None,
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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
            replacement: None,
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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

    /// The revision of a checkpoint that was made.
    fn made(
        checkpointed: Result<super::super::Checkpointed, crate::CommandError>,
    ) -> crate::Applied {
        match checkpointed {
            Ok(super::super::Checkpointed::Made(applied)) => applied,
            other => panic!("a checkpoint is made: {other:?}"),
        }
    }

    /// The marks of zone `example-test` in the generation of `revision`.
    fn marks_at(
        manager: &ConfigManager,
        revision: u64,
    ) -> (Option<crate::generation::ZoneMarks>, bool) {
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == "example-test")
            .cloned();
        (
            marks,
            record.unmarked.iter().any(|zone| zone == "example-test"),
        )
    }

    /// A checkpoint writes the zone at the head into `records.zone`, and its generation records
    /// the head as both marks. The next generation keeps that base, a start replays nothing and
    /// serves the same records, and the next update appends after the head. The same checkpoint
    /// again is answered as the first.
    #[test]
    fn a_checkpoint_moves_the_base_to_the_head() {
        let (dir, manager, live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        let applied = made(manager.checkpoint(&example_test(), 300));
        let (marks, listed) = marks_at(&manager, applied.revision);
        let marks = marks.expect("the checkpoint marks the zone");
        assert!(!listed);
        assert_eq!((marks.base, marks.base.sequence), (marks.head, 2));
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        let files = manager.files_of(applied.revision).unwrap();
        let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
        let text = String::from_utf8_lossy(text);
        assert!(
            text.contains("192.0.2.2") && text.contains("( 3 3600"),
            "{text}"
        );
        assert!(serves(&live, "a") && serves(&live, "b"));
        let revisions = manager.control.revisions(10).unwrap().len();
        assert_eq!(
            manager.checkpoint(&example_test(), 310).unwrap(),
            super::super::Checkpointed::Already {
                revision: applied.revision
            }
        );
        assert_eq!(manager.control.revisions(10).unwrap().len(), revisions);
        // The audit lists the checkpoint, which is a revision.
        let audit = manager.audit(0, 10).unwrap();
        assert!(
            audit
                .iter()
                .any(|row| row.revision == Some(applied.revision)),
            "{audit:?}"
        );

        generation(&manager, "note", note(), 320);
        let running = manager.generations.current().unwrap().unwrap();
        assert_eq!(marks_at(&manager, running).0.unwrap().base, marks.head);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.replayed.is_empty() && replayed.stopped.is_empty());
        assert!(serves(&live, "a") && serves(&live, "b"));
        manager
            .submit_update(command("u3", add("c", 3)), 400)
            .unwrap();
        assert_eq!(transactions(&dir).last(), Some(&(3, 3, 4)));
        assert!(serves(&live, "c"));
    }

    /// A checkpoint is refused for a zone that it cannot bind: one with nothing past its base, one
    /// that this process holds stopped, one whose last update did not settle, and one whose
    /// journal moved since the checkpoint was asked for. A zone with no journal is refused before
    /// a revision is spent.
    #[test]
    fn a_checkpoint_is_refused_for_a_zone_it_cannot_bind() {
        let refusal = |manager: &ConfigManager, words: &str| {
            let error = manager.checkpoint(&example_test(), 300).expect_err(words);
            assert!(error.to_string().contains(words), "{words}: {error}");
        };
        // No revision is spent where the refusal comes before the row.
        let spent = |manager: &ConfigManager| manager.control.revisions(10).unwrap().len();
        let (dir, manager, _live) = serving();
        let before = spent(&manager);
        refusal(&manager, "its journal cannot be read");
        assert_eq!(spent(&manager), before);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        drop(Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap());
        refusal(&manager, "nothing in its journal is past the base");
        assert_eq!(spent(&manager), before);
        // A journal with history that nothing places against the files is refused with the reason
        // of the reading.
        let (unplaced, other, _live) = serving();
        let unplaced_header = Header {
            id: new_id(),
            ..header.clone()
        };
        let mut made = Journal::create(
            &unplaced.path().join("state").join(crate::zones::DIR),
            &unplaced_header,
        )
        .unwrap();
        made.append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: 1,
            serial_after: 2,
            time: 1,
            command: [5; 16],
            removed: Vec::new(),
            added: Vec::new(),
        })
        .unwrap();
        drop(made);
        refusal(&other, "does not say that the journal was made");
        // Once a generation marks the empty journal at its base, the checkpoint is done already.
        generation(&manager, "note", note(), 250);
        assert!(matches!(
            manager.checkpoint(&example_test(), 300),
            Ok(super::super::Checkpointed::Already { .. })
        ));

        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        refusal(&manager, "the zone is stopped");
        // A checkpoint submitted as a command is refused the same way.
        let head = manager.journal_head(&example_test()).unwrap();
        let direct = |name: &str, head| Command {
            id: id(name),
            origin: origin(),
            revision: None,
            payload: Payload::Checkpoint {
                zone: example_test(),
                head,
            },
        };
        let error = manager.submit(direct("direct", head), 300).unwrap_err();
        assert!(error.to_string().contains("the zone is stopped"), "{error}");
        manager.stopped.lock().unwrap().clear();
        let before = spent(&manager);
        let known = manager.control.places_of(&id("u1")).unwrap()[0];
        manager
            .heads
            .lock()
            .unwrap()
            .insert(example_test(), Head::Unsettled { known });
        refusal(&manager, "did not settle");
        manager.heads.lock().unwrap().clear();
        assert_eq!(spent(&manager), before);

        let mut stale = head;
        stale.sequence = 0;
        let error = manager
            .submit(direct("stale", stale), 300)
            .expect_err("the journal moved");
        assert!(error.to_string().contains("moved since"), "{error}");
        // A torn tail is no head to checkpoint, until the next start cuts it.
        let whole = std::fs::read(journal(&dir)).unwrap();
        let mut torn = whole.clone();
        torn.extend_from_slice(&whole[whole.len() - 3..]);
        std::fs::write(journal(&dir), &torn).unwrap();
        refusal(&manager, "does not end whole");
        std::fs::write(journal(&dir), &whole).unwrap();
        assert!(manager.checkpoint(&example_test(), 310).is_ok());
    }

    /// A checkpoint that fails after its row is no answer for the next one: the second attempt at
    /// the same head is a command of its own, and it is made.
    #[test]
    fn a_checkpoint_that_failed_after_its_row_is_tried_again() {
        let (_dir, manager, _live) = serving();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let failing = Arc::clone(&fail);
        let manager = manager.with_preflight(Box::new(move |_| {
            if failing.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return Err("a preflight that fails once".to_string());
            }
            Ok(())
        }));
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let error = manager.checkpoint(&example_test(), 300).unwrap_err();
        assert!(error.to_string().contains("fails once"), "{error}");
        assert!(
            !fail.load(std::sync::atomic::Ordering::SeqCst),
            "the row was written"
        );
        made(manager.checkpoint(&example_test(), 310));
    }

    /// A rollback to the generation before a checkpoint lists the zone again at the same head, and
    /// the next checkpoint binds the journal to the files it put back: the history that those files
    /// lack is not served, as the maintainer decided, and the zone takes the next update.
    #[test]
    fn a_checkpoint_after_a_rollback_binds_the_files_put_back() {
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let before = manager.generations.current().unwrap().unwrap();
        made(manager.checkpoint(&example_test(), 300));
        generation(&manager, "back", Payload::Rollback { to: before }, 310);
        let running = manager.generations.current().unwrap().unwrap();
        assert!(marks_at(&manager, running).1, "the rollback lists the zone");

        let applied = made(manager.checkpoint(&example_test(), 320));
        let (marks, listed) = marks_at(&manager, applied.revision);
        assert!(!listed);
        assert_eq!(marks.expect("marked").base.sequence, 1);
        assert!(
            !serves(&live, "a"),
            "the history that the files lack is dropped"
        );
        manager
            .submit_update(command("u2", add("b", 2)), 400)
            .unwrap();
        assert!(serves(&live, "b"));
        assert_eq!(transactions(&dir).last().map(|t| t.0), Some(2));
    }

    /// A checkpoint first finishes what a writer of the journal left (ADR-079): a `.new` that no
    /// ledger row names goes aside, and a `.new` that the ledger records as the current journal
    /// goes into place, with the old file in place or moved aside. The checkpoint then marks the
    /// journal in place.
    #[test]
    fn a_checkpoint_finishes_a_journal_that_a_writer_left() {
        for step in ["written", "recorded", "old moved aside"] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
            let old = reading.header.id.octets();
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: reading.header.base,
                base_checksum: reading.header.base_checksum,
                replacement: Some(zone::journal::Replacement::Cut {
                    at: 1,
                    from: zone::journal::JournalId::new(old),
                }),
            };
            Journal::write_new(&zones, &header, &reading.transactions).unwrap();
            if step != "written" {
                let revision = manager.generations.current().unwrap().unwrap();
                manager
                    .control
                    .record_replacement(
                        header.id.octets(),
                        "example-test",
                        header.base,
                        header.base_checksum,
                        revision,
                        state::Replacement::Cut { from: old, at: 1 },
                    )
                    .unwrap();
            }
            if step == "old moved aside" {
                std::fs::rename(
                    journal(&dir),
                    zones.join("example-test/updates.jnl.replaced"),
                )
                .unwrap();
            }
            let applied = made(manager.checkpoint(&example_test(), 300));
            let marks = marks_at(&manager, applied.revision).0.expect("marked");
            let current = if step == "written" {
                old
            } else {
                header.id.octets()
            };
            assert_eq!(marks.base.journal, current, "{step}");
            assert!(
                !zones.join("example-test/updates.jnl.new").exists(),
                "{step}"
            );
        }
    }

    /// A checkpoint binds a listed zone to its files where its journal is whole: the zone is no
    /// longer listed, its marks are the end of its journal, and it takes the next update.
    #[test]
    fn a_checkpoint_binds_a_listed_zone() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        let rename = |from: &str, to: &str| {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                .unwrap();
        };
        rename("journal_highest", "journal_highest_gone");
        generation_of_files(&manager, "note", note(), 250);
        rename("journal_highest_gone", "journal_highest");
        let running = manager.generations.current().unwrap().unwrap();
        assert!(marks_at(&manager, running).1, "the zone is listed");
        // A start serves the files of the listed zone, and the health report names it.
        drop(manager);
        let (manager, live, _replayed) = restarted(&dir);
        assert!(!manager.zone_states(&live.snapshot()).is_empty());

        let applied = made(manager.checkpoint(&example_test(), 300));
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        let (marks, listed) = marks_at(&manager, applied.revision);
        assert!(!listed);
        let marks = marks.expect("the checkpoint marks the zone");
        assert_eq!(marks.base.journal, header.id.octets());
        assert_eq!((marks.base.sequence, marks.head.sequence), (0, 0));
        assert_eq!(
            manager
                .submit_update(command("u1", add("a", 1)), 400)
                .unwrap(),
            UpdateDone::Applied
        );
    }

    /// Whether zone `example-test` is due for a checkpoint.
    fn due(manager: &ConfigManager) -> bool {
        manager
            .checkpoints
            .lock()
            .unwrap()
            .due
            .contains_key(&example_test())
    }

    /// The failed rows of checkpoints in the ledger.
    fn failed_checkpoints(manager: &ConfigManager) -> usize {
        manager
            .control
            .revisions(1_000)
            .unwrap()
            .iter()
            .filter(|row| {
                row.state == CommandState::Failed && row.summary.starts_with("checkpoint")
            })
            .count()
    }

    /// The moment `seconds` past `t0`, for a tick that a test drives by hand.
    fn at(t0: std::time::Instant, seconds: i64) -> std::time::Instant {
        t0 + std::time::Duration::from_secs(u64::try_from(seconds).unwrap())
    }

    /// The update `u<n>` of `h<n>.example.test`.
    fn update_n(manager: &ConfigManager, n: usize, now: i64) {
        manager
            .submit_update(command(&format!("u{n}"), add(&format!("h{n}"), 1)), now)
            .unwrap();
    }

    /// A manager that serves `example.test`, with a preflight that fails while `fail` is set.
    fn failing() -> (
        tempfile::TempDir,
        ConfigManager,
        Arc<Live>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let (dir, manager, live) = serving();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failing = Arc::clone(&fail);
        let manager = manager.with_preflight(Box::new(move |_| {
            if failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("a preflight that fails".to_string());
            }
            Ok(())
        }));
        (dir, manager, live, fail)
    }

    /// The checkpoint triggers, with the limits of the manager made small. Past the
    /// limit of transactions after the base, an update makes its zone due, and the next tick
    /// checkpoints it once. A start that finds a zone past its limit makes it due too. After the
    /// checkpoint, the zone is due again only past the limit once more. A deleted journal of a
    /// checkpointed zone comes back on its own: the files hold every transaction that the ledger
    /// knows, so the zone serves them and the next update makes a new journal.
    #[test]
    fn a_zone_past_its_limit_of_transactions_is_checkpointed_once() {
        let t0 = std::time::Instant::now();
        let (dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(3, u64::MAX);
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        assert!(!due(&manager), "three stand");
        update_n(&manager, 3, 200);
        assert!(due(&manager));
        // Not run here: a restart finds the zone due by itself.
        drop(manager);
        let (manager, live, _replayed) = restarted_with(&dir, |manager| {
            manager.set_checkpoint_limits_for_tests(3, u64::MAX)
        });
        let ran = manager.run_one_due_checkpoint(300, at(t0, 300), false);
        assert!(
            matches!(&ran, Some((zone, Ok(_))) if *zone == example_test()),
            "{ran:?}"
        );
        assert!(
            manager
                .run_one_due_checkpoint(310, at(t0, 310), false)
                .is_none()
        );
        assert!(serves(&live, "h3"));
        for n in 4..7 {
            update_n(&manager, n, 320);
        }
        assert!(!due(&manager), "three past the checkpoint stand");
        update_n(&manager, 7, 320);
        assert!(due(&manager));
        assert!(matches!(
            manager.run_one_due_checkpoint(330, at(t0, 330), false),
            Some((_, Ok(_)))
        ));

        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty() && serves(&live, "h0"));
        manager
            .submit_update(command("again", add("z", 9)), 400)
            .unwrap();
        assert!(serves(&live, "z"));
    }

    /// Past the limit of bytes after the base, an update makes its zone due, whatever the count.
    /// Updates after a real checkpoint count from its base, so a deleted journal with two of them
    /// is lost past the checkpoint, and a remake counts the two as gone.
    #[test]
    fn a_zone_past_its_limit_of_bytes_is_due_and_counts_from_its_checkpoint() {
        let t0 = std::time::Instant::now();
        // The bytes of one frame of these updates, from a zone of its own.
        let frame = {
            let (dir, manager, _live) = serving();
            update_n(&manager, 0, 200);
            let bytes = std::fs::read(journal(&dir)).unwrap();
            let (_, header) = Header::read(&bytes).unwrap();
            u64::try_from(bytes.len() - header).unwrap()
        };
        // One frame and a half: the second frame of the same size passes it.
        let (dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(u64::MAX, frame + frame / 2);
        update_n(&manager, 0, 200);
        assert!(!due(&manager), "one frame stands");
        update_n(&manager, 1, 210);
        assert!(due(&manager));
        assert!(
            manager
                .run_one_due_checkpoint(250, at(t0, 250), false)
                .is_some()
        );
        update_n(&manager, 2, 260);
        assert!(!due(&manager), "one past the checkpoint stands");
        update_n(&manager, 3, 270);
        assert!(due(&manager));
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(
            replayed.stopped.len(),
            1,
            "the journal is lost past the checkpoint"
        );
        let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
        else {
            panic!("a remake is decided");
        };
        assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });
    }

    /// Past the limit of the replay work, the sizes of the zone after each transaction past its
    /// base summed, an update makes its zone due, though it passes no other limit. A start that
    /// finds such a zone makes it due too, and the tick checkpoints it.
    #[test]
    fn a_zone_past_its_limit_of_replay_is_due() {
        let (dir, manager, _live) = serving();
        manager.set_checkpoint_replay_for_tests(40);
        // Each update adds one record to the three of the zone, so six of them make a work of
        // 4 + 5 + 6 + 7 + 8 + 9.
        for n in 0..6 {
            update_n(&manager, n, 200);
        }
        assert!(!due(&manager), "a work of 39 stands");
        update_n(&manager, 6, 200);
        assert!(due(&manager), "49 passes");
        drop(manager);
        let (manager, _live, _replayed) =
            restarted_with(&dir, |manager| manager.set_checkpoint_replay_for_tests(40));
        assert!(due(&manager), "at the start");
        quiet_ran(
            &manager,
            manager.run_one_due_checkpoint(300, std::time::Instant::now(), false),
        );
    }

    /// A due zone whose replay work passes twice its limit gives way no longer to waiting updates.
    #[test]
    fn a_zone_past_twice_its_limit_of_replay_gives_way_no_longer() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live) = serving();
        manager.set_checkpoint_replay_for_tests(40);
        for n in 0..7 {
            update_n(&manager, n, 200);
        }
        assert!(
            manager
                .run_one_due_checkpoint(300, at(t0, 60), true)
                .is_none(),
            "a work of 49 gives way"
        );
        for n in 7..10 {
            update_n(&manager, n, 200);
        }
        quiet_ran(
            &manager,
            manager.run_one_due_checkpoint(310, at(t0, 70), true),
        );
    }

    /// While updates wait, a tick passes over an older due zone that gives way, and checkpoints a
    /// newer one whose replay work passes twice its limit.
    #[test]
    fn a_pressing_zone_behind_one_that_gives_way_is_checkpointed() {
        let (_dir, manager, _live) = serving();
        manager.set_checkpoint_replay_for_tests(40);
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        let meta = ZONE_META.replace("example.test", "other.test");
        let records = ZONE_RECORDS.replace("example.test", "other.test");
        generation(
            &manager,
            "other",
            Payload::Batch(vec![
                files("zone.toml", &meta),
                files("records.zone", &records),
            ]),
            150,
        );
        // `example-test` is due first, with a work of 49, which gives way.
        for n in 0..7 {
            update_n(&manager, n, 200);
        }
        assert!(due(&manager));
        std::thread::sleep(std::time::Duration::from_millis(5));
        // `other-test` is due after it, with a work of 4 + 5 + ... + 13, past twice 40.
        let other = zone::ZoneId::new("other-test").unwrap();
        for last in 1..=10 {
            let mut change = command(&format!("o{last}"), other_update(last));
            if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
                *zone = other.clone();
            }
            change.origin = ChangeOrigin::DynamicUpdate {
                zone: "other-test".into(),
            };
            manager.submit_update(change, 200).unwrap();
        }
        let ran = manager.run_one_due_checkpoint(300, std::time::Instant::now(), true);
        assert!(
            matches!(&ran, Some((zone, Ok(super::super::Checkpointed::Made(_)))) if *zone == other),
            "{ran:?}"
        );
        assert!(due(&manager), "the older one still gives way");
    }

    /// A failed checkpoint of a large zone is tried again after fewer transactions: the limit of
    /// the replay over the records of the zone.
    #[test]
    fn a_failed_large_zone_is_tried_again_after_fewer_transactions() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live, fail) = failing();
        manager.set_checkpoint_replay_for_tests(40);
        for n in 0..7 {
            update_n(&manager, n, 200);
        }
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            manager.run_one_due_checkpoint(300, at(t0, 60), false),
            Some((_, Err(_)))
        ));
        assert_eq!(
            manager.checkpoints.lock().unwrap().failed[&example_test()].step,
            4,
            "40 over 10 records"
        );
        for n in 7..10 {
            update_n(&manager, n, 200);
        }
        assert!(!due(&manager), "three past the place that failed");
        update_n(&manager, 10, 200);
        assert!(due(&manager), "the fourth");
    }

    /// An update carries the size of its zone to the next, so the records of the zone are counted
    /// one by one once, for the first update.
    #[test]
    fn an_update_counts_the_records_of_its_zone_once() {
        let (_dir, manager, _live) = serving();
        super::super::checkpoint::RECORD_COUNTS.with(|counts| counts.set(0));
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        assert_eq!(
            super::super::checkpoint::RECORD_COUNTS.with(std::cell::Cell::get),
            1
        );
    }

    /// A due zone gives way to waiting updates, until it has waited the bound: then it runs while
    /// they wait. Two due zones run one a tick, the one due longest first.
    #[test]
    fn a_tick_runs_one_due_zone_and_gives_way_to_updates_for_a_bound() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(1, u64::MAX);
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        let meta = ZONE_META.replace("example.test", "other.test");
        let records = ZONE_RECORDS.replace("example.test", "other.test");
        generation(
            &manager,
            "other",
            Payload::Batch(vec![
                files("zone.toml", &meta),
                files("records.zone", &records),
            ]),
            150,
        );
        // `other-test` sorts after `example-test`, and is due first.
        let other = zone::ZoneId::new("other-test").unwrap();
        for (n, last) in [(0, 1), (1, 2)] {
            let mut change = command(&format!("o{n}"), other_update(last));
            if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
                *zone = other.clone();
            }
            change.origin = ChangeOrigin::DynamicUpdate {
                zone: "other-test".into(),
            };
            manager.submit_update(change, 200).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        update_n(&manager, 0, 210);
        update_n(&manager, 1, 210);
        assert_eq!(manager.checkpoints.lock().unwrap().due.len(), 2);
        assert!(
            manager
                .run_one_due_checkpoint(300, at(t0, 300), true)
                .is_none(),
            "updates wait"
        );
        let first = manager.run_one_due_checkpoint(
            200 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap(),
            at(t0, 200 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap()),
            true,
        );
        assert!(
            matches!(&first, Some((zone, Ok(_))) if *zone == other),
            "{first:?}"
        );
        assert_eq!(
            manager.checkpoints.lock().unwrap().due.len(),
            1,
            "one a tick"
        );
        let second = manager.run_one_due_checkpoint(900, at(t0, 900), false);
        assert!(
            matches!(&second, Some((zone, Ok(_))) if *zone == example_test()),
            "{second:?}"
        );
    }

    /// A tick reads the zone again under the lock, just before the checkpoint. A zone that a
    /// generation listed since it was noted, with no anchor, loses its entries, takes no
    /// checkpoint and stays listed. So does such a zone whose failed entry a new revision brought
    /// back. A zone no longer past a limit loses its entry, and the tick does nothing.
    #[test]
    fn a_tick_reads_the_zone_again_before_its_checkpoint() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let t0 = std::time::Instant::now();
        let revisions = |manager: &ConfigManager| manager.control.revisions(1_000).unwrap().len();
        let entries = |manager: &ConfigManager| {
            let checkpoints = manager.checkpoints.lock().unwrap();
            checkpoints.due.len() + checkpoints.failed.len()
        };
        // Due, then listed.
        let (_dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(2, u64::MAX);
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        assert!(due(&manager));
        with_records(&manager, "host IN A 192.0.2.80\n");
        assert_eq!(running_record(&manager).1, ["example-test"]);
        let before = revisions(&manager);
        assert!(
            manager
                .run_one_due_checkpoint(300, at(t0, 300), false)
                .is_none()
        );
        assert_eq!(revisions(&manager), before, "no checkpoint");
        assert_eq!(running_record(&manager).1, ["example-test"], "still listed");
        assert_eq!(entries(&manager), 0);

        // Failed, then listed by a new revision.
        let (_dir, manager, _live, fail) = failing();
        manager.set_checkpoint_limits_for_tests(2, u64::MAX);
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            manager.run_one_due_checkpoint(200, at(t0, 200), false),
            Some((_, Err(_)))
        ));
        fail.store(false, std::sync::atomic::Ordering::SeqCst);
        with_records(&manager, "host IN A 192.0.2.80\n");
        let before = revisions(&manager);
        assert!(
            manager
                .run_one_due_checkpoint(260, at(t0, 260), false)
                .is_none()
        );
        assert_eq!(
            revisions(&manager),
            before,
            "no checkpoint and no failed row"
        );
        assert_eq!(running_record(&manager).1, ["example-test"]);
        assert_eq!(entries(&manager), 0);

        // Noted below the limits, as an update that waited behind a checkpoint notes it.
        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        manager.note_due_for_tests(&example_test());
        assert!(
            manager
                .run_one_due_checkpoint(300, at(t0, 300), false)
                .is_none()
        );
        assert_eq!(entries(&manager), 0, "the stale entry is gone");
    }

    /// A due zone that this process stops fails at the next tick, which reads the running
    /// revision before any check. The tick a minute later does not try it again.
    #[test]
    fn a_stopped_zone_fails_once_and_waits() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(2, u64::MAX);
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        assert!(matches!(
            manager.run_one_due_checkpoint(300, at(t0, 300), false),
            Some((_, Err(_)))
        ));
        let failed = manager.checkpoints.lock().unwrap().failed[&example_test()];
        assert_eq!(failed.revision, manager.generations.current().unwrap());
        assert!(
            manager
                .run_one_due_checkpoint(360, at(t0, 360), false)
                .is_none()
        );
    }

    /// A checkpoint that panics in its tick leaves its zone due.
    #[test]
    fn a_tick_that_panics_leaves_its_zone_due() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live) = serving();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let panicking = Arc::clone(&armed);
        let manager = manager.with_commit(Box::new(move |_| {
            if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
                panic!("a commit hook that panics once");
            }
        }));
        manager.set_checkpoint_limits_for_tests(2, u64::MAX);
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let ticked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.run_one_due_checkpoint(300, at(t0, 300), false)
        }));
        assert!(ticked.is_err());
        assert!(due(&manager), "the zone is due again");
    }

    /// The update of `a.other.test`, A 192.0.2.`last`.
    fn other_update(last: u8) -> Update<'static> {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(b"\x05other\x04test\x00");
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        bytes.extend_from_slice(b"\x01a\x05other\x04test\x00");
        bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
        Update::parse(&bytes).unwrap().into_owned()
    }

    /// A checkpoint that keeps failing is tried again only after its interval, with no update, or
    /// under another revision, and its updates add one try for each hundred of them.
    #[test]
    fn a_failed_checkpoint_is_tried_again_after_its_interval_a_revision_or_a_hundred_updates() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live, fail) = failing();
        manager.set_checkpoint_limits_for_tests(3, u64::MAX);
        let set = |on: bool| fail.store(on, std::sync::atomic::Ordering::SeqCst);
        for n in 0..4 {
            update_n(&manager, n, 200);
        }
        set(true);
        assert!(matches!(
            manager.run_one_due_checkpoint(200, at(t0, 200), false),
            Some((_, Err(_)))
        ));
        assert_eq!(failed_checkpoints(&manager), 1);
        assert!(
            manager
                .run_one_due_checkpoint(260, at(t0, 260), false)
                .is_none(),
            "no try within the interval"
        );
        // The interval, with no update.
        let later = 200 + i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
        assert!(
            manager
                .run_one_due_checkpoint(later, at(t0, later), false)
                .is_some()
        );
        assert_eq!(failed_checkpoints(&manager), 2);
        // Another running revision.
        set(false);
        generation(&manager, "note", note(), later + 10);
        set(true);
        assert!(
            manager
                .run_one_due_checkpoint(later + 20, at(t0, later + 20), false)
                .is_some()
        );
        assert_eq!(failed_checkpoints(&manager), 3);
        // A hundred updates past the place that failed, and not one fewer.
        let then = later + 30;
        for n in 4..(4 + CHECKPOINT_RETRY_TRANSACTIONS as usize - 1) {
            update_n(&manager, n, then);
            manager.run_one_due_checkpoint(then, at(t0, then), false);
        }
        assert_eq!(
            failed_checkpoints(&manager),
            3,
            "ninety-nine updates add no try"
        );
        update_n(
            &manager,
            4 + CHECKPOINT_RETRY_TRANSACTIONS as usize - 1,
            then,
        );
        manager.run_one_due_checkpoint(then, at(t0, then), false);
        assert_eq!(failed_checkpoints(&manager), 4, "the hundredth adds one");
    }

    /// Another journal at the place of a failed checkpoint counts as grown, and a zone that a
    /// generation deletes is no longer due and no longer failed.
    #[test]
    fn another_journal_retries_at_once_and_a_deleted_zone_is_no_longer_due() {
        let (_dir, manager, _live) = serving();
        let place = |journal: u8, sequence: u64| state::JournalPlace {
            journal: [journal; 16],
            sequence,
        };
        manager.checkpoints.lock().unwrap().failed.insert(
            example_test(),
            super::super::checkpoint::Failed {
                place: place(1, 50),
                at: std::time::Instant::now(),
                revision: manager.generations.current().unwrap(),
                step: CHECKPOINT_RETRY_TRANSACTIONS,
            },
        );
        manager.note_due(&example_test(), place(1, 60), std::time::Instant::now());
        assert!(
            !due(&manager),
            "the same journal, not grown, the same revision"
        );
        manager.note_due(&example_test(), place(2, 1), std::time::Instant::now());
        assert!(due(&manager), "another journal counts as grown");

        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                },
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/records.zone"),
                },
            ]),
            300,
        );
        let checkpoints = manager.checkpoints.lock().unwrap();
        assert!(checkpoints.due.is_empty() && checkpoints.failed.is_empty());
    }

    /// The replays and the builds of the checkpoints of this thread, from zero.
    fn checkpoint_counts_from_zero() {
        super::super::checkpoint::CHECKPOINT_REPLAYS.with(|replays| replays.set(0));
        super::super::checkpoint::CHECKPOINT_BUILDS.with(|builds| builds.set(0));
    }

    /// The replays of the checkpoints of this thread since [`checkpoint_counts_from_zero`].
    fn checkpoint_replays() -> usize {
        super::super::checkpoint::CHECKPOINT_REPLAYS.with(std::cell::Cell::get)
    }

    /// Delete the journal of `dir`, start again, and say whether the zone serves `labels`. The
    /// files of a checkpoint hold every transaction that the ledger knows, so the zone serves them
    /// with no journal.
    fn files_serve(dir: &tempfile::TempDir, labels: &[&str]) -> bool {
        std::fs::remove_file(journal(dir)).unwrap();
        let (_manager, live, replayed) = restarted(dir);
        replayed.stopped.is_empty() && labels.iter().all(|label| serves(&live, label))
    }

    /// A checkpoint whose head proves the zone served takes that zone, with no replay of its
    /// journal, and its file holds the updates.
    #[test]
    fn a_checkpoint_at_the_head_takes_the_zone_served() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(checkpoint_replays(), 0, "no replay");
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));
    }

    /// A head of an earlier revision proves nothing of the zone served: a generation checked
    /// against its files alone serves the zone without its updates. The checkpoint replays the
    /// journal, and its file holds the updates.
    #[test]
    fn a_checkpoint_under_a_head_of_an_earlier_revision_replays() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        generation_of_files(&manager, "note", note(), 210);
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(checkpoint_replays(), 1);
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));
    }

    /// A head whose digest is not the digest of the journal proves nothing: the checkpoint replays
    /// the journal.
    #[test]
    fn a_head_whose_history_differs_is_not_taken() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        let Some(Head::At {
            place, revision, ..
        }) = manager.head(&example_test())
        else {
            panic!("the updates leave a head");
        };
        manager.set_head(
            &example_test(),
            Head::At {
                place,
                history: [9; 32],
                revision,
            },
        );
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(checkpoint_replays(), 1);
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));
    }

    /// A checkpoint builds its files once: the staging of its command takes the build that it
    /// checked.
    #[test]
    fn a_checkpoint_builds_its_files_once() {
        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(
            super::super::checkpoint::CHECKPOINT_BUILDS.with(std::cell::Cell::get),
            1
        );
    }

    /// A checkpoint whose staging panics before it takes the build leaves no build behind for a
    /// later command.
    #[test]
    fn a_checkpoint_that_panics_keeps_no_build() {
        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        super::super::checkpoint::PANIC_BEFORE_STAGING.with(|panic| panic.set(true));
        let checkpointed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.checkpoint(&example_test(), 250)
        }));
        assert!(checkpointed.is_err());
        assert!(manager.checkpoints.lock().unwrap().prepared.is_none());
    }

    /// The checkpoint of a tick takes the zone served too.
    #[test]
    fn a_checkpoint_of_a_tick_takes_the_zone_served() {
        let (dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(1, u64::MAX);
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        checkpoint_counts_from_zero();
        let ran = manager.run_one_due_checkpoint(300, std::time::Instant::now(), false);
        assert!(
            matches!(&ran, Some((_, Ok(super::super::Checkpointed::Made(_))))),
            "{ran:?}"
        );
        assert_eq!(checkpoint_replays(), 0);
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));
    }

    /// A generation whose check replays the zone moves its head to the new revision, and a start
    /// does the same, so a checkpoint after either takes the zone served.
    #[test]
    fn a_head_from_a_generation_or_a_start_is_taken() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        generation(&manager, "note", note(), 210);
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(checkpoint_replays(), 0, "after a generation");
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));

        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(checkpoint_replays(), 0, "after a start");
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));
    }

    /// A live snapshot of another revision than the one running proves nothing of the zone it
    /// serves, though the head of the zone is at the running revision.
    #[test]
    fn a_live_snapshot_of_another_revision_is_not_taken() {
        let (dir, manager, live) = serving();
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        let mut other = (*live.snapshot()).clone();
        other.revision += 100;
        live.publish(other);
        checkpoint_counts_from_zero();
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert_eq!(checkpoint_replays(), 1);
        drop(manager);
        assert!(files_serve(&dir, &["h0", "h1"]));
    }

    /// The serial of `example-test` after the last transaction of its journal in `dir`.
    fn last_serial(dir: &tempfile::TempDir) -> u32 {
        let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
        reading.transactions.last().unwrap().0.serial_after
    }

    /// Append `transactions` to the journal of `example-test` in `dir`, and record the last of them
    /// in the ledger of `manager`, as the command that appends a freeze records it.
    fn append_marks(
        dir: &tempfile::TempDir,
        manager: &ConfigManager,
        transactions: &[Transaction],
    ) {
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (mut opened, reading) = Journal::open(&zones, &example_test()).unwrap();
        for transaction in transactions {
            opened.append(transaction).unwrap();
        }
        let last = transactions.last().unwrap().sequence;
        manager
            .control
            .lock_for_tests()
            .execute(
                &format!(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, {last})
                     ON CONFLICT (journal) DO UPDATE SET sequence = {last}"
                ),
                [reading.header.id.octets().as_slice()],
            )
            .unwrap();
    }

    /// The freeze at sequence 2 of `example-test`, after one update at `serial`.
    fn freeze_at(serial: u32) -> zone::journal::Frozen {
        zone::journal::Frozen {
            sequence: 2,
            serial,
            since: 1_791_374_400,
        }
    }

    /// The zone `example-test` as `live` serves it.
    fn example_served(live: &Live) -> zone::Zone {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .clone()
    }

    /// A manager whose `example-test` took one update and then a freeze, started again over it.
    fn frozen_start() -> (tempfile::TempDir, ConfigManager, Arc<Live>, Replayed, u32) {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(2, serial, 1_791_374_400, [6; 16])],
        );
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        (dir, manager, live, replayed, serial)
    }

    /// The marks of a generation that thaws the frozen zone of [`frozen_start`], with its thaw at
    /// `time`, and the thaw. The journal ends in the freeze, so it does not hold the thaw yet.
    fn thawing(
        dir: &tempfile::TempDir,
        manager: &ConfigManager,
        time: u64,
    ) -> (crate::generation::Marks, crate::generation::ThawRecord) {
        let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
        let (freeze, _) = reading.transactions.last().unwrap();
        let thaw = crate::generation::ThawRecord {
            zone: "example-test".into(),
            sequence: freeze.sequence + 1,
            serial_before: freeze.serial_after,
            serial_after: freeze.serial_after + 1,
            time,
            command: [7; 16],
        };
        let mark = thaw.mark(reading.header.id.octets()).unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let mut marks = marks_of(manager, revision);
        marks.unmarked.retain(|zone| zone != "example-test");
        marks.zones.retain(|marks| marks.zone != "example-test");
        marks.zones.push(crate::generation::ZoneMarks {
            zone: "example-test".into(),
            base: mark,
            head: mark,
        });
        marks.thaws.push(thaw.clone());
        (marks, thaw)
    }

    /// The journal of `example-test` read for `marks`, as `reader` reads it.
    fn read_for(
        manager: &ConfigManager,
        marks: &crate::generation::Marks,
        reader: ReadFor,
    ) -> Result<OneReplay, Stop> {
        let revision = manager.generations.current().unwrap().unwrap();
        let snapshot = super::super::tests::served_of(manager, revision);
        let served = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .clone();
        let zones = manager.roots.state.path.join(crate::zones::DIR);
        manager.replay_one(
            &zones,
            &served,
            ZoneRecord::in_marks(marks, &example_test()),
            revision,
            reader,
        )
    }

    /// A thaw that a generation commits and the journal does not hold yet reads, for the check of
    /// that generation, as the zone thawed at its files, with nothing replayed. The start appends
    /// the thaw before it reads, so a start that still finds it missing stops the zone and says
    /// why.
    #[test]
    fn a_thaw_that_its_journal_does_not_hold_yet_reads_thawed() {
        let (dir, manager, _live, _replayed, _serial) = frozen_start();
        let (marks, _thaw) = thawing(&dir, &manager, 1_791_400_000);
        let one = read_for(&manager, &marks, ReadFor::Generation).expect("read thawed");
        assert!(one.frozen.is_none(), "thawed");
        assert!(one.replayed.is_none() && one.at_files.is_none() && one.count == 0);
        let Err(Stop::Journal(reason)) = read_for(&manager, &marks, ReadFor::Start) else {
            panic!("the start stops the zone");
        };
        assert!(reason.contains("the thaw of its generation"), "{reason}");

        // The check of the generation serves it thawed, and keeps no freeze of it.
        let revision = manager.generations.current().unwrap().unwrap();
        let (snapshot, out) = manager
            .replay_for_generation(manager.snapshot_of(revision).unwrap(), &marks, &|_| true)
            .unwrap();
        assert!(out.frozen.is_empty() && out.stopped.is_empty());
        let served = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap();
        assert!(served.frozen().is_none() && served.stopped().is_none());
    }

    /// A thaw that the journal holds reads by the marks, thawed, for the check and the start alike.
    #[test]
    fn a_thaw_that_its_journal_holds_reads_by_its_marks() {
        let (dir, manager, _live, _replayed, _serial) = frozen_start();
        let (marks, thaw) = thawing(&dir, &manager, 1_791_400_000);
        append_marks(&dir, &manager, &[thaw.transaction()]);
        for reader in [ReadFor::Generation, ReadFor::Start] {
            let one = read_for(&manager, &marks, reader).expect("read thawed");
            assert!(one.frozen.is_none() && one.count == 0);
        }
    }

    /// A thaw that the journal does not hold is read thawed only where everything says it is the
    /// next transaction of the journal. Otherwise the zone stops, as for any mark that the journal
    /// does not hold, or a journal that lost it: a mark of another thaw, a thaw from another serial or past the next
    /// sequence, a journal whose last transaction is no freeze, and a journal that the ledger
    /// knows to go further.
    #[test]
    fn a_thaw_that_its_journal_does_not_match_stops_the_zone() {
        let stops = |manager: &ConfigManager, marks: &crate::generation::Marks, case: &str| {
            let reading = read_for(manager, marks, ReadFor::Generation);
            assert!(
                matches!(&reading, Err(Stop::Journal(_))),
                "{case}: {:?}",
                reading.as_ref().err()
            );
        };
        let (dir, manager, _live, _replayed, _serial) = frozen_start();
        let (mut marks, _) = thawing(&dir, &manager, 1_791_400_000);
        marks.thaws[0].time += 1;
        stops(&manager, &marks, "another time than its mark");

        let (mut marks, thaw) = thawing(&dir, &manager, 1_791_400_000);
        let mark = |thaw: &crate::generation::ThawRecord| {
            let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
            thaw.mark(reading.header.id.octets()).unwrap()
        };
        let set = |marks: &mut crate::generation::Marks, thaw: crate::generation::ThawRecord| {
            let at = mark(&thaw);
            marks.zones.last_mut().unwrap().base = at;
            marks.zones.last_mut().unwrap().head = at;
            marks.thaws[0] = thaw;
        };
        set(
            &mut marks,
            crate::generation::ThawRecord {
                serial_before: thaw.serial_before + 1,
                ..thaw.clone()
            },
        );
        stops(&manager, &marks, "another serial");
        set(
            &mut marks,
            crate::generation::ThawRecord {
                sequence: thaw.sequence + 1,
                ..thaw.clone()
            },
        );
        stops(&manager, &marks, "past the next sequence");

        // The ledger knows the journal past its freeze.
        let (marks, _) = thawing(&dir, &manager, 1_791_400_000);
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        manager
            .control
            .record_highest(state::JournalPlace {
                journal: reading.header.id.octets(),
                sequence: thaw.sequence,
            })
            .unwrap();
        stops(&manager, &marks, "the ledger knows more");

        // A journal whose last transaction is a change, not the freeze.
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let (marks, _) = thawing(&dir, &manager, 1_791_400_000);
        stops(&manager, &marks, "no freeze");
    }

    /// A journal that ends in a freeze starts its zone frozen, with the serial and the time of
    /// the freeze, and the zone answers as before.
    #[test]
    fn a_journal_that_ends_in_a_freeze_starts_its_zone_frozen() {
        let (_dir, manager, live, replayed, serial) = frozen_start();
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.frozen, [(example_test(), freeze_at(serial))]);
        assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
        assert!(serves(&live, "h0"), "a frozen zone answers as before");
        assert_eq!(
            manager.frozen.lock().unwrap().get(&example_test()),
            Some(&freeze_at(serial))
        );
    }

    /// A change after a freeze is an order that no writer makes. The check of a generation stops
    /// the zone, and so does the start, and the zone is not frozen.
    #[test]
    fn a_change_after_a_freeze_stops_the_zone() {
        let (dir, manager, live) = serving();
        update_n(&manager, 0, 200);
        let serial = last_serial(&dir);
        let record = dns_proto::Record::new(
            dns_proto::Name::from_text("late.example.test").unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(300).unwrap(),
            dns_proto::RData::A([192, 0, 2, 9].into()),
        );
        let change = Transaction {
            kind: Kind::Change,
            sequence: 3,
            serial_before: serial,
            serial_after: serial + 1,
            time: 1_791_374_500,
            command: [7; 16],
            removed: Vec::new(),
            added: vec![Added {
                record,
                refreshed: None,
                how: Addition::New,
            }],
        };
        append_marks(
            &dir,
            &manager,
            &[
                Transaction::freeze(2, serial, 1_791_374_400, [6; 16]),
                change,
            ],
        );
        generation(&manager, "note", note(), 210);
        let stopped = example_served(&live);
        assert!(
            stopped
                .stopped()
                .is_some_and(|reason| reason.contains("out of order")),
            "{:?}",
            stopped.stopped()
        );
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed
                .stopped
                .iter()
                .any(|(id, reason)| *id == example_test() && reason.contains("out of order")),
            "{:?}",
            replayed.stopped
        );
        assert!(replayed.frozen.is_empty());
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// A generation keeps a frozen zone frozen, though it builds the zone from its files, and a
    /// generation that deletes the zone forgets its freeze.
    #[test]
    fn a_generation_keeps_a_frozen_zone_frozen() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, live, _replayed, serial) = frozen_start();
        generation(&manager, "note", note(), 300);
        assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                },
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/records.zone"),
                },
            ]),
            310,
        );
        assert!(manager.frozen.lock().unwrap().is_empty());
    }

    /// A start whose reconcile publishes a generation before the replay already publishes a frozen
    /// zone frozen, because the check of the generation reads the journal too.
    #[test]
    fn the_reconcile_of_a_start_publishes_a_frozen_zone_frozen() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(2, serial, 1_791_374_400, [6; 16])],
        );
        drop(manager);
        let (_manager, live, _replayed) = restarted_with(&dir, |manager| {
            generation(manager, "reconcile", note(), 250);
            let live = manager.live.as_ref().unwrap();
            assert_eq!(
                example_served(live).frozen(),
                Some(freeze_at(serial)),
                "the reconciled snapshot"
            );
        });
        assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
    }

    /// A zone that a generation deletes keeps its journal, so a zone made again over it by a
    /// generation is frozen again, as its journal says, in this process and after a restart alike.
    #[test]
    fn a_zone_made_again_over_a_frozen_journal_is_frozen_alike() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, live, _replayed, serial) = frozen_start();
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                },
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/records.zone"),
                },
            ]),
            300,
        );
        assert!(manager.frozen.lock().unwrap().is_empty(), "deleted");
        generation(
            &manager,
            "again",
            Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
            310,
        );
        let in_process = example_served(&live).frozen();
        assert_eq!(in_process, Some(freeze_at(serial)));
        assert_eq!(
            manager.frozen.lock().unwrap().get(&example_test()).copied(),
            in_process
        );
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(
            example_served(&live).frozen(),
            in_process,
            "after a restart"
        );
        assert!(
            replayed
                .at_files
                .iter()
                .any(|(zone, _)| *zone == example_test()),
            "the journal is of another revision, so the zone is at its files: {:?}",
            replayed.at_files
        );
    }

    /// A generation that stops a frozen zone for the order of its marks drops it from the freezes
    /// that the applier keeps, as the published zone is stopped and thawed.
    #[test]
    fn a_generation_that_stops_a_frozen_zone_forgets_its_freeze() {
        let (dir, manager, live, _replayed, serial) = frozen_start();
        let mut change = Transaction::freeze(3, serial, 1_791_374_500, [7; 16]);
        change.kind = Kind::Change;
        change.serial_after = serial + 1;
        append_marks(&dir, &manager, &[change]);
        generation(&manager, "note", note(), 300);
        let served = example_served(&live);
        assert!(served.stopped().is_some() && served.frozen().is_none());
        assert!(manager.frozen.lock().unwrap().is_empty());

        // A zone that this process holds stopped, whose journal replays and ends in a freeze, is
        // not kept frozen by a generation either.
        let (_dir, manager, live, _replayed, _serial) = frozen_start();
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        generation(&manager, "note", note(), 300);
        assert_eq!(example_served(&live).frozen(), None);
        assert!(manager.frozen.lock().unwrap().is_empty());
    }

    /// A journal that the applier did not make, and that no revision marks, leaves its zone at
    /// its files, and is read for its freeze all the same.
    #[test]
    fn a_journal_of_unknown_origin_is_read_for_its_freeze() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        update_n(&manager, 0, 200);
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(2, serial, 1_791_374_400, [6; 16])],
        );
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed
                .at_files
                .iter()
                .any(|(zone, reason)| *zone == example_test() && reason.contains("made while")),
            "{:?}",
            replayed.at_files
        );
        assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
    }

    /// A triggered checkpoint of a frozen zone is refused, whatever path brings it: the reading
    /// of a trigger that does not read leads to it, and so does this direct call.
    #[test]
    fn a_triggered_checkpoint_of_a_frozen_zone_is_refused() {
        let (_dir, manager, _live, _replayed, _serial) = frozen_start();
        let current = manager.generations.current().unwrap();
        let error = manager
            .checkpoint_locked(
                &example_test(),
                400,
                current,
                super::super::checkpoint::Asked::Trigger,
            )
            .expect_err("a trigger takes no frozen zone");
        assert!(error.to_string().contains("frozen"), "{error}");
    }

    /// A listed zone serves its files, and its journal is read all the same: a freeze at its end
    /// publishes it frozen, and a change after the freeze stops it.
    #[test]
    fn a_listed_zone_is_read_for_its_freeze() {
        let listed = |transactions: &[Transaction]| {
            let (dir, manager, _live) = serving();
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let mut made =
                Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header)
                    .unwrap();
            for transaction in transactions {
                made.append(transaction).unwrap();
            }
            drop(made);
            let rename = |from: &str, to: &str| {
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                    .unwrap();
            };
            rename("journal_highest", "journal_highest_gone");
            generation_of_files(&manager, "note", note(), 250);
            rename("journal_highest_gone", "journal_highest");
            let running = manager.generations.current().unwrap().unwrap();
            assert!(marks_at(&manager, running).1, "the zone is listed");
            drop(manager);
            let (_manager, live, replayed) = restarted(&dir);
            (example_served(&live), replayed)
        };
        let mut change = Transaction::freeze(1, 1, 1, [5; 16]);
        change.kind = Kind::Change;
        change.serial_after = 2;
        let freeze = Transaction::freeze(2, 2, 1_791_374_400, [6; 16]);
        let (served, replayed) = listed(&[change.clone(), freeze.clone()]);
        assert!(
            replayed
                .at_files
                .iter()
                .any(|(zone, _)| *zone == example_test())
        );
        assert_eq!(served.frozen(), Some(freeze_at(2)));

        let mut after = change.clone();
        after.sequence = 3;
        after.serial_before = 2;
        after.serial_after = 3;
        let (served, replayed) = listed(&[change, freeze, after]);
        assert!(
            replayed
                .stopped
                .iter()
                .any(|(zone, reason)| *zone == example_test() && reason.contains("out of order")),
            "{:?}",
            replayed.stopped
        );
        assert_eq!(served.frozen(), None);
    }

    /// A freeze that the reconcile of a start cached is forgotten where the replay of the start then
    /// stops the zone: here its journal cannot be opened for its appends.
    #[cfg(unix)]
    #[test]
    fn a_freeze_cached_by_the_reconcile_goes_where_the_start_stops_the_zone() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(2, serial, 1_791_374_400, [6; 16])],
        );
        drop(manager);
        let path = journal(&dir);
        let (manager, live, replayed) = restarted_with(&dir, |manager| {
            generation(manager, "reconcile", note(), 250);
            assert!(
                manager.frozen.lock().unwrap().contains_key(&example_test()),
                "the reconcile caches the freeze"
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        });
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            replayed
                .stopped
                .iter()
                .any(|(zone, _)| *zone == example_test()),
            "{:?}",
            replayed.stopped
        );
        assert!(manager.frozen.lock().unwrap().is_empty());
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// A zone whose journal ends in a freeze, and that the rules of the set stop at the start, is
    /// not kept frozen: the start keeps no freeze of a zone that it stops.
    #[test]
    fn a_frozen_zone_that_the_start_stops_is_not_kept_frozen() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        generation(
            &manager,
            "cut",
            super::super::tests::replace("zones/example-test/records.zone", &delegated),
            150,
        );
        let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
        manager.submit_update(command("u1", delete), 200).unwrap();
        generation_of_files(
            &manager,
            "forward",
            super::super::tests::replace(
                "server.toml",
                "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
            ),
            280,
        );
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(2, serial, 1_791_374_400, [6; 16])],
        );
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.iter().any(
                |(zone, reason)| *zone == example_test() && reason.contains("across the files")
            ),
            "{:?}",
            replayed.stopped
        );
        assert_eq!(replayed.frozen, [(example_test(), freeze_at(serial))]);
        assert!(manager.frozen.lock().unwrap().is_empty());
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// A frozen zone takes no checkpoint from a trigger: the start notes it not, though it is past
    /// its limit, and the tick drops an entry that names it.
    #[test]
    fn a_frozen_zone_takes_no_checkpoint_from_a_trigger() {
        let (dir, manager, _live) = serving();
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(4, serial, 1_791_374_400, [6; 16])],
        );
        drop(manager);
        let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
            manager.set_checkpoint_limits_for_tests(1, u64::MAX)
        });
        assert!(!due(&manager), "not at the start");
        manager.note_due_for_tests(&example_test());
        assert!(
            manager
                .run_one_due_checkpoint(300, std::time::Instant::now(), false)
                .is_none()
        );
        assert!(!due(&manager), "the tick drops it");

        // The same zone with no freeze is due at the start, and the tick checkpoints it. A thaw
        // after the freeze is no control: it is a base, and no replay crosses it before its task.
        let (dir, manager, _live) = serving();
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        drop(manager);
        let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
            manager.set_checkpoint_limits_for_tests(1, u64::MAX)
        });
        assert!(due(&manager), "the control is due at the start");
        assert!(matches!(
            manager.run_one_due_checkpoint(300, std::time::Instant::now(), false),
            Some((_, Ok(super::super::Checkpointed::Made(_))))
        ));
    }

    /// A frozen zone takes no quiet checkpoint either: a generation that takes its policy away
    /// notes it not, where the same zone with no freeze is noted quiet.
    #[test]
    fn a_frozen_zone_takes_no_quiet_checkpoint() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, _live, _replayed, _serial) = frozen_start();
        without_policy(&manager, 1_200);
        assert!(!due(&manager), "frozen");

        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        assert!(due(&manager), "the control is quiet");
    }

    /// The origin of the freezes of these tests: a person on the command line.
    fn operator() -> ChangeOrigin {
        ChangeOrigin::Api {
            user: "operator".into(),
        }
    }

    /// The transactions of the journal of `example-test` in `dir`.
    fn journal_of(dir: &tempfile::TempDir) -> Vec<Transaction> {
        zone::journal::read(&std::fs::read(journal(dir)).unwrap())
            .unwrap()
            .transactions
            .into_iter()
            .map(|(transaction, _)| transaction)
            .collect()
    }

    /// The zone of [`serving`] after an update, frozen, with the freeze.
    fn frozen_serving() -> (
        tempfile::TempDir,
        ConfigManager,
        Arc<Live>,
        zone::journal::Frozen,
    ) {
        let (dir, manager, live) = serving();
        update_n(&manager, 0, 200);
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        (dir, manager, live, frozen)
    }

    /// The `records.zone` of `example-test` in the config root.
    fn root_records(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path().join("config/zones/example-test/records.zone")
    }

    /// The records of `example-test` at serial `serial`, with `extra` lines after them.
    fn records_at(serial: u32, extra: &str) -> String {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.example.test.\n\
             ns IN A   192.0.2.1\n{extra}"
        )
    }

    /// A thaw of the frozen zone of [`frozen_serving`] by hand, as the command applier takes it
    /// from any caller: its `records.zone` replaced by `records`, with `thaw` as the transaction.
    fn thaw_command(name: &str, records: String, thaw: crate::generation::ThawRecord) -> Command {
        Command {
            id: id(name),
            origin: operator(),
            revision: None,
            payload: Payload::Thaw {
                zone: example_test(),
                files: vec![Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/example-test/records.zone"),
                    content: records,
                }],
                thaw,
            },
        }
    }

    /// The thaw that follows `frozen`, to serial `serial`.
    fn thaw_of(frozen: zone::journal::Frozen, serial: u32) -> crate::generation::ThawRecord {
        crate::generation::ThawRecord {
            zone: "example-test".into(),
            sequence: frozen.sequence + 1,
            serial_before: frozen.serial,
            serial_after: serial,
            time: 1_791_400_000,
            command: [9; 16],
        }
    }

    /// The applier holds a thaw to its journal and its files whoever sends it, before it stages
    /// anything: a thaw of another sequence or from another serial than the freeze, a file at
    /// another serial than the thaw, and a changed record at the serial of the freeze are refused.
    /// The right thaw makes a generation that commits it, marks it as base and head, and serves the
    /// zone thawed.
    #[test]
    fn the_applier_holds_a_thaw_to_its_journal_and_its_files() {
        let (_dir, manager, live, frozen) = frozen_serving();
        let next = frozen.serial + 1;
        let edit = || records_at(next, "new IN A 192.0.2.9\n");
        let wrong = [
            (
                crate::generation::ThawRecord {
                    sequence: frozen.sequence + 2,
                    ..thaw_of(frozen, next)
                },
                edit(),
                "does not end in the freeze",
            ),
            (
                crate::generation::ThawRecord {
                    serial_before: frozen.serial + 7,
                    ..thaw_of(frozen, next)
                },
                edit(),
                "does not end in the freeze",
            ),
            (thaw_of(frozen, next + 1), edit(), "another serial"),
            (
                thaw_of(frozen, frozen.serial),
                records_at(frozen.serial, "new IN A 192.0.2.9\n"),
                "the serial did not move",
            ),
        ];
        let revision = manager.generations.current().unwrap();
        for (number, (thaw, records, says)) in wrong.into_iter().enumerate() {
            let error = manager
                .submit(thaw_command(&format!("thaw-{number}"), records, thaw), 400)
                .expect_err(says);
            assert!(error.to_string().contains(says), "{says}: {error}");
            assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
            assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
        }

        let applied = manager
            .submit(
                thaw_command("thaw-right", edit(), thaw_of(frozen, next)),
                410,
            )
            .unwrap();
        assert!(holds_new(&live), "the edit serves");
        assert_eq!(example_served(&live).frozen(), None);
        let record = manager
            .recorded_generation(applied.revision)
            .unwrap()
            .unwrap();
        assert_eq!(record.thaws, [thaw_of(frozen, next)]);
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == "example-test")
            .unwrap();
        assert_eq!(marks.head, marks.base);
        assert_eq!(marks.base.sequence, frozen.sequence + 1);
        assert!(!record.unmarked.iter().any(|zone| zone == "example-test"));
    }

    /// After the flip of its generation and before the publish, the applier appends the thaw to
    /// the journal: the zone is thawed, its files take changes, it takes an update, and a start
    /// reads it thawed.
    #[test]
    fn a_thaw_is_appended_after_its_flip() {
        let (dir, manager, _live, frozen) = frozen_serving();
        let next = frozen.serial + 1;
        manager
            .submit(
                thaw_command(
                    "thaw-right",
                    records_at(next, "new IN A 192.0.2.9\n"),
                    thaw_of(frozen, next),
                ),
                410,
            )
            .unwrap();
        assert_eq!(
            *journal_of(&dir).last().unwrap(),
            thaw_of(frozen, next).transaction()
        );
        assert_eq!(
            manager.files_held(&example_test()),
            super::super::Held::Free
        );
        manager
            .submit_update(command("u-after", add("after", 7)), 500)
            .expect("a thawed zone takes an update");
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.frozen.is_empty() && replayed.stopped.is_empty());
        assert!(holds_new(&live));
    }

    /// A record turned off, or turned on, is a change of the records, so a thaw that moves one at
    /// the serial of the freeze is refused, and one at a serial ahead is taken, through the wrap
    /// of RFC 1982 too.
    #[test]
    fn a_record_turned_off_is_a_change_for_the_serial() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, live, frozen) = frozen_serving();
        // The records of the zone at the freeze: its files, with h0 from the update.
        assert!(
            example_served(&live)
                .holds()
                .any(|record| record.name.to_string().starts_with("h0."))
        );
        let at_freeze = records_at(frozen.serial, "h0 IN A 192.0.2.1\n");
        let turned = |serial: u32| {
            at_freeze
                .replace(&format!("( {} ", frozen.serial), &format!("( {serial} "))
                .replace("h0 IN A 192.0.2.1\n", ";off h0 IN A 192.0.2.1\n")
        };
        let error = manager
            .submit(
                thaw_command(
                    "thaw-equal",
                    turned(frozen.serial),
                    thaw_of(frozen, frozen.serial),
                ),
                400,
            )
            .expect_err("turned off at the serial of the freeze");
        assert!(
            error.to_string().contains("the serial did not move"),
            "{error}"
        );
        manager
            .submit(
                thaw_command(
                    "thaw-ahead",
                    turned(frozen.serial + 1),
                    thaw_of(frozen, frozen.serial + 1),
                ),
                410,
            )
            .expect("turned off at a serial ahead");
        assert!(
            example_served(&live)
                .turned_off()
                .iter()
                .any(|record| record.name.to_string().starts_with("h0.")),
            "served off"
        );

        // A freeze at the highest serial, and a thaw at 0, which RFC 1982 reads as ahead.
        let (_dir, manager, live) = serving();
        generation(
            &manager,
            "highest",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records_at(u32::MAX, "x IN A 192.0.2.5\n"),
            },
            150,
        );
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&example_test(), id("freeze-max"), operator(), 200)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        assert_eq!(frozen.serial, u32::MAX);
        let turned = |serial: u32| records_at(serial, ";off x IN A 192.0.2.5\n");
        let error = manager
            .submit(
                thaw_command("thaw-max", turned(u32::MAX), thaw_of(frozen, u32::MAX)),
                300,
            )
            .expect_err("turned off at the highest serial again");
        assert!(
            error.to_string().contains("the serial did not move"),
            "{error}"
        );
        manager
            .submit(
                thaw_command("thaw-wrap", turned(0), thaw_of(frozen, 0)),
                310,
            )
            .expect("0 is ahead of the highest serial");
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// The applier refuses a thaw of a zone that is stopped, whoever sends it, as the thaw command
    /// does before its row.
    #[test]
    fn the_applier_refuses_a_thaw_of_a_stopped_zone() {
        let (_dir, manager, _live, frozen) = frozen_serving();
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        let error = manager
            .submit(
                thaw_command(
                    "thaw-1",
                    records_at(frozen.serial + 1, ""),
                    thaw_of(frozen, frozen.serial + 1),
                ),
                400,
            )
            .expect_err("a stopped zone");
        assert!(error.to_string().contains("is stopped"), "{error}");
    }

    /// Right before the append after the flip, the applier reads the journal again, and holds it to
    /// the whole rule: a journal put in its place, with the same transactions and another id, takes
    /// no thaw, and the zone is stopped for the start to finish.
    #[test]
    fn a_journal_put_in_place_before_the_append_takes_no_thaw() {
        let (dir, manager, live, frozen) = frozen_serving();
        super::super::thaw::REPLACE_BEFORE_THAW_APPEND.with(|replace| replace.set(true));
        manager
            .submit(
                thaw_command(
                    "thaw-1",
                    records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
                    thaw_of(frozen, frozen.serial + 1),
                ),
                400,
            )
            .unwrap();
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert_eq!(reading.header.id.octets(), [0x55; 16]);
        assert_eq!(
            reading.transactions.last().unwrap().0.kind,
            zone::journal::Kind::Freeze,
            "no thaw in the journal put in place"
        );
        assert!(example_served(&live).stopped().is_some());
    }

    /// A thaw nested in a batch is refused: it commits a transaction of the journal, so it is a
    /// command on its own.
    #[test]
    fn a_thaw_in_a_batch_is_refused() {
        let (_dir, manager, _live, frozen) = frozen_serving();
        let thaw = thaw_command(
            "thaw-1",
            records_at(frozen.serial + 1, ""),
            thaw_of(frozen, frozen.serial + 1),
        );
        let error = manager
            .submit(
                Command {
                    payload: Payload::Batch(vec![thaw.payload]),
                    ..thaw_command("batch", String::new(), thaw_of(frozen, 0))
                },
                400,
            )
            .expect_err("no thaw in a batch");
        assert!(
            error.to_string().contains("a command on its own"),
            "{error}"
        );
    }

    /// A thaw with a new record and a larger serial makes a generation that serves the record,
    /// commits the thaw and marks it as both base and head, and appends it after the flip. The
    /// zone is thawed, its files take changes, and an update is accepted again.
    #[test]
    fn a_thaw_with_a_new_record_and_a_larger_serial_serves_it() {
        let (dir, manager, live, frozen) = frozen_serving();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        let super::super::Thaw::Made(applied) = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .unwrap()
        else {
            panic!("the thaw is made");
        };
        assert!(holds_new(&live), "the edit serves");
        assert_eq!(example_served(&live).frozen(), None);
        let transactions = journal_of(&dir);
        let thaw = transactions.last().unwrap();
        assert_eq!(thaw.kind, zone::journal::Kind::Thaw);
        assert_eq!(thaw.sequence, frozen.sequence + 1);
        assert_eq!(
            (thaw.serial_before, thaw.serial_after),
            (frozen.serial, frozen.serial + 1)
        );
        let record = manager
            .recorded_generation(applied.revision)
            .unwrap()
            .unwrap();
        assert_eq!(record.thaws.len(), 1);
        assert_eq!(record.thaws[0].transaction(), *thaw);
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == "example-test")
            .unwrap();
        assert_eq!(marks.base, marks.head);
        assert_eq!(marks.base.sequence, thaw.sequence);
        assert!(!record.unmarked.iter().any(|zone| zone == "example-test"));
        assert_eq!(
            manager.files_held(&example_test()),
            super::super::Held::Free
        );
        manager
            .submit_update(command("u-after", add("after", 7)), 500)
            .expect("a thawed zone takes an update");
        // A start reads the zone thawed.
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.frozen.is_empty());
        assert!(holds_new(&live));
    }

    /// A thaw whose records changed and whose serial did not move is refused, names both serials,
    /// and writes nothing: the zone stays frozen. A thaw that changes no record needs no new
    /// serial.
    #[test]
    fn a_thaw_holds_a_changed_zone_to_a_larger_serial() {
        let (dir, manager, live, frozen) = frozen_serving();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        let journal_bytes = std::fs::read(journal(&dir)).unwrap();
        let revision = manager.generations.current().unwrap();
        let error = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .expect_err("the serial did not move");
        let text = error.to_string();
        assert!(text.contains("takes no thaw"), "{text}");
        assert!(
            text.contains(&format!("serial {}", frozen.serial))
                && text.contains("the freeze at serial"),
            "{text}"
        );
        assert_eq!(manager.generations.current().unwrap(), revision);
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), journal_bytes);
        assert!(manager.control.get(&id("thaw-1")).unwrap().is_none());
        assert_eq!(example_served(&live).frozen(), Some(frozen));

        // The same records, laid out anew, are no change, and the thaw takes them at the serial
        // of the freeze.
        let (dir, manager, live, _frozen) = frozen_serving();
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        std::fs::write(root_records(&dir), format!("; laid out by hand\n{text}")).unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-2"),
                operator(),
                410,
                crate::ThawSerial::AsWritten,
            )
            .expect("no change needs no new serial");
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// A thaw whose generation is made and whose append fails says so: the revision commits the
    /// thaw, and the start appends it.
    #[test]
    fn a_thaw_whose_append_fails_says_that_the_start_finishes_it() {
        let (dir, manager, live, frozen) = frozen_serving();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
        let super::super::Thaw::Unfinished { applied, why } = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .unwrap()
        else {
            panic!("the thaw waits for the start");
        };
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(applied.revision)
        );
        assert!(why.contains("a write that fails, for a test"), "{why}");
        assert!(example_served(&live).stopped().is_some());
    }

    /// `--serial-bump` thaws an edit whose serial did not move: the SOA line takes the next serial
    /// by the scheme of the zone, and the rest of the text stays as written. An edit whose serial
    /// is ahead already, and an edit that changes no record, keep the serial as written.
    #[test]
    fn a_serial_bump_moves_only_the_serial_of_the_file() {
        let (dir, manager, live, frozen) = frozen_serving();
        let edit = records_at(frozen.serial, "; kept by hand\nnew IN A 192.0.2.9\n");
        std::fs::write(root_records(&dir), &edit).unwrap();
        let super::super::Thaw::Made(applied) = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::Bump,
            )
            .unwrap()
        else {
            panic!("the thaw is made");
        };
        let next = frozen.serial + 1;
        assert_eq!(example_served(&live).soa().serial, next);
        assert!(holds_new(&live));
        let written = std::fs::read_to_string(
            manager
                .generations
                .directory(applied.revision)
                .join("zones/example-test/records.zone"),
        )
        .unwrap();
        assert_eq!(
            written,
            edit.replace(&format!("( {} ", frozen.serial), &format!("( {next} ")),
            "only the serial moves"
        );
        // The config root holds the moved serial too, so the next pass of the watcher reads no
        // edit that puts the old serial back.
        assert_eq!(
            std::fs::read_to_string(root_records(&dir)).unwrap(),
            written
        );

        // A serial ahead already stays as written.
        let (dir, manager, live, frozen) = frozen_serving();
        let ahead = frozen.serial + 5;
        std::fs::write(
            root_records(&dir),
            records_at(ahead, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::Bump,
            )
            .unwrap();
        assert_eq!(example_served(&live).soa().serial, ahead);

        // No change of the records needs no new serial.
        let (dir, manager, live, frozen) = frozen_serving();
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        std::fs::write(root_records(&dir), format!("; laid out by hand\n{text}")).unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::Bump,
            )
            .unwrap();
        assert_eq!(example_served(&live).soa().serial, frozen.serial);

        // A serial written below the freeze moves to the serial after the freeze, not after the
        // one written.
        let (dir, manager, live, frozen) = frozen_serving();
        let below = frozen.serial - 1;
        std::fs::write(
            root_records(&dir),
            records_at(below, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::Bump,
            )
            .unwrap();
        assert_eq!(example_served(&live).soa().serial, frozen.serial + 1);
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        assert!(
            text.contains(&format!("( {} ", frozen.serial + 1)),
            "{text}"
        );
    }

    /// An edit that adds an ANAME alone changes the records of the zone: at the serial of the
    /// freeze it is refused, and `--serial-bump` moves the serial and serves the ANAME.
    #[test]
    fn an_aname_alone_is_a_change_of_the_records() {
        let (dir, manager, live, frozen) = frozen_serving();
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        std::fs::write(
            root_records(&dir),
            format!("{text}www IN ANAME ns.example.test.\n"),
        )
        .unwrap();
        let error = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .expect_err("an ANAME is a change");
        assert!(error.to_string().contains("serial did not move"), "{error}");
        assert!(example_served(&live).frozen().is_some());
        manager
            .thaw(
                &example_test(),
                id("thaw-2"),
                operator(),
                410,
                crate::ThawSerial::Bump,
            )
            .unwrap();
        let served = example_served(&live);
        assert_eq!(served.soa().serial, frozen.serial + 1);
        assert_eq!(served.anames().len(), 1);
        assert_eq!(served.frozen(), None);
    }

    /// `--serial-bump` moves the serial by the scheme of `[zones]` of the running revision, at the
    /// time of the thaw, and by the `serial` of the edited `zone.toml` where it names one.
    #[test]
    fn a_serial_bump_follows_the_scheme_of_the_zone() {
        let frozen_under = |table: &str| {
            let (dir, manager, live) = serving();
            scheme(&manager, "table", table, 140);
            update_n(&manager, 0, 200);
            manager
                .freeze(&example_test(), id("freeze-1"), operator(), 300)
                .unwrap();
            let serial = example_served(&live).soa().serial;
            let edit = records_at(serial, "new IN A 192.0.2.9\n");
            std::fs::write(root_records(&dir), edit).unwrap();
            (dir, manager, live, serial)
        };
        let bump = |manager: &ConfigManager| {
            manager
                .thaw(
                    &example_test(),
                    id("thaw-1"),
                    operator(),
                    NOON,
                    crate::ThawSerial::Bump,
                )
                .unwrap();
        };
        // `date` in `[zones]`: the day of the thaw, 2026-10-16.
        let (_dir, manager, live, _) = frozen_under("date");
        bump(&manager);
        assert_eq!(example_served(&live).soa().serial, 2_026_101_600);

        // A live set that has published nothing holds no `[zones]` of the revision, so the
        // revision is read.
        let (_dir, manager, _live, _) = frozen_under("date");
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        bump(&manager);
        assert_eq!(example_served(&live).soa().serial, 2_026_101_600);

        // `increment` in the edited `zone.toml` wins over `date` in `[zones]`.
        let (dir, manager, live, serial) = frozen_under("date");
        std::fs::write(
            dir.path().join("config/zones/example-test/zone.toml"),
            ZONE_META.replacen(
                "kind = \"primary\"\n",
                "kind = \"primary\"\nserial = \"increment\"\n",
                1,
            ),
        )
        .unwrap();
        bump(&manager);
        assert_eq!(example_served(&live).soa().serial, serial.wrapping_add(1));
    }

    /// A serial bump of a `records.zone` that `$INCLUDE` splits is refused, and the zone stays
    /// frozen: the text alone holds no whole zone to rewrite.
    #[test]
    fn a_serial_bump_of_a_split_file_is_refused() {
        let (dir, manager, live) = serving();
        let file = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
            content: content.into(),
        };
        let records = |serial: u32| {
            format!(
                "$TTL 300\n\
                 @  IN SOA ns.inc.test. admin.inc.test. ( {serial} 3600 600 604800 300 )\n\
                 @  IN NS  ns.inc.test.\n\
                 $INCLUDE extra.zone\n"
            )
        };
        generation(
            &manager,
            "add-inc",
            Payload::Batch(vec![
                file("zone.toml", "name = \"inc.test\"\nkind = \"primary\"\n"),
                file("records.zone", &records(1)),
                file("extra.zone", "ns IN A 192.0.2.1\n"),
            ]),
            150,
        );
        let inc = zone::ZoneId::new("inc-test").unwrap();
        manager
            .freeze(&inc, id("freeze-inc"), operator(), 200)
            .unwrap();
        std::fs::write(
            dir.path().join("config/zones/inc-test/extra.zone"),
            "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
        )
        .unwrap();
        let error = manager
            .thaw(
                &inc,
                id("thaw-inc"),
                operator(),
                300,
                crate::ThawSerial::Bump,
            )
            .expect_err("a split file takes no bump");
        assert!(error.to_string().contains("$INCLUDE"), "{error}");
        let served = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &inc)
            .unwrap()
            .clone();
        assert!(served.frozen().is_some());
    }

    /// The refusal of a hand edit of `example-test` by `payload` as the command `name`: its
    /// message, after a check that the running revision did not move.
    fn refused_edit(manager: &ConfigManager, name: &str, payload: Payload) -> String {
        let revision = manager.generations.current().unwrap();
        let error = manager
            .submit(super::super::tests::command(name, payload), 400)
            .expect_err("the hand edit is refused");
        assert_eq!(manager.generations.current().unwrap(), revision, "{name}");
        error.to_string()
    }

    /// A file of a zone, by its directory and its name.
    fn zone_file(zone: &str, name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("zones/{zone}/{name}"))
    }

    /// A zone with an update policy takes no hand edit of a `*.zone` file, and the refusal names
    /// the freeze: a `ReplaceFile` of `records.zone`, a `CreateFile` of a file that it does not
    /// include, and a `DeleteFile` of one. A change of `zone.toml` that keeps the apex passes, and
    /// a new apex is refused.
    #[test]
    fn a_hand_edit_of_a_zone_with_an_update_policy_is_refused() {
        let (_dir, manager, _live) = serving();
        let freeze = "freeze the zone first: tadoru zone freeze example-test";
        let replace = super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        );
        let text = refused_edit(&manager, "replace", replace);
        assert!(text.contains(freeze), "{text}");
        let create = Payload::CreateFile {
            path: zone_file("example-test", "spare.zone"),
            content: "spare IN A 192.0.2.81\n".into(),
        };
        assert!(refused_edit(&manager, "create", create).contains(freeze));

        // A zone made with a file that it does not include, in one command, which passes.
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: zone_file("spare-test", name),
            content: content.into(),
        };
        let meta = ZONE_META.replace("example.test", "spare.test");
        let records = ZONE_RECORDS.replace("example.test", "spare.test");
        generation(
            &manager,
            "spare",
            Payload::Batch(vec![
                files("zone.toml", &meta),
                files("records.zone", &records),
                files("old.zone", "old IN A 192.0.2.82\n"),
            ]),
            300,
        );
        let delete = Payload::DeleteFile {
            path: zone_file("spare-test", "old.zone"),
        };
        let text = refused_edit(&manager, "delete", delete);
        assert!(text.contains("tadoru zone freeze spare-test"), "{text}");

        // `zone.toml`: the policy alone changes no record, and a new apex is an edit.
        let policy = ZONE_META.replace("types = [\"*\"]", "types = [\"A\"]");
        assert_ne!(policy, ZONE_META);
        generation(
            &manager,
            "policy",
            super::super::tests::replace("zones/example-test/zone.toml", &policy),
            310,
        );
        let apex = super::super::tests::replace(
            "zones/example-test/zone.toml",
            &ZONE_META.replace("example.test", "other.test"),
        );
        assert!(refused_edit(&manager, "apex", apex).contains(freeze));
    }

    /// A command that deletes a whole zone passes and keeps its journal, and so does one that
    /// makes it again where no zone of the id is. A `Batch` that deletes the zone and makes it again
    /// under the same id is an edit, whatever its bytes.
    #[test]
    fn a_zone_deleted_and_made_again_in_one_command_is_a_hand_edit() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let file = |name: &str| zone_file("example-test", name);
        let delete = || {
            vec![
                Payload::DeleteFile {
                    path: file("zone.toml"),
                },
                Payload::DeleteFile {
                    path: file("records.zone"),
                },
            ]
        };
        let create = || {
            vec![
                Payload::CreateFile {
                    path: file("zone.toml"),
                    content: ZONE_META.into(),
                },
                Payload::CreateFile {
                    path: file("records.zone"),
                    content: ZONE_RECORDS.into(),
                },
            ]
        };
        let again = Payload::Batch(delete().into_iter().chain(create()).collect());
        let text = refused_edit(&manager, "again", again);
        assert!(text.contains("tadoru zone freeze example-test"), "{text}");
        generation(&manager, "delete", Payload::Batch(delete()), 300);
        assert!(
            journal(&dir).exists(),
            "the journal of a deleted zone is kept"
        );
        generation(&manager, "create", Payload::Batch(create()), 310);
    }

    /// A zone of the running revision whose files do not read refuses a hand edit with the reason,
    /// because nothing says what the edit changes.
    #[test]
    fn a_hand_edit_over_a_zone_that_does_not_read_is_refused() {
        let (_dir, manager, _live) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        // The record of the running revision holds another digest of `zone.toml` than its file,
        // so its zone does not read.
        let mut parent = manager.recorded_generation(revision).unwrap().unwrap();
        let meta = std::path::Path::new("zones/example-test/zone.toml");
        parent
            .manifest
            .iter_mut()
            .find(|entry| entry.path == meta)
            .unwrap()
            .digest = [0; 32];
        let content = format!("{ZONE_RECORDS}host IN A 192.0.2.80\n");
        let mut files = manager.files_of(revision).unwrap();
        let path = std::path::PathBuf::from("zones/example-test/records.zone");
        let scope = super::super::scope_of(&path);
        files.insert(path.clone(), (content.clone().into_bytes(), scope));
        let payload = Payload::ReplaceFile { path, content };
        let error = manager
            .check_hand_edit(&payload, Some(&parent), &files)
            .expect_err("nothing says what the edit changes");
        assert!(
            error
                .to_string()
                .contains("zone example-test of the running revision does not read"),
            "{error}"
        );
    }

    /// A zone with no update policy whose journal holds changes past the base of the running
    /// generation takes no hand edit, and the refusal names the five minutes and the freeze. After
    /// a checkpoint, the same edit passes. A journal that does not read refuses the edit with its
    /// reason.
    #[test]
    fn a_hand_edit_in_the_quiet_minutes_is_refused() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        // The policy goes, and the change waits in the journal for the quiet checkpoint.
        generation(
            &manager,
            "static",
            super::super::tests::replace(
                "zones/example-test/zone.toml",
                "name = \"example.test\"\nkind = \"primary\"\n",
            ),
            210,
        );
        let edit = |name: &str| {
            let text = std::fs::read_to_string(root_records(&dir)).unwrap();
            super::super::tests::replace(
                "zones/example-test/records.zone",
                &format!("{text}{name} IN A 192.0.2.83\n"),
            )
        };
        let text = refused_edit(&manager, "early", edit("early"));
        assert!(
            text.contains("five minutes")
                && text.contains("freeze the zone first: tadoru zone freeze example-test"),
            "{text}"
        );
        manager.checkpoint(&example_test(), 220).unwrap();
        generation(&manager, "late", edit("late"), 230);

        // A journal that does not read says nothing of what its zone holds.
        std::fs::write(journal(&dir), b"not a journal").unwrap();
        let text = refused_edit(&manager, "unread", edit("unread"));
        assert!(text.contains("its journal does not read"), "{text}");
    }

    /// A zone that the running generation lists in `unmarked` serves its files with no replay, so
    /// it takes a hand edit, update policy and all.
    #[test]
    fn a_listed_zone_takes_a_hand_edit() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        // The setup lists the zone through a hand edit that the check refuses, on a thread of its
        // own, so this thread still checks.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                with_records(&manager, "host IN A 192.0.2.80\n");
            });
        });
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        generation(
            &manager,
            "listed",
            super::super::tests::replace(
                "zones/example-test/records.zone",
                &format!("{text}other IN A 192.0.2.84\n"),
            ),
            300,
        );
    }

    /// A listed zone that a remake anchored replays its journal from the remake, so a hand edit
    /// after an update of it is refused like that of any dynamic zone. With the policy gone, the
    /// edit waits for the checkpoint, and passes after it.
    #[test]
    fn a_listed_zone_that_a_remake_anchored_takes_no_hand_edit_past_its_updates() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                with_records(&manager, "host IN A 192.0.2.80\n");
            });
        });
        assert_eq!(running_record(&manager).1, ["example-test"]);
        drop(manager);
        let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
            panic!("a listed zone takes a remake");
        };
        let (manager, _live, _replayed) = restarted(&dir);
        manager
            .submit_update(command("u2", add("b", 2)), 600)
            .unwrap();
        assert_eq!(running_record(&manager).1, ["example-test"]);
        let edit = |name: &str| {
            let text = std::fs::read_to_string(root_records(&dir)).unwrap();
            super::super::tests::replace(
                "zones/example-test/records.zone",
                &format!("{text}{name} IN A 192.0.2.87\n"),
            )
        };
        let text = refused_edit(&manager, "anchored", edit("anchored"));
        assert!(
            text.contains("freeze the zone first: tadoru zone freeze example-test"),
            "{text}"
        );
        generation(
            &manager,
            "static",
            super::super::tests::replace(
                "zones/example-test/zone.toml",
                "name = \"example.test\"\nkind = \"primary\"\n",
            ),
            610,
        );
        let text = refused_edit(&manager, "early", edit("early"));
        assert!(text.contains("five minutes"), "{text}");
        manager.checkpoint(&example_test(), 620).unwrap();
        generation(&manager, "late", edit("late"), 630);
    }

    /// A zone with an update policy that the start stops, or whose journal does not read, takes no
    /// freeze, so the refusal of its hand edit names the way back to a journal, not the freeze.
    #[test]
    fn a_stopped_zone_refuses_a_hand_edit_with_the_way_back_to_its_journal() {
        let edit = super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.88\n"),
        );
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        drop(manager);
        std::fs::write(journal(&dir), b"not a journal").unwrap();
        // A fresh process reads the journal itself.
        let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
        let text = refused_edit(&manager, "unread", edit.clone());
        assert!(
            text.contains("tadoru zone journal remake") && !text.contains("freeze the zone first"),
            "{text}"
        );
        drop(manager);
        // The start stops the zone for its journal.
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let text = refused_edit(&manager, "stopped", edit);
        assert!(
            text.contains("is stopped")
                && text.contains("tadoru zone journal remake")
                && !text.contains("freeze the zone first"),
            "{text}"
        );
    }

    /// A zone stopped for a damaged tail after its freeze takes no thaw, no freeze and no remake,
    /// and a cut at the freeze passes every check. So the refusal of its hand edit names that cut,
    /// and no backup.
    #[test]
    fn a_stopped_zone_whose_journal_ends_in_a_freeze_names_the_cut() {
        let (dir, manager, _live, _frozen) = frozen_serving();
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(journal(&dir), bytes).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let edit = super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
        );
        let text = refused_edit(&manager, "dead-end", edit);
        assert!(
            text.contains("tadoru zone journal cut example-test") && !text.contains("backup"),
            "{text}"
        );
    }

    /// A zone stopped for a damaged tail after its freeze, whose journal header holds a base
    /// checksum that the ledger does not keep, takes no cut at the freeze: the ledger refuses it.
    /// So the refusal of its hand edit names the dead end and the backup, and no journal command
    /// (review FR2-001). A base moved past the freeze leaves no freeze that reads, which is the
    /// dead end that the message of a stopped zone with no freeze names.
    #[test]
    fn a_stopped_frozen_zone_whose_base_checksum_moved_names_only_a_backup() {
        let (dir, manager, _live, frozen) = frozen_serving();
        drop(manager);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (mut header, length) = Header::read(&bytes).unwrap();
        header.base_checksum[0] ^= 1;
        let mut changed = Vec::new();
        header.write(&mut changed);
        changed.extend_from_slice(&bytes[length..]);
        changed.extend_from_slice(&[0xff; 64]);
        std::fs::write(journal(&dir), &changed).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let edit = super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
        );
        let text = refused_edit(&manager, "moved-checksum", edit);
        assert!(
            text.contains("known dead end")
                && text.contains("backup")
                && !text.contains("tadoru zone journal"),
            "{text}"
        );
        drop(manager);
        let cut = stopped(&dir)
            .decide_cut(&example_test(), Some(frozen.sequence))
            .map(drop)
            .expect_err("the cut that the message does not name is refused");
        assert!(cut.to_string().contains("the ledger keeps base"), "{cut}");
    }

    /// A frozen zone stopped for a damaged tail after its freeze comes back by a cut at the freeze:
    /// the cut keeps the freeze, the next start finds the zone frozen at its files, and the thaw
    /// takes an edit. A cut below the freeze, and a remake, would drop it, and are refused.
    #[test]
    fn a_cut_at_the_freeze_brings_a_damaged_frozen_zone_back() {
        let (dir, manager, _live, frozen) = frozen_serving();
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        drop(manager);

        let below = stopped(&dir)
            .decide_cut(&example_test(), Some(frozen.sequence - 1))
            .map(drop)
            .expect_err("a cut below the freeze drops it");
        assert!(below.to_string().contains("would drop it"), "{below}");
        let remake = stopped(&dir)
            .decide_remake(&example_test())
            .map(drop)
            .expect_err("a remake drops the freeze");
        assert!(
            remake.to_string().contains("remake would drop it"),
            "{remake}"
        );
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);

        let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
            panic!("a cut at the freeze");
        };
        assert_eq!(cut.at(), frozen.sequence);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(
            example_served(&live).frozen().map(|now| now.sequence),
            Some(frozen.sequence)
        );
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                600,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        assert!(holds_new(&live));
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// A frozen zone whose freeze frame is damaged reads as no freeze, so no journal command keeps
    /// it: the refusal of its hand edit names that dead end and a backup, not the cut.
    #[test]
    fn a_stopped_zone_with_a_damaged_freeze_frame_names_a_backup() {
        let (dir, manager, _live, _frozen) = frozen_serving();
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let edit = super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.91\n"),
        );
        let text = refused_edit(&manager, "dead-end", edit);
        assert!(
            text.contains("known dead end")
                && text.contains("backup")
                && !text.contains("cut the journal back to the freeze"),
            "{text}"
        );
    }

    /// A cut that keeps the freeze that a thaw of the running generation follows would end the wait
    /// for that thaw with no thaw, so it is refused, and the wait stays for the start.
    #[test]
    fn a_cut_at_a_freeze_that_a_thaw_waits_for_is_refused() {
        let (dir, manager, _live, frozen) = frozen_serving();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
        let super::super::Thaw::Unfinished { .. } = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .unwrap()
        else {
            panic!("the thaw waits for the start");
        };
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = stopped(&dir)
            .decide_cut(&example_test(), None)
            .map(drop)
            .expect_err("the cut would end the wait with no thaw");
        assert!(
            error.to_string().contains("waits to be appended"),
            "{error}"
        );
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
    }

    /// A zone with no update policy, `static-test`, made by revision 1 of its own and edited once
    /// by hand, and the revision that made it.
    fn static_zone(manager: &ConfigManager) -> u64 {
        let file = |name: &str, content: &str| Payload::CreateFile {
            path: zone_file("static-test", name),
            content: content.into(),
        };
        let records = ZONE_RECORDS.replace("example.test", "static.test");
        generation(
            manager,
            "static",
            Payload::Batch(vec![
                file("zone.toml", "name = \"static.test\"\nkind = \"primary\"\n"),
                file("records.zone", &records),
            ]),
            300,
        );
        let made = manager.generations.current().unwrap().unwrap();
        generation(
            manager,
            "static-edit",
            super::super::tests::replace(
                "zones/static-test/records.zone",
                &format!("{records}host IN A 192.0.2.85\n"),
            ),
            310,
        );
        made
    }

    /// A command that changes a file of a frozen zone is refused, whatever the file and whatever
    /// the zone: its edits wait in the configuration root for the thaw. A command that deletes the
    /// frozen zone whole is refused too, and a change of another file passes.
    #[test]
    fn a_command_that_changes_a_file_of_a_frozen_zone_is_refused() {
        let (_dir, manager, live) = serving();
        static_zone(&manager);
        let id = zone::ZoneId::new("static-test").unwrap();
        manager
            .freeze(
                &id,
                super::super::tests::id("freeze-static"),
                operator(),
                320,
            )
            .unwrap();
        let frozen = "zone static-test is frozen: edit the files in the configuration root, then \
                      tadoru zone thaw static-test";
        let records = super::super::tests::replace(
            "zones/static-test/records.zone",
            &format!(
                "{}other IN A 192.0.2.86\n",
                ZONE_RECORDS.replace("example.test", "static.test")
            ),
        );
        let text = refused_edit(&manager, "records", records);
        assert!(text.contains(frozen), "{text}");
        // The freeze comes before the check of the files: a text that does not read, and a
        // deletion that leaves the zone without its records, are refused for the freeze.
        let broken =
            super::super::tests::replace("zones/static-test/records.zone", "@ IN SOA (((\n");
        assert!(refused_edit(&manager, "broken", broken).contains(frozen));
        let records_gone = Payload::DeleteFile {
            path: zone_file("static-test", "records.zone"),
        };
        assert!(refused_edit(&manager, "gone", records_gone).contains(frozen));
        let meta = super::super::tests::replace(
            "zones/static-test/zone.toml",
            "name = \"static.test\"\nkind = \"primary\"\n# a note\n",
        );
        assert!(refused_edit(&manager, "meta", meta.clone()).contains(frozen));
        let batch = Payload::Batch(vec![note(), meta]);
        assert!(refused_edit(&manager, "batch", batch).contains(frozen));
        let delete = Payload::Batch(vec![
            Payload::DeleteFile {
                path: zone_file("static-test", "zone.toml"),
            },
            Payload::DeleteFile {
                path: zone_file("static-test", "records.zone"),
            },
        ]);
        let text = refused_edit(&manager, "delete", delete);
        assert!(text.contains("thaw it first"), "{text}");
        generation(&manager, "note", note(), 330);
        let served = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &id)
            .unwrap()
            .clone();
        assert!(served.frozen().is_some());
    }

    /// A change of a frozen zone is [`CommandError::Frozen`], a conflict with the state of the zone
    /// that its thaw ends: an edit of a file, a `Set` of `zone.toml`, a deletion of the zone and a
    /// rollback over it. A hand edit that the zone cannot take for another reason stays
    /// [`CommandError::Invalid`]. The API answers the first with a 409 and the second with a 422.
    #[test]
    fn a_change_of_a_frozen_zone_is_a_conflict_and_other_refusals_stay_invalid() {
        let (_dir, manager, _live) = serving();
        let made = static_zone(&manager);
        // A zone with an update policy takes no hand edit of its records, and is not frozen.
        let dynamic = super::super::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}other IN A 192.0.2.86\n"),
        );
        let error = manager
            .submit(super::super::tests::command("dynamic", dynamic), 315)
            .expect_err("a hand edit of a dynamic zone");
        assert!(matches!(error, CommandError::Invalid(_)), "{error}");
        let id = zone::ZoneId::new("static-test").unwrap();
        manager
            .freeze(
                &id,
                super::super::tests::id("freeze-static"),
                operator(),
                320,
            )
            .unwrap();
        let set = Payload::Set {
            path: zone_file("static-test", "zone.toml"),
            setting: String::from("enabled"),
            value: String::from("false"),
        };
        let delete = Payload::Batch(vec![
            Payload::DeleteFile {
                path: zone_file("static-test", "zone.toml"),
            },
            Payload::DeleteFile {
                path: zone_file("static-test", "records.zone"),
            },
        ]);
        let back = Payload::Rollback { to: made };
        // A key that the file cannot hold: its files do not build, and the freeze still comes
        // first.
        let unwritable = Payload::Set {
            path: zone_file("static-test", "zone.toml"),
            setting: String::from("nosuch.key"),
            value: String::from("1"),
        };
        for (name, payload) in [
            ("set", set),
            ("delete", delete),
            ("back", back),
            ("unwritable", unwritable),
        ] {
            let error = manager
                .submit(super::super::tests::command(name, payload), 330)
                .expect_err("a change of a frozen zone");
            assert!(matches!(error, CommandError::Frozen(_)), "{name}: {error}");
            assert!(error.to_string().contains("frozen"), "{name}: {error}");
        }
    }

    /// `submit_on` answers a repeat that the ledger holds before it looks at its base, records
    /// nothing where its base moved, and applies where its base runs.
    #[test]
    fn submit_on_answers_a_repeat_first_and_records_nothing_where_its_base_moved() {
        let (_dir, manager, _live) = serving();
        let base = manager.generations.current().unwrap().unwrap();
        let command = super::super::tests::command("on-base", note());
        let error = manager
            .submit_on(command.clone(), base - 1, false, 300)
            .expect_err("a base that moved");
        assert!(matches!(error, CommandError::Moved { .. }), "{error}");
        assert!(manager.control.get(&command.id).unwrap().is_none());
        assert_eq!(manager.generations.current().unwrap(), Some(base));
        let applied = manager
            .submit_on(command.clone(), base, false, 310)
            .unwrap();
        assert_eq!(applied.revision, base + 1);
        // The base is the old one now, and the repeat still gets its first answer.
        let error = manager
            .submit_on(command, base, false, 320)
            .expect_err("a repeat");
        assert!(
            matches!(&error, CommandError::AlreadyApplied(again) if again.revision == base + 1),
            "{error}"
        );
        assert_eq!(manager.generations.current().unwrap(), Some(base + 1));
    }

    /// A freeze waits until the queue of updates of its zone is empty before it takes the lock of
    /// the applier: it asks the queue again until the queue says none, and then freezes. A queue
    /// that never empties holds it back for the longest wait of an update at most, and the freeze
    /// then goes on. The queue of another zone does not hold it.
    #[test]
    fn a_freeze_waits_for_the_queue_of_its_zone() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shut = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_dir, manager, _live) = serving_with({
            let asked = Arc::clone(&asked);
            let (shut, opened) = (Arc::clone(&shut), Arc::clone(&opened));
            move |manager| {
                manager.with_updates_waiting(super::super::UpdatesWaiting {
                    waiting: Box::new(move |zone: &zone::ZoneId| {
                        if zone.as_str() != "example-test" {
                            return 1;
                        }
                        let seen = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        usize::from(seen < 3)
                    }),
                    longest: Box::new(|_: &zone::ZoneId| std::time::Duration::from_secs(30)),
                    close: Box::new({
                        let shut = Arc::clone(&shut);
                        move |_: &zone::ZoneId| {
                            shut.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }),
                    open: Box::new({
                        let opened = Arc::clone(&opened);
                        move |_: &zone::ZoneId| {
                            opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }),
                })
            }
        });
        let id = zone::ZoneId::new("example-test").unwrap();
        let started = std::time::Instant::now();
        let frozen = manager
            .freeze(
                &id,
                super::super::tests::id("freeze-waits"),
                operator(),
                300,
            )
            .unwrap();
        assert!(
            matches!(frozen, super::super::Freeze::Made(_)),
            "{frozen:?}"
        );
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 4);
        // The queue was closed for the wait and opened after it.
        assert_eq!(shut.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A second freeze answers the freeze that stands, as its journal reads. A queue that says
        // none at the first look is not asked again.
        let again = manager
            .freeze(
                &id,
                super::super::tests::id("freeze-again"),
                operator(),
                310,
            )
            .unwrap();
        assert!(
            matches!(again, super::super::Freeze::Already(_)),
            "{again:?}"
        );
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 5);
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 2);
        // A freeze that is refused at once, here of a stopped zone, closes no queue and asks none.
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(id.clone(), Arc::from("a damaged tail"));
        let error = manager
            .freeze(
                &id,
                super::super::tests::id("freeze-stopped"),
                operator(),
                320,
            )
            .expect_err("a stopped zone");
        assert!(error.to_string().contains("stopped"), "{error}");
        assert_eq!(shut.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 5);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));

        let (_dir, manager, _live) = serving_with(|manager| {
            manager.with_updates_waiting(super::super::UpdatesWaiting {
                waiting: Box::new(|_: &zone::ZoneId| 1),
                longest: Box::new(|_: &zone::ZoneId| std::time::Duration::from_millis(100)),
                close: Box::new(|_: &zone::ZoneId| {}),
                open: Box::new(|_: &zone::ZoneId| {}),
            })
        });
        let started = std::time::Instant::now();
        let frozen = manager
            .freeze(
                &id,
                super::super::tests::id("freeze-bound"),
                operator(),
                300,
            )
            .unwrap();
        assert!(
            matches!(frozen, super::super::Freeze::Made(_)),
            "{frozen:?}"
        );
        let waited = started.elapsed();
        assert!(
            waited >= std::time::Duration::from_millis(100),
            "{waited:?}"
        );
    }

    /// A keyed freeze or thaw that the manager refuses, a freeze that stands, and a thaw of a zone
    /// that is not frozen are each recorded as failed under the id, so the key never applies
    /// later. The same refusals without a key record nothing. Review found the keyed ones
    /// recording nothing.
    #[test]
    fn a_keyed_freeze_or_thaw_keeps_its_refusal() {
        let (_dir, manager, _live) = serving();
        let zone = example_test();
        let failed = |name: &str| {
            let row = manager.control.get(&id(name)).unwrap().expect("a row");
            assert_eq!(row.state, CommandState::Failed, "{name}");
            row.problem.unwrap()
        };
        let thawed = manager
            .thaw_keyed(
                &zone,
                id("thaw-k"),
                operator(),
                300,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        assert!(matches!(thawed, crate::Thaw::NotFrozen), "{thawed:?}");
        assert!(failed("thaw-k").contains("not frozen"));
        manager
            .freeze(&zone, id("freeze-1"), operator(), 310)
            .unwrap();
        let again = manager
            .freeze_keyed(&zone, id("freeze-k"), operator(), 320)
            .unwrap();
        assert!(
            matches!(again, super::super::Freeze::Already(_)),
            "{again:?}"
        );
        assert!(failed("freeze-k").contains("frozen already"));
        let plain = manager
            .freeze(&zone, id("freeze-p"), operator(), 330)
            .unwrap();
        assert!(
            matches!(plain, super::super::Freeze::Already(_)),
            "{plain:?}"
        );
        assert!(manager.control.get(&id("freeze-p")).unwrap().is_none());
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(zone.clone(), Arc::from("a damaged tail"));
        let error = manager
            .thaw_keyed(
                &zone,
                id("thaw-s"),
                operator(),
                340,
                crate::ThawSerial::AsWritten,
            )
            .expect_err("a stopped zone");
        assert!(failed("thaw-s").contains("stopped"), "{error}");
        manager
            .freeze_keyed(&zone, id("freeze-s"), operator(), 350)
            .expect_err("a stopped zone");
        assert!(failed("freeze-s").contains("stopped"));
        manager
            .freeze(&zone, id("freeze-q"), operator(), 360)
            .expect_err("a stopped zone");
        assert!(manager.control.get(&id("freeze-q")).unwrap().is_none());
    }

    /// `refuse_on` records a refused key once, where its base runs, and that command never applies
    /// later. A base that moved records nothing. A request without a key records nothing. A stale
    /// `If-Match` is the answer, and a key records it as the refusal.
    #[test]
    fn refuse_on_records_a_refused_key_once_and_it_never_applies() {
        let (_dir, manager, _live) = serving();
        let base = manager.generations.current().unwrap().unwrap();
        let rows = || manager.audit(0, 1000).unwrap().len();
        let command = super::super::tests::command("off-base", note());
        let error = manager
            .refuse_on(Some(&command), None, None, "no zone x", base - 1, 300)
            .expect_err("a base that moved");
        assert!(matches!(error, CommandError::Moved { .. }), "{error}");
        assert!(manager.control.get(&command.id).unwrap().is_none());
        manager
            .refuse_on(Some(&command), None, None, "no zone x", base, 310)
            .unwrap();
        let row = manager.control.get(&command.id).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert_eq!(row.problem.as_deref(), Some("no zone x"));
        let recorded = rows();
        let again = manager
            .refuse_on(Some(&command), None, None, "no zone x", base, 320)
            .expect_err("a repeat");
        assert!(
            matches!(again, CommandError::AlreadyFailed { .. }),
            "{again}"
        );
        for error in [
            manager.submit_on(command.clone(), base, false, 330),
            manager.submit(command.clone(), 340),
        ]
        .map(|outcome| outcome.expect_err("the refused key"))
        {
            assert!(
                matches!(error, CommandError::AlreadyFailed { .. }),
                "{error}"
            );
        }
        assert_eq!(rows(), recorded);
        assert_eq!(manager.generations.current().unwrap(), Some(base));
        manager
            .refuse_on(None, None, None, "no zone x", base, 350)
            .unwrap();
        assert_eq!(rows(), recorded);
        let stale = manager
            .refuse_on(None, None, Some(base - 1), "no zone x", base, 360)
            .expect_err("a stale If-Match");
        assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
        assert_eq!(rows(), recorded);
        let keyed = super::super::tests::command("off-stale", note());
        let stale = manager
            .refuse_on(Some(&keyed), None, Some(base - 1), "no zone x", base, 370)
            .expect_err("a stale If-Match with a key");
        assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
        let row = manager.control.get(&keyed.id).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert_eq!(manager.generations.current().unwrap(), Some(base));
    }

    /// A creation of a file that the configuration holds is [`CommandError::Exists`], and a
    /// deletion of one that it does not hold is [`CommandError::Missing`], so a route that makes or
    /// deletes a whole zone answers them as a zone that exists or that is not there.
    #[test]
    fn a_file_that_exists_or_is_missing_is_a_typed_refusal() {
        let (_dir, manager, _live) = serving();
        let exists = Payload::CreateFile {
            path: zone_file("example-test", "zone.toml"),
            content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
        };
        let error = manager
            .submit(super::super::tests::command("exists", exists), 300)
            .expect_err("the file exists");
        assert!(matches!(error, CommandError::Exists(_)), "{error}");
        let missing = Payload::DeleteFile {
            path: zone_file("nothing-here", "zone.toml"),
        };
        let error = manager
            .submit(super::super::tests::command("missing", missing), 310)
            .expect_err("the file is missing");
        assert!(matches!(error, CommandError::Missing(_)), "{error}");
    }

    /// A rollback that changes the files of a frozen zone is refused, because the projection leaves
    /// them alone and the zone would serve files that its directory does not show. A rollback that
    /// leaves them passes.
    #[test]
    fn a_rollback_past_an_edit_of_a_frozen_zone_is_refused() {
        let (_dir, manager, _live) = serving();
        let made = static_zone(&manager);
        generation(&manager, "note", note(), 315);
        let edited = manager.generations.current().unwrap().unwrap();
        let id = zone::ZoneId::new("static-test").unwrap();
        manager
            .freeze(
                &id,
                super::super::tests::id("freeze-static"),
                operator(),
                320,
            )
            .unwrap();
        let text = refused_edit(&manager, "back", Payload::Rollback { to: made });
        assert!(
            text.contains("zone static-test is frozen, and this rollback changes its files"),
            "{text}"
        );
        generation(
            &manager,
            "back-note",
            Payload::Rollback { to: edited - 1 },
            330,
        );

        // A record of the running revision that names another revision proves nothing about the
        // files that run, so a rollback over a frozen zone is refused.
        let running = manager.generations.current().unwrap().unwrap();
        let mut broken = manager.recorded_generation(running).unwrap().unwrap();
        broken.revision = 99;
        manager
            .control
            .stage(
                &super::super::tests::id("back-note"),
                &broken.to_bytes().unwrap(),
            )
            .unwrap();
        let error = manager
            .submit(
                super::super::tests::command("blind", Payload::Rollback { to: made }),
                400,
            )
            .expect_err("a blind rollback over a frozen zone");
        assert!(error.to_string().contains("nothing proves"), "{error}");
        assert!(matches!(error, CommandError::Frozen(_)), "{error}");

        // A record whose bytes do not read at all proves nothing either, and the freeze comes
        // first rather than the error of the record.
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (
                    b"not a generation".to_vec(),
                    i64::try_from(running).unwrap(),
                ),
            )
            .unwrap();
        let error = manager
            .submit(
                super::super::tests::command("blind-bytes", Payload::Rollback { to: made }),
                410,
            )
            .expect_err("a rollback over a frozen zone with a record that does not read");
        assert!(matches!(error, CommandError::Frozen(_)), "{error}");
    }

    /// Before a replay, a journal that does not read says nothing of a freeze, so a command that
    /// changes a file of its zone is refused with the reason.
    #[test]
    fn a_journal_that_does_not_say_whether_its_zone_is_frozen_refuses_an_edit() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        drop(manager);
        std::fs::write(journal(&dir), b"not a journal").unwrap();
        let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
        let policy = ZONE_META.replace("types = [\"*\"]", "types = [\"A\"]");
        let text = refused_edit(
            &manager,
            "policy",
            super::super::tests::replace("zones/example-test/zone.toml", &policy),
        );
        assert!(
            text.contains("does not say whether the zone is frozen"),
            "{text}"
        );
    }

    /// The record of the running revision of `manager`, staged again under the command `name` as
    /// revision 99, so it names another revision and says nothing of the files that run.
    fn blind_record(manager: &ConfigManager, name: &str) {
        let running = manager.generations.current().unwrap().unwrap();
        let mut broken = manager.recorded_generation(running).unwrap().unwrap();
        broken.revision = 99;
        manager
            .control
            .stage(&super::super::tests::id(name), &broken.to_bytes().unwrap())
            .unwrap();
    }

    /// With no record of the running revision, a rollback is refused where the directory of the
    /// running generation does not list, because a frozen zone can be among its zones, here one
    /// that the target revision lacks.
    #[cfg(unix)]
    #[test]
    fn a_blind_rollback_is_refused_where_the_running_zones_do_not_list() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, manager, _live) = serving();
        generation(&manager, "note", note(), 150);
        let before = manager.generations.current().unwrap().unwrap();
        static_zone(&manager);
        let id = zone::ZoneId::new("static-test").unwrap();
        manager
            .freeze(
                &id,
                super::super::tests::id("freeze-static"),
                operator(),
                320,
            )
            .unwrap();
        blind_record(&manager, "static-edit");
        let running = manager.generations.current().unwrap().unwrap();
        let zones = manager
            .generations
            .directory(running)
            .join(crate::zones::DIR);
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&zones, mode(0o000)).unwrap();
        // A user that the mode does not stop, such as root, cannot run this test.
        if std::fs::read_dir(&zones).is_ok() {
            std::fs::set_permissions(&zones, mode(0o755)).unwrap();
            return;
        }
        let result = manager.submit(
            super::super::tests::command("blind", Payload::Rollback { to: before }),
            400,
        );
        std::fs::set_permissions(&zones, mode(0o755)).unwrap();
        let error = result.expect_err("nothing proves the rollback leaves the frozen zone");
        assert!(error.to_string().contains("does not list"), "{error}");
    }

    /// With no record of the running revision, a rollback counts only the zones of the running and
    /// the target generation. A frozen journal of a zone that neither holds refuses nothing.
    #[test]
    fn a_blind_rollback_passes_a_frozen_journal_of_no_zone_that_runs() {
        let (_dir, manager, _live) = serving();
        generation(&manager, "note", note(), 150);
        let before = manager.generations.current().unwrap().unwrap();
        static_zone(&manager);
        let id = zone::ZoneId::new("static-test").unwrap();
        manager
            .freeze(
                &id,
                super::super::tests::id("freeze-static"),
                operator(),
                320,
            )
            .unwrap();
        // The frozen zone goes, by a path that the check would refuse, and its journal stays.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                generation(
                    &manager,
                    "gone",
                    Payload::Batch(vec![
                        Payload::DeleteFile {
                            path: zone_file("static-test", "zone.toml"),
                        },
                        Payload::DeleteFile {
                            path: zone_file("static-test", "records.zone"),
                        },
                    ]),
                    330,
                );
            });
        });
        blind_record(&manager, "gone");
        // A fresh process, which reads each journal itself, as the command line does.
        let dir = _dir;
        drop(manager);
        let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
        assert!(matches!(
            manager.files_held(&id),
            super::super::Held::Frozen(_)
        ));
        generation(&manager, "blind", Payload::Rollback { to: before }, 400);
    }

    /// A path that leaves the directory of a zone, such as `zones/<id>/..`, names no file of the
    /// zone, so the check reads no journal for it, and the check of the files refuses the path.
    #[test]
    fn a_path_out_of_a_zone_reads_no_journal() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        drop(manager);
        // A fresh process, which reads a journal for each zone that a command edits.
        let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
        let revision = manager.generations.current().unwrap();
        let files = manager.files_of(revision.unwrap()).unwrap();
        let reads = crate::command::JOURNAL_READS.with(std::cell::Cell::get);
        let escape = super::super::tests::replace("zones/example-test/..", "x\n");
        manager.check_frozen(&escape, revision, &files).unwrap();
        assert_eq!(
            crate::command::JOURNAL_READS.with(std::cell::Cell::get),
            reads
        );
        // The same check of a file of the zone reads its journal.
        let edit = super::super::tests::replace("zones/example-test/records.zone", "x\n");
        manager.check_frozen(&edit, revision, &files).unwrap();
        assert_eq!(
            crate::command::JOURNAL_READS.with(std::cell::Cell::get),
            reads + 1
        );
        // The command is refused for its path.
        let error = manager
            .submit(super::super::tests::command("escape", escape), 300)
            .expect_err("the path is refused");
        assert!(!error.to_string().contains("frozen"), "{error}");
    }

    /// How a restore takes each frozen journal: a zone that the running revision holds, whose
    /// journal reads whole, is held; a damaged frame after the freeze, a thaw that waits, and a
    /// zone that the running revision does not hold are not.
    #[test]
    fn a_restore_holds_only_a_frozen_zone_that_a_thaw_takes() {
        use crate::journal::FrozenAtRestore;
        let (dir, manager, _live, frozen) = frozen_serving();
        assert_eq!(
            manager.frozen_at_restore().unwrap(),
            [(example_test(), FrozenAtRestore::Held(frozen))]
        );
        drop(manager);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let mut damaged = bytes.clone();
        damaged.extend_from_slice(&[0xff; 64]);
        std::fs::write(journal(&dir), &damaged).unwrap();
        assert_eq!(
            stopped(&dir).frozen_at_restore().unwrap(),
            [(example_test(), FrozenAtRestore::Damaged(frozen))]
        );
        std::fs::write(journal(&dir), &bytes).unwrap();

        // A thaw whose append failed waits for the start.
        let (dir, manager, _live, frozen) = frozen_serving();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        drop(manager);
        assert_eq!(
            stopped(&dir).frozen_at_restore().unwrap(),
            [(example_test(), FrozenAtRestore::Waiting(frozen))]
        );

        // A frozen zone that a generation deleted, by a path that the check refuses, leaves an
        // orphan journal.
        let (_dir, manager, _live, frozen) = frozen_serving();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                generation(
                    &manager,
                    "gone",
                    Payload::Batch(vec![
                        Payload::DeleteFile {
                            path: zone_file("example-test", "zone.toml"),
                        },
                        Payload::DeleteFile {
                            path: zone_file("example-test", "records.zone"),
                        },
                    ]),
                    450,
                );
            });
        });
        assert_eq!(
            manager.frozen_at_restore().unwrap(),
            [(example_test(), FrozenAtRestore::Orphan(frozen))]
        );
    }

    /// A thaw of a zone that cannot take one changes nothing: a zone that is not frozen is the
    /// answer [`crate::Thaw::NotFrozen`], and records no command. An edit that does not read,
    /// which names its line, an edit that turns the zone off, a directory with no `records.zone`,
    /// and an id that the ledger holds already are refused before anything is written.
    #[test]
    fn a_thaw_of_a_zone_that_cannot_take_one_is_refused() {
        let (_dir, manager, _live) = serving();
        let thawed = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                300,
                crate::ThawSerial::AsWritten,
            )
            .expect("an answer");
        assert!(matches!(thawed, crate::Thaw::NotFrozen), "{thawed:?}");
        assert!(manager.command_of(&id("thaw-1")).unwrap().is_none());

        let cases: [(&str, &str, &str); 3] = [
            (
                "records.zone",
                "@ IN SOA not a record at all\n",
                "records.zone",
            ),
            (
                "zone.toml",
                "enabled = false\nname = \"example.test\"\n",
                "turns the zone off",
            ),
            ("records.zone", "", "no records.zone"),
        ];
        for (file, text, says) in cases {
            let (dir, manager, live, frozen) = frozen_serving();
            let path = dir.path().join("config/zones/example-test").join(file);
            match text {
                "" => std::fs::remove_file(&path).unwrap(),
                text => std::fs::write(&path, text).unwrap(),
            }
            let revision = manager.generations.current().unwrap();
            let error = manager
                .thaw(
                    &example_test(),
                    id("thaw-1"),
                    operator(),
                    400,
                    crate::ThawSerial::AsWritten,
                )
                .expect_err(says);
            assert!(error.to_string().contains(says), "{says}: {error}");
            assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
            assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
        }
        let (dir, manager, _live, frozen) = frozen_serving();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        let error = manager
            .thaw(
                &example_test(),
                id("freeze-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .expect_err("a repeated id");
        assert!(error.to_string().contains("recorded before"), "{error}");

        // What the freeze refuses, the thaw refuses: a zone held stopped, a zone whose last update
        // did not settle, and an unfinished command that a start settles first.
        let refuses = |manager: &ConfigManager, says: &str| {
            let error = manager
                .thaw(
                    &example_test(),
                    id("thaw-9"),
                    operator(),
                    400,
                    crate::ThawSerial::AsWritten,
                )
                .expect_err(says);
            assert!(error.to_string().contains(says), "{says}: {error}");
        };
        let (_dir, manager, _live, _frozen) = frozen_serving();
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        refuses(&manager, "is stopped");
        let (_dir, manager, _live, _frozen) = frozen_serving();
        manager.set_head(
            &example_test(),
            Head::Unsettled {
                known: JournalPlace {
                    journal: [1; 16],
                    sequence: 0,
                },
            },
        );
        refuses(&manager, "did not settle");
        let (_dir, manager, _live, _frozen) = frozen_serving();
        manager
            .control
            .record_without_revision(
                &id("waiting"),
                &operator(),
                "an update",
                &["example-test"],
                390,
            )
            .unwrap();
        refuses(&manager, "a start settles it first");
    }

    /// A thaw whose transaction cannot be appended after the flip is committed all the same: the
    /// zone is stopped with the reason, and every later generation of this process is refused
    /// until a restart, which says so.
    #[test]
    fn a_thaw_that_cannot_be_appended_stops_the_zone_and_holds_back_generations() {
        let (dir, manager, live, frozen) = frozen_serving();
        super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
        let applied = manager
            .submit(
                thaw_command(
                    "thaw-1",
                    records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
                    thaw_of(frozen, frozen.serial + 1),
                ),
                400,
            )
            .unwrap();
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(applied.revision)
        );
        let reason = example_served(&live).stopped().unwrap().to_string();
        assert!(reason.contains("the next start appends it"), "{reason}");
        assert_eq!(
            journal_of(&dir).last().unwrap().kind,
            zone::journal::Kind::Freeze
        );
        let refused = manager
            .submit(
                Command {
                    id: id("later"),
                    origin: operator(),
                    revision: None,
                    payload: note(),
                },
                500,
            )
            .expect_err("no generation after it");
        assert!(
            refused.to_string().contains("Restart the server"),
            "{refused}"
        );
    }

    /// A thaw takes a new apex with the records of the new name, because a frozen zone holds no
    /// transaction past its base: the zone answers for the new name at the thaw.
    #[test]
    fn a_thaw_takes_a_new_apex_with_its_records() {
        let (dir, manager, live, frozen) = frozen_serving();
        let zone_dir = dir.path().join("config/zones/example-test");
        std::fs::write(
            zone_dir.join("zone.toml"),
            "name = \"other.test\"\nkind = \"primary\"\n",
        )
        .unwrap();
        std::fs::write(
            zone_dir.join("records.zone"),
            format!(
                "$TTL 300\n\
                 @  IN SOA ns.other.test. admin.other.test. ( {} 3600 600 604800 300 )\n\
                 @  IN NS  ns.other.test.\n\
                 ns IN A   192.0.2.1\n",
                frozen.serial + 1
            ),
        )
        .unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        let served = example_served(&live);
        assert_eq!(served.apex().to_string(), "other.test.");
        assert_eq!(served.frozen(), None);
    }

    /// A static zone with an `$INCLUDE` freezes and thaws: an unrelated command during the freeze
    /// passes, the thaw serves the edited include, and the zone stays static.
    #[test]
    fn a_static_zone_with_an_include_freezes_and_thaws() {
        let (dir, manager, live) = serving();
        let file = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
            content: content.into(),
        };
        let records = |serial: u32| {
            format!(
                "$TTL 300\n\
                 @  IN SOA ns.inc.test. admin.inc.test. ( {serial} 3600 600 604800 300 )\n\
                 @  IN NS  ns.inc.test.\n\
                 $INCLUDE extra.zone\n"
            )
        };
        generation(
            &manager,
            "add-inc",
            Payload::Batch(vec![
                file("zone.toml", "name = \"inc.test\"\nkind = \"primary\"\n"),
                file("records.zone", &records(1)),
                file("extra.zone", "ns IN A 192.0.2.1\n"),
            ]),
            150,
        );
        let inc = zone::ZoneId::new("inc-test").unwrap();
        manager
            .freeze(&inc, id("freeze-inc"), operator(), 200)
            .unwrap();
        generation(&manager, "note", note(), 210);
        let root = dir.path().join("config/zones/inc-test");
        std::fs::write(root.join("records.zone"), records(2)).unwrap();
        std::fs::write(
            root.join("extra.zone"),
            "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
        )
        .unwrap();
        manager
            .thaw(
                &inc,
                id("thaw-inc"),
                operator(),
                300,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        let served = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &inc)
            .unwrap()
            .clone();
        let added = dns_proto::Name::from_text("added.inc.test").unwrap();
        assert!(served.holds().any(|record| record.name == added));
        assert!(served.policy().is_none(), "still static");
        assert_eq!(served.frozen(), None);
    }

    /// Each mark rebuilds one state. Freeze, edit, thaw, update and checkpoint, then roll back:
    /// to the generation of the freeze, the zone holds the records before the edit, and to the
    /// generation of the thaw, the records after it.
    #[test]
    fn each_mark_rebuilds_one_state() {
        let (dir, manager, live, frozen) = frozen_serving();
        let at_freeze = manager.generations.current().unwrap().unwrap();
        std::fs::write(
            root_records(&dir),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        let super::super::Thaw::Made(thawed) = manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                operator(),
                400,
                crate::ThawSerial::AsWritten,
            )
            .unwrap()
        else {
            panic!("the thaw is made");
        };
        let thawed = thawed.revision;
        manager
            .submit_update(command("u-after", add("after", 7)), 410)
            .unwrap();
        assert!(matches!(
            manager.checkpoint(&example_test(), 420).unwrap(),
            super::super::Checkpointed::Made(_)
        ));
        generation(
            &manager,
            "back-to-freeze",
            Payload::Rollback { to: at_freeze },
            500,
        );
        assert!(!holds_new(&live), "the records before the edit");
        generation(
            &manager,
            "back-to-thaw",
            Payload::Rollback { to: thawed },
            510,
        );
        assert!(holds_new(&live), "the records after the edit");
    }

    /// The manager of `dir` opened again as a start opens it: recovered, with what the recovery
    /// did, then replayed and published.
    fn started(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>, super::super::Recovered) {
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        let recovered = manager.recover(190).unwrap();
        replay_start(&manager, &live);
        (manager, live, recovered)
    }

    /// A thaw whose generation is active and whose append failed, so its journal ends in its
    /// freeze, as a crash between the flip and the append leaves it.
    pub(in crate::command) fn thaw_not_appended() -> (tempfile::TempDir, zone::journal::Frozen) {
        let (dir, manager, _live, frozen) = frozen_serving();
        super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
        manager
            .submit(
                thaw_command(
                    "thaw-1",
                    records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
                    thaw_of(frozen, frozen.serial + 1),
                ),
                400,
            )
            .unwrap();
        assert_eq!(
            journal_of(&dir).last().unwrap().kind,
            zone::journal::Kind::Freeze
        );
        (dir, frozen)
    }

    /// The hold of a thaw that waits is read from the running generation and the journal, not from
    /// the memory of the process that made it. A manager opened again without its recovery, as the
    /// command line opens one, and a manager whose recovery could not append the thaw, refuse every
    /// change of the configuration, and a freeze and a thaw of the zone, so the record that holds
    /// the thaw stays the one that runs. A start that appends it lets them through, and the zone
    /// serves thawed.
    #[test]
    fn a_thaw_that_waits_holds_back_every_change_in_every_process() {
        let (dir, _frozen) = thaw_not_appended();
        let held_back = |manager: &ConfigManager, now: i64| {
            let error = manager
                .submit(super::super::tests::command("later", note()), now)
                .expect_err("a thaw waits");
            assert!(error.to_string().contains("waits for the start"), "{error}");
        };
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        held_back(&manager, 500);
        let error = manager
            .freeze(&example_test(), id("freeze-2"), operator(), 510)
            .expect_err("a thaw waits");
        assert!(error.to_string().contains("waits for the start"), "{error}");
        let error = manager
            .thaw(
                &example_test(),
                id("thaw-2"),
                operator(),
                520,
                crate::ThawSerial::AsWritten,
            )
            .expect_err("a thaw waits");
        assert!(error.to_string().contains("waits for the start"), "{error}");
        drop(manager);

        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        super::super::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
        assert!(manager.recover(530).unwrap().thawed.is_empty());
        held_back(&manager, 540);
        drop(manager);

        let (manager, live, recovered) = started(&dir);
        assert_eq!(recovered.thawed, [example_test()]);
        assert!(holds_new(&live));
        manager
            .submit(super::super::tests::command("later", note()), 600)
            .expect("the thaw is in the journal");
    }

    /// A cut of the zone that keeps the thaw holds it under the id of the cut, which the ledger
    /// links to the journal of the thaw: the wait ends, and a change of the configuration goes
    /// through.
    #[test]
    fn a_cut_that_keeps_the_thaw_ends_the_wait() {
        let (dir, frozen) = thaw_not_appended();
        let (manager, _live, recovered) = started(&dir);
        assert_eq!(recovered.thawed, [example_test()]);
        drop(manager);
        let mut damaged = std::fs::read(journal(&dir)).unwrap();
        let mut frame = Vec::new();
        Transaction::freeze(frozen.sequence + 2, 1, 1, [7; 16])
            .write(&mut frame)
            .unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0xff;
        damaged.extend_from_slice(&frame);
        std::fs::write(journal(&dir), &damaged).unwrap();
        assert!(matches!(
            cut_at(&dir, Some(frozen.sequence + 1), "cut-1", 5),
            CutDecision::Cut(_)
        ));
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert_eq!(
            reading.transactions.last().unwrap().0,
            thaw_of(frozen, frozen.serial + 1).transaction(),
            "the cut keeps the thaw"
        );
        let manager = stopped(&dir);
        assert_eq!(manager.waiting_thaw().unwrap(), None);
        manager
            .submit(super::super::tests::command("later", note()), 600)
            .expect("the wait ends");
    }

    /// A journal put in place of the journal of a thaw that waits, which the ledger does not link,
    /// keeps the wait: no start appends the thaw to it. A remake of the zone makes a journal that
    /// the ledger records, and it takes the frozen journal, because the running generation thaws
    /// the zone: the wait ends, and a change of the configuration goes through.
    #[test]
    fn a_remake_of_a_swapped_journal_ends_the_wait() {
        let (dir, _frozen) = thaw_not_appended();
        super::super::thaw::replace_journal_for_a_test(&journal(&dir));
        let (manager, live, recovered) = started(&dir);
        assert!(recovered.thawed.is_empty());
        assert!(example_served(&live).stopped().is_some());
        let error = manager
            .submit(super::super::tests::command("later", note()), 500)
            .expect_err("a swap alone keeps the wait");
        assert!(error.to_string().contains("waits for the start"), "{error}");
        drop(manager);

        let manager = stopped(&dir);
        let RemakeDecision::Remake(remake) = manager.decide_remake(&example_test()).unwrap() else {
            panic!("a remake is decided");
        };
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let command = state::JournalCommand {
            id: &id("remake-1"),
            origin: &origin,
            summary: "zone journal remake example-test",
            now: 550,
        };
        manager.make_remake(remake, &command).unwrap();
        assert_eq!(manager.waiting_thaw().unwrap(), None);
        manager
            .submit(super::super::tests::command("later", note()), 600)
            .expect("the remake ends the wait");
    }

    /// The journal of `dir` written again with the id `id` and the replacement `replacement` in its
    /// header, and the same transactions, with `serial` as the serial of its last freeze where
    /// given.
    fn rewrite_journal(
        dir: &tempfile::TempDir,
        id: [u8; 16],
        replacement: Option<zone::journal::Replacement>,
        serial: Option<u32>,
    ) {
        let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
        let mut out = Vec::new();
        Header {
            id: zone::journal::JournalId::new(id),
            replacement,
            ..reading.header
        }
        .write(&mut out);
        let last = reading.transactions.len() - 1;
        for (at, (transaction, _)) in reading.transactions.iter().enumerate() {
            let mut transaction = transaction.clone();
            if at == last
                && let Some(serial) = serial
            {
                transaction.serial_before = serial;
                transaction.serial_after = serial;
            }
            transaction.write(&mut out).unwrap();
        }
        std::fs::write(journal(dir), out).unwrap();
    }

    /// A journal whose header alone claims to be a cut of the journal of the thaw, which the ledger
    /// does not record, keeps the wait: only a path that the ledger records ends it.
    #[test]
    fn a_link_that_only_the_header_claims_keeps_the_wait() {
        let (dir, frozen) = thaw_not_appended();
        let origin = zone::journal::read(&std::fs::read(journal(&dir)).unwrap())
            .unwrap()
            .header
            .id;
        rewrite_journal(
            &dir,
            [0x66; 16],
            Some(zone::journal::Replacement::Cut {
                at: frozen.sequence,
                from: origin,
            }),
            None,
        );
        let manager = stopped(&dir);
        assert!(manager.waiting_thaw().unwrap().is_some());
        let error = manager
            .submit(super::super::tests::command("later", note()), 600)
            .expect_err("a header alone keeps the wait");
        assert!(error.to_string().contains("waits for the start"), "{error}");
    }

    /// A journal of the zone that the ledger records as a cut since the thaw, and that a later
    /// recorded journal replaces, is no current journal: put back in place, it keeps the wait.
    #[test]
    fn a_replaced_journal_put_back_keeps_the_wait() {
        let (dir, frozen) = thaw_not_appended();
        let manager = stopped(&dir);
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        let origin = reading.header.id.octets();
        let revision = manager.generations.current().unwrap().unwrap();
        let (cut, later) = ([0x77; 16], [0x78; 16]);
        manager
            .control
            .record_replacement(
                cut,
                "example-test",
                reading.header.base,
                reading.header.base_checksum,
                revision,
                state::Replacement::Cut {
                    from: origin,
                    at: frozen.sequence,
                },
            )
            .unwrap();
        rewrite_journal(
            &dir,
            cut,
            Some(zone::journal::Replacement::Cut {
                at: frozen.sequence,
                from: reading.header.id,
            }),
            None,
        );
        assert!(
            manager.waiting_thaw().unwrap().is_none(),
            "the cut ends the wait"
        );
        manager
            .control
            .record_replacement(
                later,
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Remake { from: Some(cut) },
            )
            .unwrap();
        assert!(
            manager.waiting_thaw().unwrap().is_some(),
            "the cut put back is no current journal"
        );
    }

    /// A remake of a journal that ends in another freeze than the one that the waiting thaw
    /// follows is refused: it would drop a freeze that no thaw follows.
    #[test]
    fn a_remake_of_a_journal_that_ends_in_another_freeze_is_refused() {
        let (dir, frozen) = thaw_not_appended();
        rewrite_journal(&dir, [0x55; 16], None, Some(frozen.serial + 3));
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let error = stopped(&dir)
            .decide_remake(&example_test())
            .map(drop)
            .expect_err("another freeze takes no remake");
        assert!(error.to_string().contains("freeze"), "{error}");
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
    }

    /// The start finishes a thaw whose generation is active and whose transaction is missing: it
    /// appends the thaw before the replay, and the zone serves thawed. A start after that finds the
    /// thaw in the journal and leaves it.
    #[test]
    fn the_start_appends_a_thaw_that_its_journal_lacks() {
        let (dir, frozen) = thaw_not_appended();
        let (manager, live, recovered) = started(&dir);
        assert_eq!(recovered.thawed, [example_test()]);
        assert_eq!(
            *journal_of(&dir).last().unwrap(),
            thaw_of(frozen, frozen.serial + 1).transaction()
        );
        let served = example_served(&live);
        assert!(served.stopped().is_none() && served.frozen().is_none());
        assert!(holds_new(&live));
        manager
            .submit_update(command("u-after", add("after", 7)), 500)
            .expect("a thawed zone takes an update");
        drop(manager);
        let (_manager, _live, recovered) = started(&dir);
        assert!(recovered.thawed.is_empty());
    }

    /// A torn frame after the freeze is the torn append of the thaw: the start cuts it, then
    /// appends the thaw.
    #[test]
    fn the_start_cuts_a_torn_thaw_and_appends_it() {
        let (dir, frozen) = thaw_not_appended();
        let mut frame = Vec::new();
        thaw_of(frozen, frozen.serial + 1)
            .transaction()
            .write(&mut frame)
            .unwrap();
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        bytes.extend_from_slice(&frame[..frame.len() / 2]);
        std::fs::write(journal(&dir), bytes).unwrap();
        let (_manager, live, recovered) = started(&dir);
        assert_eq!(recovered.thawed, [example_test()]);
        assert!(holds_new(&live));
        assert!(example_served(&live).stopped().is_none());
    }

    /// A journal that does not wait for the thaw of the generation is left to the replay, which
    /// stops the zone: one that ends in another thaw of the freeze, and one past whose freeze the
    /// ledger knows a transaction.
    #[test]
    fn the_start_leaves_a_journal_that_does_not_wait_for_the_thaw() {
        let (dir, frozen) = thaw_not_appended();
        let other = crate::generation::ThawRecord {
            time: 1,
            ..thaw_of(frozen, frozen.serial + 1)
        };
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        append_marks(&dir, &manager, &[other.transaction()]);
        drop(manager);
        let (_manager, live, recovered) = started(&dir);
        assert!(recovered.thawed.is_empty());
        assert!(example_served(&live).stopped().is_some());

        // A journal past whose freeze the ledger knows a transaction lost it, and takes no thaw.
        let (dir, frozen) = thaw_not_appended();
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        manager
            .control
            .record_highest(state::JournalPlace {
                journal: reading.header.id.octets(),
                sequence: frozen.sequence + 1,
            })
            .unwrap();
        drop(manager);
        let (_manager, live, recovered) = started(&dir);
        assert!(recovered.thawed.is_empty());
        assert!(example_served(&live).stopped().is_some());
    }

    /// A crash after the stage of the generation of a thaw and before its flip: the start activates
    /// the staged generation, then appends the thaw, and the zone serves thawed. A crash before the
    /// stage leaves the zone frozen.
    #[test]
    fn the_start_finishes_a_staged_thaw() {
        let (dir, manager, _live, frozen) = frozen_serving();
        // Before the stage: nothing but the edit in the config root.
        std::fs::write(
            dir.path().join("config/zones/example-test/records.zone"),
            records_at(frozen.serial + 1, "new IN A 192.0.2.9\n"),
        )
        .unwrap();
        drop(manager);
        let (manager, live, recovered) = started(&dir);
        assert!(recovered.thawed.is_empty());
        assert_eq!(example_served(&live).frozen(), Some(frozen));

        // Staged, recorded as staged, and the pointer not moved.
        let thaw = thaw_of(frozen, frozen.serial + 1);
        let current = manager.generations.current().unwrap().unwrap();
        let mut files = manager.current_files(Some(current)).unwrap();
        files.insert(
            std::path::PathBuf::from("zones/example-test/records.zone"),
            (
                records_at(frozen.serial + 1, "new IN A 192.0.2.9\n").into_bytes(),
                crate::generation::Scope::Shared,
            ),
        );
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        let mark = thaw.mark(reading.header.id.octets()).unwrap();
        let mut marks = marks_of(&manager, current);
        marks.unmarked.retain(|zone| zone != "example-test");
        marks.zones.retain(|marks| marks.zone != "example-test");
        marks.zones.push(crate::generation::ZoneMarks {
            zone: "example-test".into(),
            base: mark,
            head: mark,
        });
        marks.thaws = vec![thaw.clone()];
        let state::Outcome::Recorded(revision) = manager
            .control
            .record(&id("thaw-staged"), &operator(), "thaw", 450)
            .unwrap()
        else {
            panic!("recorded");
        };
        let staged = manager
            .generations
            .stage_with_marks(revision, Some(current), &files, Vec::new(), marks)
            .unwrap();
        let generation = staged.generation().clone();
        drop(staged);
        manager
            .control
            .stage(&id("thaw-staged"), &generation.to_bytes().unwrap())
            .unwrap();
        drop(manager);
        let (manager, live, recovered) = started(&dir);
        assert_eq!(recovered.finished, [id("thaw-staged")]);
        assert_eq!(recovered.thawed, [example_test()]);
        assert_eq!(manager.generations.current().unwrap(), Some(revision));
        assert!(holds_new(&live));
        assert_eq!(example_served(&live).frozen(), None);
    }

    /// A freeze after updates checkpoints the zone, so its files hold the updates, then appends a
    /// freeze at the serial of the zone and publishes the zone frozen. A start reads it frozen.
    #[test]
    fn a_freeze_checkpoints_appends_and_publishes() {
        let (dir, manager, live) = serving();
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        let serial = last_serial(&dir);
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        assert_eq!(
            frozen,
            zone::journal::Frozen {
                sequence: 4,
                serial,
                since: 300
            }
        );
        let (marks, _) = running_record(&manager);
        let marks = marks
            .iter()
            .find(|marks| marks.zone == "example-test")
            .unwrap();
        assert_eq!(
            (marks.base.sequence, marks.head.sequence),
            (3, 3),
            "the checkpoint holds the updates"
        );
        let last = journal_of(&dir).pop().unwrap();
        assert_eq!(last, Transaction::freeze(4, serial, 300, last.command));
        assert_eq!(example_served(&live).frozen(), Some(frozen));
        assert!(serves(&live, "h2"));
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(example_served(&live).frozen(), Some(frozen));
        assert!(serves(&live, "h2"));
    }

    /// A static zone, with no journal, needs no checkpoint and gets none: its freeze makes the
    /// first journal of the zone, which holds the freeze alone. A second freeze answers the first,
    /// and writes nothing.
    #[test]
    fn a_freeze_of_a_static_zone_makes_its_journal_and_a_second_answers_the_first() {
        let (dir, manager, _live) = serving();
        let revision = manager.generations.current().unwrap();
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        assert_eq!(
            manager.generations.current().unwrap(),
            revision,
            "no checkpoint"
        );
        let transactions = journal_of(&dir);
        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].kind, Kind::Freeze);
        assert_eq!(frozen.serial, 1, "the serial of the file");
        let bytes = std::fs::read(journal(&dir)).unwrap();
        assert_eq!(
            manager
                .freeze(&example_test(), id("freeze-2"), operator(), 310)
                .unwrap(),
            super::super::Freeze::Already(frozen)
        );
        assert_eq!(
            std::fs::read(journal(&dir)).unwrap(),
            bytes,
            "nothing written"
        );
    }

    /// A freeze is refused, before it writes anything, where this process holds the zone stopped,
    /// where its last update did not settle, where the revision holds no such zone, and where its
    /// configuration turns it off. Each refusal says why, and leaves no row and no journal.
    #[test]
    fn a_freeze_of_a_zone_that_cannot_take_one_is_refused() {
        let refused =
            |manager: &ConfigManager, dir: &tempfile::TempDir, zone: &zone::ZoneId, why: &str| {
                let error = manager
                    .freeze(zone, id("freeze"), operator(), 300)
                    .expect_err("the freeze is refused");
                assert!(error.to_string().contains("takes no freeze"), "{error}");
                assert!(error.to_string().contains(why), "{error}");
                assert!(
                    manager.control.get(&id("freeze")).unwrap().is_none(),
                    "no row"
                );
                let journal = dir
                    .path()
                    .join("state")
                    .join(crate::zones::DIR)
                    .join(zone.as_str())
                    .join(FILE);
                assert!(!journal.exists(), "no journal written");
            };
        let (dir, manager, _live) = serving();
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        refused(&manager, &dir, &example_test(), "stopped");

        let (dir, manager, _live) = serving();
        manager.set_head(
            &example_test(),
            Head::Unsettled {
                known: JournalPlace {
                    journal: [1; 16],
                    sequence: 0,
                },
            },
        );
        refused(&manager, &dir, &example_test(), "did not settle");

        let (dir, manager, _live) = serving();
        refused(
            &manager,
            &dir,
            &zone::ZoneId::new("other-test").unwrap(),
            "holds no such zone",
        );

        let (dir, manager, _live) = serving();
        generation(
            &manager,
            "off",
            super::super::tests::replace(
                "zones/example-test/zone.toml",
                &format!("enabled = false\n{ZONE_META}"),
            ),
            150,
        );
        refused(&manager, &dir, &example_test(), "turns it off");

        // An unfinished command of a revision, and an unfinished update of the zone, which a start
        // settles first.
        let (dir, manager, _live) = serving();
        manager
            .control
            .record(&id("staged"), &ChangeOrigin::Filesystem, "an edit", 290)
            .unwrap();
        refused(&manager, &dir, &example_test(), "a start settles it first");
        let (dir, manager, _live) = serving();
        manager
            .control
            .record_without_revision(
                &id("waiting"),
                &operator(),
                "an update",
                &["example-test"],
                290,
            )
            .unwrap();
        refused(&manager, &dir, &example_test(), "a start settles it first");
        // A row from before the ledger named the zones of a command names none, and waits for
        // every zone (ADR-079).
        let (dir, manager, _live) = serving();
        manager
            .control
            .record_without_revision(&id("old"), &operator(), "an update", &["other-test"], 290)
            .unwrap();
        manager
            .control
            .lock_for_tests()
            .execute("DELETE FROM command_zones", [])
            .unwrap();
        refused(&manager, &dir, &example_test(), "a start settles it first");
    }

    /// A freeze where the live snapshot serves another revision than the one running is refused:
    /// a start or a generation settles the two first.
    #[test]
    fn a_freeze_under_a_live_snapshot_of_another_revision_is_refused() {
        let (dir, manager, live) = serving();
        let mut other = (*live.snapshot()).clone();
        other.revision += 100;
        live.publish(other);
        let error = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .expect_err("two revisions");
        assert!(error.to_string().contains("settles them first"), "{error}");
        assert!(!journal(&dir).exists());
    }

    /// A zone at its files, which the revision lists because nothing says which updates they hold,
    /// takes no freeze: the checkpoint of a freeze would bind the journal to files that lack its
    /// update. The files and the journal stay as they were.
    #[test]
    fn a_freeze_of_a_zone_at_its_files_is_refused() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        with_records(&manager, "host IN A 192.0.2.80\n");
        assert_eq!(running_record(&manager).1, ["example-test"], "listed");
        let revision = manager.generations.current().unwrap();
        let journal_bytes = std::fs::read(journal(&dir)).unwrap();
        let error = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .expect_err("a zone at its files takes no freeze");
        assert!(error.to_string().contains("serves its files"), "{error}");
        assert_eq!(
            manager.generations.current().unwrap(),
            revision,
            "no checkpoint"
        );
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), journal_bytes);
        assert!(manager.control.get(&id("freeze-1")).unwrap().is_none());
    }

    /// A journal that ends in a freeze answers that freeze only where the next start would serve
    /// it so: a zone that the revision no longer holds, a zone turned off, and a freeze at a serial
    /// that is not the serial of the zone are refused.
    #[test]
    fn a_standing_freeze_is_answered_only_as_the_start_reads_it() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let serial = last_serial(&dir);
        append_marks(
            &dir,
            &manager,
            &[Transaction::freeze(2, serial + 5, 1_791_374_400, [6; 16])],
        );
        let error = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .expect_err("the freeze is at another serial");
        assert!(error.to_string().contains("stops it"), "{error}");

        let (dir, manager, _live) = serving();
        manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap();
        generation(
            &manager,
            "off",
            super::super::tests::replace(
                "zones/example-test/zone.toml",
                &format!("enabled = false\n{ZONE_META}"),
            ),
            310,
        );
        let error = manager
            .freeze(&example_test(), id("freeze-2"), operator(), 320)
            .expect_err("a zone turned off");
        assert!(error.to_string().contains("turns it off"), "{error}");
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                },
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("zones/example-test/records.zone"),
                },
            ]),
            330,
        );
        assert!(journal(&dir).exists(), "the journal is kept");
        let error = manager
            .freeze(&example_test(), id("freeze-3"), operator(), 340)
            .expect_err("a zone that is gone");
        assert!(error.to_string().contains("holds no such zone"), "{error}");
    }

    /// A freeze run again after a crash that left its checkpoint finds nothing past the base, and
    /// appends. The same command run twice is refused the second time, and writes nothing.
    #[test]
    fn a_freeze_after_its_checkpoint_appends_and_a_repeated_id_writes_nothing() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        assert!(matches!(
            manager.checkpoint(&example_test(), 250).unwrap(),
            super::super::Checkpointed::Made(_)
        ));
        let revision = manager.generations.current().unwrap();
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        assert_eq!(
            manager.generations.current().unwrap(),
            revision,
            "no second checkpoint"
        );
        assert_eq!(frozen.sequence, 2);

        let (dir2, manager, _live) = serving();
        manager
            .control
            .record_without_revision(&id("freeze-1"), &operator(), "done", &["example-test"], 290)
            .unwrap();
        manager
            .control
            .set_state(&id("freeze-1"), CommandState::Activated, None, 290)
            .unwrap();
        let error = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .expect_err("a repeated id");
        assert!(error.to_string().contains("recorded before"), "{error}");
        assert!(!journal(&dir2).exists(), "nothing written");
        drop(dir);

        // Where the zone needs a checkpoint, a repeated id is refused before it, so it makes no
        // revision either.
        let (dir3, manager, _live) = serving();
        update_n(&manager, 0, 200);
        manager
            .control
            .record_without_revision(&id("freeze-1"), &operator(), "done", &["example-test"], 290)
            .unwrap();
        manager
            .control
            .set_state(&id("freeze-1"), CommandState::Activated, None, 290)
            .unwrap();
        let revision = manager.generations.current().unwrap();
        let bytes = std::fs::read(journal(&dir3)).unwrap();
        let error = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .expect_err("a repeated id");
        assert!(error.to_string().contains("recorded before"), "{error}");
        assert_eq!(
            manager.generations.current().unwrap(),
            revision,
            "no checkpoint"
        );
        assert_eq!(std::fs::read(journal(&dir3)).unwrap(), bytes);
    }

    /// A zones hook that panics after the freeze is on the disk leaves the zone unsettled, so the
    /// next update meets the unsettled zone and not a thawed one.
    #[test]
    fn a_freeze_whose_publish_panics_leaves_the_zone_unsettled() {
        let (_dir, manager, _live) = serving();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let panicking = Arc::clone(&armed);
        let manager = manager.with_zones_commit(Box::new(move |_| {
            if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
                panic!("a zones hook that panics once");
            }
        }));
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let froze = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.freeze(&example_test(), id("freeze-1"), operator(), 300)
        }));
        assert!(froze.is_err());
        assert!(matches!(
            manager.head(&example_test()),
            Some(Head::Unsettled { .. })
        ));
        // The files of the zone wait, by the map that this process reads after its replay.
        assert!(
            manager
                .frozen_read
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(matches!(
            manager.files_held(&example_test()),
            super::super::Held::Frozen(_)
        ));
        assert!(
            manager
                .submit_update(command("u1", add("a", 1)), 310)
                .is_err()
        );
    }

    /// A freeze whose row the ledger does not finish is made and served all the same, as an update
    /// is: the ledger takes its place alone, and the next start finishes the row.
    #[test]
    fn a_freeze_whose_row_the_ledger_does_not_finish_is_witnessed_by_its_place() {
        let (dir, manager, live) = serving();
        refuse_inserts(&manager, "journal_places");
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        assert_eq!(example_served(&live).frozen(), Some(frozen));
        let row = manager.control.get(&id("freeze-1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);
        let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
            panic!("the freeze set a head");
        };
        assert_eq!(
            manager.control.highest_sequence(place.journal).unwrap(),
            Some(place.sequence)
        );
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_journal_places")
            .unwrap();
        drop(manager);
        let (manager, live, _replayed) = restarted(&dir);
        let row = manager.control.get(&id("freeze-1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated);
        assert_eq!(example_served(&live).frozen(), Some(frozen));
        // And a generation after the restart keeps the first freeze of a static zone.
        generation(&manager, "note", note(), 400);
        assert_eq!(example_served(&live).frozen(), Some(frozen));
    }

    /// A remake and a cut of a frozen journal are refused, because each would drop the freeze and
    /// thaw the zone without a thaw: a listed zone at its files, which a remake takes, and a damaged
    /// journal, which a cut takes. The journal stays byte for byte. A frozen zone whose journal goes
    /// missing makes no journal again at an update either.
    #[test]
    fn a_frozen_journal_takes_no_remake_and_no_cut() {
        // A listed zone whose journal ends in a freeze, at its files.
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut made =
            Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        let mut change = Transaction::freeze(1, 1, 1, [5; 16]);
        change.kind = Kind::Change;
        change.serial_after = 2;
        made.append(&change).unwrap();
        made.append(&Transaction::freeze(2, 2, 1_791_374_400, [6; 16]))
            .unwrap();
        drop(made);
        let rename = |from: &str, to: &str| {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                .unwrap();
        };
        rename("journal_highest", "journal_highest_gone");
        generation_of_files(&manager, "note", note(), 250);
        rename("journal_highest_gone", "journal_highest");
        drop(manager);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let error = stopped(&dir)
            .decide_remake(&example_test())
            .map(drop)
            .expect_err("a frozen journal takes no remake");
        assert!(error.to_string().contains("freeze"), "{error}");
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);

        // A damaged frame after the freeze, which the start stops for, and a cut before it.
        let mut damaged = bytes.clone();
        let mut frame = Vec::new();
        Transaction::freeze(3, 2, 1, [7; 16])
            .write(&mut frame)
            .unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0xff;
        damaged.extend_from_slice(&frame);
        std::fs::write(journal(&dir), &damaged).unwrap();
        let error = stopped(&dir)
            .decide_cut(&example_test(), Some(1))
            .map(drop)
            .expect_err("a frozen journal takes no cut");
        assert!(error.to_string().contains("freeze"), "{error}");
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), damaged);

        // A missing journal of a frozen zone is not made again by an update.
        let (dir, manager, _live) = serving();
        manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        assert!(
            manager
                .submit_update(command("u1", add("a", 1)), 310)
                .is_err()
        );
        assert!(!journal(&dir).exists(), "no journal made again");
    }

    /// The ledger records the place of the freeze, as it records the place of an update, so a
    /// journal of a frozen zone that goes missing reads as lost, and the start stops the zone.
    #[test]
    fn a_lost_journal_of_a_frozen_zone_stops_it() {
        let (dir, manager, _live) = serving();
        manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert!(
            replayed
                .stopped
                .iter()
                .any(|(zone, reason)| *zone == example_test() && reason.contains("lost")),
            "{:?}",
            replayed.stopped
        );
    }

    /// A frozen zone refuses an update with REFUSED, and its journal takes nothing, and it refuses
    /// a checkpoint by hand, so its files wait for the edit and the thaw.
    #[test]
    fn a_frozen_zone_refuses_an_update_and_a_checkpoint_by_hand() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        manager
            .freeze(&example_test(), id("freeze-1"), operator(), 300)
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let refused = manager
            .submit_update(command("u-late", add("late", 9)), 310)
            .expect_err("a frozen zone takes no update");
        assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
        assert!(refused.to_string().contains("frozen"), "{refused}");
        assert_eq!(
            std::fs::read(journal(&dir)).unwrap(),
            bytes,
            "nothing appended"
        );

        let (_dir, manager, _live, _replayed, _serial) = frozen_start();
        let error = manager
            .checkpoint(&example_test(), 400)
            .expect_err("a frozen zone takes no checkpoint by hand");
        assert!(error.to_string().contains("frozen"), "{error}");
    }

    /// A listed zone with no anchor takes no trigger, at the start or after: it is checkpointed by
    /// hand. A listed zone with the anchor of a remake under its revision takes updates, and keeps
    /// its trigger.
    #[test]
    fn a_listed_zone_takes_a_trigger_only_with_an_anchor() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut made =
            Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        for sequence in 1..=3 {
            made.append(&Transaction {
                kind: Kind::Change,
                sequence,
                serial_before: 1,
                serial_after: 2,
                time: 1,
                command: [5; 16],
                removed: Vec::new(),
                added: Vec::new(),
            })
            .unwrap();
        }
        drop(made);
        let rename = |from: &str, to: &str| {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                .unwrap();
        };
        rename("journal_highest", "journal_highest_gone");
        generation_of_files(&manager, "note", note(), 250);
        rename("journal_highest_gone", "journal_highest");
        let running = manager.generations.current().unwrap().unwrap();
        assert!(marks_at(&manager, running).1, "the zone is listed");
        drop(manager);
        let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
            manager.set_checkpoint_limits_for_tests(2, u64::MAX)
        });
        assert!(!due(&manager), "a listed zone with no anchor");
        drop(manager);

        // A remake under the revision that lists the zone.
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        with_records(&manager, "host IN A 192.0.2.80\n");
        assert_eq!(running_record(&manager).1, ["example-test"]);
        drop(manager);
        let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
            panic!("a listed zone takes a remake");
        };
        let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
            manager.set_checkpoint_limits_for_tests(2, u64::MAX)
        });
        for n in 1..4 {
            update_n(&manager, n, 400);
        }
        assert!(due(&manager), "a listed zone with the anchor of a remake");
    }

    /// A generation that takes away the update policy of `example.test`.
    fn without_policy(manager: &ConfigManager, now: i64) {
        generation(
            manager,
            "no-policy",
            super::super::tests::replace(
                "zones/example-test/zone.toml",
                "name = \"example.test\"\nkind = \"primary\"\n",
            ),
            now,
        );
    }

    /// A tick that checkpointed `example-test`, and left its marks with the base at the head.
    fn quiet_ran(
        manager: &ConfigManager,
        ran: Option<(
            zone::ZoneId,
            Result<super::super::Checkpointed, crate::CommandError>,
        )>,
    ) {
        assert!(
            matches!(&ran, Some((zone, Ok(super::super::Checkpointed::Made(_)))) if *zone == example_test()),
            "{ran:?}"
        );
        let (marks, _) = running_record(manager);
        let marks = marks
            .iter()
            .find(|marks| marks.zone == "example-test")
            .unwrap();
        assert_eq!(marks.base, marks.head);
    }

    /// The moment from which `example-test` is due.
    fn ready_of(manager: &ConfigManager) -> std::time::Instant {
        manager.checkpoints.lock().unwrap().due[&example_test()].since
    }

    /// A generation that takes away the policy while transactions wait makes the zone quiet. It
    /// is checkpointed five minutes after its last change, which can be before the generation,
    /// and not sooner. A change made long ago is due at once. The wall clock is fixed, and the
    /// monotonic moments are read around the generation, so a slow machine does not move them.
    #[test]
    fn a_zone_without_a_policy_is_checkpointed_five_minutes_after_its_last_change() {
        let second = std::time::Duration::from_secs(1);
        let (_dir, manager, live) = serving();
        manager.set_wall_clock_for_tests(|| 260);
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        assert!(!due(&manager), "a zone with a policy");
        let before = std::time::Instant::now();
        without_policy(&manager, 260);
        let after = std::time::Instant::now();
        assert!(running_record(&manager).1.is_empty(), "marked, not listed");
        let ready = ready_of(&manager);
        let four = std::time::Duration::from_secs(240);
        assert!(
            before + four <= ready && ready <= after + four,
            "five minutes after the change, one minute before the generation"
        );
        assert!(
            manager
                .run_one_due_checkpoint(499, ready - second, false)
                .is_none(),
            "not sooner"
        );
        quiet_ran(&manager, manager.run_one_due_checkpoint(500, ready, false));
        assert!(serves(&live, "h1") && !due(&manager));

        let (_dir, manager, _live) = serving();
        manager.set_wall_clock_for_tests(|| 1_200);
        update_n(&manager, 0, 200);
        let before = std::time::Instant::now();
        without_policy(&manager, 1_200);
        let after = std::time::Instant::now();
        let ready = ready_of(&manager);
        assert!(before <= ready && ready <= after, "due at once");
        quiet_ran(
            &manager,
            manager.run_one_due_checkpoint(1_210, after, false),
        );
    }

    /// A quiet checkpoint survives a restart. A start within five minutes of the last change
    /// notes the zone with the time that remains, read from the time of the change, on a wall
    /// clock that the test fixes.
    #[test]
    fn a_quiet_checkpoint_survives_a_restart() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        without_policy(&manager, 210);
        drop(manager);
        let before = std::time::Instant::now();
        let (manager, _live, _replayed) =
            restarted_with(&dir, |manager| manager.set_wall_clock_for_tests(|| 320));
        let after = std::time::Instant::now();
        let ready = ready_of(&manager);
        let three = std::time::Duration::from_secs(180);
        assert!(
            before + three <= ready && ready <= after + three,
            "three minutes remain"
        );
        assert!(
            manager
                .run_one_due_checkpoint(499, ready - std::time::Duration::from_secs(1), false)
                .is_none()
        );
        quiet_ran(&manager, manager.run_one_due_checkpoint(500, ready, false));
    }

    /// A zone that keeps its policy takes no quiet checkpoint, after a generation, at the start or
    /// at a tick. A zone noted quiet that a policy covers again loses its entry.
    #[test]
    fn a_zone_with_a_policy_takes_no_quiet_checkpoint() {
        let t0 = std::time::Instant::now();
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        generation(&manager, "note", note(), 210);
        assert!(!due(&manager), "after a generation");
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        assert!(!due(&manager), "at the start");
        let place = manager.journal_head(&example_test()).unwrap();
        let place = state::JournalPlace {
            journal: place.journal,
            sequence: place.sequence,
        };
        manager.note_quiet(&example_test(), place, at(t0, 0));
        assert!(
            manager
                .run_one_due_checkpoint(2_000, at(t0, 2_000), false)
                .is_none()
        );
        assert!(!due(&manager), "the entry is gone");
    }

    /// A newer change moves the moment of a quiet zone later, and an older one does not move it
    /// back. A zone due past a limit stays due as it is.
    #[test]
    fn a_newer_change_moves_the_quiet_moment_and_a_limit_stays() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        without_policy(&manager, 200);
        let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
        let first = ready_of(&manager);
        manager.note_quiet(&example_test(), place, at(t0, 200));
        assert_eq!(ready_of(&manager), first, "the same place stays as it is");
        // A change past the place, as a producer of quiet changes notes it.
        let moved = state::JournalPlace {
            sequence: place.sequence + 1,
            ..place
        };
        manager.note_quiet(&example_test(), moved, at(t0, 200));
        assert_eq!(ready_of(&manager), at(t0, 500), "the newer change");
        manager.note_quiet(
            &example_test(),
            state::JournalPlace {
                sequence: place.sequence + 2,
                ..place
            },
            at(t0, 100),
        );
        assert_eq!(ready_of(&manager), at(t0, 500), "an older change");
        let tick = |seconds| manager.run_one_due_checkpoint(seconds, at(t0, seconds), false);
        assert!(tick(450).is_none());
        quiet_ran(&manager, tick(510));

        let t0 = std::time::Instant::now();
        let (_dir, manager, _live) = serving();
        manager.set_checkpoint_limits_for_tests(1, u64::MAX);
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
        manager.note_quiet(&example_test(), place, at(t0, 1_000));
        assert!(
            manager
                .run_one_due_checkpoint(300, at(t0, 100), false)
                .is_some(),
            "due past a limit"
        );
    }

    /// A listed zone with no anchor takes no quiet checkpoint, after the generation that lists it
    /// or at the start. A listed zone with the anchor of a remake takes one.
    #[test]
    fn a_listed_zone_is_quiet_only_with_an_anchor() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut made =
            Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        made.append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: 1,
            serial_after: 2,
            time: 1,
            command: [5; 16],
            removed: Vec::new(),
            added: Vec::new(),
        })
        .unwrap();
        drop(made);
        let rename = |from: &str, to: &str| {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                .unwrap();
        };
        rename("journal_highest", "journal_highest_gone");
        FILES_ALONE.with(|files_alone| files_alone.set(true));
        without_policy(&manager, 250);
        rename("journal_highest_gone", "journal_highest");
        let running = manager.generations.current().unwrap().unwrap();
        assert!(marks_at(&manager, running).1, "the zone is listed");
        assert!(!due(&manager), "after the generation");
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        assert!(!due(&manager), "at the start");
        drop(manager);

        // A remake under the revision that lists the zone. No generation leaves such a zone
        // listed with no policy: the one that takes the policy away marks the zone. So the start
        // scan is asked directly, as it asks for a zone without a policy, to show that the anchor
        // lets a listed zone through to its quiet reading.
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        with_records(&manager, "host IN A 192.0.2.80\n");
        drop(manager);
        let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
            panic!("a listed zone takes a remake");
        };
        let (manager, _live, _replayed) = restarted(&dir);
        update_n(&manager, 1, 400);
        assert_eq!(running_record(&manager).1, ["example-test"], "still listed");
        assert!(!due(&manager), "a zone with a policy");
        let running = manager.generations.current().unwrap().unwrap();
        manager.note_due_at_start(running, &[(example_test(), false)]);
        let why = manager.checkpoints.lock().unwrap().due[&example_test()].why;
        assert_eq!(
            why,
            super::super::checkpoint::Why::Quiet,
            "a listed zone with the anchor of a remake"
        );
    }

    /// A quiet zone gives way to waiting updates up to the bound, as a zone past a limit does.
    /// Its failure is kept, and a note of the same place within the hour does not bring it back.
    #[test]
    fn a_quiet_zone_gives_way_and_fails_as_a_zone_past_a_limit() {
        let t0 = std::time::Instant::now();
        let (_dir, manager, _live, fail) = failing();
        manager.set_wall_clock_for_tests(|| 1_200);
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        assert!(
            manager
                .run_one_due_checkpoint(1_300, at(t0, 100), true)
                .is_none(),
            "updates wait"
        );
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let bound = 100 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap();
        assert!(matches!(
            manager.run_one_due_checkpoint(1_200 + bound, at(t0, bound), true),
            Some((_, Err(_)))
        ));
        assert_eq!(failed_checkpoints(&manager), 1);
        let place = manager.checkpoints.lock().unwrap().failed[&example_test()].place;
        manager.note_quiet(&example_test(), place, at(t0, bound + 60));
        assert!(!due(&manager), "the same place within the hour");
        let later = bound + i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
        assert!(matches!(
            manager.run_one_due_checkpoint(1_200 + later, at(t0, later), false),
            Some((_, Err(_)))
        ));
        assert_eq!(
            failed_checkpoints(&manager),
            2,
            "tried again after the hour"
        );
    }

    /// Only a generation that takes the policy away notes a zone quiet. A ripe quiet entry keeps
    /// its moment through a note at the same place and an unrelated generation, so the bound of
    /// its wait does not move: a busy tick at that bound runs it.
    #[test]
    fn an_unrelated_generation_leaves_a_quiet_entry_as_it_is() {
        let (_dir, manager, _live) = serving();
        manager.set_wall_clock_for_tests(|| 1_200);
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        let first = ready_of(&manager);
        let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
        manager.note_quiet(&example_test(), place, std::time::Instant::now());
        generation(&manager, "note", note(), 1_300);
        assert_eq!(ready_of(&manager), first);
        let bound = first + std::time::Duration::from_secs(CHECKPOINT_WAIT_SECONDS);
        quiet_ran(&manager, manager.run_one_due_checkpoint(2_000, bound, true));

        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        manager.checkpoints.lock().unwrap().due.clear();
        generation(&manager, "note", note(), 1_300);
        assert!(!due(&manager), "a generation that took no policy away");
    }

    /// A checkpoint by hand drops the entry that it reached. After a later change and a
    /// generation that takes the policy away, nothing runs before five minutes after that change,
    /// even where a stale entry is due now: the tick reads the moment again and puts it back.
    #[test]
    fn a_quiet_zone_runs_five_minutes_after_a_change_past_a_checkpoint_by_hand() {
        let (_dir, manager, _live) = serving();
        manager.set_wall_clock_for_tests(|| 330);
        manager.set_checkpoint_limits_for_tests(1, u64::MAX);
        update_n(&manager, 0, 200);
        update_n(&manager, 1, 200);
        assert!(due(&manager));
        assert!(matches!(
            manager.checkpoint(&example_test(), 250),
            Ok(super::super::Checkpointed::Made(_))
        ));
        assert!(!due(&manager), "the checkpoint by hand drops its entry");
        manager.set_checkpoint_limits_for_tests(u64::MAX, u64::MAX);
        update_n(&manager, 2, 300);
        let before = std::time::Instant::now();
        without_policy(&manager, 330);
        let after = std::time::Instant::now();
        let ready = ready_of(&manager);
        let left = std::time::Duration::from_secs(270);
        assert!(before + left <= ready && ready <= after + left);
        // A stale entry, due now.
        manager.note_due_for_tests(&example_test());
        let second = std::time::Duration::from_secs(1);
        assert!(
            manager
                .run_one_due_checkpoint(599, ready - second, false)
                .is_none(),
            "one second before five minutes after the change"
        );
        assert_eq!(
            manager.checkpoints.lock().unwrap().due[&example_test()].why,
            super::super::checkpoint::Why::Quiet,
            "put back"
        );
        quiet_ran(&manager, manager.run_one_due_checkpoint(600, ready, false));
    }

    /// A scan that cannot read a journal that is there notes its zone due now. The tick that
    /// still cannot read it fails into the rules of a retry, and the one after the hour, which
    /// reads it, checkpoints the zone.
    #[test]
    fn a_journal_that_does_not_read_at_the_scan_is_read_again_at_the_tick() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        manager.checkpoints.lock().unwrap().due.clear();
        let path = journal(&dir);
        let away = path.with_extension("away");
        std::fs::rename(&path, &away).unwrap();
        std::fs::create_dir(&path).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        manager.note_due_at_start(running, &[(example_test(), false)]);
        assert!(due(&manager), "due now");
        let t0 = std::time::Instant::now();
        assert!(matches!(
            manager.run_one_due_checkpoint(2_000, t0, false),
            Some((_, Err(_)))
        ));
        assert!(
            manager
                .checkpoints
                .lock()
                .unwrap()
                .failed
                .contains_key(&example_test())
        );
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&away, &path).unwrap();
        let later = i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
        quiet_ran(
            &manager,
            manager.run_one_due_checkpoint(2_000 + later, at(t0, later), false),
        );
    }

    /// Make the directory of the journal of `example-test` a file, so neither the journal nor its
    /// metadata reads, and give a closure that puts the directory back.
    fn journal_unreadable(dir: &tempfile::TempDir) -> impl FnOnce() {
        let directory = journal(dir).parent().unwrap().to_path_buf();
        let away = directory.with_extension("away");
        std::fs::rename(&directory, &away).unwrap();
        std::fs::write(&directory, b"not a directory").unwrap();
        move || {
            std::fs::remove_file(&directory).unwrap();
            std::fs::rename(&away, &directory).unwrap();
        }
    }

    /// A quiet entry that is ripe at the place it was noted runs, though the wall clock of the
    /// tick stepped back before the change: the tick keeps the moment it stored.
    #[test]
    fn a_ripe_quiet_entry_runs_after_the_clock_steps_back() {
        let (_dir, manager, _live) = serving();
        manager.set_wall_clock_for_tests(|| 1_200);
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        let after = std::time::Instant::now();
        quiet_ran(&manager, manager.run_one_due_checkpoint(100, after, false));
    }

    /// A scan whose journal and its metadata do not read, here because the directory of the
    /// journal is a file, notes the zone due now. Only a journal that is cleanly not there is
    /// passed over.
    #[test]
    fn a_journal_whose_metadata_does_not_read_is_noted_due() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        manager.checkpoints.lock().unwrap().due.clear();
        let restore = journal_unreadable(&dir);
        let running = manager.generations.current().unwrap().unwrap();
        manager.note_due_at_start(running, &[(example_test(), false)]);
        restore();
        assert!(due(&manager));
    }

    /// A tick whose checkpoint fails books the place that the journal holds under the lock, not
    /// the empty place of a note that could not read it. So a note at that place within the hour
    /// leaves the zone failed and not due.
    #[test]
    fn a_failed_tick_books_the_place_that_the_journal_holds() {
        let (dir, manager, _live, fail) = failing();
        manager.set_wall_clock_for_tests(|| 1_200);
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        manager.checkpoints.lock().unwrap().due.clear();
        let restore = journal_unreadable(&dir);
        let running = manager.generations.current().unwrap().unwrap();
        manager.note_due_at_start(running, &[(example_test(), false)]);
        restore();
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let t0 = std::time::Instant::now();
        assert!(matches!(
            manager.run_one_due_checkpoint(1_300, t0, false),
            Some((_, Err(_)))
        ));
        let head = manager.journal_head(&example_test()).unwrap();
        let place = state::JournalPlace {
            journal: head.journal,
            sequence: head.sequence,
        };
        assert_eq!(
            manager.checkpoints.lock().unwrap().failed[&example_test()].place,
            place
        );
        manager.note_due(&example_test(), place, at(t0, 60));
        assert!(!due(&manager), "the same place within the hour");
    }

    /// A stale entry that is due before a ripe one is dropped, and the same tick runs the ripe one.
    #[test]
    fn a_stale_entry_ahead_of_a_ripe_one_leaves_the_tick_to_it() {
        let (_dir, manager, _live) = serving();
        manager.set_wall_clock_for_tests(|| 1_200);
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        let meta = ZONE_META.replace("example.test", "other.test");
        let records = ZONE_RECORDS.replace("example.test", "other.test");
        generation(
            &manager,
            "other",
            Payload::Batch(vec![
                files("zone.toml", &meta),
                files("records.zone", &records),
            ]),
            150,
        );
        // `other-test` holds one update under its policy, below every limit.
        let other = zone::ZoneId::new("other-test").unwrap();
        let mut change = command("o0", other_update(1));
        if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
            *zone = other.clone();
        }
        change.origin = ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        };
        manager.submit_update(change, 200).unwrap();
        update_n(&manager, 0, 200);
        without_policy(&manager, 1_200);
        let ripe = ready_of(&manager);
        manager.checkpoints.lock().unwrap().due.insert(
            other.clone(),
            super::super::checkpoint::Due {
                place: state::JournalPlace {
                    journal: [0; 16],
                    sequence: 0,
                },
                since: ripe.checked_sub(std::time::Duration::from_secs(1)).unwrap(),
                why: super::super::checkpoint::Why::Limit,
            },
        );
        quiet_ran(
            &manager,
            manager.run_one_due_checkpoint(1_300, std::time::Instant::now(), false),
        );
        assert!(!manager.checkpoints.lock().unwrap().due.contains_key(&other));
    }

    /// A zone that this process stopped takes no quiet entry after a generation that takes its
    /// policy away.
    #[test]
    fn a_stopped_zone_takes_no_quiet_entry() {
        let (_dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(example_test(), Arc::from("a test"));
        without_policy(&manager, 1_200);
        assert!(!due(&manager));
    }

    /// A zone that this build serves is not an operator's zone, so it is never one whose policy a
    /// generation took away, even where an operator's zone of its id had a policy before.
    #[test]
    fn a_zone_of_this_build_is_never_one_whose_policy_went() {
        let (_dir, _manager, live) = serving();
        let policy = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .and_then(|zone| zone.policy().cloned());
        assert!(policy.is_some());
        let after = zone::Zones::new(Vec::new(), zone::Served::Locally).unwrap();
        let built_in = after
            .iter()
            .find(|zone| zone.origin() == Origin::BuiltIn)
            .unwrap();
        let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    ns IN A 127.0.0.1\n";
        // The id of the zone of this build, at an apex that an operator can hold.
        let apex = dns_proto::Name::from_text("example.test").unwrap();
        let operators = zone::Zone::read(built_in.id().clone(), apex, text)
            .unwrap()
            .with_policy(policy);
        let before = zone::Zones::new(vec![operators], zone::Served::Upstream).unwrap();
        assert!(super::super::checkpoint::policy_removed(&before, &after).is_empty());
    }

    /// A journal made again past a real checkpoint reads as lost past the floor of the remake. The
    /// updates after the checkpoint of a deleted journal are gone, the remade journal takes the
    /// next update, and once that journal is deleted too, the start stops the zone again.
    #[test]
    fn a_remade_journal_past_a_real_checkpoint_is_lost_past_its_floor() {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        assert!(matches!(
            manager.checkpoint(&example_test(), 210),
            Ok(super::super::Checkpointed::Made(_))
        ));
        update_n(&manager, 1, 220);
        update_n(&manager, 2, 230);
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "lost past the checkpoint");
        let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 5) else {
            panic!("a lost journal takes a remake");
        };
        assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "h0") && !serves(&live, "h1"));
        update_n(&manager, 3, 600);
        assert!(serves(&live, "h3"));
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(
            replayed.stopped.len(),
            1,
            "the remade journal is lost past its floor"
        );
    }

    /// A journal cut to its header, whose id the ledger or this process knows past that header, is
    /// not marked as an empty journal under records that changed: its transactions can come back
    /// and move the marks forward onto records that do not hold them. The witness is the ledger's
    /// highest sequence, or the head of this process where the outcome was not written.
    #[test]
    fn an_empty_journal_behind_what_is_known_is_not_marked() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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
            replacement: None,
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
        // The marks alone: the replay refuses a generation over a ledger that fails.
        generation_of_files(&manager, "note", note(), 300);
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
        // The refusal of a frozen zone is REFUSED, and reads back as itself, so a retry of the
        // same command carries the code 18 of a frozen zone too.
        let frozen = UpdateFailed::Frozen {
            reason: String::from("zone example-test is frozen"),
        };
        assert_eq!(frozen.rcode(), Rcode::REFUSED);
        assert!(matches!(
            UpdateFailed::from_problem(&frozen.problem()),
            Some(UpdateFailed::Frozen { .. })
        ));
    }

    /// The manager of a start over the state root of `dir`, in the order of the binary. First the
    /// recovery, then `before`, as the reconcile of the start. That can publish a generation with
    /// its journals replayed. Last `replay_and_publish`, the method the binary calls, with a
    /// publish to `live`.
    fn restarted_with(
        dir: &tempfile::TempDir,
        before: impl FnOnce(&ConfigManager),
    ) -> (ConfigManager, Arc<Live>, Replayed) {
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(190).unwrap();
        before(&manager);
        let replayed = replay_start(&manager, &live);
        (manager, live, replayed)
    }

    /// `replay_and_publish` on the running revision, with a publish to `live`.
    fn replay_start(manager: &ConfigManager, live: &Arc<Live>) -> Replayed {
        let running = manager.generations.current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(running).unwrap();
        manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), super::super::CommandError>(())
            })
            .unwrap()
    }

    fn restarted(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>, Replayed) {
        restarted_with(dir, |_| {})
    }

    /// Whether the zone that `live` serves holds a record at `label.example.test`.
    fn serves(live: &Live, label: &str) -> bool {
        let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    }

    fn example_test() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    /// The start replays the journal onto the zone of the generation, so the updates answered
    /// before it are served after it, and the next update finds the zone holding its journal.
    #[test]
    fn the_start_replays_the_journal_and_takes_further_updates() {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.replayed, [(example_test(), 2)]);
        assert!(replayed.cut.is_empty() && replayed.stopped.is_empty());
        assert!(serves(&live, "a") && serves(&live, "b"));
        assert_eq!(
            manager
                .submit_update(command("u3", add("c", 3)), 300)
                .unwrap(),
            UpdateDone::Applied
        );
        assert!(serves(&live, "c"));
    }

    /// 2026-10-16 12:00:00 UTC, in seconds since 1970.
    const NOON: i64 = 1_792_152_000;

    /// A generation whose `server.toml` names `scheme` in `[zones]`.
    fn scheme(manager: &ConfigManager, name: &str, scheme: &str, now: i64) {
        let text = format!("[zones]\nserial = \"{scheme}\"\n");
        generation(
            manager,
            name,
            super::super::tests::replace("server.toml", &text),
            now,
        );
    }

    /// The serial of the zone that `live` serves.
    fn served_serial(live: &Live) -> u32 {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .soa()
            .serial
    }

    /// An update moves the serial by the scheme of `[zones]` in `server.toml`: under `date`, the
    /// first change of a day writes `YYYYMMDD00`, the next one adds 1, and the next day starts at
    /// `00` again.
    #[test]
    fn an_update_moves_the_serial_by_the_scheme_of_the_table() {
        let (dir, manager, live) = serving();
        scheme(&manager, "date", "date", 150);
        for (name, label, now) in [
            ("u1", "a", NOON),
            ("u2", "b", NOON + 60),
            ("u3", "c", NOON + 86_400),
        ] {
            manager
                .submit_update(command(name, add(label, 1)), now)
                .unwrap();
        }
        assert_eq!(
            transactions(&dir),
            [
                (1, 1, 2_026_101_600),
                (2, 2_026_101_600, 2_026_101_601),
                (3, 2_026_101_601, 2_026_101_700),
            ]
        );
        assert_eq!(served_serial(&live), 2_026_101_700);
    }

    /// The applier holds an update to `query_from` itself. An update applied after a generation
    /// that narrowed the list is refused as a stranger's: REFUSED, and no journal, whatever the
    /// query path saw before. The reason names no address, because it goes into the row of the
    /// command. The list of the zone's `zone.toml` and the one of `[zones]` each narrow it, and a
    /// list that holds the sender lets it apply.
    #[test]
    fn an_update_applied_after_the_list_narrowed_is_refused() {
        let zone_list = |list: &str| {
            super::super::tests::replace(
                "zones/example-test/zone.toml",
                &ZONE_META.replacen(
                    "kind = \"primary\"\n",
                    &format!("kind = \"primary\"\nquery_from = [\"{list}\"]\n"),
                    1,
                ),
            )
        };
        let table_list = |list: &str| {
            super::super::tests::replace(
                "server.toml",
                &format!("[zones]\nquery_from = [\"{list}\"]\n"),
            )
        };
        for (name, narrowing) in [
            ("zone", zone_list("198.51.100.0/24")),
            ("table", table_list("198.51.100.0/24")),
        ] {
            let (dir, manager, _live) = serving();
            generation(&manager, name, narrowing, 150);
            let refused = manager
                .submit_update(command("u1", add("a", 1)), 200)
                .expect_err("the sender left the list");
            assert!(
                matches!(&refused, UpdateFailed::Refused { rcode: Rcode::REFUSED, reason }
                    if reason.contains("query_from") && !reason.contains(&sender().to_string())),
                "{name}: {refused}"
            );
            assert!(!journal(&dir).exists(), "{name}: a transaction was written");
        }
        for (name, widening) in [
            ("zone", zone_list("192.0.2.0/24")),
            ("table", table_list("192.0.2.0/24")),
        ] {
            let (dir, manager, _live) = serving();
            generation(&manager, name, widening, 150);
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            assert_eq!(transactions(&dir), [(1, 1, 2)], "{name}");
        }
    }

    /// The `serial` of the zone's `zone.toml` wins over `[zones]`: under a table of `date`, a zone
    /// of `increment` adds one, and a zone of `date` under a table of `increment` writes the day.
    /// A second update keeps the scheme of the zone, which the zone after an update carries.
    #[test]
    fn the_serial_of_zone_toml_wins_over_the_table() {
        let with_serial = |word: &str| {
            ZONE_META.replacen(
                "kind = \"primary\"\n",
                &format!("kind = \"primary\"\nserial = \"{word}\"\n"),
                1,
            )
        };
        let (dir, manager, _live) = serving();
        scheme(&manager, "table", "date", 140);
        generation(
            &manager,
            "zone",
            super::super::tests::replace("zones/example-test/zone.toml", &with_serial("increment")),
            150,
        );
        for (name, label) in [("u1", "a"), ("u2", "b")] {
            manager
                .submit_update(command(name, add(label, 1)), NOON)
                .unwrap();
        }
        assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);

        let (dir, manager, _live) = serving();
        generation(
            &manager,
            "zone",
            super::super::tests::replace("zones/example-test/zone.toml", &with_serial("date")),
            150,
        );
        for (name, label, now) in [("u1", "a", NOON), ("u2", "b", NOON + 60)] {
            manager
                .submit_update(command(name, add(label, 1)), now)
                .unwrap();
        }
        assert_eq!(
            transactions(&dir),
            [(1, 1, 2_026_101_600), (2, 2_026_101_600, 2_026_101_601)]
        );
    }

    /// A generation that changes the scheme counts from the next update on, with no restart. The
    /// start replays the serials that the journal recorded, whatever the scheme is then, and the
    /// update after it moves by the scheme of the active generation.
    #[test]
    fn a_new_scheme_counts_from_the_next_update() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        scheme(&manager, "unixtime", "unixtime", 250);
        manager
            .submit_update(command("u2", add("b", 2)), NOON)
            .unwrap();
        scheme(&manager, "date", "date", NOON + 10);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.replayed, [(example_test(), 2)]);
        assert_eq!(served_serial(&live), 1_792_152_000, "the serial recorded");
        manager
            .submit_update(command("u3", add("c", 3)), NOON + 20)
            .unwrap();
        assert_eq!(
            transactions(&dir),
            [
                (1, 1, 2),
                (2, 2, 1_792_152_000),
                (3, 1_792_152_000, 2_026_101_600),
            ]
        );
        assert_eq!(served_serial(&live), 2_026_101_600);
    }

    /// The serial reads its clock under the lock, after both questions of `wanted`, and the
    /// ledger keeps the moment that the update arrived. An update dropped at the lock never reads
    /// the clock. Review found the serial taken from the moment of arrival, which a queued update
    /// can hold for seconds, across a midnight under `date`.
    #[test]
    fn the_serial_reads_its_clock_under_the_lock() {
        let (dir, manager, _live) = serving();
        scheme(&manager, "unixtime", "unixtime", 150);
        let asked = std::cell::RefCell::new(Vec::new());
        let wanted = || {
            asked.borrow_mut().push("wanted");
            true
        };
        let clock = || {
            asked.borrow_mut().push("clock");
            NOON
        };
        manager
            .submit_update_while(command("u1", add("a", 1)), 200, &wanted, &clock)
            .unwrap();
        assert_eq!(*asked.borrow(), ["wanted", "wanted", "clock"]);
        assert_eq!(transactions(&dir), [(1, 1, 1_792_152_000)]);
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!((row.received_at, row.finished_at), (200, Some(200)));

        let dropped =
            manager.submit_update_while(command("u2", add("b", 2)), 300, &|| false, &clock);
        assert!(
            matches!(dropped, Err(UpdateFailed::Abandoned)),
            "{dropped:?}"
        );
        assert_eq!(
            asked.borrow().len(),
            3,
            "the clock of a dropped update is not read"
        );
    }

    /// The reconcile of the start can publish a generation before the replay. The replayed snapshot
    /// of the start then replaces it, so the answered update is served, and the next update
    /// follows it.
    #[test]
    fn the_start_serves_the_replay_after_a_publish_of_the_reconcile() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (manager, live, replayed) =
            restarted_with(&dir, |manager| generation(manager, "note", note(), 250));
        assert_eq!(replayed.replayed, [(example_test(), 1)]);
        assert!(serves(&live, "a"), "the replayed zone, not the files");
        manager
            .submit_update(command("u2", add("b", 2)), 300)
            .unwrap();
        assert!(serves(&live, "a") && serves(&live, "b"));
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(
            serves(&live, "a") && serves(&live, "b"),
            "and again after the next start"
        );
    }

    /// A reconcile that publishes serves the update of the journal before the replay of the start,
    /// with the head of the zone at its revision. Without a reconcile, nothing is published before
    /// the replay. The start serves the update either way, and takes the next one.
    #[test]
    fn a_reconcile_that_publishes_serves_the_journal_before_the_replay() {
        for reconciles in [true, false] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            drop(manager);
            let (manager, live, _replayed) = restarted_with(&dir, |manager| {
                let live = manager.live.as_ref().expect("a live pointer");
                if !reconciles {
                    assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
                    return;
                }
                generation(manager, "note", note(), 250);
                assert!(serves(live, "a"), "the reconcile serves the journal");
                let head = manager.head(&example_test());
                let revision = live.revision();
                assert!(
                    matches!(head, Some(Head::At { revision: at, .. }) if at == revision),
                    "{head:?}"
                );
            });
            assert!(serves(&live, "a"), "{reconciles}");
            let outcome = manager.submit_update(command("u2", add("b", 2)), 300);
            assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{reconciles}");
        }
    }

    /// The replay starts past the base of the marks: a zone that holds the transaction at the base
    /// replays the ones after it alone.
    #[test]
    fn the_replay_starts_past_the_base_of_the_marks() {
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let after_one = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .clone();
        manager
            .submit_update(command("u2", add("b", 2)), 210)
            .unwrap();
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        let id = reading.header.id.octets();
        let at = |n: usize| crate::generation::JournalMark {
            journal: id,
            sequence: reading.transactions[n].0.sequence,
            checksum: reading.transactions[n].1,
        };
        let marks = crate::generation::ZoneMarks {
            zone: "example-test".into(),
            base: at(0),
            head: at(1),
        };
        let zones_dir = dir.path().join("state").join(crate::zones::DIR);
        let running = manager.generations.current().unwrap().unwrap();
        let one = manager
            .replay_one(
                &zones_dir,
                &after_one,
                ZoneRecord {
                    marks: Some(&marks),
                    ..ZoneRecord::default()
                },
                running,
                ReadFor::Start,
            )
            .unwrap();
        assert_eq!(one.count, 1);
        let (zone, _) = one.replayed.unwrap();
        let b = dns_proto::Name::from_text("b.example.test").unwrap();
        assert!(zone.holds().any(|record| record.name == b));
    }

    /// A zone whose marked journal was made again as a remake: the first update makes journal 1,
    /// a generation marks it, and the ledger records a remake of it. `write` puts the file of the
    /// remake in place. Gives the id of the remake and the ledger.
    fn remade(
        in_place: bool,
        write: impl FnOnce(&std::path::Path, &Header, &[u8]),
    ) -> (tempfile::TempDir, [u8; 16], state::ControlStore) {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        let revision = manager.generations.current().unwrap().unwrap();
        drop(manager);
        let old = std::fs::read(journal(&dir)).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Remake {
                from: Some(zone::journal::JournalId::new(first)),
            }),
        };
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let remake = state::Replacement::Remake { from: Some(first) };
        ledger
            .record_replacement(
                header.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                remake,
            )
            .unwrap();
        if in_place {
            ledger.record_in_place(header.id.octets()).unwrap();
        }
        write(
            &dir.path().join("state").join(crate::zones::DIR),
            &header,
            &old,
        );
        (dir, header.id.octets(), ledger)
    }

    /// A note at `name`, a change of the configuration that touches no zone.
    fn note_at(name: &str) -> Payload {
        Payload::CreateFile {
            path: std::path::PathBuf::from(format!("notes/{name}.md")),
            content: "x\n".into(),
        }
    }

    /// The marks of the zone in the running generation.
    fn running_marks(manager: &ConfigManager) -> crate::generation::ZoneMarks {
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
        assert_eq!(record.journals.len(), 1, "{:?}", record.journals);
        record.journals[0].clone()
    }

    /// A cut below the head mark moves the head to the cut journal (ADR-079). The head mark is
    /// above the point of the cut, so its pair does not count and the cut need not hold it. The
    /// base stays the floor, the parent's base in the journal cut, so base and head name two
    /// journals. A restart, an update, the next generation and another restart read them so.
    #[test]
    fn a_cut_below_the_head_mark_moves_the_marks() {
        let (dir, manager, _live) = serving();
        for (name, label, at) in [("u1", "a", 200), ("u2", "b", 201), ("u3", "c", 202)] {
            manager
                .submit_update(command(name, add(label, 1)), at)
                .unwrap();
        }
        generation(&manager, "n1", note_at("one"), 250);
        let parent = running_marks(&manager);
        assert_eq!(parent.head.sequence, 3);
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut { at: 1, from: first }),
        };
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut {
                    from: first.octets(),
                    at: 1,
                },
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut kept = Journal::create(&zones, &cut).unwrap();
        let checksum = kept.append(&reading.transactions[0].0).unwrap();
        drop(kept);
        manager.control.record_in_place(cut.id.octets()).unwrap();
        generation(&manager, "n2", note_at("two"), 300);
        let marks = running_marks(&manager);
        assert_eq!(marks.base, parent.base);
        assert_eq!(
            marks.head,
            crate::generation::JournalMark {
                journal: cut.id.octets(),
                sequence: 1,
                checksum,
            }
        );
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert!(serves(&live, "a") && !serves(&live, "b"));
        manager
            .submit_update(command("u4", add("d", 4)), 400)
            .unwrap();
        generation(&manager, "n3", note_at("three"), 450);
        let marks = running_marks(&manager);
        assert_eq!(marks.base, parent.base);
        assert_eq!(
            (marks.head.journal, marks.head.sequence),
            (cut.id.octets(), 2)
        );
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "a") && serves(&live, "d"));
    }

    /// A ledger that cannot give the chain or the pairs keeps the parent's marks, even where the
    /// header of the file names a remake.
    #[test]
    fn a_ledger_that_cannot_answer_keeps_the_marks() {
        for table in ["journals", "journal_highest"] {
            let (dir, _remake, ledger) = remade(true, |zones, header, _| {
                drop(Journal::create(zones, header).unwrap());
            });
            drop(ledger);
            let (manager, _live, replayed) = restarted(&dir);
            assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
            let parent = running_marks(&manager);
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
                .unwrap();
            // The marks alone: the replay refuses a generation over a ledger that fails.
            generation_of_files(&manager, "n2", note_at("two"), 300);
            assert_eq!(running_marks(&manager), parent, "{table}");
        }
    }

    /// A cut that holds fewer frames than its point is lost, so the generation keeps the parent's
    /// marks (ADR-079). The cut at 2 holds frame 1 alone, and the point of the cut, the ledger and
    /// the head of this process know sequence 2. Each mark of the parent is held, so only the lost
    /// rule keeps the marks off the cut.
    #[test]
    fn a_cut_short_of_its_point_keeps_the_marks() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "n1", note_at("one"), 250);
        let parent = running_marks(&manager);
        // A start replays the journal onto the files, and the zone takes updates again.
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        manager
            .submit_update(command("u2", add("b", 2)), 260)
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut { at: 2, from: first }),
        };
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut {
                    from: first.octets(),
                    at: 2,
                },
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut kept = Journal::create(&zones, &cut).unwrap();
        kept.append(&reading.transactions[0].0).unwrap();
        drop(kept);
        manager.control.record_in_place(cut.id.octets()).unwrap();
        generation(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager), parent);
        // The start reads the cut as lost too.
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    }

    /// A remake that ends short of a sequence that the ledger knows of it is lost, so the
    /// generation keeps the parent's marks. Only the ledger's pair is past the end here.
    #[test]
    fn a_remake_short_of_the_ledger_keeps_the_marks() {
        let (dir, remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        drop(ledger);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        let parent = running_marks(&manager);
        manager
            .control
            .lock_for_tests()
            .execute(
                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
                [remake.as_slice()],
            )
            .unwrap();
        generation(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager), parent);
    }

    /// A remake of a marked zone moves the marks to the remake through two generations and a
    /// restart (ADR-079). The first generation after the remake moves the base to the floor, the
    /// header base of the remake, and the second keeps it there. The restart stops nothing.
    #[test]
    fn a_remake_of_a_marked_zone_moves_the_marks() {
        let (dir, remake, _ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let floor = crate::generation::JournalMark {
            journal: remake,
            sequence: 0,
            checksum: [0; 32],
        };
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        generation(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager).base, floor);
        assert_eq!(running_marks(&manager).head, floor);
        generation(&manager, "n3", note_at("three"), 310);
        assert_eq!(running_marks(&manager).base, floor);
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert_eq!(running_marks(&manager).base, floor);
    }

    /// A remake whose file does not hold its floor keeps the parent's marks: the ledger records the
    /// remake at base 5, and its header says 0.
    #[test]
    fn a_remake_that_does_not_hold_its_floor_keeps_the_marks() {
        let (dir, remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let hex: String = remake.iter().map(|octet| format!("{octet:02x}")).collect();
        ledger
            .lock_for_tests()
            .execute_batch(&format!(
                "UPDATE journals SET base = 5 WHERE journal = x'{hex}'"
            ))
            .unwrap();
        drop(ledger);
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let reason = &replayed.stopped[0].1;
        assert!(reason.contains("does not hold the point"), "{reason}");
        let parent = running_marks(&manager);
        assert_ne!(parent.base.journal, remake);
        generation(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager), parent);
    }

    /// The marks of the zone in the running generation, and whether it lists the zone.
    fn running_record(manager: &ConfigManager) -> (Vec<crate::generation::ZoneMarks>, Vec<String>) {
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        (record.journals, record.unmarked)
    }

    /// A cut of a journal that no generation marks takes the first marking from its floor
    /// (ADR-079): the base is the anchor, the header base of the journal made under the parent,
    /// and the head is the last frame of the cut.
    #[test]
    fn a_cut_of_an_unmarked_journal_is_marked_from_its_floor() {
        let (dir, manager, _live) = serving();
        for (name, label, at) in [("u1", "a", 200), ("u2", "b", 201)] {
            manager
                .submit_update(command(name, add(label, 1)), at)
                .unwrap();
        }
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut { at: 1, from: first }),
        };
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut {
                    from: first.octets(),
                    at: 1,
                },
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut kept = Journal::create(&zones, &cut).unwrap();
        let checksum = kept.append(&reading.transactions[0].0).unwrap();
        drop(kept);
        manager.control.record_in_place(cut.id.octets()).unwrap();
        generation(&manager, "n1", note_at("one"), 300);
        let marks = running_marks(&manager);
        assert_eq!(
            marks.base,
            crate::generation::JournalMark {
                journal: first.octets(),
                sequence: 0,
                checksum: [0; 32],
            }
        );
        assert_eq!(
            marks.head,
            crate::generation::JournalMark {
                journal: cut.id.octets(),
                sequence: 1,
                checksum,
            }
        );
    }

    /// A generation made while the journal of a zone that no generation marks is lost keeps the
    /// anchor as base and head (ADR-079). The file holds another journal of the zone. An edit of
    /// the records of the lost zone lists it instead.
    #[test]
    fn a_generation_while_a_journal_is_lost_keeps_the_anchor() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        for edit in [false, true] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
            let anchor = crate::generation::JournalMark {
                journal: reading.header.id.octets(),
                sequence: 0,
                checksum: [0; 32],
            };
            std::fs::remove_file(journal(&dir)).unwrap();
            let other = Header {
                id: new_id(),
                ..reading.header.clone()
            };
            drop(Journal::create(&zones, &other).unwrap());
            if edit {
                with_records(&manager, "host IN A 192.0.2.80\n");
                let (journals, unmarked) = running_record(&manager);
                assert!(journals.is_empty(), "{journals:?}");
                assert_eq!(unmarked, ["example-test"]);
            } else {
                generation(&manager, "n1", note_at("one"), 300);
                let marks = running_marks(&manager);
                assert_eq!((marks.base, marks.head), (anchor, anchor));
            }
        }
    }

    /// The journal of a zone with an anchor under the parent, which the parent does not mark
    /// (ADR-079). A journal damaged after a whole frame does not read, and neither does a header
    /// cut short that the ledger records in place, nor a journal that is or is behind a link to
    /// nothing. So each keeps the anchor as base and head. A missing journal that a waiting command
    /// names is lost, and keeps the anchor too. A missing journal that took no transaction is not
    /// lost. Neither is a header cut short that is not in place, so the generation records nothing.
    /// The check of a generation refuses one over a journal that is a link to nothing. So the marks
    /// of that case come from a generation checked against its files alone.
    #[test]
    fn a_journal_of_an_anchored_zone_that_does_not_read_keeps_the_anchor() {
        let cases = [
            ("damaged", true),
            ("header cut short", true),
            ("header cut short, not in place", false),
            ("missing", false),
            ("missing, a command waits", true),
            #[cfg(unix)]
            ("behind a link to nothing", true),
            #[cfg(unix)]
            ("a link to nothing", true),
        ];
        for (case, kept) in cases {
            let (dir, manager, live) = serving();
            let revision = manager.generations.current().unwrap().unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            let mut made = Journal::create(&zones, &header).unwrap();
            if case == "damaged" {
                // Two frames, so the damage of the second leaves a whole frame before it.
                for sequence in [1, 2] {
                    made.append(&Transaction {
                        kind: Kind::Change,
                        sequence,
                        serial_before: 1,
                        serial_after: 2,
                        time: 1,
                        command: command_digest(&id("u0")),
                        removed: Vec::new(),
                        added: Vec::new(),
                    })
                    .unwrap();
                }
            }
            drop(made);
            if case != "header cut short, not in place" {
                manager.control.record_in_place(header.id.octets()).unwrap();
            }
            let anchor = crate::generation::JournalMark {
                journal: header.id.octets(),
                sequence: 0,
                checksum: [0; 32],
            };
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            match case {
                "damaged" => {
                    let last = bytes.len() - 40;
                    bytes[last] ^= 0xff;
                    std::fs::write(journal(&dir), &bytes).unwrap();
                }
                "header cut short" | "header cut short, not in place" => {
                    std::fs::write(journal(&dir), &bytes[..10]).unwrap();
                }
                "behind a link to nothing" => {
                    let directory = zones.join("example-test");
                    std::fs::remove_dir_all(&directory).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
                }
                "a link to nothing" => {
                    std::fs::remove_file(journal(&dir)).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(dir.path().join("nowhere"), journal(&dir)).unwrap();
                }
                _ => std::fs::remove_file(journal(&dir)).unwrap(),
            }
            if case == "missing, a command waits" {
                manager
                    .control
                    .record_without_revision(&id("u9"), &origin(), "update", &["example-test"], 290)
                    .unwrap();
            }
            // A link to nothing cannot be opened, so the check of the generation refuses it. The
            // zone keeps serving. Its marks come from a generation checked against its files alone.
            if case == "a link to nothing" {
                let error = manager
                    .submit(super::super::tests::command("n1", note_at("one")), 300)
                    .expect_err("the journal cannot be opened");
                assert!(
                    error.to_string().contains("can be submitted again"),
                    "{case}: {error}"
                );
                assert_eq!(stop_of(&live), Some(None), "{case}");
                generation_of_files(&manager, "n1 of the files", note_at("one"), 310);
            } else {
                generation(&manager, "n1", note_at("one"), 300);
            }
            let (journals, unmarked) = running_record(&manager);
            assert!(unmarked.is_empty(), "{case}: {unmarked:?}");
            if !kept {
                assert!(journals.is_empty(), "{case}: {journals:?}");
            } else {
                assert_eq!(journals.len(), 1, "{case}: {journals:?}");
                assert_eq!(
                    (journals[0].base, journals[0].head),
                    (anchor, anchor),
                    "{case}"
                );
            }
        }
    }

    /// A lost journal keeps the anchor, not the floor (ADR-079). The journal of the anchor was
    /// remade under the parent, so the floor is the header base of the remake, and the ledger knows
    /// sequence 3 of the remake past its end.
    #[test]
    fn a_lost_remake_keeps_the_anchor_not_the_floor() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        let remake = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
        };
        manager
            .control
            .record_replacement(
                remake.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Remake {
                    from: Some(first.octets()),
                },
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        drop(Journal::create(&zones, &remake).unwrap());
        manager.control.record_in_place(remake.id.octets()).unwrap();
        manager
            .control
            .lock_for_tests()
            .execute(
                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
                [remake.id.octets().as_slice()],
            )
            .unwrap();
        generation(&manager, "n1", note_at("one"), 300);
        let marks = running_marks(&manager);
        let anchor = crate::generation::JournalMark {
            journal: first.octets(),
            sequence: 0,
            checksum: [0; 32],
        };
        assert_eq!((marks.base, marks.head), (anchor, anchor));
    }

    /// A ledger that cannot give the chain lists a zone whose journal is missing and whose
    /// directory is there, because the journal can be one that the ledger knows in place. A zone
    /// with no directory never had a journal, and the generation records nothing for it.
    #[test]
    fn a_ledger_that_cannot_answer_lists_a_zone_with_a_missing_journal() {
        for directory in [true, false] {
            let (dir, manager, _live) = serving();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            if directory {
                std::fs::create_dir_all(zones.join("example-test")).unwrap();
            }
            manager
                .control
                .lock_for_tests()
                .execute_batch("ALTER TABLE journal_links RENAME TO journal_links_gone")
                .unwrap();
            // The marks alone: the replay refuses a generation over a ledger that fails.
            generation_of_files(&manager, "n1", note_at("one"), 300);
            let (journals, unmarked) = running_record(&manager);
            assert!(journals.is_empty(), "{journals:?}");
            if directory {
                assert_eq!(unmarked, ["example-test"]);
            } else {
                assert!(unmarked.is_empty(), "{unmarked:?}");
            }
        }
    }

    /// A remake of a zone that the parent lists, made under that parent, takes the first marking
    /// from its floor, the header base of the remake (ADR-079). An edit of the records lists the
    /// zone again, because the remake holds a transaction past its floor. A remake that is missing
    /// and not lost bound the zone again, and its files hold every known transaction, so the
    /// generation records nothing for the zone.
    #[test]
    fn a_remake_of_a_listed_zone_is_marked_from_its_floor() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        for case in ["marked", "edited", "missing"] {
            let edit = case == "edited";
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            with_records(&manager, "host IN A 192.0.2.80\n");
            assert_eq!(running_record(&manager).1, ["example-test"]);
            let revision = manager.generations.current().unwrap().unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
            let first = reading.header.id;
            let remake = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
            };
            manager
                .control
                .record_replacement(
                    remake.id.octets(),
                    "example-test",
                    0,
                    [0; 32],
                    revision,
                    state::Replacement::Remake {
                        from: Some(first.octets()),
                    },
                )
                .unwrap();
            std::fs::remove_file(journal(&dir)).unwrap();
            let mut made = Journal::create(&zones, &remake).unwrap();
            let checksum = made.append(&reading.transactions[0].0).unwrap();
            drop(made);
            manager.control.record_in_place(remake.id.octets()).unwrap();
            if case == "missing" {
                // The remake took no update, so nothing that the ledger knows is past its floor.
                std::fs::remove_file(journal(&dir)).unwrap();
                generation(&manager, "n1", note_at("one"), 300);
                let (journals, unmarked) = running_record(&manager);
                assert!(
                    journals.is_empty() && unmarked.is_empty(),
                    "{journals:?} {unmarked:?}"
                );
                continue;
            }
            if edit {
                generation(
                    &manager,
                    "records-2",
                    super::super::tests::replace(
                        "zones/example-test/records.zone",
                        &format!("{ZONE_RECORDS}host IN A 192.0.2.81\n"),
                    ),
                    300,
                );
                let (journals, unmarked) = running_record(&manager);
                assert!(journals.is_empty(), "{journals:?}");
                assert_eq!(unmarked, ["example-test"]);
            } else {
                generation(&manager, "n1", note_at("one"), 300);
                let marks = running_marks(&manager);
                let journal = remake.id.octets();
                assert_eq!(
                    (marks.base, marks.head),
                    (
                        crate::generation::JournalMark {
                            journal,
                            sequence: 0,
                            checksum: [0; 32],
                        },
                        crate::generation::JournalMark {
                            journal,
                            sequence: 1,
                            checksum,
                        },
                    )
                );
            }
        }
    }

    /// A remake of a marked journal: the marks name the journal before it, so their pairs do not
    /// count, and they are no reason for a stop (ADR-079).
    #[test]
    fn a_remade_journal_is_not_stopped_by_the_marks_before_it() {
        let (dir, _, _ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let (_manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    }

    /// A remade journal that ends short of a sequence that the ledger knows of it is lost.
    #[test]
    fn a_remade_journal_short_of_the_ledger_is_lost() {
        let (dir, remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        ledger
            .lock_for_tests()
            .execute(
                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
                [remake.as_slice()],
            )
            .unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("is lost"),
            "{}",
            replayed.stopped[0].1
        );
    }

    /// A header cut short of a remake that the ledger does not record in place is a create that
    /// did not finish: the start moves it aside, whatever the marks, and the marked zone then
    /// serves its files until the next update makes its journal again. In place, it does not read,
    /// and the zone is stopped.
    #[test]
    fn a_header_cut_short_moves_aside_unless_its_journal_is_in_place() {
        let short = |zones: &std::path::Path, header: &Header, _: &[u8]| {
            let mut bytes = Vec::new();
            header.write(&mut bytes);
            let directory = zones.join(header.zone.as_str());
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join(FILE), &bytes[..20]).unwrap();
        };
        // The zone is marked, so once the header is moved aside its journal is missing. It is not
        // lost, so the zone serves its files until the next update makes the journal again, as
        // the next start reads it too.
        let (dir, _, _ledger) = remade(false, short);
        let (_manager, _live, replayed) = restarted(&dir);
        let torn = journal(&dir).with_file_name(format!("{FILE}.torn"));
        assert!(torn.exists() && !journal(&dir).exists());
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
        assert!(replayed.at_files[0].1.contains("makes it again"));
        let (_manager, _live, again) = restarted(&dir);
        assert!(again.stopped.is_empty(), "{:?}", again.stopped);
        assert_eq!(again.at_files, replayed.at_files, "the next start agrees");

        let (dir, _, _ledger) = remade(true, short);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("cut short"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(journal(&dir).exists(), "the file stays");
    }

    /// A command left at `received` with no revision names its zones, or every zone where it
    /// names none.
    #[test]
    fn a_waiting_command_names_its_zones() {
        let (_dir, manager, _live) = serving();
        let other = zone::ZoneId::new("other-test").unwrap();
        assert!(!manager.waiting_names(&example_test()));
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        assert!(manager.waiting_names(&example_test()));
        assert!(!manager.waiting_names(&other));
        manager
            .control
            .lock_for_tests()
            .execute("DELETE FROM command_zones", [])
            .unwrap();
        assert!(
            manager.waiting_names(&other),
            "a command that names no zone"
        );
    }

    /// A mark whose pair counts and that the journal does not hold, with the same sequence and
    /// another checksum, stops the zone.
    #[test]
    fn a_counting_mark_that_the_journal_does_not_hold_stops_the_zone() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        let path = journal(&dir);
        let (header, mut reading) = {
            let bytes = std::fs::read(&path).unwrap();
            let reading = zone::journal::read(&bytes).unwrap();
            (reading.header.clone(), reading)
        };
        let (mut changed, _) = reading.transactions.remove(0);
        changed.time += 1;
        std::fs::remove_file(&path).unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let mut rewritten = Journal::create(&zones, &header).unwrap();
        rewritten.append(&changed).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("marks"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));
    }

    /// A remade journal that carries a frame replays it from its floor, the base of the remake.
    #[test]
    fn a_remade_journal_replays_its_frames_from_its_floor() {
        // The remake carries the one transaction of the journal before it, which adds `a` onto
        // the files that the generation holds.
        let (dir, _, _ledger) = remade(true, |zones, header, old| {
            let (transaction, _) = zone::journal::read(old).unwrap().transactions.remove(0);
            let mut journal = Journal::create(zones, header).unwrap();
            journal.append(&transaction).unwrap();
        });
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "a"), "the frame of the remake was replayed");
    }

    /// With a ledger that cannot be read, a missing journal stops only a zone that had one: a
    /// zone that the revision marks keeps its stop, and a zone that never had a journal serves
    /// its files (ADR-080). A header cut short stays where it is, and stops its zone.
    #[test]
    fn a_ledger_that_cannot_be_read_stops_only_a_zone_that_had_a_journal() {
        let break_ledger = |dir: &tempfile::TempDir| {
            state::ControlStore::open(&dir.path().join("state"))
                .unwrap()
                .lock_for_tests()
                .execute("ALTER TABLE journals RENAME TO journals_gone", [])
                .unwrap();
        };
        let (dir, manager, _live) = serving();
        drop(manager);
        break_ledger(&dir);
        let (_manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        let whole = std::fs::read(journal(&dir)).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        break_ledger(&dir);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("is lost"),
            "{}",
            replayed.stopped[0].1
        );

        std::fs::write(journal(&dir), &whole[..20]).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("cut short"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(journal(&dir).exists(), "the header stays where it is");
    }

    /// With no ledger, an unmarked zone whose journal took an answered update and lost its file
    /// stops, because the directory of the zone says it had a journal. A zone that a head names
    /// stops too. A header cut short of such a zone stays where it is.
    #[test]
    fn with_no_ledger_a_zone_with_a_journal_directory_stops() {
        let break_ledger = |dir: &tempfile::TempDir| {
            state::ControlStore::open(&dir.path().join("state"))
                .unwrap()
                .lock_for_tests()
                .execute("ALTER TABLE journals RENAME TO journals_gone", [])
                .unwrap();
        };
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let whole = std::fs::read(journal(&dir)).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        break_ledger(&dir);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
        assert!(
            replayed.stopped[0].1.contains("is lost"),
            "{}",
            replayed.stopped[0].1
        );

        std::fs::write(journal(&dir), &whole[..20]).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("cut short"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(journal(&dir).exists(), "the header stays where it is");

        // The directory gone too, but a head of this process names the zone.
        std::fs::remove_dir_all(journal(&dir).parent().unwrap()).unwrap();
        let head = Head::At {
            place: JournalPlace {
                journal: [1; 16],
                sequence: 1,
            },
            history: [0; 32],
            revision: 1,
        };
        let (_manager, _live, replayed) =
            restarted_with(&dir, |manager| manager.set_head(&example_test(), head));
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
        // Without the head, the zone serves its files and takes no update.
        let (_manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1);
    }

    /// A file whose header base is not the floor that the ledger records does not hold the point
    /// that its files start from, and the zone stops.
    #[test]
    fn a_journal_that_does_not_hold_its_floor_stops_the_zone() {
        let (dir, _, _ledger) = remade(true, |zones, header, _| {
            let moved = Header {
                base: 3,
                base_checksum: [3; 32],
                ..header.clone()
            };
            drop(Journal::create(zones, &moved).unwrap());
        });
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("does not hold the point"),
            "{}",
            replayed.stopped[0].1
        );
    }

    /// After a start, a remade journal takes updates: the marks of the journal before it do not
    /// count, and the zone served holds the remake, which holds nothing past its floor. Once the
    /// ledger knows a sequence past its end, the next update is refused as lost.
    #[test]
    fn a_remade_journal_takes_updates_until_it_is_lost() {
        let (dir, remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(
            manager
                .submit_update(command("u2", add("b", 2)), 300)
                .unwrap(),
            UpdateDone::Applied
        );
        assert_eq!(
            manager.control.places_of(&id("u2")).unwrap()[0].journal,
            remake
        );

        ledger
            .lock_for_tests()
            .execute(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                [remake.as_slice()],
            )
            .unwrap();
        let error = manager
            .submit_update(command("u3", add("c", 3)), 310)
            .expect_err("the journal is lost");
        assert!(error.to_string().contains("is lost"), "{error}");
    }

    /// A missing journal of a zone with an anchor, that the ledger records in place and that is
    /// not lost, leaves the zone at its files: the health report names it. A command that waits at
    /// `received` and names the zone makes the journal lost for the remake (ADR-079), so the
    /// update makes no remake, and `bound`, which reads no waiting command, refuses it as missing.
    #[test]
    fn a_missing_journal_in_place_leaves_its_zone_at_its_files() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
        let states = manager.zone_states(&live.snapshot());
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].1, ZoneState::AtFiles);
        // A command that waits at `received` and names the zone does not make the journal lost
        // for `bound`, because the update that `bound` binds waits there itself.
        manager
            .control
            .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 250)
            .unwrap();
        let error = manager
            .submit_update(command("u1", add("a", 1)), 300)
            .expect_err("the zone takes no update");
        assert!(error.to_string().contains("missing"), "{error}");
        assert!(!error.to_string().contains("lost"), "{error}");
    }

    /// The check before a remake writes nothing, and a remake comes only where each part holds
    /// (ADR-079). The setup is a journal in place under the running revision, missing after a
    /// restart, and not lost. With no check that fails, the update makes the remake and applies. A
    /// head that did not settle, a stopped zone, a `pending.jnl`, and a link to nothing or a file
    /// in place of the directory of the zone or of `zones/` make no remake. A remake whose ledger
    /// write fails answers SERVFAIL and writes no row of the update, and the next update finishes
    /// what it left and applies. A retry of an update that the ledger holds as activated makes no
    /// remake, and is answered from the ledger. An update that the policy refuses makes no remake,
    /// and neither does one whose sender a generation took out of `query_from`.
    #[test]
    fn a_remake_comes_only_after_its_check() {
        for case in [
            "remade",
            "unsettled",
            "stopped",
            "fails",
            "retry",
            "pending",
            #[cfg(unix)]
            "a link to nothing",
            #[cfg(unix)]
            "zones a link to nothing",
            "not a directory",
            "refused",
            "outside query_from",
        ] {
            let (dir, manager, _live) = serving();
            // Before the journal is recorded, so its anchor is under the revision that narrows.
            if case == "outside query_from" {
                generation(
                    &manager,
                    "narrow",
                    super::super::tests::replace(
                        "server.toml",
                        "[zones]\nquery_from = [\"198.51.100.0/24\"]\n",
                    ),
                    120,
                );
            }
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let revision = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(header.id.octets()).unwrap();
            drop(manager);
            std::fs::remove_file(journal(&dir)).unwrap();
            let (manager, live, _replayed) = restarted(&dir);
            let rows = |manager: &ConfigManager| -> i64 {
                manager
                    .control
                    .lock_for_tests()
                    .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                    .unwrap()
            };
            let payload = Payload::ZoneUpdate {
                zone: example_test(),
                update: add("a", 1),
                sender: sender(),
                transport: Transport::Tcp,
            };
            match case {
                "unsettled" => manager.set_head(
                    &example_test(),
                    Head::Unsettled {
                        known: JournalPlace {
                            journal: header.id.octets(),
                            sequence: 0,
                        },
                    },
                ),
                "stopped" => {
                    let mut snapshot = (*live.snapshot()).clone();
                    let stops = [(example_test(), Arc::from("a test stops it"))];
                    snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
                    live.publish(snapshot);
                }
                "fails" => manager
                    .control
                    .lock_for_tests()
                    .execute_batch(
                        "CREATE TRIGGER no_remake BEFORE INSERT ON journal_links
                         BEGIN SELECT RAISE(ABORT, 'no remake'); END;",
                    )
                    .unwrap(),
                "pending" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::write(directory.join("pending.jnl"), b"").unwrap();
                }
                "a link to nothing" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::remove_dir_all(&directory).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
                }
                "zones a link to nothing" => {
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    std::fs::remove_dir_all(&zones).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(dir.path().join("nowhere"), &zones).unwrap();
                }
                "not a directory" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::remove_dir_all(&directory).unwrap();
                    std::fs::write(&directory, b"a file").unwrap();
                }
                "retry" => {
                    let summary = super::super::summarize(&payload);
                    manager
                        .control
                        .record_without_revision(
                            &id("u1"),
                            &origin(),
                            &summary,
                            &["example-test"],
                            250,
                        )
                        .unwrap();
                    manager
                        .control
                        .set_state(&id("u1"), CommandState::Activated, None, 260)
                        .unwrap();
                }
                _ => {}
            }
            let sent = match case {
                "refused" => sent_by(command("u1", add("a", 1)), stranger(), Transport::Tcp),
                _ => command("u1", add("a", 1)),
            };
            let result = manager.submit_update(sent, 300);
            let made = journal(&dir).exists();
            match case {
                "remade" => {
                    result.unwrap();
                    assert!(made, "{case}");
                    assert_eq!(rows(&manager), 2, "{case}");
                }
                "fails" => {
                    let error = result.expect_err("the remake fails");
                    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
                    assert!(manager.control.get(&id("u1")).unwrap().is_none(), "{case}");
                    assert!(!made, "{case}");
                    assert_eq!(rows(&manager), 1, "{case}");
                    // Step 1 left a `.new` that the ledger does not record. The next update moves
                    // it aside, makes the remake, and applies.
                    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
                    assert!(new.exists(), "{case}");
                    manager
                        .control
                        .lock_for_tests()
                        .execute_batch("DROP TRIGGER no_remake")
                        .unwrap();
                    manager
                        .submit_update(command("u2", add("b", 2)), 310)
                        .unwrap();
                    assert!(journal(&dir).exists() && !new.exists(), "{case}");
                    assert_eq!(rows(&manager), 2, "{case}");
                }
                "retry" => {
                    assert!(matches!(result, Ok(UpdateDone::Repeated)), "{result:?}");
                    assert!(!made, "{case}");
                    assert_eq!(rows(&manager), 1, "{case}");
                }
                _ => {
                    let error = result.expect_err("no remake, so the update is refused");
                    assert!(
                        !error.to_string().contains("cannot be made again"),
                        "{case}: no remake was tried: {error}"
                    );
                    assert!(
                        !error.to_string().contains("a new journal of zone"),
                        "{case}: no new journal was read: {error}"
                    );
                    assert!(!made, "{case}");
                    assert_eq!(rows(&manager), 1, "{case}");
                    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
                    assert!(!new.exists(), "{case}");
                }
            }
        }
    }

    /// A check of a remake that reads the journal as lost for a kept command, a remake that fails,
    /// and a finish of a `.new` that fails each name the zone at its files with the reason, in
    /// place of the reason of the start (ADR-079). The kept command stands for an update of this
    /// run whose outcome was not recorded: the start would stop the zone for one of an earlier run.
    /// The next update that passes the check ends the entry, or one that `bound` accepts once the
    /// file is back. In the case of the failure, the row of that update fails too, so `bound` never
    /// accepts the zone, and only the pass of the check ends the entry.
    #[test]
    fn a_refused_or_failed_remake_is_named_until_an_update_passes_the_check() {
        for case in ["kept command", "file back", "fails", "unfinished"] {
            let (dir, manager, _live) = serving();
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let revision = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(header.id.octets()).unwrap();
            drop(manager);
            std::fs::remove_file(journal(&dir)).unwrap();
            let (manager, live, _replayed) = restarted(&dir);
            let states = |manager: &ConfigManager| -> Vec<(ZoneState, String)> {
                manager
                    .zone_states(&live.snapshot())
                    .into_iter()
                    .map(|(_, state, reason)| (state, reason.to_string()))
                    .collect()
            };
            let start = states(&manager);
            assert_eq!(start.len(), 1, "{case}: {start:?}");
            assert!(start[0].1.contains("makes it again"), "{case}: {start:?}");
            let new = journal(&dir).with_file_name(format!("{FILE}.new"));
            match case {
                "kept command" | "file back" => {
                    manager
                        .control
                        .record_without_revision(
                            &id("u0"),
                            &origin(),
                            "update",
                            &["example-test"],
                            250,
                        )
                        .unwrap();
                }
                "fails" => manager
                    .control
                    .lock_for_tests()
                    .execute_batch(
                        "CREATE TRIGGER no_remake BEFORE INSERT ON journal_links
                         BEGIN SELECT RAISE(ABORT, 'no remake'); END;",
                    )
                    .unwrap(),
                _ => std::fs::create_dir(&new).unwrap(),
            }
            manager
                .submit_update(command("u1", add("a", 1)), 300)
                .expect_err("no remake is made");
            let named = states(&manager);
            assert_eq!(named.len(), 1, "{case}: {named:?}");
            assert_eq!(named[0].0, ZoneState::AtFiles, "{case}");
            let reason = &named[0].1;
            match case {
                "kept command" | "file back" => {
                    assert!(reason.contains("is lost"), "{case}: {reason}");
                    assert!(reason.contains("waiting command"), "{case}: {reason}");
                }
                "fails" => {
                    assert!(reason.contains("did not finish"), "{case}: {reason}");
                    assert!(reason.contains("no remake"), "{case}: {reason}");
                }
                _ => assert!(reason.contains("cannot be finished"), "{case}: {reason}"),
            }
            match case {
                "kept command" => {
                    manager
                        .control
                        .set_state(&id("u0"), CommandState::Failed, Some("settled"), 305)
                        .unwrap();
                    manager
                        .submit_update(command("u2", add("b", 2)), 310)
                        .unwrap();
                }
                "file back" => {
                    // The check returns while the file is there, and `bound` accepts the zone.
                    drop(Journal::create(&zones, &header).unwrap());
                    manager
                        .submit_update(command("u2", add("b", 2)), 310)
                        .unwrap();
                }
                "fails" => {
                    manager
                        .control
                        .lock_for_tests()
                        .execute_batch(
                            "DROP TRIGGER no_remake;
                             CREATE TRIGGER no_row BEFORE INSERT ON commands
                             BEGIN SELECT RAISE(ABORT, 'no row'); END;",
                        )
                        .unwrap();
                    let error = manager
                        .submit_update(command("u2", add("b", 2)), 310)
                        .expect_err("the row of the update fails");
                    assert!(error.to_string().contains("no row"), "{error}");
                    assert!(journal(&dir).exists(), "{case}: the remake is made");
                }
                _ => {
                    std::fs::remove_dir(&new).unwrap();
                    manager
                        .submit_update(command("u2", add("b", 2)), 310)
                        .unwrap();
                }
            }
            assert!(
                states(&manager).is_empty(),
                "{case}: {:?}",
                states(&manager)
            );
        }
    }

    /// The manager of a journal command: the root opened with no server and no start.
    fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
        ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap()
    }

    /// A marked zone: an update makes journal 1, and a generation marks it. Gives its id.
    fn marked() -> (tempfile::TempDir, [u8; 16]) {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        (dir, first)
    }

    /// A zone with an anchor takes a remake only where the start stops it for its journal
    /// (ADR-079): a lost journal, a missing one whose transaction the ledger knows, or a file of
    /// another zone. The remake replaces the current journal, counts the known transactions past
    /// its floor, and names the waiting commands. A journal that replays, or one missing that
    /// holds no transaction, which the next update makes again, is refused. So are a zone that the
    /// revision does not hold, a command with a revision that a start has not settled, and a
    /// `pending.jnl`.
    #[test]
    fn a_zone_with_an_anchor_is_remade_only_where_its_journal_stops_it() {
        let decide = |case: &str| {
            let (dir, first) = match case {
                // A journal in place under the running revision that holds no transaction.
                "missing and empty" => {
                    let (dir, manager, _live) = serving();
                    let header = Header {
                        zone: example_test(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let revision = manager.generations.current().unwrap().unwrap();
                    manager
                        .control
                        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                        .unwrap();
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    drop(Journal::create(&zones, &header).unwrap());
                    manager.control.record_in_place(header.id.octets()).unwrap();
                    (dir, header.id.octets())
                }
                _ => marked(),
            };
            let manager = stopped(&dir);
            let zone = match case {
                "not held" => zone::ZoneId::new("nope-test").unwrap(),
                _ => example_test(),
            };
            match case {
                "lost" | "waiting" => {
                    manager
                        .control
                        .lock_for_tests()
                        .execute(
                            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                            [first.as_slice()],
                        )
                        .unwrap();
                }
                "other zone" => {
                    std::fs::remove_file(journal(&dir)).unwrap();
                    let other = Header {
                        zone: zone::ZoneId::new("other-test").unwrap(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    let made = Journal::create(&zones, &other).unwrap();
                    drop(made);
                    let other_file = zones.join("other-test").join(FILE);
                    std::fs::rename(other_file, journal(&dir)).unwrap();
                }
                "missing" | "missing and empty" => std::fs::remove_file(journal(&dir)).unwrap(),
                // The row of journal 1 names no zone, and the file holds it under the header of
                // another zone.
                "no zone" => {
                    manager
                        .control
                        .lock_for_tests()
                        .execute(
                            "UPDATE journals SET zone = NULL WHERE journal = ?1",
                            [first.as_slice()],
                        )
                        .unwrap();
                    let bytes = std::fs::read(journal(&dir)).unwrap();
                    let (own, _) = Header::read(&bytes).unwrap();
                    std::fs::remove_file(journal(&dir)).unwrap();
                    let other = Header {
                        zone: zone::ZoneId::new("other-test").unwrap(),
                        ..own
                    };
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    drop(Journal::create(&zones, &other).unwrap());
                    std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
                }
                "unsettled" => {
                    manager
                        .control
                        .record(&id("c9"), &origin(), "a change", 260)
                        .unwrap();
                }
                "pending" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::write(directory.join("pending.jnl"), b"").unwrap();
                }
                // A row from before migration 5, lost: with no file, with the file of this zone, or
                // with a file of another journal of another zone, the remake gives it its zone.
                "no zone, missing" | "no zone, own file" | "no zone, other journal" => {
                    let ledger = manager.control.lock_for_tests();
                    ledger
                        .execute(
                            "UPDATE journals SET zone = NULL WHERE journal = ?1",
                            [first.as_slice()],
                        )
                        .unwrap();
                    ledger
                        .execute(
                            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                            [first.as_slice()],
                        )
                        .unwrap();
                    drop(ledger);
                    if case != "no zone, own file" {
                        std::fs::remove_file(journal(&dir)).unwrap();
                    }
                    if case == "no zone, other journal" {
                        let other = Header {
                            zone: zone::ZoneId::new("other-test").unwrap(),
                            id: new_id(),
                            base: 0,
                            base_checksum: [0; 32],
                            replacement: None,
                        };
                        let zones = dir.path().join("state").join(crate::zones::DIR);
                        drop(Journal::create(&zones, &other).unwrap());
                        std::fs::rename(zones.join("other-test").join(FILE), journal(&dir))
                            .unwrap();
                    }
                }
                // A crafted cut of journal 1 with the id of zeros, no journal of the chain.
                "zero id" => {
                    std::fs::remove_file(journal(&dir)).unwrap();
                    let zeros = Header {
                        zone: example_test(),
                        id: zone::journal::JournalId::new([0; 16]),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: Some(zone::journal::Replacement::Cut {
                            at: 1,
                            from: zone::journal::JournalId::new(first),
                        }),
                    };
                    // Written by hand, because the writer refuses a header it cannot read back.
                    let mut bytes = Vec::new();
                    zeros.write(&mut bytes);
                    std::fs::write(journal(&dir), &bytes).unwrap();
                }
                "not a directory" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::remove_dir_all(&directory).unwrap();
                    std::fs::write(&directory, b"a file").unwrap();
                }
                #[cfg(unix)]
                "a link to nothing" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::remove_dir_all(&directory).unwrap();
                    std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
                }
                _ => {}
            }
            if case == "waiting" {
                manager
                    .control
                    .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 260)
                    .unwrap();
                // A command of another zone is not named. One that names no zone, from before
                // migration 5, waits for every zone and is named.
                manager
                    .control
                    .record_without_revision(&id("u8"), &origin(), "update", &["other-test"], 261)
                    .unwrap();
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "INSERT INTO commands (id, origin, actor, summary, state, received_at)
                         VALUES ('u9', 'api', 'dfisenko', 'update', 'received', 262)",
                        [],
                    )
                    .unwrap();
            }
            (manager.decide_remake(&zone), first)
        };
        for (case, count) in [
            ("lost", 9),
            ("waiting", 9),
            ("other zone", 1),
            ("missing", 1),
            ("no zone, missing", 9),
            ("no zone, own file", 9),
            ("no zone, other journal", 9),
            ("zero id", 1),
        ] {
            let (decided, first) = decide(case);
            let RemakeDecision::Remake(remake) = decided.unwrap() else {
                panic!("{case}: a remake is decided");
            };
            assert_eq!(remake.from, Some(first), "{case}");
            assert_eq!(remake.gone, Gone::PastTheFloor { count }, "{case}");
            let waiting = match case {
                "waiting" => vec![id("u0"), id("u9")],
                _ => Vec::new(),
            };
            assert_eq!(remake.waiting, waiting, "{case}");
        }
        for (case, words) in [
            ("replays", "does not stop it"),
            ("missing and empty", "serves its files"),
            ("no zone", "with no zone"),
            ("not held", "holds no zone"),
            ("unsettled", "settles it first"),
            ("pending", "pending.jnl"),
            ("not a directory", "not a directory"),
            #[cfg(unix)]
            ("a link to nothing", "link to nothing"),
        ] {
            let error = decide(case).0.expect_err("refused");
            assert!(
                matches!(error, JournalCommandError::Refused(_)),
                "{case}: {error}"
            );
            assert!(error.to_string().contains(words), "{case}: {error}");
        }
    }

    /// A read of the ledger that fails inside the reading of the start is no stop for its journal
    /// to a remake, which answers it as unreadable, with the reason that the start gives. The
    /// cases are the highest sequences of a journal that replays, and the zones of a waiting
    /// command where the journal is missing.
    #[test]
    fn a_ledger_that_fails_inside_the_reading_of_the_start_decides_no_remake() {
        for case in ["highest", "waiting"] {
            let dir = match case {
                "highest" => marked().0,
                _ => {
                    let (dir, manager, _live) = serving();
                    let header = Header {
                        zone: example_test(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let revision = manager.generations.current().unwrap().unwrap();
                    manager
                        .control
                        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                        .unwrap();
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    drop(Journal::create(&zones, &header).unwrap());
                    manager.control.record_in_place(header.id.octets()).unwrap();
                    manager
                        .control
                        .record_without_revision(
                            &id("u0"),
                            &origin(),
                            "update",
                            &["example-test"],
                            250,
                        )
                        .unwrap();
                    std::fs::remove_file(journal(&dir)).unwrap();
                    dir
                }
            };
            let manager = stopped(&dir);
            let table = match case {
                "highest" => "journal_highest",
                _ => "command_zones",
            };
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("DROP TABLE {table}"))
                .unwrap();
            let error = manager
                .decide_remake(&example_test())
                .expect_err("the ledger cannot say");
            assert!(
                matches!(error, JournalCommandError::Unreadable(_)),
                "{case}: {error}"
            );
            let words = match case {
                "highest" => "the ledger cannot say where the journal ends",
                _ => "a waiting command can have written to it",
            };
            assert!(error.to_string().contains(words), "{case}: {error}");
        }
    }

    /// The reading of the start of zone `example-test`, as `decide_remake` runs it.
    fn reading_of(manager: &ConfigManager) -> Result<OneReplay, Stop> {
        let revision = manager.generations.current().unwrap().unwrap();
        let snapshot = super::super::tests::served_of(manager, revision);
        let served = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .clone();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        let zones = manager.roots.state.path.join(crate::zones::DIR);
        manager.replay_one(
            &zones,
            &served,
            ZoneRecord::in_generation(&record, &example_test()),
            revision,
            ReadFor::Start,
        )
    }

    /// A stop that comes after a read of the ledger that failed is a failure, not a stop for the
    /// journal. A cut made after the marks replays, and with the links unread, the rules without
    /// an anchor would read it as a journal that does not hold its marks. A marked zone with no
    /// file and no ledger is lost for the start, and a journal with no first revision whose
    /// highest sequence is unread is past its end. A journal lost past its end stays a stop for
    /// the journal where only the waiting commands are unread, because they decide nothing there.
    #[test]
    fn a_stop_after_a_failed_read_of_the_ledger_is_a_failure() {
        let failed = |stop: Option<Stop>| matches!(stop, Some(Stop::Failed(_)));
        // A cut of journal 1 at 2, which holds 1 and 2, made after a generation marked 1.
        let (dir, first) = marked();
        let (manager, _live, _replayed) = restarted(&dir);
        manager
            .submit_update(command("u2", add("b", 2)), 260)
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut {
                at: 2,
                from: zone::journal::JournalId::new(first),
            }),
        };
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut { from: first, at: 2 },
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut kept = Journal::create(&zones, &cut).unwrap();
        for (transaction, _) in &reading.transactions {
            kept.append(transaction).unwrap();
        }
        drop(kept);
        manager.control.record_in_place(cut.id.octets()).unwrap();
        drop(manager);
        let manager = stopped(&dir);
        assert!(reading_of(&manager).is_ok(), "the cut replays");
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TABLE journal_links")
            .unwrap();
        assert!(failed(reading_of(&manager).err()), "links unread");

        // A marked zone with no file and no ledger.
        let (dir, _) = marked();
        std::fs::remove_file(journal(&dir)).unwrap();
        let manager = stopped(&dir);
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TABLE journal_links; DROP TABLE journals")
            .unwrap();
        assert!(failed(reading_of(&manager).err()), "no ledger");

        // A journal with no first revision, whose highest sequence is unread.
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let manager = stopped(&dir);
        assert!(reading_of(&manager).is_ok(), "the zone serves its files");
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TABLE journal_highest")
            .unwrap();
        assert!(failed(reading_of(&manager).err()), "highest unread");

        // A header cut short of a marked zone, with no ledger to say whether it is in place.
        let (dir, _) = marked();
        let whole = std::fs::read(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &whole[..3]).unwrap();
        let manager = stopped(&dir);
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TABLE journal_links; DROP TABLE journals")
            .unwrap();
        assert!(
            failed(reading_of(&manager).err()),
            "a header cut short, no ledger"
        );

        // A marked journal past its end, with the links unread: a stop after the chain failed.
        let (dir, first) = marked();
        let manager = stopped(&dir);
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = x'{}';
                 DROP TABLE journal_links",
                first
                    .iter()
                    .map(|octet| format!("{octet:02x}"))
                    .collect::<String>()
            ))
            .unwrap();
        assert!(
            failed(reading_of(&manager).err()),
            "past its end, links unread"
        );

        // A journal that reads and replays, and that cannot be opened for its appends.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (dir, _) = marked();
            std::fs::set_permissions(journal(&dir), std::fs::Permissions::from_mode(0o444))
                .unwrap();
            let manager = stopped(&dir);
            assert!(failed(reading_of(&manager).err()), "read-only");
            let error = manager
                .decide_remake(&example_test())
                .expect_err("a file that cannot be opened decides no remake");
            assert!(
                matches!(error, JournalCommandError::Unreadable(_)),
                "{error}"
            );
        }

        // Missing, in place, and waited for, with a ledger that reads: a stop for the journal.
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        drop(Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        manager
            .control
            .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 250)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        drop(manager);
        assert!(
            matches!(reading_of(&stopped(&dir)).err(), Some(Stop::Journal(_))),
            "waited for"
        );

        // Lost past its end, with the waiting commands unread.
        let (dir, first) = marked();
        let manager = stopped(&dir);
        manager
            .control
            .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 260)
            .unwrap();
        let ledger = manager.control.lock_for_tests();
        ledger
            .execute(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                [first.as_slice()],
            )
            .unwrap();
        ledger.execute_batch("DROP TABLE command_zones").unwrap();
        drop(ledger);
        assert!(
            matches!(reading_of(&manager).err(), Some(Stop::Journal(_))),
            "lost past its end"
        );
    }

    /// A file whose header has the id of zeros does not read: no generation marks it, the start
    /// stops the zone, no update appends to it, and a remake replaces none. Review found such a
    /// header marked by a generation, appended to by an update, and named as the journal that a
    /// remake replaces, which the ledger refuses.
    #[test]
    fn a_header_with_the_id_of_zeros_does_not_read() {
        let (dir, manager, _live) = serving();
        let zeros = Header {
            zone: example_test(),
            id: zone::journal::JournalId::new([0; 16]),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut bytes = Vec::new();
        zeros.write(&mut bytes);
        std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
        generation(&manager, "note", note(), 150);
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        // The generation lists the zone, because nothing says which transactions its files hold.
        assert_eq!(record.unmarked, ["example-test"]);
        assert!(
            record
                .journals
                .iter()
                .all(|marks| marks.base.journal != [0; 16] && marks.head.journal != [0; 16]),
            "{:?}",
            record.journals
        );
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        assert!(
            replayed.stopped[0].1.contains("does not read"),
            "{:?}",
            replayed.stopped
        );
        assert!(
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .is_err()
        );
        assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());
        drop(manager);
        let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
        else {
            panic!("a remake is decided");
        };
        assert_eq!((remake.from, remake.gone), (None, Gone::Nothing));
    }

    /// The count of a remake reads the pairs that the lost rule reads (ADR-079). For a cut, the
    /// point of the cut counts: journal 1 holds 1 to 3, a generation marks its head at 1, and a
    /// cut at 2 that holds 1 and 2 goes missing, so 2 known transactions are gone. For a remake
    /// whose journal knows sequence 2, a pair of the journal behind the remake does not count.
    #[test]
    fn the_count_of_a_remake_reads_the_cut_point_and_no_pair_behind_a_remake() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "n1", note_at("one"), 250);
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        manager
            .submit_update(command("u2", add("b", 2)), 260)
            .unwrap();
        manager
            .submit_update(command("u3", add("c", 3)), 261)
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut { at: 2, from: first }),
        };
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut {
                    from: first.octets(),
                    at: 2,
                },
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut kept = Journal::create(&zones, &cut).unwrap();
        kept.append(&reading.transactions[0].0).unwrap();
        kept.append(&reading.transactions[1].0).unwrap();
        drop(kept);
        manager.control.record_in_place(cut.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let RemakeDecision::Remake(remake) = stopped(&dir).decide_remake(&example_test()).unwrap()
        else {
            panic!("a remake of the missing cut is decided");
        };
        assert_eq!(remake.from, Some(cut.id.octets()));
        assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });

        let (dir, remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let first = ledger.replacement(remake).unwrap();
        let Some(state::Replacement::Remake { from: Some(first) }) = first else {
            panic!("the remake replaces journal 1");
        };
        let highest = |journal: [u8; 16], sequence: u64| {
            ledger
                .lock_for_tests()
                .execute(
                    &format!(
                        "INSERT INTO journal_highest (journal, sequence) VALUES (?1, {sequence})
                         ON CONFLICT (journal) DO UPDATE SET sequence = {sequence}"
                    ),
                    [journal.as_slice()],
                )
                .unwrap();
        };
        highest(remake, 2);
        highest(first, 9);
        drop(ledger);
        let RemakeDecision::Remake(decided) = stopped(&dir).decide_remake(&example_test()).unwrap()
        else {
            panic!("a remake of the lost remake is decided");
        };
        assert_eq!(decided.from, Some(remake));
        assert_eq!(decided.gone, Gone::PastTheFloor { count: 2 });
    }

    /// A zone with no anchor takes a remake (ADR-079). It replaces the journal of the zone that
    /// the file holds, or else the last journal that the ledger records for the zone, where that
    /// has no link out, and names the highest sequence that the ledger knows of it. A zone that
    /// never had a journal replaces none. A journal that the ledger records with no zone is
    /// replaced where the file holds it with a header of this zone. Under the header of another
    /// zone, it is no journal of this zone, and the remake replaces none.
    #[test]
    fn a_zone_with_no_anchor_replaces_its_last_journal() {
        for case in [
            "no journal",
            "in the file",
            "missing",
            "no zone",
            "no zone, other file",
        ] {
            let (dir, manager, _live) = serving();
            let made_under = manager.generations.current().unwrap().unwrap();
            generation(&manager, "note", note(), 150);
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let journal_id = header.id.octets();
            if case != "no journal" {
                // Made under the revision before the running one, so the zone has no anchor.
                manager
                    .control
                    .record_journal(journal_id, "example-test", 0, [0; 32], made_under)
                    .unwrap();
                let zones = dir.path().join("state").join(crate::zones::DIR);
                drop(Journal::create(&zones, &header).unwrap());
                manager.control.record_in_place(journal_id).unwrap();
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 4)",
                        [journal_id.as_slice()],
                    )
                    .unwrap();
            }
            match case {
                "missing" => std::fs::remove_file(journal(&dir)).unwrap(),
                "no zone" | "no zone, other file" => {
                    manager
                        .control
                        .lock_for_tests()
                        .execute(
                            "UPDATE journals SET zone = NULL WHERE journal = ?1",
                            [journal_id.as_slice()],
                        )
                        .unwrap();
                }
                _ => {}
            }
            if case == "no zone, other file" {
                // The file holds the journal under the header of another zone.
                let other = Header {
                    zone: zone::ZoneId::new("other-test").unwrap(),
                    ..header.clone()
                };
                let zones = dir.path().join("state").join(crate::zones::DIR);
                drop(Journal::create(&zones, &other).unwrap());
                std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
            }
            drop(manager);
            let decided = stopped(&dir).decide_remake(&example_test());
            let gone = Gone::Replaced {
                journal: journal_id,
                highest: Some(4),
            };
            match case {
                "no journal" => {
                    let RemakeDecision::Remake(remake) = decided.unwrap() else {
                        panic!("{case}: a remake is decided");
                    };
                    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
                }
                "no zone, other file" => {
                    let RemakeDecision::Remake(remake) = decided.unwrap() else {
                        panic!("{case}: a remake is decided");
                    };
                    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
                }
                _ => {
                    let RemakeDecision::Remake(remake) = decided.unwrap() else {
                        panic!("{case}: a remake is decided");
                    };
                    assert_eq!(remake.from, Some(journal_id), "{case}");
                    assert_eq!(remake.gone, gone, "{case}");
                }
            }
        }
    }

    /// With no anchor, the journal that the file holds comes before the last journal that the
    /// ledger records, where it has no link out (ADR-079). Journals a and b are recorded under the
    /// revision before the running one, and the file holds a. Where b is no link of a, the remake
    /// replaces a, a damaged a too, and names the commands that wait for the zone. So does a where
    /// the ledger holds no row of it. Where b replaces a, a has a link out, and the remake replaces
    /// b. A file whose header has the id of zeros or names another zone, or whose journal the
    /// ledger records for another zone, names no journal of this zone, and the remake replaces b.
    #[test]
    fn a_zone_with_no_anchor_replaces_the_journal_in_its_file_first() {
        for case in [
            "open",
            "damaged",
            "no row",
            "linked",
            "zero id",
            "other zone row",
            "other zone file",
        ] {
            let (dir, manager, _live) = serving();
            let made_under = manager.generations.current().unwrap().unwrap();
            generation(&manager, "note", note(), 150);
            let a = match case {
                "zero id" => zone::journal::JournalId::new([0; 16]),
                _ => new_id(),
            };
            let b = new_id().octets();
            let zone_of_a = match case {
                "other zone row" => "other-test",
                _ => "example-test",
            };
            if !matches!(case, "zero id" | "no row") {
                manager
                    .control
                    .record_journal(a.octets(), zone_of_a, 0, [0; 32], made_under)
                    .unwrap();
            }
            if case == "linked" {
                manager
                    .control
                    .record_replacement(
                        b,
                        "example-test",
                        0,
                        [0; 32],
                        made_under,
                        state::Replacement::Remake {
                            from: Some(a.octets()),
                        },
                    )
                    .unwrap();
            } else {
                manager
                    .control
                    .record_journal(b, "example-test", 0, [0; 32], made_under)
                    .unwrap();
            }
            let header = Header {
                zone: match case {
                    "other zone file" => zone::ZoneId::new("other-test").unwrap(),
                    _ => example_test(),
                },
                id: a,
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let zones = dir.path().join("state").join(crate::zones::DIR);
            if case == "zero id" {
                // Written by hand, because the writer refuses a header it cannot read back.
                let mut bytes = Vec::new();
                header.write(&mut bytes);
                std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
                std::fs::write(journal(&dir), &bytes).unwrap();
            } else {
                drop(Journal::create(&zones, &header).unwrap());
            }
            if case == "other zone file" {
                std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
                std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
            }
            if case == "damaged" {
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(journal(&dir))
                    .unwrap();
                std::io::Write::write_all(&mut file, &[0xff; 64]).unwrap();
            }
            if case == "open" {
                manager
                    .control
                    .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 160)
                    .unwrap();
                manager
                    .control
                    .record_without_revision(&id("u8"), &origin(), "update", &["other-test"], 161)
                    .unwrap();
            }
            drop(manager);
            let RemakeDecision::Remake(remake) =
                stopped(&dir).decide_remake(&example_test()).unwrap()
            else {
                panic!("{case}: a remake is decided");
            };
            let from = match case {
                "open" | "damaged" | "no row" => a.octets(),
                _ => b,
            };
            assert_eq!(remake.from, Some(from), "{case}");
            if case == "no row" {
                let gone = Gone::Replaced {
                    journal: from,
                    highest: None,
                };
                assert_eq!(remake.gone, gone, "{case}");
            }
            let waiting = match case {
                "open" => vec![id("u0")],
                _ => Vec::new(),
            };
            assert_eq!(remake.waiting, waiting, "{case}");
        }
    }

    /// A remake of a lost marked journal: decided and made with the server stopped, as the command
    /// runs it. `last` stops after that step of ADR-079, as a crash would. Gives the decision.
    fn remake_lost(dir: &tempfile::TempDir, name: &str, last: u8) -> RemakeDecision {
        let manager = stopped(dir);
        let decided = manager.decide_remake(&example_test()).unwrap();
        if let RemakeDecision::Remake(remake) = &decided {
            // A command of the command line records the user, as the other commands do.
            let origin = tadoru_core::ChangeOrigin::Api {
                user: "operator".into(),
            };
            let id = id(name);
            let command = state::JournalCommand {
                id: &id,
                origin: &origin,
                summary: "zone journal remake example-test",
                now: 500,
            };
            manager.make_remake_through(remake, &command, last).unwrap();
        }
        decided
    }

    /// The audit rows of the remake commands.
    fn remake_rows(dir: &tempfile::TempDir) -> i64 {
        stopped(dir)
            .control
            .lock_for_tests()
            .query_row(
                "SELECT count(*) FROM commands WHERE summary = 'zone journal remake example-test'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// A remake that a crash stops after each step of ADR-079 is finished by the next run of the
    /// command, or by a start and then the command where the start stops the zone, with one audit
    /// row. The zone then takes an update. After step 1 the `.new` is no recorded journal, so the
    /// next run moves it aside and makes the remake again. After step 2 or 3 the next run puts the
    /// recorded remake in place, and after step 4 it records it in place.
    #[test]
    fn a_remake_stopped_after_each_step_is_finished_with_one_row() {
        for last in 1..=4 {
            for then in ["again", "start"] {
                let (dir, first) = marked();
                stopped(&dir)
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                let case = format!("after step {last}, {then}");
                assert!(matches!(
                    remake_lost(&dir, "remake-1", last),
                    RemakeDecision::Remake(_)
                ));
                if then == "start" {
                    // After step 1 the start reads the lost zone as before, and after step 2 the
                    // file holds the journal that the recorded remake replaced: both stop the zone.
                    // From step 3 on it serves it.
                    let (_manager, _live, replayed) = restarted(&dir);
                    assert_eq!(replayed.stopped.len(), usize::from(last < 3), "{case}");
                }
                let decided = remake_lost(&dir, "remake-2", 5);
                if last == 1 {
                    assert!(matches!(decided, RemakeDecision::Remake(_)), "{case}");
                } else {
                    assert!(
                        matches!(decided, RemakeDecision::Finished { .. }),
                        "{case}: {decided:?}"
                    );
                }
                assert_eq!(remake_rows(&dir), 1, "{case}");
                // The command leaves its journal in place and recorded so, with no `.new`.
                let bytes = std::fs::read(journal(&dir)).unwrap();
                let (header, _) = Header::read(&bytes).unwrap();
                let row = stopped(&dir).control.journal(header.id.octets()).unwrap();
                assert!(row.is_some_and(|row| row.remake && row.in_place), "{case}");
                assert!(
                    !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
                    "{case}"
                );
                let (manager, _live, replayed) = restarted(&dir);
                assert!(
                    replayed.stopped.is_empty(),
                    "{case}: {:?}",
                    replayed.stopped
                );
                manager
                    .submit_update(command("u2", add("b", 2)), 600)
                    .unwrap();
                let place = manager.control.places_of(&id("u2")).unwrap()[0].journal;
                assert_ne!(place, first, "{case}: the update goes to the remake");
            }
        }
    }

    /// The remake names the journal it replaces in its header, and moves the old file aside only
    /// where there is one: a lost journal in place goes to `updates.jnl.replaced`, and a missing
    /// one leaves no such file.
    #[test]
    fn a_remake_links_from_its_journal_and_moves_aside_only_a_file() {
        for missing in [false, true] {
            let (dir, first) = marked();
            stopped(&dir)
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                    [first.as_slice()],
                )
                .unwrap();
            if missing {
                std::fs::remove_file(journal(&dir)).unwrap();
            }
            let manager = stopped(&dir);
            let RemakeDecision::Remake(remake) = manager.decide_remake(&example_test()).unwrap()
            else {
                panic!("missing {missing}: a remake is decided");
            };
            let origin = tadoru_core::ChangeOrigin::Api {
                user: "operator".into(),
            };
            let command = state::JournalCommand {
                id: &id("remake-1"),
                origin: &origin,
                summary: "zone journal remake example-test",
                now: 500,
            };
            let made = manager.make_remake(remake, &command).unwrap();
            let bytes = std::fs::read(journal(&dir)).unwrap();
            let (header, _) = Header::read(&bytes).unwrap();
            assert_eq!(header.id.octets(), made, "missing {missing}");
            assert_eq!(
                header.replacement,
                Some(zone::journal::Replacement::Remake {
                    from: Some(zone::journal::JournalId::new(first))
                }),
                "missing {missing}"
            );
            let replaced = journal(&dir).with_file_name(format!("{FILE}.replaced"));
            assert_eq!(replaced.exists(), !missing, "missing {missing}");
            if !missing {
                let old = std::fs::read(&replaced).unwrap();
                assert_eq!(Header::read(&old).unwrap().0.id.octets(), first);
            }
        }
    }

    /// A remake with no journal to replace, which a crash left in `updates.jnl.new` after its row,
    /// is finished by the next run, which answers that the work is done: the ledger reads it as a
    /// remake of none, though no link names it.
    #[test]
    fn a_remake_of_none_left_in_its_new_file_is_finished() {
        let (dir, manager, _live) = serving();
        drop(manager);
        let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 2) else {
            panic!("a zone with no anchor takes a remake");
        };
        assert_eq!((remake.from, remake.gone), (None, Gone::Nothing));
        assert!(matches!(
            remake_lost(&dir, "remake-2", 5),
            RemakeDecision::Finished { .. }
        ));
        assert_eq!(remake_rows(&dir), 1);
    }

    /// A crash at step 2, a start and an update: the start stops the zone, the update finishes
    /// the remake and is refused for the stop, the next start serves the zone, and the next run
    /// of the command is refused, because the start does not stop it. One row stays.
    #[test]
    fn an_update_that_finishes_a_remake_leaves_the_command_nothing_to_do() {
        let (dir, first) = marked();
        stopped(&dir)
            .control
            .lock_for_tests()
            .execute(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                [first.as_slice()],
            )
            .unwrap();
        assert!(matches!(
            remake_lost(&dir, "remake-1", 2),
            RemakeDecision::Remake(_)
        ));
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 600)
            .expect_err("the zone is stopped");
        assert!(error.to_string().contains("stopped"), "{error}");
        assert!(
            !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
            "the update finished the remake"
        );
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        drop(manager);
        let error = stopped(&dir)
            .decide_remake(&example_test())
            .expect_err("the zone takes updates");
        assert!(error.to_string().contains("does not stop it"), "{error}");
        assert_eq!(remake_rows(&dir), 1);
    }

    /// A listed zone with no anchor takes a remake, and then takes updates past a generation and
    /// a restart. An update after the remake is kept by a restart.
    #[test]
    fn a_remade_listed_zone_takes_updates_past_a_generation() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        assert_eq!(running_record(&manager).1, ["example-test"]);
        drop(manager);
        let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 5) else {
            panic!("a listed zone takes a remake");
        };
        assert!(matches!(remake.gone, Gone::Replaced { .. }), "{remake:?}");
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        manager
            .submit_update(command("u2", add("b", 2)), 600)
            .unwrap();
        drop(manager);
        drop(live);
        let (manager, live, _replayed) = restarted(&dir);
        assert!(serves(&live, "b"), "a restart keeps the update");
        generation(&manager, "note", note(), 650);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "b"));
        manager
            .submit_update(command("u3", add("c", 3)), 700)
            .unwrap();
        assert!(serves(&live, "c"));
        assert_eq!(remake_rows(&dir), 1);
    }

    /// A remake that an earlier run left past step 2 is finished first, and nothing is left to
    /// do (ADR-079): a `.new` goes into place, and a file in place that the ledger does not
    /// record in place is recorded.
    #[test]
    fn a_remake_left_by_an_earlier_run_is_finished_by_the_next() {
        for left in ["new", "placed"] {
            let (dir, remake, ledger) = remade(false, |zones, header, _| match left {
                "new" => Journal::write_new(zones, header, &[]).unwrap(),
                _ => drop(Journal::create(zones, header).unwrap()),
            });
            drop(ledger);
            let manager = stopped(&dir);
            assert_eq!(
                manager.decide_remake(&example_test()).unwrap(),
                RemakeDecision::Finished { journal: remake },
                "{left}"
            );
            assert!(
                manager.control.journal(remake).unwrap().unwrap().in_place,
                "{left}"
            );
            let new = journal(&dir).with_file_name(format!("{FILE}.new"));
            assert!(journal(&dir).exists() && !new.exists(), "{left}");
        }
    }

    /// What an earlier writer left that is no remake is finished, and the decision goes on
    /// (ADR-079): a first journal left in `.new`, or in place and recorded out of place, is put
    /// and recorded in place, and the zone, which replays, is refused. A remake left in place or
    /// in `.new` whose file is damaged after its header, or one that is lost, is no finished
    /// remake: the start stops the zone, and a remake of it is decided. A zone with no anchor and
    /// no journal decides a remake that replaces none.
    #[test]
    fn what_is_left_and_no_finished_remake_goes_on_to_the_decision() {
        for case in [
            "new",
            "placed",
            "damaged",
            "new, damaged",
            "placed, lost",
            "no anchor",
        ] {
            let (dir, journal_id) = match case {
                "damaged" | "new, damaged" | "placed, lost" => {
                    let (dir, remake, ledger) = remade(false, |zones, header, _| match case {
                        "new, damaged" => Journal::write_new(zones, header, &[]).unwrap(),
                        _ => drop(Journal::create(zones, header).unwrap()),
                    });
                    let file = match case {
                        "new, damaged" => journal(&dir).with_file_name(format!("{FILE}.new")),
                        _ => journal(&dir),
                    };
                    if case == "placed, lost" {
                        ledger
                            .lock_for_tests()
                            .execute(
                                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 9)",
                                [remake.as_slice()],
                            )
                            .unwrap();
                    } else {
                        let mut file = std::fs::OpenOptions::new().append(true).open(file).unwrap();
                        std::io::Write::write_all(&mut file, &[0xff; 64]).unwrap();
                    }
                    drop(ledger);
                    (dir, remake)
                }
                _ => {
                    let (dir, manager, _live) = serving();
                    let header = Header {
                        zone: example_test(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let revision = manager.generations.current().unwrap().unwrap();
                    let zones = dir.path().join("state").join(crate::zones::DIR);
                    if case != "no anchor" {
                        manager
                            .control
                            .record_journal(
                                header.id.octets(),
                                "example-test",
                                0,
                                [0; 32],
                                revision,
                            )
                            .unwrap();
                    }
                    match case {
                        "new" => Journal::write_new(&zones, &header, &[]).unwrap(),
                        "placed" => drop(Journal::create(&zones, &header).unwrap()),
                        _ => {}
                    }
                    (dir, header.id.octets())
                }
            };
            let manager = stopped(&dir);
            let decided = manager.decide_remake(&example_test());
            match case {
                "damaged" | "new, damaged" | "placed, lost" => {
                    let RemakeDecision::Remake(remake) = decided.unwrap() else {
                        panic!("{case}: a remake is decided");
                    };
                    assert_eq!(remake.from, Some(journal_id), "{case}");
                    // A damaged file is no header that the start reads, so it is not recorded in
                    // place. A `.new` and a whole header are.
                    let row = manager.control.journal(journal_id).unwrap().unwrap();
                    assert_eq!(row.in_place, case != "damaged", "{case}");
                }
                "no anchor" => {
                    let RemakeDecision::Remake(remake) = decided.unwrap() else {
                        panic!("{case}: a remake is decided");
                    };
                    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
                }
                _ => {
                    let error = decided.expect_err("the zone replays");
                    assert!(
                        error.to_string().contains("does not stop it"),
                        "{case}: {error}"
                    );
                    let row = manager.control.journal(journal_id).unwrap().unwrap();
                    assert!(row.in_place, "{case}");
                    assert!(journal(&dir).exists(), "{case}");
                }
            }
        }
    }

    /// A remake that stopped after step 2, recorded with its link and left in `updates.jnl.new`,
    /// is finished by the next update, which makes no second remake and appends to it (ADR-079).
    /// The zone is marked, so the current journal of the chain is the remake.
    #[test]
    fn a_remake_left_in_its_new_file_is_finished_by_the_next_update() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, _live, _replayed) = restarted(&dir);
        let running = manager.generations.current().unwrap().unwrap();
        let remake = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Remake {
                from: Some(header.id),
            }),
        };
        Journal::write_new(&zones, &remake, &[]).unwrap();
        manager
            .control
            .record_replacement(
                remake.id.octets(),
                "example-test",
                0,
                [0; 32],
                running,
                state::Replacement::Remake {
                    from: Some(header.id.octets()),
                },
            )
            .unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        assert_eq!(
            manager.control.places_of(&id("u1")).unwrap()[0].journal,
            remake.id.octets()
        );
        assert!(
            manager
                .control
                .journal(remake.id.octets())
                .unwrap()
                .unwrap()
                .in_place
        );
        let rows: i64 = manager
            .control
            .lock_for_tests()
            .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 2, "no second remake");
    }

    /// A marked zone whose journal holds transactions 1 to 3, marked at 0 and 3, with what `case`
    /// leaves of its file: the last frame `damaged`, the last frame `short`, or the file whole.
    /// Gives the id of the journal.
    fn three(case: &str) -> (tempfile::TempDir, [u8; 16]) {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        generation(&manager, "note", note(), 250);
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        match case {
            "damaged" => *bytes.last_mut().unwrap() ^= 1,
            "short" => bytes.truncate(bytes.len() - 10),
            _ => {}
        }
        std::fs::write(journal(&dir), &bytes).unwrap();
        (dir, first)
    }

    /// Give the record of the running revision a base mark and a head mark of the zone in
    /// `journal`, each a sequence and a checksum, in place of its marks or its entry as unmarked.
    fn set_marks(
        manager: &ConfigManager,
        journal: [u8; 16],
        base: (u64, [u8; 32]),
        head: (u64, [u8; 32]),
    ) {
        let revision = manager.generations.current().unwrap().unwrap();
        let mut record = manager.recorded_generation(revision).unwrap().unwrap();
        let mark = |(sequence, checksum)| crate::generation::JournalMark {
            journal,
            sequence,
            checksum,
        };
        record.journals = vec![crate::generation::ZoneMarks {
            zone: "example-test".into(),
            base: mark(base),
            head: mark(head),
        }];
        record.unmarked.retain(|zone| zone != "example-test");
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (record.to_bytes().unwrap(), i64::try_from(revision).unwrap()),
            )
            .unwrap();
    }

    /// A cut keeps no frame that the start stops the zone for again: a whole transaction that does
    /// not replay, or a frame whose checksum differs from the head mark of the revision (ADR-079).
    /// The point is the frame before it, and a point past it is refused and names it. The cut
    /// journal then starts and takes updates.
    #[test]
    fn a_cut_keeps_no_frame_that_does_not_replay_or_differs_from_its_mark() {
        for (case, bad) in [("does not replay", 4), ("differs from a mark", 3)] {
            let (dir, first) = three("whole");
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
            let frames: Vec<Transaction> = reading
                .transactions
                .iter()
                .map(|(transaction, _)| transaction.clone())
                .collect();
            std::fs::remove_file(journal(&dir)).unwrap();
            let mut again = Journal::create(&zones, &reading.header).unwrap();
            for transaction in &frames[..usize::try_from(bad).unwrap() - 1] {
                again.append(transaction).unwrap();
            }
            // Frame 3 again, at 4 with serials that do not follow, or at 3 at another time.
            let mut wrong = frames[2].clone();
            wrong.sequence = bad;
            match case {
                "does not replay" => {
                    wrong.serial_before = wrong.serial_before.wrapping_add(7);
                    wrong.serial_after = wrong.serial_after.wrapping_add(7);
                }
                _ => wrong.time += 1,
            }
            again.append(&wrong).unwrap();
            drop(again);
            let manager = stopped(&dir);
            let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
                panic!("{case}: a cut is decided");
            };
            assert_eq!(
                (cut.from(), cut.at(), cut.gone()),
                (first, bad - 1, 1),
                "{case}"
            );
            let error = manager
                .decide_cut(&example_test(), Some(bad))
                .expect_err("past the last good frame");
            assert!(
                matches!(error, JournalCommandError::Refused(_)),
                "{case}: {error}"
            );
            let words = format!("transaction {bad} {case}");
            assert!(error.to_string().contains(&words), "{case}: {error}");
            drop(manager);
            cut_starts_and_takes_updates(&dir, bad - 1, case);
        }
    }

    /// The last whole frame counts where nothing else knows it: a journal of a zone that no
    /// revision marks, damaged after frame 2, whose highest sequences the ledger lost. A cut at 1
    /// drops frame 2.
    #[test]
    fn the_last_whole_frame_alone_gives_the_count() {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let manager = stopped(&dir);
        manager
            .control
            .lock_for_tests()
            .execute_batch("DELETE FROM journal_highest")
            .unwrap();
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), Some(1)).unwrap() else {
            panic!("a cut is decided");
        };
        assert_eq!((cut.at(), cut.gone()), (1, 1));
    }

    /// A cut of a zone that the start stopped reads the zone at its files. The stopped zone of the
    /// live set keeps its name alone, and no frame replays onto it. Frames 1 and 2 replay onto the
    /// files, and frame 3 is damaged.
    #[test]
    fn a_cut_of_a_stopped_zone_starts_from_its_files() {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let held = live.load();
        let zone = held.zones.iter().find(|zone| *zone.id() == example_test());
        let zone = zone.expect("the zone, stopped");
        assert_eq!((zone.stopped().is_some(), zone.records()), (true, 0));
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), Some(2)).unwrap() else {
            panic!("a cut is decided");
        };
        assert_eq!(cut.at(), 2);
    }

    /// The cut keeps the header base of the file where the floor is above it. A real generation
    /// marks no base above the header base, because only a prune or a base transaction moves it,
    /// and neither is built. So the files of the zone are made to hold transaction 1, as the export
    /// of the zone after it, and the running record is marked at 1 and 3. Frame 2 replays onto
    /// those files, and frame 3 is damaged, so the point is 2.
    #[test]
    fn a_cut_keeps_the_header_base_where_the_floor_is_above_it() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let after_one = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .export();
        for (name, label, last) in [("u2", "b", 2), ("u3", "c", 3)] {
            manager
                .submit_update(command(name, add(label, last)), 210)
                .unwrap();
        }
        let records = super::super::tests::replace("zones/example-test/records.zone", &after_one);
        generation(&manager, "records", records, 250);
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        drop(manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let manager = stopped(&dir);
        let checksum = |n: usize| reading.transactions[n].1;
        set_marks(&manager, first, (1, checksum(0)), (3, checksum(2)));
        let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
            panic!("a cut is decided");
        };
        assert_eq!(
            (
                cut.from(),
                cut.at(),
                cut.base(),
                cut.base_checksum(),
                cut.gone()
            ),
            (first, 2, 0, [0; 32], 1)
        );
    }

    /// A cut is decided at the last whole frame of the file where no point is given: the frame
    /// before the damage, or the last frame of a journal that ends short (ADR-079). It keeps the
    /// header base of the current journal, counts the known transactions past its point, and
    /// names the commands that wait for the zone. A row with no zone takes the zone of the header
    /// of its file, and its base matches the header, so the check of the base passes it.
    #[test]
    fn a_cut_is_decided_at_the_last_whole_frame_and_counts_what_it_drops() {
        for (case, at, point, gone) in [
            ("damaged", None, 2, 1),
            ("short", None, 2, 1),
            ("damaged", Some(1), 1, 2),
            ("damaged", Some(0), 0, 3),
            ("no zone", None, 2, 1),
            ("waiting", None, 2, 1),
        ] {
            let (dir, first) = three(match case {
                "short" => case,
                _ => "damaged",
            });
            let manager = stopped(&dir);
            if case == "no zone" {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
            }
            if case == "waiting" {
                for (name, zone) in [("u0", "example-test"), ("u8", "other-test")] {
                    manager
                        .control
                        .record_without_revision(&id(name), &origin(), "update", &[zone], 260)
                        .unwrap();
                }
            }
            let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), at).unwrap() else {
                panic!("{case}: a cut is decided");
            };
            let revision = manager.generations.current().unwrap().unwrap();
            assert_eq!(
                (
                    cut.zone().clone(),
                    cut.revision(),
                    cut.from(),
                    cut.base(),
                    cut.base_checksum()
                ),
                (example_test(), revision, first, 0, [0; 32]),
                "{case}"
            );
            assert_eq!((cut.at(), cut.gone()), (point, gone), "{case}");
            let waiting = match case {
                "waiting" => vec![id("u0")],
                _ => Vec::new(),
            };
            assert_eq!(cut.waiting(), waiting.as_slice(), "{case}");
        }
    }

    /// A cut is refused, and names the remake, for a zone with no anchor, a missing file, a file
    /// whose header does not read, a file that holds another journal or a journal of another zone,
    /// a header base that the ledger does not keep, a file that does not hold the floor, a bad
    /// frame below the floor, and a point below the floor (ADR-079). A point past the last whole
    /// frame names that frame, or the base where no frame is whole. A row with no zone whose file
    /// names another zone, and a zone that the start does not stop for its journal, are refused
    /// with no remake, because the remake refuses them too: a journal that replays, and one missing
    /// that the next update makes again. The refusals that every journal command shares hold too,
    /// such as a `pending.jnl`.
    #[test]
    fn a_cut_is_refused_where_its_journal_or_its_point_cannot_take_it() {
        let header = |zone: &str, id: [u8; 16], base: u64, base_checksum: [u8; 32]| Header {
            zone: zone::ZoneId::new(zone).unwrap(),
            id: zone::journal::JournalId::new(id),
            base,
            base_checksum,
            replacement: None,
        };
        let write = |dir: &tempfile::TempDir, header: Header| {
            let mut bytes = Vec::new();
            header.write(&mut bytes);
            std::fs::write(journal(dir), &bytes).unwrap();
        };
        for (case, at, words) in [
            ("no anchor", None, "has no anchor"),
            ("missing", None, "has no journal file"),
            ("header", None, "does not read"),
            ("other journal", None, "and the current journal is"),
            ("other zone", None, "holds a journal of zone other-test"),
            ("no zone", None, "stands in place of the journal"),
            ("base", None, "the ledger keeps base 0"),
            ("base checksum", None, "holds base 2 with another checksum"),
            ("mark below the base", None, "below the base 2 of the file"),
            ("floor", None, "which its files start from"),
            ("bad below the floor", None, "differs from a mark"),
            ("below the floor", Some(1), "is below the floor"),
            ("no frame", Some(3), "no whole frame past its base 2"),
            ("past the last", Some(3), "whole frames up to transaction 2"),
            ("pending", None, "pending.jnl"),
            ("replays", Some(1), "does not stop it"),
            ("missing and empty", None, "serves its files"),
        ] {
            let (dir, first) = match case {
                "no anchor"
                | "below the floor"
                | "no frame"
                | "missing and empty"
                | "base"
                | "base checksum"
                | "mark below the base" => {
                    let (dir, manager, _live) = serving();
                    let mut made_id = [0; 16];
                    if case != "no anchor" {
                        // A journal in place, made under the running revision, whose base in the
                        // ledger is the anchor and the floor. Where that base is 2, the ledger
                        // knows sequence 5, so the journal is lost.
                        let (row, file) = match case {
                            "below the floor" | "no frame" | "mark below the base" => {
                                ((2, [7; 32]), (2, [7; 32]))
                            }
                            "base" => ((0, [0; 32]), (2, [7; 32])),
                            "base checksum" => ((2, [7; 32]), (2, [8; 32])),
                            _ => ((0, [0; 32]), (0, [0; 32])),
                        };
                        let made = header("example-test", new_id().octets(), file.0, file.1);
                        let revision = manager.generations.current().unwrap().unwrap();
                        let journal_id = made.id.octets();
                        manager
                            .control
                            .record_journal(journal_id, "example-test", row.0, row.1, revision)
                            .unwrap();
                        let zones = dir.path().join("state").join(crate::zones::DIR);
                        drop(Journal::create(&zones, &made).unwrap());
                        manager.control.record_in_place(journal_id).unwrap();
                        if row.0 == 2 {
                            manager
                                .control
                                .lock_for_tests()
                                .execute(
                                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 5)",
                                    [journal_id.as_slice()],
                                )
                                .unwrap();
                        }
                        made_id = journal_id;
                    }
                    (dir, made_id)
                }
                "replays" => three("whole"),
                _ => three("damaged"),
            };
            let manager = stopped(&dir);
            match case {
                "missing" | "missing and empty" => std::fs::remove_file(journal(&dir)).unwrap(),
                "header" => std::fs::write(journal(&dir), b"not a journal").unwrap(),
                "other journal" => {
                    write(&dir, header("example-test", new_id().octets(), 0, [0; 32]))
                }
                "other zone" => write(&dir, header("other-test", new_id().octets(), 0, [0; 32])),
                "no zone" => {
                    manager
                        .control
                        .lock_for_tests()
                        .execute(
                            "UPDATE journals SET zone = NULL WHERE journal = ?1",
                            [first.as_slice()],
                        )
                        .unwrap();
                    write(&dir, header("other-test", first, 0, [0; 32]));
                }
                // A base mark at frame 2 with another checksum, so the file does not hold the
                // floor. Or a base mark at frame 2 and a head mark at frame 1 with another
                // checksum, a bad frame below the floor.
                "floor" | "bad below the floor" => {
                    let reading =
                        zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
                    let at = |n: usize| reading.transactions[n].1;
                    match case {
                        "floor" => set_marks(&manager, first, (2, [9; 32]), (3, [9; 32])),
                        _ => set_marks(&manager, first, (2, at(1)), (1, [9; 32])),
                    }
                }
                "pending" => {
                    let directory = journal(&dir).parent().unwrap().to_path_buf();
                    std::fs::write(directory.join("pending.jnl"), b"").unwrap();
                }
                // Marks at the base 2 and below it, at 1, which the file does not hold.
                "mark below the base" => set_marks(&manager, first, (2, [7; 32]), (1, [9; 32])),
                _ => {}
            }
            let error = manager
                .decide_cut(&example_test(), at)
                .expect_err("refused");
            assert!(
                matches!(error, JournalCommandError::Refused(_)),
                "{case}: {error}"
            );
            let error = error.to_string();
            assert!(error.contains(words), "{case}: {error}");
            let remake = !matches!(
                case,
                "past the last"
                    | "no frame"
                    | "pending"
                    | "replays"
                    | "missing and empty"
                    | "no zone"
            );
            assert_eq!(
                error.contains("tadoru zone journal remake example-test"),
                remake,
                "{case}: {error}"
            );
        }
    }

    /// A read of the ledger that fails inside the reading of the start decides no cut, and
    /// answers it as unreadable, with the reason that the start gives.
    #[test]
    fn a_ledger_that_fails_inside_the_reading_of_the_start_decides_no_cut() {
        let (dir, _) = three("short");
        let manager = stopped(&dir);
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TABLE journal_highest")
            .unwrap();
        let error = manager
            .decide_cut(&example_test(), None)
            .expect_err("the ledger cannot say");
        assert!(
            matches!(error, JournalCommandError::Unreadable(_)),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("cannot say where the journal ends"),
            "{error}"
        );
    }

    /// A cut that an earlier run left past step 2 is finished first, and nothing is left to do
    /// (ADR-079): a `.new` goes into place, and a file in place that the ledger does not record
    /// in place is recorded. A remake reads it as no work of its own, and a second cut is refused,
    /// because the start does not stop the zone.
    #[test]
    fn a_cut_left_by_an_earlier_run_is_finished_by_the_next() {
        for left in ["new", "placed"] {
            let (dir, first) = marked();
            let manager = stopped(&dir);
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
            let at = match left {
                "new" => 0,
                _ => 1,
            };
            let cut = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: Some(zone::journal::Replacement::Cut {
                    at,
                    from: zone::journal::JournalId::new(first),
                }),
            };
            let revision = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_replacement(
                    cut.id.octets(),
                    "example-test",
                    0,
                    [0; 32],
                    revision,
                    state::Replacement::Cut { from: first, at },
                )
                .unwrap();
            std::fs::remove_file(journal(&dir)).unwrap();
            match left {
                "new" => Journal::write_new(&zones, &cut, &[]).unwrap(),
                _ => {
                    let mut kept = Journal::create(&zones, &cut).unwrap();
                    kept.append(&reading.transactions[0].0).unwrap();
                }
            }
            // The finished cut answers with its own point, whatever point this run asks for.
            assert_eq!(
                manager.decide_cut(&example_test(), Some(0)).unwrap(),
                CutDecision::Finished {
                    journal: cut.id.octets(),
                    at
                },
                "{left}"
            );
            assert!(
                manager
                    .control
                    .journal(cut.id.octets())
                    .unwrap()
                    .unwrap()
                    .in_place,
                "{left}"
            );
            let new = journal(&dir).with_file_name(format!("{FILE}.new"));
            assert!(journal(&dir).exists() && !new.exists(), "{left}");
            let error = manager
                .decide_remake(&example_test())
                .expect_err("the cut replays");
            assert!(
                error.to_string().contains("does not stop it"),
                "{left}: {error}"
            );
            let error = manager
                .decide_cut(&example_test(), None)
                .expect_err("the cut replays");
            assert!(
                error.to_string().contains("does not stop it"),
                "{left}: {error}"
            );
        }
    }

    /// A cut of zone `example-test` at `at`, or at its default point, decided and made with the
    /// server stopped, as the command runs it. `last` stops after that step of ADR-079, as a crash
    /// would. Gives the decision.
    fn cut_at(dir: &tempfile::TempDir, at: Option<u64>, name: &str, last: u8) -> CutDecision {
        let manager = stopped(dir);
        let decided = manager.decide_cut(&example_test(), at).unwrap();
        if let CutDecision::Cut(cut) = &decided {
            let origin = tadoru_core::ChangeOrigin::Api {
                user: "operator".into(),
            };
            let id = id(name);
            let command = state::JournalCommand {
                id: &id,
                origin: &origin,
                summary: "zone journal cut example-test",
                now: 500,
            };
            manager.make_cut_through(cut, &command, last).unwrap();
        }
        decided
    }

    /// The audit rows of the cut commands.
    fn cut_rows(dir: &tempfile::TempDir) -> i64 {
        stopped(dir)
            .control
            .lock_for_tests()
            .query_row(
                "SELECT count(*) FROM commands WHERE summary = 'zone journal cut example-test'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// Cut the journal of `dir` at its default point, which is `point`. The reading of the start
    /// then replays the cut journal. A start replays its `point` transactions and stops nothing.
    /// An update then goes to the cut journal at the next sequence.
    fn cut_starts_and_takes_updates(dir: &tempfile::TempDir, point: u64, case: &str) {
        let CutDecision::Cut(cut) = cut_at(dir, None, "cut-1", 5) else {
            panic!("{case}: a cut is decided");
        };
        assert_eq!(cut.at(), point, "{case}");
        assert!(reading_of(&stopped(dir)).is_ok(), "{case}: the cut replays");
        let (manager, _live, replayed) = restarted(dir);
        assert!(
            replayed.stopped.is_empty(),
            "{case}: {:?}",
            replayed.stopped
        );
        let count = usize::try_from(point).unwrap();
        assert_eq!(replayed.replayed, [(example_test(), count)], "{case}");
        manager
            .submit_update(command("u9", add("z", 9)), 600)
            .unwrap();
        let place = manager.control.places_of(&id("u9")).unwrap()[0];
        let (header, _) = Header::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
        assert_eq!(
            (place.journal, place.sequence),
            (header.id.octets(), point + 1),
            "{case}"
        );
    }

    /// A crash stops a cut after each step of ADR-079. The next run of the command finishes it,
    /// with or without a start between, and one audit row stays. The start finishes nothing. It
    /// stops the zone after steps 1 to 3, and serves it after step 4. After step 3 the file is
    /// missing, and the point 2 is past the floor 0, so the journal is lost. The finished cut
    /// keeps frames 1 and 2, and an update then goes to it at sequence 3.
    #[test]
    fn a_cut_stopped_after_each_step_is_finished_with_one_row() {
        for last in 1..=4 {
            for then in ["again", "start"] {
                let case = format!("after step {last}, {then}");
                let (dir, first) = three("damaged");
                assert!(matches!(
                    cut_at(&dir, None, "cut-1", last),
                    CutDecision::Cut(_)
                ));
                if then == "start" {
                    let (_manager, _live, replayed) = restarted(&dir);
                    assert_eq!(replayed.stopped.len(), usize::from(last < 4), "{case}");
                }
                let decided = cut_at(&dir, None, "cut-2", 5);
                if last == 1 {
                    assert!(matches!(decided, CutDecision::Cut(_)), "{case}");
                } else {
                    assert!(
                        matches!(decided, CutDecision::Finished { at: 2, .. }),
                        "{case}: {decided:?}"
                    );
                }
                assert_eq!(cut_rows(&dir), 1, "{case}");
                let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
                let replacement = zone::journal::Replacement::Cut {
                    at: 2,
                    from: zone::journal::JournalId::new(first),
                };
                assert_eq!(reading.header.replacement, Some(replacement), "{case}");
                assert_eq!(reading.transactions.len(), 2, "{case}");
                let cut = reading.header.id.octets();
                let row = stopped(&dir).control.journal(cut).unwrap();
                assert!(row.is_some_and(|row| !row.remake && row.in_place), "{case}");
                assert!(
                    !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
                    "{case}"
                );
                let (manager, _live, replayed) = restarted(&dir);
                assert!(
                    replayed.stopped.is_empty(),
                    "{case}: {:?}",
                    replayed.stopped
                );
                manager
                    .submit_update(command("u4", add("d", 4)), 600)
                    .unwrap();
                let place = manager.control.places_of(&id("u4")).unwrap()[0];
                assert_eq!((place.journal, place.sequence), (cut, 3), "{case}");
            }
        }
    }

    /// A cut at the header base keeps no frame. Its header names the point 0 and the journal it
    /// cuts, and one audit row records it. A start replays nothing and stops nothing, and an
    /// update goes to the cut at sequence 1.
    #[test]
    fn a_cut_at_the_header_base_keeps_no_frame() {
        let (dir, first) = three("damaged");
        assert!(matches!(
            cut_at(&dir, Some(0), "cut-1", 5),
            CutDecision::Cut(_)
        ));
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        let replacement = zone::journal::Replacement::Cut {
            at: 0,
            from: zone::journal::JournalId::new(first),
        };
        assert_eq!(reading.header.replacement, Some(replacement));
        assert!(reading.transactions.is_empty());
        assert_eq!(cut_rows(&dir), 1);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(replayed.replayed.is_empty(), "{:?}", replayed.replayed);
        manager
            .submit_update(command("u4", add("d", 4)), 600)
            .unwrap();
        let place = manager.control.places_of(&id("u4")).unwrap()[0];
        assert_eq!(
            (place.journal, place.sequence),
            (reading.header.id.octets(), 1)
        );
    }

    /// A cut journal starts and takes updates, for a damaged journal and for one that ends short.
    #[test]
    fn a_cut_journal_starts_and_takes_updates() {
        for case in ["damaged", "short"] {
            let (dir, _) = three(case);
            cut_starts_and_takes_updates(&dir, 2, case);
        }
    }

    /// A file that changed between the decision and the cut makes nothing. It writes no new
    /// journal, no row of the ledger, no audit row and no `.new`. The cut is refused, and must be
    /// decided again. The file goes missing or holds another journal. Or it keeps its header and
    /// ends short of the point at 2, holds another frame 2, or holds another header base. A
    /// directory in place of the file cannot be read, and answers as unreadable.
    #[test]
    fn a_cut_of_a_file_that_changed_makes_nothing() {
        for case in [
            "missing",
            "another journal",
            "short of the point",
            "another frame",
            "another base",
            "a directory",
        ] {
            let (dir, _) = three("damaged");
            let manager = stopped(&dir);
            let CutDecision::Cut(cut) = manager.decide_cut(&example_test(), None).unwrap() else {
                panic!("{case}: a cut is decided");
            };
            let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
            std::fs::remove_file(journal(&dir)).unwrap();
            let mut header = reading.header.clone();
            match case {
                "another journal" => header.id = new_id(),
                "another base" => (header.base, header.base_checksum) = (1, [7; 32]),
                _ => {}
            }
            let zones = dir.path().join("state").join(crate::zones::DIR);
            if case == "a directory" {
                std::fs::create_dir(journal(&dir)).unwrap();
            } else if case != "missing" {
                let mut again = Journal::create(&zones, &header).unwrap();
                let frames = match case {
                    "short of the point" | "another frame" => 1,
                    _ => 0,
                };
                for (transaction, _) in &reading.transactions[..frames] {
                    again.append(transaction).unwrap();
                }
                if case == "another frame" {
                    let mut other = reading.transactions[1].0.clone();
                    other.time += 1;
                    again.append(&other).unwrap();
                }
            }
            let journals = |manager: &ConfigManager| -> i64 {
                manager
                    .control
                    .lock_for_tests()
                    .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                    .unwrap()
            };
            let before = journals(&manager);
            let origin = tadoru_core::ChangeOrigin::Api {
                user: "operator".into(),
            };
            let command = state::JournalCommand {
                id: &id("cut-1"),
                origin: &origin,
                summary: "zone journal cut example-test",
                now: 500,
            };
            let error = manager.make_cut(cut, &command).expect_err("changed");
            if case == "a directory" {
                assert!(
                    matches!(error, JournalCommandError::Unreadable(_)),
                    "{case}: {error}"
                );
            } else {
                assert!(
                    matches!(error, JournalCommandError::Refused(_)),
                    "{case}: {error}"
                );
                let words = "changed since the cut was decided";
                assert!(error.to_string().contains(words), "{case}: {error}");
            }
            assert_eq!(journals(&manager), before, "{case}");
            assert_eq!(cut_rows(&dir), 0, "{case}");
            assert!(
                !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
                "{case}"
            );
        }
    }

    /// `recovered` runs the recovery of a start over the state root of `dir`, with no server.
    fn recovered(dir: &tempfile::TempDir) -> crate::command::Recovered {
        stopped(dir).recover(190).unwrap()
    }

    /// A command waits across a crash of the cut between steps 3 and 4 (ADR-079). The file is
    /// missing, and the cut is not in place. Past the floor, the point of the cut makes the journal
    /// lost, so the recovery keeps the command waiting. The cut again finishes, and the next
    /// recovery decides it. At the floor, the cut keeps nothing past the files. So the recovery
    /// decides the command at once, as the cut does.
    #[test]
    fn a_command_waits_across_a_cut_only_where_its_point_is_past_the_floor() {
        for (at, point) in [(None, 2), (Some(0), 0)] {
            let (dir, _) = three("damaged");
            let old = std::fs::read(journal(&dir)).unwrap();
            stopped(&dir)
                .control
                .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 260)
                .unwrap();
            let CutDecision::Cut(cut) = cut_at(&dir, at, "cut-1", 3) else {
                panic!("at {point}: a cut is decided");
            };
            assert_eq!((cut.at(), cut.waiting()), (point, [id("u0")].as_slice()));
            // The crash after step 3 leaves the file missing, the cut in `.new` with its kept
            // frames, and the old file aside.
            let named = |name: &str| journal(&dir).with_file_name(format!("{FILE}.{name}"));
            assert!(!journal(&dir).exists(), "at {point}");
            let new = zone::journal::read(&std::fs::read(named("new")).unwrap()).unwrap();
            let kept = usize::try_from(point).unwrap();
            assert_eq!(new.transactions.len(), kept, "at {point}");
            assert_eq!(std::fs::read(named("replaced")).unwrap(), old, "at {point}");
            let state = |dir: &tempfile::TempDir| {
                stopped(dir).control.get(&id("u0")).unwrap().unwrap().state
            };
            let first = recovered(&dir);
            let waits = first.waiting.contains(&id("u0"));
            assert_eq!(waits, point > 0, "at {point}: {first:?}");
            assert_eq!(first.discarded.contains(&id("u0")), !waits, "at {point}");
            if waits {
                assert_eq!(state(&dir), CommandState::Received, "at {point}");
            }
            let decided = cut_at(&dir, None, "cut-2", 5);
            assert!(
                matches!(decided, CutDecision::Finished { at, .. } if at == point),
                "at {point}: {decided:?}"
            );
            if waits {
                let next = recovered(&dir);
                assert!(next.discarded.contains(&id("u0")), "at {point}: {next:?}");
            }
            assert_eq!(state(&dir), CommandState::Failed, "at {point}");
        }
    }

    /// A cut survives a later generation. The generation moves the head mark to the cut journal.
    /// The base mark stays the floor, a mark of the journal that the cut replaced. A restart then
    /// stops nothing. It serves the kept records, without the record that the cut dropped.
    #[test]
    fn a_cut_survives_a_later_generation() {
        let (dir, first) = three("damaged");
        assert!(matches!(
            cut_at(&dir, None, "cut-1", 5),
            CutDecision::Cut(_)
        ));
        let (cut, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        let (manager, _live, _replayed) = restarted(&dir);
        generation(&manager, "after the cut", note_at("cut"), 700);
        let (held, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        assert_eq!(held, cut, "the file still holds the cut");
        let marks = running_marks(&manager);
        assert_eq!(
            (marks.base.journal, marks.base.sequence, marks.base.checksum),
            (first, 0, [0; 32])
        );
        assert_eq!(
            (marks.head.journal, marks.head.sequence),
            (cut.id.octets(), 2)
        );
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "a") && serves(&live, "b") && !serves(&live, "c"));
    }

    /// A cut survives a generation that marks past it. The test writes 100 transactions and
    /// changes `server.toml`, so the head mark is at 100. It damages the 50th, and cuts at the
    /// 49th, the default point. The start then serves the base with 49 transactions, and none
    /// of the records of 50 to 100.
    #[test]
    fn a_cut_survives_a_generation_that_marks_past_it() {
        let (dir, manager, _live) = serving();
        for last in 1..=100u8 {
            let name = format!("u{last}");
            manager
                .submit_update(command(&name, add(&format!("h{last}"), last)), 200)
                .unwrap();
        }
        // The head mark that the generation must record: transaction 100, with its checksum.
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let head = crate::generation::JournalMark {
            journal: reading.header.id.octets(),
            sequence: 100,
            checksum: reading.transactions[99].1,
        };
        let toml = super::super::tests::replace("server.toml", "# a change\n");
        generation(&manager, "server", toml, 250);
        assert_eq!(running_marks(&manager).head, head);
        drop(manager);
        // The 50th frame starts after the header and 49 frames. Its last octet is the last octet
        // of the checksum.
        let mut written = Vec::new();
        reading.header.write(&mut written);
        for (transaction, _) in &reading.transactions[..50] {
            transaction.write(&mut written).unwrap();
        }
        bytes[written.len() - 1] ^= 1;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
            panic!("a cut is decided");
        };
        assert_eq!((cut.at(), cut.gone()), (49, 51));
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.replayed, [(example_test(), 49)]);
        assert!(serves(&live, "h1") && serves(&live, "h49"));
        assert!(!serves(&live, "h50") && !serves(&live, "h51") && !serves(&live, "h100"));
    }

    /// A crash stops a cut after each step, and a start then stops the zone with a reason
    /// (ADR-079). The test reads it for a damaged journal and for one that ends short. After step
    /// 1 it is the reason that the decision found. After step 2 it is the damage, or a file of a
    /// journal that is not the current one. After step 3 the point past the floor makes the
    /// journal lost. After step 4 the start stops nothing.
    #[test]
    fn a_start_after_each_step_of_a_cut_gives_its_reason() {
        for (case, last, words) in [
            ("damaged", 1, Some("damaged after transaction 2")),
            ("short", 1, Some("does not reach sequence 3")),
            ("damaged", 2, Some("damaged after transaction 2")),
            (
                "short",
                2,
                Some("which is not the current journal of the zone"),
            ),
            ("damaged", 3, Some("does not reach sequence 2")),
            ("short", 3, Some("does not reach sequence 2")),
            ("damaged", 4, None),
            ("short", 4, None),
        ] {
            let (dir, _) = three(case);
            assert!(matches!(
                cut_at(&dir, None, "cut-1", last),
                CutDecision::Cut(_)
            ));
            if last == 4 {
                // Step 5 did not run, so the ledger records the cut out of place.
                let (cut, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
                let row = stopped(&dir).control.journal(cut.id.octets()).unwrap();
                assert!(row.is_some_and(|row| !row.in_place), "{case}");
            }
            let (_manager, _live, replayed) = restarted(&dir);
            let reasons: Vec<&str> = replayed
                .stopped
                .iter()
                .map(|(_, reason)| reason.as_str())
                .collect();
            let Some(words) = words else {
                assert!(reasons.is_empty(), "{case}, step {last}: {reasons:?}");
                continue;
            };
            assert_eq!(reasons.len(), 1, "{case}, step {last}: {reasons:?}");
            assert!(
                reasons[0].contains(words),
                "{case}, step {last}: {reasons:?}"
            );
        }
    }

    /// While the server runs, `bound` refuses a file that holds another journal of the zone, a
    /// file whose header base is not the floor that the ledger records, and a journal that changed
    /// the transaction that a counting mark names.
    #[test]
    fn bound_refuses_a_file_that_differs_from_its_chain() {
        let replace = |dir: &tempfile::TempDir, header: &Header| {
            std::fs::remove_file(journal(dir)).unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, header).unwrap());
        };
        // Another journal of the zone in place of the remake.
        let (dir, _, _ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let (manager, _live, _) = restarted(&dir);
        let stranger = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        replace(&dir, &stranger);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another journal");
        assert!(error.to_string().contains("is lost"), "{error}");
        drop(manager);

        // The remake with another checksum at its floor.
        let (dir, _, _ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let (manager, _live, _) = restarted(&dir);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (mut header, _) = Header::read(&bytes).unwrap();
        header.base_checksum = [1; 32];
        replace(&dir, &header);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another floor");
        assert!(error.to_string().contains("does not hold"), "{error}");
        drop(manager);

        // A marked journal whose transaction at the head mark changed.
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let mut reading = zone::journal::read(&bytes).unwrap();
        let header = reading.header.clone();
        let (mut changed, _) = reading.transactions.remove(0);
        changed.time += 1;
        replace(&dir, &header);
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (mut rewritten, _) = Journal::open(&zones, &example_test()).unwrap();
        rewritten.append(&changed).unwrap();
        drop(rewritten);
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("a changed mark");
        assert!(error.to_string().contains("is lost"), "{error}");
    }

    /// A journal whose file is there and that the ledger does not record in place is recorded in
    /// place before the append. A row out of place with no file leaves no entry in the health
    /// report, and the next update makes a first journal.
    #[test]
    fn a_journal_not_in_place_is_recorded_before_its_append() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty() && replayed.at_files.is_empty());
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        let row = manager
            .control
            .journal(header.id.octets())
            .unwrap()
            .unwrap();
        assert!(row.in_place, "recorded in place before the append");
        assert!(serves(&live, "a"));
        drop(manager);

        // The same row out of place, with no file.
        let (dir, manager, _live) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty() && replayed.at_files.is_empty());
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        assert_ne!(first, header.id.octets(), "a first journal of its own");
    }

    /// An update that `bound` refuses records nothing in place: a remake not in place, served by
    /// the start, whose file then holds another checksum at its floor, is refused, and its row
    /// stays out of place.
    #[test]
    fn a_refused_update_records_nothing_in_place() {
        let (dir, remake, ledger) = remade(false, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (mut header, _) = Header::read(&bytes).unwrap();
        header.base_checksum = [1; 32];
        std::fs::remove_file(journal(&dir)).unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        let error = manager
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("another floor");
        assert!(error.to_string().contains("does not hold"), "{error}");
        assert!(!ledger.journal(remake).unwrap().unwrap().in_place);
    }

    /// A missing journal that the revision marks and that is not lost: an empty journal, marked at
    /// its base, whose file then goes. The start serves the files, and the next update makes the
    /// journal again as a remake of it before its row, and takes the path of today (ADR-079).
    #[test]
    fn a_missing_marked_journal_that_is_not_lost_is_remade() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        generation(&manager, "note", note(), 250);
        let marked = manager.recorded_generation(2).unwrap().unwrap();
        assert_eq!(marked.journals.len(), 1, "the empty journal is marked");
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
        assert!(replayed.at_files[0].1.contains("makes it again"));
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        assert!(serves(&live, "a"));
        let (_, reading) = Journal::open(
            &dir.path().join("state").join(crate::zones::DIR),
            &example_test(),
        )
        .unwrap();
        assert_eq!(
            reading.header.replacement,
            Some(zone::journal::Replacement::Remake {
                from: Some(header.id)
            })
        );
        let remake = reading.header.id.octets();
        assert!(manager.control.journal(remake).unwrap().unwrap().in_place);
        assert_eq!(
            manager.control.replacement(remake).unwrap(),
            Some(state::Replacement::Remake {
                from: Some(header.id.octets())
            })
        );
        assert_eq!(
            manager.control.places_of(&id("u1")).unwrap()[0].journal,
            remake
        );
    }

    /// A journal that the marks name and that is missing is lost, and its zone is stopped. A
    /// journal made under one revision and missing when the next was made is lost at that
    /// generation, which keeps its anchor (ADR-079), so the start replays it when it comes back.
    #[test]
    fn a_lost_journal_stops_and_one_lost_at_a_generation_comes_back() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        // The missing journal does not reach the head mark, so it is lost (ADR-079).
        assert!(
            replayed.stopped[0].1.contains("is lost"),
            "{}",
            replayed.stopped[0].1
        );

        // Made under revision 1, aside when revision 2 was made, back for the start. The journal
        // was lost at revision 2, because the ledger knew sequence 1 of it, so revision 2 kept the
        // anchor as base and head (ADR-079), and the start replays the journal that came back.
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let path = journal(&dir);
        let aside = path.with_extension("aside");
        std::fs::rename(&path, &aside).unwrap();
        generation(&manager, "note", note(), 250);
        let marks = running_marks(&manager);
        assert_eq!((marks.base.sequence, marks.head.sequence), (0, 0));
        std::fs::rename(&aside, &path).unwrap();
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert!(serves(&live, "a"));
    }

    /// A header cut short in a zone that no revision marks or lists is a create that did not
    /// finish: the start moves it aside under a name that no earlier file holds, so the octets of
    /// every torn create stay, and the next update makes the journal again.
    #[test]
    fn the_start_moves_a_header_cut_short_aside() {
        let (dir, manager, _live) = serving();
        drop(manager);
        let path = journal(&dir);
        let directory = path.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("updates.jnl.torn"), b"earlier").unwrap();
        std::fs::write(&path, b"TADORUJ1").unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.cut, [example_test()]);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(!path.exists());
        assert_eq!(
            std::fs::read(directory.join("updates.jnl.torn")).unwrap(),
            b"earlier"
        );
        assert_eq!(
            std::fs::read(directory.join("updates.jnl.torn.2")).unwrap(),
            b"TADORUJ1"
        );
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        assert!(path.exists());
    }

    /// The update `rest` at `owner` in the zone `apex`, both in wire form, `owner` relative.
    fn update_in(apex: &[u8], rest: &[u8], owner: &[u8]) -> Update<'static> {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(apex);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(apex);
        bytes.extend_from_slice(rest);
        Update::parse(&bytes).unwrap().into_owned()
    }

    const OTHER: &[u8] = b"\x05other\x04test\x00";

    fn command_other(name: &str, update: Update<'static>) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::DynamicUpdate {
                zone: "other-test".into(),
            },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: other_test(),
                update,
                sender: sender(),
                transport: Transport::Tcp,
            },
        }
    }

    /// A second zone, `other.test`, whose `mail` is an alias of `ns`.
    fn add_other(manager: &ConfigManager) {
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        generation(
            manager,
            "add-other",
            Payload::Batch(vec![
                files("zone.toml", &meta("other.test")),
                files(
                    "records.zone",
                    "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                     @ IN NS ns.other.test.\nns IN A 192.0.2.2\nmail IN CNAME ns.other.test.\n",
                ),
            ]),
            120,
        );
    }

    fn other_test() -> zone::ZoneId {
        zone::ZoneId::new("other-test").unwrap()
    }

    /// Two zones replayed together: `example.test` adds an MX at `mail.other.test`, which an
    /// update of `other.test` made an address first. Checked one zone at a time in the order of
    /// the set, the MX names an alias; checked together, both replay and both take updates.
    #[test]
    fn two_zones_replay_together() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        manager
            .submit_update(command_other("o1", delete_alias), 200)
            .unwrap();
        let address = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25],
            b"\x04mail",
        );
        manager
            .submit_update(command_other("o2", address), 201)
            .unwrap();
        let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
        mx.extend_from_slice(b"\x04mail");
        mx.extend_from_slice(OTHER);
        manager
            .submit_update(command("e1", update(&mx, b"\x02mx")), 202)
            .unwrap();
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.replayed.len(), 2, "{:?}", replayed.replayed);
        manager
            .submit_update(command("e2", add("a", 1)), 300)
            .unwrap();
        let more = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
            b"\x04more",
        );
        manager
            .submit_update(command_other("o3", more), 301)
            .unwrap();
    }

    /// The rules of a set run on the set that a generation and the start serve, with the journals
    /// replayed. The files of `other.test` hold `mail` as an alias, and its journal turns it into
    /// an address. A generation that adds an MX of `example.test` at `mail.other.test` passes, and
    /// the next start serves it. The control: without the journal, the same generation is refused.
    #[test]
    fn a_rule_that_the_files_break_and_a_journal_mends_refuses_nothing() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        for mended in [true, false] {
            let (dir, manager, _live) = serving();
            add_other(&manager);
            if mended {
                let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
                manager
                    .submit_update(command_other("o1", delete), 200)
                    .unwrap();
                let address = update_in(OTHER, &address_record(25), b"\x04mail");
                manager
                    .submit_update(command_other("o2", address), 201)
                    .unwrap();
            }
            let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
            let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
            let outcome = manager.submit(super::super::tests::command("mx", edit), 300);
            if !mended {
                let error = outcome.expect_err("the MX names an alias");
                assert!(error.to_string().contains("is an alias"), "{error}");
                continue;
            }
            outcome.unwrap();
            drop(manager);
            let (_manager, live, replayed) = restarted(&dir);
            assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
            assert!(serves(&live, "mx"));
        }
    }

    /// The state of the test above where the journal mends the rule, with the last frame of the
    /// journal of `other.test` then damaged. The start stops `other.test`, and the MX of
    /// `example.test` at `mail.other.test` stays in the files.
    fn mended_then_damaged() -> tempfile::TempDir {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        manager
            .submit_update(command_other("o1", delete), 200)
            .unwrap();
        let address = update_in(OTHER, &address_record(25), b"\x04mail");
        manager
            .submit_update(command_other("o2", address), 201)
            .unwrap();
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        generation(&manager, "mx", edit, 300);
        drop(manager);
        damage_other(&dir);
        dir
    }

    /// Where no zone replays, the start checks the set at its files with each zone that it
    /// stops by its name. `other.test` is stopped for its damaged journal, so the MX at
    /// `mail.other.test` breaks no rule, and the start serves it.
    #[test]
    fn the_start_checks_the_set_at_its_files_with_its_stops() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let dir = mended_then_damaged();
        let (_manager, live, replayed) = restarted(&dir);
        let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(stopped, [other_test()]);
        assert!(serves(&live, "mx"));
    }

    /// A remake is refused where it would put a zone back at files that break a rule, which its
    /// journal mends. The remake of `other.test` would serve `mail` as an alias again, which the
    /// MX of `example.test` names, so the next start would refuse the set. The check of the set
    /// after the remake names the rule.
    #[test]
    fn a_remake_is_refused_where_the_files_break_a_rule_that_its_journal_mends() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let dir = mended_then_damaged();
        drop(restarted(&dir));
        refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
    }

    /// The refusal of a journal command is `Refused`, and names `rule`.
    fn refused_with<T: std::fmt::Debug>(outcome: Result<T, JournalCommandError>, rule: &str) {
        match outcome {
            Err(JournalCommandError::Refused(reason)) => {
                assert!(reason.contains(rule), "{reason}");
            }
            other => panic!("a refusal that names {rule}: {other:?}"),
        }
    }

    /// The journal of `other.test` takes two updates, and its last frame is then damaged, so the
    /// start stops the zone.
    fn other_stopped(dir: &tempfile::TempDir, manager: ConfigManager) {
        for (name, last) in [("m1", 26), ("m2", 27)] {
            let more = update_in(OTHER, &address_record(last), b"\x04more");
            manager
                .submit_update(command_other(name, more), 200)
                .unwrap();
        }
        drop(manager);
        damage_other(dir);
    }

    /// A zone stopped when an MX came that its files break. `other.test` is stopped, and a
    /// generation adds the MX of `example.test` at `mail.other.test`, which counts the stopped
    /// zone by its name. A remake of `other.test` would serve `mail` as an alias again.
    #[test]
    fn a_remake_of_a_zone_stopped_when_the_mx_came_is_refused() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        other_stopped(&dir, manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        generation(&manager, "mx", edit, 300);
        drop(manager);
        refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
    }

    /// `example.test` holds the MX at `mail.other.test`, and the journal of `other.test` turns
    /// `mail` into an address. Then the journal of `example.test` is damaged, and with `stopped`
    /// the journal of `other.test` too.
    fn mx_mended_by_other(stopped: bool) -> tempfile::TempDir {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        manager
            .submit_update(command_other("o1", delete), 200)
            .unwrap();
        let address = update_in(OTHER, &address_record(25), b"\x04mail");
        manager
            .submit_update(command_other("o2", address), 201)
            .unwrap();
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        generation(&manager, "mx", edit, 300);
        for (name, last) in [("u1", 1), ("u2", 2)] {
            manager
                .submit_update(command(name, add("a", last)), 310)
                .unwrap();
        }
        drop(manager);
        let mut damaged = std::fs::read(journal(&dir)).unwrap();
        let at = damaged.len() - 40;
        damaged[at] ^= 0x01;
        std::fs::write(journal(&dir), &damaged).unwrap();
        if stopped {
            damage_other(&dir);
        }
        dir
    }

    /// A remake of a zone whose own record breaks a rule that another zone's journal mends
    /// passes, and the next start serves the MX. Where the journal of `other.test` is damaged too,
    /// the remake passes as well, because `other.test` counts by its name, and the next start keeps
    /// it stopped.
    #[test]
    fn a_remake_passes_where_another_zones_journal_mends_its_rule() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        for other_stopped in [false, true] {
            let dir = mx_mended_by_other(other_stopped);
            drop(restarted(&dir));
            let decided = remake_lost(&dir, "remake-1", 5);
            assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
            let (_manager, live, replayed) = restarted(&dir);
            let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
            let expected = if other_stopped {
                vec![other_test()]
            } else {
                Vec::new()
            };
            assert_eq!(stopped, expected, "{other_stopped}");
            assert!(serves(&live, "mx"), "{other_stopped}");
        }
    }

    /// Another zone whose journal cannot be read refuses the remake as unreadable, and names that
    /// zone. The directory of `other.test` can be passed through and not read.
    #[cfg(unix)]
    #[test]
    fn a_remake_beside_a_journal_that_cannot_be_read_is_unreadable() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        use std::os::unix::fs::PermissionsExt;
        let dir = mx_mended_by_other(false);
        drop(restarted(&dir));
        let directory = dir
            .path()
            .join("state")
            .join(crate::zones::DIR)
            .join("other-test");
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&directory, mode(0o311)).unwrap();
        // A user that the mode does not stop, such as root, cannot run this test.
        if std::fs::File::open(&directory).is_ok() {
            std::fs::set_permissions(&directory, mode(0o755)).unwrap();
            return;
        }
        let decided = stopped(&dir).decide_remake(&example_test());
        std::fs::set_permissions(&directory, mode(0o755)).unwrap();
        match decided {
            Err(JournalCommandError::Unreadable(reason)) => {
                assert!(reason.contains("other-test"), "{reason}");
            }
            other => panic!("an unreadable journal of another zone: {other:?}"),
        }
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        assert!(!new.exists(), "no remake started");
    }

    /// A remake is refused where a `[[forward]]` needs a cut that only the journal of the zone
    /// holds. An update of `other.test` delegates `iot`, and a generation forwards
    /// `iot.other.test`. Once the journal is damaged, the start stops the zone and serves the rest.
    /// A remake would serve the files of `other.test`, which hold no cut at `iot`.
    #[test]
    fn a_remake_is_refused_where_a_forward_needs_a_cut_of_its_journal() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let mut delegation = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
        delegation.extend_from_slice(b"\x02ns\x07example\x03net\x00");
        manager
            .submit_update(
                command_other("o1", update_in(OTHER, &delegation, b"\x03iot")),
                200,
            )
            .unwrap();
        let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
        generation(
            &manager,
            "forward",
            super::super::tests::replace("server.toml", forward),
            250,
        );
        other_stopped(&dir, manager);
        let (_manager, _live, replayed) = restarted(&dir);
        let stopped_zones: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(stopped_zones, [other_test()]);
        drop(_manager);
        refused_with(
            stopped(&dir).decide_remake(&other_test()),
            "across the files",
        );
    }

    /// A remake is refused where another zone's journal breaks a rule with the files of the zone.
    /// `other.test` is stopped, and an update of `example.test` adds an MX at
    /// `mail.other.test`, which the files of `other.test` hold as an alias. The next start would
    /// stop `example.test` for that replay, so the remake of `other.test` is refused.
    #[test]
    fn a_remake_is_refused_where_another_zones_journal_breaks_the_rule() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        other_stopped(&dir, manager);
        let (manager, _live, _replayed) = restarted(&dir);
        let outcome = manager.submit_update(command("e1", mx_at_other_mail()), 300);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        drop(manager);
        refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
    }

    /// A cut is checked at its point. The journal of `other.test` deletes the alias `mail`, adds it
    /// again, and deletes it again. An MX of `example.test` then names `mail.other.test`, and a
    /// fourth frame is damaged. A cut at 2 keeps the alias and drops the frame that mends it, so
    /// it is refused. A cut at 3 passes, and the next start replays its three frames and serves
    /// the MX.
    #[test]
    fn a_cut_that_keeps_a_breaking_frame_and_drops_its_mend_is_refused() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
        alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
        let alias = update_in(OTHER, &alias, b"\x04mail");
        for (name, change) in [("o1", delete.clone()), ("o2", alias), ("o3", delete)] {
            manager
                .submit_update(command_other(name, change), 200)
                .unwrap();
        }
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        generation(&manager, "mx", edit, 250);
        let more = update_in(OTHER, &address_record(26), b"\x04more");
        manager
            .submit_update(command_other("o4", more), 260)
            .unwrap();
        drop(manager);
        damage_other(&dir);
        drop(restarted(&dir));
        refused_with(
            stopped(&dir).decide_cut(&other_test(), Some(2)),
            "is an alias",
        );
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.decide_cut(&other_test(), Some(3)).unwrap() else {
            panic!("a cut at 3 to make");
        };
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let journal_command = state::JournalCommand {
            id: &id("cut-1"),
            origin: &origin,
            summary: "zone journal cut other-test",
            now: 500,
        };
        manager.make_cut(cut, &journal_command).unwrap();
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.replayed, [(other_test(), 3)]);
        assert!(serves(&live, "mx"));
    }

    /// The remake of a zone with no anchor runs the check too. A rollback lists `other.test`, and
    /// its journal is then damaged, so the start stops it. A generation adds the MX of
    /// `example.test` at `mail.other.test`, which the files of `other.test` hold as an alias. The
    /// remake of `other.test` would serve those files, so it is refused.
    #[test]
    fn a_remake_of_a_zone_with_no_anchor_is_checked_too() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let listed_from = manager.generations.current().unwrap().unwrap();
        for (name, last) in [("m1", 26), ("m2", 27)] {
            let more = update_in(OTHER, &address_record(last), b"\x04more");
            manager
                .submit_update(command_other(name, more), 200)
                .unwrap();
        }
        generation(&manager, "note", note(), 210);
        generation(&manager, "back", Payload::Rollback { to: listed_from }, 220);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.unmarked, ["other-test"]);
        drop(manager);
        damage_other(&dir);
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        generation(&manager, "mx", edit, 300);
        drop(manager);
        refused_with(stopped(&dir).decide_remake(&other_test()), "is an alias");
    }

    /// A retry of a cut that a crash stopped after step 2 finishes first, though the files break
    /// a rule that the journal mends. The check of the set after a command runs only for new work.
    #[test]
    fn a_retry_of_an_interrupted_cut_finishes_where_the_files_break_a_rule() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let dir = mended_then_damaged();
        drop(restarted(&dir));
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.decide_cut(&other_test(), None).unwrap() else {
            panic!("a cut to decide");
        };
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let journal_command = state::JournalCommand {
            id: &id("cut-1"),
            origin: &origin,
            summary: "zone journal cut other-test",
            now: 500,
        };
        manager.make_cut_through(&cut, &journal_command, 2).unwrap();
        drop(manager);
        let decided = stopped(&dir).decide_cut(&other_test(), None).unwrap();
        assert!(
            matches!(decided, CutDecision::Finished { .. }),
            "{decided:?}"
        );
    }

    /// The control of the checks after a journal command: a remake whose result breaks nothing
    /// passes.
    #[test]
    fn a_remake_that_breaks_nothing_passes() {
        let dir = damaged_journal();
        drop(restarted(&dir));
        let decided = stopped(&dir).decide_remake(&example_test()).unwrap();
        assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
    }

    /// The A record 192.0.2.`last`, from its type on.
    fn address_record(last: u8) -> [u8; 14] {
        [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]
    }

    /// An update of a stopped zone that reaches `Zone::update` fails as `Failed`, with SERVFAIL.
    /// Its problem row reads back the same.
    #[test]
    fn an_update_of_a_stopped_zone_fails() {
        let (_dir, _manager, live) = serving();
        let held = live.load();
        let zone = held.zones.iter().find(|zone| *zone.id() == example_test());
        let stopped = zone
            .expect("the zone")
            .clone()
            .with_stopped(Arc::from("damaged"));
        let now = std::time::SystemTime::now();
        let error = stopped.update(&add("a", 1), zone::SerialScheme::default(), now);
        let failed = UpdateFailed::from_update(error.expect_err("a stopped zone"));
        assert!(matches!(failed, UpdateFailed::Failed { .. }), "{failed}");
        assert_eq!(failed.rcode(), Rcode::SERVFAIL);
        let read = UpdateFailed::from_problem(&failed.problem()).expect("a problem that reads");
        assert!(matches!(read, UpdateFailed::Failed { .. }), "{read}");
        assert_eq!(read.to_string(), failed.to_string());
    }

    /// A replay onto a stopped zone is a defect of this build, and no stop for the journal. Any
    /// other transaction that does not replay stops the zone for its journal, or fails where the
    /// chain of the zone could not be read.
    #[test]
    fn a_replay_onto_a_stopped_zone_is_no_stop_for_the_journal() {
        let stopped = zone::ReplayError::Stopped {
            apex: dns_proto::Name::from_text("example.test").unwrap(),
            reason: "damaged".into(),
        };
        assert!(matches!(Stop::of_replay(&stopped, false), Stop::Failed(_)));
        let other = zone::ReplayError::Refreshed { sequence: 1 };
        assert!(matches!(Stop::of_replay(&other, false), Stop::Journal(_)));
        assert!(matches!(Stop::of_replay(&other, true), Stop::Failed(_)));
    }

    /// Flip an octet in the last transaction of the journal of `other.test`, so the start stops it.
    fn damage_other(dir: &tempfile::TempDir) {
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let path = zones.join("other-test").join(FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.len() - 40;
        bytes[at] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();
    }

    /// Hold that the start stopped `other.test` alone and kept the replay of `example.test`.
    fn other_alone_stopped(replayed: &Replayed) {
        let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(stopped, [other_test()]);
        let kept = replayed
            .replayed
            .iter()
            .any(|(id, _)| *id == example_test());
        assert!(kept, "{:?}", replayed.replayed);
    }

    /// The MX of `example.test` at `mail.other.test`, which the files of `other.test` hold as an
    /// alias.
    fn mx_at_other_mail() -> Update<'static> {
        let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
        mx.extend_from_slice(b"\x04mail");
        mx.extend_from_slice(OTHER);
        update(&mx, b"\x02mx")
    }

    /// The check of an update, the check of a generation and the start read a stopped zone by its
    /// name alone. The rules of a set do so too. With `other.test` stopped, an update of
    /// `example.test` names `mail.other.test`, which its files hold as an alias. The update passes,
    /// a generation after it is not refused, and the next start keeps the replay. Review found the
    /// generation and the start reading the files of the stopped zone, so the start stopped
    /// `example.test`.
    #[test]
    fn a_host_of_a_stopped_zone_holds_through_a_generation_and_a_start() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        for (name, last) in [("o1", 26), ("o2", 27)] {
            let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
            let more = update_in(OTHER, &address, b"\x04more");
            manager
                .submit_update(command_other(name, more), 200)
                .unwrap();
        }
        drop(manager);
        damage_other(&dir);
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let outcome = manager.submit_update(command("e1", mx_at_other_mail()), 300);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        generation(&manager, "note", note(), 400);
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        other_alone_stopped(&replayed);
    }

    /// A damaged zone whose files break a rule with the replay of another zone refuses nothing.
    /// An update of `other.test` turns `mail` from an alias into an address, and an MX of
    /// `example.test` names it. Then the journal of `other.test` is damaged. The start stops
    /// `other.test`, keeps the replay of `example.test`, and a generation is not refused.
    #[test]
    fn a_damaged_zone_whose_files_break_a_rule_with_a_replay_refuses_nothing() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        manager
            .submit_update(command_other("o1", delete_alias), 200)
            .unwrap();
        let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25];
        let address = update_in(OTHER, &address, b"\x04mail");
        manager
            .submit_update(command_other("o2", address), 201)
            .unwrap();
        manager
            .submit_update(command("e1", mx_at_other_mail()), 202)
            .unwrap();
        drop(manager);
        damage_other(&dir);
        let (manager, _live, replayed) = restarted(&dir);
        other_alone_stopped(&replayed);
        generation(&manager, "note", note(), 400);
    }

    /// The check of an update reads a zone held stopped whose journal replays with its replay, as
    /// the check of a generation reads it. The journal of `other.test` adds the alias `alias`, and
    /// its last frame is damaged, so the start stops the zone. A cut keeps the frames before the
    /// damage, and the zone stays stopped in this process. An MX of `example.test` at
    /// `alias.other.test` is then refused, and a generation after it is not. An update that names
    /// no host of the zone passes.
    #[test]
    fn an_update_reads_a_zone_held_stopped_with_its_replay() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
        alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
        let address = |last| vec![0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
        for (name, rest, owner) in [
            ("o1", alias, &b"\x05alias"[..]),
            ("o2", address(26), b"\x04more"),
            ("o3", address(27), b"\x04more"),
        ] {
            let change = update_in(OTHER, &rest, owner);
            manager
                .submit_update(command_other(name, change), 200)
                .unwrap();
        }
        drop(manager);
        damage_other(&dir);
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        let CutDecision::Cut(cut) = manager.decide_cut(&other_test(), Some(2)).unwrap() else {
            panic!("a cut is decided");
        };
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let journal_command = state::JournalCommand {
            id: &id("cut-1"),
            origin: &origin,
            summary: "zone journal cut other-test",
            now: 300,
        };
        manager.make_cut(cut, &journal_command).unwrap();
        let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 20, 0, 10];
        mx.extend_from_slice(b"\x05alias");
        mx.extend_from_slice(OTHER);
        let outcome = manager.submit_update(command("e1", update(&mx, b"\x02mx")), 400);
        let error = outcome.expect_err("an MX at an alias of the replay");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        assert!(error.to_string().contains("is an alias"), "{error}");
        generation(&manager, "note", note(), 500);
        let outcome = manager.submit_update(command("e2", add("a", 1)), 600);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        let snapshot = live.load();
        let other = snapshot
            .zones
            .iter()
            .find(|zone| *zone.id() == other_test());
        assert!(other.is_some_and(|zone| zone.stopped().is_some()));
    }

    /// A manager that serves `example.test` and `other.test`, where an update of `other.test`
    /// made `alias.other.test` an alias and its publish panicked. The journal holds the alias,
    /// the zone served lacks it, and the head of `other.test` is `Unsettled`.
    fn unsettled_alias() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
        let (dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let (armed, hook) = armed_hook();
        let manager = manager.with_live(Arc::clone(&live)).with_zones_commit(hook);
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        let batch = vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ];
        generation(&manager, "add-zone", Payload::Batch(batch), 100);
        add_other(&manager);
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
        alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
        let alias = command_other("o1", update_in(OTHER, &alias, b"\x05alias"));
        unsettle(&manager, &armed, alias);
        assert!(!holds_new_named(&live, "alias.other.test"));
        (dir, manager, live)
    }

    use std::sync::atomic::AtomicBool;

    /// A zones hook that panics once each time `armed` is set.
    fn armed_hook() -> (Arc<AtomicBool>, crate::command::ZonesCommitted) {
        use std::sync::atomic::Ordering;
        let armed = Arc::new(AtomicBool::new(false));
        let set = Arc::clone(&armed);
        let hook = Box::new(move |_: &Arc<zone::Zones>| {
            if set.swap(false, Ordering::SeqCst) {
                panic!("a zones hook that fails once");
            }
        });
        (armed, hook)
    }

    /// Submit `command` with the hook armed, so its publish panics and its zone is `Unsettled`.
    fn unsettle(manager: &ConfigManager, armed: &AtomicBool, command: Command) {
        use std::sync::atomic::Ordering;
        let Payload::ZoneUpdate { zone, .. } = command.payload.clone() else {
            panic!("an update");
        };
        armed.store(true, Ordering::SeqCst);
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit_update(command, 200)
        }));
        assert!(first.is_err(), "the hook panicked");
        assert!(matches!(manager.head(&zone), Some(Head::Unsettled { .. })));
    }

    /// The MX of `example.test` at `target.other.test`.
    fn mx_at_other(target: &[u8]) -> Update<'static> {
        let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0];
        mx.push(u8::try_from(2 + target.len() + OTHER.len()).unwrap());
        mx.extend_from_slice(&[0, 10]);
        mx.extend_from_slice(target);
        mx.extend_from_slice(OTHER);
        update(&mx, b"\x02mx")
    }

    /// The check of an update reads a zone whose head is `Unsettled` with its replay. The journal
    /// of `other.test` holds the alias `alias`, which the zone served lacks. An MX of
    /// `example.test` at `alias.other.test` is refused. An MX at the address `ns.other.test`
    /// passes, and `other.test` serves the copy it served. A generation after both is not refused.
    #[test]
    fn an_update_reads_an_unsettled_zone_with_its_replay() {
        let (_dir, manager, live) = unsettled_alias();
        let outcome = manager.submit_update(command("e1", mx_at_other(b"\x05alias")), 300);
        let error = outcome.expect_err("an MX at an alias of the replay");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        assert!(error.to_string().contains("is an alias"), "{error}");
        let outcome = manager.submit_update(command("e2", mx_at_other(b"\x02ns")), 400);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        assert!(holds_new_named(&live, "mx.example.test"));
        assert!(!holds_new_named(&live, "alias.other.test"));
        generation(&manager, "note", note(), 500);
    }

    /// The set that an update publishes shares each held zone with the set served before it,
    /// rather than a copy. `other.test` is `Unsettled`, and an update of `example.test` applies.
    /// The zone `other.test` that the new set holds is the one the set before held, at the same
    /// address, and `example.test` is a new zone.
    #[test]
    fn an_update_publishes_a_held_zone_by_its_arc() {
        let (_dir, manager, live) = unsettled_alias();
        let before = live.snapshot();
        let outcome = manager.submit_update(command("e1", add("a", 1)), 300);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        let after = live.snapshot();
        let zone = |snapshot: &crate::live::Snapshot, id: zone::ZoneId| {
            let held = snapshot.zones.iter().find(|zone| *zone.id() == id);
            std::ptr::from_ref(held.expect("the zone is held"))
        };
        assert_eq!(zone(&after, other_test()), zone(&before, other_test()));
        assert_ne!(zone(&after, example_test()), zone(&before, example_test()));
    }

    /// A held zone whose journal cannot be read fails the update with SERVFAIL, before its row.
    /// The same identifier then applies once the journal reads again. An update of a zone that
    /// this server does not hold reads nothing, and gets NOTAUTH. One that the policy refuses reads
    /// nothing either, and gets REFUSED.
    #[cfg(unix)]
    #[test]
    fn a_held_journal_that_cannot_be_read_fails_the_update_before_its_row() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, manager, _live) = unsettled_alias();
        let directory = dir
            .path()
            .join("state")
            .join(crate::zones::DIR)
            .join("other-test");
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&directory, mode(0o311)).unwrap();
        // A user that the mode does not stop, such as root, cannot run this test.
        if std::fs::File::open(&directory).is_ok() {
            std::fs::set_permissions(&directory, mode(0o755)).unwrap();
            return;
        }
        let outcome = manager.submit_update(command("e1", add("a", 1)), 300);
        let nowhere = Command {
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("nowhere-test").unwrap(),
                update: add("a", 1),
                sender: sender(),
                transport: Transport::Tcp,
            },
            ..command("n1", add("a", 1))
        };
        let nowhere = manager.submit_update(nowhere, 300);
        let refused = sent_by(command("s1", add("a", 1)), stranger(), Transport::Tcp);
        let refused = manager.submit_update(refused, 300);
        std::fs::set_permissions(&directory, mode(0o755)).unwrap();
        let error = nowhere.expect_err("a zone that this server does not hold");
        assert_eq!(error.rcode(), Rcode::NOTAUTH, "{error}");
        let error = refused.expect_err("a sender that no rule names");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        let error = outcome.expect_err("nothing says whether the journal replays");
        assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
        assert_eq!(error.rcode(), Rcode::SERVFAIL);
        assert!(error.to_string().contains("other-test"), "{error}");
        assert!(manager.control.get(&id("e1")).unwrap().is_none());
        let outcome = manager.submit_update(command("e1", add("a", 1)), 400);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    }

    /// An `Unsettled` zone that the reading stops for its journal counts by its name, as the check
    /// of a generation reads it. The journal of `other.test` makes `alias` an alias. The files of
    /// `example.test` then name it in an MX, so the start stops `other.test`. `example.test` takes
    /// an update whose publish panics, and its journal is damaged. An MX of `third.test` at
    /// `alias.other.test` is refused, and a generation after it is not.
    #[test]
    fn an_unsettled_zone_stopped_for_its_journal_counts_by_its_name() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
        alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
        let alias = command_other("o1", update_in(OTHER, &alias, b"\x05alias"));
        manager.submit_update(alias, 200).unwrap();
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/third-test/{name}")),
            content: content.into(),
        };
        let records = format!("{ZONE_RECORDS}mx IN MX 10 alias.other.test.\n");
        let third_records = "$TTL 300\n@ IN SOA ns.third.test. admin.third.test. (1 3600 600 \
                             604800 300)\n@ IN NS ns.third.test.\nns IN A 192.0.2.3\n";
        let batch = vec![
            super::super::tests::replace("zones/example-test/records.zone", &records),
            files("zone.toml", &meta("third.test")),
            files("records.zone", third_records),
        ];
        generation_of_files(&manager, "edit", Payload::Batch(batch), 300);
        drop(manager);
        let live = Arc::new(Live::starting());
        let (armed, hook) = armed_hook();
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live))
            .with_zones_commit(hook);
        manager.recover(190).unwrap();
        let replayed = replay_start(&manager, &live);
        let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(stopped, [other_test()]);
        unsettle(&manager, &armed, command("e1", add("a", 1)));
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        let at = bytes.len() - 40;
        bytes[at] ^= 0x01;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 20, 0, 10];
        mx.extend_from_slice(b"\x05alias");
        mx.extend_from_slice(OTHER);
        let third = Command {
            origin: ChangeOrigin::DynamicUpdate {
                zone: "third-test".into(),
            },
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("third-test").unwrap(),
                update: update_in(b"\x05third\x04test\x00", &mx, b"\x02mx"),
                sender: sender(),
                transport: Transport::Tcp,
            },
            ..command("t1", add("a", 1))
        };
        let error = manager
            .submit_update(third, 400)
            .expect_err("an MX at an alias");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        assert!(error.to_string().contains("is an alias"), "{error}");
        generation(&manager, "note", note(), 500);
    }

    /// Set up `other.test` held, change the running generation with `damage`, and send an update
    /// of `example.test`. It must fail with SERVFAIL and a reason that `says` names, before its
    /// row, with nothing in the journal of `example.test` and the set served the same one.
    fn refused_for_a_held_zone(
        name: &str,
        says: &str,
        damage: impl FnOnce(&tempfile::TempDir, &std::path::Path),
    ) {
        let (dir, manager, live) = unsettled_alias();
        let revision = manager.generations.current().unwrap().unwrap();
        damage(&dir, &manager.generations.directory(revision));
        // The journal of `example.test`, by its length, which no update has made yet.
        let journal_file = dir.path().join("state/zones/example-test/updates.jnl");
        let journal = || std::fs::metadata(&journal_file).map(|file| file.len()).ok();
        let before = journal();
        // A publication of zones keeps the revision, so the set served is compared by identity.
        let served = live.snapshot();

        let error = manager
            .submit_update(command(name, add("a", 1)), 300)
            .expect_err("a held zone that is not as recorded");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{name}: {error}");
        assert!(error.to_string().contains(says), "{name}: {error}");
        assert!(
            manager.control.get(&id(name)).unwrap().is_none(),
            "{name}: the update has a row"
        );
        assert_eq!(journal(), before, "{name}: the journal grew");
        assert!(
            Arc::ptr_eq(&live.snapshot(), &served),
            "{name}: another set was published"
        );
    }

    /// Make a file of a generation writable, as damage finds it.
    fn writable(path: &std::path::Path) {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions).unwrap();
    }

    /// A held zone is built from its files as they were recorded. A file of it that is not, by a
    /// comment line more, fails the update with SERVFAIL before its row, and so does a file in its
    /// directory that the manifest does not name. The whole running set was read with no check of
    /// either, so both built the zone and the update applied.
    #[test]
    fn a_held_zone_that_is_not_as_recorded_fails_the_update_before_its_row() {
        refused_for_a_held_zone(
            "changed",
            "does not match what was recorded for it",
            |_, running| {
                let file = running.join("zones/other-test/records.zone");
                writable(&file);
                let mut text = std::fs::read_to_string(&file).unwrap();
                text.push_str("; changed on the disk\n");
                std::fs::write(&file, text).unwrap();
            },
        );
        refused_for_a_held_zone(
            "unrecorded",
            "is in the generation and not in what was recorded for it",
            |_, running| {
                let extra = running.join("zones/other-test/extra.zone");
                std::fs::write(extra, "; not recorded\n").unwrap();
            },
        );
    }

    /// A link in place of the directory of a held zone, or of `zones` itself, fails the update
    /// with SERVFAIL before its row. Each link leads to a copy of what it replaced, outside the
    /// generation, so every file read through it matches its record. The walk of the whole set
    /// refused a link, and the first read of the files of one held zone (`zone_files_in`)
    /// followed it. Review found it.
    #[cfg(unix)]
    #[test]
    fn a_held_zone_behind_a_link_fails_the_update_before_its_row() {
        /// Copy the tree at `from` to `to`, and put a link to the copy where `from` was.
        fn linked(from: &std::path::Path, to: &std::path::Path) {
            fn copy(from: &std::path::Path, to: &std::path::Path) {
                std::fs::create_dir(to).unwrap();
                for entry in std::fs::read_dir(from).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_type().unwrap().is_dir() {
                        copy(&entry.path(), &to.join(entry.file_name()));
                    } else {
                        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
                    }
                }
            }
            copy(from, to);
            std::fs::remove_dir_all(from).unwrap();
            std::os::unix::fs::symlink(to, from).unwrap();
        }
        refused_for_a_held_zone("zone", "is a symbolic link", |dir, running| {
            linked(
                &running.join("zones/other-test"),
                &dir.path().join("copy-of-other-test"),
            );
        });
        refused_for_a_held_zone("zones", "is a symbolic link", |dir, running| {
            linked(&running.join("zones"), &dir.path().join("copy-of-zones"));
        });
    }

    /// The update path holds the files of the zones it holds, not the running set. The child
    /// makes the zone `other.test` held, as `unsettled_alias` does, under a revision with 32 MiB of
    /// notes, and the peak is measured over the update of `example.test` alone. The control holds
    /// the running set once, after the same setup. Measured on Linux: nothing past what the
    /// process held now, 32 MiB with the whole running set read, and the control reaches the set,
    /// less what the measure misses (`peak::MISSED`).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_update_holds_the_files_of_its_held_zones_alone() {
        use crate::peak::{MISSED, can_measure, child_step, in_a_child, peak_of, report};
        const TEST: &str =
            "command::updates::tests::an_update_holds_the_files_of_its_held_zones_alone";
        const FILE_BYTES: usize = 4 * 1024 * 1024;
        const FILES: usize = 8;
        const SET_BYTES: u64 = (FILE_BYTES * FILES) as u64;

        if let Some((step, _)) = child_step() {
            let (_dir, manager, _live) = unsettled_alias();
            let notes = (0..FILES)
                .map(|at| Payload::CreateFile {
                    path: std::path::PathBuf::from(format!("notes/fill-{at}.md")),
                    content: "#".repeat(FILE_BYTES),
                })
                .collect();
            generation(&manager, "notes", Payload::Batch(notes), 250);
            // Still held, or the step would measure an update that reads no zone.
            assert!(matches!(
                manager.head(&other_test()),
                Some(Head::Unsettled { .. })
            ));
            let revision = manager.generations.current().unwrap().unwrap();
            let running = manager.generations.directory(revision);
            match step.as_str() {
                "one set" => report(peak_of(|| {
                    let held = crate::command::read_set(&running).unwrap();
                    assert!(held.len() >= FILES);
                })),
                "update" => report(peak_of(|| {
                    let outcome = manager.submit_update(command("e1", add("a", 1)), 300);
                    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
                })),
                other => panic!("no step {other}"),
            }
            return;
        }
        if !can_measure() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let Some(control) = in_a_child(TEST, "one set", dir.path()) else {
            return;
        };
        assert!(
            control + MISSED >= SET_BYTES,
            "holding one set of {SET_BYTES} bytes raised the peak by {control}, so the measure \
             does not see a held set"
        );
        let Some(peak) = in_a_child(TEST, "update", dir.path()) else {
            return;
        };
        assert!(
            peak < SET_BYTES / 2,
            "the update held {peak} bytes at once, for a running set of {SET_BYTES}"
        );
    }

    /// A refusal that the replay of a held zone gives without the update is none of the
    /// update's. The journal of `other.test` deletes its cut `iot`, and a forward under
    /// `iot.other.test` then breaks the set with the replay, so a generation is refused. The start
    /// holds the zone stopped, and an update of `example.test` applies.
    #[test]
    fn an_update_passes_where_a_held_replay_alone_breaks_the_set() {
        let (dir, manager, _live) = serving();
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                       300)\n@ IN NS ns.other.test.\nns IN A 192.0.2.2\n\
                       iot IN NS ns.iot.other.test.\nns.iot IN A 192.0.2.53\n";
        let zone_toml = &meta("other.test");
        let batch = vec![
            files("zone.toml", zone_toml),
            files("records.zone", records),
        ];
        generation(&manager, "add-other", Payload::Batch(batch), 120);
        let delete_cut = update_in(OTHER, &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
        manager
            .submit_update(command_other("o1", delete_cut), 200)
            .unwrap();
        let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
        let forward = super::super::tests::replace("server.toml", forward);
        generation_of_files(&manager, "forward", forward, 300);
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(stopped, [other_test()]);
        manager
            .submit(super::super::tests::command("note", note()), 400)
            .expect_err("the replay of other.test breaks the forward");
        let outcome = manager.submit_update(command("e1", add("a", 1)), 500);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    }

    /// A replay that the passes of the start do not keep counts as stopped for the rules of a set.
    /// The journal of `other.test` turns `mail` into an address and deletes its cut `iot`, and an
    /// MX of `example.test` names `mail.other.test`. A forward under `iot.other.test` then breaks
    /// the replay of `other.test`. The start stops it, and keeps the replay of `example.test`.
    #[test]
    fn a_replay_that_the_start_does_not_keep_counts_as_stopped() {
        let (dir, manager, _live) = serving();
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                       300)\n\
                       @ IN NS ns.other.test.\nns IN A 192.0.2.2\nmail IN CNAME ns.other.test.\n\
                       iot IN NS ns.iot.other.test.\nns.iot IN A 192.0.2.53\n";
        let zone_toml = &meta("other.test");
        let batch = vec![
            files("zone.toml", zone_toml),
            files("records.zone", records),
        ];
        generation(&manager, "add-other", Payload::Batch(batch), 120);
        let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25];
        for (name, rest, owner) in [
            (
                "o1",
                &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0][..],
                &b"\x04mail"[..],
            ),
            ("o2", &address[..], b"\x04mail"),
            ("o3", &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0][..], b"\x03iot"),
        ] {
            let change = update_in(OTHER, rest, owner);
            manager
                .submit_update(command_other(name, change), 200)
                .unwrap();
        }
        let mx = command("e1", mx_at_other_mail());
        manager.submit_update(mx, 202).unwrap();
        let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
        let forward = super::super::tests::replace("server.toml", forward);
        generation_of_files(&manager, "forward", forward, 300);
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        other_alone_stopped(&replayed);
    }

    /// Where the replayed set is refused, the zones go in one at a time: the zone that breaks a
    /// check is stopped, and a zone that has nothing to do with it keeps its replay.
    #[test]
    fn a_refused_set_keeps_the_replay_of_an_unrelated_zone() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        generation(
            &manager,
            "cut",
            super::super::tests::replace("zones/example-test/records.zone", &delegated),
            150,
        );
        let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
        manager.submit_update(command("u1", delete), 200).unwrap();
        let more = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
            b"\x04more",
        );
        manager
            .submit_update(command_other("o1", more), 201)
            .unwrap();
        generation_of_files(
            &manager,
            "forward",
            super::super::tests::replace(
                "server.toml",
                "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
            ),
            260,
        );
        drop(manager);
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.replayed, [(other_test(), 1)]);
        assert_eq!(replayed.stopped.len(), 1);
        assert_eq!(replayed.stopped[0].0, example_test());
        assert!(
            manager.head(&example_test()).is_none(),
            "no head for the stopped zone"
        );
        let again = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 27],
            b"\x05again",
        );
        manager
            .submit_update(command_other("o2", again), 300)
            .unwrap();
    }

    /// A zone `<label>.test` with a cut at `iot`, added by a generation at `now`.
    fn add_cut_zone(manager: &ConfigManager, label: &str, now: i64) {
        let files = |name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
            content,
        };
        generation(
            manager,
            &format!("add-{label}"),
            Payload::Batch(vec![
                files("zone.toml", meta(&format!("{label}.test"))),
                files(
                    "records.zone",
                    format!(
                        "$TTL 300\n@ IN SOA ns.{label}.test. admin.{label}.test. \
                         (1 3600 600 604800 300)\n@ IN NS ns.{label}.test.\n\
                         ns IN A 192.0.2.3\niot IN NS ns.iot.{label}.test.\n\
                         ns.iot IN A 192.0.2.53\n"
                    ),
                ),
            ]),
            now,
        );
    }

    /// An update of `<label>.test` that deletes its cut at `iot`, then a generation with a
    /// `[[forward]]` under the cut of each zone in `labels`. The generation is checked against its
    /// files alone, which still hold the cuts. The replay of each of those zones at the start then
    /// breaks a check.
    fn forward_under_deleted_cuts(manager: &ConfigManager, labels: &[&str]) {
        let mut forwards = String::new();
        for (at, label) in labels.iter().enumerate() {
            let apex = [
                &[u8::try_from(label.len()).unwrap()],
                label.as_bytes(),
                b"\x04test\x00",
            ]
            .concat();
            let zone = format!("{label}-test");
            let command = Command {
                id: id(&format!("cut-{label}")),
                origin: ChangeOrigin::DynamicUpdate { zone: zone.clone() },
                revision: None,
                payload: Payload::ZoneUpdate {
                    zone: zone::ZoneId::new(&zone).unwrap(),
                    update: update_in(&apex, &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot"),
                    sender: sender(),
                    transport: Transport::Tcp,
                },
            };
            let now = 230 + i64::try_from(at).unwrap();
            manager.submit_update(command, now).unwrap();
            forwards.push_str(&format!(
                "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
            ));
        }
        generation_of_files(
            manager,
            "forward",
            super::super::tests::replace("server.toml", &forwards),
            260,
        );
    }

    /// Where two zones each break a check, the pass one zone at a time runs again over the zones it
    /// refused. `example.test` needs the replay of `other.test`, which comes later in the order, so
    /// the first pass refuses it and the second keeps it. With two zones that break a check,
    /// leaving one zone out cannot do it. Only `third.test` and `fourth.test` are stopped.
    #[test]
    fn a_zone_that_needs_a_later_zone_keeps_its_replay() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        add_cut_zone(&manager, "third", 121);
        add_cut_zone(&manager, "fourth", 122);
        let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        manager
            .submit_update(command_other("o1", delete_alias), 200)
            .unwrap();
        let address = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25],
            b"\x04mail",
        );
        manager
            .submit_update(command_other("o2", address), 201)
            .unwrap();
        let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
        mx.extend_from_slice(b"\x04mail");
        mx.extend_from_slice(OTHER);
        manager
            .submit_update(command("e1", update(&mx, b"\x02mx")), 202)
            .unwrap();
        forward_under_deleted_cuts(&manager, &["third", "fourth"]);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        let mut kept: Vec<_> = replayed.replayed.iter().map(|(id, _)| id.clone()).collect();
        kept.sort();
        assert_eq!(
            kept,
            [example_test(), other_test()],
            "{:?}",
            replayed.stopped
        );
        let mut stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.as_str()).collect();
        stopped.sort_unstable();
        assert_eq!(stopped, ["fourth-test", "third-test"]);
        assert!(serves(&live, "mx"));
        manager
            .submit_update(command("e2", add("a", 1)), 300)
            .unwrap();
        let more = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
            b"\x04more",
        );
        manager
            .submit_update(command_other("o3", more), 301)
            .unwrap();
    }

    /// A start over `dir` in the order of `restarted`, with the settings of `server` in place of
    /// those of the generation. No generation holds a set that its check refuses, so a test of what
    /// the start itself checks builds that set here.
    fn started_with_server(
        dir: &tempfile::TempDir,
        server: &str,
    ) -> (Arc<Live>, Result<Replayed, super::super::CommandError>) {
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(190).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        let mut snapshot = manager.snapshot_of(running).unwrap();
        let raw: crate::raw::Server = toml::from_str(server).unwrap();
        let path = std::path::Path::new(crate::server::FILE);
        snapshot.server = crate::server::Server::validate(raw, path).unwrap();
        let replayed = manager.replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), super::super::CommandError>(())
        });
        (live, replayed)
    }

    /// The start runs the checks across the files on the set that it serves. A forward inside
    /// `example.test`, which has no journal and no cut there, breaks one with no zone replayed. So
    /// the start is refused, and publishes nothing. Where the journal of the zone is damaged, the
    /// start stops the zone. The zone counts by its name alone, and the start serves the set.
    #[test]
    fn the_start_refuses_a_set_that_breaks_a_check_at_its_files() {
        let forward = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
        let (dir, manager, _live) = serving();
        drop(manager);
        let (live, refused) = started_with_server(&dir, forward);
        let error = refused.expect_err("the zone answers the name of the forward");
        assert!(error.to_string().contains("forward[0].suffix"), "{error}");
        assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
        let dir = damaged_journal();
        let (live, started) = started_with_server(&dir, forward);
        assert_eq!(started.unwrap().stopped.len(), 1);
        assert!(matches!(stop_of(&live), Some(Some(_))));
    }

    /// The passes of the start read each replayed zone that a set does not keep as stopped.
    /// `example.test` and `other.test` each take a cut at `iot` through an update, and a forward
    /// sits at each cut. `third.test` and `fourth.test` lose their cut at `iot`, under a forward
    /// too. A pass that read a zone not yet kept at its files found the forward of that zone inside
    /// it. Then every set with both zones that break a check was refused, and all four zones were
    /// stopped. Now the two zones with their new cuts keep their replays.
    #[test]
    fn the_passes_of_the_start_count_a_zone_not_yet_kept_as_stopped() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        add_cut_zone(&manager, "third", 121);
        add_cut_zone(&manager, "fourth", 122);
        let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
        cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
        manager
            .submit_update(command("e1", update(&cut, b"\x03iot")), 200)
            .unwrap();
        manager
            .submit_update(command_other("o1", update_in(OTHER, &cut, b"\x03iot")), 201)
            .unwrap();
        forward_under_deleted_cuts(&manager, &["third", "fourth"]);
        drop(manager);
        let mut forwards = String::new();
        for label in ["example", "other", "third", "fourth"] {
            forwards.push_str(&format!(
                "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
            ));
        }
        let (_live, started) = started_with_server(&dir, &forwards);
        let replayed = started.unwrap();
        let mut kept: Vec<_> = replayed
            .replayed
            .iter()
            .map(|(id, _)| id.as_str())
            .collect();
        kept.sort_unstable();
        assert_eq!(
            kept,
            ["example-test", "other-test"],
            "{:?}",
            replayed.stopped
        );
        let mut stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.as_str()).collect();
        stopped.sort_unstable();
        assert_eq!(stopped, ["fourth-test", "third-test"]);
    }

    /// A `[[forward]]` at `iot.example.test`, a name inside `example.test` without a cut.
    const FORWARD: &str = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";

    /// An update of `example.test` that adds a cut at `iot`, then a generation with [`FORWARD`].
    fn forward_at_added_cut(manager: &ConfigManager) {
        let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
        cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
        manager
            .submit_update(command("cut", update(&cut, b"\x03iot")), 200)
            .unwrap();
        let forward = super::super::tests::replace("server.toml", FORWARD);
        generation(manager, "forward", forward, 260);
    }

    /// A forward at a cut that an update added passes, because the check of the generation reads
    /// the zone with its journal replayed. A check of the files alone refuses it, as an earlier
    /// build did. The next start serves the forward and the cut.
    #[test]
    fn a_forward_at_a_cut_that_an_update_added_passes() {
        let (dir, manager, _live) = serving();
        FILES_ALONE.with(|files_alone| files_alone.set(true));
        let forward = super::super::tests::replace("server.toml", FORWARD);
        let error = manager
            .submit(super::super::tests::command("files", forward), 150)
            .expect_err("the files hold no cut at iot");
        assert!(error.to_string().contains("forward[0].suffix"), "{error}");
        forward_at_added_cut(&manager);
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.replayed, [(example_test(), 1)]);
        let snapshot = live.snapshot();
        assert_eq!(snapshot.server.forwards().iter().count(), 1);
        let iot = dns_proto::Name::from_text("iot.example.test").unwrap();
        let zone = snapshot.zones.covering(&iot).unwrap();
        assert!(zone.stopped().is_none() && zone.cut_at_or_above(&iot).is_some());
    }

    /// A generation that adds a stub zone at `iot.<apex>`, whose server is inside it.
    fn stub_at_iot(apex: &str) -> Payload {
        let file = |name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/iot-stub/{name}")),
            content,
        };
        Payload::Batch(vec![
            file(
                "zone.toml",
                format!("name = \"iot.{apex}\"\nkind = \"stub\"\n"),
            ),
            file(
                "records.zone",
                format!(
                    "iot.{apex}. 300 IN NS ns.iot.{apex}.\nns.iot.{apex}. 300 IN A 192.0.2.53\n"
                ),
            ),
        ])
    }

    /// A stub at a cut that an update added passes, as a forward there does: the check of the
    /// generation reads the zones with their journals replayed, and a check of the files alone
    /// refuses it. The checkpoint of the zone then lands, and the next start serves the stub and
    /// the cut (STT1-002, ST1-001).
    #[test]
    fn a_stub_at_a_cut_that_an_update_added_passes() {
        let (dir, manager, _live) = serving();
        FILES_ALONE.with(|files_alone| files_alone.set(true));
        let error = manager
            .submit(
                super::super::tests::command("files", stub_at_iot("example.test")),
                150,
            )
            .expect_err("the files hold no cut at iot");
        assert!(error.to_string().contains("inside the zone"), "{error}");
        let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
        cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
        manager
            .submit_update(command("cut", update(&cut, b"\x03iot")), 200)
            .unwrap();
        generation(&manager, "stub", stub_at_iot("example.test"), 260);
        assert!(matches!(
            manager.checkpoint(&example_test(), 300).unwrap(),
            crate::Checkpointed::Made(_)
        ));
        drop(manager);
        let (_manager, live, _replayed) = restarted(&dir);
        let snapshot = live.snapshot();
        let iot = dns_proto::Name::from_text("www.iot.example.test").unwrap();
        assert!(
            snapshot.stubs.covering(&iot).is_some(),
            "the stub is served"
        );
        let zone = snapshot.zones.covering(&iot).unwrap();
        assert!(zone.cut_at_or_above(&iot).is_some(), "the cut is served");
    }

    /// An update that deletes the cut over a stub inside the zone is refused, because the zone
    /// would then answer the names of the stub itself. The cut and the stub stay (ST1-001).
    #[test]
    fn an_update_that_removes_the_cut_over_a_stub_is_refused() {
        let (_dir, manager, live) = serving();
        add_cut_zone(&manager, "third", 121);
        generation(&manager, "stub", stub_at_iot("third.test"), 130);
        let command = Command {
            id: id("cut-third"),
            origin: ChangeOrigin::DynamicUpdate {
                zone: String::from("third-test"),
            },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("third-test").unwrap(),
                update: update_in(
                    b"\x05third\x04test\x00",
                    &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0],
                    b"\x03iot",
                ),
                sender: sender(),
                transport: Transport::Tcp,
            },
        };
        let refused = manager
            .submit_update(command, 230)
            .expect_err("the cut over a stub");
        let said = format!("{refused:?}");
        assert!(said.contains("inside the zone third-test"), "{said}");
        let iot = dns_proto::Name::from_text("www.iot.third.test").unwrap();
        let snapshot = live.snapshot();
        assert!(snapshot.stubs.covering(&iot).is_some());
        let zone = snapshot.zones.covering(&iot).unwrap();
        assert!(zone.cut_at_or_above(&iot).is_some(), "the cut stays");
    }

    /// The journal of the zone of such a forward is damaged. A change of `server.toml` still
    /// passes, because the check reads the zone that it stops by its name alone. The start then
    /// stops that zone, and serves `other.test`.
    #[test]
    fn a_damaged_zone_under_such_a_forward_stops_alone() {
        let (dir, manager, live) = serving();
        add_other(&manager);
        manager
            .submit_update(command("a", add("a", 1)), 190)
            .unwrap();
        forward_at_added_cut(&manager);
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        let at = bytes.len() - 40;
        bytes[at] ^= 0x01;
        std::fs::write(journal(&dir), &bytes).unwrap();
        let toml = super::super::tests::replace("server.toml", &format!("{FORWARD}# a change\n"));
        generation(&manager, "server", toml, 270);
        assert!(matches!(stop_of(&live), Some(Some(_))));
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(matches!(stop_of(&live), Some(Some(_))));
        let other = dns_proto::Name::from_text("ns.other.test").unwrap();
        assert!(
            live.snapshot()
                .zones
                .covering(&other)
                .is_some_and(|zone| zone.stopped().is_none())
        );
    }

    /// The recovery finishes a generation left staged by a crash before the flip. It checks the
    /// generation with the journals replayed to the marks that the generation records. So a staged
    /// copy of such a forward is activated. Staged with no marks, the zone has no anchor and stays
    /// at its files, so the same copy is written off.
    #[test]
    fn the_recovery_checks_a_staged_generation_with_its_own_marks() {
        for marked in [true, false] {
            let (_dir, manager, _live) = serving();
            forward_at_added_cut(&manager);
            let running = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(running).unwrap().unwrap();
            let marks = match marked {
                true => crate::generation::Marks {
                    zones: record.journals.clone(),
                    unmarked: record.unmarked.clone(),
                    thaws: Vec::new(),
                },
                false => crate::generation::Marks::default(),
            };
            let files = manager.current_files(Some(running)).unwrap();
            let Outcome::Recorded(revision) = manager
                .control
                .record(&id("staged"), &ChangeOrigin::Filesystem, "a copy", 300)
                .unwrap()
            else {
                panic!("a new identifier");
            };
            let staged = manager
                .generations
                .stage_with_marks(revision, Some(running), &files, Vec::new(), marks)
                .unwrap();
            let bytes = staged.generation().to_bytes().unwrap();
            drop(staged);
            manager.control.stage(&id("staged"), &bytes).unwrap();
            let recovered = manager.recover(310).unwrap();
            let current = manager.generations.current().unwrap();
            if marked {
                assert_eq!(recovered.finished, [id("staged")]);
                assert_eq!(current, Some(revision));
            } else {
                assert_eq!(recovered.unfinishable.len(), 1);
                assert!(
                    recovered.unfinishable[0].1.contains("forward"),
                    "{recovered:?}"
                );
                assert_eq!(current, Some(running));
            }
        }
    }

    /// `zone.toml` of `example.test` with a second update rule, and the same apex.
    fn policy_meta() -> String {
        format!(
            "{ZONE_META}[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [\"*.example.test\"]\n\
             types = [\"A\"]\n"
        )
    }

    /// Stage `files` over `parent` with `marks` as the command `staged`, and stop there, as a crash
    /// before the flip does. Gives the revision of the staged generation.
    fn left_staged(
        manager: &ConfigManager,
        parent: u64,
        files: &crate::generation::FileSet,
        marks: crate::generation::Marks,
    ) -> u64 {
        let Outcome::Recorded(revision) = manager
            .control
            .record(&id("staged"), &ChangeOrigin::Filesystem, "an edit", 300)
            .unwrap()
        else {
            panic!("a new identifier");
        };
        let staged = manager
            .generations
            .stage_with_marks(revision, Some(parent), files, Vec::new(), marks)
            .unwrap();
        let bytes = staged.generation().to_bytes().unwrap();
        drop(staged);
        manager.control.stage(&id("staged"), &bytes).unwrap();
        revision
    }

    /// Rewrite the `zone.toml` of `example.test` in the generation of `revision` on the disk, with
    /// the same apex, so it no longer matches its manifest.
    fn rewrite_zone_toml(manager: &ConfigManager, revision: u64) {
        let meta = manager
            .generations
            .directory(revision)
            .join("zones/example-test/zone.toml");
        std::fs::remove_file(&meta).unwrap();
        std::fs::write(&meta, format!("{ZONE_META}# rewritten\n")).unwrap();
    }

    /// The marks that `revision` records.
    fn marks_of(manager: &ConfigManager, revision: u64) -> crate::generation::Marks {
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        crate::generation::Marks {
            zones: record.journals,
            unmarked: record.unmarked,
            thaws: Vec::new(),
        }
    }

    /// The recovery refuses a staged set that breaks a rule at its files, where no journal mends
    /// it. The staged files give `example.test` an MX at `mail.other.test`, which the files of
    /// `other.test` hold as an alias, and no journal changes it. The parent stays current. The
    /// control: an MX at the address `ns.other.test` is activated.
    #[test]
    fn the_recovery_refuses_a_staged_set_that_breaks_a_rule_at_its_files() {
        for (target, refused) in [("mail", true), ("ns", false)] {
            let (dir, manager, _live) = serving();
            add_other(&manager);
            let running = manager.generations.current().unwrap().unwrap();
            let mut files = manager.current_files(Some(running)).unwrap();
            let records = format!("{ZONE_RECORDS}mx IN MX 10 {target}.other.test.\n");
            files.insert(
                std::path::PathBuf::from("zones/example-test/records.zone"),
                (records.into_bytes(), crate::generation::Scope::Shared),
            );
            let revision = left_staged(&manager, running, &files, marks_of(&manager, running));
            drop(manager);
            let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
            let recovered = manager.recover(310).unwrap();
            let current = manager.generations.current().unwrap();
            if refused {
                assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
                let reason = &recovered.unfinishable[0].1;
                assert!(reason.contains("is an alias"), "{reason}");
                assert_eq!(current, Some(running));
            } else {
                assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
                assert_eq!(current, Some(revision));
            }
        }
    }

    /// The start refuses a set at its files that breaks a rule, where no zone replays. The set
    /// stands for a generation that an earlier build checked otherwise: `example.test` holds an
    /// MX at `mail.other.test`, which the files of `other.test` hold as an alias. Nothing is
    /// published. The control: the set of the revision as it is starts.
    #[test]
    fn the_start_refuses_a_set_at_its_files_that_breaks_a_rule() {
        for broken in [true, false] {
            let (dir, manager, _live) = serving();
            add_other(&manager);
            drop(manager);
            let live = Arc::new(Live::starting());
            let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
                .unwrap()
                .with_live(Arc::clone(&live));
            manager.recover(250).unwrap();
            let running = manager.generations.current().unwrap().unwrap();
            let mut unserved = manager.snapshot_of(running).unwrap();
            if broken {
                let text = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
                let apex = dns_proto::Name::from_text("example.test").unwrap();
                let zone = zone::Zone::read(example_test(), apex, &text).unwrap();
                unserved.zones = unserved.zones.with_zones(vec![zone]).unwrap();
            }
            let outcome = manager.replay_and_publish(unserved, |snapshot| {
                live.publish(snapshot);
                Ok::<(), super::super::CommandError>(())
            });
            if broken {
                let error = outcome.expect_err("the files break a rule");
                assert!(error.to_string().contains("is an alias"), "{error}");
                assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
            } else {
                outcome.unwrap();
                assert_eq!(live.revision(), running);
            }
        }
    }

    /// A rollback to the MX is refused while it lists the zone. The MX of `example.test` at
    /// `mail.other.test` passed, because the journal of `other.test` turns `mail` into an address.
    /// A rollback to that revision lists `other.test`, which then counts at its files, where
    /// `mail` is an alias. So the rollback is refused, and the revision before it stays.
    #[test]
    fn a_rollback_to_the_mx_is_refused_while_it_lists_the_zone() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, _live) = serving();
        add_other(&manager);
        let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
        manager
            .submit_update(command_other("o1", delete), 200)
            .unwrap();
        let address = update_in(OTHER, &address_record(25), b"\x04mail");
        manager
            .submit_update(command_other("o2", address), 201)
            .unwrap();
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &records);
        generation(&manager, "mx", edit, 300);
        let with_mx = manager.generations.current().unwrap().unwrap();
        generation(&manager, "note", note(), 310);
        let before = manager.generations.current().unwrap().unwrap();
        let rollback = super::super::tests::command("back", Payload::Rollback { to: with_mx });
        let error = manager
            .submit(rollback, 320)
            .expect_err("the rollback lists other.test");
        assert!(error.to_string().contains("is an alias"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), Some(before));
    }

    /// A crash before the flip leaves a generation staged, and then the journal of `example.test`
    /// is damaged on the disk. Where the generation changes the records of that zone, the recovery
    /// refuses it as the write path does, and the parent stays current. Where it changes only
    /// `server.toml`, the recovery activates it, and the next start stops the zone. So it does
    /// where it changes only the update policy in `zone.toml`: the test of a change reads the
    /// records and the apex alone.
    #[test]
    fn the_recovery_refuses_a_staged_change_of_a_zone_whose_journal_stops() {
        for (path, content) in [
            (
                "zones/example-test/records.zone",
                format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
            ),
            ("server.toml", String::from("# staged\n")),
            ("zones/example-test/zone.toml", policy_meta()),
        ] {
            let edits_records = path.ends_with("records.zone");
            let (dir, manager, _live) = serving();
            for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                manager
                    .submit_update(command(name, add(label, last)), 200)
                    .unwrap();
            }
            generation(&manager, "note", note(), 250);
            let running = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(running).unwrap().unwrap();
            let mut files = manager.current_files(Some(running)).unwrap();
            files.insert(
                std::path::PathBuf::from(path),
                (content.into_bytes(), crate::generation::Scope::Shared),
            );
            // The policy is outside the records, and the apex stays, so only the records edit is a
            // change.
            assert_eq!(
                manager
                    .zone_unchanged(Some(&record), &files, &example_test())
                    .unwrap(),
                !edits_records,
                "{path}"
            );
            let revision = left_staged(&manager, running, &files, marks_of(&manager, running));
            drop(manager);
            let mut journal_bytes = std::fs::read(journal(&dir)).unwrap();
            let at = journal_bytes.len() - 40;
            journal_bytes[at] ^= 0x01;
            std::fs::write(journal(&dir), &journal_bytes).unwrap();
            let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
            let recovered = manager.recover(310).unwrap();
            let current = manager.generations.current().unwrap();
            if edits_records {
                assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
                let reason = &recovered.unfinishable[0].1;
                assert!(
                    reason.contains("changes, and the next start would stop it"),
                    "{reason}"
                );
                assert_eq!(current, Some(running));
                continue;
            }
            assert_eq!(recovered.finished, [id("staged")], "{path}: {recovered:?}");
            assert_eq!(current, Some(revision));
            drop(manager);
            let (_manager, _live, replayed) = restarted(&dir);
            assert_eq!(replayed.stopped.len(), 1);
            assert_eq!(replayed.stopped[0].0, example_test());
        }
    }

    /// The `zone.toml` of the running generation is rewritten on the disk. The write path refuses
    /// every change first, because the running generation does not verify. A generation left
    /// staged that does not touch the zone still finishes: its `zone.toml` has the recorded digest,
    /// so the test of a change reads no file. The next start replays the journal of the zone.
    #[test]
    fn a_staged_generation_beside_a_rewritten_zone_toml_finishes() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        files.insert(
            std::path::PathBuf::from("server.toml"),
            (b"# staged\n".to_vec(), crate::generation::Scope::Shared),
        );
        left_staged(&manager, running, &files, marks_of(&manager, running));
        rewrite_zone_toml(&manager, running);
        let toml = super::super::tests::replace("server.toml", "# refused\n");
        let error = manager
            .submit(super::super::tests::command("refused", toml), 305)
            .expect_err("the running generation does not verify");
        assert!(
            error
                .to_string()
                .contains("does not match what was recorded"),
            "{error}"
        );
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(310).unwrap();
        assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.replayed, [(example_test(), 1)]);
    }

    /// A rollback is the way off a running generation that does not verify. That revision changed
    /// only the update policy of `example.test`, and its `zone.toml` is then rewritten on the disk.
    /// The rollback to the revision before activates, live and from a crash before its flip. A
    /// rollback marks nothing from the parent, so a parent file that does not verify counts its
    /// zone as changed rather than refusing.
    #[test]
    fn a_rollback_off_a_rewritten_zone_toml_activates() {
        for live in [true, false] {
            let (dir, manager, _live) = serving();
            let before = manager.generations.current().unwrap().unwrap();
            let policy =
                super::super::tests::replace("zones/example-test/zone.toml", &policy_meta());
            generation(&manager, "policy", policy, 150);
            let running = manager.generations.current().unwrap().unwrap();
            rewrite_zone_toml(&manager, running);
            if live {
                let back = Payload::Rollback { to: before };
                manager
                    .submit(super::super::tests::command("back", back), 160)
                    .unwrap();
                assert_ne!(manager.generations.current().unwrap(), Some(running));
                continue;
            }
            let files = manager.files_of(before).unwrap();
            let revision = left_staged(&manager, running, &files, Default::default());
            drop(manager);
            let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
            let recovered = manager.recover(170).unwrap();
            assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
            assert_eq!(manager.generations.current().unwrap(), Some(revision));
        }
    }

    /// A policy edit of `example.test` left staged, over a parent whose `zone.toml` is then
    /// rewritten on the disk. The staged file differs from the parent's, and the parent's does not
    /// verify. The recovery computes no marks, so it counts the zone as changed. With its journal
    /// whole, the generation finishes. With its journal damaged, the zone changes and its journal
    /// stops, so the recovery writes the command off, and the parent stays current.
    ///
    /// The arm of a rollback that counts such a zone as changed has no such test. A rollback marks
    /// only an empty journal that reads, and such a journal replays, so its refusal never fires.
    #[test]
    fn a_staged_policy_edit_over_a_rewritten_zone_toml_counts_as_a_change() {
        for damaged in [false, true] {
            let (dir, manager, _live) = serving();
            for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                manager
                    .submit_update(command(name, add(label, last)), 200)
                    .unwrap();
            }
            generation(&manager, "note", note(), 250);
            let running = manager.generations.current().unwrap().unwrap();
            let mut files = manager.current_files(Some(running)).unwrap();
            files.insert(
                std::path::PathBuf::from("zones/example-test/zone.toml"),
                (policy_meta().into_bytes(), crate::generation::Scope::Shared),
            );
            let revision = left_staged(&manager, running, &files, marks_of(&manager, running));
            rewrite_zone_toml(&manager, running);
            drop(manager);
            if damaged {
                let mut bytes = std::fs::read(journal(&dir)).unwrap();
                let at = bytes.len() - 40;
                bytes[at] ^= 0x01;
                std::fs::write(journal(&dir), &bytes).unwrap();
            }
            let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
            let recovered = manager.recover(310).unwrap();
            let current = manager.generations.current().unwrap();
            if damaged {
                assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
                let reason = &recovered.unfinishable[0].1;
                assert!(reason.contains("changes, and the next start"), "{reason}");
                assert_eq!(current, Some(running));
            } else {
                assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
                assert_eq!(current, Some(revision));
            }
        }
    }

    /// A rollback lists the zone of such a forward and serves its files (ADR-079), which lack the
    /// cut. So a rollback to the generation of the forward is refused while it lists the zone.
    #[test]
    fn a_rollback_that_lists_the_zone_of_such_a_forward_is_refused() {
        let (_dir, manager, _live) = serving();
        forward_at_added_cut(&manager);
        let to = manager.generations.current().unwrap().unwrap();
        let toml = super::super::tests::replace("server.toml", "# no forward\n");
        generation(&manager, "no forward", toml, 270);
        let error = manager
            .submit(
                super::super::tests::command("back", Payload::Rollback { to }),
                280,
            )
            .expect_err("the files of the zone hold no cut");
        assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    }

    /// The reconcile of the start can publish a revision before the replay. Where the final check
    /// of the start then refuses the set, the start ends there. The revision of the reconcile stays
    /// live, with the head that its check set, and the replay settles nothing. No generation of
    /// this build gives that set, so the test hands the start a forward inside `other.test`, which
    /// has no journal and serves its files.
    #[test]
    fn a_start_refused_after_its_reconcile_keeps_what_the_reconcile_published() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        manager
            .submit_update(command("a", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(250).unwrap();
        generation(&manager, "reconcile", note(), 260);
        let published = live.revision();
        let head = manager.head(&example_test());
        assert!(matches!(head, Some(Head::At { .. })), "{head:?}");
        let mut snapshot = manager.snapshot_of(published).unwrap();
        let forward = "[[forward]]\nsuffix = \"x.other.test\"\nto = [\"192.0.2.53\"]\n";
        let raw: crate::raw::Server = toml::from_str(forward).unwrap();
        let path = std::path::Path::new(crate::server::FILE);
        snapshot.server = crate::server::Server::validate(raw, path).unwrap();
        let error = manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), super::super::CommandError>(())
            })
            .expect_err("the files of other.test answer the name of the forward");
        assert!(error.to_string().contains("forward[0].suffix"), "{error}");
        assert_eq!(live.revision(), published);
        assert!(live.snapshot().server.forwards().iter().count() == 0);
        assert!(serves(&live, "a"));
        assert_eq!(manager.head(&example_test()), head);
        assert!(manager.zone_states(&live.snapshot()).is_empty());
    }

    /// The replay of the start holds the lock of the applier until the heads are set: an update
    /// sent while the replayed snapshot is published waits, and then finds the zone served
    /// holding its journal. A second start replays it.
    #[test]
    fn an_update_waits_for_the_replay_of_the_start() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(190).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(running).unwrap();
        let (sent, done) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let manager = &manager;
            manager
                .replay_and_publish(snapshot, |snapshot| {
                    scope.spawn(move || {
                        let outcome = manager.submit_update(command("u2", add("b", 2)), 300);
                        sent.send(outcome).unwrap();
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    assert!(done.try_recv().is_err(), "the update ran inside the replay");
                    live.publish(snapshot);
                    Ok::<(), super::super::CommandError>(())
                })
                .unwrap();
        });
        assert!(matches!(done.recv().unwrap(), Ok(UpdateDone::Applied)));
        assert!(serves(&live, "a") && serves(&live, "b"));
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.replayed, [(example_test(), 2)]);
        assert!(serves(&live, "a") && serves(&live, "b"));
    }

    /// Damage inside the frames that the marks of the revision name is reported as damage, not
    /// as a journal that does not hold its marks.
    #[test]
    fn damage_inside_the_marks_is_reported_as_damage() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        let path = journal(&dir);
        let mut damaged = std::fs::read(&path).unwrap();
        let at = damaged.len() - 40;
        damaged[at] ^= 0x01;
        std::fs::write(&path, &damaged).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("damaged"),
            "{}",
            replayed.stopped[0].1
        );
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
    }

    /// An empty journal that no revision marks needs no first revision in the ledger: the zone
    /// replays nothing, serves its files, and takes the next update on that journal.
    #[test]
    fn an_empty_journal_needs_no_first_revision() {
        let (dir, manager, _live) = serving();
        drop(manager);
        let zones_dir = dir.path().join("state").join(crate::zones::DIR);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        drop(Journal::create(&zones_dir, &header).unwrap());
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(replayed.replayed.is_empty());
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        let (_, reading) = Journal::open(&zones_dir, &example_test()).unwrap();
        assert_eq!(
            reading.header.id, header.id,
            "the update took the same journal"
        );
    }

    /// A generation that puts `extra` after the records of `example.test` in its file.
    fn with_records(manager: &ConfigManager, extra: &str) {
        generation(
            manager,
            "records",
            super::super::tests::replace(
                "zones/example-test/records.zone",
                &format!("{ZONE_RECORDS}{extra}"),
            ),
            110,
        );
    }

    /// An MX record of preference 10 that names `mail` in the zone `apex`, in wire form from the
    /// type on.
    fn mx_to(apex: &[u8]) -> Vec<u8> {
        let target = [b"\x04mail".as_slice(), apex].concat();
        let length = u8::try_from(2 + target.len()).unwrap();
        let mut rest = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, length, 0, 10];
        rest.extend_from_slice(&target);
        rest
    }

    /// Updates build two zones whose replays need each other: each names the mail host of the
    /// other once that host is an address. Neither passes alone, so where a third zone breaks a
    /// check, the passes stall, and the set with every zone but the third is kept.
    #[test]
    fn zones_whose_replays_need_each_other_keep_them() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        add_cut_zone(&manager, "third", 121);
        need_each_other(&manager);
        forward_under_deleted_cuts(&manager, &["third"]);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        let mut kept: Vec<_> = replayed.replayed.iter().map(|(id, _)| id.clone()).collect();
        kept.sort();
        assert_eq!(
            kept,
            [example_test(), other_test()],
            "{:?}",
            replayed.stopped
        );
        assert_eq!(replayed.stopped.len(), 1);
        assert_eq!(replayed.stopped[0].0.as_str(), "third-test");
        assert!(serves(&live, "mx"));
        manager
            .submit_update(command("e4", add("a", 1)), 300)
            .unwrap();
        let more = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 27],
            b"\x04more",
        );
        manager
            .submit_update(command_other("o4", more), 301)
            .unwrap();
    }

    /// An update before the replay of the start sets a head. Where the replay then stops that zone,
    /// the head becomes unsettled, so the next update is refused rather than written onto files
    /// that do not hold the update before it.
    #[test]
    fn a_stopped_zone_loses_the_head_of_an_update_before_the_replay() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        with_records(&manager, "mail IN A 192.0.2.25\n");
        manager
            .submit_update(
                command("e1", update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail")),
                200,
            )
            .unwrap();
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
        alias.extend_from_slice(b"\x02ns\x07example\x04test\x00");
        manager
            .submit_update(command("e2", update(&alias, b"\x04mail")), 201)
            .unwrap();
        drop(manager);
        // A start whose reconcile published the files, and an update of `other.test` before the
        // replay takes the lock: its MX names `mail.example.test`, an address in the files.
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(190).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        live.publish(super::super::tests::served_of(&manager, running));
        let snapshot = manager.snapshot_of(running).unwrap();
        let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
        manager.submit_update(command_other("o1", mx), 250).unwrap();
        let replayed = manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), super::super::CommandError>(())
            })
            .unwrap();
        assert_eq!(replayed.replayed, [(example_test(), 2)]);
        assert_eq!(replayed.stopped.len(), 1);
        assert_eq!(replayed.stopped[0].0, other_test());
        let next = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
            b"\x04more",
        );
        let refused = manager.submit_update(command_other("o2", next), 300);
        assert!(
            matches!(
                &refused,
                Err(UpdateFailed::Failed { reason }) if reason.contains("is stopped")
            ),
            "{refused:?}"
        );
        assert!(matches!(
            manager.head(&other_test()),
            Some(Head::Unsettled { .. })
        ));
    }

    /// The update `update` of the zone `<label>.test`.
    fn command_in(label: &str, name: &str, update: Update<'static>) -> Command {
        let zone = format!("{label}-test");
        Command {
            id: id(name),
            origin: ChangeOrigin::DynamicUpdate { zone: zone.clone() },
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new(&zone).unwrap(),
                update,
                sender: sender(),
                transport: Transport::Tcp,
            },
        }
    }

    /// The updates that make `example.test` and `other.test` need each other's replay: each
    /// turns its `mail` from an alias into an address, and each names the other's `mail` in an
    /// MX record once that host is an address.
    fn need_each_other(manager: &ConfigManager) {
        with_records(manager, "mail IN CNAME ns.example.test.\n");
        let delete_alias = || [0, 5, 0, 255, 0, 0, 0, 0, 0, 0];
        let address = |last: u8| [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
        manager
            .submit_update(command("e1", update(&delete_alias(), b"\x04mail")), 200)
            .unwrap();
        manager
            .submit_update(command("e2", update(&address(25), b"\x04mail")), 201)
            .unwrap();
        let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
        manager.submit_update(command_other("o1", mx), 202).unwrap();
        let alias = update_in(OTHER, &delete_alias(), b"\x04mail");
        manager
            .submit_update(command_other("o2", alias), 203)
            .unwrap();
        let other_address = update_in(OTHER, &address(26), b"\x04mail");
        manager
            .submit_update(command_other("o3", other_address), 204)
            .unwrap();
        manager
            .submit_update(command("e3", update(&mx_to(OTHER), b"\x02mx")), 205)
            .unwrap();
    }

    /// Whether a zone in the live snapshot holds a record at `name`.
    fn holds_name(live: &Live, name: &str) -> bool {
        let name = dns_proto::Name::from_text(name).unwrap();
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    }

    /// The zone left out of the set keeps the refusal of the whole set as its reason, which is
    /// the set the start serves with that zone in it. `third.test` names `mail.example.test` in
    /// an MX record too, so its last pass met that host as an alias, which the start does not
    /// serve. Its reason names the forward under its deleted cut.
    #[test]
    fn the_zone_left_out_keeps_the_reason_of_the_whole_set() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        add_cut_zone(&manager, "third", 121);
        need_each_other(&manager);
        let third_mx = update_in(
            b"\x05third\x04test\x00",
            &mx_to(b"\x07example\x04test\x00"),
            b"\x02mx",
        );
        manager
            .submit_update(command_in("third", "t-mx", third_mx), 210)
            .unwrap();
        forward_under_deleted_cuts(&manager, &["third"]);
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert_eq!(replayed.stopped[0].0.as_str(), "third-test");
        let reason = &replayed.stopped[0].1;
        assert!(reason.contains("across the files"), "{reason}");
        assert!(!reason.contains("alias"), "{reason}");
    }

    /// The set that leaving one zone out keeps holds the zones that the passes kept before it.
    /// `fourth.test` passes alone in the first pass, the two zones that need each other stall,
    /// and `third.test` is left out.
    #[test]
    fn leaving_a_zone_out_keeps_the_zones_of_the_passes() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        add_other(&manager);
        add_cut_zone(&manager, "third", 121);
        add_cut_zone(&manager, "fourth", 122);
        need_each_other(&manager);
        let k = update_in(
            b"\x06fourth\x04test\x00",
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 99],
            b"\x01k",
        );
        manager
            .submit_update(command_in("fourth", "f1", k), 210)
            .unwrap();
        forward_under_deleted_cuts(&manager, &["third"]);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(holds_name(&live, "k.fourth.test"), "{:?}", replayed.stopped);
        assert!(serves(&live, "mx"));
        let k2 = update_in(
            b"\x06fourth\x04test\x00",
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 98],
            b"\x02k2",
        );
        manager
            .submit_update(command_in("fourth", "f2", k2), 300)
            .unwrap();
        assert!(holds_name(&live, "k.fourth.test") && holds_name(&live, "k2.fourth.test"));
    }

    /// A head that is unsettled before the replay stays unsettled: the disk can lack the frame
    /// that the replay read, so the zone takes no further update in this process.
    #[test]
    fn an_unsettled_head_stays_unsettled_through_the_replay() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (_, reading) = Journal::open(
            &dir.path().join("state").join(crate::zones::DIR),
            &example_test(),
        )
        .unwrap();
        let known = JournalPlace {
            journal: reading.header.id.octets(),
            sequence: 0,
        };
        let (manager, live, replayed) = restarted_with(&dir, |manager| {
            manager.set_head(&example_test(), Head::Unsettled { known });
        });
        assert_eq!(replayed.replayed, [(example_test(), 1)]);
        assert!(serves(&live, "a"));
        let refused = manager.submit_update(command("u2", add("b", 2)), 300);
        assert!(
            matches!(
                &refused,
                Err(UpdateFailed::Failed { reason }) if reason.contains("did not settle")
            ),
            "{refused:?}"
        );
    }

    /// Two updates, then one octet flipped inside the second frame, so the start finds the journal
    /// damaged.
    fn damaged_journal() -> tempfile::TempDir {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        drop(manager);
        let path = journal(&dir);
        let mut damaged = std::fs::read(&path).unwrap();
        let at = damaged.len() - 40;
        damaged[at] ^= 0x01;
        std::fs::write(&path, &damaged).unwrap();
        dir
    }

    /// What the live snapshot says about `example.test`: `None` where it holds no such zone,
    /// `Some(None)` where the zone answers, and `Some(Some(reason))` where the zone is stopped.
    fn stop_of(live: &Live) -> Option<Option<String>> {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .map(|zone| zone.stopped().map(str::to_owned))
    }

    /// A zone that the start stops keeps the stop, with its reason, through a later generation.
    /// The stop goes with the zone once a generation deletes it. A zone made again over the kept
    /// damaged journal is stopped again by the check of that generation, as the start would.
    #[test]
    fn a_stopped_zone_stays_stopped_through_a_generation() {
        let dir = damaged_journal();
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        let reason = stop_of(&live).flatten().expect("the zone is stopped");
        assert!(reason.contains("damaged"), "{reason}");
        generation(&manager, "note", note(), 300);
        assert_eq!(stop_of(&live), Some(Some(reason.clone())));
        assert_eq!(
            manager.zone_states(&live.snapshot()),
            [(
                example_test(),
                ZoneState::Stopped,
                Arc::from(reason.as_str())
            )]
        );
        let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: files("zone.toml"),
                },
                Payload::DeleteFile {
                    path: files("records.zone"),
                },
            ]),
            310,
        );
        assert_eq!(stop_of(&live), None);
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        generation(
            &manager,
            "again",
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: files("zone.toml"),
                    content: ZONE_META.into(),
                },
                Payload::CreateFile {
                    path: files("records.zone"),
                    content: ZONE_RECORDS.into(),
                },
            ]),
            320,
        );
        let again = stop_of(&live)
            .flatten()
            .expect("the zone made again is stopped");
        assert!(again.contains("damaged"), "{again}");
    }

    /// A stop alone is published. The reconcile of the start publishes the zone stopped for its
    /// damaged journal before the replay, as its check reads it. The replay of the start replays
    /// no zone, and publishes the stop again.
    #[test]
    fn a_stop_alone_is_published() {
        let dir = damaged_journal();
        let (_manager, live, replayed) = restarted_with(&dir, |manager| {
            generation(manager, "note", note(), 250);
            let live = manager.live.as_ref().expect("a live pointer");
            assert!(matches!(stop_of(live), Some(Some(_))), "before the replay");
        });
        assert!(replayed.replayed.is_empty());
        assert_eq!(replayed.stopped.len(), 1);
        assert!(matches!(stop_of(&live), Some(Some(_))));
    }

    /// A stopped zone refuses an update with its own reason, even once its journal is gone, so
    /// nothing is written onto files that can lack an answered update.
    #[test]
    fn a_stopped_zone_takes_no_update() {
        let dir = damaged_journal();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        std::fs::rename(journal(&dir), journal(&dir).with_extension("aside")).unwrap();
        let refused = manager.submit_update(command("u3", add("c", 3)), 300);
        assert!(
            matches!(&refused, Err(UpdateFailed::Failed { reason }) if reason.contains("stopped")),
            "{refused:?}"
        );
        assert!(!journal(&dir).exists());
    }

    /// The check of an update reads a zone stopped for its journal by its name alone. An update of
    /// `other.test` makes the target of its ANAME an alias into the cut `lab` of `example.test`.
    /// Where `example.test` is served, the chain leaves at the cut. The server has no route, so the
    /// update is refused. Where the start stopped `example.test` for a damaged journal, the chain
    /// ends in it, and the update passes.
    #[test]
    fn an_update_reads_a_stopped_zone_by_its_name() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        for damaged in [false, true] {
            let (dir, manager, _live) = serving();
            let delegated = format!("{ZONE_RECORDS}lab IN NS ns.example.org.\n");
            let records =
                super::super::tests::replace("zones/example-test/records.zone", &delegated);
            generation(&manager, "cut", records, 110);
            let other = |name: &str, content: &str| Payload::CreateFile {
                path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
                content: content.into(),
            };
            generation(
                &manager,
                "add-other",
                Payload::Batch(vec![
                    other("zone.toml", &meta("other.test")),
                    other(
                        "records.zone",
                        "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                         300)\n@ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME t.other.test.\n",
                    ),
                ]),
                120,
            );
            for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                manager
                    .submit_update(command(name, add(label, last)), 200)
                    .unwrap();
            }
            drop(manager);
            if damaged {
                let mut bytes = std::fs::read(journal(&dir)).unwrap();
                let at = bytes.len() - 40;
                bytes[at] ^= 0x01;
                std::fs::write(journal(&dir), &bytes).unwrap();
            }
            let (manager, _live, replayed) = restarted(&dir);
            assert_eq!(replayed.stopped.len(), usize::from(damaged));
            let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 22];
            alias.extend_from_slice(b"\x03www\x03lab\x07example\x04test\x00");
            let outcome =
                manager.submit_update(command_other("o1", update_in(OTHER, &alias, b"\x01t")), 300);
            if damaged {
                assert_eq!(outcome.unwrap(), UpdateDone::Applied);
            } else {
                let error = outcome.expect_err("no route reaches the cut");
                assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
                assert!(error.to_string().contains("No route"), "{error}");
            }
        }
    }

    /// An edit of the records after an update lists the zone as unmarked. The start then serves the
    /// edited files, which a generation of the process before served, and does not stop it. Two
    /// updates, so that the end of the journal is its last transaction and not its first.
    #[test]
    fn a_records_edit_after_an_update_leaves_the_zone_its_files() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
        assert!(replayed.at_files[0].1.contains("unmarked"));
        assert_eq!(stop_of(&live), Some(None));
        assert!(serves(&live, "host"));
        assert!(!serves(&live, "a"));
        generation(&manager, "note", note(), 300);
        assert_eq!(
            stop_of(&live),
            Some(None),
            "a later generation does not stop it"
        );
        let statuses = manager.zone_states(&live.snapshot());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].0, example_test());
        assert_eq!(statuses[0].1, ZoneState::AtFiles);
        let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: files("zone.toml"),
                },
                Payload::DeleteFile {
                    path: files("records.zone"),
                },
            ]),
            310,
        );
        assert!(
            manager.zone_states(&live.snapshot()).is_empty(),
            "the zone went with its status"
        );
        assert!(
            manager.at_files.lock().unwrap().is_empty(),
            "the reason of the start went with the zone"
        );
    }

    /// A journal with history whose first revision the ledger does not hold, and that no revision
    /// marks, is not replayed: the zone serves its files and takes no update.
    #[test]
    fn a_journal_with_no_first_revision_leaves_the_zone_its_files() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
        assert!(replayed.at_files[0].1.contains("made while"));
        assert_eq!(stop_of(&live), Some(None));
        assert!(!serves(&live, "a"));
        let states = manager.zone_states(&live.snapshot());
        assert_eq!(states.len(), 1, "{states:?}");
        assert!(states[0].2.contains("made while"), "{}", states[0].2);
        // An update that the zone refuses leaves the state.
        assert!(
            manager
                .submit_update(command("u2", add("b", 2)), 290)
                .is_err()
        );
        assert_eq!(manager.zone_states(&live.snapshot()).len(), 1);

        // An update that the zone accepts ends the state, even one that changes nothing: here the
        // journal is gone.
        std::fs::remove_file(journal(&dir)).unwrap();
        let nothing = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04none");
        assert!(matches!(
            manager.submit_update(command("u3", nothing), 300),
            Ok(UpdateDone::Unchanged)
        ));
        assert!(manager.zone_states(&live.snapshot()).is_empty());
    }

    /// A listed journal that the ledger knows to be short of an answered update stops the zone: the
    /// files can lack that update, whatever the listing says.
    #[test]
    fn a_listed_journal_short_of_the_ledger_stops_the_zone() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        drop(manager);
        let path = journal(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 5);
        std::fs::write(&path, &bytes).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("ends short"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(matches!(stop_of(&live), Some(Some(_))));
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing is cut");
    }

    /// A journal of `example.test` made by hand, with no row in the ledger.
    fn hand_made_journal(dir: &tempfile::TempDir) {
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    }

    /// An update before the replay onto a journal that held no transaction sets a head. Where the
    /// replay then leaves the zone at its files, the head becomes unsettled, so the next update is
    /// refused rather than written onto files that lack the update before it.
    #[test]
    fn a_zone_at_its_files_loses_the_head_of_an_update_before_the_replay() {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let more = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
            b"\x04more",
        );
        manager
            .submit_update(command_other("o1", more), 200)
            .unwrap();
        drop(manager);
        let (manager, _live, replayed) = restarted_with(&dir, |manager| {
            generation(manager, "note", note(), 250);
            hand_made_journal(&dir);
            manager
                .submit_update(command("u1", add("a", 1)), 260)
                .unwrap();
        });
        assert_eq!(replayed.replayed, [(other_test(), 1)]);
        assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.stopped);
        assert!(replayed.at_files[0].1.contains("made while"));
        let refused = manager.submit_update(command("u2", add("b", 2)), 300);
        assert!(
            matches!(
                &refused,
                Err(UpdateFailed::Failed { reason }) if reason.contains("did not settle")
            ),
            "{refused:?}"
        );
    }

    /// A journal that the ledger does not place is still stopped where the ledger knows a
    /// transaction past its end: the files are known to be behind it.
    #[test]
    fn an_unplaced_journal_short_of_the_ledger_stops_the_zone() {
        let (dir, manager, _live) = serving();
        hand_made_journal(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        drop(manager);
        let path = journal(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 5);
        std::fs::write(&path, &bytes).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("past its end"),
            "{}",
            replayed.stopped[0].1
        );
    }

    /// A ledger that cannot say whether an unmarked journal was made under the running revision
    /// stops the zone.
    #[test]
    fn a_ledger_that_cannot_be_read_stops_an_unplaced_journal() {
        let (dir, manager, _live) = serving();
        hand_made_journal(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "ALTER TABLE journal_first_revision RENAME TO journal_first_revision_gone",
                    [],
                )
                .unwrap();
        });
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("cannot say whether"),
            "{}",
            replayed.stopped[0].1
        );
    }

    /// The journal of a listed zone is read and never cut: a torn tail stays, and the zone serves
    /// its files. A listed journal of another zone stops the zone.
    #[test]
    fn a_listed_journal_is_not_cut_and_must_be_its_own() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        drop(manager);
        let path = journal(&dir);
        let mut torn = std::fs::read(&path).unwrap();
        torn.extend_from_slice(&[0, 0, 1]);
        std::fs::write(&path, &torn).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1);
        assert!(replayed.at_files[0].1.contains("unmarked"));
        assert!(replayed.cut.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), torn, "nothing is cut");
        drop(manager);

        let elsewhere = tempfile::tempdir().unwrap();
        let header = Header {
            zone: other_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(elsewhere.path(), &header).unwrap();
        let other = elsewhere.path().join("other-test").join(FILE);
        std::fs::copy(&other, &path).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
        assert!(
            replayed.stopped[0].1.contains("another zone"),
            "{}",
            replayed.stopped[0].1
        );
    }

    /// A witness past the end of a journal stops its zone, on the listed path and on the path of
    /// the ledger alike. The witness is a head of this process, the ledger where it knows a
    /// sequence past the end, or a ledger that cannot be read. Five cases. A listed journal with a
    /// head past its end. A listed journal whose ledger cannot be read. A journal that the ledger
    /// does not place, with a ledger that cannot be read. That journal with a head past its end. A
    /// journal lost when the next revision was made, which kept its anchor, and back cut short of
    /// what the ledger knows. The reason names "unmarked" on the listed path alone, so each case
    /// holds the path too.
    #[test]
    fn a_witness_past_the_end_stops_a_journal_at_its_files() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let place_of = |dir: &tempfile::TempDir, sequence: u64| {
            let (_, reading) = Journal::open(
                &dir.path().join("state").join(crate::zones::DIR),
                &example_test(),
            )
            .unwrap();
            JournalPlace {
                journal: reading.header.id.octets(),
                sequence,
            }
        };
        let stopped_for = |replayed: &Replayed, words: &str| {
            assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
            assert_eq!(replayed.stopped.len(), 1);
            assert!(
                replayed.stopped[0].1.contains(words),
                "{}",
                replayed.stopped[0].1
            );
        };

        // Listed, with a head past the end.
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        drop(manager);
        let known = place_of(&dir, 5);
        let (manager, _live, replayed) = restarted_with(&dir, |manager| {
            manager.set_head(&example_test(), Head::Unsettled { known });
        });
        stopped_for(&replayed, "ends short");
        assert!(replayed.stopped[0].1.contains("unmarked"));
        drop(manager);

        // Listed, with a ledger that cannot be read.
        let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                    [],
                )
                .unwrap();
        });
        stopped_for(&replayed, "cannot say where the journal ends");
        assert!(replayed.stopped[0].1.contains("unmarked"));

        // Not placed by the ledger, and the ledger cannot say where the journal ends.
        let (dir, manager, _live) = serving();
        hand_made_journal(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                    [],
                )
                .unwrap();
        });
        stopped_for(&replayed, "cannot say where the journal ends");
        assert!(!replayed.stopped[0].1.contains("unmarked"));

        // Not placed by the ledger, with a head past the end.
        let (dir, manager, _live) = serving();
        hand_made_journal(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let known = place_of(&dir, 5);
        let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
            manager.set_head(&example_test(), Head::Unsettled { known });
        });
        stopped_for(&replayed, "past its end");
        assert!(!replayed.stopped[0].1.contains("unmarked"));

        // Lost when the next revision was made, which kept the anchor, and back short of what the
        // ledger knows.
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        manager
            .submit_update(command("u2", add("b", 2)), 201)
            .unwrap();
        let path = journal(&dir);
        let aside = path.with_extension("aside");
        std::fs::rename(&path, &aside).unwrap();
        generation(&manager, "note", note(), 250);
        std::fs::rename(&aside, &path).unwrap();
        drop(manager);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 5);
        std::fs::write(&path, &bytes).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        stopped_for(&replayed, "is lost");
        assert!(!replayed.stopped[0].1.contains("unmarked"));
    }

    /// A generation checked against its files alone after an update serves the zone from its
    /// files. The zone takes no update until the next start, and the states name it at its files,
    /// once, in the order of the ids. A generation with the replay then serves the zones replayed.
    #[test]
    fn a_generation_after_an_update_names_the_zone_at_its_files() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (_dir, manager, live) = serving();
        add_other(&manager);
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        let more = update_in(
            OTHER,
            &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
            b"\x04more",
        );
        manager
            .submit_update(command_other("o1", more), 200)
            .unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 201)
            .unwrap();
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        generation_of_files(&manager, "note", note(), 250);
        let states = manager.zone_states(&live.snapshot());
        let ids: Vec<&str> = states.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["example-test", "other-test"]);
        for (_, state, reason) in &states {
            assert_eq!(*state, ZoneState::AtFiles);
            assert!(
                reason.contains("a change of the configuration served"),
                "{reason}"
            );
        }
        // A generation with the replay serves both zones replayed again, at its heads.
        with_records(&manager, "host IN A 192.0.2.80\n");
        let states = manager.zone_states(&live.snapshot());
        assert!(states.is_empty(), "{states:?}");

        // A zone made again over its kept journal: no head and no reason of the start name it,
        // and the revision lists it.
        let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: files("zone.toml"),
                },
                Payload::DeleteFile {
                    path: files("records.zone"),
                },
            ]),
            300,
        );
        generation(
            &manager,
            "again",
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: files("zone.toml"),
                    content: ZONE_META.into(),
                },
                Payload::CreateFile {
                    path: files("records.zone"),
                    content: ZONE_RECORDS.into(),
                },
            ]),
            310,
        );
        let states = manager.zone_states(&live.snapshot());
        let example = states
            .iter()
            .find(|(id, _, _)| *id == example_test())
            .expect("the zone made again is named");
        assert_eq!(example.1, ZoneState::AtFiles);
        assert!(example.2.contains("unmarked"), "{}", example.2);
    }

    /// A later listing gives its own reason ahead of the reason the start gave a zone at its files.
    #[test]
    fn a_later_listing_names_its_own_reason() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        hand_made_journal(&dir);
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.at_files.len(), 1);
        assert!(replayed.at_files[0].1.contains("made while"));
        with_records(&manager, "host IN A 192.0.2.80\n");
        let states = manager.zone_states(&live.snapshot());
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].1, ZoneState::AtFiles);
        assert!(states[0].2.contains("unmarked"), "{}", states[0].2);
    }

    /// The listing of the revision names the reason of a zone that a rollback put back over an
    /// update, ahead of the head of that update: a start does not lift a listing.
    #[test]
    fn a_listed_zone_is_named_for_its_listing() {
        let (_dir, manager, live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
        let states = manager.zone_states(&live.snapshot());
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].1, ZoneState::AtFiles);
        assert!(states[0].2.contains("unmarked"), "{}", states[0].2);
    }

    /// A head names a zone at its files only where the update came under an earlier revision
    /// than the one of the snapshot: a snapshot older than the update names nothing.
    #[test]
    fn a_head_names_the_zone_only_under_a_later_revision() {
        let (_dir, manager, live) = serving();
        let first = live.revision();
        generation(&manager, "note", note(), 250);
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        assert!(manager.zone_states(&live.snapshot()).is_empty());
        let older = super::super::tests::served_of(&manager, first);
        assert!(manager.zone_states(&older).is_empty());
    }

    /// An append whose publish did not return leaves a head `Unsettled`: the zone takes no
    /// update in this process, and the states name it.
    #[test]
    fn an_unsettled_zone_is_named() {
        let (_dir, manager) = crate::command::tests::manager();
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
        let states = manager.zone_states(&live.snapshot());
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].1, ZoneState::Unsettled);
        assert!(states[0].2.contains("did not finish"), "{}", states[0].2);
    }

    /// A damaged frame that the ledger does not know is reported as damage, and the journal stays
    /// as it was.
    #[test]
    fn damage_the_ledger_does_not_know_is_reported_as_damage() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let zones_dir = dir.path().join("state").join(crate::zones::DIR);
        let (mut open, reading) = Journal::open(&zones_dir, &example_test()).unwrap();
        let mut second = reading.transactions[0].0.clone();
        second.sequence = 2;
        open.append(&second).unwrap();
        drop(open);
        let path = journal(&dir);
        let mut damaged = std::fs::read(&path).unwrap();
        let at = damaged.len() - 40;
        damaged[at] ^= 0x01;
        std::fs::write(&path, &damaged).unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("damaged"),
            "{}",
            replayed.stopped[0].1
        );
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
    }

    /// A header cut short is moved aside only where the revision neither marks nor lists the
    /// journal. A marked journal cut short stays, and its zone is stopped. A generation made before
    /// the replay, as the reconcile makes one, does not list it either.
    #[test]
    fn a_header_cut_short_is_moved_aside_only_where_nothing_marks_it() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        let path = journal(&dir);
        std::fs::write(&path, b"TADORUJ1").unwrap();
        let (_manager, _live, replayed) = restarted(&dir);
        assert!(path.exists(), "a marked journal stays");
        assert_eq!(replayed.stopped.len(), 1);

        let (dir, manager, _live) = serving();
        drop(manager);
        let path = journal(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"TADORUJ1").unwrap();
        let (manager, _live, replayed) =
            restarted_with(&dir, |manager| generation(manager, "note", note(), 250));
        assert_eq!(replayed.cut, [example_test()], "{:?}", replayed.stopped);
        assert!(!path.exists());
        assert!(path.with_extension("jnl.torn").exists(), "moved aside");
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
    }

    /// A journal behind a link to nothing is not taken as no journal: the zone is stopped for the
    /// rest of the process, and the next start reads the journal again.
    #[cfg(unix)]
    #[test]
    fn a_journal_behind_a_link_to_nothing_stops_the_zone() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let zone_dir = journal(&dir).parent().unwrap().to_path_buf();
        let moved = zone_dir.with_extension("moved");
        std::fs::rename(&zone_dir, &moved).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &zone_dir).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("link"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));
    }

    /// The same where the zones directory itself is a link to nothing.
    #[cfg(unix)]
    #[test]
    fn a_zones_directory_behind_a_link_to_nothing_stops_the_zone() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let zones_dir = dir.path().join("state").join(crate::zones::DIR);
        std::fs::rename(&zones_dir, zones_dir.with_extension("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &zones_dir).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("link"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));
    }

    /// An update whose publish panicked is left at `received` with its transaction on disk. The
    /// start recovers it and then replays it, so the change is served and the zone takes the next
    /// update.
    #[test]
    fn the_start_recovers_and_then_replays_an_update() {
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
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(
            manager.control.get(&id("u1")).unwrap().unwrap().state,
            CommandState::Activated
        );
        assert_eq!(replayed.replayed, [(example_test(), 1)]);
        assert!(serves(&live, "a"));
        manager
            .submit_update(command("u2", add("b", 2)), 300)
            .unwrap();
    }

    /// A whole transaction that does not replay stops the zone, and leaves the journal, its torn
    /// tail included, as it was.
    #[test]
    fn a_transaction_that_does_not_replay_leaves_the_journal_as_it_was() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let zones_dir = dir.path().join("state").join(crate::zones::DIR);
        let (mut open, reading) = Journal::open(&zones_dir, &example_test()).unwrap();
        let first = &reading.transactions[0].0;
        let mut wrong = first.clone();
        wrong.sequence = 2;
        wrong.serial_before = first.serial_before.wrapping_add(7);
        wrong.serial_after = first.serial_after.wrapping_add(7);
        open.append(&wrong).unwrap();
        drop(open);
        let path = journal(&dir);
        let mut torn = std::fs::read(&path).unwrap();
        torn.extend_from_slice(&[0, 0, 1]);
        std::fs::write(&path, &torn).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.replayed.is_empty() && replayed.cut.is_empty());
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("serial"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));
        assert_eq!(std::fs::read(&path).unwrap(), torn, "the journal as it was");
    }

    /// A `[[forward]]` added after an update removed its cut is refused, because the check of the
    /// generation replays the journal. The next change of `server.toml` still passes. A generation
    /// that a build before the replay checked against its files alone leaves such a forward. The
    /// start then stops the zone whose replay breaks the check across the files. An unrelated
    /// change is then refused too, because the next start reads the stopped zone. Neither journal
    /// command takes that zone, because its journal replays. A change that deletes the forward
    /// passes, and the zone stays stopped. A records edit of that zone, after which its journal
    /// does not replay, is refused.
    #[test]
    fn a_replay_that_breaks_a_check_across_files_stops_the_zone() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        generation(
            &manager,
            "cut",
            super::super::tests::replace("zones/example-test/records.zone", &delegated),
            150,
        );
        let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
        manager.submit_update(command("u1", delete), 200).unwrap();
        let forward = || {
            super::super::tests::replace(
                "server.toml",
                "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
            )
        };
        let error = manager
            .submit(super::super::tests::command("forward", forward()), 260)
            .expect_err("the replayed zone answers the name of the forward");
        assert!(error.to_string().contains("forward"), "{error}");
        let toml = super::super::tests::replace("server.toml", "# a change\n");
        generation(&manager, "server", toml, 270);
        generation_of_files(&manager, "forward again", forward(), 280);
        drop(manager);
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.replayed.is_empty());
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("across the files"),
            "{}",
            replayed.stopped[0].1
        );
        // An unrelated change is refused too. The zone held stopped is in the set, as the next
        // start reads it, and its replay breaks the check across the files.
        let error = manager
            .submit(
                super::super::tests::command("unrelated", note_at("unrelated")),
                290,
            )
            .expect_err("the next start would refuse the set");
        assert!(error.to_string().contains("forward"), "{error}");
        // The journal replays, so neither journal command takes the zone.
        for refusal in [
            stopped(&dir).decide_cut(&example_test(), None).map(drop),
            stopped(&dir).decide_remake(&example_test()).map(drop),
        ] {
            let error = refusal.expect_err("the start does not stop the zone for its journal");
            assert!(error.to_string().contains("does not stop it"), "{error}");
        }
        // A change that deletes the forward passes, and the zone stays stopped.
        let toml = super::super::tests::replace("server.toml", "# no forward\n");
        generation(&manager, "no forward", toml, 295);
        assert!(stop_of(&live).flatten().is_some());
        // A records edit of the stopped zone after which its journal does not replay is refused.
        let at_two = delegated.replace("( 1 3600", "( 2 3600");
        let edit = super::super::tests::replace("zones/example-test/records.zone", &at_two);
        let error = manager
            .submit(super::super::tests::command("edit", edit), 300)
            .expect_err("the journal does not replay onto the edit");
        assert!(error.to_string().contains("would stop it"), "{error}");
    }

    /// A short last frame that nothing knows past is a torn append: the start cuts it, replays the
    /// whole transactions, and the zone takes the next update.
    #[test]
    fn the_start_cuts_a_torn_append() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let path = journal(&dir);
        let whole = std::fs::read(&path).unwrap();
        let mut torn = whole.clone();
        torn.extend_from_slice(&[0, 0, 1]);
        std::fs::write(&path, &torn).unwrap();
        let (manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.cut, [example_test()]);
        assert_eq!(replayed.replayed, [(example_test(), 1)]);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            whole,
            "cut back to the whole frames"
        );
        assert!(serves(&live, "a"));
        manager
            .submit_update(command("u2", add("b", 2)), 300)
            .unwrap();
    }

    /// A zone whose journal cannot be replayed is stopped, with the reason: a journal short of a
    /// transaction that the ledger knows, and a journal damaged in a whole frame.
    #[test]
    fn a_journal_that_cannot_be_replayed_stops_the_zone() {
        type Damage = fn(&[u8]) -> Vec<u8>;
        let cases: [(&str, Damage); 2] = [
            ("short of the ledger", |whole| {
                whole[..whole.len() - 5].to_vec()
            }),
            ("damaged", |whole| {
                let mut damaged = whole.to_vec();
                let at = whole.len() - 40;
                damaged[at] ^= 0x01;
                damaged
            }),
        ];
        for (what, damage) in cases {
            let (dir, manager, _live) = serving();
            for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                manager
                    .submit_update(command(name, add(label, last)), 200)
                    .unwrap();
            }
            drop(manager);
            let path = journal(&dir);
            let whole = std::fs::read(&path).unwrap();
            std::fs::write(&path, damage(&whole)).unwrap();
            let (_manager, live, replayed) = restarted(&dir);
            assert!(replayed.replayed.is_empty(), "{what}");
            assert_eq!(replayed.stopped.len(), 1, "{what}");
            assert_eq!(replayed.stopped[0].0, example_test(), "{what}");
            let reason = &replayed.stopped[0].1;
            // A journal that ends short of a known pair is lost by ADR-079.
            let named = if what == "damaged" {
                "damaged"
            } else {
                "does not reach sequence"
            };
            assert!(reason.contains(named), "{what}: {reason}");
            assert!(
                !serves(&live, "a") && !serves(&live, "b"),
                "{what}: the published zone holds neither record"
            );
        }
    }

    /// A journal that does not hold the marks of the revision stops its zone. Where the revision
    /// lists the zone as unmarked, the zone serves its files (ADR-078), and so it does once the
    /// journal is missing. A listed journal that is damaged, or whose header is cut short, stops
    /// the zone and stays as it is.
    #[test]
    fn a_journal_against_its_marks_or_listed_is_not_replayed() {
        // Marked at the next generation, then replaced by another journal of the same zone.
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        let path = journal(&dir);
        std::fs::remove_file(&path).unwrap();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("not the current journal"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));

        // Listed as unmarked: a journal the ledger knows no first revision of.
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        drop(manager);
        let listed = std::fs::read(journal(&dir)).unwrap();
        let (manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1);
        assert!(
            replayed.at_files[0].1.contains("unmarked"),
            "{}",
            replayed.at_files[0].1
        );
        assert!(!serves(&live, "a"));
        assert_eq!(stop_of(&live), Some(None));
        drop(manager);

        // Listed and damaged: the damage stops the zone.
        let mut damaged = listed.clone();
        let at = damaged.len() - 40;
        damaged[at] ^= 0x01;
        std::fs::write(journal(&dir), &damaged).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains("damaged"),
            "{}",
            replayed.stopped[0].1
        );
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), damaged);
        drop(manager);

        // Listed, with a header cut short: the journal stays, and the zone is stopped.
        std::fs::write(journal(&dir), b"TADORUJ1").unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
        assert!(replayed.cut.is_empty());
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), b"TADORUJ1");
        drop(manager);

        // Listed as unmarked, and then missing: the zone serves its files.
        std::fs::remove_file(journal(&dir)).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert_eq!(replayed.at_files.len(), 1);
        assert!(
            replayed.at_files[0].1.contains("missing"),
            "{}",
            replayed.at_files[0].1
        );
        assert_eq!(stop_of(&live), Some(None));
    }

    /// A head of this process is a witness of where the journal ends, as the ledger is: a head past
    /// the end of the journal stops the zone. The zone takes no head from the replay, so its head
    /// is never moved back, and a head `At` becomes `Unsettled` at its place, so the next update is
    /// refused.
    #[test]
    fn a_head_past_the_end_of_the_journal_stops_the_zone() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (_, reading) = Journal::open(
            &dir.path().join("state").join(crate::zones::DIR),
            &example_test(),
        )
        .unwrap();
        let place = JournalPlace {
            journal: reading.header.id.octets(),
            sequence: 5,
        };
        let heads = [
            Head::Unsettled { known: place },
            Head::At {
                place,
                history: [0; 32],
                revision: 1,
            },
        ];
        for head in heads {
            let (manager, live, replayed) =
                restarted_with(&dir, |manager| manager.set_head(&example_test(), head));
            assert_eq!(replayed.stopped.len(), 1, "{head:?}");
            assert!(
                replayed.stopped[0].1.contains("does not reach sequence"),
                "{}",
                replayed.stopped[0].1
            );
            assert!(!serves(&live, "a"));
            assert!(
                matches!(
                    manager.head(&example_test()),
                    Some(Head::Unsettled { known }) if known == place
                ),
                "{head:?}"
            );
        }
    }

    /// A hand edit that moves the serial to where the journal ended does not make the file hold
    /// the journal. For a marked zone, the journal no longer replays onto the edited file, so the
    /// generation is refused. After such an edit checked against its files alone, and for a zone
    /// listed as unmarked, the next update is refused.
    #[test]
    fn a_hand_edit_at_the_serial_of_the_journal_is_refused() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
        for marked in [false, true] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            let edit = || super::super::tests::replace("zones/example-test/records.zone", &at_two);
            if marked {
                generation(&manager, "note", note(), 250);
                let error = manager
                    .submit(super::super::tests::command("edit", edit()), 300)
                    .expect_err("the journal does not replay onto the edit");
                assert!(error.to_string().contains("would stop it"), "{error}");
                // An earlier build checked the edit against its files alone, and the marks moved.
                generation_of_files(&manager, "edit of the files", edit(), 310);
            } else {
                generation(&manager, "edit", edit(), 300);
            }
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

    /// After a generation checked against its files alone, the zone served lacks the journal. So
    /// an update that would change nothing there and a prerequisite that would fail there are
    /// refused, not answered.
    #[test]
    fn nothing_is_decided_against_a_zone_that_lacks_its_journal() {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        generation_of_files(&manager, "note", note(), 250);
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
            replacement: None,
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
        // The start reads the highest sequence of the journal, which has no row of its own, and
        // so reads it as lost too.
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
        assert!(
            replayed.stopped[0].1.contains("is lost"),
            "{:?}",
            replayed.stopped
        );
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
            replacement: None,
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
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

    /// Two commands of one update get two ids of 128 random bits each, so their digests in the
    /// journal differ too. Each names the zone as its origin.
    #[test]
    fn two_commands_of_one_update_get_two_ids() {
        let one = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
        let two = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
        assert_ne!(one.id, two.id);
        assert_ne!(command_digest(&one.id), command_digest(&two.id));
        for command in [&one, &two] {
            let hex = command.id.as_str().strip_prefix("update:");
            let hex = hex.expect("the prefix of an update");
            assert_eq!(hex.len(), 32, "{}", command.id);
            assert!(hex.bytes().all(|octet| octet.is_ascii_hexdigit()), "{hex}");
            assert_eq!(command.origin, origin());
            assert_eq!(command.revision, None);
        }
    }

    /// The same add sent twice applies once and answers the second as unchanged, because each is
    /// its own command. The control: one command sent twice is answered as a repeat.
    #[test]
    fn the_same_add_sent_twice_applies_once_and_is_never_repeated() {
        let (_dir, manager, _live) = serving();
        let first = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
        let outcome = manager.submit_update(first.clone(), 200);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        let second = update_command(example_test(), add("a", 1), sender(), Transport::Tcp);
        let outcome = manager.submit_update(second, 210);
        assert_eq!(outcome.unwrap(), UpdateDone::Unchanged);
        let outcome = manager.submit_update(first, 220);
        assert_eq!(outcome.unwrap(), UpdateDone::Repeated);
    }

    /// The policy is read again under the lock of the applier, on the zone served then. A
    /// generation changes the rules of `example.test` before the update reaches the applier, as a
    /// generation that runs while the update waits in the queue does. A rule that still covers the
    /// update lets it pass. A rule narrowed to another name, and a policy removed, refuse it with
    /// REFUSED, its row records that refusal, and no journal is made.
    #[test]
    fn a_rule_removed_while_an_update_waits_refuses_it() {
        let plain = "name = \"example.test\"\nkind = \"primary\"\n";
        let rule = |names: &str| {
            format!(
                "{plain}[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [{names}]\n\
                 types = [\"A\"]\n"
            )
        };
        for (case, zone_toml, applies) in [
            ("kept", rule("\"*.example.test\""), true),
            ("narrowed", rule("\"b.example.test\""), false),
            ("removed", plain.to_string(), false),
        ] {
            let (dir, manager, _live) = serving();
            let edit = super::super::tests::replace("zones/example-test/zone.toml", &zone_toml);
            generation(&manager, "rules", edit, 150);
            let outcome = manager.submit_update(command("u1", add("a", 1)), 200);
            if applies {
                assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{case}");
                continue;
            }
            let error = outcome.expect_err(case);
            assert!(
                matches!(&error, UpdateFailed::Refused { rcode: Rcode::REFUSED, reason }
                    if reason.contains("update policy")),
                "{case}: {error}"
            );
            let row = manager.control.get(&id("u1")).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed, "{case}");
            let problem = row.problem.unwrap_or_default();
            assert!(problem.starts_with("rcode 5: "), "{case}: {problem}");
            assert!(!journal(&dir).exists(), "{case}");
        }
    }

    /// The policy reads the zone served under the lock, so a deletion of a name is held to the
    /// types that the name holds then. The rule of 192.0.2.1 covers type A below `example.test`,
    /// and a rule of 192.0.2.2 covers TXT. Once 192.0.2.2 adds `n TXT`, a deletion of every set at
    /// `n` from 192.0.2.1 is refused. The control: the same deletion before the TXT add applies.
    #[test]
    fn a_deletion_of_a_name_reads_the_types_it_holds_under_the_lock() {
        let rules = "name = \"example.test\"\nkind = \"primary\"\n\
                     [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"*.example.test\"]\n\
                     types = [\"A\"]\n\
                     [[update.allow]]\nfrom = [\"192.0.2.2\"]\nnames = [\"*.example.test\"]\n\
                     types = [\"TXT\"]\n";
        let txt = update(
            &[0, 16, 0, 1, 0, 0, 1, 0x2c, 0, 4, 3, b'a', b'b', b'c'],
            b"\x01n",
        );
        let delete = update(&[0, 255, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01n");
        for txt_first in [true, false] {
            let (_dir, manager, _live) = serving();
            let edit = super::super::tests::replace("zones/example-test/zone.toml", rules);
            generation(&manager, "rules", edit, 150);
            let outcome = manager.submit_update(command("a1", add("n", 1)), 200);
            assert_eq!(outcome.unwrap(), UpdateDone::Applied);
            if txt_first {
                let second = std::net::IpAddr::from([192, 0, 2, 2]);
                let txt = sent_by(command("t1", txt.clone()), second, Transport::Tcp);
                assert_eq!(
                    manager.submit_update(txt, 210).unwrap(),
                    UpdateDone::Applied
                );
            }
            let outcome = manager.submit_update(command("d1", delete.clone()), 220);
            match txt_first {
                true => {
                    let error = outcome.expect_err("the name holds a TXT set");
                    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
                }
                false => assert_eq!(outcome.unwrap(), UpdateDone::Applied),
            }
        }
    }

    /// The finish of what an earlier writer left runs before the policy skips the remake. A remake
    /// of the command line stops after step 3, so `updates.jnl.new` holds the recorded remake and
    /// the file of the zone is missing. An update from a sender that no rule names finishes it,
    /// and is refused.
    #[test]
    fn a_refused_update_still_finishes_what_an_earlier_writer_left() {
        let (dir, first) = marked();
        stopped(&dir)
            .control
            .lock_for_tests()
            .execute(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                [first.as_slice()],
            )
            .unwrap();
        let decided = remake_lost(&dir, "remake-1", 3);
        assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        assert!(new.exists() && !journal(&dir).exists());
        let (manager, _live, _replayed) = restarted(&dir);
        let refused = sent_by(command("s1", add("c", 3)), stranger(), Transport::Tcp);
        let error = manager
            .submit_update(refused, 600)
            .expect_err("no rule names it");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        assert!(
            journal(&dir).exists() && !new.exists(),
            "the remake is finished"
        );
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (header, _) = Header::read(&bytes).unwrap();
        let row = manager.control.journal(header.id.octets()).unwrap();
        assert!(row.is_some_and(|row| row.remake && row.in_place));
    }

    /// The transport is read again under the lock too. The rule of `example.test` takes no UDP, so
    /// an update over UDP is refused, and one over DNS over HTTPS is refused whatever the rules say.
    /// Once a generation sets `udp = true`, the same update over UDP applies, and over HTTPS it is
    /// still refused.
    #[test]
    fn udp_without_its_rule_is_refused_under_the_lock() {
        let (_dir, manager, _live) = serving();
        let over = |name, transport| sent_by(command(name, add("a", 1)), sender(), transport);
        let refused = |outcome: Result<UpdateDone, UpdateFailed>| {
            matches!(
                outcome,
                Err(UpdateFailed::Refused {
                    rcode: Rcode::REFUSED,
                    ..
                })
            )
        };
        assert!(refused(
            manager.submit_update(over("u1", Transport::Udp), 200)
        ));
        assert!(refused(
            manager.submit_update(over("h1", Transport::Https), 200)
        ));
        let udp = format!("{ZONE_META}udp = true\n");
        let edit = super::super::tests::replace("zones/example-test/zone.toml", &udp);
        generation(&manager, "udp", edit, 250);
        let outcome = manager.submit_update(over("u2", Transport::Udp), 300);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        assert!(refused(
            manager.submit_update(over("h2", Transport::Https), 300)
        ));
    }

    /// The policy comes before the stop, as on the query path. In a zone that the start stopped, an
    /// update that the policy refuses answers REFUSED, and one that it lets in answers SERVFAIL
    /// with the stop.
    #[test]
    fn the_policy_refuses_before_the_stop() {
        let dir = damaged_journal();
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        let stranger = sent_by(command("s1", add("c", 3)), stranger(), Transport::Tcp);
        let error = manager
            .submit_update(stranger, 300)
            .expect_err("no rule names it");
        assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
        let error = manager
            .submit_update(command("s2", add("c", 3)), 300)
            .expect_err("a stopped zone");
        assert!(
            matches!(&error, UpdateFailed::Failed { reason } if reason.contains("stopped")),
            "{error}"
        );
    }

    /// The transport tells a reused id apart, and the sender does not. The derived ids of one
    /// update from two senders, or over two transports, differ, because `hash_payload` reads both.
    /// The row keeps no sender, not even in its digest, so an id reused over another transport is
    /// another change, and one reused by another sender over the same transport is answered as the
    /// repeat it reads as. An update id is random and made by the server, so no sender reuses one.
    #[test]
    fn a_reused_id_is_told_apart_by_its_transport_not_its_sender() {
        let base = command("x", add("a", 1));
        let derived = |command: &Command| super::super::command_id("api", &command.payload, 3);
        let other = sent_by(base.clone(), stranger(), Transport::Tcp);
        let tls = sent_by(base.clone(), sender(), Transport::Tls);
        assert_ne!(derived(&base), derived(&other));
        assert_ne!(derived(&base), derived(&tls));
        let (_dir, manager, _live) = serving();
        assert_eq!(
            manager.submit_update(base, 200).unwrap(),
            UpdateDone::Applied
        );
        let error = manager.submit_update(tls, 210).expect_err("another change");
        assert!(error.to_string().contains("another change"), "{error}");
        let outcome = manager.submit_update(other, 220);
        assert_eq!(outcome.unwrap(), UpdateDone::Repeated);
        let row = manager.control.get(&id("x")).unwrap().unwrap();
        let address = stranger().to_string();
        assert!(!row.summary.contains(&address) && !row.summary.contains("192.0.2.1"));
    }

    /// Abort each insert into `table` of the ledger of `manager`, as a fault of the ledger.
    fn refuse_inserts(manager: &ConfigManager, table: &str) {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "CREATE TRIGGER no_{table} BEFORE INSERT ON {table}
                 BEGIN SELECT RAISE(ABORT, 'no {table}'); END;"
            ))
            .unwrap();
    }

    /// An update whose outcome the ledger does not take is applied, served and answered NOERROR,
    /// because the ledger takes its place alone, as the highest sequence of the journal. Once the
    /// ledger takes rows again, a second update of the zone applies at the next place, and the next
    /// start finishes both rows with their places.
    #[test]
    fn an_update_whose_outcome_the_ledger_refuses_is_witnessed_by_its_place() {
        let (dir, manager, live) = serving();
        refuse_inserts(&manager, "journal_places");
        let outcome = manager.submit_update(command("u1", add("a", 1)), 200);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        assert!(serves(&live, "a"));
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);
        let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
            panic!("the update set a head");
        };
        let highest = manager.control.highest_sequence(place.journal).unwrap();
        assert_eq!(highest, Some(place.sequence));
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_journal_places")
            .unwrap();
        let outcome = manager.submit_update(command("u2", add("b", 2)), 210);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        let next = JournalPlace {
            journal: place.journal,
            sequence: place.sequence + 1,
        };
        assert_eq!(manager.control.places_of(&id("u2")).unwrap(), [next]);
        drop(manager);
        let (manager, live, _replayed) = restarted(&dir);
        for name in ["u1", "u2"] {
            let row = manager.control.get(&id(name)).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Activated, "{name}");
        }
        assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [place]);
        assert!(serves(&live, "a") && serves(&live, "b"));
    }

    /// The witness keeps an answered update from a cut as a torn append. The ledger takes the place
    /// of the update alone, and then the frame of the update ends short on the disk, as a power cut
    /// can leave it. The next start stops the zone, because the journal is lost, rather than cut
    /// the frame and serve the files.
    #[test]
    fn a_short_frame_of_a_witnessed_update_stops_the_zone() {
        let (dir, manager, _live) = serving();
        refuse_inserts(&manager, "journal_places");
        let outcome = manager.submit_update(command("u1", add("a", 1)), 200);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_journal_places")
            .unwrap();
        drop(manager);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &bytes[..bytes.len() - 10]).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
        assert!(
            replayed.stopped[0].1.contains("lost"),
            "{:?}",
            replayed.stopped
        );
        assert!(!serves(&live, "a"));
    }

    /// An update whose outcome and witness the ledger both refuse answers SERVFAIL, though it is on
    /// the disk and served: nothing records that an answer depended on it.
    #[test]
    fn an_update_with_no_witness_answers_servfail() {
        let (_dir, manager, live) = serving();
        refuse_inserts(&manager, "journal_places");
        refuse_inserts(&manager, "journal_highest");
        let error = manager
            .submit_update(command("u1", add("a", 1)), 200)
            .expect_err("no witness");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert!(serves(&live, "a"));
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);
    }

    /// An update is asked whether it is still wanted under the lock of the applier, before
    /// anything is read or made for it. The journal of `example.test` is missing and not lost, so
    /// the next update would make it again (ADR-079). Each ask holds that the lock is held then. An
    /// update that nobody wants at the first ask leaves no journal made again, no row and no
    /// transaction. The control: a wanted update makes the journal again and applies.
    #[test]
    fn an_update_is_asked_under_the_lock_before_anything_is_made() {
        for wanted in [false, true] {
            let (dir, manager, _live) = serving();
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let revision = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(header.id.octets()).unwrap();
            drop(manager);
            std::fs::remove_file(journal(&dir)).unwrap();
            let (manager, _live, _replayed) = restarted(&dir);
            let asked = || {
                assert!(manager.applying.try_lock().is_err(), "asked under the lock");
                wanted
            };
            let outcome =
                manager.submit_update_while(command("u1", add("a", 1)), 300, &asked, &|| 300);
            if wanted {
                assert_eq!(outcome.unwrap(), UpdateDone::Applied);
                assert!(journal(&dir).exists(), "made again");
            } else {
                assert!(
                    matches!(outcome, Err(UpdateFailed::Abandoned)),
                    "{outcome:?}"
                );
                assert!(!journal(&dir).exists(), "no journal made again");
                assert!(manager.control.get(&id("u1")).unwrap().is_none());
            }
        }
    }

    /// The second point where an update is decided is just before its row. A `wanted` that says
    /// yes once the lock is held and no before the row leaves no row and no journal.
    #[test]
    fn an_update_that_nobody_waits_for_before_its_row_writes_nothing() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (dir, manager, _live) = serving();
        let asked = AtomicUsize::new(0);
        let wanted = || {
            assert!(manager.applying.try_lock().is_err(), "asked under the lock");
            asked.fetch_add(1, Ordering::SeqCst) == 0
        };
        let outcome =
            manager.submit_update_while(command("u1", add("a", 1)), 200, &wanted, &|| 200);
        assert!(
            matches!(outcome, Err(UpdateFailed::Abandoned)),
            "{outcome:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert!(manager.control.get(&id("u1")).unwrap().is_none());
        assert!(!journal(&dir).exists());
    }

    /// An update that nobody waits for once it holds the lock of the applier writes nothing: no
    /// row and no journal. The control: one that is still wanted applies.
    #[test]
    fn an_update_that_nobody_waits_for_under_the_lock_writes_nothing() {
        let (dir, manager, _live) = serving();
        let outcome =
            manager.submit_update_while(command("u1", add("a", 1)), 200, &|| false, &|| 200);
        assert!(
            matches!(outcome, Err(UpdateFailed::Abandoned)),
            "{outcome:?}"
        );
        assert!(manager.control.get(&id("u1")).unwrap().is_none());
        assert!(!journal(&dir).exists());
        let outcome =
            manager.submit_update_while(command("u2", add("a", 1)), 210, &|| true, &|| 210);
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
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
                sender: sender(),
                transport: Transport::Tcp,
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
            replacement: None,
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

    /// A journal that a revision marks at its header alone, with nothing known past it, is not
    /// lost when it is missing (ADR-079), so the next update makes it again as a remake.
    #[test]
    fn a_missing_empty_journal_that_the_marks_name_is_remade() {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        generation(&manager, "note", note(), 150);
        std::fs::remove_file(journal(&dir)).unwrap();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let (_, reading) = Journal::open(
            &dir.path().join("state").join(crate::zones::DIR),
            &example_test(),
        )
        .unwrap();
        assert_eq!(
            reading.header.replacement,
            Some(zone::journal::Replacement::Remake {
                from: Some(header.id)
            })
        );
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

    /// Whether the update was refused, because the zone `example-test` is stopped for a reason
    /// with `words`. The check of the generation before the update stops such a zone, as the start
    /// does. After a generation checked against its files alone, `bound` refuses the update
    /// instead, as lost.
    fn refused_and_stopped(
        manager: &ConfigManager,
        error: &UpdateFailed,
        files_alone: bool,
        words: &str,
    ) -> bool {
        let UpdateFailed::Failed { reason } = error else {
            return false;
        };
        if files_alone {
            return reason.contains("lost");
        }
        let states = manager.zone_states(&manager.live().unwrap().snapshot());
        reason.contains("is stopped")
            && reason.contains(words)
            && states.iter().any(|(id, state, why)| {
                *id == example_test() && *state == ZoneState::Stopped && why.contains(words)
            })
    }

    /// The generation `note`, with the replay or checked against its files alone.
    fn note_of(manager: &ConfigManager, files_alone: bool) {
        match files_alone {
            true => generation_of_files(manager, "note", note(), 250),
            false => generation(manager, "note", note(), 250),
        }
    }

    /// A journal lost and then followed by a generation that does not mark it is still lost in
    /// this process, which wrote it: the head goes only with the zone.
    #[test]
    fn a_journal_lost_before_an_unrelated_generation_is_lost() {
        for files_alone in [false, true] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            std::fs::remove_file(journal(&dir)).unwrap();
            note_of(&manager, files_alone);
            let error = manager
                .submit_update(command("u2", add("b", 2)), 300)
                .expect_err("this process wrote the journal");
            assert!(
                refused_and_stopped(&manager, &error, files_alone, "the journal is lost"),
                "{error}"
            );
            assert!(!journal(&dir).exists(), "no journal was made");
        }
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
            replacement: None,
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
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], served)
            .unwrap();
        manager.control.record_in_place(header.id.octets()).unwrap();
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
        for files_alone in [false, true] {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            std::fs::remove_file(journal(&dir)).unwrap();
            note_of(&manager, files_alone);
            let other = Header {
                zone: zone::ZoneId::new("example-test").unwrap(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let mut bytes = Vec::new();
            other.write(&mut bytes);
            std::fs::write(journal(&dir), &bytes).unwrap();
            let error = manager
                .submit_update(command("u2", add("b", 2)), 300)
                .expect_err("this process wrote another journal");
            assert!(
                refused_and_stopped(&manager, &error, files_alone, "the journal is lost"),
                "{error}"
            );
            assert!(transactions(&dir).is_empty());
        }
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
        header.replacement = Some(zone::journal::Replacement::Cut {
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
    /// differs. The ledger keeps base 0 for the journal, so the file does not hold its floor, and
    /// the generation keeps the anchor (ADR-079).
    #[test]
    fn a_journal_cut_to_the_place_of_the_head_is_lost() {
        for files_alone in [false, true] {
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
            note_of(&manager, files_alone);
            let running = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(running).unwrap().unwrap();
            assert_eq!(
                (
                    record.journals[0].base.sequence,
                    record.journals[0].head.sequence
                ),
                (0, 0),
                "marked at its anchor"
            );
            let error = manager
                .submit_update(command("u2", add("b", 2)), 300)
                .expect_err("another history");
            assert!(
                refused_and_stopped(&manager, &error, files_alone, "does not hold the marks"),
                "{error}"
            );
            assert!(transactions(&dir).is_empty());
            let row = manager.control.get(&id("u2")).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed);
        }
    }

    /// A journal of zone `example-test` under `dir` with one transaction that names `command`.
    fn journal_naming(dir: &tempfile::TempDir, command: &str) -> JournalPlace {
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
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

    /// Take away the zones of `command`, as a command recorded before migration 5 has none.
    fn forget_zones(manager: &ConfigManager, command: &str) {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "DELETE FROM command_zones WHERE command = '{command}'"
            ))
            .unwrap();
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
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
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
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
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
            .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 90)
            .unwrap();
        manager
            .control
            .finish_in_journals(&id("u0"), CommandState::Activated, None, 95, &[place])
            .unwrap();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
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
            &|_, _| None,
            &Default::default(),
        );
        assert_eq!(scan.places_in(&command_digest(&id("u1")), &[]), [place]);
        assert!(scan.places_in(&command_digest(&id("u2")), &[]).is_empty());
        assert!(scan.complete_for(&[]));
        assert!(
            journaled_commands(&zones, &wanted(&["u9"]), &|_, _| None, &Default::default())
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
            &|_, _| None,
            &Default::default(),
        );
        assert!(scan.places.is_empty());
        assert!(!scan.complete_for(&[]));
        std::fs::write(journal(&dir), &whole).unwrap();

        std::fs::write(zones.join(".DS_Store"), b"a file beside the zones").unwrap();
        std::fs::create_dir_all(zones.join("broken")).unwrap();
        std::fs::write(zones.join("broken").join(FILE), b"not a journal").unwrap();
        std::fs::create_dir_all(zones.join("moved")).unwrap();
        std::fs::copy(journal(&dir), zones.join("moved").join(FILE)).unwrap();
        std::fs::create_dir_all(zones.join("folder").join(FILE)).unwrap();
        let scan = journaled_commands(&zones, &wanted(&["u1"]), &|_, _| None, &Default::default());
        assert_eq!(
            scan.unread.iter().map(String::as_str).collect::<Vec<_>>(),
            ["broken", "folder", "moved"]
        );
        assert!(!scan.unlisted);
        assert!(!scan.complete_for(&[]));
    }

    /// A command whose journal could not be read stays at `received`, and the next start that
    /// reads it finishes it. A zones directory that cannot be listed keeps every such command.
    #[test]
    fn a_command_whose_journal_cannot_be_read_waits() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 100)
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
        let scan = journaled_commands(&zones, &wanted(&["u1"]), &|_, _| None, &Default::default());
        assert_eq!(scan.places_in(&command_digest(&id("u1")), &[]), [place]);
        assert!(scan.complete_for(&[]));
    }

    /// A command that names no zone, as one from before migration 5, waits for every zone. Found
    /// in one journal while another journal is unread, it waits: its other places can be in the
    /// journal not read. The next start that reads both finishes it with both, and the highest
    /// sequence of each journal moves. A change of the configuration left at `received` waits for
    /// no zone, and is discarded whatever the journals say.
    #[test]
    fn a_command_that_names_no_zone_waits_for_every_zone() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        forget_zones(&manager, "u1");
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
            replacement: None,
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
    /// transaction. The zone has no anchor, because the ledger records no row of the journal, so
    /// the scan of the zone is not complete and the command waits (ADR-079).
    #[test]
    fn a_journal_behind_the_ledger_makes_the_command_wait() {
        let (dir, manager) = crate::command::tests::manager();
        let place = journal_naming(&dir, "u1");
        manager
            .control
            .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 90)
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
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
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
                std::os::unix::fs::symlink(nowhere, zones.join("example-test")).unwrap();
            }),
            ("journal", |_, zones, nowhere| {
                std::fs::create_dir_all(zones.join("example-test")).unwrap();
                std::os::unix::fs::symlink(nowhere, zones.join("example-test").join(FILE)).unwrap();
            }),
            ("sequence", |_, zones, _| {
                let header = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: u64::MAX,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                Journal::create(&zones, &header).unwrap();
            }),
        ];
        for (name, make) in cases {
            let (dir, manager) = crate::command::tests::manager();
            manager
                .control
                .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
                .unwrap();
            std::fs::create_dir_all(zones_of(&dir)).unwrap();
            make(&dir, zones_of(&dir), nowhere(&dir));
            let recovered = manager.recover(200).unwrap();
            assert_eq!(recovered.waiting, [id("u1")], "{name}");
        }
    }

    /// A command waits for the zones it names alone. A journal of another zone that does not read
    /// leaves it decided, and a copy of its transaction in the journal of another zone gives it no
    /// place there, because an update writes the journal of its own zone alone (ADR-079).
    #[test]
    fn a_command_of_another_zone_is_decided() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        let first = journal_naming(&dir, "u1");
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let header = Header {
            zone: zone::ZoneId::new("other-zone").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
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
        std::fs::create_dir_all(zones.join("gone-zone").join(FILE)).unwrap();
        // A link to nothing in place of a zone keeps only that zone undecided.
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("nowhere"), zones.join("dangling-zone"))
            .unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.journaled, [id("u1")]);
        assert!(recovered.waiting.is_empty(), "{:?}", recovered.waiting);
        assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [first]);
        assert_eq!(
            manager
                .control
                .highest_sequence(header.id.octets())
                .unwrap(),
            None
        );
    }

    /// A waiting update of a zone whose current journal is lost waits, and the command of another
    /// zone is decided. The journal is in place and missing, as a file or with its directory, and a
    /// waiting command names the zone, or names no zone, which reads every zone of the ledger. A
    /// file of another journal of the zone is lost too. A name that is not a directory in place of
    /// the zone does not read. Where the journal was never in place and its file is missing, it
    /// took no append and is not lost, so the update is decided too.
    #[test]
    fn a_waiting_update_of_a_lost_zone_waits() {
        // What stands in place of the journal of the zone.
        #[derive(Debug, Clone, Copy)]
        enum Loss {
            File,
            Directory,
            OtherJournal,
            NotADirectory,
        }
        let cases = [
            ("in place, file missing", true, Loss::File, false, true),
            (
                "never in place, file missing",
                false,
                Loss::File,
                false,
                false,
            ),
            ("directory missing", true, Loss::Directory, false, true),
            (
                "directory missing, no zone named",
                true,
                Loss::Directory,
                true,
                true,
            ),
            ("another journal", true, Loss::OtherJournal, false, true),
            ("not a directory", false, Loss::NotADirectory, false, true),
        ];
        for (case, in_place, loss, no_zone, waits) in cases {
            let (dir, manager, _live) = serving();
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let revision = manager.generations.current().unwrap().unwrap();
            // The zone is neither marked nor listed, so the journal made under the running
            // revision is its anchor, and the lost rule reads it.
            let record = manager.recorded_generation(revision).unwrap().unwrap();
            assert!(
                record.journals.is_empty() && record.unmarked.is_empty(),
                "{case}"
            );
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            let zones = dir.path().join("state").join(crate::zones::DIR);
            drop(Journal::create(&zones, &header).unwrap());
            if in_place {
                manager.control.record_in_place(header.id.octets()).unwrap();
            }
            match loss {
                Loss::File => std::fs::remove_file(journal(&dir)).unwrap(),
                Loss::Directory => std::fs::remove_dir_all(zones.join("example-test")).unwrap(),
                Loss::OtherJournal => {
                    std::fs::remove_file(journal(&dir)).unwrap();
                    let other = Header {
                        id: new_id(),
                        ..header.clone()
                    };
                    drop(Journal::create(&zones, &other).unwrap());
                }
                Loss::NotADirectory => {
                    std::fs::remove_dir_all(zones.join("example-test")).unwrap();
                    std::fs::write(zones.join("example-test"), b"a file").unwrap();
                }
            }
            manager
                .control
                .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
                .unwrap();
            if no_zone {
                forget_zones(&manager, "u1");
            }
            manager
                .control
                .record_without_revision(&id("u2"), &origin(), "update", &["other-zone"], 101)
                .unwrap();
            let recovered = manager.recover(200).unwrap();
            if waits {
                assert_eq!(recovered.waiting, [id("u1")], "{case}");
                assert_eq!(recovered.discarded, [id("u2")], "{case}");
            } else {
                assert!(
                    recovered.waiting.is_empty(),
                    "{case}: {:?}",
                    recovered.waiting
                );
                assert_eq!(recovered.discarded, [id("u1"), id("u2")], "{case}");
            }
        }
    }

    /// A listed zone with no anchor whose last recorded journal is in place, has no link out and
    /// is missing keeps its waiting update (ADR-079), and so does one whose header is cut short.
    /// With the file there and the ledger not past it, the scan of the zone is complete. Where the
    /// last journal of the zone is not in place, the update is decided, whatever a journal of
    /// another zone recorded after it.
    #[test]
    fn a_listed_zone_with_its_last_journal_missing_keeps_its_update() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let cases = [
            ("missing", true),
            ("there", false),
            ("missing, a later journal not in place", false),
            ("header cut short", true),
        ];
        for (case, waits) in cases {
            let (dir, manager, _live) = serving();
            manager
                .submit_update(command("u1", add("a", 1)), 200)
                .unwrap();
            with_records(&manager, "host IN A 192.0.2.80\n");
            let revision = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(revision).unwrap().unwrap();
            assert_eq!(record.unmarked, ["example-test"]);
            match case {
                "missing" => std::fs::remove_file(journal(&dir)).unwrap(),
                "there" => {}
                "missing, a later journal not in place" => {
                    std::fs::remove_file(journal(&dir)).unwrap();
                    let later = new_id().octets();
                    manager
                        .control
                        .record_journal(later, "example-test", 0, [0; 32], revision)
                        .unwrap();
                    let other = new_id().octets();
                    manager
                        .control
                        .record_journal(other, "other-zone", 0, [0; 32], revision)
                        .unwrap();
                    manager.control.record_in_place(other).unwrap();
                }
                _ => {
                    let bytes = std::fs::read(journal(&dir)).unwrap();
                    std::fs::write(journal(&dir), &bytes[..10]).unwrap();
                }
            }
            manager
                .control
                .record_without_revision(&id("u9"), &origin(), "update", &["example-test"], 300)
                .unwrap();
            let recovered = manager.recover(400).unwrap();
            if waits {
                assert_eq!(recovered.waiting, [id("u9")], "{case}");
            } else {
                assert!(
                    recovered.waiting.is_empty(),
                    "{case}: {:?}",
                    recovered.waiting
                );
                assert_eq!(recovered.discarded, [id("u9")], "{case}");
            }
        }
    }

    /// A ledger that cannot answer a read of the judge leaves the update waiting, rather than a
    /// scan read as complete: the zones of its journals where the command names no zone, the links
    /// that the chain reads, with a file or a missing one, and the highest sequence of the journal
    /// in the file.
    #[test]
    fn a_ledger_that_cannot_answer_the_judge_keeps_the_update_waiting() {
        for (case, table) in [
            ("the zones of the journals", "journals"),
            ("the links", "journal_links"),
            ("the links, no file", "journal_links"),
            ("the highest sequences", "journal_highest"),
        ] {
            // A running revision, so that the judge builds the chain of the zone.
            let (dir, manager, _live) = serving();
            manager
                .control
                .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
                .unwrap();
            match case {
                // No zone is on the disk, so only the ledger can name one.
                "the zones of the journals" => forget_zones(&manager, "u1"),
                // The zone that the command names has no directory, so its file is missing.
                "the links, no file" => {}
                _ => drop(journal_naming(&dir, "u9")),
            }
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
                .unwrap();
            let recovered = manager.recover(200).unwrap();
            assert_eq!(recovered.waiting, [id("u1")], "{case}");
        }
    }

    /// In a zone with no anchor, the point of the cut that made the journal in the file is a pair
    /// that counts for it (ADR-079). Cut at 7 with the file ending at 3, the journal lost kept
    /// frames, so the update waits, whether or not the ledger knows sequence 5 of the journal cut.
    /// Cut at 3, nothing that counts is past the end, so the update is decided. A cut recorded out
    /// of the journal in the file does not count for a zone with no anchor, so it leaves the update
    /// decided too.
    #[test]
    fn a_pair_through_a_cut_keeps_an_update_of_a_zone_with_no_anchor() {
        let cases = [
            (7, true, false, true),
            (7, false, false, true),
            (3, true, false, false),
            (3, true, true, false),
        ];
        for (at, known, cut_out, waits) in cases {
            let (dir, manager) = crate::command::tests::manager();
            let first = new_id().octets();
            let second = new_id();
            // A revision that does not run, so the zone has no anchor.
            manager
                .control
                .record_journal(first, "example-test", 0, [0; 32], 99)
                .unwrap();
            manager.control.record_in_place(first).unwrap();
            if known {
                manager
                    .control
                    .record_without_revision(&id("u0"), &origin(), "update", &["example-test"], 90)
                    .unwrap();
                manager
                    .control
                    .finish_in_journals(
                        &id("u0"),
                        CommandState::Activated,
                        None,
                        95,
                        &[JournalPlace {
                            journal: first,
                            sequence: 5,
                        }],
                    )
                    .unwrap();
            }
            manager
                .control
                .record_replacement(
                    second.octets(),
                    "example-test",
                    0,
                    [0; 32],
                    99,
                    state::Replacement::Cut { from: first, at },
                )
                .unwrap();
            manager.control.record_in_place(second.octets()).unwrap();
            if cut_out {
                let third = new_id().octets();
                manager
                    .control
                    .record_replacement(
                        third,
                        "example-test",
                        0,
                        [0; 32],
                        99,
                        state::Replacement::Cut {
                            from: second.octets(),
                            at: 1,
                        },
                    )
                    .unwrap();
                manager.control.record_in_place(third).unwrap();
            }
            let header = Header {
                zone: example_test(),
                id: second,
                base: 0,
                base_checksum: [0; 32],
                replacement: Some(zone::journal::Replacement::Cut {
                    at,
                    from: zone::journal::JournalId::new(first),
                }),
            };
            let zones = dir.path().join("state").join(crate::zones::DIR);
            let mut journal = Journal::create(&zones, &header).unwrap();
            for sequence in 1..=3 {
                journal
                    .append(&Transaction {
                        kind: Kind::Change,
                        sequence,
                        serial_before: 1,
                        serial_after: 2,
                        time: 1,
                        command: command_digest(&id(&format!("old{sequence}"))),
                        removed: Vec::new(),
                        added: Vec::new(),
                    })
                    .unwrap();
            }
            drop(journal);
            manager
                .control
                .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
                .unwrap();
            let recovered = manager.recover(200).unwrap();
            if waits {
                assert_eq!(
                    recovered.waiting,
                    [id("u1")],
                    "cut at {at}, {known}, {cut_out}"
                );
            } else {
                let waiting = &recovered.waiting;
                assert!(
                    waiting.is_empty(),
                    "cut at {at}, {known}, {cut_out}: {waiting:?}"
                );
                assert_eq!(
                    recovered.discarded,
                    [id("u1")],
                    "cut at {at}, {known}, {cut_out}"
                );
            }
        }
    }

    /// A command that names no zone and wrote to two journals is finished with both places, and
    /// the highest sequence of each moves.
    #[test]
    fn a_command_in_two_journals_gets_both_places() {
        let (dir, manager) = crate::command::tests::manager();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        forget_zones(&manager, "u1");
        let first = journal_naming(&dir, "u1");
        let header = Header {
            zone: zone::ZoneId::new("other-zone").unwrap(),
            id: new_id(),
            base: 4,
            base_checksum: [0; 32],
            replacement: None,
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
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
            .unwrap();
        manager
            .control
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 110)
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
                .record_journal(place.journal, "example-test", 0, [0; 32], served)
                .unwrap();
            manager.control.record_in_place(place.journal).unwrap();
            manager
                .control
                .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
                .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
        let scan = journaled_commands(&zones, &wanted(&["u1"]), &|_, _| None, &Default::default());
        assert!(scan.complete_for(&[]));
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 100)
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
            replacement: Some(zone::journal::Replacement::Cut {
                at: 0,
                from: zone::journal::JournalId::new(old.journal),
            }),
        };
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        manager
            .control
            .record_without_revision(&id("u1"), &origin(), "update", &["example-test"], 160)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 300)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
            thaws: Vec::new(),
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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
            .record_without_revision(&id("u2"), &origin(), "update", &["example-test"], 150)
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

    /// A manager that serves ten zones of 100,000 records, `zone::MAX_SET_RECORDS` in all, for the
    /// measures below. Each zone holds the SOA, the NS of its apex and its address, and its hosts,
    /// and its policy lets [`sender`] change it. The first update of `zone0` made its journal.
    struct Million {
        _dir: tempfile::TempDir,
        manager: ConfigManager,
        live: Arc<Live>,
        /// The time of the last command, in seconds.
        clock: i64,
    }

    impl Million {
        const ZONES: usize = 10;
        const HOSTS: usize = zone::MAX_RECORDS - 3;

        fn apex(at: usize) -> String {
            format!("zone{at}.test")
        }

        /// The address that host `host` starts with.
        fn address(host: usize) -> std::net::Ipv4Addr {
            std::net::Ipv4Addr::from(0x0a00_0000 + u32::try_from(host).expect("a host number"))
        }

        /// The name of host `host` of `zone0`.
        fn owner(host: usize) -> String {
            format!("host{host}.group{}.{}", host % 100, Self::apex(0))
        }

        fn id() -> zone::ZoneId {
            zone::ZoneId::new("zone0").expect("an id")
        }

        /// The set, served, and the first update of `zone0`.
        fn new() -> Self {
            let started = std::time::Instant::now();
            let (dir, manager) = manager();
            let live = Arc::new(Live::starting());
            let manager = manager.with_live(Arc::clone(&live));
            let mut files = Vec::new();
            for at in 0..Self::ZONES {
                let origin = Self::apex(at);
                let mut records = format!(
                    "$TTL 300\n\
                     @ IN SOA ns.{origin}. admin.{origin}. ( 1 3600 600 604800 300 )\n\
                     @ IN NS  ns.{origin}.\n\
                     ns IN A 192.0.2.1\n"
                );
                for host in 0..Self::HOSTS {
                    records.push_str(&format!(
                        "host{host}.group{} IN A {}\n",
                        host % 100,
                        Self::address(host)
                    ));
                }
                let path = |name: &str| std::path::PathBuf::from(format!("zones/zone{at}/{name}"));
                files.push(Payload::CreateFile {
                    path: path("zone.toml"),
                    content: meta(&origin),
                });
                files.push(Payload::CreateFile {
                    path: path("records.zone"),
                    content: records,
                });
            }
            manager
                .submit(
                    Command {
                        id: id("add-zones"),
                        origin: ChangeOrigin::Filesystem,
                        revision: None,
                        payload: Payload::Batch(files),
                    },
                    100,
                )
                .expect("the generation of one million records");
            let held: usize = live
                .snapshot()
                .zones
                .iter()
                .filter(|zone| zone.origin() == Origin::Operator)
                .map(|zone| zone.holds().count())
                .sum();
            assert_eq!(held, zone::MAX_SET_RECORDS, "the records of the set");
            println!(
                "setup: the generation of the set took {:?}",
                started.elapsed()
            );
            let mut million = Self {
                _dir: dir,
                manager,
                live,
                clock: 200,
            };
            // The first update makes the journal, which every later one opens.
            million.apply("first", Self::moved(0, 0));
            million
        }

        /// One record of the update section: of class IN with a lifetime of 300, or of class NONE,
        /// which deletes that record.
        fn record(
            name: &str,
            class: dns_proto::Class,
            rdata: dns_proto::RData<'static>,
        ) -> Vec<u8> {
            let ttl = if class == dns_proto::Class::IN {
                300
            } else {
                0
            };
            let mut out = Vec::new();
            dns_proto::Record::new(
                dns_proto::Name::from_text(name).expect("a name"),
                class,
                dns_proto::Ttl::new(ttl).expect("a lifetime"),
                rdata,
            )
            .write(&mut out)
            .expect("a record");
            out
        }

        /// An update of `zone0` with these records in its update section.
        fn message(records: &[Vec<u8>]) -> Update<'static> {
            let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0];
            bytes.extend_from_slice(&u16::try_from(records.len()).expect("a count").to_be_bytes());
            bytes.extend_from_slice(&[0, 0]);
            dns_proto::Name::from_text(&Self::apex(0))
                .expect("the apex")
                .write(&mut bytes);
            bytes.extend_from_slice(&[0, 6, 0, 1]);
            for record in records {
                bytes.extend_from_slice(record);
            }
            Update::parse(&bytes).expect("an update").into_owned()
        }

        /// Host `host` moves from the address it started with to 192.168.x.y, numbered by `step`:
        /// its record goes and the new one comes, so the zone keeps its size.
        fn moved(host: usize, step: usize) -> Update<'static> {
            let next =
                std::net::Ipv4Addr::from(0xc0a8_0000 + u32::try_from(step).expect("a step number"));
            Self::message(&[
                Self::record(
                    &Self::owner(host),
                    dns_proto::Class::NONE,
                    dns_proto::RData::A(Self::address(host)),
                ),
                Self::record(
                    &Self::owner(host),
                    dns_proto::Class::IN,
                    dns_proto::RData::A(next),
                ),
            ])
        }

        /// An add of a record that a host holds, which changes nothing.
        fn unchanged() -> Update<'static> {
            let host = Self::HOSTS / 2;
            Self::message(&[Self::record(
                &Self::owner(host),
                dns_proto::Class::IN,
                dns_proto::RData::A(Self::address(host)),
            )])
        }

        fn command(name: &str, update: Update<'static>) -> Command {
            Command {
                id: id(name),
                origin: ChangeOrigin::DynamicUpdate {
                    zone: "zone0".into(),
                },
                revision: None,
                payload: Payload::ZoneUpdate {
                    zone: Self::id(),
                    update,
                    sender: sender(),
                    transport: Transport::Tcp,
                },
            }
        }

        /// The time of the next command.
        fn tick(&mut self) -> i64 {
            self.clock += 1;
            self.clock
        }

        /// Send `update` as command `name`, which applies, and give the time it took. The
        /// command is built before the clock starts.
        fn apply(&mut self, name: &str, update: Update<'static>) -> std::time::Duration {
            let command = Self::command(name, update);
            let now = self.tick();
            let (took, done) = timed(|| self.manager.submit_update(command, now));
            assert_eq!(done.expect("an update"), UpdateDone::Applied);
            took
        }

        /// Hold that the journal of `zone0` has `total` transactions, and `after_base` of them after
        /// the base that the live revision records for it, so a phase runs on the journal that its
        /// label names.
        fn journal_holds(&self, total: usize, after_base: usize) {
            let zones = self.manager.roots.state.path.join(crate::zones::DIR);
            let (_, reading) = Journal::open(&zones, &Self::id()).expect("the journal of zone0");
            let record = self
                .manager
                .recorded_generation(self.live.revision())
                .expect("the record of the live revision")
                .expect("a record of the live revision");
            let base = record
                .journals
                .iter()
                .find(|marks| marks.zone == "zone0")
                .map_or(0, |marks| marks.base.sequence);
            let after = reading
                .transactions
                .iter()
                .filter(|(transaction, _)| transaction.sequence > base)
                .count();
            assert_eq!(
                (reading.transactions.len(), after),
                (total, after_base),
                "the journal of zone0: its transactions, and those after the base {base}"
            );
        }
    }

    /// Print the median and the most of `times`, under `label`.
    fn report(label: &str, mut times: Vec<std::time::Duration>) {
        times.sort_unstable();
        let middle = times[times.len() / 2];
        let most = times[times.len() - 1];
        println!(
            "{label}: median {middle:?}, most {most:?}, {} runs",
            times.len()
        );
    }

    /// Run `step`, and give how long it took and what it gave. The clock stops before the caller
    /// looks at the output or drops it, so neither counts.
    fn timed<T>(step: impl FnOnce() -> T) -> (std::time::Duration, T) {
        let started = std::time::Instant::now();
        let output = step();
        (started.elapsed(), output)
    }

    /// How long step 3 of an update takes on a set of one million records, phase by phase, and
    /// what a whole update costs beside it, for `docs/99-reference/benchmarks.md`. Ignored, because
    /// it builds ten zones of 100,000 records ([`Million`]):
    /// `cargo test --release -p config --lib -- --ignored --nocapture measure_step_three`.
    ///
    /// The update of `zone0` that changes it gives one host a new address, so the zone keeps its
    /// size. The update that changes nothing adds a record that the zone holds. The phases of step 3
    /// are timed one by one: `bound`, which decodes the record of the live revision and opens the
    /// journal with its three syncs of directories and its read; `Zone::update`;
    /// `Zones::with_zone`; and `cross_file::check`. The whole `submit_update` is timed for an
    /// update that changes nothing, which ends at its decision, and for one that changes the zone,
    /// which also appends, syncs, publishes and records. `bound` reads the whole journal, so
    /// `bound` and the update that changes nothing are timed with the journal at one transaction
    /// and again at `GROWN`, each checked before it runs.
    ///
    /// Each timed part holds the step alone. Its input is built before the clock starts, and its
    /// output is dropped after the clock stops. A whole call still drops what it builds or
    /// replaces inside its time, as the server does: the zone that `Zone::update` built where
    /// nothing changes, what `bound` gave, and the zones that a publish replaces. Every phase runs again and again on the files
    /// that the one before read, so the page cache holds them: the numbers are warm.
    #[test]
    #[ignore]
    fn measure_step_three() {
        /// How many times each phase runs.
        const RUNS: usize = 20;
        /// The transactions in the journal for the second reading of `bound`.
        const GROWN: usize = 100;

        let started = std::time::Instant::now();
        let mut million = Million::new();
        let id0 = Million::id();

        // `bound` and the update that changes nothing, with the journal at `transactions`.
        let journal_phases = |million: &mut Million, transactions: usize| {
            million.journal_holds(transactions, transactions);
            let revision = million.live.revision();
            let bound: Vec<_> = (0..RUNS)
                .map(|_| {
                    let (took, bound) = timed(|| million.manager.bound(&id0, revision));
                    drop(bound.expect("the bound of zone0"));
                    took
                })
                .collect();
            report(&format!("bound, journal of {transactions}"), bound);
            let nothing: Vec<_> = (0..RUNS)
                .map(|run| {
                    let name = format!("nothing-{transactions}-{run}");
                    let command = Million::command(&name, Million::unchanged());
                    let now = million.tick();
                    let (took, done) = timed(|| million.manager.submit_update(command, now));
                    assert_eq!(done.expect("an update"), UpdateDone::Unchanged);
                    took
                })
                .collect();
            report(
                &format!("submit_update that changes nothing, journal of {transactions}"),
                nothing,
            );
        };
        journal_phases(&mut million, 1);

        // The phases of step 3 that read no journal, on the zone and the set served now.
        let published = million.live.snapshot();
        let before = published
            .zones
            .iter()
            .find(|zone| zone.origin() == Origin::Operator && zone.id() == &id0)
            .expect("zone0");
        assert_eq!(before.holds().count(), zone::MAX_RECORDS, "zone0");
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_979_200);
        let change = Million::moved(1, 1);
        let mut kept = None;
        let updates: Vec<_> = (0..RUNS)
            .map(|_| {
                let (took, applied) =
                    timed(|| before.update(&change, zone::SerialScheme::default(), at));
                let applied = applied.expect("the update applies");
                // The first zone stays for the phases below, and every other one goes here.
                if kept.is_none() {
                    kept = Some(applied);
                }
                took
            })
            .collect();
        report("Zone::update", updates);
        let after = kept.expect("an applied update").zone;
        assert_eq!(after.holds().count(), zone::MAX_RECORDS, "zone0 after");
        let zones = &published.zones;
        let mut kept = None;
        let sets: Vec<_> = (0..RUNS)
            .map(|_| {
                let zone = after.clone();
                let (took, with) = timed(move || zones.with_zone(zone));
                let with = with.expect("the set");
                if kept.is_none() {
                    kept = Some(with);
                }
                took
            })
            .collect();
        report("Zones::with_zone", sets);
        let with = kept.expect("a set");
        let checks: Vec<_> = (0..RUNS)
            .map(|_| {
                let (took, checked) = timed(|| {
                    crate::cross_file::check(
                        &million.manager.roots.config.path,
                        &published.blocking,
                        &published.clients,
                        &published.server,
                        &with,
                        &published.stubs,
                    )
                });
                checked.expect("the set passes");
                took
            })
            .collect();
        report("cross_file::check", checks);
        drop(with);
        drop(published);

        // Whole updates that change the zone, until the journal holds `GROWN` transactions.
        let changes: Vec<_> = (1..GROWN)
            .map(|step| million.apply(&format!("move-{step}"), Million::moved(step, step)))
            .collect();
        report("submit_update that changes the zone", changes);
        journal_phases(&mut million, GROWN);
        println!("the whole measurement took {:?}", started.elapsed());
    }

    /// How long a checkpoint through `ConfigManager::checkpoint` takes on the zones of
    /// [`Million`], for `docs/99-reference/benchmarks.md`. A checkpoint holds the lock of the
    /// applier while it writes the zone and makes a revision of the whole set, so an update waits
    /// behind it as long as it runs. Ignored, for the reason of [`Million`]:
    /// `cargo test --release -p config --lib -- --ignored --nocapture measure_a_checkpoint`.
    ///
    /// The first checkpoint takes a journal of `GROWN` transactions. Each of the next `CHECKPOINTS`
    /// takes the one update before it. Then the first update after them, which binds the zone to
    /// the revision of the checkpoint. The journal is checked before each checkpoint.
    #[test]
    #[ignore]
    fn measure_a_checkpoint() {
        /// The transactions in the journal for the first checkpoint.
        const GROWN: usize = 100;
        /// How many checkpoints come after the first, each after one update.
        const CHECKPOINTS: usize = 3;

        let started = std::time::Instant::now();
        let mut million = Million::new();
        let id0 = Million::id();
        for step in 1..GROWN {
            million.apply(&format!("move-{step}"), Million::moved(step, step));
        }
        let checkpoint = |million: &mut Million| {
            let now = million.tick();
            let (took, done) = timed(|| million.manager.checkpoint(&id0, now));
            let done = done.expect("the checkpoint");
            assert!(
                matches!(done, super::super::Checkpointed::Made(_)),
                "{done:?}"
            );
            took
        };
        million.journal_holds(GROWN, GROWN);
        let first = checkpoint(&mut million);
        report(
            &format!("checkpoint of zone0, journal of {GROWN}"),
            vec![first],
        );
        let next: Vec<_> = (1..=CHECKPOINTS)
            .map(|run| {
                million.apply(&format!("before-{run}"), Million::moved(GROWN + run, run));
                million.journal_holds(GROWN + run, 1);
                checkpoint(&mut million)
            })
            .collect();
        report("checkpoint of zone0, after one update", next);
        let after = million.apply(
            "after",
            Million::moved(GROWN + CHECKPOINTS + 1, CHECKPOINTS + 1),
        );
        report("submit_update after a checkpoint", vec![after]);
        println!("the whole measurement took {:?}", started.elapsed());
    }
}
