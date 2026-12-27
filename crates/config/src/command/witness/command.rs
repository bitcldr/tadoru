//! The commands of `tadoru zone witness` with the server stopped: `list`, `accept`, `raise` and
//! `reset`.
//!
//! The command line holds the lock of the state root, so no server runs. `list` reads the store
//! and writes nothing ([`witness_list`]). `accept`, `raise` and `reset` need the mark
//! `witness_since`, and open the store as a start does ([`ConfigManager::open_for_command`]): a
//! lost store is made again with the mark of a lost history, and the audit rows that the last run
//! left at `received` settle first. Each of them then writes its rows through the three steps of
//! the audit. This process never holds the witness of a start, so every other command of the
//! command line stays judged by the next start alone.

use dns_proto::Serial;
use state::{
    AppliedState, AuditState, ControlStore, IntendedRow, QuarantineRow, SerialWitness,
    SettledCommand, WitnessCommandKind, WitnessFile, WitnessFound, WitnessLook, WitnessRows,
    WitnessWrite,
};
use tadoru_core::UnixSeconds;

use super::super::ConfigManager;
use super::way_out::{
    EXPIRE_TO_GIVE, PrintedCommand, RAISE_BEFORE_A_MOVE, StoppedAt, needs_max_expire, open_change,
};
use super::{WitnessStartError, hooks};
use crate::command::WitnessHandle;
use crate::command::signing::guard::{Candidate, Protected, has_signed};
use crate::command::zone_files::thaw::{ONCE_APPENDED, ThawWaits};

pub(in crate::command) mod secondaries;

pub(in crate::command) use secondaries::each_meta;
use secondaries::secondaries_in_generation;
use secondaries::{AtHead, SecondaryAtHead, raise_way};

/// What `list` finds, beside the mark `witness_since`.
#[derive(Debug)]
pub enum WitnessListing {
    /// No start of this build made the witness: no mark, and no store.
    NotMade,
    /// The first start of the witness did not finish: no mark, and a store. The next start ends
    /// it, and keeps each row.
    FirstStartUnfinished,
    /// A part of an older build, which the next start or command brings to this build.
    Older { version: u32 },
    /// The witness is lost: the mark, and no part, a part that does not read, or a side file of a
    /// state file that is gone. Only the next start makes it again, with the mark of a lost
    /// history.
    Lost { cause: String },
    /// The store, with its store row and every row, and the copy of each secondary of the running
    /// revision whose apex has a row, or why the running revision did not read.
    Read {
        file: WitnessFile,
        rows: WitnessRows,
        copies: Result<Vec<ListedCopy>, String>,
        /// Whether the history is lost and this server has a signed zone.
        signed: bool,
    },
    /// No mark, and a file that does not read or the log of a store with no file. A store existed,
    /// and its mark is gone too. The commands refuse it, so that none of them gives up a history
    /// whose mark alone was lost: start the server first, which reads it as a loss.
    UnmarkedLoss { cause: String },
}

/// The copy of a secondary zone whose apex has a row, as `list` reads it: by the rules of a copy,
/// with no ZONEMD verification, and with nothing moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedCopy {
    /// The apex in lowercased wire form, as the row holds it.
    pub apex: Vec<u8>,
    /// The secondary zone that holds the apex in the running revision.
    pub zone: zone::ZoneId,
    /// The serial of its copy, or why it has none, as words that follow "secondary zone <id>".
    pub copy: Result<Serial, String>,
}

/// Why a command of the witness refused or failed, with its way out.
#[derive(Debug, thiserror::Error)]
pub enum WitnessCommandError {
    /// No start of this build made the witness, so it holds no row.
    #[error(
        "the serial witness does not exist yet: no start of the server made it, so there is no \
         row to {0}"
    )]
    NotMade(&'static str),
    /// No mark, and a store that does not read: the mark and the store are both gone or damaged. A
    /// command does not make a new history then.
    #[error(
        "the mark that the serial witness exists is gone, and the serial witness of state.sqlite \
         does not read, so nothing says whether a history stands. Start the server first, which reads it as a lost \
         witness and makes it again, then stop it and run this again"
    )]
    Unmarked,
    /// The mark stands, and the witness is lost: no part, side files with no state file, or a part
    /// that does not read. Only a start makes it again, with the mark of a lost history.
    #[error(
        "the serial witness is lost: {0}. Start the server once, which makes it again with the \
         mark of a lost history, then stop it and run this again"
    )]
    Lost(String),
    /// A server holds the state root, and `list` reads the store with the server stopped, so that
    /// nothing changes the file while it reads.
    #[error(
        "{0}\nthis needs the state root to itself. Stop the server, run this again, and start it \
         afterwards"
    )]
    Held(state::StoreError),
    /// The state root has no lock file, so `list` cannot hold it: no server ran on it yet, or one
    /// is starting now.
    #[error(
        "the state root has no lock file, so no server ran on it yet, or one is starting now. \
         Start the server once, then stop it and run this again"
    )]
    NoLock,
    /// The first start of the witness did not finish, so its rows are not all written.
    #[error(
        "the first start of the serial witness did not finish, so not every row is written. Start \
         the server, which finishes it, then stop it and run this again"
    )]
    FirstStartUnfinished,
    /// The open of the witness, its remake after a loss, the settle or the prune failed.
    #[error(transparent)]
    Open(#[from] WitnessStartError),
    /// The ledger or the store could not be read.
    #[error("{0}")]
    Store(#[from] state::StoreError),
    /// The command refused before its audit row, and wrote nothing of its own.
    #[error("{0}")]
    Refused(String),
    /// Step 2 of the audit reported a failure. The command settled its audit row at once, by the
    /// entry that the store holds, so `settled` says whether the rows landed.
    #[error("{}", step_two_text(.error, .settled.as_ref(), .copy.as_deref()))]
    StepTwo {
        error: state::StoreError,
        /// How the audit row settled, or `None` where that settle failed too.
        settled: Option<AuditState>,
        /// The delete of the copy of the secondary at the apex of a reset, which follows a row
        /// that landed, or which waits while nothing proves that it landed. `None` for any other
        /// command. Boxed, so the error stays small.
        copy: Option<Box<CopyCleanup>>,
    },
}

/// The words of a failed step 2, by how its audit row settled.
fn step_two_text(
    error: &state::StoreError,
    settled: Option<&AuditState>,
    copy: Option<&CopyCleanup>,
) -> String {
    let text = match settled {
        Some(AuditState::Applied) => format!(
            "the write of the serial witness reported a failure, and its rows landed all the same: \
             {error}. The command is done"
        ),
        Some(AuditState::Failed) => format!(
            "the write of the serial witness failed, and no row changed: {error}. Run the command \
             again"
        ),
        Some(AuditState::Unknown | AuditState::Received) | None => format!(
            "the write of the serial witness failed, and nothing proves yet whether its rows \
             landed: {error}. The next start or command settles it. Read the rows with `tadoru \
             zone witness list` before you run it again"
        ),
    };
    match copy {
        Some(copy) => format!("{text}\n{}", copy.line()),
        None => text,
    }
}

/// The delete of the copy of a secondary whose row a reset forgot, so that the next start reads no
/// old copy, writes no row at its serial, and takes the copy that its primary serves now.
#[derive(Debug)]
pub struct CopyCleanup {
    /// The secondary zone that holds the apex.
    pub zone: zone::ZoneId,
    /// The apex, as a name.
    pub apex: String,
    /// What came of the delete.
    pub deleted: CopyDeleted,
    /// Whether the store holds the mark of a lost history, so that the next copy waits for a raise.
    pub lost: bool,
    /// How to read the serial of the first primary of the secondary, for the words of a raise.
    pub primary: secondaries::PrimaryRead,
}

/// What came of the delete of the copy of a secondary after a reset.
#[derive(Debug)]
pub enum CopyDeleted {
    /// `secondary.zone` and `secondary.checked` are gone; `true` where one of them stood.
    Gone(bool),
    /// The delete failed. The row is gone all the same, and a reset again deletes the copy.
    Failed(String),
    /// Nothing proves yet that the row is gone, so the copy stays. A reset again settles the
    /// command first, and then deletes the copy.
    Owed,
}

impl CopyCleanup {
    /// The line of the delete, with the way out where it is owed or failed, and the raise that a
    /// lost history needs before the next copy loads.
    pub fn line(&self) -> String {
        let (zone, apex) = (&self.zone, &self.apex);
        let reset = PrintedCommand::Reset { apex };
        let mut line = match &self.deleted {
            CopyDeleted::Gone(true) => format!(
                "the copy of secondary zone {zone} on the disk is deleted, so the next start serves \
                 no copy of {apex}, and the zone transfers again from its primaries. Its next copy \
                 starts a new history at the serial of its primary"
            ),
            CopyDeleted::Gone(false) => format!(
                "secondary zone {zone} holds no copy on the disk, so the zone transfers again from \
                 its primaries after the start. Its next copy starts a new history at the serial of \
                 its primary"
            ),
            CopyDeleted::Failed(why) => format!(
                "the copy of secondary zone {zone} on the disk could not be deleted: {why}. Run \
                 `{reset}` again before you start the server, which \
                 deletes it: else the next start serves the old copy and its serial again"
            ),
            CopyDeleted::Owed => format!(
                "the copy of secondary zone {zone} on the disk is not deleted yet, since nothing \
                 proves that the row is gone. Run `{reset}` again before \
                 you start the server: it settles the command first, and then deletes the copy"
            ),
        };
        if self.lost {
            line.push_str(&format!(
                ". The serial witness was lost, so a copy of {apex} loads only once a row stands. {}",
                secondaries::raise_way(apex, &self.primary)
            ));
        }
        line
    }
}

/// What an audited command wrote, for its output.
#[derive(Debug)]
pub struct WitnessCommandDone {
    /// What the open found: `Marked`, or `Lost` or `Damaged` where it made the store again.
    pub found: WitnessFound,
    /// Each audit row that the last run left, settled before the command.
    pub settled: Vec<SettledCommand>,
    /// The id of the command, which the audit row holds. `None` for a reset that found no row and
    /// only deleted the copy of a secondary, which writes no row and so no audit row.
    pub command: Option<[u8; 16]>,
    /// Which command it was.
    pub kind: WitnessCommandKind,
    /// Each apex with its row before and after, and its quarantine row, as the audit row holds it.
    pub rows: Vec<IntendedRow>,
    /// The quarantine row of each apex of `rows` after the command, for the end of its
    /// whole-zone time.
    pub quarantine: Vec<QuarantineRow>,
    /// The settle of step 3 that failed, where it did. The rows landed all the same, and the next
    /// start or command settles the audit row.
    pub unsettled: Option<state::StoreError>,
    /// The read of the quarantine rows after step 3 that failed, where it did. The rows landed all
    /// the same, and `quarantine` is empty: `tadoru zone witness list` shows them.
    pub unread: Option<state::StoreError>,
    /// The delete of the copy of the secondary at the apex of a reset, where a secondary holds it.
    pub copy: Option<CopyCleanup>,
}

/// Where a test stops an audited command. A stop at a crash point returns a refusal that names it,
/// and nothing of the command runs past it, as a crash there leaves the two stores. The other stops
/// make a step fail. A test of the binary reaches each of them through
/// `stop_next_witness_command_for_tests`, of the module `hooks`. A build without the hooks names
/// each point and stops at none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessCommandStop {
    /// A crash after the open and the settle, before step 1.
    BeforeStepOne,
    /// A crash after step 1, before step 2: the audit row at `received`, and no entry.
    AfterStepOne,
    /// A crash after step 2, before step 3: the audit row at `received`, and the entry `open`.
    AfterStepTwo,
    /// A crash inside step 3, after the settle of the audit row and before the settle of its
    /// entry: the audit row `applied`, and the entry `open`.
    AfterStepThreeInTheLedger,
    /// Step 2 fails before its commit.
    StepTwoFails,
    /// Step 2 commits, and then reports a failure.
    StepTwoFailsAfterCommit,
    /// The read of the quarantine rows after step 3 fails.
    ReadFailsAfterStepThree,
    /// A crash after the row of a reset landed, before the delete of the copy of its secondary.
    BeforeCopyCleanup,
    /// The delete of the copy of the secondary of a reset fails.
    CopyCleanupFails,
    /// Step 2 commits and then reports a failure, and the settle after it fails too, so nothing
    /// proves whether the rows landed.
    StepTwoAndItsSettleFail,
}

/// A zone of the running revision as the next start serves it, read with the server stopped.
#[derive(Debug)]
pub(in crate::command) struct ZoneAtHead {
    /// The zone at its head: its files with its journal replayed, or its files, or the copy of a
    /// secondary or of the local root.
    pub zone: AtHead,
    /// The freeze of the zone as `accept` and `raise` hold it to the bound from H.
    pub head: state::FreezeHead,
    /// Why the reading stops the zone for its journal, where it does.
    pub stopped: Option<String>,
    /// E, the expire of the copy of a secondary, as its load and the start count it: the largest
    /// EXPIRE that its secondaries can hold where the command states none. `None` for a zone of
    /// files, which states the EXPIRE of its SOA.
    pub expire: Option<u32>,
    /// Whether the zone is the copy of a secondary, whose serial is its primary's and never moves.
    pub copied: bool,
}

impl ZoneAtHead {
    /// The zone as the guard of the signed names judges it.
    fn candidate(&self) -> Candidate<'_> {
        match &self.zone {
            AtHead::Zone(zone) if !self.copied => Candidate::Zone(zone),
            AtHead::Zone(_) | AtHead::Root(_) => Candidate::Copy,
        }
    }
}

/// What `accept` did: the rows that it wrote, and each zone that it left out with its reason and
/// its way out.
#[derive(Debug)]
pub struct WitnessAccepted {
    /// What the open found: `Marked`, or `Lost` or `Damaged` where it made the store again.
    pub found: WitnessFound,
    /// Each audit row that the last run left, settled before the command.
    pub settled: Vec<SettledCommand>,
    /// The audited command of the zones that it wrote, or `None` where none was left to write.
    pub written: Option<WitnessCommandDone>,
    /// Each zone that a fenced row or a lost history stops and that `accept` did not write, with
    /// why.
    pub left_out: Vec<(zone::ZoneId, String)>,
}

/// The freeze of a zone for the bound from H: frozen at H by its journal, in doubt with H the
/// serial at the head of its journal, or in doubt with a head that does not read.
fn freeze_head(
    zone: &zone::Zone,
    frozen: Option<Serial>,
    doubted: bool,
    stopped: bool,
) -> state::FreezeHead {
    match (frozen, doubted, stopped) {
        (Some(head), _, _) => state::FreezeHead::FrozenAt(head),
        (None, true, true) => state::FreezeHead::Unknown,
        (None, true, false) => state::FreezeHead::FrozenAt(zone.soa().serial),
        (None, false, _) => state::FreezeHead::NotFrozen,
    }
}

/// The lowercased wire form of the apex `text`, or the refusal of a text that is no name.
fn apex_of_text(text: &str) -> Result<(Vec<u8>, dns_proto::Name<'static>), WitnessCommandError> {
    let name = dns_proto::Name::from_text(text)
        .ok_or_else(|| WitnessCommandError::Refused(format!("{text} is not a name of a zone")))?;
    Ok((name.wire().to_ascii_lowercase(), name))
}

/// `list`: what the store of `roots` holds, read with nothing written. The caller holds the lock of
/// the state root.
///
/// # Errors
///
/// A ledger that cannot be read, and a store that cannot be read for a cause that is no damage,
/// such as its permissions or a schema of a newer build.
pub fn witness_list(roots: &crate::Roots) -> Result<WitnessListing, WitnessCommandError> {
    let state_root = &roots.state.path;
    // The lock of the state root, as the commands that need the server stopped take it, and
    // with no file made: a read of the stores is only sound where no writer runs beside it.
    // A test build tries again for a moment, because a child that another test forks holds the
    // lock until it runs its program. The binding holds the lock to the end of the function, past
    // the last read of the stores and of the running revision (`hooks::listed`).
    let taken =
        hooks::take_existing(state_root).unwrap_or_else(|| state::Owner::take_existing(state_root));
    let _lock = match taken {
        Ok(lock) => Some(lock),
        Err(error @ state::StoreError::Owned { .. }) => {
            return Err(WitnessCommandError::Held(error));
        }
        // No lock file: no server ran on this state root yet, or one is starting now, or its file
        // was unlinked under a server that runs. None of them is safe to read.
        Err(_) if state::owner::never_taken(state_root) => {
            return Err(WitnessCommandError::NoLock);
        }
        Err(error) => return Err(error.into()),
    };
    let marked = match ControlStore::open_read_only(state_root) {
        Ok(control) => control.witness_since()?.is_some(),
        // No state file: nothing says that the witness exists, and the next start decides it. A
        // state file that stands and gives no ledger, such as one with a log that only a writer
        // recovers, refuses.
        Err(_) if !state_root.join(state::STATE_FILE).exists() => false,
        Err(error) => return Err(error.into()),
    };
    let look = SerialWitness::look(state_root)?;
    let path = state_root.join(state::STATE_FILE);
    let listing = match (marked, look) {
        (false, WitnessLook::Absent) => WitnessListing::NotMade,
        (false, WitnessLook::Store { .. } | WitnessLook::Older { .. }) => {
            WitnessListing::FirstStartUnfinished
        }
        (false, WitnessLook::Orphans) => WitnessListing::UnmarkedLoss {
            cause: format!(
                "{} is gone, and a side file of it stands beside its name",
                path.display()
            ),
        },
        (false, WitnessLook::Damaged { problem }) => WitnessListing::UnmarkedLoss {
            cause: format!(
                "the serial witness of {} does not read: {problem}",
                path.display()
            ),
        },
        (true, WitnessLook::Orphans) => WitnessListing::Lost {
            cause: format!(
                "{} is gone, and a side file of it stands beside its name",
                path.display()
            ),
        },
        (true, WitnessLook::Absent) => WitnessListing::Lost {
            cause: format!("{} holds no serial witness", path.display()),
        },
        (true, WitnessLook::Damaged { problem }) => WitnessListing::Lost {
            cause: format!(
                "the serial witness of {} does not read: {problem}",
                path.display()
            ),
        },
        (true, WitnessLook::Older { version }) => WitnessListing::Older { version },
        (true, WitnessLook::Store { file, rows }) => {
            let copies = listed_copies(state_root, &rows);
            let signed = file.history_lost.is_some() && {
                let generations = crate::generation::Generations::new(state_root);
                let running = generations.current().ok().flatten();
                let running = running.map(|revision| generations.directory(revision));
                has_signed(&rows.signing, running.as_deref())
            };
            WitnessListing::Read {
                file,
                rows,
                copies,
                signed,
            }
        }
    };
    hooks::listed(state_root);
    Ok(listing)
}

/// The copy of each secondary of the running revision of `state_root` whose apex has a row of
/// `rows`, in the order of the rows, or why the running revision did not read. It reads the pointer
/// of the generations and the `zone.toml` of each zone of the running one, and opens no database.
fn listed_copies(
    state_root: &std::path::Path,
    rows: &WitnessRows,
) -> Result<Vec<ListedCopy>, String> {
    let generations = crate::generation::Generations::new(state_root);
    let Some(revision) = generations
        .current()
        .map_err(|error| format!("the running revision does not read: {error}"))?
    else {
        return Ok(Vec::new());
    };
    let secondaries = secondaries_in_generation(&generations.directory(revision))
        .ok_or_else(|| format!("the directory of revision {revision} does not read"))?;
    let mut copies = Vec::new();
    for row in &rows.rows {
        let Some((zone, apex, signer)) = secondaries
            .iter()
            .find(|(_, apex, _)| apex.wire().eq_ignore_ascii_case(&row.apex))
        else {
            continue;
        };
        let read = match apex.is_root() {
            true => zone_store::secondary_copies::read_root_at_start(state_root, zone)
                .map(|stored| stored.map(|stored| stored.copy().serial())),
            false => zone_store::secondary_copies::read_at_start(state_root, zone, apex, *signer)
                .map(|stored| stored.map(|stored| stored.copy().zone().soa().serial)),
        };
        let copy = match read {
            Ok(Some(serial)) => Ok(serial),
            Ok(None) => Err(String::from("holds no copy on the disk")),
            Err(unread) => Err(format!("holds a copy that does not read: {unread}")),
        };
        copies.push(ListedCopy {
            apex: row.apex.clone(),
            zone: zone.clone(),
            copy,
        });
    }
    Ok(copies)
}

/// The witness that a command opened, with what the open did.
#[derive(Debug)]
pub struct OpenedWitness {
    pub store: SerialWitness,
    /// What the open found: `Marked`, or `Lost` or `Damaged` where it made the store again.
    pub found: WitnessFound,
    /// Each audit row that the last run left, settled before the command.
    pub settled: Vec<SettledCommand>,
}

/// The write of `accept` for the zone `held` over its row `row`, with the writes of the zones before
/// it in `taken`, or why the zone is left out, with its way out.
fn accepted_write(
    held: &ZoneAtHead,
    row: Option<&state::WitnessRow>,
    taken: &[WitnessWrite],
    max_expire: Option<u32>,
    now: i64,
) -> Result<WitnessWrite, String> {
    let zone = &held.zone;
    let (id, apex) = (zone.id(), zone.apex());
    let wire = zone.wire();
    if let Some(reason) = &held.stopped {
        return Err(format!(
            "zone {id} is stopped for its journal: {reason}. Mend its journal, then accept again"
        ));
    }
    if taken
        .iter()
        .any(|write| matches!(write, WitnessWrite::Accept { row, .. } if row.apex == wire))
    {
        return Err(format!(
            "another zone of this accept serves {apex}, which the serial witness keys one row by"
        ));
    }
    let shown = apex.to_string();
    let reset = PrintedCommand::Reset { apex: &shown };
    let frozen = match held.head {
        state::FreezeHead::Unknown => return Err(unknown_head(id.as_str()).to_string()),
        state::FreezeHead::FrozenAt(head) => Some(head),
        state::FreezeHead::NotFrozen => None,
    };
    let serial = zone.serial();
    let digest = zone.digest();
    if let Some(row) = row
        && held.copied
    {
        copy_checks(held, row)?;
    }
    if let Some(row) = row {
        let other_records = row.digest != Some(digest.octets())
            || row.digest_version != zone::ContentDigest::VERSION;
        if serial == row.serial && other_records {
            return Err(format!(
                "zone {id} serves serial {serial} with other records than {apex} served at \
                 {serial}, so one serial would name two contents. Run `{}` to a serial ahead of \
                 {serial}, or `{reset}`",
                PrintedCommand::raise(&shown)
            ));
        }
        if serial != row.serial && !serial.is_ahead_of(row.serial) {
            let way = way_past(id, &shown, (row.first, row.serial), frozen);
            return Err(match frozen {
                Some(head) => format!(
                    "zone {id} is frozen at serial {head}, and {apex} served serial {}, ahead of \
                     it. {way}",
                    row.serial
                ),
                None => format!(
                    "zone {id} serves serial {serial}, and {apex} served serial {}. {way}",
                    row.serial
                ),
            });
        }
        if !zone::is_inside_bound(serial, row.first) {
            return Err(format!(
                "zone {id} serves serial {serial}, at or past 2^31 from the first serial {} of \
                 {apex}. Run `{reset}`",
                row.first
            ));
        }
    }
    Ok(WitnessWrite::Accept {
        row: state::WitnessRow {
            apex: wire,
            first: row.map_or(serial, |row| row.first),
            serial,
            digest: Some(digest.octets()),
            digest_version: zone::ContentDigest::VERSION,
            state: state::WitnessState::Served,
            zone_id: Some(id.to_string()),
            served_at: UnixSeconds::new(now),
            max_expire: None,
            spent_at: None,
        },
        head: held.head,
        stated_expire: Some(max_expire.unwrap_or(held.expire.unwrap_or(zone.soa_expire()))),
    })
}

/// The checks of `accept` for the copy of a secondary `held` over its row `row`, in the words of
/// a secondary: its serial is its primary's, so no start moves it past the row, and the way out is
/// a move of the serial of the primary, or a reset that deletes the row and the copy.
fn copy_checks(held: &ZoneAtHead, row: &state::WitnessRow) -> Result<(), String> {
    let zone = &held.zone;
    let (id, apex) = (zone.id(), zone.apex());
    let serial = zone.serial();
    let shown = apex.to_string();
    let command = PrintedCommand::Reset { apex: &shown };
    let reset = format!(
        "run `{command}`, which deletes the row and the copy, and start the \
         server: the zone transfers again and starts a new history at the serial of its primary"
    );
    let digest = zone.digest();
    let other_records =
        row.digest != Some(digest.octets()) || row.digest_version != zone::ContentDigest::VERSION;
    if serial == row.serial && other_records {
        return Err(format!(
            "the copy of secondary zone {id} holds serial {serial} with other records than {apex} \
             served at {serial}, so one serial would name two contents: its primary changed the \
             zone and kept its serial. Move the serial of the primary ahead of {serial}, or {reset}"
        ));
    }
    if serial != row.serial && !serial.is_ahead_of(row.serial) {
        return Err(format!(
            "the copy of secondary zone {id} holds serial {serial}, and {apex} served serial {}, \
             ahead of it: its primary went back. Move the serial of the primary past {}, or {reset}",
            row.serial, row.serial
        ));
    }
    if !zone::is_inside_bound(serial, row.first) {
        return Err(format!(
            "the copy of secondary zone {id} holds serial {serial}, at or past 2^31 from the first \
             serial {} of {apex}. Run `{command}`, which deletes the row and \
             the copy, and start the server: the zone transfers again",
            row.first
        ));
    }
    Ok(())
}

/// The first and the last serial that a `raise` past the row of F `first` and W `witness` can take,
/// for a zone frozen at `head` where it is: ahead of W, with room for one more serial inside the
/// bound from F, and one thaw frame from H. Each rule is an arc of the circle of serials, and any
/// two of them are shorter together than the circle, so the serials that keep all three are one
/// arc, which can cross the wrap of 2^32 and can begin at H rather than at W plus 1, where W lies
/// behind H. `None` where no serial keeps all three.
pub(in crate::command) fn raise_room(
    first: Serial,
    witness: Serial,
    head: Option<Serial>,
) -> Option<(Serial, Serial)> {
    // Ahead of W: W + 1 to W + 2^31 - 1. Room for one more: F - 1 to F + 2^31 - 2. One frame
    // from H: H to H + 2^31 - 2. Each as its first serial and its count.
    let mut room = (witness.plus(1), (1u32 << 31) - 1);
    for arc in [
        Some((first.minus(1), 1u32 << 31)),
        head.map(|head| (head, (1u32 << 31) - 1)),
    ]
    .into_iter()
    .flatten()
    {
        room = overlap(room, arc)?;
    }
    Some((room.0, room.0.plus(room.1 - 1)))
}

/// The overlap of two arcs of serials, each as its first serial and its count, shorter together
/// than the circle, so the overlap is one arc or none.
fn overlap((a, a_len): (Serial, u32), (b, b_len): (Serial, u32)) -> Option<(Serial, u32)> {
    let from_a = b.distance_from(a);
    if from_a < a_len {
        return Some((b, b_len.min(a_len - from_a)));
    }
    let from_b = a.distance_from(b);
    if from_b < b_len {
        return Some((a, a_len.min(b_len - from_b)));
    }
    None
}

/// The way past the row of F `first` and W `witness` for the zone `id` at `apex`, frozen at `head`
/// where it is, as `accept` and `raise` name it. Where a `raise` past W has room, it names that
/// raise, and then the start, or the start and the thaw. Where none has room, it names the reset
/// first, which lifts a fence and gives the history room, then the thaw with the server stopped or
/// in the server, as `zone::thaw_reaches` says, or the start alone.
fn way_past(
    id: &zone::ZoneId,
    apex: &str,
    (first, witness): (Serial, Serial),
    head: Option<Serial>,
) -> String {
    let reset = format!("`{}`", PrintedCommand::Reset { apex });
    let raise = PrintedCommand::raise(apex);
    let thaw = format!("`tadoru zone thaw {id} --serial-bump`");
    match (raise_room(first, witness, head), head) {
        (Some((lowest, highest)), None) => format!(
            "Run `{raise}` with the serial that its secondaries \
             hold, from {lowest} to {highest}, and start the server: the start moves the zone past \
             it"
        ),
        (Some((lowest, highest)), Some(_)) => format!(
            "Run `{raise}` with the serial that its secondaries \
             hold, from {lowest} to {highest}, start the server, and thaw it with {thaw}"
        ),
        (None, None) => format!(
            "No raise past {witness} has room inside 2^31 from the first serial {first}. Run \
             {reset} to start its history again on purpose, and start the server: the start \
             moves the zone past {witness}"
        ),
        (None, Some(head)) if zone::thaw_reaches(head, witness) => format!(
            "No raise past {witness} has room inside 2^31 from the first serial {first} and one \
             thaw frame from {head}. Run {reset} to start its history again on purpose, start the \
             server, and thaw it with {thaw}"
        ),
        (None, Some(head)) => format!(
            "No raise past {witness} has room inside 2^31 from the first serial {first} and one \
             thaw frame from {head}. Run {reset} to start its history again on purpose, then run \
             {thaw} with the server still stopped, and start the server: the start moves the \
             serial past {witness} in more than one step"
        ),
    }
}

/// The refusal of a write on zone `id` whose freeze state is not certain and whose head does not
/// read. It is about reading H, and names no way out of a thaw.
fn unknown_head(id: &str) -> WitnessCommandError {
    WitnessCommandError::Refused(format!(
        "the freeze state of zone {id} is not certain, and the head of its journal does not read, \
         so nothing says how far its serial can move. Cut or remake its journal with the server \
         stopped, then run this again"
    ))
}

impl WitnessHandle<'_> {
    /// `reset <apex>` at `now` by `actor`: the history of the apex starts again on purpose. With a
    /// zone of the running revision at the apex, turned on or off and of any id, F becomes W. With
    /// none, the row goes, and its quarantine row stays.
    ///
    /// A secondary zone at the apex cannot move its serial past W, so its row goes too, and then its
    /// copy on the disk ([`CopyCleanup`]): else the next start would serve the old copy and write a
    /// row at its serial again. The delete comes once the row is proven gone: after the audited
    /// command, or after a step 2 that failed and whose rows landed all the same. Where nothing
    /// proves it, the copy stays, and a reset again settles the command first. A reset that finds no
    /// row at the apex of a secondary deletes its copy alone, with no audit row: that finishes a
    /// reset whose delete did not, whatever the start did between them. Where it finds no copy
    /// either, and the quarantine row of a reset before stands, it ends with the line of a copy
    /// that is gone: its sync made the deletes of the reset before durable.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::Refused`] for a text that is no name and for an apex with no row, no
    /// copy of a secondary to delete and no reset before, before any audit row. The errors of
    /// `ConfigManager::open_for_command` and of the audit.
    pub fn reset_witness(
        self,
        apex: &str,
        actor: &str,
        now: UnixSeconds,
    ) -> Result<WitnessCommandDone, WitnessCommandError> {
        let (wire, name) = apex_of_text(apex)?;
        self.manager.next_start_decides()?;
        let opened = self.manager.open_for_command("reset", now.value())?;
        let rows = opened.store.read_all()?;
        let protected = Protected::of(&rows.signing);
        if protected.is_changing(&name) {
            return Err(WitnessCommandError::Refused(open_change(&name)));
        }
        let lost = opened.store.file()?.history_lost.is_some();
        let secondary = self.manager.secondary_holding(&wire)?;
        let held = rows.rows.iter().any(|row| row.apex == wire)
            || rows.past_bound.iter().any(|row| row.apex == wire);
        if !held {
            let mut uncopied = None;
            if let Some((zone, primary)) = secondary {
                let copy = self.manager.copy_cleanup(zone, &name, primary, lost);
                uncopied = Some((copy.zone.clone(), copy.primary.clone()));
                // The quarantine row that a reset keeps: a reset again after one whose delete
                // failed finds no copy, and its sync made the deletes durable, so it ends there.
                let reset_before = rows.quarantine.iter().any(|row| row.apex == wire);
                if reset_before || !matches!(copy.deleted, CopyDeleted::Gone(false)) {
                    return Ok(WitnessCommandDone {
                        found: opened.found,
                        settled: opened.settled,
                        command: None,
                        kind: WitnessCommandKind::Reset,
                        rows: Vec::new(),
                        quarantine: rows
                            .quarantine
                            .into_iter()
                            .filter(|row| row.apex == wire)
                            .collect(),
                        unsettled: None,
                        unread: None,
                        copy: Some(copy),
                    });
                }
            }
            let raise = match lost {
                true => format!(
                    ". {}",
                    self.manager
                        .raise_after_loss(&protected, &name, uncopied, now.value())
                ),
                false => String::new(),
            };
            return Err(WitnessCommandError::Refused(format!(
                "the serial witness holds no row of {name}, so there is no history to start \
                 again{raise}"
            )));
        }
        let write = match (&secondary, self.manager.zone_at_apex(&wire)?) {
            (Some(_), _) | (None, false) => WitnessWrite::Forget { apex: wire },
            (None, true) => WitnessWrite::Reset { apex: wire },
        };
        let done = self.manager.audited(
            opened,
            WitnessCommandKind::Reset,
            &[write],
            actor,
            now.value(),
        );
        let Some((zone, primary)) = secondary else {
            return done;
        };
        match done {
            Ok(mut done) => {
                hooks::crash_here(WitnessCommandStop::BeforeCopyCleanup)?;
                done.copy = Some(self.manager.copy_cleanup(zone, &name, primary, lost));
                Ok(done)
            }
            // The rows landed, though step 2 reported a failure: the copy goes as after a step 2
            // that worked.
            Err(WitnessCommandError::StepTwo {
                error,
                settled: Some(AuditState::Applied),
                ..
            }) => Err(WitnessCommandError::StepTwo {
                error,
                settled: Some(AuditState::Applied),
                copy: Some(Box::new(
                    self.manager.copy_cleanup(zone, &name, primary, lost),
                )),
            }),
            // No row changed: the row stands, and a reset again forgets it and deletes the copy.
            Err(
                failed @ WitnessCommandError::StepTwo {
                    settled: Some(AuditState::Failed),
                    ..
                },
            ) => Err(failed),
            // Nothing proves whether the row is gone, so the copy stays until a reset again settles
            // the command.
            Err(WitnessCommandError::StepTwo { error, settled, .. }) => {
                Err(WitnessCommandError::StepTwo {
                    error,
                    settled,
                    copy: Some(Box::new(CopyCleanup {
                        zone,
                        apex: name.to_string(),
                        deleted: CopyDeleted::Owed,
                        lost,
                        primary,
                    })),
                })
            }
            Err(error) => Err(error),
        }
    }
}

impl ConfigManager {
    /// The secondary zone or the local root of the running revision at the apex `wire`, turned on
    /// or off, with its primaries for the words of a raise, or `None` where none holds the apex. The
    /// primaries are empty where the settings of the zone, or the revision with its journals, do
    /// not read.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::Refused`] where the running revision does not read.
    fn secondary_holding(
        &self,
        wire: &[u8],
    ) -> Result<Option<(zone::ZoneId, secondaries::PrimaryRead)>, WitnessCommandError> {
        let refused = |error: String| WitnessCommandError::Refused(error);
        let Some(revision) = self
            .generations
            .current()
            .map_err(|error| refused(error.to_string()))?
        else {
            return Ok(None);
        };
        let unserved = self
            .snapshot_of(revision)
            .map_err(|error| refused(error.to_string()))?;
        // The local root is in no set of zones: its copy is at the root.
        if let Some(root) = unserved
            .local_root
            .as_ref()
            .filter(|_| dns_proto::Name::root().wire().eq_ignore_ascii_case(wire))
        {
            let source = secondaries::PrimaryRead::Plain(root.sources().iter().next().copied());
            return Ok(Some((root.id().clone(), source)));
        }
        let Some(zone) = unserved
            .zones
            .iter()
            .find(|zone| unserved.secondaries.contains(zone.id()) && super::apex_of(zone) == wire)
            .map(|zone| zone.id().clone())
        else {
            return Ok(None);
        };
        // The transport from the validated revision, which needs no read of the heads.
        let settings = self
            .heads_of_revision()
            .ok()
            .flatten()
            .and_then(|(_, snapshot)| self.secondary_of(&snapshot, &zone).ok().flatten());
        let primary = secondaries::PrimaryRead::of(
            unserved.encrypted_secondaries.get(&zone),
            settings.as_ref(),
        );
        Ok(Some((zone, primary)))
    }

    /// The raise of `name` after a loss of the witness that took its row, in whole sentences.
    /// `uncopied` is the secondary at the apex, with no copy.
    fn raise_after_loss(
        &self,
        protected: &Protected,
        name: &dns_proto::Name<'_>,
        uncopied: Option<(zone::ZoneId, secondaries::PrimaryRead)>,
        now: i64,
    ) -> String {
        let wire = name.wire().to_ascii_lowercase();
        // A head that does not read gives no EXPIRE, so the raise then says the largest one.
        let (heads, _) = self.heads_and_copies(Some(&wire), now).unwrap_or_default();
        let held = heads
            .iter()
            .filter(|held| held.zone.wire() == wire)
            .max_by_key(|held| held.zone.witnessed());
        let candidate = held.map_or(Candidate::Nothing, ZoneAtHead::candidate);
        let mut at = StoppedAt::of(protected, name, candidate, None);
        let zone = uncopied.as_ref().map(|(zone, _)| zone);
        if let Some(zone) = zone.or_else(|| held.map(|held| held.zone.id())) {
            at = at.with_wrote(&self.roots.state.path, zone, name);
        }
        if let Some(way) = at.words(name, "The serial witness was lost, so ") {
            return way;
        }
        let apex = name.to_string();
        if let Some((_, primary)) = uncopied {
            return format!(
                "The serial witness was lost, and {name} is served by a secondary zone with no copy \
                 on the disk. {}",
                secondaries::raise_way(&apex, &primary)
            );
        }
        let max_expire = needs_max_expire(candidate);
        let raise = PrintedCommand::Raise {
            apex: &apex,
            serial: None,
            max_expire,
        };
        let expire = match max_expire {
            true => format!(". {EXPIRE_TO_GIVE}"),
            false => String::new(),
        };
        format!(
            "The serial witness was lost, so run `{raise}` with the serial that its secondaries \
             hold{expire}"
        )
    }

    /// Delete `secondary.zone` and `secondary.checked` of the secondary `zone` at `apex`, whose row
    /// a reset forgot, and sync its directory. The caller holds the lock of the state root, so no
    /// server reads or writes the copy.
    fn copy_cleanup(
        &self,
        zone: zone::ZoneId,
        apex: &dns_proto::Name<'_>,
        primary: secondaries::PrimaryRead,
        lost: bool,
    ) -> CopyCleanup {
        let deleted = match hooks::copy_cleanup_fails(WitnessCommandStop::CopyCleanupFails) {
            Some(why) => CopyDeleted::Failed(why),
            None => match zone_store::secondary_copies::remove(&self.roots.state.path, &zone) {
                Ok(removed) => CopyDeleted::Gone(removed),
                Err(error) => CopyDeleted::Failed(error.to_string()),
            },
        };
        CopyCleanup {
            zone,
            apex: apex.to_string(),
            deleted,
            lost,
            primary,
        }
    }
}

impl ConfigManager {
    /// The refusal of a command of the witness while the next start must decide what a zone serves
    /// first: a command of the last run that did not finish, which can stage a zone at an apex, or
    /// a thaw that waits for its append. The command writes nothing then.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::Refused`] with the advice to start the server once, or with what
    /// keeps that start from the append of the thaw, and a ledger or a record of a thaw that does not
    /// read.
    pub(in crate::command) fn next_start_decides(&self) -> Result<(), WitnessCommandError> {
        let next_start = |what: String, advice: &str| {
            WitnessCommandError::Refused(format!(
                "{what}, which the next start decides, so the zones that it serves are not known \
                 yet. Start the server once, then stop it and run this again{advice}"
            ))
        };
        if let Some(command) = self.control.unfinished()?.first() {
            let what = format!(
                "command {} of the last run is {}",
                command.id, command.state
            );
            return Err(next_start(what, &self.settle_advice(&command.id)?));
        }
        let waits = self
            .thaw_waits()
            .map_err(|error| WitnessCommandError::Refused(error.to_string()))?;
        match waits {
            None => Ok(()),
            Some(ThawWaits {
                left: Some(left), ..
            }) => Err(WitnessCommandError::Refused(format!(
                "{left}. {ONCE_APPENDED} and run this again"
            ))),
            Some(ThawWaits { zone, why, .. }) => {
                Err(next_start(format!("{why} of zone {zone}"), ""))
            }
        }
    }
}

impl WitnessHandle<'_> {
    /// `raise <apex> <serial>` at `now` by `actor`, with the largest EXPIRE that a secondary can
    /// hold, `max_expire`, or the EXPIRE of the SOA of the zone at the apex where it is left out. A
    /// new row takes F and W at `serial`. A row that exists keeps F, and takes W at `serial`, with
    /// W plus 1 still inside the bound. On a zone that is frozen or `freeze-uncertain`, `serial`
    /// stays less than 2^31 - 1 ahead of H, unless the zone is signed. `old_serials` is the arc
    /// that `--old-serials` states: every serial that a secondary of the apex can still hold. The
    /// quarantine row takes it in place of its arc, and `None` writes every serial. The server
    /// cannot check it, as it cannot check `max_expire`.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::Refused`] before any audit row, each with its way out: a text that is
    /// no name, a row past the bound, a serial past the bound from H, which names the thaw and no
    /// reset, a serial that is not ahead of W, a serial with no room after it, a head that does
    /// not read, and an apex that no zone serves with no `max_expire`.
    pub fn raise_witness(
        self,
        apex: &str,
        serial: Serial,
        max_expire: Option<u32>,
        old_serials: Option<state::OldSerials>,
        actor: &str,
        now: UnixSeconds,
    ) -> Result<WitnessCommandDone, WitnessCommandError> {
        let (wire, name) = apex_of_text(apex)?;
        self.manager.next_start_decides()?;
        let opened = self.manager.open_for_command("raise", now.value())?;
        let (heads, uncopied) = self.manager.heads_and_copies(Some(&wire), now.value())?;
        let at_apex = heads
            .iter()
            .find(|held| held.zone.witnessed() && held.zone.wire() == wire);
        let rows = opened.store.read_all()?;
        // A key file that does not say its name takes no part, so it blocks no raise.
        let protected = self.manager.protected_after_loss(&rows.signing);
        if protected.is_changing(&name) {
            return Err(WitnessCommandError::Refused(open_change(&name)));
        }
        let shown = name.to_string();
        let reset = PrintedCommand::Reset { apex: &shown };
        if let Some(past) = rows.past_bound.iter().find(|row| row.apex == wire) {
            return Err(WitnessCommandError::Refused(format!(
                "the serial witness holds serial {} for {name}, at or past 2^31 from its first \
                 serial {}. Run `{reset}` first",
                past.serial, past.first
            )));
        }
        // The head is a serial of the source, and the serial of a signed zone does not count from it.
        let head = match at_apex {
            Some(held) if !protected.signs(&name, held.candidate()) => held.head,
            _ => state::FreezeHead::NotFrozen,
        };
        // The secondary with no copy at the apex, which the row names too.
        let uncopied = uncopied.first();
        let id = at_apex
            .map(|held| held.zone.id().to_string())
            .or_else(|| uncopied.map(|secondary| secondary.id.to_string()));
        let zone_word = id.clone().unwrap_or_default();
        // A row that no raise can pass names the reset first, whatever the serial.
        if let Some(row) = rows.rows.iter().find(|row| row.apex == wire) {
            let frozen = match head {
                state::FreezeHead::FrozenAt(frozen) => Some(frozen),
                state::FreezeHead::NotFrozen | state::FreezeHead::Unknown => None,
            };
            if raise_room(row.first, row.serial, frozen).is_none() {
                let way = match at_apex {
                    Some(held) if held.copied => format!(
                        "No raise past {} has room inside 2^31 from the first serial {}. Run \
                         `{reset}`, which deletes the row and the copy of \
                         secondary zone {}, and start the server: the zone transfers again and \
                         starts a new history at the serial of its primary",
                        row.serial,
                        row.first,
                        held.zone.id()
                    ),
                    Some(held) => way_past(held.zone.id(), &shown, (row.first, row.serial), frozen),
                    None => format!(
                        "No raise past {} has room inside 2^31 from the first serial {}. Run \
                         `{reset}` to start its history again on \
                         purpose, then raise again",
                        row.serial, row.first
                    ),
                };
                return Err(WitnessCommandError::Refused(format!(
                    "{name} served serial {}, and no raise can pass it. {way}",
                    row.serial
                )));
            }
        }
        match head {
            state::FreezeHead::FrozenAt(frozen) if !zone::thaws_past(frozen, serial) => {
                return Err(WitnessCommandError::Refused(format!(
                    "zone {zone_word} is frozen at serial {frozen}, and {serial} is too far past it \
                     for a thaw to move past it in one step. Thaw the zone first, then raise. While \
                     it is frozen, the highest serial that raise takes is {}",
                    frozen.plus((1 << 31) - 2)
                )));
            }
            state::FreezeHead::Unknown => return Err(unknown_head(&zone_word)),
            state::FreezeHead::FrozenAt(_) | state::FreezeHead::NotFrozen => {}
        }
        let row = rows.rows.iter().find(|row| row.apex == wire);
        let first = match row {
            Some(row) => {
                if !serial.is_ahead_of(row.serial) {
                    return Err(WitnessCommandError::Refused(format!(
                        "{name} served serial {}, and {serial} is not ahead of it. Raise it to a \
                         serial ahead of {}",
                        row.serial, row.serial
                    )));
                }
                if !zone::is_inside_bound(serial.plus(1), row.first) {
                    return Err(WitnessCommandError::Refused(format!(
                        "{serial} leaves no room past it inside 2^31 from the first serial {} of \
                         {name}. The highest serial that raise takes for {name} is {}",
                        row.first,
                        row.first.plus((1 << 31) - 2)
                    )));
                }
                row.first
            }
            None => serial,
        };
        let stated = match (max_expire, at_apex) {
            (Some(stated), _) => stated,
            (None, Some(held)) => held.expire.unwrap_or(held.zone.soa_expire()),
            // A secondary with no copy that the start serves holds no EXPIRE of its own.
            (None, None) if let Some(secondary) = uncopied => {
                let why = secondary.copy.as_ref().err().map_or("", String::as_str);
                return Err(WitnessCommandError::Refused(format!(
                    "{name} is served by secondary zone {}, which holds no copy yet that a start \
                     serves, so nothing gives the largest EXPIRE that its secondaries can hold: \
                     secondary zone {} {why}. Give it with --max-expire <seconds>",
                    secondary.id, secondary.id
                )));
            }
            (None, None) => {
                return Err(WitnessCommandError::Refused(format!(
                    "no zone of the running revision serves {name}, so nothing gives the largest \
                     EXPIRE that its secondaries can hold. Give it with --max-expire <seconds>"
                )));
            }
        };
        let write = WitnessWrite::Raise {
            row: state::WitnessRow {
                apex: wire,
                first,
                serial,
                digest: None,
                digest_version: zone::ContentDigest::VERSION,
                state: state::WitnessState::Served,
                zone_id: id,
                served_at: now,
                max_expire: None,
                spent_at: None,
            },
            head,
            stated_expire: Some(stated),
            stated_old: old_serials,
        };
        self.manager.audited(
            opened,
            WitnessCommandKind::Raise,
            &[write],
            actor,
            now.value(),
        )
    }
}

impl ConfigManager {
    /// Each zone of the operator of the running revision as the next start serves it, read with the
    /// server stopped and nothing written, as `tadoru zone export` reads one, with its freeze for
    /// the bound from H. The freeze state of a zone in doubt comes from the reading of its journal.
    /// A secondary holds no serial of its own here: [`ConfigManager::heads_and_copies`] reads its
    /// copy.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::Refused`] where the next start decides what a zone serves first: a
    /// command of the last run that did not finish, or a thaw that waits for its append. An
    /// unreadable revision, too.
    pub(in crate::command) fn zones_at_head(&self) -> Result<Vec<ZoneAtHead>, WitnessCommandError> {
        Ok(self
            .heads_of_revision()?
            .map_or_else(Vec::new, |(heads, _)| heads))
    }

    /// [`ConfigManager::zones_at_head`], with the zone of the copy of each secondary of the
    /// revision at the apex `only`, or at every apex where `only` is `None`, read at `now` as the
    /// next start reads it, among the zones. Each secondary with no copy that the start would serve
    /// comes apart, with why.
    ///
    /// # Errors
    ///
    /// As [`ConfigManager::zones_at_head`].
    pub(in crate::command) fn heads_and_copies(
        &self,
        only: Option<&[u8]>,
        now: i64,
    ) -> Result<(Vec<ZoneAtHead>, Vec<SecondaryAtHead>), WitnessCommandError> {
        let Some((mut heads, snapshot)) = self.heads_of_revision()? else {
            return Ok((Vec::new(), Vec::new()));
        };
        let mut uncopied = Vec::new();
        for secondary in self.secondaries_at_head(&snapshot, only, now) {
            match secondary.copy {
                Ok(copy) => heads.push(ZoneAtHead {
                    zone: copy.zone,
                    head: state::FreezeHead::NotFrozen,
                    stopped: None,
                    expire: Some(copy.expire),
                    copied: true,
                }),
                Err(why) => uncopied.push(SecondaryAtHead {
                    copy: Err(why),
                    ..secondary
                }),
            }
        }
        Ok((heads, uncopied))
    }

    /// The zones of [`ConfigManager::zones_at_head`] and the snapshot of the running revision with
    /// its journals replayed, or `None` where no revision runs.
    fn heads_of_revision(
        &self,
    ) -> Result<Option<(Vec<ZoneAtHead>, settings::live::Snapshot)>, WitnessCommandError> {
        let refused =
            |error: super::super::CommandError| WitnessCommandError::Refused(error.to_string());
        self.next_start_decides()?;
        let Some(revision) = self
            .generations
            .current()
            .map_err(|error| WitnessCommandError::Refused(error.to_string()))?
        else {
            return Ok(None);
        };
        self.verified_base(revision).map_err(refused)?;
        let unserved = self.snapshot_of(revision).map_err(refused)?;
        let (snapshot, replayed) = self
            .replay_journals_as(
                unserved,
                crate::command::journal::updates::ReadFor::Generation,
            )
            .map_err(refused)?;
        // A secondary with no copy holds no serial, so `accept` and `raise` find no zone there.
        let heads = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator && zone.held_soa().is_some())
            .map(|zone| {
                let id = zone.id();
                let stopped = replayed
                    .stopped
                    .iter()
                    .find(|(stopped, _)| stopped == id)
                    .map(|(_, reason)| reason.clone());
                let frozen = replayed
                    .frozen
                    .iter()
                    .find(|(frozen, _)| frozen == id)
                    .map(|(_, frozen)| frozen.serial);
                let doubted = replayed.doubts.iter().any(|(doubted, _)| doubted == id);
                ZoneAtHead {
                    head: freeze_head(zone, frozen, doubted, stopped.is_some()),
                    zone: AtHead::Zone(Box::new(zone.clone())),
                    stopped,
                    expire: None,
                    copied: false,
                }
            })
            .collect();
        Ok(Some((heads, snapshot)))
    }
}

impl WitnessHandle<'_> {
    /// `accept` at `now` by `actor`: the row of each zone of the running revision that the witness
    /// stops with `witness-fenced` or `witness-history-lost`, from its serial and its digest now,
    /// with `max_expire` as the largest EXPIRE that a secondary can hold, or the EXPIRE of its SOA.
    /// A zone with a served row is left to the start. On a zone that is frozen or
    /// `freeze-uncertain`, the serial is H. A signed zone is left out with its raise, because its
    /// files hold the serial of the source and not the one that it served. After a loss of the
    /// facts of the signing, a key file says that a name was served signed, before a start holds
    /// it. Where a key file does not say its name, each stopped primary is left out with that
    /// reason. A zone that cannot be written is left out with its reason, and the rest land in one
    /// audited command.
    ///
    /// # Errors
    ///
    /// The errors of `ConfigManager::open_for_command`, of the reading of the zones at their head
    /// and of the audit. A refusal of one zone is no error: it is in [`WitnessAccepted::left_out`].
    pub fn accept_witness(
        self,
        max_expire: Option<u32>,
        actor: &str,
        now: UnixSeconds,
    ) -> Result<WitnessAccepted, WitnessCommandError> {
        self.manager.next_start_decides()?;
        let opened = self.manager.open_for_command("accept", now.value())?;
        let (heads, uncopied) = self.manager.heads_and_copies(None, now.value())?;
        let rows = opened.store.read_all()?;
        let lost = opened.store.file()?.history_lost.is_some();
        let stopped_by_witness = |apex: &[u8]| match rows.rows.iter().find(|row| row.apex == apex) {
            Some(row) => row.state == state::WitnessState::Fenced,
            None => lost && !rows.past_bound.iter().any(|past| past.apex == apex),
        };
        let is_stopped =
            |zone: &ZoneAtHead| zone.zone.witnessed() && stopped_by_witness(&zone.zone.wire());
        let is_uncopied = |secondary: &&SecondaryAtHead| {
            secondary.enabled && stopped_by_witness(&secondary.apex.wire().to_ascii_lowercase())
        };
        // No key file is opened where the witness stops no zone.
        let protected =
            match heads.iter().any(is_stopped) || uncopied.iter().any(|one| is_uncopied(&one)) {
                true => self.manager.protected_after_loss(&rows.signing),
                false => Protected::default(),
            };
        let mut writes: Vec<WitnessWrite> = Vec::new();
        let mut left_out = Vec::new();
        for held in heads.iter().filter(|held| is_stopped(held)) {
            let zone = &held.zone;
            let apex = zone.wire();
            let row = rows.rows.iter().find(|row| row.apex == apex);
            let at = StoppedAt::of(&protected, zone.apex(), held.candidate(), row);
            let at = at.with_wrote(&self.manager.roots.state.path, zone.id(), zone.apex());
            if let Some(way) = at.words(zone.apex(), "To lift its stop, ") {
                left_out.push((
                    zone.id().clone(),
                    format!(
                        "zone {} is signed, so its files do not say which serial its secondaries \
                         hold. {way}",
                        zone.id()
                    ),
                ));
                continue;
            }
            // The next start stops each primary for the same reason, and it serves each copy.
            if let Some(why) = protected.open().filter(|_| held.candidate().is_primary()) {
                left_out.push((
                    zone.id().clone(),
                    format!(
                        "zone {} can be one that this server served signed, so accept wrote no row \
                         of it: {why}. {RAISE_BEFORE_A_MOVE}",
                        zone.id()
                    ),
                ));
                continue;
            }
            let write = match accepted_write(held, row, writes.as_slice(), max_expire, now.value())
            {
                Ok(write) => write,
                Err(why) => {
                    left_out.push((zone.id().clone(), why));
                    continue;
                }
            };
            // The table of transitions holds each write once more, so a case that the words above
            // miss is still left out, with the reason of the store.
            if let Err(error) = opened.store.intent_of(
                WitnessCommandKind::Accept,
                std::slice::from_ref(&write),
                now,
            ) {
                left_out.push((zone.id().clone(), error.to_string()));
                continue;
            }
            writes.push(write);
        }
        // A secondary with no copy that the start serves has no serial and no digest to lift.
        for secondary in uncopied.iter().filter(is_uncopied) {
            let why = secondary.copy.as_ref().err().map_or("", String::as_str);
            let apex = secondary.apex.wire().to_ascii_lowercase();
            let row = rows.rows.iter().find(|row| row.apex == apex);
            let at = StoppedAt::of(&protected, &secondary.apex, Candidate::Nothing, row);
            let way = at
                .with_wrote(
                    &self.manager.roots.state.path,
                    &secondary.id,
                    &secondary.apex,
                )
                .words(&secondary.apex, "To lift its stop, ")
                .unwrap_or_else(|| raise_way(&secondary.apex.to_string(), &secondary.primary));
            left_out.push((
                secondary.id.clone(),
                format!(
                    "secondary zone {} {why}, so accept has nothing to lift. {way}",
                    secondary.id
                ),
            ));
        }
        let (found, settled) = (opened.found.clone(), opened.settled.clone());
        let written = match writes.is_empty() {
            true => None,
            false => Some(self.manager.audited(
                opened,
                WitnessCommandKind::Accept,
                &writes,
                actor,
                now.value(),
            )?),
        };
        Ok(WitnessAccepted {
            found,
            settled,
            written,
            left_out,
        })
    }
}

impl ConfigManager {
    /// Whether a zone of the operator in the running revision serves the apex `wire`, turned on or
    /// off, under any id.
    fn zone_at_apex(&self, wire: &[u8]) -> Result<bool, WitnessCommandError> {
        let Some(revision) = self
            .generations
            .current()
            .map_err(|error| WitnessCommandError::Refused(error.to_string()))?
        else {
            return Ok(false);
        };
        let snapshot = self
            .snapshot_of(revision)
            .map_err(|error| WitnessCommandError::Refused(error.to_string()))?;
        Ok(snapshot
            .zones
            .iter()
            .any(|zone| zone.origin() == zone::Origin::Operator && super::apex_of(zone) == wire))
    }

    /// The three steps of the audit of the command `kind` that writes `writes` at `now` by
    /// `actor`, into the store that `opened` holds: the intent, step 1 in the ledger, step 2 in the
    /// store, then step 3, the settle of both.
    fn audited(
        &self,
        opened: OpenedWitness,
        kind: WitnessCommandKind,
        writes: &[WitnessWrite],
        actor: &str,
        now: i64,
    ) -> Result<WitnessCommandDone, WitnessCommandError> {
        let OpenedWitness {
            store,
            found,
            settled,
        } = opened;
        let intent = store.intent_of(kind, writes, UnixSeconds::new(now))?;
        hooks::crash_here(WitnessCommandStop::BeforeStepOne)?;
        let command = state::new_command_id();
        let audit = self.control.record_witness_command(
            command,
            &intent,
            actor,
            &store.file()?,
            UnixSeconds::new(now),
        )?;
        hooks::crash_here(WitnessCommandStop::AfterStepOne)?;
        hooks::write_fails_at(&store, WitnessCommandStop::StepTwoFails);
        hooks::fails_after_commit_at(&store, WitnessCommandStop::StepTwoFailsAfterCommit);
        // Whether a test makes the settle after a failed step 2 fail, as a ledger that cannot be
        // written does.
        let settle_fails =
            hooks::fails_after_commit_at(&store, WitnessCommandStop::StepTwoAndItsSettleFail);
        if let Err(error) =
            store.record_command(&audit.applied_command(), writes, UnixSeconds::new(now))
        {
            let mut settles = Vec::new();
            let settled = match settle_fails {
                true => Err(()),
                false => state::settle_witness_commands_into(
                    &self.control,
                    &store,
                    UnixSeconds::new(now),
                    &mut settles,
                )
                .map_err(|_| ()),
            }
            .ok()
            .and_then(|()| {
                settles
                    .iter()
                    .find(|settle| settle.command == command)
                    .map(|settle| settle.state)
            });
            return Err(WitnessCommandError::StepTwo {
                error,
                settled,
                copy: None,
            });
        }
        hooks::crash_here(WitnessCommandStop::AfterStepTwo)?;
        let unsettled = match self.control.settle_witness_command(
            command,
            AuditState::Applied,
            UnixSeconds::new(now),
        ) {
            Err(error) => Some(error),
            Ok(()) => {
                hooks::crash_here(WitnessCommandStop::AfterStepThreeInTheLedger)?;
                store
                    .settle_applied(command, AppliedState::Applied, UnixSeconds::new(now))
                    .err()
            }
        };
        let apexes: Vec<&[u8]> = intent.rows.iter().map(|row| row.apex.as_slice()).collect();
        hooks::read_fails_at(&store, WitnessCommandStop::ReadFailsAfterStepThree);
        // The rows landed: a read for the answer that fails leaves the command done.
        let (quarantine, unread) = match store.read_all() {
            Ok(rows) => (
                rows.quarantine
                    .into_iter()
                    .filter(|row| apexes.contains(&row.apex.as_slice()))
                    .collect(),
                None,
            ),
            Err(error) => (Vec::new(), Some(error)),
        };
        Ok(WitnessCommandDone {
            found,
            settled,
            command: Some(command),
            kind,
            rows: intent.rows,
            quarantine,
            unsettled,
            unread,
            copy: None,
        })
    }

    /// Open the witness for the command `word` at `now`, as a start opens it: the mark must stand,
    /// a lost store is made again with the mark of a lost history, each audit row left at
    /// `received` settles, and the prune of `applied` and of the quarantine runs. The caller holds
    /// the lock of the state root, and this process holds no witness of a start.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::NotMade`], [`WitnessCommandError::FirstStartUnfinished`] and
    /// [`WitnessCommandError::Unmarked`] where no mark stands: the next start decides those, and
    /// the command changes no file. A store that does not read with no mark beside it can hold a
    /// whole history whose mark alone was lost, so no command makes a new one.
    /// [`WitnessCommandError::Open`] by the stage of the open that failed.
    pub(super) fn open_for_command(
        &self,
        word: &'static str,
        now: i64,
    ) -> Result<OpenedWitness, WitnessCommandError> {
        let state_root = &self.roots.state.path;
        let marked = self.control.witness_since()?.is_some();
        // The look writes no page and makes no part, so a command that refuses here changes
        // nothing: only a start decides a witness that is not there or does not read.
        match (marked, SerialWitness::look(state_root)?) {
            (false, WitnessLook::Absent) => return Err(WitnessCommandError::NotMade(word)),
            (false, WitnessLook::Store { .. } | WitnessLook::Older { .. }) => {
                return Err(WitnessCommandError::FirstStartUnfinished);
            }
            (false, WitnessLook::Orphans | WitnessLook::Damaged { .. }) => {
                return Err(WitnessCommandError::Unmarked);
            }
            (true, WitnessLook::Absent) => {
                return Err(WitnessCommandError::Lost(String::from(
                    "the state file holds no serial witness",
                )));
            }
            (true, WitnessLook::Orphans) => {
                return Err(WitnessCommandError::Lost(String::from(
                    "the state file is gone, and a side file of it stands",
                )));
            }
            (true, WitnessLook::Damaged { problem }) => {
                return Err(WitnessCommandError::Lost(format!(
                    "it does not read: {problem}"
                )));
            }
            (true, WitnessLook::Store { .. } | WitnessLook::Older { .. }) => {}
        }
        let path = state_root.join(state::STATE_FILE);
        let store =
            SerialWitness::open_existing(state_root).map_err(|error| WitnessStartError::Open {
                path: path.clone(),
                error,
            })?;
        let start = state::WitnessStart {
            rows: store.read_all()?,
            store,
            found: WitnessFound::Marked,
        };
        let mut settled = Vec::new();
        state::settle_witness_commands_into(
            &self.control,
            &start.store,
            UnixSeconds::new(now),
            &mut settled,
        )
        .map_err(|error| WitnessStartError::Settle {
            settled: settled.clone(),
            error,
        })?;
        start
            .store
            .prune_applied(UnixSeconds::new(now))
            .map_err(WitnessStartError::Prune)?;
        start
            .store
            .prune_quarantine(UnixSeconds::new(now))
            .map_err(WitnessStartError::Prune)?;
        // A catalog zone takes its serial from its row, so the reading of the running revision
        // that the command makes next builds it as the next start does.
        self.copy_rows_of_command(&start.store.read_all()?);
        Ok(OpenedWitness {
            store: start.store,
            found: start.found,
            settled,
        })
    }
}
