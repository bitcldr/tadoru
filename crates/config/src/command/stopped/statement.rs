//! `tadoru zone journal settle-freeze` runs with the server stopped.
//! This module decides whether a zone whose freeze state is not certain takes a statement of the
//! operator, what the statement binds, and how it is written.
//!
//! A statement binds the journal of the zone: the journal that the reading of the start reads
//! whole, or for a journal that is gone, the journal of the zone that the ledger records last
//! ([`ConfigManager::gone_journal`]). The next start trusts the reading of a journal that an
//! activated statement binds. `--frozen-at` appends a freeze frame where the journal does not end
//! in that freeze already, and the frame carries the digest of the id of the command, so the
//! recovery of a start settles its row from the journal, as it settles a freeze. Every other
//! statement writes no frame, and is written `activated` in one transaction of the ledger.

use std::sync::Arc;

use dns_proto::Serial;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;
use tadoru_core::{Acting, CommandId, CommandState};

use super::hooks;
use super::remake::{JournalCommandError, Prepared, Work, hex};
use crate::command::ConfigManager;
use crate::command::StoppedHandle;
use crate::command::journal::updates::{Append, Bound, ReadFor, Stop, command_digest};
use crate::command::signing::guard::{Candidate, Protected, StartBars};
use crate::command::zone_files::thaw::{ONCE_APPENDED, ThawWaits};

pub use state::Stated;

/// How a statement is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// A freeze frame is appended, with the command at `received` before it.
    Append,
    /// No frame: the command, `activated`, in one transaction.
    Activate,
}

/// A statement of the freeze state of a zone, decided before any of its steps.
///
/// Only [`StoppedHandle::decide_statement`] makes one, and its fields are read through its
/// methods, so the steps keep exactly what was decided.
#[derive(Debug, PartialEq, Eq)]
pub struct Statement {
    zone: zone::ZoneId,
    revision: u64,
    stated: Stated,
    on: state::StatedOn,
    journal: Option<[u8; 16]>,
    sequence: u64,
    serial: Serial,
    write: Write,
    /// The `blake3` digest of the octets of `updates.jnl` that the decision read, for a statement
    /// that appends: the steps make nothing where the file holds other octets.
    digest: Option<[u8; 32]>,
}

impl Statement {
    /// The zone.
    pub fn zone(&self) -> &zone::ZoneId {
        &self.zone
    }

    /// What it states.
    pub fn stated(&self) -> Stated {
        self.stated
    }

    /// What it is made over: a journal that read whole, or one that is gone.
    pub fn on(&self) -> state::StatedOn {
        self.on
    }

    /// The journal that it binds, or `None` for a gone journal of which the ledger records none.
    pub fn journal(&self) -> Option<[u8; 16]> {
        self.journal
    }

    /// The sequence that it binds: the freeze frame of a `frozen-at`, which it appends or which
    /// stands, or the head of the journal.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The serial of the zone at the head of its journal.
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// Whether it appends a freeze frame.
    pub fn appends(&self) -> bool {
        self.write == Write::Append
    }
}

/// What [`StoppedHandle::decide_statement`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum StatementDecision {
    /// An earlier run left its statement at `received` with its freeze frame in the journal. This
    /// run settled it, and the freeze state of the zone is certain now.
    Finished { command: CommandId, stated: Stated },
    /// The statement to make.
    Statement(Statement),
}

impl StoppedHandle<'_> {
    /// Decide a statement `stated` of the freeze state of zone `id` at `now`, with the server
    /// stopped and its root claimed.
    ///
    /// It reads the zone through [`ConfigManager::prepare_journal_command`], which finishes what an
    /// earlier writer of the journal left and refuses what every journal command refuses, and then
    /// as the start reads it. It settles a statement of an earlier run that waits at `received`:
    /// `activated` where its freeze frame is at its place, and `failed` where the journal reads
    /// whole and holds no such frame. Then it refuses, each before any write:
    ///
    /// - a journal that does not read whole, with either flag: the cut or the remake comes first
    /// - a journal that ends in the freeze of a thaw that waits for the start
    /// - a zone whose freeze state is certain
    /// - a change of records that the next start settles, another command that the next start
    ///   decides, and a thaw of the zone that waits for the start
    /// - `--not-frozen` on a journal that ends in a freeze that stands
    /// - `--frozen-at` on a journal that is gone, on a zone that serves its files, on a journal
    ///   that holds updates past the files, at a serial that is not the serial at its head, and at
    ///   a head from which no thaw frame passes the serial that the zone served
    ///   (`zone::thaw_reaches`), where the zone is not signed. The thaw of a signed zone moves the
    ///   serial of its source alone
    pub fn decide_statement(
        self,
        id: &zone::ZoneId,
        stated: Stated,
        now: UnixSeconds,
    ) -> Result<StatementDecision, JournalCommandError> {
        let refused = |problem: String| Err(JournalCommandError::Refused(problem));
        let read = match self.manager.prepare_journal_command(id, Work::Statement)? {
            Prepared::Read(read) => read,
            // A statement makes no journal, so no finish leaves its work done.
            Prepared::Finished(journal) => {
                return Err(JournalCommandError::Unfinished(format!(
                    "journal {} that was put in place is no statement",
                    hex(&journal)
                )));
            }
        };
        let one = match self.manager.read_of_start(&read) {
            Ok(one) => one,
            Err(Stop::Failed(reason)) => return Err(JournalCommandError::Unreadable(reason)),
            Err(stop @ (Stop::Journal(_) | Stop::Unread(_) | Stop::Differs(_))) => {
                // The journal is whole, and it ends in the freeze that the thaw follows.
                if stop.is_thaw_not_appended() {
                    self.manager.no_thaw_first(id)?;
                }
                return refused(format!(
                    "cut or remake the journal of zone {id} first, then state its freeze"
                ));
            }
        };
        // The reading of the start can cut a torn append, so the file is read again after it.
        let bytes = zone_store::journal::held::read_in(&read.zones_dir, id)
            .map_err(|unread| JournalCommandError::of_place(id, &unread))?;
        let finished = self.manager.settle_earlier_statements(id, now)?;
        let doubt = self.manager.doubt_of_reading(
            id,
            one.journal_gone(),
            one.read_journal(),
            ReadFor::Generation,
        );
        if doubt.is_none() {
            return match finished {
                Some((command, stated)) => Ok(StatementDecision::Finished { command, stated }),
                None => refused(format!(
                    "the freeze state of zone {id} is certain: nothing to settle"
                )),
            };
        }
        self.manager.statement_refusals(id)?;
        let outline = bytes
            .as_deref()
            .map(zone::journal::outline)
            .transpose()
            .map_err(|error| {
                JournalCommandError::Refused(format!(
                    "cut or remake the journal of zone {id} first, then state its freeze: \
                     {error}"
                ))
            })?;
        let head = one
            .replayed_serial()
            .unwrap_or_else(|| read.served.soa().serial);
        let last = outline.as_ref().map(zone::journal::Outline::sequence);
        // A statement over a journal that is gone says so, and only such a statement lifts the
        // doubt of a gone journal.
        let on = match one.journal_gone() {
            true => state::StatedOn::Gone,
            false => state::StatedOn::Read,
        };
        let statement = |journal, sequence, serial, write, digest| {
            Ok(StatementDecision::Statement(Statement {
                zone: id.clone(),
                revision: read.revision,
                stated,
                on,
                journal,
                sequence,
                serial,
                write,
                digest,
            }))
        };
        match stated {
            Stated::NotFrozen => {
                if let Some(frozen) = one.frozen() {
                    // --frozen-at at that serial is always taken, so the way out never points back
                    // here. Where no thaw frame from the freeze passes the serial that the zone
                    // served, the thaw runs with the server stopped.
                    let thaw = match self.manager.bounding_serial(&read.served) {
                        Some((witness, _)) if !zone::thaw_reaches(frozen.serial, witness) => {
                            format!(
                                "then thaw it with the server stopped, `tadoru zone thaw {id} \
                             --serial-bump`, and start the server"
                            )
                        }
                        _ => String::from("and thaw the zone once it serves"),
                    };
                    return refused(format!(
                        "the journal of zone {id} ends in the freeze at serial {}: state \
                         --frozen-at {}, {thaw}",
                        frozen.serial, frozen.serial
                    ));
                }
                let (journal, sequence) = match one.journal_gone() {
                    true => {
                        let floor = read
                            .anchored
                            .as_ref()
                            .map_or(0, |(chain, _)| chain.floor().sequence);
                        (self.manager.gone_journal(id), floor)
                    }
                    false => (one.read_journal(), last.unwrap_or(0)),
                };
                statement(journal, sequence, head, Write::Activate, None)
            }
            Stated::FrozenAt(serial) => {
                if one.journal_gone() {
                    return refused(format!(
                        "the journal of zone {id} is gone, so no freeze can stand in it: state \
                         --not-frozen, or restore a backup"
                    ));
                }
                if let Some(reason) = one.at_files {
                    return refused(format!(
                        "zone {id} serves its files, because {reason}, so a freeze cannot stand \
                         at the head of its journal: state --not-frozen, or restore a backup"
                    ));
                }
                let (Some(journal), Some(bytes)) = (one.read_journal(), bytes.as_deref()) else {
                    return refused(format!(
                        "zone {id} has no journal that reads whole, so a freeze cannot stand in \
                         it: state --not-frozen, or restore a backup"
                    ));
                };
                if let Some(frozen) = one.frozen() {
                    if frozen.serial != serial {
                        return refused(format!(
                            "zone {id} holds serial {} at the head of its journal",
                            frozen.serial
                        ));
                    }
                    // No frame is written over a freeze that stands, so the bound from its head
                    // refuses nothing here: the gate of the start and the thaw with the server
                    // stopped hold the zone, and the refusal of --not-frozen names this statement.
                    return statement(
                        Some(journal),
                        frozen.sequence,
                        serial,
                        Write::Activate,
                        None,
                    );
                }
                let record = self
                    .manager
                    .recorded_generation(Revision::new(read.revision))?;
                let (Some(record), Some(outline)) = (record, &outline) else {
                    return refused(String::from("the running revision has no record"));
                };
                if self.manager.changes_in(id, &record, outline)? {
                    return refused(format!(
                        "zone {id} holds updates past its files, and a freeze writes them into its \
                         files first, so it was not frozen at the head of its journal: state \
                         --not-frozen, or restore a backup"
                    ));
                }
                if head != serial {
                    return refused(format!(
                        "zone {id} holds serial {head} at the head of its journal"
                    ));
                }
                // The thaw reads each difference as the edit of a person. It looks again and refuses,
                // so a root that does not read stops no statement.
                match self.manager.left_in_root(id, &record) {
                    Ok(None) => {}
                    Ok(Some(left)) => return refused(format!("{left}. Then run this again")),
                    Err(error) => tracing::warn!(
                        zone = id.as_str(),
                        error = error.to_string(),
                        "the statement did not look for an older text in the files of the zone"
                    ),
                }
                self.manager.bound_from_head(id, &read.served, serial)?;
                let Some(sequence) = last.and_then(|last| last.checked_add(1)) else {
                    return refused(format!(
                        "the journal of zone {id} is at the highest sequence there is"
                    ));
                };
                statement(
                    Some(journal),
                    sequence,
                    serial,
                    Write::Append,
                    Some(*blake3::hash(bytes).as_bytes()),
                )
            }
        }
    }
}

impl ConfigManager {
    /// Settle each statement of zone `id` that an earlier run left at `received`: `activated` where
    /// its freeze frame is at its place in the journal ([`ConfigManager::frame_of`]), and `failed`
    /// where it is not. Gives the last one that it activated.
    fn settle_earlier_statements(
        &self,
        id: &zone::ZoneId,
        now: UnixSeconds,
    ) -> Result<Option<(CommandId, Stated)>, JournalCommandError> {
        let mut activated = None;
        for statement in self.control.freeze_statements_of(id.as_str())? {
            if statement.state != CommandState::Received {
                continue;
            }
            if let Some(place) = self.frame_of(id, &statement)? {
                self.finish_statement(id, &statement.command, place, now)?;
                activated = Some((statement.command, statement.stated));
                continue;
            }
            self.control.set_state(
                &statement.command,
                CommandState::Failed,
                Some("its freeze frame is not in the journal, so the statement does not hold"),
                now,
            )?;
            tracing::warn!(
                zone = %id,
                command = %statement.command,
                "a statement of a freeze state that an earlier run left has no freeze frame, so it \
                 failed"
            );
        }
        Ok(activated)
    }

    /// The place of the freeze frame of `statement` in the journal of zone `id`: the frame of its
    /// sequence, in its journal, with the digest of its command. `None` where the journal holds no
    /// such frame. The journal is synced before the read, because the run that wrote the frame can
    /// have stopped before its sync, and the ledger must not run ahead of the disk.
    fn frame_of(
        &self,
        id: &zone::ZoneId,
        statement: &state::FreezeStatement,
    ) -> Result<Option<state::JournalPlace>, JournalCommandError> {
        use zone_store::journal::held::{Name, reader};
        let of_place = |unread| JournalCommandError::of_place(id, &unread);
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let (Some(journal), Some(held)) = (
            statement.journal,
            reader(&zones, id, Name::Journal).map_err(of_place)?,
        ) else {
            return Ok(None);
        };
        held.sync().map_err(of_place)?;
        let (_, bytes) = held.take().map_err(of_place)?;
        let reading = zone::journal::read(&bytes).map_err(|error| {
            JournalCommandError::Refused(format!(
                "cut or remake the journal of zone {id} first, then state its freeze: {error}"
            ))
        })?;
        let digest = command_digest(&statement.command);
        let is_there = reading.header.id.octets() == journal
            && reading.transactions.iter().any(|(transaction, _)| {
                transaction.kind == zone::journal::Kind::Freeze
                    && transaction.sequence == statement.sequence
                    && transaction.command == digest
            });
        Ok(is_there.then_some(state::JournalPlace {
            journal,
            sequence: statement.sequence,
        }))
    }

    /// End the statement `command` of zone `id`, whose frame an earlier run put at `place`.
    fn finish_statement(
        &self,
        id: &zone::ZoneId,
        command: &CommandId,
        place: state::JournalPlace,
        now: UnixSeconds,
    ) -> Result<(), state::StoreError> {
        self.settle_at(command, place, now)?;
        tracing::info!(
            zone = %id,
            %command,
            "settled the statement of a freeze state that an earlier run left"
        );
        Ok(())
    }

    /// Write that the frame of the statement `command` is at `place`.
    fn settle_at(
        &self,
        command: &CommandId,
        place: state::JournalPlace,
        now: UnixSeconds,
    ) -> Result<(), state::StoreError> {
        if let Some(failed) = hooks::settle_fails(StatementStop::SettleFails) {
            return Err(failed);
        }
        let activated = CommandState::Activated;
        self.control
            .finish_in_journals(command, activated, None, now, &[place])
    }

    /// The statement that `command` recorded, with its zone, or `None` for another command.
    fn statement_of(
        &self,
        command: &CommandId,
    ) -> Result<Option<(zone::ZoneId, state::FreezeStatement)>, state::StoreError> {
        for zone in self.control.zones_of(command)? {
            let statements = self.control.freeze_statements_of(&zone)?;
            let statement = statements.into_iter().find(|one| one.command == *command);
            if let (Some(statement), Ok(id)) = (statement, zone::ZoneId::new(&zone)) {
                return Ok(Some((id, statement)));
            }
        }
        Ok(None)
    }

    /// What a start does with `command`, where it is a statement of a zone of `bars` whose frame is
    /// in the journal: `Some(true)` where it ended the command, and `Some(false)` where the
    /// journal or the ledger did not let it, so the zone keeps its stop. Every other step of the
    /// start leaves such a command as it is. A freeze frame changes no record, so this end needs no
    /// signature. `None` leaves the command to the other steps: another command, a zone outside
    /// `bars`, a journal without the frame, and a zone with an open step of its signing. It runs
    /// after the recovery of the signing, and writes the ledger alone.
    pub(in crate::command) fn settle_statement_at_start(
        &self,
        command: &CommandId,
        bars: &StartBars<'_>,
        now: UnixSeconds,
    ) -> Option<bool> {
        // Where the ledger does not say it, the other steps meet the same failure.
        let (id, statement) = self.statement_of(command).ok()??;
        if bars.of(&id).is_none() || self.signing_can_be_open(&id) {
            return None;
        }
        let ended = self.frame_of(&id, &statement).and_then(|place| {
            place
                .map(|place| self.finish_statement(&id, command, place, now))
                .transpose()
                .map_err(JournalCommandError::from)
        });
        match ended {
            Ok(done) => done.map(|()| true),
            Err(error) => {
                hooks::spend_stop(StatementStop::SettleFails);
                let error = error.to_string();
                tracing::error!(
                    zone = id.as_str(),
                    command = command.as_str(),
                    error,
                    "the start did not settle the statement of a freeze state, so the zone stays \
                     stopped. The next start tries it again, and so does `{}` with the server \
                     stopped",
                    settle_line(&id, statement.stated)
                );
                Some(false)
            }
        }
    }

    /// Whether a start ends `command`, whose every frame is a freeze in a journal of `zones`, also
    /// where the bar of the signed zones stands. A freeze changes no record, so its end needs no
    /// signature, and the thaw of a held zone waits for it. A statement has its own end, which looks
    /// at its place too, and a zone with an open step of its signing keeps each command.
    pub(in crate::command) fn ends_as_a_freeze(
        &self,
        command: &CommandId,
        zones: &[String],
    ) -> bool {
        let is_open = |zone: &String| {
            zone::ZoneId::new(zone).map_or(true, |id| self.signing_can_be_open(&id))
        };
        matches!(self.statement_of(command), Ok(None)) && !zones.iter().any(is_open)
    }

    /// What a refusal adds for the unfinished `command`, after its advice to start the server: where
    /// the command is a statement that a start can fail to settle, the command line that settles
    /// it. Else nothing.
    pub(in crate::command) fn settle_advice(
        &self,
        command: &CommandId,
    ) -> Result<String, state::StoreError> {
        Ok(match self.statement_of(command)? {
            Some((id, statement)) => format!(
                ". It states the freeze of zone {id}. If a start leaves it, run `{}` with the server \
                 stopped",
                settle_line(&id, statement.stated)
            ),
            None => String::new(),
        })
    }

    /// The refusals of a statement of zone `id` for other work that the next start decides, read
    /// from the ledger after the statements of an earlier run settled: a change of records, any
    /// command of a revision or of the zone or of no zone that is not finished, and a thaw of the
    /// zone that waits for the start.
    fn statement_refusals(&self, id: &zone::ZoneId) -> Result<(), JournalCommandError> {
        let next_start =
            |what: String| Err(JournalCommandError::Refused(decided_by_a_start(&what)));
        let unfinished = self.control.unfinished()?;
        if let Some(reason) = self.records_stop_of(id, &unfinished) {
            return next_start(format!("a change of records of zone {id} waits: {reason}"));
        }
        for command in &unfinished {
            let zones = self.control.zones_of(&command.id)?;
            if command.revision.is_some()
                || zones.is_empty()
                || zones.iter().any(|zone| zone == id.as_str())
            {
                return next_start(format!("command {} is {}", command.id, command.state));
            }
        }
        self.no_thaw_first(id)
    }

    /// The refusal of a statement of zone `id` where its thaw waits for a start.
    fn no_thaw_first(&self, id: &zone::ZoneId) -> Result<(), JournalCommandError> {
        match self.thaw_waits().map_err(JournalCommandError::Failed)? {
            Some(ThawWaits { zone, why, left }) if zone == *id => {
                Err(JournalCommandError::Refused(match left {
                    Some(left) => format!("{left}. {ONCE_APPENDED} and run this again"),
                    None => decided_by_a_start(&format!("{why} of zone {zone}")),
                }))
            }
            _ => Ok(()),
        }
    }

    /// Refuse a freeze of zone `served` at `head` from which no thaw frame passes the serial that
    /// its apex served, where the serial witness reads now and holds a row of the apex, and the zone
    /// is not signed. Where a key file does not say its zone, nothing says that it is not. The check
    /// reads the store as immutable and writes nothing. Where the witness does not read, the next
    /// start judges the zone, as it judges every command with the server stopped.
    fn bound_from_head(
        &self,
        id: &zone::ZoneId,
        served: &zone::Zone,
        head: Serial,
    ) -> Result<(), JournalCommandError> {
        let Some((witness, open)) = self.bounding_serial(served) else {
            return Ok(());
        };
        if zone::thaw_reaches(head, witness) {
            return Ok(());
        }
        let problem = match open {
            Some(open) => format!(
                "zone {id} served serial {witness}, too far past the head {head} to freeze there \
                 if it is not signed, and nothing says whether it was served signed. {open}"
            ),
            None => format!(
                "zone {id} served serial {witness}, too far past the head {head} to freeze there: \
                 state --not-frozen, or restore a backup"
            ),
        };
        Err(JournalCommandError::Refused(problem))
    }

    /// The serial that a thaw of `served` has to pass in one frame, or `None`, and why the zone can
    /// be a signed one all the same. A signed zone has none, because its row holds the serial of a
    /// signed version and no serial of its journal.
    fn bounding_serial(&self, served: &zone::Zone) -> Option<(Serial, Option<Arc<str>>)> {
        let look = state::SerialWitness::look(&self.roots.state.path);
        let Ok(state::WitnessLook::Store { rows, .. }) = look else {
            return None;
        };
        let protected = self.protected_after_loss(&rows.signing);
        if protected.signs(served.apex(), Candidate::Zone(served)) {
            return None;
        }
        Some((served_serial_in(&rows, served)?, protected.open()))
    }
}

/// The serial that the row of the apex of `served` holds in `rows`, good or past the bound.
fn served_serial_in(rows: &state::WitnessRows, served: &zone::Zone) -> Option<Serial> {
    let apex = served.apex().wire().to_ascii_lowercase();
    let row = rows.rows.iter().find(|row| row.apex == apex);
    let past = || rows.past_bound.iter().find(|row| row.apex == apex);
    row.map(|row| row.serial)
        .or_else(|| past().map(|row| row.serial))
}

/// The refusal of a statement for `what`, which only a start ends.
fn decided_by_a_start(what: &str) -> String {
    format!(
        "{what}, which the next start decides. Start the server once, stop it, and run this again"
    )
}

/// What a statement did, and what the next start does with its zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementMade {
    /// The zone.
    pub zone: zone::ZoneId,
    /// The command that recorded it.
    pub command: CommandId,
    /// What it states.
    pub stated: Stated,
    /// The journal that it binds.
    pub journal: Option<[u8; 16]>,
    /// The sequence that it binds.
    pub sequence: u64,
    /// The serial of the zone at the head of its journal.
    pub serial: Serial,
    /// What the next start does with the zone.
    pub next: NextStart,
    /// Whether an edit of the files of the zone waits in the configuration root, which the next
    /// start takes in as an edit of a zone that is not frozen. Only a `not-frozen` says so.
    pub edit_waits: bool,
}

impl StatementMade {
    /// The lines that `tadoru zone journal settle-freeze` prints once the statement is made: the
    /// statement, the journal that it binds with the serial at its head, what the next start does
    /// with the zone, and an edit that waits in the configuration root.
    pub fn lines(&self) -> Vec<String> {
        let id = &self.zone;
        let mut lines = vec![format!(
            "stated that {} as command {}",
            stated_words(id, self.stated),
            self.command
        )];
        lines.push(match self.journal {
            Some(journal) => format!(
                "the statement binds journal {} at update {}, with serial {} at its head",
                hex(&journal),
                self.sequence,
                self.serial
            ),
            None => format!(
                "the journal of zone {id} is gone, and the ledger records none of it, so the \
                 statement binds no journal"
            ),
        });
        match &self.next {
            NextStart::Serves => lines.push(format!("zone {id} serves again at the next start")),
            NextStart::ServesPast { served } => lines.push(format!(
                "zone {id} serves again at the next start, after its serial moves past serial \
                 {served} that it served"
            )),
            NextStart::ServesFrozen => {
                lines.push(format!("zone {id} serves again at the next start, frozen"));
            }
            NextStart::ServesSigned { frozen } => lines.push(format!(
                "the next start serves the signed version of zone {id}{}, and the zone stays \
                 stopped where it has no such version",
                match frozen {
                    true => ", frozen",
                    false => "",
                }
            )),
            NextStart::Stopped(reasons) => lines.extend(
                reasons
                    .iter()
                    .map(|reason| format!("zone {id} stays stopped at the next start: {reason}")),
            ),
            NextStart::Unknown => lines.push(format!(
                "the serial witness does not read now, so the next start says which stops of zone \
                 {id} remain"
            )),
        }
        if self.edit_waits {
            lines.push(format!(
                "an edit of the files of zone {id} waits in the configuration root, and the next \
                 start takes it in as an edit of a zone that is not frozen"
            ));
        }
        lines
    }
}

/// The command line that states `stated` of zone `id`, and that settles such a statement.
fn settle_line(id: &zone::ZoneId, stated: Stated) -> String {
    let command = format!("tadoru zone journal settle-freeze {id}");
    match stated {
        Stated::NotFrozen => format!("{command} --not-frozen"),
        Stated::FrozenAt(serial) => format!("{command} --frozen-at {serial}"),
    }
}

/// What `stated` says of zone `id`, for a line.
fn stated_words(id: &zone::ZoneId, stated: Stated) -> String {
    match stated {
        Stated::NotFrozen => format!("zone {id} is not frozen"),
        Stated::FrozenAt(serial) => format!("zone {id} is frozen at serial {serial}"),
    }
}

/// The line of `tadoru zone journal settle-freeze` where an earlier run left its statement
/// `stated` of zone `id` as `command`, and this run settled it
/// ([`StatementDecision::Finished`]).
pub fn statement_finished_line(id: &zone::ZoneId, command: &CommandId, stated: Stated) -> String {
    format!(
        "an earlier run stated that {} as command {command}, and this run settled it, so the \
         freeze state of the zone is certain now. Start the server",
        stated_words(id, stated)
    )
}

/// The statement that the two flags of `tadoru zone journal settle-freeze` give: `--not-frozen`, or
/// `--frozen-at <serial>`.
///
/// # Errors
///
/// [`StatedFlagsError::Neither`] for neither flag, and [`StatedFlagsError::Both`] for both.
pub fn stated_from_flags(
    not_frozen: bool,
    frozen_at: Option<Serial>,
) -> Result<Stated, StatedFlagsError> {
    match (not_frozen, frozen_at) {
        (true, None) => Ok(Stated::NotFrozen),
        (false, Some(serial)) => Ok(Stated::FrozenAt(serial)),
        (false, None) => Err(StatedFlagsError::Neither),
        (true, Some(_)) => Err(StatedFlagsError::Both),
    }
}

/// Why the two flags of `tadoru zone journal settle-freeze` state nothing. Both causes read as the
/// one message of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StatedFlagsError {
    /// Neither `--not-frozen` nor `--frozen-at`.
    #[error("state one of --not-frozen or --frozen-at <serial>")]
    Neither,
    /// Both `--not-frozen` and `--frozen-at`.
    #[error("state one of --not-frozen or --frozen-at <serial>")]
    Both,
}

/// What the next start does with a zone whose freeze state a statement made certain, as the
/// serial witness reads now with the server stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStart {
    /// The zone serves.
    Serves,
    /// The zone serves once its serial moves past `served`, the serial that its apex served.
    ServesPast { served: Serial },
    /// The zone serves, frozen.
    ServesFrozen,
    /// The zone is signed, and no row stops it. It serves its signed version, where it has one.
    ServesSigned { frozen: bool },
    /// The zone stays stopped, for each reason, with its way out.
    Stopped(Vec<String>),
    /// The serial witness does not read now, so the next start says which stops remain.
    Unknown,
}

/// Where a test stops the steps of a statement, as a crash there leaves them. A build without the
/// hooks of the statement names each point and stops at none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum StatementStop {
    /// After the command is recorded at `received`, before the append.
    AfterRecord,
    /// After the append, before the settle.
    AfterAppend,
    /// The settle after the append fails, twice.
    SettleFails,
    /// Before the transaction of a statement that writes no frame.
    BeforeActivate,
    /// After the transaction of a statement that writes no frame.
    AfterActivate,
}

// The setter of the stops that the tests of this crate name here.
#[cfg(all(test, debug_assertions))]
pub(in crate::command) use hooks::stop_next_statement;

impl StoppedHandle<'_> {
    /// Make the statement that [`StoppedHandle::decide_statement`] decided, as `command` by
    /// `actor` at `now`, who is `by` in the audit.
    ///
    /// A statement that appends records its command at `received` with the statement, appends one
    /// freeze frame with the digest of the id of `command` and syncs it, then settles the command
    /// with the place of the frame. A crash before the append leaves a row that the next start or
    /// run settles `failed`, and one after it a row that each settles `activated`. Where the
    /// settle fails, the highest sequence of the journal takes the place alone, as for a freeze,
    /// and the error says that the next start or a run again settles it.
    ///
    /// Any other statement writes no frame. Its command, `activated`, the statement and the highest
    /// sequence of its journal go in one transaction: a crash leaves all of them or none. Over a
    /// freeze that stands, the place stays with the command that wrote the freeze.
    pub fn make_statement(
        self,
        statement: Statement,
        command: &CommandId,
        (actor, by): (&str, &Acting),
        now: UnixSeconds,
    ) -> Result<StatementMade, JournalCommandError> {
        let id = statement.zone.clone();
        let stating = state::FreezeStating {
            command,
            zone: id.as_str(),
            journal: statement.journal,
            sequence: statement.sequence,
            on: statement.on,
            stated: statement.stated,
            actor,
            by,
            now,
        };
        let not_recorded = |error: state::StoreError| {
            JournalCommandError::Refused(format!(
                "the statement was not recorded, and the zone stays stopped: {error}"
            ))
        };
        let recorded_before = || {
            JournalCommandError::Refused(format!(
                "command {command} was recorded before, so this statement writes nothing"
            ))
        };
        match statement.write {
            Write::Activate => {
                if let Some(stop) = hooks::statement_stops(StatementStop::BeforeActivate) {
                    return Err(stop);
                }
                match self
                    .manager
                    .control
                    .activate_freeze_statement(&stating)
                    .map_err(not_recorded)?
                {
                    state::Outcome::Recorded(()) => {}
                    state::Outcome::AlreadyRecorded(_) => return Err(recorded_before()),
                }
                if let Some(stop) = hooks::statement_stops(StatementStop::AfterActivate) {
                    return Err(stop);
                }
            }
            Write::Append => self
                .manager
                .append_statement(&statement, &stating, now.value())?,
        }
        Ok(StatementMade {
            zone: id.clone(),
            command: command.clone(),
            stated: statement.stated,
            journal: statement.journal,
            sequence: statement.sequence,
            serial: statement.serial,
            next: self
                .manager
                .next_start(&id, statement.revision, statement.stated, now.value()),
            edit_waits: statement.stated == Stated::NotFrozen
                && matches!(
                    crate::watcher::edit_waits(self.manager, &id, statement.revision),
                    Ok(Some(true))
                ),
        })
    }
}

impl ConfigManager {
    /// The steps of a statement that appends a freeze frame.
    fn append_statement(
        &self,
        statement: &Statement,
        stating: &state::FreezeStating<'_>,
        now: i64,
    ) -> Result<(), JournalCommandError> {
        let id = &statement.zone;
        let command = stating.command;
        let Stated::FrozenAt(serial) = statement.stated else {
            return Err(JournalCommandError::Unfinished(String::from(
                "a statement that is not frozen appends no frame",
            )));
        };
        // The file must be the octets that the decision read, as a cut holds it.
        let changed = || {
            JournalCommandError::Refused(format!(
                "the journal of zone {id} changed since the statement was decided, so it must be \
                 decided again"
            ))
        };
        let bytes = zone_store::journal::held::read(&self.roots.state.path, id)
            .map_err(|unread| JournalCommandError::of_place(id, &unread))?
            .ok_or_else(changed)?;
        if Some(*blake3::hash(&bytes).as_bytes()) != statement.digest {
            return Err(changed());
        }
        match self
            .control
            .record_freeze_statement(stating)
            .map_err(|error| {
                JournalCommandError::Refused(format!(
                    "the statement was not recorded, and the zone stays stopped: {error}"
                ))
            })? {
            state::Outcome::Recorded(()) => {}
            state::Outcome::AlreadyRecorded(_) => {
                return Err(JournalCommandError::Refused(format!(
                    "command {command} was recorded before, so this statement writes nothing"
                )));
            }
        }
        if let Some(stop) = hooks::statement_stops(StatementStop::AfterRecord) {
            return Err(stop);
        }
        let fail = |problem: String| -> JournalCommandError {
            match self.control.set_state(
                command,
                CommandState::Failed,
                Some(&problem),
                UnixSeconds::new(now),
            ) {
                Ok(()) => JournalCommandError::Refused(format!(
                    "the statement was not recorded, and the zone stays stopped: {problem}"
                )),
                Err(error) => JournalCommandError::from(error),
            }
        };
        let mut journal = match self.bound(id, statement.revision) {
            Ok(Bound::Journal(journal)) => journal,
            Ok(Bound::None) => return Err(fail(format!("zone {id} has no journal to append to"))),
            Err(failure) => return Err(fail(failure.to_string())),
        };
        let (place, _) = match journal.append_freeze(command, serial, now, true) {
            Ok(appended) => appended,
            Err(Append::Io { reason, .. }) => {
                return Err(JournalCommandError::Unfinished(format!(
                    "the freeze frame may not be on the disk: {reason}. Run this again, which \
                     settles it from the journal"
                )));
            }
            Err(Append::Refused(reason)) => return Err(fail(reason)),
        };
        if Some(place.journal) != statement.journal || place.sequence != statement.sequence {
            return Err(JournalCommandError::Unfinished(format!(
                "the freeze frame of zone {id} landed at update {} of journal {}, and the \
                 statement names update {}. Run this again, which settles it from the journal",
                place.sequence,
                hex(&place.journal),
                statement.sequence
            )));
        }
        if let Some(stop) = hooks::statement_stops(StatementStop::AfterAppend) {
            return Err(stop);
        }
        let settle = || self.settle_at(command, place, UnixSeconds::new(now));
        if let Err(error) = settle().or_else(|_| settle()) {
            hooks::spend_stop(StatementStop::SettleFails);
            self.control.record_highest(place)?;
            return Err(JournalCommandError::Unfinished(format!(
                "the freeze frame is in the journal, and the ledger did not settle the \
                 statement: {error}. Run this again, or start the server, which settles it"
            )));
        }
        Ok(())
    }

    /// What the next start does with zone `id` of `revision` after a statement `stated` at `now`,
    /// from the replay with the server stopped and the serial witness as it reads now, with
    /// nothing written. A stop of the replay, such as a check across the files that the
    /// replayed zone breaks, comes first, as the start stops the zone for it before any judgment.
    /// Each reason is the text that the start gives the same stop.
    fn next_start(&self, id: &zone::ZoneId, revision: u64, stated: Stated, now: i64) -> NextStart {
        let frozen = matches!(stated, Stated::FrozenAt(_));
        let serves = match frozen {
            true => NextStart::ServesFrozen,
            false => NextStart::Serves,
        };
        let Some(at_head) = self
            .zones_at_head()
            .ok()
            .and_then(|zones| zones.into_iter().find(|at| at.zone.id() == id))
        else {
            return NextStart::Unknown;
        };
        let Some(zone) = at_head.zone.into_zone() else {
            return NextStart::Unknown;
        };
        let apex = zone.apex().wire().to_ascii_lowercase();
        let look = state::SerialWitness::look(&self.roots.state.path);
        // The mark of a spent history stops the zone at the start whatever its candidate, as a row
        // past the bound does. Beside a stop of the replay, the start gives both, composed as it
        // composes them.
        let protected = match &look {
            Ok(state::WitnessLook::Store { rows, .. }) => {
                self.protected_at_next_start(&rows.signing, &zone)
            }
            _ => Protected::default(),
        };
        let spent = match &look {
            Ok(state::WitnessLook::Store { rows, .. }) => rows
                .rows
                .iter()
                .find(|row| row.apex == apex && row.spent_at.is_some())
                .map(|row| {
                    let (first, serial) = (row.first, row.serial);
                    crate::command::witness::spent_reason(zone.apex(), first, serial, &protected)
                }),
            _ => None,
        };
        if let Some(reason) = at_head.stopped {
            return NextStart::Stopped(vec![match spent {
                Some(spent) => crate::command::witness::with_witness_stop(&reason, &spent),
                None => reason,
            }]);
        }
        if let Some(spent) = spent {
            return NextStart::Stopped(vec![spent]);
        }
        let marked = matches!(self.control.witness_since(), Ok(Some(_)));
        let (file, rows) = match look {
            Ok(state::WitnessLook::Store { file, rows }) => (file, rows),
            // No witness yet: a start of this build makes it, and seeds the zone.
            Ok(state::WitnessLook::Absent) if !marked => {
                return serves;
            }
            _ => return NextStart::Unknown,
        };
        if let Some(past) = rows.past_bound.iter().find(|row| row.apex == apex) {
            return NextStart::Stopped(vec![crate::command::witness::past_bound_reason(
                zone.apex(),
                past.first,
                past.serial,
                &protected,
            )]);
        }
        let row = rows.rows.iter().find(|row| row.apex == apex);
        let witnessed = match row {
            Some(row) => match crate::command::witness::witnessed_of(row) {
                Some(witnessed) => Some(witnessed),
                None => return NextStart::Unknown,
            },
            None => None,
        };
        let Ok(unserved) = self.snapshot_of(Revision::new(revision)) else {
            return NextStart::Unknown;
        };
        let scheme = zone
            .overrides()
            .serial()
            .unwrap_or_else(|| unserved.server.zone_defaults().serial());
        let candidate = zone.soa().serial;
        let signs = protected.signs(zone.apex(), Candidate::Zone(&zone));
        // The row of a signed zone holds the serial of its signed version, so the serial of the
        // source says nothing against it. The row alone can stop the zone.
        let version = match (signs, row) {
            (true, Some(row)) => (
                row.serial,
                row.digest
                    .map_or_else(|| zone.digest(), zone::ContentDigest::new),
            ),
            _ => (candidate, zone.digest()),
        };
        let judged = zone::Witnessed::judge(
            witnessed.as_ref(),
            file.history_lost.is_some(),
            version,
            scheme,
            crate::command::witness::system_time(now),
        );
        match (judged, row) {
            (zone::Judgment::Stop(stop), row) => {
                NextStart::Stopped(vec![crate::command::witness::judged_stop_reason(
                    &zone,
                    row,
                    stop,
                    frozen && !signs,
                    candidate,
                    &protected,
                )])
            }
            // A stop of the row comes before the one of a name that this server signed, as at the
            // start.
            _ if let Some(reason) = protected.stop(zone.apex(), Candidate::Zone(&zone)) => {
                NextStart::Stopped(vec![reason])
            }
            _ if signs => NextStart::ServesSigned { frozen },
            (zone::Judgment::Same | zone::Judgment::Ahead, _) => serves,
            (zone::Judgment::MovePast { .. }, Some(row)) if frozen => NextStart::Stopped(vec![
                crate::command::witness::move_reason(&zone, row.serial, true).to_string(),
            ]),
            (zone::Judgment::MovePast { .. }, Some(row)) => {
                NextStart::ServesPast { served: row.serial }
            }
            (zone::Judgment::MovePast { .. }, None) => NextStart::Unknown,
        }
    }
}
