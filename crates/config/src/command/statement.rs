//! `tadoru zone journal settle-freeze` (ADR-194 Decision 10, ADR-315) runs with the server stopped.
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

use tadoru_core::{CommandId, CommandState};

use super::ConfigManager;
use super::remake::{JournalCommandError, Prepared, Work, hex};
use super::updates::{ReadFor, Stop, command_digest};
use crate::journal::FILE;

pub use state::Stated;

/// How a statement is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// A freeze frame is appended, with the command at `received` before it.
    Append,
    /// No frame: the command, `activated`, in one transaction.
    Activate,
}

/// A statement of the freeze state of a zone, decided before any of its steps (ADR-315).
///
/// Only [`ConfigManager::decide_statement`] makes one, and its fields are read through its
/// methods, so the steps keep exactly what was decided.
#[derive(Debug, PartialEq, Eq)]
pub struct Statement {
    zone: zone::ZoneId,
    #[allow(dead_code, reason = "the steps of a statement read it (task 15d)")]
    revision: u64,
    stated: Stated,
    on: state::StatedOn,
    journal: Option<[u8; 16]>,
    sequence: u64,
    serial: u32,
    write: Write,
    /// The `blake3` digest of the octets of `updates.jnl` that the decision read, for a statement
    /// that appends: the steps make nothing where the file holds other octets.
    #[allow(dead_code, reason = "the steps of a statement read it (task 15d)")]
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
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// Whether it appends a freeze frame.
    pub fn appends(&self) -> bool {
        self.write == Write::Append
    }
}

/// What [`ConfigManager::decide_statement`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum StatementDecision {
    /// An earlier run left its statement at `received` with its freeze frame in the journal. This
    /// run settled it, and the freeze state of the zone is certain now.
    Finished { command: CommandId, stated: Stated },
    /// The statement to make.
    Statement(Statement),
}

impl ConfigManager {
    /// Decide a statement `stated` of the freeze state of zone `id` at `now`, with the server
    /// stopped and its root claimed (ADR-194 Decision 10, ADR-315).
    ///
    /// It reads the zone through [`ConfigManager::prepare_journal_command`], which finishes what an
    /// earlier writer of the journal left and refuses what every journal command refuses, and then
    /// as the start reads it. It settles a statement of an earlier run that waits at `received`:
    /// `activated` where its freeze frame is at its place, and `failed` where the journal reads
    /// whole and holds no such frame. Then it refuses, each before any write:
    ///
    /// - a journal that does not read whole, with either flag: the cut or the remake comes first
    /// - a zone whose freeze state is certain
    /// - a change of records that the next start settles, another command that the next start
    ///   decides, and a thaw of the zone that waits for the start
    /// - `--not-frozen` on a journal that ends in a freeze that stands
    /// - `--frozen-at` on a journal that is gone, on a zone that serves its files, on a journal
    ///   that holds updates past the files, at a serial that is not the serial at its head, and at
    ///   a head from which no thaw frame passes the serial that the zone served
    ///   (`zone::thaw_reaches`)
    pub fn decide_statement(
        &self,
        id: &zone::ZoneId,
        stated: Stated,
        now: i64,
    ) -> Result<StatementDecision, JournalCommandError> {
        let refused = |problem: String| Err(JournalCommandError::Refused(problem));
        let read = match self.prepare_journal_command(id, Work::Statement)? {
            Prepared::Read(read) => read,
            // A statement makes no journal, so no finish leaves its work done.
            Prepared::Finished(journal) => {
                return Err(JournalCommandError::Unfinished(format!(
                    "journal {} that was put in place is no statement",
                    hex(&journal)
                )));
            }
        };
        let one = match self.read_of_start(&read) {
            Ok(one) => one,
            Err(Stop::Failed(reason)) => return Err(JournalCommandError::Unreadable(reason)),
            Err(Stop::Journal(_) | Stop::Differs(_)) => {
                return refused(format!(
                    "cut or remake the journal of zone {id} first, then state its freeze"
                ));
            }
        };
        // The reading of the start can cut a torn append, so the file is read again after it.
        let path = read.zones_dir.join(id.as_str()).join(FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(JournalCommandError::Unreadable(format!(
                    "the journal of zone {id} cannot be read: {error}"
                )));
            }
        };
        let finished = self.settle_earlier_statements(id, bytes.as_deref(), now)?;
        let doubt = self.doubt_of_reading(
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
        self.statement_refusals(id)?;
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
        // doubt of a gone journal (ADR-315).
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
                    // served, the thaw runs with the server stopped (ADR-312).
                    let thaw = match self.served_serial(&read.served) {
                        Some(witness) if !zone::thaw_reaches(frozen.serial, witness) => format!(
                            "then thaw it with the server stopped, `tadoru zone thaw {id} \
                             --serial-bump`, and start the server"
                        ),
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
                        (self.gone_journal(id), floor)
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
                    // refuses nothing here: the gate of the start and the thaw of ADR-312 hold
                    // the zone, and the refusal of --not-frozen names this statement.
                    return statement(
                        Some(journal),
                        frozen.sequence,
                        serial,
                        Write::Activate,
                        None,
                    );
                }
                if self
                    .changes_past_base(id, read.revision)
                    .map_err(JournalCommandError::Failed)?
                {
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
                self.bound_from_head(id, &read.served, serial)?;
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

    /// Settle each statement of zone `id` that an earlier run left at `received`, from `bytes`,
    /// the journal of the zone as the reading of the start left it: `activated` where its freeze
    /// frame, with the digest of its id, is at its place, and `failed` where it is not. Gives the
    /// last one that it activated.
    fn settle_earlier_statements(
        &self,
        id: &zone::ZoneId,
        bytes: Option<&[u8]>,
        now: i64,
    ) -> Result<Option<(CommandId, Stated)>, JournalCommandError> {
        let waiting: Vec<state::FreezeStatement> = self
            .control
            .freeze_statements_of(id.as_str())?
            .into_iter()
            .filter(|statement| statement.state == CommandState::Received)
            .collect();
        if waiting.is_empty() {
            return Ok(None);
        }
        let reading = bytes
            .map(zone::journal::read)
            .transpose()
            .map_err(|error| {
                JournalCommandError::Refused(format!(
                    "cut or remake the journal of zone {id} first, then state its freeze: {error}"
                ))
            })?;
        let mut activated = None;
        for statement in waiting {
            let digest = command_digest(&statement.command);
            let at_place = reading.as_ref().is_some_and(|reading| {
                Some(reading.header.id.octets()) == statement.journal
                    && reading.transactions.iter().any(|(transaction, _)| {
                        transaction.kind == zone::journal::Kind::Freeze
                            && transaction.sequence == statement.sequence
                            && transaction.command == digest
                    })
            });
            match (at_place, statement.journal) {
                (true, Some(journal)) => {
                    let place = state::JournalPlace {
                        journal,
                        sequence: statement.sequence,
                    };
                    self.control.finish_in_journals(
                        &statement.command,
                        CommandState::Activated,
                        None,
                        now,
                        &[place],
                    )?;
                    tracing::info!(
                        zone = %id,
                        command = %statement.command,
                        "settled the statement of a freeze state that an earlier run left"
                    );
                    activated = Some((statement.command, statement.stated));
                }
                _ => {
                    self.control.set_state(
                        &statement.command,
                        CommandState::Failed,
                        Some("its freeze frame is not in the journal, so the statement does not hold"),
                        now,
                    )?;
                    tracing::warn!(
                        zone = %id,
                        command = %statement.command,
                        "a statement of a freeze state that an earlier run left has no freeze \
                         frame, so it failed"
                    );
                }
            }
        }
        Ok(activated)
    }

    /// The refusals of a statement of zone `id` for other work that the next start decides, read
    /// from the ledger after the statements of an earlier run settled: a change of records, any
    /// command of a revision or of the zone or of no zone that is not finished, and a thaw of the
    /// zone that waits for the start.
    fn statement_refusals(&self, id: &zone::ZoneId) -> Result<(), JournalCommandError> {
        let next_start = |what: String| {
            Err(JournalCommandError::Refused(format!(
                "{what}, which the next start decides. Start the server once, stop it, and run \
                 this again"
            )))
        };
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
        if let Some((zone, why)) = self.waiting_thaw().map_err(JournalCommandError::Failed)?
            && zone == *id
        {
            return next_start(format!("{why} of zone {zone}"));
        }
        Ok(())
    }

    /// Refuse a freeze of zone `served` at `head` from which no thaw frame passes the serial that
    /// its apex served, where the serial witness reads now and holds a row of the apex (ADR-312,
    /// ADR-315). The check reads the store as immutable and writes nothing. Where the witness does
    /// not read, the next start judges the zone, as it judges every command with the server
    /// stopped.
    fn bound_from_head(
        &self,
        id: &zone::ZoneId,
        served: &zone::Zone,
        head: u32,
    ) -> Result<(), JournalCommandError> {
        let Some(witness) = self.served_serial(served) else {
            return Ok(());
        };
        if zone::thaw_reaches(head, witness) {
            return Ok(());
        }
        Err(JournalCommandError::Refused(format!(
            "zone {id} served serial {witness}, too far past the head {head} to freeze there: \
             state --not-frozen, or restore a backup"
        )))
    }

    /// The serial that the row of the apex of `served` holds, good or past the bound, where the
    /// serial witness reads now.
    pub(super) fn served_serial(&self, served: &zone::Zone) -> Option<u32> {
        let apex = served.apex().wire().to_ascii_lowercase();
        match state::SerialWitness::look(&self.roots.state.path) {
            Ok(state::WitnessLook::Store { rows, .. }) => rows
                .rows
                .iter()
                .find(|row| row.apex == apex)
                .map(|row| row.serial)
                .or_else(|| {
                    rows.past_bound
                        .iter()
                        .find(|row| row.apex == apex)
                        .map(|row| row.serial)
                }),
            _ => None,
        }
    }
}
