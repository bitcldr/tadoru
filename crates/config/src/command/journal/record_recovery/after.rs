//! The rows of changes of records that the recovery of a start leaves for its replay, and their
//! settlement after the replay publishes the zones.

use state::JournalPlace;
use tadoru_core::{CommandId, Revision, UnixSeconds};

use super::super::hooks;
use super::super::record_answer;
use super::super::updates::{Head, Replayed, Source};
use super::decide::{NO_FRAME, TORN_CUT, not_in_journal};
use super::reading::{FileOf, Reading};
use super::settle::StartSettled;
use crate::command::signing::published::Published;
use crate::command::{CommandError, ConfigManager, Owed, Until};
use zone_store::journal::chain::{Behind, Chain};

/// A pending row that the recovery of this start decided as far as it can before the replay: its
/// key, its command, its zone, the revision of its request, its own place, and what the journal
/// holds there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct Recovering {
    key: state::RecordKey,
    command: CommandId,
    zone: zone::ZoneId,
    revision: u64,
    place: JournalPlace,
    waits: Waits,
}

/// The rows of one zone that wait for what the zone serves, each whole, so each one settles. `also`
/// keeps the other commands of the zone that the start holds, such as a settled row whose repair
/// failed, so the zone stays held for them when the rows settle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct RecoveringRows {
    rows: Vec<Recovering>,
    also: Vec<CommandId>,
}

impl RecoveringRows {
    pub(in crate::command) fn of(row: Recovering) -> Self {
        Self {
            rows: vec![row],
            also: Vec::new(),
        }
    }

    /// Keep `row` beside the others.
    pub(super) fn add(&mut self, row: Recovering) {
        if self.rows.iter().all(|held| held.command != row.command) {
            self.rows.push(row);
        }
    }

    /// Keep `command` beside the rows: it holds the zone too.
    pub(in crate::command) fn hold_too(&mut self, command: CommandId) {
        let held = self.rows.iter().any(|row| row.command == command);
        if !held && !self.also.contains(&command) {
            self.also.push(command);
        }
    }

    /// The first command that holds the zone.
    pub(in crate::command) fn command(&self) -> Option<&CommandId> {
        let first = self.rows.first().map(|row| &row.command);
        first.or(self.also.first())
    }
}

/// What the journal holds at the place of a row that waits for the replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Waits {
    /// A whole frame of the change, with this checksum, in the journal `current`. A cut can have
    /// copied it there from the journal of the place.
    Candidate {
        current: [u8; 16],
        checksum: [u8; 32],
    },
    /// The intended journal is current, its last whole frame is just before the place, and a short
    /// frame follows, which the replay cuts.
    Torn,
    /// The intended journal is current, and it ends right before the place. Only a zone that the
    /// start can serve only signed waits so: a read alone does not say what the disk holds.
    NoFrame,
    /// The row is settled and agrees with the journal, and its command stayed at `received`. Only a
    /// zone that the start can serve only signed waits so.
    Repair,
}

/// Why a row does not settle now.
#[derive(Debug, Clone)]
pub(super) enum Stays {
    /// A read did not end, so it answered nothing, and a later try can settle the row.
    Unread(String),
    /// What the reads say, which no later try of this process changes.
    Answered(String),
}

impl Recovering {
    /// The row of `key` and `command` of `zone`, with the revision of its request and its place,
    /// that waits for the replay as `waits` says.
    pub(in crate::command) fn new(
        key: state::RecordKey,
        command: CommandId,
        zone: zone::ZoneId,
        (revision, place): (u64, JournalPlace),
        waits: Waits,
    ) -> Self {
        Self {
            key,
            command,
            zone,
            revision,
            place,
            waits,
        }
    }

    /// The command of the row.
    pub(in crate::command) fn command(&self) -> &CommandId {
        &self.command
    }

    pub(super) fn zone(&self) -> &zone::ZoneId {
        &self.zone
    }
}

impl crate::command::Locked<'_> {
    /// Settle each row that the recovery of this start left for the replay, against `replayed`,
    /// which the replay of `revision` just published, under its lock. Every head of a zone that
    /// owes is held already. Each check reads `revision` and its record, never the pointer again. A
    /// candidate settles `applied` where the replay serves its change ([`unproved`]), with the
    /// version of its own revision and journal. A torn row settles `failed` with `not-in-journal`
    /// only where the replay cut and synced its short frame, right after the transaction before its
    /// place ([`cut_its_frame`]). The row of a zone that the start serves only signed settles
    /// `applied` where the published version has its frame, and `failed` where the replay proved
    /// that the journal ends right before its place. A settled row of such a zone moves its command on
    /// where the zone is published. Where a row settles, the replayed head of its zone goes back,
    /// where the replay serves the zone and no entry holds every zone, and only then its entry
    /// goes. A row that does not settle waits for the next start ([`Owed::Started`]). Gives the
    /// zones that it stops, each with the reason, which the start adds to the zones that its replay
    /// stops.
    pub(in crate::command) fn settle_recovering(
        &self,
        replayed: &Replayed,
        revision: u64,
        published: &Published,
    ) -> Vec<(zone::ZoneId, String)> {
        hooks::recovery::after_heads(self);
        let rows: Vec<Recovering> = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(|owed| match owed {
                Owed::Recovering(held) => Some(held.rows.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let mut stopped = Vec::new();
        if rows.is_empty() {
            return stopped;
        }
        let now = self.wall_now();
        let running = match self.recorded_generation(Revision::new(revision)) {
            Ok(Some(record)) => Ok((revision, record)),
            Ok(None) | Err(CommandError::Invalid(_)) => Err(Stays::Answered(format!(
                "the record of revision {revision}, which the start published, does not read"
            ))),
            Err(error) => Err(Stays::Unread(format!(
                "the ledger cannot read the record of revision {revision}: {error}"
            ))),
        };
        for row in rows {
            let is_signed = matches!(replayed.source_of(&row.zone), Source::Accepted { .. });
            let is_proven = || match row.waits {
                Waits::Candidate { current, .. } => {
                    let place = JournalPlace {
                        journal: current,
                        ..row.place
                    };
                    published.has(&row.zone, place)
                }
                Waits::Torn | Waits::NoFrame => {
                    replayed.source_of(&row.zone).ends_before(row.place)
                }
                Waits::Repair => published.serves(&row.zone),
            };
            if let Some(reason) = self.signing_bar(&row.zone)
                && !is_proven()
            {
                // The zone waits for a signature or for the disk, and the version that has it ends this
                // row.
                if is_signed && !replayed.stops_for_its_records(&row.zone) {
                    tracing::warn!(
                        command = row.command.as_str(),
                        zone = row.zone.as_str(),
                        "a change of records waits for the signed version that has it"
                    );
                    continue;
                }
                self.wait_again(&row, &reason);
                continue;
            }
            let settled = match (row.waits, &running) {
                (Waits::Torn, _) => self.settle_absent(&row, TORN_CUT, replayed, now),
                (Waits::NoFrame, _) => self.settle_absent(&row, NO_FRAME, replayed, now),
                (Waits::Candidate { checksum, .. }, Ok(running)) => {
                    self.settle_candidate(&row, checksum, replayed, running, now)
                }
                (Waits::Repair, _) => self
                    .control
                    .repair_record_change(&row.key, &row.command, UnixSeconds::new(now))
                    .map(|()| StartSettled::Done)
                    .map_err(|error| {
                        let why = format!(
                            "the command of its settled change cannot be moved on: {error}"
                        );
                        match error {
                            state::StoreError::Refused { .. }
                            | state::StoreError::Unreadable { .. } => Stays::Answered(why),
                            _ => Stays::Unread(why),
                        }
                    }),
                (Waits::Candidate { .. }, Err(why)) => Err(why.clone()),
            };
            match settled {
                Ok(StartSettled::Done) => {
                    tracing::warn!(command = %row.command, zone = %row.zone, "the start settled a change of records after its replay");
                    // The head goes back with the last row, because a zone that owes has none.
                    let is_free = self.leave_recovering(&row, false);
                    let served = is_free
                        && !replayed.stops_for_its_records(&row.zone)
                        && !replayed.at_files.iter().any(|(id, _)| *id == row.zone)
                        && !self.owes_for_every_zone();
                    // A later pass can come under a later revision, which serves the same journal.
                    let head = match replayed.head_of(&row.zone) {
                        Some(Head::At {
                            place,
                            history,
                            header_base,
                            ..
                        }) => Some(Head::At {
                            place,
                            history,
                            revision,
                            header_base,
                        }),
                        other => other,
                    };
                    if served && let Some(head) = head {
                        self.set_head(&row.zone, head);
                    }
                }
                // The running server tries it again: see `Unsettled::ends_again`.
                Ok(StartSettled::Owed) if is_signed => self.unsettled().ends_again(true),
                Ok(StartSettled::Owed) => {
                    self.wait_again(&row, "the ledger did not take its settlement");
                }
                Ok(StartSettled::Disagrees(what)) => {
                    let reason = super::reading::stop_reason(&row.command, &what);
                    self.stop_zone(&row.zone, &reason);
                    self.wait_again(&row, &reason);
                    stopped.push((row.zone.clone(), reason));
                }
                Err(Stays::Unread(why)) if is_signed => {
                    tracing::error!(
                        command = row.command.as_str(),
                        zone = row.zone.as_str(),
                        why,
                        "a change of records waits for a later try, because a read failed"
                    );
                    self.unsettled().ends_again(true);
                }
                Err(Stays::Unread(why) | Stays::Answered(why)) => self.wait_again(&row, &why),
            }
        }
        stopped
    }
}

impl ConfigManager {
    /// The settlement of the row `row` at `now` as one with no frame, for `problem`, where the replay
    /// of `replayed` cut its short frame or proved that none is there, or why it waits.
    fn settle_absent(
        &self,
        row: &Recovering,
        problem: &str,
        replayed: &Replayed,
        now: i64,
    ) -> Result<StartSettled, Stays> {
        let ends_before = replayed.source_of(&row.zone).ends_before(row.place);
        if !ends_before && !cut_its_frame(row, &replayed.torn) {
            return Err(Stays::Answered(String::from(
                "the replay of the start did not cut the torn frame at its place",
            )));
        }
        let settlement = not_in_journal(&row.command, problem).ok_or_else(|| {
            Stays::Answered(String::from("the answer of the settlement does not build"))
        })?;
        Ok(self.settle_at_start(&row.key, &row.command, &|_| settlement.clone(), now))
    }

    /// The settlement `applied` of the candidate `row`, whose frame has `checksum`, at `now`, where
    /// the replay of `replayed` under `running` serves its change, or why it waits. The version is
    /// the one that the live answer named ([`ConfigManager::historical_version`]), and the body
    /// comes from the outcomes of the row that the settlement reads. The witness is the row's own
    /// place, which `settle_record_change` writes.
    fn settle_candidate(
        &self,
        row: &Recovering,
        checksum: [u8; 32],
        replayed: &Replayed,
        running: &(u64, crate::ConfigGeneration),
        now: i64,
    ) -> Result<StartSettled, Stays> {
        if replayed.stops_for_its_records(&row.zone) {
            return Err(Stays::Answered(String::from("the start stops its zone")));
        }
        if replayed.at_files.iter().any(|(id, _)| *id == row.zone) {
            return Err(Stays::Answered(String::from(
                "the start serves its zone at its files",
            )));
        }
        let (chain, file) = match self.read_zone(&row.zone, running, None) {
            Reading::Read { chain, file } => (chain, file),
            // A disk that fails and a file that is damaged look alike here, so each is read again.
            Reading::Unsure(why)
            | Reading::Unread { why, .. }
            | Reading::NoChain { file: Err(why) } => return Err(Stays::Unread(why)),
            Reading::NoChain { file: Ok(_) } => {
                return Err(Stays::Answered(String::from(
                    "the revision that the start published gives its zone no journal",
                )));
            }
        };
        let head = replayed.head_of(&row.zone);
        if let Some(why) = unproved(&row.command, row.place, checksum, &chain, &file, head) {
            return Err(Stays::Answered(why));
        }
        let mut places = vec![row.place];
        if file.journal() != row.place.journal {
            places.push(JournalPlace {
                journal: file.journal(),
                sequence: row.place.sequence,
            });
        }
        for place in places {
            match self.control.holder_of(place) {
                Ok(Some(other)) if other != row.command => {
                    return Ok(StartSettled::Disagrees(format!(
                        "its frame is at its place {}, and the ledger gives that place to {other}",
                        place.sequence
                    )));
                }
                Ok(_) => {}
                Err(error) => {
                    let why = format!("the ledger cannot give the holder of its place: {error}");
                    return Err(match error {
                        state::StoreError::Unreadable { .. } => Stays::Answered(why),
                        _ => Stays::Unread(why),
                    });
                }
            }
        }
        let version = self.historical_version(&row.zone, row.revision, row.place, &file)?;
        let octets = match version.as_deref() {
            Some(version) => Some(
                super::super::record_submit::version_octets(version)
                    .ok_or_else(|| Stays::Answered(String::from("the version does not read")))?,
            ),
            None => None,
        };
        // A body for a row that holds no outcomes, which settles nothing: the ledger answers that
        // the row settled otherwise, or holds no row of the command.
        let empty = state::AnswerBody::new(b"{}".to_vec())
            .ok_or_else(|| Stays::Answered(String::from("an empty answer does not build")))?;
        let settlement = |stored: &state::RecordChange| {
            let outcomes = match stored.result() {
                state::RecordResult::Pending { outcomes, .. }
                | state::RecordResult::Settled {
                    settled: state::RecordSettled::Applied { outcomes, .. },
                    ..
                } => Some(outcomes),
                state::RecordResult::Settled { .. } => None,
            };
            let body = outcomes.and_then(|outcomes| {
                state::AnswerBody::new(record_answer::change_body(
                    &row.command,
                    record_answer::ChangeResult::Applied {
                        version: version.as_deref(),
                    },
                    outcomes,
                ))
            });
            state::RecordSettlement::Applied {
                version: octets.map(state::RecordsVersion::new),
                body: body.unwrap_or_else(|| empty.clone()),
            }
        };
        Ok(self.settle_at_start(&row.key, &row.command, &settlement, now))
    }

    /// Take `row` out of the entry of its zone. Where no other row waits there, a command that the
    /// start holds beside it holds the zone until the next start, and else the entry goes. With
    /// `holds`, the command of `row` is the first of them.
    /// Whether the entry went.
    fn leave_recovering(&self, row: &Recovering, holds: bool) -> bool {
        let mut owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = Some(row.zone.clone());
        let Some(Owed::Recovering(held)) = owed.get_mut(&key) else {
            return false;
        };
        let before = held.rows.len();
        held.rows.retain(|other| other.command != row.command);
        if held.rows.len() == before {
            return false;
        }
        if holds {
            held.also.insert(0, row.command.clone());
        }
        if !held.rows.is_empty() {
            return false;
        }
        match held.also.first().cloned() {
            Some(command) => {
                owed.insert(key, Owed::started(command, Until::NextStart));
                false
            }
            None => owed.remove(&key).is_some(),
        }
    }

    /// `row` becomes a row that a start left, which the next start decides once the cause that `why`
    /// names is gone. Its head stays held.
    fn wait_again(&self, row: &Recovering, why: &str) {
        tracing::warn!(command = %row.command, zone = %row.zone, %why, "a change of records waits for the next start, and its zone takes no change of its journal until then");
        self.leave_recovering(row, true);
    }
}

/// Whether `torn`, the short frames that the replay of the start cut and synced, holds the one of
/// `row`: in its zone and its journal, right after the transaction before its place.
fn cut_its_frame(row: &Recovering, torn: &[(zone::ZoneId, [u8; 16], u64)]) -> bool {
    let before = row.place.sequence.saturating_sub(1);
    torn.iter().any(|(zone, journal, last)| {
        *zone == row.zone && *journal == row.place.journal && *last == before
    })
}

/// Why the replay that published `chain`, the chain of a zone under the revision that it published,
/// with `file`, the file of its current journal read again, and `head`, the head that it replayed
/// for the zone, does not serve the frame of `command` at `place` with `checksum`, or `None` where
/// it does. The chain must read the place through cuts alone, so a remake that reaches the same
/// sequence again does not count. The head must be in the current journal, at or past the place,
/// past the floor of the chain, and the frame there must be whole, of kind change, with the digest
/// of the command and the checksum that the recovery saw.
fn unproved(
    command: &tadoru_core::CommandId,
    place: JournalPlace,
    checksum: [u8; 32],
    chain: &Chain,
    file: &FileOf,
    head: Option<Head>,
) -> Option<String> {
    let sequence = place.sequence;
    if !matches!(
        chain.behind(place.journal, sequence),
        Behind::Current | Behind::Cuts
    ) {
        return Some(String::from(
            "the chain of the revision that the start published does not read its place",
        ));
    }
    let Some(Head::At { place: at, .. }) = head else {
        return Some(String::from(
            "the replay of the start set no head of its zone",
        ));
    };
    if at.journal != chain.current() || at.journal != file.journal() || at.sequence < sequence {
        return Some(String::from(
            "the head that the replay of the start set is not past its place in the current journal",
        ));
    }
    if chain.floor().sequence >= sequence {
        return Some(String::from(
            "the files of the revision that the start published hold its place",
        ));
    }
    let digest = super::super::updates::command_digest(command);
    match file.frame(sequence) {
        Some(frame)
            if frame.digest == digest
                && frame.kind == zone::journal::Kind::Change
                && frame.checksum == checksum =>
        {
            None
        }
        _ => Some(String::from(
            "the journal holds another frame at its place than the one the recovery read",
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
