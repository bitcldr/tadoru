//! The audit of `accept`, `raise` and `reset`: the audit row that `control.sqlite` keeps, the rule
//! that settles an audit row left at `received`, and the settle that every writer of the witness
//! runs before it writes.
//!
//! A command writes its audit row first, at `received` (step 1). It writes its rows and its entry
//! in `applied` in one transaction of the part `serials` (step 2). It settles the audit row as
//! `applied` (step 3). A crash between the steps leaves an audit row at `received`, an entry
//! `open`, or both, and [`settle_witness_commands`] settles them before any other write.

use super::applied::{AppliedCommand, AppliedEntry, AppliedState};
use super::intent::{WitnessCommandKind, WitnessContent, WitnessIntent};
use super::{SerialWitness, WitnessFile, apex_text, hex};
use crate::ControlStore;
use crate::error::StoreError;
use tadoru_core::UnixSeconds;

/// The longest summary of an intent in an audit row, in characters. The rows of the intent stay
/// whole beside it, and the summary names how many it leaves out.
pub const MAX_SUMMARY: usize = 1024;

/// Where the audit row of a command stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditState {
    /// Step 1 is done, and the row waits for its settle.
    Received,
    /// The command landed.
    Applied,
    /// The command did not land. The operator runs it again.
    Failed,
    /// Nothing proves what the command did. The settle logs the command and its intended rows.
    Unknown,
}

impl AuditState {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn from_label(label: &str) -> Option<Self> {
        match label {
            "received" => Some(Self::Received),
            "applied" => Some(Self::Applied),
            "failed" => Some(Self::Failed),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// The settle of the entry in `applied` that copies this one, or `None` for `Received`.
    pub fn entry_state(self) -> Option<AppliedState> {
        match self {
            Self::Received => None,
            Self::Applied => Some(AppliedState::Applied),
            Self::Failed => Some(AppliedState::Failed),
            Self::Unknown => Some(AppliedState::Unknown),
        }
    }

    /// The settle of an audit row that copies the settled entry `state`, or `None` for `Open`.
    fn of_entry(state: AppliedState) -> Option<Self> {
        match state {
            AppliedState::Open => None,
            AppliedState::Applied => Some(Self::Applied),
            AppliedState::Failed => Some(Self::Failed),
            AppliedState::Unknown => Some(Self::Unknown),
        }
    }
}

/// The audit row of a command in `control.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessAudit {
    pub command: [u8; 16],
    /// Who ran it, such as `uid:1000`.
    pub actor: String,
    /// The lineage of the witness that the command writes to.
    pub lineage: [u8; 16],
    /// The mark of a lost history of that witness at step 1.
    pub history_lost: Option<UnixSeconds>,
    /// The intent whole: the kind, and each apex with its old and new row. Its fingerprint is the
    /// fingerprint of the row, which the read checks.
    pub intent: WitnessIntent,
    /// The intent in words, at most [`MAX_SUMMARY`] characters, for a person and the log.
    pub summary: String,
    pub state: AuditState,
    pub received_at: UnixSeconds,
    /// When the row settled, or `None` while it is `received`.
    pub settled_at: Option<UnixSeconds>,
}

impl WitnessAudit {
    /// The kind of the command.
    pub fn kind(&self) -> WitnessCommandKind {
        self.intent.kind
    }

    /// What step 2 holds of this audit row.
    pub fn applied_command(&self) -> AppliedCommand {
        AppliedCommand {
            command: self.command,
            kind: self.intent.kind,
            lineage: self.lineage,
            history_lost: self.history_lost,
            fingerprint: self.intent.fingerprint(),
        }
    }
}

/// The intent in words: the kind, then each apex with its rows, cut to [`MAX_SUMMARY`] characters
/// with the count of the rows that it leaves out.
pub(crate) fn summary(intent: &WitnessIntent) -> String {
    let side = |side: &Option<WitnessContent>| match side {
        None => String::from("no row"),
        Some(row) => format!(
            "F {} W {} {} version {} {}",
            row.first,
            row.serial,
            row.digest
                .map_or_else(|| String::from("no digest"), |digest| hex(&digest)),
            row.digest_version,
            row.state.label()
        ),
    };
    let mut text = String::from(intent.kind.label());
    for (at, row) in intent.rows.iter().enumerate() {
        let expire = |expire: Option<u32>| {
            expire.map_or_else(|| String::from("unknown"), |expire| expire.to_string())
        };
        let stated = row
            .stated
            .map(|stated| format!(", stated expire {stated}"))
            .unwrap_or_default();
        let stated_old = row
            .stated_old
            .map(|arc| format!(", stated old serials {arc}"))
            .unwrap_or_default();
        let quarantine = row
            .quarantine
            .map(|written| {
                let past = written
                    .new
                    .old
                    .map(|arc| format!(" and past {arc}"))
                    .unwrap_or_default();
                format!(
                    ", whole zone until {} counting expire {}{past}",
                    written.new.until,
                    expire(written.new.max_expire)
                )
            })
            .unwrap_or_default();
        let line = format!(
            "; {}: {} -> {}{stated}{stated_old}{quarantine}",
            apex_text(&row.apex).unwrap_or_else(|| hex(&row.apex)),
            side(&row.old),
            side(&row.new)
        );
        let tail = format!("; and {} more", intent.rows.len() - at);
        if text.len() + line.len() + tail.len() > MAX_SUMMARY {
            text.push_str(&tail);
            return text;
        }
        text.push_str(&line);
    }
    text
}

/// How the audit row `audit` settles, against the witness that the settle finds: its store row
/// `file` and the entry that `applied` holds for the id of the command, or `None`. It reads the
/// id and compares no values of the rows, because another writer can change the rows after the
/// command. A settled row keeps its state.
///
/// | The witness that the settle finds                              | The audit row settles |
/// | -------------------------------------------------------------- | --------------------- |
/// | Another lineage, or another mark of a lost history             | `Unknown`             |
/// | The same lineage, no entry                                     | `Failed`              |
/// | An entry of another id, lineage or fingerprint                 | `Unknown`             |
/// | The entry, settled already                                     | as the entry settled  |
/// | The entry, open                                                | `Applied`             |
///
/// Absence proves failure only in the store that the command wrote. A store made again after a loss
/// has another lineage and lost its `applied`, so an absent id there proves nothing. An entry that
/// settled, such as `unknown` because a restore replaced its audit row, keeps that settle: an audit
/// row that comes back later does not lift it to `applied`.
pub fn settle_of(
    audit: &WitnessAudit,
    file: &WitnessFile,
    entry: Option<&AppliedEntry>,
) -> AuditState {
    if audit.state != AuditState::Received {
        return audit.state;
    }
    if file.lineage != audit.lineage || file.history_lost != audit.history_lost {
        return AuditState::Unknown;
    }
    let Some(entry) = entry else {
        return AuditState::Failed;
    };
    if entry.command != audit.command
        || entry.lineage != audit.lineage
        || entry.fingerprint != audit.intent.fingerprint()
    {
        return AuditState::Unknown;
    }
    AuditState::of_entry(entry.settled).unwrap_or(AuditState::Applied)
}

/// One settle that [`settle_witness_commands`] made, for its log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledCommand {
    pub command: [u8; 16],
    pub state: AuditState,
    /// The summary of the intent from the audit row, or `None` for an entry that had none.
    pub summary: Option<String>,
}

/// The settle that every writer of the witness runs before it writes: the start, each audited
/// command, and a restore. It gives each settle that it made, for the log.
///
/// 1. Each audit row at `received` settles by [`settle_of`], the audit row first, and then its
///    open entry takes the same state.
/// 2. Each entry still open takes the state of its audit row where that row settled: a crash came
///    between the two settles.
/// 3. Each entry still open with no audit row settles `unknown`, for good. Its audit row was lost
///    with a `control.sqlite` made again, so nothing proves what it did, and an open entry would
///    hold every later command.
pub fn settle_witness_commands(
    control: &ControlStore,
    witness: &SerialWitness,
    now: UnixSeconds,
) -> Result<Vec<SettledCommand>, StoreError> {
    let mut settled = Vec::new();
    settle_witness_commands_into(control, witness, now, &mut settled).map(|()| settled)
}

/// [`settle_witness_commands`], with each settle pushed into `settled` as soon as it is written. So
/// where a later write fails, `settled` still names each settle that stands, for the log. The next
/// writer settles the rest.
pub fn settle_witness_commands_into(
    control: &ControlStore,
    witness: &SerialWitness,
    now: UnixSeconds,
    settled: &mut Vec<SettledCommand>,
) -> Result<(), StoreError> {
    let file = witness.file()?;
    for audit in control.received_witness_commands()? {
        let entry = witness.applied(audit.command)?;
        let state = settle_of(&audit, &file, entry.as_ref());
        control.settle_witness_command(audit.command, state, now)?;
        settled.push(SettledCommand {
            command: audit.command,
            state,
            summary: Some(audit.summary),
        });
    }
    for entry in witness.open_applied()? {
        let (state, summary) = match control.witness_command(entry.command)? {
            None => (AuditState::Unknown, None),
            Some(audit) if audit.state == AuditState::Received => continue,
            Some(audit) => (audit.state, Some(audit.summary)),
        };
        if let Some(entry_state) = state.entry_state() {
            witness.settle_applied(entry.command, entry_state, now)?;
        }
        if !settled.iter().any(|done| done.command == entry.command) {
            settled.push(SettledCommand {
                command: entry.command,
                state,
                summary,
            });
        }
    }
    Ok(())
}

/// The settle of each audit row at `received` in `ledger`, the `control.sqlite` that a restore
/// puts in place, at `now`. A restore runs it before it merges the copy of the witness, and gives
/// each settle for the log.
///
/// Each such row settles `unknown`, by its own rule and not by [`settle_of`]. It belongs to a
/// ledger that the restore replaced, and its command wrote a witness that this one is not: the
/// node of the archive, maybe after the backup. So an id that `applied` here does not hold proves
/// no failure, and an entry here proves no landing. The ledger keeps one row at `received` at a
/// time, so the settle comes before any new command.
pub fn settle_restored_witness_commands(
    ledger: &ControlStore,
    now: UnixSeconds,
) -> Result<Vec<SettledCommand>, StoreError> {
    let mut settled = Vec::new();
    for audit in ledger.received_witness_commands()? {
        ledger.settle_witness_command(audit.command, AuditState::Unknown, now)?;
        settled.push(SettledCommand {
            command: audit.command,
            state: AuditState::Unknown,
            summary: Some(audit.summary),
        });
    }
    Ok(settled)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
