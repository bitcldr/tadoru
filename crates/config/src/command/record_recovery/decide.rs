//! The decision of a pending change of records against what a start read of the journal of its
//! zone (ADR-095 Decision 6, step 1, as ADR-170 amends it). It reads no file and no database.

use state::JournalPlace;
use tadoru_core::CommandId;
use zone::journal::Kind;

use super::super::record_answer;
use super::super::remake::hex;
use super::super::updates::command_digest;
use super::reading::{End, Reading, stop_reason};
use crate::journal::chain::Behind;

/// The problem of a command that a start settles `failed`, where the journal holds no whole frame
/// at its place, and nothing past it.
pub(super) const NO_FRAME: &str =
    "the start found no frame of the change at its place in the journal";
/// The problem of a command that a start settles `failed`, where the frame at its place is of
/// another command. One sequence holds one frame, and a cut copies it as it is.
pub(super) const OTHER_FRAME: &str = "another command's frame holds its place in the journal";
/// The problem of a command that a start settles `failed` after its replay cut a torn frame at its
/// place, right after the transaction before it (task 8b).
pub(super) const TORN_CUT: &str = "the start cut a torn frame at its place in the journal";
/// The problem of a command that a start settles `unknown`: no reading reaches its frame again.
pub(super) const DROPPED: &str =
    "a cut below its place, or a remake, replaced the journal of the change";
/// The detail of the stored answer `not-in-journal` (the maintainer's decision on R8P-011).
pub(super) const NOT_IN_JOURNAL: &str =
    "The start found no whole frame of this change at its place in the journal";
/// The detail of the stored answer `unknown`.
pub(super) const NOT_KNOWN: &str = "Read the records before you send the change again";

/// What a start does with a pending row (ADR-095 Decision 6 step 1, as ADR-170 amends it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Decision {
    /// The running revision does not read the journal of the row, so it stays pending until a
    /// later build (ADR-170 point 1).
    NotRead,
    /// The row stays pending, held until the next start, for this reason.
    Pending(String),
    /// The row settles `failed`, with `not-in-journal`, and this problem of its command.
    Failed(&'static str),
    /// The row settles `unknown`, with this problem of its command.
    Unknown(&'static str),
    /// A whole frame of the command at its place, in the current journal `current`, with
    /// `checksum`: the replay of the start decides it.
    Candidate {
        current: [u8; 16],
        checksum: [u8; 32],
    },
    /// The intended journal is current, its last whole frame is just before the place, and a short
    /// frame follows: the replay of the start cuts it, and then the row settles `failed`.
    Torn,
    /// The zone stops for this reason, and the row stays pending.
    Stop(String),
}

/// The decision of the pending row of `command` at `place`, whose place `journal_places` gives to
/// `holder`, from `reading`. `holder_of` gives the holder of a place of the current journal where
/// a cut replaced the intended one: a read of the ledger, which can fail.
///
/// The rules come in this order. A zone that the running revision does not read keeps the row
/// pending (ADR-170 point 1). A cut below the place or a remake settles it `unknown`. A base of the
/// current journal at or past the place stops the zone (point 2), before any other reason that the
/// file does not read. Then the frame at the place decides. A row never settles `failed` or
/// `unknown` where the ledger gives its place to its own command, or where the journal holds a
/// frame of the command at another place: the zone stops instead (R8A-004, R8AA-005).
pub(super) fn decide(
    command: &CommandId,
    place: JournalPlace,
    holder: Option<&CommandId>,
    reading: &Reading,
    holder_of: &dyn Fn(JournalPlace) -> Result<Option<CommandId>, String>,
) -> Decision {
    let (journal, sequence) = (place.journal, place.sequence);
    let chain = match reading {
        Reading::NoChain { .. } => return Decision::NotRead,
        Reading::Unsure(why) => return Decision::Pending(why.clone()),
        Reading::Unread { chain, .. } | Reading::Read { chain, .. } => chain,
    };
    let stop = |what: String| Decision::Stop(stop_reason(command, &what));
    let own = holder == Some(command);
    let digest = command_digest(command);
    let file = match reading {
        Reading::Read { file, .. } => Some(file),
        _ => None,
    };
    // Where the journal or the ledger says that the command landed, no negative result settles.
    let negative = |result: Decision, held: bool| -> Decision {
        let elsewhere = file.map_or(&[][..], |file| file.of_digest(&digest));
        match (held, elsewhere) {
            (true, _) => stop(format!(
                "the ledger gives its place {sequence} of journal {} to it, and the journal \
                 holds no frame of it there",
                hex(&journal)
            )),
            (false, [_, ..]) => stop(format!(
                "the journal holds a frame of it at {elsewhere:?}, and no whole frame of it at \
                 its place {sequence}"
            )),
            (false, []) => result,
        }
    };
    match chain.behind(journal, sequence) {
        Behind::Unlinked => return Decision::NotRead,
        Behind::Dropped => return negative(Decision::Unknown(DROPPED), own),
        Behind::Current | Behind::Cuts => {}
    }
    let base = match reading {
        Reading::Read { file, .. } => Some(file.base()),
        Reading::Unread { base, .. } => *base,
        _ => None,
    };
    let current = file.map_or(chain.current(), |file| file.journal());
    if let Some(base) = base.filter(|base| *base >= sequence) {
        return stop(format!(
            "the base {base} of journal {} is at or past its place {sequence}, and no writer \
             moves a base past a change that waits",
            hex(&current)
        ));
    }
    let file = match (reading, file) {
        (_, Some(file)) => file,
        (Reading::Unread { why, .. }, None) => return Decision::Pending(why.clone()),
        _ => return Decision::NotRead,
    };
    // The command that the ledger gives the place in the current journal, where a cut replaced
    // the intended one.
    let in_current = || -> Result<Option<CommandId>, String> {
        match current == journal {
            true => Ok(holder.cloned()),
            false => holder_of(JournalPlace {
                journal: current,
                sequence,
            }),
        }
    };
    match file.frame(sequence) {
        Some(frame) if frame.digest == digest && frame.kind == Kind::Change => {
            for found in [Ok(holder.cloned()), in_current()] {
                match found {
                    Ok(Some(other)) if other != *command => {
                        return stop(format!(
                            "its frame is at its place {sequence}, and the ledger gives that place \
                             to {other}"
                        ));
                    }
                    Ok(_) => {}
                    Err(why) => {
                        return Decision::Pending(format!(
                            "the ledger cannot give the holder of its place: {why}"
                        ));
                    }
                }
            }
            Decision::Candidate {
                current,
                checksum: frame.checksum,
            }
        }
        Some(frame) if frame.digest == digest => stop(format!(
            "a frame of kind {} at its place {sequence} carries its digest",
            frame.kind
        )),
        Some(_) => match in_current() {
            Ok(held) => negative(
                Decision::Failed(OTHER_FRAME),
                own || held.as_ref() == Some(command),
            ),
            Err(why) => Decision::Pending(format!(
                "the ledger cannot give the holder of its place: {why}"
            )),
        },
        None if current != journal => stop(format!(
            "journal {} replaces journal {} at a point at or past {sequence}, and lacks transaction \
             {sequence}",
            hex(&current),
            hex(&journal)
        )),
        None if file.last().saturating_add(1) != sequence => Decision::Pending(format!(
            "the journal ends at {}, which is not the transaction just before its place \
             {sequence}",
            file.last()
        )),
        None => match file.end {
            End::Whole => negative(Decision::Failed(NO_FRAME), own),
            End::Short => negative(Decision::Torn, own),
            End::Damaged => Decision::Pending(format!(
                "the journal is damaged after transaction {}",
                file.last()
            )),
        },
    }
}

/// The settlement `failed` of a start for `command`, with the stored answer `500`
/// `not-in-journal` and `problem` as the problem of the command. `None` where the answer does not
/// build, which is a defect of this build.
pub(super) fn not_in_journal(
    command: &CommandId,
    problem: &str,
) -> Option<state::RecordSettlement> {
    let body = record_answer::problem_body("not-in-journal", 500, NOT_IN_JOURNAL, command, None)
        .and_then(state::AnswerBody::new)?;
    Some(state::RecordSettlement::Failed {
        status: state::ProblemStatus::new(500)?,
        problem: problem.to_owned(),
        body,
    })
}

/// The settlement `unknown` of a start for `command`, with the stored answer `500` `unknown` and
/// `problem` as the problem of the command, after "the outcome is not known: ". `None` where the
/// answer does not build.
pub(super) fn unknown(command: &CommandId, problem: &str) -> Option<state::RecordSettlement> {
    let body = record_answer::problem_body("unknown", 500, NOT_KNOWN, command, None)
        .and_then(state::AnswerBody::new)?;
    Some(state::RecordSettlement::Unknown {
        problem: problem.to_owned(),
        body,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
