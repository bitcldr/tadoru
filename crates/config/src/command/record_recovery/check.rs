//! The check of a settled change of records against what a start read of the journal of its zone,
//! before any repair of its command (ADR-095 Decision 6, R8P-001). It reads no file and no
//! database.

// The recovery of `recover` reads it from task 8a4d on.
#![cfg_attr(not(test), allow(dead_code))]

use state::{JournalPlace, PlacedResult};
use tadoru_core::CommandId;
use zone::journal::Kind;

use super::super::remake::hex;
use super::super::updates::command_digest;
use super::reading::{End, Reading, stop_reason};

/// What a settled row that names a place is, for its check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settled {
    Applied,
    Failed,
    Unknown,
}

impl Settled {
    /// The settled result of `result`, or `None` for a pending row, which is decided rather than
    /// checked.
    pub(super) fn of(result: PlacedResult) -> Option<Self> {
        match result {
            PlacedResult::Pending => None,
            PlacedResult::Applied => Some(Self::Applied),
            PlacedResult::Failed => Some(Self::Failed),
            PlacedResult::Unknown => Some(Self::Unknown),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// What the check of a settled row found (R8P-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Check {
    /// The journal agrees with the row, so a command of it at `received` can be repaired.
    Agrees,
    /// The journal does not say, for this reason: no repair, and no stop.
    Unread(String),
    /// The journal and the row disagree, so the zone stops for this reason.
    Stop(String),
}

/// The check of the settled row of `command` at `place`, settled as `settled`, against `reading`
/// (R8P-001). The frames of the command in the current file must be its place alone, where the
/// row is `applied`, the chain reads its place and the place is past the base of the file, and
/// none otherwise. A zone with no chain serves no frame of its journal now, but a later revision
/// can bind the journal of its file again, so a `failed` or `unknown` row must find no frame of
/// its command there either (R8B-001). An `applied` row of such a zone agrees.
pub(super) fn check(
    command: &CommandId,
    settled: Settled,
    place: JournalPlace,
    reading: &Reading,
) -> Check {
    let (journal, sequence) = (place.journal, place.sequence);
    let digest = command_digest(command);
    let (chain, file) = match reading {
        Reading::NoChain { .. } if settled == Settled::Applied => return Check::Agrees,
        Reading::NoChain { file: Ok(None) } => return Check::Agrees,
        Reading::NoChain { file: Err(why) } => return Check::Unread(why.clone()),
        Reading::NoChain {
            file: Ok(Some(file)),
        } => {
            let found = file.of_digest(&digest);
            return match found {
                [] if file.end == End::Damaged => Check::Unread(format!(
                    "the journal is damaged after transaction {}",
                    file.last()
                )),
                [] => Check::Agrees,
                _ => Check::Stop(stop_reason(
                    command,
                    &format!(
                        "the ledger holds it {} at sequence {sequence} of journal {}, and the \
                         journal of its zone, which a later revision can read again, holds a \
                         frame of it at {found:?}",
                        settled.label(),
                        hex(&journal)
                    ),
                )),
            };
        }
        Reading::Unsure(why) => {
            return Check::Stop(stop_reason(
                command,
                &format!("the start cannot check it: {why}"),
            ));
        }
        Reading::Unread { why, .. } => return Check::Unread(why.clone()),
        Reading::Read { chain, file } => (chain, file),
    };
    let found = file.of_digest(&digest);
    let held = |what: String| {
        Check::Stop(stop_reason(
            command,
            &format!(
                "the ledger holds it {} at sequence {sequence} of journal {}, and {what}",
                settled.label(),
                hex(&journal)
            ),
        ))
    };
    let expected =
        settled == Settled::Applied && chain.counts(journal, sequence) && sequence > file.base();
    match (expected, file.frame(sequence)) {
        (false, _) if found.is_empty() && file.end == End::Damaged => Check::Unread(format!(
            "the journal is damaged after transaction {}",
            file.last()
        )),
        (false, _) if found.is_empty() => Check::Agrees,
        (false, _) => held(format!("the journal holds a frame of it at {found:?}")),
        (true, Some(frame)) if frame.digest == digest && frame.kind == Kind::Change => {
            match found == [sequence] {
                true => Check::Agrees,
                false => held(format!("the journal holds a frame of it at {found:?}")),
            }
        }
        (true, Some(frame)) if frame.digest == digest => {
            held(format!("the frame there is of kind {}", frame.kind))
        }
        (true, Some(_)) => held("the frame there is of another command".to_owned()),
        (true, None) if file.end == End::Damaged && file.last() < sequence => Check::Unread(
            format!("the journal is damaged after transaction {}", file.last()),
        ),
        (true, None) => held("the journal holds no frame there".to_owned()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
