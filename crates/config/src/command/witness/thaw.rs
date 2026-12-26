//! The thaw against the serial witness.
//!
//! A thaw stays one frame from the frozen head H, and its record binds its serial to the mark
//! that the generation commits. So the thaw chooses its serial before its record, from the row of
//! the apex of the edited zone, and the serve gate of its generation then judges that serial
//! `Same` or `Ahead`.

use dns_proto::Serial;
use zone::{Judgment, MoveReason, ThawStop, WitnessStop, Witnessed};

use super::super::ConfigManager;
use super::gate::{system_time, witnessed_of};
use super::{Stop, apex_of, witnessed};

/// Why a thaw must move its serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum ThawCause {
    /// The judgment moves the candidate past the row, for this reason.
    Row(MoveReason),
    /// The candidate is at or past the bound from the first serial `first` of the row.
    Bound { first: Serial },
    /// The row passes the candidate, and only the rule without the witness needs a serial ahead of
    /// H.
    Head,
}

/// What the serial witness says of the serial of a thaw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum ThawJudged {
    /// The process holds no witness, the edited zone is turned off, or the seed of a first start
    /// owes the row of the apex: the rules without the witness alone.
    Unjudged,
    /// The zone has a signing policy, so the row is of its signed version and not of the files. The
    /// change takes the serial of the next version from the row itself, or a hold keeps the row as it
    /// is. So the serial of the files counts from H alone.
    SourceOnly,
    /// A stop of the witness holds the apex of the edited zone whatever the thaw writes: a fenced
    /// row, a row past the bound, or no row in a store whose history is lost. The thaw is refused
    /// with its reason, before its record.
    Held { reason: String },
    /// The serial as written serves: it passes the row, and the rule without the witness against H.
    AsWritten,
    /// The thaw must write `to`: ahead of H in one step, and ahead of the row at `witness` inside
    /// the bound where the apex has a row, for `cause`.
    Move {
        to: Serial,
        witness: Option<Serial>,
        cause: ThawCause,
    },
    /// No serial serves in one frame from H, for `stop`, with the first serial and the serial of
    /// the row.
    Stopped {
        stop: ThawStop,
        first: Serial,
        witness: Serial,
    },
}

impl ConfigManager {
    /// The judgment of the serial of a thaw of `candidate`, the zone that the edited files make,
    /// from the frozen head `head`, by `scheme` at the time `now`. `same_as_freeze` says that its
    /// records are those of the zone at the freeze, so the rule without the witness takes the
    /// serial of the freeze. Nothing is written.
    pub(in crate::command) fn judge_thaw(
        &self,
        candidate: &zone::Zone,
        same_as_freeze: bool,
        head: Serial,
        scheme: zone::SerialScheme,
        now: i64,
    ) -> ThawJudged {
        let witness = self.witness_lock();
        let Some(held) = witness.as_ref() else {
            return ThawJudged::Unjudged;
        };
        // A zone turned off serves nothing, and the witness does not cover it: the serve gate
        // judges it as it is turned on again.
        if !witnessed(candidate) {
            return ThawJudged::Unjudged;
        }
        let apex = apex_of(candidate);
        let row = held.rows.get(&apex);
        // A stop of the witness at the apex, as an edit of the frozen zone to another apex meets
        // it: the thaw would commit and publish the zone stopped.
        // The hold of a primary alone is no such stop: the records change, and the zone stays held.
        match held.stop_of(candidate) {
            Some(Stop::Signing(_)) if held.protected().is_held_alone(candidate) => {
                return ThawJudged::SourceOnly;
            }
            Some(Stop::Lasting(reason) | Stop::Spent(reason) | Stop::Signing(reason)) => {
                return ThawJudged::Held { reason };
            }
            Some(Stop::Waits(_)) | None => {}
        }
        if candidate.overrides().signing().is_some() {
            return ThawJudged::SourceOnly;
        }
        if held.seed_owed && row.is_none() {
            return ThawJudged::Unjudged;
        }
        let row = row.and_then(witnessed_of);
        thaw_by_row(
            (row.as_ref(), held.lost),
            (candidate.soa().serial, candidate.digest()),
            same_as_freeze,
            (head, scheme),
            system_time(now),
        )
    }
}

/// [`ConfigManager::judge_thaw`] by the row of the apex alone, for a zone that the witness covers and
/// no stop holds. `lost` says that the history of the witness is lost.
fn thaw_by_row(
    (row, lost): (Option<&Witnessed>, bool),
    (serial, digest): (Serial, zone::ContentDigest),
    same_as_freeze: bool,
    (head, scheme): (Serial, zone::SerialScheme),
    at: std::time::SystemTime,
) -> ThawJudged {
    let judged = Witnessed::judge(row, lost, (serial, digest), scheme, at);
    // The rule without the witness: a change of the records moves the serial ahead of H.
    let ahead_of_head = same_as_freeze || serial.is_ahead_of(head);
    let (wanted, cause) = match judged {
        Judgment::Same | Judgment::Ahead if ahead_of_head => return ThawJudged::AsWritten,
        Judgment::Same | Judgment::Ahead => (scheme.next(head, at), ThawCause::Head),
        Judgment::MovePast { to, reason } => (to, ThawCause::Row(reason)),
        // The edit passes the bound, or no move has room: a serial past the row where one has
        // room, and else the stop that `thaw_to` gives.
        Judgment::Stop(WitnessStop::Bound) => {
            let (first, last) = row.map_or((serial, serial), |row| (row.first(), row.serial()));
            (scheme.next(last, at), ThawCause::Bound { first })
        }
        // A fenced row and a lost history stop the zone above, before its judgment.
        Judgment::Stop(WitnessStop::Fenced | WitnessStop::HistoryLost) => {
            return ThawJudged::Unjudged;
        }
    };
    match row {
        Some(row) => match row.thaw_to(head, wanted) {
            Ok(to) => ThawJudged::Move {
                to,
                witness: Some(row.serial()),
                cause,
            },
            Err(stop) => ThawJudged::Stopped {
                stop,
                first: row.first(),
                witness: row.serial(),
            },
        },
        // No row: the first serial of the apex is the one that the thaw writes.
        None => ThawJudged::Move {
            to: match wanted.is_ahead_of(head) {
                true => wanted,
                false => head.plus(1),
            },
            witness: None,
            cause,
        },
    }
}

/// Whether a thaw of `zone` from the frozen head `head` needs `--serial-bump` with the row `row` as
/// it is. The scheme and the time choose only the serial of the move. Where the answer is not sure,
/// it is yes, because a bump that nothing needs moves no serial.
pub(super) fn needs_bump(
    zone: &zone::Zone,
    head: Serial,
    (row, lost): (Option<&Witnessed>, bool),
) -> bool {
    let (serial, digest) = (zone.soa().serial, zone.digest());
    let same_as_freeze = serial == head
        && row.is_some_and(|row| row.serial() == head && row.digest() == Some(digest));
    let by = (head, zone::SerialScheme::default());
    let judged = thaw_by_row(
        (row, lost),
        (serial, digest),
        same_as_freeze,
        by,
        std::time::SystemTime::UNIX_EPOCH,
    );
    judged != ThawJudged::AsWritten
}
