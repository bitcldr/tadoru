//! The prune: the delete of the oldest segments by age, by size and by count.
//!
//! The prune walks the numbered segments by number, the open one and the newest left out, and
//! deletes from the oldest. It stops at the first that is not covered, or that no bound takes, so
//! no delete is in the middle of the log: a start reads a delete in the middle as a loss. A segment
//! is covered where its input is known in full and the seals cover each frame of input in it. A
//! file with no number has no place in the order. Where its whole scan read and it holds no input,
//! it goes before any numbered segment by size, and by age once the end of the day of its folder
//! is past the days of retention.
//!
//! One delete is out of the order of the numbers: a part of a segment that a redaction wrote as
//! parts. The parts past the first take numbers past the open segment of that time, so their rows
//! are older than those of the segments of the numbers between. Where the walk stops, the days
//! still take such a part `S`: it holds rows and is past its days, the seals cover it, its number
//! is below the segment of the floor, no split holds it, and each segment of rows of a lower number
//! that stands holds ids above the first id of `S`. A segment of no row is no witness. The start
//! reads only the segment of the floor and of the last seal for a loss, and each Lost gap of a split
//! stays in its first part, so such a delete reads as no loss. An ordinary segment, whose ids rise
//! with its number, never passes that test, also after a step of the clock back. A segment that a
//! split holds stops the walk, as one that waits for the seals does.

use crate::durable::{BackupsOut, DurableError, Tree};
use crate::frame::{HeadBound, Position};
use crate::segment::{Known, Place, ROOM_STEP, remove_segment};

use super::Account;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::retention::prune";

const DAY_MS: i64 = 24 * 3_600_000;

/// The bound by which a segment went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    Days,
    Size,
    Count,
}

/// What one prune asks.
#[derive(Debug, Clone, Copy)]
pub struct Ask {
    /// The wall clock, in milliseconds since the Unix epoch.
    pub now: i64,
    /// The days of retention.
    pub days: u32,
    /// The floor of coverage: the last position that the durable seals cover for a start.
    pub floor: Option<Position>,
    /// The open segment, which never goes.
    pub open: Option<Place>,
    /// Keep the newest numbered segment, as before a start, which takes it up again.
    pub keep_newest: bool,
    /// The carrier: the newest segment whose head holds a bound, where the head of the open
    /// segment holds none. While a roll still fits, the target of the size takes neither it nor
    /// any after it. So it carries the bound until a newer head with one is durable. The days, the
    /// count and the limit still take it. So it never keeps rows past their days, and never stops
    /// the log.
    pub keep: Option<u64>,
    /// The slots of the count to free: the oldest covered segments go until this many more
    /// segment files fit under the most, so the next one can open, or the parts of a split that
    /// waits for slots can be written. Zero frees none.
    pub slots: u64,
    /// The source of the split whose parts ask `slots`, where they do: once the prune takes it,
    /// the split counts as gone, so the prune frees no more slots for it.
    pub source: Option<u64>,
}

/// What one prune did.
#[derive(Debug, Default)]
pub struct Pruned {
    /// Each segment that went, with its number where it has one, and the bound that took it.
    pub deleted: Vec<(Place, Option<u64>, Bound)>,
    /// The delete that failed, which the next prune tries again.
    pub failed: Option<DurableError>,
}

/// Why the segment `known` goes at `ask`, if it does, before its coverage is checked.
fn due(
    account: &Account,
    known: &Known,
    ask: &Ask,
    (unnumbered, slots): (bool, u64),
) -> Option<Bound> {
    if past_days(known, ask, unnumbered) {
        return Some(Bound::Days);
    }
    let usage = account.usage();
    let policy = account.policy();
    if usage.bytes > policy.target {
        return Some(Bound::Size);
    }
    (count_due(account, slots) && !unnumbered).then_some(Bound::Count)
}

/// Whether the segment `known` is past the days of retention at `ask`, by the newest of its rows,
/// or with no row or no number by the end of the day of its folder.
fn past_days(known: &Known, ask: &Ask, unnumbered: bool) -> bool {
    let before = ask
        .now
        .saturating_sub(i64::from(ask.days).saturating_mul(DAY_MS));
    let newest = match (unnumbered, known.max_at) {
        (false, Some(at)) => at,
        _ => known.place.day_start().saturating_add(DAY_MS - 1),
    };
    newest < before
}

/// Whether the count takes a segment at `ask`: past the most segment files, or where the slots
/// that the prune frees do not fit under the most yet.
fn count_due(account: &Account, slots: u64) -> bool {
    let (segments, most) = (account.usage().segments, account.policy().max_segments);
    segments > most || segments.saturating_add(slots) > most
}

/// The carrier of the bound of the log, of `segments` and of the open segment whose head holds
/// `open`. It is none where that head holds a bound, as the open segment never goes. Else it is
/// the newest numbered segment whose head holds one. So no prune by the target leaves the log with
/// no head that bounds the frames that went.
#[must_use]
pub fn carrier(segments: &[Known], open: Option<HeadBound>) -> Option<u64> {
    if open.is_some_and(HeadBound::is_known) {
        return None;
    }
    segments
        .iter()
        .filter(|known| known.bound.is_some_and(HeadBound::is_known))
        .filter_map(|known| known.number)
        .max()
}

/// Whether the carrier stands against `bound` at `ask`: where the target of the size is the only
/// bound that takes it, and only while a roll still fits. The count takes it also where the size
/// takes it first. So the roll that writes a newer head with a bound can run.
fn carried(account: &Account, bound: Bound, slots: u64) -> bool {
    bound == Bound::Size && !count_due(account, slots) && account.fits(ROOM_STEP).is_ok()
}

/// Delete from `segments`, the segments of the log in its order, those that a bound takes at
/// `ask`, oldest first, through the account of `tree`, and take each one out of `segments`.
pub fn prune(
    tree: &Tree,
    out: &BackupsOut,
    account: &Account,
    segments: &mut Vec<Known>,
    ask: &Ask,
) -> Pruned {
    let mut pruned = Pruned::default();
    let newest = segments.iter().filter_map(|known| known.number).max();
    // The slots that the prune still frees: those of a split drop to none once its source goes.
    let mut slots = ask.slots;
    let mut index = 0;
    // The files with no number first, by size and by age, where they hold no input.
    while index < segments.len() {
        let known = &segments[index];
        let take =
            known.number.is_none() && known.covered(ask.floor) && Some(known.place) != ask.open;
        match take
            .then(|| due(account, known, ask, (true, slots)))
            .flatten()
        {
            Some(bound) => {
                if !delete(tree, out, account, segments, index, bound, ask, &mut pruned) {
                    return pruned;
                }
            }
            None => index += 1,
        }
    }
    loop {
        let Some(index) = segments.iter().position(|known| known.number.is_some()) else {
            return pruned;
        };
        let known = &segments[index];
        if Some(known.place) == ask.open
            || (ask.keep_newest && known.number == newest)
            || known.held
        {
            break;
        }
        let Some(bound) = due(account, known, ask, (false, slots)) else {
            break;
        };
        if ask.keep.is_some() && known.number == ask.keep && carried(account, bound, slots) {
            tracing::debug!(target: TARGET, segment = %known.place.path(), "the segment that carries the bound of the query log waits for a newer head with one");
            break;
        }
        if !known.covered(ask.floor) {
            tracing::debug!(target: TARGET, segment = %known.place.path(), ?bound, "the oldest segment of the query log waits for the seals to cover it");
            break;
        }
        let number = known.number;
        if !delete(tree, out, account, segments, index, bound, ask, &mut pruned) {
            return pruned;
        }
        if ask.source.is_some() && number == ask.source {
            slots = 0;
        }
    }
    // One pass in the order of the numbers, with the least first id of the segments of rows that
    // stand before each: a part goes only where no segment before it holds an id at or below its
    // first one.
    let mut index = 0;
    let mut least: Option<u64> = None;
    while index < segments.len() {
        let known = &segments[index];
        if older_part(known, ask, newest, least) {
            tracing::info!(target: TARGET, segment = %known.place.path(), "a part of a segment that a redaction wrote again is past its days, before segments of lower numbers");
            if !delete(
                tree,
                out,
                account,
                segments,
                index,
                Bound::Days,
                ask,
                &mut pruned,
            ) {
                return pruned;
            }
            continue;
        }
        if let (Some(_), Some(first)) = (known.number, known.first_id) {
            least = Some(least.map_or(first, |least| least.min(first)));
        }
        index += 1;
    }
    pruned
}

/// Whether `known` is a part that a redaction wrote past the open segment of its time, which the
/// days take out of the order of the numbers: it holds rows and is past its days, the seals cover
/// it, its number is below the segment of the floor, no split holds it, and it is no segment that
/// the prune keeps. `least` is the least first id of the segments of rows of lower numbers that
/// stand: each holds ids above the first id of the part. A segment of no row is no witness.
fn older_part(known: &Known, ask: &Ask, newest: Option<u64>, least: Option<u64>) -> bool {
    let (Some(number), Some(first)) = (known.number, known.first_id) else {
        return false;
    };
    ask.floor.is_some_and(|floor| number < floor.segment)
        && Some(known.place) != ask.open
        && !(ask.keep_newest && Some(number) == newest)
        && ask.keep != Some(number)
        && !known.held
        && past_days(known, ask, false)
        && known.covered(ask.floor)
        && least.is_none_or(|least| least > first)
}

/// Delete the segment at `index` of `segments` by form 5. Whether the prune goes on.
#[allow(clippy::too_many_arguments)]
fn delete(
    tree: &Tree,
    out: &BackupsOut,
    account: &Account,
    segments: &mut Vec<Known>,
    index: usize,
    bound: Bound,
    ask: &Ask,
    pruned: &mut Pruned,
) -> bool {
    let known = &segments[index];
    let (place, number) = (known.place, known.number);
    let path = place.path();
    let generation = account.generation(&path);
    match remove_segment(tree, out, place, ask.open) {
        Ok(()) => {
            tracing::info!(target: TARGET, segment = %place.path(), ?bound, "a segment of the query log went by retention");
            segments.remove(index);
            pruned.deleted.push((place, number, bound));
            true
        }
        // A segment that the account does not hold, and whose file or folder is gone, went by
        // another hand, as one that a start knew before a prune of the disk took it. It leaves
        // the list, and the prune goes on.
        Err(error) if generation.is_none() && not_found(&error) => {
            tracing::warn!(target: TARGET, segment = %place.path(), %error, "a segment of the query log is gone already, and leaves the list");
            segments.remove(index);
            pruned.deleted.push((place, number, bound));
            true
        }
        Err(error) => {
            // Where the unlink took place and a later step failed, the account took the file out
            // at the unlink, so the path holds it no more. A path that the account did not hold
            // stays in the list, and goes again at the next prune.
            let gone = generation.is_some() && account.generation(&path) != generation;
            tracing::warn!(target: TARGET, segment = %place.path(), %error, gone, "a delete of a segment of the query log failed, and goes again at the next prune");
            if gone {
                segments.remove(index);
                pruned.deleted.push((place, number, bound));
            }
            pruned.failed = Some(error);
            false
        }
    }
}

/// Whether `error` says that a file or a folder on its path is not there.
fn not_found(error: &DurableError) -> bool {
    matches!(error, DurableError::Failed { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}
