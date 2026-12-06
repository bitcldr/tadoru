//! The start of a run of the writer: the segment log, the part, and the start frame of the run,
//! synced before the intake gets its first id.
//!
//! A start that a backup holds tries again each [`START_AGAIN`], also after a stop, until the
//! limit of the stop ends: a stop that comes while a backup holds the lock still writes what the
//! intake kept, where the backup ends in time.

use std::sync::Arc;
use std::time::Duration;

use super::shared::Shared;
use super::writer::stopped;
use crate::durable::Tree;
use crate::frame::Position;
use crate::part::{self, Ids, Part, StoreId};
use crate::rollup::Segment;
use crate::segment::{self, AppendError, OpenSegment, Rule, SegmentError, Start};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::begin";

/// How long the writer waits before it tries a start again that a backup holds.
pub const START_AGAIN: Duration = Duration::from_secs(1);

/// A run that started: the part, the store, the open segment with the start frame of the run
/// synced, the ids, and the segments of the log in its order with the open one last.
pub(super) type Ready = (Part, [u8; 16], OpenSegment, Ids, Vec<Segment>);

/// What a step of the start after the segment log gave.
enum Begun {
    /// The part, the store, the open segment with the start frame of the run synced, the ids, and
    /// the segments of the log.
    Started(Box<Ready>),
    /// A backup holds the lock that the part needs: try again with this log.
    Wait(Box<segment::Log>),
    /// The start failed, for this reason.
    Failed(String),
}

/// Why the start frame of the run is not on the disk.
enum Unstarted {
    /// The segment cannot take it by a rule of the seal.
    Seal(Rule),
    /// A step failed, and so did its repair.
    Failed(String),
}

/// The start of a run, tried again while a backup holds the lock that it needs, with `fresh` as
/// the store of a log that has none. `None` where the writes stopped, or the limit of a stop ended
/// first.
pub(super) fn start(
    shared: &Arc<Shared>,
    tree: &Tree,
    fresh: [u8; 16],
    size_bound: u64,
    covered: Option<Position>,
) -> Option<Ready> {
    let mut log = None;
    let mut broken_once = false;
    let mut told = false;
    loop {
        if shared.stopped.get().is_some() {
            return None;
        }
        if shared.past_stop() {
            // What the intake kept is counted as lost at the end of the flow.
            tracing::warn!(target: TARGET, "the limit of the stop ended before the query log started");
            return None;
        }
        let now = shared.clock.wall_ms();
        let started = match log.take() {
            Some(started) => started,
            None => {
                let begin = Start {
                    store: fresh,
                    now,
                    covered,
                    size_bound,
                };
                match shared.on_disk(|| segment::start(tree, &begin)) {
                    Ok(started) => started,
                    // A start can owe the record of a loss that only a segment written whole holds,
                    // whose rename waits for the lock of the backups. Any other failure, such as a
                    // head that failed twice, stops the writes, so no file is made again.
                    Err(SegmentError::BackupsHold(why)) => match tree.backups_out() {
                        Ok(None) => {
                            if !std::mem::replace(&mut told, true) {
                                tracing::info!(target: TARGET, %why, "the start of the query log waits for a backup");
                            }
                            continue_after(shared, START_AGAIN);
                            continue;
                        }
                        // The backup can have ended between the two: once more at once.
                        Ok(Some(_)) if !std::mem::replace(&mut broken_once, true) => continue,
                        Ok(Some(_)) => {
                            return stopped(shared, format!("the start of the log: {why}"));
                        }
                        Err(error) => {
                            return stopped(shared, format!("the start of the log: {error}"));
                        }
                    },
                    Err(error) => return stopped(shared, format!("the start of the log: {error}")),
                }
            }
        };
        match shared.on_disk(|| begin(tree, started, fresh, now, size_bound)) {
            Begun::Started(ready) => return Some(*ready),
            Begun::Failed(why) => return stopped(shared, why),
            Begun::Wait(kept) => {
                log = Some(*kept);
                continue_after(shared, START_AGAIN);
            }
        }
    }
}

/// Wait `by` on the clock, or until the limit of a stop ends.
fn continue_after(shared: &Shared, by: Duration) {
    let until = shared.clock.mono() + by;
    let mut state = shared.lock();
    while !shared.past_stop() && shared.clock.mono() < until {
        state = shared.wait(state, shared.clock.wait_for(shared.within_stop(until)));
    }
}

/// The steps of a start after the segment log: the part, the start frame of the run and its sync.
/// A wait gives the log back, so the segment log does not start again.
fn begin(tree: &Tree, log: segment::Log, fresh: [u8; 16], now: i64, size_bound: u64) -> Begun {
    let out = match tree.backups_out() {
        Ok(Some(out)) => out,
        Ok(None) => return Begun::Wait(Box::new(log)),
        Err(error) => return Begun::Failed(format!("the hold of the backups: {error}")),
    };
    let segment::Log {
        open,
        report,
        segments,
    } = log;
    let mut log_segments: Vec<Segment> = segments
        .iter()
        .filter_map(|known| {
            known.number.map(|number| Segment {
                number,
                path: known.place.path(),
            })
        })
        .chain(std::iter::once(Segment {
            number: open.number(),
            path: open.place().path(),
        }))
        .collect();
    let found = part::Log {
        store: report.store.map(StoreId::of_bytes),
        newest: report.newest(),
        made: report.store.is_none().then_some(StoreId::of_bytes(fresh)),
    };
    let started = match Part::start(tree, &out, found, now) {
        Ok(started) => started,
        Err(error) => return Begun::Failed(format!("the part of the log: {error}")),
    };
    drop(out);
    let part::Started {
        part,
        store,
        mut ids,
        ..
    } = started;
    let at = (ids.next(), now);
    let open = match start_frame(tree, open, store.bytes(), at, size_bound) {
        Ok(open) => open,
        Err(why) => return Begun::Failed(why),
    };
    // The start frame of the run is on the disk: the ids open.
    ids.start_synced();
    if log_segments
        .last()
        .is_none_or(|last| last.number != open.number())
    {
        log_segments.push(Segment {
            number: open.number(),
            path: open.place().path(),
        });
    }
    Begun::Started(Box::new((part, store.bytes(), open, ids, log_segments)))
}

/// The start frame of the run with its first id and its time, `at`, appended and synced. Where
/// the segment that the start took up again cannot take it by a rule of the seal, as one at the
/// bound of its index or of its size, that segment is sealed by the rule and the frame goes to the
/// next one. The segment that holds the frame.
fn start_frame(
    tree: &Tree,
    mut open: OpenSegment,
    store: [u8; 16],
    at: (u64, i64),
    size_bound: u64,
) -> Result<OpenSegment, String> {
    let (first_id, now) = at;
    let rule = match append_start(&mut open, first_id, now) {
        Ok(()) => return Ok(open),
        Err(Unstarted::Failed(why)) => return Err(why),
        Err(Unstarted::Seal(rule)) => rule,
    };
    let number = open.number();
    tracing::info!(target: TARGET, number, ?rule, "the segment that the start took up again takes no start frame, and is sealed");
    open.seal(rule)
        .map_err(|error| format!("the seal of segment {number} before the start frame: {error}"))?;
    let mut next = segment::open_next(tree, store, number + 1, now, size_bound)
        .map_err(|error| format!("the segment of the start frame: {error}"))?;
    match append_start(&mut next, first_id, now) {
        Ok(()) => Ok(next),
        Err(Unstarted::Failed(why)) => Err(why),
        Err(Unstarted::Seal(rule)) => Err(format!(
            "a new segment refused the start frame of the run: {rule:?}"
        )),
    }
}

/// Append the start frame of the run to `open` and sync it, with one repair where a step fails.
fn append_start(open: &mut OpenSegment, first_id: u64, now: i64) -> Result<(), Unstarted> {
    let failed = |error: &dyn std::fmt::Display| {
        Unstarted::Failed(format!("the start frame of the run: {error}"))
    };
    // A segment that the start took up again can end with the start frame of an earlier run, so
    // the count of its entries tells whether this frame is there.
    let before = open.entries().len();
    let error = match open.append_start(first_id, now) {
        Ok(_) => return Ok(()),
        Err(AppendError::SealFirst(rule)) => return Err(Unstarted::Seal(rule)),
        Err(error) => error,
    };
    open.repair().map_err(|again| failed(&again))?;
    // A repair after a sync wrote the frame again and synced it. After a write, the frame is not
    // there, and goes again.
    if open.entries().len() > before {
        return Ok(());
    }
    tracing::warn!(target: TARGET, %error, "the start frame of the run goes again");
    open.append_start(first_id, now)
        .map(drop)
        .map_err(|again| failed(&again))
}
