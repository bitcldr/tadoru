//! The start of a run of the writer: the segment log, the part, and the start frame of the run,
//! synced before the intake gets its first id.
//!
//! A start that a backup holds tries again each [`START_AGAIN`], also after a stop, until the
//! limit of the stop ends: a stop that comes while a backup holds the lock still writes what the
//! intake kept, where the backup ends in time.
//!
//! The account of the log is bound before the start writes anything. A log above its target
//! prunes first, from a survey of its segments read with no write. A step of the start that finds
//! no room leaves each file in a durable form, and the start waits: it prunes again and tries once
//! more each [`CLOSE_AGAIN`]. Where coverage lets no segment go, time alone does not end that wait,
//! and the operator must give the log more room. DNS goes on serving meanwhile: the intake keeps
//! the rows within its bound and drops the rest.
//!
//! A segment that the start took up again and that takes no start frame by a rule of its seal is
//! sealed, and the next one opens, before the part takes a step. A refusal for room of its trailer
//! or of the next head is a wait for room as any other, so no such step stops the writes.

use std::sync::Arc;
use std::time::Duration;

use super::shared::Shared;
use super::writer::{CLOSE_AGAIN, Retain, stopped};
use crate::durable::Tree;
use crate::frame::{Begin, Body, HeadBound};
use crate::part::{self, Ids, Part, StoreId};
use crate::retention::Retained;
use crate::rollup::{Found, Segment, StartBound};
use crate::segment::{self, AppendError, Known, OpenSegment, Rule, SegmentError, Start};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::begin";

/// How long the writer waits before it tries a start again that a backup holds.
pub const START_AGAIN: Duration = Duration::from_secs(1);

/// A run that started: the part, the store, the open segment with the start frame of the run
/// synced, the ids, and the segments of the log in its order with the open one last.
/// The last part is what the store keeps of each segment but the open one, for retention.
pub(super) type Ready = (Part, [u8; 16], OpenSegment, Ids, Vec<Segment>, Vec<Known>);

/// What a step of the start after the segment log gave.
enum Begun {
    /// The part, the store, the open segment with the start frame of the run synced, the ids, and
    /// the segments of the log.
    Started(Box<Ready>),
    /// A backup holds the lock that the part needs: try again with this log.
    Wait(Box<segment::Log>),
    /// The log has no room for a step of the start: prune, and try again with this log, or from
    /// the disk where none is given.
    Room(Option<Box<segment::Log>>, SegmentError),
    /// The start failed, for this reason.
    Failed(String),
}

/// The bound of a start of the log of `tree` with the month files `found`, read from the log as the
/// prunes of the start left it. A read of the heads that fails leaves every head of the start
/// `Unknown`, and the start goes on.
fn start_bound_of(tree: &Tree, found: &Found) -> StartBound {
    match segment::heads(tree) {
        Ok(heads) => crate::rollup::start_bound(tree, found, &heads),
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the heads of the log did not read, so the heads of the start hold no bound");
            StartBound::UNKNOWN
        }
    }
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
    (tree, part_at): (&Tree, &super::PartAt),
    fresh: [u8; 16],
    (size_bound, found): (u64, &Found),
    (retain, bound): (&mut Retain, &mut StartBound),
) -> Option<Ready> {
    let covered = found.covered;
    let mut log = None;
    let mut broken_once = false;
    let mut told = false;
    let mut told_room = false;
    // The bound is read at the first try, and again only after a try whose wait deleted a file of
    // the log or of `set-aside/`: a wait for a backup changes nothing that it reads.
    let mut stale = true;
    if retain.above_target() {
        let now = shared.clock.wall_ms();
        let retained = shared.on_disk(|| retain.before_start(tree, now));
        publish(shared, retained);
    }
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
                // The bound of this try reads the log that its prunes left, so the gap that it
                // finds is the one that the start of the rollups finds.
                #[cfg(test)]
                crate::rollup::bound_hooks::note_try(tree);
                if std::mem::replace(&mut stale, false) {
                    *bound = shared.on_disk(|| start_bound_of(tree, found));
                }
                let begin = Start {
                    store: fresh,
                    now,
                    covered,
                    size_bound,
                    bound: bound.head,
                };
                let account = Arc::clone(&retain.account);
                match shared.on_disk(|| {
                    account.scoped(|| segment::start_into(tree, &begin, &shared.damaged))
                }) {
                    Ok(started) => started,
                    Err(error) if error.is_no_room() => {
                        stale |=
                            wait_for_room(shared, tree, retain, (None, &error), &mut told_room);
                        continue;
                    }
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
        match shared.on_disk(|| {
            begin(
                (tree, part_at),
                started,
                fresh,
                now,
                (size_bound, bound.head),
            )
        }) {
            Begun::Started(ready) => {
                shared
                    .appends_short
                    .store(false, std::sync::atomic::Ordering::Release);
                return Some(*ready);
            }
            Begun::Failed(why) => return stopped(shared, why),
            Begun::Wait(kept) => {
                log = Some(*kept);
                continue_after(shared, START_AGAIN);
            }
            Begun::Room(kept, error) => {
                log = kept.map(|kept| *kept);
                let deleted =
                    wait_for_room(shared, tree, retain, (log.as_mut(), &error), &mut told_room);
                // A try that gives no log back can have changed the files of the log.
                stale |= deleted || log.is_none();
            }
        }
    }
}

/// The start found no room for a step: the health says `full`, the log says what the start waits
/// for, once, and the writer prunes and waits [`CLOSE_AGAIN`]. A log that the start keeps is pruned
/// in place, so it names no segment that went. With none, the prune reads a survey of the disk,
/// and the next try starts the log from the disk.
fn wait_for_room(
    shared: &Shared,
    tree: &Tree,
    retain: &mut Retain,
    refused: (Option<&mut segment::Log>, &SegmentError),
    told: &mut bool,
) -> bool {
    let (kept, error) = refused;
    shared
        .appends_short
        .store(true, std::sync::atomic::Ordering::Release);
    if !std::mem::replace(told, true) {
        tracing::warn!(target: TARGET, %error, "the start of the query log waits for room: it prunes and tries again each minute, and where the seals cover no segment that can go, it needs a larger retention_mib");
    }
    let trimmed = trim_aside(shared, tree, retain);
    let now = shared.clock.wall_ms();
    let retained = shared.on_disk(|| match kept {
        Some(log) => retain.prune_kept(tree, now, &mut log.segments, &log.open),
        None => retain.before_start(tree, now),
    });
    let deleted = retained.is_some();
    publish(shared, retained);
    continue_after(shared, CLOSE_AGAIN);
    trimmed || deleted
}

/// Trim `set-aside/` again where the trim of the bind waited for a backup and the folder holds
/// more than the whole bound of the log, so the start can find room. A backup that still holds
/// the lock leaves it for the next try. Whether the trim ran.
fn trim_aside(shared: &Shared, tree: &Tree, retain: &Retain) -> bool {
    let account = &retain.account;
    let limit = account.policy().limit;
    if !account
        .aside_room()
        .is_some_and(|room| room.trim_waits(limit))
    {
        return false;
    }
    let out = match tree.backups_out() {
        Ok(Some(out)) => out,
        Ok(None) => return false,
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the hold of the backups for the trim of set-aside/ failed");
            return false;
        }
    };
    match shared.on_disk(|| crate::retention::trim_aside(tree, &out, account)) {
        Ok(Some(room)) => {
            shared.damaged.note_room(room);
            true
        }
        Ok(None) => false,
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the trim of set-aside/ failed");
            false
        }
    }
}

/// Give the health what a prune of the start deleted, where it deleted anything.
fn publish(shared: &Shared, retained: Option<Retained>) {
    if let Some(retained) = retained {
        *shared
            .retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(retained);
    }
}

/// [`job_absent_in`] as a step on the disk of its own, for a caller that runs in no step.
pub(super) fn job_absent(shared: &Shared, tree: &Tree) -> bool {
    shared.on_disk(|| job_absent_in(tree))
}

/// Whether the job file of a redaction is surely absent: the layer opens no file at its path. A
/// file there, or an open that fails, says no: the barrier of the reads then stays set. It runs
/// within the step on the disk of its caller.
pub(super) fn job_absent_in(tree: &Tree) -> bool {
    matches!(
        crate::segment::Reading::open(tree, super::redact::JOB_FILE),
        Ok(None)
    )
}

/// The job file of a redaction, read once the log started and before the rollups start. A read
/// that failed for a cause that can pass, as an error of I/O, tries again each [`START_AGAIN`], and
/// is never taken for a file that does not read. A file that the layer does not trust, as a folder
/// or a symbolic link in its place, or a file with no right to read it, stops the writes with the
/// reason: no try clears it. `None` where the
/// writes stopped, or the limit of a stop ended first: the next start reads it.
pub(super) fn read_job(shared: &Shared, tree: &Tree) -> Option<super::redact::Found> {
    loop {
        if shared.stopped.get().is_some() || shared.past_stop() {
            return None;
        }
        match shared.on_disk(|| super::redact::read_job(tree)) {
            Ok(found) => return Some(found),
            Err(error) if !error.passes() => {
                return stopped(shared, format!("the job file of a redaction: {error}"));
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the job file of a redaction did not read, and is read again");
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
        #[cfg(test)]
        if shared.idle.armed() {
            drop(state);
            shared.idle.run();
            state = shared.lock();
            continue;
        }
        // The start has nothing to do before `until`, so a test can step the clock.
        #[cfg(test)]
        shared.clock.writer_waits(shared.clock.mono());
        state = shared.wait(state, shared.clock.wait_for(shared.within_stop(until)));
    }
}

/// The steps of a start after the segment log: the part, the start frame of the run and its sync.
/// A wait gives the log back, so the segment log does not start again.
fn begin(
    (tree, part_at): (&Tree, &super::PartAt),
    log: segment::Log,
    fresh: [u8; 16],
    now: i64,
    (size_bound, bound): (u64, HeadBound),
) -> Begun {
    let out = match tree.backups_out() {
        Ok(Some(out)) => out,
        Ok(None) => return Begun::Wait(Box::new(log)),
        Err(error) => return Begun::Failed(format!("the hold of the backups: {error}")),
    };
    let log = match seal_first(tree, log, fresh, now, (size_bound, bound)) {
        Ok(log) => log,
        Err(begun) => return begun,
    };
    // The room of the start frame before the part takes a step, so a refusal leaves the log to
    // try again as it is.
    if let Err(error) = start_room(&log.open, now) {
        return Begun::Room(Some(Box::new(log)), error);
    }
    let segment::Log {
        open,
        report,
        segments,
    } = log;
    let log_segments: Vec<Segment> = segments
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
        remade: part_at.was_remade(),
    };
    let started = match Part::start(part_at.state_root(), part_at.queue(), found, now) {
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
    let mut open = open;
    if let Err(why) = start_frame(&mut open, (ids.next(), now)) {
        return Begun::Failed(why);
    }
    // The start frame of the run is on the disk: the ids open.
    ids.start_synced();
    Begun::Started(Box::new((
        part,
        store.bytes(),
        open,
        ids,
        log_segments,
        segments,
    )))
}

/// The largest start frame of a run at `now`: with the largest id that a frame takes, so it is at
/// least as long as the real one.
const fn largest_start(now: i64) -> Body<'static> {
    Body::Start(Begin {
        first_id: crate::frame::MAX_ID - 1,
        at: now,
    })
}

/// The log with a segment open that takes the start frame of the run at `now` by the rules of a
/// seal. Where the segment that the start took up again takes none, as one at the bound of its
/// index or of its size, it is sealed by that rule and the next one opens. A refusal for room of
/// the trailer gives the log back as it was. One of the next head leaves the sealed segment, and
/// the next try starts the log from the disk.
fn seal_first(
    tree: &Tree,
    log: segment::Log,
    fresh: [u8; 16],
    now: i64,
    (size_bound, bound): (u64, HeadBound),
) -> Result<segment::Log, Begun> {
    let Some(rule) = log.open.seal_rule(&largest_start(now)) else {
        return Ok(log);
    };
    let segment::Log {
        open,
        report,
        mut segments,
    } = log;
    let number = open.number();
    // The store of the heads of the log, as the part takes it.
    let store = report.store.unwrap_or(fresh);
    let head = open.head(store);
    tracing::info!(target: TARGET, number, ?rule, "the segment that the start took up again takes no start frame, and is sealed");
    let sealed = match open.seal_or_back(rule) {
        Ok(sealed) => sealed,
        Err((Some(open), error)) => {
            let log = segment::Log {
                open: *open,
                report,
                segments,
            };
            return Err(Begun::Room(Some(Box::new(log)), error));
        }
        Err((None, error)) => {
            return Err(Begun::Failed(format!(
                "the seal of segment {number} before the start frame: {error}"
            )));
        }
    };
    // The sealed segment is the newest one with a number, so it goes before those with none.
    let at = segments
        .iter()
        .position(|known| known.number.is_none())
        .unwrap_or(segments.len());
    segments.insert(at, segment::of_sealed(&sealed, head));
    match segment::open_next_with(tree, store, number + 1, (now, size_bound), bound) {
        Ok(open) => Ok(segment::Log {
            open,
            report,
            segments,
        }),
        Err(error) if error.is_no_room() => Err(Begun::Room(None, error)),
        Err(error) => Err(Begun::Failed(format!(
            "the segment of the start frame: {error}"
        ))),
    }
}

/// Whether the open segment, which takes the start frame of the run by the rules of a seal, has
/// room for it.
fn start_room(open: &OpenSegment, now: i64) -> Result<(), SegmentError> {
    let body = largest_start(now);
    let len = crate::frame::write(u32::MAX, &body).map_or(0, |bytes| bytes.len() as u64);
    open.file
        .fits(open.written_end, len)
        .map_err(SegmentError::from)
}

/// The start frame of the run with its first id and its time, `at`, appended to `open` and synced.
/// The segment takes it by the rules of a seal, as [`seal_first`] made sure.
fn start_frame(open: &mut OpenSegment, at: (u64, i64)) -> Result<(), String> {
    let (first_id, now) = at;
    match append_start(open, first_id, now) {
        Ok(()) => Ok(()),
        Err(Unstarted::Failed(why)) => Err(why),
        Err(Unstarted::Seal(rule)) => Err(format!(
            "segment {} refused the start frame of the run: {rule:?}",
            open.number()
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
