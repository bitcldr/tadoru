//! The prune of the journal of a zone by the command applier.
//!
//! `zone_store::journal::prune` chooses the base and the zone, and `zone_store::journal::rewrite`
//! writes the file. This holds the order: the lock of the prune, a short hold of the lock of the applier
//! for the plans, the count of the octets and the copy outside it, and one hold of it for the
//! plan of the chosen zone again, the last append, the rename, the ledger and the move of the
//! head.
//!
//! Under the lock it reads the header of each journal and no more, the ledger and the records of
//! the kept revisions. The octets of a plan, the copy and the history of the new journal come from
//! reads outside it, so the hold of the lock does not grow with the journals on the disk. Review
//! found every journal read whole under each hold.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use tadoru_core::Revision;

use zone::journal::Header;

use crate::command::ConfigManager;
use crate::command::ZonesHandle;
use crate::command::journal::updates::{Head, ZoneState, history_start};
use zone_store::journal::FILE;
use zone_store::journal::chain::{Standing, named_by, recorded};
use zone_store::journal::prune::{
    DUE_FRAMES, DUE_OCTETS, Due, Kept, Left, Now, Plan, Unread, Zone, next, plan,
};
use zone_store::journal::rewrite::{Copy, Renamed, Served};
use zone_store::journal::{JournalFileError, Lasting};

/// How many rounds a prune copies, outside the lock of the applier and back under it, before it
/// gives up its tick. A starting value, which the build can move.
pub const ROUNDS: usize = 3;

/// The most octets of a header that a read of a header takes. A header is far shorter.
const HEADER_READ: u64 = 4096;

/// How long the prune leaves a damaged journal of one zone alone after its copy found the damage,
/// while the file holds the same journal and no fewer octets.
const WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Where a due zone stands for the order of the ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Waiting {
    /// When it became due, by the clock of the process.
    since: Instant,
    /// Its prune gave up a tick.
    gave_up: bool,
    /// The damage that its copy found last, which puts it behind every zone that has none.
    damaged: Option<Found>,
}

/// The damage that the copy of a prune found in a journal, and the file it found it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    journal: [u8; 16],
    offset: u64,
    why: Lasting,
    /// The length and the inode of the file.
    file: (u64, u64),
    /// When the copy found it.
    at: Instant,
}

/// The length and the inode of the file at `path`, where it reads.
fn file_of(path: &std::path::Path) -> Option<(u64, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&metadata);
    #[cfg(not(unix))]
    let inode = 0;
    Some((metadata.len(), inode))
}

/// The zones due for a prune, by zone.
pub(in crate::command) type Prunes = BTreeMap<zone::ZoneId, Waiting>;

/// What one prune did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pruned {
    /// The journal took the new base, and the ledger with it, dropping `frames` frames of `octets`
    /// octets.
    Done { base: u64, frames: u64, octets: u64 },
    /// The journal took the new base, and the sync of its directory failed, so the zone takes no
    /// update until the next start.
    Unsynced { base: u64 },
    /// The updates outran the copy for every round, and the prune gave its tick up.
    GaveUp,
    /// The zone changed under the copy: another journal, a gate that closed, a lower base, or a
    /// file that no longer holds the end of the copy.
    Changed,
    /// The copy found damage at `offset` that a later tick finds again. The zone goes behind every
    /// due zone with no damage, and its journal is not copied again for an hour while the file
    /// holds the same journal and no fewer octets. Each copy that finds it warns.
    Damaged { offset: u64, why: Lasting },
}

/// The plan of one zone at a tick, with the header base of its file when it was planned, and the
/// end that the zone served then, which the copy reaches and does not pass.
#[derive(Debug)]
struct Read {
    id: zone::ZoneId,
    plan: Plan,
    file_base: u64,
    served: Option<Served>,
}

/// The record of a kept revision, as the tick reads it once for every zone.
enum Record {
    Read {
        revision: u64,
        generation: Box<crate::generation::ConfigGeneration>,
    },
    Unread {
        revision: u64,
    },
}

/// The zones that a command at `received` holds: those it names, and every zone where one names
/// none or the ledger cannot say.
struct Waiters {
    every: bool,
    zones: Vec<String>,
}

/// What a test runs after the copy of a prune.
#[cfg(test)]
pub(crate) type AfterCopy = Box<dyn FnOnce(&ConfigManager)>;

#[cfg(test)]
thread_local! {
    /// Set by a test to read the ledger of every zone as one that does not read.
    pub(crate) static LEDGER_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set by a test to make a zone due with any frame to drop.
    pub(crate) static DUE_AT_ONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set by a test to read every delta of a prune as past its bound, as a stream of updates
    /// that outruns the copy does, so the prune gives up its tick.
    pub(crate) static OUTRUN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What a test runs after the copy, outside the lock of the applier, once.
    pub(crate) static AFTER_COPY: std::cell::RefCell<Option<AfterCopy>> =
        const { std::cell::RefCell::new(None) };
    /// Set by a test to make the record of the new base in the ledger fail.
    pub(crate) static RECORD_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How many journals this thread read to a base, and copies of a prune it read again whole,
    /// while it held the lock of the applier.
    pub(crate) static WHOLE_UNDER_LOCK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The zones whose journal the plans of this thread read, in order.
    pub(crate) static PLANNED: std::cell::RefCell<Vec<zone::ZoneId>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Whether this thread holds the lock of the applier for a prune now.
    static LOCKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The lock of the applier for a prune, which a test sees.
struct Held<'a> {
    applying: crate::command::applying::Applying<'a>,
}

impl<'a> Held<'a> {
    /// The manager with the turn of this lock.
    fn locked(&self) -> crate::command::Locked<'_> {
        self.applying.locked()
    }

    fn take(manager: &'a ConfigManager) -> Option<Self> {
        let applying = manager.hold_applying().ok()?;
        #[cfg(test)]
        LOCKED.with(|locked| locked.set(true));
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        zone_store::journal::rewrite::LOCKED.with(|locked| locked.set(true));
        Some(Self { applying })
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        LOCKED.with(|locked| locked.set(false));
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        zone_store::journal::rewrite::LOCKED.with(|locked| locked.set(false));
    }
}

/// Count, for a test, a read of a journal or of a copy whole while the lock of the applier is held,
/// which must never happen.
fn scanned_whole() {
    #[cfg(test)]
    if LOCKED.with(std::cell::Cell::get) {
        WHOLE_UNDER_LOCK.with(|count| count.set(count.get() + 1));
    }
}

/// The journal of zone `id` in `zones`, opened through held directories, with no link followed
/// and only where it is a regular file, so nothing at its place makes the prune wait. `None`
/// where nothing is there or the place is not read.
fn held_journal(zones: &std::path::Path, id: &zone::ZoneId) -> Option<std::fs::File> {
    zone_store::journal::held::reader(zones, id, zone_store::journal::held::Name::Journal)
        .ok()?
        .map(zone_store::journal::held::Held::into_file)
}

/// The header of the journal of zone `id` in `zones`, from its first octets alone, read held. A
/// link, a named pipe or a socket at its place gives none, as a header that does not read.
pub(in crate::command) fn read_header(
    zones: &std::path::Path,
    id: &zone::ZoneId,
) -> Option<Header> {
    use std::io::Read as _;
    let mut head = Vec::new();
    held_journal(zones, id)?
        .take(HEADER_READ)
        .read_to_end(&mut head)
        .ok()?;
    Header::read(&head).ok().map(|(header, _)| header)
}

impl ZonesHandle<'_> {
    /// Run at most one due prune of a journal, as the timer does after the checkpoint of its tick.
    /// `at` is the moment of the tick, and `busy` whether updates wait. `None` where nothing runs:
    /// a backup or a restore holds the lock of the prune, no zone is due, each due zone gives way,
    /// a kept record or the listing of the revisions does not read, or the applier is closed.
    pub fn run_one_due_prune(
        self,
        at: Instant,
        busy: bool,
    ) -> Option<(zone::ZoneId, Result<Pruned, JournalFileError>)> {
        let state_root = &self.manager.roots.state.path;
        let _prune = match state::prune_lock::PruneLock::try_take(state_root) {
            Ok(Some(held)) => held,
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(%error, "the lock of the prune of a journal does not open");
                return None;
            }
        };
        let reads = {
            let held = Held::take(self.manager)?;
            // Where every zone owes the result of a change of records, nothing is read, not even
            // the list of the zones.
            if self.manager.owes_for_every_zone() {
                return None;
            }
            // Each zone that owes a result tries it, from the map alone, before any read. A zone
            // that still owes it is left waiting by the plans. A zone that its try stops is held
            // stopped, and the plans leave it with no read.
            for id in self.manager.owed_zones() {
                let _ = held
                    .locked()
                    .tried_barrier(&id, &|| self.manager.wall_now());
            }
            match held.locked().plans(None) {
                Ok(reads) => reads,
                Err(why) => {
                    tracing::warn!(%why, "no journal is pruned at this tick");
                    return None;
                }
            }
        };
        // The octets of each plan that drops frames, and so whether it is due, outside the lock:
        // the frames at or below the base do not change while the journal is current, and the
        // last hold checks that it still is.
        let reads: Vec<(Read, u64, bool)> = reads
            .into_iter()
            .map(|read| {
                let (octets, due) = match read.plan {
                    Plan::Base { base, frames, .. } if frames > 0 => {
                        let octets = self.manager.octets_through(&read.id, read.file_base, base);
                        (
                            octets,
                            frames > DUE_FRAMES || octets > DUE_OCTETS || due_at_one(),
                        )
                    }
                    _ => (0, false),
                };
                (read, octets, due)
            })
            .collect();
        let (id, journal, base, served, file_base, frames, octets) = {
            let (read, octets) = self.manager.choose(&reads, busy, at)?;
            let (
                Plan::Base {
                    journal,
                    base,
                    frames,
                    ..
                },
                Some(served),
            ) = (read.plan, read.served)
            else {
                return None;
            };
            (
                read.id.clone(),
                journal,
                base,
                served,
                read.file_base,
                frames,
                octets,
            )
        };
        let path = self.manager.journal_path(&id);
        let left = self
            .manager
            .prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .and_then(|waiting| waiting.damaged)
            .filter(|found| {
                found.journal == journal
                    && at.saturating_duration_since(found.at) < WARN_EVERY
                    && file_of(&path).is_some_and(|(length, inode)| {
                        inode == found.file.1 && length >= found.file.0
                    })
            });
        // A damaged journal that is the same file as within the hour is not read again.
        if let Some(found) = left {
            let why = found.why;
            return Some((
                id,
                Ok(Pruned::Damaged {
                    offset: found.offset,
                    why,
                }),
            ));
        }
        let outcome = self.manager.prune_zone(&id, journal, base, served);
        let mut prunes = self
            .manager
            .prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &outcome {
            Ok(Pruned::GaveUp) => {
                if let Some(waiting) = prunes.get_mut(&id) {
                    waiting.gave_up = true;
                }
                tracing::info!(zone = %id, "the updates outran the prune of a journal, so it waits for the next tick");
            }
            Ok(Pruned::Done { .. } | Pruned::Unsynced { .. }) => {
                prunes.remove(&id);
            }
            // Damage stays, so its zone goes behind the zones with none, and the log says so with
            // each copy that finds it, at most once an hour while the file stays.
            Ok(Pruned::Damaged { offset, why }) => {
                if let Some(waiting) = prunes.get_mut(&id) {
                    waiting.damaged = Some(Found {
                        journal,
                        offset: *offset,
                        why: *why,
                        file: file_of(&path).unwrap_or((0, 0)),
                        at,
                    });
                }
                tracing::warn!(zone = %id, offset, %why, "the copy of the journal of a zone meets damage that lasts, so its prune waits behind the other due zones");
            }
            // A zone that changed under the copy, or a failure, keeps its place in the order.
            Ok(Pruned::Changed) => {}
            Err(error) => {
                tracing::warn!(zone = %id, %error, "the prune of a journal failed, and a later tick tries again");
            }
        }
        drop(prunes);
        let outcome = outcome.map(|done| match done {
            Pruned::Done { .. } => {
                tracing::info!(
                    zone = %id,
                    old_base = file_base,
                    new_base = base,
                    frames,
                    octets,
                    "pruned the journal of a zone"
                );
                Pruned::Done {
                    base,
                    frames,
                    octets,
                }
            }
            other => other,
        });
        Some((id, outcome))
    }
}

impl ConfigManager {
    /// The octets of the frames of the journal of zone `id`, past its header base `file_base`, at
    /// or below `base`, read outside the lock of the applier a frame at a time. A file that does
    /// not read counts none, and a frame that does not read ends the count: the copy of the zone
    /// meets either again.
    pub(in crate::command) fn octets_through(
        &self,
        id: &zone::ZoneId,
        file_base: u64,
        base: u64,
    ) -> u64 {
        scanned_whole();
        let Some(file) = held_journal(&self.roots.state.path.join(crate::zones::DIR), id) else {
            return 0;
        };
        let mut source = std::io::BufReader::new(file);
        let Ok(header) = Header::read_from(&mut source) else {
            return 0;
        };
        let start = u64::try_from(Header::OCTETS).unwrap_or(u64::MAX);
        let mut frames = zone::journal::Frames::new(source, start, header.base);
        let mut octets = 0;
        while let Ok(Some(frame)) = frames.next_frame() {
            if frame.sequence > base {
                break;
            }
            if frame.sequence > file_base {
                octets += u64::try_from(frame.octets.len()).unwrap_or(u64::MAX);
            }
        }
        octets
    }

    /// The due zone that the tick takes, by the fair order of `next`, with the octets of its plan.
    /// A due zone keeps the moment it became due and whether it gave up. A zone that a gate leaves
    /// alone for a tick keeps them too, and a zone is forgotten only where its plan is not due, or
    /// where it has no journal. Review found the order forgotten for a gate that closed once.
    fn choose<'a>(
        &self,
        reads: &'a [(Read, u64, bool)],
        busy: bool,
        at: Instant,
    ) -> Option<(&'a Read, u64)> {
        let mut prunes = self
            .prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prunes.retain(|id, _| {
            reads.iter().any(|(read, _, due)| {
                &read.id == id && (*due || matches!(read.plan, Plan::Left(_)))
            })
        });
        let due: Vec<&(Read, u64, bool)> = reads.iter().filter(|(_, _, due)| *due).collect();
        let order: Vec<Due<'_>> = due
            .iter()
            .map(|(read, octets, _)| {
                let waiting = *prunes.entry(read.id.clone()).or_insert(Waiting {
                    since: at,
                    gave_up: false,
                    damaged: None,
                });
                let frames = match read.plan {
                    Plan::Base { frames, .. } => frames,
                    Plan::Left(_) => 0,
                };
                Due {
                    name: read.id.as_str(),
                    since: waiting.since,
                    gave_up: waiting.gave_up,
                    damaged: waiting.damaged.is_some(),
                    frames,
                    octets: *octets,
                }
            })
            .collect();
        let taken = next(&order, busy, at)?;
        due.into_iter()
            .find(|(read, _, _)| read.id.as_str() == taken.name)
            .map(|(read, octets, _)| (read, *octets))
    }

    /// Whether the prune leaves zone `id` alone now, as its plan says, for a test.
    #[cfg(test)]
    pub(in crate::command) fn prune_leaves_for_tests(&self, id: &zone::ZoneId) -> bool {
        let Some(held) = Held::take(self) else {
            panic!("the applier is closed, so no plan is read");
        };
        held.locked().plans(Some(id)).is_ok_and(|reads| {
            reads
                .iter()
                .filter(|read| &read.id == id)
                .all(|read| matches!(read.plan, Plan::Left(_)))
        })
    }

    /// Where zone `id` stands in the order of the prunes, for a test.
    #[cfg(test)]
    pub(in crate::command) fn prune_waiting(&self, id: &zone::ZoneId) -> Option<(Instant, bool)> {
        self.prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(|waiting| (waiting.since, waiting.gave_up))
    }

    /// When the copy of the prune of zone `id` last found damage, for a test.
    #[cfg(test)]
    pub(in crate::command) fn prune_damaged_at(&self, id: &zone::ZoneId) -> Option<Instant> {
        self.prunes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .and_then(|waiting| waiting.damaged)
            .map(|found| found.at)
    }
}

impl crate::command::Locked<'_> {
    /// The plan of each zone whose directory under `zones/` of the state root holds a journal, or
    /// of zone `only` alone, under the lock of the applier. It reads the header of each journal and
    /// no more. A zone that owes the result of a change of records waits, and nothing of it is
    /// read. A kept record, or the listing of the revisions, that does not read is an error for
    /// the tick.
    fn plans(&self, only: Option<&zone::ZoneId>) -> Result<Vec<Read>, String> {
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let ids: Vec<zone::ZoneId> = match only {
            Some(id) => vec![id.clone()],
            None => {
                let Ok(entries) = std::fs::read_dir(&zones_dir) else {
                    return Ok(Vec::new());
                };
                let mut ids: Vec<zone::ZoneId> = entries
                    .flatten()
                    .filter_map(|entry| zone::ZoneId::new(entry.file_name().to_str()?).ok())
                    .collect();
                ids.sort();
                ids
            }
        };
        // A zone that owes the result of a change of records waits, before any read of it. Where
        // every zone waits, nothing else is read. A zone that this process holds stopped, as a try
        // that the ledger disagrees with stops it, is held before any read of it too. A zone that
        // waits for its serial to move past its row is held so too, in each check of the plans, so
        // its head stays the head of the wait.
        let held_stopped = |id: &zone::ZoneId| {
            self.zone_book()
                .stopped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(id)
                || self.witness_wait_of(id).is_some()
        };
        let (owed, ids): (Vec<zone::ZoneId>, Vec<zone::ZoneId>) = ids
            .into_iter()
            .partition(|id| self.owed_barrier(id).is_some() || held_stopped(id));
        let mut reads: Vec<Read> = owed
            .into_iter()
            .map(|id| {
                let left = match held_stopped(&id) {
                    true => Left::Held,
                    false => Left::Waiting,
                };
                Read {
                    id,
                    plan: Plan::Left(left),
                    file_base: 0,
                    served: None,
                }
            })
            .collect();
        if ids.is_empty() {
            return Ok(reads);
        }
        let records = self.kept_records()?;
        if let Some(Record::Unread { revision }) = records
            .iter()
            .find(|record| matches!(record, Record::Unread { .. }))
        {
            return Err(Unread {
                revision: *revision,
            }
            .to_string());
        }
        let Ok(Some(running)) = self.generations.current() else {
            return Ok(Vec::new());
        };
        let states = self
            .live
            .as_ref()
            .map(|live| self.zones().zone_states(&live.snapshot()))
            .unwrap_or_default();
        let waiters = self.waiters();
        for id in ids {
            #[cfg(test)]
            PLANNED.with(|planned| planned.borrow_mut().push(id.clone()));
            let path = zones_dir.join(id.as_str()).join(FILE);
            if std::fs::symlink_metadata(&path).is_err() {
                continue;
            }
            let kept: Vec<Kept> = records
                .iter()
                .filter_map(|record| match record {
                    Record::Read {
                        revision,
                        generation,
                    } => Some(Kept::Read {
                        revision: *revision,
                        standing: standing_in(generation, &id),
                    }),
                    Record::Unread { .. } => None,
                })
                .collect();
            let (plan, file_base) = self
                .plan_of(&id, running, &kept, &states, &waiters)
                .map_err(|unread| unread.to_string())?;
            // The end that the zone serves, under this lock, is the whole end of the copy. A head
            // that is not at the journal of the plan gives the copy no end to reach.
            let (plan, served) = match (plan, self.head(&id)) {
                (Plan::Base { journal, .. }, Some(Head::At { place, history, .. }))
                    if place.journal == journal =>
                {
                    let served = Served {
                        sequence: place.sequence,
                        history,
                    };
                    (plan, Some(served))
                }
                (Plan::Base { .. }, _) => (Plan::Left(Left::Unsettled), None),
                (plan, _) => (plan, None),
            };
            reads.push(Read {
                id,
                plan,
                file_base,
                served,
            });
        }
        Ok(reads)
    }
}

impl ConfigManager {
    /// The plan of zone `id`, from the header of its journal, with that header base, and the octets
    /// of the plan left at 0 for the caller to count. A ledger or a header that does not read
    /// leaves the zone alone with [`Left::Unread`], and a file whose base breaks the rule of the
    /// header base with [`Left::Broken`]. The other zones go on.
    fn plan_of(
        &self,
        id: &zone::ZoneId,
        running: u64,
        kept: &[Kept],
        states: &[(zone::ZoneId, ZoneState, Arc<str>)],
        waiters: &Waiters,
    ) -> Result<(Plan, u64), Unread> {
        let zones = self.roots.state.path.join(crate::zones::DIR);
        let directory = zones.join(id.as_str());
        let Some(header) = read_header(&zones, id) else {
            return Ok((Plan::Left(Left::Unread), 0));
        };
        let journals = match self
            .control
            .journals_of(id.as_str(), &named_by(Some(&header)))
        {
            Ok(journals) if !ledger_fails() => journals,
            _ => return Ok((Plan::Left(Left::Unread), header.base)),
        };
        let row = journals
            .iter()
            .find(|journal| journal.journal == header.id.octets());
        if let Some(row) = row
            && zone_store::journal::base_pair(
                (row.row.base, row.row.base_checksum),
                (header.base, header.base_checksum),
            ) == zone_store::journal::BasePair::Broken
        {
            return Ok((Plan::Left(Left::Broken), header.base));
        }
        let ledger = recorded(&journals);
        let state = states
            .iter()
            .find(|(zone, _, _)| zone == id)
            .map(|(_, state, _)| *state);
        let now = Now {
            held: matches!(state, Some(ZoneState::Stopped | ZoneState::AtFiles)),
            unsettled: matches!(state, Some(ZoneState::Unsettled))
                || matches!(self.head(id), Some(Head::Unsettled { .. })),
            waiting: waiters.every || waiters.zones.iter().any(|zone| zone == id.as_str()),
            pending: std::fs::symlink_metadata(directory.join("pending.jnl")).is_ok(),
            in_place: row.is_some_and(|row| row.row.in_place),
        };
        let zone = Zone {
            name: id.as_str(),
            running,
            kept,
            ledger: &ledger,
            file: &header,
            now,
        };
        Ok((plan(&zone, |_| 0)?, header.base))
    }

    /// The records of the kept revisions: each revision directory on the disk, but for those of
    /// revisions that never ran. A revision that the ledger does not hold is a stage that never
    /// recorded, and a failed one never ran. Any other record that does not read is
    /// [`Record::Unread`], and a listing of the directories that does not read is an error.
    fn kept_records(&self) -> Result<Vec<Record>, String> {
        let revisions = self
            .generations
            .revisions_strict()
            .map_err(|error| format!("the revisions on the disk do not read: {error}"))?;
        let mut records = Vec::new();
        for revision in revisions {
            let row = match self.control.by_revision(Revision::new(revision)) {
                Ok(Some(row)) => row,
                Ok(None) => continue,
                Err(_) => {
                    records.push(Record::Unread { revision });
                    continue;
                }
            };
            if row.state == tadoru_core::CommandState::Failed
                || (row.state == tadoru_core::CommandState::Received && row.generation.is_none())
            {
                continue;
            }
            match self.recorded_generation(revision) {
                Ok(Some(generation)) => records.push(Record::Read {
                    revision,
                    generation: Box::new(generation),
                }),
                Ok(None) | Err(_) => records.push(Record::Unread { revision }),
            }
        }
        Ok(records)
    }

    /// The zones that a command at `received` with no revision holds.
    fn waiters(&self) -> Waiters {
        let mut waiters = Waiters {
            every: false,
            zones: Vec::new(),
        };
        match self.control.unfinished() {
            Ok(unfinished) => {
                for command in unfinished.iter().filter(|command| {
                    command.revision.is_none()
                        && command.state == tadoru_core::CommandState::Received
                }) {
                    match self.control.zones_of(&command.id) {
                        Ok(zones) if !zones.is_empty() => waiters.zones.extend(zones),
                        _ => waiters.every = true,
                    }
                }
            }
            Err(_) => waiters.every = true,
        }
        waiters
    }

    /// Prune journal `journal` of zone `id` to `base`, in the order of a prune, with the copy up to
    /// `served`, the end that the zone served at the plan. A change of the journal under the copy
    /// is [`Pruned::Changed`], and the copy deletes its file on every path that gives it up.
    fn prune_zone(
        &self,
        id: &zone::ZoneId,
        journal: [u8; 16],
        base: u64,
        served: Served,
    ) -> Result<Pruned, JournalFileError> {
        match self.prune_copy(id, journal, base, served) {
            Err(JournalFileError::Changed { .. }) => Ok(Pruned::Changed),
            Err(JournalFileError::Damaged { offset, why, .. }) => {
                Ok(Pruned::Damaged { offset, why })
            }
            other => other,
        }
    }

    /// The steps of [`ConfigManager::prune_zone`].
    fn prune_copy(
        &self,
        id: &zone::ZoneId,
        journal: [u8; 16],
        base: u64,
        served: Served,
    ) -> Result<Pruned, JournalFileError> {
        let zones = self.roots.state.path.join(crate::zones::DIR);
        let mut copy = Copy::make(&zones, id, journal, base, served)?;
        #[cfg(test)]
        if let Some(after) = AFTER_COPY.with(|hook| hook.borrow_mut().take()) {
            after(self);
        }
        let mut rounds = 1;
        loop {
            let delta = copy.delta()?;
            if !takes(&delta) {
                if rounds == ROUNDS {
                    return Ok(Pruned::GaveUp);
                }
                copy.append(&delta)?;
                rounds += 1;
                continue;
            }
            // The copy read again, whole, outside the lock, so the last hold reads only the frames
            // of its last append again. Review found the whole read after the rename under the
            // lock.
            copy.check(scanned_whole)?;
            let Some(held) = Held::take(self) else {
                return Ok(Pruned::Changed);
            };
            // A result that the zone came to owe during the copy is tried first, before any read,
            // and one that stays owed leaves the zone as it is.
            if held.locked().tried_barrier(id, &|| self.wall_now())
                != crate::command::journal::record_submit::Barrier::Open
            {
                return Ok(Pruned::Changed);
            }
            // The chosen zone again, under the lock, from its header: the same journal, the
            // gates open, and a base still at or past the base of the copy.
            match held
                .locked()
                .plans(Some(id))
                .ok()
                .and_then(|mut reads| reads.pop())
            {
                Some(Read {
                    plan:
                        Plan::Base {
                            journal: same,
                            base: now,
                            ..
                        },
                    ..
                }) if same == journal && now >= base => {}
                _ => return Ok(Pruned::Changed),
            }
            // A tail past the bound of the last step is not read under the lock: the round after
            // reads it outside.
            let Some(delta) = copy.delta_within(zone_store::journal::rewrite::DELTA_OCTETS)? else {
                drop(held);
                if rounds == ROUNDS {
                    return Ok(Pruned::GaveUp);
                }
                rounds += 1;
                continue;
            };
            if !takes(&delta) {
                drop(held);
                if rounds == ROUNDS {
                    return Ok(Pruned::GaveUp);
                }
                copy.append(&delta)?;
                rounds += 1;
                continue;
            }
            copy.append(&delta)?;
            let checked = copy.check(scanned_whole)?;
            let checksum = copy.base_checksum();
            let new_header = copy.header().clone();
            let (end, history) = (copy.end(), copy.history());
            let old = self.head(id);
            match copy.rename(&zones)? {
                Renamed::Unsynced(error) => {
                    tracing::warn!(zone = %id, %error, "the sync after the rename of a pruned journal failed, so the zone takes no update until the next start");
                    let known = match old {
                        Some(Head::At { place, .. } | Head::Unsettled { known: place }) => place,
                        None => state::JournalPlace {
                            journal,
                            sequence: end,
                        },
                    };
                    self.set_head(id, Head::Unsettled { known });
                    return Ok(Pruned::Unsynced { base });
                }
                Renamed::Committed => {}
            }
            if let Err(error) = self.record_base(journal, base, checksum) {
                tracing::warn!(zone = %id, %error, "the ledger does not take the base of a pruned journal, and the next start records it");
            }
            // The journal is the file that the checks read, before the head moves to it. Review
            // found the head moved on what the copy kept alone. Otherwise the zone stops in this
            // process under this hold, with its head unsettled at its place. A head left unsettled
            // alone would let the next generation replay the file and serve it. Review found the
            // octets of another file served so after the check found it.
            match zone_store::journal::rewrite::check_renamed(&zones, id, &new_header, checked) {
                Ok(()) => held
                    .locked()
                    .move_head(id, old, &new_header, (end, history)),
                Err(error) => held.locked().stop_for_difference(
                    id,
                    &format!(
                        "the journal differs from what this process wrote: the pruned journal is \
                         not the copy that the prune read again: {error}"
                    ),
                ),
            }
            drop(held);
            return Ok(Pruned::Done {
                base,
                frames: 0,
                octets: 0,
            });
        }
    }

    /// Record the new base of `journal` in the ledger, which a test can make fail.
    fn record_base(
        &self,
        journal: [u8; 16],
        base: u64,
        checksum: [u8; 32],
    ) -> Result<(), state::StoreError> {
        #[cfg(test)]
        if RECORD_FAILS.with(|fails| fails.replace(false)) {
            return Err(state::StoreError::Refused {
                problem: String::from("a record that fails for a test"),
            });
        }
        self.control.record_pruned_base(journal, base, checksum)
    }
}

impl crate::command::Locked<'_> {
    /// Move the head `old` of zone `id` to the history of its pruned journal, whose header is
    /// `header`, at the same place and revision, with the base of the new header and the key of
    /// its cached text bound. `end` is the last frame of the copy with the history up to it. It
    /// reads no file: the copy kept the history as it wrote. Where the place is neither that end
    /// nor the new base, the head becomes unsettled at it.
    fn move_head(
        &self,
        id: &zone::ZoneId,
        old: Option<Head>,
        header: &Header,
        end: (u64, [u8; 32]),
    ) {
        let Some(Head::At {
            place,
            history,
            revision,
            ..
        }) = old
        else {
            return;
        };
        let moved = match place.sequence {
            _ if place.journal != header.id.octets() => None,
            sequence if sequence == end.0 => Some(end.1),
            sequence if sequence == header.base => Some(history_start(header)),
            _ => None,
        };
        // A prune keeps every record, and the point of the times moves to the new journal.
        self.times_queue(crate::command::record_times::Pending::Kept(id.clone()));
        match moved {
            Some(moved) => {
                self.set_head(
                    id,
                    Head::At {
                        place,
                        history: moved,
                        revision,
                        header_base: header.base,
                    },
                );
                self.move_text_bound(id, place, history, moved);
            }
            None => self.set_head(id, Head::Unsettled { known: place }),
        }
    }
}

/// The standing of zone `id` in `generation`: marked with its base mark, listed, or neither.
fn standing_in(generation: &crate::generation::ConfigGeneration, id: &zone::ZoneId) -> Standing {
    if let Some(marks) = generation
        .journals
        .iter()
        .find(|marks| marks.zone == id.as_str())
    {
        return Standing::Marked(marks.base);
    }
    if generation.unmarked.iter().any(|zone| zone == id.as_str()) {
        return Standing::Listed;
    }
    Standing::Neither
}

/// Whether a test reads every ledger as one that does not read.
fn ledger_fails() -> bool {
    #[cfg(test)]
    {
        LEDGER_FAILS.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Whether the last step can append `delta` under the lock. A test can make no delta fit, as a
/// stream of updates that outruns the copy does.
fn takes(delta: &zone_store::journal::rewrite::Delta) -> bool {
    #[cfg(test)]
    if OUTRUN.with(std::cell::Cell::get) {
        return false;
    }
    delta.bounded()
}

/// Whether a test makes a zone due with any frame to drop.
fn due_at_one() -> bool {
    #[cfg(test)]
    {
        DUE_AT_ONE.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}
