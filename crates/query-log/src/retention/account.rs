//! The account of the log: the charge of each file under `log/`, the count of the segment files,
//! the holds of the reads, and the refusals of growth.
//!
//! All of it is under one mutex, held for a few steps of memory and never across a syscall. Only
//! the writer grows a file, so a check of room and the step that it checks cannot be split by
//! another growth. A second lock, the gate, keeps each rename and each delete of a file of the log
//! out while a read opens a file and checks its descriptor.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockWriteGuard};

use super::charge;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::retention::account";

/// The bounds of the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// `L`: the bytes that the files of the log take at most.
    pub limit: u64,
    /// `P`: the bytes that the prune brings the log to, and that end a refusal after an excess.
    pub target: u64,
    /// The most segment files, the open one included.
    pub max_segments: u64,
}

impl Policy {
    /// The policy of a log of `limit` bytes whose segments seal at `size_bound`: the target keeps
    /// a reserve of five segments.
    #[must_use]
    pub const fn of(limit: u64, size_bound: u64) -> Self {
        Self {
            limit,
            target: limit.saturating_sub(size_bound.saturating_mul(5)),
            max_segments: super::MAX_SEGMENTS,
        }
    }
}

/// Why a step of growth is refused. Nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoRoom {
    /// The charge of the step passes the bound of the log.
    #[error("the step passes the bound of the log")]
    Bound,
    /// One more segment file passes the most that the log holds.
    #[error("one more segment passes the most segment files of the log")]
    Count,
    /// A measure found more blocks than their charge: no growth until the log is back within its
    /// target.
    #[error(
        "a file took more blocks than its charge, and the log takes no growth until the prune brings it within its target"
    )]
    Overrun,
    /// The measure of a file failed, so its blocks are not known.
    #[error(
        "the measure of a file of the log failed, and the log takes no growth until a measure works"
    )]
    Unmeasured,
    /// The file left the account, so a charge to it would hold no blocks.
    #[error("the file left the account of the log, so its growth has no charge")]
    Gone,
}

/// What the account holds now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// `D`: the charge of every file, deleted ones that a read holds included.
    pub bytes: u64,
    /// The segment files that stand.
    pub segments: u64,
    /// The files that a read holds after their delete.
    pub held: u64,
    /// Whether growth is refused after an excess.
    pub overrun: bool,
    /// The measures past their charge since the account began.
    pub excesses: u64,
    /// The files whose last measure failed.
    pub unmeasured: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Live,
    /// The path left the map: a delete or a rename over the file runs.
    Deleting,
    /// The file is gone from its path, and a read holds a descriptor of it.
    Held,
}

#[derive(Debug)]
struct Entry {
    path: String,
    identity: (u64, u64),
    /// The blocks of the last measure that settled, in bytes.
    settled: u64,
    /// The charges since that measure.
    reserved: u64,
    state: State,
    holds: u32,
    unmeasured: bool,
    /// A descriptor of the file whose last measure failed, so the next request of growth can
    /// measure it again, though the file takes no more sync.
    kept: Option<Arc<OwnedFd>>,
    segment: bool,
}

impl Entry {
    const fn charge(&self) -> u64 {
        self.settled.saturating_add(self.reserved)
    }
}

#[derive(Debug)]
struct Book {
    policy: Policy,
    entries: HashMap<u64, Entry>,
    /// The generation of the live entry of each path.
    live: Live,
    next: u64,
    total: u64,
    segments: u64,
    held: u64,
    unmeasured: u64,
    overrun: bool,
    excesses: u64,
    /// A start runs: each file that it deletes or replaces keeps its charge until it ends.
    scope: Option<Vec<u64>>,
}

/// The generation of the live entry of each path, and how many of the paths are files of
/// `set-aside/`, kept as the paths come and go so no count reads every path.
#[derive(Debug, Default)]
struct Live {
    paths: HashMap<String, u64>,
    aside: usize,
}

impl Live {
    /// Whether `path` names a file of `set-aside/`: the charge of a folder that did not list is
    /// none of them.
    fn in_aside(path: &str) -> bool {
        path.strip_prefix(crate::segment::SET_ASIDE)
            .is_some_and(|rest| rest.starts_with('/'))
            && path != super::UNLISTED
    }

    fn insert(&mut self, path: String, generation: u64) -> Option<u64> {
        let aside = Self::in_aside(&path);
        let old = self.paths.insert(path, generation);
        if old.is_none() && aside {
            self.aside += 1;
        }
        old
    }

    fn remove(&mut self, path: &str) -> Option<u64> {
        let old = self.paths.remove(path);
        if old.is_some() && Self::in_aside(path) {
            self.aside = self.aside.saturating_sub(1);
        }
        old
    }

    fn get(&self, path: &str) -> Option<&u64> {
        self.paths.get(path)
    }

    fn contains_key(&self, path: &str) -> bool {
        self.paths.contains_key(path)
    }
}

impl Book {
    /// Why a step of `bytes` more is refused, if it is. A refusal after an excess ends once the
    /// log is back within its target.
    fn refusal(&mut self, bytes: u64) -> Option<NoRoom> {
        if self.overrun {
            match self.total <= self.policy.target {
                true => {
                    self.overrun = false;
                    tracing::info!(target: TARGET, bytes = self.total, "the query log is back within its target, and takes growth again");
                }
                false => return Some(NoRoom::Overrun),
            }
        }
        if self.unmeasured > 0 {
            return Some(NoRoom::Unmeasured);
        }
        (self.total.saturating_add(bytes) > self.policy.limit).then_some(NoRoom::Bound)
    }

    /// Take the entry `generation` out of the account: its charge goes, and so does its count.
    fn drop_entry(&mut self, generation: u64) {
        let Some(entry) = self.entries.remove(&generation) else {
            return;
        };
        self.total = self.total.saturating_sub(entry.charge());
        if entry.state == State::Held {
            self.held = self.held.saturating_sub(1);
        }
        if entry.unmeasured {
            self.unmeasured = self.unmeasured.saturating_sub(1);
        }
    }

    /// The file of `generation` is gone from its path: it leaves the count, and its charge goes
    /// where no read and no start scope holds it, else it stays as held.
    fn gone(&mut self, generation: u64) {
        let Some(entry) = self.entries.get_mut(&generation) else {
            return;
        };
        let (segment, unmeasured) = (entry.segment, entry.unmeasured);
        entry.unmeasured = false;
        entry.kept = None;
        entry.segment = false;
        if segment {
            self.segments = self.segments.saturating_sub(1);
        }
        if unmeasured {
            self.unmeasured = self.unmeasured.saturating_sub(1);
        }
        if let Some(scope) = self.scope.as_mut() {
            scope.push(generation);
            if let Some(entry) = self.entries.get_mut(&generation) {
                entry.holds += 1;
            }
        }
        match self.entries.get_mut(&generation) {
            Some(entry) if entry.holds > 0 => {
                entry.state = State::Held;
                self.held += 1;
            }
            _ => self.drop_entry(generation),
        }
    }

    /// `generation` is the live entry of `path`. An entry that stood there before is gone from the
    /// path, as no two files hold one name.
    fn stand(&mut self, path: String, generation: u64) {
        if let Some(old) = self.live.insert(path, generation)
            && old != generation
        {
            self.gone(old);
        }
    }

    /// One hold of `generation` less: a held file whose last hold goes leaves the account.
    fn release(&mut self, generation: u64) {
        let Some(entry) = self.entries.get_mut(&generation) else {
            return;
        };
        entry.holds = entry.holds.saturating_sub(1);
        if entry.holds == 0 && entry.state == State::Held {
            self.drop_entry(generation);
        }
    }
}

/// The bytes of the blocks of `file`, by `fstat`.
fn measure(file: impl AsFd) -> io::Result<u64> {
    rustix::fs::fstat(file)
        .map(|stat| super::blocks(&stat))
        .map_err(io::Error::from)
}

/// A point of a read where a test can hold it.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pause {
    /// The hold is taken, and the file is not open yet.
    BeforeOpen,
    /// The file is open, and its descriptor is not checked yet.
    BeforeCheck,
}

/// A test hook that holds a read at a point of its open.
#[cfg(test)]
pub(crate) type PauseHook = Box<dyn FnMut(Pause) + Send>;

/// A test hook that changes or fails what a measure gives: the path and the measure.
#[cfg(test)]
pub(crate) type MeasureHook = Box<dyn FnMut(&str, io::Result<u64>) -> io::Result<u64> + Send>;

/// The account of the files of the log of one tree.
pub struct Account {
    /// `B`: the fundamental block of the file system of the tree, in bytes.
    block: u64,
    book: Mutex<Book>,
    gate: RwLock<()>,
    /// What the bind did with `set-aside/` past the charge of its names.
    aside: Mutex<Option<super::AsideRoom>>,
    #[cfg(test)]
    pub(crate) measure: Mutex<Option<MeasureHook>>,
    /// A test hook that each read runs at each of its pauses.
    #[cfg(test)]
    pub(crate) pauses: Mutex<Option<PauseHook>>,
    /// The renames and deletes that waited for the gate.
    #[cfg(test)]
    pub(crate) waits: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("block", &self.block)
            .field("usage", &self.usage())
            .finish_non_exhaustive()
    }
}

impl Account {
    /// An empty account of `policy`, for blocks of `block` bytes.
    #[must_use]
    pub fn new(policy: Policy, block: u64) -> Self {
        Self {
            block: block.max(512),
            book: Mutex::new(Book {
                policy,
                entries: HashMap::new(),
                live: Live::default(),
                next: 1,
                total: 0,
                segments: 0,
                held: 0,
                unmeasured: 0,
                overrun: false,
                excesses: 0,
                scope: None,
            }),
            gate: RwLock::new(()),
            aside: Mutex::new(None),
            #[cfg(test)]
            measure: Mutex::new(None),
            #[cfg(test)]
            pauses: Mutex::new(None),
            #[cfg(test)]
            waits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `B`, in bytes.
    #[must_use]
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    pub const fn block(&self) -> u64 {
        self.block
    }

    /// The bounds of the account.
    #[must_use]
    pub fn policy(&self) -> Policy {
        self.book().policy
    }

    /// Set the bounds of the account, as a test gives the log more room or less.
    #[cfg(test)]
    pub(crate) fn set_policy(&self, policy: Policy) {
        self.book().policy = policy;
    }

    /// What the bind did with `set-aside/` past the charge of its names, where it did anything.
    #[must_use]
    pub fn aside_room(&self) -> Option<super::AsideRoom> {
        self.aside
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The files of `set-aside/` that the account holds, or none where its list failed, so that the
    /// folder can hold files that no name of the account counts.
    #[must_use]
    pub(crate) fn aside_names(&self) -> Option<usize> {
        if matches!(self.aside_room(), Some(super::AsideRoom::Unlisted { .. })) {
            return None;
        }
        let book = self.book();
        if book.live.contains_key(super::UNLISTED) {
            return None;
        }
        Some(book.live.aside)
    }

    /// Note what the bind did with `set-aside/`.
    pub(crate) fn note_aside(&self, room: super::AsideRoom) {
        *self.aside.lock().unwrap_or_else(PoisonError::into_inner) = Some(room);
    }

    /// What the account holds now.
    #[must_use]
    pub fn usage(&self) -> Usage {
        let book = self.book();
        Usage {
            bytes: book.total,
            segments: book.segments,
            held: book.held,
            overrun: book.overrun,
            excesses: book.excesses,
            unmeasured: book.unmeasured,
        }
    }

    /// Set the gauges of the room of the log and of its count of segment files from the account.
    pub(crate) fn report(&self) {
        let (bytes, segments) = {
            let book = self.book();
            (book.total, book.segments)
        };
        metrics::gauge!(crate::telemetry::BYTES).set(bytes as f64);
        metrics::gauge!(crate::telemetry::SEGMENTS).set(segments as f64);
    }

    /// The charge of a write from `at` for `len` bytes to a file whose allocated blocks end at
    /// `end`, in bytes.
    #[must_use]
    pub const fn write_charge(&self, end: u64, at: u64, len: u64) -> u64 {
        charge::write_bytes(self.block, end, at, len)
    }

    /// The charge of an `fallocate` from `end` to `to`, in bytes.
    #[must_use]
    pub const fn allocation_charge(&self, end: u64, to: u64) -> u64 {
        charge::allocation_blocks(self.block, end, to).saturating_mul(self.block)
    }

    /// Add the file at `path`, with its identity and the bytes of its blocks: a file that the bind
    /// found, or one that the layer made. Its generation.
    pub fn add(&self, path: &str, identity: (u64, u64), bytes: u64) -> u64 {
        let mut book = self.book();
        let generation = book.next;
        book.next += 1;
        let segment = crate::segment::Place::parse(path).is_some();
        book.total = book.total.saturating_add(bytes);
        if segment {
            book.segments += 1;
        }
        book.entries.insert(
            generation,
            Entry {
                path: path.to_owned(),
                identity,
                settled: bytes,
                reserved: 0,
                state: State::Live,
                holds: 0,
                unmeasured: false,
                kept: None,
                segment,
            },
        );
        if let Some(old) = book.live.insert(path.to_owned(), generation) {
            // A file that the layer did not see go: the new one stands in its place.
            tracing::warn!(target: TARGET, path, "a file of the log took the path of one that the account still held");
            book.gone(old);
        }
        generation
    }

    /// The bytes that the account charges to the live file at `path`, which its rename over or its
    /// delete frees, where it holds one.
    #[must_use]
    pub fn charge_of(&self, path: &str) -> Option<u64> {
        let book = self.book();
        let generation = book.live.get(path)?;
        book.entries.get(generation).map(Entry::charge)
    }

    /// The generation of the live entry of `path`.
    #[must_use]
    pub fn generation(&self, path: &str) -> Option<u64> {
        self.book().live.get(path).copied()
    }

    /// The identity of the file of the entry `generation`.
    #[must_use]
    pub fn identity(&self, generation: u64) -> Option<(u64, u64)> {
        self.book()
            .entries
            .get(&generation)
            .map(|entry| entry.identity)
    }

    /// Charge `bytes` for a file of `identity` that is to come into the log at `path` from outside
    /// it, and take its slot where it is a segment, before the move. The entry is not at `path`
    /// until [`Self::retired`] says that it stands there, and a move that did not take place gives
    /// its charge back the same way.
    ///
    /// # Errors
    ///
    /// Why the file does not fit. Nothing is charged.
    pub fn admit(&self, path: &str, identity: (u64, u64), bytes: u64) -> Result<u64, NoRoom> {
        self.measure_again();
        let mut book = self.book();
        if let Some(refused) = book.refusal(bytes) {
            return Err(refused);
        }
        let segment = crate::segment::Place::parse(path).is_some();
        if segment && book.segments.saturating_add(1) > book.policy.max_segments {
            return Err(NoRoom::Count);
        }
        let generation = book.next;
        book.next += 1;
        book.total = book.total.saturating_add(bytes);
        if segment {
            book.segments += 1;
        }
        book.entries.insert(
            generation,
            Entry {
                path: path.to_owned(),
                identity,
                settled: bytes,
                reserved: 0,
                state: State::Deleting,
                holds: 0,
                unmeasured: false,
                kept: None,
                segment,
            },
        );
        Ok(generation)
    }

    /// The file of `generation` took the name `to` too, by a link, and keeps its first name: `to`
    /// takes an entry of its own with the same identity and charge, so each name keeps the blocks
    /// charged until it goes. The blocks count twice while both names stand. The new generation.
    pub fn linked(&self, generation: u64, to: &str) -> Option<u64> {
        let (identity, charge) = self
            .book()
            .entries
            .get(&generation)
            .map(|entry| (entry.identity, entry.charge()))?;
        Some(self.add(to, identity, charge))
    }

    /// Whether a new file at `path` may be made: a new segment file must not pass the most of the
    /// log.
    ///
    /// # Errors
    ///
    /// [`NoRoom::Count`].
    pub fn may_create(&self, path: &str) -> Result<(), NoRoom> {
        let book = self.book();
        let segment = crate::segment::Place::parse(path).is_some();
        match segment && book.segments.saturating_add(1) > book.policy.max_segments {
            true => Err(NoRoom::Count),
            false => Ok(()),
        }
    }

    /// Whether `bytes` more fit, with no charge taken.
    ///
    /// # Errors
    ///
    /// Why they do not.
    pub fn fits(&self, bytes: u64) -> Result<(), NoRoom> {
        self.measure_again();
        self.book().refusal(bytes).map_or(Ok(()), Err)
    }

    /// Measure again each file whose last measure failed, by the descriptor that the account kept
    /// of it, outside the lock of the book. A measure that works settles the file, as the measure
    /// after a sync does, and ends its refusal.
    fn measure_again(&self) {
        let kept: Vec<(u64, Arc<OwnedFd>)> = {
            let book = self.book();
            if book.unmeasured == 0 {
                return;
            }
            book.entries
                .iter()
                .filter_map(|(generation, entry)| {
                    entry.kept.as_ref().map(|fd| (*generation, Arc::clone(fd)))
                })
                .collect()
        };
        for (generation, fd) in kept {
            self.settle(generation, measure(&*fd));
        }
    }

    /// Settle the file `generation` by a measure of `file`, after a sync of it that worked. Where
    /// the measure fails, the account keeps a copy of the descriptor, and measures the file again
    /// at the next request of growth.
    pub fn settle_file(&self, generation: u64, file: impl AsFd) {
        if self.settle(generation, measure(&file)) {
            return;
        }
        let copy = rustix::io::fcntl_dupfd_cloexec(&file, 0).map_err(io::Error::from);
        let mut book = self.book();
        match (copy, book.entries.get_mut(&generation)) {
            (Ok(copy), Some(entry)) if entry.unmeasured => entry.kept = Some(Arc::new(copy)),
            (Err(error), Some(entry)) => {
                tracing::warn!(target: TARGET, path = %entry.path, %error, "the descriptor of a file of the query log whose measure failed was not kept, so only its next sync measures it again");
            }
            _ => {}
        }
    }

    /// Charge `bytes` to the file `generation` before the step that can take them.
    ///
    /// # Errors
    ///
    /// Why the step does not fit. Nothing is charged.
    pub fn take(&self, generation: u64, bytes: u64) -> Result<(), NoRoom> {
        self.measure_again();
        let mut book = self.book();
        if let Some(refused) = book.refusal(bytes) {
            return Err(refused);
        }
        let Some(entry) = book.entries.get_mut(&generation) else {
            return Err(NoRoom::Gone);
        };
        entry.reserved = entry.reserved.saturating_add(bytes);
        book.total = book.total.saturating_add(bytes);
        Ok(())
    }

    /// Give back `bytes` that [`Self::take`] charged to the file `generation` for a step that took
    /// no block, as a `fallocate` that the file system refused for want of room. The charges of
    /// earlier steps that no measure settled yet stay.
    pub fn untake(&self, generation: u64, bytes: u64) {
        let mut book = self.book();
        let Some(entry) = book.entries.get_mut(&generation) else {
            return;
        };
        let back = bytes.min(entry.reserved);
        entry.reserved -= back;
        book.total = book.total.saturating_sub(back);
    }

    /// Settle the file `generation` after a sync of it that worked: its measure takes the place of
    /// its charges. A measure that failed keeps them, and refuses growth until a later one works.
    /// A measure past them refuses growth until the log is back within its target. Whether the
    /// file has a measure now: `false` only where this one failed.
    pub fn settle(&self, generation: u64, measured: io::Result<u64>) -> bool {
        #[cfg(test)]
        let measured = {
            let path = self
                .book()
                .entries
                .get(&generation)
                .map(|entry| entry.path.clone());
            let mut hook = self.measure.lock().unwrap_or_else(PoisonError::into_inner);
            match (hook.as_mut(), path) {
                (Some(hook), Some(path)) => hook(&path, measured),
                _ => measured,
            }
        };
        let mut book = self.book();
        let Some(entry) = book.entries.get_mut(&generation) else {
            return true;
        };
        let measured = match measured {
            Ok(measured) => measured,
            Err(error) => {
                let first = !std::mem::replace(&mut entry.unmeasured, true);
                if first {
                    tracing::warn!(target: TARGET, path = %entry.path, %error, "the measure of a file of the query log failed, and the log takes no growth until a measure works");
                    book.unmeasured += 1;
                }
                return false;
            }
        };
        let charge = entry.charge();
        let was_unmeasured = std::mem::replace(&mut entry.unmeasured, false);
        entry.kept = None;
        entry.settled = measured;
        entry.reserved = 0;
        let path = entry.path.clone();
        if was_unmeasured {
            book.unmeasured = book.unmeasured.saturating_sub(1);
        }
        book.total = book.total.saturating_sub(charge).saturating_add(measured);
        if measured > charge {
            book.excesses += 1;
            book.overrun = true;
            tracing::warn!(target: TARGET, %path, measured, charge, block = self.block, "a file of the query log took more blocks than its charge, so its file system is not one where the charge is a bound, and the log takes no growth until the prune brings it within its target");
        }
        true
    }

    /// The path `path` goes, by a delete or a rename over it: its entry leaves the map, so no new
    /// hold comes. Its generation, where it has a live entry.
    pub fn retire(&self, path: &str) -> Option<u64> {
        let mut book = self.book();
        let generation = book.live.remove(path)?;
        if let Some(entry) = book.entries.get_mut(&generation) {
            entry.state = State::Deleting;
        }
        Some(generation)
    }

    /// The end of a delete of `generation`: where the file is gone, its charge goes once no read
    /// holds it, and where it still stands, its entry is live again.
    pub fn retired(&self, generation: u64, gone: bool) {
        let mut book = self.book();
        let Some(entry) = book.entries.get_mut(&generation) else {
            return;
        };
        if !gone {
            entry.state = State::Live;
            let path = entry.path.clone();
            book.stand(path, generation);
            return;
        }
        book.gone(generation);
    }

    /// The file `generation` took the path `to` by a rename: it is the live entry there.
    pub fn renamed(&self, generation: u64, to: &str) {
        let mut book = self.book();
        let Some(entry) = book.entries.get_mut(&generation) else {
            return;
        };
        let from = std::mem::replace(&mut entry.path, to.to_owned());
        let segment = crate::segment::Place::parse(to).is_some();
        let was = std::mem::replace(&mut entry.segment, segment);
        if book.live.get(&from) == Some(&generation) {
            book.live.remove(&from);
        }
        book.stand(to.to_owned(), generation);
        match (was, segment) {
            (false, true) => book.segments += 1,
            (true, false) => book.segments = book.segments.saturating_sub(1),
            _ => {}
        }
    }

    /// The gate for a rename or a delete of a file of the log: no read opens a file and checks it
    /// while it is held.
    pub fn closing(&self) -> RwLockWriteGuard<'_, ()> {
        #[cfg(test)]
        if self.gate.try_write().is_err() {
            self.waits.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.gate.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `start`, the start of the log, in a scope where each file that it deletes or replaces
    /// keeps its charge until it returns: the start holds descriptors of the files that it seals
    /// again, and it drops them all before it returns.
    pub fn scoped<T>(&self, start: impl FnOnce() -> T) -> T {
        self.book().scope = Some(Vec::new());
        let ended = ScopeEnd(self);
        let done = start();
        drop(ended);
        done
    }

    /// Open the file at `path` for a read, with a hold that keeps its charge until the file and
    /// the hold drop, the file first. `open` opens it. `None` where the path has no live entry, or
    /// the file that `open` gave is not the file of that entry, as after a replace: the read then
    /// treats the segment as gone.
    ///
    /// # Errors
    ///
    /// The error of `open`, or of the `fstat` of what it gave.
    pub fn open<T: AsFd>(
        self: &Arc<Self>,
        path: &str,
        open: impl FnOnce() -> io::Result<Option<T>>,
    ) -> io::Result<Option<Held<T>>> {
        let _gate = self.gate.read().unwrap_or_else(PoisonError::into_inner);
        let Some(hold) = self.hold(path) else {
            return Ok(None);
        };
        #[cfg(test)]
        self.pause(Pause::BeforeOpen);
        let Some(file) = open()? else {
            return Ok(None);
        };
        #[cfg(test)]
        self.pause(Pause::BeforeCheck);
        let stat = rustix::fs::fstat(file.as_fd()).map_err(io::Error::from)?;
        match hold.check(super::identity(&stat)) {
            true => Ok(Some(Held { file, hold })),
            false => Ok(None),
        }
    }

    #[cfg(test)]
    fn pause(&self, at: Pause) {
        let mut hook = self.pauses.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hook) = hook.as_mut() {
            hook(at);
        }
    }

    /// A hold of the entry `generation`, for a descriptor that writes the file: its charge stays
    /// while the descriptor lives, also after a delete, so no write is charged to an entry that
    /// went. `None` where the entry is gone.
    pub fn hold_entry(self: &Arc<Self>, generation: u64) -> Option<Hold> {
        let mut book = self.book();
        let entry = book.entries.get_mut(&generation)?;
        entry.holds += 1;
        Some(Hold {
            account: Arc::clone(self),
            generation,
        })
    }

    /// A hold of the live entry of `path`, where it has one.
    fn hold(self: &Arc<Self>, path: &str) -> Option<Hold> {
        let mut book = self.book();
        let generation = *book.live.get(path)?;
        let entry = book.entries.get_mut(&generation)?;
        entry.holds += 1;
        Some(Hold {
            account: Arc::clone(self),
            generation,
        })
    }
}

/// The end of a start scope, also in a panic: each hold of the scope drops.
struct ScopeEnd<'a>(&'a Account);

impl Drop for ScopeEnd<'_> {
    fn drop(&mut self) {
        let mut book = self.0.book();
        for generation in book.scope.take().unwrap_or_default() {
            book.release(generation);
        }
    }
}

/// A hold of one file of the log: its charge stays while the hold lives.
#[derive(Debug)]
pub struct Hold {
    account: Arc<Account>,
    generation: u64,
}

impl Hold {
    /// Whether the file of `identity` is the file of the hold, and still stands at its path.
    fn check(&self, identity: (u64, u64)) -> bool {
        let book = self.account.book();
        book.entries
            .get(&self.generation)
            .is_some_and(|entry| entry.state == State::Live && entry.identity == identity)
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.account.book().release(self.generation);
    }
}

/// A file of the log that a read holds: the file drops before its hold.
#[derive(Debug)]
pub struct Held<T> {
    file: T,
    hold: Hold,
}

impl<T> Held<T> {
    /// The file.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn file(&self) -> &T {
        &self.file
    }

    /// The generation of the entry of the file in the account.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn generation(&self) -> u64 {
        self.hold.generation
    }

    /// The file and its hold. The one that keeps them must drop the file before the hold.
    pub fn into_parts(self) -> (T, Hold) {
        (self.file, self.hold)
    }
}
