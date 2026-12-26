//! Who signs outside the lock of the applier, and with how much memory.
//!
//! A run that signs a large zone takes seconds and gigabytes. One runs at a time, and what stands
//! beside the served zones has a soft threshold: the runs, their versions until they are published,
//! and the versions before them until nobody reads them. The threshold says when work waits. It
//! refuses no zone, because the first one in the queue starts after a minute where no other has a
//! pass, whatever else stands.
//!
//! A caller asks for the room of all its runs at once, with nothing in its hands, so no two callers
//! wait for each other. Each thing that a caller gets is a guard, so an error and a panic give it
//! back. The mutex here is held for a count alone, never while a thread waits for another lock.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use zone::Zone;
use zone::sign::RunRoom;

/// The numbers of an [`Admission`], so a test has small ones.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// The soft threshold of the octets beside the served zones.
    budget: usize,
    /// When the first one in the queue starts where no other has a pass.
    alone_after: Duration,
    /// How long a version that was served keeps one reference of its own, so its last holder is no
    /// query.
    kept_for: Duration,
    /// The octets of the versions that are kept so.
    kept_octets: usize,
}

const LIMITS: Limits = Limits {
    budget: 2_560 << 20,
    alone_after: Duration::from_secs(60),
    kept_for: Duration::from_secs(60),
    kept_octets: 512 << 20,
};

/// The most versions that are kept.
const KEPT: usize = 8;

/// The commands and the updates that wait or run, together. The updates of one zone count as one.
const TICKETS: usize = 8;

/// The most of them that are updates.
const UPDATE_TICKETS: usize = 4;

/// How long a waiter sleeps at most. The end of a transfer gives no signal, so a waiter looks.
const LOOK: Duration = Duration::from_millis(250);

/// Who asks for a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Asker {
    /// A command. Where no ticket is free, it is refused at once, so waiting commands do not take
    /// each blocking thread.
    Command,
    /// The updates of one zone. They wait for a ticket.
    Update,
    /// The renewal task, which asks for one zone at a time and needs no ticket.
    Renewal,
}

/// What ends a wait beside the stop: the deadline of an update that did not commit yet.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::command) struct Until {
    pub(in crate::command) deadline: Option<Instant>,
}

/// Why a caller got nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(in crate::command) enum NoPass {
    #[error("too many changes wait for a signature")]
    Busy,
    #[error("the server stops")]
    Stopping,
    #[error("the deadline of the change passed")]
    Late,
}

/// The admission of one process. Each clone is the same one.
#[derive(Debug, Clone)]
pub(in crate::command) struct Admission(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    limits: Limits,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct State {
    stopping: bool,
    /// The octets that are taken, those of the versions before among them. It is exact, also above
    /// all that a `usize` holds, so what goes back is what was taken.
    used: u128,
    passes: usize,
    commands: usize,
    updates: usize,
    /// The number of the next waiter or pass.
    next: u64,
    /// Those that wait for room, with when each asked. The first one gets the next free room.
    queue: VecDeque<(u64, Instant)>,
    /// The updates that wait for a ticket, by their number.
    for_ticket: BTreeSet<u64>,
    /// The passes that wait for the place, by their number.
    for_place: BTreeSet<u64>,
    placed: bool,
    /// The versions before, the oldest first, each with when its own reference goes.
    kept: VecDeque<(Arc<Zone>, usize, Instant)>,
    /// Those with no reference here, which count while a reader holds them.
    read: Vec<(Weak<Zone>, usize)>,
}

impl State {
    /// Give the octets of each version back that nobody reads any more. Whether one went.
    fn forget_unread(&mut self) -> bool {
        let used = self.used;
        self.read.retain(|(version, octets)| {
            let is_read = version.strong_count() > 0;
            if !is_read {
                self.used -= *octets as u128;
            }
            is_read
        });
        used != self.used
    }

    /// Take the reference of each version that `is_due` says, the oldest first. The caller frees
    /// them with no lock held.
    fn let_go(&mut self, is_due: impl Fn(&Self, Instant) -> bool) -> Vec<Arc<Zone>> {
        let mut gone = Vec::new();
        while let Some((_, _, until)) = self.kept.front()
            && is_due(self, *until)
            && let Some((version, octets, _)) = self.kept.pop_front()
        {
            self.read.push((Arc::downgrade(&version), octets));
            gone.push(version);
        }
        gone
    }

    fn kept_octets(&self) -> u128 {
        self.kept.iter().map(|(_, octets, _)| *octets as u128).sum()
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enter a queue: `queue` gets a new number and gives the one that it entered with.
    fn enter(&self, queue: impl FnOnce(&mut State, u64) -> u64) -> u64 {
        let mut state = self.state();
        let number = state.number();
        queue(&mut state, number)
    }

    /// Change the state, and wake each waiter to look again.
    fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state());
        self.changed.notify_all();
    }

    /// Why no wait goes on at `now`.
    fn end(state: &State, until: Until, now: Instant) -> Result<(), NoPass> {
        if state.stopping {
            return Err(NoPass::Stopping);
        }
        match until.deadline {
            Some(deadline) if deadline <= now => Err(NoPass::Late),
            _ => Ok(()),
        }
    }

    /// Wait until `take` gives something. It looks at each change and after [`LOOK`]. A waiter holds
    /// no applier ([`waits_with_no_applier`]), so it frees the versions whose time ended. That takes
    /// time, so the stop and the deadline come after it. `take` gets the instant of that look, and
    /// reads no other one.
    fn wait<T>(
        &self,
        until: Until,
        mut take: impl FnMut(&mut State, Instant) -> Option<T>,
    ) -> Result<T, NoPass> {
        let mut state = self.state();
        loop {
            let start = Instant::now();
            let gone = state.let_go(|_, until| until <= start);
            if !gone.is_empty() {
                drop(state);
                drop(gone);
                #[cfg(test)]
                tests::freed();
                state = self.state();
            }
            state.forget_unread();
            let now = Instant::now();
            Self::end(&state, until, now)?;
            if let Some(taken) = take(&mut state, now) {
                return Ok(taken);
            }
            let left = match until.deadline {
                Some(deadline) => deadline.saturating_duration_since(now),
                None => LOOK,
            };
            let waited = self.changed.wait_timeout(state, left.min(LOOK));
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

/// A share of the threshold. Its drop gives it back.
#[derive(Debug)]
pub(in crate::command) struct Room {
    shared: Arc<Shared>,
    octets: usize,
}

impl Room {
    /// `octets` of this share as one of its own, or all of it where it has fewer.
    pub(in crate::command) fn split(&mut self, octets: usize) -> Room {
        let octets = octets.min(self.octets);
        self.octets -= octets;
        Room {
            shared: Arc::clone(&self.shared),
            octets,
        }
    }

    #[cfg(test)]
    pub(in crate::command) fn octets(&self) -> usize {
        self.octets
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let octets = self.octets as u128;
        self.shared.change(|state| state.used -= octets);
    }
}

/// One of the tickets of the commands and updates. Its drop gives it back.
#[derive(Debug)]
pub(in crate::command) struct Ticket {
    shared: Arc<Shared>,
    asker: Asker,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let asker = self.asker;
        self.shared.change(|state| match asker {
            Asker::Command => state.commands -= 1,
            Asker::Update => state.updates -= 1,
            Asker::Renewal => {}
        });
    }
}

/// What lets a caller make its runs: the room for all of them, and its turn for the place.
#[derive(Debug)]
pub(in crate::command) struct Pass {
    /// The room of the versions that the runs make. A finished version takes its share out.
    pub(in crate::command) keeps: Room,
    works: Room,
    living: Living,
    /// The number of the pass until it had the place once.
    first_turn: Option<u64>,
    ticket: Ticket,
}

/// Counts a pass while it lives.
#[derive(Debug)]
struct Living(Arc<Shared>);

impl Drop for Living {
    fn drop(&mut self) {
        self.0.change(|state| state.passes -= 1);
    }
}

/// A place in one of the queues. Its drop leaves the queue, so an error or a panic of a waiter
/// blocks nobody behind it.
struct Waiting<'a>(&'a Shared, u64);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.change(|state| {
            state.queue.retain(|(number, _)| *number != self.1);
            state.for_ticket.remove(&self.1);
            state.for_place.remove(&self.1);
        });
    }
}

/// The one place of a run outside the lock. Its drop gives it to the next pass.
#[derive(Debug)]
pub(in crate::command) struct RunPlace<'p>(&'p Pass);

impl Drop for RunPlace<'_> {
    fn drop(&mut self) {
        self.0.living.0.change(|state| state.placed = false);
    }
}

impl Pass {
    /// Whether this pass has the room for `wants`.
    pub(in crate::command) fn covers(&self, wants: RunRoom) -> bool {
        self.keeps.octets >= wants.keeps && self.works.octets >= wants.works
    }

    /// Give the room and the turn back, and keep the ticket, to ask for more.
    pub(in crate::command) fn into_ticket(self) -> Ticket {
        self.ticket
    }

    /// Wait for the place of a run. The passes get their first turn in their order, and a later turn
    /// comes after each pass that waits already. The caller gives the place back after one zone. The
    /// pass is borrowed until then, so it waits for one turn at a time.
    ///
    /// # Errors
    ///
    /// [`NoPass::Stopping`] and [`NoPass::Late`].
    pub(in crate::command) fn place(&mut self, until: Until) -> Result<RunPlace<'_>, NoPass> {
        waits_with_no_applier();
        let shared = &self.living.0;
        let turn = shared.enter(|state, number| {
            let turn = self.first_turn.unwrap_or(number);
            state.for_place.insert(turn);
            turn
        });
        let waiting = Waiting(shared, turn);
        shared.wait(until, |state, _| {
            (!state.placed && state.for_place.first() == Some(&turn)).then(|| state.placed = true)
        })?;
        drop(waiting);
        self.first_turn = None;
        Ok(RunPlace(self))
    }
}

/// A second turn of one pass while it has or waits for one does not compile: the call borrows the
/// pass alone, for as long as the place lives.
const _: for<'p> fn(&'p mut Pass, Until) -> Result<RunPlace<'p>, NoPass> = Pass::place;

/// A wait here can be as long as a run, and the runner needs the applier for its next step.
fn waits_with_no_applier() {
    debug_assert_eq!(
        crate::gate::held_on_this_thread(),
        0,
        "a wait for a run with the applier held"
    );
}

/// All that a pass takes.
fn octets_of(wants: RunRoom) -> u128 {
    wants.keeps as u128 + wants.works as u128
}

impl Admission {
    pub(in crate::command) fn new() -> Self {
        Self::with(LIMITS)
    }

    fn with(limits: Limits) -> Self {
        Self(Arc::new(Shared {
            limits,
            state: Mutex::default(),
            changed: Condvar::new(),
        }))
    }

    /// A pass with the room of `wants`, where it is there now and nobody waits for one, nor an update
    /// for a ticket that this update would take. It never waits and frees no version, so the holder
    /// of the applier can ask.
    pub(in crate::command) fn try_pass(
        &self,
        asker: Asker,
        ticket: Option<Ticket>,
        wants: RunRoom,
    ) -> Result<Pass, Option<Ticket>> {
        let mut state = self.0.state();
        state.forget_unread();
        if state.stopping || !state.queue.is_empty() || !self.fits(&state, wants) {
            return Err(ticket);
        }
        let ticket = match ticket {
            Some(ticket) => ticket,
            // One that waits asked before.
            None if asker == Asker::Update && !state.for_ticket.is_empty() => return Err(None),
            None => self.ticket_in(&mut state, asker).ok_or(None)?,
        };
        Ok(self.pass_in(&mut state, ticket, wants))
    }

    /// A pass with the room of `wants`, in the order of asking. `ticket` is one that the caller has
    /// already ([`Pass::into_ticket`]), and it holds nothing else of this.
    ///
    /// # Errors
    ///
    /// [`NoPass`]. The caller has no ticket then.
    pub(in crate::command) fn pass(
        &self,
        asker: Asker,
        ticket: Option<Ticket>,
        wants: RunRoom,
        until: Until,
    ) -> Result<Pass, NoPass> {
        waits_with_no_applier();
        let shared = &self.0;
        let ticket = match ticket {
            Some(ticket) => ticket,
            None if asker == Asker::Update => {
                let number = shared.enter(|state, number| {
                    state.for_ticket.insert(number);
                    number
                });
                let _waiting = Waiting(shared, number);
                shared.wait(until, |state, _| {
                    let is_first = state.for_ticket.first() == Some(&number);
                    is_first.then(|| self.ticket_in(state, asker)).flatten()
                })?
            }
            // No wait, so it frees no version.
            None => {
                let mut state = shared.state();
                Shared::end(&state, until, Instant::now())?;
                self.ticket_in(&mut state, asker).ok_or(NoPass::Busy)?
            }
        };
        let number = shared.enter(|state, number| {
            state.queue.push_back((number, Instant::now()));
            number
        });
        let _waiting = Waiting(shared, number);
        shared
            .wait(until, |state, now| self.grant(state, number, wants, now))
            .map(|taken| self.pass_of(taken, ticket, wants))
    }

    /// The room of `wants` at `now`, where `number` is the first one in the queue: one that fits, or
    /// one that asked long enough ago and finds no other pass.
    fn grant(&self, state: &mut State, number: u64, wants: RunRoom, now: Instant) -> Option<u64> {
        let (first, asked) = *state.queue.front()?;
        let is_alone =
            state.passes == 0 && now.saturating_duration_since(asked) >= self.0.limits.alone_after;
        (first == number && (self.fits(state, wants) || is_alone))
            .then(|| self.take_in(state, wants))
    }

    /// Whether `wants` fits beside what is taken. Where nothing is, a wait would bring no more room.
    fn fits(&self, state: &State, wants: RunRoom) -> bool {
        state.used == 0 || state.used + octets_of(wants) <= self.0.limits.budget as u128
    }

    fn ticket_in(&self, state: &mut State, asker: Asker) -> Option<Ticket> {
        let is_free = state.commands + state.updates < TICKETS;
        let for_updates = state.updates < UPDATE_TICKETS;
        match asker {
            Asker::Renewal => {}
            // The next one is of an update that waits, where it can take one.
            Asker::Command if is_free && !(for_updates && !state.for_ticket.is_empty()) => {
                state.commands += 1;
            }
            Asker::Update if is_free && for_updates => state.updates += 1,
            Asker::Command | Asker::Update => return None,
        }
        Some(Ticket {
            shared: Arc::clone(&self.0),
            asker,
        })
    }

    /// Take the room of a pass and give its number.
    fn take_in(&self, state: &mut State, wants: RunRoom) -> u64 {
        state.used += octets_of(wants);
        state.passes += 1;
        state.number()
    }

    fn pass_in(&self, state: &mut State, ticket: Ticket, wants: RunRoom) -> Pass {
        let number = self.take_in(state, wants);
        self.pass_of(number, ticket, wants)
    }

    fn pass_of(&self, number: u64, ticket: Ticket, wants: RunRoom) -> Pass {
        let room = |octets| Room {
            shared: Arc::clone(&self.0),
            octets,
        };
        Pass {
            keeps: room(wants.keeps),
            works: room(wants.works),
            living: Living(Arc::clone(&self.0)),
            first_turn: Some(number),
            ticket,
        }
    }

    /// Count `version`, which was served until now, with its `octets` until nobody reads it. It never
    /// waits, and it counts above the threshold too. It gives the versions whose reference here ends
    /// with this. The caller frees them on another thread than one that answers or applies.
    #[must_use = "the last reference of a large zone takes long to free"]
    pub(in crate::command) fn retire(
        &self,
        version: Arc<Zone>,
        octets: usize,
        now: Instant,
    ) -> Vec<Arc<Zone>> {
        let limits = &self.0.limits;
        let mut state = self.0.state();
        state.used += octets as u128;
        // One that is too large alone takes the place of no other.
        let too_large = (octets > limits.kept_octets).then(|| {
            state.read.push((Arc::downgrade(&version), octets));
            Arc::clone(&version)
        });
        if too_large.is_none() {
            let until = now + limits.kept_for;
            state.kept.push_back((version, octets, until));
        }
        let mut gone = state.let_go(|state, until| {
            until <= now
                || state.kept.len() > KEPT
                || state.kept_octets() > limits.kept_octets as u128
        });
        gone.extend(too_large);
        gone
    }

    /// The versions whose time ended by `now`, to be freed as those of [`Admission::retire`], and when
    /// the next one ends.
    #[must_use = "the last reference of a large zone takes long to free"]
    pub(in crate::command) fn retired(&self, now: Instant) -> (Vec<Arc<Zone>>, Option<Instant>) {
        let mut state = self.0.state();
        let gone = state.let_go(|_, until| until <= now);
        if state.forget_unread() {
            self.0.changed.notify_all();
        }
        let next = state.kept.front().map(|(_, _, until)| *until);
        (gone, next)
    }

    /// How many callers wait for room.
    #[cfg(test)]
    pub(in crate::command) fn waits_for_room(&self) -> usize {
        self.0.state().queue.len()
    }

    /// The octets that are taken.
    #[cfg(test)]
    pub(in crate::command) fn used(&self) -> u128 {
        self.0.state().used
    }

    /// How many passes wait for the place.
    #[cfg(test)]
    pub(in crate::command) fn waits_for_place(&self) -> usize {
        self.0.state().for_place.len()
    }

    /// Whether [`Admission::stop`] was called. A run asks it between its parts.
    pub(in crate::command) fn is_stopping(&self) -> bool {
        self.0.state().stopping
    }

    /// End each wait, now and later. A pass that was given stays. A second call changes nothing.
    pub(in crate::command) fn stop(&self) {
        self.0.change(|state| state.stopping = true);
    }
}

impl State {
    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
