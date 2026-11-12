//! The rounds of the prunes of a tick: the window of the record changes, the audit of the record
//! changes and the ledger of ADR-157, each in batches, under one budget of batches and time
//! (ADR-095 Decision 10, ADR-157 point 6, ADR-161; task 9a1 of `07-zone-types.md`).
//!
//! A round runs one batch of each arm that is still in, in an order that turns from tick to tick,
//! so each arm leads in its turn and a slow first batch cannot keep the others out of every tick.
//! Before every batch the rounds read whether an update waits, and stop the tick where one does,
//! and they take the batch from the budget. An arm is out of the tick after a batch that was short
//! or failed, and the audit after its one batch. The rounds end when every arm is out, the budget
//! is spent, an update waits, the applier is closed, or a batch panics.
//!
//! An arm takes part only where its batch is built ([`ConfigManager::batch_of`]). Every arm is
//! built: the ledger since task L2b2b of `10-dynamic-updates-later.md` (ADR-163, ADR-166).

use std::time::{Duration, Instant};

use super::ConfigManager;

/// The batches of one tick, for every arm together (ADR-157 point 6).
pub const ROUND_BATCHES: u32 = 10;

/// The time of one tick in which a batch starts, for every arm together (ADR-157 point 6). A
/// batch that runs past it still runs to its end, so the hard bound is the rows of a batch.
pub const ROUND_TIME: Duration = Duration::from_millis(50);

/// The prunes that share the budget of a tick, in the order of a round that no turn moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PruneKind {
    /// The rows of `record_changes` past their window.
    Window,
    /// The commands of the audit of record changes past their age or their bound.
    Audit,
    /// The finished commands of the ledger of ADR-157.
    Ledger,
}

impl PruneKind {
    /// Every kind, in the order of a round that no turn moved.
    pub const ROUND: [PruneKind; 3] = [PruneKind::Window, PruneKind::Audit, PruneKind::Ledger];

    /// The label of the kind in a counter and in a log line.
    pub fn label(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Audit => "audit",
            Self::Ledger => "ledger",
        }
    }
}

/// Why a batch deleted nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PruneFailure {
    /// No configuration is published, so the audit has no revision whose journals it can read.
    #[error("no configuration is published")]
    NoConfiguration,
    /// The bases of the journals of the running revision do not read, so the audit keeps every
    /// command rather than let a pinned one go.
    #[error("the bases of the journals do not read: {0}")]
    Bases(String),
    /// The store refused the batch, which rolled back.
    #[error("{0}")]
    Store(String),
    /// The batch panicked; the lock of the applier went as it unwound. It holds no text of the
    /// panic, which the panic hook writes to standard error (task 8s, kind K5).
    #[error("the batch panicked; its message is on standard error")]
    Panicked,
}

/// Whether the start hold of the ledger is in force at the end of a batch (ADR-166 point 4). It
/// comes from the frame of the process and the instant, not from the store, so a batch that failed
/// or panicked has it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldPhase {
    /// Inside the first 7 days and 1 hour of the frame: the batch deletes nothing.
    Held,
    /// Past the hold: the batch deletes the rows past their cutoff.
    Open,
}

impl HoldPhase {
    /// The phase of a frame at an instant, from [`state::LedgerFrame::holds_at`].
    pub(super) fn of(held: bool) -> Self {
        if held { Self::Held } else { Self::Open }
    }
}

/// What a batch of the ledger did beside the rows it deleted: the rows that it stamped and capped
/// (ADR-166 point 3), zero for a batch that failed, and the phase of the start hold at the end of
/// the batch, which every event of the ledger has, committed, failed or panicked
/// ([`ConfigManager::ledger_phase`]). The window and the audit have zero marks and no phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Marked {
    pub stamped: usize,
    pub capped: usize,
    pub hold: Option<HoldPhase>,
}

/// What one batch did: the rows that it deleted, after its commit, or why it deleted nothing,
/// and for the ledger the rows that it stamped and capped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneEvent {
    pub kind: PruneKind,
    pub outcome: Result<usize, PruneFailure>,
    pub marked: Marked,
}

/// Why the rounds of a tick ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoundsEnd {
    /// Every arm is out of the tick.
    Done,
    /// The budget of batches or of time is spent.
    Budget,
    /// An update waits.
    Busy,
    /// The applier is closed, because the server stops.
    Closed,
    /// A batch panicked. A batch that panicked before its store answered has an event of
    /// [`PruneFailure::Panicked`]. One that panicked after it, as the lock went, keeps the event of
    /// what it committed (review F9-002). Neither holds the text of the panic (task 8s).
    Panicked,
}

/// The rounds of one tick: the events of their batches in the order that they ran, and why they
/// ended. A tick that ran no batch has no event, and its end says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rounds {
    pub events: Vec<PruneEvent>,
    pub end: RoundsEnd,
}

/// What a batch of an arm gives: its outcome, its marks, and whether more rows may wait, so a
/// batch with no more to do is the last of its arm in the tick (review L2K-006).
pub(super) struct Batch {
    pub(super) outcome: Result<usize, PruneFailure>,
    pub(super) marked: Marked,
    pub(super) more: bool,
}

/// One batch of an arm. It takes the lock of the applier, reads the clock right after it, and puts
/// its batch into the slot right after the store answers, before the lock goes and the view is
/// published, so a panic after the commit loses no count. The slot stays empty where the applier
/// is closed. The second clock is the instant of the rounds, which also times the budget. The
/// ledger reads both once for the frame of its process, and its store reads the instant again
/// after the writer lock (ADR-166 point 2).
pub(super) type BatchFn =
    fn(&ConfigManager, &dyn Fn() -> i64, &dyn Fn() -> Instant, &mut Option<Batch>);

/// The budget of one tick: a count of batches, and a time after which no batch starts.
#[derive(Debug, Clone, Copy)]
struct Budget {
    left: u32,
    until: Instant,
}

impl Budget {
    fn new(start: Instant) -> Self {
        Self {
            left: ROUND_BATCHES,
            until: start + ROUND_TIME,
        }
    }

    /// Take one batch where one is left, and the time has not run out at `now`.
    fn take(&mut self, now: Instant) -> bool {
        if self.left == 0 || now >= self.until {
            return false;
        }
        self.left -= 1;
        true
    }
}

impl ConfigManager {
    /// The rounds of the prunes of one tick. `clock` gives the time of the ledger, which each
    /// batch reads under the lock of the applier. `timer` gives the time of the budget, read
    /// before each batch. `busy` says whether an update waits, read before each batch: once one
    /// does, no batch starts in this tick. `turn` turns the order of the rounds, so the caller
    /// passes the count of its ticks and each arm leads in its turn (task 9a1, plan 2 of task 9).
    pub fn prune_rounds(
        &self,
        clock: &dyn Fn() -> i64,
        busy: &dyn Fn() -> bool,
        timer: &dyn Fn() -> Instant,
        turn: usize,
    ) -> Rounds {
        let mut budget = Budget::new(timer());
        let mut active: Vec<(PruneKind, BatchFn)> = PruneKind::ROUND
            .into_iter()
            .filter_map(|kind| Some((kind, self.batch_of(kind)?)))
            .collect();
        if let Some(lead) = turn.checked_rem(active.len()) {
            active.rotate_left(lead);
        }
        let mut events = Vec::new();
        while !active.is_empty() {
            let mut still = Vec::new();
            for (kind, batch) in active {
                if busy() {
                    return Rounds {
                        events,
                        end: RoundsEnd::Busy,
                    };
                }
                if !budget.take(timer()) {
                    return Rounds {
                        events,
                        end: RoundsEnd::Budget,
                    };
                }
                let (event, end) = self.run_batch(kind, batch, clock, timer);
                let full = event.as_ref().is_some_and(|(_, more)| *more);
                if let Some((event, _)) = event {
                    events.push(event);
                }
                if let Some(end) = end {
                    return Rounds { events, end };
                }
                if full && kind != PruneKind::Audit {
                    still.push((kind, batch));
                }
            }
            active = still;
        }
        Rounds {
            events,
            end: RoundsEnd::Done,
        }
    }

    /// One batch of each arm that is built, for the start, after the recovery and the replay: no
    /// budget and no wait for updates, because nothing else writes yet.
    pub fn prune_at_start(&self, clock: &dyn Fn() -> i64) -> Rounds {
        let mut events = Vec::new();
        for kind in PruneKind::ROUND {
            let Some(batch) = self.batch_of(kind) else {
                continue;
            };
            let (event, end) = self.run_batch(kind, batch, clock, &Instant::now);
            if let Some((event, _)) = event {
                events.push(event);
            }
            if let Some(end) = end {
                return Rounds { events, end };
            }
        }
        Rounds {
            events,
            end: RoundsEnd::Done,
        }
    }

    /// Run `batch` of `kind`: its event with whether more rows may wait, and the end of the rounds
    /// where the applier is closed or the batch panicked. A batch that panicked before its store
    /// answered gives an event of the panic; one that panicked after it keeps the event of what it
    /// committed. Either way the events before it reach the caller (reviews R9C-003, F9-002).
    fn run_batch(
        &self,
        kind: PruneKind,
        batch: BatchFn,
        clock: &dyn Fn() -> i64,
        timer: &dyn Fn() -> Instant,
    ) -> (Option<(PruneEvent, bool)>, Option<RoundsEnd>) {
        let mut done = None;
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            batch(self, clock, timer, &mut done)
        }));
        let event = done.map(
            |Batch {
                 outcome,
                 marked,
                 more,
             }| {
                let event = PruneEvent {
                    kind,
                    outcome,
                    marked,
                };
                (event, more)
            },
        );
        // An event of the ledger that has no phase yet, of a batch that panicked before its end,
        // takes it here by the rule of the batch (review L2BF-001). A timer that panics again
        // gives the phase of the hold, which keeps rows.
        let phased = |mut event: (PruneEvent, bool)| {
            if kind == PruneKind::Ledger && event.0.marked.hold.is_none() {
                let phase = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.ledger_phase(timer)
                }));
                event.0.marked.hold = Some(phase.unwrap_or(HoldPhase::Held));
            }
            event
        };
        match (ran, event.map(phased)) {
            (Ok(()), Some(event)) => (Some(event), None),
            (Ok(()), None) => (None, Some(RoundsEnd::Closed)),
            (Err(_), event) => {
                let event = event.unwrap_or_else(|| {
                    let outcome = Err(PruneFailure::Panicked);
                    let marked = Marked::default();
                    phased((
                        PruneEvent {
                            kind,
                            outcome,
                            marked,
                        },
                        false,
                    ))
                });
                (Some(event), Some(RoundsEnd::Panicked))
            }
        }
    }

    /// One batch of `batch` alone, outside the rounds, for a test.
    #[cfg(test)]
    pub(super) fn one_batch(&self, batch: BatchFn, clock: &dyn Fn() -> i64) -> Option<Batch> {
        self.one_batch_at(batch, clock, &Instant::now)
    }

    /// [`ConfigManager::one_batch`] at the instants that `timer` gives.
    #[cfg(test)]
    pub(super) fn one_batch_at(
        &self,
        batch: BatchFn,
        clock: &dyn Fn() -> i64,
        timer: &dyn Fn() -> Instant,
    ) -> Option<Batch> {
        let mut done = None;
        batch(self, clock, timer, &mut done);
        done
    }

    /// The batch of the arm of `kind`, where it is built. An arm with no batch takes no part.
    fn batch_of(&self, kind: PruneKind) -> Option<BatchFn> {
        #[cfg(test)]
        if let Some(fake) = FAKE_ARMS.with(std::cell::Cell::get) {
            return fake(kind);
        }
        match kind {
            PruneKind::Window => Some(Self::window_batch),
            PruneKind::Audit => Some(Self::audit_batch),
            PruneKind::Ledger => Some(Self::ledger_batch),
        }
    }
}

/// The arms of a test: for each kind, the batch that it runs, or none for an arm that is off.
#[cfg(test)]
pub(super) type FakeArms = fn(PruneKind) -> Option<BatchFn>;

#[cfg(test)]
thread_local! {
    /// Set by a test to run the rounds with arms of its own.
    pub(super) static FAKE_ARMS: std::cell::Cell<Option<FakeArms>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    thread_local! {
        static RAN: RefCell<Vec<PruneKind>> = const { RefCell::new(Vec::new()) };
        static ROWS: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
        static FAILS: Cell<Option<PruneKind>> = const { Cell::new(None) };
        static PANICS: Cell<Option<PruneKind>> = const { Cell::new(None) };
        static PANICS_AFTER: Cell<bool> = const { Cell::new(false) };
        static TICKS: Cell<u32> = const { Cell::new(0) };
    }

    fn index(kind: PruneKind) -> usize {
        match kind {
            PruneKind::Window => 0,
            PruneKind::Audit => 1,
            PruneKind::Ledger => 2,
        }
    }

    /// A batch of size 100 of `kind` that deletes what ROWS has left of it, at most 100, fails
    /// where FAILS names it, and panics where PANICS names it.
    fn fake(kind: PruneKind) -> Option<Batch> {
        RAN.with(|ran| ran.borrow_mut().push(kind));
        TICKS.with(|ticks| ticks.set(ticks.get() + 1));
        if PANICS.with(Cell::get) == Some(kind) {
            PANICS.with(|panics| panics.set(None));
            panic!("hunter2 in a batch of a test");
        }
        if FAILS.with(Cell::get) == Some(kind) {
            FAILS.with(|fails| fails.set(None));
            return Some(Batch {
                outcome: Err(PruneFailure::Store(String::from("a test"))),
                marked: Marked::default(),
                more: false,
            });
        }
        let mut rows = ROWS.with(Cell::get);
        let taken = rows[index(kind)].min(100);
        rows[index(kind)] -= taken;
        ROWS.with(|left| left.set(rows));
        Some(Batch {
            outcome: Ok(taken),
            marked: Marked::default(),
            more: taken >= 100,
        })
    }

    fn window(
        _: &ConfigManager,
        _: &dyn Fn() -> i64,
        _: &dyn Fn() -> Instant,
        done: &mut Option<Batch>,
    ) {
        *done = fake(PruneKind::Window);
    }

    /// The audit of a test, which panics after its batch is in the slot where PANICS_AFTER says
    /// so, as a panic after the commit of the store does.
    fn audit(
        _: &ConfigManager,
        _: &dyn Fn() -> i64,
        _: &dyn Fn() -> Instant,
        done: &mut Option<Batch>,
    ) {
        *done = fake(PruneKind::Audit);
        if PANICS_AFTER.with(|after| after.replace(false)) {
            panic!("hunter2 after the commit of a test");
        }
    }

    fn ledger(
        _: &ConfigManager,
        _: &dyn Fn() -> i64,
        _: &dyn Fn() -> Instant,
        done: &mut Option<Batch>,
    ) {
        *done = fake(PruneKind::Ledger);
    }

    fn all_on(kind: PruneKind) -> Option<BatchFn> {
        Some(match kind {
            PruneKind::Window => window,
            PruneKind::Audit => audit,
            PruneKind::Ledger => ledger,
        })
    }

    fn window_alone(kind: PruneKind) -> Option<BatchFn> {
        all_on(kind).filter(|_| kind == PruneKind::Window)
    }

    /// The rounds of a manager with the arms of `arms`, from rows left of each kind, with a budget
    /// that never runs out of time, at turn `turn`.
    fn rounds_with(
        arms: FakeArms,
        rows: [usize; 3],
        busy: &dyn Fn() -> bool,
        turn: usize,
    ) -> (Vec<PruneKind>, Rounds) {
        let (_dir, manager) = super::super::tests::manager();
        FAKE_ARMS.with(|fake| fake.set(Some(arms)));
        ROWS.with(|left| left.set(rows));
        RAN.with(|ran| ran.borrow_mut().clear());
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| 0, busy, &|| start, turn);
        FAKE_ARMS.with(|fake| fake.set(None));
        (RAN.with(|ran| ran.borrow().clone()), rounds)
    }

    /// With a backlog of every kind, the rounds run window, audit, ledger, and then window and
    /// ledger, for ten batches and no eleventh: the audit takes one batch a tick. Breaks: the
    /// audit first, an eleventh batch, the audit again.
    #[test]
    fn the_rounds_take_each_arm_in_its_order_within_the_budget() {
        let (ran, rounds) = rounds_with(all_on, [10_000; 3], &|| false, 0);
        use PruneKind::{Audit, Ledger, Window};
        assert_eq!(
            ran,
            [
                Window, Audit, Ledger, Window, Ledger, Window, Ledger, Window, Ledger, Window
            ]
        );
        assert_eq!(rounds.events.len(), 10);
        assert!(rounds.events.iter().all(|event| event.outcome == Ok(100)));
        assert_eq!(rounds.end, RoundsEnd::Budget);
    }

    /// The order turns with `turn`: each arm leads in its turn, and the audit still takes one
    /// batch a tick. Break: an order that never turns.
    #[test]
    fn the_order_turns_from_tick_to_tick() {
        use PruneKind::{Audit, Ledger, Window};
        let leads: Vec<PruneKind> = (0..4)
            .map(|turn| rounds_with(all_on, [10_000; 3], &|| false, turn).0[0])
            .collect();
        assert_eq!(leads, [Window, Audit, Ledger, Window]);
        let (ran, _) = rounds_with(all_on, [10_000; 3], &|| false, 1);
        assert_eq!(ran.iter().filter(|kind| **kind == Audit).count(), 1);
    }

    /// An arm whose batch is short is out of the tick, and the rounds end when every arm is out.
    #[test]
    fn a_short_batch_puts_its_arm_out() {
        let (ran, rounds) = rounds_with(all_on, [150, 30, 0], &|| false, 0);
        use PruneKind::{Audit, Ledger, Window};
        assert_eq!(ran, [Window, Audit, Ledger, Window]);
        let rows: Vec<_> = rounds
            .events
            .iter()
            .map(|event| event.outcome.clone())
            .collect();
        assert_eq!(rows, [Ok(100), Ok(30), Ok(0), Ok(50)]);
        assert_eq!(rounds.end, RoundsEnd::Done);
    }

    /// A batch that fails puts its arm out, and the other arms go on. The event keeps the order:
    /// a commit of the window, then its failure in the same tick, which the warning of the binary
    /// reads in that order (T9P-012).
    #[test]
    fn a_failed_batch_puts_its_arm_out_and_keeps_the_order_of_the_events() {
        FAILS.with(|fails| fails.set(None));
        let calls = Cell::new(0);
        let (_, rounds) = rounds_with(
            window_alone,
            [10_000, 0, 0],
            &|| {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    FAILS.with(|fails| fails.set(Some(PruneKind::Window)));
                }
                false
            },
            0,
        );
        assert_eq!(
            rounds.events,
            [
                PruneEvent {
                    kind: PruneKind::Window,
                    outcome: Ok(100),
                    marked: Marked::default(),
                },
                PruneEvent {
                    kind: PruneKind::Window,
                    outcome: Err(PruneFailure::Store(String::from("a test"))),
                    marked: Marked::default(),
                },
            ]
        );
    }

    /// A batch that panics ends the rounds with its event, and the events of the batches before
    /// it reach the caller: a committed window batch, then a panicking audit batch (review
    /// R9C-003). Break: the events kept in a list that the unwind drops.
    #[test]
    fn a_batch_that_panics_ends_the_rounds_and_keeps_the_events_before_it() {
        PANICS.with(|panics| panics.set(Some(PruneKind::Audit)));
        let (ran, rounds) = rounds_with(all_on, [10_000; 3], &|| false, 0);
        assert_eq!(ran, [PruneKind::Window, PruneKind::Audit]);
        assert_eq!(rounds.end, RoundsEnd::Panicked);
        // The event names the panic in words of its own, and none of the message of the panic,
        // which holds a sentinel (task 8s, review LS3-004).
        let said: Vec<String> = rounds
            .events
            .iter()
            .filter_map(|event| event.outcome.as_ref().err().map(ToString::to_string))
            .collect();
        assert_eq!(
            said,
            ["the batch panicked; its message is on standard error"]
        );
        assert!(!format!("{rounds:?}").contains("hunter2"), "{rounds:?}");
        assert_eq!(
            rounds.events,
            [
                PruneEvent {
                    kind: PruneKind::Window,
                    outcome: Ok(100),
                    marked: Marked::default(),
                },
                PruneEvent {
                    kind: PruneKind::Audit,
                    outcome: Err(PruneFailure::Panicked),
                    marked: Marked::default(),
                },
            ]
        );
    }

    /// A batch that panics after its store committed keeps the event of its commit, and the
    /// rounds end with the panic: the rows count, and no failure stands for them (review F9-002).
    /// Break: the batch built after the lock goes, which loses the count.
    #[test]
    fn a_panic_after_the_commit_keeps_the_count_of_the_batch() {
        PANICS_AFTER.with(|after| after.set(true));
        let (ran, rounds) = rounds_with(all_on, [10_000; 3], &|| false, 0);
        assert_eq!(ran, [PruneKind::Window, PruneKind::Audit]);
        assert_eq!(
            rounds.events,
            [
                PruneEvent {
                    kind: PruneKind::Window,
                    outcome: Ok(100),
                    marked: Marked::default(),
                },
                PruneEvent {
                    kind: PruneKind::Audit,
                    outcome: Ok(100),
                    marked: Marked::default(),
                },
            ]
        );
        assert_eq!(rounds.end, RoundsEnd::Panicked);
        // After the commit, the event is the batch that committed, and no part of the panic,
        // whose message holds a sentinel, is in the rounds (task 8s, review LS3-004).
        assert!(!format!("{rounds:?}").contains("hunter2"), "{rounds:?}");
    }

    /// The queue of updates is read before every batch: an update that comes after the second
    /// batch stops the tick before a third (T9P-005). A tick in which an update waits from the
    /// start runs no batch, and its end says so. Break: `busy` read once.
    #[test]
    fn an_update_that_waits_stops_the_tick_before_the_next_batch() {
        let calls = Cell::new(0);
        let (ran, rounds) = rounds_with(
            all_on,
            [10_000; 3],
            &|| {
                calls.set(calls.get() + 1);
                calls.get() > 2
            },
            0,
        );
        assert_eq!(ran, [PruneKind::Window, PruneKind::Audit]);
        assert_eq!(calls.get(), 3);
        assert_eq!(rounds.end, RoundsEnd::Busy);
        let (ran, rounds) = rounds_with(all_on, [10_000; 3], &|| true, 0);
        assert!(ran.is_empty() && rounds.events.is_empty());
        assert_eq!(rounds.end, RoundsEnd::Busy);
    }

    /// The time of the budget is read before each batch: a batch that runs past the 50 ms starts
    /// no other in its tick.
    #[test]
    fn a_batch_past_the_time_of_the_budget_starts_no_other() {
        let (_dir, manager) = super::super::tests::manager();
        FAKE_ARMS.with(|fake| fake.set(Some(all_on)));
        ROWS.with(|left| left.set([10_000; 3]));
        let start = Instant::now();
        let reads = Cell::new(0);
        let rounds = manager.prune_rounds(
            &|| 0,
            &|| false,
            &|| {
                reads.set(reads.get() + 1);
                // The first read starts the budget; the second is before the first batch; the
                // third, before the second batch, is past the time.
                match reads.get() {
                    1 | 2 => start,
                    _ => start + ROUND_TIME,
                }
            },
            0,
        );
        FAKE_ARMS.with(|fake| fake.set(None));
        assert_eq!(rounds.events.len(), 1);
        assert_eq!(rounds.end, RoundsEnd::Budget);
    }

    /// Where every batch takes the whole 50 ms, each arm still runs within three ticks, because
    /// the order turns (review R9N-006). Break: an order that never turns, which runs the window
    /// alone.
    #[test]
    fn slow_batches_still_run_every_arm_within_three_ticks() {
        let (_dir, manager) = super::super::tests::manager();
        FAKE_ARMS.with(|fake| fake.set(Some(all_on)));
        ROWS.with(|left| left.set([10_000; 3]));
        RAN.with(|ran| ran.borrow_mut().clear());
        let start = Instant::now();
        for turn in 0..3 {
            TICKS.with(|ticks| ticks.set(0));
            // The timer moves 50 ms with each batch that ran in this tick.
            let timer = || start + ROUND_TIME * TICKS.with(Cell::get);
            manager.prune_rounds(&|| 0, &|| false, &timer, turn);
        }
        FAKE_ARMS.with(|fake| fake.set(None));
        let ran = RAN.with(|ran| ran.borrow().clone());
        assert_eq!(ran, PruneKind::ROUND);
    }

    /// Over many ticks with a backlog of each kind and no update waiting, every kind makes
    /// progress at every tick until its backlog is gone (T9P-010). Break: an arm that takes the
    /// whole budget.
    #[test]
    fn every_kind_makes_progress_at_every_tick() {
        let (_dir, manager) = super::super::tests::manager();
        FAKE_ARMS.with(|fake| fake.set(Some(all_on)));
        ROWS.with(|left| left.set([3_000, 1_000, 2_000]));
        let start = Instant::now();
        let mut before = ROWS.with(Cell::get);
        for tick in 0..20 {
            manager.prune_rounds(&|| 0, &|| false, &|| start, tick);
            let after = ROWS.with(Cell::get);
            for kind in PruneKind::ROUND {
                let at = index(kind);
                if before[at] > 0 {
                    assert!(
                        after[at] < before[at],
                        "tick {tick}: {kind:?} made no progress"
                    );
                }
            }
            before = after;
        }
        FAKE_ARMS.with(|fake| fake.set(None));
        assert_eq!(before, [0; 3]);
    }

    /// Every arm is built, the ledger too since L2b2b, so the rounds of a manager with no arm of a
    /// test run the window, the audit and the ledger, and so does the start (review R9N-010,
    /// ADR-163). Break: the ledger left with no batch.
    #[test]
    fn every_arm_takes_part() {
        let (_dir, manager) = super::super::tests::manager();
        for kind in PruneKind::ROUND {
            assert!(manager.batch_of(kind).is_some(), "{kind:?}");
        }
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| 0, &|| false, &|| start, 0);
        let kinds: Vec<PruneKind> = rounds.events.iter().map(|event| event.kind).collect();
        assert_eq!(kinds, PruneKind::ROUND);
        let rounds = manager.prune_at_start(&|| 0);
        let kinds: Vec<PruneKind> = rounds.events.iter().map(|event| event.kind).collect();
        assert_eq!(kinds, PruneKind::ROUND);
    }

    /// The start runs one batch of each arm that is built, with no budget and no wait.
    #[test]
    fn the_start_runs_one_batch_of_each_arm() {
        let (_dir, manager) = super::super::tests::manager();
        FAKE_ARMS.with(|fake| fake.set(Some(all_on)));
        ROWS.with(|left| left.set([10_000; 3]));
        let rounds = manager.prune_at_start(&|| 0);
        FAKE_ARMS.with(|fake| fake.set(None));
        assert_eq!(
            rounds
                .events
                .iter()
                .map(|event| event.kind)
                .collect::<Vec<_>>(),
            PruneKind::ROUND
        );
    }

    thread_local! {
        static MARKING: Cell<usize> = const { Cell::new(0) };
    }

    /// A ledger batch that deletes nothing and stamps 1,000 rows, with more to do for its first
    /// two batches, as a ledger with a backlog of rows with no stamp.
    fn marking(
        _: &ConfigManager,
        _: &dyn Fn() -> i64,
        _: &dyn Fn() -> Instant,
        done: &mut Option<Batch>,
    ) {
        let batch = MARKING.with(|seen| seen.replace(seen.get() + 1));
        *done = Some(Batch {
            outcome: Ok(0),
            marked: Marked {
                stamped: 1_000,
                capped: 0,
                hold: Some(HoldPhase::Open),
            },
            more: batch < 2,
        });
    }

    /// An arm stays in the tick while its batch says more, though it deleted nothing, and its
    /// marks reach the events (review L2K-006). Breaks: an arm that stays by its deleted rows, and
    /// the marks of the batch dropped.
    #[test]
    fn an_arm_stays_while_its_batch_says_more() {
        fn marking_alone(kind: PruneKind) -> Option<BatchFn> {
            (kind == PruneKind::Ledger).then_some(marking as BatchFn)
        }
        MARKING.with(|seen| seen.set(0));
        let (_, rounds) = rounds_with(marking_alone, [0; 3], &|| false, 0);
        let event = PruneEvent {
            kind: PruneKind::Ledger,
            outcome: Ok(0),
            marked: Marked {
                stamped: 1_000,
                capped: 0,
                hold: Some(HoldPhase::Open),
            },
        };
        assert_eq!(rounds.events, [event.clone(), event.clone(), event]);
        assert_eq!(rounds.end, RoundsEnd::Done);
    }
}
