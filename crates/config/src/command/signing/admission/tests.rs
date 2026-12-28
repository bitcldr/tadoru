use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use dns_proto::Name;
use zone::ZoneId;

use super::*;

impl Room {
    pub(in crate::command) fn octets(&self) -> usize {
        self.octets
    }
}

#[cfg(debug_assertions)]
impl Admission {
    /// How many callers wait for room.
    pub(in crate::command) fn waits_for_room(&self) -> usize {
        self.0.state().queue.len()
    }

    /// The octets that are taken.
    pub(in crate::command) fn used(&self) -> u128 {
        self.0.state().used
    }

    /// How many passes wait for the place.
    pub(in crate::command) fn waits_for_place(&self) -> usize {
        self.0.state().for_place.len()
    }
}

const NO_WAIT: Duration = Duration::from_millis(300);
/// Longer than each wait of a test that works.
const LONG: Duration = Duration::from_secs(20);

thread_local! {
    /// What a test does once, right after a waiter of this thread freed a version and before it looks
    /// again.
    static FREED: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

pub(super) fn freed() {
    if let Some(then) = FREED.take() {
        then();
    }
}

fn small(budget: usize, alone_after: Duration) -> Admission {
    Admission::with(Limits {
        budget,
        alone_after,
        kept_for: Duration::from_secs(60),
        kept_octets: 512,
    })
}

fn wants(keeps: usize, works: usize) -> RunRoom {
    RunRoom { keeps, works }
}

fn soon() -> Until {
    Until {
        deadline: Some(Instant::now() + NO_WAIT),
    }
}

fn long() -> Until {
    Until {
        deadline: Some(Instant::now() + LONG),
    }
}

fn pass(of: &Admission, asker: Asker, octets: usize, until: Until) -> Result<Pass, NoPass> {
    of.pass(asker, None, wants(octets, 0), until)
}

fn version() -> Arc<Zone> {
    let text = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n@ 300 IN NS ns.example.\n";
    let apex = Name::from_text("home.arpa").unwrap();
    Arc::new(Zone::read(ZoneId::new("home-arpa").unwrap(), apex, text).unwrap())
}

/// Wait until the state is as `is` says.
fn until_state(of: &Admission, is: impl Fn(&State) -> bool) {
    let end = Instant::now() + LONG;
    while !is(&of.0.state()) {
        assert!(Instant::now() < end, "{:?}", of.0.state());
        thread::sleep(Duration::from_millis(1));
    }
}

/// Nothing is taken and nobody waits.
fn assert_empty(of: &Admission) {
    let state = of.0.state();
    let counts = (state.used, state.passes, state.commands, state.updates);
    assert_eq!(counts, (0, 0, 0, 0));
    assert!(state.queue.is_empty() && state.for_ticket.is_empty() && state.for_place.is_empty());
    assert!(!state.placed);
}

/// The two numbers that were decided, on a build of each width.
#[test]
fn the_threshold_is_two_and_a_half_gibibytes_and_a_minute() {
    assert_eq!(LIMITS.budget as u64, 5 << 29);
    assert_eq!(LIMITS.alone_after, Duration::from_secs(60));
}

/// Nobody passes the queue: with room free for a small one, a caller that asks now gets nothing while
/// a large one waits, and a small one that waits comes after it. Breaks: `try_pass` with no look at
/// the queue; a waiter with no look at who is first.
#[test]
fn nobody_passes_the_first_one_in_the_queue() {
    let of = small(100, LONG);
    let first = pass(&of, Asker::Renewal, 60, long()).unwrap();
    let order = Mutex::new(Vec::new());
    thread::scope(|scope| {
        let ask = |octets| {
            let (of, order) = (&of, &order);
            scope.spawn(move || {
                let _pass = pass(of, Asker::Renewal, octets, long()).unwrap();
                order.lock().unwrap().push(octets);
            });
        };
        // The two do not fit beside each other, so the second one gets its pass after the first one
        // wrote its number and went.
        ask(95);
        until_state(&of, |state| state.queue.len() == 1);
        ask(10);
        until_state(&of, |state| state.queue.len() == 2);
        assert!(of.try_pass(Asker::Command, None, wants(10, 0)).is_err());
        assert_eq!(
            pass(&of, Asker::Renewal, 1, soon()).unwrap_err(),
            NoPass::Late
        );
        assert!(order.lock().unwrap().is_empty());
        drop(first);
    });
    assert_eq!(*order.lock().unwrap(), [95, 10]);
    assert_empty(&of);
    drop(of.try_pass(Asker::Command, None, wants(10, 0)).unwrap());
    assert_empty(&of);
}

/// The first one in the queue starts above the threshold once its minute passed, beside a version that
/// a reader holds, and never beside another pass. Breaks: no such rule; the rule with no look at the
/// passes.
#[test]
fn the_first_one_starts_alone_after_its_time() {
    let of = small(100, NO_WAIT);
    let read = version();
    assert!(of.retire(Arc::clone(&read), 90, Instant::now()).is_empty());
    let asked = Instant::now();
    let pass = self::pass(&of, Asker::Renewal, 200, long()).unwrap();
    assert!(asked.elapsed() >= NO_WAIT);
    assert_eq!(of.0.state().used, 290);
    let until = Until {
        deadline: Some(Instant::now() + 3 * NO_WAIT),
    };
    assert_eq!(
        self::pass(&of, Asker::Update, 1, until).unwrap_err(),
        NoPass::Late
    );
    drop(pass);
    // With nothing beside it, a run above the threshold waits for nothing.
    let of = small(100, LONG);
    drop(self::pass(&of, Asker::Renewal, 200, long()).unwrap());
    assert_empty(&of);
}

/// The deadline and the time of the first one are looked at with one instant. Here the clock passes
/// both between that look and the grant, so the grant gives nothing, and the next look is late.
/// Break: the grant reads the clock again.
#[test]
fn the_time_alone_that_comes_after_the_look_at_the_deadline_gives_nothing() {
    // Long, so a slow host does the first look before it ends.
    let time = Duration::from_secs(3);
    let of = small(100, time);
    let read = version();
    drop(of.retire(Arc::clone(&read), 90, Instant::now()));
    let asked = Instant::now();
    let number = of.0.enter(|state, number| {
        state.queue.push_back((number, asked));
        number
    });
    let until = Until {
        deadline: Some(asked + time),
    };
    let mut looks = 0;
    let taken = of.0.wait(until, |state, now| {
        looks += 1;
        thread::sleep(time);
        of.grant(state, number, wants(200, 0), now)
    });
    assert_eq!((taken, looks), (Err(NoPass::Late), 1));
    // The same one gets it at an instant after its time.
    let mut state = of.0.state();
    assert!(
        of.grant(&mut state, number, wants(200, 0), asked + time)
            .is_some()
    );
}

/// The ninth caller is refused at once where it is a command, and waits where it is an update. Updates
/// have at most four tickets, so four commands find one beside six updates. An update that waits comes
/// before a later command. Breaks: an update counts as a command; no bound for updates; a command
/// waits; a command passes an update.
#[test]
fn a_ninth_command_is_refused_and_an_update_waits() {
    let of = small(1_000, LONG);
    let take = |asker| of.try_pass(asker, None, wants(1, 0));
    let updates: Vec<Pass> = (0..UPDATE_TICKETS)
        .map(|_| take(Asker::Update).unwrap())
        .collect();
    assert!(take(Asker::Update).is_err());
    let got = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let pass = pass(&of, Asker::Update, 1, long()).unwrap();
                got.fetch_add(1, Ordering::SeqCst);
                drop(pass);
            });
        }
        until_state(&of, |state| state.for_ticket.len() == 2);
        let commands: Vec<Pass> = (0..4)
            .map(|_| pass(&of, Asker::Command, 1, long()).unwrap())
            .collect();
        assert_eq!(
            pass(&of, Asker::Command, 1, long()).unwrap_err(),
            NoPass::Busy
        );
        assert!(pass(&of, Asker::Renewal, 1, long()).is_ok());
        assert_eq!(got.load(Ordering::SeqCst), 0);
        drop(updates);
        until_state(&of, |_| got.load(Ordering::SeqCst) == 2);
        drop(commands);
    });
    assert_empty(&of);
    // An update waits with each ticket taken by a command, and the free one is not for a command.
    let mut commands: Vec<Pass> = (0..TICKETS)
        .map(|_| take(Asker::Command).unwrap())
        .collect();
    let mut state = of.0.state();
    state.for_ticket.insert(u64::MAX);
    drop(state);
    commands.pop();
    assert_eq!(
        pass(&of, Asker::Command, 1, long()).unwrap_err(),
        NoPass::Busy
    );
    of.0.state().for_ticket.clear();
    assert!(pass(&of, Asker::Command, 1, long()).is_ok());
}

/// The place is one, and the passes get it in their order, whoever asks first. Breaks: no look at the
/// place; the order of asking.
#[test]
fn one_run_has_the_place_and_the_oldest_pass_is_next() {
    let of = small(100, LONG);
    let [mut first, mut second, mut third] =
        [(); 3].map(|()| pass(&of, Asker::Renewal, 1, long()).unwrap());
    let place = first.place(long()).unwrap();
    assert!(matches!(second.place(soon()), Err(NoPass::Late)));
    let order = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for (at, pass) in [(3, &mut third), (2, &mut second)] {
            let (of, order) = (&of, &order);
            scope.spawn(move || {
                let _place = pass.place(long()).unwrap();
                order.lock().unwrap().push(at);
            });
            until_state(of, |state| state.for_place.len() == 4 - at);
        }
        drop(place);
    });
    assert_eq!(*order.lock().unwrap(), [2, 3]);
    drop((first, second, third));
    assert_empty(&of);
}

/// The place is free, and the first one is still busy with a version that it frees, with no lock held.
/// A later one that looks then takes nothing. Break: nobody looks at who is first.
#[test]
fn a_free_place_waits_for_the_first_one() {
    let of = small(100, LONG);
    let [mut first, mut second] = [(); 2].map(|()| pass(&of, Asker::Renewal, 1, long()).unwrap());
    drop(of.retire(version(), 1, Instant::now() - LIMITS.kept_for));
    let (frees, is_freeing) = mpsc::channel();
    let (goes_on, may_go_on) = mpsc::channel();
    thread::scope(|scope| {
        let head = scope.spawn(|| {
            FREED.set(Some(Box::new(move || {
                frees.send(()).unwrap();
                may_go_on.recv_timeout(LONG).unwrap();
            })));
            first.place(long()).map(drop)
        });
        is_freeing.recv_timeout(LONG).unwrap();
        assert!(!of.0.state().placed);
        let refused = second.place(soon()).map(drop);
        goes_on.send(()).unwrap();
        assert_eq!(refused, Err(NoPass::Late));
        assert_eq!(head.join().unwrap(), Ok(()));
    });
    drop(second.place(long()).unwrap());
    drop((first, second));
    assert_empty(&of);
}

/// A pass whose first zone is done goes behind one that waits already, so a generation gives the
/// place away after each zone. A first turn that ended with its deadline stays the first. Breaks: each
/// turn with the number of the pass; a new number after a wait that gave nothing.
#[test]
fn a_later_turn_comes_after_those_that_wait() {
    let of = small(100, LONG);
    let [mut first, mut second, mut third] =
        [(); 3].map(|()| pass(&of, Asker::Renewal, 1, long()).unwrap());
    drop(first.place(long()).unwrap());
    let place = third.place(long()).unwrap();
    assert!(matches!(second.place(soon()), Err(NoPass::Late)));
    // One that asks for its first turn after the later turn of the first pass has a lower number.
    let mut fourth = pass(&of, Asker::Renewal, 1, long()).unwrap();
    let order = Mutex::new(Vec::new());
    thread::scope(|scope| {
        let waits = [(4, &mut fourth), (1, &mut first), (2, &mut second)];
        for (queued, (at, pass)) in waits.into_iter().enumerate() {
            let (of, order) = (&of, &order);
            scope.spawn(move || {
                let _place = pass.place(long()).unwrap();
                order.lock().unwrap().push(at);
            });
            until_state(of, |state| state.for_place.len() == queued + 1);
        }
        drop(place);
    });
    assert_eq!(*order.lock().unwrap(), [2, 4, 1]);
    drop((first, second, third, fourth));
    assert_empty(&of);
}

/// A deadline that passed gives nothing, also where the ticket, the room or the place is free, and
/// leaves no trace. Break: look at the deadline after what is free.
#[test]
fn a_deadline_that_passed_takes_nothing_that_is_free() {
    let of = small(100, LONG);
    let past = || Until {
        deadline: Some(Instant::now()),
    };
    for asker in [Asker::Command, Asker::Update, Asker::Renewal] {
        assert_eq!(pass(&of, asker, 1, past()).unwrap_err(), NoPass::Late);
        assert_empty(&of);
        let ticket = pass(&of, asker, 1, long()).unwrap().into_ticket();
        let again = of.pass(asker, Some(ticket), wants(1, 0), past());
        assert_eq!(again.unwrap_err(), NoPass::Late);
        assert_empty(&of);
    }
    // With no ticket free, a late command is late and not refused as one too many.
    let ticket = |_| {
        let pass = pass(&of, Asker::Command, 1, long()).unwrap();
        pass.into_ticket()
    };
    let tickets: Vec<Ticket> = (0..TICKETS).map(ticket).collect();
    let refused = |until| pass(&of, Asker::Command, 1, until).unwrap_err();
    assert_eq!(refused(past()), NoPass::Late);
    assert_eq!(refused(long()), NoPass::Busy);
    drop(tickets);
    let mut pass = pass(&of, Asker::Renewal, 1, long()).unwrap();
    assert!(matches!(pass.place(past()), Err(NoPass::Late)));
    drop(pass.place(long()).unwrap());
    drop(pass);
    assert_empty(&of);
}

/// A stop or a deadline that comes while a waiter frees a version ends its wait, with all that it
/// waits for free. Break: look at the stop and the deadline before the free.
#[test]
fn a_stop_or_a_deadline_during_the_free_of_a_version_is_seen() {
    for asker in [Asker::Renewal, Asker::Update] {
        for is_stop in [true, false] {
            let of = small(100, LONG);
            // Only the case of the deadline has one that passes, also on a busy host.
            let until = if is_stop { long() } else { soon() };
            drop(of.retire(version(), 1, Instant::now() - LIMITS.kept_for));
            assert_eq!(of.0.state().kept.len(), 1);
            let stops = of.clone();
            FREED.set(Some(Box::new(move || match is_stop {
                true => stops.stop(),
                false => thread::sleep(NO_WAIT * 2),
            })));
            let refused = pass(&of, asker, 1, until).unwrap_err();
            let expected = [NoPass::Late, NoPass::Stopping][usize::from(is_stop)];
            assert_eq!(refused, expected, "{asker:?}");
            assert!(FREED.take().is_none());
        }
    }
    // The place too.
    let of = small(100, LONG);
    let mut pass = pass(&of, Asker::Renewal, 1, long()).unwrap();
    drop(of.retire(version(), 1, Instant::now() - LIMITS.kept_for));
    let stops = of.clone();
    FREED.set(Some(Box::new(move || stops.stop())));
    assert!(matches!(pass.place(long()), Err(NoPass::Stopping)));
}

/// An update that asks now takes no ticket while another one waits for one, also in the time between a
/// ticket that came back and the waiter that wakes. Break: leave the look out.
#[test]
fn an_update_passes_no_update_that_waits_for_a_ticket() {
    let of = small(1_000, LONG);
    // As the state is right after a ticket came back.
    of.0.state().for_ticket.insert(u64::MAX);
    let take = || of.try_pass(Asker::Update, None, wants(1, 0));
    assert!(take().unwrap_err().is_none());
    assert!(of.try_pass(Asker::Renewal, None, wants(1, 0)).is_ok());
    of.0.state().for_ticket.clear();
    let ticket = take().unwrap().into_ticket();
    // One that has its ticket takes it from nobody.
    of.0.state().for_ticket.insert(u64::MAX);
    let pass = of.try_pass(Asker::Update, Some(ticket), wants(1, 0));
    drop(pass.unwrap());
    of.0.state().for_ticket.clear();
    assert_empty(&of);
}

/// The look of a command for its ticket and `try_pass` free no version, however old it is. A waiter
/// frees it. Break: the look of a command is a wait.
#[test]
fn a_look_with_no_wait_frees_no_version() {
    let of = small(1_000, LONG);
    drop(of.retire(version(), 1, Instant::now() - LIMITS.kept_for));
    let mut commands: Vec<Pass> = (0..TICKETS)
        .map(|_| of.try_pass(Asker::Command, None, wants(1, 0)).unwrap())
        .collect();
    let refused = pass(&of, Asker::Command, 1, long()).unwrap_err();
    assert_eq!(refused, NoPass::Busy);
    assert_eq!(of.0.state().kept.len(), 1);
    commands.pop();
    drop(pass(&of, Asker::Command, 1, long()).unwrap());
    assert_eq!(of.0.state().kept.len(), 0);
    drop(commands);
    assert_empty(&of);
}

/// The count is exact above all that a `usize` holds: a pass of that size, which the rule for the
/// first one admits, takes the octets of no version with it when it goes. Break: a count that
/// saturates.
#[test]
fn a_pass_above_every_count_leaves_the_others_as_they_were() {
    let of = small(100, Duration::ZERO);
    let read = version();
    drop(of.retire(Arc::clone(&read), 10, Instant::now()));
    let huge = of.pass(Asker::Renewal, None, wants(usize::MAX, usize::MAX), long());
    let mut huge = huge.unwrap();
    assert_eq!(of.0.state().used, 2 * usize::MAX as u128 + 10);
    drop(huge.keeps.split(usize::MAX));
    drop(huge);
    assert_eq!(of.0.state().used, 10);
    let all = |octets| of.try_pass(Asker::Renewal, None, wants(octets, 0));
    assert!(all(100).is_err());
    assert!(all(90).is_ok());
}

/// A ticket, a place in each queue, a pass and the place of a run come back after a deadline, a panic
/// and a stop, and after a stop each waiter wakes. Breaks: leave out the drop of one guard; a stop that
/// wakes nobody; a stop that a later caller does not see.
#[test]
fn each_guard_comes_back() {
    let of = small(100, LONG);
    let mut updates: Vec<Pass> = (0..UPDATE_TICKETS)
        .map(|_| pass(&of, Asker::Update, 25, long()).unwrap())
        .collect();
    let [first, second, ..] = &mut updates[..] else {
        panic!("two updates");
    };
    // A deadline in the queue of the tickets, of the room and of the place.
    let held = first.place(long()).unwrap();
    assert_eq!(
        pass(&of, Asker::Update, 1, soon()).unwrap_err(),
        NoPass::Late
    );
    assert_eq!(
        pass(&of, Asker::Command, 1, soon()).unwrap_err(),
        NoPass::Late
    );
    assert!(matches!(second.place(soon()), Err(NoPass::Late)));
    let before = format!("{:?}", of.0.state());
    assert!(of.0.state().for_place.is_empty() && of.0.state().queue.is_empty());
    assert_eq!(of.0.state().commands, 0, "{before}");
    // A stop with one waiter in each queue.
    let asked = Instant::now();
    thread::scope(|scope| {
        let waits = [
            scope.spawn(|| pass(&of, Asker::Update, 1, long()).unwrap_err()),
            scope.spawn(|| pass(&of, Asker::Command, 1, long()).unwrap_err()),
            scope.spawn(|| second.place(long()).map(drop).unwrap_err()),
        ];
        until_state(&of, |state| {
            state.for_ticket.len() + state.queue.len() + state.for_place.len() == 3
        });
        of.stop();
        of.stop();
        for wait in waits {
            assert_eq!(wait.join().unwrap(), NoPass::Stopping);
        }
    });
    assert!(asked.elapsed() < LONG / 2);
    assert_eq!(
        pass(&of, Asker::Renewal, 1, long()).unwrap_err(),
        NoPass::Stopping
    );
    assert!(of.try_pass(Asker::Renewal, None, wants(0, 0)).is_err());
    drop(held);
    drop(updates);
    assert_empty(&of);

    let of = small(100, LONG);
    let run = of.clone();
    let panicked = thread::spawn(move || {
        let mut pass = pass(&run, Asker::Command, 100, long()).unwrap();
        let _place = pass.place(long()).unwrap();
        panic!("a run");
    });
    assert!(panicked.join().is_err());
    assert_empty(&of);
}

/// A finished version takes its share out of the pass, and holds it until it goes. A pass that does not
/// cover the need gives all back but its ticket. Breaks: the share counts twice; `into_ticket` keeps
/// the room; the ticket goes with the pass.
#[test]
fn a_version_takes_its_share_out_of_the_pass() {
    let of = small(100, LONG);
    let mut pass = of
        .pass(Asker::Command, None, wants(60, 30), long())
        .unwrap();
    assert!(pass.covers(wants(60, 30)));
    assert!(!pass.covers(wants(61, 30)) && !pass.covers(wants(60, 31)));
    let made = pass.keeps.split(40);
    assert_eq!((made.octets(), of.0.state().used), (40, 90));
    assert!(!pass.covers(wants(60, 30)) && pass.covers(wants(20, 30)));
    let ticket = pass.into_ticket();
    assert_eq!(of.0.state().used, 40);
    assert_eq!(of.0.state().commands, 1);
    let again = of
        .pass(Asker::Command, Some(ticket), wants(60, 0), long())
        .unwrap();
    assert_eq!(of.0.state().commands, 1);
    let refused = of.try_pass(Asker::Command, Some(again.into_ticket()), wants(61, 0));
    drop(refused.unwrap_err().unwrap());
    drop(made);
    assert_empty(&of);
}

/// A version before counts for as long as a reader holds it, and it keeps a reference of its own for a
/// minute. Eight are kept, and as many octets as the bound. One that is too large alone goes at once,
/// takes no other with it, and counts while it is read. Breaks: the count ends with the reference
/// here; no bound of the count, or of the octets; the large one pushes the others out.
#[test]
fn a_version_before_counts_until_nobody_reads_it() {
    let of = small(1_000, LONG);
    let start = Instant::now();
    let second = Duration::from_secs(1);
    let read = version();
    assert!(of.retire(Arc::clone(&read), 100, start).is_empty());
    let (gone, next) = of.retired(start + 59 * second);
    assert!(gone.is_empty());
    assert_eq!(next, Some(start + 60 * second));
    assert_eq!(Arc::strong_count(&read), 2);
    let (gone, next) = of.retired(start + 60 * second);
    assert_eq!((gone.len(), next), (1, None));
    drop(gone);
    assert_eq!(Arc::strong_count(&read), 1);
    drop(of.retired(start + 90 * second));
    assert_eq!(of.0.state().used, 100);
    // A waiter sees the end of the reader with no signal.
    let asked = Instant::now();
    thread::scope(|scope| {
        let waits = scope.spawn(|| pass(&of, Asker::Renewal, 950, long()).map(drop));
        until_state(&of, |state| state.queue.len() == 1);
        drop(read);
        waits.join().unwrap().unwrap();
    });
    assert!(asked.elapsed() < LONG / 2);
    assert_empty(&of);

    // One above the bound alone goes at once, and counts until the reader ends too.
    let read = version();
    let gone = of.retire(Arc::clone(&read), 513, start);
    assert_eq!((gone.len(), of.0.state().kept.len()), (1, 0));
    drop(gone);
    drop(of.retired(start));
    assert_eq!(of.0.state().used, 513);
    assert!(of.try_pass(Asker::Renewal, None, wants(488, 0)).is_err());
    drop(read);
    drop(of.try_pass(Asker::Renewal, None, wants(488, 0)).unwrap());
    assert_empty(&of);

    let retire = |octets| of.retire(version(), octets, start).len();
    for _ in 0..KEPT {
        assert_eq!(retire(10), 0);
    }
    assert_eq!(retire(10), 1);
    assert_eq!(retire(513), 1);
    assert_eq!(of.0.state().kept.len(), KEPT);
    assert_eq!(retire(502), KEPT - 1);
    assert_eq!(of.0.state().kept_octets(), 512);
    drop(of.retired(start + 60 * second));
    drop(of.retired(start + 60 * second));
    assert_empty(&of);
}

/// Random callers, one thread each, with random sizes, versions that outlive their pass, readers and
/// callers that give up. All end, the count is zero at the end, and two passes together are never above
/// the threshold with what else stands. Breaks: a room that is taken for each zone; a drop that does
/// not give back; the rule for the first one left out, which ends no caller above the threshold beside
/// a reader.
fn every_caller_of(seed: u64) {
    let of = small(1_000, Duration::from_millis(20));
    let running = AtomicUsize::new(0);
    let live = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for thread in 0..12_u64 {
            let (of, running, live) = (&of, &running, &live);
            scope.spawn(move || {
                let mut draw = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (thread + 1);
                let mut below = |limit: usize| {
                    draw ^= draw << 13;
                    draw ^= draw >> 7;
                    draw ^= draw << 17;
                    usize::try_from(draw % limit as u64).unwrap()
                };
                for _ in 0..12 {
                    let asker = [Asker::Command, Asker::Update, Asker::Renewal][below(3)];
                    let room = wants(below(900), below(400));
                    let until = match below(4) {
                        0 => Until {
                            deadline: Some(Instant::now() + Duration::from_millis(3)),
                        },
                        _ => long(),
                    };
                    let mut pass = match of.pass(asker, None, room, until) {
                        Ok(pass) => pass,
                        Err(NoPass::Busy) if asker == Asker::Command => continue,
                        Err(NoPass::Late) if until.deadline.unwrap() < Instant::now() => {
                            assert!(until.deadline.unwrap().elapsed() < LONG / 2);
                            continue;
                        }
                        Err(refused) => panic!("{refused}"),
                    };
                    let size = room.keeps + room.works;
                    {
                        let mut live = live.lock().unwrap();
                        live.push(size);
                        let all: usize = live.iter().sum();
                        assert!(live.len() == 1 || all <= 1_000, "{live:?}");
                    }
                    let made = pass.keeps.split(room.keeps / 2);
                    for _ in 0..below(3) {
                        let place = pass.place(long()).unwrap();
                        assert_eq!(running.fetch_add(1, Ordering::SeqCst), 0);
                        running.fetch_sub(1, Ordering::SeqCst);
                        drop(place);
                    }
                    {
                        let mut live = live.lock().unwrap();
                        let at = live.iter().position(|one| *one == size).unwrap();
                        live.remove(at);
                    }
                    drop(pass);
                    let read = version();
                    let gone = of.retire(Arc::clone(&read), made.octets(), Instant::now());
                    drop(made);
                    drop(gone);
                    thread::sleep(Duration::from_millis(below(3) as u64));
                    drop(read);
                }
            });
        }
    });
    let end = Instant::now() + 2 * Duration::from_secs(60);
    drop(of.retired(end));
    drop(of.retired(end));
    assert_empty(&of);
}

/// One test for each seed, because a caller waits most of the time of a run.
mod every_caller_ends_and_gives_all_back {
    macro_rules! seeds {
        ($($test:ident: $seed:literal,)*) => {
            $(
                #[test]
                fn $test() {
                    super::every_caller_of($seed);
                }
            )*

            const SEEDS: &[u64] = &[$($seed),*];
        };
    }

    seeds! {
        with_seed_1: 1,
        with_seed_2: 2,
        with_seed_3: 3,
        with_seed_4: 4,
        with_seed_5: 5,
        with_seed_6: 6,
        with_seed_7: 7,
        with_seed_8: 8,
    }

    /// Breaks: a seed left out, and a seed that two tests run.
    #[test]
    fn the_tests_run_each_seed_once() {
        assert!(SEEDS.iter().copied().eq(1..=8));
    }
}
