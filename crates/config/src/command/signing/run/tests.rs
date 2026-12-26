//! Runs with a real key and a real file. The turns are those of a test, so each one ends as the
//! case wants.

use std::time::{Duration, Instant};

use dns_proto::Serial;
use signer::{KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, StoredKey};
use tadoru_core::{Clock, UnixSeconds};
use zone::PolicyAlgorithm;
use zone::sign::Work as Did;
use zone_store::zone_clock::{Ask, SharedClock};

use super::*;
use crate::command::witness::tests::NOW;
use crate::command::witness::tests::sweeps::clock_with;

const T0: u64 = NOW as u64;
const APEX: &str = "example.test";
/// More than the threshold of the memory, so nothing starts beside it.
const HUGE: usize = 3 << 30;

fn zone(serial: u32, more: &str) -> Arc<Zone> {
    let text = format!(
        "@ 300 IN SOA ns.example.test. admin.example.test. {serial} 3600 600 86400 300\n\
         @ 300 IN NS ns.example.test.\nns 300 IN A 192.0.2.1\n{more}"
    );
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    Arc::new(Zone::read(ZoneId::new("example-test").unwrap(), apex, &text).unwrap())
}

fn keys() -> Arc<KeyFile> {
    let new = NewKeyAlgorithm::EcdsaP256Sha256;
    let key = StoredKey::generate(new, KeyRole::Csk, RolloverState::Active).unwrap();
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    Arc::new(KeyFile::new(1, &apex, new.into(), KeyMode::Csk, vec![key]).unwrap())
}

fn row(serial: u32) -> WitnessRow {
    WitnessRow {
        apex: crate::command::witness::apex_key(&dns_proto::Name::from_text(APEX).unwrap()),
        first: Serial::new(1),
        serial: Serial::new(serial),
        digest: Some([7; 32]),
        digest_version: ContentDigest::VERSION,
        state: state::WitnessState::Served,
        zone_id: None,
        served_at: UnixSeconds::new(NOW),
        max_expire: None,
        spent_at: None,
    }
}

/// One zone of a change.
#[derive(Clone)]
struct Part {
    source: Arc<Zone>,
    served: Option<Arc<Zone>>,
    before: Option<Arc<Zone>>,
    row: Option<WitnessRow>,
    keys: Arc<KeyFile>,
    days: u16,
    denial: Denial,
    scheme: SerialScheme,
    is_filed: bool,
    command: &'static str,
}

impl Part {
    fn new() -> Self {
        Self {
            source: zone(5, ""),
            served: None,
            before: Some(zone(4, "")),
            row: None,
            keys: keys(),
            days: 30,
            denial: Denial::Nsec,
            scheme: SerialScheme::Increment,
            is_filed: false,
            command: "c1",
        }
    }

    fn input(&self) -> RunInput {
        let size = (self.source).signed_size(&self.keys.shape(), self.denial);
        RunInput {
            key: SourceKey::Files {
                zone: self.source.id().clone(),
                files: self.source.source_digest().octets(),
                journal: None,
            },
            source: Arc::clone(&self.source),
            served: self.served.clone(),
            before: self.before.clone(),
            old: None,
            row: self.row.clone(),
            keys: Arc::clone(&self.keys),
            policy: SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, self.denial, self.days),
            scheme: self.scheme,
            is_filed: self.is_filed,
            change: Change::Decision {
                command: String::from(self.command),
            },
            size,
        }
    }
}

/// What a test does at the head of the turn with this number, from 1 on.
type AtTurn<'a> = Box<dyn FnMut(usize, &mut Vec<Part>) + 'a>;

/// A change that writes nothing: it ends once a turn has each version.
struct Trial<'a> {
    parts: Vec<Part>,
    clock: &'a SharedClock,
    at_turn: AtTurn<'a>,
    turns: usize,
    /// The runs that began.
    runs: usize,
    at_run: Box<dyn FnMut(usize) + 'a>,
    /// The signatures that a turn can make by itself, or `None` where each run is outside.
    inside: Option<usize>,
    /// Each version that a turn found, whether it fits or not.
    seen: Vec<Arc<Zone>>,
    until: Until,
}

impl Attempt for Trial<'_> {
    type Done = Vec<MadeRun>;
    type Error = NotRun;

    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<Self::Done>, NotRun> {
        self.turns += 1;
        (self.at_turn)(self.turns, &mut self.parts);
        let (mut found, mut needs) = (Vec::new(), Vec::new());
        let versions = hands.made.iter().filter_map(MadeRun::version);
        self.seen.extend(versions.cloned());
        if let Some(signatures) = self.inside {
            hands.budget.shares = signatures * 3;
        }
        for part in &self.parts {
            let input = part.input();
            if self.inside.is_some() {
                let made = hands.version(Box::new(input), &time_of(self.clock), &|| false)?;
                match made {
                    Making::Made(run) => found.push(*run),
                    Making::Outside(input) => needs.push(Work::Version(input)),
                }
                continue;
            }
            match hands.take(&input.basis()) {
                Some(run) => found.push(run),
                None => needs.push(Work::Version(Box::new(input))),
            }
        }
        if needs.is_empty() {
            return Ok(Turned::Done(found));
        }
        found.into_iter().for_each(|run| hands.keep(run));
        Ok(Turned::Needs(needs))
    }

    fn time(&mut self, _: &RunInput) -> Result<SigningTime, NotRun> {
        self.runs += 1;
        (self.at_run)(self.runs);
        Ok(time_of(self.clock))
    }

    fn until(&self) -> Until {
        self.until
    }
}

fn time_of(clock: &SharedClock) -> SigningTime {
    let time = clock.with_signing_time(Ask::default(), |moment| moment.signing);
    time.unwrap().unwrap()
}

/// A state root with an admission of its own.
struct Lab {
    root: tempfile::TempDir,
    admission: Admission,
}

impl Lab {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("zones/example-test")).unwrap();
        Self {
            root,
            admission: Admission::new(),
        }
    }

    fn run(&self, trial: &mut Trial<'_>) -> Result<Vec<MadeRun>, NotRun> {
        let runner = Runner {
            admission: &self.admission,
            state_root: self.root.path(),
            budget: TurnBudget::FULL,
        };
        runner.with_runs(Asker::Command, trial)
    }

    /// The names of the files of the zone.
    fn files(&self) -> Vec<String> {
        let entries = std::fs::read_dir(self.root.path().join("zones/example-test")).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

fn trial(clock: &SharedClock, parts: Vec<Part>) -> Trial<'_> {
    Trial {
        parts,
        clock,
        at_turn: Box::new(|_, _| ()),
        turns: 0,
        runs: 0,
        at_run: Box::new(|_| ()),
        inside: None,
        seen: Vec::new(),
        until: Until::default(),
    }
}

fn version(run: &MadeRun) -> &Finished {
    match &run.outcome {
        Outcome::New(new) => new,
        outcome => panic!("nothing new: {outcome:?}"),
    }
}

/// The run is made once, its file has no name that a start reads, and it goes with the run.
/// Break: find no run.
#[test]
fn a_version_is_made_between_two_turns() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut one = trial(&clock, vec![Part::new()]);
    let made = lab.run(&mut one).unwrap();
    assert_eq!((one.turns, one.runs), (2, 1));
    let new = version(&made[0]);
    assert!(new.zone.signed().is_some());
    assert_eq!(new.version.digest, new.zone.digest());
    assert_eq!(new.compared.as_ref().unwrap().digest(), new.zone.digest());
    let files = lab.files();
    assert_eq!(files.len(), 1);
    assert!(!files[0].starts_with("signed.next") && !files[0].starts_with("signed.zone"));
    drop(made);
    assert_eq!(lab.files(), [""; 0]);
}

/// Each input that moves alone during the run needs a second run, and a third turn with none moved
/// ends. The command is no input: only the header names it. Breaks: one input left out of the basis.
/// The command in it.
#[test]
fn each_input_that_moves_makes_the_run_again() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let signed = {
        let lab = Lab::new();
        let made = lab.run(&mut trial(&clock, vec![Part::new()])).unwrap();
        Arc::clone(&version(&made[0]).zone)
    };
    let row_of = |zone: &Zone| WitnessRow {
        digest: Some(zone.digest().octets()),
        ..row(zone.served_soa().serial.value())
    };
    type Change = fn(&mut Part, &Arc<Zone>);
    let changes: [(&str, Change, usize); 10] = [
        (
            "source",
            |part, _| part.source = zone(5, "a 300 IN A 192.0.2.9\n"),
            2,
        ),
        (
            "served",
            |part, signed| part.served = Some(Arc::clone(signed)),
            2,
        ),
        ("before", |part, _| part.before = Some(zone(4, "")), 2),
        ("row", |part, _| part.row = Some(row(6)), 2),
        ("keys", |part, _| part.keys = keys(), 2),
        ("days", |part, _| part.days = 20, 2),
        ("denial", |part, _| part.denial = Denial::Nsec3, 2),
        ("scheme", |part, _| part.scheme = SerialScheme::UnixTime, 2),
        ("file", |part, _| part.is_filed = true, 2),
        ("command", |part, _| part.command = "c2", 1),
    ];
    for (what, change, runs) in changes {
        let lab = Lab::new();
        let mut part = Part::new();
        part.row = Some(row_of(&signed));
        let mut one = trial(&clock, vec![part]);
        one.at_turn = Box::new(|turn, parts| {
            if turn == 2 {
                change(&mut parts[0], &signed);
            }
        });
        let made = lab.run(&mut one).unwrap();
        assert_eq!((one.runs, one.turns), (runs, runs + 1), "{what}");
        assert_eq!(made[0].basis, one.parts[0].input().basis(), "{what}");
    }
}

/// A run that finds nothing to change is as good as a version, for the zone that it was made
/// against alone. Break: a run with no change holds for each served version.
#[test]
fn a_run_with_no_change_holds_for_the_version_that_it_saw() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let first = Part::new();
    let made = lab.run(&mut trial(&clock, vec![first.clone()])).unwrap();
    let served = version(&made[0]);
    let mut row = row(served.version.serial.value());
    row.digest = Some(served.version.digest.octets());
    let part = Part {
        served: Some(Arc::clone(&served.zone)),
        before: Some(Arc::clone(&served.zone)),
        row: Some(row),
        is_filed: true,
        ..first
    };
    let mut one = trial(&clock, vec![part.clone()]);
    let same = lab.run(&mut one).unwrap();
    assert!(matches!(same[0].outcome, Outcome::Same));
    assert_eq!((same[0].room.as_ref().unwrap().octets(), one.runs), (0, 1));

    // An equal version at another address is another one.
    let mut one = trial(&clock, vec![part]);
    one.at_turn = Box::new(|turn, parts| {
        if turn == 2 {
            parts[0].served = Some(Arc::new(Zone::clone(&served.zone)));
        }
    });
    lab.run(&mut one).unwrap();
    assert_eq!(one.runs, 2);
}

/// The zone changes in each turn. After three runs the change is refused, and no file is left.
/// Breaks: a fourth run. No count.
#[test]
fn a_zone_that_moves_in_each_run_ends_as_busy() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut one = trial(&clock, vec![Part::new()]);
    one.at_turn = Box::new(|turn, parts| parts[0].days = 14 + u16::try_from(turn).unwrap());
    let refused = lab.run(&mut one).unwrap_err();
    assert!(matches!(refused, NotRun::NoPass(NoPass::Busy)), "{refused}");
    assert_eq!((one.runs, one.turns), (3, 4));
    assert_eq!(lab.files(), [""; 0]);
}

/// The records of `version` that `other` has too, the signatures among them. No two signatures with
/// P-256 are the same.
fn shared(version: &Zone, other: &Zone) -> usize {
    let others = other.transferable();
    let own = version.transferable();
    own.iter().filter(|form| others.contains(form)).count()
}

/// A small version is made in the turn that needs it, and no file is there before the change is
/// written. Break: each run goes outside.
#[test]
fn a_small_version_needs_no_run_outside() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut one = trial(&clock, vec![Part::new()]);
    one.inside = Some(1_000);
    let made = lab.run(&mut one).unwrap();
    assert_eq!((one.turns, one.runs), (1, 0));
    assert!(matches!(version(&made[0]).file, RunFile::Memory(_)));
    assert!(made[0].room.is_none() && made[0].holds_at(&time_of(&clock)));
    assert_eq!(lab.files(), [""; 0]);
}

/// A run that passes the limit of its turn stops, and nothing of it is left: no file, no version and
/// no signature. What is left of the turn goes with it, so the next zone does not begin. Then both
/// run outside, once. Breaks: the limit is not asked. The next zone gets the whole limit again.
#[test]
fn a_run_above_the_limit_of_its_turn_leaves_nothing() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    // The first zone has ten signatures, and the second one six, which would fit alone.
    let (mut first, mut second) = (Part::new(), Part::new());
    first.source = zone(5, "a 300 IN A 192.0.2.1\nb 300 IN A 192.0.2.1\n");
    second.source = zone(9, "");
    let files = std::cell::RefCell::new(Vec::new());
    let mut one = trial(&clock, vec![first, second]);
    one.inside = Some(8);
    one.at_run = Box::new(|_| files.borrow_mut().push(lab.files().len()));
    let made = lab.run(&mut one).unwrap();
    assert_eq!((one.turns, one.runs, made.len()), (2, 2, 2));
    assert_eq!(*files.borrow(), [0, 1]);
    for run in &made {
        assert!(matches!(version(run).file, RunFile::Staged(_)));
    }
}

/// A run that no longer fits gives its signatures to the next one, which makes a new one for the
/// SOA alone. Break: the next run starts from nothing.
#[test]
fn a_run_that_no_longer_fits_gives_its_signatures() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut one = trial(&clock, vec![Part::new()]);
    one.inside = Some(0);
    one.at_turn = Box::new(|turn, parts| {
        if turn == 2 {
            // Each signature of 30 days has more than the half of these.
            parts[0].days = 20;
        }
    });
    let made = lab.run(&mut one).unwrap();
    assert_eq!((one.turns, one.runs), (3, 2));
    let (first, second) = (&one.seen[0], &version(&made[0]).zone);
    let all = shared(first, first);
    assert!(first.signed().is_some());
    assert_eq!(shared(second, first), all - 1);
}

/// One of two zones moves, and there is room: the other one is not signed again. Break: a finished
/// version goes with the pass that made it.
#[test]
fn a_zone_that_did_not_move_keeps_its_version() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut other = Part::new();
    other.source = zone(9, "");
    let mut one = trial(&clock, vec![Part::new(), other]);
    one.at_turn = Box::new(|turn, parts| {
        if turn == 2 {
            parts[1].days = 20;
        }
    });
    lab.run(&mut one).unwrap();
    assert_eq!((one.runs, one.turns), (3, 3));
}

/// Another version fills the memory after the first run. The caller then waits with nothing in its
/// hands, so its first version is made again. It has the room when that version goes. Breaks: the
/// caller keeps its versions while it waits. The turn after the wait asks for room again.
#[test]
fn a_caller_that_waits_for_room_holds_nothing() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut other = Part::new();
    other.source = zone(9, "");
    let filled = std::sync::Mutex::new(None);
    let mut one = trial(&clock, vec![Part::new(), other]);
    one.at_turn = Box::new(|turn, parts| {
        if turn == 2 {
            parts[1].days = 20;
            let version = zone(1, "");
            // It is too large to be kept, so it counts for as long as this test has it.
            drop(
                lab.admission
                    .retire(Arc::clone(&version), HUGE, Instant::now()),
            );
            *filled.lock().unwrap() = Some(version);
        }
    });
    let ended = std::thread::scope(|threads| {
        threads.spawn(|| {
            // It ends also where the caller never waits, so the test fails and does not hang.
            let end = Instant::now() + Duration::from_secs(10);
            let holds = || filled.lock().unwrap().is_none() || !lab.files().is_empty();
            while holds() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            // Nothing of the caller is left, so it waits.
            filled.lock().unwrap().take();
        });
        lab.run(&mut one)
    });
    assert_eq!(ended.unwrap().len(), 2);
    assert_eq!((one.runs, one.turns), (4, 4));
}

/// The stop of the server ends a run and leaves no file. Break: only the wait asks for the stop.
#[test]
fn a_stop_ends_the_runs() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut other = Part::new();
    other.source = zone(9, "");
    let mut one = trial(&clock, vec![Part::new(), other]);
    one.at_run = Box::new(|count| {
        if count == 2 {
            lab.admission.stop();
        }
    });
    let refused = lab.run(&mut one).unwrap_err();
    assert!(
        matches!(refused, NotRun::NoPass(NoPass::Stopping)),
        "{refused}"
    );
    assert_eq!((one.runs, one.turns), (2, 1));
    assert_eq!(lab.files(), [""; 0]);
}

/// A stop in one part of a run is the end of the run: no later part begins, and no file is left.
/// Break: one part does not ask for the stop.
#[test]
fn a_stop_in_a_part_begins_no_other() {
    const PARTS: [&str; 4] = ["signatures", "difference", "octets", "file"];
    for (at, stops_in) in PARTS.into_iter().enumerate() {
        let (_dir, clock) = clock_with(T0, Clock::Synchronized);
        let lab = Lab::new();
        let mut one = trial(&clock, vec![Part::new()]);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let (own, admission) = (std::rc::Rc::clone(&seen), lab.admission.clone());
        super::hooks::at_each_part(move |part| {
            own.borrow_mut().push(part);
            if part == stops_in {
                admission.stop();
            }
        });
        let ended = lab.run(&mut one);
        super::hooks::at_each_part(|_| {});
        assert!(
            matches!(ended, Err(NotRun::NoPass(NoPass::Stopping))),
            "{stops_in}"
        );
        assert_eq!(*seen.borrow(), PARTS[..=at]);
        assert_eq!(lab.files(), [""; 0], "{stops_in}");
    }
}

/// A deadline that passed ends the wait for the place. Break: the loop gives no deadline on.
#[test]
fn a_deadline_ends_the_wait_for_the_place() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let mut one = trial(&clock, vec![Part::new()]);
    one.until.deadline = Some(Instant::now());
    let refused = lab.run(&mut one).unwrap_err();
    assert!(matches!(refused, NotRun::NoPass(NoPass::Late)), "{refused}");
    assert_eq!(one.runs, 0);
}

/// The wait for the applier ends with it, with the deadline and with the stop, while another writer
/// has it. A holder that panicked keeps nobody out. Break: a plain wait for the lock.
#[test]
fn a_wait_for_the_applier_can_end() {
    let lab = Lab::new();
    let runner = Runner {
        admission: &lab.admission,
        state_root: lab.root.path(),
        budget: TurnBudget::FULL,
    };
    let gate = crate::gate::Gate::new(());
    let ends = |until| runner.hold_until(until, &gate).map(drop);
    assert_eq!(ends(Until::default()), Ok(()));
    assert_eq!(crate::gate::held_on_this_thread(), 0);
    let panics = std::thread::scope(|threads| {
        let holder = threads.spawn(|| {
            let _held = gate.lock();
            panic!("a holder that ends so");
        });
        holder.join()
    });
    assert!(panics.is_err());
    assert_eq!(ends(Until::default()), Ok(()));

    let (tell, told) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|threads| {
        let gate = &gate;
        let (holds, held) = std::sync::mpsc::channel::<()>();
        threads.spawn(move || {
            let _held = gate.lock();
            holds.send(()).unwrap();
            // It ends when the test drops its side.
            let _ = told.recv();
        });
        held.recv().unwrap();
        let deadline = Some(Instant::now() + Duration::from_millis(60));
        assert_eq!(ends(Until { deadline }), Err(NoPass::Late));
        let stopper = threads.spawn(|| {
            let end = Instant::now() + Duration::from_secs(20);
            while gate.waiting() == 0 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(1));
            }
            lab.admission.stop();
            gate.wake();
        });
        assert_eq!(ends(Until::default()), Err(NoPass::Stopping));
        stopper.join().unwrap();
        drop(tell);
    });
}

/// The clock of [`clock_with`] at `T0`, once its wall time went on by `wall` seconds and its boot time
/// by `boot`.
fn clock_later(wall: u64, boot: u64) -> (tempfile::TempDir, SharedClock) {
    use zone_store::zone_clock::{Reading, Reliance, Sample, ZoneClock};
    let dir = tempfile::tempdir().unwrap();
    let wall = std::time::UNIX_EPOCH + Duration::from_secs(T0 + wall);
    let reading = Reading::new(wall, Duration::from_secs(1_000 + boot));
    let (clock, _) = ZoneClock::start(dir.path(), reading, Reliance::Nothing);
    let gate = move |_| Clock::Synchronized;
    let shared = SharedClock::new(clock, move || Sample::Coherent(reading), gate);
    (dir, shared)
}

/// A run is good for as long as the clock did not step and each signature is in its time. Breaks:
/// the step is not asked. The times are not asked.
#[test]
fn a_run_ends_with_a_step_and_with_a_signature() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let made = Lab::new()
        .run(&mut trial(&clock, vec![Part::new()]))
        .unwrap();
    assert!(made[0].holds_at(&time_of(&clock)));
    // A signature of 30 days is still in its time after 10 minutes, and not after 40 days. Where the
    // boot time stays, the other wall time is a step.
    let long = 40 * 24 * 60 * 60;
    for (later, booted, holds) in [(600, 600, true), (600, 0, false), (long, long, false)] {
        let (_dir, other) = clock_later(later, booted);
        assert_eq!(
            made[0].holds_at(&time_of(&other)),
            holds,
            "{later}, {booted}"
        );
    }
}

/// A change that asks for sizes in each turn is refused after three, and one that asks once has the
/// answer in each later turn.
struct Asks<'a> {
    source: Arc<Zone>,
    asks: usize,
    turns: usize,
    /// The source of the last question.
    given: Option<&'a std::sync::Mutex<std::sync::Weak<Zone>>>,
}

impl Attempt for Asks<'_> {
    type Done = Sizes;
    type Error = NotRun;

    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<Sizes>, NotRun> {
        self.turns += 1;
        // Each turn reads the source again.
        let source = Arc::new(Zone::clone(&self.source));
        if let Some(given) = self.given {
            *given.lock().unwrap() = Arc::downgrade(&source);
        }
        let shape = keys().shape();
        let key = |number: usize| SizeKey {
            source: SourceKey::Files {
                zone: source.id().clone(),
                files: [u8::try_from(number).unwrap(); 32],
                journal: None,
            },
            shape,
            denial: Denial::Nsec3,
        };
        let number = self.turns.min(self.asks);
        // The source counts as a large one.
        hands.budget.walked = 0;
        match hands.sizes(&key(number), &source) {
            Some(sizes) => Ok(Turned::Done(sizes)),
            None => Ok(Turned::Sizes(vec![SizeInput {
                key: key(number),
                source,
            }])),
        }
    }

    fn time(&mut self, _: &RunInput) -> Result<SigningTime, NotRun> {
        unreachable!()
    }
}

#[test]
fn a_size_is_asked_once_and_three_times_at_most() {
    let lab = Lab::new();
    let runner = Runner {
        admission: &lab.admission,
        state_root: lab.root.path(),
        budget: TurnBudget::FULL,
    };
    let source = zone(5, "");
    for asks in [1, 3, 4] {
        let mut one = Asks {
            source: Arc::clone(&source),
            asks,
            turns: 0,
            given: None,
        };
        let ended = runner.with_runs(Asker::Command, &mut one);
        if asks == 4 {
            let refused = ended.unwrap_err();
            assert!(matches!(refused, NotRun::NoPass(NoPass::Busy)), "{refused}");
        } else {
            assert_eq!(ended.unwrap().digest, source.source_digest());
        }
        assert_eq!(one.turns, asks.min(3) + 1);
    }
}

/// The header of an earlier turn has another length. The version stays, and only its file is new.
/// Break: the version is made again.
#[test]
fn a_header_of_another_length_makes_the_file_again() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let part = Part::new();
    let mut made = lab.run(&mut trial(&clock, vec![part.clone()])).unwrap();
    let run = made.pop().unwrap();
    let (before, octets) = (
        Arc::clone(&version(&run).zone),
        run.room.as_ref().unwrap().octets(),
    );
    let input = part.input();
    let header = Made {
        key: *input.keys.identity().octets(),
        policy: zone::signed_file::Policy {
            algorithm: input.keys.algorithm().algorithm(),
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: zone::signed_file::Base::NoRow,
        change: Change::Decision {
            command: String::from("a-much-longer-command"),
        },
    };
    assert!(!version(&run).file.fits(&header).unwrap());
    let mut again = Again {
        run: Some((run, header.clone())),
        basis: input.basis(),
    };
    let runner = Runner {
        admission: &lab.admission,
        state_root: lab.root.path(),
        budget: TurnBudget::FULL,
    };
    let run = runner.with_runs(Asker::Command, &mut again).unwrap();
    assert!(Arc::ptr_eq(&version(&run).zone, &before));
    assert_eq!(
        (run.room.as_ref().unwrap().octets(), lab.files().len()),
        (octets, 1)
    );
    let (outcome, _, _room) = run.into_parts();
    let Outcome::New(new) = outcome else {
        panic!("nothing new");
    };
    assert!(new.file.fits(&header).unwrap());
    let RunFile::Staged(staged) = new.file else {
        panic!("no file");
    };
    assert!(zone_store::signed_zones::seal(staged, &header).is_ok());
}

/// A version that needs another header, while the memory is full. It goes for the wait, so the caller
/// asks for the room of a whole run, and the run after that wait needs no other one.
/// Break: the wait asks for the room of the file alone.
#[test]
fn a_file_that_waits_for_room_asks_for_a_whole_run() {
    let (_dir, clock) = clock_with(T0, Clock::Synchronized);
    let lab = Lab::new();
    let part = Part::new();
    let mut made = lab.run(&mut trial(&clock, vec![part.clone()])).unwrap();
    let run = made.pop().unwrap();
    let header = part.input().header();
    let filled = std::sync::Mutex::new(None);
    let mut one = Lost {
        run: Some((run, header)),
        part,
        clock: &clock,
        fills: Box::new(|| {
            let version = zone(1, "");
            drop(
                lab.admission
                    .retire(Arc::clone(&version), HUGE, Instant::now()),
            );
            *filled.lock().unwrap() = Some(version);
        }),
    };
    let done = std::sync::atomic::AtomicBool::new(false);
    let (ended, waits) = std::thread::scope(|threads| {
        // It frees the memory once for each wait.
        let frees = threads.spawn(|| {
            let mut waits = 0;
            let end = Instant::now() + Duration::from_secs(20);
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if Instant::now() > end {
                    // The caller ends with it, so the test fails and does not hang.
                    lab.admission.stop();
                    panic!("the caller did not end");
                }
                if lab.admission.waits_for_room() > 0 && filled.lock().unwrap().take().is_some() {
                    waits += 1;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            waits
        });
        let runner = Runner {
            admission: &lab.admission,
            state_root: lab.root.path(),
            budget: TurnBudget::FULL,
        };
        let ended = runner.with_runs(Asker::Command, &mut one);
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        (ended, frees.join().unwrap())
    });
    assert!(matches!(ended.unwrap().outcome, Outcome::New(_)));
    assert_eq!(waits, 1);
}

/// It fills the memory at the end of each turn that asks.
struct Lost<'a> {
    run: Option<(MadeRun, Made)>,
    part: Part,
    clock: &'a SharedClock,
    fills: Box<dyn FnMut() + 'a>,
}

impl Attempt for Lost<'_> {
    type Done = MadeRun;
    type Error = NotRun;

    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<MadeRun>, NotRun> {
        let input = self.part.input();
        if let Some(run) = hands.take(&input.basis()) {
            return Ok(Turned::Done(run));
        }
        (self.fills)();
        Ok(Turned::Needs(vec![match self.run.take() {
            Some((run, made)) => Work::File(Box::new(run), made),
            None => Work::Version(Box::new(input)),
        }]))
    }

    fn time(&mut self, _: &RunInput) -> Result<SigningTime, NotRun> {
        Ok(time_of(self.clock))
    }
}

/// A question for a size waits for room as a run does, and nobody has its source during the wait.
/// Break: the caller keeps the source.
#[test]
fn a_size_waits_for_room_with_no_source() {
    let lab = Lab::new();
    let filled = std::sync::Mutex::new(Some(zone(1, "")));
    let version = filled.lock().unwrap().clone().unwrap();
    drop(lab.admission.retire(version, HUGE, Instant::now()));
    let given = std::sync::Mutex::new(std::sync::Weak::<Zone>::new());
    let mut one = Asks {
        source: zone(5, ""),
        asks: 1,
        turns: 0,
        given: Some(&given),
    };
    let (ended, held) = std::thread::scope(|threads| {
        let frees = threads.spawn(|| {
            let end = Instant::now() + Duration::from_secs(10);
            while lab.admission.waits_for_room() == 0 {
                if Instant::now() > end {
                    lab.admission.stop();
                    panic!("the caller does not wait");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let held = given.lock().unwrap().strong_count();
            filled.lock().unwrap().take();
            held
        });
        let runner = Runner {
            admission: &lab.admission,
            state_root: lab.root.path(),
            budget: TurnBudget::FULL,
        };
        let ended = runner.with_runs(Asker::Command, &mut one);
        (ended, frees.join().unwrap())
    });
    assert!(ended.is_ok());
    assert_eq!((held, one.turns), (0, 3));
}

struct Again {
    run: Option<(MadeRun, Made)>,
    basis: Basis,
}

impl Attempt for Again {
    type Done = MadeRun;
    type Error = NotRun;

    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<MadeRun>, NotRun> {
        Ok(match self.run.take() {
            Some((run, made)) => Turned::Needs(vec![Work::File(Box::new(run), made)]),
            None => Turned::Done(hands.take(&self.basis).unwrap()),
        })
    }

    fn time(&mut self, _: &RunInput) -> Result<SigningTime, NotRun> {
        unreachable!("no run signs")
    }
}

/// The bounds of what the runs of one turn do under the lock, each at its last value and one above
/// it, and over several zones. Breaks: `>=`. One count for each algorithm. A bound for each zone.
#[test]
fn the_budget_of_a_turn_has_each_bound() {
    let size = |records| SignedSize {
        signatures: 0,
        records,
        octets: 0,
        parts: 0,
    };
    assert!(TurnBudget::FULL.clone().makes(&size(10_000)));
    assert!(!TurnBudget::FULL.clone().makes(&size(10_001)));
    let mut budget = TurnBudget::FULL;
    let fit = (0..20).filter(|_| budget.makes(&size(1_000))).count();
    assert_eq!(fit, 10);

    for (algorithm, octets, count) in [
        (SigningAlgorithm::EcdsaP256Sha256, 64, 1_000),
        (SigningAlgorithm::Ed25519, 64, 1_000),
        (SigningAlgorithm::RsaSha256, 256, 100),
        (SigningAlgorithm::RsaSha256, 384, 30),
        (SigningAlgorithm::RsaSha256, 512, 10),
    ] {
        let share = TurnBudget::share(algorithm, octets);
        assert_eq!(TurnBudget::SHARES / share, count, "{algorithm:?} {octets}");
    }
    let keys = keys();
    let mut budget = TurnBudget::FULL;
    assert_eq!(budget.left(&keys), (1_000, 8 << 20));
    let did = |signatures, octets| Did {
        signatures,
        octets,
        kept: 0,
    };
    budget.did(&keys, did(999, (8 << 20) - 1));
    assert_eq!(budget.left(&keys), (1, 1));
    budget.did(&keys, did(2, 2));
    assert_eq!(budget.left(&keys), (0, 0));
}

/// A look at a source counts its records or its names, whichever are more. Break: the records alone.
#[test]
fn a_source_with_many_empty_names_is_a_large_one() {
    let deep: String = (0..2_000)
        .map(|number| format!("a.b.c.d.n{number} 300 IN A 192.0.2.1\n"))
        .collect();
    let source = zone(5, &deep);
    assert!(source.records() < 2_010 && source.names() == 10_000 + 2);
    assert!(!TurnBudget::FULL.clone().walks(&source));
    assert!(TurnBudget::FULL.clone().walks(&zone(5, "")));
}

/// A look at a source under the lock is taken from the turn once, so the judgment after the look of
/// a save has the same answer though nothing of the turn is left.
/// Break: a look under the lock is not kept.
#[test]
fn a_look_under_the_lock_is_kept_for_the_turn() {
    let source = zone(5, "");
    let part = Part::new();
    let mut hands = Hands::with(TurnBudget::of_records(source.records().max(source.names())));
    let key = SizeKey {
        source: SourceKey::Content([1; 32]),
        shape: part.input().keys.shape(),
        denial: Denial::Nsec,
    };
    let first = hands.sizes(&key, &source).unwrap();
    assert!(first.size.records > 0);
    assert!(hands.sizes(&key, &source).is_some());
    let other = SizeKey {
        source: SourceKey::Content([2; 32]),
        ..key
    };
    assert!(hands.sizes(&other, &source).is_none());
}
