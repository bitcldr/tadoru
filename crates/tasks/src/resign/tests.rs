//! The task on paused time, with a fake of the server, so each renewal ends as a test says and each
//! wake comes alone.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};

use config::{LongExpire, NotRenewed, RenewalDue};
use dns_proto::Name;
use tadoru_core::{Clock, SigningTask, SigningTrouble, ZoneSigningReport};
use zone_store::zone_clock::NoSigning;

use super::*;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// How long a test waits for a thread, at most, by the clock of the host.
const LIMIT: Duration = Duration::from_secs(30);
const T0: Duration = Duration::from_secs(2_000_000_000);

fn id(name: &str) -> ZoneId {
    ZoneId::new(name).unwrap()
}

/// The apex of a zone of the fake.
fn apex(zone: &ZoneId) -> Name<'static> {
    Name::from_text(&format!("{zone}.test")).unwrap()
}

fn minutes(count: u64) -> Duration {
    Duration::from_secs(count * 60)
}

/// A zone of the fake: its state, when it is due and when its first signature ends, both after the
/// start.
#[derive(Clone, Copy)]
struct Fake {
    state: u32,
    due: Option<Duration>,
    ends: Option<Duration>,
}

/// What each try of a zone gives.
type Answer = Box<dyn FnMut(&Hands, &ZoneId) -> Renewed + Send>;

struct Hands {
    start: Instant,
    zones: Mutex<BTreeMap<ZoneId, Fake>>,
    /// Each try, by the time after the start.
    tries: Mutex<Vec<(ZoneId, Duration)>>,
    answer: Mutex<Option<Answer>>,
    allows: Mutex<bool>,
    /// The end of each large version, after the start.
    kept: Mutex<Vec<Duration>>,
    freed: Mutex<Vec<Duration>>,
    /// How often it looked for one whose time ended.
    sweeps: AtomicUsize,
    is_open: Mutex<bool>,
    settled: Mutex<Vec<Duration>>,
    looks: AtomicUsize,
    /// Each look panics.
    is_broken: Mutex<bool>,
}

impl Hands {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn put(&self, name: &str, due: impl Into<Option<Duration>>, ends: Option<Duration>) {
        let due = due.into();
        let mut zones = self.zones.lock().unwrap();
        let state = zones.get(&id(name)).map_or(0, |zone| zone.state + 1);
        zones.insert(id(name), Fake { state, due, ends });
    }

    /// A renewal of `zone` that gives it signatures for 30 days.
    fn moves(&self, zone: &ZoneId) -> Renewed {
        let now = self.now();
        self.put(zone.as_str(), now + 15 * DAY, Some(now + 30 * DAY));
        Renewed::Moved {
            serial: dns_proto::Serial::new(1),
        }
    }

    /// When `zone` was tried, in whole seconds after the start.
    fn tries_of(&self, name: &str) -> Vec<u64> {
        let tries = self.tries.lock().unwrap();
        let own = tries.iter().filter(|(zone, _)| zone.as_str() == name);
        own.map(|(_, at)| at.as_secs()).collect()
    }
}

struct FakeServer(Arc<Hands>);

impl Signer for FakeServer {
    type State = u32;

    fn wall(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + T0 + self.0.now()
    }

    fn allows(&self) -> bool {
        *self.0.allows.lock().unwrap()
    }

    fn renewals(&self, _: &mut SeenVersions, _: SystemTime) -> Vec<Renewal<u32>> {
        self.0.looks.fetch_add(1, Ordering::SeqCst);
        let is_broken = *self.0.is_broken.lock().unwrap();
        assert!(!is_broken, "the test asks for this panic");
        let zones = self.0.zones.lock().unwrap();
        let wall = |after: Duration| SystemTime::UNIX_EPOCH + T0 + after;
        zones
            .iter()
            .map(|(zone, fake)| Renewal {
                zone: zone.clone(),
                apex: apex(zone),
                state: fake.state,
                due: match (fake.due, fake.ends) {
                    (None, _) => RenewalDue::Never,
                    (Some(_), None) => RenewalDue::Now,
                    (Some(due), Some(_)) => RenewalDue::At(wall(due)),
                },
                ends: fake.ends.map(wall),
                serial: fake.ends.map(|_| fake.state),
                newest_inception: fake.ends.map(|_| SystemTime::UNIX_EPOCH),
                half: fake.ends.and(fake.due).map(wall),
                rollover: None,
                long_expire: None,
            })
            .collect()
    }

    fn renew(&self, zone: &ZoneId) -> Renewed {
        let hands = &self.0;
        let mut tries = hands.tries.lock().unwrap();
        tries.push((zone.clone(), hands.now()));
        drop(tries);
        // One that panicked answers again.
        let answer = hands.answer.lock();
        let mut answer = answer.unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *answer {
            Some(answer) => answer(hands, zone),
            None => hands.moves(zone),
        }
    }

    fn is_open(&self) -> bool {
        *self.0.is_open.lock().unwrap()
    }

    fn settle_open(&self) {
        self.0.settled.lock().unwrap().push(self.0.now());
    }

    fn free_versions(&self, now: std::time::Instant) -> Option<std::time::Instant> {
        self.0.sweeps.fetch_add(1, Ordering::SeqCst);
        let now = Instant::from_std(now) - self.0.start;
        let mut kept = self.0.kept.lock().unwrap();
        let (gone, left) = kept.iter().partition::<Vec<_>, _>(|end| **end <= now);
        *kept = left;
        let mut freed = self.0.freed.lock().unwrap();
        freed.extend(gone.iter().map(|_| self.0.now()));
        kept.iter()
            .min()
            .map(|end| (self.0.start + *end).into_std())
    }
}

/// The task on a fake server, with each of its wakes.
struct Case {
    hands: Arc<Hands>,
    clock: watch::Sender<u64>,
    gate: watch::Sender<u64>,
    zones: watch::Sender<u64>,
    task: Option<Resigning>,
    report: Arc<ArcSwap<SigningReport>>,
}

impl Case {
    fn reported(&self, name: &str) -> ZoneSigningReport {
        self.report.load().zones[name].clone()
    }

    /// Whether `is_so` holds within `seconds` of the paused clock, which this moves second by second
    /// while a call is on the blocking pool.
    async fn is_so_within(&self, seconds: u32, is_so: impl Fn() -> bool) -> bool {
        for second in 0..=seconds {
            if second > 0 {
                tokio::time::advance(Duration::from_secs(1)).await;
            }
            // The task and the pool get their time, and more of it at the last second.
            let tries = if second == seconds { 2_000 } else { 5 };
            for _ in 0..tries {
                if is_so() {
                    return true;
                }
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        false
    }

    fn new() -> Self {
        let counts = || watch::Sender::new(0);
        Self {
            hands: Arc::new(Hands {
                start: Instant::now(),
                zones: Mutex::default(),
                tries: Mutex::default(),
                answer: Mutex::default(),
                allows: Mutex::new(true),
                kept: Mutex::default(),
                freed: Mutex::default(),
                sweeps: AtomicUsize::new(0),
                is_open: Mutex::default(),
                settled: Mutex::default(),
                looks: AtomicUsize::new(0),
                is_broken: Mutex::default(),
            }),
            clock: counts(),
            gate: counts(),
            zones: counts(),
            task: None,
            report: Arc::default(),
        }
    }

    fn start(mut self) -> Self {
        let wakes = Wakes::new(
            self.clock.subscribe(),
            self.gate.subscribe(),
            self.zones.subscribe(),
        );
        let report = Arc::clone(&self.report);
        self.task = Some(started(FakeServer(Arc::clone(&self.hands)), wakes, report));
        self
    }

    fn answers(&self, answer: impl FnMut(&Hands, &ZoneId) -> Renewed + Send + 'static) {
        // One that panicked left the lock poisoned.
        let held = self.hands.answer.lock();
        *held.unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(answer));
    }

    /// Let the time of the test go on to `after` the start.
    async fn until(&self, after: Duration) {
        tokio::time::sleep_until(self.hands.start + after).await;
    }

    async fn stop(mut self) {
        self.task.take().unwrap().stop().await;
    }
}

/// A zone that serves no version and is not due.
fn renewal_of(zone: &str, state: u32) -> Renewal<u32> {
    Renewal {
        zone: id(zone),
        apex: apex(&id(zone)),
        state,
        due: RenewalDue::Never,
        ends: None,
        serial: None,
        newest_inception: None,
        half: None,
        rollover: None,
        long_expire: None,
    }
}

fn moved(count: &watch::Sender<u64>) {
    count.send_modify(|count| *count += 1);
}

/// A zone that is due in 40 minutes is renewed then with no event, and so is one that is due in 20
/// days. A node with no signed zone looks each hour.
/// Breaks: the hour alone wakes the task. The slot of a zone is not the timer.
#[tokio::test(start_paused = true)]
async fn a_zone_is_renewed_when_it_is_due() {
    let case = Case::new();
    case.hands.put("near", minutes(40), Some(15 * DAY));
    case.hands.put("far", 20 * DAY, Some(35 * DAY));
    let case = case.start();
    case.until(21 * DAY).await;
    assert_eq!(case.hands.tries_of("near"), [2_400, 2_400 + 15 * 86_400]);
    assert_eq!(case.hands.tries_of("far"), [20 * 86_400]);
    case.stop().await;

    let case = Case::new().start();
    case.until(minutes(61)).await;
    assert_eq!(case.hands.looks.load(Ordering::SeqCst), 2);
    case.stop().await;
}

/// The zone with no signature goes first, then the one whose signature ends first. A zone in no state
/// for a signature is never tried.
/// Breaks: the order of the names. The state is not asked. The first look waits for a wake, and none
/// comes here.
#[tokio::test(start_paused = true)]
async fn the_most_urgent_zone_goes_first() {
    let case = Case::new();
    let past = Duration::ZERO;
    case.hands.put("a-late", past, Some(9 * DAY));
    case.hands.put("b-soon", past, Some(DAY));
    case.hands.put("c-new", past, None);
    case.hands.put("d-held", None, Some(past));
    let case = case.start();
    case.until(minutes(1)).await;
    let tries = case.hands.tries.lock().unwrap().clone();
    let order: Vec<&str> = tries.iter().map(|(zone, _)| zone.as_str()).collect();
    assert_eq!(order, ["c-new", "b-soon", "a-late"]);
    case.stop().await;
}

/// The times of the tries after each answer, while another zone is published each second for two hours
/// and the clock ticks each minute. Only a new state of the zone itself begins its waits again.
/// Breaks: a due time in the past is a timer. A publication ends a wait. The first second begins again
/// at each publication. A tick ends the wait of a fault.
#[tokio::test(start_paused = true)]
async fn each_answer_has_its_next_try() {
    type Make = fn() -> Renewed;
    let cases: [(&str, Make, Option<Duration>, Vec<u64>); 7] = [
        (
            "a fault",
            || Renewed::Waits(String::new()),
            Some(9 * DAY),
            vec![0, 60, 360, 1_260, 4_860],
        ),
        (
            "a fault of the disk",
            || Renewed::Refused(NotRenewed::File(String::new())),
            Some(9 * DAY),
            vec![0, 60, 360, 1_260, 4_860],
        ),
        (
            "a fault with a day left",
            || Renewed::Waits(String::new()),
            Some(DAY),
            // A wait begins at the last second of that day too.
            std::iter::once(0)
                .chain((0..24).map(|count| 60 + count * 300))
                .filter(|at| *at < 7_200)
                .collect(),
        ),
        (
            "no room",
            || Renewed::Busy,
            Some(9 * DAY),
            (0..24).map(|count| count * 300).collect(),
        ),
        (
            "no key",
            || Renewed::Refused(NotRenewed::NoKeys),
            Some(9 * DAY),
            vec![0, 3_600],
        ),
        (
            "the clock",
            || Renewed::Refused(NotRenewed::Clock(NoSigning::Gate(Clock::Wrong))),
            Some(9 * DAY),
            vec![0, 3_600],
        ),
        (
            "a done one that stays due",
            || Renewed::Same,
            Some(9 * DAY),
            vec![0, 60, 360, 1_260, 4_860],
        ),
    ];
    for (name, make, ends, expected) in cases {
        let case = Case::new();
        case.hands.put("own", Duration::ZERO, ends);
        case.hands.put("other", 9 * DAY, Some(20 * DAY));
        *case.hands.allows.lock().unwrap() = false;
        case.answers(move |_, _| make());
        let case = case.start();
        for second in 1..7_200_u64 {
            case.until(Duration::from_secs(second)).await;
            case.hands.put("other", 9 * DAY, Some(20 * DAY));
            moved(&case.zones);
            if second % 60 == 0 {
                moved(&case.clock);
            }
        }
        let tries = case.hands.tries_of("own");
        assert_eq!(tries.len(), expected.len(), "{name}: {tries:?}");
        // A look after a publication comes a second later, and no try comes before its time.
        for (at, expected) in tries.iter().zip(&expected) {
            let is_right = (*expected..expected + 8).contains(at);
            assert!(is_right, "{name}: {tries:?}, {expected}");
        }
        // Two looks a second at most: one for the publication, and one for a tick or a timer.
        assert!(
            case.hands.looks.load(Ordering::SeqCst) < 2 * 7_200,
            "{name}"
        );
        case.stop().await;
    }
}

/// A new state of the zone gives it a try at once, and its waits begin again. The same count goes on
/// where each new version is due again.
/// Breaks: a new state keeps the wait. A version that is due at once is tried without a pause.
#[tokio::test(start_paused = true)]
async fn another_state_begins_the_waits_again() {
    let case = Case::new();
    case.hands.put("own", Duration::ZERO, Some(9 * DAY));
    case.answers(|_, _| Renewed::Waits(String::new()));
    let case = case.start();
    case.until(minutes(10)).await;
    assert_eq!(case.hands.tries_of("own"), [0, 60, 360]);
    case.hands.put("own", Duration::ZERO, Some(9 * DAY));
    moved(&case.zones);
    case.until(minutes(17)).await;
    let all = [0, 60, 360, 601, 661, 961];
    assert_eq!(case.hands.tries_of("own"), all);
    // Each renewal says that the zone moved, and the new version is due at once.
    case.hands.tries.lock().unwrap().clear();
    case.answers(|hands, zone| {
        let renewed = hands.moves(zone);
        hands.put(zone.as_str(), Duration::ZERO, Some(9 * DAY));
        renewed
    });
    case.hands.put("own", Duration::ZERO, Some(9 * DAY));
    moved(&case.zones);
    case.until(minutes(40)).await;
    let from = 17 * 60 + 1;
    let expected = [0, 60, 360, 1_260].map(|after| from + after);
    assert_eq!(case.hands.tries_of("own"), expected);
    case.stop().await;
}

/// Each wake alone, with all others silent.
/// Breaks: each source of a wake left out. The clock is not asked, so a zone is tried at each tick.
#[tokio::test(start_paused = true)]
async fn each_wake_comes_alone() {
    for wake in ["the clock", "the gate", "a publication"] {
        let case = Case::new();
        case.hands.put("own", Duration::ZERO, Some(9 * DAY));
        *case.hands.allows.lock().unwrap() = false;
        case.answers(|_, _| Renewed::Refused(NotRenewed::Clock(NoSigning::Unsampled)));
        let case = case.start();
        let count = match wake {
            "the clock" => &case.clock,
            "the gate" => &case.gate,
            _ => &case.zones,
        };
        case.until(minutes(10)).await;
        moved(count);
        case.until(minutes(20)).await;
        // The clock says no as before, and the state is the same.
        assert_eq!(case.hands.tries_of("own"), [0], "{wake}");
        *case.hands.allows.lock().unwrap() = true;
        case.answers(Hands::moves);
        if wake == "a publication" {
            case.hands.put("own", Duration::ZERO, Some(9 * DAY));
        }
        moved(count);
        case.until(minutes(30)).await;
        let at = 1_200 + u64::from(wake == "a publication");
        assert_eq!(case.hands.tries_of("own"), [0, at], "{wake}");
        case.stop().await;
    }
}

/// Open work is tried at the look that finds it, and then each minute until it ends.
/// Break: no timer for open work.
#[tokio::test(start_paused = true)]
async fn open_work_is_tried_each_minute() {
    let case = Case::new();
    *case.hands.is_open.lock().unwrap() = true;
    let case = case.start();
    case.until(Duration::from_secs(150)).await;
    *case.hands.is_open.lock().unwrap() = false;
    case.until(minutes(59)).await;
    let settled = case.hands.settled.lock().unwrap().clone();
    let settled: Vec<u64> = settled.iter().map(Duration::as_secs).collect();
    assert_eq!(settled, [0, 60, 120]);
    case.stop().await;
}

/// A large version goes at the end of its time on a quiet node, with no look at the zones.
/// Break: no timer for the versions.
#[tokio::test(start_paused = true)]
async fn an_old_version_goes_at_its_time() {
    let case = Case::new();
    case.hands.kept.lock().unwrap().push(minutes(1));
    let case = case.start();
    case.until(Duration::from_secs(59)).await;
    assert!(case.hands.freed.lock().unwrap().is_empty());
    case.until(Duration::from_secs(61)).await;
    assert_eq!(*case.hands.freed.lock().unwrap(), [minutes(1)]);
    assert_eq!(case.hands.looks.load(Ordering::SeqCst), 1);
    case.stop().await;
}

/// A large version goes at its time while a renewal runs, also one that came after that renewal began:
/// the first look for one comes within a minute.
/// Breaks: the timer waits for the renewal. A renewal that began with no version looks for none. It
/// looks after 90 seconds.
#[tokio::test(start_paused = true)]
async fn an_old_version_goes_beside_a_renewal() {
    for is_late in [false, true] {
        goes_beside_a_renewal(is_late).await;
    }
}

async fn goes_beside_a_renewal(is_late: bool) {
    let case = Case::new().start();
    case.until(Duration::from_secs(1)).await;
    let (begun, begins) = mpsc::channel();
    let (go, goes) = mpsc::channel::<()>();
    case.answers(move |hands, zone| {
        begun.send(()).unwrap();
        let _ = goes.recv_timeout(LIMIT);
        hands.moves(zone)
    });
    case.hands.put("own", Duration::ZERO, None);
    let end = case.hands.now() + minutes(1);
    if !is_late {
        case.hands.kept.lock().unwrap().push(end);
    }
    moved(&case.zones);
    // The paused time stands while a call is on the blocking pool, so the test moves it by hand.
    let limit = std::time::Instant::now() + LIMIT;
    while begins.try_recv().is_err() {
        assert!(std::time::Instant::now() < limit, "no renewal began");
        tokio::time::advance(Duration::from_millis(10)).await;
        std::thread::sleep(Duration::from_millis(1));
    }
    if is_late {
        case.hands.kept.lock().unwrap().push(end);
    }
    let sweeps = || case.hands.sweeps.load(Ordering::SeqCst);
    let before = sweeps();
    let is_swept = case.is_so_within(60, || sweeps() > before).await;
    assert!(is_swept, "{is_late}: no look within a minute");
    let freed = || case.hands.freed.lock().unwrap().len();
    let is_freed = case.is_so_within(60, || freed() == 1).await;
    assert!(is_freed, "{is_late}: it stays");
    go.send(()).unwrap();
    case.stop().await;
}

/// A stop during a renewal waits for that one, and no other zone is renewed after it.
/// Break: the stop is not looked at after a zone.
#[tokio::test(start_paused = true)]
async fn no_renewal_begins_after_the_stop() {
    let case = Case::new();
    for name in ["a", "b", "c"] {
        case.hands.put(name, Duration::ZERO, None);
    }
    let (begun, begins) = mpsc::channel();
    let (go, goes) = mpsc::channel::<()>();
    case.answers(move |hands, zone| {
        begun.send(()).unwrap();
        let _ = goes.recv_timeout(LIMIT);
        hands.moves(zone)
    });
    let case = case.start();
    let limit = std::time::Instant::now() + LIMIT;
    while begins.try_recv().is_err() {
        assert!(std::time::Instant::now() < limit, "no renewal began");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    let hands = Arc::clone(&case.hands);
    let stop = tokio::spawn(case.stop());
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!stop.is_finished());
    go.send(()).unwrap();
    stop.await.unwrap();
    assert_eq!(hands.tries.lock().unwrap().len(), 1);
}

/// A renewal that panics is a fault with its waits, and the task goes on.
/// Break: a panic ends the task.
#[tokio::test(start_paused = true)]
async fn a_panic_is_a_fault() {
    let case = Case::new();
    case.hands.put("own", Duration::ZERO, Some(9 * DAY));
    let mut count = 0;
    case.answers(move |hands, zone| {
        count += 1;
        assert!(count > 1, "the test asks for this panic");
        hands.moves(zone)
    });
    let case = case.start();
    case.until(minutes(10)).await;
    assert_eq!(case.hands.tries_of("own"), [0, 60]);
    case.stop().await;
}

/// The log has one line for a reason that stays, one for a new reason, and one more after a day.
/// Break: a line for each try.
#[test]
fn a_reason_is_said_once_a_day() {
    let mut schedule = Schedule::<u32>::default();
    let start = Instant::now();
    let zone = id("own");
    let renewal = Renewal {
        due: RenewalDue::Now,
        ..renewal_of(zone.as_str(), 1)
    };
    schedule.refresh(vec![renewal], false, (SystemTime::UNIX_EPOCH + T0, start));
    let later = Outcome::Later;
    for (why, after, is_said) in [
        ("one", Duration::ZERO, true),
        ("one", minutes(1), false),
        ("two", minutes(2), true),
        ("two", DAY, false),
        ("two", DAY + minutes(3), true),
    ] {
        let said = schedule.record(&zone, later, Some(why), start + after);
        assert_eq!(said, is_said, "{why}, {after:?}");
    }
    assert!(!schedule.record(&zone, Outcome::Done, None, start + 2 * DAY));
    assert!(schedule.record(&zone, later, Some("two"), start + 2 * DAY));
}

/// The log names a long EXPIRE once, again after a change of it or of its limit, and again where it
/// comes back.
/// Break: each look names it.
#[test]
fn a_long_expire_is_said_at_each_change() {
    let renewal = |zone: &str, long: Option<(u32, u32)>| Renewal {
        long_expire: long.map(|(expire, at_most)| LongExpire { expire, at_most }),
        ..renewal_of(zone, 1)
    };
    let mut said = LongExpires::default();
    for (case, own, is_said) in [
        ("first", Some((9, 8)), true),
        ("the same", Some((9, 8)), false),
        ("another EXPIRE", Some((10, 8)), true),
        ("another limit", Some((10, 7)), true),
        ("short", None, false),
        ("back", Some((10, 7)), true),
    ] {
        let found = said.found_new(&[renewal("other", None), renewal("own", own)]);
        let zones: Vec<ZoneId> = found.into_iter().map(|(zone, _)| zone).collect();
        assert_eq!(
            zones,
            if is_said { vec![id("own")] } else { vec![] },
            "{case}"
        );
    }
}

/// Publications that come faster than one a second put no look off: a zone that one of them makes due
/// is renewed a second later, and the flow costs one look each second.
/// Break: the second begins again at each publication.
#[tokio::test(start_paused = true)]
async fn a_steady_flow_puts_no_look_off() {
    let case = Case::new().start();
    for count in 1..=50_u32 {
        case.until(Duration::from_millis(200) * count).await;
        if count == 5 {
            case.hands.put("own", Duration::ZERO, None);
        }
        moved(&case.zones);
    }
    let tries = case.hands.tries_of("own");
    assert!(matches!(tries[..], [1 | 2]), "{tries:?}");
    let looks = case.hands.looks.load(Ordering::SeqCst);
    assert!((8..=13).contains(&looks), "{looks}");
    case.stop().await;
}

mod reports;
