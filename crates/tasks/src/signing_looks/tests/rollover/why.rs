//! What the looks publish of a rollover that does not go on.

use tadoru_core::RolloverWait;

use super::super::super::steps::{Stepped, Tried};
use super::*;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A start with the key file `file`.
fn start(file: KeyFileId) -> Tried {
    Tried { file, step: None }
}

/// What one start with the key file `file` leaves, where it gives `gives`.
async fn tried(steps: &mut Steps, file: KeyFileId, gives: Result<KeyFile, NotRolled>) -> Stepped {
    let (store, (writes, _written)) = (Disk::new(Some(held(split()))), mpsc::channel(1));
    store.rollover.lock().unwrap().gives = [gives].into();
    // No failure before this one holds it back.
    tokio::time::advance(DAY).await;
    steps.add(Work::Start(own(), file));
    steps.begin(&store, &writes);
    let (zone, of, stepped) = steps.ended().await;
    assert_eq!((zone, of), (own(), start(file)));
    stepped
}

/// The reason follows the last tries: what the ZSK waits for at once, and a failure from the second one
/// in a row. A try that finds nothing to do takes the reason back, and another key file has none.
/// Breaks: the first failure says it. A start that is not due leaves the reason. The key file is not
/// asked. A failure leaves what the ZSK waited for.
#[tokio::test(start_paused = true)]
async fn the_reason_follows_the_last_tries() {
    let (file, other) = (split().identity(), split().identity());
    let mut steps = Steps::default();
    let refused = Stepped::Refused;
    let failing = Some(RolloverWait::Failing);
    for (gives, expected) in [
        (NotRolled::NotDue, None),
        (NotRolled::Rsa, Some(RolloverWait::NoRsaKey)),
        // The time of the change alone was not there, so what it waits for stands.
        (NotRolled::NotFree, Some(RolloverWait::NoRsaKey)),
        (NotRolled::DsNotReady, Some(RolloverWait::FirstDs)),
        (NotRolled::NotDue, None),
        (NotRolled::DsNotReady, Some(RolloverWait::FirstDs)),
        (NotRolled::Runs, None),
        (NotRolled::Rsa, Some(RolloverWait::NoRsaKey)),
        (no_step(), None),
        (no_step(), failing),
        (no_step(), failing),
        (NotRolled::NotFree, failing),
        (NotRolled::NotDue, None),
        (no_step(), None),
        (no_step(), failing),
    ] {
        let said = format!("{gives:?}");
        let stepped = tried(&mut steps, file, Err(gives)).await;
        assert_eq!(stepped, refused(expected), "{said}");
        assert_eq!(steps.why(&own(), &start(file)), expected, "{said}");
        assert_eq!(steps.why(&own(), &start(other)), None, "{said}");
    }
    assert_eq!(tried(&mut steps, file, Ok(rolling())).await, Stepped::Done);
    assert_eq!(steps.why(&own(), &start(file)), None);

    tried(&mut steps, file, Err(NotRolled::Rsa)).await;
    steps.keep(|_| false);
    assert_eq!(steps.why(&own(), &start(file)), None);
}

/// A step that stands for more than 14 days is long, by the time that its key file came. A zone whose
/// ZSK does not change, a frozen zone and a clock in doubt say nothing.
/// Breaks: no key has to change. The freeze is not asked. The bound is a day less. The clock is
/// not asked.
#[tokio::test]
async fn a_rollover_that_stands_for_two_weeks_is_long() {
    let frozen = zone::journal::Frozen {
        sequence: 1,
        serial: Serial::new(SERIAL),
        since: 1,
    };
    let long = Some(RolloverWait::Long);
    let after = |days: u64| {
        let at = T - days * DAY.as_secs();
        Some(UnixSeconds::new(i64::try_from(at).unwrap()))
    };
    for (file, brought_at, frozen, expected) in [
        (rolling(), after(14), None, None),
        (rolling(), after(15), None, long),
        (replaced(), after(15), None, long),
        (rolling(), None, None, None),
        (rolling(), after(15), Some(frozen), None),
        (split(), after(15), None, None),
        (doubled(), after(15), None, None),
        (csk(), after(15), None, None),
    ] {
        let lab = Lab::new(file, &[(1, Shows::Silent)]);
        {
            let mut of = lab.store.rollover.lock().unwrap();
            (of.brought_at, of.frozen) = (brought_at, frozen);
        }
        let said = lab.look(Duration::ZERO).await.report.rollover;
        assert_eq!(said, expected, "{brought_at:?} {frozen:?}");
    }

    // The same zone as the long one, on a host whose clock is wrong for certain.
    let lab = Lab::new(rolling(), &[(1, Shows::Silent)]);
    lab.store.rollover.lock().unwrap().brought_at = after(15);
    let (dir, now) = (tempfile::tempdir().unwrap(), *lab.host.0.lock().unwrap());
    let (clock, _) = ZoneClock::start(dir.path(), now, Reliance::Nothing);
    let wrong = SharedClock::new(
        clock,
        move || Sample::Coherent(now),
        |_| tadoru_core::Clock::Wrong,
    );
    let (network, wrong) = (Arc::clone(&lab.network), Arc::new(wrong));
    let store = Arc::clone(&lab.store);
    let found = looked(network, store, wrong, lab.store.look()).await;
    assert_eq!(found.report.rollover, None);
}

/// The task publishes the reason as the start ends, the next look keeps it, and the start that works
/// takes it away.
/// Breaks: the end of a start is not published. A look writes over the reason.
#[tokio::test(start_paused = true)]
async fn the_report_says_why_a_zone_does_not_roll() {
    let lab = Lab::new(split(), &[(1, Shows::Keys)]);
    let report = Arc::new(ArcSwap::<SigningLooks>::default());
    let mut gives: VecDeque<_> = (0..3).map(|_| Err(NotRolled::Rsa)).collect();
    gives.push_back(Ok(rolling()));
    lab.store.rollover.lock().unwrap().gives = gives;
    let (network, store) = (Arc::clone(&lab.network), Arc::clone(&lab.store));
    let clock = Arc::clone(&lab.clock);
    let looking = started(network, store, clock, Arc::clone(&report));
    let mut said = Vec::new();
    for _ in 0..7 * 24 * 60 {
        pass(&lab.host, MINUTE).await;
        let tries = lab.store.asked().len();
        if let Some(look) = report.load().zones.get("own") {
            said.push((tries.min(4), look.rollover));
        }
    }
    looking.stop().await;
    said.dedup();
    let waits = Some(RolloverWait::NoRsaKey);
    assert_eq!(said, [(1, waits), (2, waits), (3, waits), (4, None)]);
}

/// The step of a long rollover that is refused leaves the rollover long.
/// Break: the end of a step takes that away.
#[test]
fn a_refused_step_leaves_a_rollover_long() {
    use super::super::super::report::with_step;
    let (long, failing) = (Some(RolloverWait::Long), Some(RolloverWait::Failing));
    assert_eq!(with_step(long, None), long);
    assert_eq!(with_step(long, failing), failing);
    assert_eq!(with_step(failing, None), None);
    assert_eq!(with_step(None, None), None);
}

/// Where no step is tried any more, the reason of the failed ones goes: the name server that went silent
/// is the cause now, and after 14 days the report says that the rollover is long.
/// Breaks: each look publishes what the last step said. A look does not say in the step that it failed.
#[tokio::test(start_paused = true)]
async fn a_failure_goes_from_the_report_where_no_step_is_tried() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.store.rollover.lock().unwrap().gives = (0..100).map(|_| Err(no_step())).collect();
    let report = Arc::new(ArcSwap::<SigningLooks>::default());
    let (network, store) = (Arc::clone(&lab.network), Arc::clone(&lab.store));
    let looking = started(network, store, Arc::clone(&lab.clock), Arc::clone(&report));
    let said = || report.load().zones["own"].rollover;
    let is_failing = || (report.load().zones["own"].step.as_ref()).map(|step| step.failing);
    for _ in 0..7 * 24 {
        pass(&lab.host, HOUR).await;
        if lab.store.asked().len() == 2 {
            break;
        }
    }
    assert_eq!(said(), Some(RolloverWait::Failing));
    assert_eq!(is_failing(), Some(true));
    // The next look has a step that waits for its next try, so the reason stands.
    pass(&lab.host, HOUR).await;
    assert_eq!(lab.store.asked().len(), 2);
    assert_eq!(said(), Some(RolloverWait::Failing));
    assert_eq!(is_failing(), Some(true));

    lab.show(0, Shows::Silent);
    pass(&lab.host, 2 * HOUR).await;
    assert_eq!(said(), None);
    assert_eq!(is_failing(), Some(false));
    let now = UnixSeconds::of(lab.host.0.lock().unwrap().wall()).value();
    let long_ago = now - 15 * i64::try_from(DAY.as_secs()).unwrap();
    lab.store.rollover.lock().unwrap().brought_at = Some(UnixSeconds::new(long_ago));
    pass(&lab.host, 2 * HOUR).await;
    assert_eq!(said(), Some(RolloverWait::Long));
    looking.stop().await;
}

/// From the second failure in a row, where the report sends a person to the log, the log has each cause
/// once, at whatever number of tries.
/// Breaks: the first failure warns. Each failure warns. No failure of one of the kinds warns.
#[tokio::test(start_paused = true)]
async fn the_log_has_the_cause_of_each_failure_that_the_report_names() {
    let kept = crate::aname::testing::Kept::default();
    let _guard = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let warnings = || kept.text().matches("failed again").count();
    let again = |why: &str| NotRolled::LookAgain(String::from(why));
    let unsettled = || {
        NotRolled::Keys(config::CommandError::NotSettled {
            command: CommandId::new("earlier").unwrap(),
        })
    };
    let (mut steps, file) = (Steps::default(), split().identity());
    for (gives, expected) in [
        (again("cause A"), 0),
        (again("cause A"), 1),
        (again("cause A"), 1),
        (again("cause B"), 2),
        (again("cause A"), 2),
        (unsettled(), 3),
        (unsettled(), 3),
        (NotRolled::NotDue, 3),
        (again("cause A"), 3),
        (again("cause A"), 4),
    ] {
        tried(&mut steps, file, Err(gives)).await;
        assert_eq!(warnings(), expected, "{}", kept.text());
    }
    assert!(kept.text().contains("cause B") && kept.text().contains("did not end"));
}

impl Lab {
    /// A new ZSK that signed nothing yet, and each of whose steps fails.
    fn failing() -> Self {
        let lab = Self::new(rolling(), &[(1, Shows::Keys)]);
        lab.choose(GoalChoice::Finish, 4);
        {
            let mut of = lab.store.rollover.lock().unwrap();
            of.is_new_zsk_unused = true;
            of.gives = (0..100).map(|_| Err(no_step())).collect();
        }
        lab
    }

    /// Let the time pass until `is_there`, a week at most. A step that is held stops the clock of the runtime,
    /// so the time goes on by hand.
    async fn until(&self, is_there: impl Fn() -> bool) {
        for _ in 0..7 * 24 * 60 {
            if is_there() {
                return;
            }
            self.host.pass(MINUTE);
            tokio::time::advance(MINUTE).await;
            for _ in 0..4 {
                tokio::task::spawn_blocking(|| {}).await.unwrap();
            }
        }
        panic!("not in a week");
    }

    /// Hold the next step until the sender says so.
    fn hold(&self) -> std::sync::mpsc::Sender<()> {
        let (release, barrier) = std::sync::mpsc::channel();
        *self.store.step_barrier.lock().unwrap() = Some(barrier);
        release
    }

    fn reports(&self) -> (SigningLooking, Arc<ArcSwap<SigningLooks>>) {
        let report = Arc::new(ArcSwap::<SigningLooks>::default());
        let (network, store) = (Arc::clone(&self.network), Arc::clone(&self.store));
        let clock = Arc::clone(&self.clock);
        (started(network, store, clock, Arc::clone(&report)), report)
    }
}

fn step_of(report: &ArcSwap<SigningLooks>) -> Option<tadoru_core::StepLook> {
    report.load().zones.get("own")?.step.clone()
}

/// Two tries of a finish failed, and then the person cancels. The cancel has the same key file, and its first
/// try comes with the next look and not after the pause of the finish.
/// Break: the failures are those of the key file.
#[tokio::test(start_paused = true)]
async fn a_new_goal_has_no_failures() {
    let lab = Lab::failing();
    let (looking, report) = lab.reports();
    let is_failing = || step_of(&report).is_some_and(|step| step.failing);
    let tries = || lab.store.asked().len();
    for _ in 0..7 * 24 * 60 {
        if is_failing() {
            break;
        }
        pass(&lab.host, MINUTE).await;
    }
    assert_eq!((tries(), is_failing()), (2, true));
    lab.choose(GoalChoice::Cancel, 5);
    // The pause after two failures is 2 hours, and a look comes each hour.
    pass(&lab.host, HOUR + MINUTE).await;
    assert_eq!(tries(), 3);
    assert!(!is_failing());
    looking.stop().await;
}

/// The person cancels while a try of the finish runs, and that try is the second one that fails. It says nothing
/// of the cancel.
/// Break: the end of a try counts for each step of its key file.
#[tokio::test(start_paused = true)]
async fn a_failure_of_the_goal_before_is_not_one_of_the_new_goal() {
    let lab = Lab::failing();
    let (looking, report) = lab.reports();
    let tries = |number| lab.store.asked().len() == number;
    lab.until(|| tries(1)).await;
    let of_finish = lab.hold();
    lab.until(|| tries(2)).await;
    let finish = step_of(&report).unwrap().seen;
    lab.choose(GoalChoice::Cancel, 5);
    lab.until(|| step_of(&report).unwrap().seen != finish).await;
    let of_cancel = lab.hold();
    of_finish.send(()).unwrap();
    // The report has the end of the finish before the next step begins.
    lab.until(|| tries(3)).await;
    assert!(!step_of(&report).unwrap().failing);
    of_cancel.send(()).unwrap();
    looking.stop().await;
}
