//! What the looks publish of a rollover that does not go on.

use tadoru_core::RolloverWait;

use super::super::super::steps::Stepped;
use super::*;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What one start with the key file `file` leaves, where it gives `gives`.
async fn tried(steps: &mut Steps, file: KeyFileId, gives: Result<KeyFile, NotRolled>) -> Stepped {
    let (store, (writes, _written)) = (Disk::new(Some(held(split()))), mpsc::channel(1));
    store.rollover.lock().unwrap().gives = [gives].into();
    // No failure before this one holds it back.
    tokio::time::advance(DAY).await;
    steps.add(Work::Start(own(), file));
    steps.begin(&store, &writes);
    let (zone, of, stepped) = steps.ended().await;
    assert_eq!((zone, of), (own(), file));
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
        assert_eq!(steps.why(&own(), file), expected, "{said}");
        assert_eq!(steps.why(&own(), other), None, "{said}");
    }
    assert_eq!(tried(&mut steps, file, Ok(rolling())).await, Stepped::Done);
    assert_eq!(steps.why(&own(), file), None);

    tried(&mut steps, file, Err(NotRolled::Rsa)).await;
    steps.keep(|_| false);
    assert_eq!(steps.why(&own(), file), None);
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
