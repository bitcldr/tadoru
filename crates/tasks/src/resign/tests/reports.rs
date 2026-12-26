//! What the task publishes of the zones and of itself.

use metrics_exporter_prometheus::PrometheusBuilder;
use tadoru_core::signing_report::judge;

use super::*;

fn wall(after: Duration) -> SystemTime {
    SystemTime::UNIX_EPOCH + T0 + after
}

fn unix(after: Duration) -> UnixSeconds {
    UnixSeconds::of(wall(after))
}

/// The report of the zone `own` after a look that found `renewal` at `after` the start.
fn looked(
    schedule: &mut Schedule<u32>,
    start: Instant,
    after: Duration,
    renewal: Renewal<u32>,
) -> ZoneSigningReport {
    schedule.refresh(vec![renewal], false, (wall(after), start + after));
    schedule.report().remove("own").unwrap()
}

/// A zone whose signatures end in 30 days, with `due` for its due time.
fn serving(state: u32, due: RenewalDue) -> Renewal<u32> {
    Renewal {
        due,
        ends: Some(wall(30 * DAY)),
        serial: Some(state),
        newest_inception: Some(wall(Duration::ZERO)),
        half: Some(wall(15 * DAY)),
        ..renewal_of("own", state)
    }
}

/// Each way in which a try ends has its word in the report and in the counter. A try that gave
/// signatures clears it.
/// Breaks: a panic, a lost file or a wait has no word. The report does not follow the try.
#[tokio::test(start_paused = true)]
async fn each_try_has_its_word() {
    type Make = fn(&Hands, &ZoneId) -> Renewed;
    let recorder = PrometheusBuilder::new().build_recorder();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let cases: [(Make, &str, Option<RenewalFault>); 7] = [
        (|hands, zone| hands.moves(zone), "new", None),
        (|_, _| Renewed::Same, "same", None),
        (|_, _| Renewed::Busy, "busy", Some(RenewalFault::Busy)),
        (
            |_, _| Renewed::Lost,
            "file-lost",
            Some(RenewalFault::FileLost),
        ),
        (
            |_, _| Renewed::Waits(String::from("/a/path")),
            "disk",
            Some(RenewalFault::Disk),
        ),
        (
            |_, _| Renewed::Refused(NotRenewed::NoKeys),
            "no-key",
            Some(RenewalFault::NoKey),
        ),
        (
            |_, _| panic!("the test asks for this panic"),
            "other",
            Some(RenewalFault::Other),
        ),
    ];
    for (make, word, fault) in cases {
        let case = Case::new();
        case.hands.put("own", Duration::ZERO, Some(9 * DAY));
        case.answers(make);
        let case = case.start();
        case.until(Duration::from_secs(30)).await;
        assert_eq!(case.reported("own").last_try, fault, "{word}");
        let count = format!("dns_zone_signing_renewals_total{{result=\"{word}\"}} 1\n");
        let text = recorder.handle().render();
        assert!(text.contains(&count), "{word}: {text}");
        // The next try works, and nothing is left of the fault.
        case.answers(Hands::moves);
        case.until(minutes(70)).await;
        assert_eq!(case.reported("own").last_try, None, "{word}");
        case.stop().await;
    }
}

/// A fault goes with the state that it was found in, so a save that signs the zone clears it.
/// Break: a new slot takes the fault of the old one.
#[test]
fn a_fault_belongs_to_its_state() {
    let (mut schedule, start) = (Schedule::default(), Instant::now());
    let late = || serving(1, RenewalDue::Now);
    looked(&mut schedule, start, Duration::ZERO, late());
    schedule.fault(&id("own"), Some(RenewalFault::NoRoom));
    let same = looked(&mut schedule, start, minutes(1), late());
    assert_eq!(same.last_try, Some(RenewalFault::NoRoom));
    let new = serving(2, RenewalDue::At(wall(15 * DAY)));
    let saved = looked(&mut schedule, start, minutes(2), new);
    assert_eq!((saved.last_try, saved.serial), (None, Some(2)));
    assert_eq!(saved.apex, "own.test.");
}

/// A zone is late from the first look that finds it late, also through another state, and not after a
/// look that finds it in time. A clock that was a year ahead for a while leaves no later time.
/// Breaks: the due time is the begin. Another state begins it again. It is never cleared. It stays in
/// the future.
#[test]
fn a_zone_is_late_from_the_look_that_finds_it_so() {
    let (mut schedule, start) = (Schedule::default(), Instant::now());
    let mut late_since = |after, renewal| {
        let found = looked(&mut schedule, start, after, renewal);
        (found.overdue_since, found.due_at)
    };
    let due = RenewalDue::At(wall(15 * DAY));
    let due_at = Some(unix(15 * DAY));
    let before = 15 * DAY - Duration::from_secs(1);
    assert_eq!(late_since(before, serving(1, due)), (None, due_at));
    let first = 20 * DAY;
    let since = Some(unix(first));
    assert_eq!(late_since(first, serving(1, due)), (since, due_at));
    let later = first + minutes(5);
    assert_eq!(late_since(later, serving(1, due)), (since, due_at));
    // Another key file is another state, and a due time of now begins with the lateness.
    let now = serving(2, RenewalDue::Now);
    assert_eq!(late_since(later, now), (since, since));
    let year = 365 * DAY;
    let in_time = serving(3, RenewalDue::At(wall(2 * year)));
    let in_time = Renewal {
        half: Some(wall(2 * year)),
        ..in_time
    };
    assert_eq!(late_since(later, in_time).0, None);
    assert_eq!(late_since(year, serving(4, due)).0, Some(unix(year)));
    assert_eq!(late_since(later, serving(4, due)).0, Some(unix(later)));
}

/// A zone that no renewal can take while it serves is late from half of its days, with no due time.
/// One that is stopped is never late.
/// Break: a zone with no due time is never late.
#[test]
fn a_zone_that_cannot_be_renewed_is_late_too() {
    let (mut schedule, start) = (Schedule::default(), Instant::now());
    let mut found = |after, renewal| looked(&mut schedule, start, after, renewal);
    let before = 15 * DAY - Duration::from_secs(1);
    let lost = || serving(1, RenewalDue::Never);
    assert_eq!(found(before, lost()).overdue_since, None);
    let late = found(15 * DAY, lost());
    let since = Some(unix(15 * DAY));
    assert_eq!((late.overdue_since, late.due_at), (since, None));
    let stopped = found(40 * DAY, renewal_of("own", 2));
    let nothing = ZoneSigningReport {
        apex: String::from("own.test."),
        ..ZoneSigningReport::default()
    };
    assert_eq!(stopped, nothing);
}

/// A server that was off for 20 days warns an hour after its first look, and at once where less than
/// 3 days are left.
/// Break: the lateness counts from the due time.
#[test]
fn a_late_start_gets_its_hour() {
    for (off, is_short) in [(20 * DAY, false), (28 * DAY, true)] {
        let mut schedule = Schedule::default();
        let due = RenewalDue::At(wall(15 * DAY));
        let entry = looked(&mut schedule, Instant::now(), off, serving(1, due));
        let report = SigningReport::default();
        let judged = |after| judge(Some(&entry), &report, unix(off + after));
        let failing = Some(SigningTrouble::RenewalFailing);
        assert_eq!(judged(minutes(60)), failing.filter(|_| is_short));
        assert_eq!(judged(minutes(61)), failing);
    }
}

/// The report says where the task is: before the first look, while it runs, after a stop, and after
/// each other end, also one before its first poll.
/// Breaks: no guard. A stop is a failure. The gauge stays 1.
#[tokio::test(start_paused = true)]
async fn the_end_of_the_task_shows() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let is_running = |value: u8| {
        let line = format!("dns_zone_signing_task_running {value}\n");
        assert!(recorder.handle().render().contains(&line), "{line}");
    };
    for end in ["a stop", "an abort", "an early abort"] {
        let case = Case::new();
        case.hands.put("own", 9 * DAY, Some(20 * DAY));
        let mut case = case.start();
        assert_eq!(case.report.load().task, SigningTask::Starting);
        let report = Arc::clone(&case.report);
        if end != "an early abort" {
            case.until(minutes(1)).await;
            assert_eq!(report.load().task, SigningTask::Running);
            is_running(1);
        }
        let expected = match end {
            "a stop" => {
                case.stop().await;
                SigningTask::Stopped
            }
            _ => {
                let task = case.task.take().unwrap().task;
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                SigningTask::Failed
            }
        };
        assert_eq!(report.load().task, expected, "{end}");
        // What it knew stays, so a reader still judges each version by its own times.
        let known = usize::from(end != "an early abort");
        assert_eq!(report.load().zones.len(), known, "{end}");
        is_running(0);
    }
}

/// A look that panics says so and leaves what an earlier one found, and the next one that works ends
/// that.
/// Breaks: the report does not say it. It never ends. The zones go.
#[tokio::test(start_paused = true)]
async fn a_look_that_panics_shows() {
    let case = Case::new();
    *case.hands.is_broken.lock().unwrap() = true;
    case.hands.put("own", 9 * DAY, Some(20 * DAY));
    let case = case.start();
    case.until(Duration::from_secs(30)).await;
    let first = SigningReport {
        is_blind: true,
        ..Default::default()
    };
    assert_eq!(**case.report.load(), first);
    *case.hands.is_broken.lock().unwrap() = false;
    case.until(minutes(2)).await;
    let seen = SigningReport::clone(&case.report.load());
    assert_eq!((seen.task, seen.is_blind), (SigningTask::Running, false));
    assert_eq!(seen.zones.len(), 1);
    *case.hands.is_broken.lock().unwrap() = true;
    moved(&case.zones);
    case.until(minutes(3)).await;
    let blind = SigningReport::clone(&case.report.load());
    assert!(blind.is_blind);
    assert_eq!(blind.zones, seen.zones);
    case.stop().await;
}

/// Each zone counts in one state, and the first end is the one of all zones. It has no value before
/// the first signed version, and 0 where none is left.
/// Breaks: a zone counts in two states. A state with no zone keeps its last count. The first end is
/// 0 from the start, or it stays after the last version.
#[test]
fn each_zone_has_one_state_in_the_gauge() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let counts = || {
        let text = handle.render();
        let value = |name: &str| {
            let line = text.lines().find_map(|line| line.strip_prefix(name));
            line.map(|value| value.trim().parse::<f64>().unwrap())
        };
        let states = ["fresh", "failing", "ended", "future", "unserved"]
            .map(|state| value(&format!("dns_zone_signing_zones{{state=\"{state}\"}}")).unwrap());
        (
            states,
            value("dns_zone_signing_first_end_timestamp_seconds "),
        )
    };
    let of = |end: Duration, newest: Duration, late: Option<Duration>| ZoneSigningReport {
        serial: Some(1),
        first_end: Some(unix(end)),
        newest_inception: Some(unix(newest)),
        due_at: Some(unix(15 * DAY)),
        overdue_since: late.map(unix),
        ..Default::default()
    };
    let unserved = || ZoneSigningReport {
        due_at: Some(unix(Duration::ZERO)),
        overdue_since: Some(unix(Duration::ZERO)),
        ..Default::default()
    };
    let now = 2 * DAY;
    let zones = [
        ("fresh-1", of(30 * DAY, DAY, None)),
        ("fresh-2", of(30 * DAY, DAY, Some(now))),
        ("failing", of(30 * DAY, DAY, Some(DAY))),
        ("ended", of(DAY, 9 * DAY, Some(DAY))),
        ("future", of(30 * DAY, 9 * DAY, Some(DAY))),
        ("unserved-1", unserved()),
        ("unserved-2", ZoneSigningReport::default()),
    ];
    let zones = zones.map(|(zone, entry)| (zone.to_owned(), entry));
    #[allow(clippy::cast_precision_loss)]
    let first = unix(DAY).value() as f64;
    metrics::with_local_recorder(&recorder, || {
        let mut watch = Watch::new(Arc::default());
        let waits = BTreeMap::from([(String::from("own"), unserved())]);
        watch.publish(waits, wall(now));
        assert_eq!(counts(), ([0.0, 0.0, 0.0, 0.0, 1.0], None));
        watch.publish(BTreeMap::from(zones), wall(now));
        assert_eq!(counts(), ([2.0, 1.0, 1.0, 1.0, 2.0], Some(first)));
        watch.publish(BTreeMap::new(), wall(now));
        assert_eq!(counts(), ([0.0; 5], Some(0.0)));
    });
}

/// The states go on with the time while each look panics.
/// Break: a look that panics measures nothing.
#[test]
fn the_gauge_goes_on_while_each_look_panics() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let is_in = |state: &str| {
        let text = recorder.handle().render();
        for each in ["fresh", "failing", "ended"] {
            let count = u8::from(each == state);
            let line = format!("dns_zone_signing_zones{{state=\"{each}\"}} {count}\n");
            assert!(text.contains(&line), "{state}: {text}");
        }
    };
    let mut schedule = Schedule::default();
    let own = serving(1, RenewalDue::At(wall(15 * DAY)));
    looked(&mut schedule, Instant::now(), DAY, own);
    metrics::with_local_recorder(&recorder, || {
        let mut watch = Watch::new(Arc::default());
        watch.publish(schedule.report(), wall(DAY));
        is_in("fresh");
        watch.publish_blind(wall(15 * DAY + minutes(60)));
        is_in("fresh");
        watch.publish_blind(wall(15 * DAY + minutes(61)));
        is_in("failing");
        watch.publish_blind(wall(30 * DAY));
        is_in("ended");
    });
}
