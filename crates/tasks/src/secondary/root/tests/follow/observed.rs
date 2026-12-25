//! What an operator sees of the local root: the gauges `dns_local_root_in_use` and
//! `dns_local_root_serial`, and the log lines of the look of the task at the slot, after each
//! change of state. Each test counts in a recorder of its own and keeps the log of its thread,
//! which runs the task.

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use crate::aname::testing::Kept;

use super::*;

/// The line of a copy that the walk reads.
const IN_USE: &str = "the local root is in use";

/// The line of a copy that the walk does not read.
const NOT_IN_USE: &str = "the local root is not in use, and the walk asks the root servers";

/// The line of an idle local root.
const IDLE: &str = "the local root is idle";

/// A recorder of the metrics and a keeper of the log, the defaults of the thread of the test
/// while they live.
struct Seen {
    handle: PrometheusHandle,
    kept: Kept,
    _local: ::metrics::LocalRecorderGuard<'static>,
    _log: tracing::subscriber::DefaultGuard,
}

impl Seen {
    fn new() -> Self {
        // The recorder lives to the end of the test run, so the guard can borrow it.
        let recorder: &'static _ = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
        let kept = Kept::default();
        Self {
            handle: recorder.handle(),
            _log: tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO)),
            kept,
            _local: ::metrics::set_default_local_recorder(recorder),
        }
    }

    /// The value of the gauge `name`, or `None` where the exporter shows none.
    fn gauge(&self, name: &str) -> Option<u64> {
        let text = self.handle.render();
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .map(|value| value.trim().parse::<f64>().unwrap() as u64)
    }

    /// The two gauges: whether the walk reads the copy, and the serial in force.
    fn gauges(&self) -> (Option<u64>, Option<u64>) {
        (
            self.gauge("dns_local_root_in_use"),
            self.gauge("dns_local_root_serial"),
        )
    }

    /// The lines of the log that hold `message`.
    fn lines(&self, message: &str) -> Vec<String> {
        self.kept
            .text()
            .lines()
            .filter(|line| line.contains(message))
            .map(String::from)
            .collect()
    }
}

/// An ask of an operator for a try of the local root, `full` or not, and the wait for its answer,
/// which the asker holds while the ask runs.
fn ask(rooted: &Rooted, full: bool) -> tokio::sync::oneshot::Receiver<zone::RefreshAsked> {
    let (answer, answered) = tokio::sync::oneshot::channel();
    rooted
        .asks
        .try_send(zone::RefreshAsk {
            zone: id("root"),
            full,
            root: Some((rooted.live.local_root().since()).value()),
            apex: None,
            reply: Box::new(move |asked| answer.send(asked).is_ok()),
        })
        .unwrap();
    answered
}

/// A root that loads reads 1 with its serial, and logs one line `in use` with the serial and the
/// source, and no warning before it. A new serial in force sets the serial and logs a second line.
/// Break: a line only where the walk starts to read the copy, not for a new serial.
#[tokio::test(start_paused = true)]
async fn a_root_that_loads_is_in_use_with_its_serial_and_its_source() {
    let seen = Seen::new();
    let (source, rooted) = in_force_at_10().await;
    rooted
        .until("the gauges", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    let lines = seen.lines(IN_USE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    let fields = format!("serial=10 source={}", source.address);
    assert!(lines[0].contains(&fields), "{fields} in {}", lines[0]);
    assert!(lines[0].contains(" INFO "), "{}", lines[0]);
    assert_eq!(seen.lines(NOT_IN_USE), Vec::<String>::new());

    tokio::time::sleep(zone::REFRESH_FLOOR).await;
    source.serve(rooted.scratch.zone(11, Fault::None), None);
    let _answered = ask(&rooted, false);
    rooted.tries_end(2).await;
    rooted
        .until("the new serial", |_| seen.gauges() == (Some(1), Some(11)))
        .await;
    let lines = seen.lines(IN_USE);
    assert_eq!(lines.len(), 2, "{}", seen.kept.text());
    assert!(lines[1].contains("serial=11 "), "{}", lines[1]);
}

/// A revision to `forward` reads 0 for both gauges and logs `idle` with `forwarding`, and no
/// warning. Back to `recurse`, the copy of the book reads 1 again, with a line `in use`. Break:
/// idle logged as not in use.
#[tokio::test(start_paused = true)]
async fn an_idle_root_reads_0_and_logs_idle() {
    let seen = Seen::new();
    let (_source, rooted) = in_force_at_10().await;
    rooted
        .until("in use", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    rooted.serve("forward", "resolution = \"forward\"\n");
    rooted
        .until("idle", |_| seen.gauges() == (Some(0), Some(0)))
        .await;
    let lines = seen.lines(IDLE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    assert!(lines[0].contains("reason=\"forwarding\""), "{}", lines[0]);
    assert_eq!(seen.lines(NOT_IN_USE), Vec::<String>::new());

    rooted.serve("recurse", "resolution = \"recurse\"\n");
    rooted
        .until("in use again", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    assert_eq!(seen.lines(IN_USE).len(), 2, "{}", seen.kept.text());
}

/// `dnssec_validation = false` is idle with `not-validating`. Break: the line of idle always says
/// `forwarding`.
#[tokio::test(start_paused = true)]
async fn a_server_that_does_not_validate_logs_idle_not_validating() {
    let seen = Seen::new();
    let (_source, rooted) = in_force_at_10().await;
    rooted.serve(
        "no-validation",
        "resolution = \"recurse\"\ndnssec_validation = false\n",
    );
    rooted
        .until("idle", |rooted| {
            rooted.in_force() == Err(Unused::NotValidating) && seen.gauges() == (Some(0), Some(0))
        })
        .await;
    let lines = seen.lines(IDLE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    assert!(
        lines[0].contains("reason=\"not-validating\""),
        "{}",
        lines[0]
    );
}

/// A local root that `zone.toml` turns off reads 0, and logs no warning and no line `idle`.
/// Break: off logged as not in use.
#[tokio::test(start_paused = true)]
async fn a_root_turned_off_reads_0_and_warns_nothing() {
    let seen = Seen::new();
    let (source, rooted) = in_force_at_10().await;
    rooted.revise(
        "off",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&source], "enabled = false\n"),
        },
    );
    rooted
        .until("off", |rooted| {
            rooted.in_force() == Err(Unused::Off) && seen.gauges() == (Some(0), Some(0))
        })
        .await;
    assert_eq!(seen.lines(NOT_IN_USE), Vec::<String>::new());
    assert_eq!(seen.lines(IDLE), Vec::<String>::new());
}

/// A withdraw of the walk wakes the task with no other event: both gauges read 0 within seconds,
/// well before the longest sleep of the task, and one warning says `withdrawn`. An hour on, a check at the equal serial keeps
/// it withdrawn, and no second warning comes. Break: no wake on a withdraw.
#[tokio::test(start_paused = true)]
async fn a_withdraw_of_the_walk_reads_0_and_warns_once() {
    let seen = Seen::new();
    let (_source, rooted) = in_force_at_10().await;
    rooted
        .until("in use", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    rooted.withdrawn_by_the_walk();
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while seen.gauges() != (Some(0), Some(0)) {
        assert!(tokio::time::Instant::now() < end, "no wake on the withdraw");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let lines = seen.lines(NOT_IN_USE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    assert!(lines[0].contains(" WARN "), "{}", lines[0]);
    assert!(lines[0].contains("reason=\"withdrawn\""), "{}", lines[0]);

    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(rooted.ended() >= 2, "a check ran");
    assert_eq!(rooted.in_force(), Err(Unused::Withdrawn));
    assert_eq!(seen.lines(NOT_IN_USE).len(), 1, "{}", seen.kept.text());
}

/// A clock gate in its grace window holds the copy out of use: 0, with a warning `clock`. The
/// window ends with no event, and the next turn of the task finds the copy in use: 1, with a line
/// `in use`. Break: the look reads a checked clock whatever the gate says.
#[tokio::test(start_paused = true)]
async fn a_clock_in_its_grace_window_holds_the_copy_until_the_window_ends() {
    let seen = Seen::new();
    let gate = Arc::new(ClockGate::new(
        wall_start() - Duration::from_secs(86_400),
        std::time::Instant::now(),
        Duration::from_secs(3_600),
    ));
    let source = Source::new().await;
    let rooted = rooted_gated(
        "root",
        &root_toml(&[&source], ""),
        "resolution = \"recurse\"\n",
        Arc::clone(&gate),
    );
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    rooted.tries_end(1).await;
    rooted
        .until("the clock", |_| !seen.lines(NOT_IN_USE).is_empty())
        .await;
    assert_eq!(seen.gauges(), (Some(0), Some(0)));
    let lines = seen.lines(NOT_IN_USE);
    assert!(lines[0].contains("reason=\"clock\""), "{}", lines[0]);
    // The window ends now by the monotonic clock, which a paused test does not move.
    gate.shorten(Duration::ZERO);
    rooted
        .until("the end of the window", |_| {
            seen.gauges() == (Some(1), Some(10))
        })
        .await;
    assert_eq!(seen.lines(IN_USE).len(), 1, "{}", seen.kept.text());
}

/// A deadline of the copy that passes takes it out of use at the next turn of the task: both
/// gauges 0, with a warning `expired`. Break: the serial of a copy out of use kept in the gauge.
#[tokio::test(start_paused = true)]
async fn a_deadline_that_passes_reads_0_and_warns_expired() {
    let seen = Seen::new();
    let (_source, rooted) = in_force_at_10().await;
    rooted
        .until("in use", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    let held = rooted.live.local_root().copy().cloned().unwrap();
    held.deadline()
        .set(rooted.shared.wall.now() + Duration::from_secs(120));
    rooted
        .until("the deadline", |_| seen.gauges() == (Some(0), Some(0)))
        .await;
    let lines = seen.lines(NOT_IN_USE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    assert!(lines[0].contains("reason=\"expired\""), "{}", lines[0]);
}

/// A deleted local root reads 0 for both gauges, and logs no warning. Break: the look of a
/// deleted root read from the slot and logged, which warns `unloaded`.
#[tokio::test(start_paused = true)]
async fn a_deleted_root_reads_0_and_warns_nothing() {
    let seen = Seen::new();
    let (_source, rooted) = in_force_at_10().await;
    rooted
        .until("in use", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    rooted.revise("delete", Payload::DeleteFile { path: meta("root") });
    rooted
        .until("the delete", |rooted| {
            rooted.in_force() == Err(Unused::Unloaded) && seen.gauges() == (Some(0), Some(0))
        })
        .await;
    assert_eq!(seen.lines(NOT_IN_USE), Vec::<String>::new());
}

/// A local root made while the resolver forwards holds no copy, and a source that serves nothing
/// gives it none. A revision to `recurse` makes it usable with no copy: the slot reports
/// `unloaded`, the reason that the walk counts and the read shows, not `forwarding`, and the look
/// warns `unloaded`. Break: no write of the slot where the book holds no copy.
#[tokio::test(start_paused = true)]
async fn a_root_that_becomes_usable_with_no_copy_reports_unloaded() {
    let seen = Seen::new();
    let source = Source::new().await;
    let rooted = rooted_at(
        "root",
        &root_toml(&[&source], ""),
        "resolution = \"forward\"\n",
    );
    rooted
        .until("idle", |rooted| {
            rooted.in_force() == Err(Unused::Forwarding) && !seen.lines(IDLE).is_empty()
        })
        .await;
    rooted.serve("recurse", "resolution = \"recurse\"\n");
    rooted
        .until("unloaded", |rooted| {
            rooted.in_force() == Err(Unused::Unloaded) && !seen.lines(NOT_IN_USE).is_empty()
        })
        .await;
    let report = rooted.slot.report(rooted.shared.wall.now(), None);
    assert_eq!(report.unused, Some(Unused::Unloaded));
    assert_eq!(rooted.book(), None);
    let lines = seen.lines(NOT_IN_USE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    assert!(lines[0].contains("reason=\"unloaded\""), "{}", lines[0]);
    assert_eq!(seen.gauges(), (Some(0), Some(0)));
}

/// A panic of the loop of the task sets both gauges to 0, as each other end of the task does,
/// while the copy stays in the slot. Break: no zeros of the gauges of the local root at the end
/// of the task.
#[tokio::test(start_paused = true)]
async fn the_gauges_read_zero_once_the_loop_panics() {
    let seen = Seen::new();
    let (_source, rooted) = in_force_at_10().await;
    rooted
        .until("in use", |_| seen.gauges() == (Some(1), Some(10)))
        .await;
    let next = rooted.shared.hooks.turns.load(Ordering::SeqCst) + 1;
    rooted.shared.hooks.panic_turn.store(next, Ordering::SeqCst);
    rooted
        .until("the panic of the loop", |_| {
            seen.gauges() == (Some(0), Some(0))
        })
        .await;
    assert!(rooted.shared.hooks.turns.load(Ordering::SeqCst) >= next);
    assert_eq!(rooted.in_force(), Ok(10));
}

/// A copy of the book whose index does not build, after `forward` and back to `recurse`: no copy
/// goes in force, and the slot reports `unloaded`, not `forwarding`, with one warning. The source
/// refuses, so no try puts a copy in force, and the book keeps its copy. Break: no write of the
/// slot at the join of an index that did not build.
#[tokio::test(start_paused = true)]
async fn a_copy_of_the_book_that_does_not_build_reports_unloaded() {
    let seen = Seen::new();
    let (source, rooted) = in_force_at_10().await;
    rooted.serve("forward", "resolution = \"forward\"\n");
    rooted
        .until("idle", |rooted| {
            rooted.in_force() == Err(Unused::Forwarding)
        })
        .await;
    rooted.shared.hooks.fail_index.store(true, Ordering::SeqCst);
    source.serve(Vec::new(), None);
    rooted.serve("recurse", "resolution = \"recurse\"\n");
    rooted
        .until("unloaded", |rooted| {
            rooted.in_force() == Err(Unused::Unloaded) && !seen.lines(NOT_IN_USE).is_empty()
        })
        .await;
    assert!(rooted.shared.hooks.indexes.load(Ordering::SeqCst) >= 1);
    assert_eq!(rooted.book(), Some(10));
    let lines = seen.lines(NOT_IN_USE);
    assert_eq!(lines.len(), 1, "{}", seen.kept.text());
    assert!(lines[0].contains("reason=\"unloaded\""), "{}", lines[0]);
}

/// A new local root whose source holds no copy: the follow asks the slot at 1970 for what it holds,
/// and the look of the task at its turn is a timed look. So the slot keeps the wall time of the
/// look of the task as the time out of use, not 1970. Break: the look of the task left on the
/// pure report, which moves no time.
#[tokio::test(start_paused = true)]
async fn the_look_of_the_task_counts_the_time_out_of_use() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    rooted
        .until("a timed look out of use", |rooted| {
            rooted
                .slot
                .report(SystemTime::UNIX_EPOCH, None)
                .out_since
                .is_some()
        })
        .await;
    let since = rooted
        .slot
        .report(SystemTime::UNIX_EPOCH, None)
        .out_since
        .unwrap();
    assert!(since.at >= wall_start(), "{since:?}");
}

/// A secondary at the id `root` that a revision makes the local root while the resolver forwards:
/// the follow knows the id and its token, and the report names no local root, because the task
/// does not follow it. Once the resolver walks again, the report names it with the token of the
/// state. Break: the local root of the report taken from what the follow knows alone.
#[tokio::test(start_paused = true)]
async fn the_report_names_the_local_root_only_while_the_task_follows_it() {
    let (source, rooted) = in_force_at_10().await;
    let named = |rooted: &Rooted| rooted.tries.load().root.clone();
    rooted
        .until("the local root in the report", |rooted| {
            named(rooted).is_some()
        })
        .await;
    rooted.revise(
        "secondary",
        Payload::ReplaceFile {
            path: meta("root"),
            content: format!(
                "name = \"example\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                source.address
            ),
        },
    );
    rooted
        .until("the secondary in the report", |rooted| {
            named(rooted).is_none() && rooted.tries.load().zones.contains_key(&id("root"))
        })
        .await;
    rooted.revise(
        "root-forwarding",
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: meta("root"),
                content: root_toml(&[&source], ""),
            },
            Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: String::from("resolution = \"forward\"\n"),
            },
        ]),
    );
    rooted
        .until("the idle local root", |rooted| {
            rooted.in_force() == Err(Unused::Forwarding)
        })
        .await;
    // Turns of the task after the sync, each of which can publish its report.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(named(&rooted), None, "{:?}", rooted.tries.load());
    rooted.serve("recurse", "resolution = \"recurse\"\n");
    let since = rooted.live.local_root().since();
    rooted
        .until("the followed local root", |rooted| {
            named(rooted)
                == Some(zone::copy::RootFollowed {
                    id: id("root"),
                    since: since.value(),
                })
        })
        .await;
}
