//! The task that watches for the witness of a set clock, and the gate the binary builds.
//!
//! The gate reads three things: the build floor, the grace window, and whether a time client set
//! the clock. Nothing here reads a network. It is one `stat` call a second, and it stops calling
//! once the witness appears. The same tick sets the gauge `dns_clock_state`.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use metrics::gauge;
use pipeline::telemetry;
use tadoru_core::{Clock, ClockGate};

/// How often the task looks for the witness file, and reads the verdict to log a change.
const EVERY: Duration = Duration::from_secs(1);

/// The floor the build wrote in: a time this binary cannot come before.
///
/// `tadoru/build.rs` takes the earlier of `SOURCE_DATE_EPOCH` and the build clock, less one day.
/// A value that does not parse reads as 1970, which trusts every clock, and the log line of the task
/// says so.
pub fn floor() -> SystemTime {
    let seconds = env!("TADORU_CLOCK_FLOOR").parse::<u64>().unwrap_or(0);
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The later of `wall` and the floor, for a choice made once at the start with a clock not yet set.
pub fn floored(wall: SystemTime) -> SystemTime {
    wall.max(floor())
}

/// The gate this process runs with, from the floor and the grace window of `node.toml`.
pub fn gate(window: Duration) -> Arc<ClockGate> {
    Arc::new(ClockGate::new(floor(), Instant::now(), window))
}

/// Watch for the witness, and log each change of the verdict.
///
/// The path comes from the live `node.toml` on each tick, so a new revision takes effect at the next
/// second. The first time the file exists, the gate is told and the watch ends: `/run` is not
/// cleared while the machine runs, so a witness never goes away. The task then reads the verdict
/// once a second, to set the gauge and to log a change.
pub fn watch(gate: Arc<ClockGate>, live: Arc<settings::Live>) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(EVERY);
        let mut said: Option<Clock> = None;
        let mut witnessed = false;
        loop {
            every.tick().await;
            let snapshot = live.snapshot();
            if !witnessed
                && let Some(path) = snapshot.node.clock_synchronized_file()
                && path.exists()
            {
                gate.witness();
                witnessed = true;
            }
            let now = SystemTime::now();
            let verdict = gate.clock(now, Instant::now());
            // Every second rather than on a change, because the exporter may start after the
            // first verdict, and a gauge written before it exists is lost.
            for state in Clock::ALL {
                gauge!(telemetry::CLOCK_STATE, "state" => state.as_str())
                    .set(f64::from(u8::from(state == verdict)));
            }
            if said != Some(verdict) {
                report(verdict, witnessed, &gate, now);
                said = Some(verdict);
            }
        }
    });
}

/// The active revision with the witness file that it names, for the zone clock, and no file before
/// a revision is active. [`watch`] begins before that, so its first looks go to the default file,
/// and the gate keeps what they saw: the edits that the start judges need it that early. A
/// signature must not rest on that file where the revision names another one, so the zone clock looks on its
/// own.
pub fn active_witness(
    live: Arc<settings::Live>,
) -> impl Fn() -> (tadoru_core::Revision, Option<std::path::PathBuf>) + Send + Sync + 'static {
    move || {
        let snapshot = live.snapshot();
        let active = snapshot.revision.value() != settings::Live::NOTHING_PUBLISHED;
        let file = snapshot.node.clock_synchronized_file();
        let file = file.filter(|_| active).map(std::path::Path::to_path_buf);
        (snapshot.revision, file)
    }
}

/// One line per change of the verdict, by the table of the clock sanity gate.
fn report(verdict: Clock, witnessed: bool, gate: &ClockGate, now: SystemTime) {
    let report = gate.report(now, Instant::now());
    match verdict {
        Clock::Unconfirmed => tracing::info!(
            grace_left = ?report.grace_left,
            "no time client set the clock yet, so a signed name outside the grace names that fails on its times answers SERVFAIL"
        ),
        Clock::Wrong if witnessed => tracing::warn!(
            floor = ?report.floor,
            wall = ?report.wall,
            "a time client set the clock and it reads earlier than this build, so one of the two times is wrong"
        ),
        Clock::Wrong => tracing::warn!(
            floor = ?report.floor,
            wall = ?report.wall,
            "the clock reads earlier than this build, so no signature can be judged and signed names outside the grace names fail"
        ),
        Clock::Synchronized => {
            tracing::info!("a time client set the clock, and every signed name is validated")
        }
        Clock::Assumed => tracing::warn!(
            "the grace window ended with no time client, and signature times are judged against this clock as it reads"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The floor the build wrote is earlier than the clock of this test run, and later than the
    /// start of this project. A build script that wrote nothing usable would fail the second half.
    #[test]
    fn the_floor_is_earlier_than_now_and_later_than_this_project() {
        let floor = floor();
        assert!(floor < SystemTime::now(), "the floor is in the past");
        let project = UNIX_EPOCH + Duration::from_secs(1_756_684_800);
        assert!(floor > project, "and later than 2026-09-01");
    }

    /// A board that starts in 1970 keeps both live root keys, because the anchors read the floor.
    /// Without it the list was empty, and every signed name failed until a restart.
    #[test]
    fn a_clock_at_1970_keeps_the_root_keys() {
        let wall = resolver::TrustAnchors::built_in(UNIX_EPOCH);
        assert!(wall.dnskeys().is_empty(), "the wall clock alone drops them");
        let kept = resolver::TrustAnchors::built_in(floored(UNIX_EPOCH));
        assert_eq!(kept.dnskeys().len(), 2);
        let later = SystemTime::now() + Duration::from_secs(3600);
        assert_eq!(
            floored(later),
            later,
            "a clock past the floor is read as it is"
        );
    }

    /// The zone clock takes no witness before a revision is active, though the settings of the start
    /// name one, and then the file of each revision that becomes active.
    #[test]
    fn the_zone_clock_asks_the_file_of_the_active_revision() {
        let dir = tempfile::tempdir().unwrap();
        let (file, other) = (dir.path().join("set"), dir.path().join("other"));
        let snapshot = |revision, path: &std::path::Path| {
            let text = format!("clock_synchronized_file = \"{}\"\n", path.display());
            let toml = dir.path().join("node.toml");
            std::fs::write(&toml, text).unwrap();
            let node = settings::Node::read(&toml).unwrap();
            settings::Snapshot {
                revision: tadoru_core::Revision::new(revision),
                node,
                ..settings::Snapshot::clone(&settings::Live::starting().snapshot())
            }
        };
        let live = Arc::new(settings::Live::new(snapshot(0, &other)));
        let witness = active_witness(Arc::clone(&live));
        assert_eq!(witness().1, None, "no revision is active");
        for (revision, path) in [(1, &file), (2, &other)] {
            live.publish(snapshot(revision, path));
            let active = tadoru_core::Revision::new(revision);
            assert_eq!(witness(), (active, Some(path.clone())));
        }
    }

    /// The server gives the zone clock that file and nothing else. The verdict shows in no answer
    /// of the server yet, so this reads the call.
    #[test]
    fn the_server_gives_the_zone_clock_the_file_of_the_active_revision() {
        let source = include_str!("main.rs");
        let mut calls = source.split("= zone_clock::start(").skip(1);
        let (call, _) = calls.next().unwrap().split_once(");\n").unwrap();
        let given: Vec<&str> = call.lines().map(str::trim).collect();
        assert_eq!(
            given[4], "clock::active_witness(Arc::clone(live)),",
            "{call}"
        );
        assert_eq!(calls.count(), 0, "one start");
    }

    /// The gate this process runs with reads that floor: a clock before it is wrong.
    #[test]
    fn the_gate_refuses_a_clock_before_the_floor() {
        let gate = gate(Duration::ZERO);
        let now = Instant::now();
        assert_eq!(
            gate.clock(floor() - Duration::from_secs(1), now),
            Clock::Wrong
        );
        assert_eq!(gate.clock(SystemTime::now(), now), Clock::Assumed);
    }
}
