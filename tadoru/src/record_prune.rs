//! What the binary makes of the prunes of a tick, of the record changes (task 9b of
//! `09-authoritative-zones/07-zone-types.md`) and of the ledger (task L2b2 of
//! `10-dynamic-updates-later.md`): the counters of their batches, the gauge of the start hold of
//! the ledger, and one warning at most an hour for each kind that fails.
//!
//! The rounds run in `config` ([`ConfigManager::prune_rounds`]), at each tick of the timer of the
//! checkpoints, after the checkpoint, and once at the start ([`at_start`]). Each batch gives an
//! event, in the order the batches ran. A committed batch of the window or the audit counts its
//! rows in `dns_record_changes_pruned_total`, and a failed one counts in
//! `dns_record_changes_prune_failures_total`. A committed batch of the ledger counts the rows it
//! deleted, stamped and capped, and a failed one counts in `dns_ledger_prune_failures_total`.
//! Each batch of the ledger, committed or failed, sets `dns_ledger_prune_start_hold` to 1 inside
//! the start hold and to 0 after it, from the phase that the frame of the process gives.

use std::time::{Duration, Instant};

use config::ConfigManager;
use config::command::{HoldPhase, PruneEvent, PruneKind, Rounds, RoundsEnd};
use metrics::{counter, gauge};
use pipeline::telemetry;

/// The time between two warnings of one kind, where no batch of that kind commits between them.
pub(crate) const WARNING_EVERY: Duration = Duration::from_secs(60 * 60);

/// The time of the last warning of each kind. A committed batch of a kind clears its time, so the
/// next failure warns at once.
#[derive(Debug, Default)]
pub(crate) struct Warnings {
    window: Option<Instant>,
    audit: Option<Instant>,
    ledger: Option<Instant>,
}

impl Warnings {
    fn last(&mut self, kind: PruneKind) -> &mut Option<Instant> {
        match kind {
            PruneKind::Window => &mut self.window,
            PruneKind::Audit => &mut self.audit,
            PruneKind::Ledger => &mut self.ledger,
        }
    }

    /// Count each event of `events`, in order, and give the warnings that are due at `now`, each
    /// with its kind and its error. The caller logs them.
    pub(crate) fn report(
        &mut self,
        events: &[PruneEvent],
        now: Instant,
    ) -> Vec<(PruneKind, String)> {
        let mut warnings = Vec::new();
        for event in events {
            count(event);
            let last = self.last(event.kind);
            match &event.outcome {
                Ok(_) => *last = None,
                Err(error) => {
                    let due =
                        last.is_none_or(|at| now.saturating_duration_since(at) >= WARNING_EVERY);
                    if due {
                        *last = Some(now);
                        warnings.push((event.kind, error.to_string()));
                    }
                }
            }
        }
        warnings
    }

    /// The lines to log for `rounds` at `now`, in order, with the events counted: a line at debug
    /// for a tick that ran no batch, with why; a warning for each kind that is due; and an error
    /// where a batch panicked, after its commit or before it.
    pub(crate) fn lines(&mut self, rounds: &Rounds, now: Instant) -> Vec<Line> {
        let mut lines = Vec::new();
        if rounds.events.is_empty() {
            let why = match &rounds.end {
                RoundsEnd::Busy => Some("an update waits"),
                RoundsEnd::Budget => Some("the budget of the tick is spent"),
                RoundsEnd::Closed => Some("the applier is closed"),
                RoundsEnd::Done | RoundsEnd::Panicked(_) => None,
            };
            lines.extend(why.map(Line::NoBatch));
        }
        lines.extend(
            self.report(&rounds.events, now)
                .into_iter()
                .map(|(kind, error)| Line::Failed(kind, error)),
        );
        if let RoundsEnd::Panicked(text) = &rounds.end {
            lines.push(Line::Stopped(text.clone()));
        }
        lines
    }

    /// [`Warnings::lines`] of `rounds`, logged.
    pub(crate) fn log(&mut self, rounds: &Rounds, now: Instant) {
        for line in self.lines(rounds, now) {
            match line {
                Line::NoBatch(why) => {
                    tracing::debug!(why, "the prunes of a tick ran no batch, because {why}")
                }
                Line::Failed(PruneKind::Ledger, error) => tracing::warn!(
                    kind = PruneKind::Ledger.label(),
                    %error,
                    "the prune of the ledger failed, and the next tick tries again: {error}"
                ),
                Line::Failed(kind, error) => tracing::warn!(
                    kind = kind.label(),
                    %error,
                    "the prune of the record changes ({}) failed, and the next tick tries again: \
                     {error}",
                    kind.label()
                ),
                Line::Stopped(text) => tracing::error!(
                    "the prunes of a tick stopped, and the next tick tries again: {text}"
                ),
            }
        }
    }
}

/// One line that the prunes of a tick log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    /// At debug: the tick ran no batch, and why.
    NoBatch(&'static str),
    /// A warning: the kind failed, with the error, at most once an hour.
    Failed(PruneKind, String),
    /// An error: a batch panicked, with what the panic said.
    Stopped(String),
}

/// Count `event` by its kind (review LPP-010). A commit of the ledger counts the rows it deleted,
/// stamped and capped, and a failure counts once. Each sets the gauge of the start hold from the
/// phase of the event, which config reads at the end of every batch of the ledger, committed,
/// failed or panicked, so the gauge is the state of the hold at the last batch (reviews L2N-007b,
/// L2B-001, L2BF-001). An event with no phase, of another kind, leaves the gauge.
fn count(event: &PruneEvent) {
    let rows = |rows: usize| u64::try_from(rows).unwrap_or(u64::MAX);
    if let Some(phase) = event.marked.hold {
        let held = match phase {
            HoldPhase::Held => 1.0,
            HoldPhase::Open => 0.0,
        };
        gauge!(telemetry::LEDGER_PRUNE_START_HOLD).set(held);
    }
    match (event.kind, &event.outcome) {
        (PruneKind::Ledger, Ok(deleted)) => {
            counter!(telemetry::LEDGER_ROWS_PRUNED).increment(rows(*deleted));
            counter!(telemetry::LEDGER_ROWS_STAMPED).increment(rows(event.marked.stamped));
            counter!(telemetry::LEDGER_ROWS_CAPPED).increment(rows(event.marked.capped));
        }
        (PruneKind::Ledger, Err(_)) => counter!(telemetry::LEDGER_PRUNE_FAILURES).increment(1),
        (kind, Ok(deleted)) => counter!(telemetry::RECORD_CHANGES_PRUNED, "kind" => kind.label())
            .increment(rows(*deleted)),
        (kind, Err(_)) => {
            counter!(telemetry::RECORD_CHANGES_PRUNE_FAILURES, "kind" => kind.label()).increment(1)
        }
    }
}

/// One batch of each prune at the start, right after the recovery and the replay publish the
/// running revision, and before the updates and the timer of the checkpoints start: so the audit
/// reads the bases of the revision that runs, and nothing else writes yet. The warnings go on to
/// the timer, so a failure at the start and at the first tick warns once (review F9-003).
///
/// The gauge of the start hold reads 1 before the first batch, because the hold is in force from
/// the start of the process, so a start batch that panics or finds the applier closed still shows
/// it (review L2B-001).
pub(crate) fn at_start(manager: &ConfigManager) -> Warnings {
    at_start_with(manager, &crate::unix_time)
}

/// [`at_start`] with the wall clock `clock`, which a test reads the gauge in, as the first batch
/// reads its clock (review L2BF-003).
fn at_start_with(manager: &ConfigManager, clock: &dyn Fn() -> i64) -> Warnings {
    gauge!(telemetry::LEDGER_PRUNE_START_HOLD).set(1.0);
    let rounds = manager.prune_at_start(clock);
    let mut warnings = Warnings::default();
    warnings.log(&rounds, Instant::now());
    warnings
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    mod rounds;

    fn event(kind: PruneKind, outcome: Result<usize, &str>) -> PruneEvent {
        PruneEvent {
            kind,
            outcome: outcome.map_err(|text| config::command::PruneFailure::Store(text.to_owned())),
            marked: Default::default(),
        }
    }

    /// A committed batch of the ledger that deleted `deleted`, stamped `stamped`, capped `capped`,
    /// in the phase `phase` of the start hold.
    fn ledger(deleted: usize, stamped: usize, capped: usize, phase: HoldPhase) -> PruneEvent {
        PruneEvent {
            marked: config::command::Marked {
                stamped,
                capped,
                hold: Some(phase),
            },
            ..event(PruneKind::Ledger, Ok(deleted))
        }
    }

    /// A batch of the ledger that failed with `error`, in the phase `phase` of the start hold.
    fn failed_ledger(error: &str, phase: HoldPhase) -> PruneEvent {
        PruneEvent {
            marked: config::command::Marked {
                hold: Some(phase),
                ..Default::default()
            },
            ..event(PruneKind::Ledger, Err(error))
        }
    }

    /// The value of the sample `series`, the name with its labels as the exporter writes them, read
    /// from a whole line of `text`, so a value of 1,000 does not read as 100 (review L2-005).
    fn sample(text: &str, series: &str) -> Option<f64> {
        text.lines()
            .filter_map(|line| line.rsplit_once(' '))
            .find(|(name, _)| *name == series)
            .map(|(_, value)| value.parse().unwrap())
    }

    /// A committed batch counts its rows, a failed batch counts once, by kind. The ledger counts
    /// the rows it deleted, stamped and capped in counters of its own, with no label, and a failed
    /// batch of the ledger counts in its failures alone (review L2BA-005). A plain test, because
    /// the recorder is installed for this thread. Breaks: the stamps counted as deletes, and the
    /// ledger counted with the record changes.
    #[test]
    fn the_counters_count_commits_and_failures_by_kind() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let events = [
            event(PruneKind::Window, Ok(100)),
            event(PruneKind::Audit, Err("a test")),
            event(PruneKind::Window, Ok(40)),
            ledger(100, 900, 0, HoldPhase::Open),
            failed_ledger("the disk", HoldPhase::Open),
            ledger(7, 0, 3, HoldPhase::Open),
        ];
        metrics::with_local_recorder(&recorder, || {
            Warnings::default().report(&events, Instant::now());
        });
        let text = handle.render();
        for (series, value) in [
            (r#"dns_record_changes_pruned_total{kind="window"}"#, 140.0),
            (
                r#"dns_record_changes_prune_failures_total{kind="audit"}"#,
                1.0,
            ),
            ("dns_ledger_rows_pruned_total", 107.0),
            ("dns_ledger_rows_stamped_total", 900.0),
            ("dns_ledger_rows_capped_total", 3.0),
            ("dns_ledger_prune_start_hold", 0.0),
            ("dns_ledger_prune_failures_total", 1.0),
        ] {
            assert_eq!(sample(&text, series), Some(value), "{series} in {text}");
        }
        assert!(!text.contains(r#"kind="ledger""#), "{text}");
        assert_eq!(
            sample(&text, r#"dns_record_changes_pruned_total{kind="audit"}"#),
            None,
            "a failed batch counts no rows: {text}"
        );
    }

    /// The gauge of the start hold follows the phase of each batch of the ledger, committed or
    /// failed: 1 inside the hold and 0 after it, also for a failure and for a commit that deleted
    /// nothing (reviews L2N-007b, L2B-001, L2BA-002), and for a batch that panicked, which has its
    /// phase too. An event with no phase leaves it. Breaks: a failure that leaves the gauge, a
    /// gauge set from the deletes, and a gauge set by an event with no phase.
    #[test]
    fn the_gauge_follows_the_phase_of_each_batch_of_the_ledger() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let mut warnings = Warnings::default();
        let now = Instant::now();
        let gauge = || sample(&handle.render(), "dns_ledger_prune_start_hold");
        metrics::with_local_recorder(&recorder, || {
            warnings.report(&[failed_ledger("the disk", HoldPhase::Held)], now);
            assert_eq!(gauge(), Some(1.0), "a failure inside the hold");
            warnings.report(&[failed_ledger("the disk", HoldPhase::Open)], now);
            assert_eq!(gauge(), Some(0.0), "a failure past the hold");
            warnings.report(&[ledger(0, 1_000, 0, HoldPhase::Held)], now);
            assert_eq!(gauge(), Some(1.0));
            warnings.report(&[ledger(0, 0, 0, HoldPhase::Open)], now);
            assert_eq!(
                gauge(),
                Some(0.0),
                "a commit past the hold that deleted nothing"
            );
            warnings.report(
                &[failed_ledger("the batch stopped: a test", HoldPhase::Held)],
                now,
            );
            assert_eq!(gauge(), Some(1.0), "a panic inside the hold");
            warnings.report(&[event(PruneKind::Window, Ok(3))], now);
            assert_eq!(gauge(), Some(1.0), "no phase leaves the gauge");
            warnings.report(
                &[failed_ledger("the batch stopped: a test", HoldPhase::Open)],
                now,
            );
            assert_eq!(gauge(), Some(0.0), "a panic past the hold");
            let text = handle.render();
            assert_eq!(sample(&text, "dns_ledger_prune_failures_total"), Some(4.0));
        });
    }

    /// The ledger warns once an hour with a time of its own, and a commit of the ledger, even one
    /// that deletes nothing inside the hold, clears it. Breaks: the ledger left out of the
    /// warnings, and the time of the ledger shared with another kind.
    #[test]
    fn the_ledger_warns_once_an_hour_and_again_after_a_commit() {
        let mut warnings = Warnings::default();
        let start = Instant::now();
        let failed = |kind| event(kind, Err("the disk"));
        let minute = start + Duration::from_secs(60);
        assert_eq!(
            warnings.report(&[failed(PruneKind::Ledger)], start),
            [(PruneKind::Ledger, String::from("the disk"))]
        );
        assert!(
            warnings
                .report(&[failed(PruneKind::Ledger)], minute)
                .is_empty()
        );
        assert_eq!(
            warnings.report(&[failed(PruneKind::Window)], minute).len(),
            1
        );
        let cleared = [ledger(0, 5, 0, HoldPhase::Held), failed(PruneKind::Ledger)];
        assert_eq!(warnings.report(&cleared, minute).len(), 1);
    }

    /// One warning an hour for each kind: a second failure within the hour logs nothing, one past
    /// it logs again, and a committed batch of the kind clears it, so the next failure warns at
    /// once, in the same tick too. The kinds keep their own times. Breaks: a commit that clears
    /// nothing; one time for both kinds.
    #[test]
    fn a_kind_warns_once_an_hour_and_again_after_a_commit() {
        let mut warnings = Warnings::default();
        let start = Instant::now();
        let failed = |kind| event(kind, Err("the disk"));
        let kinds = |given: Vec<(PruneKind, String)>| -> Vec<PruneKind> {
            given.into_iter().map(|(kind, _)| kind).collect()
        };
        assert_eq!(
            kinds(warnings.report(&[failed(PruneKind::Window)], start)),
            [PruneKind::Window]
        );
        let minute = start + Duration::from_secs(60);
        assert!(
            warnings
                .report(&[failed(PruneKind::Window)], minute)
                .is_empty()
        );
        assert_eq!(
            kinds(warnings.report(&[failed(PruneKind::Audit)], minute)),
            [PruneKind::Audit]
        );
        let later = start + WARNING_EVERY;
        assert_eq!(
            kinds(warnings.report(&[failed(PruneKind::Window)], later)),
            [PruneKind::Window]
        );
        let tick = [event(PruneKind::Window, Ok(100)), failed(PruneKind::Window)];
        assert_eq!(
            kinds(warnings.report(&tick, later + Duration::from_secs(60))),
            [PruneKind::Window]
        );
        assert!(
            warnings
                .report(&[failed(PruneKind::Audit)], later)
                .is_empty()
        );
        let given = warnings.report(&[failed(PruneKind::Audit)], minute + WARNING_EVERY);
        assert_eq!(given, [(PruneKind::Audit, String::from("the disk"))]);
    }

    fn rounds(events: Vec<PruneEvent>, end: RoundsEnd) -> Rounds {
        Rounds { events, end }
    }

    /// A tick that ran no batch gives one line at debug with why: an update waits, the budget is
    /// spent, or the applier is closed. A tick that ran a batch, or that had no arm, gives none
    /// (review F9-008). Break: the line of a tick with no batch taken out.
    #[test]
    fn a_tick_that_ran_no_batch_says_why() {
        let mut warnings = Warnings::default();
        let now = Instant::now();
        for (end, why) in [
            (RoundsEnd::Busy, "an update waits"),
            (RoundsEnd::Budget, "the budget of the tick is spent"),
            (RoundsEnd::Closed, "the applier is closed"),
        ] {
            assert_eq!(
                warnings.lines(&rounds(Vec::new(), end), now),
                [Line::NoBatch(why)]
            );
        }
        assert!(
            warnings
                .lines(&rounds(Vec::new(), RoundsEnd::Done), now)
                .is_empty()
        );
        let ran = rounds(vec![event(PruneKind::Window, Ok(1))], RoundsEnd::Busy);
        assert!(warnings.lines(&ran, now).is_empty());
    }

    /// A batch that panicked gives an error line with what the panic said, after the count of
    /// what it committed (review F9-002).
    #[test]
    fn a_panic_of_a_batch_gives_an_error_line() {
        let mut warnings = Warnings::default();
        let stopped = rounds(
            vec![event(PruneKind::Audit, Ok(3))],
            RoundsEnd::Panicked(String::from("a test")),
        );
        assert_eq!(
            warnings.lines(&stopped, Instant::now()),
            [Line::Stopped(String::from("a test"))]
        );
    }

    /// A failure at the start and the same failure at the first tick, seconds later, warn once:
    /// the start hands its warnings to the timer (review F9-003). Break: a timer that starts its
    /// own.
    #[test]
    fn a_failure_at_the_start_and_at_the_first_tick_warns_once() {
        let mut warnings = Warnings::default();
        let start = Instant::now();
        let failed = rounds(
            vec![event(PruneKind::Audit, Err("the bases"))],
            RoundsEnd::Done,
        );
        assert_eq!(
            warnings.lines(&failed, start),
            [Line::Failed(PruneKind::Audit, String::from("the bases"))]
        );
        assert!(
            warnings
                .lines(&failed, start + Duration::from_secs(2))
                .is_empty()
        );
    }
}
