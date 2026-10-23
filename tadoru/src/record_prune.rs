//! What the binary makes of the prunes of the record changes (task 9b of
//! `09-authoritative-zones/07-zone-types.md`, plan 2 of task 9): the counters of their batches,
//! and one warning at most an hour for each kind that fails.
//!
//! The rounds run in `config` ([`ConfigManager::prune_rounds`]), at each tick of the timer of the
//! checkpoints, after the checkpoint, and once at the start ([`at_start`]). Each batch gives an
//! event, in the order the batches ran. A committed batch counts its rows in
//! `dns_record_changes_pruned_total`, and a failed one counts in
//! `dns_record_changes_prune_failures_total`. The events of the ledger of ADR-157 are L2's.

use std::time::{Duration, Instant};

use config::ConfigManager;
use config::command::{PruneEvent, PruneKind, Rounds, RoundsEnd};
use metrics::counter;
use pipeline::telemetry;

/// The time between two warnings of one kind, where no batch of that kind commits between them.
pub(crate) const WARNING_EVERY: Duration = Duration::from_secs(60 * 60);

/// The time of the last warning of each kind, the window and the audit. A committed batch of a
/// kind clears its time, so the next failure warns at once.
#[derive(Debug, Default)]
pub(crate) struct Warnings {
    window: Option<Instant>,
    audit: Option<Instant>,
}

impl Warnings {
    fn last(&mut self, kind: PruneKind) -> Option<&mut Option<Instant>> {
        match kind {
            PruneKind::Window => Some(&mut self.window),
            PruneKind::Audit => Some(&mut self.audit),
            PruneKind::Ledger => None,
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
            let Some(last) = self.last(event.kind) else {
                continue;
            };
            let kind = event.kind.label();
            match &event.outcome {
                Ok(rows) => {
                    counter!(telemetry::RECORD_CHANGES_PRUNED, "kind" => kind)
                        .increment(u64::try_from(*rows).unwrap_or(u64::MAX));
                    *last = None;
                }
                Err(error) => {
                    counter!(telemetry::RECORD_CHANGES_PRUNE_FAILURES, "kind" => kind).increment(1);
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
                Line::NoBatch(why) => tracing::debug!(
                    why,
                    "the prune of the record changes ran no batch in this tick, because {why}"
                ),
                Line::Failed(kind, error) => tracing::warn!(
                    kind = kind.label(),
                    %error,
                    "the prune of the record changes ({}) failed, and the next tick tries again: \
                     {error}",
                    kind.label()
                ),
                Line::Stopped(text) => tracing::error!(
                    "the prune of the record changes stopped, and the next tick tries again: {text}"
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

/// One batch of each prune at the start, right after the recovery and the replay publish the
/// running revision, and before the updates and the timer of the checkpoints start: so the audit
/// reads the bases of the revision that runs, and nothing else writes yet. The warnings go on to
/// the timer, so a failure at the start and at the first tick warns once (review F9-003).
pub(crate) fn at_start(manager: &ConfigManager) -> Warnings {
    let rounds = manager.prune_at_start(&crate::unix_time);
    let mut warnings = Warnings::default();
    warnings.log(&rounds, Instant::now());
    warnings
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn event(kind: PruneKind, outcome: Result<usize, &str>) -> PruneEvent {
        PruneEvent {
            kind,
            outcome: outcome.map_err(|text| config::command::PruneFailure::Store(text.to_owned())),
            marked: Default::default(),
        }
    }

    /// A committed batch counts its rows, a failed batch counts once, by kind, and the ledger
    /// counts nothing here. A plain test, because the recorder is installed for this thread.
    #[test]
    fn the_counters_count_commits_and_failures_by_kind() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let events = [
            event(PruneKind::Window, Ok(100)),
            event(PruneKind::Audit, Err("a test")),
            event(PruneKind::Window, Ok(40)),
            event(PruneKind::Ledger, Ok(1_000)),
        ];
        metrics::with_local_recorder(&recorder, || {
            Warnings::default().report(&events, Instant::now());
        });
        let text = handle.render();
        for line in [
            r#"dns_record_changes_pruned_total{kind="window"} 140"#,
            r#"dns_record_changes_prune_failures_total{kind="audit"} 1"#,
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
        assert!(!text.contains("ledger"), "{text}");
        assert!(
            !text.contains(r#"dns_record_changes_pruned_total{kind="audit"}"#),
            "a failed batch counts no rows: {text}"
        );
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
