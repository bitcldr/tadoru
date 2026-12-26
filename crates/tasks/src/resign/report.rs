//! The report of the task and its metrics, with one path for the end of the task.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use arc_swap::ArcSwap;
use config::telemetry::{SIGNING_FIRST_END, SIGNING_RENEWALS, SIGNING_TASK_RUNNING, SIGNING_ZONES};
use metrics::{counter, gauge};
use tadoru_core::signing_report::judge;
use tadoru_core::{SigningReport, SigningTask, SigningTrouble, UnixSeconds, ZoneSigningReport};

/// Every state of [`SIGNING_ZONES`].
const STATES: [&str; 5] = ["fresh", "failing", "ended", "future", "unserved"];

/// What the task publishes. Its drop publishes the end, an unwind and an abort included.
pub(super) struct Watch {
    report: Arc<ArcSwap<SigningReport>>,
    /// How the task ended, where it ended by its own way.
    ended: Option<SigningTask>,
    /// The gauge of the first end has a value, so it needs a new one where no signature is left.
    has_end: bool,
}

impl Watch {
    pub(super) fn new(report: Arc<ArcSwap<SigningReport>>) -> Self {
        report.store(Arc::default());
        Self {
            report,
            ended: None,
            has_end: false,
        }
    }

    /// Publish what the task knows of each zone at `now` of the host.
    pub(super) fn publish(&mut self, zones: BTreeMap<String, ZoneSigningReport>, now: SystemTime) {
        let report = SigningReport {
            task: SigningTask::Running,
            is_blind: false,
            zones,
        };
        self.measure(&report, UnixSeconds::of(now));
        self.report.store(Arc::new(report));
    }

    /// Say that a look panicked at `now` of the host. The zones stay as an earlier look found them,
    /// and their states go on with the time.
    pub(super) fn publish_blind(&mut self, now: SystemTime) {
        let mut report = SigningReport::clone(&self.report.load());
        report.is_blind = true;
        self.measure(&report, UnixSeconds::of(now));
        self.report.store(Arc::new(report));
    }

    /// Say that the task ends by a stop.
    pub(super) fn stop(mut self) {
        self.ended = Some(SigningTask::Stopped);
    }

    /// Set each gauge again, so a recorder that comes later reads it.
    fn measure(&mut self, report: &SigningReport, now: UnixSeconds) {
        let mut counts = STATES.map(|state| (state, 0_u32));
        for entry in report.zones.values() {
            let state = state_of(entry, report, now);
            for (_, count) in counts.iter_mut().filter(|(of, _)| *of == state) {
                *count += 1;
            }
        }
        for (state, count) in counts {
            gauge!(SIGNING_ZONES, "state" => state).set(f64::from(count));
        }
        let first = (report.zones.values())
            .filter_map(|entry| entry.first_end)
            .min();
        // The exporter takes no gauge away. One that has no value yet stays absent.
        if first.is_some() || self.has_end {
            self.has_end = true;
            let first = first.map_or(0, UnixSeconds::value);
            #[allow(clippy::cast_precision_loss)]
            gauge!(SIGNING_FIRST_END).set(first as f64);
        }
        gauge!(SIGNING_TASK_RUNNING).set(1.0);
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut last = SigningReport::clone(&self.report.load());
        last.task = self.ended.unwrap_or(SigningTask::Failed);
        self.report.store(Arc::new(last));
        gauge!(SIGNING_TASK_RUNNING).set(0.0);
    }
}

/// Count a try that ended with `result`: `new`, `same` or the word of its fault.
pub(super) fn count(result: &'static str) {
    counter!(SIGNING_RENEWALS, "result" => result).increment(1);
}

/// The one state of a zone in the gauge.
fn state_of(entry: &ZoneSigningReport, report: &SigningReport, now: UnixSeconds) -> &'static str {
    match judge(Some(entry), report, now) {
        None if entry.first_end.is_none() => "unserved",
        None => "fresh",
        Some(SigningTrouble::Ended) => "ended",
        Some(SigningTrouble::FromTheFuture) => "future",
        Some(SigningTrouble::RenewalFailing | SigningTrouble::NotRenewed) => "failing",
    }
}
