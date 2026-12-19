//! The metrics of the sync of the secondary catalog zones: each plan that ended in an outcome, the
//! catalog zones by the state of their report, the members that the last plan of each refused by
//! reason, and the members in force.
//!
//! The three gauges set every label at each publish of the reports, so a state or a reason that
//! empties reads 0, and the drop of [`super::Syncs`] sets them to 0 when the task ends. No label
//! names a zone, so the count of series stays bounded.

use std::collections::BTreeMap;

use metrics::{counter, gauge};
use pipeline::telemetry::{CATALOG_MEMBERS, CATALOG_REFUSED, CATALOG_SYNCS, CATALOG_ZONES};
use zone::ZoneId;
use zone::catalog::{CatalogReport, CatalogState, Reason, Refused, SyncOutcome};

/// Count a plan of a round that ended in `outcome`, by the word of the report.
pub(super) fn synced(outcome: SyncOutcome) {
    counter!(CATALOG_SYNCS, "outcome" => outcome.word()).increment(1);
}

/// The states of a report, in the order of the labels of [`CATALOG_ZONES`]. `pending` follows them.
const STATES: [CatalogState; 10] = [
    CatalogState::Valid,
    CatalogState::Broken,
    CatalogState::Expired,
    CatalogState::Unloaded,
    CatalogState::Stopped,
    CatalogState::Off,
    CatalogState::OverLimit,
    CatalogState::Held,
    CatalogState::Paced,
    CatalogState::Failed,
];

/// The label of a catalog zone that the task follows and that has no report yet.
const PENDING: &str = "pending";

/// The counts of [`CATALOG_ZONES`]: one for each of [`STATES`], then `pending`.
pub(super) type States = [usize; STATES.len() + 1];

/// The place of `state` in [`STATES`]. A match with no wildcard, so a new state needs a place.
const fn state_place(state: CatalogState) -> usize {
    match state {
        CatalogState::Valid => 0,
        CatalogState::Broken => 1,
        CatalogState::Expired => 2,
        CatalogState::Unloaded => 3,
        CatalogState::Stopped => 4,
        CatalogState::Off => 5,
        CatalogState::OverLimit => 6,
        CatalogState::Held => 7,
        CatalogState::Paced => 8,
        CatalogState::Failed => 9,
    }
}

/// The label of each place of [`States`].
fn state_label(place: usize) -> &'static str {
    STATES.get(place).map_or(PENDING, |state| state.word())
}

/// The words of the reasons of a refusal, in the order of the labels of [`CATALOG_REFUSED`]: the
/// words of `Reason::word`.
const REASONS: [&str; 11] = [
    "reserved",
    "out-of-scope",
    "not-taken",
    "clash",
    "below-zone",
    "below-forward",
    "above-forward",
    "above-stub",
    "below-dname",
    "id-taken",
    "witness-budget",
];

/// The refusals of one plan, by the place of their reason in [`REASONS`].
pub(super) type Refusals = [usize; REASONS.len()];

/// The place of `reason` in [`REASONS`]. A match with no wildcard, so a new reason needs a label.
fn reason_place(reason: &Reason) -> usize {
    match reason {
        Reason::Reserved => 0,
        Reason::OutOfScope => 1,
        Reason::NotTaken { .. } => 2,
        Reason::Clash { .. } => 3,
        Reason::BelowZone { .. } => 4,
        Reason::BelowForward { .. } => 5,
        Reason::AboveForward { .. } => 6,
        Reason::AboveStub { .. } => 7,
        Reason::BelowDname { .. } => 8,
        Reason::IdTaken { .. } => 9,
        Reason::WitnessBudget => 10,
    }
}

/// The refusals of `refused`, every one of them, by reason.
pub(super) fn refusals(refused: &[Refused]) -> Refusals {
    let mut counts = Refusals::default();
    for refused in refused {
        counts[reason_place(refused.reason())] += 1;
    }
    counts
}

/// The catalog zones `ids` by the state of their report in `reports`, `pending` where they have
/// none.
pub(super) fn states<'i>(
    ids: impl IntoIterator<Item = &'i ZoneId>,
    reports: &BTreeMap<ZoneId, CatalogReport>,
) -> States {
    let mut counts = States::default();
    for id in ids {
        let place = reports
            .get(id)
            .map_or(STATES.len(), |report| state_place(report.state));
        counts[place] += 1;
    }
    counts
}

/// Set every label of the three gauges: the catalog zones by `states`, the sum of `refused` by
/// reason, and `members`.
pub(super) fn set<'r>(
    states: &States,
    refused: impl IntoIterator<Item = &'r Refusals>,
    members: usize,
) {
    for (place, count) in states.iter().enumerate() {
        gauge!(CATALOG_ZONES, "state" => state_label(place)).set(*count as f64);
    }
    let mut sum = Refusals::default();
    for counts in refused {
        for (total, count) in sum.iter_mut().zip(counts) {
            *total += count;
        }
    }
    for (reason, count) in REASONS.into_iter().zip(sum) {
        gauge!(CATALOG_REFUSED, "reason" => reason).set(count as f64);
    }
    gauge!(CATALOG_MEMBERS).set(members as f64);
}

/// Set every label of the three gauges to 0, as the end of the task does.
pub(super) fn zeroed() {
    set(&States::default(), [], 0);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use dns_proto::Name;
    use zone::ZoneId;
    use zone::catalog::{CatalogReport, GroupValue, Reason, SyncOutcome};

    use super::{PENDING, REASONS, STATES, reason_place, state_label, state_place, states};

    fn id(text: &str) -> ZoneId {
        ZoneId::new(text).unwrap()
    }

    /// Each state counts at its own label, the word of the report, and a catalog zone with no
    /// report counts `pending`. Breaks: two states at one place; no place for `pending`.
    #[test]
    fn each_state_counts_at_its_own_label() {
        let mut labels = BTreeSet::new();
        for state in STATES {
            assert_eq!(state_label(state_place(state)), state.word());
            labels.insert(state_label(state_place(state)));
        }
        labels.insert(state_label(STATES.len()));
        assert_eq!(labels.len(), STATES.len() + 1);
        assert_eq!(state_label(STATES.len()), PENDING);
        let ids: Vec<ZoneId> = (0..=STATES.len()).map(|at| id(&format!("c{at}"))).collect();
        let reports: BTreeMap<ZoneId, CatalogReport> = STATES
            .into_iter()
            .zip(&ids)
            .map(|(state, id)| (id.clone(), CatalogReport::new(state)))
            .collect();
        assert_eq!(states(&ids, &reports), [1; STATES.len() + 1]);
    }

    /// A state that empties reads 0: the counts of a later publish hold no count of a state that no
    /// catalog zone is in now. Break: the counts start from those of the last publish.
    #[test]
    fn a_state_that_empties_reads_zero() {
        let ids = [id("x")];
        let mut reports = BTreeMap::new();
        reports.insert(
            id("x"),
            CatalogReport::new(zone::catalog::CatalogState::Held),
        );
        let held = states(&ids, &reports);
        assert_eq!(held[state_place(zone::catalog::CatalogState::Held)], 1);
        reports.insert(
            id("x"),
            CatalogReport::new(zone::catalog::CatalogState::Valid),
        );
        let valid = states(&ids, &reports);
        assert_eq!(valid[state_place(zone::catalog::CatalogState::Held)], 0);
        assert_eq!(valid[state_place(zone::catalog::CatalogState::Valid)], 1);
        assert_eq!(states(&[], &reports), [0; STATES.len() + 1]);
    }

    /// Each reason has its own label, the word of `Reason::word`. Break: two reasons at one place.
    #[test]
    fn each_reason_has_its_own_label() {
        let name = Name::from_text("a.example").unwrap();
        let reasons = [
            Reason::Reserved,
            Reason::OutOfScope,
            Reason::NotTaken {
                profile: GroupValue::new(b"p").unwrap(),
            },
            Reason::Clash { zone: id("z") },
            Reason::BelowZone { zone: id("z") },
            Reason::BelowForward {
                suffix: name.clone(),
            },
            Reason::AboveForward {
                suffix: name.clone(),
            },
            Reason::AboveStub { zone: id("z") },
            Reason::BelowDname { owner: name },
            Reason::IdTaken { zone: id("z") },
            Reason::WitnessBudget,
        ];
        let places: BTreeSet<usize> = reasons.iter().map(reason_place).collect();
        assert_eq!(places.len(), REASONS.len());
        for reason in &reasons {
            assert_eq!(REASONS[reason_place(reason)], reason.word());
        }
    }

    /// A round that sees a catalog zone gone drops its refusals with its report, so the gauge of
    /// the refusals falls at the publish of the round. Break: `ended` keeps the refusals of a
    /// catalog zone that a round saw as gone.
    #[test]
    fn a_catalog_zone_that_is_gone_leaves_the_refusals() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let gone = id("gone");
        let mut syncs = super::super::Syncs::new(
            std::sync::Arc::default(),
            std::sync::Arc::new(tadoru_core::ClockGate::new(
                std::time::SystemTime::UNIX_EPOCH,
                std::time::Instant::now(),
                std::time::Duration::ZERO,
            )),
        );
        let mut counts = super::Refusals::default();
        counts[reason_place(&Reason::Clash { zone: id("z") })] = 3;
        syncs.ids.insert(gone.clone());
        syncs.refused.insert(gone.clone(), counts);
        syncs.states.insert(
            gone.clone(),
            CatalogReport::new(zone::catalog::CatalogState::Valid),
        );
        let end = super::super::RoundEnd {
            seen: vec![(
                gone.clone(),
                super::super::Seen::Unplanned(config::Unplanned::Gone),
            )],
            ..super::super::RoundEnd::default()
        };
        metrics::with_local_recorder(&recorder, || {
            syncs.publish();
            assert!(
                handle
                    .render()
                    .contains("dns_catalog_refused{reason=\"clash\"} 3\n")
            );
            syncs.ended(Some(end), &|_| None, super::super::super::Wall::default());
            assert!(!syncs.refused.contains_key(&gone));
            assert!(
                handle
                    .render()
                    .contains("dns_catalog_refused{reason=\"clash\"} 0\n"),
                "{}",
                handle.render()
            );
            std::mem::drop(syncs);
        });
    }

    /// Each outcome of a sync has its own label. Break: two outcomes with one word.
    #[test]
    fn each_outcome_has_its_own_label() {
        let outcomes = [
            SyncOutcome::Applied,
            SyncOutcome::Unchanged,
            SyncOutcome::Held,
            SyncOutcome::Paced,
            SyncOutcome::Failed,
            SyncOutcome::Unknown,
        ];
        let words: BTreeSet<&str> = outcomes.into_iter().map(SyncOutcome::word).collect();
        assert_eq!(words.len(), outcomes.len());
    }
}
