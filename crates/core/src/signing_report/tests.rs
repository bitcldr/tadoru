//! The judgment of a zone, at each side of each bound.

use super::*;

const NOW: i64 = 2_000_000_000;

fn at(second: i64) -> UnixSeconds {
    UnixSeconds::new(second)
}

/// A zone with new signatures for 30 days.
fn fresh() -> ZoneSigningReport {
    ZoneSigningReport {
        serial: Some(7),
        first_end: Some(at(NOW + 30 * DAY)),
        newest_inception: Some(at(NOW - HOUR)),
        due_at: Some(at(NOW + 15 * DAY)),
        ..Default::default()
    }
}

fn running() -> SigningReport {
    SigningReport {
        task: SigningTask::Running,
        ..Default::default()
    }
}

fn judged(entry: &ZoneSigningReport, now: i64) -> Option<SigningTrouble> {
    judge(Some(entry), &running(), at(now))
}

/// Each state holds from its bound, and not one second before it.
/// Breaks: `<` for the end. `>=` for the inception. `>=` for the hour. `<=` for the three days.
#[test]
fn each_state_begins_at_its_bound() {
    assert_eq!(judged(&fresh(), NOW), None);

    let end = NOW + 30 * DAY;
    assert_eq!(judged(&fresh(), end - 1), None);
    assert_eq!(judged(&fresh(), end), Some(SigningTrouble::Ended));

    let begins = ZoneSigningReport {
        newest_inception: Some(at(NOW)),
        ..fresh()
    };
    assert_eq!(judged(&begins, NOW), None);
    let future = Some(SigningTrouble::FromTheFuture);
    assert_eq!(judged(&begins, NOW - 1), future);

    let late = ZoneSigningReport {
        overdue_since: Some(at(NOW)),
        ..fresh()
    };
    let failing = Some(SigningTrouble::RenewalFailing);
    assert_eq!(judged(&late, NOW + HOUR), None);
    assert_eq!(judged(&late, NOW + HOUR + 1), failing);

    let short = |left| ZoneSigningReport {
        first_end: Some(at(NOW + left)),
        ..late.clone()
    };
    assert_eq!(judged(&short(3 * DAY), NOW), None);
    assert_eq!(judged(&short(3 * DAY - 1), NOW), failing);
    // Few days alone are no trouble, because the policy can ask for them.
    let few = ZoneSigningReport {
        overdue_since: None,
        ..short(DAY)
    };
    assert_eq!(judged(&few, NOW), None);
}

/// The worst state wins where more than one holds.
/// Break: the failing state is asked before the others. The task that failed is asked first.
#[test]
fn the_worst_state_wins() {
    let failed = SigningReport {
        task: SigningTask::Failed,
        ..Default::default()
    };
    let mut entry = ZoneSigningReport {
        first_end: Some(at(NOW)),
        newest_inception: Some(at(NOW + 1)),
        overdue_since: Some(at(NOW - DAY)),
        ..fresh()
    };
    let judged = |entry: &ZoneSigningReport| judge(Some(entry), &failed, at(NOW));
    assert_eq!(judged(&entry), Some(SigningTrouble::Ended));
    entry.first_end = Some(at(NOW + 1));
    assert_eq!(judged(&entry), Some(SigningTrouble::FromTheFuture));
    entry.newest_inception = Some(at(NOW));
    assert_eq!(judged(&entry), Some(SigningTrouble::RenewalFailing));
    entry.overdue_since = None;
    entry.first_end = fresh().first_end;
    assert_eq!(judged(&entry), Some(SigningTrouble::NotRenewed));
}

/// A zone that the report does not know has a state only where no look can come, and a zone that
/// serves nothing has one only where it waits for a task that ended.
/// Breaks: no entry is no trouble. A stopped zone is `NotRenewed`. A task that begins is one that
/// failed.
#[test]
fn a_zone_with_no_version_to_judge() {
    let of = |task, is_blind| SigningReport {
        task,
        is_blind,
        ..Default::default()
    };
    let lost = Some(SigningTrouble::NotRenewed);
    for (task, is_blind, unknown, waits) in [
        (SigningTask::Starting, false, None, None),
        (SigningTask::Starting, true, lost, None),
        (SigningTask::Running, false, None, None),
        (SigningTask::Running, true, lost, None),
        (SigningTask::Stopped, false, None, None),
        (SigningTask::Failed, false, lost, lost),
    ] {
        let report = of(task, is_blind);
        assert_eq!(judge(None, &report, at(NOW)), unknown, "{report:?}");
        let mut entry = ZoneSigningReport {
            due_at: Some(at(NOW)),
            overdue_since: Some(at(NOW - DAY)),
            ..Default::default()
        };
        assert_eq!(judge(Some(&entry), &report, at(NOW)), waits, "{report:?}");
        entry.due_at = None;
        assert_eq!(judge(Some(&entry), &report, at(NOW)), None, "{report:?}");
    }
}
