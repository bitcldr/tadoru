//! What blocks the expiry sweep of a zone, for `expiry` of `GET /api/zones/{id}` and of the full
//! health report (task 22 of `11-console-parity/01-zone-editing.md`, "What blocks a sweep").
//!
//! The scheduler of the binary publishes an [`ExpiryReport`]; these read it with the zone that the
//! route serves and the snapshot of the zone clock. No free text of the system reaches a reader:
//! each reason is a word, and the way out of a failed write of `aging.clock` is a sentence of this
//! server (review ES22-P-002).

use serde::Serialize;
use tadoru_core::{ExpiryBlocked, ExpiryGate, ExpiryReport, ExpiryState, ExpiryTask};

/// What blocks the expiry sweep of one zone. Present for a primary zone with `record_expiry` on
/// `GET /api/zones/{id}` alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneExpiryRow {
    /// The earliest due time of a group of the zone, in seconds since 1970: a record alone at its
    /// expiry time, and the timed records of a delegation together at the latest of their times.
    /// `null` where no record of the zone has an expiry time.
    #[schema(required = true)]
    pub next_at: Option<i64>,
    /// Why a group that is past its time is still in the zone, the first reason that holds:
    /// `gate`, `clock`, `outage`, `state`, `rule`, `cross-file` or `failed`. Absent where no
    /// group is past its time, where the zone is due and its sweep is still to come, and where
    /// the server has not yet looked at the zone as it is now, which it does after each change
    /// and at least once a minute.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub blocked: Option<BlockedReason>,
    /// The state of the zone that the sweep passes over, with `blocked` `state` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub state: Option<PassedState>,
    /// When the server tries the zone again, with `blocked` `rule`, `cross-file` or `failed`
    /// alone, in seconds since 1970: an estimate, from the wall clock of the last look and the
    /// time that the wait had left.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub retry_at: Option<i64>,
}

/// Why a group of records that is past its expiry time is still in its zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BlockedReason {
    /// The clock gate says that the clock of this machine is wrong or not yet set.
    Gate,
    /// The zone clock holds after a step or at a start, or it is gone.
    Clock,
    /// The record waits for the outage of the stopped server to end.
    Outage,
    /// The zone is in a state that the sweep passes over, which `state` names.
    State,
    /// A rule of the zone refused the last sweep.
    Rule,
    /// A check across the files of the configuration refused the last sweep.
    CrossFile,
    /// The last sweep failed.
    Failed,
}

/// A state of a zone that the expiry sweep passes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PassedState {
    Frozen,
    Off,
    Stopped,
    AtFiles,
    Unsettled,
    Listed,
    Received,
}

impl From<ExpiryState> for PassedState {
    fn from(state: ExpiryState) -> Self {
        match state {
            ExpiryState::Frozen => Self::Frozen,
            ExpiryState::Off => Self::Off,
            ExpiryState::Stopped => Self::Stopped,
            ExpiryState::AtFiles => Self::AtFiles,
            ExpiryState::Unsettled => Self::Unsettled,
            ExpiryState::Listed => Self::Listed,
            ExpiryState::Received => Self::Received,
        }
    }
}

/// The reason and the state of `blocked`.
fn reason_of(blocked: ExpiryBlocked) -> (BlockedReason, Option<PassedState>) {
    match blocked {
        ExpiryBlocked::Gate => (BlockedReason::Gate, None),
        ExpiryBlocked::Clock => (BlockedReason::Clock, None),
        ExpiryBlocked::Outage => (BlockedReason::Outage, None),
        ExpiryBlocked::State(state) => (BlockedReason::State, Some(state.into())),
        ExpiryBlocked::Rule => (BlockedReason::Rule, None),
        ExpiryBlocked::CrossFile => (BlockedReason::CrossFile, None),
        ExpiryBlocked::Failed => (BlockedReason::Failed, None),
    }
}

/// Seconds since 1970 of an expiry time, where it fits.
fn seconds(expiry: zone::Expiry) -> Option<i64> {
    i64::try_from(expiry.get()).ok()
}

/// The `expiry` of `zone`, whose records are at `version`, from `report`, at the wall time `now`
/// in seconds since 1970 (review ES22-P-003, ES22-P-009).
///
/// The reason of the report counts only where the report read the zone at the same version, so a
/// zone that changed since shows no reason of the zone before. With no report, as in a state built
/// by hand, or with a task that ended, a group past its time is held by the clock, since no sweep
/// runs.
pub fn row_of(
    zone: &zone::Zone,
    version: Option<&str>,
    report: Option<&ExpiryReport>,
    now: i64,
) -> ZoneExpiryRow {
    let next_at = zone.next_expiry().and_then(seconds);
    let mut row = ZoneExpiryRow {
        next_at,
        blocked: None,
        state: None,
        retry_at: None,
    };
    let past = next_at.is_some_and(|next| next <= now);
    let running = report
        .is_some_and(|report| matches!(report.task, ExpiryTask::Running | ExpiryTask::Starting));
    if !running {
        if past {
            row.blocked = Some(BlockedReason::Clock);
        }
        return row;
    }
    let Some(entry) = report.and_then(|report| report.zones.get(zone.id().as_str())) else {
        return row;
    };
    // Both versions are known and the same, so the records are those that the scheduler read; a
    // version that one side lacks matches nothing (review ES22-001).
    if entry.version.is_none() || entry.version.as_deref() != version {
        return row;
    }
    if let Some(blocked) = entry.blocked {
        let (reason, state) = reason_of(blocked);
        row.blocked = Some(reason);
        row.state = state;
    }
    row.retry_at = entry.retry_at;
    row
}

/// What blocks the expiry sweep, for the full health report: the zone clock and the gate once,
/// and each zone whose sweep a check refused or a write failed. Absent where nothing blocks a record
/// past its time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ExpiryHealth {
    /// The zone clock, where it holds a zone past its time, where it or the task of the sweep
    /// broke, or where a write of `aging.clock` failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub clock: Option<ZoneClockHealth>,
    /// The verdict of the clock gate, `wrong` or `unconfirmed`, where it lets no record leave.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub gate: Option<GateWord>,
    /// Each zone whose last sweep a rule or a check across files refused, or that failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<ExpiryZoneHealth>,
    /// When the server last looked, in seconds since 1970.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub checked_at: Option<i64>,
}

/// The verdict of the clock gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GateWord {
    Wrong,
    Unconfirmed,
}

/// The zone clock, for the health report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneClockHealth {
    /// `broken` after a panic of the zone clock, `ended` where the task of the sweep ended,
    /// `stopped` once the server stops, `held` after a step or at a start, `outage` while a record
    /// whose time fell while the server was stopped waits, `unsampled` where the clocks of the
    /// host gave no coherent reading, and `running` where only a failed write is to say. The first
    /// that holds wins.
    pub state: ZoneClockState,
    /// How a hold ends: `quiet`, after one quiet hour with the gate `Synchronized`, or `resume`,
    /// with `tadoru zone clock resume` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub ends: Option<HoldEndWord>,
    /// The step of the last write of `aging.clock` that failed: `before-rename`,
    /// `directory-sync`, `aside-rename` or `aside-sync`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unwritten: Option<UnwrittenStep>,
    /// What to do, in the words of this server.
    pub way_out: String,
}

/// Where the zone clock is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneClockState {
    Broken,
    Ended,
    Stopped,
    Held,
    Outage,
    Unsampled,
    Running,
}

/// How a hold of the zone clock ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HoldEndWord {
    Quiet,
    Resume,
}

/// The step of a write of `aging.clock` that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum UnwrittenStep {
    BeforeRename,
    DirectorySync,
    AsideRename,
    AsideSync,
}

/// A zone whose expiry sweep a check refused, or that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ExpiryZoneHealth {
    /// The id of the zone.
    pub zone: String,
    /// `rule`, `cross-file` or `failed`.
    pub blocked: BlockedReason,
    /// When the server tries the zone again, in seconds since 1970, an estimate.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub retry_at: Option<i64>,
}

/// The `expiry` of the full health report from `report` and the snapshot `clock` of the zone
/// clock, or `None` where nothing is to say.
///
/// The clock shows where it holds a zone of the report, where it broke, where the task ended with
/// a zone to sweep, or where a write of `aging.clock` failed. An outage that holds no zone is not
/// said, since every start after a stop opens one (review ES22-A-001). A terminal state comes
/// first, so its way out says to restart, and a failed write adds its own way out beside it
/// (reviews ES22-003, ES22-A-002).
///
/// `timed` says whether a zone that the server serves now holds a record with an expiry time
/// ([`timed_zones`]), read from the live zones rather than from the report: a task that died
/// before its first report left no zone in it (review ES22-F-002).
pub fn health_of(
    report: Option<&ExpiryReport>,
    clock: Option<&config::zone_clock::ClockSnapshot>,
    timed: bool,
) -> Option<ExpiryHealth> {
    let clock_health = clock.and_then(|snapshot| clock_health_of(report, snapshot, timed));
    let gate = report
        .and_then(|report| report.gate)
        .map(|gate| match gate {
            ExpiryGate::Wrong => GateWord::Wrong,
            ExpiryGate::Unconfirmed => GateWord::Unconfirmed,
        });
    let zones: Vec<ExpiryZoneHealth> = report
        .map(|report| {
            report
                .zones
                .iter()
                .filter_map(|(zone, expiry)| {
                    let blocked = match expiry.blocked? {
                        ExpiryBlocked::Rule => BlockedReason::Rule,
                        ExpiryBlocked::CrossFile => BlockedReason::CrossFile,
                        ExpiryBlocked::Failed => BlockedReason::Failed,
                        _ => return None,
                    };
                    Some(ExpiryZoneHealth {
                        zone: zone.clone(),
                        blocked,
                        retry_at: expiry.retry_at,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if clock_health.is_none() && gate.is_none() && zones.is_empty() {
        return None;
    }
    Some(ExpiryHealth {
        clock: clock_health,
        gate,
        zones,
        checked_at: report.and_then(|report| report.checked_at),
    })
}

/// Whether a zone of an operator in `zones` takes expiry times and holds a record with one, so a
/// sweep has work now or later: for the health report of a task that ended.
pub fn timed_zones<'a>(zones: impl IntoIterator<Item = &'a zone::Zone>) -> bool {
    zones
        .into_iter()
        .any(|zone| zone.origin() == zone::Origin::Operator && zone.next_expiry().is_some())
}

/// The zone clock of `snapshot` for the health report, beside `report`.
fn clock_health_of(
    report: Option<&ExpiryReport>,
    snapshot: &config::zone_clock::ClockSnapshot,
    timed: bool,
) -> Option<ZoneClockHealth> {
    use config::zone_clock::{Failed, HoldEnd};
    let holds = |reason: ExpiryBlocked| {
        report.is_some_and(|report| {
            report
                .zones
                .values()
                .any(|zone| zone.blocked == Some(reason))
        })
    };
    let ended = report.is_some_and(|report| report.task == ExpiryTask::Failed);
    let unsampled = report.is_some_and(|report| report.unsampled);
    let state = match () {
        () if snapshot.broken => ZoneClockState::Broken,
        () if ended => ZoneClockState::Ended,
        () if snapshot.stopped => ZoneClockState::Stopped,
        () if snapshot.held.is_some() => ZoneClockState::Held,
        () if snapshot.outage.is_some() && holds(ExpiryBlocked::Outage) => ZoneClockState::Outage,
        () if unsampled => ZoneClockState::Unsampled,
        () => ZoneClockState::Running,
    };
    let failed = snapshot.failed;
    let shown = match state {
        ZoneClockState::Broken | ZoneClockState::Outage | ZoneClockState::Unsampled => true,
        ZoneClockState::Ended => failed.is_some() || timed,
        ZoneClockState::Stopped | ZoneClockState::Held => {
            failed.is_some() || holds(ExpiryBlocked::Clock)
        }
        ZoneClockState::Running => failed.is_some(),
    };
    if !shown {
        return None;
    }
    let ends = snapshot.held.map(|ends| match ends {
        HoldEnd::Quiet => HoldEndWord::Quiet,
        HoldEnd::Resume => HoldEndWord::Resume,
    });
    let resume = "`tadoru zone clock resume` ends the hold once the clock of this machine is right";
    let base = match state {
        ZoneClockState::Broken => String::from(
            "a panic broke the zone clock, so no record leaves at its expiry time until a restart. \
             Read the log for the panic, then restart the server; the next start holds the clock \
             for one quiet hour",
        ),
        ZoneClockState::Ended => String::from(
            "the task of the expiry sweep ended, so no record leaves at its expiry time until a \
             restart. Read the log for why, then restart the server",
        ),
        ZoneClockState::Stopped => {
            String::from("the server stops, and the next start takes the zone clock up again")
        }
        ZoneClockState::Held => match ends {
            Some(HoldEndWord::Quiet) => format!(
                "the hold ends after one quiet hour with the gate Synchronized, or {resume}"
            ),
            _ => resume.to_owned(),
        },
        ZoneClockState::Outage => String::from(
            "the records whose time fell while the server was stopped wait for one quiet hour \
             with the gate Synchronized, or `tadoru zone clock resume`",
        ),
        ZoneClockState::Unsampled => String::from(
            "the clocks of the host gave no coherent reading at the last look, such as in a pause \
             of a virtual machine, and the server looks again at the next tick, once a minute",
        ),
        ZoneClockState::Running => String::new(),
    };
    let write = failed.map(|failed: Failed| {
        format!(
            "{}. Then {}, and run `tadoru zone clock resume`",
            failed.detail(),
            failed.fix()
        )
    });
    let way_out = match (state, write) {
        (_, None) => base,
        (ZoneClockState::Held | ZoneClockState::Running, Some(write)) => write,
        (_, Some(write)) => format!("{base}. Also, {write}"),
    };
    Some(ZoneClockHealth {
        state,
        ends,
        unwritten: failed.map(|failed| match failed {
            Failed::BeforeRename => UnwrittenStep::BeforeRename,
            Failed::DirectorySync => UnwrittenStep::DirectorySync,
            Failed::AsideRename => UnwrittenStep::AsideRename,
            Failed::AsideSync => UnwrittenStep::AsideSync,
        }),
        way_out,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
