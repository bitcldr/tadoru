//! The log lines of the sync of the secondary catalog zones, which the join of each round writes on
//! the loop of the task, and what the log remembers so it says each thing once.
//!
//! The refusals that the log remembers: for each catalog zone, at most [`REFUSED_SEEN`] pairs of a
//! name and a reason, which a new serial empties. A plan with a refusal that is not in the set
//! logs one line, with the count of each reason and the first [`SHOWN`] names. So a catalog zone of
//! 10,000 refused names gives one line for each plan, never 10,000, and the memory stays bounded.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

use dns_proto::{Name, Serial};
use zone::ZoneId;
use zone::catalog::{Arrived, Held, Over, PlanDigest, Planned};

/// The target of the log events of the sync: the path of this module in the binary, below the
/// target of the refresh task, so a filter of `tadoru::secondary` takes it too.
const TARGET: &str = "tadoru::secondary::catalog::logged";

/// The pairs of a name and a reason that the log remembers for each catalog zone.
pub const REFUSED_SEEN: usize = 256;

/// The refused names that one line names.
const SHOWN: usize = 8;

/// What the log remembers of one catalog zone.
#[derive(Debug, Default)]
pub(super) struct Logged {
    /// The serial of the refusals that the set holds, and the set.
    refused: Option<(Serial, HashSet<(Name<'static>, &'static str)>)>,
    broken: Option<Option<Serial>>,
    over: Option<Serial>,
    held: Option<PlanDigest>,
    /// The bounds of the day that were logged, each once until a sync applies.
    paced: BTreeSet<Daily>,
}

/// A bound of the day that holds a catalog zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Daily {
    /// The ring of `SYNC_DAY` syncs of the catalog zone.
    Syncs,
    /// The window of `NEW_APEXES` new names, where it limits the plan.
    Names,
}

impl Daily {
    /// The name of the bound in the log.
    fn word(self) -> &'static str {
        match self {
            Self::Syncs => "SYNC_DAY",
            Self::Names => "NEW_APEXES",
        }
    }
}

impl Logged {
    /// Log the refusals of `planned`, the plan of `catalog` at `serial`, where one is new.
    pub(super) fn refused(&mut self, catalog: &ZoneId, serial: Serial, planned: &Planned) {
        let (at, seen) = self.refused.get_or_insert_with(|| (serial, HashSet::new()));
        if *at != serial {
            *at = serial;
            seen.clear();
        }
        let mut new = false;
        for refused in planned.refused() {
            let pair = (refused.name().clone(), refused.reason().word());
            if seen.contains(&pair) {
                continue;
            }
            new = true;
            if seen.len() < REFUSED_SEEN {
                seen.insert(pair);
            }
        }
        if !new {
            return;
        }
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for refused in planned.refused() {
            *counts.entry(refused.reason().word()).or_default() += 1;
        }
        let counts = counts
            .iter()
            .map(|(reason, count)| format!("{reason}={count}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut names = String::new();
        for refused in planned.refused().iter().take(SHOWN) {
            if !names.is_empty() {
                names.push_str(", ");
            }
            let _ = write!(names, "{} ({})", refused.name(), refused.reason().word());
        }
        tracing::warn!(target: TARGET, %catalog, serial = serial.value(), %counts, %names, "a catalog zone lists zones that this server refuses");
    }

    /// Log a broken copy of `catalog` at `serial`, once for each serial.
    pub(super) fn broken(&mut self, catalog: &ZoneId, serial: Option<Serial>, reason: &str) {
        if self.broken == Some(serial) {
            return;
        }
        self.broken = Some(serial);
        tracing::warn!(target: TARGET, %catalog, serial = serial.map(Serial::value), %reason, "a catalog zone is broken");
    }

    /// Log a plan of `catalog` at `serial` past a bound, once for each serial.
    pub(super) fn over(&mut self, catalog: &ZoneId, serial: Serial, over: &Over) {
        if self.over == Some(serial) {
            return;
        }
        self.over = Some(serial);
        tracing::warn!(target: TARGET, %catalog, serial = serial.value(), members = over.count(), max_members = over.limit(), "a catalog zone has more members than it can take");
    }

    /// Log a plan of `catalog` that waits for the operator, where its digest is new.
    pub(super) fn held(&mut self, catalog: &ZoneId, held: &Held) {
        if self.held == Some(*held.digest()) {
            return;
        }
        self.held = Some(*held.digest());
        tracing::warn!(target: TARGET, %catalog, serial = held.serial().value(), reason = held.reason().word(), adds = held.adds(), removes = held.removes(), changes = held.changes(), members = held.members(), "a catalog zone waits for the operator");
    }

    /// Log a bound of the day that holds `catalog`, until `frees`, once until a sync applies.
    pub(super) fn paced(&mut self, catalog: &ZoneId, daily: Daily, frees: &str) {
        if !self.paced.insert(daily) {
            return;
        }
        let bound = daily.word();
        tracing::warn!(target: TARGET, %catalog, bound, frees, "a catalog zone waits for its daily bound");
    }

    /// Log an applied sync of `catalog` at `serial`, and each member that a `coo` brought.
    pub(super) fn applied(
        &mut self,
        catalog: &ZoneId,
        serial: Serial,
        revision: u64,
        planned: &Planned,
    ) {
        self.paced.clear();
        self.held = None;
        tracing::info!(target: TARGET, %catalog, serial = serial.value(), revision, added = planned.add().len(), removed = planned.remove().len(), changed = planned.change().len(), "a catalog zone changed its members");
        for arrived in planned.arrived() {
            moved(catalog, arrived);
        }
    }
}

/// Log the move of a member to `catalog` by a `coo`.
fn moved(catalog: &ZoneId, arrived: &Arrived) {
    tracing::info!(target: TARGET, name = %arrived.name(), from = %arrived.from(), to = %catalog, label_kept = arrived.kept(), "a member zone moved to another catalog zone");
}
