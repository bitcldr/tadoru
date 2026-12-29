//! What one look says of the rollover of a key of its zone: the time that its waits have, and the start
//! or the step that comes next.
//!
//! No part of it asks the network. A look calls it on the blocking pool, after its last answer.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use config::{LookWrite, SignedZone, StepAsk};
use signer::{
    ClockSays, FIRST_DS_WAIT, KeyRole, Lengths, Missing, Need, NextStep, ParentSeen, RolloverFacts,
    RolloverStage, RolloverState, RolloverStep, Waited, Word, ZoneSeen, active_zsk, first_ds_key,
    judge_rollover,
};
use state::{DsTtlSeen, RestoreId, SigningWait, WaitKind};
use tadoru_core::{StepLook, StepWait, StepWaitKind, UnixSeconds};
use zone_store::zone_clock::{Evidence, Wait, WaitLook};

use super::Store;
use super::report::{edits_of, server_of};
use super::rows::{Rows, Writer, running, stored, time_of, with_time};
use super::stated::OfStep;
use crate::evidence::ParentShown;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks::rollover";

/// How long a step of a rollover can take before a person has to know. The longest wait of a zone whose
/// servers all confirm is far shorter.
const LONG: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// The servers that confirmed each wait of a rollover at one look, by the kind and the serial of the
/// wait. A server that is behind one of them can still confirm another one.
pub(super) type ByWait = Vec<((WaitKind, u32), BTreeSet<SocketAddr>)>;

/// What the whole look showed.
pub(super) struct Shown {
    pub(super) zone: ZoneSeen,
    /// With the TTL of the DS sets as the store has it after this look.
    pub(super) parent: ParentSeen,
    /// The clock right after the last answer.
    pub(super) look: Option<WaitLook>,
    /// Each server of the zone confirms the wait for the first DS at this look.
    pub(super) confirms_first: bool,
    /// The time of the host, where its clock could be read.
    pub(super) wall: Option<UnixSeconds>,
    /// What confirmed at the look before.
    pub(super) confirmed: ByWait,
    /// What the looks before showed of the step.
    pub(super) of_step: OfStep,
}

/// What a look gives for the rollover of a key.
#[derive(Debug, Default)]
pub(super) struct Rolled {
    pub(super) next: Next,
    /// What confirmed at this look.
    pub(super) confirmed: ByWait,
    /// Each server that a wait still lacks.
    pub(super) missing: Vec<Missing>,
    /// The rollover of the ZSK took no step for [`LONG`].
    pub(super) is_long: bool,
    /// The step that runs, with no server in it yet. The look says where each one came from.
    pub(super) step: Option<StepLook>,
    /// Each server of the zone that a person can speak for.
    pub(super) can_be_stated: Vec<SocketAddr>,
    pub(super) of_step: OfStep,
}

/// What comes after the look.
#[derive(Debug, Default)]
pub(super) enum Next {
    /// A wait runs, a person has to choose, or nothing can be done now.
    #[default]
    Nothing,
    /// No rollover runs, and the zone has a ZSK. The start asks itself whether the ZSK is due.
    Start,
    Step(Box<Ready>),
}

/// A step whose waits are over, with all that the look has for it.
#[derive(Debug)]
pub(super) struct Ready {
    pub(super) zone: Arc<SignedZone>,
    pub(super) stage: RolloverStage,
    step: RolloverStep,
    seen: ZoneSeen,
    parent: ParentSeen,
    waits: Vec<SigningWait>,
    look: WaitLook,
}

impl Ready {
    pub(super) fn ask(&self) -> StepAsk<'_> {
        StepAsk {
            zone_seen: &self.zone,
            step: &self.step,
            seen: &self.seen,
            parent: &self.parent,
            lengths: Lengths::default(),
            waits: &self.waits,
            look: self.look,
        }
    }
}

/// The kind of the row of a wait of the kind `kind`.
pub(super) fn row_kind(kind: signer::WaitKind) -> WaitKind {
    match kind {
        signer::WaitKind::Dnskey => WaitKind::Dnskey,
        signer::WaitKind::Signature => WaitKind::Signature,
        signer::WaitKind::Ds => WaitKind::Ds,
    }
}

fn millis(length: Duration) -> u64 {
    u64::try_from(length.as_millis()).unwrap_or(u64::MAX)
}

impl<S: Store> Writer<S> {
    /// Keep the age of the active ZSK, run each wait of a rollover by what the whole look showed, and say
    /// what comes next.
    ///
    /// A look that the zone clock cannot time adds nothing, and so does one of a frozen zone, which
    /// takes no step.
    pub(super) fn run_rollover(&self, rows: &mut Rows, shown: Shown) -> Rolled {
        let file = &self.zone.file;
        let zsk = active_zsk(file);
        if let (Some(zsk), Some(now)) = (zsk, shown.wall) {
            self.write(LookWrite::KeepZsk {
                key_file: *file.identity().octets(),
                zsk,
                now,
            });
        }
        let is_changing = |role: KeyRole| {
            let mut keys = file.keys().iter();
            keys.any(|key| key.key().role() == role && key.state() != RolloverState::Active)
        };
        let look = shown.look.filter(|_| self.zone.version.frozen().is_none());
        // A person takes part in a change of another key, so it can take long with nothing wrong. Each step
        // brings a key file. A clock in doubt says no time.
        let brought = self.zone.brought_at.filter(|_| is_changing(KeyRole::Zsk));
        let is_long = look.is_some_and(|look| look.end().is_ok())
            && (shown.wall.zip(brought)).is_some_and(|(now, at)| {
                let ran = now.value().saturating_sub(at.value());
                u64::try_from(ran).is_ok_and(|ran| Duration::from_secs(ran) > LONG)
            });
        let stated = self.zone.statements();
        let facts = RolloverFacts {
            file,
            brought: self.zone.brought,
            goal: self.zone.rollover_goal(),
            zone: &shown.zone,
            parent: &shown.parent,
            stated: &stated,
            ready: rows.ready,
            is_new_zsk_unused: self.zone.is_new_zsk_unused,
            lengths: Lengths::default(),
        };
        let judged = match judge_rollover(&facts) {
            Ok(judged) => judged,
            Err(error) => {
                tracing::warn!(
                    target: TARGET,
                    zone = self.zone.zone.as_str(),
                    error = &error as &(dyn std::error::Error + 'static),
                    "the rollover of a key of a signed zone is not judged"
                );
                return Default::default();
            }
        };
        let (mut confirmed, mut missing) = (ByWait::new(), Vec::new());
        let (mut waits, mut waited) = (Vec::new(), Vec::new());
        for need in judged.needs() {
            let of = (row_kind(need.kind()), need.about().brought.value());
            let (asked, current) = servers_of(&shown, need);
            let before = (shown.confirmed.iter()).find(|(before, _)| *before == of);
            // A server that did not confirm before can have shown the old thing until now.
            let has_gap = (asked.iter())
                .any(|server| !before.is_some_and(|(_, before)| before.contains(server)));
            confirmed.push((of, current));
            missing.extend_from_slice(need.missing());
            let Some(row) = self.run_need(rows, need, look, has_gap) else {
                continue;
            };
            waited.push(Waited {
                kind: need.kind(),
                about: need.about(),
                length: Duration::from_millis(row.needed_ms),
                proved: Duration::from_millis(row.proved_ms),
                clock: match look.is_some_and(|look| look.end().is_ok()) {
                    true => ClockSays::MayEnd,
                    false => ClockSays::Held,
                },
            });
            waits.push(row);
        }
        let stage = judged.stage();
        let lacks_servers_by_parent = shown.zone.lacks_parent_alone
            && (judged.needs().iter()).any(|need| need.kind() != signer::WaitKind::Ds);
        let lacks_parent = (judged.needs().iter())
            .any(|need| need.kind() == signer::WaitKind::Ds && !need.missing().is_empty());
        let parent_can_be_stated =
            judged.parent_can_be_stated() && (lacks_parent || lacks_servers_by_parent);
        let mut of_step = shown.of_step.at(self.zone.step_mark());
        let can_be_stated = of_step.take(file, &shown.zone, judged.needs());
        let mut of_needs: Vec<StepWait> = judged
            .needs()
            .iter()
            .map(|need| step_wait(need, &waits))
            .collect();
        let next_step = judged.next(&waited);
        let left = match &next_step {
            NextStep::Waits(left) | NextStep::AskPerson { waits: left, .. } => &left[..],
            _ => &[],
        };
        for wait in &mut of_needs {
            wait.is_over = !left.iter().any(|need| step_kind(need.kind()) == wait.kind);
            wait.is_running &= !wait.is_over;
        }
        if next_step == NextStep::AskGoal && !std::mem::replace(&mut of_step.asked_for_goal, true) {
            tracing::warn!(
                target: TARGET,
                zone = self.zone.zone.as_str(),
                "a signed zone has two keys that its parent can name, and nobody chose which one \
                 stays. Both keys stay until a person chooses"
            );
        }
        let notice = match &next_step {
            NextStep::AskPerson { notice, .. } => Some(notice.clone()),
            NextStep::Step { notice, .. } => notice.clone(),
            _ => None,
        };
        let step = (stage != RolloverStage::Idle).then(|| StepLook {
            seen: self.zone.step_mark(),
            is_of_parent: matches!(stage, RolloverStage::KskDoubled | RolloverStage::CskDoubled),
            chosen_at: self.zone.goal.as_ref().map(|goal| goal.since),
            failing: false,
            waits: of_needs
                .into_iter()
                .chain(self.old_key_wait(rows, shown.confirms_first))
                .collect(),
            missing: Vec::new(),
            more_missing: 0,
            lacks_parent_servers: !shown.parent.now.is_listed
                || shown.parent.now.servers.is_empty(),
            lacks_servers_by_parent,
            parent_can_be_stated,
            can_be_stated: Vec::new(),
            edits: notice.map(|notice| edits_of(notice, shown.parent.is_judged())),
        });
        let next = match (next_step, look) {
            (NextStep::Idle, Some(_)) if zsk.is_some() => Next::Start,
            (NextStep::Step { step, .. }, Some(look)) => Next::Step(Box::new(Ready {
                zone: Arc::clone(&self.zone),
                stage,
                step,
                seen: shown.zone,
                parent: shown.parent,
                waits,
                look,
            })),
            _ => Next::Nothing,
        };
        Rolled {
            next,
            confirmed,
            missing,
            is_long,
            step,
            can_be_stated,
            of_step,
        }
    }

    /// In a cancel, the wait after which the DS of the old key can go to the parent, `None` where it is over.
    /// `confirms` says that this look confirms it. A look that could not judge it leaves its row as it was. It
    /// counts in a freeze too, because it is no step.
    fn old_key_wait(&self, rows: &Rows, confirms: bool) -> Option<StepWait> {
        self.first_goal()?;
        let is_ready = rows.ready.is_some() && rows.ready == first_ds_key(&self.zone.file).ok();
        let mut waits = rows.waits.iter();
        let row = waits.find(|row| row.kind == WaitKind::Dnskey && self.is_first(row));
        (!is_ready).then(|| StepWait {
            kind: StepWaitKind::OldKey,
            proved: Duration::from_millis(row.map_or(0, |row| row.proved_ms)),
            needed: FIRST_DS_WAIT,
            is_running: confirms && row.is_some_and(runs),
            is_over: false,
        })
    }

    /// What the parent showed, with the TTL of the DS sets as the store has it after this look.
    pub(super) fn parent_after(&self, shown: &ParentShown) -> ParentSeen {
        ParentSeen {
            now: shown.servers.clone(),
            largest_ttl: self.zone.ds_ttl.largest.max(shown.largest_ttl),
            is_ttl_unknown: self.zone.ds_ttl.is_unknown || shown.ttl_unknown,
        }
    }

    /// Run the wait of `need` by what the look showed, and give its row where that is written. `look`
    /// is `None` where this look adds no time. `has_gap` says that a server did not confirm at the look
    /// before, so the time since then does not count.
    pub(super) fn run_need(
        &self,
        rows: &mut Rows,
        need: &Need,
        look: Option<WaitLook>,
        has_gap: bool,
    ) -> Option<SigningWait> {
        let kind = row_kind(need.kind());
        let evidence = match need.word() {
            Word::Confirms => Evidence::Confirms,
            Word::Silent => Evidence::Silent,
            Word::OldAgain => Evidence::OldAgain,
        };
        // The table has one row for each kind, and that of another step says nothing of this one.
        let old = rows.waits.iter().position(|row| row.kind == kind);
        let about = need.about();
        let goal = about.goal.map_or(0, |goal| goal.number);
        let is_own = |row: &SigningWait| {
            row.key_identity == Some(*about.file.octets())
                && row.serial == Some(about.brought.value())
                && row.goal == goal
                && row.restore.map(RestoreId::octets) == self.zone.restore
        };
        let (row, mut wait) = match old.map(|at| rows.waits[at].clone()).filter(is_own) {
            Some(row) => {
                let wait = Wait::from_stored(&stored(time_of(&row))).ok()?;
                (row, wait)
            }
            // A wait begins only at a look that confirms.
            None => {
                let look = look.filter(|_| evidence == Evidence::Confirms)?;
                let row = SigningWait {
                    apex: self.zone.witness_apex(),
                    kind,
                    restore: self.zone.restore.map(RestoreId::new),
                    key_identity: Some(*about.file.octets()),
                    serial: Some(about.brought.value()),
                    needed_ms: millis(need.length()),
                    proved_ms: 0,
                    boot_id: [0; 16],
                    boot_ms: 0,
                    goal,
                    revision: 0,
                };
                (row, Wait::begin(self.zone.restore, &look))
            }
        };
        let has_time = row.proved_ms > 0 || row.boot_id != [0; 16];
        if evidence == Evidence::OldAgain && has_time {
            // The TTL of the DS sets went to the store with each reply of the parent.
            self.start_again_marked(rows, &[row], DsTtlSeen::default());
            return None;
        }
        if has_gap {
            wait.cut();
        }
        match look {
            Some(look) => {
                wait.look(self.zone.restore, &look, evidence);
            }
            None => wait.cut(),
        }
        // The largest TTL that anybody saw stands, so a wait gets longer and never shorter.
        let needed_ms = row.needed_ms.max(millis(need.length()));
        let next = SigningWait {
            needed_ms,
            ..with_time(row, running(wait))
        };
        let at = old.unwrap_or(rows.waits.len());
        let is_written = self.put(rows, next, old, DsTtlSeen::default());
        is_written.then(|| rows.waits[at].clone())
    }
}

fn step_kind(kind: signer::WaitKind) -> StepWaitKind {
    match kind {
        signer::WaitKind::Dnskey => StepWaitKind::Dnskey,
        signer::WaitKind::Signature => StepWaitKind::Signature,
        signer::WaitKind::Ds => StepWaitKind::Ds,
    }
}

/// Whether the time of the wait `row` counts. A look that confirms the wait and has a time writes its boot, and
/// each other one takes the boot away.
fn runs(row: &SigningWait) -> bool {
    row.boot_id != [0; 16]
}

/// The wait of `need` with the time that its row in `rows` has. One with no row has none.
fn step_wait(need: &Need, rows: &[SigningWait]) -> StepWait {
    let row = rows.iter().find(|row| row.kind == row_kind(need.kind()));
    StepWait {
        kind: step_kind(need.kind()),
        proved: Duration::from_millis(row.map_or(0, |row| row.proved_ms)),
        needed: row.map_or(need.length(), |row| Duration::from_millis(row.needed_ms)),
        is_running: row.is_some_and(runs),
        is_over: false,
    }
}

/// Each server that `need` is about, and those of them that confirm it: the servers of the parent for the
/// DS, and those of the zone for all else. One that a person said to be current confirms, unless it shows
/// something else.
fn servers_of(shown: &Shown, need: &Need) -> (BTreeSet<SocketAddr>, BTreeSet<SocketAddr>) {
    let is_of_parent = need.kind() == signer::WaitKind::Ds;
    let asked: BTreeSet<SocketAddr> = match is_of_parent {
        true => (shown.parent.now.servers.iter())
            .map(|&(server, _)| server)
            .collect(),
        false => (shown.zone.servers.servers.iter())
            .map(|&(server, _)| server)
            .collect(),
    };
    let not_ended = (shown.zone.not_ended.iter()).filter(|_| !is_of_parent);
    let missing: BTreeSet<SocketAddr> = (need.missing().iter())
        .filter_map(server_of)
        .chain(not_ended.copied())
        .collect();
    let confirmed = asked.difference(&missing).copied().collect();
    (asked, confirmed)
}
