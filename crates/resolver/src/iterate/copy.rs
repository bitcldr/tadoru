//! The walk on the local copy of the root (RFC 8806): where the copy is in force, the walk reads
//! the root delegation and the replies of the root zone from it, in place of the root servers.
//!
//! The walk takes from the copy in three places and nowhere else: the root that starts a walk, each
//! question to the root zone in [`Iteration::ask`], and the probe of a negative trust anchor whose
//! closest zone is the root. The marks of a failed root step aside where the copy is in force,
//! because the copy asks no root server. Each place reads [`LocalRoot::in_force`] at its use, so a
//! copy whose expiry passes, or whose clock the gate stops trusting, stops at once.
//!
//! A reply of the copy goes the way of a reply of a root server: the same reader, and the same
//! judge of the answer of a client question, with the root as its speaker. What only a server on
//! the wire meets is left out. The reply takes no socket, records no round-trip time, marks no
//! server lame and stores no servers of the root, because the root delegation of the copy is not
//! in the store and must not replace a primed one. It counts as one exchange of the walk, so the
//! bounds of a walk are the same with the copy as without it.
//!
//! What the walk takes from the copy keeps the generation of the copy: each set of a referral, with
//! its DS evidence, and the root delegation of the copy. So does the reply, which [`Walk`] records
//! where its records go into the answer, and which a chain reply then carries. A chase that judges
//! such evidence later, or in another walk, still knows where it came from.
//!
//! Each reply that the walk takes from the copy counts in [`LOCAL_ROOT_ANSWERS`]. Each question of
//! the root zone that goes to the root servers while the walk holds the slot counts in
//! [`LOCAL_ROOT_FALLBACKS`], with the reason: why the copy is not in force, or a reply of the copy
//! that says nothing. A zone that is off or idle counts nothing.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Instant as StdInstant, SystemTime};

use dns_proto::{Name, RecordType};
use tadoru_core::Validation;
use tokio::time::Instant;

use super::{Heard, Iteration, IterationError, Judging, ask, follows, step_records, unwalkable};
use crate::delegation::Delegation;
use crate::local_root::{Installed, LocalRoot, Unused, Validating};
use crate::offer::Offer;
use crate::priming::PrimingError;
use crate::request::Request;
use crate::step::{Asked, Query, Reading, Step};
use crate::telemetry::{LOCAL_ROOT_ANSWERS, LOCAL_ROOT_FALLBACKS};
use crate::walk::{Bound, Walk};

/// The address that a reply of the copy is heard from. No server has it, so a question asked
/// again after a reply of the copy passes over no root server.
pub(super) const COPY: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

impl Iteration {
    /// The same, reading `local_root` in place of the root servers where its copy is in force.
    ///
    /// The binary gives the slot to each `Iteration` of a revision whose local root is on and not
    /// idle. [`Iteration::keeping`] carries no slot from the walk before, so an `Iteration` that
    /// was given none holds none, and its walk never reads a copy, whenever the task withdraws it.
    #[must_use]
    pub fn with_local_root(mut self, local_root: Arc<LocalRoot>) -> Self {
        self.local_root = Some(local_root);
        self
    }

    /// The copy in force for this walk now, read at each use: this walk holds the slot, a copy is
    /// installed and not withdrawn, its expiry has not passed, the walk validates, the trust
    /// anchors hold a key, and the clock gate gives `Wall::Checked`.
    pub(super) fn copy_in_force(&self) -> Option<Arc<Installed>> {
        read_copy(self, self.local_root.as_deref()?).ok()
    }

    /// The same, for a question of the root zone that the walk asks now. Where this walk holds
    /// the slot and the copy is not in force, the question goes to the root servers, and it counts
    /// in [`LOCAL_ROOT_FALLBACKS`] with the reason, unless the zone is off or idle. A walk with no
    /// validator is idle whatever the slot holds, so it counts nothing, also where the slot reads
    /// an expiry first.
    pub(super) fn copy_asked(&self) -> Option<Arc<Installed>> {
        let unused = match read_copy(self, self.local_root.as_deref()?) {
            Ok(copy) => return Some(copy),
            Err(_) if self.validator.is_none() => return None,
            Err(unused) => unused,
        };
        match unused {
            Unused::Unloaded
            | Unused::Expired
            | Unused::Withdrawn
            | Unused::NoAnchor
            | Unused::Clock => fell_back(unused.label()),
            Unused::Off | Unused::Forwarding | Unused::NotValidating => {}
        }
        None
    }

    /// The root delegation of the copy in force, made now. It writes nothing to the store, so a
    /// fall back finds the store as priming left it.
    pub(super) fn copy_root(&self, now: StdInstant) -> Option<Delegation> {
        root_of(&*self.copy_in_force()?, now)
    }

    /// The deepest zone at or below `closest` that holds `name` and is failing, less the root
    /// where `copied`: the copy sends nothing to the root servers, so their mark does not stop
    /// it. A failing zone below the root still stops it.
    pub(super) fn failing_beside(
        &self,
        name: &Name<'_>,
        closest: &Name<'_>,
        now: StdInstant,
        copied: bool,
    ) -> Option<Name<'static>> {
        self.delegations
            .failing_zone(name, closest, now)
            .filter(|failed| !(copied && failed.is_root()))
    }

    /// The root to ask the root servers of about `name`, in place of `zone`, where `zone` is the
    /// root and this walk holds the slot: the root of `Iteration::root`, where the store does not
    /// hold `zone`. `None` keeps `zone`.
    ///
    /// The root that the walk took from the copy is not in the store. A question that goes on to
    /// the root servers with it, because the copy left force since, gave a reply that says
    /// nothing, or is asked again, falls back as a walk with no copy does. A failed root is not
    /// primed again while its mark lasts, so the mark of a zone that holds `name` ends the ask
    /// first, as it ends a walk with no copy. Else the root comes from the store as priming left
    /// it, or from a priming now. A priming that spent the deadline, the bound on queries or
    /// lookups, or the sockets ends the walk with that error, so a question asked again does not
    /// keep the reply before it. Any other failure of the priming stays one, as in a walk with no
    /// copy: a priming that spent the bound on refused replies is no failure of the name.
    pub(super) async fn root_servers_of(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        name: &Name<'_>,
        deadline: Instant,
    ) -> Result<Option<Delegation>, IterationError> {
        if !zone.apex().is_root() || self.local_root.is_none() {
            return Ok(None);
        }
        let held = self
            .delegations
            .closest(&Name::root(), RecordType::NS, StdInstant::now());
        if held.as_ref() == Some(zone) {
            return Ok(None);
        }
        let now = StdInstant::now();
        if let Some(failed) = self.delegations.failing_zone(name, zone.apex(), now) {
            return Err(IterationError::Unresolvable { zone: failed });
        }
        match self.root(walk, deadline).await {
            Ok(root) => Ok(Some(root)),
            Err(PrimingError::DeadlineSpent) => Err(IterationError::DeadlineSpent),
            Err(PrimingError::Spent(bound @ (Bound::Queries | Bound::Lookups))) => {
                Err(IterationError::Spent(bound))
            }
            Err(PrimingError::NoSocketsLeft { limit }) => {
                Err(IterationError::NoSocketsLeft { limit })
            }
            Err(error) => Err(IterationError::Priming(error)),
        }
    }

    /// The reply of `copy` to `asking`, a question to the root zone `zone`, read as the reply of a
    /// root server. `None` where the reader finds nothing the walk can act on, which is a defect of
    /// the copy. It marks no server lame, and the walk asks the root servers. A reply counts in
    /// [`LOCAL_ROOT_ANSWERS`], and a reply that says nothing in [`LOCAL_ROOT_FALLBACKS`].
    pub(super) fn ask_copy(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        copy: &Arc<Installed>,
        deadline: Instant,
    ) -> Result<Option<Heard>, IterationError> {
        let heard = self.reply_of_copy(walk, zone, asking, query, copy, deadline)?;
        match heard {
            Some(_) => answered(),
            None => fell_back("useless"),
        }
        Ok(heard)
    }

    /// The reply of `copy` to `asking`, as [`Iteration::ask_copy`] reads it, with no count.
    fn reply_of_copy(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        copy: &Arc<Installed>,
        deadline: Instant,
    ) -> Result<Option<Heard>, IterationError> {
        // No mark of a failed zone stops the copy, which sends nothing. The ask of a failed zone
        // below the root, where the reply sends the walk, meets its mark.
        ask::timed(self, walk, deadline)?;
        walk.spend(1);
        let reply = copy.index().reply(&asking.question);
        let asked = Asked {
            name: &asking.question.name,
            qtype: asking.question.qtype,
            zone: zone.apex(),
            query,
        };
        let arrived = StdInstant::now();
        let step = match unwalkable(&reply, asked, &self.forwarded) {
            Some(_) => None,
            None => {
                let Reading { step, followed } =
                    Step::read_with(&reply, asked, arrived, self.stray, &self.forwarded);
                match step {
                    Step::Referred(child) if follows(&child, &asking.question) => {
                        Some(Step::Referred(child.with_copy(copy.generation())))
                    }
                    Step::StopShortening(said) if query == Query::Shortened => {
                        Some(Step::StopShortening(said))
                    }
                    Step::Referred(_) | Step::StopShortening(_) | Step::Useless(_) => None,
                    step => {
                        walk.follow(followed).map_err(IterationError::Spent)?;
                        Some(step)
                    }
                }
            }
        };
        let Some(step) = step else {
            // The name is the client's, so it follows `store_names`.
            tracing::debug!(
                name = asking
                    .store_names
                    .then_some(tracing::field::display(&asking.question.name)),
                qtype = %asking.question.qtype,
                reason = "useless",
                "the local root gave a reply that says nothing, so the root servers are asked"
            );
            return Ok(None);
        };
        Ok(Some(Heard {
            step,
            from: COPY,
            arrived,
            copy: Some(Arc::clone(copy)),
            followed: 0,
        }))
    }

    /// The state of the reply of the copy to `request`, the probe of a negative trust anchor at
    /// `name`, where the closest zone of `name` is the root and the copy is in force. The copy
    /// then stands in for every root server, so it gives one state. `None` where the probe asks
    /// the servers of the store.
    pub(super) async fn probe_copy(
        &self,
        name: &Name<'_>,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Option<Option<Validation>> {
        let now = StdInstant::now();
        let closest = self.delegations.closest(name, RecordType::SOA, now);
        if closest.is_some_and(|zone| !zone.apex().is_root()) {
            return None;
        }
        let copy = self.copy_asked()?;
        let zone = root_of(&copy, now)?;
        Some(self.probe_of_copy(&copy, &zone, request, deadline).await)
    }

    /// The state of the reply of `copy` to `request`, judged with its own evidence and the root as
    /// its speaker, as [`Iteration::probe`] judges the reply of one server.
    async fn probe_of_copy(
        &self,
        copy: &Arc<Installed>,
        zone: &Delegation,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Option<Validation> {
        let validator = self.validator.as_ref()?;
        let mut walk = Walk::new(self.limits)
            .offering(&Offer::default().unwaited())
            .seeing(self.flushes.as_ref().map(|flushes| flushes.seen()));
        // A reply that says nothing ends the probe, and sends nothing to the root servers.
        let Heard { step, .. } = self
            .reply_of_copy(&mut walk, zone, request, Query::Whole, copy, deadline)
            .ok()??;
        answered();
        let chase = self.probe_chase(&step, &request.question, zone.apex())?;
        let chase = chase.with_copy(Some(Arc::clone(copy)));
        let mut judging = Judging::new(validator, &request.question.name, walk.seen());
        self.validate(
            &mut walk,
            &mut judging,
            chase,
            step_records(&step),
            deadline,
        )
        .await
        .ok()
        .map(|verdict| verdict.validation)
    }
}

/// The copy in force in `slot` for the walk of `iteration` now, or why none is: the walk validates,
/// with the trust anchors and the verdict of the clock gate of its validator now.
fn read_copy(iteration: &Iteration, slot: &LocalRoot) -> Result<Arc<Installed>, Unused> {
    let system_time = SystemTime::now();
    let read = iteration.validator.as_deref().map(|validator| {
        let wall = validator.wall(&Name::root(), system_time, StdInstant::now());
        (validator.anchors.load(), wall)
    });
    let validating = read.as_ref().map(|(anchors, wall)| Validating {
        anchors,
        wall: *wall,
    });
    slot.in_force(system_time, validating)
}

/// Count a reply that the walk took from the copy.
fn answered() {
    metrics::counter!(LOCAL_ROOT_ANSWERS).increment(1);
}

/// Count a question of the root zone that goes to the root servers for `reason`.
fn fell_back(reason: &'static str) {
    metrics::counter!(LOCAL_ROOT_FALLBACKS, "reason" => reason).increment(1);
}

/// The root delegation of `copy`, made at `now`, each of its sets tagged with the generation of the
/// copy.
fn root_of(copy: &Installed, now: StdInstant) -> Option<Delegation> {
    let root = copy.index().root_delegation(now)?;
    Some(root.with_copy(copy.generation()))
}
