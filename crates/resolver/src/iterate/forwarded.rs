//! The walk from the root and the names of the `[[forward]]` entries of this server.
//!
//! A name at or below the suffix of a forward is that forward's to answer, of every type, DS
//! included. So the walk asks the public tree about no such name: not for the question, not for
//! the address of a name server, not for a chain question of a proof, and not for a probe. And it
//! follows no alias into one. It stops there with the aliases so far, and the pipeline asks the
//! forward for the target.
//!
//! One entry is the exception: a DS question at exactly a suffix, which a forwarding driver sends
//! to the walk as a chain question of its proof. The DS records of a zone live in its parent, so
//! the parent zone answers it, never a server of the forward. It holds only where no forward owns
//! the parent as well, because that forward then answers the question.

use std::sync::Arc;

use dns_proto::{Name, Question, RecordType};

use super::{Iteration, IterationError, Walked};
use crate::chase::{Chase, Judged, Verdict};
use crate::request::Request;
use crate::step::{Step, forward_owning};
use crate::walk::Walk;

impl Iteration {
    /// The same, with `suffixes`, the suffixes of the `[[forward]]` entries of this server. The
    /// walk then asks the public tree about no name at or below one, and it stops at an alias
    /// into one. A walk bound to a stub drops them, so a stub keeps its own rule.
    #[must_use]
    pub fn with_forwarded(mut self, suffixes: Vec<Name<'static>>) -> Self {
        self.forwarded = Arc::from(suffixes);
        self
    }

    /// The suffix of a forward that owns `name`, where one does.
    pub(crate) fn forward_owning(&self, name: &Name<'_>) -> Option<&Name<'static>> {
        forward_owning(&self.forwarded, name)
    }

    /// Why the walk asks nothing about `question`, a name that a forward owns, where it does. The
    /// check of each entry of the walk, before the store, the cache, priming or any send. A chain
    /// fetch takes its mark here, so the exception holds for its first entry alone.
    pub(super) fn refuses(
        &self,
        walk: &mut Walk,
        question: &Question<'_>,
    ) -> Option<IterationError> {
        let fetching = walk.take_chain_fetch();
        let owner = self.forward_owning(&question.name)?;
        let parent_free = || {
            question
                .name
                .parent()
                .is_some_and(|parent| self.forward_owning(&parent).is_none())
        };
        let chain_ds = fetching
            && question.qtype == RecordType::DS
            && self.forwarded.contains(&question.name)
            && parent_free();
        match chain_ds {
            true => None,
            false => Some(IterationError::PrivateName {
                private: owner.clone(),
            }),
        }
    }

    /// Whether the walk judges no alias of `step` for `qtype`: an RRSIG question whose alias leads
    /// into a name of a forward. Such an answer gets no verdict but Unchecked ([`verdict_of`]), as a
    /// forwarded one, so a judgment here only spends, and a chain fetch that fails would end the
    /// walk before its hand-off.
    pub(super) fn judges_no_cut(&self, qtype: RecordType, target: Option<&Name<'_>>) -> bool {
        qtype == RecordType::RRSIG
            && target.is_some_and(|target| self.forward_owning(target).is_some())
    }

    /// The chase of the reply of one server to a probe, as [`super::chase_of_step`] makes it, or
    /// `None` for an alias into a name of a forward. The public tree does not answer for that
    /// name, so its reply gives the probe no state.
    pub(super) fn probe_chase(
        &self,
        step: &Step,
        question: &Question<'_>,
        zone: &Name<'static>,
    ) -> Option<Chase> {
        if let Step::Restart { effective, .. } = step
            && self.forward_owning(effective).is_some()
        {
            return None;
        }
        super::chase_of_step(step, question, zone)
    }
}

/// The verdict of a walk for `request` that judged `sets`, and that stopped at a forward where
/// `handed` says so. An RRSIG question that stopped there judged no alias at the stop, so its
/// verdict is Unchecked: a verdict over the sets before the stop says more than the walk checked.
pub(super) fn verdict_of(request: &Request<'_>, handed: bool, sets: Vec<Judged>) -> Verdict {
    match request.question.qtype == RecordType::RRSIG && handed {
        true => Verdict::of(Vec::new()),
        false => Verdict::of(sets),
    }
}

/// The name that `step` restarts at, where it is an alias that leaves the reply.
pub(super) fn step_target(step: &Step) -> Option<&Name<'static>> {
    match step {
        Step::Restart { effective, .. } => Some(effective),
        _ => None,
    }
}

impl Walked {
    /// The name of a `[[forward]]` where the walk stopped at an alias, or `None` where it did not.
    /// The reply then holds the aliases up to that name, and the pipeline asks the forward for it.
    pub fn handed_to(&self) -> Option<&Name<'static>> {
        self.handed.as_ref()
    }
}
