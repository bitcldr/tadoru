//! The withdraw of the local copy of the root (RFC 8806), where a set that the root signs failed
//! from it.
//!
//! The copy passed its digest and the signatures of its apex at its load. So where such a set of
//! the copy fails, the copy and the anchors of the node disagree as a whole: a key of the root
//! rolled since the load, or the clock moved past the signatures. The copy is withdrawn where
//! three rules hold. The verdict is Bogus, and its fault is no spent budget. The set that failed
//! is one that the root signs: the DNSKEY set of `.` against the anchors, a set of the root zone,
//! the DS set of a TLD or the NSEC that denies one. And it came from the copy in force: the index
//! that the walk read is still in the slot. A Bogus verdict below a TLD, and a TLD whose keys do
//! not match a DS set that passed, withdraw nothing: a remote root gives the same DS set.
//!
//! The withdraw takes the copy out of the slot by a compare on the `Arc` of its index, so a copy
//! installed since stays. The call that withdrew it, and no later one, drops what the copy proved,
//! as a change of the anchors does: every link of the chain store of the walk and of the routes
//! beside it, and the DS evidence that the copy gave each cut. The servers of each cut stay. The
//! question is then asked again from the start, once, within the bounds and the deadline of its
//! resolution, also where a chase met the copy after another withdrew it. A withdraw moves the
//! watch of the slot, for the binary to flush the answer cache, and so does the first failure of a
//! copy that left force by an install or a revision.

use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use tadoru_core::cached::Flush;
use tadoru_core::{Fault, Validation};
use tokio::time::Instant;

use super::{Iteration, IterationError, Judging, Resolved};
use crate::chain::Chain;
use crate::chase::CopyFailure;
use crate::local_root::{Met, Withdrawn};
use crate::request::Request;
use crate::walk::Walk;

/// What the crate above the walk flushes where the walk withdrew the local copy of the root: the
/// chain stores of its other routes, which can hold links that the copy proved through the walk.
pub trait WithdrawFlush: Send + Sync + fmt::Debug {
    /// Flush `own`, the chain store of the walk, and every chain store of the routes beside it,
    /// under one mark of `Chain::flush_all`, so no link of one store rests on a parent of another
    /// that the flush has not reached yet.
    fn flush_beside(&self, own: &Chain);
}

/// What a failure of the copy did, as [`Iteration::withdraw_copy`] answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdraw {
    /// The rules of a withdraw do not hold, or the walk holds no slot. Nothing changed.
    Kept,
    /// The copy that the walk read was withdrawn now, and what it proved dropped from the chain
    /// stores and the cuts. The question is asked again.
    Withdrawn,
    /// Another chase met the failure of the copy that the walk read before, and dropped what it
    /// proved. The question is asked again, and nothing is flushed, so the links that the root
    /// servers proved since stay.
    Late,
    /// The copy that the walk read had left force by an install or a revision, and this is the
    /// first failure of it: what it proved is dropped now, the watch of the slot moves for the
    /// binary to flush the answer cache, and the question is asked again. The copy in force stays.
    Left,
}

impl Withdraw {
    /// Whether the question is asked again.
    pub fn asks_again(self) -> bool {
        !matches!(self, Self::Kept)
    }
}

impl Iteration {
    /// The same, with `flush` to call where the walk withdraws the copy, for the chain stores of
    /// the routes beside it.
    #[must_use]
    pub fn with_withdraw_flush(mut self, flush: Arc<dyn WithdrawFlush>) -> Self {
        self.withdraw_flush = Some(flush);
        self
    }

    /// Withdraw the copy that `failure` names, where `validation`, the verdict of its chase, is
    /// Bogus with no spent budget and this walk holds the slot. The chase of a forward calls it
    /// too, on the walk of the root that read the copy for its chain questions.
    ///
    /// The copy goes where the slot still holds the index that the walk read, the one that
    /// `failure` carries: a compare of that `Arc` under the lock of the slot. Then this call drops
    /// what the copy proved, as a change of the anchors does: every link of the chain store of the
    /// walk and, through `WithdrawFlush`, of the stores of the other routes, under one mark, and
    /// the DS evidence of the generation of the copy on the cuts. The flush moves the epoch of
    /// each store, so no chase that read evidence before it stores a link from that evidence.
    /// Where the copy left force by another install or a revision, even one of the same
    /// generation, nothing is withdrawn. The first failure of it drops what it proved in the same
    /// way, and moves the watch of the slot as a withdraw does. A later failure of a copy whose
    /// failure was met already flushes nothing.
    pub fn withdraw_copy(&self, failure: &CopyFailure, validation: Validation) -> Withdraw {
        if !matches!(validation, Validation::Bogus(fault) if !matches!(fault, Fault::Budget(_))) {
            return Withdraw::Kept;
        }
        let Some(slot) = self.local_root.as_deref() else {
            return Withdraw::Kept;
        };
        let index = failure.copy.index();
        let detail = format!(
            "{} {} failed validation: {}",
            failure.owner,
            failure.rtype,
            failure.fault.word()
        );
        let done = match slot.withdraw_judged(index, Withdrawn::new(SystemTime::now(), &detail)) {
            Met::Judged => return Withdraw::Late,
            Met::Left => {
                tracing::info!(
                    name = %failure.owner,
                    r#type = %failure.rtype,
                    fault = %failure.fault.word(),
                    serial = %index.serial(),
                    "a reply of a copy of the local root that left force failed validation"
                );
                Withdraw::Left
            }
            Met::InForce => {
                tracing::warn!(
                    name = %failure.owner,
                    r#type = %failure.rtype,
                    fault = %failure.fault.word(),
                    serial = %index.serial(),
                    "a reply of the local root failed validation"
                );
                metrics::counter!(crate::telemetry::LOCAL_ROOT_WITHDRAWALS).increment(1);
                Withdraw::Withdrawn
            }
        };
        if let Some(validator) = self.validator.as_deref() {
            match &self.withdraw_flush {
                Some(flush) => flush.flush_beside(&validator.chain),
                None => {
                    Chain::flush_all([&*validator.chain], &Flush::All);
                }
            }
        }
        self.delegations
            .forget_copy_evidence(failure.copy.generation());
        done
    }

    /// The walk of `request`, judged by `judging` where the walk validates, and asked once more
    /// from the start where a set that the root signs failed from the copy and a set of the
    /// answer is Bogus. The second walk spends from the same bounds, the same crypto budget and
    /// the same deadline, and its answer stands, whatever it is.
    pub(super) async fn walk_judged(
        &self,
        walk: &mut Walk,
        request: &Request<'_>,
        deadline: Instant,
        judging: Option<&mut Judging>,
    ) -> Result<Resolved, IterationError> {
        let Some(judging) = judging else {
            return self.walk(walk, request, deadline, None).await;
        };
        let resolved = self
            .walk(walk, request, deadline, Some(&mut *judging))
            .await;
        if !asks_again(judging) || resolved.is_err() {
            return resolved;
        }
        tracing::debug!(
            qtype = %request.question.qtype,
            "a set that the root signs failed from the local root, so the question is asked again"
        );
        // The answer of the first walk is dropped, with what it held.
        judging.sets.clear();
        judging.held.clear();
        judging.copy_failed.clear();
        walk.start_again();
        self.walk(walk, request, deadline, Some(judging)).await
    }
}

/// Whether a walk judged by `judging` asks its question again: a set of its answer is Bogus, with
/// no spent budget, and is one that a failure of the copy made Bogus. A chase of a step that left
/// nothing in the answer, such as the denial of a shortened name that the walk went past, does not
/// ask the question again.
pub(super) fn asks_again(judging: &Judging) -> bool {
    judging.sets.iter().any(|judged| {
        matches!(judged.validation, Validation::Bogus(fault) if !matches!(fault, Fault::Budget(_)))
            && judging.copy_failed.contains(judged)
    })
}
