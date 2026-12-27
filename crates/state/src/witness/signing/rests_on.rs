//! What a change of the keys of an apex rests on: a fact of the store that a look proved, and that
//! another write can take back until the decision is in.

use rusqlite::{Transaction, params};

use super::{
    DecisionKind, DsTtlSeen, NewDecision, SigningBasis, SigningFact, SigningWait, decide, looks,
    read, rollovers,
};
use crate::error::StoreError;

/// The fact that a decision about keys rests on. The transaction of the decision reads it again.
/// The decision does not keep it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestsOn<'a> {
    /// The first DS wait of the apex ended with this key, by the SHA-256 digest of its DNSKEY data.
    Ready { apex: &'a [u8], key: [u8; 32] },
    /// This wait, as the caller read it. Whether it is over is for the caller to say.
    Wait(&'a SigningWait),
    /// All that the last step of a rollover rests on, as the caller read it.
    Step(StepRests<'a>),
}

/// What the last step of a rollover rests on. Another write can change each part of it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepRests<'a> {
    /// The apex in lowercased wire form.
    pub apex: &'a [u8],
    /// Each wait that the step needed. Whether they are over is for the caller to say.
    pub waits: &'a [SigningWait],
    /// The number of the goal, or 0 for none.
    pub goal: u64,
    /// Each stated fact of the apex, in any order, also one that the judgment did not use.
    pub facts: &'a [SigningFact],
    /// The TTL of the DS sets that the length of the wait came from.
    pub ds_ttl: DsTtlSeen,
}

impl RestsOn<'_> {
    fn apex(&self) -> &[u8] {
        match self {
            Self::Ready { apex, .. } => apex,
            Self::Wait(wait) => &wait.apex,
            Self::Step(step) => step.apex,
        }
    }

    /// Refuse `new` where the fact does not stand any more, or where it is about another change.
    pub(super) fn stands(
        &self,
        transaction: &Transaction<'_>,
        new: &NewDecision,
        basis: &SigningBasis,
    ) -> Result<(), StoreError> {
        let is_its_own = new.kind == DecisionKind::Keys
            && (new.targets.iter()).all(|target| target.apex == self.apex());
        if !is_its_own {
            return Err(decide::refusal(
                &new.command,
                self.apex(),
                "only a change of the keys of an apex rests on a fact of that apex",
            ));
        }
        match self {
            Self::Ready { apex, key } => ready(transaction, apex, *key),
            Self::Wait(wait) => waited(transaction, self.apex(), wait, basis),
            Self::Step(step) => step.stands(transaction, basis),
        }
    }
}

impl StepRests<'_> {
    fn stands(
        &self,
        transaction: &Transaction<'_>,
        basis: &SigningBasis,
    ) -> Result<(), StoreError> {
        let stale = |what| Err(StoreError::SigningStale { what });
        for wait in self.waits {
            waited(transaction, self.apex, wait, basis)?;
        }
        said(transaction, self.apex, (self.goal, self.facts))?;
        match read::ds_ttl(transaction, self.apex)? == self.ds_ttl {
            true => Ok(()),
            false => stale("time to live of the DS records"),
        }
    }
}

/// Refuse where the goal of `apex` has another number than `goal`, or where `facts` are not all that is
/// stated for it.
pub(super) fn said(
    transaction: &Transaction<'_>,
    apex: &[u8],
    (goal, facts): (u64, &[SigningFact]),
) -> Result<(), StoreError> {
    let stale = |what| Err(StoreError::SigningStale { what });
    if rollovers::goal_of(transaction, apex)? != goal {
        return stale("goal of the rollover");
    }
    let stated = read::facts(transaction, apex)?;
    // Both ways and no count, because the caller can name one fact twice.
    let is_same = facts.iter().all(|fact| stated.contains(fact))
        && stated.iter().all(|fact| facts.contains(fact));
    match is_same {
        true => Ok(()),
        false => stale("statement about the rollover"),
    }
}

/// Refuse where `wait` is not the row of `apex` any more. The time of a wait from before a restore
/// proves nothing about the keys of now.
fn waited(
    transaction: &Transaction<'_>,
    apex: &[u8],
    wait: &SigningWait,
    basis: &SigningBasis,
) -> Result<(), StoreError> {
    if wait.restore != basis.restore {
        return Err(StoreError::SigningStale { what: "wait" });
    }
    looks::standing(transaction, apex, wait.kind, Some(wait))
}

/// Refuse where the first DS wait of `apex` did not end with `key`.
fn ready(transaction: &Transaction<'_>, apex: &[u8], key: [u8; 32]) -> Result<(), StoreError> {
    let ended: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM served_signed WHERE apex = ?1 AND ds_ready = ?2)",
            params![apex, key],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading what is served signed", &error))?;
    match ended {
        true => Ok(()),
        false => Err(StoreError::SigningStale {
            what: "end of the first DS wait",
        }),
    }
}
