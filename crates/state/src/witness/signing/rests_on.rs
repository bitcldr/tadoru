//! What a change of the keys of an apex rests on: a fact of the store that a look proved, and that
//! another write can take back until the decision is in.

use rusqlite::{Transaction, params};

use super::{DecisionKind, NewDecision, SigningBasis, SigningWait, decide, looks};
use crate::error::StoreError;

/// The fact that a decision about keys rests on. The transaction of the decision reads it again.
/// The decision does not keep it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestsOn<'a> {
    /// The first DS wait of the apex ended with this key, by the SHA-256 digest of its DNSKEY data.
    Ready { apex: &'a [u8], key: [u8; 32] },
    /// This wait, as the caller read it. Whether it is over is for the caller to say.
    Wait(&'a SigningWait),
}

impl RestsOn<'_> {
    fn apex(&self) -> &[u8] {
        match self {
            Self::Ready { apex, .. } => apex,
            Self::Wait(wait) => &wait.apex,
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
            // The time of a wait from before a restore proves nothing about the keys of now.
            Self::Wait(wait) if wait.restore != basis.restore => {
                Err(StoreError::SigningStale { what: "wait" })
            }
            Self::Wait(wait) => looks::standing(transaction, &wait.apex, wait.kind, Some(wait)),
        }
    }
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
